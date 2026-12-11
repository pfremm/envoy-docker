package model

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
)

// Borderline regexes from the Envoy 1.37 calibration (see
// estimateRE2ProgramSize): the largest accepted and the smallest rejected
// for a path and for a header-name pattern. internal/xds/envoy_regex_test.go
// checks them against a real Envoy.
const (
	borderPathAccepted   = `^/(abcdef|ghijkl|mnopqr){4}abcdefghijklmnop`   // estimate 100, RE2 100
	borderPathRejected   = `^/(abcdef|ghijkl|mnopqr){4}abcdefghijklmnopq`  // estimate 101, RE2 101
	borderHeaderAccepted = `^x-(abcdef|ghijkl|mnopqr){4}abcdefghijklmno`   // estimate 100, RE2 99
	borderHeaderRejected = `^x-(abcdef|ghijkl|mnopqr){4}abcdefghijklmnopq` // estimate 102, RE2 101
	oversizedRegex       = `^/(abcdef|ghijkl|mnopqr){40}`                  // estimate 804, RE2 804
)

func TestValidateEnvoyRegex(t *testing.T) {
	tests := []struct {
		pattern string
		wantErr string // "" = accepted
	}{
		{"a", ""},
		{"^/old/(.*)$", ""},
		{"(?i)^x-auth-.*", ""},
		{"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", ""},
		{"^/(en|de|fr|es|it|nl|pt|ru|ja|zh)/(.*)$", ""},
		{"(?i)^/(café|naïve)/[^/]+$", ""},
		{borderPathAccepted, ""},
		{borderHeaderAccepted, ""},
		{borderPathRejected, "RE2 program size estimate 101 exceeds Envoy's max program size of 100"},
		{borderHeaderRejected, "RE2 program size estimate 102 exceeds Envoy's max program size of 100"},
		{oversizedRegex, "RE2 program size estimate 804 exceeds Envoy's max program size of 100"},
		{`\pL`, "exceeds Envoy's max program size of 100"},
		{"(a{1000}){1000}", "invalid repeat count"},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			err := ValidateEnvoyRegex(tt.pattern)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateEnvoyRegex(%q) = %v, want accepted", tt.pattern, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ValidateEnvoyRegex(%q) = %v, want error containing %q", tt.pattern, err, tt.wantErr)
			}
		})
	}
}

// TestValidateEnvoyRegexKeepsSyntaxErrors: invalid expressions report Go's
// regexp error unchanged, as before the size check existed.
func TestValidateEnvoyRegexKeepsSyntaxErrors(t *testing.T) {
	for _, pattern := range []string{"[", "a(b", `\Z`, "*a"} {
		_, want := regexp.Compile(pattern)
		got := ValidateEnvoyRegex(pattern)
		if want == nil || got == nil || got.Error() != want.Error() {
			t.Errorf("ValidateEnvoyRegex(%q) = %v, want %v", pattern, got, want)
		}
	}
}

// TestEstimateRE2ProgramSizeCalibration pins sample estimates next to the
// exact RE2 program size Envoy 1.37 reported for them: the estimate must
// never be below Envoy's size.
func TestEstimateRE2ProgramSizeCalibration(t *testing.T) {
	tests := []struct {
		pattern         string
		estimate, envoy int
	}{
		{"a", 5, 5},
		{"abc", 7, 7},
		{"^/api/(.*)$", 20, 14},
		{"[^/]+", 14, 13},
		{".+", 14, 13},
		{"^/(foo|bar|baz)/(.*)$", 26, 24},
		{"(?i)[a-z]+", 13, 11},
		{"(?i)k", 9, 8},
		{"日本", 10, 10},
		{`\p{Greek}`, 83, 66},
		{"a{0,10}", 24, 24},
		{"(ab){3,6}", 31, 31},
		{"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", 72, 72},
		{"^/user/([a-z0-9]{1,32})/profile$", 115, 109},
		{"(?:(?:(?:q)+?){0,3}){2}", 30, 30},
		{"(?i)[\\x{1F430}-\\x{1F43A}\\x{388}-\\x{392}]", 21, 18},
		{"(?i)ΐ", 10, 9},
		{`\p{Ps}`, 131, 126},
		{borderPathAccepted, 100, 100},
		{borderPathRejected, 101, 101},
		{borderHeaderAccepted, 100, 99},
		{oversizedRegex, 804, 804},
	}
	for _, tt := range tests {
		re, err := syntax.Parse(tt.pattern, syntax.Perl)
		if err != nil {
			t.Fatalf("parse %q: %v", tt.pattern, err)
		}
		got := estimateRE2ProgramSize(re)
		if got != tt.estimate {
			t.Errorf("estimate(%q) = %d, want %d", tt.pattern, got, tt.estimate)
		}
		if got < tt.envoy {
			t.Errorf("estimate(%q) = %d is below Envoy's RE2 size %d", tt.pattern, got, tt.envoy)
		}
	}
}

// TestMiddlewareValidateRejectsOversizedRegex: every middleware field sent to
// Envoy as a safe_regex is rejected at validation when its RE2 program would
// exceed Envoy's limit, and accepted at the largest calibrated size.
func TestMiddlewareValidateRejectsOversizedRegex(t *testing.T) {
	sizeErr := "RE2 program size estimate 804 exceeds Envoy's max program size of 100"
	tests := []struct {
		field string
		mw    func(pattern string) Middleware
		want  string
	}{
		{"redirectregex", func(p string) Middleware {
			return Middleware{Name: "big", RedirectRegex: &RedirectRegexMiddleware{Regex: p, Replacement: "/new"}}
		}, `middleware "big" redirectregex.regex: ` + sizeErr},
		{"replacepathregex", func(p string) Middleware {
			return Middleware{Name: "big", ReplacePathRegex: &ReplacePathRegexMiddleware{Regex: p, Replacement: "/new"}}
		}, `middleware "big" replacepathregex.regex: ` + sizeErr},
		{"forwardauth", func(p string) Middleware {
			return Middleware{Name: "big", ForwardAuth: &ForwardAuthMiddleware{Address: "auth.internal", AuthResponseHeaderRegex: []string{"^x-user$", p}}}
		}, `middleware "big" forwardauth.authresponseheaderregex "` + oversizedRegex + `": ` + sizeErr},
	}
	for _, tt := range tests {
		t.Run(tt.field, func(t *testing.T) {
			if err := tt.mw(oversizedRegex).Validate(); err == nil || err.Error() != tt.want {
				t.Fatalf("Validate() = %v, want %q", err, tt.want)
			}
			if err := tt.mw(borderPathRejected).Validate(); err == nil || !strings.Contains(err.Error(), "estimate 101 exceeds") {
				t.Fatalf("Validate() with a just-oversized regex = %v, want a size error", err)
			}
			if err := tt.mw(borderPathAccepted).Validate(); err != nil {
				t.Fatalf("Validate() with the largest accepted regex = %v", err)
			}
		})
	}
}
