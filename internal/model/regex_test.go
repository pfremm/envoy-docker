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

// Unicode class samples checked against Envoy 1.37 by
// internal/xds/envoy_regex_test.go: Go accepts all of them, RE2 accepts
// unicodeClassAccepted and rejects unicodeClassRejected.
var (
	unicodeClassAccepted = []string{
		`\p{Greek}`, `\P{Greek}`, `\p{^Greek}`, `\pL`, `\PL`, `[\p{Lu}\d]`, `[^\pN]`,
		`\p{Any}`, `\p{Kawi}`, `\p{Zl}`, `\\p{ASCII}`, `\Q\p{ASCII}\E`, `^x-[a-z]+$`,
	}
	unicodeClassRejected = []string{
		`\p{ASCII}`, `\P{ASCII}`, `[\p{ASCII}]`, `\p{Assigned}`, `\p{Cn}`, `\p{LC}`,
		`\p{Letter}`, `\p{Control}`, `\p{Line_Separator}`, `\p{greek}`, `\p{GREEK}`,
		`\p{^greek}`, `\p{lu}`, `\pl`, `\p{L }`, `^x-\p{ASCII}+$`,
	}
)

// TestValidateEnvoyRegexUnicodeClasses: \p names RE2 does not support (Go
// 1.25+ aliases and case-insensitive lookups) are rejected by the name
// check, before the size estimate; supported names, escaped backslashes and
// \Q...\E literals pass it.
func TestValidateEnvoyRegexUnicodeClasses(t *testing.T) {
	for _, pattern := range unicodeClassAccepted {
		if _, err := regexp.Compile(pattern); err != nil {
			t.Fatalf("Go rejects %q: %v", pattern, err)
		}
		if err := checkRE2UnicodeClasses(pattern); err != nil {
			t.Errorf("checkRE2UnicodeClasses(%q) = %v, want accepted", pattern, err)
		}
		// Large classes such as \pL still fail the size estimate.
		if err := ValidateEnvoyRegex(pattern); err != nil && !strings.Contains(err.Error(), "RE2 program size estimate") {
			t.Errorf("ValidateEnvoyRegex(%q) = %v, want accepted or a size error", pattern, err)
		}
	}
	for _, pattern := range unicodeClassRejected {
		if _, err := regexp.Compile(pattern); err != nil {
			t.Fatalf("Go rejects %q: %v", pattern, err)
		}
		err := ValidateEnvoyRegex(pattern)
		if err == nil || !strings.HasPrefix(err.Error(), `Unicode class \p`) && !strings.HasPrefix(err.Error(), `Unicode class \P`) ||
			!strings.Contains(err.Error(), "is not supported by Envoy's RE2 (names are case-sensitive: use a category such as \\p{Lu} or a script such as \\p{Greek})") {
			t.Errorf("ValidateEnvoyRegex(%q) = %v, want the Unicode class error", pattern, err)
		}
	}
	if err := ValidateEnvoyRegex(`^x-\p{ASCII}+$`); err == nil || err.Error() != `Unicode class \p{ASCII} is not supported by Envoy's RE2 (names are case-sensitive: use a category such as \p{Lu} or a script such as \p{Greek})` {
		t.Errorf("error = %v", err)
	}
	if err := ValidateEnvoyRegex(`a[\p{Lu}]\pl`); err == nil || !strings.HasPrefix(err.Error(), `Unicode class \pl `) {
		t.Errorf("error = %v, want it to quote \\pl", err)
	}
}

// TestValidateEnvoyRegexEmpty: Envoy requires a non-empty safe_regex.
func TestValidateEnvoyRegexEmpty(t *testing.T) {
	if err := ValidateEnvoyRegex(""); err == nil || err.Error() != "regex must not be empty" {
		t.Fatalf("ValidateEnvoyRegex(\"\") = %v", err)
	}
	m := Middleware{Name: "auth", ForwardAuth: &ForwardAuthMiddleware{Address: "auth.internal", AuthResponseHeaderRegex: []string{""}}}
	if err := m.Validate(); err == nil || !strings.Contains(err.Error(), "regex must not be empty") {
		t.Fatalf("Validate() = %v, want the empty regex error", err)
	}
	m = Middleware{Name: "rx", ReplacePathRegex: &ReplacePathRegexMiddleware{Replacement: "/new"}}
	if err := m.Validate(); err == nil || err.Error() != `middleware "rx" replacepathregex requires regex and replacement` {
		t.Fatalf("Validate() = %v, want the required-fields error", err)
	}
}

// TestRE2UnicodeClassNames: the frozen allowlist has the 200 names measured
// against Envoy 1.37, without duplicates, and the name check accepts each.
// Go accepts the categories and Any but rejects some multi-word script names
// RE2 accepts (Go 1.26 rejects \p{Old_Italic}, \p{SignWriting}, ...), so Go
// is not the source of truth.
func TestRE2UnicodeClassNames(t *testing.T) {
	names := EnvoyRE2UnicodeClassNames()
	if len(names) != 200 || len(re2UnicodeClasses) != 200 {
		t.Fatalf("%d names (%d unique), want 200", len(names), len(re2UnicodeClasses))
	}
	for _, want := range []string{"Any", "L", "Lu", "Zl", "Greek", "Kawi", "Nag_Mundari", "Zanabazar_Square"} {
		if !re2UnicodeClasses[want] {
			t.Errorf("allowlist lacks %q", want)
		}
	}
	for _, bad := range []string{"Cn", "LC", "ASCII", "Assigned", "Letter", "greek", "Garay"} {
		if re2UnicodeClasses[bad] {
			t.Errorf("allowlist has %q", bad)
		}
	}
	goRejected := 0
	for _, n := range names {
		pattern := `\p{` + n + `}`
		if err := checkRE2UnicodeClasses(pattern); err != nil {
			t.Errorf("checkRE2UnicodeClasses(%s) = %v", pattern, err)
		}
		if err := checkRE2UnicodeClasses(`\P{^` + n + `}`); err != nil {
			t.Errorf("negated %s: %v", n, err)
		}
		if _, err := regexp.Compile(pattern); err != nil {
			// Only multi-word script names (Old_Italic, SignWriting, ...).
			if n == "Any" || len(n) <= 2 {
				t.Errorf("Go rejects %s: %v", pattern, err)
			}
			goRejected++
		}
	}
	t.Logf("Go rejects %d of the %d RE2 names", goRejected, len(names))
}
