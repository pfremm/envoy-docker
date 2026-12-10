// Package frontdoor holds the operator's listener-level hardening settings
// for the generated HTTP connection managers and downstream TLS contexts:
// path normalization, request header limits, the TLS version/cipher policy
// and the global HSTS policy. They come from environment variables
// (internal/config) only; container labels cannot change them.
package frontdoor

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Path-with-escaped-slashes actions (PATH_ESCAPED_SLASHES_ACTION), mapped to
// Envoy's HttpConnectionManager.PathWithEscapedSlashesAction.
const (
	// EscapedSlashesUnescapeAndRedirect answers a path containing %2F/%5C
	// (any case) with a redirect to the unescaped path. The default: the
	// request that is routed and policy-checked is exactly the path the
	// upstream sees, and clients follow the redirect transparently.
	EscapedSlashesUnescapeAndRedirect = "unescape_and_redirect"
	// EscapedSlashesRejectRequest answers such a path with 400.
	EscapedSlashesRejectRequest = "reject_request"
	// EscapedSlashesUnescapeAndForward unescapes and forwards.
	EscapedSlashesUnescapeAndForward = "unescape_and_forward"
	// EscapedSlashesKeepUnchanged is the unsafe opt-out: %2F reaches routing
	// and the upstream literally, re-opening the encoded-slash bypass of
	// path-scoped policies.
	EscapedSlashesKeepUnchanged = "keep_unchanged"
)

// Headers-with-underscores actions (HEADERS_WITH_UNDERSCORES_ACTION), mapped
// to Envoy's HttpProtocolOptions.HeadersWithUnderscoresAction.
const (
	UnderscoresDropHeader    = "drop_header"
	UnderscoresRejectRequest = "reject_request"
	UnderscoresAllow         = "allow"
)

// Minimum downstream TLS versions (TLS_MIN_VERSION).
const (
	TLS12 = "1.2"
	TLS13 = "1.3"
)

// HSTSPreloadMinMaxAge is the smallest max-age the HSTS preload list accepts.
const HSTSPreloadMinMaxAge = 31536000

// DefaultCipherSuites is Mozilla's "intermediate" TLS 1.2 list: ECDHE key
// exchange with AEAD ciphers only.
var DefaultCipherSuites = []string{
	"ECDHE-ECDSA-AES128-GCM-SHA256",
	"ECDHE-RSA-AES128-GCM-SHA256",
	"ECDHE-ECDSA-AES256-GCM-SHA384",
	"ECDHE-RSA-AES256-GCM-SHA384",
	"ECDHE-ECDSA-CHACHA20-POLY1305",
	"ECDHE-RSA-CHACHA20-POLY1305",
}

// AllowedCipherSuites are the TLS 1.2 cipher suite names Envoy 1.37's
// BoringSSL accepts for a downstream TLS context (TLS_CIPHER_SUITES). TLS 1.3
// suites are not configurable in Envoy/BoringSSL and so are not listed.
var AllowedCipherSuites = []string{
	"ECDHE-ECDSA-AES128-GCM-SHA256",
	"ECDHE-RSA-AES128-GCM-SHA256",
	"ECDHE-ECDSA-AES256-GCM-SHA384",
	"ECDHE-RSA-AES256-GCM-SHA384",
	"ECDHE-ECDSA-CHACHA20-POLY1305",
	"ECDHE-RSA-CHACHA20-POLY1305",
	"ECDHE-ECDSA-AES128-SHA",
	"ECDHE-RSA-AES128-SHA",
	"ECDHE-ECDSA-AES256-SHA",
	"ECDHE-RSA-AES256-SHA",
	"AES128-GCM-SHA256",
	"AES256-GCM-SHA384",
	"AES128-SHA",
	"AES256-SHA",
}

// Settings is the listener-level hardening of every generated HTTP
// connection manager and HTTPS listener.
type Settings struct {
	// PathWithEscapedSlashesAction is one of the EscapedSlashes* values.
	PathWithEscapedSlashesAction string
	// HeadersWithUnderscoresAction is one of the Underscores* values.
	HeadersWithUnderscoresAction string
	// RequestHeadersTimeout bounds how long a client may take to send the
	// complete request headers. Zero disables it.
	RequestHeadersTimeout time.Duration
	// MaxRequestHeadersKB is the request headers size limit (1-8192 KiB).
	MaxRequestHeadersKB uint32
	// MaxRequestHeadersCount is the request header count limit (>= 1).
	MaxRequestHeadersCount uint32
	// TLSMinVersion is TLS12 or TLS13.
	TLSMinVersion string
	// TLSCipherSuites are the TLS 1.2 cipher suites offered, in order.
	TLSCipherSuites []string
	// HSTS is the global Strict-Transport-Security policy.
	HSTS HSTS
}

// HSTS is a Strict-Transport-Security policy. MaxAge 0 is off.
type HSTS struct {
	MaxAge            int64
	IncludeSubDomains bool
	Preload           bool
}

// LegacyHSTS is the policy every HTTPS response carried before HSTS became
// configurable, and still the default (and what SSO profiles fall back to
// when the global policy is off).
var LegacyHSTS = HSTS{MaxAge: 31536000, IncludeSubDomains: true}

// Defaults returns the default settings.
func Defaults() Settings {
	return Settings{
		PathWithEscapedSlashesAction: EscapedSlashesUnescapeAndRedirect,
		HeadersWithUnderscoresAction: UnderscoresDropHeader,
		RequestHeadersTimeout:        10 * time.Second,
		MaxRequestHeadersKB:          60,
		MaxRequestHeadersCount:       100,
		TLSMinVersion:                TLS12,
		TLSCipherSuites:              append([]string(nil), DefaultCipherSuites...),
		HSTS:                         LegacyHSTS,
	}
}

// Value renders the Strict-Transport-Security header value, or "" when the
// policy is off.
func (h HSTS) Value() string {
	if h.MaxAge <= 0 {
		return ""
	}
	v := "max-age=" + strconv.FormatInt(h.MaxAge, 10)
	if h.IncludeSubDomains {
		v += "; includeSubDomains"
	}
	if h.Preload {
		v += "; preload"
	}
	return v
}

// Validate checks an HSTS policy. includeSubDomains and preload without a
// max-age, and preload without the preload list's requirements (max-age of
// at least a year and includeSubDomains), are errors.
func (h HSTS) Validate() error {
	if h.MaxAge < 0 {
		return fmt.Errorf("max-age must not be negative, got %d", h.MaxAge)
	}
	if h.MaxAge == 0 && (h.IncludeSubDomains || h.Preload) {
		return fmt.Errorf("includeSubDomains/preload require a positive max-age")
	}
	if h.Preload && (h.MaxAge < HSTSPreloadMinMaxAge || !h.IncludeSubDomains) {
		return fmt.Errorf("preload requires max-age >= %d and includeSubDomains", HSTSPreloadMinMaxAge)
	}
	return nil
}

// Validate checks every setting.
func (s Settings) Validate() error {
	if err := ValidateEscapedSlashesAction(s.PathWithEscapedSlashesAction); err != nil {
		return err
	}
	if err := ValidateUnderscoresAction(s.HeadersWithUnderscoresAction); err != nil {
		return err
	}
	if s.RequestHeadersTimeout < 0 {
		return fmt.Errorf("request_headers_timeout must not be negative, got %s", s.RequestHeadersTimeout)
	}
	if s.MaxRequestHeadersKB < 1 || s.MaxRequestHeadersKB > 8192 {
		return fmt.Errorf("max_request_headers_kb must be 1-8192, got %d", s.MaxRequestHeadersKB)
	}
	if s.MaxRequestHeadersCount < 1 {
		return fmt.Errorf("max_request_headers_count must be at least 1")
	}
	if s.TLSMinVersion != TLS12 && s.TLSMinVersion != TLS13 {
		return fmt.Errorf("tls minimum version %q is not %s or %s", s.TLSMinVersion, TLS12, TLS13)
	}
	if err := ValidateCipherSuites(s.TLSCipherSuites); err != nil {
		return err
	}
	if err := s.HSTS.Validate(); err != nil {
		return fmt.Errorf("hsts: %w", err)
	}
	return nil
}

// ValidateEscapedSlashesAction rejects an unknown escaped-slashes action.
func ValidateEscapedSlashesAction(a string) error {
	switch a {
	case EscapedSlashesUnescapeAndRedirect, EscapedSlashesRejectRequest, EscapedSlashesUnescapeAndForward, EscapedSlashesKeepUnchanged:
		return nil
	}
	return fmt.Errorf("escaped-slashes action %q is not one of %s, %s, %s, %s", a,
		EscapedSlashesUnescapeAndRedirect, EscapedSlashesRejectRequest, EscapedSlashesUnescapeAndForward, EscapedSlashesKeepUnchanged)
}

// ValidateUnderscoresAction rejects an unknown headers-with-underscores
// action.
func ValidateUnderscoresAction(a string) error {
	switch a {
	case UnderscoresDropHeader, UnderscoresRejectRequest, UnderscoresAllow:
		return nil
	}
	return fmt.Errorf("headers-with-underscores action %q is not one of %s, %s, %s", a, UnderscoresDropHeader, UnderscoresRejectRequest, UnderscoresAllow)
}

// ValidateCipherSuites rejects an empty list, unknown names and duplicates.
func ValidateCipherSuites(suites []string) error {
	if len(suites) == 0 {
		return fmt.Errorf("no TLS cipher suites")
	}
	seen := map[string]bool{}
	for _, s := range suites {
		if !isAllowedCipher(s) {
			return fmt.Errorf("unknown TLS 1.2 cipher suite %q (allowed: %s; TLS 1.3 suites are not configurable)", s, strings.Join(AllowedCipherSuites, ", "))
		}
		if seen[s] {
			return fmt.Errorf("TLS cipher suite %q listed twice", s)
		}
		seen[s] = true
	}
	return nil
}

func isAllowedCipher(name string) bool {
	for _, a := range AllowedCipherSuites {
		if a == name {
			return true
		}
	}
	return false
}
