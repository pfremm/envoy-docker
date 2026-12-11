package staticconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

func TestLoad_EmptyPath(t *testing.T) {
	routes, rejected, err := Load("")
	if err != nil {
		t.Fatalf("Load(\"\") unexpected error: %v", err)
	}
	if len(routes) != 0 || len(rejected) != 0 {
		t.Errorf("Load(\"\") = %+v, %+v, want empty", routes, rejected)
	}
}

func TestLoad_ValidFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "static-routes.yaml")
	contents := `
routers:
  - subdomain: nas
    port: 5000
    addresses: ["192.168.1.10"]
  - subdomain: printer
    port: 631
    addresses: ["192.168.1.11", "192.168.1.12"]
`
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatalf("writing test file: %v", err)
	}

	routes, rejected, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if len(rejected) != 0 {
		t.Fatalf("Load() rejected %+v, want none", rejected)
	}
	if len(routes) != 2 {
		t.Fatalf("Load() = %d routes, want 2: %+v", len(routes), routes)
	}
	if len(routes["printer"].Endpoints) != 2 {
		t.Errorf("printer route has %d endpoints, want 2", len(routes["printer"].Endpoints))
	}
	if routes["nas"].Endpoints[0].Port != 5000 {
		t.Errorf("nas route port = %d, want 5000", routes["nas"].Endpoints[0].Port)
	}
	// No protocol means plain HTTP: no upstream TLS.
	if routes["nas"].UpstreamTLS != nil {
		t.Errorf("nas route UpstreamTLS = %+v, want nil (http default)", routes["nas"].UpstreamTLS)
	}
}

func TestLoad_Errors(t *testing.T) {
	tests := []struct {
		name     string
		contents string
	}{
		{"missing subdomain", `routers: [{port: 5000, addresses: ["1.2.3.4"]}]`},
		{"missing port", `routers: [{subdomain: nas, addresses: ["1.2.3.4"]}]`},
		{"missing addresses", `routers: [{subdomain: nas, port: 5000}]`},
		{"duplicate subdomain", `routers: [{subdomain: nas, port: 1, addresses: ["1.1.1.1"]}, {subdomain: nas, port: 2, addresses: ["2.2.2.2"]}]`},
		{"yaml syntax error", "routers: [{subdomain: nas"},
		{"wrong port type", `routers: [{subdomain: nas, port: abc, addresses: ["1.2.3.4"]}]`},
		{"router not a mapping", `routers: ["nas"]`},
		// A rejected router still claims its subdomain: the duplicate stays fatal.
		{"duplicate of rejected router", `routers: [{subdomain: nas, port: 1, addresses: ["1.1.1.1"], protocol: ftp}, {subdomain: nas, port: 2, addresses: ["2.2.2.2"]}]`},
		// A fatal error after a per-router rejection is still fatal.
		{"fatal after rejection", `routers: [{subdomain: a, port: 1, addresses: ["1.1.1.1"], protocol: ftp}, {subdomain: b, addresses: ["2.2.2.2"]}]`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "static-routes.yaml")
			if err := os.WriteFile(path, []byte(tt.contents), 0o644); err != nil {
				t.Fatalf("writing test file: %v", err)
			}
			if _, _, err := Load(path); err == nil {
				t.Error("Load() expected error, got nil")
			}
		})
	}
}

// TestLoad_ApexSubdomain: the DNS-zone style subdomain "@" (quoted: a bare
// @ is reserved in YAML) loads as an ordinary route keyed "@", next to a
// regular subdomain; xds serves it on the apex BASE_DOMAIN.
func TestLoad_ApexSubdomain(t *testing.T) {
	path := writeConfig(t, `
routers:
  - subdomain: "@"
    port: 443
    addresses: ["10.10.2.42"]
    protocol: https
    tls:
      insecure_skip_verify: true
  - subdomain: nas
    port: 5000
    addresses: ["192.168.1.10"]
`)
	routes, rejected, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if len(rejected) != 0 {
		t.Fatalf("Load() rejected %+v, want none", rejected)
	}
	apex, ok := routes[model.ApexSubdomain]
	if !ok || len(routes) != 2 {
		t.Fatalf("Load() = %+v, want the apex route \"@\" and nas", routes)
	}
	if apex.Subdomain != model.ApexSubdomain || apex.Source != model.SourceStatic || apex.UpstreamTLS == nil || !apex.UpstreamTLS.InsecureSkipVerify {
		t.Errorf("apex route = %+v", apex)
	}
	if got := apex.PublicHost("nas2.example.com"); got != "nas2.example.com" {
		t.Errorf("apex PublicHost = %q, want nas2.example.com", got)
	}

	// "@" is unique like any other subdomain.
	dup := writeConfig(t, `routers: [{subdomain: "@", port: 1, addresses: ["1.1.1.1"]}, {subdomain: "@", port: 2, addresses: ["2.2.2.2"]}]`)
	if _, _, err := Load(dup); err == nil || !strings.Contains(err.Error(), "duplicate subdomain") {
		t.Errorf("Load() duplicate \"@\" error = %v, want duplicate subdomain", err)
	}
}

func TestLoad_MissingFile(t *testing.T) {
	if _, _, err := Load("/nonexistent/static-routes.yaml"); err == nil {
		t.Error("Load() expected error for missing file, got nil")
	}
}

func writeConfig(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "static-routes.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatalf("writing test file: %v", err)
	}
	return path
}

func TestLoad_UpstreamProtocol(t *testing.T) {
	path := writeConfig(t, `
routers:
  - subdomain: implicit
    port: 80
    addresses: ["10.0.0.9"]
  - subdomain: plain
    port: 80
    addresses: ["10.0.0.1"]
    protocol: http
  - subdomain: secure
    port: 443
    addresses: ["10.0.0.2"]
    protocol: https
  - subdomain: emptytls
    port: 443
    addresses: ["10.0.0.3"]
    protocol: https
    tls: {}
  - subdomain: explicit
    port: 443
    addresses: ["10.0.0.4"]
    protocol: https
    tls: {insecure_skip_verify: false}
  - subdomain: truenas
    port: 8443
    addresses: ["10.10.2.42"]
    protocol: https
    tls:
      insecure_skip_verify: true
  - subdomain: upper
    port: 443
    addresses: ["10.0.0.5"]
    protocol: HTTPS
`)
	routes, rejected, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if len(rejected) != 0 {
		t.Fatalf("Load() rejected %+v, want none", rejected)
	}
	if len(routes) != 7 {
		t.Fatalf("Load() = %d routes, want 7: %+v", len(routes), routes)
	}
	// Omitted and explicit http both mean a plain upstream: no TLS.
	for _, name := range []string{"implicit", "plain"} {
		if tls := routes[name].UpstreamTLS; tls != nil {
			t.Errorf("%s: UpstreamTLS = %+v, want nil", name, tls)
		}
	}
	// https without (or with an empty/false) tls block verifies the backend.
	for _, name := range []string{"secure", "emptytls", "explicit", "upper"} {
		if tls := routes[name].UpstreamTLS; tls == nil || tls.InsecureSkipVerify {
			t.Errorf("%s: UpstreamTLS = %+v, want non-nil with InsecureSkipVerify=false", name, tls)
		}
	}
	if tls := routes["truenas"].UpstreamTLS; tls == nil || !tls.InsecureSkipVerify {
		t.Errorf("truenas: UpstreamTLS = %+v, want InsecureSkipVerify=true", tls)
	}
}

// TestLoad_RejectsRouterInIsolation checks that an invalid protocol/tls
// setting rejects only its router: the file still loads and the valid
// router is kept.
func TestLoad_RejectsRouterInIsolation(t *testing.T) {
	tests := []struct {
		name   string
		router string
		reason string
	}{
		{"unsupported protocol", `protocol: ftp`, "unsupported protocol"},
		{"protocol wrong type", `protocol: {a: b}`, "invalid protocol/tls"},
		{"tls on implicit http", `tls: {insecure_skip_verify: true}`, "requires protocol: https"},
		{"tls on explicit http", "protocol: http\n    tls: {}", "requires protocol: https"},
		{"insecure_skip_verify wrong type", "protocol: https\n    tls: {insecure_skip_verify: maybe}", "insecure_skip_verify must be true or false"},
		{"unknown tls key", "protocol: https\n    tls: {insecure: true}", `unknown tls key "insecure"`},
		{"tls not a mapping", "protocol: https\n    tls: true", "tls must be a mapping"},
		{"sso mapping", `sso: {profile: nas}`, "sso must be a profile name"},
		{"sso list", `sso: [nas]`, "sso must be a profile name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeConfig(t, `
routers:
  - subdomain: good
    port: 80
    addresses: ["10.0.0.1"]
  - subdomain: bad
    port: 443
    addresses: ["10.0.0.2"]
    `+tt.router+`
`)
			routes, rejected, err := Load(path)
			if err != nil {
				t.Fatalf("Load() unexpected error: %v", err)
			}
			if _, ok := routes["good"]; !ok || len(routes) != 1 {
				t.Errorf("routes = %+v, want only \"good\"", routes)
			}
			if len(rejected) != 1 {
				t.Fatalf("rejected = %+v, want exactly the bad router", rejected)
			}
			r := rejected[0]
			if r.Subdomain != "bad" || r.Origin != path+"[1]" || !strings.Contains(r.Reason, tt.reason) {
				t.Errorf("rejection = %+v, want subdomain bad, origin %s[1], reason containing %q", r, path, tt.reason)
			}
		})
	}
}

// TestLoad_RejectionsKeepValidRouters checks mixed files: every bad router
// is rejected on its own, in file order, while each valid router (including
// an https one) loads with its upstream TLS policy intact.
func TestLoad_RejectionsKeepValidRouters(t *testing.T) {
	tests := []struct {
		name     string
		contents string
		// wantTLS maps each loaded subdomain to its expected UpstreamTLS
		// (nil for http).
		wantTLS  map[string]*bool
		rejected []string
	}{
		{
			name: "two bad routers and one good",
			contents: `
routers:
  - subdomain: bad1
    port: 80
    addresses: ["10.0.0.1"]
    protocol: ftp
  - subdomain: good
    port: 80
    addresses: ["10.0.0.2"]
  - subdomain: bad2
    port: 443
    addresses: ["10.0.0.3"]
    protocol: https
    tls: {insecure: true}
`,
			wantTLS:  map[string]*bool{"good": nil},
			rejected: []string{"bad1", "bad2"},
		},
		{
			name: "valid https alongside a bad router",
			contents: `
routers:
  - subdomain: secure
    port: 443
    addresses: ["10.0.0.1"]
    protocol: https
  - subdomain: bad
    port: 80
    addresses: ["10.0.0.2"]
    tls: {insecure_skip_verify: true}
  - subdomain: truenas
    port: 8443
    addresses: ["10.0.0.3"]
    protocol: https
    tls: {insecure_skip_verify: true}
`,
			wantTLS:  map[string]*bool{"secure": ptr(false), "truenas": ptr(true)},
			rejected: []string{"bad"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			routes, rejected, err := Load(writeConfig(t, tt.contents))
			if err != nil {
				t.Fatalf("Load() unexpected error: %v", err)
			}
			if len(routes) != len(tt.wantTLS) {
				t.Errorf("routes = %+v, want exactly %v", routes, tt.wantTLS)
			}
			for name, want := range tt.wantTLS {
				route, ok := routes[name]
				if !ok {
					t.Errorf("route %q missing", name)
					continue
				}
				switch got := route.UpstreamTLS; {
				case want == nil && got != nil:
					t.Errorf("%s: UpstreamTLS = %+v, want nil", name, got)
				case want != nil && (got == nil || got.InsecureSkipVerify != *want):
					t.Errorf("%s: UpstreamTLS = %+v, want InsecureSkipVerify=%v", name, got, *want)
				}
			}
			var got []string
			for _, r := range rejected {
				got = append(got, r.Subdomain)
			}
			if strings.Join(got, ",") != strings.Join(tt.rejected, ",") {
				t.Errorf("rejected subdomains = %v, want %v", got, tt.rejected)
			}
		})
	}
}

// TestLoad_SSO checks the optional sso field: a profile name is carried
// into the route's SSOProfile (with or without an https upstream); absent
// or null means public. Whether the profile exists is checked at snapshot
// build time, not here.
func TestLoad_SSO(t *testing.T) {
	routes, rejected, err := Load(writeConfig(t, `
routers:
  - subdomain: dns
    port: 443
    addresses: ["10.10.2.53"]
    protocol: https
    tls: {insecure_skip_verify: true}
    sso: cognito
  - subdomain: nas
    port: 5000
    addresses: ["10.0.0.1"]
    sso: nas
  - subdomain: "@"
    port: 80
    addresses: ["10.0.0.2"]
    sso: cognito
  - subdomain: public
    port: 80
    addresses: ["10.0.0.3"]
  - subdomain: nullsso
    port: 80
    addresses: ["10.0.0.4"]
    sso: ~
  - subdomain: unknown
    port: 80
    addresses: ["10.0.0.5"]
    sso: no-such-profile
`))
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if len(rejected) != 0 {
		t.Fatalf("Load() rejected %+v, want none", rejected)
	}
	want := map[string]string{"dns": "cognito", "nas": "nas", model.ApexSubdomain: "cognito", "public": "", "nullsso": "", "unknown": "no-such-profile"}
	if len(routes) != len(want) {
		t.Fatalf("Load() = %d routes, want %d: %+v", len(routes), len(want), routes)
	}
	for name, profile := range want {
		if got := routes[name].SSOProfile; got != profile {
			t.Errorf("%s: SSOProfile = %q, want %q", name, got, profile)
		}
	}
	if tls := routes["dns"].UpstreamTLS; tls == nil || !tls.InsecureSkipVerify {
		t.Errorf("dns: UpstreamTLS = %+v, want InsecureSkipVerify=true alongside sso", tls)
	}
}

func ptr[T any](v T) *T { return &v }

func TestRejectionRecord(t *testing.T) {
	path := writeConfig(t, `
routers:
  - subdomain: good
    port: 80
    addresses: ["10.0.0.1"]
  - subdomain: bad
    port: 443
    addresses: ["10.0.0.2"]
    protocol: ftp
  - subdomain: worse
    port: 443
    addresses: ["10.0.0.3"]
    sso: [nas]
`)
	_, rejected, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if len(rejected) != 2 {
		t.Fatalf("rejected = %+v, want 2", rejected)
	}
	want := []model.Rejection{
		{Source: "static", Origin: path + "[1]", Kind: model.KindRouter, Name: "bad", Reason: "static_config", Message: `unsupported protocol "ftp" (want http or https)`},
		{Source: "static", Origin: path + "[2]", Kind: model.KindRouter, Name: "worse", Reason: "static_config"},
	}
	for i, w := range want {
		got := rejected[i].Record()
		if w.Message == "" {
			w.Message = got.Message
			if !strings.Contains(got.Message, "sso must be a profile name") {
				t.Errorf("record %d message = %q", i, got.Message)
			}
		}
		if got != w {
			t.Errorf("record %d = %+v, want %+v", i, got, w)
		}
	}
}
