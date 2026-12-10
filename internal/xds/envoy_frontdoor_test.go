package xds_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"

	"github.com/bryanpfremm/envoy-control-plane/internal/frontdoor"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/rule"
	"github.com/bryanpfremm/envoy-control-plane/internal/xds"
)

// TestEnvoyValidatesFrontDoor renders the hardened HTTP connection managers
// (path normalization, header limits, request headers timeout), the
// downstream TLS parameters and the HSTS filters (global policy plus a
// router's own headers.stsseconds policy) next to an ipallowlist-protected
// PathPrefix router and a catch-all router, with the default settings and
// with every setting overridden, and runs `envoy --mode validate` on each.
//
// The listener certificate is inlined instead of read through SDS: Envoy
// only builds (and so only checks the cipher suites of) a TLS context whose
// certificate it has, and validate mode does not load SDS files. A rendering
// with a bogus cipher suite must fail, proving the check is real. Same
// environment as TestEnvoyValidatesHTTPSStaticRoutes.
func TestEnvoyValidatesFrontDoor(t *testing.T) {
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin == "" {
		t.Skip("ENVOY_BIN not set")
	}
	httpsPort := envPort(t, "ENVOY_VALIDATE_HTTPS_PORT", 18443)
	httpPort := envPort(t, "ENVOY_VALIDATE_HTTP_PORT", 18080)
	upstreamPort := envPort(t, "ENVOY_VALIDATE_UPSTREAM_PORT", 1)

	overridden := frontdoor.Defaults()
	overridden.PathWithEscapedSlashesAction = frontdoor.EscapedSlashesRejectRequest
	overridden.HeadersWithUnderscoresAction = frontdoor.UnderscoresAllow
	overridden.RequestHeadersTimeout = 0
	overridden.MaxRequestHeadersKB = 8192
	overridden.MaxRequestHeadersCount = 1
	overridden.TLSMinVersion = frontdoor.TLS13
	overridden.TLSCipherSuites = frontdoor.AllowedCipherSuites
	overridden.HSTS = frontdoor.HSTS{MaxAge: 63072000, IncludeSubDomains: true, Preload: true}
	keep := frontdoor.Defaults()
	keep.PathWithEscapedSlashesAction = frontdoor.EscapedSlashesKeepUnchanged
	keep.HeadersWithUnderscoresAction = frontdoor.UnderscoresRejectRequest
	keep.RequestHeadersTimeout = 2500 * time.Millisecond
	keep.HSTS = frontdoor.HSTS{}

	for _, tc := range []struct {
		name string
		fd   *frontdoor.Settings
	}{
		{"defaults", nil},
		{"overridden", &overridden},
		{"keep_unchanged and HSTS off", &keep},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if d := os.Getenv("ENVOY_VALIDATE_DIR"); d != "" {
				dir = filepath.Join(d, filepath.Base(t.Name()))
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			route := func(name, expr string, mws ...string) model.Route {
				r := model.Route{
					Subdomain: name, RouterName: name, Source: model.SourceDocker, MiddlewareNames: mws,
					Endpoints: []model.Endpoint{{Address: "127.0.0.1", Port: upstreamPort}},
				}
				if expr != "" {
					parsed, err := rule.Parse(expr)
					if err != nil {
						t.Fatal(err)
					}
					r.Rule, r.RuleExpr = parsed, expr
				}
				return r
			}
			admin := route("admin", "Host(app.example.com) && PathPrefix(/admin)", "office")
			admin.Entrypoints = []string{"default", "internal"}
			snap, err := xds.BuildSnapshotForConfig("1", model.HTTPConfiguration{
				Routes: map[string]model.Route{
					"admin": admin,
					"web":   route("web", "Host(app.example.com)"),
					"sts":   route("sts", "", "sts"),
					"both":  route("both", "", "stshdrs"),
				},
				Middlewares: map[string]model.Middleware{
					"office":  {Name: "office", IPAllowList: &model.IPAllowListMiddleware{SourceRange: []string{"10.99.0.0/16"}}},
					"sts":     {Name: "sts", Headers: &model.HeadersMiddleware{STSSeconds: 600}},
					"stshdrs": {Name: "stshdrs", Headers: &model.HeadersMiddleware{STSSeconds: 31536000, STSIncludeSubdomains: true, STSPreload: true, Response: map[string]string{"x-frame-options": "DENY"}}},
				},
			}, xds.Config{
				BaseDomain: "example.com", HTTPPort: httpPort, HTTPSPort: httpsPort,
				CertSecretName: "cert", ACMESDSClusterName: "acme",
				HTTPEntrypoints: map[string]uint32{"internal": envPort(t, "ENVOY_VALIDATE_INTERNAL_PORT", 18444)},
				FrontDoor:       tc.fd,
			})
			if err != nil {
				t.Fatalf("BuildSnapshotForConfig: %v", err)
			}
			certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
			inline := func(b *bootstrapv3.Bootstrap) { inlineListenerCerts(t, b, certPath, keyPath, "") }
			if out, err := envoyValidate(t, envoyBin, dir, snap, inline); err != nil {
				t.Fatalf("envoy rejected the hardened config: %v\n%s", err, out)
			}
			bogus := func(b *bootstrapv3.Bootstrap) { inlineListenerCerts(t, b, certPath, keyPath, "NOT-A-CIPHER") }
			if _, err := envoyValidate(t, envoyBin, dir, snap, bogus); err == nil {
				t.Fatal("envoy accepted a bogus cipher suite: the TLS parameters are not actually validated")
			}
		})
	}
}

// inlineListenerCerts replaces every listener's SDS certificate reference
// with the certificate files inline and, when cipher is set, its cipher
// suites with that one.
func inlineListenerCerts(t *testing.T, b *bootstrapv3.Bootstrap, certPath, keyPath, cipher string) {
	t.Helper()
	for _, l := range b.StaticResources.Listeners {
		for _, fc := range l.FilterChains {
			if fc.TransportSocket == nil {
				continue
			}
			ctx := &tlsv3.DownstreamTlsContext{}
			mustUnmarshal(t, fc.TransportSocket.GetTypedConfig(), ctx)
			common := ctx.GetCommonTlsContext()
			common.TlsCertificateSdsSecretConfigs = nil
			common.TlsCertificates = []*tlsv3.TlsCertificate{{
				CertificateChain: &corev3.DataSource{Specifier: &corev3.DataSource_Filename{Filename: certPath}},
				PrivateKey:       &corev3.DataSource{Specifier: &corev3.DataSource_Filename{Filename: keyPath}},
			}}
			if cipher != "" {
				common.TlsParams.CipherSuites = []string{cipher}
				// TLS 1.3 only would ignore the TLS 1.2 suites.
				common.TlsParams.TlsMinimumProtocolVersion = tlsv3.TlsParameters_TLSv1_2
			}
			fc.TransportSocket.ConfigType = &corev3.TransportSocket_TypedConfig{TypedConfig: mustMarshal(t, ctx)}
		}
	}
}
