package xds_test

import (
	"fmt"
	"os"
	"strings"
	"testing"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	extauthzv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_authz/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/xds"
)

// TestEnvoyValidatesBorderlineRegexes checks model.ValidateEnvoyRegex's RE2
// program size bound against a real Envoy with the default
// re2.max_program_size.error_level (100): for each field sent as a
// safe_regex (redirectregex, replacepathregex, forwardauth
// authresponseheaderregex) the largest calibrated regex the helper accepts
// passes `envoy --mode validate`, and swapping in the smallest one it
// rejects makes Envoy fail with its program size error. Same environment as
// TestEnvoyValidatesForwardAuthHeaders.
//
// `envoy --mode validate` does not compile the forwardauth regexes where the
// control plane puts them (the per-route ext_authz check_settings
// http_service): a live Envoy compiles them on the first request through the
// route and, when one is too large, dies with an uncaught EnvoyException. So
// for that field the emitted authorization_response matcher is copied into
// the listener-level ext_authz filter, whose matchers validate compiles with
// the same RE2 limit.
func TestEnvoyValidatesBorderlineRegexes(t *testing.T) {
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin == "" {
		t.Skip("ENVOY_BIN not set")
	}
	dir := os.Getenv("ENVOY_VALIDATE_DIR")
	if dir == "" {
		dir = t.TempDir()
	} else if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	httpsPort := envPort(t, "ENVOY_VALIDATE_HTTPS_PORT", 18443)
	httpPort := envPort(t, "ENVOY_VALIDATE_HTTP_PORT", 18080)
	upstreamPort := envPort(t, "ENVOY_VALIDATE_UPSTREAM_PORT", 1)

	const (
		pathAccepted   = `^/(abcdef|ghijkl|mnopqr){4}abcdefghijklmnop`   // estimate 100, RE2 100
		pathRejected   = `^/(abcdef|ghijkl|mnopqr){4}abcdefghijklmnopq`  // estimate 101, RE2 101
		headerAccepted = `^x-(abcdef|ghijkl|mnopqr){4}abcdefghijklmno`   // estimate 100, RE2 99
		headerRejected = `^x-(abcdef|ghijkl|mnopqr){4}abcdefghijklmnopq` // estimate 102, RE2 101
	)
	tests := []struct {
		field              string
		accepted, rejected string
		mw                 func(pattern string) model.Middleware
		prepare            func(t *testing.T, b *bootstrapv3.Bootstrap)
	}{
		{"redirectregex", pathAccepted, pathRejected, func(p string) model.Middleware {
			return model.Middleware{Name: "rx", RedirectRegex: &model.RedirectRegexMiddleware{Regex: p, Replacement: "/new"}}
		}, nil},
		{"replacepathregex", pathAccepted, pathRejected, func(p string) model.Middleware {
			return model.Middleware{Name: "rx", ReplacePathRegex: &model.ReplacePathRegexMiddleware{Regex: p, Replacement: "/new"}}
		}, nil},
		{"authresponseheaderregex", headerAccepted, headerRejected, func(p string) model.Middleware {
			return model.Middleware{Name: "rx", ForwardAuth: &model.ForwardAuthMiddleware{Address: "http://127.0.0.1:9/check", AuthResponseHeaderRegex: []string{p}}}
		}, hoistAuthResponseMatchers},
	}
	for _, tc := range tests {
		t.Run(tc.field, func(t *testing.T) {
			if err := model.ValidateEnvoyRegex(tc.accepted); err != nil {
				t.Fatalf("ValidateEnvoyRegex(%q) = %v, want accepted", tc.accepted, err)
			}
			if err := model.ValidateEnvoyRegex(tc.rejected); err == nil {
				t.Fatalf("ValidateEnvoyRegex(%q) accepted, want rejected", tc.rejected)
			}
			mw := tc.mw(tc.accepted)
			route := model.Route{
				Subdomain: "app", RouterName: "app", Source: model.SourceDocker,
				Endpoints:       []model.Endpoint{{Address: "127.0.0.1", Port: upstreamPort}},
				MiddlewareNames: []string{mw.Name}, Middlewares: []model.Middleware{mw},
			}
			snap, err := xds.BuildSnapshotForConfig("1", model.HTTPConfiguration{
				Routes:      map[string]model.Route{"app": route},
				Middlewares: map[string]model.Middleware{mw.Name: mw},
			}, xds.Config{
				BaseDomain: "example.com", HTTPPort: httpPort, HTTPSPort: httpsPort,
				CertSecretName: "cert", ACMESDSClusterName: "acme",
			})
			if err != nil {
				t.Fatalf("BuildSnapshotForConfig: %v", err)
			}
			prepare := func(b *bootstrapv3.Bootstrap) {
				if tc.prepare != nil {
					tc.prepare(t, b)
				}
			}
			if out, err := envoyValidate(t, envoyBin, dir, snap, prepare); err != nil {
				t.Fatalf("envoy rejected %s regex %q: %v\n%s", tc.field, tc.accepted, err, out)
			}

			// The control plane never emits the rejected regex; put it in
			// the bootstrap directly to confirm Envoy refuses it.
			swap := func(b *bootstrapv3.Bootstrap) {
				prepare(b)
				data, err := protojson.Marshal(b)
				if err != nil {
					t.Fatal(err)
				}
				old, repl := fmt.Sprintf("%q", tc.accepted), fmt.Sprintf("%q", tc.rejected)
				if !strings.Contains(string(data), old) {
					t.Fatalf("bootstrap has no regex %s", old)
				}
				swapped := &bootstrapv3.Bootstrap{}
				if err := protojson.Unmarshal([]byte(strings.ReplaceAll(string(data), old, repl)), swapped); err != nil {
					t.Fatal(err)
				}
				proto.Reset(b)
				proto.Merge(b, swapped)
			}
			out, err := envoyValidate(t, envoyBin, dir, snap, swap)
			if err == nil {
				t.Fatalf("envoy accepted %s regex %q", tc.field, tc.rejected)
			}
			if want := "RE2 program size of 101 > max program size of 100"; !strings.Contains(string(out), want) {
				t.Errorf("envoy output does not contain %q:\n%s", want, out)
			}
		})
	}
}

// hoistAuthResponseMatchers copies the authorization_response of every
// route's ext_authz per-route http_service into the HCM's ext_authz filter.
func hoistAuthResponseMatchers(t *testing.T, b *bootstrapv3.Bootstrap) {
	t.Helper()
	hoisted := 0
	for _, l := range b.GetStaticResources().GetListeners() {
		for _, fc := range l.GetFilterChains() {
			for _, f := range fc.GetFilters() {
				if !f.GetTypedConfig().MessageIs(&hcmv3.HttpConnectionManager{}) {
					continue
				}
				hcm := &hcmv3.HttpConnectionManager{}
				mustUnmarshal(t, f.GetTypedConfig(), hcm)
				var resp *extauthzv3.AuthorizationResponse
				for _, vh := range hcm.GetRouteConfig().GetVirtualHosts() {
					for _, r := range vh.GetRoutes() {
						if a, ok := r.GetTypedPerFilterConfig()["envoy.filters.http.ext_authz"]; ok {
							per := &extauthzv3.ExtAuthzPerRoute{}
							mustUnmarshal(t, a, per)
							if got := per.GetCheckSettings().GetHttpService().GetAuthorizationResponse(); got != nil {
								resp = got
							}
						}
					}
				}
				if resp == nil {
					continue
				}
				for _, hf := range hcm.GetHttpFilters() {
					if hf.GetName() != "envoy.filters.http.ext_authz" {
						continue
					}
					ea := &extauthzv3.ExtAuthz{}
					mustUnmarshal(t, hf.GetTypedConfig(), ea)
					ea.GetHttpService().AuthorizationResponse = resp
					hf.ConfigType = &hcmv3.HttpFilter_TypedConfig{TypedConfig: mustMarshal(t, ea)}
					hoisted++
				}
				f.ConfigType = &listenerv3.Filter_TypedConfig{TypedConfig: mustMarshal(t, hcm)}
			}
		}
	}
	if hoisted == 0 {
		t.Fatal("no ext_authz authorization_response to hoist")
	}
}
