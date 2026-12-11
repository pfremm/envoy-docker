package xds_test

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	extauthzv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_authz/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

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

// TestEnvoyRE2UnicodeClassNames checks model.ValidateEnvoyRegex's frozen
// list of \p{...} names against a real Envoy: every listed name, plain and
// negated, compiles in a route regex_rewrite (which `envoy --mode validate`
// compiles), in a single run; and each sample the helper rejects for its
// Unicode class name, all accepted by Go's regexp, fails there with RE2's
// "invalid character class range". The program size limit is lifted so only
// the class name decides. Same environment as
// TestEnvoyValidatesForwardAuthHeaders.
func TestEnvoyRE2UnicodeClassNames(t *testing.T) {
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
	mw := model.Middleware{Name: "rx", ReplacePathRegex: &model.ReplacePathRegexMiddleware{Regex: `^/old/(.*)$`, Replacement: "/new/$1"}}
	route := model.Route{
		Subdomain: "app", RouterName: "app", Source: model.SourceDocker,
		Endpoints:       []model.Endpoint{{Address: "127.0.0.1", Port: envPort(t, "ENVOY_VALIDATE_UPSTREAM_PORT", 1)}},
		MiddlewareNames: []string{mw.Name}, Middlewares: []model.Middleware{mw},
	}
	snap, err := xds.BuildSnapshotForConfig("1", model.HTTPConfiguration{
		Routes:      map[string]model.Route{"app": route},
		Middlewares: map[string]model.Middleware{mw.Name: mw},
	}, xds.Config{
		BaseDomain: "example.com", HTTPPort: envPort(t, "ENVOY_VALIDATE_HTTP_PORT", 18080), HTTPSPort: envPort(t, "ENVOY_VALIDATE_HTTPS_PORT", 18443),
		CertSecretName: "cert", ACMESDSClusterName: "acme",
	})
	if err != nil {
		t.Fatalf("BuildSnapshotForConfig: %v", err)
	}

	// Samples from internal/model/regex_test.go.
	accepted := []string{
		`\p{Greek}`, `\P{Greek}`, `\p{^Greek}`, `\pL`, `\PL`, `[\p{Lu}\d]`, `[^\pN]`,
		`\p{Any}`, `\p{Kawi}`, `\p{Zl}`, `\\p{ASCII}`, `\Q\p{ASCII}\E`, `^x-[a-z]+$`,
	}
	rejected := []string{
		`\p{ASCII}`, `\P{ASCII}`, `[\p{ASCII}]`, `\p{Assigned}`, `\p{Cn}`, `\p{LC}`,
		`\p{Letter}`, `\p{Control}`, `\p{Line_Separator}`, `\p{greek}`, `\p{GREEK}`,
		`\p{^greek}`, `\p{lu}`, `\pl`, `\p{L }`, `^x-\p{ASCII}+$`,
	}

	names := model.EnvoyRE2UnicodeClassNames()
	if len(names) != 200 {
		t.Fatalf("%d names, want 200", len(names))
	}
	patterns := append([]string(nil), accepted...)
	for _, n := range names {
		patterns = append(patterns, `\p{`+n+`}`, `\P{^`+n+`}`)
	}
	if out, err := envoyValidate(t, envoyBin, dir, snap, func(b *bootstrapv3.Bootstrap) { setRewriteRegexes(t, b, patterns) }); err != nil {
		t.Fatalf("envoy rejected an allowed Unicode class: %v\n%s", err, out)
	}

	for _, pattern := range rejected {
		t.Run(pattern, func(t *testing.T) {
			if _, err := regexp.Compile(pattern); err != nil {
				t.Fatalf("Go rejects %q: %v", pattern, err)
			}
			if err := model.ValidateEnvoyRegex(pattern); err == nil || !strings.Contains(err.Error(), "is not supported by Envoy's RE2") {
				t.Fatalf("ValidateEnvoyRegex(%q) = %v, want the Unicode class error", pattern, err)
			}
			out, err := envoyValidate(t, envoyBin, dir, snap, func(b *bootstrapv3.Bootstrap) { setRewriteRegexes(t, b, []string{pattern}) })
			if err == nil {
				t.Fatalf("envoy accepted %q", pattern)
			}
			if want := "invalid character class range"; !strings.Contains(string(out), want) {
				t.Errorf("envoy output does not contain %q:\n%s", want, out)
			}
		})
	}
}

// setRewriteRegexes replaces every HTTPS route with a regex_rewrite by one
// copy per pattern, using it as the rewrite regex, and lifts RE2's program
// size limit (re2.max_program_size.error_level).
func setRewriteRegexes(t *testing.T, b *bootstrapv3.Bootstrap, patterns []string) {
	t.Helper()
	replaced := 0
	for _, l := range b.GetStaticResources().GetListeners() {
		for _, fc := range l.GetFilterChains() {
			for _, f := range fc.GetFilters() {
				if !f.GetTypedConfig().MessageIs(&hcmv3.HttpConnectionManager{}) {
					continue
				}
				hcm := &hcmv3.HttpConnectionManager{}
				mustUnmarshal(t, f.GetTypedConfig(), hcm)
				for _, vh := range hcm.GetRouteConfig().GetVirtualHosts() {
					var routes []*routev3.Route
					for _, r := range vh.GetRoutes() {
						if r.GetRoute().GetRegexRewrite() == nil {
							routes = append(routes, r)
							continue
						}
						for i, p := range patterns {
							c := proto.Clone(r).(*routev3.Route)
							c.Name = fmt.Sprintf("%s-%d", r.GetName(), i)
							c.GetRoute().GetRegexRewrite().GetPattern().Regex = p
							routes = append(routes, c)
						}
						replaced++
					}
					vh.Routes = routes
				}
				f.ConfigType = &listenerv3.Filter_TypedConfig{TypedConfig: mustMarshal(t, hcm)}
			}
		}
	}
	if replaced == 0 {
		t.Fatal("no route with a regex_rewrite")
	}
	layer, err := structpb.NewStruct(map[string]any{"re2.max_program_size.error_level": 1000000})
	if err != nil {
		t.Fatal(err)
	}
	if b.LayeredRuntime == nil {
		b.LayeredRuntime = &bootstrapv3.LayeredRuntime{}
	}
	b.LayeredRuntime.Layers = append(b.LayeredRuntime.Layers, &bootstrapv3.RuntimeLayer{
		Name: "re2", LayerSpecifier: &bootstrapv3.RuntimeLayer_StaticLayer{StaticLayer: layer},
	})
}
