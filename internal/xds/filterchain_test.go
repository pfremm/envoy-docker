package xds

import (
	"bytes"
	"reflect"
	"sort"
	"strings"
	"testing"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	matchingv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/common/matching/v3"
	basicauthv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/basic_auth/v3"
	compressorv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/compressor/v3"
	jwtauthnv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/jwt_authn/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	cachetypes "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/envoyproxy/go-control-plane/pkg/wellknown"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

// subsequence returns the elements of names that are in want, in names'
// order.
func subsequence(names []string, want ...string) []string {
	keep := map[string]bool{}
	for _, w := range want {
		keep[w] = true
	}
	var out []string
	for _, n := range names {
		if keep[n] {
			out = append(out, n)
		}
	}
	return out
}

// httpFilterByName returns the HCM filter named name, failing the test when
// it is absent.
func httpFilterByName(t *testing.T, hcm *hcmv3.HttpConnectionManager, name string) *hcmv3.HttpFilter {
	t.Helper()
	for _, f := range hcm.HttpFilters {
		if f.Name == name {
			return f
		}
	}
	t.Fatalf("filter %q not in HTTPS chain %v", name, filterNames(hcm))
	return nil
}

func httpsListener(t *testing.T, snap interface {
	GetResources(string) map[string]cachetypes.Resource
}) *listenerv3.Listener {
	t.Helper()
	l, ok := snap.GetResources(resourcev3.ListenerType)[httpsListenerName].(*listenerv3.Listener)
	if !ok {
		t.Fatal("no https listener in snapshot")
	}
	return l
}

// listenerBytes deterministically marshals every listener of a snapshot,
// keyed by name.
func listenerBytes(t *testing.T, snap cachev3.ResourceSnapshot) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for name, res := range snap.GetResources(resourcev3.ListenerType) {
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(res.(*listenerv3.Listener))
		if err != nil {
			t.Fatal(err)
		}
		out[name] = b
	}
	return out
}

// fixedHTTPSFilterNames is the HTTPS filter chain with the default
// front-door settings (global HSTS on), no SSO profiles and no
// listener-level variants.
func fixedHTTPSFilterNames() []string {
	return withSSOFilters()
}

// withSSOFilters is the default HTTPS filter chain with the given SSO
// filters between the leading HSTS filters and the rest.
func withSSOFilters(ssoFilters ...string) []string {
	return append(append([]string{hstsFilterName, hstsRouteFilterName}, ssoFilters...), fixedHTTPSFilterTail()...)
}

// fixedHTTPSFilterTail is the HTTPS filter chain after the HSTS and SSO
// filters.
func fixedHTTPSFilterTail() []string {
	names := []string{
		localRLFilterName,
		basicAuthRealmFilterName,
		basicAuthFilterName,
		rbacFilterName,
		mutationFilterName,
		extAuthzFilterName,
		basicAuthRemoveFilterName,
		grpcWebFilterName,
		gzipCompressorFilterName,
	}
	if brotliSupported() {
		names = append(names, brotliCompressorFilterName)
	}
	return append(names, customResponseFilterName, corsFilterName, bufferFilterName, bufferLimitFilterName, wellknown.Router)
}

// alwaysEnabledHTTPSFilters are the filters of the fixed chain that are not
// installed disabled: they are no-ops without a per-route config.
var alwaysEnabledHTTPSFilters = map[string]bool{
	hstsFilterName:     true,
	mutationFilterName: true,
	corsFilterName:     true,
	wellknown.Router:   true,
}

func TestFixedHTTPSFilterChain_OrderAndDisabled(t *testing.T) {
	snap, err := BuildSnapshot("1", map[string]model.Route{}, Config{BaseDomain: "example.com", HTTPPort: 80, HTTPSPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	hcm := httpsHCM(t, snap)
	if got, want := filterNames(hcm), fixedHTTPSFilterNames(); !reflect.DeepEqual(got, want) {
		t.Fatalf("fixed HTTPS chain with no routes:\n got %v\nwant %v", got, want)
	}
	for _, f := range hcm.HttpFilters {
		if f.Disabled == alwaysEnabledHTTPSFilters[f.Name] {
			t.Errorf("filter %s disabled=%v, want %v", f.Name, f.Disabled, !alwaysEnabledHTTPSFilters[f.Name])
		}
	}
	if hcm.LocalReplyConfig != nil {
		t.Error("LocalReplyConfig without SSO profiles, want none")
	}

	// With SSO profiles the SSO filters lead the same chain.
	ssoSnap, err := BuildSnapshotForConfig("1", model.HTTPConfiguration{}, ssoTestConfig(testSSOConfig(t, "beta", "alpha")))
	if err != nil {
		t.Fatal(err)
	}
	hcm = httpsHCM(t, ssoSnap)
	want := withSSOFilters(oauth2FilterName("alpha"), oauth2FilterName("beta"), jwtAuthnFilterName)
	if got := filterNames(hcm); !reflect.DeepEqual(got, want) {
		t.Fatalf("fixed HTTPS chain with SSO profiles:\n got %v\nwant %v", got, want)
	}
	for _, f := range hcm.HttpFilters {
		if f.Disabled == alwaysEnabledHTTPSFilters[f.Name] {
			t.Errorf("filter %s disabled=%v, want %v", f.Name, f.Disabled, !alwaysEnabledHTTPSFilters[f.Name])
		}
	}
	if hcm.LocalReplyConfig == nil {
		t.Error("SSO profiles configured but no challenge LocalReplyConfig")
	}
}

// middlewareRouteCases are routers that each use one middleware (or an SSO
// profile), added to and removed from a baseline in
// TestListenerUnchangedWhenMiddlewareRoutesComeAndGo.
func middlewareRouteCases() map[string]model.Route {
	mw := func(name string, m model.Middleware) model.Route {
		m.Name = name + "-mw"
		return model.Route{
			Subdomain: name, RouterName: name, Source: model.SourceDocker,
			Endpoints:   []model.Endpoint{{Address: "10.0.0.5", Port: 8080}},
			Middlewares: []model.Middleware{m},
		}
	}
	grpc := mw("grpcweb", model.Middleware{GRPCWeb: &model.GRPCWebMiddleware{Enabled: true}})
	grpc.ServiceName = "grpcsvc"
	errs := mw("errors", model.Middleware{Errors: &model.ErrorsMiddleware{Status: []string{"500-599"}, Service: "errpage"}})
	errs.ServiceName = "api"
	sso := ssoRoute("ssoapp", "alpha")
	const user = "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="
	return map[string]model.Route{
		"compress":    mw("compress", model.Middleware{Compress: &model.CompressMiddleware{}}),
		"grpcweb":     grpc,
		"buffering":   mw("buffering", model.Middleware{Buffering: &model.BufferingMiddleware{MaxRequestBytes: 1024}}),
		"errors":      errs,
		"forwardauth": mw("forwardauth", model.Middleware{ForwardAuth: &model.ForwardAuthMiddleware{Address: "http://auth.internal:9000/check", AuthResponseHeaders: []string{"X-User"}}}),
		"ratelimit":   mw("ratelimit", model.Middleware{RateLimit: &model.RateLimitMiddleware{Average: 5, Burst: 10, Period: "1s"}}),
		"ipallowlist": mw("ipallowlist", model.Middleware{IPAllowList: &model.IPAllowListMiddleware{SourceRange: []string{"10.0.0.0/8"}}}),
		"ipdenylist":  mw("ipdenylist", model.Middleware{IPDenyList: &model.IPDenyListMiddleware{SourceRange: []string{"192.0.2.0/24"}}}),
		"headers":     mw("headers", model.Middleware{Headers: &model.HeadersMiddleware{Response: map[string]string{"X-Test": "1"}}}),
		"cors":        mw("cors", model.Middleware{CORS: &model.CORSMiddleware{AllowOrigins: []string{"https://a.example.com"}}}),
		"basicauth":   mw("basicauth", model.Middleware{BasicAuth: &model.BasicAuthMiddleware{Users: []string{user}, Realm: "private", RemoveHeader: true}}),
		"ssoapp":      sso,
	}
}

// TestListenerUnchangedWhenMiddlewareRoutesComeAndGo: Envoy drains every
// connection on a listener whose config changes, so adding or removing a
// router that uses a middleware (or opts into an SSO profile) must leave
// every Listener resource byte-identical; only RDS (and CDS/EDS) change.
func TestListenerUnchangedWhenMiddlewareRoutesComeAndGo(t *testing.T) {
	services := map[string]model.HTTPService{
		"grpcsvc": {Name: "grpcsvc", Endpoints: []model.Endpoint{{Address: "10.0.0.1", Port: 9090}}, Protocol: model.ProtocolGRPC},
		"api":     {Name: "api", Endpoints: []model.Endpoint{{Address: "10.0.0.2", Port: 8080}}},
		"errpage": {Name: "errpage", Endpoints: []model.Endpoint{{Address: "10.0.0.9", Port: 9999}}},
	}
	baseline := map[string]model.Route{
		"www":  {Subdomain: "www", RouterName: "www", Source: model.SourceDocker, Endpoints: []model.Endpoint{{Address: "10.0.0.3", Port: 80}}},
		"blog": {Subdomain: "blog", RouterName: "blog", Source: model.SourceDocker, Endpoints: []model.Endpoint{{Address: "10.0.0.4", Port: 80}}},
	}
	cfg := ssoTestConfig(testSSOConfig(t, "alpha", "beta"))
	cfg.HTTPEntrypoints = map[string]uint32{"internal": 8444}
	build := func(routes map[string]model.Route) (cachev3.ResourceSnapshot, map[string][]byte) {
		t.Helper()
		snap, err := BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: routes, Services: services}, cfg)
		if err != nil {
			t.Fatalf("BuildSnapshotForConfig: %v", err)
		}
		return snap, listenerBytes(t, snap)
	}
	with := func(extra ...model.Route) map[string]model.Route {
		out := map[string]model.Route{}
		for k, v := range baseline {
			out[k] = v
		}
		for _, r := range extra {
			out[r.Subdomain] = r
		}
		return out
	}
	baseSnap, base := build(with())

	cases := middlewareRouteCases()
	names := make([]string, 0, len(cases))
	for name := range cases {
		names = append(names, name)
	}
	sort.Strings(names)
	var all []model.Route
	for _, name := range names {
		all = append(all, cases[name])
		t.Run(name, func(t *testing.T) {
			added, got := build(with(cases[name]))
			if !reflect.DeepEqual(keysOf(got), keysOf(base)) {
				t.Fatalf("listener set changed: %v -> %v", keysOf(base), keysOf(got))
			}
			for l, b := range base {
				if !bytes.Equal(got[l], b) {
					t.Errorf("adding a %s router changed listener %s", name, l)
				}
			}
			// The route itself did change RDS, so the test is not vacuous.
			if proto.Equal(httpsRouteConfig(t, added), httpsRouteConfig(t, baseSnap)) {
				t.Errorf("adding a %s router did not change RDS", name)
			}
			// Removing it again restores the baseline byte for byte.
			_, removed := build(with())
			for l, b := range base {
				if !bytes.Equal(removed[l], b) {
					t.Errorf("removing the %s router changed listener %s", name, l)
				}
			}
		})
	}
	t.Run("all-at-once", func(t *testing.T) {
		_, got := build(with(all...))
		for l, b := range base {
			if !bytes.Equal(got[l], b) {
				t.Errorf("adding every middleware router changed listener %s", l)
			}
		}
	})
	t.Run("named-entrypoint", func(t *testing.T) {
		// A router on an extra entrypoint creates that entrypoint's listener;
		// middleware routers added next to it leave it unchanged too.
		internal := model.Route{Subdomain: "admin", RouterName: "admin", Source: model.SourceDocker, Entrypoints: []string{"internal"}, Endpoints: []model.Endpoint{{Address: "10.0.0.6", Port: 80}}}
		_, before := build(with(internal))
		var onInternal []model.Route
		for _, name := range names {
			r := cases[name]
			r.Entrypoints = []string{"internal"}
			onInternal = append(onInternal, r)
		}
		_, after := build(with(append(onInternal, internal)...))
		if len(before) != 3 {
			t.Fatalf("expected http, https and https__internal listeners, got %v", keysOf(before))
		}
		for l, b := range before {
			if !bytes.Equal(after[l], b) {
				t.Errorf("middleware routers on the internal entrypoint changed listener %s", l)
			}
		}
	})
}

func keysOf(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestListenerLevelVariantsAreTheOnlyMiddlewareTriggers pins the remaining
// label-derived listener changes: a compress setting or basicauth
// headerfield nobody used before adds a disabled filter instance; a second
// router with the same setting changes nothing.
func TestListenerLevelVariantsAreTheOnlyMiddlewareTriggers(t *testing.T) {
	route := func(name string, m model.Middleware) model.Route {
		return model.Route{Subdomain: name, RouterName: name, Source: model.SourceDocker,
			Endpoints: []model.Endpoint{{Address: "10.0.0.1", Port: 80}}, Middlewares: []model.Middleware{m}}
	}
	cfg := Config{BaseDomain: "example.com", HTTPPort: 80, HTTPSPort: 443}
	build := func(routes ...model.Route) cachev3.ResourceSnapshot {
		m := map[string]model.Route{}
		for _, r := range routes {
			m[r.Subdomain] = r
		}
		snap, err := BuildSnapshot("1", m, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}
	small := model.Middleware{Name: "small", Compress: &model.CompressMiddleware{MinResponseBytes: 100, ContentTypes: []string{"text/plain"}}}
	hdr := model.Middleware{Name: "ba", BasicAuth: &model.BasicAuthMiddleware{Users: []string{"alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="}, HeaderField: "X-Auth-User"}}

	one := build(route("a", small), route("b", hdr))
	two := build(route("a", small), route("b", hdr), route("c", small), route("d", hdr))
	if !proto.Equal(httpsListener(t, one), httpsListener(t, two)) {
		t.Fatal("a second router reusing an existing variant changed the listener")
	}
	gzipVariant, brotliVariant := compressorFilterNames(small.Compress)
	want := []string{basicAuthFilterName, basicAuthFilterNameFor("x-auth-user"), gzipCompressorFilterName, brotliCompressorFilterName, gzipVariant, brotliVariant}
	if !brotliSupported() {
		want = []string{basicAuthFilterName, basicAuthFilterNameFor("x-auth-user"), gzipCompressorFilterName, gzipVariant}
	}
	hcm := httpsHCM(t, one)
	if got := subsequence(filterNames(hcm), want...); !reflect.DeepEqual(got, want) {
		t.Fatalf("variant filters = %v, want %v", got, want)
	}
	ba := &basicauthv3.BasicAuth{}
	unmarshalAny(t, httpFilterByName(t, hcm, basicAuthFilterNameFor("X-Auth-User")).GetTypedConfig(), ba)
	if ba.ForwardUsernameHeader != "x-auth-user" {
		t.Errorf("headerfield variant forwards %q, want x-auth-user", ba.ForwardUsernameHeader)
	}
	comp := &compressorv3.Compressor{}
	gz := httpFilterByName(t, hcm, gzipVariant)
	unmarshalAny(t, gz.GetTypedConfig(), comp)
	if !gz.Disabled || comp.GetResponseDirectionConfig().GetCommonConfig().GetMinContentLength().GetValue() != 100 {
		t.Errorf("compress variant = disabled %v, %v", gz.Disabled, comp)
	}
	// Routes enable exactly their own variant.
	routes := routesByName(httpsRouteConfig(t, one))
	if _, ok := routes["a"].TypedPerFilterConfig[gzipVariant]; !ok {
		t.Errorf("route a does not enable its compress variant: %v", keys(routes["a"].TypedPerFilterConfig))
	}
	if _, ok := routes["a"].TypedPerFilterConfig[gzipCompressorFilterName]; ok {
		t.Error("route a enables the default compressor too")
	}
	if _, ok := routes["b"].TypedPerFilterConfig[basicAuthFilterNameFor("x-auth-user")]; !ok {
		t.Errorf("route b does not enable its basic_auth variant: %v", keys(routes["b"].TypedPerFilterConfig))
	}
	if _, ok := routes["b"].TypedPerFilterConfig[basicAuthFilterName]; ok {
		t.Error("route b enables the default basic_auth instance too")
	}
	// Different settings on different routes are no longer a conflict.
	other := model.Middleware{Name: "big", Compress: &model.CompressMiddleware{MinResponseBytes: 4096}}
	build(route("a", small), route("e", other))
}

// TestPerRouteEnablesOnlyOnUsingRoutes: a route using a middleware carries
// the per-route config that enables the matching listener-disabled filter;
// a plain route on the same listener carries none, so every optional filter
// stays disabled for it.
func TestPerRouteEnablesOnlyOnUsingRoutes(t *testing.T) {
	cases := middlewareRouteCases()
	routes := map[string]model.Route{
		"plain": {Subdomain: "plain", RouterName: "plain", Source: model.SourceDocker, Endpoints: []model.Endpoint{{Address: "10.0.0.7", Port: 80}}},
	}
	for k, v := range cases {
		routes[k] = v
	}
	snap, err := BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: routes, Services: map[string]model.HTTPService{
		"grpcsvc": {Name: "grpcsvc", Endpoints: []model.Endpoint{{Address: "10.0.0.1", Port: 9090}}, Protocol: model.ProtocolGRPC},
		"api":     {Name: "api", Endpoints: []model.Endpoint{{Address: "10.0.0.2", Port: 8080}}},
		"errpage": {Name: "errpage", Endpoints: []model.Endpoint{{Address: "10.0.0.9", Port: 9999}}},
	}}, ssoTestConfig(testSSOConfig(t, "alpha")))
	if err != nil {
		t.Fatal(err)
	}
	hcm := httpsHCM(t, snap)
	disabled := map[string]bool{}
	for _, f := range hcm.HttpFilters {
		disabled[f.Name] = f.Disabled
	}
	byName := routesByName(httpsRouteConfig(t, snap))

	want := map[string][]string{
		"compress":    {gzipCompressorFilterName},
		"grpcweb":     {grpcWebFilterName},
		"buffering":   {bufferFilterName, bufferLimitFilterName},
		"errors":      {customResponseFilterName},
		"forwardauth": {extAuthzFilterName},
		"ratelimit":   {localRLFilterName},
		"ipallowlist": {rbacFilterName},
		"ipdenylist":  {rbacFilterName},
		"basicauth":   {basicAuthFilterName, basicAuthRealmFilterName, basicAuthRemoveFilterName},
		"ssoapp":      {oauth2FilterName("alpha"), jwtAuthnFilterName},
	}
	if brotliSupported() {
		want["compress"] = append(want["compress"], brotliCompressorFilterName)
	}
	for route, filters := range want {
		er := byName[route]
		if er == nil {
			t.Fatalf("route %q missing", route)
		}
		for _, f := range filters {
			if !disabled[f] {
				t.Errorf("listener filter %s is not disabled", f)
			}
			if _, ok := er.TypedPerFilterConfig[f]; !ok {
				t.Errorf("route %s does not enable %s (keys %v)", route, f, keys(er.TypedPerFilterConfig))
			}
		}
	}
	// The oauth2 enable is a match_delegate per-route config, not a
	// FilterConfig{disabled: true}.
	md := &matchingv3.ExtensionWithMatcherPerRoute{}
	unmarshalAny(t, byName["ssoapp"].TypedPerFilterConfig[oauth2FilterName("alpha")], md)
	unmarshalAny(t, byName["grpcweb"].TypedPerFilterConfig[grpcWebFilterName], md)
	cpr := &compressorv3.CompressorPerRoute{}
	unmarshalAny(t, byName["compress"].TypedPerFilterConfig[gzipCompressorFilterName], cpr)
	if cpr.GetDisabled() || cpr.GetOverrides() == nil {
		t.Errorf("compress route enable = %v, want empty overrides", cpr)
	}

	// Routes that do not use a middleware enable no disabled filter. On a
	// route configuration with SSO they keep the explicit SSO disables
	// (oauth2 FilterConfig{disabled}, jwt_authn PerRouteConfig{disabled}),
	// which leave the request unauthenticated.
	for _, route := range []string{"plain", "headers", "cors"} {
		for name, cfg := range byName[route].TypedPerFilterConfig {
			if !disabled[name] || explicitDisable(t, name, cfg) {
				continue
			}
			t.Errorf("route %s carries a per-route config for listener-disabled %s, which would enable it", route, name)
		}
	}
	// SSO is installed for the profile, but a public route of a route
	// configuration with SSO keeps only explicit disables.
	if pr := jwtPerRoute(t, byName["plain"]); !pr.GetDisabled() {
		t.Errorf("plain route jwt_authn = %v, want explicitly disabled", pr)
	}
	if !oauth2Disabled(t, byName["plain"], "alpha") {
		t.Error("plain route does not explicitly disable oauth2.alpha")
	}
}

// explicitDisable reports whether a per-route config is an explicit disable:
// a FilterConfig with disabled set, or jwt_authn's own disabled override.
func explicitDisable(t *testing.T, name string, cfg *anypb.Any) bool {
	t.Helper()
	fc := &routev3.FilterConfig{}
	if cfg.UnmarshalTo(fc) == nil {
		return fc.Disabled
	}
	if name == jwtAuthnFilterName {
		pr := &jwtauthnv3.PerRouteConfig{}
		unmarshalAny(t, cfg, pr)
		return pr.GetDisabled()
	}
	return false
}

func TestCompressorFilterNamesStable(t *testing.T) {
	a := &model.CompressMiddleware{MinResponseBytes: 10, ContentTypes: []string{"b", "a"}}
	b := &model.CompressMiddleware{MinResponseBytes: 10, ContentTypes: []string{"a", "b"}}
	ga, ba := compressorFilterNames(a)
	gb, bb := compressorFilterNames(b)
	if ga != gb || ba != bb {
		t.Fatalf("content type order changed the variant name: %s/%s vs %s/%s", ga, ba, gb, bb)
	}
	if !strings.HasPrefix(ga, gzipCompressorFilterName+".") || ga == gzipCompressorFilterName {
		t.Fatalf("variant name %q", ga)
	}
	if g, _ := compressorFilterNames(&model.CompressMiddleware{}); g != gzipCompressorFilterName {
		t.Fatalf("default settings variant = %q, want the default instance", g)
	}
	if g, _ := compressorFilterNames(&model.CompressMiddleware{DisableOnETagHeader: true}); g == gzipCompressorFilterName {
		t.Fatal("disableonetagheader must select a variant")
	}
}
