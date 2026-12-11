package xds

import (
	"reflect"
	"strings"
	"testing"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/envoyproxy/go-control-plane/pkg/wellknown"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

// TestSSOSnapshot_ExactFilterOrderWithSecurityMiddleware pins the complete
// HTTPS filter chain when SSO and the existing security middlewares are both
// in use: HSTS header_mutation, one oauth2 filter per profile (sorted),
// jwt_authn, then the fixed security/middleware chain unchanged, router last.
func TestSSOSnapshot_ExactFilterOrderWithSecurityMiddleware(t *testing.T) {
	withSecurity := func(r model.Route) model.Route {
		r.Middlewares = []model.Middleware{
			{Name: "rl", RateLimit: &model.RateLimitMiddleware{Average: 10, Burst: 20, Period: "1s"}},
			{Name: "ba", BasicAuth: &model.BasicAuthMiddleware{Users: []string{"alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="}}},
			{Name: "allow", IPAllowList: &model.IPAllowListMiddleware{SourceRange: []string{"10.0.0.0/8"}}},
			{Name: "fa", ForwardAuth: &model.ForwardAuthMiddleware{Address: "auth.example.com:8443"}},
		}
		return r
	}
	secured := withSecurity(ssoRoute("secured", ""))
	httpCfg := model.HTTPConfiguration{Routes: map[string]model.Route{
		"zeta":    withSecurity(ssoRoute("zeta", "zeta")),
		"alpha":   withSecurity(ssoRoute("alpha", "alpha")),
		"secured": secured,
		"public":  ssoRoute("public", ""),
	}}
	snap, err := BuildSnapshotForConfig("1", httpCfg, ssoTestConfig(testSSOConfig(t, "zeta", "alpha")))
	if err != nil {
		t.Fatalf("BuildSnapshotForConfig: %v", err)
	}
	got := filterNames(httpsHCM(t, snap))
	want := withSSOFilters(
		oauth2FilterName("alpha"),
		oauth2FilterName("zeta"),
		jwtAuthnFilterName,
	)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("HTTPS filter order:\n got %v\nwant %v", got, want)
	}

	// The same chain without SSO is the chain minus the SSO filters.
	noSSO, err := BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: map[string]model.Route{"secured": secured}}, ssoTestConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got := filterNames(httpsHCM(t, noSSO)); !reflect.DeepEqual(got, fixedHTTPSFilterNames()) {
		t.Fatalf("filter order without SSO = %v, want %v", got, fixedHTTPSFilterNames())
	}
	// BasicAuth is per route: the public router next to the secured ones
	// does not enable it.
	if _, ok := routesByName(httpsRouteConfig(t, snap))["public"].TypedPerFilterConfig[basicAuthFilterName]; ok {
		t.Error("public route enables basic_auth")
	}
}

// TestSSOSnapshot_EveryRouteHasCompleteOverrides checks the override
// invariant across the whole SSO route configuration (including the
// error/catch-all and synthesized callback virtual hosts): every route
// carries a jwt_authn per-route config, disables every oauth2 filter except
// at most the one it uses, and an opted-in route enables its own oauth2
// filter and selects its jwt requirement by name.
func TestSSOSnapshot_EveryRouteHasCompleteOverrides(t *testing.T) {
	httpCfg := model.HTTPConfiguration{Routes: map[string]model.Route{
		"a":    ssoRoute("a", "alpha"),
		"b":    ssoRoute("b", "beta"),
		"pub1": ssoRoute("pub1", ""),
		"pub2": ssoRoute("pub2", ""),
	}}
	snap, err := BuildSnapshotForConfig("1", httpCfg, ssoTestConfig(testSSOConfig(t, "alpha", "beta")))
	if err != nil {
		t.Fatal(err)
	}
	profiles := []string{"alpha", "beta"}
	routes := routesByName(httpsRouteConfig(t, snap))
	for _, key := range sortedKeys(routes) {
		er := routes[key]
		var enabled []string
		for _, p := range profiles {
			if !oauth2Disabled(t, er, p) {
				enabled = append(enabled, p)
			}
		}
		if len(enabled) > 1 {
			t.Errorf("route %s enables several oauth2 filters: %v", key, enabled)
		}
		pr := jwtPerRoute(t, er)
		if len(enabled) == 0 && !pr.GetDisabled() {
			t.Errorf("route %s has every oauth2 filter disabled but jwt_authn enabled (%v)", key, pr)
		}
		if pr.GetDisabled() && pr.GetRequirementName() != "" {
			t.Errorf("route %s: jwt override both disabled and named", key)
		}
	}

	for route, profile := range map[string]string{"a": "alpha", "b": "beta"} {
		er := routes[route]
		if er == nil {
			t.Fatalf("route %q missing (routes %v)", route, sortedKeys(routes))
		}
		if oauth2Disabled(t, er, profile) {
			t.Errorf("opted route %s disables its own oauth2.%s", route, profile)
		}
		if pr := jwtPerRoute(t, er); pr.GetDisabled() || pr.GetRequirementName() != profile {
			t.Errorf("opted route %s jwt override = %v, want requirement_name %q", route, pr, profile)
		}
	}
	for _, route := range []string{"pub1", "pub2"} {
		er := routes[route]
		for _, p := range profiles {
			if !oauth2Disabled(t, er, p) {
				t.Errorf("unlabeled route %s does not disable oauth2.%s", route, p)
			}
		}
		if !jwtPerRoute(t, er).GetDisabled() {
			t.Errorf("unlabeled route %s does not disable jwt_authn", route)
		}
	}
}

// TestSSOSnapshot_FiltersOnEveryListenerOverridesOnlyWhereOpted: the SSO
// filters of every configured profile are on every HTTPS listener (so a
// router opting in never changes a listener), but only the route
// configuration serving an opted-in router carries SSO per-route configs.
func TestSSOSnapshot_FiltersOnEveryListenerOverridesOnlyWhereOpted(t *testing.T) {
	admin := ssoRoute("admin", "nas")
	admin.Entrypoints = []string{"admin"}
	httpCfg := model.HTTPConfiguration{Routes: map[string]model.Route{
		"admin": admin,
		"www":   ssoRoute("www", ""),
	}}
	cfg := ssoTestConfig(testSSOConfig(t, "nas"))
	cfg.HTTPEntrypoints = map[string]uint32{"admin": 8443}
	snap, err := BuildSnapshotForConfig("1", httpCfg, cfg)
	if err != nil {
		t.Fatal(err)
	}
	listeners := snap.GetResources(resourcev3.ListenerType)

	def := httpsHCM(t, snap)
	for _, er := range routesByName(httpsRouteConfig(t, snap)) {
		for k := range er.TypedPerFilterConfig {
			if strings.HasPrefix(k, oauth2FilterPrefix) || k == jwtAuthnFilterName {
				t.Errorf("route %q on the non-SSO route config carries SSO override %q", er.Name, k)
			}
		}
	}

	l, ok := listeners[httpsListenerName+"__admin"].(*listenerv3.Listener)
	if !ok {
		t.Fatalf("admin listener missing")
	}
	got := filterNames(decodeHCM(t, l))
	if len(got) < 5 || !reflect.DeepEqual(got[:4], []string{hstsFilterName, hstsRouteFilterName, oauth2FilterName("nas"), jwtAuthnFilterName}) || got[len(got)-1] != wellknown.Router {
		t.Fatalf("admin listener filters = %v, want SSO prefix and router last", got)
	}
	if !reflect.DeepEqual(filterNames(def), got) {
		t.Fatalf("default listener filters = %v, want the same chain as the admin listener %v", filterNames(def), got)
	}
	for _, f := range def.HttpFilters {
		if (strings.HasPrefix(f.Name, oauth2FilterPrefix) || f.Name == jwtAuthnFilterName) && !f.Disabled {
			t.Errorf("SSO filter %s is not installed disabled", f.Name)
		}
	}
}

// TestHSTSWithSSOEnabled: HSTS is added by every HTTPS listener's leading
// filter (default and extra entrypoints), never through the route configs
// (which would add it before a router's own policy could) and never on the
// plain-HTTP redirect listener, also when SSO filters are active.
func TestHSTSWithSSOEnabled(t *testing.T) {
	admin := ssoRoute("admin", "nas")
	admin.Entrypoints = []string{"admin"}
	httpCfg := model.HTTPConfiguration{Routes: map[string]model.Route{
		"app":   ssoRoute("app", "nas"),
		"www":   ssoRoute("www", ""),
		"admin": admin,
	}}
	cfg := ssoTestConfig(testSSOConfig(t, "nas"))
	cfg.HTTPEntrypoints = map[string]uint32{"admin": 8443}
	snap, err := BuildSnapshotForConfig("1", httpCfg, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if names := filterNames(httpsHCM(t, snap)); names[0] != hstsFilterName || names[2] != oauth2FilterName("nas") {
		t.Fatalf("SSO not installed on default listener: %v", names)
	}

	rcs := snap.GetResources(resourcev3.RouteType)
	for _, name := range []string{httpsRouteConfigName, httpsRouteConfigName + "__admin"} {
		rc, ok := rcs[name].(*routev3.RouteConfiguration)
		if !ok {
			t.Fatalf("route config %q missing", name)
		}
		if len(rc.ResponseHeadersToAdd) != 0 {
			t.Errorf("%s response_headers_to_add = %v, want none (HSTS comes from the listener filter)", name, rc.ResponseHeadersToAdd)
		}
	}
	for _, name := range []string{httpsListenerName, httpsListenerName + "__admin"} {
		l := snap.GetResources(resourcev3.ListenerType)[name].(*listenerv3.Listener)
		if got := hstsFilterValue(t, decodeHCM(t, l)); got != "max-age=31536000; includeSubDomains" {
			t.Errorf("%s HSTS filter value = %q", name, got)
		}
	}

	l := snap.GetResources(resourcev3.ListenerType)[httpListenerName].(*listenerv3.Listener)
	hcm := decodeHCM(t, l)
	if got := filterNames(hcm); !reflect.DeepEqual(got, []string{wellknown.Router}) {
		t.Errorf("plain-HTTP listener filters = %v, want router only (no SSO/HSTS filters)", got)
	}
	httpRC := hcm.GetRouteConfig()
	if len(httpRC.ResponseHeadersToAdd) != 0 {
		t.Errorf("plain-HTTP redirect route config sends headers: %v", httpRC.ResponseHeadersToAdd)
	}
	for _, vh := range httpRC.VirtualHosts {
		if len(vh.ResponseHeadersToAdd) != 0 {
			t.Errorf("plain-HTTP vhost %q sends headers: %v", vh.Name, vh.ResponseHeadersToAdd)
		}
		for _, er := range vh.Routes {
			if len(er.ResponseHeadersToAdd) != 0 || len(er.TypedPerFilterConfig) != 0 {
				t.Errorf("plain-HTTP route in %q carries headers/overrides", vh.Name)
			}
		}
	}
}
