package xds

import (
	"reflect"
	"strings"
	"testing"
	"time"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	headermutationv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/header_mutation/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/envoyproxy/go-control-plane/pkg/wellknown"

	"github.com/bryanpfremm/envoy-control-plane/internal/frontdoor"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

// hstsFilterValue returns the Strict-Transport-Security value the listener's
// global HSTS filter adds, or "" when the filter is absent.
func hstsFilterValue(t *testing.T, hcm *hcmv3.HttpConnectionManager) string {
	t.Helper()
	for _, f := range hcm.HttpFilters {
		if f.Name != hstsFilterName {
			continue
		}
		if f.Disabled {
			t.Fatalf("%s is installed disabled", hstsFilterName)
		}
		var hm headermutationv3.HeaderMutation
		unmarshalAny(t, f.GetTypedConfig(), &hm)
		if err := hm.ValidateAll(); err != nil {
			t.Fatalf("hsts config fails proto validation: %v", err)
		}
		return singleSTS(t, hm.GetMutations())
	}
	return ""
}

// singleSTS checks that mutations add exactly one ADD_IF_ABSENT
// Strict-Transport-Security header and returns its value.
func singleSTS(t *testing.T, m *headermutationv3.Mutations) string {
	t.Helper()
	rm := m.GetResponseMutations()
	if len(rm) != 1 || len(m.GetRequestMutations()) != 0 {
		t.Fatalf("HSTS mutations = %v, want exactly one response mutation", m)
	}
	h := rm[0].GetAppend()
	if h.GetHeader().GetKey() != hstsHeaderName || h.GetAppendAction().String() != "ADD_IF_ABSENT" {
		t.Fatalf("HSTS mutation = %v, want ADD_IF_ABSENT %s", h, hstsHeaderName)
	}
	return h.GetHeader().GetValue()
}

// routeHSTSValue returns the router policy a route enables the per-router
// HSTS filter with, or "" when it does not.
func routeHSTSValue(t *testing.T, er *routev3.Route) string {
	t.Helper()
	a, ok := er.TypedPerFilterConfig[hstsRouteFilterName]
	if !ok {
		return ""
	}
	var pr headermutationv3.HeaderMutationPerRoute
	unmarshalAny(t, a, &pr)
	if err := pr.ValidateAll(); err != nil {
		t.Fatalf("hsts_route per-route config fails proto validation: %v", err)
	}
	return singleSTS(t, pr.GetMutations())
}

func listenerHCM(t *testing.T, snap cachev3.ResourceSnapshot, name string) *hcmv3.HttpConnectionManager {
	t.Helper()
	l, ok := snap.GetResources(resourcev3.ListenerType)[name].(*listenerv3.Listener)
	if !ok {
		t.Fatalf("listener %q missing", name)
	}
	return decodeHCM(t, l)
}

func listenerTLS(t *testing.T, snap cachev3.ResourceSnapshot, name string) *tlsv3.DownstreamTlsContext {
	t.Helper()
	l := snap.GetResources(resourcev3.ListenerType)[name].(*listenerv3.Listener)
	ctx := &tlsv3.DownstreamTlsContext{}
	unmarshalAny(t, l.FilterChains[0].TransportSocket.GetTypedConfig(), ctx)
	return ctx
}

func frontDoorConfig(fd *frontdoor.Settings) Config {
	cfg := ssoTestConfig(nil)
	cfg.HTTPEntrypoints = map[string]uint32{"admin": 8443}
	cfg.FrontDoor = fd
	return cfg
}

func frontDoorRoutes() model.HTTPConfiguration {
	admin := ssoRoute("admin", "")
	admin.Entrypoints = []string{"admin"}
	return model.HTTPConfiguration{Routes: map[string]model.Route{"www": ssoRoute("www", ""), "admin": admin}}
}

// buildBoth builds the snapshot through both public builders.
func buildBoth(t *testing.T, httpCfg model.HTTPConfiguration, cfg Config) map[string]cachev3.ResourceSnapshot {
	t.Helper()
	out := map[string]cachev3.ResourceSnapshot{}
	snap, err := BuildSnapshotForConfig("1", httpCfg, cfg)
	if err != nil {
		t.Fatalf("BuildSnapshotForConfig: %v", err)
	}
	out["config"] = snap
	if snap, err = BuildSnapshot("1", httpCfg.Routes, cfg); err != nil {
		t.Fatalf("BuildSnapshot: %v", err)
	}
	out["legacy"] = snap
	return out
}

func TestFrontDoorHCMDefaults(t *testing.T) {
	for builder, snap := range buildBoth(t, frontDoorRoutes(), frontDoorConfig(nil)) {
		for _, name := range []string{httpsListenerName, httpsListenerName + "__admin", httpListenerName} {
			hcm := listenerHCM(t, snap, name)
			if !hcm.GetNormalizePath().GetValue() || !hcm.MergeSlashes {
				t.Errorf("%s %s: normalize_path=%v merge_slashes=%v, want both true", builder, name, hcm.GetNormalizePath(), hcm.MergeSlashes)
			}
			if hcm.PathWithEscapedSlashesAction != hcmv3.HttpConnectionManager_UNESCAPE_AND_REDIRECT {
				t.Errorf("%s %s: path_with_escaped_slashes_action=%v", builder, name, hcm.PathWithEscapedSlashesAction)
			}
			po := hcm.GetCommonHttpProtocolOptions()
			if po.GetHeadersWithUnderscoresAction().String() != "DROP_HEADER" || po.GetMaxHeadersCount().GetValue() != 100 {
				t.Errorf("%s %s: common_http_protocol_options=%v", builder, name, po)
			}
			if hcm.GetMaxRequestHeadersKb().GetValue() != 60 {
				t.Errorf("%s %s: max_request_headers_kb=%v", builder, name, hcm.GetMaxRequestHeadersKb())
			}
			if hcm.GetRequestHeadersTimeout().AsDuration() != 10*time.Second {
				t.Errorf("%s %s: request_headers_timeout=%v", builder, name, hcm.GetRequestHeadersTimeout())
			}
			if err := hcm.ValidateAll(); err != nil {
				t.Errorf("%s %s: HCM fails proto validation: %v", builder, name, err)
			}
		}
		// The existing HCM settings are untouched.
		hcm := listenerHCM(t, snap, httpsListenerName)
		if len(hcm.UpgradeConfigs) != 1 || hcm.UpgradeConfigs[0].UpgradeType != websocketUpgradeType || hcm.GetRds().GetRouteConfigName() != httpsRouteConfigName {
			t.Errorf("%s: HTTPS HCM lost its upgrade/RDS config: %v", builder, hcm)
		}
		if hcm.UseRemoteAddress != nil || hcm.XffNumTrustedHops != 0 {
			t.Errorf("%s: XFF settings changed without ipstrategy: %v", builder, hcm)
		}
	}
}

func TestFrontDoorHCMOverrides(t *testing.T) {
	fd := frontdoor.Defaults()
	fd.PathWithEscapedSlashesAction = frontdoor.EscapedSlashesKeepUnchanged
	fd.HeadersWithUnderscoresAction = frontdoor.UnderscoresRejectRequest
	fd.RequestHeadersTimeout = 0
	fd.MaxRequestHeadersKB = 96
	fd.MaxRequestHeadersCount = 50
	for builder, snap := range buildBoth(t, frontDoorRoutes(), frontDoorConfig(&fd)) {
		for _, name := range []string{httpsListenerName, httpsListenerName + "__admin", httpListenerName} {
			hcm := listenerHCM(t, snap, name)
			if hcm.PathWithEscapedSlashesAction != hcmv3.HttpConnectionManager_KEEP_UNCHANGED || !hcm.GetNormalizePath().GetValue() || !hcm.MergeSlashes {
				t.Errorf("%s %s: path settings %v %v %v", builder, name, hcm.PathWithEscapedSlashesAction, hcm.GetNormalizePath(), hcm.MergeSlashes)
			}
			po := hcm.GetCommonHttpProtocolOptions()
			if po.GetHeadersWithUnderscoresAction().String() != "REJECT_REQUEST" || po.GetMaxHeadersCount().GetValue() != 50 || hcm.GetMaxRequestHeadersKb().GetValue() != 96 {
				t.Errorf("%s %s: header limits %v %v", builder, name, po, hcm.GetMaxRequestHeadersKb())
			}
			if hcm.RequestHeadersTimeout != nil {
				t.Errorf("%s %s: REQUEST_HEADERS_TIMEOUT=0 must leave request_headers_timeout unset, got %v", builder, name, hcm.RequestHeadersTimeout)
			}
		}
	}
	for action, want := range map[string]hcmv3.HttpConnectionManager_PathWithEscapedSlashesAction{
		frontdoor.EscapedSlashesRejectRequest:      hcmv3.HttpConnectionManager_REJECT_REQUEST,
		frontdoor.EscapedSlashesUnescapeAndForward: hcmv3.HttpConnectionManager_UNESCAPE_AND_FORWARD,
	} {
		if got := escapedSlashesAction(action); got != want {
			t.Errorf("escapedSlashesAction(%q) = %v, want %v", action, got, want)
		}
	}
	if got := underscoresAction(frontdoor.UnderscoresAllow).String(); got != "ALLOW" {
		t.Errorf("underscoresAction(allow) = %s", got)
	}
}

func TestFrontDoorInvalidSettingsFailSnapshot(t *testing.T) {
	fd := frontdoor.Defaults()
	fd.TLSCipherSuites = []string{"NOT-A-CIPHER"}
	if _, err := BuildSnapshotForConfig("1", frontDoorRoutes(), frontDoorConfig(&fd)); err == nil {
		t.Error("BuildSnapshotForConfig accepted an unknown cipher suite")
	}
	if _, err := BuildSnapshot("1", frontDoorRoutes().Routes, frontDoorConfig(&fd)); err == nil {
		t.Error("BuildSnapshot accepted an unknown cipher suite")
	}
}

func TestFrontDoorTLSParams(t *testing.T) {
	for builder, snap := range buildBoth(t, frontDoorRoutes(), frontDoorConfig(nil)) {
		for _, name := range []string{httpsListenerName, httpsListenerName + "__admin"} {
			ctx := listenerTLS(t, snap, name)
			p := ctx.GetCommonTlsContext().GetTlsParams()
			if p.GetTlsMinimumProtocolVersion() != tlsv3.TlsParameters_TLSv1_2 || p.GetTlsMaximumProtocolVersion() != tlsv3.TlsParameters_TLSv1_3 ||
				!reflect.DeepEqual(p.GetCipherSuites(), frontdoor.DefaultCipherSuites) {
				t.Errorf("%s %s: tls_params = %v", builder, name, p)
			}
			if !reflect.DeepEqual(ctx.GetCommonTlsContext().GetAlpnProtocols(), []string{"h2", "http/1.1"}) || len(ctx.GetCommonTlsContext().GetTlsCertificateSdsSecretConfigs()) != 1 {
				t.Errorf("%s %s: TLS context lost ALPN/SDS: %v", builder, name, ctx)
			}
			if err := ctx.ValidateAll(); err != nil {
				t.Errorf("%s %s: TLS context fails proto validation: %v", builder, name, err)
			}
		}
	}
	fd := frontdoor.Defaults()
	fd.TLSMinVersion = frontdoor.TLS13
	fd.TLSCipherSuites = []string{"ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-AES128-SHA"}
	snap, err := BuildSnapshotForConfig("1", frontDoorRoutes(), frontDoorConfig(&fd))
	if err != nil {
		t.Fatal(err)
	}
	p := listenerTLS(t, snap, httpsListenerName).GetCommonTlsContext().GetTlsParams()
	if p.GetTlsMinimumProtocolVersion() != tlsv3.TlsParameters_TLSv1_3 || !reflect.DeepEqual(p.GetCipherSuites(), fd.TLSCipherSuites) {
		t.Errorf("overridden tls_params = %v", p)
	}
}

// TestFrontDoorHSTSFilters: the global HSTS filter leads every HTTPS
// listener's chain (before the per-router one, so a router's policy is
// added first on the encode path) when the policy is on, is absent when it
// is off (unless SSO profiles keep the legacy policy), and the plain-HTTP
// listener never has either.
func TestFrontDoorHSTSFilters(t *testing.T) {
	off := frontdoor.Defaults()
	off.HSTS = frontdoor.HSTS{}
	custom := frontdoor.Defaults()
	custom.HSTS = frontdoor.HSTS{MaxAge: 63072000, IncludeSubDomains: true, Preload: true}
	short := frontdoor.Defaults()
	short.HSTS = frontdoor.HSTS{MaxAge: 300}
	for _, tc := range []struct {
		name string
		fd   *frontdoor.Settings
		sso  bool
		want string
	}{
		{"default", nil, false, "max-age=31536000; includeSubDomains"},
		{"off", &off, false, ""},
		{"off with SSO profiles", &off, true, "max-age=31536000; includeSubDomains"},
		{"custom", &custom, false, "max-age=63072000; includeSubDomains; preload"},
		{"custom with SSO profiles", &short, true, "max-age=300"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := frontDoorConfig(tc.fd)
			if tc.sso {
				cfg.SSO = testSSOConfig(t, "nas")
			}
			for builder, snap := range buildBoth(t, frontDoorRoutes(), cfg) {
				for _, name := range []string{httpsListenerName, httpsListenerName + "__admin"} {
					hcm := listenerHCM(t, snap, name)
					names := filterNames(hcm)
					if got := hstsFilterValue(t, hcm); got != tc.want {
						t.Errorf("%s %s: global HSTS = %q, want %q", builder, name, got, tc.want)
					}
					wantPrefix := []string{hstsRouteFilterName}
					if tc.want != "" {
						wantPrefix = []string{hstsFilterName, hstsRouteFilterName}
					}
					if !reflect.DeepEqual(names[:len(wantPrefix)], wantPrefix) {
						t.Errorf("%s %s: filters = %v, want prefix %v", builder, name, names, wantPrefix)
					}
					for _, f := range hcm.HttpFilters {
						if f.Name == hstsRouteFilterName && !f.Disabled {
							t.Errorf("%s %s: %s must be installed disabled", builder, name, hstsRouteFilterName)
						}
					}
				}
				for _, rc := range snap.GetResources(resourcev3.RouteType) {
					if rh := rc.(*routev3.RouteConfiguration).ResponseHeadersToAdd; len(rh) != 0 {
						t.Errorf("%s: route config %s response_headers_to_add = %v, want none", builder, rc.(*routev3.RouteConfiguration).Name, rh)
					}
				}
				if got := filterNames(listenerHCM(t, snap, httpListenerName)); !reflect.DeepEqual(got, []string{wellknown.Router}) {
					t.Errorf("%s: plain-HTTP listener filters = %v, want router only (never HSTS)", builder, got)
				}
			}
		})
	}
}

// TestFrontDoorRouterSTS: a router whose headers middleware sets stsseconds
// enables the per-router HSTS filter with its own policy (and no Lua program
// when the middleware has nothing else to do); other routers do not, and the
// listener is the same as without the middleware.
func TestFrontDoorRouterSTS(t *testing.T) {
	sts := model.Middleware{Name: "sts", Headers: &model.HeadersMiddleware{STSSeconds: 600, STSIncludeSubdomains: true}}
	mixed := model.Middleware{Name: "mixed", Headers: &model.HeadersMiddleware{STSSeconds: 900, Response: map[string]string{"x-frame-options": "DENY"}}}
	app := ssoRoute("app", "")
	app.MiddlewareNames = []string{"sts"}
	mix := ssoRoute("mix", "")
	mix.MiddlewareNames = []string{"mixed"}
	httpCfg := model.HTTPConfiguration{
		Routes:      map[string]model.Route{"app": app, "mix": mix, "www": ssoRoute("www", "")},
		Middlewares: map[string]model.Middleware{"sts": sts, "mixed": mixed},
	}
	snap, err := BuildSnapshotForConfig("1", httpCfg, frontDoorConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	routes := routesByName(httpsRouteConfig(t, snap))
	var appRoute, mixRoute, wwwRoute *routev3.Route
	for name, er := range routes {
		switch {
		case strings.Contains(name, "app"):
			appRoute = er
		case strings.Contains(name, "mix"):
			mixRoute = er
		case strings.Contains(name, "www"):
			wwwRoute = er
		}
	}
	if appRoute == nil || mixRoute == nil || wwwRoute == nil {
		t.Fatalf("routes = %v", sortedKeys(routes))
	}
	if got := routeHSTSValue(t, appRoute); got != "max-age=600; includeSubDomains" {
		t.Errorf("app route HSTS = %q", got)
	}
	if _, ok := appRoute.TypedPerFilterConfig[mutationFilterName]; ok {
		t.Error("sts-only headers middleware installed a Lua program")
	}
	if got := routeHSTSValue(t, mixRoute); got != "max-age=900" {
		t.Errorf("mix route HSTS = %q", got)
	}
	if _, ok := mixRoute.TypedPerFilterConfig[mutationFilterName]; !ok {
		t.Error("headers middleware with response headers lost its Lua program")
	}
	if got := routeHSTSValue(t, wwwRoute); got != "" {
		t.Errorf("www route without sts middleware enables HSTS %q", got)
	}

	// Listener stability: the router's policy lives in RDS only.
	plain, err := BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: map[string]model.Route{"www": ssoRoute("www", "")}}, frontDoorConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(filterNames(httpsHCM(t, plain)), filterNames(httpsHCM(t, snap))) {
		t.Error("a router with an sts headers middleware changed the HTTPS filter chain")
	}
}

// TestFrontDoorPathPolicyBypassRegression: a PathPrefix(/admin) router with
// an ipallowlist next to a catch-all router on the same host. Envoy matches
// routes on the request path; without normalization //admin, /%61dmin,
// /x/../admin and /admin%2F... would miss the /admin route, fall through to
// the unprotected catch-all, and reach an upstream that resolves them to
// /admin. The generated config must carry the settings that close each
// bypass on every listener serving the host.
func TestFrontDoorPathPolicyBypassRegression(t *testing.T) {
	allow := model.Middleware{Name: "office", IPAllowList: &model.IPAllowListMiddleware{SourceRange: []string{"10.99.0.0/16"}}}
	admin := ssoRoute("admin", "")
	admin.Subdomain, admin.RouterName = "admin", "admin"
	admin.Rule = mustRule(t, "Host(app.example.com) && PathPrefix(/admin)")
	admin.RuleExpr = "Host(app.example.com) && PathPrefix(/admin)"
	admin.MiddlewareNames = []string{"office"}
	web := ssoRoute("web", "")
	web.Rule = mustRule(t, "Host(app.example.com)")
	web.RuleExpr = "Host(app.example.com)"
	httpCfg := model.HTTPConfiguration{
		Routes:      map[string]model.Route{"admin": admin, "web": web},
		Middlewares: map[string]model.Middleware{"office": allow},
	}
	snap, err := BuildSnapshotForConfig("1", httpCfg, frontDoorConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	{
		builder := "config"
		var adminRoute *routev3.Route
		for name, er := range routesByName(httpsRouteConfig(t, snap)) {
			if strings.Contains(name, "admin") {
				adminRoute = er
			}
		}
		if adminRoute == nil || adminRoute.GetMatch().GetPrefix() != "/admin" && adminRoute.GetMatch().GetPathSeparatedPrefix() != "/admin" {
			t.Fatalf("%s: admin route = %v", builder, adminRoute)
		}
		if _, ok := adminRoute.TypedPerFilterConfig[rbacFilterName]; !ok {
			t.Fatalf("%s: admin route has no ipallowlist RBAC policy", builder)
		}
		hcm := listenerHCM(t, snap, httpsListenerName)
		// //admin -> /admin
		if !hcm.MergeSlashes {
			t.Errorf("%s: merge_slashes off: //admin bypasses the /admin router", builder)
		}
		// /%61dmin -> /admin, /x/../admin -> /admin
		if !hcm.GetNormalizePath().GetValue() {
			t.Errorf("%s: normalize_path off: /%%61dmin and /x/../admin bypass the /admin router", builder)
		}
		// /admin%2Fsecret is redirected to /admin/secret, never forwarded.
		if hcm.PathWithEscapedSlashesAction != hcmv3.HttpConnectionManager_UNESCAPE_AND_REDIRECT {
			t.Errorf("%s: path_with_escaped_slashes_action = %v: /admin%%2Fsecret reaches the catch-all router", builder, hcm.PathWithEscapedSlashesAction)
		}
	}
}
