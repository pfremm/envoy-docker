package xds

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	extauthzv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_authz/v3"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

// rejectTestConfig is a snapshot Config whose Logger records warnings, so
// tests can assert that each rejected router was logged with its reason.
func rejectTestConfig() (Config, *bytes.Buffer) {
	var buf bytes.Buffer
	return Config{
		BaseDomain: "example.com", HTTPPort: 80, HTTPSPort: 443, CertSecretName: "cert", ACMESDSClusterName: "acme",
		Logger: slog.New(slog.NewTextHandler(&buf, nil)),
	}, &buf
}

func legacyRoute(name, ip string, middlewares ...model.Middleware) model.Route {
	return model.Route{
		Subdomain: name, RouterName: name, Source: model.SourceDocker,
		Endpoints:   []model.Endpoint{{Address: ip, Port: 8080}},
		Middlewares: middlewares,
	}
}

// assertRouters checks that every router in published has a route in the
// default HTTPS route config, and every router in rejected has neither a
// route nor its own cluster.
func assertRouters(t *testing.T, snap cachev3.ResourceSnapshot, published, rejected []string) {
	t.Helper()
	routes := routesByName(httpsRouteConfig(t, snap))
	clusters := snap.GetResources(resourcev3.ClusterType)
	for _, name := range published {
		if _, ok := routes[name]; !ok {
			t.Errorf("router %q must still publish; routes=%v", name, sortedKeys(routes))
		}
	}
	for _, name := range rejected {
		if _, ok := routes[name]; ok {
			t.Errorf("rejected router %q must not publish a route", name)
		}
		if _, ok := clusters[name]; ok {
			t.Errorf("rejected router %q must not leave a cluster", name)
		}
	}
}

// assertRejectionLogged checks that the warning names the router and reason.
func assertRejectionLogged(t *testing.T, logs *bytes.Buffer, router, reason string) {
	t.Helper()
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, "skipping router") && strings.Contains(line, "router="+router+" ") && strings.Contains(line, reason) {
			return
		}
	}
	t.Errorf("no rejection warning for router %q containing %q; logs:\n%s", router, reason, logs.String())
}

func authClusterAddress(t *testing.T, snap cachev3.ResourceSnapshot, name string) string {
	t.Helper()
	c, ok := snap.GetResources(resourcev3.ClusterType)[name].(*clusterv3.Cluster)
	if !ok {
		t.Fatalf("missing auth cluster %q", name)
	}
	return c.GetLoadAssignment().GetEndpoints()[0].GetLbEndpoints()[0].GetEndpoint().GetAddress().GetSocketAddress().GetAddress()
}

func forwardAuth(name, address string) model.Middleware {
	return model.Middleware{Name: name, ForwardAuth: &model.ForwardAuthMiddleware{Address: address}}
}

func TestRejectConflictingForwardAuth_MajorityWins(t *testing.T) {
	cfg, logs := rejectTestConfig()
	routes := map[string]model.Route{
		"a":   legacyRoute("a", "10.0.0.1", forwardAuth("authsvc", "auth1.example.com:8080")),
		"b":   legacyRoute("b", "10.0.0.2", forwardAuth("authsvc", "auth2.example.com:8080")),
		"c":   legacyRoute("c", "10.0.0.3", forwardAuth("authsvc", "auth2.example.com:8080")),
		"web": legacyRoute("web", "10.0.0.4"),
	}
	snap, err := BuildSnapshot("1", routes, cfg)
	if err != nil {
		t.Fatalf("conflicting forwardauth must not fail the snapshot: %v", err)
	}
	// "a" sorts first, but auth2 is used by two routers and wins.
	assertRouters(t, snap, []string{"b", "c", "web"}, []string{"a"})
	if got := authClusterAddress(t, snap, "auth-authsvc"); got != "auth2.example.com" {
		t.Fatalf("auth cluster address = %q, want the majority setting auth2.example.com", got)
	}
	assertRejectionLogged(t, logs, "a", "forwardauth cluster")
}

func TestRejectConflictingForwardAuth_TieGoesToFirstRouter(t *testing.T) {
	// Distinct middleware names that sanitize onto one auth cluster, through
	// the config path main.go uses. One router each: the tie goes to the
	// setting of the router whose route key sorts first ("x").
	cfg, logs := rejectTestConfig()
	httpCfg := model.HTTPConfiguration{
		Routes: map[string]model.Route{
			"x":   {Subdomain: "x", RouterName: "x", Endpoints: []model.Endpoint{{Address: "10.0.0.1", Port: 8080}}, MiddlewareNames: []string{"auth.svc"}},
			"y":   {Subdomain: "y", RouterName: "y", Endpoints: []model.Endpoint{{Address: "10.0.0.2", Port: 8080}}, MiddlewareNames: []string{"auth_svc"}},
			"web": {Subdomain: "web", RouterName: "web", Endpoints: []model.Endpoint{{Address: "10.0.0.3", Port: 8080}}},
		},
		Middlewares: map[string]model.Middleware{
			"auth.svc": forwardAuth("auth.svc", "auth1.example.com:8080"),
			"auth_svc": forwardAuth("auth_svc", "auth2.example.com:8080"),
		},
	}
	for i := 0; i < 20; i++ { // map iteration order must not matter
		logs.Reset()
		snap, err := BuildSnapshotForConfig("1", httpCfg, cfg)
		if err != nil {
			t.Fatalf("conflicting forwardauth must not fail the snapshot: %v", err)
		}
		assertRouters(t, snap, []string{"x", "web"}, []string{"y"})
		if got := authClusterAddress(t, snap, "auth-auth_svc"); got != "auth1.example.com" {
			t.Fatalf("auth cluster address = %q, want auth1.example.com", got)
		}
		assertRejectionLogged(t, logs, "y", "conflicting address/TLS settings")
	}
}

func TestRejectForwardAuthClusterCollidingWithApplicationRoute(t *testing.T) {
	cfg, logs := rejectTestConfig()
	routes := map[string]model.Route{
		// The application route owns cluster "auth-fa"; the router whose
		// forwardauth middleware "fa" would map onto it is rejected.
		"auth-fa": legacyRoute("auth-fa", "10.0.0.1"),
		"user":    legacyRoute("user", "10.0.0.2", forwardAuth("fa", "https://auth.example.com/check")),
		"web":     legacyRoute("web", "10.0.0.3"),
	}
	snap, err := BuildSnapshot("1", routes, cfg)
	if err != nil {
		t.Fatalf("auth/application cluster collision must not fail the snapshot: %v", err)
	}
	assertRouters(t, snap, []string{"auth-fa", "web"}, []string{"user"})
	for name, er := range routesByName(httpsRouteConfig(t, snap)) {
		if cfgAny, ok := er.TypedPerFilterConfig[extAuthzFilterName]; ok {
			perRoute := &extauthzv3.ExtAuthzPerRoute{}
			unmarshalAny(t, cfgAny, perRoute)
			if !perRoute.GetDisabled() {
				t.Fatalf("route %q enables ext_authz; the rejected forwardauth router must leave no auth behind", name)
			}
		}
	}
	ep, ok := snap.GetResources(resourcev3.EndpointType)["auth-fa"].(*endpointv3.ClusterLoadAssignment)
	if !ok || ep.GetEndpoints()[0].GetLbEndpoints()[0].GetEndpoint().GetAddress().GetSocketAddress().GetAddress() != "10.0.0.1" {
		t.Fatalf("cluster auth-fa must remain the application route's, got %+v", ep)
	}
	assertRejectionLogged(t, logs, "user", "collides with application route")
}

func ipAllow(name string, strategy model.IPStrategy) model.Middleware {
	return model.Middleware{Name: name, IPAllowList: &model.IPAllowListMiddleware{SourceRange: []string{"192.0.2.0/24"}, Strategy: strategy}}
}

func ipDeny(name string, strategy model.IPStrategy) model.Middleware {
	return model.Middleware{Name: name, IPDenyList: &model.IPDenyListMiddleware{SourceRange: []string{"198.51.100.0/24"}, Strategy: strategy}}
}

func TestRejectConflictingIPStrategy_MajorityWins(t *testing.T) {
	cfg, logs := rejectTestConfig()
	route := func(name, ip string, mws ...string) model.Route {
		return model.Route{Subdomain: name, RouterName: name, Endpoints: []model.Endpoint{{Address: ip, Port: 8080}}, MiddlewareNames: mws}
	}
	httpCfg := model.HTTPConfiguration{
		Routes: map[string]model.Route{
			"aaa-cidr": route("aaa-cidr", "10.0.0.1", "cidr"),
			"d1":       route("d1", "10.0.0.2", "depth1"),
			"d1b":      route("d1b", "10.0.0.3", "deny-depth1"),
			"d2":       route("d2", "10.0.0.4", "depth2"),
			"direct":   route("direct", "10.0.0.5", "peer"),
			"mixed":    route("mixed", "10.0.0.6", "depth1", "deny-depth2"),
			"web":      route("web", "10.0.0.7"),
		},
		Middlewares: map[string]model.Middleware{
			"cidr":        ipAllow("cidr", model.IPStrategy{ExcludedIPs: []string{"10.0.0.0/8"}}),
			"depth1":      ipAllow("depth1", model.IPStrategy{Depth: 1}),
			"deny-depth1": ipDeny("deny-depth1", model.IPStrategy{Depth: 1}),
			"depth2":      ipAllow("depth2", model.IPStrategy{Depth: 2}),
			"deny-depth2": ipDeny("deny-depth2", model.IPStrategy{Depth: 2}),
			"peer":        ipAllow("peer", model.IPStrategy{}),
		},
	}
	snap, err := BuildSnapshotForConfig("1", httpCfg, cfg)
	if err != nil {
		t.Fatalf("conflicting ipstrategy must not fail the snapshot: %v", err)
	}
	// depth:1 is used by two routers and wins over the first-sorted
	// excludedips router; direct-peer routers never conflict. A router
	// mixing two strategies is rejected on its own (its chain composes two
	// RBAC middlewares, which chain validation already rejects per router).
	assertRouters(t, snap, []string{"d1", "d1b", "direct", "web"}, []string{"aaa-cidr", "d2", "mixed"})
	hcm := httpsHCM(t, snap)
	if hcm.XffNumTrustedHops != 1 || len(hcm.OriginalIpDetectionExtensions) != 0 {
		t.Fatalf("XFF detection = hops %d / %d extensions, want the winning depth 1", hcm.XffNumTrustedHops, len(hcm.OriginalIpDetectionExtensions))
	}
	assertRejectionLogged(t, logs, "aaa-cidr", "conflicting ipstrategy")
	assertRejectionLogged(t, logs, "d2", "conflicting ipstrategy")
	assertRejectionLogged(t, logs, "mixed", "invalid middleware chain")
}

func TestRejectConflictingIPStrategy_TieGoesToFirstRouter(t *testing.T) {
	cfg, logs := rejectTestConfig()
	routes := map[string]model.Route{
		"a":   legacyRoute("a", "10.0.0.1", ipAllow("allow", model.IPStrategy{ExcludedIPs: []string{"172.16.0.0/12", "10.0.0.0/8"}})),
		"b":   legacyRoute("b", "10.0.0.2", ipAllow("allow", model.IPStrategy{Depth: 2})),
		"web": legacyRoute("web", "10.0.0.3"),
	}
	for i := 0; i < 20; i++ { // map iteration order must not matter
		logs.Reset()
		snap, err := BuildSnapshot("1", routes, cfg)
		if err != nil {
			t.Fatalf("conflicting ipstrategy must not fail the snapshot: %v", err)
		}
		assertRouters(t, snap, []string{"a", "web"}, []string{"b"})
		hcm := httpsHCM(t, snap)
		if hcm.XffNumTrustedHops != 0 || len(hcm.OriginalIpDetectionExtensions) != 1 {
			t.Fatalf("XFF detection must be router a's trusted-CIDR strategy, got hops=%d extensions=%d", hcm.XffNumTrustedHops, len(hcm.OriginalIpDetectionExtensions))
		}
		assertRejectionLogged(t, logs, "b", "conflicting ipstrategy")
	}
}

func TestRejectIPStrategyMixedWithinRouter_LegacyPath(t *testing.T) {
	// The legacy/static path does not run chain validation, so the
	// in-router strategy conflict check is what rejects this router.
	cfg, logs := rejectTestConfig()
	routes := map[string]model.Route{
		"mixed": legacyRoute("mixed", "10.0.0.1", ipAllow("allow", model.IPStrategy{Depth: 1}), ipDeny("deny", model.IPStrategy{Depth: 2})),
		"web":   legacyRoute("web", "10.0.0.2", ipAllow("allow", model.IPStrategy{Depth: 2})),
	}
	snap, err := BuildSnapshot("1", routes, cfg)
	if err != nil {
		t.Fatalf("mixed ipstrategy must not fail the snapshot: %v", err)
	}
	assertRouters(t, snap, []string{"web"}, []string{"mixed"})
	if hops := httpsHCM(t, snap).XffNumTrustedHops; hops != 2 {
		t.Fatalf("XffNumTrustedHops = %d, want 2", hops)
	}
	assertRejectionLogged(t, logs, "mixed", "within the router")
}

func errorsMiddleware(name, service string) model.Middleware {
	return model.Middleware{Name: name, Errors: &model.ErrorsMiddleware{Status: []string{"500-599"}, Service: service}}
}

func TestRejectErrorsMiddleware_UnresolvableServiceAndRecursion(t *testing.T) {
	cfg, logs := rejectTestConfig()
	httpCfg := model.HTTPConfiguration{
		Routes: map[string]model.Route{
			// Healthy user of the error page.
			"app": {Subdomain: "app", RouterName: "app", ServiceName: "api", MiddlewareNames: []string{"err"}},
			// Serves the error-page service while carrying its own errors
			// middleware: recursive, rejected.
			"errpage-route": {Subdomain: "errpage-route", RouterName: "errpage-route", ServiceName: "errpage", MiddlewareNames: []string{"err"}},
			// errors.service is not a named HTTP service.
			"missing": {Subdomain: "missing", RouterName: "missing", ServiceName: "api", MiddlewareNames: []string{"err-missing"}},
			// Mutual recursion: each serves the other's error target.
			"ping": {Subdomain: "ping", RouterName: "ping", ServiceName: "ping-svc", MiddlewareNames: []string{"err-pong"}},
			"pong": {Subdomain: "pong", RouterName: "pong", ServiceName: "pong-svc", MiddlewareNames: []string{"err-ping"}},
			"web":  {Subdomain: "web", RouterName: "web", Endpoints: []model.Endpoint{{Address: "10.0.0.9", Port: 8080}}},
		},
		Services: map[string]model.HTTPService{
			"api":      {Name: "api", Endpoints: []model.Endpoint{{Address: "10.0.0.1", Port: 8080}}},
			"errpage":  {Name: "errpage", Endpoints: []model.Endpoint{{Address: "10.0.0.2", Port: 8080}}},
			"ping-svc": {Name: "ping-svc", Endpoints: []model.Endpoint{{Address: "10.0.0.3", Port: 8080}}},
			"pong-svc": {Name: "pong-svc", Endpoints: []model.Endpoint{{Address: "10.0.0.4", Port: 8080}}},
		},
		Middlewares: map[string]model.Middleware{
			"err":         errorsMiddleware("err", "errpage"),
			"err-missing": errorsMiddleware("err-missing", "does-not-exist"),
			"err-ping":    errorsMiddleware("err-ping", "ping-svc"),
			"err-pong":    errorsMiddleware("err-pong", "pong-svc"),
		},
	}
	snap, err := BuildSnapshotForConfig("1", httpCfg, cfg)
	if err != nil {
		t.Fatalf("errors middleware problems must not fail the snapshot: %v", err)
	}
	assertRouters(t, snap, []string{"app", "web"}, []string{"errpage-route", "missing", "ping", "pong"})
	// The healthy router still gets its error-page virtual host.
	found := false
	for _, vh := range httpsRouteConfig(t, snap).VirtualHosts {
		for _, d := range vh.Domains {
			found = found || d == errorPageHost("errpage")
		}
	}
	if !found {
		t.Fatal("healthy errors router lost its error-page virtual host")
	}
	assertRejectionLogged(t, logs, "errpage-route", "no recursive error handling")
	assertRejectionLogged(t, logs, "ping", "no recursive error handling")
	assertRejectionLogged(t, logs, "pong", "no recursive error handling")
	assertRejectionLogged(t, logs, "missing", "not a named HTTP service")
}

func TestRejectErrorsRecursion_LegacyPath(t *testing.T) {
	cfg, logs := rejectTestConfig()
	app := legacyRoute("app", "10.0.0.1", errorsMiddleware("err", "errpage"))
	loop := legacyRoute("loop", "10.0.0.2", errorsMiddleware("err", "errpage"))
	loop.ServiceName = "errpage"
	routes := map[string]model.Route{"app": app, "loop": loop, "web": legacyRoute("web", "10.0.0.3")}
	snap, err := BuildSnapshot("1", routes, cfg)
	if err != nil {
		t.Fatalf("errors recursion must not fail the snapshot: %v", err)
	}
	assertRouters(t, snap, []string{"app", "web"}, []string{"loop"})
	assertRejectionLogged(t, logs, "loop", "no recursive error handling")
}

func TestElectSettingsIsOrderIndependent(t *testing.T) {
	votes := []settingVote{
		{setting: "x", route: "m"}, {setting: "y", route: "b"}, {setting: "x", route: "c"},
		{setting: "y", route: "z"}, {scope: "s", setting: "p", route: "q"},
	}
	want := map[string]string{"": "y", "s": "p"} // x/y tie 2-2; y's first voter "b" sorts first
	for i := 0; i < len(votes); i++ {
		rotated := append(append([]settingVote(nil), votes[i:]...), votes[:i]...)
		got := electSettings(rotated)
		if len(got) != len(want) || got[""] != want[""] || got["s"] != want["s"] {
			t.Fatalf("rotation %d: winners = %v, want %v", i, got, want)
		}
	}
}
