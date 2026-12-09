package xds_test

import (
	"os"
	"testing"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/xds"
)

// TestEnvoyValidatesSnapshotWithRejectedRouters runs `envoy --mode validate`
// on a snapshot built from routers with conflicting forwardauth, ipstrategy
// and errors labels, proving the routers that survive rejection still yield
// a configuration Envoy accepts (no dangling cluster or filter references).
// Same environment as TestEnvoyValidatesSSOSnapshot.
func TestEnvoyValidatesSnapshotWithRejectedRouters(t *testing.T) {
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

	ep := []model.Endpoint{{Address: "127.0.0.1", Port: upstreamPort}}
	route := func(name, service string, mws ...string) model.Route {
		r := model.Route{Subdomain: name, RouterName: name, ServiceName: service, MiddlewareNames: mws}
		if service == "" {
			r.Endpoints = ep
		}
		return r
	}
	httpCfg := model.HTTPConfiguration{
		Routes: map[string]model.Route{
			"fa-a":    route("fa-a", "", "auth.svc"),
			"fa-b":    route("fa-b", "", "auth_svc"),
			"ip-a":    route("ip-a", "", "depth1"),
			"ip-b":    route("ip-b", "", "depth2"),
			"err-ok":  route("err-ok", "api", "err"),
			"err-bad": route("err-bad", "errpage", "err"),
			"web":     route("web", ""),
		},
		Services: map[string]model.HTTPService{
			"api":     {Name: "api", Endpoints: ep},
			"errpage": {Name: "errpage", Endpoints: ep},
		},
		Middlewares: map[string]model.Middleware{
			"auth.svc": {Name: "auth.svc", ForwardAuth: &model.ForwardAuthMiddleware{Address: "http://127.0.0.1:1/check"}},
			"auth_svc": {Name: "auth_svc", ForwardAuth: &model.ForwardAuthMiddleware{Address: "http://127.0.0.2:1/check"}},
			"depth1":   {Name: "depth1", IPAllowList: &model.IPAllowListMiddleware{SourceRange: []string{"10.0.0.0/8"}, Strategy: model.IPStrategy{Depth: 1}}},
			"depth2":   {Name: "depth2", IPAllowList: &model.IPAllowListMiddleware{SourceRange: []string{"10.0.0.0/8"}, Strategy: model.IPStrategy{Depth: 2}}},
			"err":      {Name: "err", Errors: &model.ErrorsMiddleware{Status: []string{"500-599"}, Service: "errpage"}},
		},
	}
	snap, err := xds.BuildSnapshotForConfig("1", httpCfg, xds.Config{
		BaseDomain: "example.com", HTTPPort: httpPort, HTTPSPort: httpsPort,
		CertSecretName: "cert", ACMESDSClusterName: "acme",
	})
	if err != nil {
		t.Fatalf("BuildSnapshotForConfig: %v", err)
	}
	rc := snap.GetResources(resourcev3.RouteType)["https_routes"].(*routev3.RouteConfiguration)
	got := map[string]bool{}
	for _, vh := range rc.VirtualHosts {
		for _, er := range vh.Routes {
			got[er.Name] = true
		}
	}
	for name, want := range map[string]bool{"fa-a": true, "fa-b": false, "ip-a": true, "ip-b": false, "err-ok": true, "err-bad": false, "web": true} {
		if got[name] != want {
			t.Errorf("router %q published = %v, want %v", name, got[name], want)
		}
	}
	runEnvoyValidate(t, envoyBin, dir, snap)
}
