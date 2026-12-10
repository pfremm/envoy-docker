package xds

import (
	"testing"

	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/proto"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

// healthFlipConfigs returns the same HTTP+TCP config with every endpoint
// present (healthy) or removed (all backing containers unhealthy), as
// dockerwatch discovery produces them.
func healthFlipConfigs(healthy bool) (model.HTTPConfiguration, model.TCPConfiguration) {
	eps := func(port uint32) []model.Endpoint {
		if !healthy {
			return nil
		}
		return []model.Endpoint{{Address: "10.0.0.1", Port: port}, {Address: "10.0.0.2", Port: port}}
	}
	httpCfg := model.HTTPConfiguration{
		Routes: map[string]model.Route{
			"app":    {Subdomain: "app", RouterName: "web", ServiceName: "api", Source: model.SourceDocker},
			"legacy": {Subdomain: "legacy", RouterName: "legacy", Source: model.SourceDocker, Endpoints: eps(9090)},
		},
		Services: map[string]model.HTTPService{
			"api": {Name: "api", Protocol: model.ProtocolHTTP1, HasServers: true, Endpoints: eps(8080)},
		},
	}
	tcpCfg := model.TCPConfiguration{
		Routers: map[string]model.TCPRouter{
			"db": {Name: "db", Rule: hostSNI("*"), RuleExpr: "HostSNI(*)", ServiceName: "db", Entrypoints: []string{"raw"}},
		},
		Services: map[string]model.TCPService{
			"db": {Name: "db", HasServers: true, Endpoints: eps(5432)},
		},
	}
	return httpCfg, tcpCfg
}

func TestBuildSnapshotZeroEndpointServicesKeepRoutes(t *testing.T) {
	httpCfg, tcpCfg := healthFlipConfigs(false)
	snap, err := BuildSnapshotForConfigWithTCP("1", httpCfg, tcpCfg, baseTCPCfg())
	if err != nil {
		t.Fatalf("zero-endpoint services must build: %v", err)
	}
	clusters := snap.GetResources(resourcev3.ClusterType)
	endpoints := snap.GetResources(resourcev3.EndpointType)
	for _, name := range []string{model.NamedServiceClusterName("api"), "legacy", model.NamedTCPServiceClusterName("db")} {
		if _, ok := clusters[name]; !ok {
			t.Fatalf("missing cluster %q: %v", name, clusters)
		}
		cla, ok := endpoints[name].(*endpointv3.ClusterLoadAssignment)
		if !ok {
			t.Fatalf("missing CLA %q: %v", name, endpoints)
		}
		for _, loc := range cla.Endpoints {
			if len(loc.LbEndpoints) != 0 {
				t.Fatalf("CLA %q has endpoints: %+v", name, cla.Endpoints)
			}
		}
	}
	rc := snap.GetResources(resourcev3.RouteType)[httpsRouteConfigName].(*routev3.RouteConfiguration)
	routed := map[string]bool{}
	for _, vh := range rc.VirtualHosts {
		for _, r := range vh.Routes {
			if c := r.GetRoute().GetCluster(); c != "" {
				routed[c] = true
			}
		}
	}
	if !routed[model.NamedServiceClusterName("api")] || !routed["legacy"] {
		t.Fatalf("routes to zero-endpoint clusters must be kept, routed clusters: %v", routed)
	}
	if _, ok := snap.GetResources(resourcev3.ListenerType)[tcpListenerNamePrefix+"raw"]; !ok {
		t.Fatal("tcp listener for a zero-endpoint service must be kept")
	}
}

// A container's health flipping only adds/removes endpoints, so only the
// EDS resources may change; clusters, listeners and route configurations
// stay byte-identical.
func TestHealthFlipChangesOnlyEndpoints(t *testing.T) {
	build := func(healthy bool) cachev3.ResourceSnapshot {
		t.Helper()
		httpCfg, tcpCfg := healthFlipConfigs(healthy)
		snap, err := BuildSnapshotForConfigWithTCP("1", httpCfg, tcpCfg, baseTCPCfg())
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}
	up, down := build(true), build(false)
	for _, typ := range []string{resourcev3.ClusterType, resourcev3.ListenerType, resourcev3.RouteType, resourcev3.SecretType} {
		a, b := up.GetResources(typ), down.GetResources(typ)
		if len(a) != len(b) {
			t.Fatalf("%s: %d resources when healthy, %d when unhealthy", typ, len(a), len(b))
		}
		for name, res := range a {
			if !proto.Equal(res, b[name]) {
				t.Errorf("%s %q changed on a health flip", typ, name)
			}
		}
	}
	a, b := up.GetResources(resourcev3.EndpointType), down.GetResources(resourcev3.EndpointType)
	if len(a) != len(b) {
		t.Fatalf("endpoint resource set changed: %d vs %d", len(a), len(b))
	}
	for name, res := range a {
		if proto.Equal(res, b[name]) {
			t.Errorf("CLA %q should differ between healthy and unhealthy", name)
		}
	}
}
