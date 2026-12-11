package xds

import (
	"strings"
	"testing"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	tracev3 "github.com/envoyproxy/go-control-plane/envoy/config/trace/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	upstreamhttpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/proto"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/tracing"
)

func boolPtr(v bool) *bool { return &v }

// tracingConfig is frontDoorConfig (default + "admin" entrypoints) with an
// SSO profile, so the HTTPS connection managers include the SSO filters.
func tracingConfig(t *testing.T, tr *tracing.Settings) Config {
	t.Helper()
	cfg := frontDoorConfig(nil)
	cfg.SSO = testSSOConfig(t, "nas")
	cfg.Tracing = tr
	return cfg
}

// tracingRoutes is frontDoorRoutes plus an SSO router and one router per
// .tracing hook combination.
func tracingRoutes() model.HTTPConfiguration {
	routes := frontDoorRoutes()
	routes.Routes["app"] = ssoRoute("app", "nas")
	for name, tc := range map[string]*model.TracingConfig{
		"forced": {Enabled: boolPtr(true), OperationName: "forced-span"},
		"quiet":  {Enabled: boolPtr(false)},
		"named":  {OperationName: "named-span"},
	} {
		r := ssoRoute(name, "")
		r.Tracing = tc
		routes.Routes[name] = r
	}
	return routes
}

func endpointTracing(endpoint string) *tracing.Settings {
	return &tracing.Settings{Endpoint: endpoint, ServiceName: "edge", Sampling: 12.5}
}

// TestTracingOnEveryHTTPSHCM checks every HTTPS connection manager (the
// default listener, the "admin" entrypoint, both carrying the SSO filters)
// gets the OpenTelemetry provider and the default sampling, and the
// plain-HTTP redirect listener none.
func TestTracingOnEveryHTTPSHCM(t *testing.T) {
	for _, tc := range []struct {
		name        string
		settings    *tracing.Settings
		wantCluster string
	}{
		{"endpoint", endpointTracing("otel-collector:4317"), tracing.CollectorClusterName},
		{"cluster", &tracing.Settings{Cluster: "otel_tls", ServiceName: "edge", Sampling: 12.5}, "otel_tls"},
	} {
		for builder, snap := range buildBoth(t, tracingRoutes(), tracingConfig(t, tc.settings)) {
			for _, name := range []string{httpsListenerName, httpsListenerName + "__admin"} {
				hcm := listenerHCM(t, snap, name)
				if !hasFilter(hcm, "envoy.filters.http.oauth2.nas") {
					t.Fatalf("%s %s %s: SSO filters missing", tc.name, builder, name)
				}
				tr := hcm.GetTracing()
				if tr == nil {
					t.Fatalf("%s %s %s: no tracing", tc.name, builder, name)
				}
				if tr.GetProvider().GetName() != "envoy.tracers.opentelemetry" {
					t.Errorf("%s %s %s: provider %q", tc.name, builder, name, tr.GetProvider().GetName())
				}
				var otel tracev3.OpenTelemetryConfig
				unmarshalAny(t, tr.GetProvider().GetTypedConfig(), &otel)
				if got := otel.GetGrpcService().GetEnvoyGrpc().GetClusterName(); got != tc.wantCluster {
					t.Errorf("%s %s %s: collector cluster %q, want %q", tc.name, builder, name, got, tc.wantCluster)
				}
				if otel.ServiceName != "edge" {
					t.Errorf("%s %s %s: service name %q", tc.name, builder, name, otel.ServiceName)
				}
				if tr.GetRandomSampling().GetValue() != 12.5 || tr.ClientSampling != nil || tr.OverallSampling != nil {
					t.Errorf("%s %s %s: sampling random=%v client=%v overall=%v", tc.name, builder, name,
						tr.GetRandomSampling(), tr.ClientSampling, tr.OverallSampling)
				}
				if hcm.GenerateRequestId != nil && !hcm.GenerateRequestId.GetValue() {
					t.Errorf("%s %s %s: request id generation disabled", tc.name, builder, name)
				}
				if err := hcm.ValidateAll(); err != nil {
					t.Errorf("%s %s %s: HCM fails proto validation: %v", tc.name, builder, name, err)
				}
			}
			if tr := listenerHCM(t, snap, httpListenerName).GetTracing(); tr != nil {
				t.Errorf("%s %s: redirect listener has tracing %v", tc.name, builder, tr)
			}
		}
	}
}

func hasFilter(hcm *hcmv3.HttpConnectionManager, name string) bool {
	for _, f := range hcm.HttpFilters {
		if f.Name == name {
			return true
		}
	}
	return false
}

func TestTracingCollectorCluster(t *testing.T) {
	for _, tc := range []struct {
		endpoint string
		wantType clusterv3.Cluster_DiscoveryType
		wantHost string
	}{
		{"otel-collector:4317", clusterv3.Cluster_STRICT_DNS, "otel-collector"},
		{"10.0.0.5:4317", clusterv3.Cluster_STATIC, "10.0.0.5"},
		{"[::1]:4317", clusterv3.Cluster_STATIC, "::1"},
	} {
		for builder, snap := range buildBoth(t, tracingRoutes(), tracingConfig(t, endpointTracing(tc.endpoint))) {
			c, ok := snap.GetResources(resourcev3.ClusterType)[tracing.CollectorClusterName].(*clusterv3.Cluster)
			if !ok {
				t.Fatalf("%s %s: no %s cluster", tc.endpoint, builder, tracing.CollectorClusterName)
			}
			if c.GetType() != tc.wantType || c.GetConnectTimeout().AsDuration().Seconds() != 1 || c.TransportSocket != nil {
				t.Errorf("%s %s: type=%v connect_timeout=%v transport_socket=%v", tc.endpoint, builder, c.GetType(), c.GetConnectTimeout(), c.TransportSocket)
			}
			var opts upstreamhttpv3.HttpProtocolOptions
			unmarshalAny(t, c.TypedExtensionProtocolOptions[httpProtocolOptionsName], &opts)
			if opts.GetExplicitHttpConfig().GetHttp2ProtocolOptions() == nil {
				t.Errorf("%s %s: collector cluster is not HTTP/2: %v", tc.endpoint, builder, &opts)
			}
			sa := c.GetLoadAssignment().GetEndpoints()[0].GetLbEndpoints()[0].GetEndpoint().GetAddress().GetSocketAddress()
			if sa.GetAddress() != tc.wantHost || sa.GetPortValue() != 4317 {
				t.Errorf("%s %s: endpoint %v", tc.endpoint, builder, sa)
			}
			if err := c.ValidateAll(); err != nil {
				t.Errorf("%s %s: cluster fails proto validation: %v", tc.endpoint, builder, err)
			}
		}
	}
}

func TestTracingBootstrapClusterGeneratesNone(t *testing.T) {
	without := buildBoth(t, tracingRoutes(), tracingConfig(t, nil))
	with := buildBoth(t, tracingRoutes(), tracingConfig(t, &tracing.Settings{Cluster: "otel_tls", ServiceName: "envoy", Sampling: 100}))
	for builder, snap := range with {
		got, want := snap.GetResources(resourcev3.ClusterType), without[builder].GetResources(resourcev3.ClusterType)
		if len(got) != len(want) {
			t.Errorf("%s: %d clusters, want %d (no generated collector)", builder, len(got), len(want))
		}
		if _, ok := got["otel_tls"]; ok {
			t.Errorf("%s: generated the bootstrap's collector cluster", builder)
		}
	}
}

// TestTracingDisabledUnchanged: tracing off (nil or the defaults) builds
// exactly the snapshot of a config without the field.
func TestTracingDisabledUnchanged(t *testing.T) {
	cfg := tracingConfig(t, nil)
	base := buildBoth(t, tracingRoutes(), cfg)
	defaults := tracing.Defaults()
	cfg.Tracing = &defaults
	off := buildBoth(t, tracingRoutes(), cfg)
	for builder, snap := range base {
		a, err := SnapshotVersion(snap)
		if err != nil {
			t.Fatal(err)
		}
		b, err := SnapshotVersion(off[builder])
		if err != nil {
			t.Fatal(err)
		}
		if a != b {
			t.Errorf("%s: snapshot version %s with default tracing, %s without", builder, b, a)
		}
		for _, name := range []string{httpsListenerName, httpsListenerName + "__admin", httpListenerName} {
			if tr := listenerHCM(t, snap, name).GetTracing(); tr != nil {
				t.Errorf("%s %s: tracing %v while off", builder, name, tr)
			}
		}
		if _, ok := snap.GetResources(resourcev3.ClusterType)[tracing.CollectorClusterName]; ok {
			t.Errorf("%s: collector cluster generated while off", builder)
		}
		// Only an operation name: no sampling field is emitted.
		if tr := routesByName(httpsRouteConfig(t, snap))["named"].GetTracing(); tr.GetOperation() != "named-span" ||
			tr.RandomSampling != nil || tr.ClientSampling != nil || tr.OverallSampling != nil {
			t.Errorf("%s: operationname-only route tracing %v while off", builder, tr)
		}
	}
}

func TestTracingRouteOverrides(t *testing.T) {
	hundred := &typev3.FractionalPercent{Numerator: 100, Denominator: typev3.FractionalPercent_HUNDRED}
	zero := &typev3.FractionalPercent{Numerator: 0, Denominator: typev3.FractionalPercent_HUNDRED}
	want := map[string]*routev3.Tracing{
		"forced": {Operation: "forced-span", ClientSampling: hundred, RandomSampling: hundred, OverallSampling: hundred},
		"quiet":  {ClientSampling: zero, RandomSampling: zero, OverallSampling: zero},
		// 12.5% of TRACING_SAMPLING, per ten thousand.
		"named": {Operation: "named-span", RandomSampling: &typev3.FractionalPercent{Numerator: 1250, Denominator: typev3.FractionalPercent_TEN_THOUSAND}},
		"www":   nil,
	}
	for builder, snap := range buildBoth(t, tracingRoutes(), tracingConfig(t, endpointTracing("otel-collector:4317"))) {
		routes := routesByName(httpsRouteConfig(t, snap))
		for name, w := range want {
			if got := routes[name].GetTracing(); !proto.Equal(got, w) {
				t.Errorf("%s %s: route tracing %v, want %v", builder, name, got, w)
			}
		}
	}
}

// TestTracingVersionTracksSettings: the snapshot version changes with
// every tracing setting and is stable for the same settings.
func TestTracingVersionTracksSettings(t *testing.T) {
	version := func(tr *tracing.Settings) string {
		t.Helper()
		snap, err := BuildSnapshotForConfig("1", tracingRoutes(), tracingConfig(t, tr))
		if err != nil {
			t.Fatal(err)
		}
		v, err := SnapshotVersion(snap)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	base := endpointTracing("otel-collector:4317")
	v := version(base)
	for i := 0; i < 5; i++ {
		if got := version(endpointTracing("otel-collector:4317")); got != v {
			t.Fatalf("snapshot version not stable: %s != %s", got, v)
		}
	}
	seen := map[string]string{v: "base"}
	for name, tr := range map[string]*tracing.Settings{
		"off":      nil,
		"endpoint": endpointTracing("otel-collector:4318"),
		"cluster":  {Cluster: "otel_tls", ServiceName: "edge", Sampling: 12.5},
		"service":  {Endpoint: base.Endpoint, ServiceName: "other", Sampling: 12.5},
		"sampling": {Endpoint: base.Endpoint, ServiceName: "edge", Sampling: 50},
	} {
		got := version(tr)
		if prior, dup := seen[got]; dup {
			t.Errorf("%s: same snapshot version as %s", name, prior)
		}
		seen[got] = name
	}
}

func TestTracingRejectsInvalidSettings(t *testing.T) {
	for _, bad := range []tracing.Settings{
		{Endpoint: "otel:4317", Cluster: "otel", ServiceName: "envoy", Sampling: 100},
		{Endpoint: "otel", ServiceName: "envoy", Sampling: 100},
		{Cluster: "otel", ServiceName: "envoy", Sampling: 101},
	} {
		if _, err := BuildSnapshotForConfig("1", tracingRoutes(), tracingConfig(t, &bad)); err == nil || !strings.Contains(err.Error(), "tracing") {
			t.Errorf("%+v: BuildSnapshotForConfig err = %v, want a tracing settings error", bad, err)
		}
		if _, err := BuildSnapshot("1", tracingRoutes().Routes, tracingConfig(t, &bad)); err == nil {
			t.Errorf("%+v: BuildSnapshot accepted invalid tracing settings", bad)
		}
	}
}

// TestTracingReservesCollectorClusterName: a router whose cluster would be
// named like the generated collector cluster is rejected while that cluster
// is generated, and served otherwise.
func TestTracingReservesCollectorClusterName(t *testing.T) {
	routes := tracingRoutes()
	routes.Routes[tracing.CollectorClusterName] = ssoRoute(tracing.CollectorClusterName, "")
	for builder, snap := range buildBoth(t, routes, tracingConfig(t, endpointTracing("otel-collector:4317"))) {
		c := snap.GetResources(resourcev3.ClusterType)[tracing.CollectorClusterName].(*clusterv3.Cluster)
		if c.GetLoadAssignment().GetEndpoints()[0].GetLbEndpoints()[0].GetEndpoint().GetAddress().GetSocketAddress().GetAddress() != "otel-collector" {
			t.Errorf("%s: collector cluster hijacked: %v", builder, c)
		}
		if _, ok := routesByName(httpsRouteConfig(t, snap))[tracing.CollectorClusterName]; ok {
			t.Errorf("%s: router with the reserved cluster name served", builder)
		}
	}
	for builder, snap := range buildBoth(t, routes, tracingConfig(t, &tracing.Settings{Cluster: "otel_tls", ServiceName: "envoy", Sampling: 100})) {
		if _, ok := snap.GetResources(resourcev3.ClusterType)[tracing.CollectorClusterName]; !ok {
			t.Errorf("%s: router cluster missing while the collector cluster is not generated", builder)
		}
	}
}
