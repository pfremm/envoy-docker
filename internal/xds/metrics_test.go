package xds

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoverygrpc "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/rule"
)

// gaugeValue returns the value of the series of family name whose labels
// include every pair in labels, and whether it exists.
func gaugeValue(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) (float64, bool) {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
	next:
		for _, m := range f.GetMetric() {
			have := map[string]string{}
			for _, lp := range m.GetLabel() {
				have[lp.GetName()] = lp.GetValue()
			}
			for k, v := range labels {
				if have[k] != v {
					continue next
				}
			}
			return m.GetGauge().GetValue(), true
		}
	}
	return 0, false
}

func waitForGauge(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string, want float64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, _ := gaugeValue(t, reg, name, labels)
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s%v = %v, want %v", name, labels, got, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCallbacksTrackADSStreams(t *testing.T) {
	m := metrics.New()
	s := NewServerWithCallbacks(slog.New(slog.NewTextHandler(io.Discard, nil)), NewCallbacks(nil, m, m))
	snap, err := cachev3.NewSnapshot("1", map[resourcev3.Type][]types.Resource{resourcev3.ClusterType: {}})
	if err != nil {
		t.Fatalf("new snapshot: %v", err)
	}
	if err := s.SetSnapshot(context.Background(), snap); err != nil {
		t.Fatalf("set snapshot: %v", err)
	}
	addr, serveErrCh := startTestServer(t, s)
	defer assertStopsWithin(t, s, serveErrCh, 200*time.Millisecond, 2*time.Second)

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	ads := map[string]string{"type": "ads"}
	if got, _ := gaugeValue(t, m.Registry(), "envoy_cp_xds_streams", ads); got != 0 {
		t.Fatalf("streams before connecting = %v, want 0", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	stream, err := discoverygrpc.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(ctx)
	if err != nil {
		t.Fatalf("open ADS stream: %v", err)
	}
	if err := stream.Send(&discoverygrpc.DiscoveryRequest{
		Node:    &corev3.Node{Id: "test-envoy"},
		TypeUrl: resourcev3.ClusterType,
	}); err != nil {
		t.Fatalf("send discovery request: %v", err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatalf("recv: %v", err)
	}
	waitForGauge(t, m.Registry(), "envoy_cp_xds_streams", ads, 1)

	cancel()
	waitForGauge(t, m.Registry(), "envoy_cp_xds_streams", ads, 0)
}

func TestCallbacksNilObserverIsNoOp(t *testing.T) {
	var nilCallbacks *Callbacks
	for _, c := range []*Callbacks{NewCallbacks(nil, nil, nil), nilCallbacks} {
		if err := c.OnStreamOpen(context.Background(), 1, ""); err != nil {
			t.Fatal(err)
		}
		c.OnStreamClosed(1, nil)
		if err := c.OnDeltaStreamOpen(context.Background(), 1, ""); err != nil {
			t.Fatal(err)
		}
		c.OnDeltaStreamClosed(1, nil)
		if err := c.OnStreamRequest(1, &discoverygrpc.DiscoveryRequest{}); err != nil {
			t.Fatal(err)
		}
		if err := c.OnStreamDeltaRequest(1, &discoverygrpc.DeltaDiscoveryRequest{}); err != nil {
			t.Fatal(err)
		}
	}
}

// metricsFixture returns a fresh (the build mutates its input) HTTP and TCP
// configuration with one router per rejection path, plus the build Config.
func metricsFixture() (model.HTTPConfiguration, model.TCPConfiguration, Config) {
	clientIP, err := rule.Parse("Host(ip.example.com) && ClientIP(10.0.0.0/8)")
	if err != nil {
		panic(err)
	}
	httpCfg := model.HTTPConfiguration{
		Routes: map[string]model.Route{
			// Served.
			"app":  legacyRoute("app", "10.0.0.1"),
			"fa-a": legacyRoute("fa-a", "10.0.0.2", forwardAuth("auth", "http://auth-a:9000")),
			// conflict: forwardauth tie, fa-a sorts first and wins.
			"fa-b": legacyRoute("fa-b", "10.0.0.3", forwardAuth("auth", "http://auth-b:9000")),
			// conflict: router name "app" already claimed by subdomain app.
			"dup": {Subdomain: "dup", RouterName: "app", Source: model.SourceDocker, Endpoints: []model.Endpoint{{Address: "10.0.0.4", Port: 80}}},
			// sso: no SSO_CONFIG_PATH configured.
			"secure": {Subdomain: "secure", RouterName: "secure", Source: model.SourceDocker, SSOProfile: "corp", Endpoints: []model.Endpoint{{Address: "10.0.0.5", Port: 80}}},
			"static": {Subdomain: "static", Source: model.SourceStatic, SSOProfile: "corp", Endpoints: []model.Endpoint{{Address: "10.0.0.6", Port: 80}}},
			// unknown_entrypoint.
			"lost": {Subdomain: "lost", RouterName: "lost", Source: model.SourceDocker, Entrypoints: []string{"nowhere"}, Endpoints: []model.Endpoint{{Address: "10.0.0.7", Port: 80}}},
			// invalid_reference: unknown middleware.
			"ref": {Subdomain: "ref", RouterName: "ref", Source: model.SourceDocker, MiddlewareNames: []string{"missing"}, Endpoints: []model.Endpoint{{Address: "10.0.0.8", Port: 80}}},
			// invalid_rule: ClientIP cannot be translated.
			"ip": {Subdomain: "ip", RouterName: "ip", Source: model.SourceDocker, Rule: clientIP, RuleExpr: "Host(ip.example.com) && ClientIP(10.0.0.0/8)", Endpoints: []model.Endpoint{{Address: "10.0.0.9", Port: 80}}},
		},
	}
	sni := model.Rule{Node: model.AtomNode(model.NewSNI("*"))}
	tcpCfg := model.TCPConfiguration{
		Routers: map[string]model.TCPRouter{
			"db":     {Name: "db", Rule: sni, RuleExpr: "HostSNI(*)", ServiceName: "db", Entrypoints: []string{"raw"}},
			"db2":    {Name: "db2", Rule: sni, RuleExpr: "HostSNI(*)", ServiceName: "db", Entrypoints: []string{"raw"}},
			"remote": {Name: "remote", Rule: sni, RuleExpr: "HostSNI(*)", ServiceName: "db", Entrypoints: []string{"elsewhere"}},
		},
		Services: map[string]model.TCPService{"db": {Name: "db", HasServers: true, Endpoints: []model.Endpoint{{Address: "10.0.1.1", Port: 5432}}}},
	}
	cfg, _ := rejectTestConfig()
	cfg.TCPEntrypoints = map[string]uint32{"raw": 5432}
	return httpCfg, tcpCfg, cfg
}

func TestBuildReportsRouterRejections(t *testing.T) {
	httpCfg, tcpCfg, cfg := metricsFixture()
	counts := &metrics.RouterCounts{}
	cfg.Routers = counts
	if _, err := BuildSnapshotForConfigWithTCP("", httpCfg, tcpCfg, cfg); err != nil {
		t.Fatalf("build: %v", err)
	}

	wantAccepted := map[metrics.Protocol]int{metrics.ProtocolHTTP: 2, metrics.ProtocolTCP: 1}
	for p, n := range wantAccepted {
		if counts.Accepted[p] != n {
			t.Errorf("accepted %s = %d, want %d", p, counts.Accepted[p], n)
		}
	}
	wantRejected := map[metrics.Rejection]int{
		{Source: metrics.SourceDocker, Reason: metrics.ReasonConflict}:          3, // fa-b, dup, db2 (overlapping SNI)
		{Source: metrics.SourceDocker, Reason: metrics.ReasonSSO}:               1,
		{Source: metrics.SourceStatic, Reason: metrics.ReasonSSO}:               1,
		{Source: metrics.SourceDocker, Reason: metrics.ReasonUnknownEntrypoint}: 2, // lost, remote
		{Source: metrics.SourceDocker, Reason: metrics.ReasonInvalidReference}:  1,
		{Source: metrics.SourceDocker, Reason: metrics.ReasonInvalidRule}:       1,
	}
	if len(counts.Rejected) != len(wantRejected) {
		t.Errorf("rejected = %v, want %v", counts.Rejected, wantRejected)
	}
	for k, n := range wantRejected {
		if counts.Rejected[k] != n {
			t.Errorf("rejected %s/%s = %d, want %d (all: %v)", k.Source, k.Reason, counts.Rejected[k], n, counts.Rejected)
		}
	}

	// The legacy build path reports the same HTTP classes.
	legacy := &metrics.RouterCounts{}
	httpCfg, _, cfg = metricsFixture()
	cfg.Routers = legacy
	delete(httpCfg.Routes, "ref") // the legacy path has no middleware references
	if _, err := BuildSnapshotWithLogger("", httpCfg.Routes, cfg, nil); err != nil {
		t.Fatalf("legacy build: %v", err)
	}
	if legacy.Accepted[metrics.ProtocolHTTP] != 2 ||
		legacy.Rejected[metrics.Rejection{Source: metrics.SourceDocker, Reason: metrics.ReasonConflict}] != 2 ||
		legacy.Rejected[metrics.Rejection{Source: metrics.SourceDocker, Reason: metrics.ReasonUnknownEntrypoint}] != 1 ||
		legacy.Rejected[metrics.Rejection{Source: metrics.SourceStatic, Reason: metrics.ReasonSSO}] != 1 {
		t.Errorf("legacy path counts = %+v", legacy)
	}
}

func TestBuildWithRouterObserverIsIdentical(t *testing.T) {
	httpCfg, tcpCfg, cfg := metricsFixture()
	without, err := BuildSnapshotForConfigWithTCP("", httpCfg, tcpCfg, cfg)
	if err != nil {
		t.Fatalf("build without observer: %v", err)
	}
	httpCfg, tcpCfg, cfg = metricsFixture()
	cfg.Routers = &metrics.RouterCounts{}
	with, err := BuildSnapshotForConfigWithTCP("", httpCfg, tcpCfg, cfg)
	if err != nil {
		t.Fatalf("build with observer: %v", err)
	}
	v1, err := SnapshotVersion(without)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := SnapshotVersion(with)
	if err != nil {
		t.Fatal(err)
	}
	if v1 != v2 {
		t.Fatalf("snapshot content differs with a router observer: %s vs %s", v1, v2)
	}
}

func TestMergeObservedReportsCollisions(t *testing.T) {
	counts := &metrics.RouterCounts{}
	docker := map[string]model.Route{
		"app":   {Subdomain: "app", Source: model.SourceDocker},
		"other": {Subdomain: "other", Source: model.SourceDocker},
	}
	static := map[string]model.Route{"app": {Subdomain: "app", Source: model.SourceStatic}}
	merged := MergeObserved(docker, static, slog.New(slog.NewTextHandler(io.Discard, nil)), counts)
	if len(merged) != 2 || merged["app"].Source != model.SourceStatic {
		t.Fatalf("merged = %+v", merged)
	}
	if got := counts.Rejected[metrics.Rejection{Source: metrics.SourceDocker, Reason: metrics.ReasonConflict}]; got != 1 {
		t.Fatalf("docker/conflict = %d, want 1", got)
	}
}

func TestResourceCounts(t *testing.T) {
	httpCfg, tcpCfg, cfg := metricsFixture()
	snap, err := BuildSnapshotForConfigWithTCP("", httpCfg, tcpCfg, cfg)
	if err != nil {
		t.Fatal(err)
	}
	counts := ResourceCounts(snap)
	for _, typeURL := range []string{resourcev3.ClusterType, resourcev3.EndpointType, resourcev3.ListenerType, resourcev3.RouteType} {
		if counts[typeURL] != len(snap.GetResources(typeURL)) || counts[typeURL] == 0 {
			t.Errorf("%s = %d, want %d (non-zero)", typeURL, counts[typeURL], len(snap.GetResources(typeURL)))
		}
	}
	if n, ok := counts[resourcev3.SecretType]; !ok || n != 0 {
		t.Errorf("secret count = %d (present %v), want 0 and present", n, ok)
	}
}
