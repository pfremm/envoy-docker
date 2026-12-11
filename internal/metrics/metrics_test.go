package metrics

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestBuildCountersAndHistogram(t *testing.T) {
	m := New()
	m.ObserveBuild(5*time.Millisecond, true)
	m.ObserveBuild(10*time.Millisecond, true)
	m.ObserveBuild(time.Millisecond, false)

	if got := testutil.ToFloat64(m.builds); got != 3 {
		t.Errorf("builds_total = %v, want 3", got)
	}
	if got := testutil.ToFloat64(m.buildFailures); got != 1 {
		t.Errorf("build_failures_total = %v, want 1", got)
	}
	if got := testutil.CollectAndCount(m.buildDuration); got != 1 {
		t.Errorf("histogram series = %d, want 1", got)
	}
	families, err := m.Registry().Gather()
	if err != nil {
		t.Fatal(err)
	}
	var count uint64
	for _, f := range families {
		if f.GetName() == "envoy_cp_snapshot_build_duration_seconds" {
			count = f.GetMetric()[0].GetHistogram().GetSampleCount()
		}
	}
	if count != 3 {
		t.Errorf("histogram sample count = %d, want 3", count)
	}
}

func TestPublishResultsVersionAndTimestamp(t *testing.T) {
	m := New()
	at := time.Unix(1_700_000_000, 0)
	m.ObservePublish("aaaa", true, nil, at)
	m.ObservePublish("aaaa", false, nil, at.Add(time.Minute))
	m.ObservePublish("bbbb", true, nil, at.Add(2*time.Minute))

	if got := testutil.ToFloat64(m.publishes.WithLabelValues("published")); got != 2 {
		t.Errorf("published = %v, want 2", got)
	}
	if got := testutil.ToFloat64(m.publishes.WithLabelValues("unchanged")); got != 1 {
		t.Errorf("unchanged = %v, want 1", got)
	}
	if got := testutil.CollectAndCount(m.snapshotInfo); got != 1 {
		t.Fatalf("snapshot_info series = %d, want exactly 1 after two versions", got)
	}
	if got := testutil.ToFloat64(m.snapshotInfo.WithLabelValues("bbbb")); got != 1 {
		t.Errorf("snapshot_info{version=bbbb} = %v, want 1", got)
	}
	// The unchanged publish does not move the last-publish timestamp.
	if got := testutil.ToFloat64(m.lastPublish); got != float64(at.Add(2*time.Minute).Unix()) {
		t.Errorf("last_publish_timestamp = %v, want %v", got, at.Add(2*time.Minute).Unix())
	}
}

func TestResourcesPerType(t *testing.T) {
	m := New()
	m.ObservePublish("v1", true, map[string]int{
		resourcev3.ClusterType:             3,
		resourcev3.EndpointType:            2,
		resourcev3.ListenerType:            2,
		resourcev3.RouteType:               1,
		"type.googleapis.com/unknown.Type": 7,
	}, time.Now())

	want := map[string]float64{
		"cluster": 3, "endpoint": 2, "listener": 2, "route": 1,
		"secret": 0, "runtime": 0, "scoped_route": 0, "virtual_host": 0, "extension_config": 0, "rate_limit_config": 0,
	}
	if got := testutil.CollectAndCount(m.resources); got != len(want) {
		t.Errorf("snapshot_resources series = %d, want %d (unknown type URLs ignored)", got, len(want))
	}
	for typ, v := range want {
		if got := testutil.ToFloat64(m.resources.WithLabelValues(typ)); got != v {
			t.Errorf("snapshot_resources{type=%q} = %v, want %v", typ, got, v)
		}
	}
}

func TestRoutersGaugesResetBetweenBuilds(t *testing.T) {
	m := New()
	first := &RouterCounts{}
	first.RoutersAccepted(ProtocolHTTP, 4)
	first.RoutersAccepted(ProtocolTCP, 1)
	first.RoutersRejected(SourceDocker, ReasonConflict, 2)
	first.RoutersRejected(SourceStatic, ReasonStaticConfig, 1)
	first.RoutersRejected(SourceDocker, "made_up", 1) // folds into other
	m.ObserveRouters(first)

	if got := testutil.ToFloat64(m.routersAccepted.WithLabelValues("http")); got != 4 {
		t.Errorf("accepted http = %v, want 4", got)
	}
	if got := testutil.ToFloat64(m.routersRejected.WithLabelValues("docker", "conflict")); got != 2 {
		t.Errorf("rejected docker/conflict = %v, want 2", got)
	}
	if got := testutil.ToFloat64(m.routersRejected.WithLabelValues("docker", "other")); got != 1 {
		t.Errorf("rejected docker/other = %v, want 1", got)
	}
	if got := testutil.CollectAndCount(m.routersRejected); got != 3 {
		t.Errorf("rejected series = %d, want 3", got)
	}

	second := &RouterCounts{}
	second.RoutersRejected(SourceDocker, ReasonSSO, 1)
	m.ObserveRouters(second)
	if got := testutil.CollectAndCount(m.routersRejected); got != 1 {
		t.Errorf("rejected series after second build = %d, want 1 (reset)", got)
	}
	if got := testutil.ToFloat64(m.routersRejected.WithLabelValues("docker", "sso")); got != 1 {
		t.Errorf("rejected docker/sso = %v, want 1", got)
	}
	// Accepted gauges are always set, to 0 when the build accepted none.
	if got := testutil.ToFloat64(m.routersAccepted.WithLabelValues("http")); got != 0 {
		t.Errorf("accepted http after second build = %v, want 0", got)
	}
	if got := testutil.CollectAndCount(m.routersAccepted); got != 2 {
		t.Errorf("accepted series = %d, want 2", got)
	}
}

func TestDockerActionNormalisation(t *testing.T) {
	for action, want := range map[string]string{
		"start":                    "start",
		"die":                      "die",
		"health_status: healthy":   "health_status",
		"health_status: unhealthy": "health_status",
		"health_status":            "health_status",
		"exec_start: sh -c true":   "exec_start",
		"some-future-action":       "other",
		"":                         "other",
	} {
		if got := DockerAction(action); got != want {
			t.Errorf("DockerAction(%q) = %q, want %q", action, got, want)
		}
	}

	m := New()
	m.DockerEvent("start")
	m.DockerEvent("health_status: healthy")
	m.DockerEvent("health_status: unhealthy")
	m.DockerEvent("bogus")
	if got := testutil.ToFloat64(m.dockerEvents.WithLabelValues("health_status")); got != 2 {
		t.Errorf("docker_events_total{action=health_status} = %v, want 2", got)
	}
	if got := testutil.ToFloat64(m.dockerEvents.WithLabelValues("other")); got != 1 {
		t.Errorf("docker_events_total{action=other} = %v, want 1", got)
	}
	if got := testutil.CollectAndCount(m.dockerEvents); got != 3 {
		t.Errorf("docker_events_total series = %d, want 3", got)
	}

	at := time.Unix(1_700_000_123, 0)
	m.DockerScanSucceeded(at)
	if got := testutil.ToFloat64(m.dockerLastScan); got != float64(at.Unix()) {
		t.Errorf("last scan = %v, want %v", got, at.Unix())
	}
}

func TestXDSStreamsGauge(t *testing.T) {
	m := New()
	m.XDSStreamOpened("", false)
	m.XDSStreamOpened("", false)
	m.XDSStreamOpened(resourcev3.ClusterType, false)
	m.XDSStreamOpened("", true)
	if got := testutil.ToFloat64(m.xdsStreams.WithLabelValues("ads")); got != 2 {
		t.Errorf("ads = %v, want 2", got)
	}
	if got := testutil.ToFloat64(m.xdsStreams.WithLabelValues("cds")); got != 1 {
		t.Errorf("cds = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.xdsStreams.WithLabelValues("delta_ads")); got != 1 {
		t.Errorf("delta_ads = %v, want 1", got)
	}
	m.XDSStreamClosed("", false)
	m.XDSStreamClosed("", true)
	if got := testutil.ToFloat64(m.xdsStreams.WithLabelValues("ads")); got != 1 {
		t.Errorf("ads after close = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.xdsStreams.WithLabelValues("delta_ads")); got != 0 {
		t.Errorf("delta_ads after close = %v, want 0", got)
	}
	if got := StreamType("type.googleapis.com/some.Unknown", false); got != "other" {
		t.Errorf("StreamType(unknown) = %q, want other", got)
	}
}

func TestNilReceiverIsNoOp(t *testing.T) {
	var m *Metrics
	m.ObserveBuild(time.Second, false)
	m.ObservePublish("v", true, map[string]int{resourcev3.ClusterType: 1}, time.Now())
	m.ObserveRouters(&RouterCounts{})
	m.XDSStreamOpened("", false)
	m.XDSStreamClosed("", false)
	m.DockerEvent("start")
	m.DockerScanSucceeded(time.Now())
	m.StaticConfigReloaded(true)

	var c *RouterCounts
	c.RoutersAccepted(ProtocolHTTP, 1)
	c.RoutersRejected(SourceDocker, ReasonOther, 1)

	New().ObserveRouters(nil)
}

func TestHandlerServesExposition(t *testing.T) {
	m := New()
	m.ObserveBuild(time.Millisecond, true)
	m.ObservePublish("abc123", true, nil, time.Now())
	m.ObserveRouters(&RouterCounts{Rejected: map[Rejection]int{{SourceDocker, ReasonConflict}: 1}})
	m.XDSStreamOpened("", false)
	m.DockerEvent("start")
	m.DockerScanSucceeded(time.Now())
	m.StaticConfigReloaded(false)

	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	for _, name := range []string{
		"envoy_cp_snapshot_builds_total",
		"envoy_cp_snapshot_build_failures_total",
		"envoy_cp_snapshot_build_duration_seconds_bucket",
		`envoy_cp_snapshot_publishes_total{result="published"}`,
		`envoy_cp_snapshot_info{version="abc123"} 1`,
		"envoy_cp_snapshot_last_publish_timestamp_seconds",
		`envoy_cp_snapshot_resources{type="cluster"} 0`,
		`envoy_cp_routers_accepted{protocol="http"}`,
		`envoy_cp_routers_rejected{reason="conflict",source="docker"} 1`,
		`envoy_cp_xds_streams{type="ads"} 1`,
		"envoy_cp_docker_last_successful_scan_timestamp_seconds",
		`envoy_cp_docker_events_total{action="start"} 1`,
		`envoy_cp_static_config_reloads_total{result="failure"} 1`,
		`envoy_cp_static_config_reloads_total{result="success"} 0`,
		"envoy_cp_static_config_last_reload_success 0",
		"go_goroutines",
		"process_",
	} {
		if !strings.Contains(string(body), name) {
			t.Errorf("exposition missing %q", name)
		}
	}
}

func TestXDSAckNackCounters(t *testing.T) {
	m := New()
	// The common types are exported (as 0) before the first ACK.
	if got := testutil.ToFloat64(m.xdsNacks.WithLabelValues("listener")); got != 0 {
		t.Fatalf("pre-created nack series = %v", got)
	}
	m.XDSAck(resourcev3.ClusterType)
	m.XDSAck(resourcev3.ClusterType)
	m.XDSNack(resourcev3.ListenerType)
	m.XDSNack("type.googleapis.com/some.Unknown")
	m.XDSNacking(resourcev3.ListenerType, true)
	m.XDSNacking(resourcev3.RouteType, true)
	m.XDSNacking(resourcev3.RouteType, false)

	for _, c := range []struct {
		name string
		got  float64
		want float64
	}{
		{"ack cluster", testutil.ToFloat64(m.xdsAcks.WithLabelValues("cluster")), 2},
		{"nack listener", testutil.ToFloat64(m.xdsNacks.WithLabelValues("listener")), 1},
		{"nack other", testutil.ToFloat64(m.xdsNacks.WithLabelValues("other")), 1},
		{"nacked listener", testutil.ToFloat64(m.xdsNacking.WithLabelValues("listener")), 1},
		{"nacked route", testutil.ToFloat64(m.xdsNacking.WithLabelValues("route")), 0},
	} {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}

	expected := `
# HELP envoy_cp_xds_nack_total Responses Envoy rejected (NACKed), by resource type.
# TYPE envoy_cp_xds_nack_total counter
envoy_cp_xds_nack_total{type="cluster"} 0
envoy_cp_xds_nack_total{type="endpoint"} 0
envoy_cp_xds_nack_total{type="listener"} 1
envoy_cp_xds_nack_total{type="other"} 1
envoy_cp_xds_nack_total{type="route"} 0
envoy_cp_xds_nack_total{type="secret"} 0
`
	if err := testutil.GatherAndCompare(m.Registry(), strings.NewReader(expected), "envoy_cp_xds_nack_total"); err != nil {
		t.Fatal(err)
	}

	var nilM *Metrics
	nilM.XDSAck(resourcev3.ClusterType)
	nilM.XDSNack(resourcev3.ClusterType)
	nilM.XDSNacking(resourcev3.ClusterType, true)
}

func TestResourceType(t *testing.T) {
	for url, want := range map[string]string{
		resourcev3.ClusterType:  "cluster",
		resourcev3.ListenerType: "listener",
		resourcev3.SecretType:   "secret",
		resourcev3.RuntimeType:  "runtime",
		"":                      "other",
		"node-id-ish":           "other",
	} {
		if got := ResourceType(url); got != want {
			t.Errorf("ResourceType(%q) = %q, want %q", url, got, want)
		}
	}
}

func TestStaticConfigReloads(t *testing.T) {
	m := New()
	// Both results are exported (as 0), and the gauge starts at 1: startup
	// exits on a broken file.
	for _, r := range []string{"success", "failure"} {
		if got := testutil.ToFloat64(m.staticReloads.WithLabelValues(r)); got != 0 {
			t.Errorf("pre-created %s series = %v, want 0", r, got)
		}
	}
	if got := testutil.ToFloat64(m.staticLastReloadSuccess); got != 1 {
		t.Errorf("initial last_reload_success = %v, want 1", got)
	}

	m.StaticConfigReloaded(true)
	m.StaticConfigReloaded(false)
	m.StaticConfigReloaded(false)
	if got := testutil.ToFloat64(m.staticLastReloadSuccess); got != 0 {
		t.Errorf("last_reload_success after a failure = %v, want 0", got)
	}
	m.StaticConfigReloaded(true)

	if got := testutil.ToFloat64(m.staticReloads.WithLabelValues("success")); got != 2 {
		t.Errorf("reloads{success} = %v, want 2", got)
	}
	if got := testutil.ToFloat64(m.staticReloads.WithLabelValues("failure")); got != 2 {
		t.Errorf("reloads{failure} = %v, want 2", got)
	}
	if got := testutil.ToFloat64(m.staticLastReloadSuccess); got != 1 {
		t.Errorf("last_reload_success after recovery = %v, want 1", got)
	}
}
