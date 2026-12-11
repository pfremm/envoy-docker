// Package metrics exposes the control plane's Prometheus metrics: snapshot
// builds and publishes, accepted/rejected routers, connected xDS streams,
// Envoy ACKs/NACKs, docker event/scan activity and static routes file
// reloads.
//
// Every label value comes from a small fixed set defined here (reason
// classes, resource types, stream types, docker actions): never a router,
// container, host name, Envoy node ID or error string, so the series count stays bounded
// and nothing operator- or label-derived leaks through /metrics.
//
// Lower packages (xds, dockerwatch, staticconfig) declare tiny observer interfaces that
// *Metrics satisfies, and import this package only for its label constants;
// this package imports nothing from the rest of the module. Every recording
// method is nil-receiver safe, so callers pass a nil *Metrics when metrics
// are disabled.
package metrics

import (
	"net/http"
	"sort"
	"strings"
	"time"

	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const namespace = "envoy_cp"

// Protocol is the routers_accepted protocol label.
type Protocol string

const (
	ProtocolHTTP Protocol = "http"
	ProtocolTCP  Protocol = "tcp"
)

// Source is the routers_rejected source label: where the rejected router
// was declared.
type Source string

const (
	SourceDocker Source = "docker"
	SourceStatic Source = "static"
)

// Reason is the routers_rejected reason label: the class of problem that
// made the control plane drop a router. The classes are deliberately coarse;
// the log line for the same rejection carries the full detail.
type Reason string

const (
	// ReasonInvalidLabel: a router (or its whole container) whose own
	// labels do not parse or validate (bad port/priority/duration/bool,
	// missing subdomain, invalid middleware chain, invalid TCP router).
	ReasonInvalidLabel Reason = "invalid_label"
	// ReasonInvalidReference: a router referencing an unknown or invalid
	// service or middleware.
	ReasonInvalidReference Reason = "invalid_reference"
	// ReasonInvalidRule: a rule expression that does not parse, or cannot
	// be translated to an Envoy route match.
	ReasonInvalidRule Reason = "invalid_rule"
	// ReasonConflict: a router losing a conflict with another router
	// (duplicate router name, subdomain collision with a static route,
	// replica disagreement, conflicting forwardauth/ipstrategy settings,
	// recursive errors middleware, overlapping TCP SNI match).
	ReasonConflict Reason = "conflict"
	// ReasonSSO: a router whose sso profile cannot be applied.
	ReasonSSO Reason = "sso"
	// ReasonPlugin: a router whose plugin middleware cannot be applied (the
	// plugin is not declared in the catalog, is invalid there, or the
	// catalog is not configured or failed to load).
	ReasonPlugin Reason = "plugin"
	// ReasonUnknownEntrypoint: a router served on no configured entrypoint.
	ReasonUnknownEntrypoint Reason = "unknown_entrypoint"
	// ReasonStaticConfig: a static-config router rejected by
	// staticconfig.Load (invalid protocol, tls block or sso value).
	ReasonStaticConfig Reason = "static_config"
	// ReasonOther: anything else (e.g. a container IP that cannot be
	// resolved yet).
	ReasonOther Reason = "other"
)

var knownReasons = map[Reason]bool{
	ReasonInvalidLabel: true, ReasonInvalidReference: true, ReasonInvalidRule: true, ReasonConflict: true,
	ReasonSSO: true, ReasonPlugin: true, ReasonUnknownEntrypoint: true, ReasonStaticConfig: true, ReasonOther: true,
}

// Rejection is one routers_rejected series.
type Rejection struct {
	Source Source
	Reason Reason
}

// RouterCounts tallies the routers one snapshot build accepted and rejected.
// It satisfies xds.RouterObserver; the zero value is ready to use, and a nil
// *RouterCounts ignores everything.
type RouterCounts struct {
	Accepted map[Protocol]int
	Rejected map[Rejection]int
}

// RoutersAccepted adds n accepted routers of the given protocol.
func (c *RouterCounts) RoutersAccepted(p Protocol, n int) {
	if c == nil {
		return
	}
	if c.Accepted == nil {
		c.Accepted = map[Protocol]int{}
	}
	c.Accepted[p] += n
}

// RoutersRejected adds n routers rejected from source for reason. An
// unknown source or reason is folded into docker / other, keeping the label
// set bounded.
func (c *RouterCounts) RoutersRejected(source Source, reason Reason, n int) {
	if c == nil || n <= 0 {
		return
	}
	if source != SourceStatic {
		source = SourceDocker
	}
	if !knownReasons[reason] {
		reason = ReasonOther
	}
	if c.Rejected == nil {
		c.Rejected = map[Rejection]int{}
	}
	c.Rejected[Rejection{source, reason}] += n
}

// resourceTypes maps every snapshot resource type URL to its short
// snapshot_resources type label, in a fixed order.
var resourceTypes = []struct{ url, name string }{
	{resourcev3.ClusterType, "cluster"},
	{resourcev3.EndpointType, "endpoint"},
	{resourcev3.ListenerType, "listener"},
	{resourcev3.RouteType, "route"},
	{resourcev3.ScopedRouteType, "scoped_route"},
	{resourcev3.VirtualHostType, "virtual_host"},
	{resourcev3.SecretType, "secret"},
	{resourcev3.RuntimeType, "runtime"},
	{resourcev3.ExtensionConfigType, "extension_config"},
	{resourcev3.RateLimitConfigType, "rate_limit_config"},
}

// ResourceType returns the bounded short type label (as in
// snapshot_resources: "cluster", "listener", ...) for an xDS resource type
// URL; an unrecognised type URL is "other".
func ResourceType(typeURL string) string {
	for _, rt := range resourceTypes {
		if rt.url == typeURL {
			return rt.name
		}
	}
	return "other"
}

// streamTypes maps an xDS type URL to its short xds_streams label.
var streamTypes = map[string]string{
	resourcev3.AnyType:             "ads",
	resourcev3.ClusterType:         "cds",
	resourcev3.EndpointType:        "eds",
	resourcev3.ListenerType:        "lds",
	resourcev3.RouteType:           "rds",
	resourcev3.ScopedRouteType:     "srds",
	resourcev3.VirtualHostType:     "vhds",
	resourcev3.SecretType:          "sds",
	resourcev3.RuntimeType:         "rtds",
	resourcev3.ExtensionConfigType: "ecds",
}

// StreamType returns the bounded xds_streams label for a stream opened with
// typeURL ("" is an aggregated ADS stream); delta streams get a "delta_"
// prefix. An unrecognised type URL is "other".
func StreamType(typeURL string, delta bool) string {
	name, ok := streamTypes[typeURL]
	if !ok {
		name = "other"
	}
	if delta {
		return "delta_" + name
	}
	return name
}

// dockerActions are the docker event actions counted under their own
// docker_events_total action label; anything else counts as "other".
var dockerActions = map[string]bool{
	"attach": true, "commit": true, "connect": true, "copy": true, "create": true,
	"destroy": true, "detach": true, "die": true, "disconnect": true,
	"exec_create": true, "exec_detach": true, "exec_die": true, "exec_start": true,
	"export": true, "health_status": true, "kill": true, "oom": true, "pause": true,
	"rename": true, "resize": true, "restart": true, "start": true, "stop": true,
	"top": true, "unpause": true, "update": true,
}

// DockerAction normalises a docker event action to its bounded label:
// a ": <detail>" suffix is dropped ("health_status: healthy" is
// "health_status") and any action outside the known set is "other".
func DockerAction(action string) string {
	a, _, _ := strings.Cut(action, ":")
	a = strings.TrimSpace(a)
	if dockerActions[a] {
		return a
	}
	return "other"
}

// Metrics owns a private registry (never the global default one) holding
// every control-plane metric.
type Metrics struct {
	registry *prometheus.Registry

	builds        prometheus.Counter
	buildFailures prometheus.Counter
	buildDuration prometheus.Histogram
	publishes     *prometheus.CounterVec
	snapshotInfo  *prometheus.GaugeVec
	lastPublish   prometheus.Gauge
	resources     *prometheus.GaugeVec

	routersAccepted *prometheus.GaugeVec
	routersRejected *prometheus.GaugeVec

	xdsStreams *prometheus.GaugeVec

	xdsAcks    *prometheus.CounterVec
	xdsNacks   *prometheus.CounterVec
	xdsNacking *prometheus.GaugeVec

	dockerLastScan prometheus.Gauge
	dockerEvents   *prometheus.CounterVec

	staticReloads           *prometheus.CounterVec
	staticLastReloadSuccess prometheus.Gauge
}

// New creates a Metrics with its own registry holding the Go runtime and
// process collectors plus every control-plane metric.
func New() *Metrics {
	m := &Metrics{
		registry: prometheus.NewRegistry(),
		builds: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: namespace, Name: "snapshot_builds_total",
			Help: "Snapshot build attempts (one per docker scan or static-only update).",
		}),
		buildFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: namespace, Name: "snapshot_build_failures_total",
			Help: "Snapshot build attempts that failed to build or publish.",
		}),
		buildDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: namespace, Name: "snapshot_build_duration_seconds",
			Help:    "Time to build and publish one snapshot update.",
			Buckets: []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		}),
		publishes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "snapshot_publishes_total",
			Help: "Successfully built snapshots by outcome: published to Envoy, or unchanged (same content hash, not re-pushed).",
		}, []string{"result"}),
		snapshotInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Name: "snapshot_info",
			Help: "Always 1, labelled with the content-hash version of the current snapshot.",
		}, []string{"version"}),
		lastPublish: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Name: "snapshot_last_publish_timestamp_seconds",
			Help: "Unix time the last changed snapshot was published to Envoy.",
		}),
		resources: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Name: "snapshot_resources",
			Help: "Resources in the current snapshot, by xDS resource type.",
		}, []string{"type"}),
		routersAccepted: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Name: "routers_accepted",
			Help: "Routers served by the latest successful snapshot build, by protocol.",
		}, []string{"protocol"}),
		routersRejected: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Name: "routers_rejected",
			Help: "Routers dropped by the latest successful snapshot build, by source and reason class.",
		}, []string{"source", "reason"}),
		xdsStreams: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Name: "xds_streams",
			Help: "Currently open Envoy xDS streams, by stream type.",
		}, []string{"type"}),
		xdsAcks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "xds_ack_total",
			Help: "Responses Envoy accepted (ACKed), by resource type.",
		}, []string{"type"}),
		xdsNacks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "xds_nack_total",
			Help: "Responses Envoy rejected (NACKed), by resource type.",
		}, []string{"type"}),
		xdsNacking: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Name: "xds_nacked",
			Help: "Envoy nodes whose latest response of a resource type was NACKed and not yet superseded by an ACK, by resource type.",
		}, []string{"type"}),
		dockerLastScan: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Name: "docker_last_successful_scan_timestamp_seconds",
			Help: "Unix time of the last successful full docker container scan.",
		}),
		dockerEvents: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "docker_events_total",
			Help: "Docker events received, by normalised action.",
		}, []string{"action"}),
		staticReloads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "static_config_reloads_total",
			Help: "Static routes file reloads that re-parsed changed content (success) or newly failed (failure); unchanged content is not counted.",
		}, []string{"result"}),
		staticLastReloadSuccess: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Name: "static_config_last_reload_success",
			Help: "1 when the latest static routes file (re)load succeeded, 0 while the last good config is kept after a failed reload.",
		}),
	}
	m.registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.builds, m.buildFailures, m.buildDuration, m.publishes,
		m.snapshotInfo, m.lastPublish, m.resources,
		m.routersAccepted, m.routersRejected,
		m.xdsStreams, m.xdsAcks, m.xdsNacks, m.xdsNacking,
		m.dockerLastScan, m.dockerEvents,
		m.staticReloads, m.staticLastReloadSuccess,
	)
	// Pre-create the fixed-label series so they are exported (as 0) before
	// the first observation.
	for _, r := range []string{"published", "unchanged"} {
		m.publishes.WithLabelValues(r)
	}
	for _, r := range []string{"success", "failure"} {
		m.staticReloads.WithLabelValues(r)
	}
	// Startup exits on a broken static file, so a running control plane
	// starts from a good load.
	m.staticLastReloadSuccess.Set(1)
	for _, p := range []Protocol{ProtocolHTTP, ProtocolTCP} {
		m.routersAccepted.WithLabelValues(string(p))
	}
	for _, t := range []string{"cluster", "endpoint", "listener", "route", "secret"} {
		m.xdsAcks.WithLabelValues(t)
		m.xdsNacks.WithLabelValues(t)
		m.xdsNacking.WithLabelValues(t)
	}
	return m
}

// Registry returns the private registry (for tests and custom handlers).
func (m *Metrics) Registry() *prometheus.Registry { return m.registry }

// Handler serves the registry in the Prometheus exposition format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{Registry: m.registry})
}

// ObserveBuild records one build attempt (build plus publish) that took d;
// ok is false when it failed.
func (m *Metrics) ObserveBuild(d time.Duration, ok bool) {
	if m == nil {
		return
	}
	m.builds.Inc()
	if !ok {
		m.buildFailures.Inc()
	}
	m.buildDuration.Observe(d.Seconds())
}

// ObservePublish records a successfully built snapshot: its content-hash
// version, whether it was published (false: unchanged, not re-pushed), the
// resource count per type URL, and the time.
func (m *Metrics) ObservePublish(version string, published bool, resources map[string]int, at time.Time) {
	if m == nil {
		return
	}
	if published {
		m.publishes.WithLabelValues("published").Inc()
		m.lastPublish.Set(float64(at.UnixNano()) / 1e9)
	} else {
		m.publishes.WithLabelValues("unchanged").Inc()
	}
	m.snapshotInfo.Reset()
	m.snapshotInfo.WithLabelValues(version).Set(1)
	for _, rt := range resourceTypes {
		m.resources.WithLabelValues(rt.name).Set(float64(resources[rt.url]))
	}
}

// ObserveRouters replaces the accepted/rejected router gauges with the
// counts of the latest successful build. Both accepted protocols are always
// set; rejected series exist only for (source, reason) pairs seen in this
// build.
func (m *Metrics) ObserveRouters(c *RouterCounts) {
	if m == nil {
		return
	}
	var accepted map[Protocol]int
	var rejected map[Rejection]int
	if c != nil {
		accepted, rejected = c.Accepted, c.Rejected
	}
	for _, p := range []Protocol{ProtocolHTTP, ProtocolTCP} {
		m.routersAccepted.WithLabelValues(string(p)).Set(float64(accepted[p]))
	}
	keys := make([]Rejection, 0, len(rejected))
	for k := range rejected {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Source != keys[j].Source {
			return keys[i].Source < keys[j].Source
		}
		return keys[i].Reason < keys[j].Reason
	})
	m.routersRejected.Reset()
	for _, k := range keys {
		m.routersRejected.WithLabelValues(string(k.Source), string(k.Reason)).Set(float64(rejected[k]))
	}
}

// XDSStreamOpened counts an xDS stream opened for typeURL (see StreamType).
func (m *Metrics) XDSStreamOpened(typeURL string, delta bool) {
	if m == nil {
		return
	}
	m.xdsStreams.WithLabelValues(StreamType(typeURL, delta)).Inc()
}

// XDSStreamClosed counts the close of a stream opened for typeURL.
func (m *Metrics) XDSStreamClosed(typeURL string, delta bool) {
	if m == nil {
		return
	}
	m.xdsStreams.WithLabelValues(StreamType(typeURL, delta)).Dec()
}

// XDSAck counts one response of typeURL Envoy ACKed (see ResourceType).
func (m *Metrics) XDSAck(typeURL string) {
	if m == nil {
		return
	}
	m.xdsAcks.WithLabelValues(ResourceType(typeURL)).Inc()
}

// XDSNack counts one response of typeURL Envoy NACKed.
func (m *Metrics) XDSNack(typeURL string) {
	if m == nil {
		return
	}
	m.xdsNacks.WithLabelValues(ResourceType(typeURL)).Inc()
}

// XDSNacking moves the xds_nacked gauge of typeURL by one node: up when a
// node starts rejecting the type, down when it recovers (or is forgotten).
func (m *Metrics) XDSNacking(typeURL string, nacking bool) {
	if m == nil {
		return
	}
	g := m.xdsNacking.WithLabelValues(ResourceType(typeURL))
	if nacking {
		g.Inc()
	} else {
		g.Dec()
	}
}

// DockerEvent counts one docker event by its normalised action
// (see DockerAction).
func (m *Metrics) DockerEvent(action string) {
	if m == nil {
		return
	}
	m.dockerEvents.WithLabelValues(DockerAction(action)).Inc()
}

// DockerScanSucceeded records the time of a successful full container scan.
func (m *Metrics) DockerScanSucceeded(at time.Time) {
	if m == nil {
		return
	}
	m.dockerLastScan.Set(float64(at.UnixNano()) / 1e9)
}

// StaticConfigReloaded records one static routes file reload that re-parsed
// changed content (ok) or newly failed (!ok, the last good config is kept).
func (m *Metrics) StaticConfigReloaded(ok bool) {
	if m == nil {
		return
	}
	if ok {
		m.staticReloads.WithLabelValues("success").Inc()
		m.staticLastReloadSuccess.Set(1)
	} else {
		m.staticReloads.WithLabelValues("failure").Inc()
		m.staticLastReloadSuccess.Set(0)
	}
}
