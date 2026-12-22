// Package pipeline is the pure part of a snapshot build, shared by the
// running control plane and the check command so both build exactly the
// same thing: merge the static routes over the docker-discovered ones,
// account for every accepted and rejected router, resolve SSO and plugins and build the
// xDS snapshot. It never publishes, serves or records metrics.
package pipeline

import (
	"log/slog"

	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"

	"github.com/bryanpfremm/envoy-control-plane/internal/config"
	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
	"github.com/bryanpfremm/envoy-control-plane/internal/sso"
	"github.com/bryanpfremm/envoy-control-plane/internal/staticconfig"
	"github.com/bryanpfremm/envoy-control-plane/internal/xds"
)

// SnapshotConfig returns the xds build settings for cfg. The per-build
// fields (SSO, Routers) are filled in by Build.
func SnapshotConfig(cfg *config.Config, logger *slog.Logger) xds.Config {
	return xds.Config{
		BaseDomain:             cfg.BaseDomain,
		HTTPPort:               cfg.HTTPPort,
		HTTPSPort:              cfg.HTTPSPort,
		CertSecretName:         cfg.CertSecretName,
		ACMESDSClusterName:     cfg.ACMESDSClusterName,
		TCPEntrypoints:         cfg.TCPEntrypoints,
		DefaultTCPEntrypoint:   cfg.DefaultTCPEntrypoint,
		HTTPEntrypoints:        cfg.HTTPEntrypoints,
		DefaultHTTPEntrypoint:  cfg.DefaultHTTPEntrypoint,
		DefaultHTTPEntrypoints: cfg.DefaultHTTPEntrypoints,
		FrontDoor:              &cfg.FrontDoor,
		AccessLog:              &cfg.AccessLog,
		Tracing:                &cfg.Tracing,
		Logger:                 logger,
	}
}

// Inputs is everything one build consumes.
type Inputs struct {
	// Docker is the discovered configuration (dockerwatch.Discover).
	Docker model.Configuration
	// StaticRoutes and StaticRejected are the static routes file's routes
	// and per-router rejections; StaticFile, when non-nil, is the record of
	// a failed reload (staticconfig.FileRejection).
	StaticRoutes   map[string]model.Route
	StaticRejected []staticconfig.Rejection
	StaticFile     *model.Rejection
	// SSO is the current SSO config (nil: SSO_CONFIG_PATH unset).
	SSO *sso.Config
	// Plugins is the current plugin catalog (nil: PLUGINS_CONFIG_PATH
	// unset); PluginsFile, when non-nil, is the record of a catalog file
	// that failed to (re)load (plugins.Loader.FileRejection).
	Plugins     *plugins.Config
	PluginsFile *model.Rejection
	// PluginAttempts is each wasm and dynamic_module plugin's retry
	// attempt (xds.PluginRetrier.Attempts; nil: every plugin at attempt 0,
	// as the check command builds).
	PluginAttempts map[string]int
}

// Result is one successful build.
type Result struct {
	Snapshot cachev3.ResourceSnapshot
	// Merged is the static+docker route map the build started from.
	Merged map[string]model.Route
	// Published is the HTTP routes the snapshot serves (Merged minus what
	// the build rejected), and PublishedTCP the served TCP router names,
	// sorted.
	Published    map[string]model.Route
	PublishedTCP []string
	// Rejections holds every rejection record: the static-config and
	// docker-discovery ones that never reach the build, then what Merge
	// and the build itself dropped.
	Rejections []model.Rejection
	// Routers is the accepted/rejected router counts for the
	// routers_accepted/routers_rejected metrics.
	Routers *metrics.RouterCounts
	// Plugins lists the catalog's loaded plugins with how many published
	// routers (HTTP routers for an HTTP-layer plugin, TCP routers for a
	// network one) enable each, sorted by name.
	Plugins []PluginStatus
}

// PluginStatus is one loaded catalog plugin and its use.
type PluginStatus struct {
	Plugin plugins.Plugin
	// Routers is the number of published HTTP and TCP routers enabling
	// it.
	Routers int
}

// Build merges in and builds its snapshot with base (see SnapshotConfig).
// The snapshot's version is empty: callers version it by content hash
// (xds.SnapshotVersion, or a Publisher). On error the build counts and
// records are not meaningful.
func Build(base xds.Config, in Inputs, logger *slog.Logger) (Result, error) {
	routers := &routerAccounting{RouterCounts: &metrics.RouterCounts{}}
	routers.RoutersRejected(metrics.SourceStatic, metrics.ReasonStaticConfig, len(in.StaticRejected))
	for _, r := range in.StaticRejected {
		routers.RouterRejectedRecord(r.Record())
	}
	// A failed reload is a file, not a router: it shows on the info page
	// but is not counted in routers_rejected.
	if in.StaticFile != nil {
		routers.records = append(routers.records, *in.StaticFile)
	}
	for reason, n := range in.Docker.Rejected {
		routers.RoutersRejected(metrics.SourceDocker, metrics.Reason(reason), n)
	}
	routers.records = append(routers.records, in.Docker.Rejections...)
	// Invalid catalog entries and a failed catalog (re)load are not routers
	// either: shown on the info page, never counted.
	routers.records = append(routers.records, in.Plugins.Rejections()...)
	if in.PluginsFile != nil {
		routers.records = append(routers.records, *in.PluginsFile)
	}
	merged := xds.MergeObserved(in.Docker.HTTP.Routes, in.StaticRoutes, logger, routers)
	httpConfig := model.HTTPConfiguration{Routes: merged, Services: in.Docker.HTTP.Services, Middlewares: in.Docker.HTTP.Middlewares}
	buildCfg := base
	buildCfg.SSO = in.SSO
	buildCfg.Plugins = in.Plugins
	buildCfg.PluginAttempts = in.PluginAttempts
	buildCfg.Routers = routers
	snap, err := xds.BuildSnapshotForConfigWithTCP("", httpConfig, in.Docker.TCP, buildCfg)
	if err != nil {
		return Result{}, err
	}
	usage := xds.PluginUsage(routers.published)
	for name, n := range xds.TCPPluginUsage(in.Docker.TCP.Routers, routers.publishedTCP) {
		usage[name] += n
	}
	var statuses []PluginStatus
	for _, p := range in.Plugins.Sorted() {
		statuses = append(statuses, PluginStatus{Plugin: p, Routers: usage[p.Name]})
	}
	return Result{
		Snapshot:     snap,
		Merged:       merged,
		Published:    routers.published,
		PublishedTCP: routers.publishedTCP,
		Rejections:   routers.records,
		Routers:      routers.RouterCounts,
		Plugins:      statuses,
	}, nil
}

// routerAccounting is one build's router accounting: the counts for the
// routers_rejected/routers_accepted metrics, the rejection records
// (xds.RejectionObserver) for the info page, and what the build served
// (xds.PublishedObserver).
type routerAccounting struct {
	*metrics.RouterCounts
	records      []model.Rejection
	published    map[string]model.Route
	publishedTCP []string
}

func (a *routerAccounting) RouterRejectedRecord(rec model.Rejection) {
	a.records = append(a.records, rec)
}

func (a *routerAccounting) RoutersPublished(http map[string]model.Route, tcp []string) {
	a.published, a.publishedTCP = http, tcp
}
