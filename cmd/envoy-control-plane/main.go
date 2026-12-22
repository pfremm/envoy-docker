// Command envoy-control-plane watches the Docker socket for containers
// carrying envoy.* labels and an optional static routes file, and serves
// Envoy xDS (ADS) so that Envoy automatically exposes each one as
// <subdomain>.<BASE_DOMAIN> over HTTPS, redirecting plain HTTP to HTTPS.
//
// `envoy-control-plane check [flags]` (or --check) instead validates the
// configuration without running any server; see internal/check.
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/bryanpfremm/envoy-control-plane/internal/check"
	"github.com/bryanpfremm/envoy-control-plane/internal/config"
	"github.com/bryanpfremm/envoy-control-plane/internal/dockerwatch"
	"github.com/bryanpfremm/envoy-control-plane/internal/infoserver"
	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/pipeline"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
	"github.com/bryanpfremm/envoy-control-plane/internal/sso"
	"github.com/bryanpfremm/envoy-control-plane/internal/staticconfig"
	"github.com/bryanpfremm/envoy-control-plane/internal/xds"
	"github.com/bryanpfremm/envoy-control-plane/internal/xdstls"
)

func main() {
	if code, ok := runCheck(os.Args[1:], os.Stdout, os.Stderr, os.LookupEnv); ok {
		os.Exit(code)
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	if err := run(logger); err != nil {
		logger.Error("exiting", "error", err)
		os.Exit(1)
	}
}

// runCheck runs the check command when args selects it ("check" or
// "--check" first), returning its exit code and true; any other args
// (including none) return false: the control plane runs as usual.
func runCheck(args []string, stdout, stderr io.Writer, lookup func(string) (string, bool)) (int, bool) {
	if len(args) == 0 || (args[0] != "check" && args[0] != "--check") {
		return 0, false
	}
	return check.Run(args[1:], stdout, stderr, lookup), true
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	// m stays nil when metrics are disabled; every recording method on a
	// nil *metrics.Metrics is a no-op.
	var m *metrics.Metrics
	if cfg.MetricsEnabled {
		m = metrics.New()
	}

	// The static routes file must load at startup. Later it is re-read
	// whenever it changes (Watch) and on every docker scan (the resync
	// fallback); a reload that fails keeps the last good routes.
	staticReloader, err := staticconfig.NewReloader(cfg.StaticConfigPath, logger)
	if err != nil {
		return fmt.Errorf("loading static config: %w", err)
	}
	if m != nil {
		staticReloader.SetObserver(m)
	}
	staticRoutes, rejected, _ := staticReloader.Current()
	for _, r := range rejected {
		logger.Error("rejecting static router", "origin", r.Origin, "subdomain", r.Subdomain, "reason", r.Reason)
	}
	logger.Info("loaded static routes", "count", len(staticRoutes))

	watcher, err := dockerwatch.New(cfg.DockerHost, cfg.DockerNetwork, cfg.ResyncInterval, cfg.DockerEventDebounce, logger)
	if err != nil {
		return fmt.Errorf("creating docker watcher: %w", err)
	}
	defer watcher.Close()
	if m != nil {
		watcher.SetObserver(m)
	}

	var grpcOpts []grpc.ServerOption
	if cfg.XDSMTLS() {
		// The files are validated now (startup fails on a bad cert, key or
		// CA) and re-read on later handshakes whenever they change.
		reloader, err := xdstls.New(xdstls.Files{
			CertFile:     cfg.XDSTLSCertFile,
			KeyFile:      cfg.XDSTLSKeyFile,
			ClientCAFile: cfg.XDSTLSClientCAFile,
		}, logger)
		if err != nil {
			return fmt.Errorf("xds mtls: %w", err)
		}
		grpcOpts = append(grpcOpts, grpc.Creds(credentials.NewTLS(reloader.TLSConfig())))
		logger.Info("xds transport", "mode", "mtls", "cert_file", cfg.XDSTLSCertFile, "client_ca_file", cfg.XDSTLSClientCAFile)
	} else {
		logger.Warn("xds transport", "mode", "plaintext",
			"hint", "the xDS port is unauthenticated: keep it on a trusted network, or set XDS_TLS_CERT_FILE, XDS_TLS_KEY_FILE and XDS_TLS_CLIENT_CA_FILE for mTLS")
	}
	// The callbacks are always installed: they detect and log Envoy's
	// NACKs and feed the info page, with or without metrics.
	var streamObs xds.StreamObserver
	var ackObs xds.AckObserver
	if m != nil {
		streamObs, ackObs = m, m
	}
	callbacks := xds.NewCallbacks(logger, streamObs, ackObs)
	// An Envoy reporting another version than ENVOY_VERSION is logged:
	// dynamic modules built for ENVOY_VERSION may crash it.
	callbacks.SetEnvoyVersion(cfg.EnvoyVersion)
	// A plugin Envoy cannot load (a remote wasm module it is still
	// downloading, a missing module file or shared library) is retried:
	// its NACK nudges pluginRetry after a backoff, and buildLoop rebuilds
	// with the retrier's attempts, which change the plugin's ECDS resource.
	pluginRetry := make(chan struct{}, 1)
	retrier := xds.NewPluginRetrier(logger, func() {
		select {
		case pluginRetry <- struct{}{}:
		default:
		}
	})
	defer retrier.Stop()
	callbacks.SetNackListener(retrier)
	adsServer := xds.NewServerWithCallbacks(logger, callbacks, grpcOpts...)

	// SSO profiles are re-read on every snapshot build (each docker event
	// and every RESYNC_INTERVAL), so edits apply without a restart. A file
	// that fails to load never stops the control plane: it only rejects the
	// sso-labeled routers.
	ssoLoader := sso.NewLoader(cfg.SSOConfigPath, logger)
	// The plugin catalog is re-read the same way (plugins.Loader); a file
	// that stops loading keeps the last good catalog in use.
	pluginLoader := plugins.NewLoader(cfg.PluginsConfigPath, plugins.Options{EnvoyVersion: cfg.EnvoyVersion}, logger)

	snapCfg := pipeline.SnapshotConfig(&cfg, logger)

	var infoSrv *infoserver.Server
	if cfg.InfoEndpointEnabled {
		infoSrv = infoserver.New()
		infoSrv.SetXDSStatus(func() []infoserver.XDSStatus { return xdsStatusView(callbacks.AckStates()) })
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	updates := make(chan model.Configuration)

	// Snapshots are versioned by a hash of their content; a rebuild that
	// produces the same resources (a resync, or a docker event that changed
	// nothing routable) is not re-pushed to Envoy.
	publisher := xds.NewPublisher(adsServer)

	applyUpdate := func(dockerConfig model.Configuration) error {
		start := time.Now()
		staticRoutes, rejected, staticErr := staticReloader.Current()
		pluginCatalog := pluginLoader.Current()
		res, err := pipeline.Build(snapCfg, pipeline.Inputs{
			Docker:         dockerConfig,
			StaticRoutes:   staticRoutes,
			StaticRejected: rejected,
			StaticFile:     staticconfig.FileRejection(cfg.StaticConfigPath, staticErr),
			SSO:            ssoLoader.Current(),
			Plugins:        pluginCatalog,
			PluginsFile:    pluginLoader.FileRejection(),
			PluginAttempts: retrier.Attempts(pluginCatalog),
		}, logger)
		if err != nil {
			m.ObserveBuild(time.Since(start), false)
			return fmt.Errorf("building snapshot: %w", err)
		}
		snap, merged := res.Snapshot, res.Merged
		version, published, err := publisher.Publish(ctx, snap)
		m.ObserveBuild(time.Since(start), err == nil)
		if err != nil {
			return fmt.Errorf("publishing snapshot: %w", err)
		}
		m.ObservePublish(version, published, xds.ResourceCounts(snap), time.Now())
		m.ObserveRouters(res.Routers)
		if published {
			logger.Info("published snapshot", "version", version, "routes", len(merged), "tcp_routers", len(dockerConfig.TCP.Routers))
		} else {
			logger.Debug("snapshot unchanged, not republishing", "version", version)
		}

		// The info page follows every successful build, not just published
		// ones: route metadata that never reaches Envoy (e.g. the origin
		// container name after a rename) still shows up.
		if infoSrv != nil {
			infoSrv.Update(buildInfoView(cfg, merged, res.Rejections, res.Plugins, version))
		}
		return nil
	}

	// Publish once immediately with just the static routes (if any), so
	// static-only backends stay routable even if the docker daemon is
	// unreachable or slow to answer the first scan.
	initialConfig := model.Configuration{HTTP: model.HTTPConfiguration{Routes: map[string]model.Route{}, Services: map[string]model.HTTPService{}}}
	if err := applyUpdate(initialConfig); err != nil {
		logger.Error("failed to publish initial snapshot", "error", err)
	}

	// staticChanged stays nil (never ready) without a static config.
	var staticChanged chan struct{}
	staticWatchDone := make(chan struct{})
	if cfg.StaticConfigPath != "" {
		staticChanged = make(chan struct{}, 1)
		go func() {
			defer close(staticWatchDone)
			_ = staticReloader.Watch(ctx, staticChanged)
		}()
	} else {
		close(staticWatchDone)
	}

	watchErrCh := make(chan error, 1)
	go func() {
		watchErrCh <- watcher.Run(ctx, updates)
	}()

	applyErrCh := make(chan error, 1)
	go func() {
		loop := buildLoop{
			updates: updates,
			changed: staticChanged,
			retry:   pluginRetry,
			reload:  staticReloader.Reload,
			apply:   applyUpdate,
			logger:  logger,
		}
		loop.run(initialConfig)
		applyErrCh <- nil
	}()

	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.XDSPort))
	if err != nil {
		return fmt.Errorf("listening on xds port %d: %w", cfg.XDSPort, err)
	}

	serveErrCh := make(chan error, 1)
	go func() {
		logger.Info("ads server listening", "port", cfg.XDSPort)
		serveErrCh <- adsServer.Serve(ln)
	}()

	// /metrics gets its own listener, unless the info page is enabled on
	// the same port: then it is mounted on the info page's mux (mounted
	// before infoSrv.Handler builds that mux) and only one listener opens.
	var metricsHTTPSrv *http.Server
	metricsErrCh := make(chan error, 1)
	if m != nil {
		if infoSrv != nil && cfg.MetricsPort == cfg.InfoPort {
			infoSrv.Mount("/metrics", m.Handler())
			logger.Info("metrics endpoint shares the info page listener", "port", cfg.MetricsPort, "path", "/metrics")
		} else {
			mux := http.NewServeMux()
			mux.Handle("/metrics", m.Handler())
			metricsHTTPSrv = &http.Server{
				Addr:              fmt.Sprintf(":%d", cfg.MetricsPort),
				Handler:           mux,
				ReadHeaderTimeout: 10 * time.Second,
			}
			go func() {
				logger.Info("metrics endpoint listening", "port", cfg.MetricsPort, "path", "/metrics")
				if err := metricsHTTPSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					metricsErrCh <- err
					return
				}
				metricsErrCh <- nil
			}()
		}
	}

	var infoHTTPSrv *http.Server
	infoErrCh := make(chan error, 1)
	if infoSrv != nil {
		infoHTTPSrv = &http.Server{
			Addr:    fmt.Sprintf(":%d", cfg.InfoPort),
			Handler: infoSrv.Handler(),
		}
		go func() {
			logger.Info("info page listening", "port", cfg.InfoPort)
			if err := infoHTTPSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				infoErrCh <- err
				return
			}
			infoErrCh <- nil
		}()
	}

	select {
	case <-ctx.Done():
		logger.Info("shutting down")
		retrier.Stop()
		adsServer.GracefulStopTimeout(xds.DefaultGracefulStopTimeout)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if infoHTTPSrv != nil {
			_ = infoHTTPSrv.Shutdown(shutdownCtx)
			<-infoErrCh
		}
		if metricsHTTPSrv != nil {
			_ = metricsHTTPSrv.Shutdown(shutdownCtx)
			<-metricsErrCh
		}
		<-watchErrCh
		<-applyErrCh
		<-staticWatchDone
		return nil
	case err := <-watchErrCh:
		adsServer.GracefulStopTimeout(xds.DefaultGracefulStopTimeout)
		return fmt.Errorf("docker watcher stopped: %w", err)
	case err := <-serveErrCh:
		return fmt.Errorf("ads server stopped: %w", err)
	case err := <-infoErrCh:
		adsServer.GracefulStopTimeout(xds.DefaultGracefulStopTimeout)
		return fmt.Errorf("info server stopped: %w", err)
	case err := <-metricsErrCh:
		adsServer.GracefulStopTimeout(xds.DefaultGracefulStopTimeout)
		return fmt.Errorf("metrics server stopped: %w", err)
	}
}

// buildLoop serializes every snapshot build in one goroutine: one per
// docker update, one per static routes file change and one per due plugin
// retry (both rebuilt with the last docker configuration).
type buildLoop struct {
	updates <-chan model.Configuration
	// changed is notified when the static routes file changed; nil without
	// a static config.
	changed <-chan struct{}
	// retry is notified when a failed plugin is due for a retry
	// (xds.PluginRetrier); nil: never.
	retry <-chan struct{}
	// reload re-checks the static routes file. It runs before every docker
	// build, so each docker event and RESYNC_INTERVAL scan also picks up
	// file changes the watch missed (e.g. on a single-file bind mount).
	reload func() bool
	apply  func(model.Configuration) error
	logger *slog.Logger
}

// run builds until updates is closed, starting from the docker
// configuration last.
func (l buildLoop) run(last model.Configuration) {
	for {
		select {
		case dockerConfig, ok := <-l.updates:
			if !ok {
				return
			}
			l.reload()
			last = dockerConfig
			if err := l.apply(last); err != nil {
				l.logger.Error("failed to apply docker route update", "error", err)
			}
		case <-l.changed:
			if err := l.apply(last); err != nil {
				l.logger.Error("failed to apply static route update", "error", err)
			}
		case <-l.retry:
			if err := l.apply(last); err != nil {
				l.logger.Error("failed to apply plugin retry", "error", err)
			}
		}
	}
}

// buildInfoView converts the current merged route map and the build's
// rejection records into the read-only view the info page renders.
func buildInfoView(cfg config.Config, routes map[string]model.Route, rejections []model.Rejection, plugs []pipeline.PluginStatus, version string) infoserver.View {
	names := make([]string, 0, len(routes))
	for name := range routes {
		names = append(names, name)
	}
	sort.Strings(names)

	views := make([]infoserver.Route, 0, len(names))
	for _, name := range names {
		route := routes[name]
		endpoints := make([]string, 0, len(route.Endpoints))
		for _, ep := range route.Endpoints {
			endpoints = append(endpoints, fmt.Sprintf("%s:%d", ep.Address, ep.Port))
		}
		views = append(views, infoserver.Route{
			Subdomain: route.Subdomain,
			Host:      route.PublicHost(cfg.BaseDomain),
			Source:    string(route.Source),
			Endpoints: endpoints,
			Origin:    route.Origin,
		})
	}

	sorted := append([]model.Rejection(nil), rejections...)
	model.SortRejections(sorted)
	rejected := make([]infoserver.Rejection, 0, len(sorted))
	for _, r := range sorted {
		rejected = append(rejected, infoserver.Rejection(r))
	}

	pluginViews := make([]infoserver.Plugin, 0, len(plugs))
	for _, ps := range plugs {
		p := ps.Plugin
		pluginViews = append(pluginViews, infoserver.Plugin{
			Name:        p.Name,
			Kind:        p.Kind,
			Layer:       p.Layer,
			Phase:       p.Phase,
			FailureMode: p.FailureMode,
			Source:      p.Location(),
			SHA256:      p.Source.SHA256,
			VMID:        p.VMID,
			Routers:     ps.Routers,
		})
	}

	return infoserver.View{
		Settings: infoserver.Settings{
			BaseDomain:         cfg.BaseDomain,
			HTTPPort:           cfg.HTTPPort,
			HTTPSPort:          cfg.HTTPSPort,
			XDSPort:            cfg.XDSPort,
			DockerNetwork:      cfg.DockerNetwork,
			CertSecretName:     cfg.CertSecretName,
			ACMESDSClusterName: cfg.ACMESDSClusterName,
			StaticConfigPath:   cfg.StaticConfigPath,
			PluginsConfigPath:  cfg.PluginsConfigPath,
			EnvoyVersion:       cfg.EnvoyVersion,
			Tracing:            cfg.Tracing,
		},
		Routes:     views,
		Plugins:    pluginViews,
		Rejections: rejected,
		Version:    version,
		UpdatedAt:  time.Now(),
	}
}

// xdsStatusView converts the tracked ACK/NACK states into the info page's
// Envoy config status rows (already sorted by node, then type).
func xdsStatusView(states []xds.AckState) []infoserver.XDSStatus {
	out := make([]infoserver.XDSStatus, 0, len(states))
	for _, st := range states {
		out = append(out, infoserver.XDSStatus{
			Node:          st.Node,
			Connected:     st.Connected,
			Type:          metrics.ResourceType(st.TypeURL),
			TypeURL:       st.TypeURL,
			AckedVersion:  st.AckedVersion,
			AckedAt:       st.AckedAt,
			NackedVersion: st.NackedVersion,
			NackNonce:     st.NackNonce,
			NackError:     st.NackError,
			NackedAt:      st.NackedAt,
			Nacked:        st.Nacked,
		})
	}
	return out
}
