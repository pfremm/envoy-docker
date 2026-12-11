// Command envoy-control-plane watches the Docker socket for containers
// carrying envoy.* labels and an optional static routes file, and serves
// Envoy xDS (ADS) so that Envoy automatically exposes each one as
// <subdomain>.<BASE_DOMAIN> over HTTPS, redirecting plain HTTP to HTTPS.
package main

import (
	"context"
	"fmt"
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

	"github.com/bryanpfremm/envoy-control-plane/internal/config"
	"github.com/bryanpfremm/envoy-control-plane/internal/dockerwatch"
	"github.com/bryanpfremm/envoy-control-plane/internal/infoserver"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/sso"
	"github.com/bryanpfremm/envoy-control-plane/internal/staticconfig"
	"github.com/bryanpfremm/envoy-control-plane/internal/xds"
	"github.com/bryanpfremm/envoy-control-plane/internal/xdstls"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	if err := run(logger); err != nil {
		logger.Error("exiting", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	staticRoutes, rejected, err := staticconfig.Load(cfg.StaticConfigPath)
	if err != nil {
		return fmt.Errorf("loading static config: %w", err)
	}
	for _, r := range rejected {
		logger.Error("rejecting static router", "origin", r.Origin, "subdomain", r.Subdomain, "reason", r.Reason)
	}
	logger.Info("loaded static routes", "count", len(staticRoutes))

	watcher, err := dockerwatch.New(cfg.DockerHost, cfg.DockerNetwork, cfg.ResyncInterval, cfg.DockerEventDebounce, logger)
	if err != nil {
		return fmt.Errorf("creating docker watcher: %w", err)
	}
	defer watcher.Close()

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
	adsServer := xds.NewServer(logger, grpcOpts...)

	// SSO profiles are re-read on every snapshot build (each docker event
	// and every RESYNC_INTERVAL), so edits apply without a restart. A file
	// that fails to load never stops the control plane: it only rejects the
	// sso-labeled routers.
	ssoLoader := sso.NewLoader(cfg.SSOConfigPath, logger)

	snapCfg := xds.Config{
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
		Logger:                 logger,
	}

	var infoSrv *infoserver.Server
	if cfg.InfoEndpointEnabled {
		infoSrv = infoserver.New()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	updates := make(chan model.Configuration)

	// Snapshots are versioned by a hash of their content; a rebuild that
	// produces the same resources (a resync, or a docker event that changed
	// nothing routable) is not re-pushed to Envoy.
	publisher := xds.NewPublisher(adsServer)

	applyUpdate := func(dockerConfig model.Configuration) error {
		merged := xds.Merge(dockerConfig.HTTP.Routes, staticRoutes, logger)
		httpConfig := model.HTTPConfiguration{Routes: merged, Services: dockerConfig.HTTP.Services, Middlewares: dockerConfig.HTTP.Middlewares}
		buildCfg := snapCfg
		buildCfg.SSO = ssoLoader.Current()
		snap, err := xds.BuildSnapshotForConfigWithTCP("", httpConfig, dockerConfig.TCP, buildCfg)
		if err != nil {
			return fmt.Errorf("building snapshot: %w", err)
		}
		version, published, err := publisher.Publish(ctx, snap)
		if err != nil {
			return fmt.Errorf("publishing snapshot: %w", err)
		}
		if published {
			logger.Info("published snapshot", "version", version, "routes", len(merged), "tcp_routers", len(dockerConfig.TCP.Routers))
		} else {
			logger.Debug("snapshot unchanged, not republishing", "version", version)
		}

		// The info page follows every successful build, not just published
		// ones: route metadata that never reaches Envoy (e.g. the origin
		// container name after a rename) still shows up.
		if infoSrv != nil {
			infoSrv.Update(buildInfoView(cfg, merged, version))
		}
		return nil
	}

	// Publish once immediately with just the static routes (if any), so
	// static-only backends stay routable even if the docker daemon is
	// unreachable or slow to answer the first scan.
	if err := applyUpdate(model.Configuration{HTTP: model.HTTPConfiguration{Routes: map[string]model.Route{}, Services: map[string]model.HTTPService{}}}); err != nil {
		logger.Error("failed to publish initial snapshot", "error", err)
	}

	watchErrCh := make(chan error, 1)
	go func() {
		watchErrCh <- watcher.Run(ctx, updates)
	}()

	applyErrCh := make(chan error, 1)
	go func() {
		for routes := range updates {
			if err := applyUpdate(routes); err != nil {
				logger.Error("failed to apply docker route update", "error", err)
			}
		}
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
		adsServer.GracefulStopTimeout(xds.DefaultGracefulStopTimeout)
		if infoHTTPSrv != nil {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = infoHTTPSrv.Shutdown(shutdownCtx)
			<-infoErrCh
		}
		<-watchErrCh
		<-applyErrCh
		return nil
	case err := <-watchErrCh:
		adsServer.GracefulStopTimeout(xds.DefaultGracefulStopTimeout)
		return fmt.Errorf("docker watcher stopped: %w", err)
	case err := <-serveErrCh:
		return fmt.Errorf("ads server stopped: %w", err)
	case err := <-infoErrCh:
		adsServer.GracefulStopTimeout(xds.DefaultGracefulStopTimeout)
		return fmt.Errorf("info server stopped: %w", err)
	}
}

// buildInfoView converts the current merged route map into the read-only
// view the info page renders.
func buildInfoView(cfg config.Config, routes map[string]model.Route, version string) infoserver.View {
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
		},
		Routes:    views,
		Version:   version,
		UpdatedAt: time.Now(),
	}
}
