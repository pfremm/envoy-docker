package xds

import (
	"context"
	"log/slog"
	"net"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	clusterservice "github.com/envoyproxy/go-control-plane/envoy/service/cluster/v3"
	discoverygrpc "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	endpointservice "github.com/envoyproxy/go-control-plane/envoy/service/endpoint/v3"
	listenerservice "github.com/envoyproxy/go-control-plane/envoy/service/listener/v3"
	routeservice "github.com/envoyproxy/go-control-plane/envoy/service/route/v3"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	serverv3 "github.com/envoyproxy/go-control-plane/pkg/server/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// constantNodeID is the single node-hash key every connecting Envoy is
// grouped under, regardless of the node.id it reports. There is only ever
// one snapshot in this control plane, so every Envoy replica gets the same
// config without any per-node bookkeeping.
const constantNodeID = "envoy"

type constantHash struct{}

func (constantHash) ID(*corev3.Node) string { return constantNodeID }

// Server wraps the go-control-plane ADS implementation with a gRPC server
// and a snapshot cache keyed by a single constant node ID.
type Server struct {
	cache cachev3.SnapshotCache
	grpc  *grpc.Server
}

// NewServer creates the ADS server. opts are passed to the gRPC server, e.g.
// grpc.Creds for mutual TLS; without any the server is plaintext.
func NewServer(logger *slog.Logger, opts ...grpc.ServerOption) *Server {
	return NewServerWithCallbacks(logger, nil, opts...)
}

// NewServerWithCallbacks is NewServer with go-control-plane server
// callbacks (e.g. NewCallbacks, for stream metrics) installed; nil installs
// none.
func NewServerWithCallbacks(logger *slog.Logger, callbacks serverv3.Callbacks, opts ...grpc.ServerOption) *Server {
	cache := cachev3.NewSnapshotCache(false, constantHash{}, nil)
	adsServer := serverv3.NewServer(context.Background(), cache, callbacks)

	grpcServer := grpc.NewServer(opts...)
	discoverygrpc.RegisterAggregatedDiscoveryServiceServer(grpcServer, adsServer)
	clusterservice.RegisterClusterDiscoveryServiceServer(grpcServer, adsServer)
	endpointservice.RegisterEndpointDiscoveryServiceServer(grpcServer, adsServer)
	listenerservice.RegisterListenerDiscoveryServiceServer(grpcServer, adsServer)
	routeservice.RegisterRouteDiscoveryServiceServer(grpcServer, adsServer)

	healthServer := health.NewServer()
	healthpb.RegisterHealthServer(grpcServer, healthServer)

	return &Server{cache: cache, grpc: grpcServer}
}

// SetSnapshot publishes a new snapshot to every connected Envoy.
func (s *Server) SetSnapshot(ctx context.Context, snap cachev3.ResourceSnapshot) error {
	return s.cache.SetSnapshot(ctx, constantNodeID, snap)
}

// Serve blocks, serving ADS on ln until the server is stopped.
func (s *Server) Serve(ln net.Listener) error {
	return s.grpc.Serve(ln)
}

// DefaultGracefulStopTimeout is how long GracefulStop waits for open
// streams to finish before forcibly closing them.
const DefaultGracefulStopTimeout = 5 * time.Second

// GracefulStop is GracefulStopTimeout with DefaultGracefulStopTimeout.
func (s *Server) GracefulStop() {
	s.GracefulStopTimeout(DefaultGracefulStopTimeout)
}

// GracefulStopTimeout stops accepting new streams and waits up to d for
// existing ones to finish, then forcibly closes whatever is still open. ADS
// streams never end on their own while Envoy is connected, so an unbounded
// grpc GracefulStop would hang shutdown indefinitely.
func (s *Server) GracefulStopTimeout(d time.Duration) {
	done := make(chan struct{})
	go func() {
		s.grpc.GracefulStop()
		close(done)
	}()

	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		// Stop cancels the remaining streams, which also unblocks the
		// pending GracefulStop.
		s.grpc.Stop()
		<-done
	}
}
