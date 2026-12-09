package xds

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoverygrpc "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// startTestServer serves s on a loopback listener and returns its address
// and a channel that receives Serve's result.
func startTestServer(t *testing.T, s *Server) (string, <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	serveErrCh := make(chan error, 1)
	go func() { serveErrCh <- s.Serve(ln) }()
	return ln.Addr().String(), serveErrCh
}

// assertStopsWithin calls GracefulStopTimeout(timeout) and fails unless both
// it and Serve return within limit.
func assertStopsWithin(t *testing.T, s *Server, serveErrCh <-chan error, timeout, limit time.Duration) {
	t.Helper()
	stopped := make(chan struct{})
	start := time.Now()
	go func() {
		s.GracefulStopTimeout(timeout)
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(limit):
		t.Fatalf("GracefulStopTimeout(%v) did not return within %v", timeout, limit)
	}
	t.Logf("GracefulStopTimeout returned after %v", time.Since(start))
	select {
	case <-serveErrCh:
	case <-time.After(limit):
		t.Fatalf("Serve did not return within %v of stop", limit)
	}
}

func TestGracefulStopTimeout_OpenADSStream(t *testing.T) {
	s := NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)))
	snap, err := cachev3.NewSnapshot("1", map[resourcev3.Type][]types.Resource{resourcev3.ClusterType: {}})
	if err != nil {
		t.Fatalf("new snapshot: %v", err)
	}
	if err := s.SetSnapshot(context.Background(), snap); err != nil {
		t.Fatalf("set snapshot: %v", err)
	}
	addr, serveErrCh := startTestServer(t, s)

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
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

	// Keep receiving like Envoy does; the first response proves the stream
	// is established server-side before we stop.
	firstResp := make(chan struct{})
	recvDone := make(chan struct{})
	go func() {
		defer close(recvDone)
		first := true
		for {
			if _, err := stream.Recv(); err != nil {
				return
			}
			if first {
				close(firstResp)
				first = false
			}
		}
	}()
	select {
	case <-firstResp:
	case <-time.After(5 * time.Second):
		t.Fatal("no discovery response received")
	}

	assertStopsWithin(t, s, serveErrCh, 200*time.Millisecond, 2*time.Second)

	select {
	case <-recvDone:
	case <-time.After(2 * time.Second):
		t.Fatal("client stream was not closed by forced stop")
	}
}

func TestGracefulStopTimeout_NoStreams(t *testing.T) {
	s := NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)))
	_, serveErrCh := startTestServer(t, s)

	// With nothing open, grpc GracefulStop finishes on its own well before
	// the (long) timeout would force a Stop.
	assertStopsWithin(t, s, serveErrCh, DefaultGracefulStopTimeout, time.Second)
}
