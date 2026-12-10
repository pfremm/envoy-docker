package xds

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoverygrpc "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/bryanpfremm/envoy-control-plane/internal/testpki"
	"github.com/bryanpfremm/envoy-control-plane/internal/xdstls"
)

const mtlsServerName = "envoy-control-plane"

// startMTLSServer serves an mTLS ADS server (certificates issued by ca) on
// loopback, with an empty snapshot published.
func startMTLSServer(t *testing.T, ca *testpki.CA) (*Server, string, <-chan error) {
	t.Helper()
	dir := t.TempDir()
	files := xdstls.Files{
		CertFile:     filepath.Join(dir, "server.crt"),
		KeyFile:      filepath.Join(dir, "server.key"),
		ClientCAFile: filepath.Join(dir, "ca.crt"),
	}
	ca.Server(t, mtlsServerName, mtlsServerName).Write(t, files.CertFile, files.KeyFile)
	testpki.WriteFile(t, files.ClientCAFile, ca.PEM)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	r, err := xdstls.New(files, logger)
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(logger, grpc.Creds(credentials.NewTLS(r.TLSConfig())))
	snap, err := cachev3.NewSnapshot("1", map[resourcev3.Type][]types.Resource{resourcev3.ClusterType: {}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetSnapshot(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	addr, serveErrCh := startTestServer(t, s)
	return s, addr, serveErrCh
}

func dialMTLS(t *testing.T, addr string, creds credentials.TransportCredentials) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func clientTLS(ca *testpki.CA, cert *tls.Certificate) credentials.TransportCredentials {
	cfg := &tls.Config{RootCAs: ca.Pool(), ServerName: mtlsServerName, MinVersion: tls.VersionTLS12}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return credentials.NewTLS(cfg)
}

func TestMTLSServerAcceptsOnlyCASignedClients(t *testing.T) {
	ca := testpki.NewCA(t, "xds CA")
	s, addr, serveErrCh := startMTLSServer(t, ca)
	valid := ca.Client(t, "envoy").TLSCertificate(t)
	foreign := testpki.NewCA(t, "foreign CA").Client(t, "envoy").TLSCertificate(t)

	check := func(creds credentials.TransportCredentials) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := healthpb.NewHealthClient(dialMTLS(t, addr, creds)).Check(ctx, &healthpb.HealthCheckRequest{})
		return err
	}

	for _, tt := range []struct {
		name  string
		creds credentials.TransportCredentials
	}{
		{"no client certificate", clientTLS(ca, nil)},
		{"client certificate from a foreign CA", clientTLS(ca, &foreign)},
		{"plaintext client", insecure.NewCredentials()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := check(tt.creds); err == nil {
				t.Fatal("RPC succeeded, want the connection rejected")
			} else {
				t.Logf("rejected: %v", err)
			}
		})
	}

	t.Run("valid client certificate", func(t *testing.T) {
		if err := check(clientTLS(ca, &valid)); err != nil {
			t.Fatalf("health check: %v", err)
		}

		// A full ADS exchange works over mTLS too.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		stream, err := discoverygrpc.NewAggregatedDiscoveryServiceClient(dialMTLS(t, addr, clientTLS(ca, &valid))).StreamAggregatedResources(ctx)
		if err != nil {
			t.Fatalf("open ADS stream: %v", err)
		}
		if err := stream.Send(&discoverygrpc.DiscoveryRequest{Node: &corev3.Node{Id: "test-envoy"}, TypeUrl: resourcev3.ClusterType}); err != nil {
			t.Fatalf("send discovery request: %v", err)
		}
		resp, err := stream.Recv()
		if err != nil {
			t.Fatalf("receive discovery response: %v", err)
		}
		if resp.GetVersionInfo() != "1" {
			t.Fatalf("version=%q, want 1", resp.GetVersionInfo())
		}

		// The stream stays open, so shutdown must still be bounded.
		assertStopsWithin(t, s, serveErrCh, 200*time.Millisecond, 2*time.Second)
	})
}
