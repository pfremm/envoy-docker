package xdstls

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bryanpfremm/envoy-control-plane/internal/testpki"
)

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type fixture struct {
	files Files
	ca    *testpki.CA
	// bump is added to every rewritten file's mtime, so a rewrite is seen
	// even on a filesystem with coarse timestamps.
	bump time.Duration
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{
		files: Files{
			CertFile:     filepath.Join(dir, "server.crt"),
			KeyFile:      filepath.Join(dir, "server.key"),
			ClientCAFile: filepath.Join(dir, "ca.crt"),
		},
		ca: testpki.NewCA(t, "xds test CA"),
	}
	f.ca.Server(t, "envoy-control-plane", "envoy-control-plane").Write(t, f.files.CertFile, f.files.KeyFile)
	testpki.WriteFile(t, f.files.ClientCAFile, f.ca.PEM)
	return f
}

// write replaces path with data and moves its mtime forward.
func (f *fixture) write(t *testing.T, path string, data []byte) {
	t.Helper()
	testpki.WriteFile(t, path, data)
	f.bump += time.Second
	ts := time.Now().Add(f.bump)
	if err := os.Chtimes(path, ts, ts); err != nil {
		t.Fatal(err)
	}
}

func TestNewValidatesFiles(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := New(newFixture(t).files, logger); err != nil {
		t.Fatalf("valid files: %v", err)
	}

	tests := []struct {
		name    string
		mutate  func(t *testing.T, f *fixture)
		wantErr string
	}{
		{"missing cert", func(t *testing.T, f *fixture) { _ = os.Remove(f.files.CertFile) }, "server.crt"},
		{"key does not match cert", func(t *testing.T, f *fixture) {
			other := f.ca.Server(t, "other", "other")
			testpki.WriteFile(t, f.files.KeyFile, other.KeyPEM)
		}, "does not match"},
		{"garbage cert", func(t *testing.T, f *fixture) { testpki.WriteFile(t, f.files.CertFile, []byte("nope")) }, "server certificate"},
		{"empty CA bundle", func(t *testing.T, f *fixture) { testpki.WriteFile(t, f.files.ClientCAFile, nil) }, "no PEM CERTIFICATE"},
		{"CA bundle with only a key", func(t *testing.T, f *fixture) {
			testpki.WriteFile(t, f.files.ClientCAFile, f.ca.Server(t, "x", "x").KeyPEM)
		}, "no PEM CERTIFICATE"},
		{"corrupt CA certificate", func(t *testing.T, f *fixture) {
			testpki.WriteFile(t, f.files.ClientCAFile, []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
		}, "client CA"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			tt.mutate(t, f)
			_, err := New(f.files, logger)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err=%v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestTLSConfigPolicy(t *testing.T) {
	r, err := New(newFixture(t).files, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*tls.Config{r.TLSConfig(), r.configForClient()} {
		if c.MinVersion != tls.VersionTLS12 || len(c.NextProtos) != 1 || c.NextProtos[0] != "h2" {
			t.Fatalf("MinVersion=%x NextProtos=%v", c.MinVersion, c.NextProtos)
		}
	}
	if c := r.configForClient(); c.ClientAuth != tls.RequireAndVerifyClientCert || c.ClientCAs == nil || len(c.Certificates) != 1 {
		t.Fatalf("per-client config: %+v", c)
	}
}

// serve runs a TLS server with r's config on loopback; every accepted
// connection that completes the handshake is sent "ok".
func serve(t *testing.T, r *Reloader) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	tln := tls.NewListener(ln, r.TLSConfig())
	go func() {
		for {
			conn, err := tln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if conn.(*tls.Conn).Handshake() == nil {
					_, _ = conn.Write([]byte("ok"))
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// handshake connects with client (nil for no client certificate), trusting
// serverCA, and returns the server's leaf certificate and whether the
// server accepted the client.
func handshake(t *testing.T, addr string, serverCA *testpki.CA, client *tls.Certificate) (*x509.Certificate, bool) {
	t.Helper()
	cfg := &tls.Config{RootCAs: serverCA.Pool(), ServerName: "envoy-control-plane", NextProtos: []string{"h2"}}
	if client != nil {
		cfg.Certificates = []tls.Certificate{*client}
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	leaf := conn.ConnectionState().PeerCertificates[0]
	got, _ := io.ReadAll(conn)
	return leaf, string(got) == "ok"
}

func TestReloadServerCertificate(t *testing.T) {
	f := newFixture(t)
	logs := &syncBuffer{}
	r, err := New(f.files, slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	addr := serve(t, r)
	client := f.ca.Client(t, "envoy").TLSCertificate(t)

	first, ok := handshake(t, addr, f.ca, &client)
	if !ok {
		t.Fatal("valid client rejected")
	}

	// Rotate the server certificate: new handshakes see it.
	next := f.ca.Server(t, "envoy-control-plane", "envoy-control-plane")
	f.write(t, f.files.CertFile, next.CertPEM)
	f.write(t, f.files.KeyFile, next.KeyPEM)
	second, ok := handshake(t, addr, f.ca, &client)
	if !ok {
		t.Fatal("valid client rejected after rotation")
	}
	if second.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatalf("server still presents serial %v after rotation", first.SerialNumber)
	}

	// A corrupt replacement keeps the previous certificate, logged once
	// however many handshakes follow.
	f.write(t, f.files.CertFile, []byte("-----BEGIN CERTIFICATE-----\ngarbage\n-----END CERTIFICATE-----\n"))
	for range 3 {
		got, ok := handshake(t, addr, f.ca, &client)
		if !ok || got.SerialNumber.Cmp(second.SerialNumber) != 0 {
			t.Fatalf("after corrupt reload: accepted=%v serial=%v, want serial %v", ok, got.SerialNumber, second.SerialNumber)
		}
	}
	if n := strings.Count(logs.String(), "reload failed"); n != 1 {
		t.Fatalf("logged %d reload failures, want 1:\n%s", n, logs)
	}

	// A half-written rotation (new cert, old key) is also rejected; once the
	// key follows, the new pair is served.
	third := f.ca.Server(t, "envoy-control-plane", "envoy-control-plane")
	f.write(t, f.files.CertFile, third.CertPEM)
	if got, _ := handshake(t, addr, f.ca, &client); got.SerialNumber.Cmp(second.SerialNumber) != 0 {
		t.Fatalf("mismatched pair was served: serial %v", got.SerialNumber)
	}
	f.write(t, f.files.KeyFile, third.KeyPEM)
	got, ok := handshake(t, addr, f.ca, &client)
	if !ok || got.SerialNumber.Cmp(second.SerialNumber) == 0 || got.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatalf("after fixed rotation: accepted=%v serial=%v", ok, got.SerialNumber)
	}
	if n := strings.Count(logs.String(), "reload failed"); n != 2 {
		t.Fatalf("logged %d reload failures, want 2:\n%s", n, logs)
	}
}

func TestReloadClientCA(t *testing.T) {
	f := newFixture(t)
	r, err := New(f.files, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	addr := serve(t, r)
	oldClient := f.ca.Client(t, "envoy").TLSCertificate(t)
	newCA := testpki.NewCA(t, "next client CA")
	newClient := newCA.Client(t, "envoy").TLSCertificate(t)

	if _, ok := handshake(t, addr, f.ca, &oldClient); !ok {
		t.Fatal("client of the configured CA rejected")
	}
	if _, ok := handshake(t, addr, f.ca, &newClient); ok {
		t.Fatal("client of an unconfigured CA accepted")
	}
	if _, ok := handshake(t, addr, f.ca, nil); ok {
		t.Fatal("client without a certificate accepted")
	}

	f.write(t, f.files.ClientCAFile, newCA.PEM)
	if _, ok := handshake(t, addr, f.ca, &newClient); !ok {
		t.Fatal("client of the rotated-in CA rejected")
	}
	if _, ok := handshake(t, addr, f.ca, &oldClient); ok {
		t.Fatal("client of the rotated-out CA accepted")
	}
}
