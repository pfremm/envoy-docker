// Package xdstls provides the mutual-TLS server configuration of the xDS
// gRPC server: a server certificate and a client CA bundle read from PEM
// files, re-read without a restart when the files change on disk.
package xdstls

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// Files are the PEM files backing the xDS server's mTLS material.
type Files struct {
	// CertFile and KeyFile are the server certificate (chain) and its
	// private key.
	CertFile string
	KeyFile  string
	// ClientCAFile is the CA bundle every client certificate must chain to.
	ClientCAFile string
}

// material is one successfully loaded generation of the TLS files.
type material struct {
	cert *tls.Certificate
	cas  *x509.CertPool
}

// fileStamp identifies a version of a file by its modification time and
// size; the files are re-read only when a stamp changes.
type fileStamp struct {
	modTime time.Time
	size    int64
}

// Reloader serves the current mTLS material on every TLS handshake,
// re-reading the files whenever their mtime or size changed since the last
// attempt. A reload that fails keeps the last good material in service and
// is logged once per change of the files.
type Reloader struct {
	files  Files
	logger *slog.Logger

	mu sync.Mutex
	// stamps are the file stamps of the last load attempt, successful or
	// not, so a broken set of files is neither re-read nor re-logged on
	// every handshake.
	stamps [3]fileStamp
	cur    material
}

// New loads and validates files: the certificate and key must parse and
// match, and the CA bundle must hold at least one certificate.
func New(files Files, logger *slog.Logger) (*Reloader, error) {
	stamps, err := statAll(files)
	if err != nil {
		return nil, err
	}
	m, err := load(files)
	if err != nil {
		return nil, err
	}
	return &Reloader{files: files, logger: logger, stamps: stamps, cur: m}, nil
}

// TLSConfig returns the server tls.Config: TLS 1.2+, HTTP/2 ALPN, and a
// client certificate chaining to the client CA bundle required. Each
// handshake picks up the current material via GetConfigForClient.
func (r *Reloader) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"h2"},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return r.configForClient(), nil },
	}
}

func (r *Reloader) configForClient() *tls.Config {
	m := r.current()
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2"},
		Certificates: []tls.Certificate{*m.cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    m.cas,
	}
}

// current returns the material to serve, reloading it first if any file
// changed since the last attempt.
func (r *Reloader) current() material {
	r.mu.Lock()
	defer r.mu.Unlock()
	stamps, err := statAll(r.files)
	if err == nil && stamps == r.stamps {
		return r.cur
	}
	if err != nil {
		// A file that cannot be stat'ed (e.g. mid-rename) has no stamp to
		// compare; log it only if it is a new failure.
		if r.stamps != ([3]fileStamp{}) {
			r.logger.Error("xds mtls: reload failed, keeping the previous certificate and CA", "error", err)
		}
		r.stamps = [3]fileStamp{}
		return r.cur
	}
	r.stamps = stamps
	m, err := load(r.files)
	if err != nil {
		r.logger.Error("xds mtls: reload failed, keeping the previous certificate and CA", "error", err)
		return r.cur
	}
	r.cur = m
	r.logger.Info("xds mtls: reloaded certificate and client CA", "cert_file", r.files.CertFile, "client_ca_file", r.files.ClientCAFile)
	return r.cur
}

func statAll(files Files) ([3]fileStamp, error) {
	var out [3]fileStamp
	for i, path := range []string{files.CertFile, files.KeyFile, files.ClientCAFile} {
		fi, err := os.Stat(path)
		if err != nil {
			return [3]fileStamp{}, err
		}
		out[i] = fileStamp{modTime: fi.ModTime(), size: fi.Size()}
	}
	return out, nil
}

func load(files Files) (material, error) {
	cert, err := tls.LoadX509KeyPair(files.CertFile, files.KeyFile)
	if err != nil {
		return material{}, fmt.Errorf("loading xds server certificate %s / key %s: %w", files.CertFile, files.KeyFile, err)
	}
	cas, err := loadCAs(files.ClientCAFile)
	if err != nil {
		return material{}, fmt.Errorf("loading xds client CA %s: %w", files.ClientCAFile, err)
	}
	return material{cert: &cert, cas: cas}, nil
}

// loadCAs parses every CERTIFICATE block of a PEM bundle, failing on an
// unparsable certificate or a bundle without any.
func loadCAs(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	n := 0
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", n+1, err)
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 {
		return nil, errors.New("no PEM CERTIFICATE found")
	}
	return pool, nil
}
