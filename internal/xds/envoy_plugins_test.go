package xds_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
	"github.com/bryanpfremm/envoy-control-plane/internal/xds"
)

// TestEnvoyValidatesPluginSnapshot renders a plugin catalog (a local module
// in every phase plus a remote, sha256-pinned one) with routers enabling
// them, one with a config override, and runs `envoy --mode validate` on it.
// Validate mode instantiates the Wasm VM, so the local modules are
// xds.PlaceholderWasmModule. Same environment as
// TestEnvoyValidatesHTTPSStaticRoutes.
func TestEnvoyValidatesPluginSnapshot(t *testing.T) {
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin == "" {
		t.Skip("ENVOY_BIN not set")
	}
	dir := t.TempDir()
	module := filepath.Join(dir, "plugin.wasm")
	if err := os.WriteFile(module, xds.PlaceholderWasmModule, 0o644); err != nil {
		t.Fatal(err)
	}
	cat := plugins.Parse("plugins.yaml", []byte(`plugins:
  - {name: early, kind: wasm, phase: pre_auth, source: {path: `+module+`}}
  - {name: mid, kind: wasm, phase: post_auth, failure_mode: open, vm_id: shared, source: {path: `+module+`}}
  - {name: late, kind: wasm, phase: pre_router, vm_id: shared, root_id: late, source: {path: `+module+`}, config: {header: x-a, value: b}}
  - name: remote
    kind: wasm
    source: {url: "https://plugins.example.com/remote.wasm", sha256: "`+strings.Repeat("0", 64)+`"}
`))
	if len(cat.Plugins) != 4 {
		t.Fatalf("catalog: %v %v", cat.LoadErr, cat.Invalid)
	}
	route := func(name string, plugs ...model.PluginMiddleware) model.Route {
		r := model.Route{Subdomain: name, RouterName: name, Source: model.SourceDocker, Endpoints: []model.Endpoint{{Address: "127.0.0.1", Port: 1}}}
		for i := range plugs {
			r.Middlewares = append(r.Middlewares, model.Middleware{Name: name + plugs[i].Name, Plugin: &plugs[i]})
		}
		return r
	}
	snap, err := xds.BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: map[string]model.Route{
		"a":     route("a", model.PluginMiddleware{Name: "late", Config: `{"value":"route"}`}, model.PluginMiddleware{Name: "early"}),
		"b":     route("b", model.PluginMiddleware{Name: "mid"}, model.PluginMiddleware{Name: "remote"}),
		"plain": route("plain"),
	}}, xds.Config{
		BaseDomain: "example.com", HTTPPort: envPort(t, "ENVOY_VALIDATE_HTTP_PORT", 18080), HTTPSPort: envPort(t, "ENVOY_VALIDATE_HTTPS_PORT", 18443),
		CertSecretName: "cert", ACMESDSClusterName: "acme", Plugins: cat,
	})
	if err != nil {
		t.Fatal(err)
	}
	runEnvoyValidate(t, envoyBin, dir, snap)

	// A module path that only exists in the Envoy container fails
	// validation unless the check command's placeholder replaces it.
	missing := plugins.Parse("plugins.yaml", []byte("plugins:\n  - {name: p, kind: wasm, source: {path: /nonexistent/p.wasm}}\n"))
	snap, err = xds.BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: map[string]model.Route{"a": route("a", model.PluginMiddleware{Name: "p"})}},
		xds.Config{BaseDomain: "example.com", HTTPPort: 18080, HTTPSPort: 18443, CertSecretName: "cert", ACMESDSClusterName: "acme", Plugins: missing})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := envoyValidate(t, envoyBin, t.TempDir(), snap, nil); err == nil {
		t.Error("envoy accepted a missing module")
	}
	var replaced []string
	pdir := t.TempDir()
	if out, err := envoyValidate(t, envoyBin, pdir, snap, func(b *bootstrapv3.Bootstrap) {
		replaced, err = xds.PlaceholderMissingPluginFiles(b, pdir)
		if err != nil {
			t.Fatal(err)
		}
	}); err != nil {
		t.Fatalf("placeholder module rejected: %v\n%s", err, out)
	}
	if len(replaced) != 1 || replaced[0] != "/nonexistent/p.wasm" {
		t.Errorf("replaced = %v", replaced)
	}
}
