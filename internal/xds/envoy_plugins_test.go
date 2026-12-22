package xds_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	matchingv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/common/matching/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	cachetypes "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/types/known/anypb"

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
`), plugins.Options{})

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
	missing := plugins.Parse("plugins.yaml", []byte("plugins:\n  - {name: p, kind: wasm, source: {path: /nonexistent/p.wasm}}\n"), plugins.Options{})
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

// TestEnvoyValidatesExtProcSnapshot renders ext_proc plugins (plain and
// TLS services, every phase, every processing mode field, mutation rules
// and timeouts) next to a wasm plugin, with routers enabling them with and
// without a processing_mode override, and runs `envoy --mode validate` on
// it. Same environment as TestEnvoyValidatesHTTPSStaticRoutes.
func TestEnvoyValidatesExtProcSnapshot(t *testing.T) {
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
  - {name: wasm, kind: wasm, source: {path: `+module+`}}
  - {name: tagger, kind: ext_proc, service: {address: "127.0.0.1:9000"}}
  - name: guard
    kind: ext_proc
    phase: pre_auth
    failure_mode: open
    service: {address: "proc.example.com:8443", tls: true}
    processing_mode: {request_headers: send, response_headers: skip, request_body: buffered, response_body: streamed}
    timeouts: {message: 500ms, max_message: 2s}
    mutation_rules: {headers: true, routing_headers: true, envoy_headers: true, allow: "^x-", deny: "^x-secret", reject_disallowed: true, immediate_response: false}
  - name: locked
    kind: ext_proc
    phase: post_auth
    service: {address: "10.0.0.7:9443", tls: true, server_name: proc.internal}
    mutation_rules: {headers: false}
`), plugins.Options{})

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
		"a":     route("a", model.PluginMiddleware{Name: "tagger", Config: `{"processing_mode":{"response_headers":"skip","request_body":"streamed","response_body":"buffered"}}`}, model.PluginMiddleware{Name: "wasm"}),
		"b":     route("b", model.PluginMiddleware{Name: "guard"}, model.PluginMiddleware{Name: "locked"}),
		"c":     route("c", model.PluginMiddleware{Name: "tagger"}),
		"plain": route("plain"),
	}}, xds.Config{
		BaseDomain: "example.com", HTTPPort: envPort(t, "ENVOY_VALIDATE_HTTP_PORT", 18080), HTTPSPort: envPort(t, "ENVOY_VALIDATE_HTTPS_PORT", 18443),
		CertSecretName: "cert", ACMESDSClusterName: "acme", Plugins: cat,
	})
	if err != nil {
		t.Fatal(err)
	}
	runEnvoyValidate(t, envoyBin, dir, snap)
}

// TestEnvoyValidatesPluginDefaultsAndRetryNames validates, with `envoy
// --mode validate`, (1) the no-op default configs of failure_mode: open
// plugins of both kinds, by serving each plugin's default_config as its
// config, and (2) retried plugins, whose wrapped wasm extension is named
// envoy.filters.http.wasm.retry-<n> (Envoy resolves it by type). Same
// environment as TestEnvoyValidatesHTTPSStaticRoutes.
func TestEnvoyValidatesPluginDefaultsAndRetryNames(t *testing.T) {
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
  - {name: w, kind: wasm, failure_mode: open, source: {path: `+module+`}}
  - {name: p, kind: ext_proc, failure_mode: open, service: {address: "127.0.0.1:9000"}}
  - name: remote
    kind: wasm
    source: {url: "https://plugins.example.com/remote.wasm", sha256: "`+strings.Repeat("0", 64)+`"}
`), plugins.Options{})

	if len(cat.Plugins) != 3 {
		t.Fatalf("catalog: %v", cat.Invalid)
	}
	route := func(name string, plugs ...string) model.Route {
		r := model.Route{Subdomain: name, RouterName: name, Source: model.SourceDocker, Endpoints: []model.Endpoint{{Address: "127.0.0.1", Port: 1}}}
		for _, p := range plugs {
			r.Middlewares = append(r.Middlewares, model.Middleware{Name: name + p, Plugin: &model.PluginMiddleware{Name: p}})
		}
		return r
	}
	routes := model.HTTPConfiguration{Routes: map[string]model.Route{
		"a": route("a", "w", "remote"),
		// A route override of the processing mode on top of the no-op.
		"b": {Subdomain: "b", RouterName: "b", Source: model.SourceDocker, Endpoints: []model.Endpoint{{Address: "127.0.0.1", Port: 1}},
			Middlewares: []model.Middleware{{Name: "bp", Plugin: &model.PluginMiddleware{Name: "p", Config: `{"processing_mode":{"request_body":"buffered","response_headers":"send"}}`}}}},
	}}
	cfg := xds.Config{
		BaseDomain: "example.com", HTTPPort: envPort(t, "ENVOY_VALIDATE_HTTP_PORT", 18080), HTTPSPort: envPort(t, "ENVOY_VALIDATE_HTTPS_PORT", 18443),
		CertSecretName: "cert", ACMESDSClusterName: "acme", Plugins: cat,
		PluginAttempts: map[string]int{"w": 1, "remote": 7},
	}
	snap, err := xds.BuildSnapshotForConfig("1", routes, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ecds := snap.GetResources(resourcev3.ExtensionConfigType)
	for name, want := range map[string]string{"envoy.filters.http.wasm.w": "envoy.filters.http.wasm.retry-1", "envoy.filters.http.wasm.remote": "envoy.filters.http.wasm.retry-7"} {
		ewm := &matchingv3.ExtensionWithMatcher{}
		mustUnmarshal(t, ecds[name].(*corev3.TypedExtensionConfig).GetTypedConfig(), ewm)
		if got := ewm.GetExtensionConfig().GetName(); got != want {
			t.Fatalf("%s wraps %s, want %s", name, got, want)
		}
	}
	runEnvoyValidate(t, envoyBin, dir, snap)

	// Serve each open plugin's default_config (taken from the listener)
	// as its ECDS config.
	listener := snap.GetResources(resourcev3.ListenerType)["https_listener"].(*listenerv3.Listener)
	hcm := &hcmv3.HttpConnectionManager{}
	mustUnmarshal(t, listener.GetFilterChains()[0].GetFilters()[0].GetTypedConfig(), hcm)
	defaults := map[string]*anypb.Any{}
	for _, f := range hcm.GetHttpFilters() {
		if d := f.GetConfigDiscovery().GetDefaultConfig(); d != nil {
			defaults[f.Name] = d
		}
	}
	if len(defaults) != 2 {
		t.Fatalf("default configs %v", defaults)
	}
	resources := map[resourcev3.Type][]cachetypes.Resource{}
	for _, typeURL := range []string{resourcev3.ListenerType, resourcev3.RouteType, resourcev3.ClusterType, resourcev3.EndpointType, resourcev3.ExtensionConfigType} {
		for name, r := range snap.GetResources(typeURL) {
			if d, ok := defaults[name]; ok && typeURL == resourcev3.ExtensionConfigType {
				r = &corev3.TypedExtensionConfig{Name: name, TypedConfig: d}
			}
			resources[typeURL] = append(resources[typeURL], r)
		}
	}
	noop, err := cachev3.NewSnapshot("1", resources)
	if err != nil {
		t.Fatal(err)
	}
	runEnvoyValidate(t, envoyBin, t.TempDir(), noop)
}

// TestEnvoyValidatesDynamicModuleSnapshot renders dynamic_module plugins
// (failing closed and open, in two phases, sharing a library) next to a
// wasm plugin, with routers enabling them with and without a config
// override, and runs `envoy --mode validate` on it. The library does not
// exist here: xds.EnvoyValidate never loads native code, it validates the
// config with a no-op filter in each module's place and reports them.
// Same environment as TestEnvoyValidatesHTTPSStaticRoutes.
func TestEnvoyValidatesDynamicModuleSnapshot(t *testing.T) {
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
  - {name: banner, kind: dynamic_module, module: nonexistent_header, envoy_version: "1.37.0", config: {header: x-a, value: b}}
  - {name: tagger, kind: dynamic_module, module: nonexistent_header, envoy_version: "1.37.0", filter_name: tag, phase: pre_auth, failure_mode: open}
  - {name: late, kind: wasm, source: {path: `+module+`}}
`), plugins.Options{EnvoyVersion: "1.37.0"})
	if len(cat.Plugins) != 3 {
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
		"a":     route("a", model.PluginMiddleware{Name: "banner", Config: `{"value":"route"}`}, model.PluginMiddleware{Name: "late"}),
		"b":     route("b", model.PluginMiddleware{Name: "tagger"}, model.PluginMiddleware{Name: "banner"}),
		"plain": route("plain"),
	}}, xds.Config{
		BaseDomain: "example.com", HTTPPort: envPort(t, "ENVOY_VALIDATE_HTTP_PORT", 18080), HTTPSPort: envPort(t, "ENVOY_VALIDATE_HTTPS_PORT", 18443),
		CertSecretName: "cert", ACMESDSClusterName: "acme", Plugins: cat,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := xds.EnvoyValidate(context.Background(), envoyBin, dir, snap, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Passed {
		t.Fatalf("envoy rejected the dynamic module snapshot:\n%s", res.Output)
	}
	if got := strings.Join(res.DynamicModules, ","); got != "banner (libnonexistent_header.so),tagger (libnonexistent_header.so)" {
		t.Errorf("DynamicModules = %s", got)
	}
}
