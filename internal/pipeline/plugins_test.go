package pipeline

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"

	"github.com/bryanpfremm/envoy-control-plane/internal/config"
	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
	"github.com/bryanpfremm/envoy-control-plane/internal/xds"
)

// TestBuildPlugins: catalog rejections and a failed catalog reload are
// recorded (not counted), routers using an unknown plugin are rejected
// with reason plugin, and Result.Plugins counts the routers enabling each
// loaded plugin.
func TestBuildPlugins(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, err := config.LoadFrom(func(k string) string { return map[string]string{"BASE_DOMAIN": "example.com"}[k] })
	if err != nil {
		t.Fatal(err)
	}
	cat := plugins.Parse("/etc/plugins.yaml", []byte(`plugins:
  - {name: hdr, kind: wasm, source: {path: /p/hdr.wasm}}
  - {name: idle, kind: wasm, source: {path: /p/idle.wasm}}
  - {name: proc, kind: ext_proc}
`), plugins.Options{})

	docker := model.Configuration{HTTP: model.HTTPConfiguration{
		Routes: map[string]model.Route{
			"a":    {Subdomain: "a", RouterName: "a", Source: model.SourceDocker, Endpoints: ep("10.0.0.1"), MiddlewareNames: []string{"hdr"}},
			"b":    {Subdomain: "b", RouterName: "b", Source: model.SourceDocker, Endpoints: ep("10.0.0.2"), MiddlewareNames: []string{"hdr"}},
			"bad":  {Subdomain: "bad", RouterName: "bad", Source: model.SourceDocker, Endpoints: ep("10.0.0.3"), MiddlewareNames: []string{"nope"}},
			"none": {Subdomain: "none", RouterName: "none", Source: model.SourceDocker, Endpoints: ep("10.0.0.4")},
		},
		Middlewares: map[string]model.Middleware{
			"hdr":  {Name: "hdr", Plugin: &model.PluginMiddleware{Name: "hdr"}},
			"nope": {Name: "nope", Plugin: &model.PluginMiddleware{Name: "nope"}},
		},
	}}
	file := &model.Rejection{Source: plugins.SourceName, Kind: model.KindFile, Name: "plugins.yaml", Reason: plugins.ReasonName, Message: "reload failed"}
	res, err := Build(SnapshotConfig(&cfg, logger), Inputs{Docker: docker, Plugins: cat, PluginsFile: file}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := res.Published["bad"]; ok || len(res.Published) != 3 {
		t.Errorf("published = %v", res.Published)
	}
	var rows []string
	for _, r := range res.Rejections {
		rows = append(rows, r.Source+"|"+r.Kind+"|"+r.Name+"|"+r.Reason)
	}
	got := strings.Join(rows, "\n")
	for _, want := range []string{"plugins|plugin|proc|plugin", "plugins|file|plugins.yaml|plugin", "docker|router|bad|plugin"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing record %s in:\n%s", want, got)
		}
	}
	if n := res.Routers.Rejected[metrics.Rejection{Source: metrics.SourceDocker, Reason: metrics.ReasonPlugin}]; n != 1 {
		t.Errorf("plugin rejections counted = %d (%v)", n, res.Routers.Rejected)
	}
	if len(res.Routers.Rejected) != 1 {
		t.Errorf("catalog records counted as routers: %v", res.Routers.Rejected)
	}
	if len(res.Plugins) != 2 || res.Plugins[0].Plugin.Name != "hdr" || res.Plugins[0].Routers != 2 || res.Plugins[1].Plugin.Name != "idle" || res.Plugins[1].Routers != 0 {
		t.Errorf("plugin statuses = %+v", res.Plugins)
	}
}

// TestBuildPluginAttempts: Inputs.PluginAttempts reaches the build: the
// ECDS content (and so the global version) moves.
func TestBuildPluginAttempts(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, err := config.LoadFrom(func(k string) string { return map[string]string{"BASE_DOMAIN": "example.com"}[k] })
	if err != nil {
		t.Fatal(err)
	}
	cat := plugins.Parse("/etc/plugins.yaml", []byte("plugins:\n  - {name: hdr, kind: wasm, source: {path: /p/hdr.wasm}}\n"), plugins.Options{})
	build := func(attempts map[string]int) (string, string, int) {
		t.Helper()
		res, err := Build(SnapshotConfig(&cfg, logger), Inputs{Plugins: cat, PluginAttempts: attempts}, logger)
		if err != nil {
			t.Fatal(err)
		}
		v, err := xds.SnapshotVersion(res.Snapshot)
		if err != nil {
			t.Fatal(err)
		}
		e, err := xds.ExtensionConfigVersion(res.Snapshot)
		if err != nil {
			t.Fatal(err)
		}
		return v, e, len(res.Snapshot.GetResources(resourcev3.ListenerType))
	}
	v0, e0, l0 := build(nil)
	v1, e1, l1 := build(map[string]int{"hdr": 1})
	if v0 == v1 || e0 == e1 || l0 != l1 {
		t.Fatalf("attempt not applied: %s/%s -> %s/%s", v0, e0, v1, e1)
	}
}
