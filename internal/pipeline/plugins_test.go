package pipeline

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/bryanpfremm/envoy-control-plane/internal/config"
	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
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
`))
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
