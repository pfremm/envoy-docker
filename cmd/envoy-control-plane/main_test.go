package main

import (
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"

	"github.com/bryanpfremm/envoy-control-plane/internal/config"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/pipeline"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
	"github.com/bryanpfremm/envoy-control-plane/internal/xds"
)

func dockerConfig(subdomain string) model.Configuration {
	return model.Configuration{HTTP: model.HTTPConfiguration{Routes: map[string]model.Route{subdomain: {Subdomain: subdomain}}}}
}

// TestBuildLoop: a docker update re-checks the static file then builds it;
// a static change rebuilds with the last docker configuration; closing
// updates ends the loop.
func TestBuildLoop(t *testing.T) {
	updates := make(chan model.Configuration)
	changed := make(chan struct{}, 1)
	built := make(chan model.Configuration)
	var reloads atomic.Int32
	loop := buildLoop{
		updates: updates,
		changed: changed,
		reload:  func() bool { reloads.Add(1); return false },
		apply:   func(c model.Configuration) error { built <- c; return nil },
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	done := make(chan struct{})
	go func() { loop.run(dockerConfig("initial")); close(done) }()

	next := func(want string) {
		t.Helper()
		select {
		case c := <-built:
			if _, ok := c.HTTP.Routes[want]; !ok {
				t.Fatalf("built %v, want the %q docker config", c.HTTP.Routes, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no build for %q", want)
		}
	}

	// Before any docker update, a static change rebuilds the initial config.
	changed <- struct{}{}
	next("initial")
	if n := reloads.Load(); n != 0 {
		t.Errorf("reloads after a static change = %d, want 0 (Watch already reloaded)", n)
	}

	updates <- dockerConfig("web")
	next("web")
	if n := reloads.Load(); n != 1 {
		t.Errorf("reloads after a docker update = %d, want 1", n)
	}

	changed <- struct{}{}
	next("web")

	close(updates)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not return after updates closed")
	}
}

// TestBuildLoop_NoStaticConfig: a nil changed channel never fires.
func TestBuildLoop_NoStaticConfig(t *testing.T) {
	updates := make(chan model.Configuration, 1)
	var builds atomic.Int32
	loop := buildLoop{
		updates: updates,
		reload:  func() bool { return false },
		apply:   func(model.Configuration) error { builds.Add(1); return nil },
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	updates <- dockerConfig("web")
	close(updates)
	loop.run(model.Configuration{})
	if n := builds.Load(); n != 1 {
		t.Errorf("builds = %d, want 1", n)
	}
}

// TestRunCheckDispatch: "check" and "--check" run the check command; no
// arguments (or anything else) run the control plane as before.
func TestRunCheckDispatch(t *testing.T) {
	env := func(k string) (string, bool) {
		if k == "BASE_DOMAIN" {
			return "example.com", true
		}
		return "", false
	}
	for _, args := range [][]string{nil, {}, {"serve"}, {"-check"}} {
		if _, ok := runCheck(args, io.Discard, io.Discard, env); ok {
			t.Errorf("runCheck(%q) ran the check command", args)
		}
	}
	for _, first := range []string{"check", "--check"} {
		var stdout, stderr strings.Builder
		code, ok := runCheck([]string{first, "--report", "json"}, &stdout, &stderr, env)
		if !ok || code != 0 || !strings.Contains(stdout.String(), `"version"`) {
			t.Errorf("%s: ok %v code %d stdout %q stderr %q", first, ok, code, stdout.String(), stderr.String())
		}
		code, ok = runCheck([]string{first, "--help"}, &stdout, &stderr, env)
		if !ok || code != 0 || !strings.Contains(stdout.String(), "Usage: envoy-control-plane check") {
			t.Errorf("%s --help: ok %v code %d", first, ok, code)
		}
		if code, _ := runCheck([]string{first, "--nope"}, io.Discard, io.Discard, env); code != 2 {
			t.Errorf("%s --nope: code %d, want 2", first, code)
		}
	}
}

// TestBuildLoop_PluginRetry: a due plugin retry rebuilds the last docker
// configuration.
func TestBuildLoop_PluginRetry(t *testing.T) {
	updates := make(chan model.Configuration)
	retry := make(chan struct{}, 1)
	built := make(chan model.Configuration)
	loop := buildLoop{
		updates: updates,
		retry:   retry,
		reload:  func() bool { return false },
		apply:   func(c model.Configuration) error { built <- c; return nil },
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	done := make(chan struct{})
	go func() { loop.run(dockerConfig("initial")); close(done) }()
	updates <- dockerConfig("web")
	<-built
	retry <- struct{}{}
	select {
	case c := <-built:
		if _, ok := c.HTTP.Routes["web"]; !ok {
			t.Fatalf("retry built %v, want the last docker config", c.HTTP.Routes)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no build for the retry")
	}
	close(updates)
	<-done
}

// TestXDSStatusViewLabelsECDS: the info page names the ECDS type.
func TestXDSStatusViewLabelsECDS(t *testing.T) {
	rows := xdsStatusView([]xds.AckState{{Node: "edge", TypeURL: resourcev3.ExtensionConfigType, Nacked: true, NackedVersion: "e1"}})
	if len(rows) != 1 || rows[0].Type != "extension_config" || !rows[0].Nacked {
		t.Fatalf("rows = %+v", rows)
	}
}

// TestBuildInfoViewDynamicModule: the info view shows ENVOY_VERSION, and a
// dynamic module's library as its source, with no VM id or digest.
func TestBuildInfoViewDynamicModule(t *testing.T) {
	cat := plugins.Parse("p.yaml", []byte("plugins:\n  - {name: banner, kind: dynamic_module, module: header, envoy_version: \"1.37.0\", config: {secret: s3cret}}\n"), plugins.Options{EnvoyVersion: "1.37.0"})
	v := buildInfoView(config.Config{EnvoyVersion: "1.37.0"}, nil, nil, []pipeline.PluginStatus{{Plugin: cat.Plugins["banner"], Routers: 2}}, "v1")
	if v.Settings.EnvoyVersion != "1.37.0" || len(v.Plugins) != 1 {
		t.Fatalf("view = %+v", v)
	}
	p := v.Plugins[0]
	if p.Kind != plugins.KindDynamicModule || p.Source != "libheader.so" || p.VMID != "" || p.SHA256 != "" || p.Routers != 2 {
		t.Errorf("plugin row = %+v", p)
	}
}
