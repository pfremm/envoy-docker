package main

import (
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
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
