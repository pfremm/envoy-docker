package dockerwatch

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/events"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

// metricValue returns the counter or gauge value of the series of family
// name carrying label=value (ignored when label is empty).
func metricValue(t *testing.T, reg *prometheus.Registry, name, label, value string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			match := label == ""
			for _, lp := range m.GetLabel() {
				if lp.GetName() == label && lp.GetValue() == value {
					match = true
				}
			}
			if !match {
				continue
			}
			if m.GetCounter() != nil {
				return m.GetCounter().GetValue()
			}
			return m.GetGauge().GetValue()
		}
	}
	return 0
}

func TestEventLoopCountsEventsByAction(t *testing.T) {
	m := metrics.New()
	ctx, cancel := context.WithCancel(context.Background())
	evCh := make(chan events.Message)
	errCh := make(chan error)
	done := make(chan error, 1)
	loop := eventLoop{debounce: 0, clock: newFakeClock(), logger: slog.New(slog.NewTextHandler(io.Discard, nil)), observer: m}
	go func() {
		done <- loop.run(ctx, evCh, errCh, nil, func() bool { return true })
	}()

	for _, action := range []events.Action{
		"start", "start", "die",
		"health_status: healthy", "health_status: unhealthy",
		"exec_start: /bin/sh -c true", // irrelevant for rescans, still counted
		"something_new",
	} {
		evCh <- events.Message{Type: events.ContainerEventType, Action: action, Actor: events.Actor{ID: "abc"}}
	}
	// Unbuffered: once this nil error is accepted, every event above has
	// been handled.
	errCh <- nil
	cancel()
	<-done

	for action, want := range map[string]float64{
		"start": 2, "die": 1, "health_status": 2, "exec_start": 1, "other": 1,
	} {
		if got := metricValue(t, m.Registry(), "envoy_cp_docker_events_total", "action", action); got != want {
			t.Errorf("docker_events_total{action=%q} = %v, want %v", action, got, want)
		}
	}
}

// fakeDocker is a dockerClient serving a fixed container list (or error)
// and an event stream that never delivers anything.
type fakeDocker struct {
	mu         sync.Mutex
	containers []container.Summary
	listErr    error
	lists      int
}

func (f *fakeDocker) ContainerList(context.Context, container.ListOptions) ([]container.Summary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists++
	return f.containers, f.listErr
}

func (f *fakeDocker) Events(ctx context.Context, _ events.ListOptions) (<-chan events.Message, <-chan error) {
	return make(chan events.Message), make(chan error)
}

func (f *fakeDocker) Close() error { return nil }

func TestWatcherReportsScanAndDiscoveryRejections(t *testing.T) {
	fake := &fakeDocker{containers: []container.Summary{
		e2eContainer("good", "10.0.0.1", map[string]string{
			"envoy.enable": "true", "envoy.http.routers.web.subdomain": "web", "envoy.http.routers.web.port": "80",
		}),
		e2eContainer("badport", "10.0.0.2", map[string]string{
			"envoy.enable": "true", "envoy.http.routers.api.subdomain": "api", "envoy.http.routers.api.port": "not-a-port",
		}),
		e2eContainer("badrule", "10.0.0.3", map[string]string{
			"envoy.enable": "true", "envoy.http.routers.r.subdomain": "r", "envoy.http.routers.r.port": "80", "envoy.http.routers.r.rule": "Host(",
		}),
		e2eContainer("dupname", "10.0.0.4", map[string]string{
			"envoy.enable": "true", "envoy.http.routers.web.subdomain": "other", "envoy.http.routers.web.port": "80",
		}),
	}}
	m := metrics.New()
	w := &Watcher{cli: fake, defaultNetwork: "proxy", resyncInterval: time.Hour, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	w.SetObserver(m)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	updates := make(chan model.Configuration)
	done := make(chan error, 1)
	before := time.Now()
	go func() { done <- w.Run(ctx, updates) }()

	var got model.Configuration
	select {
	case got = <-updates:
	case <-time.After(5 * time.Second):
		t.Fatal("no update from the initial scan")
	}
	cancel()
	<-done

	// Containers are scanned in ID order, so dupname claims router name
	// "web" first and good's router is the duplicate.
	if _, ok := got.HTTP.Routes["other"]; !ok || len(got.HTTP.Routes) != 1 {
		t.Fatalf("routes = %v, want only other", got.HTTP.Routes)
	}
	want := map[string]int{
		string(metrics.ReasonInvalidLabel): 1,
		string(metrics.ReasonInvalidRule):  1,
		string(metrics.ReasonConflict):     1,
	}
	if len(got.Rejected) != len(want) {
		t.Errorf("Rejected = %v, want %v", got.Rejected, want)
	}
	for k, n := range want {
		if got.Rejected[k] != n {
			t.Errorf("Rejected[%s] = %d, want %d (all: %v)", k, got.Rejected[k], n, got.Rejected)
		}
	}
	// The scan also carries one sorted record per rejected router.
	if len(got.Rejections) != 3 || got.Rejections[0].Name != "api" || got.Rejections[1].Name != "r" || got.Rejections[2].Name != "web" {
		t.Errorf("Rejections:\n%s", dumpRejections(got.Rejections))
	}

	ts := metricValue(t, m.Registry(), "envoy_cp_docker_last_successful_scan_timestamp_seconds", "", "")
	if ts < float64(before.Unix()) || ts > float64(time.Now().Unix()+1) {
		t.Errorf("last scan timestamp = %v, want around %v", ts, before.Unix())
	}
}

func TestWatcherFailedScanLeavesTimestampUnset(t *testing.T) {
	fake := &fakeDocker{listErr: errors.New("daemon unavailable")}
	m := metrics.New()
	w := &Watcher{cli: fake, defaultNetwork: "proxy", resyncInterval: time.Hour, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	w.SetObserver(m)

	ctx, cancel := context.WithCancel(context.Background())
	updates := make(chan model.Configuration)
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx, updates) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		fake.mu.Lock()
		lists := fake.lists
		fake.mu.Unlock()
		if lists > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("watcher never listed containers")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	if ts := metricValue(t, m.Registry(), "envoy_cp_docker_last_successful_scan_timestamp_seconds", "", ""); ts != 0 {
		t.Errorf("last scan timestamp = %v after a failed scan, want 0", ts)
	}
}
