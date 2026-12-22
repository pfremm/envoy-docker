package xds

import (
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
)

// fakeRetryTimers records the retrier's scheduled timers.
type fakeRetryTimers struct {
	mu     sync.Mutex
	timers []*fakeRetryTimer
}

type fakeRetryTimer struct {
	delay   time.Duration
	f       func()
	stopped bool
}

func (t *fakeRetryTimer) Stop() bool { t.stopped = true; return true }

func (f *fakeRetryTimers) after(d time.Duration, fn func()) retryTimer {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := &fakeRetryTimer{delay: d, f: fn}
	f.timers = append(f.timers, t)
	return t
}

func (f *fakeRetryTimers) delays() []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []time.Duration
	for _, t := range f.timers {
		out = append(out, t.delay)
	}
	return out
}

func (f *fakeRetryTimers) last() *fakeRetryTimer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.timers[len(f.timers)-1]
}

// newTestRetrier returns a retrier with fake timers, a manual clock and a
// notify counter, logging to the returned buffer.
func newTestRetrier() (*PluginRetrier, *fakeRetryTimers, *time.Time, *atomic.Int32, *syncBuffer) {
	buf := &syncBuffer{}
	var notified atomic.Int32
	r := NewPluginRetrier(slog.New(slog.NewTextHandler(buf, nil)), func() { notified.Add(1) })
	timers := &fakeRetryTimers{}
	r.after = timers.after
	clock := time.Unix(1_700_000_000, 0)
	r.now = func() time.Time { return clock }
	return r, timers, &clock, &notified, buf
}

const retryCatalog = `plugins:
  - {name: auth, kind: wasm, source: {path: /p/shared.wasm}}
  - {name: auth-v2, kind: wasm, source: {path: /p/shared.wasm}}
  - {name: auth-x, kind: wasm, source: {path: /p/shared.wasm.bak}}
  - name: remote
    kind: wasm
    source: {url: "https://plugins.example.com/r.wasm", sha256: 1111111111111111111111111111111111111111111111111111111111111111}
  - {name: proc, kind: ext_proc, service: {address: "proc:9000"}}
`

func TestPluginRetrierAttribution(t *testing.T) {
	cat := plugins.Parse("/etc/plugins.yaml", []byte(retryCatalog), plugins.Options{})
	if len(cat.Plugins) != 5 {
		t.Fatalf("catalog: %v", cat.Invalid)
	}
	for _, tc := range []struct {
		name, typeURL, version, err string
		want                        map[string]int
	}{
		{"exact name", resourcev3.ExtensionConfigType, "v1", "Error adding or updating filter config: Unable to create Wasm plugin auth", map[string]int{"auth": 1}},
		{"name with sentence dot", resourcev3.ExtensionConfigType, "v1", "Unable to create Wasm plugin auth. retry", map[string]int{"auth": 1}},
		{"prefix name", resourcev3.ExtensionConfigType, "v1", "Unable to create Wasm plugin auth-v2", map[string]int{"auth-v2": 1}},
		{"name then newline", resourcev3.ExtensionConfigType, "v1", "Unable to create Wasm plugin auth-x\n", map[string]int{"auth-x": 1}},
		{"path with sentence dot", resourcev3.ExtensionConfigType, "v1", "Invalid path: /p/shared.wasm.", map[string]int{"auth": 1, "auth-v2": 1}},
		{"remote", resourcev3.ListenerType, "v1", "Error adding/updating listener(s) https_listener: Unable to create Wasm plugin remote", map[string]int{"remote": 1}},
		{"path shared by two", resourcev3.ExtensionConfigType, "v1", "Invalid path: /p/shared.wasm", map[string]int{"auth": 1, "auth-v2": 1}},
		{"prefix path", resourcev3.ExtensionConfigType, "v1", "Invalid path: /p/shared.wasm.bak", map[string]int{"auth-x": 1}},
		{"two plugins", resourcev3.ExtensionConfigType, "v1", "Unable to create Wasm plugin remote; Invalid path: /p/shared.wasm.bak", map[string]int{"remote": 1, "auth-x": 1}},
		{"unknown plugin", resourcev3.ExtensionConfigType, "v1", "Unable to create Wasm plugin nope", map[string]int{}},
		{"ext_proc is not wasm", resourcev3.ExtensionConfigType, "v1", "Unable to create Wasm plugin proc", map[string]int{}},
		{"unattributable", resourcev3.ExtensionConfigType, "v1", "Proto constraint validation failed", map[string]int{}},
		{"other type", resourcev3.ClusterType, "v1", "Unable to create Wasm plugin auth", map[string]int{}},
		{"unknown version", resourcev3.ExtensionConfigType, "", "Unable to create Wasm plugin auth", map[string]int{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, timers, _, _, _ := newTestRetrier()
			r.Attempts(cat)
			r.EnvoyNacked(tc.typeURL, tc.version, tc.err)
			if got := r.Attempts(cat); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("attempts %v, want %v", got, tc.want)
			}
			if len(timers.delays()) != len(tc.want) {
				t.Errorf("%d timers for %d plugins", len(timers.delays()), len(tc.want))
			}
		})
	}
}

func TestPluginRetrierCountsEachVersionOnce(t *testing.T) {
	cat := plugins.Parse("/etc/plugins.yaml", []byte(retryCatalog), plugins.Options{})
	r, timers, _, _, buf := newTestRetrier()
	r.Attempts(cat)
	const msg = "Unable to create Wasm plugin remote"
	r.EnvoyNacked(resourcev3.ExtensionConfigType, "v1", msg)
	r.EnvoyNacked(resourcev3.ExtensionConfigType, "v1", msg) // another replica
	if got := r.Attempts(cat)["remote"]; got != 1 {
		t.Fatalf("attempt %d after one version, want 1", got)
	}
	r.EnvoyNacked(resourcev3.ListenerType, "v1", msg) // same version string, other type
	r.EnvoyNacked(resourcev3.ExtensionConfigType, "v2", msg)
	if got := r.Attempts(cat)["remote"]; got != 3 {
		t.Fatalf("attempt %d, want 3", got)
	}
	if len(timers.delays()) != 3 {
		t.Fatalf("timers %v", timers.delays())
	}
	log := buf.String()
	for _, want := range []string{"level=INFO", "plugin=remote", "attempt=3", "expected to be refused once while Envoy downloads it"} {
		if !strings.Contains(log, want) {
			t.Errorf("log missing %q:\n%s", want, log)
		}
	}
}

func TestPluginRetrierBackoff(t *testing.T) {
	cat := plugins.Parse("/etc/plugins.yaml", []byte(retryCatalog), plugins.Options{})
	r, timers, clock, notified, _ := newTestRetrier()
	r.Attempts(cat)
	fail := func(version string) {
		t.Helper()
		r.EnvoyNacked(resourcev3.ExtensionConfigType, version, "Invalid path: /p/shared.wasm.bak")
	}
	var want []time.Duration
	for i, d := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60} {
		fail("v" + string(rune('a'+i)))
		want = append(want, d*time.Second)
		// The retry fires, the rebuild fails again just after.
		*clock = clock.Add(d * time.Second)
		timers.last().f()
	}
	if got := timers.delays(); !reflect.DeepEqual(got, want) {
		t.Fatalf("delays %v, want %v", got, want)
	}
	if notified.Load() != 8 {
		t.Fatalf("notified %d times", notified.Load())
	}
	// Each new failure replaced the previous timer.
	for _, tm := range timers.timers[:len(timers.timers)-1] {
		if !tm.stopped {
			t.Fatal("superseded timer not stopped")
		}
	}

	// A failure long after the last one starts over.
	*clock = clock.Add(60*time.Second + pluginRetryResetAfter + time.Second)
	fail("late")
	if d := timers.last().delay; d != time.Second {
		t.Fatalf("delay after a quiet period %v", d)
	}
	*clock = clock.Add(time.Second)
	fail("late2")
	if d := timers.last().delay; d != 2*time.Second {
		t.Fatalf("delay %v, want 2s", d)
	}

	// A change of the plugin's own config starts over too, and keeps the
	// attempt counter.
	before := r.Attempts(cat)["auth-x"]
	edited := plugins.Parse("/etc/plugins.yaml", []byte(strings.Replace(retryCatalog,
		"{name: auth-x, kind: wasm, source: {path: /p/shared.wasm.bak}}", "{name: auth-x, kind: wasm, root_id: r, source: {path: /p/shared.wasm.bak}}", 1)), plugins.Options{})

	if got := r.Attempts(edited)["auth-x"]; got != before {
		t.Fatalf("attempt %d after a config edit, want %d", got, before)
	}
	*clock = clock.Add(time.Second)
	fail("edited")
	if d := timers.last().delay; d != time.Second {
		t.Fatalf("delay after a config edit %v", d)
	}
}

func TestPluginRetrierPrunesAndStops(t *testing.T) {
	cat := plugins.Parse("/etc/plugins.yaml", []byte(retryCatalog), plugins.Options{})
	r, timers, _, notified, _ := newTestRetrier()
	r.Attempts(cat)
	r.EnvoyNacked(resourcev3.ExtensionConfigType, "v1", "Unable to create Wasm plugin remote")
	tm := timers.last()
	without := plugins.Parse("/etc/plugins.yaml", []byte("plugins:\n  - {name: auth, kind: wasm, source: {path: /p/shared.wasm}}\n"), plugins.Options{})
	if got := r.Attempts(without); len(got) != 0 {
		t.Fatalf("attempts %v after removal", got)
	}
	if !tm.stopped {
		t.Fatal("removed plugin's timer not stopped")
	}
	// Declared again: from scratch, and NACKs of the old version count.
	r.Attempts(cat)
	r.EnvoyNacked(resourcev3.ExtensionConfigType, "v1", "Unable to create Wasm plugin remote")
	if got := r.Attempts(cat)["remote"]; got != 1 {
		t.Fatalf("attempt %d after re-adding", got)
	}

	r.Stop()
	if !timers.last().stopped {
		t.Fatal("Stop left a timer running")
	}
	timers.last().f() // a timer that fired concurrently with Stop
	if notified.Load() != 0 {
		t.Fatal("notified after Stop")
	}
	r.EnvoyNacked(resourcev3.ExtensionConfigType, "v9", "Unable to create Wasm plugin remote")
	if got := r.Attempts(cat)["remote"]; got != 1 {
		t.Fatal("NACK counted after Stop")
	}

	var nilR *PluginRetrier
	nilR.EnvoyNacked(resourcev3.ExtensionConfigType, "v1", "x")
	nilR.Stop()
	if nilR.Attempts(cat) != nil {
		t.Fatal("nil retrier returned attempts")
	}
}

// TestPluginRetrierAttemptsReachTheResource: the attempts returned feed the
// build and rename only the failed plugin's wrapped extension.
func TestPluginRetrierAttemptsReachTheResource(t *testing.T) {
	cat := plugins.Parse("/etc/plugins.yaml", []byte(retryCatalog), plugins.Options{})
	r, _, _, _, _ := newTestRetrier()
	r.Attempts(cat)
	r.EnvoyNacked(resourcev3.ExtensionConfigType, "v1", "Unable to create Wasm plugin remote")
	r.EnvoyNacked(resourcev3.ExtensionConfigType, "v2", "Unable to create Wasm plugin remote")
	cfg := pluginTestConfig(cat)
	cfg.PluginAttempts = r.Attempts(cat)
	snap, err := BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: map[string]model.Route{}}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	wasmOfAttempt(t, snap, "remote", 2)
	wasmOfAttempt(t, snap, "auth", 0)
}

// TestPluginRetrierConcurrent exercises every method concurrently with real
// timers (run with -race).
func TestPluginRetrierConcurrent(t *testing.T) {
	cat := plugins.Parse("/etc/plugins.yaml", []byte(retryCatalog), plugins.Options{})
	var notified atomic.Int32
	r := NewPluginRetrier(nil, func() { notified.Add(1) })
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				r.EnvoyNacked(resourcev3.ExtensionConfigType, string(rune('a'+i))+string(rune('a'+j%26)), "Unable to create Wasm plugin remote; Invalid path: /p/shared.wasm")
			}
		}(i)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				r.Attempts(cat)
			}
		}()
	}
	wg.Wait()
	r.Stop()
	if got := r.Attempts(cat); got["remote"] == 0 || got["auth"] != got["auth-v2"] {
		t.Fatalf("attempts %v", got)
	}
}
