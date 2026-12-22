package staticconfig

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

const (
	nasConfig     = `routers: [{subdomain: nas, port: 5000, addresses: ["10.0.0.1"]}]`
	printerConfig = `routers: [{subdomain: nas, port: 5000, addresses: ["10.0.0.1"]}, {subdomain: printer, port: 631, addresses: ["10.0.0.2"]}]`
)

// logCapture is a slog handler that keeps every record's message.
type logCapture struct {
	mu   sync.Mutex
	msgs []string
}

func (c *logCapture) Enabled(context.Context, slog.Level) bool { return true }
func (c *logCapture) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = append(c.msgs, r.Message)
	return nil
}
func (c *logCapture) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *logCapture) WithGroup(string) slog.Handler      { return c }

func (c *logCapture) count(msg string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, m := range c.msgs {
		if m == msg {
			n++
		}
	}
	return n
}

// countingObserver records StaticConfigReloaded calls.
type countingObserver struct {
	mu               sync.Mutex
	success, failure int
}

func (o *countingObserver) StaticConfigReloaded(ok bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if ok {
		o.success++
	} else {
		o.failure++
	}
}

func (o *countingObserver) counts() (int, int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.success, o.failure
}

func write(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

// writeAtomic replaces path by renaming a fully written temp file over it,
// so a concurrent reload sees the old or the new content, never a partly
// written file.
func writeAtomic(t *testing.T, path, contents string) {
	t.Helper()
	tmp := path + ".tmp"
	write(t, tmp, contents)
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func newTestReloader(t *testing.T, path string) (*Reloader, *logCapture) {
	t.Helper()
	logs := &logCapture{}
	r, err := NewReloader(path, slog.New(logs))
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}
	r.debounce = 10 * time.Millisecond
	return r, logs
}

// startWatch runs Watch until the test ends and returns its change channel.
func startWatch(t *testing.T, r *Reloader) <-chan struct{} {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	changed := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() { done <- r.Watch(ctx, changed) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Watch: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Watch did not return after cancel")
		}
	})
	// No need to wait for the watch to be set up: Watch reloads once after
	// adding its watches, so a change made before then still notifies.
	return changed
}

// waitRoutes waits for a change notification after which Current has the
// wanted subdomains.
func waitRoutes(t *testing.T, r *Reloader, changed <-chan struct{}, want ...string) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-changed:
			routes, _, _ := r.Current()
			if hasExactly(routes, want...) {
				return
			}
		case <-deadline:
			routes, _, err := r.Current()
			t.Fatalf("no change notification with routes %v; Current = %v, err %v", want, keys(routes), err)
		}
	}
}

func waitErr(t *testing.T, r *Reloader, changed <-chan struct{}) error {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-changed:
			if _, _, err := r.Current(); err != nil {
				return err
			}
		case <-deadline:
			t.Fatal("no change notification with a load error")
		}
	}
}

func hasExactly(routes map[string]model.Route, want ...string) bool {
	if len(routes) != len(want) {
		return false
	}
	for _, w := range want {
		if _, ok := routes[w]; !ok {
			return false
		}
	}
	return true
}

func keys(routes map[string]model.Route) []string {
	out := make([]string, 0, len(routes))
	for k := range routes {
		out = append(out, k)
	}
	return out
}

func TestReloader_EmptyPath(t *testing.T) {
	r, _ := newTestReloader(t, "")
	routes, rejections, err := r.Current()
	if len(routes) != 0 || len(rejections) != 0 || err != nil {
		t.Errorf("Current() = %v, %v, %v, want empty", routes, rejections, err)
	}
	if r.Reload() {
		t.Error("Reload() with no path = true, want false")
	}
	done := make(chan error, 1)
	go func() { done <- r.Watch(context.Background(), make(chan struct{}, 1)) }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Watch: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Watch with no path did not return")
	}
	if r.FileRejection() != nil {
		t.Error("FileRejection() != nil with no path")
	}
}

func TestReloader_InitialLoadError(t *testing.T) {
	path := writeConfig(t, "routers: [{subdomain: nas")
	_, err := NewReloader(path, nil)
	if err == nil || !strings.Contains(err.Error(), "parsing static config") {
		t.Errorf("NewReloader() error = %v, want the Load parse error", err)
	}
	if _, err := NewReloader(filepath.Join(t.TempDir(), "missing.yaml"), nil); err == nil || !strings.Contains(err.Error(), "reading static config") {
		t.Errorf("NewReloader(missing) error = %v, want the Load read error", err)
	}
}

func TestReloader_InPlaceWriteAndIdenticalContent(t *testing.T) {
	path := writeConfig(t, nasConfig)
	r, _ := newTestReloader(t, path)
	obs := &countingObserver{}
	r.SetObserver(obs)

	if r.Reload() {
		t.Error("Reload() of unchanged file = true, want false")
	}
	write(t, path, printerConfig)
	if !r.Reload() {
		t.Fatal("Reload() after a write = false, want true")
	}
	if routes, _, err := r.Current(); !hasExactly(routes, "nas", "printer") || err != nil {
		t.Errorf("Current() = %v, %v", keys(routes), err)
	}
	// Rewriting the same bytes is not a change.
	write(t, path, printerConfig)
	if r.Reload() {
		t.Error("Reload() of an identical rewrite = true, want false")
	}
	if s, f := obs.counts(); s != 1 || f != 0 {
		t.Errorf("observer success/failure = %d/%d, want 1/0", s, f)
	}
}

func TestReloader_WatchInPlaceWrite(t *testing.T) {
	path := writeConfig(t, nasConfig)
	r, _ := newTestReloader(t, path)
	changed := startWatch(t, r)

	write(t, path, printerConfig)
	waitRoutes(t, r, changed, "nas", "printer")
}

func TestReloader_WatchAtomicRename(t *testing.T) {
	path := writeConfig(t, nasConfig)
	r, _ := newTestReloader(t, path)
	changed := startWatch(t, r)

	tmp := filepath.Join(filepath.Dir(path), ".static-routes.yaml.tmp")
	write(t, tmp, printerConfig)
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	waitRoutes(t, r, changed, "nas", "printer")
}

// TestReloader_WatchConfigMapSwap mimics how the kubelet updates a mounted
// ConfigMap: the file is a symlink through ..data, and an update swaps the
// ..data symlink to a new timestamped directory with a rename.
func TestReloader_WatchConfigMapSwap(t *testing.T) {
	dir := t.TempDir()
	mustMkdir := func(name string) {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustSymlink := func(target, name string) {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	mustMkdir("..2026_a")
	write(t, filepath.Join(dir, "..2026_a", "routes.yaml"), nasConfig)
	mustSymlink("..2026_a", "..data")
	mustSymlink(filepath.Join("..data", "routes.yaml"), "routes.yaml")

	r, _ := newTestReloader(t, filepath.Join(dir, "routes.yaml"))
	changed := startWatch(t, r)

	mustMkdir("..2026_b")
	write(t, filepath.Join(dir, "..2026_b", "routes.yaml"), printerConfig)
	mustSymlink("..2026_b", "..data_tmp")
	if err := os.Rename(filepath.Join(dir, "..data_tmp"), filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	waitRoutes(t, r, changed, "nas", "printer")
}

func TestReloader_BrokenFileKeepsLastGood(t *testing.T) {
	for _, tt := range []struct {
		name, contents, wantErr string
	}{
		{"yaml syntax error", "routers: [{subdomain: nas", "parsing static config"},
		{"duplicate subdomain", `routers: [{subdomain: nas, port: 1, addresses: ["1.1.1.1"]}, {subdomain: nas, port: 2, addresses: ["2.2.2.2"]}]`, "duplicate subdomain"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := writeConfig(t, nasConfig)
			r, _ := newTestReloader(t, path)
			obs := &countingObserver{}
			r.SetObserver(obs)
			changed := startWatch(t, r)

			// Atomic writes: the observer counts below must not see an
			// in-place write's truncated file (see TestReloader_TruncatedFile*).
			writeAtomic(t, path, tt.contents)
			err := waitErr(t, r, changed)
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("load error = %v, want %q", err, tt.wantErr)
			}
			if routes, _, _ := r.Current(); !hasExactly(routes, "nas") {
				t.Errorf("routes after a broken reload = %v, want the last good [nas]", keys(routes))
			}
			rec := r.FileRejection()
			want := model.Rejection{
				Source: "static", Origin: path, Kind: model.KindFile, Name: "static-routes.yaml",
				Reason: string(metrics.ReasonStaticConfig), Message: "reload failed, keeping last good config: " + err.Error(),
			}
			if rec == nil || *rec != want {
				t.Errorf("FileRejection() = %+v, want %+v", rec, want)
			}

			// Fixing the file clears the error and notifies.
			writeAtomic(t, path, printerConfig)
			waitRoutes(t, r, changed, "nas", "printer")
			if _, _, err := r.Current(); err != nil || r.FileRejection() != nil {
				t.Errorf("after fix: err = %v, FileRejection = %+v", err, r.FileRejection())
			}
			if s, f := obs.counts(); s != 1 || f != 1 {
				t.Errorf("observer success/failure = %d/%d, want 1/1", s, f)
			}
		})
	}
}

// TestReloader_TruncatedFileKeepsLastGood: an in-place write truncates the
// file before writing it. A reload in between (Watch's undebounced startup
// reload, a docker-scan resync, or the watcher if the writer stalls past
// the debounce) must not publish zero routes.
func TestReloader_TruncatedFileKeepsLastGood(t *testing.T) {
	for _, tt := range []struct{ name, contents string }{
		{"empty", ""},
		{"whitespace", "\n  \n"},
		{"comment only", "# static routes\n"},
		{"cut off after the key", "routers:"},
		{"null routers", "routers: null"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := writeConfig(t, nasConfig)
			r, _ := newTestReloader(t, path)
			obs := &countingObserver{}
			r.SetObserver(obs)

			write(t, path, tt.contents)
			if !r.Reload() {
				t.Fatal("Reload() of a file without a routers list = false, want true (an error)")
			}
			routes, _, err := r.Current()
			if !hasExactly(routes, "nas") {
				t.Errorf("routes = %v, want the last good [nas]", keys(routes))
			}
			if err == nil || !strings.Contains(err.Error(), "no routers list") {
				t.Errorf("load error = %v, want no routers list", err)
			}
			if s, f := obs.counts(); s != 0 || f != 1 {
				t.Errorf("observer success/failure = %d/%d, want 0/1", s, f)
			}

			// The write completing recovers.
			write(t, path, nasConfig)
			if !r.Reload() {
				t.Fatal("Reload() after the write completed = false, want true")
			}
			if routes, _, err := r.Current(); !hasExactly(routes, "nas") || err != nil {
				t.Errorf("Current() = %v, %v", keys(routes), err)
			}
		})
	}
}

// TestReloader_ExplicitEmptyRoutersClears: "routers: []" still removes all
// routes, and a file without routes may stay without a routers list.
func TestReloader_ExplicitEmptyRoutersClears(t *testing.T) {
	path := writeConfig(t, nasConfig)
	r, _ := newTestReloader(t, path)
	write(t, path, "routers: []")
	if !r.Reload() {
		t.Fatal("Reload() = false, want true")
	}
	if routes, _, err := r.Current(); len(routes) != 0 || err != nil {
		t.Fatalf("Current() = %v, %v, want no routes and no error", keys(routes), err)
	}
	write(t, path, "")
	r.Reload()
	if routes, _, err := r.Current(); len(routes) != 0 || err != nil {
		t.Errorf("empty file with no last good routes: Current() = %v, %v, want no routes and no error", keys(routes), err)
	}

	// Rejected routers count as a routers list too.
	write(t, path, `routers: [{subdomain: gopher, port: 70, addresses: ["10.0.0.3"], protocol: gopher}]`)
	r.Reload()
	if routes, rejections, err := r.Current(); len(routes) != 0 || len(rejections) != 1 || err != nil {
		t.Errorf("Current() = %v, %v, %v, want one rejection", keys(routes), rejections, err)
	}
}

// TestReloader_WatchSeesTruncatedFile holds an in-place write open between
// the truncate and the write, so the watcher's reload deterministically
// reads the empty file: the last good routes must stay until the write
// lands.
func TestReloader_WatchSeesTruncatedFile(t *testing.T) {
	path := writeConfig(t, nasConfig)
	r, _ := newTestReloader(t, path)
	changed := startWatch(t, r)

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := waitErr(t, r, changed); !strings.Contains(err.Error(), "no routers list") {
		t.Errorf("load error = %v, want no routers list", err)
	}
	if routes, _, _ := r.Current(); !hasExactly(routes, "nas") {
		t.Fatalf("routes while the file is truncated = %v, want the last good [nas]", keys(routes))
	}

	if _, err := f.WriteString(printerConfig); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	waitRoutes(t, r, changed, "nas", "printer")
}

// TestReloader_RecoverToIdenticalContent: restoring exactly the last good
// bytes after a failure is a change (the error clears).
func TestReloader_RecoverToIdenticalContent(t *testing.T) {
	path := writeConfig(t, nasConfig)
	r, _ := newTestReloader(t, path)
	write(t, path, "routers: [")
	if !r.Reload() {
		t.Fatal("Reload() of a broken file = false, want true")
	}
	write(t, path, nasConfig)
	if !r.Reload() {
		t.Fatal("Reload() back to the last good content = false, want true")
	}
	if _, _, err := r.Current(); err != nil {
		t.Errorf("error after recovery = %v, want nil", err)
	}
	if r.Reload() {
		t.Error("Reload() after recovery = true, want false")
	}
}

func TestReloader_DeletedFileKeepsLastGood(t *testing.T) {
	path := writeConfig(t, nasConfig)
	r, _ := newTestReloader(t, path)
	changed := startWatch(t, r)

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	err := waitErr(t, r, changed)
	if !strings.Contains(err.Error(), "reading static config") {
		t.Errorf("load error = %v, want a read error", err)
	}
	if routes, _, _ := r.Current(); !hasExactly(routes, "nas") {
		t.Errorf("routes after delete = %v, want the last good [nas]", keys(routes))
	}
	if r.FileRejection() == nil {
		t.Error("FileRejection() = nil after delete")
	}

	write(t, path, nasConfig)
	waitRoutes(t, r, changed, "nas")
	if _, _, err := r.Current(); err != nil {
		t.Errorf("error after the file came back = %v", err)
	}
}

func TestReloader_RepeatedFailureLogsOnce(t *testing.T) {
	path := writeConfig(t, nasConfig)
	r, logs := newTestReloader(t, path)
	obs := &countingObserver{}
	r.SetObserver(obs)

	write(t, path, "routers: [")
	if !r.Reload() {
		t.Fatal("first failed Reload() = false, want true")
	}
	for i := 0; i < 3; i++ {
		if r.Reload() {
			t.Error("repeated failed Reload() = true, want false")
		}
	}
	const msg = "static config reload failed, keeping last good config"
	if n := logs.count(msg); n != 1 {
		t.Errorf("%q logged %d times, want 1", msg, n)
	}
	// A different error is a change, and is logged.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if !r.Reload() {
		t.Error("Reload() with a different error = false, want true")
	}
	if n := logs.count(msg); n != 2 {
		t.Errorf("%q logged %d times, want 2", msg, n)
	}
	if s, f := obs.counts(); s != 0 || f != 2 {
		t.Errorf("observer success/failure = %d/%d, want 0/2", s, f)
	}
}

func TestReloader_PerRouterRejectionsUpdate(t *testing.T) {
	path := writeConfig(t, nasConfig)
	r, logs := newTestReloader(t, path)

	write(t, path, `routers: [{subdomain: nas, port: 5000, addresses: ["10.0.0.1"]}, {subdomain: gopher, port: 70, addresses: ["10.0.0.3"], protocol: gopher}]`)
	if !r.Reload() {
		t.Fatal("Reload() = false, want true")
	}
	routes, rejections, err := r.Current()
	if err != nil || !hasExactly(routes, "nas") {
		t.Fatalf("Current() = %v, %v", keys(routes), err)
	}
	if len(rejections) != 1 || rejections[0].Subdomain != "gopher" || !strings.Contains(rejections[0].Reason, `unsupported protocol "gopher"`) {
		t.Errorf("rejections = %+v, want gopher's unsupported protocol", rejections)
	}
	if n := logs.count("rejecting static router"); n != 1 {
		t.Errorf("rejecting static router logged %d times, want 1", n)
	}

	write(t, path, nasConfig)
	if !r.Reload() {
		t.Fatal("Reload() = false, want true")
	}
	if _, rejections, _ := r.Current(); len(rejections) != 0 {
		t.Errorf("rejections after the fix = %+v, want none", rejections)
	}
}

func TestReloader_WatchMissingDirectory(t *testing.T) {
	r, logs := newTestReloader(t, "")
	r.path = filepath.Join(t.TempDir(), "gone", "routes.yaml")
	done := make(chan error, 1)
	go func() { done <- r.Watch(context.Background(), make(chan struct{}, 1)) }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Watch: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Watch on a missing directory did not return")
	}
	if n := logs.count("cannot watch static config directory, relying on periodic resync"); n != 1 {
		t.Errorf("warning logged %d times, want 1", n)
	}
}
