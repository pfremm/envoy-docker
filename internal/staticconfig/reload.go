package staticconfig

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"gopkg.in/yaml.v3"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

// defaultDebounce is how long Watch waits after the last file system event
// before reloading, so an editor's write/rename burst reloads once.
const defaultDebounce = 250 * time.Millisecond

// Observer is told about every static config reload that re-parsed changed
// content (ok) or newly failed (!ok). *metrics.Metrics implements it.
type Observer interface {
	StaticConfigReloaded(ok bool)
}

// Reloader keeps the last good static routes of a file and reloads them
// when the file changes (Watch) or whenever Reload is called (the periodic
// resync fallback). A file that fails to reload never replaces the last
// good routes: the error is kept until the file is fixed.
type Reloader struct {
	path     string
	logger   *slog.Logger
	debounce time.Duration

	mu       sync.Mutex
	observer Observer
	// routes and rejections are the last good load. They are replaced as a
	// whole on a successful reload and never mutated in place.
	routes     map[string]model.Route
	rejections []Rejection
	// hash is the content hash of the last good load.
	hash [sha256.Size]byte
	// loadErr is the error of the latest reload, nil when it succeeded.
	loadErr error
}

// NewReloader loads the static config at path. An initial load error is
// returned (the caller treats a broken file at startup as fatal). An empty
// path means no static config: no routes, and Reload/Watch do nothing.
func NewReloader(path string, logger *slog.Logger) (*Reloader, error) {
	if logger == nil {
		logger = slog.Default()
	}
	r := &Reloader{path: path, logger: logger, debounce: defaultDebounce, routes: map[string]model.Route{}}
	if path == "" {
		return r, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading static config %s: %w", path, err)
	}
	routes, rejections, err := parse(path, data)
	if err != nil {
		return nil, err
	}
	r.routes, r.rejections, r.hash = routes, rejections, sha256.Sum256(data)
	return r, nil
}

// SetObserver installs an Observer (nil removes it).
func (r *Reloader) SetObserver(o Observer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.observer = o
}

// Path returns the static config path ("" when there is none).
func (r *Reloader) Path() string { return r.path }

// Current returns the last good routes and their per-router rejections,
// plus the error of the latest reload (nil when it succeeded). The map and
// slice are shared, not copied: callers must not modify them.
func (r *Reloader) Current() (map[string]model.Route, []Rejection, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.routes, r.rejections, r.loadErr
}

// FileRejection returns the info-page record for the latest reload error,
// or nil when the latest reload succeeded.
func (r *Reloader) FileRejection() *model.Rejection {
	_, _, err := r.Current()
	return FileRejection(r.path, err)
}

// FileRejection returns the info-page record for a static config file at
// path whose reload failed with loadErr (nil when loadErr is nil). It is
// not a router: it is never counted in the routers_rejected metric.
func FileRejection(path string, loadErr error) *model.Rejection {
	if loadErr == nil {
		return nil
	}
	return &model.Rejection{
		Source:  string(model.SourceStatic),
		Origin:  path,
		Kind:    model.KindFile,
		Name:    filepath.Base(path),
		Reason:  string(metrics.ReasonStaticConfig),
		Message: "reload failed, keeping last good config: " + loadErr.Error(),
	}
}

// Reload re-reads the file and reports whether what Current returns
// changed. Content identical to the last good load (with no pending error)
// is a no-op. Changed content that loads replaces the routes and clears any
// error. Content that fails to load (or a missing/unreadable file) keeps the
// last good routes and records the error; the error is logged, counted and
// reported as a change only when it differs from the pending one.
//
// An in-place write truncates the file before writing it, so a reload can
// read it empty (or cut off after "routers:") in between. Such content
// parses as zero routers, so while the last good load has routes, content
// without a routers list fails to load like a deleted file does: removing
// every static route takes an explicit "routers: []".
func (r *Reloader) Reload() bool {
	if r.path == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	data, err := os.ReadFile(r.path)
	if err != nil {
		return r.failLocked(fmt.Errorf("reading static config %s: %w", r.path, err))
	}
	sum := sha256.Sum256(data)
	if sum == r.hash && r.loadErr == nil {
		return false
	}
	routes, rejections, err := parse(r.path, data)
	if err != nil {
		return r.failLocked(err)
	}
	if len(routes) == 0 && len(rejections) == 0 && len(r.routes) > 0 && !hasRoutersList(data) {
		return r.failLocked(fmt.Errorf("static config %s has no routers list (empty or partly written?); use \"routers: []\" to remove all static routes", r.path))
	}
	r.routes, r.rejections, r.hash, r.loadErr = routes, rejections, sum, nil
	for _, rej := range rejections {
		r.logger.Error("rejecting static router", "origin", rej.Origin, "subdomain", rej.Subdomain, "reason", rej.Reason)
	}
	r.logger.Info("reloaded static routes", "path", r.path, "count", len(routes))
	if r.observer != nil {
		r.observer.StaticConfigReloaded(true)
	}
	return true
}

// hasRoutersList reports whether data, which parses, declares a routers
// sequence (possibly empty) rather than omitting it or leaving it null.
func hasRoutersList(data []byte) bool {
	var f struct {
		Routers yaml.Node `yaml:"routers"`
	}
	return yaml.Unmarshal(data, &f) == nil && f.Routers.Kind == yaml.SequenceNode
}

// failLocked records a failed reload. It reports whether the error state
// changed; a repeat of the pending error is neither logged nor counted.
func (r *Reloader) failLocked(err error) bool {
	if r.loadErr != nil && r.loadErr.Error() == err.Error() {
		return false
	}
	r.loadErr = err
	r.logger.Error("static config reload failed, keeping last good config", "path", r.path, "routes", len(r.routes), "error", err)
	if r.observer != nil {
		r.observer.StaticConfigReloaded(false)
	}
	return true
}

// Watch reloads the file whenever its directory changes, until ctx is done,
// sending a non-blocking notification on changed (a buffered channel of 1
// coalesces them) after every Reload that reported a change.
//
// It watches the parent directory rather than the file, so an atomic
// replace (write a temp file, rename it over), an editor's rename dance and
// a Kubernetes ConfigMap ..data symlink swap are all seen; when the path is
// a symlink into another directory, that directory is watched too. Every
// event in a watched directory (re)starts the debounce timer: the content
// hash makes reloads triggered by unrelated files cheap no-ops.
//
// If no directory can be watched, Watch logs a warning and returns nil:
// the caller's periodic Reload still picks changes up. With an empty path
// it returns nil at once.
func (r *Reloader) Watch(ctx context.Context, changed chan<- struct{}) error {
	if r.path == "" {
		return nil
	}
	w, err := fsnotify.NewWatcher()
	if err != nil {
		r.logger.Warn("cannot watch static config, relying on periodic resync", "path", r.path, "error", err)
		return nil
	}
	defer w.Close()

	dirs := []string{filepath.Dir(r.path)}
	if resolved, err := filepath.EvalSymlinks(r.path); err == nil {
		if d := filepath.Dir(resolved); d != dirs[0] {
			dirs = append(dirs, d)
		}
	}
	watched := 0
	for _, dir := range dirs {
		if err := w.Add(dir); err != nil {
			r.logger.Warn("cannot watch static config directory, relying on periodic resync", "path", r.path, "dir", dir, "error", err)
			continue
		}
		watched++
	}
	if watched == 0 {
		return nil
	}

	notify := func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	// Catch a change made between NewReloader and the watch being set up.
	if r.Reload() {
		notify()
	}

	var timer *time.Timer
	var fire <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case _, ok := <-w.Events:
			if !ok {
				return nil
			}
			if timer == nil {
				timer = time.NewTimer(r.debounce)
			} else {
				timer.Reset(r.debounce)
			}
			fire = timer.C
		case err, ok := <-w.Errors:
			if !ok {
				return nil
			}
			r.logger.Warn("static config watch error", "path", r.path, "error", err)
		case <-fire:
			fire = nil
			if r.Reload() {
				notify()
			}
		}
	}
}
