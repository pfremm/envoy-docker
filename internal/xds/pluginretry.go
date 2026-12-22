package xds

import (
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/proto"

	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
)

const (
	// pluginRetryBaseDelay and pluginRetryMaxDelay bound the backoff
	// between rebuilds retrying a failed plugin.
	pluginRetryBaseDelay = time.Second
	pluginRetryMaxDelay  = 60 * time.Second
	// pluginRetryResetAfter: a failure more than its delay plus this
	// after the previous one starts the backoff over.
	pluginRetryResetAfter = 30 * time.Second
	// maxSeenNacks bounds the (type, version) pairs remembered per plugin
	// to count each rejected version once.
	maxSeenNacks = 32

	// Envoy's errors naming a wasm plugin it could not load: the plugin
	// (PluginConfig.name, the plugin name) and a local module path.
	wasmPluginErrorPrefix  = "Unable to create Wasm plugin "
	invalidPathErrorPrefix = "Invalid path: "
	// Envoy's error for a dynamic module it could not load names the
	// library (lib<module>.so) next to this text.
	moduleNotFoundError = "not found in any search path"
)

// PluginRetrier re-sends the configs of wasm and dynamic_module plugins
// Envoy failed to load.
//
// Envoy cannot load a wasm plugin when its local module file is missing
// ("Invalid path: <path>"), or when a remote module is not in its code
// cache yet ("Unable to create Wasm plugin <name>": with
// nack_on_code_cache_miss it then fetches the module in the background).
// It cannot load a dynamic module it fails to dlopen: "lib<module>.so not
// found in any search path: <dir>/lib<module>.so or standard library
// paths ...", which is also what it reports for a library that exists but
// was built for another ABI or needs a newer glibc (the real reason is
// lost). A module refusing its config ("Failed to initialize dynamic
// module", naming no module) is not retried: the same config would be
// refused again.
// Envoy NACKs the ECDS update (and any listener update while the plugin
// fails), keeps the previous config serving, and records the rejected
// resource's hash: the same bytes sent again are skipped, not retried.
//
// So every NACK of ECDS or LDS is attributed to the declared plugins it
// names, each such plugin's attempt counter is bumped (once per rejected
// type and version: every Envoy replica NACKs the same one) and a rebuild
// is scheduled after a backoff (1s, 2s, 4s ... 60s). Every build bakes the
// current attempts into the ECDS resources (Config.PluginAttempts), so the
// failed plugin's resource has new bytes and Envoy tries it again. This
// continues until it loads: a module file mounted later heals itself.
// Every plugin using a named dynamic module is retried. Network-layer
// plugins are retried the same way: Envoy reports them with the same
// errors, and their ECDS resources change bytes by attempt too
// (networkPluginExtensionConfig).
//
// A nil *PluginRetrier does nothing. All methods are safe for concurrent
// use.
type PluginRetrier struct {
	logger *slog.Logger
	// notify asks for a rebuild; it must not block.
	notify func()
	now    func() time.Time
	after  func(time.Duration, func()) retryTimer

	mu      sync.Mutex
	stopped bool
	plugins map[string]*retryPlugin
}

// retryTimer is a pending scheduled rebuild (*time.Timer).
type retryTimer interface {
	Stop() bool
}

// retryPlugin is the retry state of one declared wasm or dynamic_module
// plugin.
type retryPlugin struct {
	kind string
	// path is a wasm plugin's local module path ("" for a remote module).
	path string
	// library is a dynamic module's shared library (lib<module>.so).
	library string
	// fingerprint identifies the plugin's own config (its ECDS config at
	// attempt 0).
	fingerprint string
	attempt     int
	seen        []string
	// The last failure: when, the fingerprint it failed with and the
	// delay its retry was scheduled after.
	failedAt   time.Time
	failedWith string
	delay      time.Duration
	timer      retryTimer
}

// NewPluginRetrier returns a retrier logging to logger (nil discards)
// that calls notify (which must not block) when a rebuild is due.
func NewPluginRetrier(logger *slog.Logger, notify func()) *PluginRetrier {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &PluginRetrier{
		logger:  logger,
		notify:  notify,
		now:     time.Now,
		after:   func(d time.Duration, f func()) retryTimer { return time.AfterFunc(d, f) },
		plugins: map[string]*retryPlugin{},
	}
}

// Attempts records cat's wasm and dynamic_module plugins as the declared
// ones (forgetting
// those no longer declared) and returns the attempt of every plugin
// retried at least once, for Config.PluginAttempts. Call it for every
// build.
func (r *PluginRetrier) Attempts(cat *plugins.Config) map[string]int {
	if r == nil {
		return nil
	}
	declared := map[string]plugins.Plugin{}
	for _, p := range configuredPlugins(cat) {
		if p.Kind == plugins.KindWasm || p.Kind == plugins.KindDynamicModule {
			declared[p.Name] = p
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for name, st := range r.plugins {
		if _, ok := declared[name]; !ok {
			if st.timer != nil {
				st.timer.Stop()
			}
			delete(r.plugins, name)
		}
	}
	out := map[string]int{}
	for name, p := range declared {
		st := r.plugins[name]
		if st == nil {
			st = &retryPlugin{}
			r.plugins[name] = st
		}
		st.kind, st.path, st.library = p.Kind, "", ""
		switch {
		case p.DynamicModule != nil:
			st.library = p.DynamicModule.Library()
		case !p.Source.IsRemote():
			st.path = p.Source.Path
		}
		st.fingerprint = pluginFingerprint(p)
		if st.attempt > 0 {
			out[name] = st.attempt
		}
	}
	return out
}

// pluginFingerprint hashes a plugin's config at attempt 0.
func pluginFingerprint(p plugins.Plugin) string {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(pluginExtensionConfig(p, 0))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// EnvoyNacked implements NackListener: an ECDS or LDS NACK naming declared
// wasm or dynamic_module plugins schedules their retry. Other types, NACKs
// of an unknown version and errors naming no declared plugin are ignored.
func (r *PluginRetrier) EnvoyNacked(typeURL, version, errorDetail string) {
	if r == nil || version == "" || (typeURL != resourcev3.ExtensionConfigType && typeURL != resourcev3.ListenerType) {
		return
	}
	key := typeURL + "\x00" + version
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return
	}
	now := r.now()
	for _, name := range r.attribute(errorDetail) {
		st := r.plugins[name]
		if slices.Contains(st.seen, key) {
			continue
		}
		st.seen = append(st.seen, key)
		if len(st.seen) > maxSeenNacks {
			st.seen = append(st.seen[:0:0], st.seen[len(st.seen)-maxSeenNacks:]...)
		}
		st.attempt++
		if st.failedAt.IsZero() || st.failedWith != st.fingerprint || now.Sub(st.failedAt) > st.delay+pluginRetryResetAfter {
			st.delay = pluginRetryBaseDelay
		} else {
			st.delay = min(2*st.delay, pluginRetryMaxDelay)
		}
		st.failedAt, st.failedWith = now, st.fingerprint
		if st.timer != nil {
			st.timer.Stop()
		}
		st.timer = r.after(st.delay, r.fire)
		attrs := []any{"plugin", name, "kind", st.kind, "attempt", st.attempt, "retry_in", st.delay,
			"type", typeURL, "rejected_version", version, "error", truncate(errorDetail, maxErrorLen)}
		switch {
		case st.library != "":
			attrs = append(attrs, "note", "Envoy reports a missing "+st.library+", one built for another Envoy version (ABI mismatch) and one needing a newer glibc the same way: check the file is in ENVOY_DYNAMIC_MODULES_SEARCH_PATH and was built for this Envoy")
		case st.path == "":
			attrs = append(attrs, "note", "a remote module's first load is expected to be refused once while Envoy downloads it")
		}
		r.logger.Info("envoy could not load plugin; retrying", attrs...)
	}
}

// fire runs when a scheduled retry is due.
func (r *PluginRetrier) fire() {
	r.mu.Lock()
	stopped := r.stopped
	r.mu.Unlock()
	if !stopped && r.notify != nil {
		r.notify()
	}
}

// attribute returns the declared plugins errorDetail names, sorted: the
// wasm plugin whose exact name follows "Unable to create Wasm plugin ",
// every local wasm plugin whose module path follows "Invalid path: ", and
// every dynamic module whose exact library name appears in a "not found in
// any search path" error. Callers hold r.mu.
func (r *PluginRetrier) attribute(errorDetail string) []string {
	var out []string
	moduleNotFound := strings.Contains(errorDetail, moduleNotFoundError)
	for _, name := range sortedResourceNames(r.plugins) {
		st := r.plugins[name]
		switch {
		case st.library != "":
			if moduleNotFound && mentionsLibrary(errorDetail, st.library) {
				out = append(out, name)
			}
		case mentions(errorDetail, wasmPluginErrorPrefix+name, isPluginNameByte),
			st.path != "" && mentions(errorDetail, invalidPathErrorPrefix+st.path, isPathByte):
			out = append(out, name)
		}
	}
	return out
}

// mentionsLibrary reports whether s names the shared library lib (e.g.
// libheader.so) as a whole file name: not preceded by a byte that could
// belong to a longer module name (libmy_libheader.so) nor followed by one
// (libheader.so.1).
func mentionsLibrary(s, lib string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], lib)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(lib)
		before := start == 0 || !isModuleNameByte(s[start-1])
		after := end == len(s) || !isModuleNameByte(s[end])
		if before && after {
			return true
		}
		i = start + 1
	}
}

// isModuleNameByte reports a byte that could be part of a shared library
// file name next to the lib<module>.so token.
func isModuleNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.'
}

// mentions reports whether s contains token not followed by a byte that
// could continue it (inWord), so that a name or path is not matched by
// another it is a prefix of. A '.' ending a sentence (followed by the end
// or a space) is not a continuation.
func mentions(s, token string, inWord func(byte) bool) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], token)
		if j < 0 {
			return false
		}
		end := i + j + len(token)
		if end == len(s) || !inWord(s[end]) {
			return true
		}
		if s[end] == '.' && (end+1 == len(s) || s[end+1] == ' ' || s[end+1] == '\n') {
			return true
		}
		i += j + 1
	}
}

// isPluginNameByte reports a byte that would continue a plugin name
// (model.ValidPluginName allows lowercase letters, digits and '-').
func isPluginNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// isPathByte reports a byte that would continue a path in an error
// message: anything but whitespace, quotes and separators.
func isPathByte(c byte) bool {
	return !strings.ContainsRune(" \t\r\n'\",;)]}", rune(c))
}

// Stop cancels every scheduled retry; later NACKs are ignored.
func (r *PluginRetrier) Stop() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
	for _, st := range r.plugins {
		if st.timer != nil {
			st.timer.Stop()
			st.timer = nil
		}
	}
}
