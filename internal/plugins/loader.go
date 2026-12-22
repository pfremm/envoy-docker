package plugins

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

// Load reads and validates the plugin catalog against opts. An empty path returns
// (nil, nil): no catalog. A file-level failure (unreadable, not YAML,
// unknown top-level keys) is returned both as the error and in
// Config.LoadErr.
func Load(path string, opts Options) (*Config, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		err = fmt.Errorf("reading plugin catalog %s: %w", path, err)
		return &Config{Path: path, LoadErr: err}, err
	}
	cfg := Parse(path, data, opts)
	return cfg, cfg.LoadErr
}

// Loader re-reads PLUGINS_CONFIG_PATH on demand so catalog edits apply
// without a restart, the same way sso.Loader re-reads SSO_CONFIG_PATH:
// Current is called once per snapshot build (every docker event, every
// RESYNC_INTERVAL scan and every static routes file change), and the file
// is re-parsed and the outcome logged only when its contents (or the read
// error) change.
//
// Unlike the SSO profiles, a file that becomes unreadable or unparseable
// keeps the last good catalog in use (like the static routes Reloader), and
// the failure is reported by FileRejection: dropping every plugin would
// change every HTTPS listener (draining its connections) and reject every
// plugin router because of one bad edit. Only a catalog that never loaded
// has a LoadErr.
type Loader struct {
	path   string
	opts   Options
	logger *slog.Logger

	lastData []byte
	lastErr  string
	// good is the last catalog that parsed (nil before the first one).
	good *Config
	// fileErr is the latest file-level failure, nil when the latest read
	// parsed.
	fileErr error
}

// NewLoader returns a Loader for path, validating the catalog against
// opts. An empty path yields a Loader whose Current is always nil (no
// catalog).
func NewLoader(path string, opts Options, logger *slog.Logger) *Loader {
	if logger == nil {
		logger = slog.Default()
	}
	return &Loader{path: path, opts: opts, logger: logger}
}

// Path returns the catalog path ("" when there is none).
func (l *Loader) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Current returns the catalog to build with (nil when there is no catalog).
// It is not safe for concurrent use.
func (l *Loader) Current() *Config {
	if l == nil || l.path == "" {
		return nil
	}
	data, err := os.ReadFile(l.path)
	if err != nil {
		msg := err.Error()
		if l.lastErr != msg {
			l.logger.Error("plugin catalog unreadable", "path", l.path, "error", err, "keeping_last_good", l.good != nil)
		}
		l.lastErr, l.lastData = msg, nil
		return l.fail(fmt.Errorf("reading plugin catalog %s: %w", l.path, err))
	}
	if l.lastErr == "" && l.lastData != nil && bytes.Equal(data, l.lastData) {
		if l.fileErr != nil {
			return l.fail(l.fileErr)
		}
		return l.good
	}
	l.lastErr, l.lastData = "", data
	cfg := Parse(l.path, data, l.opts)
	if cfg.LoadErr != nil {
		l.logger.Error("plugin catalog failed to parse", "path", l.path, "error", cfg.LoadErr, "keeping_last_good", l.good != nil)
		return l.fail(cfg.LoadErr)
	}
	l.good, l.fileErr = cfg, nil
	for _, name := range sortedKeys(cfg.Invalid) {
		l.logger.Warn("discarding invalid plugin catalog entry; routers referencing it will be rejected", "plugin", name, "error", cfg.Invalid[name])
	}
	l.logger.Info("loaded plugin catalog", "path", l.path, "valid", strings.Join(cfg.SortedNames(), ","), "invalid", len(cfg.Invalid))
	return cfg
}

// fail records a file-level failure and returns the catalog to build with:
// the last good one, or (when none ever loaded) a Config carrying err.
func (l *Loader) fail(err error) *Config {
	l.fileErr = err
	if l.good != nil {
		return l.good
	}
	return &Config{Path: l.path, LoadErr: err}
}

// FileRejection returns the info-page record for the latest file-level
// failure, or nil when the latest read parsed. It is not a router: it is
// never counted in the routers_rejected metric.
func (l *Loader) FileRejection() *model.Rejection {
	if l == nil || l.fileErr == nil {
		return nil
	}
	msg := "reload failed, keeping last good plugin catalog: "
	if l.good == nil {
		msg = "failed to load, every router using a plugin middleware is rejected: "
	}
	return &model.Rejection{
		Source:  SourceName,
		Origin:  l.path,
		Kind:    model.KindFile,
		Name:    filepath.Base(l.path),
		Reason:  ReasonName,
		Message: msg + l.fileErr.Error(),
	}
}
