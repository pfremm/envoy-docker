package plugins

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestLoaderReloadKeepsLastGood(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plugins.yaml")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	l := NewLoader(path, Options{}, quietLogger())

	// Missing at startup: a LoadErr config and a file record.
	c := l.Current()
	if c == nil || c.LoadErr == nil {
		t.Fatalf("missing file: %+v", c)
	}
	if rec := l.FileRejection(); rec == nil || !strings.Contains(rec.Message, "failed to load") || rec.Kind != "file" {
		t.Fatalf("missing file record = %+v", rec)
	}

	write("plugins:\n  - {name: a, kind: wasm, source: {path: /a.wasm}}\n")
	c = l.Current()
	if c.LoadErr != nil || strings.Join(c.SortedNames(), ",") != "a" {
		t.Fatalf("first load: %+v", c)
	}
	if l.FileRejection() != nil {
		t.Error("file record after a good load")
	}
	if l.Current() != c {
		t.Error("unchanged file re-parsed")
	}

	// An edit adds a plugin.
	write("plugins:\n  - {name: a, kind: wasm, source: {path: /a.wasm}}\n  - {name: b, kind: wasm, source: {path: /b.wasm}}\n")
	c = l.Current()
	if strings.Join(c.SortedNames(), ",") != "a,b" {
		t.Fatalf("reload: %v", c.SortedNames())
	}

	// A broken edit keeps the last good catalog, with a file record.
	write("plugins: [\n")
	if got := l.Current(); got != c {
		t.Fatalf("broken edit replaced the catalog: %+v", got)
	}
	rec := l.FileRejection()
	if rec == nil || !strings.Contains(rec.Message, "keeping last good plugin catalog") || rec.Source != SourceName || rec.Name != "plugins.yaml" {
		t.Fatalf("broken edit record = %+v", rec)
	}
	// The same broken content stays reported.
	if l.Current() != c || l.FileRejection() == nil {
		t.Error("repeat of the broken file lost state")
	}
	// Removing the file also keeps the last good catalog.
	os.Remove(path)
	if l.Current() != c || l.FileRejection() == nil {
		t.Error("removed file lost the last good catalog")
	}

	// Fixing it clears the record; an entry-level error only invalidates
	// that entry.
	write("plugins:\n  - {name: a, kind: wasm, source: {path: /a.wasm}}\n  - {name: c, kind: ext_proc}\n")
	c = l.Current()
	if l.FileRejection() != nil || strings.Join(c.SortedNames(), ",") != "a" || c.Invalid["c"] == nil {
		t.Fatalf("fixed: %+v, record %+v", c, l.FileRejection())
	}
}

func TestLoaderNoPath(t *testing.T) {
	l := NewLoader("", Options{}, nil)
	if l.Current() != nil || l.FileRejection() != nil {
		t.Error("empty path loaded something")
	}
	if c, err := Load("", Options{}); c != nil || err != nil {
		t.Error("Load(\"\") not nil")
	}
}

// TestLoaderPassesOptions: the loader validates against its Options.
func TestLoaderPassesOptions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(path, []byte("plugins:\n  - {name: d, kind: dynamic_module, module: header, envoy_version: \"1.37.0\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if c := NewLoader(path, Options{EnvoyVersion: "1.37.0"}, quietLogger()).Current(); len(c.Plugins) != 1 {
		t.Errorf("with ENVOY_VERSION: invalid %v", c.Invalid)
	}
	if c := NewLoader(path, Options{}, quietLogger()).Current(); c.Invalid["d"] == nil || !strings.Contains(c.Invalid["d"].Error(), "requires ENVOY_VERSION") {
		t.Errorf("without ENVOY_VERSION: %v", c.Invalid)
	}
	if c, err := Load(path, Options{EnvoyVersion: "1.37.1"}); err != nil || c.Invalid["d"] == nil {
		t.Errorf("Load with another version: %v, %v", c.Invalid, err)
	}
}
