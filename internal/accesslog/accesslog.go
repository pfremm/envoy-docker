// Package accesslog holds the operator's access-log settings for the
// generated HTTP connection managers: which requests are logged (mode),
// where Envoy writes the log (path) and its format. They come from
// environment variables (internal/config) only; a container label can only
// opt its own router in or out (envoy.http.routers.<name>.accesslog).
package accesslog

import (
	"fmt"
	"path/filepath"
)

// Modes (ACCESS_LOG_MODE).
const (
	// ModeOff installs no access log at all.
	ModeOff = "off"
	// ModeAll logs every request except those of routers that set
	// .accesslog=false, including requests that matched no route.
	ModeAll = "all"
	// ModeOptIn logs only the requests of routers that set
	// .accesslog=true. The default.
	ModeOptIn = "opt-in"
)

// Formats (ACCESS_LOG_FORMAT).
const (
	FormatText = "text"
	FormatJSON = "json"
)

// Destinations (ACCESS_LOG_PATH) that select Envoy's stdout/stderr access
// loggers instead of a file.
const (
	PathStdout = "stdout"
	PathStderr = "stderr"
)

// Settings is the access logging of every generated HTTP connection
// manager.
type Settings struct {
	// Mode is ModeOff, ModeAll or ModeOptIn.
	Mode string
	// Path is where Envoy writes the log: "" / "stdout" / "/dev/stdout"
	// (Envoy's stdout), "stderr" / "/dev/stderr" (Envoy's stderr), or an
	// absolute file path. The file is written by the Envoy process (inside
	// the Envoy container), not by the control plane.
	Path string
	// Format is FormatText or FormatJSON.
	Format string
}

// Defaults returns the default settings: opt-in, text, stdout.
func Defaults() Settings {
	return Settings{Mode: ModeOptIn, Path: PathStdout, Format: FormatText}
}

// Validate checks every setting.
func (s Settings) Validate() error {
	if err := ValidateMode(s.Mode); err != nil {
		return err
	}
	if err := ValidatePath(s.Path); err != nil {
		return err
	}
	return ValidateFormat(s.Format)
}

// ValidateMode rejects an unknown mode.
func ValidateMode(m string) error {
	switch m {
	case ModeOff, ModeAll, ModeOptIn:
		return nil
	}
	return fmt.Errorf("access log mode %q is not one of %s, %s, %s", m, ModeOff, ModeAll, ModeOptIn)
}

// ValidateFormat rejects an unknown format.
func ValidateFormat(f string) error {
	switch f {
	case FormatText, FormatJSON:
		return nil
	}
	return fmt.Errorf("access log format %q is not one of %s, %s", f, FormatText, FormatJSON)
}

// ValidatePath rejects a destination that is neither stdout/stderr nor an
// absolute file path.
func ValidatePath(p string) error {
	if Destination(p) != "" {
		return nil
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("access log path %q is not stdout, stderr or an absolute file path", p)
	}
	return nil
}

// Destination returns PathStdout or PathStderr when p selects Envoy's
// stdout/stderr logger, and "" when p is a file path.
func Destination(p string) string {
	switch p {
	case "", PathStdout, "/dev/stdout":
		return PathStdout
	case PathStderr, "/dev/stderr":
		return PathStderr
	}
	return ""
}
