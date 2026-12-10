package accesslog

import "testing"

func TestDefaultsValid(t *testing.T) {
	if err := Defaults().Validate(); err != nil {
		t.Fatal(err)
	}
	if d := Defaults(); d.Mode != ModeOptIn || Destination(d.Path) != PathStdout || d.Format != FormatText {
		t.Fatalf("defaults = %+v", d)
	}
}

func TestDestination(t *testing.T) {
	for p, want := range map[string]string{
		"": PathStdout, "stdout": PathStdout, "/dev/stdout": PathStdout,
		"stderr": PathStderr, "/dev/stderr": PathStderr,
		"/var/log/envoy/access.log": "",
	} {
		if got := Destination(p); got != want {
			t.Errorf("Destination(%q) = %q, want %q", p, got, want)
		}
	}
}

func TestValidate(t *testing.T) {
	for _, s := range []Settings{
		{Mode: ModeOff, Path: "", Format: FormatText},
		{Mode: ModeAll, Path: "/dev/stderr", Format: FormatJSON},
		{Mode: ModeOptIn, Path: "/tmp/access.log", Format: FormatJSON},
	} {
		if err := s.Validate(); err != nil {
			t.Errorf("%+v: %v", s, err)
		}
	}
	for _, s := range []Settings{
		{Mode: "", Path: PathStdout, Format: FormatText},
		{Mode: "ALL", Path: PathStdout, Format: FormatText},
		{Mode: ModeAll, Path: "access.log", Format: FormatText},
		{Mode: ModeAll, Path: "./access.log", Format: FormatText},
		{Mode: ModeAll, Path: PathStdout, Format: ""},
		{Mode: ModeAll, Path: PathStdout, Format: "logfmt"},
	} {
		if err := s.Validate(); err == nil {
			t.Errorf("%+v: want error", s)
		}
	}
}
