package model

import (
	"strings"
	"testing"
)

func TestPluginMiddlewareValidateAndRedact(t *testing.T) {
	ok := Middleware{Name: "p", Plugin: &PluginMiddleware{Name: "wasm-header", Config: `{"token":"s3cret"}`}}
	if ok.Type() != "plugin" {
		t.Fatalf("type = %q", ok.Type())
	}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if s := ok.RedactedString(); strings.Contains(s, "s3cret") || !strings.Contains(s, `plugin(name="wasm-header", config=[REDACTED])`) {
		t.Errorf("redacted = %s", s)
	}
	big := Middleware{Name: "p", Plugin: &PluginMiddleware{Name: "x", Config: `{"a":"` + strings.Repeat("x", MaxPluginConfigBytes) + `"}`}}
	if err := big.Validate(); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized config: %v", err)
	}
	trailing := Middleware{Name: "p", Plugin: &PluginMiddleware{Name: "x", Config: `{} {}`}}
	if err := trailing.Validate(); err == nil {
		t.Error("two JSON objects accepted")
	}
}

func TestChainRejectsSamePluginTwice(t *testing.T) {
	a := Middleware{Name: "a", Plugin: &PluginMiddleware{Name: "hdr"}}
	b := Middleware{Name: "b", Plugin: &PluginMiddleware{Name: "hdr", Config: `{}`}}
	other := Middleware{Name: "c", Plugin: &PluginMiddleware{Name: "other"}}
	if err := ValidateMiddlewareChain([]Middleware{a, other}); err != nil {
		t.Errorf("different plugins: %v", err)
	}
	if err := ValidateMiddlewareChain([]Middleware{a, b}); err == nil || !strings.Contains(err.Error(), `both enable plugin "hdr"`) {
		t.Errorf("same plugin twice: %v", err)
	}
}
