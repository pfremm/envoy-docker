package dockerwatch

import (
	"strings"
	"testing"
)

func TestParsePluginMiddleware(t *testing.T) {
	got, bad, err := parseMiddlewares(map[string]string{
		"envoy.http.middlewares.hdr.plugin.name":            "wasm-header",
		"envoy.http.middlewares.hdr.plugin.config":          `{"value":"route-a"}`,
		"envoy.http.middlewares.plain.plugin.name":          " wasm-header ",
		"envoy.http.middlewares.noname.plugin.config":       `{}`,
		"envoy.http.middlewares.badname.plugin.name":        "Wasm_Header",
		"envoy.http.middlewares.badcfg.plugin.name":         "wasm-header",
		"envoy.http.middlewares.badcfg.plugin.config":       `{"secret":"hunter2"`,
		"envoy.http.middlewares.arrcfg.plugin.name":         "wasm-header",
		"envoy.http.middlewares.arrcfg.plugin.config":       `["x"]`,
		"envoy.http.middlewares.dotted.plugin.name":         "wasm-header",
		"envoy.http.middlewares.dotted.plugin.config.value": "x",
		"envoy.http.middlewares.code.plugin.name":           "wasm-header",
		"envoy.http.middlewares.code.plugin.url":            "https://evil.example.com/x.wasm",
	})
	if err != nil {
		t.Fatal(err)
	}
	if p := got["hdr"].Plugin; p == nil || p.Name != "wasm-header" || p.Config != `{"value":"route-a"}` {
		t.Fatalf("hdr = %+v", got["hdr"])
	}
	if p := got["plain"].Plugin; p == nil || p.Name != "wasm-header" || p.Config != "" {
		t.Fatalf("plain = %+v", got["plain"])
	}
	want := map[string]string{
		"noname":  "plugin.name is required",
		"badname": `plugin.name "Wasm_Header" is invalid`,
		"badcfg":  "plugin.config: must be a JSON object",
		"arrcfg":  "plugin.config: must be a JSON object",
		"dotted":  `unknown field "config.value"`,
		"code":    `unknown field "url"`,
	}
	for name, msg := range want {
		if bad[name] == nil || !strings.Contains(bad[name].Error(), msg) {
			t.Errorf("%s: %v, want %q", name, bad[name], msg)
		}
	}
	// A config label value is never echoed (it may carry plugin secrets).
	if strings.Contains(bad["badcfg"].Error(), "hunter2") {
		t.Errorf("config echoed: %v", bad["badcfg"])
	}
	if len(got) != 2 {
		t.Errorf("accepted = %v", got)
	}
}
