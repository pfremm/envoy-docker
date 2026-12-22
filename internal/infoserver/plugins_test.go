package infoserver

import (
	"encoding/json"
	"strings"
	"testing"
)

func pluginView() View {
	return View{
		Settings: Settings{PluginsConfigPath: "/etc/envoy-cp/plugins.yaml", EnvoyVersion: "1.37.0"},
		Plugins: []Plugin{
			{Name: "header", Kind: "wasm", Layer: "http", Phase: "pre_router", FailureMode: "closed", Source: "/etc/envoy/plugins/header.wasm", VMID: "header", Routers: 2},
			{Name: "remote", Kind: "wasm", Layer: "http", Phase: "pre_auth", FailureMode: "open", Source: "https://plugins.example.com/remote.wasm",
				SHA256: strings.Repeat("ab", 32), VMID: "shared", Routers: 0},
			{Name: "tcpstats", Kind: "wasm", Layer: "network", FailureMode: "open", Source: "/etc/envoy/plugins/wasm_tcp_stats.wasm", VMID: "tcpstats", Routers: 3},
			{Name: "zbanner", Kind: "dynamic_module", Layer: "http", Phase: "pre_router", FailureMode: "open", Source: "libheader.so", Routers: 1},
		},
	}
}

func TestState_JSONListsPlugins(t *testing.T) {
	s := New()
	s.Update(pluginView())
	rec := get(t, s, "GET", "/api/state")
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got := doc["settings"].(map[string]any)["plugins_config_path"]; got != "/etc/envoy-cp/plugins.yaml" {
		t.Errorf("plugins_config_path = %v", got)
	}
	if got := doc["settings"].(map[string]any)["envoy_version"]; got != "1.37.0" {
		t.Errorf("envoy_version = %v", got)
	}
	plugs := doc["plugins"].([]any)
	if len(plugs) != 4 {
		t.Fatalf("plugins = %v", plugs)
	}
	first := plugs[0].(map[string]any)
	assertKeys(t, "plugin", first, "name", "kind", "layer", "phase", "failure_mode", "source", "sha256", "vm_id", "routers")
	if first["name"] != "header" || first["layer"] != "http" || first["routers"] != float64(2) || first["sha256"] != "" || first["source"] != "/etc/envoy/plugins/header.wasm" {
		t.Errorf("first plugin = %v", first)
	}
	second := plugs[1].(map[string]any)
	if second["phase"] != "pre_auth" || second["failure_mode"] != "open" || second["vm_id"] != "shared" || second["sha256"] != strings.Repeat("ab", 32) {
		t.Errorf("second plugin = %v", second)
	}
	network := plugs[2].(map[string]any)
	if network["layer"] != "network" || network["phase"] != "" || network["routers"] != float64(3) {
		t.Errorf("network plugin = %v", network)
	}
	third := plugs[3].(map[string]any)
	if third["kind"] != "dynamic_module" || third["source"] != "libheader.so" || third["vm_id"] != "" || third["sha256"] != "" {
		t.Errorf("dynamic module plugin = %v", third)
	}
}

func TestState_JSONEnvoyVersionUnset(t *testing.T) {
	s := New()
	s.Update(View{})
	var doc map[string]any
	if err := json.Unmarshal(get(t, s, "GET", "/api/state").Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if got, ok := doc["settings"].(map[string]any)["envoy_version"]; !ok || got != "" {
		t.Errorf("envoy_version = %v (present %v), want \"\"", got, ok)
	}
}

func TestState_JSONPluginsNeverNull(t *testing.T) {
	s := New()
	s.Update(View{})
	body := get(t, s, "GET", "/api/state").Body.String()
	if !strings.Contains(body, `"plugins": []`) {
		t.Errorf("plugins not an empty list:\n%s", body)
	}
}

func TestHandler_RendersPlugins(t *testing.T) {
	s := New()
	s.Update(pluginView())
	body := get(t, s, "GET", "/").Body.String()
	for _, want := range []string{
		"<h2>Plugins (4)</h2>", "<code>libheader.so</code>", "<dt>Envoy version</dt><dd>1.37.0</dd>",
		"<th>Name</th><th>Kind</th><th>Layer</th><th>Phase</th><th>Failure mode</th><th>Source</th><th>VM id</th><th>Routers</th>",
		"<td>http</td>\n    <td>pre_router</td>", "<td>network</td>\n    <td>-</td>",
		"<code>header</code>", "/etc/envoy/plugins/header.wasm", "https://plugins.example.com/remote.wasm",
		"sha256 " + strings.Repeat("ab", 32), "/etc/envoy-cp/plugins.yaml",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
}

func TestHandler_PluginsSectionOnlyWithCatalog(t *testing.T) {
	s := New()
	s.Update(View{})
	if body := get(t, s, "GET", "/").Body.String(); strings.Contains(body, "<h2>Plugins") {
		t.Error("plugins section shown without a catalog")
	}
	s.Update(View{Settings: Settings{PluginsConfigPath: "/etc/p.yaml"}})
	body := get(t, s, "GET", "/").Body.String()
	for _, want := range []string{"<h2>Plugins (0)</h2>", "No valid plugins in the catalog."} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
}
