package check

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// TestCheckPlugins: a router using an undeclared plugin is rejected (only
// it), invalid catalog entries are reported as errors, and with
// --envoy-bin the local module path (absent here) is validated with a
// placeholder module.
func TestCheckPlugins(t *testing.T) {
	args := []string{"--compose", td("compose-plugins.yml"), "--plugins", td("plugins.yaml")}
	if bin := os.Getenv("ENVOY_BIN"); bin != "" {
		args = append(args, "--envoy-bin", bin)
	}
	r := run(t, map[string]string{"ENVOY_BIN": ""}, args...)
	if r.code != ExitRejected {
		t.Fatalf("exit %d, want 1:\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "report", r.stdout,
		"Accepted routes (2):", "app.example.com", "plain.example.com",
		"Rejected (2):", "other", "testdata/plugins.yaml[1]", `plugin "not-in-catalog" is not declared in the plugin catalog`,
		`plugins: entry "later" is invalid: kind "dynamic_module" is not yet supported`,
	)
	if os.Getenv("ENVOY_BIN") != "" {
		mustContain(t, "report", r.stdout, "Plugin modules not present here, validated with a do-nothing placeholder module: /etc/envoy/plugins/wasm_header.wasm", "passed")
	}

	// Without a catalog the plugin routers are rejected.
	r = run(t, nil, "--compose", td("compose-plugins.yml"))
	if r.code != ExitRejected {
		t.Fatalf("no catalog: exit %d", r.code)
	}
	mustContain(t, "report", r.stdout, "Rejected (2):", "PLUGINS_CONFIG_PATH is not set")
}

// TestCheckDumpExtensionConfigs: the dump lists the plugins' ECDS
// resources, at attempt 0, under extension_configs.
func TestCheckDumpExtensionConfigs(t *testing.T) {
	r := run(t, nil, "--compose", td("compose-plugins.yml"), "--plugins", td("plugins.yaml"), "--dump", "json")
	var doc map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil {
		t.Fatalf("dump is not JSON: %v\n%s", err, r.stdout)
	}
	list, ok := doc["extension_configs"].([]any)
	if !ok {
		t.Fatalf("dump has no extension_configs: %.200s", r.stdout)
	}
	got := dumpNames(t, list)
	want := []string{"envoy.filters.http.ext_proc.ext-proc-header", "envoy.filters.http.wasm.wasm-header"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("extension_configs %v, want %v", got, want)
	}
	mustContain(t, "dump", r.stdout, `"envoy.filters.http.wasm"`, "/etc/envoy/plugins/wasm_header.wasm", "configDiscovery")
	if strings.Contains(r.stdout, "retry-") {
		t.Error("check built a retry attempt")
	}
}
