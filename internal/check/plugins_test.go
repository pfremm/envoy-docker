package check

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// TestCheckPlugins: a router using an undeclared plugin is rejected (only
// it), invalid catalog entries are reported as errors (a dynamic module
// without ENVOY_VERSION), and with --envoy-bin the local module path
// (absent here) is validated with a placeholder module.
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
		"Rejected (3):", "other", "banner", "testdata/plugins.yaml[1]", `plugin "not-in-catalog" is not declared in the plugin catalog`,
		`plugins: entry "later" is invalid: a "dynamic_module" plugin requires ENVOY_VERSION (the exact version of the Envoy this control plane configures`,
	)
	if os.Getenv("ENVOY_BIN") != "" {
		mustContain(t, "report", r.stdout, "Plugin modules not present here, validated with a do-nothing placeholder module: /etc/envoy/plugins/wasm_header.wasm", "passed")
	}

	// Without a catalog the plugin routers are rejected.
	r = run(t, nil, "--compose", td("compose-plugins.yml"))
	if r.code != ExitRejected {
		t.Fatalf("no catalog: exit %d", r.code)
	}
	mustContain(t, "report", r.stdout, "Rejected (3):", "PLUGINS_CONFIG_PATH is not set")
}

// TestCheckDynamicModule: with --envoy-version (or ENVOY_VERSION) the
// dynamic module entry is valid and its router accepted; --envoy-bin
// validates it with a no-op filter in its place and says so; a version the
// module was not built for rejects it.
func TestCheckDynamicModule(t *testing.T) {
	args := []string{"--compose", td("compose-plugins.yml"), "--plugins", td("plugins.yaml"), "--envoy-version", "v1.37.0"}
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin != "" {
		args = append(args, "--envoy-bin", envoyBin)
	}
	// The flag overrides an invalid ENVOY_VERSION.
	r := run(t, map[string]string{"ENVOY_BIN": "", "ENVOY_VERSION": "v1.37-latest"}, args...)
	if r.code != ExitRejected {
		t.Fatalf("exit %d, want 1 (the undeclared plugin):\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "report", r.stdout, "Accepted routes (3):", "banner.example.com", "Rejected (1):", "not-in-catalog")
	if strings.Contains(r.stdout, `entry "later"`) {
		t.Errorf("later reported invalid:\n%s", r.stdout)
	}
	if envoyBin != "" {
		mustContain(t, "report", r.stdout,
			"Dynamic modules NOT validated (check never loads native code; validated with a do-nothing filter in their place): later (libheader.so)",
			"passed")
		jr := run(t, map[string]string{"ENVOY_BIN": "", "ENVOY_VERSION": "1.37.0"}, "--compose", td("compose-plugins.yml"), "--plugins", td("plugins.yaml"), "--envoy-bin", envoyBin, "--report", "json")
		var doc struct {
			EnvoyValidate struct {
				Passed                    bool     `json:"passed"`
				UnvalidatedDynamicModules []string `json:"unvalidated_dynamic_modules"`
			} `json:"envoy_validate"`
		}
		if err := json.Unmarshal([]byte(jr.stdout), &doc); err != nil {
			t.Fatalf("json report: %v\n%s", err, jr.stdout)
		}
		if !doc.EnvoyValidate.Passed || !reflect.DeepEqual(doc.EnvoyValidate.UnvalidatedDynamicModules, []string{"later (libheader.so)"}) {
			t.Errorf("json envoy_validate = %+v\n%s", doc.EnvoyValidate, jr.stdout)
		}
	}

	// Another Envoy version rejects the entry (and its router).
	r = run(t, map[string]string{"ENVOY_VERSION": "1.37.11"}, "--compose", td("compose-plugins.yml"), "--plugins", td("plugins.yaml"))
	mustContain(t, "report", r.stdout, "Rejected (3):", "envoy_version 1.37.0 does not match ENVOY_VERSION 1.37.11", "rebuild the module against Envoy 1.37.11's SDK")

	// The dump carries the module's ECDS resource.
	r = run(t, nil, "--compose", td("compose-plugins.yml"), "--plugins", td("plugins.yaml"), "--envoy-version", "1.37.0", "--dump", "json")
	mustContain(t, "dump", r.stdout, `"envoy.filters.http.dynamic_modules.later"`, `"envoy-control-plane.dynamic_modules"`, "DynamicModuleFilter")
}

// TestCheckEnvoyVersionUsage: an inexact --envoy-version is a usage error,
// an inexact ENVOY_VERSION a config error.
func TestCheckEnvoyVersionUsage(t *testing.T) {
	for _, v := range []string{"1.37", "v1.37-latest", ""} {
		r := run(t, nil, "--compose", td("compose-plugins.yml"), "--envoy-version", v)
		if r.code != ExitError || !strings.Contains(r.stderr, "--envoy-version") || !strings.Contains(r.stderr, "exact") || !strings.Contains(r.stderr, "Usage:") {
			t.Errorf("--envoy-version %q: exit %d\n%s", v, r.code, r.stderr)
		}
	}
	r := run(t, map[string]string{"ENVOY_VERSION": "1.37"}, "--compose", td("compose-plugins.yml"))
	if r.code != ExitError || !strings.Contains(r.stderr, "ENVOY_VERSION") {
		t.Errorf("ENVOY_VERSION=1.37: exit %d\n%s", r.code, r.stderr)
	}
	r = run(t, nil, "--help")
	mustContain(t, "usage", r.stdout, "--envoy-version X.Y.Z")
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

// TestCheckTCPPlugins: a TCP router enabling network plugins is accepted
// and listed with its middlewares; a TCP router naming an HTTP middleware,
// a TCP router enabling an HTTP-layer plugin, an HTTP router enabling a
// network plugin and a router using an invalid network entry are
// rejected; with --envoy-bin the network wasm module (absent here) is
// validated with the placeholder and the dynamic module is not loaded.
func TestCheckTCPPlugins(t *testing.T) {
	args := []string{"--compose", td("compose-tcp-plugins.yml"), "--plugins", td("plugins-tcp.yaml"), "--envoy-version", "1.37.0"}
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin != "" {
		args = append(args, "--envoy-bin", envoyBin)
	}
	r := run(t, map[string]string{"ENVOY_BIN": ""}, args...)
	if r.code != ExitRejected {
		t.Fatalf("exit %d, want 1:\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "report", r.stdout,
		"Accepted TCP routers (1):", "MIDDLEWARES", "stats,native",
		"Rejected (5):",
		`references unknown tcp middleware "hdr": "hdr" is only defined as an HTTP middleware`,
		`plugin "wasm-header" is an HTTP-layer plugin (layer: http in the catalog)`,
		`plugin "tcp-stats" is a network-layer plugin (layer: network in the catalog)`,
		`plugin "tcp-phase" is invalid in the catalog: phase does not apply to layer "network" plugins`,
		`plugins: entry "tcp-phase" is invalid: phase does not apply`,
	)
	if envoyBin != "" {
		mustContain(t, "report", r.stdout,
			"Plugin modules not present here, validated with a do-nothing placeholder module: /etc/envoy/plugins/wasm_header.wasm, /etc/envoy/plugins/wasm_tcp_stats.wasm",
			"Dynamic modules NOT validated (check never loads native code; validated with a do-nothing filter in their place): tcp-native (libtcpstats.so)",
			"passed")
	}

	jr := run(t, map[string]string{"ENVOY_BIN": ""}, "--compose", td("compose-tcp-plugins.yml"), "--plugins", td("plugins-tcp.yaml"), "--envoy-version", "1.37.0", "--report", "json")
	var doc struct {
		TCPRouters []struct {
			Router      string   `json:"router"`
			Middlewares []string `json:"middlewares"`
		} `json:"tcp_routers"`
		Rejections []struct {
			Kind, Name, Reason string
		} `json:"rejections"`
	}
	if err := json.Unmarshal([]byte(jr.stdout), &doc); err != nil {
		t.Fatalf("json report: %v\n%s", err, jr.stdout)
	}
	if len(doc.TCPRouters) != 1 || doc.TCPRouters[0].Router != "pg" || !reflect.DeepEqual(doc.TCPRouters[0].Middlewares, []string{"stats", "native"}) {
		t.Errorf("tcp_routers = %+v", doc.TCPRouters)
	}
	var rows []string
	for _, rj := range doc.Rejections {
		rows = append(rows, rj.Kind+"|"+rj.Name+"|"+rj.Reason)
	}
	if got, want := strings.Join(rows, " "), "tcp_router|cache|invalid_reference router|web|plugin tcp_router|phased|plugin tcp_router|wrong|plugin plugin|tcp-phase|plugin"; got != want {
		t.Errorf("rejections = %s, want %s", got, want)
	}
}
