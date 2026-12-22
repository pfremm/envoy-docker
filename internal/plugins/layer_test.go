package plugins

import (
	"strings"
	"testing"
)

func TestParseLayer(t *testing.T) {
	cfg := Parse("/p.yaml", []byte(`plugins:
  - {name: http-default, kind: wasm, source: {path: /m/a.wasm}}
  - {name: http-explicit, kind: wasm, layer: http, phase: pre_auth, source: {path: /m/a.wasm}}
  - {name: proc, kind: ext_proc, service: {address: "proc:9000"}}
  - {name: tcp, kind: wasm, layer: network, failure_mode: open, source: {path: /m/a.wasm}, config: {tag: db}}
  - {name: tcp-native, kind: dynamic_module, layer: network, module: tcpstats, envoy_version: "1.37.0"}
`), Options{EnvoyVersion: "1.37.0"})
	if cfg.LoadErr != nil || len(cfg.Invalid) > 0 {
		t.Fatalf("catalog: %v %v", cfg.LoadErr, cfg.Invalid)
	}
	for _, tc := range []struct{ name, layer, phase string }{
		{"http-default", LayerHTTP, PhasePreRouter},
		{"http-explicit", LayerHTTP, PhasePreAuth},
		{"proc", LayerHTTP, PhasePreRouter},
		{"tcp", LayerNetwork, ""},
		{"tcp-native", LayerNetwork, ""},
	} {
		p := cfg.Plugins[tc.name]
		if p.Layer != tc.layer || p.Phase != tc.phase || p.IsNetwork() != (tc.layer == LayerNetwork) {
			t.Errorf("%s: layer %q phase %q", tc.name, p.Layer, p.Phase)
		}
	}
	if p := cfg.Plugins["tcp"]; p.VMID != "tcp" || p.FailureMode != FailOpen || p.ConfigJSON() != `{"tag":"db"}` {
		t.Errorf("tcp = %+v", p)
	}
	if d := cfg.Plugins["tcp-native"].DynamicModule; d == nil || d.FilterName != "tcp-native" || d.Module != "tcpstats" {
		t.Errorf("tcp-native = %+v", d)
	}
}

func TestLayerValidation(t *testing.T) {
	cfg := Parse("/p.yaml", []byte(`plugins:
  - {name: netproc, kind: ext_proc, layer: network, service: {address: "proc:9000"}}
  - {name: netphase, kind: wasm, layer: network, phase: pre_auth, source: {path: /m/a.wasm}}
  - {name: badlayer, kind: wasm, layer: tcp, source: {path: /m/a.wasm}}
  - {name: netdm, kind: dynamic_module, layer: network, module: m, envoy_version: "1.37.0"}
`), Options{EnvoyVersion: "1.37.1"})
	for name, want := range map[string]string{
		"netproc":  `layer "network" does not apply to "ext_proc" plugins: only HTTP-layer ext_proc is supported`,
		"netphase": "phase does not apply to layer \"network\" plugins: they run in the order of the TCP router's envoy.tcp.routers.<router>.middlewares label; remove phase",
		"badlayer": `layer "tcp" is invalid (use "http", the default, or "network")`,
		// The Envoy version check applies to network dynamic modules too.
		"netdm": "envoy_version 1.37.0 does not match ENVOY_VERSION 1.37.1",
	} {
		err := cfg.Invalid[name]
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", name, err, want)
		}
	}
	if len(cfg.Plugins) != 0 {
		t.Errorf("valid plugins %v", cfg.SortedNames())
	}
}

// TestLayerNamesAndVMs: names are unique across layers; an HTTP and a
// network entry may load the same module and share its VM, but a vm_id
// still cannot be shared by different code.
func TestLayerNamesAndVMs(t *testing.T) {
	cfg := Parse("/p.yaml", []byte(`plugins:
  - {name: stats, kind: wasm, source: {path: /m/stats.wasm}}
  - {name: stats, kind: wasm, layer: network, source: {path: /m/stats.wasm}}
  - {name: stats-tcp, kind: wasm, layer: network, vm_id: stats, source: {path: /m/stats.wasm}}
  - {name: other-tcp, kind: wasm, layer: network, vm_id: stats, source: {path: /m/other.wasm}}
`), Options{})
	if got := cfg.SortedNames(); strings.Join(got, ",") != "stats,stats-tcp" {
		t.Errorf("valid = %v (invalid %v)", got, cfg.Invalid)
	}
	if err := cfg.Invalid["stats#1"]; err == nil || !strings.Contains(err.Error(), "duplicate plugin name") {
		t.Errorf("duplicate across layers: %v", err)
	}
	if err := cfg.Invalid["other-tcp"]; err == nil || !strings.Contains(err.Error(), `vm_id "stats" is already used by plugin "stats-tcp" with different code`) {
		t.Errorf("vm clash: %v", err)
	}
}
