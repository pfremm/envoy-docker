package plugins

import (
	"strings"
	"testing"
	"time"
)

const sum = "9f8ecc3588874b3dab7d5337155e425de4e9b4835c337f95f8844ba5ef24d6ef"

var catalog = `
plugins:
  - name: header
    kind: wasm
    source: {path: /etc/envoy/plugins/header.wasm}
    config: {header: x-plugin-test, value: hi, nested: {a: 1}}
  - name: remote
    kind: wasm
    source:
      url: https://plugins.example.com:8443/remote.wasm?token=s3cret
      sha256: ` + strings.ToUpper(sum) + `
      timeout: 5s
      retries: 2
    phase: pre_auth
    failure_mode: open
    vm_id: shared
    root_id: my_root
    config: '{"k": "v"}'
  - name: procs
    kind: ext_proc
    source: {path: /x}
  - name: dyn
    kind: dynamic_module
  - name: nohash
    kind: wasm
    source: {url: https://plugins.example.com/a.wasm}
  - name: Bad_Name
    kind: wasm
  - name: header
    kind: wasm
    source: {path: /other.wasm}
  - name: relpath
    kind: wasm
    source: {path: plugins/x.wasm}
  - name: badphase
    kind: wasm
    source: {path: /x.wasm}
    phase: pre_dispatch
  - name: typo
    kind: wasm
    source: {path: /x.wasm}
    phaze: pre_auth
  - name: vmclash
    kind: wasm
    source: {path: /different.wasm}
    vm_id: shared
  - name: arrcfg
    kind: wasm
    source: {path: /x.wasm}
    config: '[1,2]'
`

func TestParse(t *testing.T) {
	c := Parse("/etc/plugins.yaml", []byte(catalog), Options{})
	if c.LoadErr != nil {
		t.Fatal(c.LoadErr)
	}
	if got := strings.Join(c.SortedNames(), ","); got != "header,remote" {
		t.Fatalf("valid = %s; invalid = %v", got, c.Invalid)
	}
	h := c.Plugins["header"]
	if h.Kind != KindWasm || h.Phase != PhasePreRouter || h.FailureMode != FailClosed || h.VMID != "header" || h.Source.Path != "/etc/envoy/plugins/header.wasm" || h.Source.IsRemote() {
		t.Errorf("header defaults = %+v", h)
	}
	if got := h.ConfigJSON(); got != `{"header":"x-plugin-test","nested":{"a":1},"value":"hi"}` {
		t.Errorf("header config = %s", got)
	}
	r := c.Plugins["remote"]
	if !r.Source.IsRemote() || r.Source.SHA256 != sum || r.Source.Host != "plugins.example.com" || r.Source.Port != 8443 || !r.Source.TLS ||
		r.Source.Timeout != 5*time.Second || r.Source.Retries != 2 || r.Phase != PhasePreAuth || r.FailureMode != FailOpen || r.VMID != "shared" || r.RootID != "my_root" {
		t.Errorf("remote = %+v", r)
	}
	if got := r.Source.Display(); got != "https://plugins.example.com:8443/remote.wasm" {
		t.Errorf("display = %q (must drop the query)", got)
	}
	wantInvalid := map[string]string{
		"procs":    `source does not apply to "ext_proc" plugins`,
		"dyn":      "module is required",
		"nohash":   "sha256 is required",
		"#5":       `name "Bad_Name" is invalid`,
		"header#6": "duplicate plugin name (already declared at /etc/plugins.yaml[0])",
		"relpath":  "must be an absolute path",
		"badphase": `phase "pre_dispatch" is invalid`,
		"typo":     "field phaze not found",
		"vmclash":  `vm_id "shared" is already used by plugin "remote" with different code`,
		"arrcfg":   "config: must be a JSON object",
	}
	for name, want := range wantInvalid {
		err, ok := c.Invalid[name]
		if !ok {
			t.Errorf("%s not rejected (invalid: %v)", name, c.Invalid)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
	if len(c.Invalid) != len(wantInvalid) {
		t.Errorf("invalid = %v", c.Invalid)
	}
	recs := c.Rejections()
	if len(recs) != len(wantInvalid) {
		t.Fatalf("records = %v", recs)
	}
	for _, rec := range recs {
		if rec.Source != SourceName || rec.Kind != "plugin" || rec.Reason != ReasonName || !strings.HasPrefix(rec.Origin, "/etc/plugins.yaml[") {
			t.Errorf("record = %+v", rec)
		}
	}
}

func TestParseFileLevelErrors(t *testing.T) {
	for _, data := range []string{"plugins: {a: 1}", "plugin: []", "::"} {
		if c := Parse("p.yaml", []byte(data), Options{}); c.LoadErr == nil {
			t.Errorf("%q: no LoadErr", data)
		}
	}
	if c := Parse("p.yaml", nil, Options{}); c.LoadErr != nil || len(c.Plugins) != 0 {
		t.Errorf("empty file: %+v", c)
	}
}

func TestSourceValidation(t *testing.T) {
	for src, want := range map[string]string{
		`{path: /a.wasm, url: "https://x/a"}`:  "not both",
		`{}`:                                   "set path",
		`{path: /a.wasm, sha256: ` + sum + `}`: "only apply to a url source",
		`{url: "ftp://x/a.wasm", sha256: ` + sum + `}`:                "http:// or https://",
		`{url: "https://x/a.wasm", sha256: abc}`:                      "64 hex",
		`{url: "https://u:p@x/a.wasm", sha256: ` + sum + `}`:          "must not contain credentials",
		`{url: "https://x/a.wasm#f", sha256: ` + sum + `}`:            "fragment",
		`{url: "https://x/a.wasm", sha256: ` + sum + `, timeout: 0s}`: "positive duration",
		`{url: "https://x/a.wasm", sha256: ` + sum + `, retries: 11}`: "at most 10",
	} {
		c := Parse("p.yaml", []byte("plugins:\n  - {name: p, kind: wasm, source: "+src+"}\n"), Options{})
		if err := c.Invalid["p"]; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("source %s: %v, want %q", src, err, want)
		}
	}
	c := Parse("p.yaml", []byte("plugins:\n  - {name: p, kind: wasm, source: {url: \"http://10.0.0.1/a.wasm\", sha256: "+sum+"}}\n"), Options{})
	p := c.Plugins["p"]
	if p.Source.TLS || p.Source.Port != 80 || p.Source.Timeout != DefaultFetchTimeout || p.Source.Retries != DefaultFetchRetries {
		t.Errorf("http source = %+v (%v)", p.Source, c.Invalid)
	}
}

func TestVMSharingSameCode(t *testing.T) {
	c := Parse("p.yaml", []byte(`plugins:
  - {name: a, kind: wasm, source: {path: /m.wasm}, vm_id: vm}
  - {name: b, kind: wasm, source: {path: /m.wasm}, vm_id: vm, root_id: b}
`), Options{})

	if len(c.Plugins) != 2 {
		t.Fatalf("invalid = %v", c.Invalid)
	}
}

func TestMergedConfigJSON(t *testing.T) {
	p := Plugin{Config: map[string]any{"header": "x-a", "value": "d", "nested": map[string]any{"a": 1.0, "b": 2.0}, "drop": true}}
	got, err := p.MergedConfigJSON(`{"value":"route","nested":{"b":3,"c":4},"drop":null,"new":[1]}`)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"header":"x-a","nested":{"a":1,"b":3,"c":4},"new":[1],"value":"route"}`; got != want {
		t.Errorf("merged = %s, want %s", got, want)
	}
	// The default is not modified by a merge.
	if again := p.ConfigJSON(); again != `{"drop":true,"header":"x-a","nested":{"a":1,"b":2},"value":"d"}` {
		t.Errorf("default changed: %s", again)
	}
	if got, _ := p.MergedConfigJSON(""); got != p.ConfigJSON() {
		t.Errorf("empty override = %s", got)
	}
	for _, bad := range []string{`[1]`, `{`, `{"a":1} {"b":2}`, `"s"`} {
		if _, err := p.MergedConfigJSON(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	// No HTML escaping: values reach the plugin verbatim.
	q := Plugin{Config: map[string]any{"v": "<a&b>"}}
	if got := q.ConfigJSON(); got != `{"v":"<a&b>"}` {
		t.Errorf("escaped: %s", got)
	}
}

func TestLookup(t *testing.T) {
	var nilCfg *Config
	if _, err := nilCfg.Lookup("x"); err == nil || !strings.Contains(err.Error(), "PLUGINS_CONFIG_PATH is not set") {
		t.Errorf("nil: %v", err)
	}
	c := Parse("/p.yaml", []byte(catalog), Options{})
	if _, err := c.Lookup("header"); err != nil {
		t.Error(err)
	}
	if _, err := c.Lookup("procs"); err == nil || !strings.Contains(err.Error(), "is invalid in the catalog") {
		t.Errorf("invalid: %v", err)
	}
	if _, err := c.Lookup("nope"); err == nil || !strings.Contains(err.Error(), "not declared in the plugin catalog /p.yaml (declared plugins: header,remote)") {
		t.Errorf("unknown: %v", err)
	}
	broken := Parse("/p.yaml", []byte("::"), Options{})
	if _, err := broken.Lookup("header"); err == nil || !strings.Contains(err.Error(), "failed to load") {
		t.Errorf("broken: %v", err)
	}
	if broken.Sorted() != nil {
		t.Error("broken catalog lists plugins")
	}
}

// dynCatalog wraps one dynamic_module entry's fields.
func dynCatalog(fields string) string {
	return "plugins:\n  - {name: banner, kind: dynamic_module, " + fields + "}\n"
}

func TestParseDynamicModule(t *testing.T) {
	opts := Options{EnvoyVersion: "1.37.0"}
	c := Parse("p.yaml", []byte(`plugins:
  - name: banner
    kind: dynamic_module
    module: header
    envoy_version: v1.37.0
    phase: pre_auth
    failure_mode: open
    config: {header: x-banner, value: hi}
  - name: named
    kind: dynamic_module
    module: my-module_2
    envoy_version: "1.37.0"
    filter_name: header.v2
`), opts)
	if len(c.Invalid) != 0 {
		t.Fatalf("invalid = %v", c.Invalid)
	}
	b := c.Plugins["banner"]
	if b.Kind != KindDynamicModule || b.Phase != PhasePreAuth || b.FailureMode != FailOpen || b.VMID != "" || b.RootID != "" || b.ExtProc != nil {
		t.Errorf("banner = %+v", b)
	}
	if d := b.DynamicModule; d == nil || d.Module != "header" || d.FilterName != "banner" || d.EnvoyVersion != "1.37.0" {
		t.Errorf("banner module = %+v", b.DynamicModule)
	}
	if got := b.Location(); got != "libheader.so" {
		t.Errorf("location = %q", got)
	}
	if got := b.ConfigJSON(); got != `{"header":"x-banner","value":"hi"}` {
		t.Errorf("config = %s", got)
	}
	n := c.Plugins["named"]
	if n.DynamicModule.FilterName != "header.v2" || n.DynamicModule.Module != "my-module_2" || n.FailureMode != FailClosed || n.Phase != PhasePreRouter || n.ConfigJSON() != "{}" {
		t.Errorf("named = %+v %+v", n, n.DynamicModule)
	}
}

func TestDynamicModuleValidation(t *testing.T) {
	const ok = `module: header, envoy_version: "1.37.0"`
	for _, tc := range []struct {
		fields, envoyVersion, want string
	}{
		{`envoy_version: "1.37.0"`, "1.37.0", "module is required"},
		{`module: /usr/lib/libheader.so, envoy_version: "1.37.0"`, "1.37.0", `module "/usr/lib/libheader.so" must be a name, not a path or file name: Envoy looks up lib<module>.so in the directory ENVOY_DYNAMIC_MODULES_SEARCH_PATH names (then the standard library paths); use module: header`},
		{`module: libheader.so, envoy_version: "1.37.0"`, "1.37.0", "use module: header"},
		{`module: header.so, envoy_version: "1.37.0"`, "1.37.0", "must be a name, not a path or file name"},
		{`module: ../header, envoy_version: "1.37.0"`, "1.37.0", "must be a name"},
		{`module: -header, envoy_version: "1.37.0"`, "1.37.0", `module "-header" is invalid`},
		{`module: "hea der", envoy_version: "1.37.0"`, "1.37.0", `module "hea der" is invalid`},
		{`module: header`, "1.37.0", "envoy_version is required"},
		{`module: header, envoy_version: 1.37`, "1.37.0", `envoy_version "1.37" is not an exact Envoy version`},
		{`module: header, envoy_version: v1.37-latest`, "1.37.0", `"v1.37-latest" is not an exact Envoy version`},
		{ok, "", "requires ENVOY_VERSION (the exact version of the Envoy this control plane configures"},
		{ok, "1.37.11", `envoy_version 1.37.0 does not match ENVOY_VERSION 1.37.11: a dynamic module only works with the exact Envoy version whose SDK it was built against; rebuild the module against Envoy 1.37.11's SDK`},
		{ok + `, filter_name: "-x"`, "1.37.0", `filter_name "-x" is invalid`},
		{ok + `, source: {path: /x.so}`, "1.37.0", "source does not apply to \"dynamic_module\" plugins: Envoy loads a dynamic module by name"},
		{ok + `, vm_id: v`, "1.37.0", `vm_id does not apply to "dynamic_module" plugins`},
		{ok + `, root_id: r`, "1.37.0", `root_id does not apply to "dynamic_module" plugins`},
		{ok + `, service: {address: "a:1"}, timeouts: {message: 1s}`, "1.37.0", `service, timeouts do not apply to "dynamic_module" plugins`},
		{ok + `, config: '[1]'`, "1.37.0", "config: must be a JSON object"},
	} {
		c := Parse("p.yaml", []byte(dynCatalog(tc.fields)), Options{EnvoyVersion: tc.envoyVersion})
		err := c.Invalid["banner"]
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s (ENVOY_VERSION %q): %v, want %q", tc.fields, tc.envoyVersion, err, tc.want)
		}
	}
	// The dynamic_module fields do not apply to the other kinds.
	for kind, entry := range map[string]string{
		KindWasm:    `{name: p, kind: wasm, source: {path: /p.wasm}, module: header, envoy_version: "1.37.0", filter_name: f}`,
		KindExtProc: `{name: p, kind: ext_proc, service: {address: "a:1"}, module: header}`,
	} {
		c := Parse("p.yaml", []byte("plugins:\n  - "+entry+"\n"), Options{EnvoyVersion: "1.37.0"})
		want := `module does not apply to "` + kind + `" plugins`
		if kind == KindWasm {
			want = `envoy_version, filter_name, module do not apply to "wasm" plugins`
		}
		if err := c.Invalid["p"]; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", kind, err, want)
		}
	}
	// A broken dynamic module entry never affects the others.
	c := Parse("p.yaml", []byte(`plugins:
  - {name: wasm, kind: wasm, source: {path: /p.wasm}}
  - {name: bad, kind: dynamic_module, module: header, envoy_version: "1.36.0"}
  - {name: good, kind: dynamic_module, module: header, envoy_version: "1.37.0"}
`), Options{EnvoyVersion: "1.37.0"})
	if strings.Join(c.SortedNames(), ",") != "good,wasm" || c.Invalid["bad"] == nil {
		t.Errorf("valid %v, invalid %v", c.SortedNames(), c.Invalid)
	}
}

func TestKindErrors(t *testing.T) {
	for entry, want := range map[string]string{
		`{name: p}`:               `kind is required ("wasm", "ext_proc" or "dynamic_module")`,
		`{name: p, kind: native}`: `kind "native" is invalid (use "wasm", "ext_proc" or "dynamic_module")`,
	} {
		c := Parse("p.yaml", []byte("plugins:\n  - "+entry+"\n"), Options{})
		if err := c.Invalid["p"]; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", entry, err, want)
		}
	}
}

func TestParseEnvoyVersion(t *testing.T) {
	for in, want := range map[string]string{"1.37.0": "1.37.0", "v1.37.1": "1.37.1", "10.0.123": "10.0.123"} {
		if got, err := ParseEnvoyVersion(in); err != nil || got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "v", "1.37", "1", "1.37.0.1", "v1.37-latest", "1.37.0-dev", "1.37.x", "01.37.0", "1.037.0", "vv1.37.0"} {
		if _, err := ParseEnvoyVersion(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestDynamicModulesNoVMSharing: dynamic modules never take part in vm_id
// sharing checks, even next to a wasm plugin whose vm_id is their name.
func TestDynamicModulesNoVMSharing(t *testing.T) {
	c := Parse("p.yaml", []byte(`plugins:
  - {name: a, kind: dynamic_module, module: one, envoy_version: "1.37.0"}
  - {name: b, kind: dynamic_module, module: two, envoy_version: "1.37.0"}
  - {name: w, kind: wasm, source: {path: /w.wasm}, vm_id: a}
`), Options{EnvoyVersion: "1.37.0"})
	if len(c.Plugins) != 3 {
		t.Fatalf("invalid = %v", c.Invalid)
	}
}
