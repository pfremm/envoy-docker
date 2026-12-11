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
	c := Parse("/etc/plugins.yaml", []byte(catalog))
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
		"dyn":      `kind "dynamic_module" is not yet supported`,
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
		if c := Parse("p.yaml", []byte(data)); c.LoadErr == nil {
			t.Errorf("%q: no LoadErr", data)
		}
	}
	if c := Parse("p.yaml", nil); c.LoadErr != nil || len(c.Plugins) != 0 {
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
		c := Parse("p.yaml", []byte("plugins:\n  - {name: p, kind: wasm, source: "+src+"}\n"))
		if err := c.Invalid["p"]; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("source %s: %v, want %q", src, err, want)
		}
	}
	c := Parse("p.yaml", []byte("plugins:\n  - {name: p, kind: wasm, source: {url: \"http://10.0.0.1/a.wasm\", sha256: "+sum+"}}\n"))
	p := c.Plugins["p"]
	if p.Source.TLS || p.Source.Port != 80 || p.Source.Timeout != DefaultFetchTimeout || p.Source.Retries != DefaultFetchRetries {
		t.Errorf("http source = %+v (%v)", p.Source, c.Invalid)
	}
}

func TestVMSharingSameCode(t *testing.T) {
	c := Parse("p.yaml", []byte(`plugins:
  - {name: a, kind: wasm, source: {path: /m.wasm}, vm_id: vm}
  - {name: b, kind: wasm, source: {path: /m.wasm}, vm_id: vm, root_id: b}
`))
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
	c := Parse("/p.yaml", []byte(catalog))
	if _, err := c.Lookup("header"); err != nil {
		t.Error(err)
	}
	if _, err := c.Lookup("procs"); err == nil || !strings.Contains(err.Error(), "is invalid in the catalog") {
		t.Errorf("invalid: %v", err)
	}
	if _, err := c.Lookup("nope"); err == nil || !strings.Contains(err.Error(), "not declared in the plugin catalog /p.yaml (declared plugins: header,remote)") {
		t.Errorf("unknown: %v", err)
	}
	broken := Parse("/p.yaml", []byte("::"))
	if _, err := broken.Lookup("header"); err == nil || !strings.Contains(err.Error(), "failed to load") {
		t.Errorf("broken: %v", err)
	}
	if broken.Sorted() != nil {
		t.Error("broken catalog lists plugins")
	}
}
