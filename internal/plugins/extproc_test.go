package plugins

import (
	"strings"
	"testing"
	"time"
)

func TestParseExtProc(t *testing.T) {
	c := Parse("/etc/plugins.yaml", []byte(`plugins:
  - name: tagger
    kind: ext_proc
    service: {address: "ext-proc:9000"}
  - name: full
    kind: ext_proc
    phase: post_auth
    failure_mode: open
    service: {address: "proc.example.com:443", tls: true}
    processing_mode: {response_headers: skip, request_body: streamed, response_body: buffered}
    timeouts: {message: 1s, max_message: 5s}
    mutation_rules: {headers: false, routing_headers: true, envoy_headers: true, allow: "^x-", deny: "^x-secret", reject_disallowed: true, immediate_response: false}
  - name: ipsni
    kind: ext_proc
    service: {address: "10.0.0.9:9443", tls: true, server_name: proc.internal}
`), Options{})

	if c.LoadErr != nil || len(c.Plugins) != 3 {
		t.Fatalf("catalog: %v %v", c.LoadErr, c.Invalid)
	}
	tg := c.Plugins["tagger"]
	if tg.Phase != PhasePreRouter || tg.FailureMode != FailClosed || tg.ExtProc == nil || tg.VMID != "" {
		t.Fatalf("tagger = %+v", tg)
	}
	e := tg.ExtProc
	if e.Service != (Service{Host: "ext-proc", Port: 9000}) || e.Mode != DefaultProcessingMode || e.MessageTimeout != DefaultMessageTimeout || e.MaxMessageTimeout != 0 ||
		e.Mutations != (MutationRules{Headers: true, ImmediateResponse: true}) {
		t.Errorf("tagger defaults = %+v", e)
	}
	if got := tg.Location(); got != "grpc://ext-proc:9000" {
		t.Errorf("location = %q", got)
	}
	f := c.Plugins["full"].ExtProc
	if f.Service != (Service{Host: "proc.example.com", Port: 443, TLS: true, ServerName: "proc.example.com"}) ||
		f.Mode != (ProcessingMode{RequestHeaders: HeaderSend, ResponseHeaders: HeaderSkip, RequestBody: BodyStreamed, ResponseBody: BodyBuffered}) ||
		f.MessageTimeout != time.Second || f.MaxMessageTimeout != 5*time.Second ||
		f.Mutations != (MutationRules{RoutingHeaders: true, EnvoyHeaders: true, Allow: "^x-", Deny: "^x-secret", RejectDisallowed: true}) {
		t.Errorf("full = %+v", f)
	}
	if !f.Mode.BuffersBody() || DefaultProcessingMode.BuffersBody() {
		t.Error("BuffersBody")
	}
	if got := c.Plugins["full"].Location(); got != "grpcs://proc.example.com:443" {
		t.Errorf("location = %q", got)
	}
	if s := c.Plugins["ipsni"].ExtProc.Service; s.ServerName != "proc.internal" || s.Host != "10.0.0.9" {
		t.Errorf("ipsni = %+v", s)
	}
}

func TestExtProcValidation(t *testing.T) {
	for body, want := range map[string]string{
		``:                                 "service: address (host:port of the ext_proc gRPC service) is required",
		`service: {address: proc}`:         `address "proc" must be host:port`,
		`service: {address: "proc:0"}`:     "invalid port",
		`service: {address: "proc:70000"}`: "invalid port",
		`service: {address: "a/b:1"}`:      "invalid host",
		`service: {address: "10.0.0.1:1", tls: true}`:                          "server_name is required",
		`service: {address: "p:1", server_name: p}`:                            "server_name only applies with tls: true",
		`service: {address: "p:1"}, processing_mode: {request_body: full}`:     `request_body "full" is invalid (use none, buffered, streamed)`,
		`service: {address: "p:1"}, processing_mode: {request_headers: none}`:  `request_headers "none" is invalid (use send, skip)`,
		`service: {address: "p:1"}, processing_mode: {request_trailers: send}`: "field request_trailers not found",
		`service: {address: "p:1"}, timeouts: {message: 0s}`:                   "timeouts.message",
		`service: {address: "p:1"}, timeouts: {message: 2s, max_message: 1s}`:  "must not be below",
		`service: {address: "p:1"}, mutation_rules: {allow: "("}`:              "mutation_rules.allow",
		`service: {address: "p:1"}, mutation_rules: {deny: "a{1001}"}`:         "mutation_rules.deny",
		`service: {address: "p:1"}, source: {path: /x}, config: {a: 1}`:        `config, source do not apply to "ext_proc" plugins`,
		`service: {address: "p:1"}, vm_id: v`:                                  `vm_id does not apply to "ext_proc" plugins`,
	} {
		y := "plugins:\n  - {name: p, kind: ext_proc"
		if body != "" {
			y += ", " + body
		}
		y += "}\n"
		c := Parse("p.yaml", []byte(y), Options{})
		if err := c.Invalid["p"]; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}
	c := Parse("p.yaml", []byte("plugins:\n  - {name: w, kind: wasm, source: {path: /w.wasm}, service: {address: \"p:1\"}, timeouts: {message: 1s}}\n"), Options{})
	if err := c.Invalid["w"]; err == nil || !strings.Contains(err.Error(), `service, timeouts do not apply to "wasm" plugins`) {
		t.Errorf("wasm with ext_proc fields: %v", err)
	}
}

func TestRouteProcessingMode(t *testing.T) {
	c := Parse("p.yaml", []byte("plugins:\n  - {name: p, kind: ext_proc, service: {address: \"p:1\"}, processing_mode: {response_headers: skip}}\n"), Options{})
	p := c.Plugins["p"]
	m, err := p.RouteProcessingMode("")
	if err != nil || m != (ProcessingMode{HeaderSend, HeaderSkip, BodyNone, BodyNone}) {
		t.Fatalf("default = %+v %v", m, err)
	}
	m, err = p.RouteProcessingMode(`{"processing_mode":{"request_body":"buffered","response_headers":"send"}}`)
	if err != nil || m != (ProcessingMode{HeaderSend, HeaderSend, BodyBuffered, BodyNone}) {
		t.Fatalf("override = %+v %v", m, err)
	}
	if p.ExtProc.Mode.ResponseHeaders != HeaderSkip {
		t.Error("override modified the catalog mode")
	}
	js := m.ResolvedJSON()
	if js != `{"processing_mode":{"request_headers":"send","response_headers":"send","request_body":"buffered","response_body":"none"}}` {
		t.Errorf("resolved json = %s", js)
	}
	if back, err := ResolvedProcessingMode(js); err != nil || back != m {
		t.Errorf("round trip = %+v %v", back, err)
	}
	for override, want := range map[string]string{
		`{"value":"x"}`:                                   `key "value" is not supported for an ext_proc plugin`,
		`{"processing_mode":"buffered"}`:                  "processing_mode must be an object",
		`{"processing_mode":{"request_body":1}}`:          "processing_mode.request_body must be a non-empty string",
		`{"processing_mode":{"request_body":"partial"}}`:  `request_body "partial" is invalid`,
		`{"processing_mode":{"request_trailers":"send"}}`: `unknown key "request_trailers"`,
		`[1]`: "must be a JSON object",
	} {
		if _, err := p.RouteProcessingMode(override); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", override, err, want)
		}
	}
}
