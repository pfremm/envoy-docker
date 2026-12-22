package infoserver

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bryanpfremm/envoy-control-plane/internal/tracing"
)

func get(t *testing.T, s *Server, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

// secretRejection's message quotes a basic auth user:hash label value.
var secretRejection = Rejection{
	Source: "docker", Origin: "app-1 (0123456789ab)", Kind: "middleware", Name: "auth", Reason: "invalid_label",
	Message: `label envoy.http.middlewares.auth.basicauth.users has invalid value "alice:{SHA}qUqP5cyxm6YcTAhz05Hph5gvu9M="`,
}

func TestHandler_RejectedSectionEmpty(t *testing.T) {
	s := New()
	s.Update(View{Version: "v1"})
	body := get(t, s, "GET", "/").Body.String()
	for _, want := range []string{"<h2>Rejected (0)</h2>", "None: every router, middleware and service was accepted."} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
}

func TestHandler_RendersRejectedEscapedAndRedacted(t *testing.T) {
	s := New()
	s.Update(View{Rejections: []Rejection{
		{Source: "docker", Origin: "evil-1 (abc)", Kind: "router", Name: `<script>alert("n")</script>`, Reason: "invalid_rule",
			Message: `rule "<img src=x onerror=alert(1)>" does not parse`},
		{Source: "static", Origin: "/etc/static.yaml[2]", Kind: "router", Name: "legacy", Reason: "static_config",
			Message: `unsupported protocol "ftp"`},
		secretRejection,
	}})
	rec := get(t, s, "GET", "/")
	body := rec.Body.String()
	for _, want := range []string{
		"<h2>Rejected (3)</h2>",
		"<th>Source</th><th>Origin</th><th>Kind</th><th>Name</th><th>Reason</th><th>Message</th>",
		"evil-1 (abc)", "invalid_rule", "/etc/static.yaml[2]", "static_config", "badge-static",
		"&lt;script&gt;", "&lt;img src=x onerror=alert(1)&gt;",
		"basicauth.users has invalid value &#34;[REDACTED]&#34;",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
	for _, bad := range []string{"<script>alert", "<img src=x", "qUqP5cyxm6YcTAhz05Hph5gvu9M", "alice:"} {
		if strings.Contains(body, bad) {
			t.Errorf("page contains %q:\n%s", bad, body)
		}
	}
	if strings.Contains(body, "None: every router") {
		t.Error("empty state shown with rejections present")
	}
}

func TestState_JSON(t *testing.T) {
	updated := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	nacked := updated.Add(time.Minute)
	s := New()
	s.SetXDSStatus(func() []XDSStatus {
		return []XDSStatus{
			{Node: "envoy-a", Connected: true, Type: "cluster", TypeURL: "type.googleapis.com/envoy.config.cluster.v3.Cluster", AckedVersion: "v1", AckedAt: updated},
			{Node: "envoy-a", Connected: true, Type: "listener", TypeURL: "type.googleapis.com/envoy.config.listener.v3.Listener",
				Nacked: true, NackedVersion: "v2", NackNonce: "7", NackedAt: nacked,
				NackError: `invalid header: Authorization: Bearer abcdefghijklmnop`},
		}
	})
	s.Update(View{
		Settings: Settings{BaseDomain: "example.com", HTTPPort: 80, HTTPSPort: 443, XDSPort: 18000, DockerNetwork: "proxy",
			CertSecretName: "wildcard", ACMESDSClusterName: "acme", StaticConfigPath: "/etc/static.yaml"},
		Routes:     []Route{{Subdomain: "app", Host: "app.example.com", Source: "docker", Endpoints: []string{"10.0.0.1:80"}, Origin: "app-1/web"}},
		Rejections: []Rejection{secretRejection, {Source: "static", Origin: "/etc/static.yaml[2]", Kind: "router", Name: "legacy", Reason: "static_config", Message: "x"}},
		Version:    "v1",
		UpdatedAt:  updated,
	})

	rec := get(t, s, "GET", "/api/state")
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	body := rec.Body.String()
	for _, bad := range []string{"qUqP5cyxm6YcTAhz05Hph5gvu9M", "abcdefghijklmnop"} {
		if strings.Contains(body, bad) {
			t.Errorf("JSON leaks %q:\n%s", bad, body)
		}
	}

	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode: %v\n%s", err, body)
	}
	assertKeys(t, "top level", doc, "version", "updated_at", "settings", "routes", "plugins", "rejections", "xds_status")
	if doc["version"] != "v1" || doc["updated_at"] != "2026-12-11T10:00:00Z" {
		t.Errorf("version/updated_at = %v/%v", doc["version"], doc["updated_at"])
	}
	assertKeys(t, "settings", doc["settings"].(map[string]any), "base_domain", "http_port", "https_port", "xds_port",
		"docker_network", "cert_secret_name", "acme_sds_cluster_name", "static_config_path", "plugins_config_path", "envoy_version", "tracing")
	assertKeys(t, "tracing", doc["settings"].(map[string]any)["tracing"].(map[string]any), "enabled", "otlp_endpoint", "otlp_cluster", "service_name", "sampling")
	routes := doc["routes"].([]any)
	assertKeys(t, "route", routes[0].(map[string]any), "subdomain", "host", "source", "endpoints", "origin")

	rejections := doc["rejections"].([]any)
	if len(rejections) != 2 {
		t.Fatalf("rejections = %v", rejections)
	}
	first := rejections[0].(map[string]any)
	assertKeys(t, "rejection", first, "source", "origin", "kind", "name", "reason", "message")
	// Same order as the View: docker before static.
	if first["name"] != "auth" || rejections[1].(map[string]any)["name"] != "legacy" {
		t.Errorf("rejection order = %v", rejections)
	}
	if first["message"] != `label envoy.http.middlewares.auth.basicauth.users has invalid value "[REDACTED]"` {
		t.Errorf("message not redacted: %v", first["message"])
	}

	xds := doc["xds_status"].([]any)
	if len(xds) != 2 {
		t.Fatalf("xds_status = %v", xds)
	}
	acked, nack := xds[0].(map[string]any), xds[1].(map[string]any)
	assertKeys(t, "xds_status", acked, "node", "connected", "type", "type_url", "nacked", "acked_version", "acked_at",
		"nacked_version", "nack_nonce", "nack_error", "nacked_at")
	if acked["nacked_at"] != nil || acked["type"] != "cluster" || nack["nacked"] != true || nack["nacked_version"] != "v2" {
		t.Errorf("xds rows = %v", xds)
	}
	if !strings.Contains(nack["nack_error"].(string), "[REDACTED]") {
		t.Errorf("nack_error not redacted: %v", nack["nack_error"])
	}

	// Deterministic: the same state serializes identically.
	if again := get(t, s, "GET", "/api/state").Body.String(); again != body {
		t.Errorf("state not deterministic:\n%s\nvs\n%s", again, body)
	}
}

func TestState_EmptyListsAndNulls(t *testing.T) {
	body := get(t, New(), "GET", "/api/state").Body.String()
	for _, want := range []string{`"routes": []`, `"rejections": []`, `"xds_status": []`, `"updated_at": null`, `"version": ""`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in:\n%s", want, body)
		}
	}
}

func TestState_MethodNotAllowed(t *testing.T) {
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		rec := get(t, New(), m, "/api/state")
		if rec.Code != 405 {
			t.Errorf("%s status = %d, want 405", m, rec.Code)
		}
		if allow := rec.Header().Get("Allow"); allow != "GET" {
			t.Errorf("%s Allow = %q", m, allow)
		}
	}
}

func assertKeys(t *testing.T, what string, m map[string]any, keys ...string) {
	t.Helper()
	got := make([]string, 0, len(m))
	for k := range m {
		got = append(got, k)
	}
	sort.Strings(got)
	want := append([]string(nil), keys...)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s keys = %v, want %v", what, got, want)
	}
}

func TestTracingSettings(t *testing.T) {
	for _, tc := range []struct {
		settings tracing.Settings
		page     string
		json     map[string]any
	}{
		{tracing.Defaults(), `<dt>Tracing (OpenTelemetry)</dt><dd><span class="empty">off</span></dd>`,
			map[string]any{"enabled": false, "otlp_endpoint": "", "otlp_cluster": "", "service_name": "envoy", "sampling": 100.0}},
		{tracing.Settings{Endpoint: "otel-collector:4317", ServiceName: "edge", Sampling: 12.5},
			"collector otel-collector:4317 (cluster envoy-control-plane/otel-collector), service edge, sampling 12.5%",
			map[string]any{"enabled": true, "otlp_endpoint": "otel-collector:4317", "otlp_cluster": "", "service_name": "edge", "sampling": 12.5}},
		{tracing.Settings{Cluster: "otel_tls", ServiceName: "envoy", Sampling: 100},
			"collector cluster otel_tls, service envoy, sampling 100%",
			map[string]any{"enabled": true, "otlp_endpoint": "", "otlp_cluster": "otel_tls", "service_name": "envoy", "sampling": 100.0}},
	} {
		s := New()
		s.Update(View{Settings: Settings{BaseDomain: "example.com", Tracing: tc.settings}})
		if body := get(t, s, "GET", "/").Body.String(); !strings.Contains(body, tc.page) {
			t.Errorf("%+v: page does not contain %q", tc.settings, tc.page)
		}
		var doc struct {
			Settings struct {
				Tracing map[string]any `json:"tracing"`
			} `json:"settings"`
		}
		if err := json.Unmarshal(get(t, s, "GET", "/api/state").Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(doc.Settings.Tracing, tc.json) {
			t.Errorf("%+v: settings.tracing = %v, want %v", tc.settings, doc.Settings.Tracing, tc.json)
		}
	}
}
