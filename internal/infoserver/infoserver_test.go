package infoserver

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"time"
)

func TestHandler_NoViewYet(t *testing.T) {
	s := New()
	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "No routes discovered or configured yet.") {
		t.Errorf("expected empty-state message, got:\n%s", body)
	}
}

func TestHandler_RendersRoutes(t *testing.T) {
	s := New()
	s.Update(View{
		Settings: Settings{
			BaseDomain:         "nas.pfrem.me",
			HTTPPort:           80,
			HTTPSPort:          443,
			XDSPort:            18000,
			DockerNetwork:      "proxy",
			CertSecretName:     "wildcard-cert",
			ACMESDSClusterName: "acme_sds_cluster",
		},
		Routes: []Route{
			{
				Subdomain: "myapp",
				Host:      "myapp.nas.pfrem.me",
				Source:    "docker",
				Endpoints: []string{"172.20.0.5:8080"},
				Origin:    "myapp-1/web",
			},
		},
		Version:   "3",
		UpdatedAt: time.Now(),
	})

	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"myapp.nas.pfrem.me", "172.20.0.5:8080", "badge-docker", "nas.pfrem.me"} {
		if !strings.Contains(body, want) {
			t.Errorf("expected body to contain %q, got:\n%s", want, body)
		}
	}
}

func TestHandler_EscapesUntrustedLabelValues(t *testing.T) {
	s := New()
	s.Update(View{
		Routes: []Route{
			{
				Subdomain: "myapp",
				Host:      "myapp.nas.pfrem.me",
				Source:    "docker",
				Origin:    `<script>alert(1)</script>`,
			},
		},
	})

	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	body := rec.Body.String()
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Errorf("expected origin to be HTML-escaped, got raw script tag in body:\n%s", body)
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Errorf("expected escaped script tag, got:\n%s", body)
	}
}

func TestHandler_NotFoundForOtherPaths(t *testing.T) {
	s := New()
	req := httptest.NewRequest("GET", "/other", nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != 404 {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestHandler_MountsMetricsOnSharedMux(t *testing.T) {
	m := metrics.New()
	m.ObserveBuild(0, true)
	s := New()
	s.Mount("/metrics", m.Handler())
	h := s.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "envoy_cp_snapshot_builds_total 1") {
		t.Fatalf("/metrics: status %d, body:\n%s", rec.Code, rec.Body.String())
	}

	// The info page itself still answers on the same mux.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("/: status %d, content-type %q", rec.Code, rec.Header().Get("Content-Type"))
	}

	// Without Mount there is no /metrics.
	rec = httptest.NewRecorder()
	New().Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 404 {
		t.Fatalf("unmounted /metrics status = %d, want 404", rec.Code)
	}
}

func TestHandler_RendersXDSStatusEscaped(t *testing.T) {
	s := New()
	at := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	s.SetXDSStatus(func() []XDSStatus {
		return []XDSStatus{
			{Node: "edge-1", Connected: true, Type: "cluster", TypeURL: "type.googleapis.com/envoy.config.cluster.v3.Cluster",
				AckedVersion: "aaaa", AckedAt: at},
			{Node: `<b>evil</b>`, Type: "listener", AckedVersion: "aaaa", AckedAt: at,
				NackedVersion: "bbbb", NackNonce: "7", NackedAt: at.Add(time.Minute), Nacked: true,
				NackError: `Proto constraint validation failed: <script>alert(1)</script>`},
		}
	})
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	body := rec.Body.String()

	for _, want := range []string{
		"Envoy config status (2)",
		`<tr class="nacked">`,
		"badge-nack", "badge-ok",
		"version <code>bbbb</code> (nonce <code>7</code>) at 2026-12-10T12:01:00Z",
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"&lt;b&gt;evil&lt;/b&gt;",
		"disconnected",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q:\n%s", want, body)
		}
	}
	for _, bad := range []string{"<script>alert(1)", "<b>evil</b>"} {
		if strings.Contains(body, bad) {
			t.Errorf("body contains unescaped %q", bad)
		}
	}
	if strings.Count(body, `class="nacked"`) != 1 {
		t.Errorf("want exactly one highlighted row:\n%s", body)
	}
}

func TestHandler_XDSStatusSection(t *testing.T) {
	// Without SetXDSStatus there is no section; with an empty source the
	// section shows its empty state.
	rec := httptest.NewRecorder()
	New().Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if strings.Contains(rec.Body.String(), "Envoy config status") {
		t.Errorf("section rendered without a status source")
	}

	s := New()
	s.SetXDSStatus(func() []XDSStatus { return nil })
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if !strings.Contains(rec.Body.String(), "No Envoy has ACKed or NACKed a config yet.") {
		t.Errorf("missing empty state:\n%s", rec.Body.String())
	}
}
