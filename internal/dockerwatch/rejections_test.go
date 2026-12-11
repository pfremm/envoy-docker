package dockerwatch

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/docker/docker/api/types/container"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

// rejectionFixture has one container per rejection path that names the
// dropped definition: invalid router labels, an invalid rule, an invalid
// middleware and the router referencing it, an invalid service and the
// router referencing it, a duplicate router name, and a TCP router with an
// unknown service.
func rejectionFixture() []container.Summary {
	return []container.Summary{
		e2eContainer("0000000000000000aaaa", "10.0.0.1", map[string]string{
			"envoy.enable":                     "true",
			"envoy.http.routers.ok.subdomain":  "ok",
			"envoy.http.routers.ok.port":       "80",
			"envoy.http.routers.api.subdomain": "api",
			"envoy.http.routers.api.port":      "not-a-port",
			"envoy.http.routers.r.subdomain":   "r",
			"envoy.http.routers.r.port":        "80",
			"envoy.http.routers.r.rule":        "Host(",
		}),
		e2eContainer("0000000000000000bbbb", "10.0.0.2", map[string]string{
			"envoy.enable":                                "true",
			"envoy.http.routers.web.subdomain":            "web",
			"envoy.http.routers.web.port":                 "80",
			"envoy.http.routers.web.middlewares":          "auth",
			"envoy.http.middlewares.auth.basicauth.users": "alice:plaintext-password",
			"envoy.http.middlewares.auth.basicauth.bogus": "x",
			"envoy.http.routers.s.subdomain":              "s",
			"envoy.http.routers.s.service":                "svc",
			"envoy.http.services.svc.loadbalancer.port":   "abc",
			"envoy.tcp.routers.db.rule":                   "HostSNI(*)",
			"envoy.tcp.routers.db.service":                "nope",
		}),
		e2eContainer("0000000000000000cccc", "10.0.0.3", map[string]string{
			"envoy.enable":                    "true",
			"envoy.http.routers.ok.subdomain": "other",
			"envoy.http.routers.ok.port":      "80",
		}),
	}
}

func TestDiscoveryRecordsRejections(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	log := &rejectLog{counts: map[string]int{}}
	httpCfg := discoverCounted(rejectionFixture(), "proxy", logger, log)
	tcpCfg := discoverTCPCounted(rejectionFixture(), "proxy", logger, log)
	if _, ok := httpCfg.Routes["ok"]; !ok || len(httpCfg.Routes) != 1 {
		t.Fatalf("routes = %v, want only ok", httpCfg.Routes)
	}
	if len(tcpCfg.Routers) != 0 {
		t.Fatalf("tcp routers = %v, want none", tcpCfg.Routers)
	}

	a, b, c := "0000000000000000aaaa (000000000000)", "0000000000000000bbbb (000000000000)", "0000000000000000cccc (000000000000)"
	type row struct{ origin, kind, name, reason, msg string }
	want := []row{
		{a, model.KindRouter, "api", "invalid_label", "not-a-port"},
		{a, model.KindRouter, "r", "invalid_rule", ""},
		{b, model.KindMiddleware, "auth", "invalid_label", "bogus"},
		{b, model.KindRouter, "s", "invalid_reference", `invalid service "svc"`},
		{b, model.KindRouter, "web", "invalid_reference", `invalid middleware "auth"`},
		{b, model.KindService, "svc", "invalid_label", "abc"},
		{b, model.KindTCPRouter, "db", "invalid_reference", `unknown tcp service "nope"`},
		{c, model.KindRouter, "ok", "conflict", `already used by subdomain "ok"`},
	}
	got := log.sorted()
	if len(got) != len(want) {
		t.Fatalf("got %d records, want %d:\n%s", len(got), len(want), dumpRejections(got))
	}
	for i, w := range want {
		g := got[i]
		if g.Source != "docker" || g.Origin != w.origin || g.Kind != w.kind || g.Name != w.name || g.Reason != w.reason || !strings.Contains(g.Message, w.msg) {
			t.Errorf("record %d = %+v, want %+v", i, g, w)
		}
	}

	// The counts (the routers_rejected metric) only cover routers, exactly
	// as before records existed: middlewares and services are recorded
	// but not counted.
	wantCounts := map[string]int{
		string(metrics.ReasonInvalidLabel):     1,
		string(metrics.ReasonInvalidRule):      1,
		string(metrics.ReasonInvalidReference): 3,
		string(metrics.ReasonConflict):         1,
	}
	if fmt.Sprint(log.counts) != fmt.Sprint(wantCounts) {
		t.Errorf("counts = %v, want %v", log.counts, wantCounts)
	}

	// Deterministic: the container list order does not matter.
	reversed := rejectionFixture()
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	log2 := &rejectLog{counts: map[string]int{}}
	discoverCounted(reversed, "proxy", logger, log2)
	discoverTCPCounted(reversed, "proxy", logger, log2)
	if dumpRejections(log2.sorted()) != dumpRejections(got) {
		t.Errorf("records depend on container order:\n%s\nvs\n%s", dumpRejections(log2.sorted()), dumpRejections(got))
	}
}

func TestDiscoveryRecordsWholeContainer(t *testing.T) {
	log := &rejectLog{counts: map[string]int{}}
	c := e2eContainer("0123456789abcdef", "10.0.0.1", map[string]string{
		"envoy.enable":                      "true",
		"envoy.http.routers.a.subdomain":    "a",
		"envoy.http.routers.a.port":         "80",
		"envoy.http.routers.b.subdomain":    "b",
		"envoy.http.routers.b.port":         "80",
		"envoy.http.services..loadbalancer": "x", // structurally invalid: no service name
	})
	c.Names = []string{"/web-1"}
	discoverCounted([]container.Summary{c}, "proxy", slog.New(slog.NewTextHandler(io.Discard, nil)), log)
	got := log.sorted()
	if len(got) != 2 || got[0].Name != "a" || got[1].Name != "b" || got[0].Origin != "web-1 (0123456789ab)" || got[0].Reason != "invalid_label" {
		t.Fatalf("records:\n%s", dumpRejections(got))
	}
	if log.counts[string(metrics.ReasonInvalidLabel)] != 2 {
		t.Errorf("counts = %v, want 2 invalid_label", log.counts)
	}
}

func dumpRejections(rs []model.Rejection) string {
	var b strings.Builder
	for _, r := range rs {
		fmt.Fprintf(&b, "%s|%s|%s|%s|%s|%s\n", r.Source, r.Origin, r.Kind, r.Name, r.Reason, r.Message)
	}
	return b.String()
}
