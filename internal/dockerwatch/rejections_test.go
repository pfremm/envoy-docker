package dockerwatch

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"reflect"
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

// TestDiscoverMatchesScan: Discover on a container list is exactly what a
// scan of the same containers sends, and equals the separate HTTP and TCP
// discovery passes plus their rejection log.
func TestDiscoverMatchesScan(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	w := &Watcher{cli: &fakeDocker{containers: rejectionFixture()}, defaultNetwork: "proxy", logger: logger}
	scanned, err := w.scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	listed, err := w.ListContainers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	discovered := Discover(listed, "proxy", logger)
	if !reflect.DeepEqual(scanned, discovered) {
		t.Fatalf("scan and Discover differ:\nscan     %+v\nDiscover %+v", scanned, discovered)
	}

	log := &rejectLog{counts: map[string]int{}}
	want := model.Configuration{
		HTTP: discoverCounted(rejectionFixture(), "proxy", logger, log),
		TCP:  discoverTCPCounted(rejectionFixture(), "proxy", logger, log),
	}
	want.Rejected, want.Rejections = log.counts, log.sorted()
	if !reflect.DeepEqual(discovered, want) {
		t.Fatalf("Discover = %+v, want %+v", discovered, want)
	}
	if len(discovered.Rejections) == 0 || discovered.Rejected[string(metrics.ReasonInvalidLabel)] == 0 {
		t.Fatalf("fixture produced no rejections: %+v", discovered)
	}
}

// TestListContainersError: a daemon error is wrapped, not swallowed.
func TestListContainersError(t *testing.T) {
	w := &Watcher{cli: &fakeDocker{listErr: fmt.Errorf("boom")}}
	if _, err := w.ListContainers(context.Background()); err == nil || !strings.Contains(err.Error(), "listing containers: boom") {
		t.Fatalf("err = %v", err)
	}
}

// TestDiscoveryNegativeRetryPerTryTimeoutRejectsOnlyItsRouters: a retry
// middleware with a negative pertrytimeout (which Envoy would NACK) is
// discarded, the router referencing it is rejected with a reason naming
// the middleware and field, and routers that don't use it, on the same
// container and on another one, are still published.
func TestDiscoveryNegativeRetryPerTryTimeoutRejectsOnlyItsRouters(t *testing.T) {
	containers := []container.Summary{
		e2eContainer("0000000000000000aaaa", "10.0.0.1", map[string]string{
			"envoy.enable":                                     "true",
			"envoy.http.routers.flakyapp.subdomain":            "flakyapp",
			"envoy.http.routers.flakyapp.port":                 "80",
			"envoy.http.routers.flakyapp.middlewares":          "flaky",
			"envoy.http.routers.sibling.subdomain":             "sibling",
			"envoy.http.routers.sibling.port":                  "80",
			"envoy.http.middlewares.flaky.retry.attempts":      "2",
			"envoy.http.middlewares.flaky.retry.pertrytimeout": "-1s",
			"envoy.http.middlewares.flaky.retry.retryon":       "5xx",
		}),
		e2eContainer("0000000000000000bbbb", "10.0.0.2", map[string]string{
			"envoy.enable":                       "true",
			"envoy.http.routers.other.subdomain": "other",
			"envoy.http.routers.other.port":      "80",
		}),
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	log := &rejectLog{counts: map[string]int{}}
	httpCfg := discoverCounted(containers, "proxy", logger, log)
	if _, ok := httpCfg.Routes["flakyapp"]; ok {
		t.Fatal("router using the negative-pertrytimeout middleware was published")
	}
	for _, name := range []string{"sibling", "other"} {
		if _, ok := httpCfg.Routes[name]; !ok {
			t.Errorf("unrelated router %q was rejected; routes = %v", name, httpCfg.Routes)
		}
	}

	a := "0000000000000000aaaa (000000000000)"
	type row struct{ origin, kind, name, reason string }
	want := []row{
		{a, model.KindMiddleware, "flaky", "invalid_label"},
		{a, model.KindRouter, "flakyapp", "invalid_reference"},
	}
	got := log.sorted()
	if len(got) != len(want) {
		t.Fatalf("got %d records, want %d:\n%s", len(got), len(want), dumpRejections(got))
	}
	for i, w := range want {
		g := got[i]
		if g.Source != "docker" || g.Origin != w.origin || g.Kind != w.kind || g.Name != w.name || g.Reason != w.reason ||
			!strings.Contains(g.Message, `"flaky"`) || !strings.Contains(g.Message, `retry.pertrytimeout "-1s" must be a positive duration`) {
			t.Errorf("record %d = %+v, want %+v naming flaky and pertrytimeout", i, g, w)
		}
	}
}

// TestDiscoveryOversizedRegexRejectsOnlyItsRouters: middlewares whose regex
// (redirectregex, replacepathregex, forwardauth.authresponseheaderregex)
// would exceed Envoy's RE2 program size limit, which Envoy would NACK, are
// discarded and only the routers referencing them are rejected; routers
// that don't use them, on the same container and on another one, are still
// published.
func TestDiscoveryOversizedRegexRejectsOnlyItsRouters(t *testing.T) {
	const big = `^/(abcdef|ghijkl|mnopqr){40}`
	containers := []container.Summary{
		e2eContainer("0000000000000000aaaa", "10.0.0.1", map[string]string{
			"envoy.enable":                                                       "true",
			"envoy.http.routers.redirapp.subdomain":                              "redirapp",
			"envoy.http.routers.redirapp.port":                                   "80",
			"envoy.http.routers.redirapp.middlewares":                            "bigredirect",
			"envoy.http.routers.rewriteapp.subdomain":                            "rewriteapp",
			"envoy.http.routers.rewriteapp.port":                                 "80",
			"envoy.http.routers.rewriteapp.middlewares":                          "bigrewrite",
			"envoy.http.routers.authapp.subdomain":                               "authapp",
			"envoy.http.routers.authapp.port":                                    "80",
			"envoy.http.routers.authapp.middlewares":                             "bigauth",
			"envoy.http.routers.sibling.subdomain":                               "sibling",
			"envoy.http.routers.sibling.port":                                    "80",
			"envoy.http.middlewares.bigredirect.redirectregex.regex":             big,
			"envoy.http.middlewares.bigredirect.redirectregex.replacement":       "/new",
			"envoy.http.middlewares.bigrewrite.replacepathregex.regex":           big,
			"envoy.http.middlewares.bigrewrite.replacepathregex.replacement":     "/new",
			"envoy.http.middlewares.bigauth.forwardauth.address":                 "http://auth.internal:9000/check",
			"envoy.http.middlewares.bigauth.forwardauth.authresponseheaderregex": big,
		}),
		e2eContainer("0000000000000000bbbb", "10.0.0.2", map[string]string{
			"envoy.enable":                       "true",
			"envoy.http.routers.other.subdomain": "other",
			"envoy.http.routers.other.port":      "80",
		}),
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	log := &rejectLog{counts: map[string]int{}}
	httpCfg := discoverCounted(containers, "proxy", logger, log)
	for _, name := range []string{"redirapp", "rewriteapp", "authapp"} {
		if _, ok := httpCfg.Routes[name]; ok {
			t.Errorf("router %q using an oversized-regex middleware was published", name)
		}
	}
	for _, name := range []string{"sibling", "other"} {
		if _, ok := httpCfg.Routes[name]; !ok {
			t.Errorf("unrelated router %q was rejected; routes = %v", name, httpCfg.Routes)
		}
	}

	a := "0000000000000000aaaa (000000000000)"
	type row struct{ origin, kind, name, reason, mw, field string }
	want := []row{
		{a, model.KindMiddleware, "bigauth", "invalid_label", "bigauth", "forwardauth.authresponseheaderregex"},
		{a, model.KindMiddleware, "bigredirect", "invalid_label", "bigredirect", "redirectregex.regex"},
		{a, model.KindMiddleware, "bigrewrite", "invalid_label", "bigrewrite", "replacepathregex.regex"},
		{a, model.KindRouter, "authapp", "invalid_reference", "bigauth", "forwardauth.authresponseheaderregex"},
		{a, model.KindRouter, "redirapp", "invalid_reference", "bigredirect", "redirectregex.regex"},
		{a, model.KindRouter, "rewriteapp", "invalid_reference", "bigrewrite", "replacepathregex.regex"},
	}
	got := log.sorted()
	if len(got) != len(want) {
		t.Fatalf("got %d records, want %d:\n%s", len(got), len(want), dumpRejections(got))
	}
	for i, w := range want {
		g := got[i]
		if g.Source != "docker" || g.Origin != w.origin || g.Kind != w.kind || g.Name != w.name || g.Reason != w.reason ||
			!strings.Contains(g.Message, `"`+w.mw+`"`) || !strings.Contains(g.Message, w.field) ||
			!strings.Contains(g.Message, "RE2 program size estimate 804 exceeds Envoy's max program size of 100") {
			t.Errorf("record %d = %+v, want %+v naming the middleware, field and RE2 size", i, g, w)
		}
	}
}

// TestDiscoveryUnsupportedUnicodeClassRejectsOnlyItsRouters: a forwardauth
// authresponseheaderregex using a \p name Go accepts but Envoy's RE2 does not
// (\p{ASCII}) would crash Envoy on the first request through the route, so
// the middleware is discarded and only the router using it is rejected.
func TestDiscoveryUnsupportedUnicodeClassRejectsOnlyItsRouters(t *testing.T) {
	containers := []container.Summary{
		e2eContainer("0000000000000000aaaa", "10.0.0.1", map[string]string{
			"envoy.enable":                                  "true",
			"envoy.http.routers.authapp.subdomain":          "authapp",
			"envoy.http.routers.authapp.port":               "80",
			"envoy.http.routers.authapp.middlewares":        "fa",
			"envoy.http.routers.sibling.subdomain":          "sibling",
			"envoy.http.routers.sibling.port":               "80",
			"envoy.http.middlewares.fa.forwardauth.address": "http://auth.internal:9000/check",
			// List labels escape a backslash as \\.
			"envoy.http.middlewares.fa.forwardauth.authresponseheaderregex": `^x-\\p{ASCII}+$`,
		}),
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	log := &rejectLog{counts: map[string]int{}}
	httpCfg := discoverCounted(containers, "proxy", logger, log)
	if _, ok := httpCfg.Routes["authapp"]; ok {
		t.Error("router authapp using the unsupported regex was published")
	}
	if _, ok := httpCfg.Routes["sibling"]; !ok {
		t.Errorf("unrelated router sibling was rejected; routes = %v", httpCfg.Routes)
	}

	a := "0000000000000000aaaa (000000000000)"
	type row struct{ kind, name, reason string }
	want := []row{
		{model.KindMiddleware, "fa", "invalid_label"},
		{model.KindRouter, "authapp", "invalid_reference"},
	}
	got := log.sorted()
	if len(got) != len(want) {
		t.Fatalf("got %d records, want %d:\n%s", len(got), len(want), dumpRejections(got))
	}
	for i, w := range want {
		g := got[i]
		if g.Source != "docker" || g.Origin != a || g.Kind != w.kind || g.Name != w.name || g.Reason != w.reason ||
			!strings.Contains(g.Message, `"fa"`) || !strings.Contains(g.Message, "forwardauth.authresponseheaderregex") ||
			!strings.Contains(g.Message, `Unicode class \p{ASCII} is not supported by Envoy's RE2`) {
			t.Errorf("record %d = %+v, want %+v naming the middleware, field and Unicode class", i, g, w)
		}
	}
}
