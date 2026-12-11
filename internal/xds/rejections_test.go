package xds

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

// recordingRouters is a RouterObserver that also collects the rejection
// records (RejectionObserver), like the daemon's build accounting.
type recordingRouters struct {
	*metrics.RouterCounts
	records []model.Rejection
}

func (r *recordingRouters) RouterRejectedRecord(rec model.Rejection) {
	r.records = append(r.records, rec)
}

func rejectionRows(rs []model.Rejection) string {
	var b strings.Builder
	for _, r := range rs {
		fmt.Fprintf(&b, "%s|%s|%s|%s\n", r.Source, r.Kind, r.Name, r.Reason)
	}
	return b.String()
}

func TestBuildRecordsRouterRejections(t *testing.T) {
	build := func() *recordingRouters {
		httpCfg, tcpCfg, cfg := metricsFixture()
		obs := &recordingRouters{RouterCounts: &metrics.RouterCounts{}}
		cfg.Routers = obs
		if _, err := BuildSnapshotForConfigWithTCP("", httpCfg, tcpCfg, cfg); err != nil {
			t.Fatalf("build: %v", err)
		}
		return obs
	}
	obs := build()

	// Sorted by source, origin, kind, name (the fixture's routes have no
	// origin, the TCP routers neither).
	want := strings.Join([]string{
		"docker|router|app|conflict",            // dup: router name app already claimed
		"docker|router|fa-b|conflict",           // forwardauth tie lost
		"docker|router|ip|invalid_rule",         // ClientIP untranslatable
		"docker|router|lost|unknown_entrypoint", // entrypoint nowhere
		"docker|router|ref|invalid_reference",   // unknown middleware
		"docker|router|secure|sso",              // no SSO config
		"docker|tcp_router|db2|conflict",        // overlapping SNI
		"docker|tcp_router|remote|unknown_entrypoint",
		"static|router|static|sso",
	}, "\n") + "\n"
	if got := rejectionRows(obs.records); got != want {
		t.Errorf("records:\n%s\nwant:\n%s", got, want)
	}
	for _, r := range obs.records {
		if r.Message == "" {
			t.Errorf("record %+v has no message", r)
		}
	}
	messages := map[string]string{
		"app":    `duplicate router name: "app" is already used by subdomain "app"`,
		"fa-b":   "conflicting address/TLS settings",
		"lost":   "entrypoints: nowhere",
		"ref":    `unknown middleware "missing"`,
		"secure": `sso profile "corp" cannot be applied`,
		"remote": "entrypoints: elsewhere",
	}
	for _, r := range obs.records {
		if want, ok := messages[r.Name]; ok && !strings.Contains(r.Message, want) {
			t.Errorf("%s message = %q, want it to contain %q", r.Name, r.Message, want)
		}
	}

	// Every record is also counted, under the same source and reason.
	tally := map[metrics.Rejection]int{}
	for _, r := range obs.records {
		tally[metrics.Rejection{Source: metrics.Source(r.Source), Reason: metrics.Reason(r.Reason)}]++
	}
	if fmt.Sprint(tally) != fmt.Sprint(obs.Rejected) {
		t.Errorf("records tally %v != counts %v", tally, obs.Rejected)
	}

	// Deterministic across builds (map iteration order).
	for i := 0; i < 5; i++ {
		if again := build(); rejectionRows(again.records) != rejectionRows(obs.records) {
			t.Fatalf("records differ between builds:\n%s\nvs\n%s", rejectionRows(again.records), rejectionRows(obs.records))
		}
	}
}

func TestMergeObservedRecordsCollisions(t *testing.T) {
	obs := &recordingRouters{RouterCounts: &metrics.RouterCounts{}}
	docker := map[string]model.Route{
		"app": {Subdomain: "app", RouterName: "web", Source: model.SourceDocker, Origin: "app-1/web"},
	}
	static := map[string]model.Route{"app": {Subdomain: "app", Source: model.SourceStatic, Origin: "static.yaml[0]"}}
	MergeObserved(docker, static, slog.New(slog.NewTextHandler(io.Discard, nil)), obs)
	want := model.Rejection{
		Source: "docker", Origin: "app-1/web", Kind: model.KindRouter, Name: "web", Reason: "conflict",
		Message: `subdomain "app" is already served by the static route from static.yaml[0]`,
	}
	if len(obs.records) != 1 || obs.records[0] != want {
		t.Fatalf("records = %+v, want [%+v]", obs.records, want)
	}
}

// TestBuildRejectsNegativeRetryPerTryTimeout: a retry middleware whose
// pertrytimeout is negative would reach Envoy as a negative per_try_timeout
// and be NACKed. In a router's resolved chain (docker or static source) it
// rejects only that router, with a record naming the middleware and field;
// as a named HTTP middleware definition it fails the build, like any other
// invalid named middleware.
func TestBuildRejectsNegativeRetryPerTryTimeout(t *testing.T) {
	flaky := model.Middleware{Name: "flaky", Retry: &model.RetryMiddleware{Attempts: 2, PerTryTimeout: "-1s", RetryOn: "5xx"}}
	static := model.Route{Subdomain: "nas", Source: model.SourceStatic, Endpoints: []model.Endpoint{{Address: "192.168.1.10", Port: 5000}}, Middlewares: []model.Middleware{flaky}}
	httpCfg := model.HTTPConfiguration{Routes: map[string]model.Route{
		"flakyapp": legacyRoute("flakyapp", "10.0.0.1", flaky),
		"nas":      static,
		"sibling":  legacyRoute("sibling", "10.0.0.2"),
	}}
	cfg, logs := rejectTestConfig()
	obs := &recordingRouters{RouterCounts: &metrics.RouterCounts{}}
	cfg.Routers = obs
	snap, err := BuildSnapshotForConfig("1", httpCfg, cfg)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	assertRouters(t, snap, []string{"sibling"}, []string{"flakyapp", "nas"})
	assertRejectionLogged(t, logs, "flakyapp", "pertrytimeout")
	want := "docker|router|flakyapp|invalid_label\nstatic|router|nas|invalid_label\n"
	if got := rejectionRows(obs.records); got != want {
		t.Errorf("records:\n%s\nwant:\n%s", got, want)
	}
	for _, r := range obs.records {
		if !strings.Contains(r.Message, `middleware "flaky" retry.pertrytimeout "-1s" must be a positive duration`) {
			t.Errorf("%s message = %q, want it to name the middleware and pertrytimeout", r.Name, r.Message)
		}
	}

	named := model.HTTPConfiguration{
		Routes:      map[string]model.Route{"sibling": legacyRoute("sibling", "10.0.0.2")},
		Middlewares: map[string]model.Middleware{"flaky": flaky},
	}
	cfg, _ = rejectTestConfig()
	if _, err := BuildSnapshotForConfig("1", named, cfg); err == nil || !strings.Contains(err.Error(), `invalid HTTP middleware "flaky"`) || !strings.Contains(err.Error(), "pertrytimeout") {
		t.Fatalf("build with invalid named middleware: err = %v", err)
	}
}

// TestBuildRejectsOversizedRegex: a middleware regex over Envoy's RE2
// program size limit would be NACKed by Envoy. In a router's resolved chain
// (docker or static source) it rejects only that router, for each of the
// three fields sent as a safe_regex; as a named HTTP middleware definition
// it fails the build, like any other invalid named middleware.
func TestBuildRejectsOversizedRegex(t *testing.T) {
	const big = `^/(abcdef|ghijkl|mnopqr){40}`
	redirect := model.Middleware{Name: "bigredirect", RedirectRegex: &model.RedirectRegexMiddleware{Regex: big, Replacement: "/new"}}
	rewrite := model.Middleware{Name: "bigrewrite", ReplacePathRegex: &model.ReplacePathRegexMiddleware{Regex: big, Replacement: "/new"}}
	auth := model.Middleware{Name: "bigauth", ForwardAuth: &model.ForwardAuthMiddleware{Address: "http://auth.internal:9000/check", AuthResponseHeaderRegex: []string{big}}}
	static := model.Route{Subdomain: "nas", Source: model.SourceStatic, Endpoints: []model.Endpoint{{Address: "192.168.1.10", Port: 5000}}, Middlewares: []model.Middleware{rewrite}}
	httpCfg := model.HTTPConfiguration{Routes: map[string]model.Route{
		"redirapp":   legacyRoute("redirapp", "10.0.0.1", redirect),
		"rewriteapp": legacyRoute("rewriteapp", "10.0.0.1", rewrite),
		"authapp":    legacyRoute("authapp", "10.0.0.1", auth),
		"nas":        static,
		"sibling":    legacyRoute("sibling", "10.0.0.2"),
	}}
	cfg, logs := rejectTestConfig()
	obs := &recordingRouters{RouterCounts: &metrics.RouterCounts{}}
	cfg.Routers = obs
	snap, err := BuildSnapshotForConfig("1", httpCfg, cfg)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	assertRouters(t, snap, []string{"sibling"}, []string{"redirapp", "rewriteapp", "authapp", "nas"})
	assertRejectionLogged(t, logs, "redirapp", "RE2 program size")
	want := "docker|router|authapp|invalid_label\ndocker|router|redirapp|invalid_label\ndocker|router|rewriteapp|invalid_label\nstatic|router|nas|invalid_label\n"
	if got := rejectionRows(obs.records); got != want {
		t.Errorf("records:\n%s\nwant:\n%s", got, want)
	}
	for _, r := range obs.records {
		if !strings.Contains(r.Message, "RE2 program size estimate 804 exceeds Envoy's max program size of 100") {
			t.Errorf("%s message = %q, want it to report the RE2 program size", r.Name, r.Message)
		}
	}

	named := model.HTTPConfiguration{
		Routes:      map[string]model.Route{"sibling": legacyRoute("sibling", "10.0.0.2")},
		Middlewares: map[string]model.Middleware{"bigrewrite": rewrite},
	}
	cfg, _ = rejectTestConfig()
	if _, err := BuildSnapshotForConfig("1", named, cfg); err == nil || !strings.Contains(err.Error(), `invalid HTTP middleware "bigrewrite"`) || !strings.Contains(err.Error(), "RE2 program size") {
		t.Fatalf("build with invalid named middleware: err = %v", err)
	}
}

// TestBuildRejectsUnsupportedUnicodeClass: a forwardauth
// authresponseheaderregex with a \p name Envoy's RE2 does not support
// (\p{ASCII}, accepted by Go 1.25+) is not compiled by `envoy --mode
// validate` but crashes a live Envoy on the first request through the
// route, so the build rejects only the router using it.
func TestBuildRejectsUnsupportedUnicodeClass(t *testing.T) {
	auth := model.Middleware{Name: "fa", ForwardAuth: &model.ForwardAuthMiddleware{Address: "http://auth.internal:9000/check", AuthResponseHeaderRegex: []string{`^x-\p{ASCII}+$`}}}
	httpCfg := model.HTTPConfiguration{Routes: map[string]model.Route{
		"authapp": legacyRoute("authapp", "10.0.0.1", auth),
		"sibling": legacyRoute("sibling", "10.0.0.2"),
	}}
	cfg, logs := rejectTestConfig()
	obs := &recordingRouters{RouterCounts: &metrics.RouterCounts{}}
	cfg.Routers = obs
	snap, err := BuildSnapshotForConfig("1", httpCfg, cfg)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	assertRouters(t, snap, []string{"sibling"}, []string{"authapp"})
	assertRejectionLogged(t, logs, "authapp", "is not supported by Envoy's RE2")
	if got, want := rejectionRows(obs.records), "docker|router|authapp|invalid_label\n"; got != want {
		t.Errorf("records:\n%s\nwant:\n%s", got, want)
	}
	for _, r := range obs.records {
		if !strings.Contains(r.Message, `Unicode class \p{ASCII} is not supported by Envoy's RE2`) {
			t.Errorf("%s message = %q, want it to name the Unicode class", r.Name, r.Message)
		}
	}
}
