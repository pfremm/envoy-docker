package dockerwatch

import (
	"io"
	"log/slog"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/docker/docker/api/types/container"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

func TestParseTCPMiddlewares(t *testing.T) {
	got, bad, err := parseTCPMiddlewares(map[string]string{
		"envoy.tcp.middlewares.stats.plugin.name":          "tcp-stats",
		"envoy.tcp.middlewares.stats.plugin.config":        `{"tag":"db"}`,
		"envoy.tcp.middlewares.plain.plugin.name":          " tcp-stats ",
		"envoy.tcp.middlewares.noname.plugin.config":       `{}`,
		"envoy.tcp.middlewares.arrcfg.plugin.name":         "tcp-stats",
		"envoy.tcp.middlewares.arrcfg.plugin.config":       `["x"]`,
		"envoy.tcp.middlewares.dotted.plugin.name":         "tcp-stats",
		"envoy.tcp.middlewares.dotted.plugin.config.tag":   "x",
		"envoy.tcp.middlewares.code.plugin.name":           "tcp-stats",
		"envoy.tcp.middlewares.code.plugin.url":            "https://evil.example.com/x.wasm",
		"envoy.tcp.middlewares.limit.ratelimit.average":    "10",
		"envoy.tcp.middlewares.mixed.plugin.name":          "tcp-stats",
		"envoy.tcp.middlewares.mixed.headers.request.x-a":  "b",
		"envoy.tcp.middlewares.notype.plugin":              "x",
		"envoy.http.middlewares.httponly.plugin.name":      "tcp-stats",
		"envoy.tcp.routers.db.middlewares":                 "stats",
		"envoy.tcp.middlewaresx.ignored.plugin.name":       "tcp-stats",
		"envoy.tcp.middlewares.big.plugin.name":            "tcp-stats",
		"envoy.tcp.middlewares.big.plugin.config":          `{"a":"` + strings.Repeat("x", model.MaxPluginConfigBytes) + `"}`,
		"envoy.tcp.middlewares.badname.plugin.name":        "Bad_Name",
		"envoy.tcp.middlewares.badcfg.plugin.name":         "tcp-stats",
		"envoy.tcp.middlewares.badcfg.plugin.config":       `{"secret":"hunter2"`,
		"envoy.tcp.middlewares.otherfield.plugin.priority": "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if p := got["stats"].Plugin; p == nil || p.Name != "tcp-stats" || p.Config != `{"tag":"db"}` {
		t.Fatalf("stats = %+v", got["stats"])
	}
	if p := got["plain"].Plugin; p == nil || p.Name != "tcp-stats" || p.Config != "" {
		t.Fatalf("plain = %+v", got["plain"])
	}
	want := map[string]string{
		"noname":     "plugin.name is required",
		"arrcfg":     "plugin.config: must be a JSON object",
		"dotted":     `unknown field "config.tag"`,
		"code":       `unknown field "url"`,
		"limit":      `tcp middleware "limit" has type "ratelimit"; plugin is the only TCP middleware type (envoy.tcp.middlewares.limit.plugin.name enables a network-layer plugin of the catalog)`,
		"mixed":      `defines multiple types`,
		"notype":     "must include type and field",
		"big":        "plugin.config is larger than",
		"badname":    `plugin.name "Bad_Name" is invalid`,
		"badcfg":     "plugin.config: must be a JSON object",
		"otherfield": `unknown field "priority"`,
	}
	for name, msg := range want {
		if bad[name] == nil || !strings.Contains(bad[name].Error(), msg) {
			t.Errorf("%s: %v, want %q", name, bad[name], msg)
		}
	}
	if strings.Contains(bad["badcfg"].Error(), "hunter2") {
		t.Errorf("config echoed: %v", bad["badcfg"])
	}
	if len(got) != 2 {
		t.Errorf("accepted = %v", got)
	}
	if _, _, err := parseTCPMiddlewares(map[string]string{"envoy.tcp.middlewares..plugin.name": "x"}); err == nil {
		t.Error("empty middleware name accepted")
	}
}

func TestParseTCPRoutersMiddlewares(t *testing.T) {
	routers, bad, err := parseTCPRouters(map[string]string{
		"envoy.tcp.routers.a.rule":        "HostSNI(*)",
		"envoy.tcp.routers.a.service":     "db",
		"envoy.tcp.routers.a.middlewares": "stats, audit\\,x",
		"envoy.tcp.routers.b.rule":        "HostSNI(*)",
		"envoy.tcp.routers.b.service":     "db",
		"envoy.tcp.routers.b.middlewares": "stats,,audit",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := routers["a"].middlewares; !reflect.DeepEqual(got, []string{"stats", "audit,x"}) {
		t.Errorf("a middlewares = %q", got)
	}
	if bad["b"] == nil || !strings.Contains(bad["b"].Error(), "empty list item") {
		t.Errorf("b: %v", bad["b"])
	}
}

func tcpMWFixture(extra ...container.Summary) []container.Summary {
	return append([]container.Summary{
		mkTCPContainer("db", "10.0.0.1", map[string]string{
			"envoy.enable": "true",
			"envoy.tcp.services.db.loadbalancer.servers.0.port": "5432",
			"envoy.tcp.middlewares.stats.plugin.name":           "tcp-stats",
			"envoy.tcp.middlewares.stats.plugin.config":         `{"tag":"db"}`,
			"envoy.tcp.middlewares.audit.plugin.name":           "tcp-audit",
			"envoy.http.middlewares.hdr.plugin.name":            "hdr",
			"envoy.tcp.routers.db.rule":                         "HostSNI(db.example.com)",
			"envoy.tcp.routers.db.service":                      "db",
			"envoy.tcp.routers.db.tls.passthrough":              "true",
			"envoy.tcp.routers.db.middlewares":                  "audit,stats",
			"envoy.tcp.routers.plain.rule":                      "HostSNI(*)",
			"envoy.tcp.routers.plain.service":                   "db",
		}),
	}, extra...)
}

// TestDiscoverTCPMiddlewares: TCP middlewares are global across
// containers, resolved in the label's order onto the routers using them.
func TestDiscoverTCPMiddlewares(t *testing.T) {
	cfg := Discover(tcpMWFixture(
		// An identical definition elsewhere is fine.
		mkTCPContainer("other", "10.0.0.2", map[string]string{
			"envoy.enable": "true",
			"envoy.tcp.middlewares.stats.plugin.name":   "tcp-stats",
			"envoy.tcp.middlewares.stats.plugin.config": `{"tag":"db"}`,
			"envoy.tcp.routers.cache.rule":              "HostSNI(cache.example.com)",
			"envoy.tcp.routers.cache.service":           "db",
			"envoy.tcp.routers.cache.tls.passthrough":   "true",
			"envoy.tcp.routers.cache.middlewares":       "stats",
		}),
	), "proxy", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if len(cfg.Rejections) > 0 {
		t.Fatalf("rejections:\n%s", dumpRejections(cfg.Rejections))
	}
	db := cfg.TCP.Routers["db"]
	if !reflect.DeepEqual(db.MiddlewareNames, []string{"audit", "stats"}) || len(db.Middlewares) != 2 ||
		db.Middlewares[0].Plugin.Name != "tcp-audit" || db.Middlewares[1].Plugin.Name != "tcp-stats" || db.Middlewares[1].Plugin.Config != `{"tag":"db"}` {
		t.Errorf("db = %+v", db)
	}
	if p := cfg.TCP.Routers["plain"]; p.MiddlewareNames != nil || p.Middlewares != nil {
		t.Errorf("plain = %+v", p)
	}
	if cache := cfg.TCP.Routers["cache"]; len(cache.Middlewares) != 1 || cache.Middlewares[0].Name != "stats" {
		t.Errorf("cache = %+v", cache)
	}
	if got := sortedNames(cfg.TCP.Middlewares); !reflect.DeepEqual(got, []string{"audit", "stats"}) {
		t.Errorf("tcp middlewares = %v", got)
	}
	// The namespaces are separate.
	if _, ok := cfg.HTTP.Middlewares["stats"]; ok {
		t.Error("tcp middleware visible as an HTTP one")
	}
	if _, ok := cfg.TCP.Middlewares["hdr"]; ok {
		t.Error("http middleware visible as a TCP one")
	}
}

func sortedNames[V any](m map[string]V) []string {
	out := routerNames(m)
	sort.Strings(out)
	return out
}

// TestDiscoverTCPMiddlewareRejections: an invalid, conflicting or unknown
// middleware rejects only the TCP routers using it; a structural label
// error skips the container's TCP routers.
func TestDiscoverTCPMiddlewareRejections(t *testing.T) {
	cfg := Discover(tcpMWFixture(
		mkTCPContainer("conflict", "10.0.0.3", map[string]string{
			"envoy.enable": "true",
			"envoy.tcp.middlewares.audit.plugin.name":       "tcp-audit-v2",
			"envoy.tcp.middlewares.limit.ratelimit.average": "1",
			"envoy.tcp.routers.limited.rule":                "HostSNI(*)",
			"envoy.tcp.routers.limited.service":             "db",
			"envoy.tcp.routers.limited.middlewares":         "limit",
			"envoy.tcp.routers.httpref.rule":                "HostSNI(h.example.com)",
			"envoy.tcp.routers.httpref.service":             "db",
			"envoy.tcp.routers.httpref.tls.passthrough":     "true",
			"envoy.tcp.routers.httpref.middlewares":         "hdr",
			"envoy.tcp.routers.unknown.rule":                "HostSNI(u.example.com)",
			"envoy.tcp.routers.unknown.service":             "db",
			"envoy.tcp.routers.unknown.tls.passthrough":     "true",
			"envoy.tcp.routers.unknown.middlewares":         "nope",
			"envoy.tcp.routers.twice.rule":                  "HostSNI(t.example.com)",
			"envoy.tcp.routers.twice.service":               "db",
			"envoy.tcp.routers.twice.tls.passthrough":       "true",
			"envoy.tcp.routers.twice.middlewares":           "stats,stats",
		}),
		mkTCPContainer("structural", "10.0.0.4", map[string]string{
			"envoy.enable":                        "true",
			"envoy.tcp.middlewares..plugin.name":  "x",
			"envoy.tcp.routers.s.rule":            "HostSNI(s.example.com)",
			"envoy.tcp.routers.s.service":         "db",
			"envoy.tcp.routers.s.tls.passthrough": "true",
		}),
	), "proxy", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if got := sortedNames(cfg.TCP.Routers); !reflect.DeepEqual(got, []string{"plain"}) {
		t.Errorf("routers = %v\n%s", got, dumpRejections(cfg.Rejections))
	}
	type row struct{ kind, name, reason, msg string }
	want := []row{
		{model.KindTCPMiddleware, "audit", "conflict", `tcp middleware "audit" has conflicting definitions`},
		{model.KindTCPMiddleware, "limit", "invalid_label", `plugin is the only TCP middleware type`},
		{model.KindTCPRouter, "db", "invalid_reference", `references invalid tcp middleware "audit": tcp middleware "audit" has conflicting definitions`},
		{model.KindTCPRouter, "httpref", "invalid_reference", `references unknown tcp middleware "hdr": "hdr" is only defined as an HTTP middleware (envoy.http.middlewares.hdr.*), which TCP routers cannot use; define it as envoy.tcp.middlewares.hdr.plugin.name (with a network-layer plugin)`},
		{model.KindTCPRouter, "limited", "invalid_reference", `references invalid tcp middleware "limit"`},
		{model.KindTCPRouter, "s", "invalid_label", `middleware label "envoy.tcp.middlewares..plugin.name" has an empty or missing middleware name`},
		{model.KindTCPRouter, "twice", "invalid_label", `a router can enable a plugin only once`},
		{model.KindTCPRouter, "unknown", "invalid_reference", `references unknown tcp middleware "nope"`},
	}
	var got []row
	for _, r := range cfg.Rejections {
		got = append(got, row{r.Kind, r.Name, r.Reason, r.Message})
	}
	if len(got) != len(want) {
		t.Fatalf("rejections:\n%s", dumpRejections(cfg.Rejections))
	}
	byName := map[string]row{}
	for _, r := range got {
		byName[r.kind+"/"+r.name] = r
	}
	for _, w := range want {
		g, ok := byName[w.kind+"/"+w.name]
		if !ok || g.reason != w.reason || !strings.Contains(g.msg, w.msg) {
			t.Errorf("%s/%s = %+v, want reason %s message containing %q", w.kind, w.name, g, w.reason, w.msg)
		}
	}
	if strings.Contains(byName[model.KindTCPRouter+"/unknown"].msg, "HTTP middleware") {
		t.Error("unknown middleware explained as an HTTP one")
	}
	// Middleware records are not routers: only the 6 routers are counted.
	n := 0
	for _, c := range cfg.Rejected {
		n += c
	}
	if n != 6 || cfg.Rejected[string(metrics.ReasonInvalidReference)] != 4 {
		t.Errorf("counts = %v", cfg.Rejected)
	}
}
