package xds

import (
	"context"
	"errors"
	"regexp"
	"testing"

	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
	"github.com/bryanpfremm/envoy-control-plane/internal/rule"
)

// fakeSetter counts SetSnapshot calls and can be told to fail.
type fakeSetter struct {
	calls    int
	versions []string
	err      error
}

func (f *fakeSetter) SetSnapshot(_ context.Context, snap cachev3.ResourceSnapshot) error {
	f.calls++
	if f.err != nil {
		return f.err
	}
	f.versions = append(f.versions, snap.GetVersion(resourcev3.ListenerType))
	return nil
}

// richPublishConfig is a configuration exercising map-heavy parts of the
// build: several legacy and rule routes, replicas, SSO profiles (oauth2 +
// jwt_authn providers/requirements), RBAC allow/deny lists, rate limits,
// forward auth and header middlewares.
func richPublishConfig(t *testing.T, port uint32) (model.HTTPConfiguration, Config) {
	t.Helper()
	parse := func(expr string) model.Rule {
		r, err := rule.Parse(expr)
		if err != nil {
			t.Fatalf("rule.Parse(%q): %v", expr, err)
		}
		return r
	}
	routes := map[string]model.Route{
		"app":  ssoRoute("app", "nas"),
		"wiki": ssoRoute("wiki", "media"),
		"api": {
			Subdomain: "api", RouterName: "api", Source: model.SourceDocker,
			RuleExpr: "Host(api.example.com) && PathPrefix(/v1)", Rule: parse("Host(api.example.com) && PathPrefix(/v1)"),
			Endpoints: []model.Endpoint{{Address: "10.0.0.2", Port: port}, {Address: "10.0.0.3", Port: port}},
			Middlewares: []model.Middleware{
				{Name: "rl", RateLimit: &model.RateLimitMiddleware{Average: 10, Burst: 20, Period: "1s"}},
				{Name: "allow", IPAllowList: &model.IPAllowListMiddleware{SourceRange: []string{"10.0.0.0/8", "192.168.0.0/16"}}},
			},
		},
		"admin": {
			Subdomain: "admin", RouterName: "admin", Source: model.SourceDocker,
			Endpoints: []model.Endpoint{{Address: "10.0.0.4", Port: 9000}},
			Middlewares: []model.Middleware{
				{Name: "deny", IPDenyList: &model.IPDenyListMiddleware{SourceRange: []string{"172.16.0.0/12"}}},
			},
		},
		"auth": {
			Subdomain: "auth", RouterName: "auth", Source: model.SourceDocker,
			Endpoints: []model.Endpoint{{Address: "10.0.0.5", Port: 8081}},
			Middlewares: []model.Middleware{
				{Name: "fa", ForwardAuth: &model.ForwardAuthMiddleware{Address: "auth.example.com:8080"}},
				{Name: "hdr", Headers: &model.HeadersMiddleware{Request: map[string]string{"X-A": "1", "X-B": "2", "X-C": "3"}, Response: map[string]string{"X-D": "4", "X-E": "5"}}},
			},
		},
		"www":    {Subdomain: "www", RouterName: "www", Source: model.SourceStatic, Endpoints: []model.Endpoint{{Address: "10.0.0.6", Port: 80}}},
		"static": {Subdomain: "static", RouterName: "static", Source: model.SourceStatic, Endpoints: []model.Endpoint{{Address: "10.0.0.7", Port: 8082}}},
	}
	return model.HTTPConfiguration{Routes: routes}, ssoTestConfig(testSSOConfig(t, "nas", "media"))
}

func buildRich(t *testing.T, port uint32) cachev3.ResourceSnapshot {
	t.Helper()
	httpCfg, cfg := richPublishConfig(t, port)
	snap, err := BuildSnapshotForConfig("", httpCfg, cfg)
	if err != nil {
		t.Fatalf("BuildSnapshotForConfig: %v", err)
	}
	return snap
}

func TestSnapshotVersionFormatAndIgnoresInputVersion(t *testing.T) {
	httpCfg, cfg := richPublishConfig(t, 8080)
	a, err := BuildSnapshotForConfig("1", httpCfg, cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := BuildSnapshotForConfig("2", httpCfg, cfg)
	if err != nil {
		t.Fatal(err)
	}
	va, err := SnapshotVersion(a)
	if err != nil {
		t.Fatal(err)
	}
	vb, err := SnapshotVersion(b)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(va) {
		t.Fatalf("version %q is not 16 hex characters", va)
	}
	if va != vb {
		t.Fatalf("version depends on the build's version string: %q vs %q", va, vb)
	}
}

func TestSnapshotVersionStableAcrossRepeatedBuilds(t *testing.T) {
	seen := map[string]int{}
	for i := 0; i < 20; i++ {
		v, err := SnapshotVersion(buildRich(t, 8080))
		if err != nil {
			t.Fatal(err)
		}
		seen[v]++
	}
	if len(seen) != 1 {
		t.Fatalf("20 builds of the same config produced %d distinct versions: %v", len(seen), seen)
	}
}

func TestPublisherSkipsIdenticalSnapshot(t *testing.T) {
	setter := &fakeSetter{}
	p := NewPublisher(setter)
	ctx := context.Background()

	v1, published, err := p.Publish(ctx, buildRich(t, 8080))
	if err != nil || !published {
		t.Fatalf("first Publish = (%q, %v, %v), want published", v1, published, err)
	}
	v2, published, err := p.Publish(ctx, buildRich(t, 8080))
	if err != nil {
		t.Fatal(err)
	}
	if published {
		t.Fatal("identical rebuild was published again")
	}
	if v1 != v2 {
		t.Fatalf("identical rebuild changed version: %q -> %q", v1, v2)
	}
	if setter.calls != 1 {
		t.Fatalf("SetSnapshot called %d times, want 1", setter.calls)
	}
	if setter.versions[0] != v1 {
		t.Fatalf("published snapshot version = %q, want content hash %q", setter.versions[0], v1)
	}
}

func TestPublisherPublishesChangedSnapshot(t *testing.T) {
	setter := &fakeSetter{}
	p := NewPublisher(setter)
	ctx := context.Background()

	v1, _, err := p.Publish(ctx, buildRich(t, 8080))
	if err != nil {
		t.Fatal(err)
	}
	// A changed endpoint port.
	v2, published, err := p.Publish(ctx, buildRich(t, 8081))
	if err != nil || !published || v2 == v1 {
		t.Fatalf("changed endpoint: Publish = (%q, %v, %v), previous %q; want a new published version", v2, published, err, v1)
	}

	// A new route.
	httpCfg, cfg := richPublishConfig(t, 8081)
	httpCfg.Routes["extra"] = model.Route{Subdomain: "extra", RouterName: "extra", Source: model.SourceDocker, Endpoints: []model.Endpoint{{Address: "10.0.0.9", Port: 80}}}
	snap, err := BuildSnapshotForConfig("", httpCfg, cfg)
	if err != nil {
		t.Fatal(err)
	}
	v3, published, err := p.Publish(ctx, snap)
	if err != nil || !published || v3 == v2 || v3 == v1 {
		t.Fatalf("added route: Publish = (%q, %v, %v); want a new published version", v3, published, err)
	}

	// Going back to an earlier config publishes again (only the last
	// published hash is suppressed).
	v4, published, err := p.Publish(ctx, buildRich(t, 8080))
	if err != nil || !published || v4 != v1 {
		t.Fatalf("revert: Publish = (%q, %v, %v), want (%q, true, nil)", v4, published, err, v1)
	}
	if setter.calls != 4 {
		t.Fatalf("SetSnapshot called %d times, want 4", setter.calls)
	}
}

func TestPublisherFailedSetDoesNotRecordHash(t *testing.T) {
	setter := &fakeSetter{err: errors.New("boom")}
	p := NewPublisher(setter)
	ctx := context.Background()

	if _, published, err := p.Publish(ctx, buildRich(t, 8080)); err == nil || published {
		t.Fatalf("Publish with failing setter = (%v, %v), want error", published, err)
	}
	setter.err = nil
	v, published, err := p.Publish(ctx, buildRich(t, 8080))
	if err != nil || !published {
		t.Fatalf("retry after failure = (%q, %v, %v), want published", v, published, err)
	}
	if setter.calls != 2 {
		t.Fatalf("SetSnapshot called %d times, want 2", setter.calls)
	}
}

func TestPublisherPreservesResources(t *testing.T) {
	setter := &captureSetter{}
	p := NewPublisher(setter)
	src := buildRich(t, 8080)
	if _, _, err := p.Publish(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	for _, typeURL := range snapshotTypeURLs() {
		want, got := src.GetResources(typeURL), setter.snap.GetResources(typeURL)
		if len(want) != len(got) {
			t.Fatalf("%s: %d resources published, want %d", typeURL, len(got), len(want))
		}
		for name, res := range want {
			if got[name] != res {
				t.Fatalf("%s %q not carried over unchanged", typeURL, name)
			}
		}
	}
}

type captureSetter struct{ snap cachev3.ResourceSnapshot }

func (c *captureSetter) SetSnapshot(_ context.Context, snap cachev3.ResourceSnapshot) error {
	c.snap = snap
	return nil
}

// lastSetter keeps the last published snapshot.
type lastSetter struct{ snap cachev3.ResourceSnapshot }

func (l *lastSetter) SetSnapshot(_ context.Context, snap cachev3.ResourceSnapshot) error {
	l.snap = snap
	return nil
}

// TestPublisherVersionsECDSSeparately: the ECDS type carries the content
// hash of the plugin configs alone, so an unrelated route change does not
// re-send them, while every other type keeps the global version.
func TestPublisherVersionsECDSSeparately(t *testing.T) {
	setter := &lastSetter{}
	pub := NewPublisher(setter)
	cat := testPluginCatalog(t)
	publish := func(routes map[string]model.Route, cat *plugins.Config) (global, ecds string) {
		t.Helper()
		snap, err := BuildSnapshotForConfig("", model.HTTPConfiguration{Routes: routes}, pluginTestConfig(cat))
		if err != nil {
			t.Fatal(err)
		}
		v, published, err := pub.Publish(context.Background(), snap)
		if err != nil || !published {
			t.Fatalf("publish: %v %v", published, err)
		}
		want, err := ExtensionConfigVersion(snap)
		if err != nil {
			t.Fatal(err)
		}
		got := setter.snap
		for _, typeURL := range []string{resourcev3.ListenerType, resourcev3.RouteType, resourcev3.ClusterType, resourcev3.EndpointType} {
			if got.GetVersion(typeURL) != v {
				t.Errorf("%s version = %q, want the global %q", typeURL, got.GetVersion(typeURL), v)
			}
		}
		if e := got.GetVersion(resourcev3.ExtensionConfigType); e != want || e == v || len(got.GetResources(resourcev3.ExtensionConfigType)) != 3 {
			t.Errorf("ECDS version = %q, want %q (global %q)", e, want, v)
		}
		return v, got.GetVersion(resourcev3.ExtensionConfigType)
	}
	g1, e1 := publish(map[string]model.Route{"www": pluginRoute("www")}, cat)
	g2, e2 := publish(map[string]model.Route{"www": pluginRoute("www"), "a": pluginRoute("a", model.PluginMiddleware{Name: "hdr"})}, cat)
	if g1 == g2 || e1 != e2 {
		t.Errorf("route change: global %s -> %s, ECDS %s -> %s; want global moved, ECDS kept", g1, g2, e1, e2)
	}
	edited := testPluginCatalog(t)
	p := edited.Plugins["hdr"]
	p.Config = map[string]any{"header": "x-plugin-test", "value": "edited"}
	edited.Plugins["hdr"] = p
	g3, e3 := publish(map[string]model.Route{"www": pluginRoute("www"), "a": pluginRoute("a", model.PluginMiddleware{Name: "hdr"})}, edited)
	if g3 == g2 || e3 == e2 {
		t.Errorf("plugin change: global %s -> %s, ECDS %s -> %s; want both moved", g2, g3, e2, e3)
	}
}
