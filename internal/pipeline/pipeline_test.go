package pipeline

import (
	"io"
	"log/slog"
	"reflect"
	"testing"

	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"

	"github.com/bryanpfremm/envoy-control-plane/internal/config"
	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/staticconfig"
)

func ep(addr string) []model.Endpoint { return []model.Endpoint{{Address: addr, Port: 80}} }

// TestBuildAccounting: Build merges static over docker, records every
// rejection (static, static file, docker discovery, merge collision, build)
// with matching counts, and reports exactly the routes and TCP routers the
// snapshot serves.
func TestBuildAccounting(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := map[string]string{"BASE_DOMAIN": "example.com", "TCP_ENTRYPOINTS": "raw=5432", "TCP_DEFAULT_ENTRYPOINT": "raw"}
	cfg, err := config.LoadFrom(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	docker := model.Configuration{
		HTTP: model.HTTPConfiguration{Routes: map[string]model.Route{
			"web":  {Subdomain: "web", RouterName: "web", Source: model.SourceDocker, Origin: "web-1/web", Endpoints: ep("10.0.0.1")},
			"dup":  {Subdomain: "dup", RouterName: "dup", Source: model.SourceDocker, Origin: "dup-1/dup", Endpoints: ep("10.0.0.2")},
			"bad":  {Subdomain: "bad", RouterName: "bad", Source: model.SourceDocker, Origin: "bad-1/bad", Endpoints: ep("10.0.0.3"), MiddlewareNames: []string{"missing"}},
			"auth": {Subdomain: "auth", RouterName: "auth", Source: model.SourceDocker, Origin: "auth-1/auth", Endpoints: ep("10.0.0.4"), SSOProfile: "nas"},
		}},
		TCP: model.TCPConfiguration{
			Routers:  map[string]model.TCPRouter{"db": {Name: "db", Rule: model.Rule{Node: model.AtomNode(model.NewSNI("*"))}, RuleExpr: "HostSNI(`*`)", ServiceName: "db", Origin: "db-1/db"}},
			Services: map[string]model.TCPService{"db": {Name: "db", Endpoints: ep("10.0.0.5")}},
		},
		Rejected:   map[string]int{string(metrics.ReasonInvalidLabel): 1},
		Rejections: []model.Rejection{{Source: "docker", Origin: "x-1 (abc)", Kind: model.KindRouter, Name: "x", Reason: string(metrics.ReasonInvalidLabel), Message: "bad label"}},
	}
	file := staticconfig.FileRejection("/etc/routes.yaml", errTest("broken"))
	res, err := Build(SnapshotConfig(&cfg, logger), Inputs{
		Docker:         docker,
		StaticRoutes:   map[string]model.Route{"dup": {Subdomain: "dup", Source: model.SourceStatic, Origin: "routes.yaml[0]", Endpoints: ep("192.0.2.1")}},
		StaticRejected: []staticconfig.Rejection{{Origin: "routes.yaml[1]", Subdomain: "nas", Reason: "invalid protocol"}},
		StaticFile:     file,
	}, logger)
	if err != nil {
		t.Fatal(err)
	}

	var published []string
	for k := range res.Published {
		published = append(published, k)
	}
	if want := map[string]bool{"web": true, "dup": true}; len(published) != len(want) || !want[published[0]] || !want[published[1]] {
		t.Fatalf("published = %v, want web and dup", published)
	}
	if res.Published["dup"].Source != model.SourceStatic {
		t.Fatalf("dup = %+v, want the static route", res.Published["dup"])
	}
	if len(res.Merged) != 4 {
		t.Fatalf("merged = %v, want 4 routes", res.Merged)
	}
	if !reflect.DeepEqual(res.PublishedTCP, []string{"db"}) {
		t.Fatalf("published TCP = %v", res.PublishedTCP)
	}

	type key struct{ source, kind, name, reason string }
	got := map[key]bool{}
	for _, r := range res.Rejections {
		got[key{r.Source, r.Kind, r.Name, r.Reason}] = true
	}
	for _, k := range []key{
		{"static", model.KindRouter, "nas", string(metrics.ReasonStaticConfig)},
		{"static", model.KindFile, "routes.yaml", string(metrics.ReasonStaticConfig)},
		{"docker", model.KindRouter, "x", string(metrics.ReasonInvalidLabel)},
		{"docker", model.KindRouter, "dup", string(metrics.ReasonConflict)},
		{"docker", model.KindRouter, "bad", string(metrics.ReasonInvalidReference)},
		{"docker", model.KindRouter, "auth", string(metrics.ReasonSSO)},
	} {
		if !got[k] {
			t.Errorf("missing rejection %+v in %+v", k, res.Rejections)
		}
	}
	if len(res.Rejections) != 6 {
		t.Errorf("rejections = %d, want 6: %+v", len(res.Rejections), res.Rejections)
	}

	if res.Routers.Accepted[metrics.ProtocolHTTP] != 2 || res.Routers.Accepted[metrics.ProtocolTCP] != 1 {
		t.Errorf("accepted = %v", res.Routers.Accepted)
	}
	rejected := 0
	for _, n := range res.Routers.Rejected {
		rejected += n
	}
	// Every router rejection is counted; the static file record is not.
	if rejected != 5 {
		t.Errorf("rejected count = %d (%v), want 5", rejected, res.Routers.Rejected)
	}
	if len(res.Snapshot.GetResources(resourcev3.ListenerType)) == 0 {
		t.Error("snapshot has no listeners")
	}
}

type errTest string

func (e errTest) Error() string { return string(e) }
