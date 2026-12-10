package dockerwatch

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/network"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

func TestContainerHealth(t *testing.T) {
	tests := []struct {
		status string
		want   container.HealthStatus
	}{
		{"Up 3 seconds (health: starting)", container.Starting},
		{"Up 2 minutes (unhealthy)", container.Unhealthy},
		{"Up 5 minutes (healthy)", container.Healthy},
		{"Up About an hour (Healthy)", container.Healthy},
		{"Up 5 minutes", container.NoHealthcheck},
		{"Up 5 minutes (Paused)", container.NoHealthcheck},
		{"Restarting (1) 3 seconds ago", container.NoHealthcheck},
		{"", container.NoHealthcheck},
	}
	for _, tt := range tests {
		if got := containerHealth(container.Summary{Status: tt.status}); got != tt.want {
			t.Errorf("containerHealth(%q) = %q, want %q", tt.status, got, tt.want)
		}
	}
}

func TestHealthExcluded(t *testing.T) {
	tests := []struct {
		name   string
		status string
		ignore string // "" = label absent
		want   bool
		warns  bool
	}{
		{"starting", "Up 1 second (health: starting)", "", true, false},
		{"unhealthy", "Up 2 minutes (unhealthy)", "", true, false},
		{"healthy", "Up 2 minutes (healthy)", "", false, false},
		{"no healthcheck", "Up 2 minutes", "", false, false},
		{"opt-out unhealthy", "Up 2 minutes (unhealthy)", "true", false, false},
		{"opt-out starting", "Up 1 second (health: starting)", "1", false, false},
		{"explicit false", "Up 2 minutes (unhealthy)", "false", true, false},
		{"invalid opt-out still filtered", "Up 2 minutes (unhealthy)", "yes please", true, true},
		{"invalid opt-out on healthy", "Up 2 minutes (healthy)", "nope", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := container.Summary{ID: "c", Names: []string{"/c"}, Status: tt.status, Labels: map[string]string{}}
			if tt.ignore != "" {
				c.Labels[ignoreHealthLabel] = tt.ignore
			}
			var logs strings.Builder
			got, _ := healthExcluded(c, slog.New(slog.NewTextHandler(&logs, nil)), true)
			if got != tt.want {
				t.Fatalf("healthExcluded = %v, want %v", got, tt.want)
			}
			if warned := strings.Contains(logs.String(), ignoreHealthLabel); warned != tt.warns {
				t.Fatalf("warned=%v, want %v; logs: %s", warned, tt.warns, logs.String())
			}
			logs.Reset()
			healthExcluded(c, slog.New(slog.NewTextHandler(&logs, nil)), false)
			if logs.Len() != 0 {
				t.Fatalf("warn=false still logged: %s", logs.String())
			}
		})
	}
}

func mkHealthContainer(id, ip, status string, labels map[string]string) container.Summary {
	return container.Summary{ID: id, Names: []string{"/" + id}, Status: status, Labels: labels, NetworkSettings: &container.NetworkSettingsSummary{Networks: map[string]*network.EndpointSettings{"proxy": {IPAddress: ip}}}}
}

func apiReplicaLabels(extra map[string]string) map[string]string {
	labels := map[string]string{
		"envoy.enable":                              "true",
		"envoy.http.routers.web.subdomain":          "app",
		"envoy.http.routers.web.service":            "api",
		"envoy.http.services.api.loadbalancer.port": "8080",
	}
	for k, v := range extra {
		labels[k] = v
	}
	return labels
}

func endpointAddrs(eps []model.Endpoint) []string {
	out := make([]string, 0, len(eps))
	for _, ep := range eps {
		out = append(out, ep.Address)
	}
	return out
}

func TestDiscoverExcludesUnhealthyEndpointsFromNamedService(t *testing.T) {
	containers := []container.Summary{
		mkHealthContainer("a-healthy", "10.0.0.1", "Up 5 minutes (healthy)", apiReplicaLabels(nil)),
		mkHealthContainer("b-none", "10.0.0.2", "Up 5 minutes", apiReplicaLabels(nil)),
		mkHealthContainer("c-starting", "10.0.0.3", "Up 1 second (health: starting)", apiReplicaLabels(nil)),
		mkHealthContainer("d-unhealthy", "10.0.0.4", "Up 5 minutes (unhealthy)", apiReplicaLabels(nil)),
		mkHealthContainer("e-optout", "10.0.0.5", "Up 5 minutes (unhealthy)", apiReplicaLabels(map[string]string{ignoreHealthLabel: "true"})),
		mkHealthContainer("f-invalid", "10.0.0.6", "Up 5 minutes (unhealthy)", apiReplicaLabels(map[string]string{ignoreHealthLabel: "sometimes"})),
	}
	var logs strings.Builder
	cfg := discover(containers, "proxy", slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	got := strings.Join(endpointAddrs(cfg.Services["api"].Endpoints), ",")
	if want := "10.0.0.1,10.0.0.2,10.0.0.5"; got != want {
		t.Fatalf("api endpoints = %s, want %s", got, want)
	}
	if !cfg.Services["api"].HasServers {
		t.Fatal("api should be marked as port-backed")
	}
	if r, ok := cfg.Routes["app"]; !ok || r.ServiceName != "api" {
		t.Fatalf("route app = %+v, ok=%v", r, ok)
	}
	out := logs.String()
	if !strings.Contains(out, "not healthy") || !strings.Contains(out, "c-starting") || !strings.Contains(out, "(unhealthy)") {
		t.Fatalf("expected debug logs naming skipped containers and their status: %s", out)
	}
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "f-invalid") || !strings.Contains(out, ignoreHealthLabel) {
		t.Fatalf("expected a warning for the invalid ignorehealth value: %s", out)
	}
}

func TestDiscoverAllUnhealthyServiceKeepsRouteWithZeroEndpoints(t *testing.T) {
	containers := []container.Summary{
		mkHealthContainer("a", "10.0.0.1", "Up 1 second (health: starting)", apiReplicaLabels(nil)),
		mkHealthContainer("b", "10.0.0.2", "Up 5 minutes (unhealthy)", apiReplicaLabels(nil)),
	}
	cfg := discover(containers, "proxy", slog.New(slog.NewTextHandler(io.Discard, nil)))
	s, ok := cfg.Services["api"]
	if !ok || len(s.Endpoints) != 0 || !s.HasServers || s.Origin != "a,b" {
		t.Fatalf("api service = %+v, ok=%v", s, ok)
	}
	if r, ok := cfg.Routes["app"]; !ok || r.ServiceName != "api" || r.Origin != "a/web,b/web" {
		t.Fatalf("route app = %+v, ok=%v", r, ok)
	}
}

func TestDiscoverUnhealthyReplicaStillParticipatesInConflictDetection(t *testing.T) {
	containers := []container.Summary{
		mkHealthContainer("a", "10.0.0.1", "Up 5 minutes (healthy)", apiReplicaLabels(nil)),
		mkHealthContainer("b", "10.0.0.2", "Up 5 minutes (unhealthy)", apiReplicaLabels(map[string]string{"envoy.http.services.api.loadbalancer.protocol": "http2"})),
	}
	cfg := discover(containers, "proxy", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if s, ok := cfg.Services["api"]; ok {
		t.Fatalf("conflicting service definitions should be discarded even when one replica is unhealthy: %+v", s)
	}
}

func TestDiscoverUnhealthyContainerSkipsNetworkResolution(t *testing.T) {
	// A starting container may not have its IP yet; that must not
	// invalidate the service its healthy replicas back.
	starting := mkHealthContainer("b", "", "Up 1 second (health: starting)", apiReplicaLabels(nil))
	containers := []container.Summary{mkHealthContainer("a", "10.0.0.1", "Up 5 minutes (healthy)", apiReplicaLabels(nil)), starting}
	cfg := discover(containers, "proxy", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if got := endpointAddrs(cfg.Services["api"].Endpoints); len(got) != 1 || got[0] != "10.0.0.1" {
		t.Fatalf("api endpoints = %v", got)
	}
}

func legacyLabels(port string, extra map[string]string) map[string]string {
	labels := map[string]string{
		"envoy.enable":                     "true",
		"envoy.http.routers.web.subdomain": "legacy",
		"envoy.http.routers.web.port":      port,
	}
	for k, v := range extra {
		labels[k] = v
	}
	return labels
}

func TestDiscoverLegacyRouterHealth(t *testing.T) {
	tests := []struct {
		name   string
		status string
		extra  map[string]string
		want   int
	}{
		{"healthy", "Up 5 minutes (healthy)", nil, 1},
		{"no healthcheck", "Up 5 minutes", nil, 1},
		{"starting", "Up 1 second (health: starting)", nil, 0},
		{"unhealthy", "Up 5 minutes (unhealthy)", nil, 0},
		{"opt-out", "Up 5 minutes (unhealthy)", map[string]string{ignoreHealthLabel: "true"}, 1},
		{"invalid opt-out", "Up 5 minutes (unhealthy)", map[string]string{ignoreHealthLabel: "maybe"}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := mkHealthContainer("legacy", "10.0.0.1", tt.status, legacyLabels("8080", tt.extra))
			cfg := discover([]container.Summary{c}, "proxy", slog.New(slog.NewTextHandler(io.Discard, nil)))
			r, ok := cfg.Routes["legacy"]
			if !ok {
				t.Fatalf("legacy route must be kept regardless of health: %+v", cfg.Routes)
			}
			if len(r.Endpoints) != tt.want {
				t.Fatalf("endpoints = %+v, want %d", r.Endpoints, tt.want)
			}
		})
	}
}

func TestDiscoverLegacyReplicasKeepOnlyHealthyEndpointsAndPortConflicts(t *testing.T) {
	cfg := discover([]container.Summary{
		mkHealthContainer("a", "10.0.0.1", "Up 5 minutes (unhealthy)", legacyLabels("8080", nil)),
		mkHealthContainer("b", "10.0.0.2", "Up 5 minutes (healthy)", legacyLabels("8080", nil)),
	}, "proxy", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if got := endpointAddrs(cfg.Routes["legacy"].Endpoints); len(got) != 1 || got[0] != "10.0.0.2" {
		t.Fatalf("legacy endpoints = %v", got)
	}

	// An unhealthy replica with no endpoint must still be compared by port.
	var logs strings.Builder
	cfg = discover([]container.Summary{
		mkHealthContainer("a", "10.0.0.1", "Up 5 minutes (unhealthy)", legacyLabels("8080", nil)),
		mkHealthContainer("b", "10.0.0.2", "Up 5 minutes (healthy)", legacyLabels("9090", nil)),
	}, "proxy", slog.New(slog.NewTextHandler(&logs, nil)))
	if r := cfg.Routes["legacy"]; strings.Contains(r.Origin, ",") {
		t.Fatalf("replicas with different legacy ports were merged: %+v", r)
	}
	if !strings.Contains(logs.String(), "router conflict") {
		t.Fatalf("expected a router conflict log: %s", logs.String())
	}
}

func TestDiscoverTCPHealth(t *testing.T) {
	db := func(id, ip, status string, extra map[string]string) container.Summary {
		labels := map[string]string{"envoy.enable": "true", "envoy.tcp.services.db.loadbalancer.servers.0.port": "5432"}
		for k, v := range extra {
			labels[k] = v
		}
		return mkHealthContainer(id, ip, status, labels)
	}
	router := mkHealthContainer("router", "10.0.0.9", "Up 5 minutes (unhealthy)", map[string]string{
		"envoy.enable":                "true",
		"envoy.tcp.routers.r.rule":    "HostSNI(*)",
		"envoy.tcp.routers.r.service": "db",
	})

	cfg := discoverTCP([]container.Summary{
		db("a", "10.0.0.1", "Up 5 minutes (healthy)", nil),
		db("b", "10.0.0.2", "Up 5 minutes", nil),
		db("c", "10.0.0.3", "Up 1 second (health: starting)", nil),
		db("d", "10.0.0.4", "Up 5 minutes (unhealthy)", nil),
		db("e", "10.0.0.5", "Up 5 minutes (unhealthy)", map[string]string{ignoreHealthLabel: "true"}),
		db("f", "10.0.0.6", "Up 5 minutes (unhealthy)", map[string]string{ignoreHealthLabel: "bogus"}),
		router,
	}, "proxy", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if got, want := strings.Join(endpointAddrs(cfg.Services["db"].Endpoints), ","), "10.0.0.1,10.0.0.2,10.0.0.5"; got != want {
		t.Fatalf("db endpoints = %s, want %s", got, want)
	}
	if _, ok := cfg.Routers["r"]; !ok {
		t.Fatal("an unhealthy container's tcp router labels must still define the router")
	}

	cfg = discoverTCP([]container.Summary{db("c", "10.0.0.3", "Up 1 second (health: starting)", nil), router}, "proxy", slog.New(slog.NewTextHandler(io.Discard, nil)))
	s, ok := cfg.Services["db"]
	if !ok || len(s.Endpoints) != 0 || !s.HasServers {
		t.Fatalf("all-unhealthy tcp service should be kept with zero endpoints: %+v ok=%v", s, ok)
	}
	if _, ok := cfg.Routers["r"]; !ok {
		t.Fatal("router to an all-unhealthy tcp service must be kept")
	}
}
