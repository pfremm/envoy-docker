package dockerwatch

import (
	"log/slog"
	"strings"

	"github.com/docker/docker/api/types/container"
)

// ignoreHealthLabel opts a container out of Docker HEALTHCHECK filtering:
// its endpoints are published even while its health is starting or
// unhealthy. It is container-scoped because health is a container property
// and legacy/TCP routers have no service to hang the option on.
const ignoreHealthLabel = "envoy.docker.ignorehealth"

// containerHealth returns c's Docker health status: container.Starting,
// container.Healthy, container.Unhealthy or container.NoHealthcheck.
//
// container.Summary (GET /containers/json) has no structured Health field in
// the vendored SDK (v28.5.2), and an inspect per container on every rescan is
// too expensive, so the status is parsed from Summary.Status, which the
// daemon renders as e.g. "Up 3 seconds (health: starting)",
// "Up 2 minutes (unhealthy)" or "Up 5 minutes (healthy)". Anything without
// one of those suffixes (no healthcheck, paused, restarting, ...) is
// NoHealthcheck.
func containerHealth(c container.Summary) container.HealthStatus {
	status := strings.ToLower(c.Status)
	switch {
	case strings.Contains(status, "(health: starting)"):
		return container.Starting
	case strings.Contains(status, "(unhealthy)"):
		return container.Unhealthy
	case strings.Contains(status, "(healthy)"):
		return container.Healthy
	}
	return container.NoHealthcheck
}

// healthExcluded reports whether c's endpoints must be left out of the
// config: its health is starting or unhealthy and it has not opted out with
// envoy.docker.ignorehealth=true. The container's labels still define
// routers, services and middlewares; only its endpoints are omitted.
//
// An invalid ignorehealth value is treated as not opted out. warn controls
// whether that is logged, so the HTTP and TCP discovery passes over the same
// containers do not both warn about it.
func healthExcluded(c container.Summary, logger *slog.Logger, warn bool) (bool, container.HealthStatus) {
	ignore := false
	if v, ok := c.Labels[ignoreHealthLabel]; ok {
		parsed, err := parseBoolLabel(ignoreHealthLabel, v)
		if err != nil {
			if warn {
				logger.Warn("ignoring invalid label; container health is still honoured", "container", containerName(c), "error", err)
			}
		} else {
			ignore = parsed
		}
	}
	health := containerHealth(c)
	if ignore {
		return false, health
	}
	return health == container.Starting || health == container.Unhealthy, health
}
