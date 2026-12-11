// Package tracing holds the operator's tracing settings for the generated
// HTTPS connection managers: the OpenTelemetry collector Envoy exports spans
// to, the service name it reports and the default random sampling. They come
// from environment variables only (FromEnv, via internal/config); a container
// label can only override a router's own sampling and span name
// (envoy.http.routers.<name>.tracing / .tracing.operationname).
//
// Tracing is off by default: it is on iff the collector is configured, either
// as a host:port the control plane generates a cluster for
// (TRACING_OTLP_ENDPOINT) or as a cluster the Envoy bootstrap already defines
// (TRACING_OTLP_CLUSTER).
package tracing

import (
	"fmt"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// CollectorClusterName is the name of the cluster the control plane
// generates for TRACING_OTLP_ENDPOINT. It is reserved: no generated cluster
// name scheme produces it (forwardauth "auth-*", named services
// "http-service/*", TCP services "tcp-service/*", circuit-breaker variants
// "*~cb-*", and SSO IdP cluster names, which cannot contain "/"), and a
// router whose subdomain (its cluster name) is exactly this name is rejected
// by the snapshot build while the cluster is generated.
const CollectorClusterName = "envoy-control-plane/otel-collector"

// Environment variables (FromEnv).
const (
	EnvOTLPEndpoint = "TRACING_OTLP_ENDPOINT"
	EnvOTLPCluster  = "TRACING_OTLP_CLUSTER"
	EnvServiceName  = "TRACING_SERVICE_NAME"
	EnvSampling     = "TRACING_SAMPLING"
)

// Defaults.
const (
	DefaultServiceName = "envoy"
	DefaultSampling    = 100.0
)

// Settings is the tracing of every generated HTTPS connection manager.
type Settings struct {
	// Endpoint is the host:port of an OTLP/gRPC collector
	// (TRACING_OTLP_ENDPOINT); the control plane generates the
	// CollectorClusterName cluster for it. An IPv6 host is bracketed.
	Endpoint string
	// Cluster is the name of an OTLP/gRPC collector cluster the Envoy
	// bootstrap defines (TRACING_OTLP_CLUSTER); nothing is generated.
	// At most one of Endpoint and Cluster is set.
	Cluster string
	// ServiceName is the service.name resource attribute of Envoy's spans.
	ServiceName string
	// Sampling is the percentage (0-100) of requests starting a new trace
	// that are sampled, unless their route overrides it.
	Sampling float64
}

// Defaults returns the default settings: tracing off, service name
// "envoy", 100% sampling.
func Defaults() Settings {
	return Settings{ServiceName: DefaultServiceName, Sampling: DefaultSampling}
}

// Enabled reports whether tracing is on (a collector is configured).
func (s Settings) Enabled() bool { return s.Endpoint != "" || s.Cluster != "" }

// CollectorCluster returns the name of the cluster the tracer exports to:
// the generated CollectorClusterName for an endpoint, the operator's
// cluster otherwise ("" when tracing is off).
func (s Settings) CollectorCluster() string {
	if s.Endpoint != "" {
		return CollectorClusterName
	}
	return s.Cluster
}

// GeneratesCluster reports whether the control plane generates the
// collector cluster (TRACING_OTLP_ENDPOINT).
func (s Settings) GeneratesCluster() bool { return s.Endpoint != "" }

// Validate checks every setting.
func (s Settings) Validate() error {
	if s.Endpoint != "" && s.Cluster != "" {
		return fmt.Errorf("set either %s or %s, not both", EnvOTLPEndpoint, EnvOTLPCluster)
	}
	if s.Endpoint != "" {
		if _, _, err := SplitEndpoint(s.Endpoint); err != nil {
			return err
		}
	}
	if s.Cluster != "" {
		if err := ValidateCluster(s.Cluster); err != nil {
			return err
		}
	}
	if err := ValidateServiceName(s.ServiceName); err != nil {
		return err
	}
	return ValidateSampling(s.Sampling)
}

// hostnameRE is a DNS name; underscores are allowed because Docker service
// and container names (the usual collector address) may contain them.
var hostnameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)*\.?$`)

// decimalRE is a plain decimal number (TRACING_SAMPLING): no sign,
// exponent, hex form, Inf or NaN.
var decimalRE = regexp.MustCompile(`^([0-9]+(\.[0-9]*)?|\.[0-9]+)$`)

// SplitEndpoint parses a collector endpoint, host:port or [ipv6]:port, into
// its host (unbracketed) and port.
func SplitEndpoint(endpoint string) (string, uint32, error) {
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", 0, fmt.Errorf("collector endpoint %q is not host:port: %w", endpoint, err)
	}
	if host == "" {
		return "", 0, fmt.Errorf("collector endpoint %q has no host", endpoint)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return "", 0, fmt.Errorf("collector endpoint %q: port must be 1-65535, got %q", endpoint, portStr)
	}
	ip := net.ParseIP(host)
	bracketed := strings.HasPrefix(endpoint, "[")
	switch {
	case bracketed && (ip == nil || ip.To4() != nil):
		return "", 0, fmt.Errorf("collector endpoint %q: only an IPv6 address may be bracketed", endpoint)
	case ip == nil && !hostnameRE.MatchString(host):
		return "", 0, fmt.Errorf("collector endpoint %q: host %q is neither an IP address nor a DNS name", endpoint, host)
	}
	return host, uint32(port), nil
}

// IsIP reports whether host (as returned by SplitEndpoint) is an IP literal.
func IsIP(host string) bool { return net.ParseIP(host) != nil }

// ValidateCluster rejects an empty cluster name, one containing whitespace,
// and the reserved generated cluster name.
func ValidateCluster(name string) error {
	if name == "" {
		return fmt.Errorf("collector cluster name is empty")
	}
	if strings.IndexFunc(name, unicode.IsSpace) >= 0 {
		return fmt.Errorf("collector cluster name %q contains whitespace", name)
	}
	if name == CollectorClusterName {
		return fmt.Errorf("collector cluster name %q is reserved for the cluster generated for %s", name, EnvOTLPEndpoint)
	}
	return nil
}

// ValidateServiceName rejects an empty service name.
func ValidateServiceName(name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("service name is empty")
	}
	return nil
}

// ValidateSampling rejects a percentage outside 0-100.
func ValidateSampling(p float64) error {
	if math.IsNaN(p) || p < 0 || p > 100 {
		return fmt.Errorf("sampling must be a percentage from 0 to 100, got %v", p)
	}
	return nil
}

// FormatSampling renders a sampling percentage without trailing zeros.
func FormatSampling(p float64) string { return strconv.FormatFloat(p, 'f', -1, 64) }

// FromEnv reads the settings from the environment, starting from
// Defaults, and validates them. An error names the offending variable.
func FromEnv(getenv func(string) string) (Settings, error) {
	s := Defaults()
	s.Endpoint = strings.TrimSpace(getenv(EnvOTLPEndpoint))
	s.Cluster = strings.TrimSpace(getenv(EnvOTLPCluster))
	if s.Endpoint != "" && s.Cluster != "" {
		return Settings{}, fmt.Errorf("%s and %s are both set: set the collector host:port or the bootstrap cluster name, not both", EnvOTLPEndpoint, EnvOTLPCluster)
	}
	if s.Endpoint != "" {
		if _, _, err := SplitEndpoint(s.Endpoint); err != nil {
			return Settings{}, fmt.Errorf("%s: %w", EnvOTLPEndpoint, err)
		}
	}
	if s.Cluster != "" {
		if err := ValidateCluster(s.Cluster); err != nil {
			return Settings{}, fmt.Errorf("%s: %w", EnvOTLPCluster, err)
		}
	}
	if v := strings.TrimSpace(getenv(EnvServiceName)); v != "" {
		s.ServiceName = v
	}
	if v := strings.TrimSpace(getenv(EnvSampling)); v != "" {
		if !decimalRE.MatchString(v) {
			return Settings{}, fmt.Errorf("%s: %q is not a decimal percentage from 0 to 100", EnvSampling, v)
		}
		p, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return Settings{}, fmt.Errorf("%s: %w", EnvSampling, err)
		}
		if err := ValidateSampling(p); err != nil {
			return Settings{}, fmt.Errorf("%s: %w", EnvSampling, err)
		}
		s.Sampling = p
	}
	return s, nil
}
