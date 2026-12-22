// Package config loads and validates the control plane's configuration from
// environment variables.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/bryanpfremm/envoy-control-plane/internal/accesslog"
	"github.com/bryanpfremm/envoy-control-plane/internal/frontdoor"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
	"github.com/bryanpfremm/envoy-control-plane/internal/tracing"
)

type Config struct {
	// BaseDomain is the parent domain routes are built under, e.g.
	// "nas.pfrem.me" turns a "myapp" subdomain into "myapp.nas.pfrem.me".
	BaseDomain string

	// HTTPPort is the Envoy listener port that redirects to HTTPS.
	HTTPPort uint32
	// HTTPSPort is the Envoy listener port that serves routed traffic.
	HTTPSPort uint32
	// XDSPort is the port this control plane's ADS gRPC server listens on.
	XDSPort uint32

	// DockerNetwork is the default docker network name used to resolve a
	// matched container's IP address, unless overridden per-router via the
	// "network" label.
	DockerNetwork string

	// CertSecretName is the SDS secret name referenced by the generated
	// HTTPS listener's TLS context. Must match a secret envoy-acme serves.
	CertSecretName string
	// ACMESDSClusterName is the name of the static Envoy cluster (defined in
	// the Envoy bootstrap, not by this control plane) used to reach
	// envoy-acme for SDS.
	ACMESDSClusterName string

	// StaticConfigPath, if set, points at a YAML file of non-Docker routers
	// to merge into the routing table.
	StaticConfigPath string

	// SSOConfigPath, if set, points at the operator's SSO profiles YAML
	// file (see docs/LABELS.md "SSO"). Unset disables SSO: routers with an
	// .sso label are rejected. The file is re-read on every snapshot build.
	SSOConfigPath string

	// PluginsConfigPath, if set, points at the operator's plugin catalog
	// YAML file (see docs/LABELS.md "Plugins"). Unset means no plugins:
	// routers using a plugin middleware are rejected. The file is re-read
	// on every snapshot build.
	PluginsConfigPath string

	// EnvoyVersion, if set (ENVOY_VERSION), is the exact version (x.y.z,
	// a leading 'v' stripped) of the Envoy this control plane configures.
	// dynamic_module plugins require it and must have been built for it,
	// and a connecting Envoy reporting another version is logged as an
	// error. "" when unset.
	EnvoyVersion string

	// DockerHost, if set, overrides the Docker client's default connection
	// target (e.g. a non-default socket path).
	DockerHost string

	// ResyncInterval is how often the docker watcher does a full resync of
	// container state, in addition to reacting to docker events. It must be
	// positive (time.NewTicker panics otherwise); there is no way to turn the
	// periodic resync off.
	ResyncInterval time.Duration

	// DockerEventDebounce is the trailing debounce window applied to
	// relevant docker container events before a rescan: a burst of events
	// within the window triggers a single scan (capped at
	// dockerwatch.MaxWaitFactor times the window). Zero disables
	// debouncing, so every relevant event rescans immediately.
	DockerEventDebounce time.Duration

	// InfoEndpointEnabled turns on a read-only HTML page showing the
	// current discovered/configured routes. Off by default.
	InfoEndpointEnabled bool
	// InfoPort is the port the info page listens on, when enabled.
	InfoPort uint32

	// MetricsEnabled turns on the Prometheus /metrics endpoint. Off by
	// default, so no extra port is opened unless asked for.
	MetricsEnabled bool
	// MetricsPort is the port /metrics is served on, when enabled. When the
	// info page is also enabled on the same port, /metrics is mounted on
	// the info page's server instead of opening a second listener.
	MetricsPort uint32

	// TCPEntrypoints maps a statically configured TCP entrypoint name to
	// the port its listener binds, from the TCP_ENTRYPOINTS environment
	// variable (format "name=port,name2=port2"). Entrypoint addresses/
	// ports are daemon (operator) configuration: a container label can
	// only select among these names via envoy.tcp.routers.<r>.entrypoints,
	// never bind a new host socket of its own.
	TCPEntrypoints map[string]uint32
	// DefaultTCPEntrypoint is the entrypoint name a TCP router with no
	// explicit .entrypoints label is served on, from the
	// TCP_DEFAULT_ENTRYPOINT environment variable. Empty means a TCP
	// router must set .entrypoints explicitly (no implicit default).
	DefaultTCPEntrypoint string

	// HTTPEntrypoints maps a statically configured HTTP entrypoint name to
	// the port its listener binds, from the HTTP_ENTRYPOINTS environment
	// variable (format "name=port,name2=port2"). Entrypoint addresses/ports
	// are daemon (operator) configuration: a container label can only select
	// among these names via envoy.http.routers.<r>.entrypoints, never bind a
	// new host socket of its own. The default HTTP/HTTPS entrypoints
	// (HTTP_PORT/HTTPS_PORT) always exist and are the fallback for legacy
	// routers that set no .entrypoints label.
	HTTPEntrypoints map[string]uint32
	// DefaultHTTPEntrypoint is the entrypoint name an HTTP router with no
	// explicit .entrypoints label is served on, from the
	// HTTP_DEFAULT_ENTRYPOINT environment variable. Empty means the router
	// is served on the default HTTP/HTTPS entrypoints (legacy behavior).
	DefaultHTTPEntrypoint string
	// DefaultHTTPEntrypoints is the ordered list used when a router omits
	// .entrypoints. The singular field remains for compatibility.
	DefaultHTTPEntrypoints []string

	// FrontDoor is the listener-level hardening of every generated HTTP
	// connection manager and HTTPS listener (path normalization, request
	// header limits, TLS policy, global HSTS), from PATH_ESCAPED_SLASHES_ACTION,
	// HEADERS_WITH_UNDERSCORES_ACTION, REQUEST_HEADERS_TIMEOUT,
	// MAX_REQUEST_HEADERS_KB, MAX_REQUEST_HEADERS_COUNT, TLS_MIN_VERSION,
	// TLS_CIPHER_SUITES, HSTS_MAX_AGE, HSTS_INCLUDE_SUBDOMAINS and
	// HSTS_PRELOAD. Operator configuration only: labels cannot change it.
	FrontDoor frontdoor.Settings

	// AccessLog is the access logging of every generated HTTP connection
	// manager, from ACCESS_LOG_MODE (off|all|opt-in, default opt-in),
	// ACCESS_LOG_PATH (stdout, stderr or an absolute file path inside the
	// Envoy container, default stdout) and ACCESS_LOG_FORMAT (text|json,
	// default text). Labels can only opt a router in or out (.accesslog).
	AccessLog accesslog.Settings

	// Tracing is the OpenTelemetry tracing of every generated HTTPS
	// connection manager, from TRACING_OTLP_ENDPOINT (collector host:port,
	// the control plane generates its cluster) or TRACING_OTLP_CLUSTER (a
	// collector cluster of the Envoy bootstrap) — off when neither is set,
	// an error when both are — TRACING_SERVICE_NAME (default envoy) and
	// TRACING_SAMPLING (default random sampling percent, default 100).
	// Labels can only override a router's own sampling and span name
	// (.tracing, .tracing.operationname).
	Tracing tracing.Settings

	// XDSTLSCertFile, XDSTLSKeyFile and XDSTLSClientCAFile are the PEM
	// server certificate, its key, and the CA bundle client certificates
	// must chain to, from XDS_TLS_CERT_FILE, XDS_TLS_KEY_FILE and
	// XDS_TLS_CLIENT_CA_FILE. All three set turns on mutual TLS for the
	// xDS gRPC server; all three unset keeps it plaintext. Any other
	// combination is a Load error.
	XDSTLSCertFile     string
	XDSTLSKeyFile      string
	XDSTLSClientCAFile string
}

// XDSMTLS reports whether the xDS gRPC server requires mutual TLS.
func (c Config) XDSMTLS() bool { return c.XDSTLSCertFile != "" }

// Load reads the configuration from the process environment.
func Load() (Config, error) {
	return LoadFrom(os.Getenv)
}

// LoadFrom is Load reading each variable through getenv.
func LoadFrom(getenv func(string) string) (Config, error) {
	cfg := Config{
		HTTPPort:            80,
		HTTPSPort:           443,
		XDSPort:             18000,
		CertSecretName:      "wildcard-cert",
		ACMESDSClusterName:  "acme_sds_cluster",
		ResyncInterval:      30 * time.Second,
		DockerEventDebounce: 300 * time.Millisecond,
		InfoPort:            9902,
		MetricsPort:         9903,
		FrontDoor:           frontdoor.Defaults(),
		AccessLog:           accesslog.Defaults(),
		Tracing:             tracing.Defaults(),
	}

	cfg.BaseDomain = getenv("BASE_DOMAIN")
	if cfg.BaseDomain == "" {
		return Config{}, fmt.Errorf("BASE_DOMAIN is required")
	}

	var err error
	if cfg.HTTPPort, err = envPort(getenv, "HTTP_PORT", cfg.HTTPPort); err != nil {
		return Config{}, err
	}
	if cfg.HTTPSPort, err = envPort(getenv, "HTTPS_PORT", cfg.HTTPSPort); err != nil {
		return Config{}, err
	}
	if cfg.XDSPort, err = envPort(getenv, "XDS_PORT", cfg.XDSPort); err != nil {
		return Config{}, err
	}

	cfg.DockerNetwork = getenv("DOCKER_NETWORK")

	if v := getenv("CERT_SECRET_NAME"); v != "" {
		cfg.CertSecretName = v
	}
	if v := getenv("ACME_SDS_CLUSTER_NAME"); v != "" {
		cfg.ACMESDSClusterName = v
	}

	cfg.StaticConfigPath = getenv("STATIC_CONFIG_PATH")
	cfg.DockerHost = getenv("DOCKER_HOST")
	cfg.SSOConfigPath = getenv("SSO_CONFIG_PATH")
	cfg.PluginsConfigPath = getenv("PLUGINS_CONFIG_PATH")
	if v := getenv("ENVOY_VERSION"); v != "" {
		if cfg.EnvoyVersion, err = plugins.ParseEnvoyVersion(v); err != nil {
			return Config{}, fmt.Errorf("ENVOY_VERSION: %w", err)
		}
	}

	if v := getenv("RESYNC_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return Config{}, fmt.Errorf("RESYNC_INTERVAL: %w", err)
		}
		if d <= 0 {
			return Config{}, fmt.Errorf("RESYNC_INTERVAL: must be positive, got %q", v)
		}
		cfg.ResyncInterval = d
	}

	if v := getenv("DOCKER_EVENT_DEBOUNCE"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return Config{}, fmt.Errorf("DOCKER_EVENT_DEBOUNCE: %w", err)
		}
		if d < 0 {
			return Config{}, fmt.Errorf("DOCKER_EVENT_DEBOUNCE: must not be negative, got %q (use 0 to disable debouncing)", v)
		}
		cfg.DockerEventDebounce = d
	}

	if v := getenv("INFO_ENDPOINT_ENABLED"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("INFO_ENDPOINT_ENABLED: invalid bool %q: %w", v, err)
		}
		cfg.InfoEndpointEnabled = b
	}
	if cfg.InfoPort, err = envPort(getenv, "INFO_PORT", cfg.InfoPort); err != nil {
		return Config{}, err
	}

	if v := getenv("METRICS_ENABLED"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("METRICS_ENABLED: invalid bool %q: %w", v, err)
		}
		cfg.MetricsEnabled = b
	}
	if cfg.MetricsPort, err = envPort(getenv, "METRICS_PORT", cfg.MetricsPort); err != nil {
		return Config{}, err
	}

	cfg.TCPEntrypoints, err = parseTCPEntrypoints(getenv("TCP_ENTRYPOINTS"))
	if err != nil {
		return Config{}, err
	}
	cfg.DefaultTCPEntrypoint = getenv("TCP_DEFAULT_ENTRYPOINT")
	if cfg.DefaultTCPEntrypoint != "" {
		if _, ok := cfg.TCPEntrypoints[cfg.DefaultTCPEntrypoint]; !ok {
			return Config{}, fmt.Errorf("TCP_DEFAULT_ENTRYPOINT %q is not one of the configured TCP_ENTRYPOINTS", cfg.DefaultTCPEntrypoint)
		}
	}

	cfg.HTTPEntrypoints, err = parseHTTPEntrypoints(getenv("HTTP_ENTRYPOINTS"), cfg.HTTPPort, cfg.HTTPSPort)
	if err != nil {
		return Config{}, err
	}
	cfg.DefaultHTTPEntrypoint = getenv("HTTP_DEFAULT_ENTRYPOINT")
	defaults := getenv("HTTP_DEFAULT_ENTRYPOINTS")
	if defaults == "" && cfg.DefaultHTTPEntrypoint != "" {
		defaults = cfg.DefaultHTTPEntrypoint
	}
	if defaults != "" {
		for _, ep := range strings.Split(defaults, ",") {
			ep = strings.TrimSpace(ep)
			if ep == "" {
				return Config{}, fmt.Errorf("HTTP_DEFAULT_ENTRYPOINTS contains an empty entrypoint")
			}
			if _, ok := cfg.HTTPEntrypoints[ep]; !ok && ep != "default" {
				return Config{}, fmt.Errorf("HTTP_DEFAULT_ENTRYPOINTS entrypoint %q is not configured", ep)
			}
			cfg.DefaultHTTPEntrypoints = append(cfg.DefaultHTTPEntrypoints, ep)
		}
		cfg.DefaultHTTPEntrypoint = cfg.DefaultHTTPEntrypoints[0]
	}
	if err := validateSharedEntrypointPorts(cfg.HTTPPort, cfg.HTTPSPort, cfg.HTTPEntrypoints, cfg.TCPEntrypoints); err != nil {
		return Config{}, err
	}

	if err := loadFrontDoor(&cfg.FrontDoor, getenv); err != nil {
		return Config{}, err
	}

	if err := loadAccessLog(&cfg.AccessLog, getenv); err != nil {
		return Config{}, err
	}

	tr, err := tracing.FromEnv(getenv)
	if err != nil {
		return Config{}, err
	}
	cfg.Tracing = tr

	if err := loadXDSTLS(&cfg, getenv); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// loadXDSTLS reads the xDS mTLS file paths: all or none of them must be set.
// There is deliberately no server-TLS-only mode, since the point is
// authenticating the connecting Envoy.
func loadXDSTLS(cfg *Config, getenv func(string) string) error {
	vars := []struct {
		name string
		dst  *string
	}{
		{"XDS_TLS_CERT_FILE", &cfg.XDSTLSCertFile},
		{"XDS_TLS_KEY_FILE", &cfg.XDSTLSKeyFile},
		{"XDS_TLS_CLIENT_CA_FILE", &cfg.XDSTLSClientCAFile},
	}
	var set, missing []string
	for _, v := range vars {
		*v.dst = strings.TrimSpace(getenv(v.name))
		if *v.dst != "" {
			set = append(set, v.name)
		} else {
			missing = append(missing, v.name)
		}
	}
	if len(set) != 0 && len(missing) != 0 {
		return fmt.Errorf("xDS mTLS needs XDS_TLS_CERT_FILE, XDS_TLS_KEY_FILE and XDS_TLS_CLIENT_CA_FILE all set (or none, for plaintext): %s set but %s missing",
			strings.Join(set, ", "), strings.Join(missing, ", "))
	}
	return nil
}

// loadAccessLog overrides the access-log defaults in al from the
// environment and validates the result.
func loadAccessLog(al *accesslog.Settings, getenv func(string) string) error {
	if v := strings.TrimSpace(getenv("ACCESS_LOG_MODE")); v != "" {
		al.Mode = strings.ToLower(v)
		if err := accesslog.ValidateMode(al.Mode); err != nil {
			return fmt.Errorf("ACCESS_LOG_MODE: %w", err)
		}
	}
	if v := strings.TrimSpace(getenv("ACCESS_LOG_PATH")); v != "" {
		al.Path = v
		if err := accesslog.ValidatePath(al.Path); err != nil {
			return fmt.Errorf("ACCESS_LOG_PATH: %w", err)
		}
	}
	if v := strings.TrimSpace(getenv("ACCESS_LOG_FORMAT")); v != "" {
		al.Format = strings.ToLower(v)
		if err := accesslog.ValidateFormat(al.Format); err != nil {
			return fmt.Errorf("ACCESS_LOG_FORMAT: %w", err)
		}
	}
	return nil
}

// loadFrontDoor overrides the front-door hardening defaults in fd from the
// environment and validates the result.
func loadFrontDoor(fd *frontdoor.Settings, getenv func(string) string) error {
	if v := getenv("PATH_ESCAPED_SLASHES_ACTION"); v != "" {
		fd.PathWithEscapedSlashesAction = strings.ToLower(strings.TrimSpace(v))
		if err := frontdoor.ValidateEscapedSlashesAction(fd.PathWithEscapedSlashesAction); err != nil {
			return fmt.Errorf("PATH_ESCAPED_SLASHES_ACTION: %w", err)
		}
	}
	if v := getenv("HEADERS_WITH_UNDERSCORES_ACTION"); v != "" {
		fd.HeadersWithUnderscoresAction = strings.ToLower(strings.TrimSpace(v))
		if err := frontdoor.ValidateUnderscoresAction(fd.HeadersWithUnderscoresAction); err != nil {
			return fmt.Errorf("HEADERS_WITH_UNDERSCORES_ACTION: %w", err)
		}
	}
	if v := getenv("REQUEST_HEADERS_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("REQUEST_HEADERS_TIMEOUT: %w", err)
		}
		if d < 0 {
			return fmt.Errorf("REQUEST_HEADERS_TIMEOUT: must not be negative, got %q (use 0 to disable)", v)
		}
		fd.RequestHeadersTimeout = d
	}
	if v := getenv("MAX_REQUEST_HEADERS_KB"); v != "" {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil || n < 1 || n > 8192 {
			return fmt.Errorf("MAX_REQUEST_HEADERS_KB: must be an integer 1-8192, got %q", v)
		}
		fd.MaxRequestHeadersKB = uint32(n)
	}
	if v := getenv("MAX_REQUEST_HEADERS_COUNT"); v != "" {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil || n < 1 {
			return fmt.Errorf("MAX_REQUEST_HEADERS_COUNT: must be a positive integer, got %q", v)
		}
		fd.MaxRequestHeadersCount = uint32(n)
	}
	if v := getenv("TLS_MIN_VERSION"); v != "" {
		v = strings.TrimSpace(v)
		if v != frontdoor.TLS12 && v != frontdoor.TLS13 {
			return fmt.Errorf("TLS_MIN_VERSION: must be %s or %s, got %q", frontdoor.TLS12, frontdoor.TLS13, v)
		}
		fd.TLSMinVersion = v
	}
	if v := getenv("TLS_CIPHER_SUITES"); v != "" {
		var suites []string
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				suites = append(suites, s)
			}
		}
		if err := frontdoor.ValidateCipherSuites(suites); err != nil {
			return fmt.Errorf("TLS_CIPHER_SUITES: %w", err)
		}
		fd.TLSCipherSuites = suites
	}
	if v := getenv("HSTS_MAX_AGE"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("HSTS_MAX_AGE: must be a non-negative integer number of seconds, got %q (use 0 to disable)", v)
		}
		fd.HSTS.MaxAge = n
	}
	for _, b := range []struct {
		name string
		dst  *bool
	}{{"HSTS_INCLUDE_SUBDOMAINS", &fd.HSTS.IncludeSubDomains}, {"HSTS_PRELOAD", &fd.HSTS.Preload}} {
		if v := getenv(b.name); v != "" {
			parsed, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("%s: invalid bool %q: %w", b.name, v, err)
			}
			*b.dst = parsed
		}
	}
	if fd.HSTS.MaxAge == 0 {
		// HSTS_MAX_AGE=0 turns HSTS off; the (default-on) includeSubDomains
		// flag then has nothing to qualify. An explicit HSTS_PRELOAD=true
		// is still rejected below.
		fd.HSTS.IncludeSubDomains = false
	}
	if err := fd.HSTS.Validate(); err != nil {
		return fmt.Errorf("HSTS_MAX_AGE/HSTS_INCLUDE_SUBDOMAINS/HSTS_PRELOAD: %w", err)
	}
	return fd.Validate()
}

func validateSharedEntrypointPorts(httpPort, httpsPort uint32, http, tcp map[string]uint32) error {
	if httpPort == httpsPort {
		return fmt.Errorf("default HTTP and HTTPS listeners both use port %d", httpPort)
	}
	used := map[uint32]string{httpPort: "default HTTP", httpsPort: "default HTTPS"}
	for name, port := range http {
		if prior, ok := used[port]; ok {
			return fmt.Errorf("HTTP entrypoint %q port %d collides with %s", name, port, prior)
		}
		used[port] = "HTTP entrypoint " + name
	}
	for name, port := range tcp {
		if prior, ok := used[port]; ok {
			return fmt.Errorf("TCP entrypoint %q port %d collides with %s", name, port, prior)
		}
		used[port] = "TCP entrypoint " + name
	}
	return nil
}

// parseHTTPEntrypoints parses the HTTP_ENTRYPOINTS environment variable
// ("name=port,name2=port2") into a name -> port map. An empty string returns
// an empty (non-nil) map: extra HTTP entrypoints are simply unconfigured.
// A port that collides with the default HTTP_PORT or HTTPS_PORT is rejected:
// the default entrypoints already bind those ports, and a second listener on
// the same port would be a duplicate Envoy listener.
func parseHTTPEntrypoints(v string, httpPort, httpsPort uint32) (map[string]uint32, error) {
	out := map[string]uint32{}
	if v == "" {
		return out, nil
	}
	for _, entry := range strings.Split(v, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		name, portStr, ok := strings.Cut(entry, "=")
		name = strings.TrimSpace(name)
		portStr = strings.TrimSpace(portStr)
		if !ok || name == "" || portStr == "" {
			return nil, fmt.Errorf("HTTP_ENTRYPOINTS entry %q must be name=port", entry)
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || port == 0 {
			return nil, fmt.Errorf("HTTP_ENTRYPOINTS entry %q: invalid port %q", entry, portStr)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("HTTP_ENTRYPOINTS defines entrypoint %q more than once", name)
		}
		if uint32(port) == httpPort || uint32(port) == httpsPort {
			return nil, fmt.Errorf("HTTP_ENTRYPOINTS entry %q port %q collides with the default HTTP/HTTPS listener port", entry, portStr)
		}
		out[name] = uint32(port)
	}
	return out, nil
}

// parseTCPEntrypoints parses the TCP_ENTRYPOINTS environment variable
// ("name=port,name2=port2") into a name -> port map. An empty string
// returns an empty (non-nil) map: TCP is simply unconfigured.
func parseTCPEntrypoints(v string) (map[string]uint32, error) {
	out := map[string]uint32{}
	if v == "" {
		return out, nil
	}
	for _, entry := range strings.Split(v, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		name, portStr, ok := strings.Cut(entry, "=")
		name = strings.TrimSpace(name)
		portStr = strings.TrimSpace(portStr)
		if !ok || name == "" || portStr == "" {
			return nil, fmt.Errorf("TCP_ENTRYPOINTS entry %q must be name=port", entry)
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || port == 0 {
			return nil, fmt.Errorf("TCP_ENTRYPOINTS entry %q: invalid port %q", entry, portStr)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("TCP_ENTRYPOINTS defines entrypoint %q more than once", name)
		}
		out[name] = uint32(port)
	}
	return out, nil
}

func envPort(getenv func(string) string, name string, def uint32) (uint32, error) {
	v := getenv(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseUint(v, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("%s: invalid port %q: %w", name, v, err)
	}
	return uint32(n), nil
}
