package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bryanpfremm/envoy-control-plane/internal/accesslog"
	"github.com/bryanpfremm/envoy-control-plane/internal/frontdoor"
	"github.com/bryanpfremm/envoy-control-plane/internal/tracing"
)

func withEnv(t *testing.T, values map[string]string, fn func()) {
	t.Helper()
	old := map[string]string{}
	for k, v := range values {
		old[k] = os.Getenv(k)
		_ = os.Setenv(k, v)
		t.Cleanup(func() { _ = os.Setenv(k, old[k]) })
	}
	fn()
}

func TestLoadHTTPDefaultEntrypointList(t *testing.T) {
	withEnv(t, map[string]string{"BASE_DOMAIN": "example.com", "HTTP_ENTRYPOINTS": "public=8443,internal=9443", "HTTP_DEFAULT_ENTRYPOINTS": "public, internal"}, func() {
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(cfg.DefaultHTTPEntrypoints, ",") != "public,internal" {
			t.Fatalf("defaults=%v", cfg.DefaultHTTPEntrypoints)
		}
	})
}

func TestLoadRejectsSharedHTTPAndTCPEntrypointPort(t *testing.T) {
	withEnv(t, map[string]string{"BASE_DOMAIN": "example.com", "HTTP_ENTRYPOINTS": "public=8443", "TCP_ENTRYPOINTS": "db=8443"}, func() {
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "collides") {
			t.Fatalf("err=%v", err)
		}
	})
}

func TestLoadRejectsDefaultHTTPHTTPSPortCollision(t *testing.T) {
	withEnv(t, map[string]string{"BASE_DOMAIN": "example.com", "HTTP_PORT": "8443", "HTTPS_PORT": "8443"}, func() {
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "default HTTP and HTTPS") {
			t.Fatalf("err=%v", err)
		}
	})
}

func TestLoadDockerEventDebounce(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    time.Duration
		wantErr string
	}{
		{name: "default", value: "", want: 300 * time.Millisecond},
		{name: "custom", value: "1s", want: time.Second},
		{name: "zero disables", value: "0", want: 0},
		{name: "negative", value: "-1s", wantErr: "must not be negative"},
		{name: "invalid", value: "soon", wantErr: "DOCKER_EVENT_DEBOUNCE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withEnv(t, map[string]string{"BASE_DOMAIN": "example.com", "DOCKER_EVENT_DEBOUNCE": tt.value}, func() {
				cfg, err := Load()
				if tt.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
						t.Fatalf("err=%v, want containing %q", err, tt.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if cfg.DockerEventDebounce != tt.want {
					t.Fatalf("DockerEventDebounce=%v, want %v", cfg.DockerEventDebounce, tt.want)
				}
			})
		})
	}
}

func TestLoadResyncInterval(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    time.Duration
		wantErr string
	}{
		{name: "default", value: "", want: 30 * time.Second},
		{name: "custom", value: "1s", want: time.Second},
		{name: "zero duration", value: "0s", wantErr: `RESYNC_INTERVAL: must be positive, got "0s"`},
		{name: "zero", value: "0", wantErr: `RESYNC_INTERVAL: must be positive, got "0"`},
		{name: "negative", value: "-5s", wantErr: `RESYNC_INTERVAL: must be positive, got "-5s"`},
		{name: "invalid", value: "soon", wantErr: "RESYNC_INTERVAL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := map[string]string{"BASE_DOMAIN": "example.com", "RESYNC_INTERVAL": tt.value}
			cfg, err := LoadFrom(func(k string) string { return env[k] })
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err=%v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.ResyncInterval != tt.want {
				t.Fatalf("ResyncInterval=%v, want %v", cfg.ResyncInterval, tt.want)
			}
		})
	}
}

// frontDoorEnv are every front-door variable, unset by default so a test
// only sees what it sets.
var frontDoorEnv = []string{
	"PATH_ESCAPED_SLASHES_ACTION", "HEADERS_WITH_UNDERSCORES_ACTION", "REQUEST_HEADERS_TIMEOUT",
	"MAX_REQUEST_HEADERS_KB", "MAX_REQUEST_HEADERS_COUNT", "TLS_MIN_VERSION", "TLS_CIPHER_SUITES",
	"HSTS_MAX_AGE", "HSTS_INCLUDE_SUBDOMAINS", "HSTS_PRELOAD",
}

func loadFrontDoorEnv(t *testing.T, set map[string]string) (frontdoor.Settings, error) {
	t.Helper()
	env := map[string]string{"BASE_DOMAIN": "example.com"}
	for _, k := range frontDoorEnv {
		env[k] = ""
	}
	for k, v := range set {
		env[k] = v
	}
	var cfg Config
	var err error
	withEnv(t, env, func() { cfg, err = Load() })
	return cfg.FrontDoor, err
}

func TestLoadFrontDoorDefaults(t *testing.T) {
	fd, err := loadFrontDoorEnv(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := frontdoor.Settings{
		PathWithEscapedSlashesAction: "unescape_and_redirect",
		HeadersWithUnderscoresAction: "drop_header",
		RequestHeadersTimeout:        10 * time.Second,
		MaxRequestHeadersKB:          60,
		MaxRequestHeadersCount:       100,
		TLSMinVersion:                "1.2",
		TLSCipherSuites: []string{
			"ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
			"ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
			"ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
		},
		HSTS: frontdoor.HSTS{MaxAge: 31536000, IncludeSubDomains: true},
	}
	if !reflect.DeepEqual(fd, want) {
		t.Fatalf("defaults:\n got %+v\nwant %+v", fd, want)
	}
	if fd.HSTS.Value() != "max-age=31536000; includeSubDomains" {
		t.Fatalf("default HSTS = %q", fd.HSTS.Value())
	}
}

func TestLoadFrontDoorOverrides(t *testing.T) {
	fd, err := loadFrontDoorEnv(t, map[string]string{
		"PATH_ESCAPED_SLASHES_ACTION":     "Keep_Unchanged",
		"HEADERS_WITH_UNDERSCORES_ACTION": "REJECT_REQUEST",
		"REQUEST_HEADERS_TIMEOUT":         "0",
		"MAX_REQUEST_HEADERS_KB":          "8192",
		"MAX_REQUEST_HEADERS_COUNT":       "1",
		"TLS_MIN_VERSION":                 "1.3",
		"TLS_CIPHER_SUITES":               " ECDHE-RSA-AES128-GCM-SHA256 , ECDHE-RSA-AES128-SHA ",
		"HSTS_MAX_AGE":                    "63072000",
		"HSTS_INCLUDE_SUBDOMAINS":         "true",
		"HSTS_PRELOAD":                    "true",
	})
	if err != nil {
		t.Fatal(err)
	}
	if fd.PathWithEscapedSlashesAction != "keep_unchanged" || fd.HeadersWithUnderscoresAction != "reject_request" ||
		fd.RequestHeadersTimeout != 0 || fd.MaxRequestHeadersKB != 8192 || fd.MaxRequestHeadersCount != 1 || fd.TLSMinVersion != "1.3" ||
		!reflect.DeepEqual(fd.TLSCipherSuites, []string{"ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-SHA"}) ||
		fd.HSTS.Value() != "max-age=63072000; includeSubDomains; preload" {
		t.Fatalf("overrides: %+v", fd)
	}

	// HSTS_MAX_AGE=0 turns HSTS off (the default includeSubDomains goes too).
	fd, err = loadFrontDoorEnv(t, map[string]string{"HSTS_MAX_AGE": "0"})
	if err != nil || fd.HSTS.Value() != "" || fd.HSTS.IncludeSubDomains {
		t.Fatalf("HSTS_MAX_AGE=0: %+v err=%v", fd.HSTS, err)
	}
	fd, err = loadFrontDoorEnv(t, map[string]string{"HSTS_MAX_AGE": "600", "HSTS_INCLUDE_SUBDOMAINS": "false"})
	if err != nil || fd.HSTS.Value() != "max-age=600" {
		t.Fatalf("HSTS_MAX_AGE=600: %+v err=%v", fd.HSTS, err)
	}
}

func TestLoadFrontDoorErrors(t *testing.T) {
	for _, tc := range []struct {
		env     map[string]string
		wantErr string
	}{
		{map[string]string{"PATH_ESCAPED_SLASHES_ACTION": "redirect"}, "PATH_ESCAPED_SLASHES_ACTION"},
		{map[string]string{"HEADERS_WITH_UNDERSCORES_ACTION": "drop"}, "HEADERS_WITH_UNDERSCORES_ACTION"},
		{map[string]string{"REQUEST_HEADERS_TIMEOUT": "-1s"}, "must not be negative"},
		{map[string]string{"REQUEST_HEADERS_TIMEOUT": "10"}, "REQUEST_HEADERS_TIMEOUT"},
		{map[string]string{"MAX_REQUEST_HEADERS_KB": "0"}, "MAX_REQUEST_HEADERS_KB"},
		{map[string]string{"MAX_REQUEST_HEADERS_KB": "8193"}, "MAX_REQUEST_HEADERS_KB"},
		{map[string]string{"MAX_REQUEST_HEADERS_COUNT": "0"}, "MAX_REQUEST_HEADERS_COUNT"},
		{map[string]string{"TLS_MIN_VERSION": "1.1"}, "TLS_MIN_VERSION"},
		{map[string]string{"TLS_MIN_VERSION": "TLSv1_2"}, "TLS_MIN_VERSION"},
		{map[string]string{"TLS_CIPHER_SUITES": "ECDHE-RSA-AES128-GCM-SHA256,DES-CBC3-SHA"}, `unknown TLS 1.2 cipher suite "DES-CBC3-SHA"`},
		{map[string]string{"TLS_CIPHER_SUITES": "TLS_AES_128_GCM_SHA256"}, "TLS 1.3 suites are not configurable"},
		{map[string]string{"TLS_CIPHER_SUITES": ","}, "no TLS cipher suites"},
		{map[string]string{"TLS_CIPHER_SUITES": "AES128-SHA,AES128-SHA"}, "listed twice"},
		{map[string]string{"HSTS_MAX_AGE": "-1"}, "HSTS_MAX_AGE"},
		{map[string]string{"HSTS_MAX_AGE": "1y"}, "HSTS_MAX_AGE"},
		{map[string]string{"HSTS_INCLUDE_SUBDOMAINS": "maybe"}, "HSTS_INCLUDE_SUBDOMAINS"},
		{map[string]string{"HSTS_PRELOAD": "true", "HSTS_MAX_AGE": "600"}, "preload requires"},
		{map[string]string{"HSTS_PRELOAD": "true", "HSTS_INCLUDE_SUBDOMAINS": "false"}, "preload requires"},
		{map[string]string{"HSTS_PRELOAD": "true", "HSTS_MAX_AGE": "0"}, "positive max-age"},
	} {
		if _, err := loadFrontDoorEnv(t, tc.env); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%v: err=%v, want containing %q", tc.env, err, tc.wantErr)
		}
	}
	// Preload with the defaults (a year, includeSubDomains) is fine.
	if fd, err := loadFrontDoorEnv(t, map[string]string{"HSTS_PRELOAD": "true"}); err != nil || fd.HSTS.Value() != "max-age=31536000; includeSubDomains; preload" {
		t.Errorf("HSTS_PRELOAD=true alone: %+v err=%v", fd.HSTS, err)
	}
}

func loadAccessLogEnv(t *testing.T, set map[string]string) (accesslog.Settings, error) {
	t.Helper()
	env := map[string]string{"BASE_DOMAIN": "example.com", "ACCESS_LOG_MODE": "", "ACCESS_LOG_PATH": "", "ACCESS_LOG_FORMAT": ""}
	for k, v := range set {
		env[k] = v
	}
	var cfg Config
	var err error
	withEnv(t, env, func() { cfg, err = Load() })
	return cfg.AccessLog, err
}

func TestLoadAccessLog(t *testing.T) {
	for _, tc := range []struct {
		env  map[string]string
		want accesslog.Settings
	}{
		{nil, accesslog.Settings{Mode: "opt-in", Path: "stdout", Format: "text"}},
		{map[string]string{"ACCESS_LOG_MODE": "off"}, accesslog.Settings{Mode: "off", Path: "stdout", Format: "text"}},
		{map[string]string{"ACCESS_LOG_MODE": " ALL ", "ACCESS_LOG_FORMAT": "JSON"}, accesslog.Settings{Mode: "all", Path: "stdout", Format: "json"}},
		{map[string]string{"ACCESS_LOG_MODE": "opt-in", "ACCESS_LOG_PATH": "stderr"}, accesslog.Settings{Mode: "opt-in", Path: "stderr", Format: "text"}},
		{map[string]string{"ACCESS_LOG_PATH": "/dev/stdout"}, accesslog.Settings{Mode: "opt-in", Path: "/dev/stdout", Format: "text"}},
		{map[string]string{"ACCESS_LOG_PATH": "/var/log/envoy/access.log", "ACCESS_LOG_FORMAT": "text"}, accesslog.Settings{Mode: "opt-in", Path: "/var/log/envoy/access.log", Format: "text"}},
	} {
		got, err := loadAccessLogEnv(t, tc.env)
		if err != nil {
			t.Errorf("%v: %v", tc.env, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%v: got %+v, want %+v", tc.env, got, tc.want)
		}
	}
}

func TestLoadAccessLogErrors(t *testing.T) {
	for _, tc := range []struct {
		env     map[string]string
		wantErr string
	}{
		{map[string]string{"ACCESS_LOG_MODE": "on"}, `ACCESS_LOG_MODE: access log mode "on"`},
		{map[string]string{"ACCESS_LOG_MODE": "optin"}, "ACCESS_LOG_MODE"},
		{map[string]string{"ACCESS_LOG_PATH": "access.log"}, `ACCESS_LOG_PATH: access log path "access.log"`},
		{map[string]string{"ACCESS_LOG_PATH": "logs/access.log"}, "ACCESS_LOG_PATH"},
		{map[string]string{"ACCESS_LOG_FORMAT": "yaml"}, `ACCESS_LOG_FORMAT: access log format "yaml"`},
	} {
		if _, err := loadAccessLogEnv(t, tc.env); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%v: err=%v, want containing %q", tc.env, err, tc.wantErr)
		}
	}
}

func TestLoadTracing(t *testing.T) {
	load := func(set map[string]string) (Config, error) {
		env := map[string]string{"BASE_DOMAIN": "example.com", "TRACING_OTLP_ENDPOINT": "", "TRACING_OTLP_CLUSTER": "", "TRACING_SERVICE_NAME": "", "TRACING_SAMPLING": ""}
		for k, v := range set {
			env[k] = v
		}
		return LoadFrom(func(k string) string { return env[k] })
	}
	cfg, err := load(nil)
	if err != nil || cfg.Tracing != tracing.Defaults() || cfg.Tracing.Enabled() {
		t.Fatalf("default tracing = %+v, err=%v", cfg.Tracing, err)
	}
	cfg, err = load(map[string]string{"TRACING_OTLP_ENDPOINT": "otel-collector:4317", "TRACING_SERVICE_NAME": "edge", "TRACING_SAMPLING": "25"})
	if want := (tracing.Settings{Endpoint: "otel-collector:4317", ServiceName: "edge", Sampling: 25}); err != nil || cfg.Tracing != want {
		t.Fatalf("tracing = %+v, err=%v, want %+v", cfg.Tracing, err, want)
	}
	cfg, err = load(map[string]string{"TRACING_OTLP_CLUSTER": "otel_tls"})
	if want := (tracing.Settings{Cluster: "otel_tls", ServiceName: "envoy", Sampling: 100}); err != nil || cfg.Tracing != want {
		t.Fatalf("tracing = %+v, err=%v, want %+v", cfg.Tracing, err, want)
	}
	for _, tc := range []struct {
		env     map[string]string
		wantErr string
	}{
		{map[string]string{"TRACING_OTLP_ENDPOINT": "otel:4317", "TRACING_OTLP_CLUSTER": "otel"}, "both set"},
		{map[string]string{"TRACING_OTLP_ENDPOINT": "otel"}, "TRACING_OTLP_ENDPOINT: "},
		{map[string]string{"TRACING_OTLP_CLUSTER": "a b"}, "TRACING_OTLP_CLUSTER: "},
		{map[string]string{"TRACING_SAMPLING": "150"}, "TRACING_SAMPLING: "},
		{map[string]string{"TRACING_SAMPLING": "x"}, `TRACING_SAMPLING: "x"`},
	} {
		if _, err := load(tc.env); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%v: err=%v, want containing %q", tc.env, err, tc.wantErr)
		}
	}
}

func TestLoadXDSTLS(t *testing.T) {
	const cert, key, ca = "/tls/server.crt", "/tls/server.key", "/tls/ca.crt"
	tests := []struct {
		name          string
		cert, key, ca string
		wantMTLS      bool
		wantMissing   []string
	}{
		{name: "all unset is plaintext"},
		{name: "all set is mtls", cert: cert, key: key, ca: ca, wantMTLS: true},
		{name: "cert only", cert: cert, wantMissing: []string{"XDS_TLS_KEY_FILE", "XDS_TLS_CLIENT_CA_FILE"}},
		{name: "key only", key: key, wantMissing: []string{"XDS_TLS_CERT_FILE", "XDS_TLS_CLIENT_CA_FILE"}},
		{name: "ca only", ca: ca, wantMissing: []string{"XDS_TLS_CERT_FILE", "XDS_TLS_KEY_FILE"}},
		{name: "cert and key (no server-TLS-only mode)", cert: cert, key: key, wantMissing: []string{"XDS_TLS_CLIENT_CA_FILE"}},
		{name: "cert and ca", cert: cert, ca: ca, wantMissing: []string{"XDS_TLS_KEY_FILE"}},
		{name: "key and ca", key: key, ca: ca, wantMissing: []string{"XDS_TLS_CERT_FILE"}},
		{name: "blank counts as unset", cert: cert, key: "  ", ca: ca, wantMissing: []string{"XDS_TLS_KEY_FILE"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := map[string]string{"BASE_DOMAIN": "example.com", "XDS_TLS_CERT_FILE": tt.cert, "XDS_TLS_KEY_FILE": tt.key, "XDS_TLS_CLIENT_CA_FILE": tt.ca}
			withEnv(t, env, func() {
				cfg, err := Load()
				if len(tt.wantMissing) != 0 {
					if err == nil {
						t.Fatal("Load accepted a partial xDS mTLS configuration")
					}
					missing := err.Error()[strings.Index(err.Error(), " set but "):]
					for _, name := range []string{"XDS_TLS_CERT_FILE", "XDS_TLS_KEY_FILE", "XDS_TLS_CLIENT_CA_FILE"} {
						want := strings.Contains(strings.Join(tt.wantMissing, ","), name)
						if strings.Contains(missing, name) != want {
							t.Fatalf("err=%v: %s named as missing=%v, want %v", err, name, !want, want)
						}
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if cfg.XDSMTLS() != tt.wantMTLS {
					t.Fatalf("XDSMTLS()=%v, want %v", cfg.XDSMTLS(), tt.wantMTLS)
				}
				if tt.wantMTLS && (cfg.XDSTLSCertFile != cert || cfg.XDSTLSKeyFile != key || cfg.XDSTLSClientCAFile != ca) {
					t.Fatalf("files=%q %q %q", cfg.XDSTLSCertFile, cfg.XDSTLSKeyFile, cfg.XDSTLSClientCAFile)
				}
			})
		})
	}
}

func TestLoadMetrics(t *testing.T) {
	tests := []struct {
		name        string
		enabled     string
		port        string
		wantEnabled bool
		wantPort    uint32
		wantErr     string
	}{
		{name: "defaults", wantEnabled: false, wantPort: 9903},
		{name: "enabled", enabled: "true", wantEnabled: true, wantPort: 9903},
		{name: "enabled custom port", enabled: "1", port: "9100", wantEnabled: true, wantPort: 9100},
		{name: "explicitly disabled", enabled: "false", port: "9100", wantEnabled: false, wantPort: 9100},
		{name: "invalid bool", enabled: "yes please", wantErr: "METRICS_ENABLED"},
		{name: "invalid port", enabled: "true", port: "http", wantErr: "METRICS_PORT"},
		{name: "port out of range", port: "70000", wantErr: "METRICS_PORT"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withEnv(t, map[string]string{"BASE_DOMAIN": "example.com", "METRICS_ENABLED": tt.enabled, "METRICS_PORT": tt.port}, func() {
				cfg, err := Load()
				if tt.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
						t.Fatalf("err=%v, want containing %q", err, tt.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if cfg.MetricsEnabled != tt.wantEnabled || cfg.MetricsPort != tt.wantPort {
					t.Fatalf("MetricsEnabled=%v MetricsPort=%d, want %v %d", cfg.MetricsEnabled, cfg.MetricsPort, tt.wantEnabled, tt.wantPort)
				}
			})
		})
	}
}

func TestLoadEnvoyVersion(t *testing.T) {
	for value, want := range map[string]string{"": "", "1.37.0": "1.37.0", "v1.37.11": "1.37.11", " 1.38.2 ": "1.38.2"} {
		cfg, err := LoadFrom(func(k string) string {
			return map[string]string{"BASE_DOMAIN": "example.com", "ENVOY_VERSION": value}[k]
		})
		if err != nil || cfg.EnvoyVersion != want {
			t.Errorf("ENVOY_VERSION=%q: %q, %v; want %q", value, cfg.EnvoyVersion, err, want)
		}
	}
	for _, bad := range []string{"1.37", "v1.37-latest", "1.37.0-dev", "latest", "1.37.x", "01.37.0"} {
		_, err := LoadFrom(func(k string) string {
			return map[string]string{"BASE_DOMAIN": "example.com", "ENVOY_VERSION": bad}[k]
		})
		if err == nil || !strings.Contains(err.Error(), "ENVOY_VERSION") || !strings.Contains(err.Error(), "exact") {
			t.Errorf("ENVOY_VERSION=%q: %v", bad, err)
		}
	}
}
