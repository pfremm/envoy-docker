package xds_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	filev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/file/v3"
	celv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/filters/cel/v3"
	streamv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/stream/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/bryanpfremm/envoy-control-plane/internal/accesslog"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/xds"
)

// TestEnvoyValidatesAccessLog renders the access log of every HTTP
// connection manager (HTTPS listeners of the default and an extra
// entrypoint, the plain-HTTP redirect listener) in the all and opt-in modes,
// text and JSON, to stdout and to a file, next to routers labeled
// .accesslog=true, .accesslog=false and unlabeled, and runs
// `envoy --mode validate` on each (Envoy also creates the log file, so the
// file variant proves the path is usable). A rendering with a broken CEL expression
// and one with an unknown format command must fail, proving both are
// actually checked. Same environment as TestEnvoyValidatesHTTPSStaticRoutes.
func TestEnvoyValidatesAccessLog(t *testing.T) {
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin == "" {
		t.Skip("ENVOY_BIN not set")
	}
	httpsPort := envPort(t, "ENVOY_VALIDATE_HTTPS_PORT", 18443)
	httpPort := envPort(t, "ENVOY_VALIDATE_HTTP_PORT", 18080)
	upstreamPort := envPort(t, "ENVOY_VALIDATE_UPSTREAM_PORT", 1)

	on, off := true, false
	route := func(name string, v *bool) model.Route {
		return model.Route{
			Subdomain: name, RouterName: name, Source: model.SourceDocker, AccessLog: v,
			Endpoints: []model.Endpoint{{Address: "127.0.0.1", Port: upstreamPort}},
		}
	}
	internal := route("internal", &on)
	internal.Entrypoints = []string{"internal"}

	for _, mode := range []string{accesslog.ModeAll, accesslog.ModeOptIn} {
		for _, format := range []string{accesslog.FormatText, accesslog.FormatJSON} {
			for _, dest := range []string{"stdout", "file"} {
				t.Run(fmt.Sprintf("%s_%s_%s", mode, format, dest), func(t *testing.T) {
					dir := t.TempDir()
					if d := os.Getenv("ENVOY_VALIDATE_DIR"); d != "" {
						dir = filepath.Join(d, filepath.Base(t.Name()))
						if err := os.MkdirAll(dir, 0o755); err != nil {
							t.Fatal(err)
						}
					}
					// Envoy opens (creates) the file when it loads the
					// listener and rejects the config when its directory
					// does not exist.
					path := accesslog.PathStdout
					if dest == "file" {
						path = filepath.Join(dir, "access.log")
					}
					settings := accesslog.Settings{Mode: mode, Path: path, Format: format}
					snap, err := xds.BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: map[string]model.Route{
						"on":       route("on", &on),
						"off":      route("off", &off),
						"plain":    route("plain", nil),
						"internal": internal,
					}}, xds.Config{
						BaseDomain: "example.com", HTTPPort: httpPort, HTTPSPort: httpsPort,
						CertSecretName: "cert", ACMESDSClusterName: "acme",
						HTTPEntrypoints: map[string]uint32{"internal": envPort(t, "ENVOY_VALIDATE_INTERNAL_PORT", 18444)},
						AccessLog:       &settings,
					})
					if err != nil {
						t.Fatalf("BuildSnapshotForConfig: %v", err)
					}
					var logged int
					count := func(b *bootstrapv3.Bootstrap) {
						logged = 0
						eachAccessLogHCM(t, b, func(hcm *hcmv3.HttpConnectionManager) { logged += len(hcm.AccessLog) })
					}
					if out, err := envoyValidate(t, envoyBin, dir, snap, count); err != nil {
						t.Fatalf("envoy rejected the access log config: %v\n%s", err, out)
					}
					if logged != 3 {
						t.Fatalf("%d access logs across the HTTP connection managers, want 3", logged)
					}

					badExpr := func(b *bootstrapv3.Bootstrap) {
						eachAccessLogHCM(t, b, func(hcm *hcmv3.HttpConnectionManager) {
							for _, al := range hcm.AccessLog {
								al.GetFilter().GetExtensionFilter().ConfigType = &accesslogv3.ExtensionFilter_TypedConfig{
									TypedConfig: mustMarshal(t, &celv3.ExpressionFilter{Expression: "xds.route_metadata =="}),
								}
							}
						})
					}
					if _, err := envoyValidate(t, envoyBin, dir, snap, badExpr); err == nil {
						t.Fatal("envoy accepted a broken CEL expression: the access log filter is not actually validated")
					}
					badFormat := func(b *bootstrapv3.Bootstrap) {
						eachAccessLogHCM(t, b, func(hcm *hcmv3.HttpConnectionManager) {
							for _, al := range hcm.AccessLog {
								breakFormat(t, al)
							}
						})
					}
					if _, err := envoyValidate(t, envoyBin, dir, snap, badFormat); err == nil {
						t.Fatal("envoy accepted an unknown format command: the access log format is not actually validated")
					}
				})
			}
		}
	}
}

// eachAccessLogHCM calls fn with every HTTP connection manager of the
// bootstrap and writes back what fn changed.
func eachAccessLogHCM(t *testing.T, b *bootstrapv3.Bootstrap, fn func(*hcmv3.HttpConnectionManager)) {
	t.Helper()
	for _, l := range b.StaticResources.Listeners {
		for _, fc := range l.FilterChains {
			for _, f := range fc.Filters {
				if !f.GetTypedConfig().MessageIs(&hcmv3.HttpConnectionManager{}) {
					continue
				}
				hcm := &hcmv3.HttpConnectionManager{}
				mustUnmarshal(t, f.GetTypedConfig(), hcm)
				fn(hcm)
				f.ConfigType = &listenerv3.Filter_TypedConfig{TypedConfig: mustMarshal(t, hcm)}
			}
		}
	}
}

// breakFormat appends an unknown command to the access log's format.
func breakFormat(t *testing.T, al *accesslogv3.AccessLog) {
	t.Helper()
	var format *corev3.SubstitutionFormatString
	switch {
	case al.GetTypedConfig().MessageIs(&streamv3.StdoutAccessLog{}):
		s := &streamv3.StdoutAccessLog{}
		mustUnmarshal(t, al.GetTypedConfig(), s)
		format = s.GetLogFormat()
		defer func() { al.ConfigType = &accesslogv3.AccessLog_TypedConfig{TypedConfig: mustMarshal(t, s)} }()
	case al.GetTypedConfig().MessageIs(&filev3.FileAccessLog{}):
		f := &filev3.FileAccessLog{}
		mustUnmarshal(t, al.GetTypedConfig(), f)
		format = f.GetLogFormat()
		defer func() { al.ConfigType = &accesslogv3.AccessLog_TypedConfig{TypedConfig: mustMarshal(t, f)} }()
	default:
		t.Fatalf("unexpected access logger %s", al.GetTypedConfig().GetTypeUrl())
	}
	if js := format.GetJsonFormat(); js != nil {
		js.Fields["bogus"] = structpb.NewStringValue("%NOT_A_COMMAND%")
	} else {
		src := format.GetTextFormatSource()
		src.Specifier = &corev3.DataSource_InlineString{InlineString: src.GetInlineString() + "%NOT_A_COMMAND%\n"}
	}
}
