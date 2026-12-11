package xds_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	tracev3 "github.com/envoyproxy/go-control-plane/envoy/config/trace/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	upstreamhttpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/tracing"
	"github.com/bryanpfremm/envoy-control-plane/internal/xds"
)

// TestEnvoyValidatesTracing renders the OpenTelemetry tracing of every
// HTTPS connection manager (default and an extra entrypoint) next to
// routers labeled .tracing=true, .tracing=false, .tracing.operationname
// only and unlabeled, and runs `envoy --mode validate` on it: with the
// generated collector cluster for a DNS and an IP endpoint
// (TRACING_OTLP_ENDPOINT), and with a TLS collector cluster added to the
// static bootstrap (TRACING_OTLP_CLUSTER). Each rendering with an unknown
// resource detector added to the tracer must fail, proving Envoy builds the
// tracer (validate mode does not check that its gRPC cluster exists). Same
// environment as TestEnvoyValidatesHTTPSStaticRoutes.
func TestEnvoyValidatesTracing(t *testing.T) {
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin == "" {
		t.Skip("ENVOY_BIN not set")
	}
	httpsPort := envPort(t, "ENVOY_VALIDATE_HTTPS_PORT", 18443)
	httpPort := envPort(t, "ENVOY_VALIDATE_HTTP_PORT", 18080)
	upstreamPort := envPort(t, "ENVOY_VALIDATE_UPSTREAM_PORT", 1)

	on, off := true, false
	route := func(name string, tc *model.TracingConfig) model.Route {
		return model.Route{
			Subdomain: name, RouterName: name, Source: model.SourceDocker, Tracing: tc,
			Endpoints: []model.Endpoint{{Address: "127.0.0.1", Port: upstreamPort}},
		}
	}
	internal := route("internal", &model.TracingConfig{Enabled: &on})
	internal.Entrypoints = []string{"internal"}
	routes := map[string]model.Route{
		"forced":   route("forced", &model.TracingConfig{Enabled: &on, OperationName: "forced-span"}),
		"quiet":    route("quiet", &model.TracingConfig{Enabled: &off}),
		"named":    route("named", &model.TracingConfig{OperationName: "named-span"}),
		"plain":    route("plain", nil),
		"internal": internal,
	}

	// otelTLSCluster is an operator's collector cluster in the bootstrap:
	// OTLP/gRPC over TLS.
	otelTLSCluster := func(b *bootstrapv3.Bootstrap) {
		tlsCtx, err := anypb.New(&tlsv3.UpstreamTlsContext{Sni: "otel.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		b.StaticResources.Clusters = append(b.StaticResources.Clusters, &clusterv3.Cluster{
			Name:                 "otel_tls",
			ConnectTimeout:       durationpb.New(time.Second),
			ClusterDiscoveryType: &clusterv3.Cluster_Type{Type: clusterv3.Cluster_STRICT_DNS},
			TypedExtensionProtocolOptions: map[string]*anypb.Any{
				"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": mustMarshal(t, &upstreamhttpv3.HttpProtocolOptions{
					UpstreamProtocolOptions: &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig_{ExplicitHttpConfig: &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig{
						ProtocolConfig: &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig_Http2ProtocolOptions{Http2ProtocolOptions: &corev3.Http2ProtocolOptions{}},
					}},
				}),
			},
			TransportSocket: &corev3.TransportSocket{Name: "envoy.transport_sockets.tls", ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: tlsCtx}},
			LoadAssignment: &endpointv3.ClusterLoadAssignment{
				ClusterName: "otel_tls",
				Endpoints: []*endpointv3.LocalityLbEndpoints{{LbEndpoints: []*endpointv3.LbEndpoint{{
					HostIdentifier: &endpointv3.LbEndpoint_Endpoint{Endpoint: &endpointv3.Endpoint{
						Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
							Address: "otel.example.com", PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: 4317},
						}}},
					}},
				}}}},
			},
		})
	}

	for _, tc := range []struct {
		name     string
		settings tracing.Settings
		mutate   func(*bootstrapv3.Bootstrap)
	}{
		{"endpoint_dns", tracing.Settings{Endpoint: "otel-collector:4317", ServiceName: "edge", Sampling: 12.5}, nil},
		{"endpoint_ipv4", tracing.Settings{Endpoint: "127.0.0.1:4317", ServiceName: "envoy", Sampling: 0}, nil},
		{"endpoint_ipv6", tracing.Settings{Endpoint: "[::1]:4317", ServiceName: "envoy", Sampling: 100}, nil},
		{"bootstrap_cluster", tracing.Settings{Cluster: "otel_tls", ServiceName: "edge", Sampling: 33.33}, otelTLSCluster},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if d := os.Getenv("ENVOY_VALIDATE_DIR"); d != "" {
				dir = filepath.Join(d, filepath.Base(t.Name()))
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			settings := tc.settings
			snap, err := xds.BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: routes}, xds.Config{
				BaseDomain: "example.com", HTTPPort: httpPort, HTTPSPort: httpsPort,
				CertSecretName: "cert", ACMESDSClusterName: "acme",
				HTTPEntrypoints: map[string]uint32{"internal": envPort(t, "ENVOY_VALIDATE_INTERNAL_PORT", 18444)},
				Tracing:         &settings,
			})
			if err != nil {
				t.Fatalf("BuildSnapshotForConfig: %v", err)
			}
			if out, err := envoyValidate(t, envoyBin, dir, snap, tc.mutate); err != nil {
				t.Fatalf("envoy rejected the tracing config: %v\n%s", err, out)
			}
			// An unregistered resource detector is only rejected while
			// Envoy builds the OpenTelemetry tracer: proves the provider is
			// actually loaded, not just parsed.
			badDetector := func(b *bootstrapv3.Bootstrap) {
				if tc.mutate != nil {
					tc.mutate(b)
				}
				eachAccessLogHCM(t, b, func(hcm *hcmv3.HttpConnectionManager) {
					if hcm.Tracing == nil {
						return
					}
					otel := &tracev3.OpenTelemetryConfig{}
					mustUnmarshal(t, hcm.Tracing.Provider.GetTypedConfig(), otel)
					otel.ResourceDetectors = []*corev3.TypedExtensionConfig{{Name: "bogus", TypedConfig: mustMarshal(t, &structpb.Struct{})}}
					hcm.Tracing.Provider.ConfigType = &tracev3.Tracing_Http_TypedConfig{TypedConfig: mustMarshal(t, otel)}
				})
			}
			if _, err := envoyValidate(t, envoyBin, dir, snap, badDetector); err == nil {
				t.Fatal("envoy accepted an unknown resource detector: the tracer is not actually validated")
			}
		})
	}
}
