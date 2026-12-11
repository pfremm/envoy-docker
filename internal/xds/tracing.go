package xds

import (
	"fmt"
	"log/slog"
	"math"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	tracev3 "github.com/envoyproxy/go-control-plane/envoy/config/trace/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	upstreamhttpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/tracing"
)

const (
	openTelemetryTracerName = "envoy.tracers.opentelemetry"
	httpProtocolOptionsName = "envoy.extensions.upstreams.http.v3.HttpProtocolOptions"
)

// tracing returns the operator's tracing settings (the defaults, tracing
// off, when the caller set none).
func (cfg Config) tracing() (tracing.Settings, error) {
	if cfg.Tracing == nil {
		return tracing.Defaults(), nil
	}
	if err := cfg.Tracing.Validate(); err != nil {
		return tracing.Settings{}, fmt.Errorf("tracing settings: %w", err)
	}
	return *cfg.Tracing, nil
}

// hcmTracing returns the tracing of every generated HTTPS connection
// manager, or nil when tracing is off: Envoy's OpenTelemetry tracer
// exporting over gRPC to the collector cluster, with the operator's default
// random sampling. Client and overall sampling stay at Envoy's 100%
// defaults. Like the access log it depends only on the operator's settings,
// so a router's .tracing labels change only RDS, never a listener.
//
// The tracer continues an incoming W3C traceparent (Envoy's span becomes its
// child, keeping the client's sampled flag) and injects traceparent into the
// upstream request; the connection manager's default generate_request_id
// keeps an x-request-id on every request.
func hcmTracing(s tracing.Settings) *hcmv3.HttpConnectionManager_Tracing {
	if !s.Enabled() {
		return nil
	}
	return &hcmv3.HttpConnectionManager_Tracing{
		Provider: &tracev3.Tracing_Http{
			Name: openTelemetryTracerName,
			ConfigType: &tracev3.Tracing_Http_TypedConfig{TypedConfig: mustAny(&tracev3.OpenTelemetryConfig{
				GrpcService: &corev3.GrpcService{TargetSpecifier: &corev3.GrpcService_EnvoyGrpc_{
					EnvoyGrpc: &corev3.GrpcService_EnvoyGrpc{ClusterName: s.CollectorCluster()},
				}},
				ServiceName: s.ServiceName,
			})},
		},
		RandomSampling: &typev3.Percent{Value: s.Sampling},
	}
}

// collectorCluster returns the generated cluster of the OTLP/gRPC collector
// (TRACING_OTLP_ENDPOINT), or nil when the collector is not configured by
// endpoint. It speaks plaintext HTTP/2; the host is resolved by DNS
// (STRICT_DNS) unless it is an IP literal (STATIC). A collector reached over
// TLS is configured as a bootstrap cluster instead (TRACING_OTLP_CLUSTER).
func collectorCluster(s tracing.Settings) *clusterv3.Cluster {
	if !s.GeneratesCluster() {
		return nil
	}
	host, port, err := tracing.SplitEndpoint(s.Endpoint)
	if err != nil {
		// Validated by cfg.tracing.
		panic(fmt.Sprintf("xds: collector endpoint: %v", err))
	}
	discovery := clusterv3.Cluster_STRICT_DNS
	if tracing.IsIP(host) {
		discovery = clusterv3.Cluster_STATIC
	}
	return &clusterv3.Cluster{
		Name:                 tracing.CollectorClusterName,
		ConnectTimeout:       durationpb.New(time.Second),
		ClusterDiscoveryType: &clusterv3.Cluster_Type{Type: discovery},
		LbPolicy:             clusterv3.Cluster_ROUND_ROBIN,
		TypedExtensionProtocolOptions: map[string]*anypb.Any{
			httpProtocolOptionsName: mustAny(&upstreamhttpv3.HttpProtocolOptions{
				UpstreamProtocolOptions: &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig_{ExplicitHttpConfig: &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig{
					ProtocolConfig: &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig_Http2ProtocolOptions{Http2ProtocolOptions: &corev3.Http2ProtocolOptions{}},
				}},
			}),
		},
		LoadAssignment: &endpointv3.ClusterLoadAssignment{
			ClusterName: tracing.CollectorClusterName,
			Endpoints: []*endpointv3.LocalityLbEndpoints{{LbEndpoints: []*endpointv3.LbEndpoint{{
				HostIdentifier: &endpointv3.LbEndpoint_Endpoint{Endpoint: &endpointv3.Endpoint{
					Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
						Address:       host,
						PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: port},
					}}},
				}},
			}}}},
		},
	}
}

// reserveCollectorCluster drops every route whose cluster name is the
// generated collector cluster's (tracing.CollectorClusterName) while that
// cluster is generated. Subdomains are free-form label values, so no
// cluster name is unreachable by construction; rejecting the router keeps a
// label from hijacking (or colliding with, and so wedging) the collector
// cluster. It also returns why each dropped route (by key) was dropped.
func reserveCollectorCluster(routes map[string]model.Route, s tracing.Settings, logger *slog.Logger) (map[string]model.Route, map[string]error) {
	if !s.GeneratesCluster() {
		return routes, nil
	}
	out := make(map[string]model.Route, len(routes))
	why := map[string]error{}
	for _, key := range sortedSubdomains(routes) {
		route := routes[key]
		if route.ClusterName() == tracing.CollectorClusterName {
			if logger != nil {
				logger.Warn("skipping router: its cluster name is reserved for the tracing collector",
					"router", route.RouterName, "subdomain", route.Subdomain, "origin", route.Origin)
			}
			why[key] = fmt.Errorf("cluster name %q is reserved for the tracing collector (TRACING_OTLP_ENDPOINT)", tracing.CollectorClusterName)
			continue
		}
		out[key] = route
	}
	return out, why
}

// routeTracing is the Route.Tracing of a router's .tracing hooks, or nil
// when it sets none.
//
// A route-level Tracing replaces the connection manager's client, random
// and overall sampling, and Envoy defaults every field the route leaves
// unset to 100%, not to the connection manager's value:
//
//   - .tracing=true forces tracing for the route whatever TRACING_SAMPLING
//     is: client, random and overall sampling 100%.
//   - .tracing=false disables it: all three 0%.
//   - .tracing.operationname alone only names the span. It carries no
//     sampling here; while tracing is on, inheritRouteSampling gives it
//     the operator's default random sampling, so naming the span does not
//     make the route traced at 100%.
//
// Either way the operation, when set, is the span name (it takes precedence
// over the route decorator). Without a tracing provider (TRACING_* unset)
// Envoy ignores all of it.
//
// The sampling only decides requests that start a trace: Envoy's
// OpenTelemetry tracer continues an incoming W3C traceparent with the
// client's sampled flag, whatever the route says.
func routeTracing(tc *model.TracingConfig) *routev3.Tracing {
	if tc == nil {
		return nil
	}
	tr := &routev3.Tracing{Operation: tc.OperationName}
	switch {
	case tc.Enabled == nil:
	case *tc.Enabled:
		tr.ClientSampling, tr.RandomSampling, tr.OverallSampling = percentOf(100), percentOf(100), percentOf(100)
	default:
		tr.ClientSampling, tr.RandomSampling, tr.OverallSampling = percentOf(0), percentOf(0), percentOf(0)
	}
	return tr
}

// inheritRouteSampling gives every route of rcs whose Tracing sets no
// sampling (a router with only .tracing.operationname) the operator's
// default random sampling, which Envoy would otherwise replace with 100%
// (see routeTracing). Client and overall sampling stay unset, at 100% like
// the connection manager's. It does nothing while tracing is off, so the
// route configs are then exactly what the labels alone produce.
func inheritRouteSampling(rcs []*routev3.RouteConfiguration, s tracing.Settings) {
	if !s.Enabled() {
		return
	}
	for _, rc := range rcs {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				tr := r.Tracing
				if tr != nil && tr.ClientSampling == nil && tr.RandomSampling == nil && tr.OverallSampling == nil {
					tr.RandomSampling = samplingPercent(s.Sampling)
				}
			}
		}
	}
}

func percentOf(n uint32) *typev3.FractionalPercent {
	return &typev3.FractionalPercent{Numerator: n, Denominator: typev3.FractionalPercent_HUNDRED}
}

// samplingPercent is a TRACING_SAMPLING percentage as a FractionalPercent
// with the precision Envoy gives the connection manager's Percent (rounded
// to 0.01%, per ten thousand).
func samplingPercent(p float64) *typev3.FractionalPercent {
	return &typev3.FractionalPercent{Numerator: uint32(math.Round(p * 100)), Denominator: typev3.FractionalPercent_TEN_THOUSAND}
}
