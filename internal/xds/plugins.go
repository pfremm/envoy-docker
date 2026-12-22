package xds

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	mutationrulesv3 "github.com/envoyproxy/go-control-plane/envoy/config/common/mutation_rules/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	matchingv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/common/matching/v3"
	dynamicmodulesv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/dynamic_modules/v3"
	dynamicmodulefilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/dynamic_modules/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	headermutationv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/header_mutation/v3"
	wasmfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/wasm/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	upstreamhttpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	wasmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/wasm/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	cachetypes "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
)

// Every valid wasm plugin of the operator's catalog is installed once on
// every HTTPS listener, in its phase's slot of the fixed filter chain
// (buildHTTPSFilters), disabled. Envoy v1.37's wasm filter has no per-route
// config ("doesn't support virtual host or route specific configurations"),
// so, like grpc_web and oauth2, it is wrapped in a match_delegate filter
// (ExtensionWithMatcher) that routes enable with an empty
// ExtensionWithMatcherPerRoute. The catalog is operator config, so routers
// enabling or disabling a plugin only change RDS, never a Listener.
//
// A router's merged plugin config (the catalog default with its
// plugin.config label merged over it) cannot ride on a per-route filter
// config either, so it is written to the route's metadata:
// filter_metadata["envoy-control-plane.plugins"][<plugin name>] holds the
// JSON string. A plugin reads it with the proxy-wasm property
// ["xds", "route_metadata", "filter_metadata", "envoy-control-plane.plugins",
// <plugin name>] (its own name is the "plugin_name" property), falling back
// to its plugin configuration (the catalog default) when absent.
//
// Every valid dynamic_module plugin is installed exactly like a wasm plugin
// (match_delegate-wrapped, disabled, enabled per route by an empty
// ExtensionWithMatcherPerRoute), under its own filter prefix. The dynamic
// modules filter has a native per-route config (DynamicModuleFilterPerRoute),
// but it is deliberately not used: Envoy loads the module while parsing it,
// so a missing module, or a label-supplied config the module refuses, would
// get the whole route table (every router) rejected. The router's merged
// config goes to route metadata instead, under its own namespace:
// filter_metadata["envoy-control-plane.dynamic_modules"][<filter_name>]
// holds the JSON string. The key is the filter_name, not the plugin name,
// because a module knows the filter_name it was configured with, but never
// the catalog's plugin name (hence a namespace separate from the wasm one).
// A module reads it with the SDK's get_metadata_string(Route, namespace,
// filter_name), falling back to its filter config (the catalog default).
//
// Every valid ext_proc plugin is installed the same way, in its phase's
// slot, disabled, but directly: the ext_proc filter has a per-route config
// (ExtProcPerRoute), which enables it on a route and carries the router's
// effective processing mode (the catalog mode with its plugin.config
// processing_mode override applied). Its gRPC service gets an HTTP/2
// cluster, plugin_service__<plugin name>.
//
// A plugin's filter config is not inline in the listener: the listener's
// filter is a config_discovery reference (pluginHTTPFilter) and the config
// itself is an ECDS resource of the same name (pluginExtensionConfigs).
// The listener therefore only depends on a plugin's name, kind, phase and
// failure_mode; editing anything else (module, sha, config, vm_id, root_id,
// ext_proc timeouts, modes, mutation rules, service, a dynamic module's
// module, filter_name or envoy_version) only changes ECDS
// (and CDS for a new source or service host), so Envoy swaps the filter
// config in place without draining the listener.
//
// Everything above is about HTTP-layer plugins. A layer: network plugin is
// never an HTTPS listener filter (httpLayerPlugins): it is a network filter
// of the TCP routers enabling it (tcpplugins.go), with its own ECDS
// resource, and an HTTP router enabling one is rejected.
const (
	// pluginFilterPrefix + plugin name is a wasm plugin's HCM filter name,
	// extProcFilterPrefix + plugin name an ext_proc plugin's,
	// dynamicModuleFilterPrefix + plugin name a dynamic_module plugin's.
	pluginFilterPrefix        = "envoy.filters.http.wasm."
	extProcFilterPrefix       = "envoy.filters.http.ext_proc."
	dynamicModuleFilterPrefix = "envoy.filters.http.dynamic_modules."
	// wasmFilterBaseName and dynamicModuleFilterBaseName are the
	// extensions the match_delegate wrapper delegates to. A retried
	// plugin's ECDS resource names it <base> + ".retry-<attempt>"
	// (innerExtensionName).
	wasmFilterBaseName          = "envoy.filters.http.wasm"
	dynamicModuleFilterBaseName = "envoy.filters.http.dynamic_modules"
	// noopFilterName is the extension a wasm or dynamic_module plugin's
	// no-op default config delegates to.
	noopFilterName = "envoy.filters.http.header_mutation"
	// pluginMetadataNamespace is the route metadata namespace carrying the
	// routers' merged wasm plugin configs (keyed by plugin name), and
	// dynamicModuleMetadataNamespace the dynamic_module ones (keyed by
	// filter_name).
	pluginMetadataNamespace        = "envoy-control-plane.plugins"
	dynamicModuleMetadataNamespace = "envoy-control-plane.dynamic_modules"
	// pluginSourceClusterPrefix + plugin name is the cluster a remote
	// plugin's module is fetched through.
	pluginSourceClusterPrefix = "plugin_source__"
	// pluginServiceClusterPrefix + plugin name is an ext_proc plugin's
	// gRPC service cluster.
	pluginServiceClusterPrefix = "plugin_service__"
	// wasmRuntime is the Wasm runtime of every plugin VM.
	wasmRuntime = "envoy.wasm.runtime.v8"
	// pluginFetchBaseInterval and pluginFetchMaxInterval bound the backoff
	// between retries of a remote module fetch.
	pluginFetchBaseInterval = time.Second
	pluginFetchMaxInterval  = 10 * time.Second
)

func pluginFilterName(name string) string { return pluginFilterPrefix + name }

func extProcFilterName(name string) string { return extProcFilterPrefix + name }

func dynamicModuleFilterName(name string) string { return dynamicModuleFilterPrefix + name }

// pluginFilterNameFor is the HCM filter name of a plugin of kind.
func pluginFilterNameFor(kind, name string) string {
	switch kind {
	case plugins.KindExtProc:
		return extProcFilterName(name)
	case plugins.KindDynamicModule:
		return dynamicModuleFilterName(name)
	}
	return pluginFilterName(name)
}

func pluginSourceClusterName(name string) string { return pluginSourceClusterPrefix + name }

func pluginServiceClusterName(name string) string { return pluginServiceClusterPrefix + name }

// configuredPlugins returns every valid wasm, ext_proc and dynamic_module
// plugin of the catalog, of both layers, sorted by name (none without a
// catalog, or when it never loaded): each gets its ECDS resource (and
// source or service cluster). Only the HTTP-layer ones (httpLayerPlugins)
// are HTTPS listener filters; the network-layer ones are filters of the
// TCP routers enabling them (tcpplugins.go).
func configuredPlugins(cfg *plugins.Config) []plugins.Plugin {
	var out []plugins.Plugin
	for _, p := range cfg.Sorted() {
		switch p.Kind {
		case plugins.KindWasm, plugins.KindExtProc, plugins.KindDynamicModule:
			out = append(out, p)
		}
	}
	return out
}

// httpLayerPlugins returns the HTTP-layer plugins of plugs, in order.
func httpLayerPlugins(plugs []plugins.Plugin) []plugins.Plugin {
	var out []plugins.Plugin
	for _, p := range plugs {
		if !p.IsNetwork() {
			out = append(out, p)
		}
	}
	return out
}

// pluginHTTPFilters returns the (disabled) filters of the HTTP-layer
// plugins in phase, in name order.
func pluginHTTPFilters(plugs []plugins.Plugin, phase string) []*hcmv3.HttpFilter {
	var out []*hcmv3.HttpFilter
	for _, p := range plugs {
		if !p.IsNetwork() && p.Phase == phase {
			out = append(out, pluginHTTPFilter(p))
		}
	}
	return out
}

var (
	// wasmPluginTypeURL is the config type of the match_delegate-wrapped
	// (wasm and dynamic_module) plugins.
	wasmPluginTypeURL    = "type.googleapis.com/" + string(proto.MessageName(&matchingv3.ExtensionWithMatcher{}))
	extProcPluginTypeURL = "type.googleapis.com/" + string(proto.MessageName(&extprocv3.ExternalProcessor{}))
)

// pluginHTTPFilter is a plugin's HCM filter: disabled, its config
// discovered over ADS (ECDS) under the filter's own name, accepting only
// the plugin kind's config type. It depends on nothing but the plugin's
// name, kind, phase and failure_mode, so the listener stays byte-identical
// across every other catalog edit.
//
// apply_default_config_without_warming stays false: the listener warms
// until Envoy has the plugin's real config, so a new listener never serves
// a moment without the plugin. A failure_mode: open plugin has a no-op
// default_config, used when its first config is rejected or never
// arrives: its routes then pass through, as they would with the plugin
// failing open. A failure_mode: closed plugin has none on purpose: a filter
// without a usable config fails the routes enabling it with a 500 (and
// leaves every other route alone), where a no-op default would silently
// bypass a plugin the operator wants to fail closed.
func pluginHTTPFilter(p plugins.Plugin) *hcmv3.HttpFilter {
	src := &corev3.ExtensionConfigSource{
		ConfigSource: adsConfigSource(),
		TypeUrls:     []string{wasmPluginTypeURL},
	}
	if p.Kind == plugins.KindExtProc {
		src.TypeUrls = []string{extProcPluginTypeURL}
	}
	if p.FailureMode == plugins.FailOpen {
		src.DefaultConfig = mustAny(noopPluginConfig(p))
	}
	return &hcmv3.HttpFilter{
		Name:       pluginFilterNameFor(p.Kind, p.Name),
		ConfigType: &hcmv3.HttpFilter_ConfigDiscovery{ConfigDiscovery: src},
		Disabled:   true,
	}
}

// noopPluginConfig is a plugin's do-nothing config of its kind's type, its
// filter's default_config when it fails open. For wasm and dynamic_module
// (never loaded by it), the match_delegate
// wrapper around an empty header_mutation filter. For ext_proc, a processor
// that cannot affect traffic even when a route's ExtProcPerRoute turns
// processing on: observability mode (requests are never held for the
// processor), failure allowed, no immediate responses, every header
// mutation disallowed, headers skipped. It uses the plugin's service
// cluster (whose name only depends on the plugin's name) and no authority,
// so it stays independent of the service address.
func noopPluginConfig(p plugins.Plugin) proto.Message {
	if p.Kind == plugins.KindExtProc {
		return &extprocv3.ExternalProcessor{
			GrpcService: &corev3.GrpcService{TargetSpecifier: &corev3.GrpcService_EnvoyGrpc_{EnvoyGrpc: &corev3.GrpcService_EnvoyGrpc{
				ClusterName: pluginServiceClusterName(p.Name),
			}}},
			ObservabilityMode:        true,
			FailureModeAllow:         true,
			DisableImmediateResponse: true,
			MutationRules:            &mutationrulesv3.HeaderMutationRules{DisallowAll: wrapperspb.Bool(true)},
			ProcessingMode: &extprocv3.ProcessingMode{
				RequestHeaderMode:  extprocv3.ProcessingMode_SKIP,
				ResponseHeaderMode: extprocv3.ProcessingMode_SKIP,
			},
		}
	}
	return &matchingv3.ExtensionWithMatcher{
		ExtensionConfig: &corev3.TypedExtensionConfig{Name: noopFilterName, TypedConfig: mustAny(&headermutationv3.HeaderMutation{})},
	}
}

// pluginExtensionConfigs returns the ECDS resources of plugs, one per
// plugin, named like its HCM filter and sorted by that name. attempts
// holds each wasm and dynamic_module plugin's retry attempt (see
// PluginRetrier).
func pluginExtensionConfigs(plugs []plugins.Plugin, attempts map[string]int) []cachetypes.Resource {
	byName := map[string]*corev3.TypedExtensionConfig{}
	names := make([]string, 0, len(plugs))
	for _, p := range plugs {
		ec := pluginExtensionConfig(p, attempts[p.Name])
		byName[ec.Name] = ec
		names = append(names, ec.Name)
	}
	sort.Strings(names)
	out := make([]cachetypes.Resource, 0, len(names))
	for _, n := range names {
		out = append(out, byName[n])
	}
	return out
}

// pluginExtensionConfig is a plugin's ECDS resource: its filter config
// (what used to be inline in the listener). For a wasm or dynamic_module
// plugin, attempt > 0 renames the wrapped extension (innerExtensionName),
// only so the resource's bytes change: Envoy skips a resource whose hash it
// already saw, even one it rejected, so a retry of an unchanged config must
// not be byte-identical. Envoy resolves the extension by its type, so the
// name is informational. A network-layer plugin has no wrapper to rename
// (networkPluginExtensionConfig).
func pluginExtensionConfig(p plugins.Plugin, attempt int) *corev3.TypedExtensionConfig {
	if p.IsNetwork() {
		return networkPluginExtensionConfig(p, attempt)
	}
	name := pluginFilterNameFor(p.Kind, p.Name)
	switch p.Kind {
	case plugins.KindExtProc:
		return &corev3.TypedExtensionConfig{Name: name, TypedConfig: mustAny(extProcFilterConfig(p))}
	case plugins.KindDynamicModule:
		return &corev3.TypedExtensionConfig{Name: name, TypedConfig: mustAny(&matchingv3.ExtensionWithMatcher{
			ExtensionConfig: &corev3.TypedExtensionConfig{Name: innerExtensionName(dynamicModuleFilterBaseName, attempt), TypedConfig: mustAny(dynamicModuleFilterConfig(p))},
		})}
	}
	return &corev3.TypedExtensionConfig{Name: name, TypedConfig: mustAny(&matchingv3.ExtensionWithMatcher{
		ExtensionConfig: &corev3.TypedExtensionConfig{Name: innerExtensionName(wasmFilterBaseName, attempt), TypedConfig: mustAny(&wasmfilterv3.Wasm{Config: wasmPluginConfig(p, p.ConfigJSON())})},
	})}
}

// innerExtensionName is the match_delegate wrapper's extension name (base)
// at a retry attempt.
func innerExtensionName(base string, attempt int) string {
	if attempt <= 0 {
		return base
	}
	return fmt.Sprintf("%s.retry-%d", base, attempt)
}

// dynamicModuleFilterConfig is a dynamic_module plugin's filter config:
// the module Envoy loads (lib<module>.so, by name from its search path),
// the filter inside it, and the catalog's default config as a JSON string
// (google.protobuf.StringValue), which the module parses when Envoy
// creates the filter config (refusing it NACKs the update).
//
// Of DynamicModuleConfig, do_not_close and load_globally stay false and
// are not configurable. do_not_close would keep a library resident even
// once no config uses it: a module that failed Envoy's ABI check would then
// still be loaded on the next attempt, which finds it already loaded and
// skips the check. terminal_filter stays false too: a plugin never replaces
// the router.
func dynamicModuleFilterConfig(p plugins.Plugin) *dynamicmodulefilterv3.DynamicModuleFilter {
	d := p.DynamicModule
	return &dynamicmodulefilterv3.DynamicModuleFilter{
		DynamicModuleConfig: &dynamicmodulesv3.DynamicModuleConfig{Name: d.Module},
		FilterName:          d.FilterName,
		FilterConfig:        mustAny(wrapperspb.String(p.ConfigJSON())),
	}
}

// extProcFilterConfig is an ext_proc plugin's filter config. stat_prefix
// is the plugin name, so Envoy's per-plugin stats are
// http.<hcm stat prefix>.ext_proc.<plugin name>.*.
func extProcFilterConfig(p plugins.Plugin) *extprocv3.ExternalProcessor {
	e := p.ExtProc
	cfg := &extprocv3.ExternalProcessor{
		GrpcService: &corev3.GrpcService{TargetSpecifier: &corev3.GrpcService_EnvoyGrpc_{EnvoyGrpc: &corev3.GrpcService_EnvoyGrpc{
			ClusterName: pluginServiceClusterName(p.Name),
			Authority:   extProcAuthority(e.Service),
		}}},
		FailureModeAllow:         p.FailureMode == plugins.FailOpen,
		ProcessingMode:           extProcMode(e.Mode),
		MessageTimeout:           durationpb.New(e.MessageTimeout),
		StatPrefix:               p.Name,
		MutationRules:            extProcMutationRules(e.Mutations),
		DisableImmediateResponse: !e.Mutations.ImmediateResponse,
	}
	if e.MaxMessageTimeout > 0 {
		cfg.MaxMessageTimeout = durationpb.New(e.MaxMessageTimeout)
	}
	return cfg
}

// extProcAuthority is the :authority of the gRPC calls: the TLS server
// name, or the service host:port.
func extProcAuthority(s plugins.Service) string {
	if s.TLS {
		return s.ServerName
	}
	return s.Authority()
}

func extProcMode(m plugins.ProcessingMode) *extprocv3.ProcessingMode {
	header := func(v string) extprocv3.ProcessingMode_HeaderSendMode {
		if v == plugins.HeaderSkip {
			return extprocv3.ProcessingMode_SKIP
		}
		return extprocv3.ProcessingMode_SEND
	}
	body := func(v string) extprocv3.ProcessingMode_BodySendMode {
		switch v {
		case plugins.BodyBuffered:
			return extprocv3.ProcessingMode_BUFFERED
		case plugins.BodyStreamed:
			return extprocv3.ProcessingMode_STREAMED
		}
		return extprocv3.ProcessingMode_NONE
	}
	return &extprocv3.ProcessingMode{
		RequestHeaderMode:   header(m.RequestHeaders),
		ResponseHeaderMode:  header(m.ResponseHeaders),
		RequestBodyMode:     body(m.RequestBody),
		ResponseBodyMode:    body(m.ResponseBody),
		RequestTrailerMode:  extprocv3.ProcessingMode_SKIP,
		ResponseTrailerMode: extprocv3.ProcessingMode_SKIP,
	}
}

func extProcMutationRules(m plugins.MutationRules) *mutationrulesv3.HeaderMutationRules {
	r := &mutationrulesv3.HeaderMutationRules{
		DisallowAll:     wrapperspb.Bool(!m.Headers),
		AllowAllRouting: wrapperspb.Bool(m.RoutingHeaders),
		AllowEnvoy:      wrapperspb.Bool(m.EnvoyHeaders),
		DisallowIsError: wrapperspb.Bool(m.RejectDisallowed),
	}
	if m.Allow != "" {
		r.AllowExpression = &matcherv3.RegexMatcher{Regex: m.Allow}
	}
	if m.Deny != "" {
		r.DisallowExpression = &matcherv3.RegexMatcher{Regex: m.Deny}
	}
	return r
}

// wasmPluginConfig is a wasm plugin's PluginConfig, the same for the HTTP
// and the network wasm filter, with configuration as its plugin
// configuration string. PluginConfig.name is the plugin name, so Envoy's
// per-plugin stats are wasm.<plugin name>.* (vm_reload, vm_reload_failure,
// ...).
func wasmPluginConfig(p plugins.Plugin, configuration string) *wasmv3.PluginConfig {
	policy := wasmv3.FailurePolicy_FAIL_CLOSED
	if p.FailureMode == plugins.FailOpen {
		policy = wasmv3.FailurePolicy_FAIL_OPEN
	}
	return &wasmv3.PluginConfig{
		Name:          p.Name,
		RootId:        p.RootID,
		Configuration: mustAny(wrapperspb.String(configuration)),
		FailurePolicy: policy,
		Vm: &wasmv3.PluginConfig_VmConfig{VmConfig: &wasmv3.VmConfig{
			VmId:    p.VMID,
			Runtime: wasmRuntime,
			Code:    pluginCode(p),
			// Over ECDS the listener is already initialized, so Envoy
			// never fetches a remote module it does not have: without this
			// it would ACK the config and silently run without the plugin,
			// even failing closed. With it, Envoy NACKs the config ("Unable
			// to create Wasm plugin <name>"), keeps the previous one
			// serving and fetches the module into its code cache in the
			// background; PluginRetrier then re-sends the config.
			NackOnCodeCacheMiss: p.Source.IsRemote(),
		}},
	}
}

// pluginCode is where Envoy loads a plugin's module from: a local file, or
// a remote URL fetched through the plugin's source cluster, verified
// against its sha256. The retry policy (source.retries) only applies when
// Envoy fetches the module while a listener initializes, which an ECDS
// update never does (see wasmPluginConfig).
func pluginCode(p plugins.Plugin) *corev3.AsyncDataSource {
	s := p.Source
	if !s.IsRemote() {
		return &corev3.AsyncDataSource{Specifier: &corev3.AsyncDataSource_Local{Local: &corev3.DataSource{
			Specifier: &corev3.DataSource_Filename{Filename: s.Path},
		}}}
	}
	return &corev3.AsyncDataSource{Specifier: &corev3.AsyncDataSource_Remote{Remote: &corev3.RemoteDataSource{
		HttpUri: &corev3.HttpUri{
			Uri:              s.URL,
			HttpUpstreamType: &corev3.HttpUri_Cluster{Cluster: pluginSourceClusterName(p.Name)},
			Timeout:          durationpb.New(s.Timeout),
		},
		Sha256: s.SHA256,
		RetryPolicy: &corev3.RetryPolicy{
			RetryBackOff: &corev3.BackoffStrategy{
				BaseInterval: durationpb.New(pluginFetchBaseInterval),
				MaxInterval:  durationpb.New(pluginFetchMaxInterval),
			},
			NumRetries: wrapperspb.UInt32(s.Retries),
		},
	}}}
}

// pluginClusters returns the source clusters of the remote wasm plugins and
// the service clusters of the ext_proc plugins, in name order (a
// dynamic_module plugin needs none).
func pluginClusters(plugs []plugins.Plugin) []*clusterv3.Cluster {
	var out []*clusterv3.Cluster
	for _, p := range plugs {
		if p.ExtProc != nil {
			out = append(out, extProcCluster(p))
			continue
		}
		if p.Kind != plugins.KindWasm || !p.Source.IsRemote() {
			continue
		}
		out = append(out, buildAuthCluster(pluginSourceClusterName(p.Name), &authService{
			address:    p.Source.Authority(),
			serverName: p.Source.Host,
			useTLS:     p.Source.TLS,
		}))
	}
	return out
}

// extProcCluster is an ext_proc plugin's gRPC service cluster: HTTP/2,
// with TLS (ALPN h2, SNI and SAN pinned to the server name) when
// configured.
func extProcCluster(p plugins.Plugin) *clusterv3.Cluster {
	s := p.ExtProc.Service
	c := buildAuthCluster(pluginServiceClusterName(p.Name), &authService{
		address:    s.Authority(),
		serverName: s.ServerName,
		useTLS:     s.TLS,
	})
	c.TypedExtensionProtocolOptions = map[string]*anypb.Any{
		httpProtocolOptionsName: mustAny(&upstreamhttpv3.HttpProtocolOptions{
			UpstreamProtocolOptions: &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig_{ExplicitHttpConfig: &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig{
				ProtocolConfig: &upstreamhttpv3.HttpProtocolOptions_ExplicitHttpConfig_Http2ProtocolOptions{Http2ProtocolOptions: &corev3.Http2ProtocolOptions{}},
			}},
		}),
	}
	if c.TransportSocket != nil {
		tlsCtx := &tlsv3.UpstreamTlsContext{}
		if err := c.TransportSocket.GetTypedConfig().UnmarshalTo(tlsCtx); err != nil {
			panic(fmt.Sprintf("xds: ext_proc cluster TLS context: %v", err))
		}
		if tlsCtx.CommonTlsContext == nil {
			tlsCtx.CommonTlsContext = &tlsv3.CommonTlsContext{}
		}
		tlsCtx.CommonTlsContext.AlpnProtocols = []string{"h2"}
		c.TransportSocket.ConfigType = &corev3.TransportSocket_TypedConfig{TypedConfig: mustAny(tlsCtx)}
	}
	return c
}

// filterPluginRoutes rejects (only) the routers whose plugin middlewares
// cannot be honored: PLUGINS_CONFIG_PATH unset, the catalog never loaded, or
// a plugin that is not declared, invalid, a network-layer plugin, or whose
// merged config does not build. A rejected router is dropped rather than served without its
// plugin, so a misconfiguration fails closed. Accepted routers get their
// plugin middlewares' ResolvedConfig filled in (on copies: the input
// routes and their middleware slices are not modified).
func filterPluginRoutes(routes map[string]model.Route, cfg Config, logger *slog.Logger) (map[string]model.Route, map[string]error) {
	out := make(map[string]model.Route, len(routes))
	why := map[string]error{}
	for _, key := range sortedSubdomains(routes) {
		route := routes[key]
		resolved, err := resolveRoutePlugins(route.Middlewares, cfg.Plugins)
		if err != nil {
			if logger != nil {
				logger.Warn("skipping router: plugin cannot be applied",
					"source", route.Source, "router", route.RouterName, "subdomain", route.Subdomain, "origin", route.Origin, "error", err)
			}
			why[key] = err
			continue
		}
		if resolved != nil {
			route.Middlewares = resolved
		}
		out[key] = route
	}
	return out, why
}

// resolveRoutePlugins returns a copy of chain with every plugin middleware
// resolved against the catalog, nil when chain has no plugin middleware.
func resolveRoutePlugins(chain []model.Middleware, cat *plugins.Config) ([]model.Middleware, error) {
	var out []model.Middleware
	// filterNames maps the chain's dynamic modules' filter_names to their
	// plugin.
	var filterNames map[string]string
	for i, m := range chain {
		if m.Plugin == nil {
			continue
		}
		p, err := cat.Lookup(m.Plugin.Name)
		if err != nil {
			return nil, fmt.Errorf("middleware %q: %w", m.Name, err)
		}
		if p.IsNetwork() {
			return nil, fmt.Errorf("middleware %q: plugin %q is a network-layer plugin (layer: %s in the catalog): it runs on TCP connections, so only TCP routers can enable it, through an envoy.tcp.middlewares.<name>.plugin.name middleware; an HTTP router needs a catalog entry with layer: %s (the default)",
				m.Name, p.Name, plugins.LayerNetwork, plugins.LayerHTTP)
		}
		pm := *m.Plugin
		pm.ResolvedKind = p.Kind
		if d := p.DynamicModule; d != nil {
			// Two dynamic modules with the same filter_name would read
			// each other's config from the same route metadata key.
			if other, ok := filterNames[d.FilterName]; ok && other != p.Name {
				return nil, fmt.Errorf("middleware %q: plugins %q and %q are both dynamic modules with filter_name %q, so their route configs would share the route metadata key %s/%s; enable only one of them on this router, or give one another filter_name in the catalog",
					m.Name, other, p.Name, d.FilterName, dynamicModuleMetadataNamespace, d.FilterName)
			}
			if filterNames == nil {
				filterNames = map[string]string{}
			}
			filterNames[d.FilterName] = p.Name
			pm.ResolvedFilterName = d.FilterName
		}
		if p.Kind == plugins.KindExtProc {
			mode, err := p.RouteProcessingMode(m.Plugin.Config)
			if err != nil {
				return nil, fmt.Errorf("middleware %q plugin.config: %w", m.Name, err)
			}
			pm.ResolvedConfig, pm.BuffersBody = mode.ResolvedJSON(), mode.BuffersBody()
		} else {
			merged, err := p.MergedConfigJSON(m.Plugin.Config)
			if err != nil {
				return nil, fmt.Errorf("middleware %q plugin.config: %w", m.Name, err)
			}
			pm.ResolvedConfig = merged
		}
		if out == nil {
			out = append([]model.Middleware(nil), chain...)
		}
		out[i].Plugin = &pm
	}
	return out, nil
}

// applyRoutePlugin enables a resolved plugin middleware on a generated
// route: a wasm or dynamic_module plugin with its merged config written to
// the route metadata, an ext_proc plugin with its processing mode in its
// per-route config.
func applyRoutePlugin(er *routev3.Route, pm *model.PluginMiddleware) error {
	if er.TypedPerFilterConfig == nil {
		er.TypedPerFilterConfig = map[string]*anypb.Any{}
	}
	if pm.ResolvedKind == plugins.KindExtProc {
		mode, err := plugins.ResolvedProcessingMode(pm.ResolvedConfig)
		if err != nil {
			return fmt.Errorf("plugin %q: %w", pm.Name, err)
		}
		er.TypedPerFilterConfig[extProcFilterName(pm.Name)] = mustAny(&extprocv3.ExtProcPerRoute{
			Override: &extprocv3.ExtProcPerRoute_Overrides{Overrides: &extprocv3.ExtProcOverrides{ProcessingMode: extProcMode(mode)}},
		})
		return nil
	}
	namespace, key := pluginMetadataNamespace, pm.Name
	if pm.ResolvedKind == plugins.KindDynamicModule {
		if pm.ResolvedFilterName == "" {
			return fmt.Errorf("plugin %q: dynamic module has no resolved filter_name", pm.Name)
		}
		er.TypedPerFilterConfig[dynamicModuleFilterName(pm.Name)] = matchDelegateRouteEnable()
		namespace, key = dynamicModuleMetadataNamespace, pm.ResolvedFilterName
	} else {
		er.TypedPerFilterConfig[pluginFilterName(pm.Name)] = matchDelegateRouteEnable()
	}
	if pm.ResolvedConfig == "" {
		return nil
	}
	if er.Metadata == nil {
		er.Metadata = &corev3.Metadata{}
	}
	if er.Metadata.FilterMetadata == nil {
		er.Metadata.FilterMetadata = map[string]*structpb.Struct{}
	}
	st := er.Metadata.FilterMetadata[namespace]
	if st == nil {
		st = &structpb.Struct{Fields: map[string]*structpb.Value{}}
		er.Metadata.FilterMetadata[namespace] = st
	}
	st.Fields[key] = structpb.NewStringValue(pm.ResolvedConfig)
	return nil
}

// resetRoutePlugins removes what applyRoutePlugin wrote, so a recompiled
// route never keeps a stale plugin enable.
func resetRoutePlugins(er *routev3.Route) {
	for name := range er.TypedPerFilterConfig {
		if strings.HasPrefix(name, pluginFilterPrefix) || strings.HasPrefix(name, extProcFilterPrefix) || strings.HasPrefix(name, dynamicModuleFilterPrefix) {
			delete(er.TypedPerFilterConfig, name)
		}
	}
	if er.Metadata != nil {
		delete(er.Metadata.FilterMetadata, pluginMetadataNamespace)
		delete(er.Metadata.FilterMetadata, dynamicModuleMetadataNamespace)
	}
}

// PluginUsage counts, per plugin name, the routers in routes (typically a
// build's published routers) whose middleware chain enables it.
func PluginUsage(routes map[string]model.Route) map[string]int {
	out := map[string]int{}
	for _, r := range routes {
		for _, m := range r.Middlewares {
			if m.Plugin != nil {
				out[m.Plugin.Name]++
			}
		}
	}
	return out
}
