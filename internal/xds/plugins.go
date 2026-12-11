package xds

import (
	"fmt"
	"log/slog"
	"strings"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	wasmfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/wasm/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	wasmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/wasm/v3"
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
// (matchDelegateHTTPFilter) that routes enable with an empty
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
const (
	// pluginFilterPrefix + plugin name is a plugin's HCM filter name.
	pluginFilterPrefix = "envoy.filters.http.wasm."
	// wasmFilterBaseName is the extension the match_delegate wrapper
	// delegates to.
	wasmFilterBaseName = "envoy.filters.http.wasm"
	// pluginMetadataNamespace is the route metadata namespace carrying the
	// routers' merged plugin configs.
	pluginMetadataNamespace = "envoy-control-plane.plugins"
	// pluginSourceClusterPrefix + plugin name is the cluster a remote
	// plugin's module is fetched through.
	pluginSourceClusterPrefix = "plugin_source__"
	// wasmRuntime is the Wasm runtime of every plugin VM.
	wasmRuntime = "envoy.wasm.runtime.v8"
	// pluginFetchBaseInterval and pluginFetchMaxInterval bound the backoff
	// between retries of a remote module fetch.
	pluginFetchBaseInterval = time.Second
	pluginFetchMaxInterval  = 10 * time.Second
)

func pluginFilterName(name string) string { return pluginFilterPrefix + name }

func pluginSourceClusterName(name string) string { return pluginSourceClusterPrefix + name }

// configuredPlugins returns every valid wasm plugin of the catalog, sorted
// by name (none without a catalog, or when it never loaded).
func configuredPlugins(cfg *plugins.Config) []plugins.Plugin {
	var out []plugins.Plugin
	for _, p := range cfg.Sorted() {
		if p.Kind == plugins.KindWasm {
			out = append(out, p)
		}
	}
	return out
}

// pluginHTTPFilters returns the (disabled) filters of the plugins in phase,
// in name order.
func pluginHTTPFilters(plugs []plugins.Plugin, phase string) []*hcmv3.HttpFilter {
	var out []*hcmv3.HttpFilter
	for _, p := range plugs {
		if p.Phase == phase {
			out = append(out, matchDelegateHTTPFilter(pluginFilterName(p.Name), wasmFilterBaseName, wasmFilterConfig(p)))
		}
	}
	return out
}

// wasmFilterConfig is a plugin's wasm filter config. PluginConfig.name is
// the plugin name, so Envoy's per-plugin stats are wasm.<plugin name>.*
// (vm_reload, vm_reload_failure, ...).
func wasmFilterConfig(p plugins.Plugin) *wasmfilterv3.Wasm {
	policy := wasmv3.FailurePolicy_FAIL_CLOSED
	if p.FailureMode == plugins.FailOpen {
		policy = wasmv3.FailurePolicy_FAIL_OPEN
	}
	return &wasmfilterv3.Wasm{Config: &wasmv3.PluginConfig{
		Name:          p.Name,
		RootId:        p.RootID,
		Configuration: mustAny(wrapperspb.String(p.ConfigJSON())),
		FailurePolicy: policy,
		Vm: &wasmv3.PluginConfig_VmConfig{VmConfig: &wasmv3.VmConfig{
			VmId:    p.VMID,
			Runtime: wasmRuntime,
			Code:    pluginCode(p),
		}},
	}}
}

// pluginCode is where Envoy loads a plugin's module from: a local file, or
// a remote URL fetched through the plugin's source cluster, verified
// against its sha256 and retried with backoff.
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

// pluginClusters returns the source clusters of the remote plugins, in name
// order.
func pluginClusters(plugs []plugins.Plugin) []*clusterv3.Cluster {
	var out []*clusterv3.Cluster
	for _, p := range plugs {
		if !p.Source.IsRemote() {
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

// filterPluginRoutes rejects (only) the routers whose plugin middlewares
// cannot be honored: PLUGINS_CONFIG_PATH unset, the catalog never loaded, or
// a plugin that is not declared, invalid, or whose merged config does not
// build. A rejected router is dropped rather than served without its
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
	for i, m := range chain {
		if m.Plugin == nil {
			continue
		}
		p, err := cat.Lookup(m.Plugin.Name)
		if err != nil {
			return nil, fmt.Errorf("middleware %q: %w", m.Name, err)
		}
		merged, err := p.MergedConfigJSON(m.Plugin.Config)
		if err != nil {
			return nil, fmt.Errorf("middleware %q plugin.config: %w", m.Name, err)
		}
		if out == nil {
			out = append([]model.Middleware(nil), chain...)
		}
		pm := *m.Plugin
		pm.ResolvedConfig = merged
		out[i].Plugin = &pm
	}
	return out, nil
}

// applyRoutePlugin enables a resolved plugin middleware on a generated
// route and writes its merged config to the route metadata.
func applyRoutePlugin(er *routev3.Route, pm *model.PluginMiddleware) {
	if er.TypedPerFilterConfig == nil {
		er.TypedPerFilterConfig = map[string]*anypb.Any{}
	}
	er.TypedPerFilterConfig[pluginFilterName(pm.Name)] = matchDelegateRouteEnable()
	if pm.ResolvedConfig == "" {
		return
	}
	if er.Metadata == nil {
		er.Metadata = &corev3.Metadata{}
	}
	if er.Metadata.FilterMetadata == nil {
		er.Metadata.FilterMetadata = map[string]*structpb.Struct{}
	}
	st := er.Metadata.FilterMetadata[pluginMetadataNamespace]
	if st == nil {
		st = &structpb.Struct{Fields: map[string]*structpb.Value{}}
		er.Metadata.FilterMetadata[pluginMetadataNamespace] = st
	}
	st.Fields[pm.Name] = structpb.NewStringValue(pm.ResolvedConfig)
}

// resetRoutePlugins removes what applyRoutePlugin wrote, so a recompiled
// route never keeps a stale plugin enable.
func resetRoutePlugins(er *routev3.Route) {
	for name := range er.TypedPerFilterConfig {
		if strings.HasPrefix(name, pluginFilterPrefix) {
			delete(er.TypedPerFilterConfig, name)
		}
	}
	if er.Metadata != nil {
		delete(er.Metadata.FilterMetadata, pluginMetadataNamespace)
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
