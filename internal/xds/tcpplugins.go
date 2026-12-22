package xds

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	dynamicmodulesv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/dynamic_modules/v3"
	setfilterstatecommonv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/common/set_filter_state/v3"
	netdynamicmodulev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/dynamic_modules/v3"
	netrbacv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/rbac/v3"
	netsetfilterstatev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/set_filter_state/v3"
	netwasmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/wasm/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
)

// Network-layer (layer: network) wasm and dynamic_module plugins run as
// network filters of the TCP routers enabling them, in the order of the
// router's middlewares label, before its tcp_proxy. Envoy has no network
// match_delegate filter, so a network plugin cannot be installed once and
// enabled per router the way the HTTP plugins are: it is in the filter
// chain of exactly the routers using it, and nowhere else.
//
// As for the HTTP plugins, the filter is a config_discovery reference
// (pluginNetworkFilter) to an ECDS resource of the same name holding the
// plugin's config (networkPluginExtensionConfig): one per valid network
// catalog entry, always emitted, shared by every router. The ECDS resource
// only ever holds operator config (the catalog): when Envoy refuses a
// plugin's ECDS config it also refuses every later update of the listeners
// referencing it, so a container label must never be able to get one
// refused. A router's plugin.config therefore travels as connection filter
// state instead (tcpFilterStateFilter), set by a set_filter_state filter
// placed first in the router's chain, and only for the routers that have
// one: a router without plugin.config labels has no such filter, so a
// catalog config edit only changes ECDS, never the listener.
//
// A filter chain's bytes depend only on its router: adding, removing or
// editing a plugin middleware of one TCP router changes that router's
// filter chain, and Envoy updates a listener in place when only its filter
// chains change, draining only the changed chain's connections.
const (
	// networkWasmFilterPrefix + plugin name is a network wasm plugin's
	// filter (and ECDS resource) name, networkDynamicModuleFilterPrefix +
	// plugin name a network dynamic module's.
	networkWasmFilterPrefix          = "envoy.filters.network.wasm."
	networkDynamicModuleFilterPrefix = "envoy.filters.network.dynamic_modules."
	// setFilterStateFilterName is the network filter that sets the routers'
	// merged plugin configs as connection filter state.
	setFilterStateFilterName = "envoy.filters.network.set_filter_state"
	// wasmFilterStatePrefix + plugin name is the filter state key of a
	// router's merged network wasm plugin config, and
	// dynamicModuleFilterStatePrefix + filter_name a dynamic module's (a
	// module knows its filter_name, never the catalog's plugin name).
	wasmFilterStatePrefix          = pluginMetadataNamespace + "."
	dynamicModuleFilterStatePrefix = dynamicModuleMetadataNamespace + "."
	// filterStateStringFactory makes the filter state value a plain string
	// object, which wasm reads with the ["filter_state", <key>] property
	// and a dynamic module with the SDK's filter state getter.
	filterStateStringFactory = "envoy.string"
	// maxConfigPadding bounds the whitespace a retry appends to a network
	// plugin's configuration string.
	maxConfigPadding = 64
)

var (
	networkWasmTypeURL          = "type.googleapis.com/" + string(proto.MessageName(&netwasmv3.Wasm{}))
	networkDynamicModuleTypeURL = "type.googleapis.com/" + string(proto.MessageName(&netdynamicmodulev3.DynamicModuleNetworkFilter{}))
	networkRBACTypeURL          = "type.googleapis.com/" + string(proto.MessageName(&netrbacv3.RBAC{}))
)

// networkPluginFilterName is a network plugin's filter and ECDS resource
// name.
func networkPluginFilterName(kind, name string) string {
	if kind == plugins.KindDynamicModule {
		return networkDynamicModuleFilterPrefix + name
	}
	return networkWasmFilterPrefix + name
}

// networkFilterStateKey is the filter state key of a router's merged config
// for the resolved plugin middleware pm.
func networkFilterStateKey(pm *model.PluginMiddleware) string {
	if pm.ResolvedKind == plugins.KindDynamicModule {
		return dynamicModuleFilterStatePrefix + pm.ResolvedFilterName
	}
	return wasmFilterStatePrefix + pm.Name
}

// pluginNetworkFilter is a network plugin's filter in a TCP router's chain:
// its config discovered over ADS (ECDS) under the filter's own name. It
// depends on nothing but the plugin's name, kind and failure_mode.
//
// apply_default_config_without_warming stays false: the listener warms
// until Envoy has the plugin's real config. A failure_mode: open plugin has
// a no-op default_config (an RBAC filter without rules, which allows every
// connection), used when its first config is rejected or never arrives:
// its connections then pass through, as they would with the plugin failing
// open. A failure_mode: closed plugin has none on purpose: a chain whose
// filter has no usable config closes its new connections (counted in
// listener.<address>.network_extension_config_missing), where a no-op
// default would silently bypass a plugin the operator wants to fail closed.
func pluginNetworkFilter(p plugins.Plugin) *listenerv3.Filter {
	src := &corev3.ExtensionConfigSource{
		ConfigSource: adsConfigSource(),
		TypeUrls:     []string{networkWasmTypeURL},
	}
	if p.Kind == plugins.KindDynamicModule {
		src.TypeUrls = []string{networkDynamicModuleTypeURL}
	}
	if p.FailureMode == plugins.FailOpen {
		src.TypeUrls = append(src.TypeUrls, networkRBACTypeURL)
		src.DefaultConfig = mustAny(noopNetworkPluginConfig(p))
	}
	return &listenerv3.Filter{
		Name:       networkPluginFilterName(p.Kind, p.Name),
		ConfigType: &listenerv3.Filter_ConfigDiscovery{ConfigDiscovery: src},
	}
}

// noopNetworkPluginConfig is a network plugin's do-nothing config: an RBAC
// network filter without rules. It is also what the static validation
// bootstrap runs in a dynamic module's place.
func noopNetworkPluginConfig(p plugins.Plugin) *netrbacv3.RBAC {
	return &netrbacv3.RBAC{StatPrefix: "plugin_noop_" + p.Name}
}

// networkPluginExtensionConfig is a network plugin's ECDS resource: the
// network wasm filter with the same PluginConfig as an HTTP wasm plugin, or
// the network dynamic modules filter, with the catalog's default config.
//
// A retry (attempt > 0) appends attempt % 64 spaces to the configuration
// string: Envoy skips an ECDS resource whose typed_config hash equals the
// last one it saw (the resource name is not part of that hash), and there
// is no wrapper extension to rename as for the HTTP plugins. Trailing
// whitespace after a JSON object changes the hash and nothing else.
//
// Of the dynamic module's settings, terminal_filter stays false (a plugin
// never replaces the tcp_proxy), and do_not_close and load_globally stay
// false for the reasons given in dynamicModuleFilterConfig.
func networkPluginExtensionConfig(p plugins.Plugin, attempt int) *corev3.TypedExtensionConfig {
	configuration := p.ConfigJSON()
	if attempt > 0 {
		configuration += strings.Repeat(" ", attempt%maxConfigPadding)
	}
	name := networkPluginFilterName(p.Kind, p.Name)
	if d := p.DynamicModule; d != nil {
		return &corev3.TypedExtensionConfig{Name: name, TypedConfig: mustAny(&netdynamicmodulev3.DynamicModuleNetworkFilter{
			DynamicModuleConfig: &dynamicmodulesv3.DynamicModuleConfig{Name: d.Module},
			FilterName:          d.FilterName,
			FilterConfig:        mustAny(wrapperspb.String(configuration)),
		})}
	}
	return &corev3.TypedExtensionConfig{Name: name, TypedConfig: mustAny(&netwasmv3.Wasm{Config: wasmPluginConfig(p, configuration)})}
}

// filterTCPPluginRouters rejects (only) the TCP routers whose middlewares
// cannot be honored, recording each in report (kind tcp_router): a
// middleware name without a definition (invalid_reference), an invalid
// chain (invalid_label), or a plugin that cannot be applied (plugin):
// PLUGINS_CONFIG_PATH unset, the catalog never loaded, a plugin that is not
// declared, invalid, an HTTP-layer plugin, or whose merged config does not
// build. A rejected router is dropped rather than served without its
// plugin, so a misconfiguration fails closed. The kept routers have their
// plugin middlewares resolved (on copies: routers is not modified).
func filterTCPPluginRouters(tcpCfg model.TCPConfiguration, cat *plugins.Config, logger *slog.Logger, report *routerReport) map[string]model.TCPRouter {
	out := make(map[string]model.TCPRouter, len(tcpCfg.Routers))
	names := make([]string, 0, len(tcpCfg.Routers))
	for name := range tcpCfg.Routers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		r := tcpCfg.Routers[name]
		reason, err := resolveTCPRouter(&r, tcpCfg.Middlewares, cat)
		if err != nil {
			if logger != nil {
				logger.Warn("skipping tcp router: middlewares cannot be applied", "router", name, "origin", r.Origin, "error", err)
			}
			report.reject(model.Rejection{Source: string(metrics.SourceDocker), Origin: r.Origin, Kind: model.KindTCPRouter, Name: name, Reason: string(reason), Message: err.Error()})
			continue
		}
		out[name] = r
	}
	return out
}

// resolveTCPRouter resolves r's middlewares in place (r.Middlewares from
// defs when only the names are set, then every plugin against cat),
// returning the rejection reason class with the error.
func resolveTCPRouter(r *model.TCPRouter, defs map[string]model.Middleware, cat *plugins.Config) (metrics.Reason, error) {
	if len(r.Middlewares) == 0 && len(r.MiddlewareNames) > 0 {
		chain := make([]model.Middleware, 0, len(r.MiddlewareNames))
		for _, mn := range r.MiddlewareNames {
			def, ok := defs[mn]
			if !ok {
				return metrics.ReasonInvalidReference, fmt.Errorf("references unknown tcp middleware %q", mn)
			}
			chain = append(chain, def)
		}
		r.Middlewares = chain
	}
	if len(r.Middlewares) == 0 {
		return "", nil
	}
	if err := model.ValidateTCPMiddlewareChain(r.Middlewares); err != nil {
		return metrics.ReasonInvalidLabel, err
	}
	resolved, err := resolveTCPRouterPlugins(r.Middlewares, cat)
	if err != nil {
		return metrics.ReasonPlugin, err
	}
	r.Middlewares = resolved
	return "", nil
}

// resolveTCPRouterPlugins returns a copy of chain (plugin middlewares only)
// with every plugin resolved against the catalog. ResolvedConfig is the
// merged config (catalog default + plugin.config as a merge patch), only
// for a middleware with a plugin.config label: only those routers get
// filter state.
func resolveTCPRouterPlugins(chain []model.Middleware, cat *plugins.Config) ([]model.Middleware, error) {
	out := append([]model.Middleware(nil), chain...)
	// filterNames maps the chain's dynamic modules' filter_names to their
	// plugin.
	filterNames := map[string]string{}
	for i, m := range chain {
		p, err := cat.Lookup(m.Plugin.Name)
		if err != nil {
			return nil, fmt.Errorf("middleware %q: %w", m.Name, err)
		}
		if !p.IsNetwork() {
			return nil, fmt.Errorf("middleware %q: plugin %q is an HTTP-layer plugin (layer: %s in the catalog): it runs in the HTTPS filter chain, so only HTTP routers can enable it, through an envoy.http.middlewares.<name>.plugin.name middleware; a TCP router needs a catalog entry with layer: %s",
				m.Name, p.Name, p.Layer, plugins.LayerNetwork)
		}
		pm := *m.Plugin
		pm.ResolvedKind = p.Kind
		if d := p.DynamicModule; d != nil {
			// Two dynamic modules with the same filter_name would read
			// each other's config from the same filter state key.
			if other, ok := filterNames[d.FilterName]; ok && other != p.Name {
				return nil, fmt.Errorf("middleware %q: plugins %q and %q are both dynamic modules with filter_name %q, so their router configs would share the filter state key %s%s; enable only one of them on this router, or give one another filter_name in the catalog",
					m.Name, other, p.Name, d.FilterName, dynamicModuleFilterStatePrefix, d.FilterName)
			}
			filterNames[d.FilterName] = p.Name
			pm.ResolvedFilterName = d.FilterName
		}
		merged, err := p.MergedConfigJSON(m.Plugin.Config)
		if err != nil {
			return nil, fmt.Errorf("middleware %q plugin.config: %w", m.Name, err)
		}
		if strings.TrimSpace(m.Plugin.Config) != "" {
			pm.ResolvedConfig = merged
		}
		out[i].Plugin = &pm
	}
	return out, nil
}

// tcpPluginFilters returns the network filters a TCP router's resolved
// plugin middlewares put before its tcp_proxy: the set_filter_state filter
// when any of them has a router config, then each plugin's filter in the
// middlewares' order. None for a router without middlewares.
func tcpPluginFilters(r model.TCPRouter, cat *plugins.Config) ([]*listenerv3.Filter, error) {
	if len(r.Middlewares) == 0 {
		return nil, nil
	}
	var out []*listenerv3.Filter
	if fs := tcpFilterStateFilter(r.Middlewares); fs != nil {
		out = append(out, fs)
	}
	for _, m := range r.Middlewares {
		if m.Plugin == nil || m.Plugin.ResolvedKind == "" {
			return nil, fmt.Errorf("middleware %q is not a resolved plugin middleware", m.Name)
		}
		p, err := cat.Lookup(m.Plugin.Name)
		if err != nil {
			return nil, fmt.Errorf("middleware %q: %w", m.Name, err)
		}
		out = append(out, pluginNetworkFilter(p))
	}
	return out, nil
}

// tcpFilterStateFilter is the set_filter_state filter carrying chain's
// router configs (nil when no middleware has one): on every new connection
// it sets each config as a read-only string under its plugin's filter state
// key, not shared with the upstream connection. It runs first in the chain,
// so the value is set before any plugin sees the connection; a plugin
// without a value falls back to its plugin configuration (the catalog
// default).
func tcpFilterStateFilter(chain []model.Middleware) *listenerv3.Filter {
	var values []*setfilterstatecommonv3.FilterStateValue
	for _, m := range chain {
		pm := m.Plugin
		if pm == nil || pm.ResolvedConfig == "" {
			continue
		}
		values = append(values, &setfilterstatecommonv3.FilterStateValue{
			Key:        &setfilterstatecommonv3.FilterStateValue_ObjectKey{ObjectKey: networkFilterStateKey(pm)},
			FactoryKey: filterStateStringFactory,
			Value: &setfilterstatecommonv3.FilterStateValue_FormatString{FormatString: &corev3.SubstitutionFormatString{
				Format: &corev3.SubstitutionFormatString_TextFormatSource{TextFormatSource: &corev3.DataSource{
					Specifier: &corev3.DataSource_InlineString{InlineString: filterStateFormat(pm.ResolvedConfig)},
				}},
			}},
			ReadOnly:           true,
			SharedWithUpstream: setfilterstatecommonv3.FilterStateValue_NONE,
		})
	}
	if len(values) == 0 {
		return nil
	}
	return &listenerv3.Filter{
		Name:       setFilterStateFilterName,
		ConfigType: &listenerv3.Filter_TypedConfig{TypedConfig: mustAny(&netsetfilterstatev3.Config{OnNewConnection: values})},
	}
}

// filterStateFormat makes a canonical JSON config (plugins.canonicalJSON
// output: one line, no raw control characters) safe as an Envoy format
// string, whose only special character is '%': it starts a command such as
// %ENVIRONMENT(HOME)% (which would leak the Envoy process's environment
// into the plugin's config) and an unknown or unterminated one gets the
// listener rejected. In JSON a '%' can only occur inside a string, where
// the escape \u0025 means the same character, so replacing every '%' by it
// keeps the JSON value identical while no '%' ever reaches Envoy. A
// backslash before a '%' cannot form another escape: the JSON text \\%
// (an escaped backslash, then '%') becomes \\\u0025.
func filterStateFormat(configJSON string) string {
	return strings.ReplaceAll(configJSON, "%", `\u0025`)
}

// TCPPluginUsage counts, per plugin name, the TCP routers of routers named
// in published (typically a build's served TCP routers) whose middlewares
// enable it.
func TCPPluginUsage(routers map[string]model.TCPRouter, published []string) map[string]int {
	out := map[string]int{}
	for _, name := range published {
		for _, m := range routers[name].Middlewares {
			if m.Plugin != nil {
				out[m.Plugin.Name]++
			}
		}
	}
	return out
}
