package xds

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	setfilterstatecommonv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/common/set_filter_state/v3"
	netdynamicmodulev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/dynamic_modules/v3"
	netrbacv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/rbac/v3"
	netsetfilterstatev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/set_filter_state/v3"
	netwasmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/wasm/v3"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/envoyproxy/go-control-plane/pkg/wellknown"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
)

// jsonPercentEscape is the JSON escape filterStateFormat puts in place of
// every '%'.
const jsonPercentEscape = "\\" + "u0025"

const tcpPluginCatalog = `plugins:
  - {name: hdr, kind: wasm, source: {path: /p/hdr.wasm}}
  - {name: tcpw, kind: wasm, layer: network, source: {path: /p/tcp.wasm}, config: {tag: default}}
  - {name: tcpw-open, kind: wasm, layer: network, failure_mode: open, vm_id: hdr, source: {path: /p/hdr.wasm}}
  - name: tcpw-remote
    kind: wasm
    layer: network
    source: {url: "https://plugins.example.com/t.wasm", sha256: 1111111111111111111111111111111111111111111111111111111111111111}
  - {name: tcpd, kind: dynamic_module, layer: network, module: tcpstats, envoy_version: "1.37.0", config: {tag: native}}
  - {name: tcpd-twin, kind: dynamic_module, layer: network, failure_mode: open, module: tcpstats, filter_name: tcpd, envoy_version: "1.37.0"}
`

func tcpCatalog(t *testing.T, catalog string) *plugins.Config {
	t.Helper()
	c := plugins.Parse("/etc/plugins.yaml", []byte(catalog), plugins.Options{EnvoyVersion: "1.37.0"})
	if c.LoadErr != nil || len(c.Invalid) > 0 {
		t.Fatalf("catalog: %v %v", c.LoadErr, c.Invalid)
	}
	return c
}

// tcpPluginRouter is a TCP router on the websecure entrypoint (passthrough
// for sni, raw catch-all when sni is "") enabling plugs.
func tcpPluginRouter(name, sni string, plugs ...model.PluginMiddleware) model.TCPRouter {
	r := model.TCPRouter{Name: name, Rule: hostSNI("*"), RuleExpr: "HostSNI(`*`)", ServiceName: "db", Origin: "c/" + name}
	if sni != "" {
		r.Rule, r.RuleExpr, r.TLSPassthrough = hostSNI(sni), "HostSNI(`"+sni+"`)", true
	}
	for i := range plugs {
		p := plugs[i]
		r.MiddlewareNames = append(r.MiddlewareNames, name+"-"+p.Name)
		r.Middlewares = append(r.Middlewares, model.Middleware{Name: name + "-" + p.Name, Plugin: &p})
	}
	return r
}

func tcpPluginConfig(routers ...model.TCPRouter) model.TCPConfiguration {
	cfg := model.TCPConfiguration{
		Routers:  map[string]model.TCPRouter{},
		Services: map[string]model.TCPService{"db": {Name: "db", Endpoints: []model.Endpoint{{Address: "10.0.0.9", Port: 5432}}}},
	}
	for _, r := range routers {
		cfg.Routers[r.Name] = r
	}
	return cfg
}

func buildTCPPlugins(t *testing.T, cat *plugins.Config, routes map[string]model.Route, tcp model.TCPConfiguration, attempts map[string]int) (cachev3.ResourceSnapshot, *recordingRouters) {
	t.Helper()
	cfg := baseTCPCfg()
	cfg.Plugins, cfg.PluginAttempts = cat, attempts
	obs := &recordingRouters{RouterCounts: &metrics.RouterCounts{}}
	cfg.Routers = obs
	snap, err := BuildSnapshotForConfigWithTCP("1", model.HTTPConfiguration{Routes: routes}, tcp, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return snap, obs
}

// tcpChain returns the filter chain of router in listener ep.
func tcpChain(t *testing.T, snap cachev3.ResourceSnapshot, ep, router string) *listenerv3.FilterChain {
	t.Helper()
	l, ok := snap.GetResources(resourcev3.ListenerType)[tcpListenerNamePrefix+ep].(*listenerv3.Listener)
	if !ok {
		t.Fatalf("no listener %s", tcpListenerNamePrefix+ep)
	}
	for _, fc := range l.FilterChains {
		if fc.Name == "tcp_router__"+router {
			return fc
		}
	}
	t.Fatalf("no chain for %s in %s", router, l.Name)
	return nil
}

func chainFilterNames(fc *listenerv3.FilterChain) []string {
	var out []string
	for _, f := range fc.Filters {
		out = append(out, f.Name)
	}
	return out
}

func filterStateValues(t *testing.T, f *listenerv3.Filter) []*setfilterstatecommonv3.FilterStateValue {
	t.Helper()
	cfg := &netsetfilterstatev3.Config{}
	if err := f.GetTypedConfig().UnmarshalTo(cfg); err != nil {
		t.Fatal(err)
	}
	return cfg.OnNewConnection
}

// TestTCPPluginChainShapeAndOrder: a router's chain is set_filter_state
// (only for the middlewares with a plugin.config), then the plugins in the
// label's order, then the tcp_proxy; a router without middlewares keeps
// the tcp_proxy alone.
func TestTCPPluginChainShapeAndOrder(t *testing.T) {
	cat := tcpCatalog(t, tcpPluginCatalog)
	snap, obs := buildTCPPlugins(t, cat, nil, tcpPluginConfig(
		tcpPluginRouter("a", "a.example.com", model.PluginMiddleware{Name: "tcpd", Config: `{"tag":"a"}`}, model.PluginMiddleware{Name: "tcpw-open"}, model.PluginMiddleware{Name: "tcpw", Config: `{"x":{"y":1}}`}),
		tcpPluginRouter("b", "b.example.com", model.PluginMiddleware{Name: "tcpw"}),
		tcpPluginRouter("plain", ""),
	), nil)
	if len(obs.records) > 0 {
		t.Fatalf("rejections: %v", obs.records)
	}
	a := tcpChain(t, snap, "websecure", "a")
	if got, want := chainFilterNames(a), []string{setFilterStateFilterName, "envoy.filters.network.dynamic_modules.tcpd", "envoy.filters.network.wasm.tcpw-open", "envoy.filters.network.wasm.tcpw", wellknown.TCPProxy}; !reflect.DeepEqual(got, want) {
		t.Errorf("chain a = %v, want %v", got, want)
	}
	values := filterStateValues(t, a.Filters[0])
	if len(values) != 2 {
		t.Fatalf("filter state values %v", values)
	}
	for i, want := range []struct{ key, value string }{
		{"envoy-control-plane.dynamic_modules.tcpd", `{"tag":"a"}`},
		{"envoy-control-plane.plugins.tcpw", `{"tag":"default","x":{"y":1}}`},
	} {
		v := values[i]
		if v.GetObjectKey() != want.key || v.GetFormatString().GetTextFormatSource().GetInlineString() != want.value ||
			v.FactoryKey != "envoy.string" || !v.ReadOnly || v.SharedWithUpstream != setfilterstatecommonv3.FilterStateValue_NONE || v.SkipIfEmpty {
			t.Errorf("value %d = %v, want %s=%s", i, v, want.key, want.value)
		}
	}

	// failure_mode closed: no default config; open: the RBAC no-op, whose
	// type is accepted too. Never applied without warming.
	for _, tc := range []struct {
		filter   int
		typeURLs []string
		open     bool
	}{
		{1, []string{networkDynamicModuleTypeURL}, false},
		{2, []string{networkWasmTypeURL, networkRBACTypeURL}, true},
		{3, []string{networkWasmTypeURL}, false},
	} {
		src := a.Filters[tc.filter].GetConfigDiscovery()
		if src == nil || !proto.Equal(src.ConfigSource, adsConfigSource()) || !reflect.DeepEqual(src.TypeUrls, tc.typeURLs) || src.ApplyDefaultConfigWithoutWarming {
			t.Errorf("filter %d discovery = %v", tc.filter, src)
			continue
		}
		if !tc.open {
			if src.DefaultConfig != nil {
				t.Errorf("filter %d (closed) has a default config", tc.filter)
			}
			continue
		}
		rbac := &netrbacv3.RBAC{}
		if err := src.DefaultConfig.UnmarshalTo(rbac); err != nil || rbac.Rules != nil || rbac.StatPrefix != "plugin_noop_tcpw-open" {
			t.Errorf("filter %d default = %v (%v)", tc.filter, rbac, err)
		}
	}

	if got := chainFilterNames(tcpChain(t, snap, "websecure", "b")); !reflect.DeepEqual(got, []string{"envoy.filters.network.wasm.tcpw", wellknown.TCPProxy}) {
		t.Errorf("chain b (no plugin.config) = %v", got)
	}
	plain := tcpChain(t, snap, "websecure", "plain")
	if got := chainFilterNames(plain); !reflect.DeepEqual(got, []string{wellknown.TCPProxy}) {
		t.Errorf("chain plain = %v", got)
	}
	// The HTTPS listener has no network plugin filter.
	https := resourceBytes(t, snap, resourcev3.ListenerType)[httpsListenerName]
	if strings.Contains(string(https), "envoy.filters.network.wasm") || strings.Contains(string(https), "envoy.filters.network.dynamic_modules") {
		t.Error("network plugin in the HTTPS listener")
	}
}

// TestTCPPluginsWithoutMiddlewaresKeepTodaysChain: a router without
// middlewares has exactly the chain it had before network plugins
// existed, whatever the catalog holds.
func TestTCPPluginsWithoutMiddlewaresKeepTodaysChain(t *testing.T) {
	tcp := tcpPluginConfig(tcpPluginRouter("plain", ""), tcpPluginRouter("tls", "x.example.com"))
	without, _ := buildTCPPlugins(t, tcpCatalog(t, "plugins:\n  - {name: hdr, kind: wasm, source: {path: /p/hdr.wasm}}\n"), nil, tcp, nil)
	with, _ := buildTCPPlugins(t, tcpCatalog(t, tcpPluginCatalog), nil, tcp, nil)
	if got := changedResources(resourceBytes(t, without, resourcev3.ListenerType), resourceBytes(t, with, resourcev3.ListenerType)); len(got) > 0 {
		t.Errorf("listeners changed by a catalog of network plugins: %v", got)
	}
}

// TestNetworkPluginsLeaveHTTPUntouched: adding network entries to a
// catalog changes no HTTP listener, route or HTTP plugin ECDS resource.
func TestNetworkPluginsLeaveHTTPUntouched(t *testing.T) {
	routes := map[string]model.Route{"app": pluginRoute("app", model.PluginMiddleware{Name: "hdr", Config: `{"v":1}`})}
	httpOnly := tcpCatalog(t, "plugins:\n  - {name: hdr, kind: wasm, source: {path: /p/hdr.wasm}}\n")
	a, _ := buildTCPPlugins(t, httpOnly, routes, model.TCPConfiguration{}, nil)
	b, _ := buildTCPPlugins(t, tcpCatalog(t, tcpPluginCatalog), routes, model.TCPConfiguration{}, nil)
	for _, typ := range []string{resourcev3.ListenerType, resourcev3.RouteType} {
		if got := changedResources(resourceBytes(t, a, typ), resourceBytes(t, b, typ)); len(got) > 0 {
			t.Errorf("%s changed: %v", typ, got)
		}
	}
	if got, want := changedResources(resourceBytes(t, a, resourcev3.ExtensionConfigType), resourceBytes(t, b, resourcev3.ExtensionConfigType)),
		[]string{"envoy.filters.network.dynamic_modules.tcpd", "envoy.filters.network.dynamic_modules.tcpd-twin", "envoy.filters.network.wasm.tcpw", "envoy.filters.network.wasm.tcpw-open", "envoy.filters.network.wasm.tcpw-remote"}; !reflect.DeepEqual(got, want) {
		t.Errorf("ECDS changed %v, want %v", got, want)
	}
	if got := changedResources(resourceBytes(t, a, resourcev3.ClusterType), resourceBytes(t, b, resourcev3.ClusterType)); !reflect.DeepEqual(got, []string{pluginSourceClusterName("tcpw-remote")}) {
		t.Errorf("clusters changed %v", got)
	}
}

// TestNetworkPluginECDS: every valid network entry gets its ECDS resource
// (used by a router or not) holding only the catalog's config.
func TestNetworkPluginECDS(t *testing.T) {
	cat := tcpCatalog(t, tcpPluginCatalog)
	snap, _ := buildTCPPlugins(t, cat, nil, model.TCPConfiguration{}, nil)

	w := &netwasmv3.Wasm{}
	unmarshalTo(t, extensionConfig(t, snap, "envoy.filters.network.wasm.tcpw").TypedConfig, w)
	if !proto.Equal(w.Config, wasmPluginConfig(cat.Plugins["tcpw"], `{"tag":"default"}`)) {
		t.Errorf("tcpw config = %v", w.Config)
	}
	if w.Config.Name != "tcpw" || w.Config.GetVmConfig().VmId != "tcpw" || w.Config.GetVmConfig().GetCode().GetLocal().GetFilename() != "/p/tcp.wasm" {
		t.Errorf("tcpw PluginConfig = %v", w.Config)
	}
	open := &netwasmv3.Wasm{}
	unmarshalTo(t, extensionConfig(t, snap, "envoy.filters.network.wasm.tcpw-open").TypedConfig, open)
	if open.Config.GetVmConfig().VmId != "hdr" || open.Config.FailurePolicy.String() != "FAIL_OPEN" {
		t.Errorf("tcpw-open PluginConfig = %v", open.Config)
	}
	remote := &netwasmv3.Wasm{}
	unmarshalTo(t, extensionConfig(t, snap, "envoy.filters.network.wasm.tcpw-remote").TypedConfig, remote)
	if vm := remote.Config.GetVmConfig(); !vm.NackOnCodeCacheMiss || vm.GetCode().GetRemote().GetHttpUri().GetCluster() != pluginSourceClusterName("tcpw-remote") {
		t.Errorf("tcpw-remote vm = %v", vm)
	}
	if _, ok := snap.GetResources(resourcev3.ClusterType)[pluginSourceClusterName("tcpw-remote")].(*clusterv3.Cluster); !ok {
		t.Error("no source cluster for the remote network module")
	}

	d := &netdynamicmodulev3.DynamicModuleNetworkFilter{}
	unmarshalTo(t, extensionConfig(t, snap, "envoy.filters.network.dynamic_modules.tcpd").TypedConfig, d)
	cfg := &wrapperspb.StringValue{}
	unmarshalTo(t, d.FilterConfig, cfg)
	if d.GetDynamicModuleConfig().GetName() != "tcpstats" || d.GetDynamicModuleConfig().DoNotClose || d.GetDynamicModuleConfig().LoadGlobally ||
		d.FilterName != "tcpd" || d.TerminalFilter || cfg.Value != `{"tag":"native"}` {
		t.Errorf("tcpd = %v (%q)", d, cfg.Value)
	}
}

// TestFilterStateFormat: no '%' ever reaches Envoy, and the escaped text
// still decodes to the same JSON value.
func TestFilterStateFormat(t *testing.T) {
	for _, raw := range []string{
		`{"env":"%ENVIRONMENT(HOME)%"}`,
		`{"pct":"%%","lone":"%","end":"100%"}`,
		`{"bs_pct":"\\%","bs":"c:\\d","quote":"a\"b%"}`,
		`{"nl":"x\ny%\t","uni":"zürich ☃ %"}`,
		`{"%key%":"%START_TIME%","n":[1,"%"]}`,
	} {
		obj, err := plugins.ParseConfigObject(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		canonical, err := plugins.Plugin{Config: obj}.MergedConfigJSON("")
		if err != nil {
			t.Fatal(err)
		}
		got := filterStateFormat(canonical)
		if strings.Contains(got, "%") {
			t.Errorf("%s: '%%' left in %s", raw, got)
		}
		if strings.ContainsAny(got, "\n\r\t") {
			t.Errorf("%s: raw control character in %q", raw, got)
		}
		var a, b any
		if err := json.Unmarshal([]byte(got), &a); err != nil {
			t.Fatalf("%s: escaped text %s is not JSON: %v", raw, got, err)
		}
		if err := json.Unmarshal([]byte(raw), &b); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s decodes to %v", raw, a)
		}
	}
	// A backslash before a percent: the escaped backslash stays, the
	// percent becomes its own escape.
	if got, want := filterStateFormat(`{"a":"\\%"}`), `{"a":"\\`+jsonPercentEscape+`"}`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	var v map[string]string
	if err := json.Unmarshal([]byte(filterStateFormat(`{"a":"\\%"}`)), &v); err != nil || v["a"] != `\%` {
		t.Errorf("decoded %q (%v)", v["a"], err)
	}
}

// TestTCPPluginEditsOnlyChangeTheirChain: plugin middlewares of one TCP
// router change only that router's filter chain; the HTTP listeners, the
// other chains and ECDS stay byte-identical. A catalog config edit only
// changes ECDS when no router has a plugin.config.
func TestTCPPluginEditsOnlyChangeTheirChain(t *testing.T) {
	cat := tcpCatalog(t, tcpPluginCatalog)
	routes := map[string]model.Route{"app": pluginRoute("app", model.PluginMiddleware{Name: "hdr"})}
	other := tcpPluginRouter("other", "other.example.com", model.PluginMiddleware{Name: "tcpw-open", Config: `{"o":1}`})
	build := func(c *plugins.Config, x model.TCPRouter) cachev3.ResourceSnapshot {
		s, obs := buildTCPPlugins(t, c, routes, tcpPluginConfig(x, other, tcpPluginRouter("plain", "")), nil)
		if len(obs.records) > 0 {
			t.Fatalf("rejections: %v", obs.records)
		}
		return s
	}
	chainBytes := func(s cachev3.ResourceSnapshot, router string) []byte {
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(tcpChain(t, s, "websecure", router))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	base := build(cat, tcpPluginRouter("x", "x.example.com"))
	steps := []struct {
		name string
		snap cachev3.ResourceSnapshot
	}{
		{"add plugin", build(cat, tcpPluginRouter("x", "x.example.com", model.PluginMiddleware{Name: "tcpw"}))},
		{"add config", build(cat, tcpPluginRouter("x", "x.example.com", model.PluginMiddleware{Name: "tcpw", Config: `{"a":1}`}))},
		{"edit config", build(cat, tcpPluginRouter("x", "x.example.com", model.PluginMiddleware{Name: "tcpw", Config: `{"a":2}`}))},
		{"reorder", build(cat, tcpPluginRouter("x", "x.example.com", model.PluginMiddleware{Name: "tcpd"}, model.PluginMiddleware{Name: "tcpw", Config: `{"a":2}`}))},
	}
	prev := base
	for _, st := range steps {
		if got := changedResources(resourceBytes(t, prev, resourcev3.ListenerType), resourceBytes(t, st.snap, resourcev3.ListenerType)); !reflect.DeepEqual(got, []string{tcpListenerNamePrefix + "websecure"}) {
			t.Errorf("%s: listeners changed %v", st.name, got)
		}
		for _, typ := range []string{resourcev3.ExtensionConfigType, resourcev3.RouteType, resourcev3.ClusterType} {
			if got := changedResources(resourceBytes(t, prev, typ), resourceBytes(t, st.snap, typ)); len(got) > 0 {
				t.Errorf("%s: %s changed %v", st.name, typ, got)
			}
		}
		for _, r := range []string{"other", "plain"} {
			if string(chainBytes(prev, r)) != string(chainBytes(st.snap, r)) {
				t.Errorf("%s: chain %s changed", st.name, r)
			}
		}
		if string(chainBytes(prev, "x")) == string(chainBytes(st.snap, "x")) {
			t.Errorf("%s: chain x unchanged", st.name)
		}
		prev = st.snap
	}

	// A catalog config edit of a plugin no router configures by label only
	// changes its ECDS resource.
	edited := tcpCatalog(t, strings.Replace(tcpPluginCatalog, "config: {tag: default}", "config: {tag: edited}", 1))
	x := tcpPluginRouter("x", "x.example.com", model.PluginMiddleware{Name: "tcpw"})
	a, b := build(cat, x), build(edited, x)
	if got := changedResources(resourceBytes(t, a, resourcev3.ListenerType), resourceBytes(t, b, resourcev3.ListenerType)); len(got) > 0 {
		t.Errorf("catalog config edit changed listeners %v", got)
	}
	if got := changedResources(resourceBytes(t, a, resourcev3.ExtensionConfigType), resourceBytes(t, b, resourcev3.ExtensionConfigType)); !reflect.DeepEqual(got, []string{"envoy.filters.network.wasm.tcpw"}) {
		t.Errorf("catalog config edit changed ECDS %v", got)
	}
}

// TestTCPPluginBuildDeterministic: the same input builds the same bytes.
func TestTCPPluginBuildDeterministic(t *testing.T) {
	cat := tcpCatalog(t, tcpPluginCatalog)
	tcp := func() model.TCPConfiguration {
		return tcpPluginConfig(
			tcpPluginRouter("a", "a.example.com", model.PluginMiddleware{Name: "tcpd", Config: `{"z":1,"a":"%x%"}`}, model.PluginMiddleware{Name: "tcpw", Config: `{"b":{"d":1,"c":2}}`}, model.PluginMiddleware{Name: "tcpw-open", Config: `{}`}),
			tcpPluginRouter("b", "b.example.com", model.PluginMiddleware{Name: "tcpw-remote"}),
			tcpPluginRouter("c", ""),
		)
	}
	first, _ := buildTCPPlugins(t, cat, nil, tcp(), map[string]int{"tcpw": 2})
	for i := 0; i < 5; i++ {
		again, _ := buildTCPPlugins(t, cat, nil, tcp(), map[string]int{"tcpw": 2})
		for _, typ := range []string{resourcev3.ListenerType, resourcev3.ExtensionConfigType, resourcev3.ClusterType} {
			if got := changedResources(resourceBytes(t, first, typ), resourceBytes(t, again, typ)); len(got) > 0 {
				t.Fatalf("build %d: %s changed %v", i, typ, got)
			}
		}
	}
}

// TestTCPPluginRejections: a router whose middlewares cannot be honored is
// dropped (fail closed) and recorded as a tcp_router rejection; the other
// routers are served.
func TestTCPPluginRejections(t *testing.T) {
	cat := plugins.Parse("/etc/plugins.yaml", []byte(tcpPluginCatalog+"  - {name: broken, kind: wasm, layer: network}\n"), plugins.Options{EnvoyVersion: "1.37.0"})
	for _, tc := range []struct {
		name   string
		cat    *plugins.Config
		router model.TCPRouter
		reason metrics.Reason
		msg    string
	}{
		{"undeclared", cat, tcpPluginRouter("r", "r.example.com", model.PluginMiddleware{Name: "nope"}), metrics.ReasonPlugin, `plugin "nope" is not declared in the plugin catalog`},
		{"invalid entry", cat, tcpPluginRouter("r", "r.example.com", model.PluginMiddleware{Name: "broken"}), metrics.ReasonPlugin, `plugin "broken" is invalid in the catalog`},
		{"no catalog", nil, tcpPluginRouter("r", "r.example.com", model.PluginMiddleware{Name: "tcpw"}), metrics.ReasonPlugin, "PLUGINS_CONFIG_PATH is not set"},
		{"http layer", cat, tcpPluginRouter("r", "r.example.com", model.PluginMiddleware{Name: "hdr"}), metrics.ReasonPlugin,
			`plugin "hdr" is an HTTP-layer plugin (layer: http in the catalog): it runs in the HTTPS filter chain, so only HTTP routers can enable it, through an envoy.http.middlewares.<name>.plugin.name middleware; a TCP router needs a catalog entry with layer: network`},
		{"shared filter_name", cat, tcpPluginRouter("r", "r.example.com", model.PluginMiddleware{Name: "tcpd"}, model.PluginMiddleware{Name: "tcpd-twin"}), metrics.ReasonPlugin,
			`plugins "tcpd" and "tcpd-twin" are both dynamic modules with filter_name "tcpd", so their router configs would share the filter state key envoy-control-plane.dynamic_modules.tcpd`},
		{"twice", cat, tcpPluginRouter("r", "r.example.com", model.PluginMiddleware{Name: "tcpw"}, model.PluginMiddleware{Name: "tcpw"}), metrics.ReasonInvalidLabel, "a router can enable a plugin only once"},
		{"not a plugin middleware", cat, func() model.TCPRouter {
			r := tcpPluginRouter("r", "r.example.com")
			r.Middlewares = []model.Middleware{{Name: "cors", CORS: &model.CORSMiddleware{AllowOrigins: []string{"*"}}}}
			return r
		}(), metrics.ReasonInvalidLabel, "TCP routers only support plugin middlewares"},
		{"unknown name", cat, func() model.TCPRouter {
			r := tcpPluginRouter("r", "r.example.com")
			r.MiddlewareNames = []string{"missing"}
			return r
		}(), metrics.ReasonInvalidReference, `references unknown tcp middleware "missing"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The rejected router outranks the overlapping "fallback"
			// (a concrete SNI it shares): it must not take the match.
			fallback := tcpPluginRouter("fallback", "r.example.com")
			tc.router.Priority, tc.router.PrioritySet = 10, true
			snap, obs := buildTCPPlugins(t, tc.cat, nil, tcpPluginConfig(tc.router, fallback, tcpPluginRouter("plain", "")), nil)
			if len(obs.records) != 1 {
				t.Fatalf("records = %v", obs.records)
			}
			rec := obs.records[0]
			if rec.Kind != model.KindTCPRouter || rec.Name != "r" || rec.Source != "docker" || rec.Origin != "c/r" || rec.Reason != string(tc.reason) || !strings.Contains(rec.Message, tc.msg) {
				t.Errorf("record = %+v, want reason %s and message containing %q", rec, tc.reason, tc.msg)
			}
			if got := obs.Rejected[metrics.Rejection{Source: metrics.SourceDocker, Reason: tc.reason}]; got != 1 {
				t.Errorf("rejected count = %v", obs.Rejected)
			}
			if got := obs.Accepted[metrics.ProtocolTCP]; got != 2 {
				t.Errorf("accepted tcp = %d", got)
			}
			tcpChain(t, snap, "websecure", "fallback")
			tcpChain(t, snap, "websecure", "plain")
			l := snap.GetResources(resourcev3.ListenerType)[tcpListenerNamePrefix+"websecure"].(*listenerv3.Listener)
			if len(l.FilterChains) != 2 {
				t.Errorf("chains = %d", len(l.FilterChains))
			}
		})
	}
}

// TestNetworkPluginOnHTTPRouterRejected: an HTTP router enabling a
// network-layer plugin is rejected (only it), saying where it belongs.
func TestNetworkPluginOnHTTPRouterRejected(t *testing.T) {
	cat := tcpCatalog(t, tcpPluginCatalog)
	_, obs := buildTCPPlugins(t, cat, map[string]model.Route{
		"bad": pluginRoute("bad", model.PluginMiddleware{Name: "tcpw"}),
		"ok":  pluginRoute("ok", model.PluginMiddleware{Name: "hdr"}),
	}, model.TCPConfiguration{}, nil)
	if len(obs.records) != 1 {
		t.Fatalf("records = %v", obs.records)
	}
	rec := obs.records[0]
	want := `middleware "bad-tcpw": plugin "tcpw" is a network-layer plugin (layer: network in the catalog): it runs on TCP connections, so only TCP routers can enable it, through an envoy.tcp.middlewares.<name>.plugin.name middleware; an HTTP router needs a catalog entry with layer: http (the default)`
	if rec.Kind != model.KindRouter || rec.Name != "bad" || rec.Reason != string(metrics.ReasonPlugin) || rec.Message != want {
		t.Errorf("record = %+v", rec)
	}
	if obs.Accepted[metrics.ProtocolHTTP] != 1 {
		t.Errorf("accepted = %v", obs.Accepted)
	}
}

// TestNetworkPluginRetryBytes: a retry appends attempt % 64 spaces to the
// configuration string of the plugin's ECDS resource, and changes nothing
// else.
func TestNetworkPluginRetryBytes(t *testing.T) {
	cat := tcpCatalog(t, tcpPluginCatalog)
	tcp := tcpPluginConfig(tcpPluginRouter("a", "a.example.com", model.PluginMiddleware{Name: "tcpw"}, model.PluginMiddleware{Name: "tcpd"}))
	base, _ := buildTCPPlugins(t, cat, nil, tcp, nil)
	for _, tc := range []struct {
		attempt int
		spaces  int
	}{{1, 1}, {3, 3}, {63, 63}, {64, 0}, {65, 1}} {
		retried, _ := buildTCPPlugins(t, cat, nil, tcp, map[string]int{"tcpw": tc.attempt, "tcpd": tc.attempt})
		for _, typ := range []string{resourcev3.ListenerType, resourcev3.ClusterType, resourcev3.RouteType} {
			if got := changedResources(resourceBytes(t, base, typ), resourceBytes(t, retried, typ)); len(got) > 0 {
				t.Errorf("attempt %d changed %s %v", tc.attempt, typ, got)
			}
		}
		w := &netwasmv3.Wasm{}
		unmarshalTo(t, extensionConfig(t, retried, "envoy.filters.network.wasm.tcpw").TypedConfig, w)
		got := &wrapperspb.StringValue{}
		unmarshalTo(t, w.Config.Configuration, got)
		if want := `{"tag":"default"}` + strings.Repeat(" ", tc.spaces); got.Value != want {
			t.Errorf("attempt %d: wasm configuration %q, want %q", tc.attempt, got.Value, want)
		}
		d := &netdynamicmodulev3.DynamicModuleNetworkFilter{}
		unmarshalTo(t, extensionConfig(t, retried, "envoy.filters.network.dynamic_modules.tcpd").TypedConfig, d)
		unmarshalTo(t, d.FilterConfig, got)
		if want := `{"tag":"native"}` + strings.Repeat(" ", tc.spaces); got.Value != want {
			t.Errorf("attempt %d: module config %q, want %q", tc.attempt, got.Value, want)
		}
	}
}

// TestPluginRetrierNetworkPlugins: network plugins are declared to the
// retrier and attributed like the HTTP ones, from ECDS and LDS NACKs.
func TestPluginRetrierNetworkPlugins(t *testing.T) {
	cat := tcpCatalog(t, tcpPluginCatalog)
	for _, tc := range []struct {
		name, typeURL, err string
		want               map[string]int
	}{
		{"wasm name", resourcev3.ExtensionConfigType, "Unable to create Wasm plugin tcpw", map[string]int{"tcpw": 1}},
		{"wasm path", resourcev3.ListenerType, "Error adding/updating listener(s) tcp_listener__db: Invalid path: /p/tcp.wasm", map[string]int{"tcpw": 1}},
		{"shared path", resourcev3.ExtensionConfigType, "Invalid path: /p/hdr.wasm", map[string]int{"hdr": 1, "tcpw-open": 1}},
		{"remote", resourcev3.ExtensionConfigType, "Unable to create Wasm plugin tcpw-remote", map[string]int{"tcpw-remote": 1}},
		{"module", resourcev3.ExtensionConfigType, "Failed to load dynamic module: libtcpstats.so not found in any search path: /m/libtcpstats.so or standard library paths", map[string]int{"tcpd": 1, "tcpd-twin": 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _, _, _, _ := newTestRetrier()
			r.Attempts(cat)
			r.EnvoyNacked(tc.typeURL, "v1", tc.err)
			if got := r.Attempts(cat); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("attempts %v, want %v", got, tc.want)
			}
		})
	}
}

// TestStaticBootstrapInlinesNetworkPlugins: the validation bootstrap gets
// the network plugins' ECDS configs inline in the TCP chains, a network
// dynamic module replaced by the RBAC no-op, nack_on_code_cache_miss
// cleared; DynamicModulePlugins lists the network module.
func TestStaticBootstrapInlinesNetworkPlugins(t *testing.T) {
	cat := tcpCatalog(t, tcpPluginCatalog)
	snap, _ := buildTCPPlugins(t, cat, nil, tcpPluginConfig(
		tcpPluginRouter("a", "a.example.com", model.PluginMiddleware{Name: "tcpd", Config: `{"x":"%"}`}, model.PluginMiddleware{Name: "tcpw-remote"}),
	), nil)
	b, _, err := StaticBootstrap(snap, "/tmp/cert.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var chain *listenerv3.FilterChain
	for _, l := range b.StaticResources.Listeners {
		if l.Name == tcpListenerNamePrefix+"websecure" {
			chain = l.FilterChains[0]
		}
	}
	if chain == nil || len(chain.Filters) != 4 {
		t.Fatalf("chain = %v", chain)
	}
	for _, f := range chain.Filters {
		if f.GetConfigDiscovery() != nil {
			t.Errorf("filter %s still discovered", f.Name)
		}
	}
	rbac := &netrbacv3.RBAC{}
	unmarshalTo(t, chain.Filters[1].GetTypedConfig(), rbac)
	if rbac.StatPrefix != "plugin_noop_tcpd" || rbac.Rules != nil {
		t.Errorf("dynamic module replaced by %v", rbac)
	}
	w := &netwasmv3.Wasm{}
	unmarshalTo(t, chain.Filters[2].GetTypedConfig(), w)
	if w.Config.GetVmConfig().NackOnCodeCacheMiss || w.Config.Name != "tcpw-remote" {
		t.Errorf("wasm = %v", w.Config)
	}
	// The snapshot itself is untouched.
	if tcpChain(t, snap, "websecure", "a").Filters[1].GetConfigDiscovery() == nil {
		t.Error("StaticBootstrap modified the snapshot")
	}
	if got, want := DynamicModulePlugins(snap), []string{"tcpd (libtcpstats.so)", "tcpd-twin (libtcpstats.so)"}; !reflect.DeepEqual(got, want) {
		t.Errorf("DynamicModulePlugins = %v", got)
	}
}

// TestTCPPluginUsage counts the served TCP routers enabling each plugin.
func TestTCPPluginUsage(t *testing.T) {
	tcp := tcpPluginConfig(
		tcpPluginRouter("a", "a.example.com", model.PluginMiddleware{Name: "tcpw"}, model.PluginMiddleware{Name: "tcpd"}),
		tcpPluginRouter("b", "b.example.com", model.PluginMiddleware{Name: "tcpw"}),
		tcpPluginRouter("unpublished", "c.example.com", model.PluginMiddleware{Name: "tcpw"}),
	)
	if got, want := TCPPluginUsage(tcp.Routers, []string{"a", "b", "gone"}), map[string]int{"tcpw": 2, "tcpd": 1}; !reflect.DeepEqual(got, want) {
		t.Errorf("usage = %v, want %v", got, want)
	}
}

func unmarshalTo(t *testing.T, a interface{ UnmarshalTo(proto.Message) error }, m proto.Message) {
	t.Helper()
	if err := a.UnmarshalTo(m); err != nil {
		t.Fatal(err)
	}
}
