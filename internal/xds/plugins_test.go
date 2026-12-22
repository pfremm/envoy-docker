package xds

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	matchingv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/common/matching/v3"
	wasmfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/wasm/v3"
	wasmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/wasm/v3"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/envoyproxy/go-control-plane/pkg/wellknown"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
)

const testPluginSHA = "9f8ecc3588874b3dab7d5337155e425de4e9b4835c337f95f8844ba5ef24d6ef"

func testPluginCatalog(t *testing.T) *plugins.Config {
	t.Helper()
	c := plugins.Parse("/etc/plugins.yaml", []byte(`plugins:
  - name: hdr
    kind: wasm
    source: {path: /etc/envoy/plugins/hdr.wasm}
    config: {header: x-plugin-test, value: default}
  - name: early
    kind: wasm
    phase: pre_auth
    failure_mode: open
    vm_id: shared
    root_id: early_root
    source: {url: "https://plugins.example.com/early.wasm", sha256: `+testPluginSHA+`, timeout: 7s, retries: 2}
  - name: mid
    kind: wasm
    phase: post_auth
    source: {path: /etc/envoy/plugins/mid.wasm}
  - name: later
    kind: dynamic_module
`), plugins.Options{})

	if c.LoadErr != nil || len(c.Plugins) != 3 {
		t.Fatalf("catalog: %v %v", c.LoadErr, c.Invalid)
	}
	return c
}

func pluginRoute(name string, plugs ...model.PluginMiddleware) model.Route {
	r := model.Route{Subdomain: name, RouterName: name, Source: model.SourceDocker, Endpoints: []model.Endpoint{{Address: "10.0.0.5", Port: 8080}}}
	for i := range plugs {
		p := plugs[i]
		r.Middlewares = append(r.Middlewares, model.Middleware{Name: name + "-" + p.Name, Plugin: &p})
	}
	return r
}

func pluginTestConfig(cat *plugins.Config) Config {
	return Config{BaseDomain: "example.com", HTTPPort: 80, HTTPSPort: 443, Plugins: cat}
}

// extensionConfig returns snap's ECDS resource name.
func extensionConfig(t *testing.T, snap cachev3.ResourceSnapshot, name string) *corev3.TypedExtensionConfig {
	t.Helper()
	ec, ok := snap.GetResources(resourcev3.ExtensionConfigType)[name].(*corev3.TypedExtensionConfig)
	if !ok || ec.Name != name {
		t.Fatalf("no extension config %s in %v", name, sortedResourceNames(snap.GetResources(resourcev3.ExtensionConfigType)))
	}
	return ec
}

// wasmOf decodes a wasm plugin's ECDS resource (at attempt 0).
func wasmOf(t *testing.T, snap cachev3.ResourceSnapshot, plugin string) *wasmv3.PluginConfig {
	t.Helper()
	return wasmOfAttempt(t, snap, plugin, 0)
}

func wasmOfAttempt(t *testing.T, snap cachev3.ResourceSnapshot, plugin string, attempt int) *wasmv3.PluginConfig {
	t.Helper()
	name := pluginFilterName(plugin)
	ewm := &matchingv3.ExtensionWithMatcher{}
	if err := extensionConfig(t, snap, name).GetTypedConfig().UnmarshalTo(ewm); err != nil {
		t.Fatalf("%s is not a match_delegate wrapper: %v", name, err)
	}
	if ewm.GetExtensionConfig().GetName() != innerExtensionName(wasmFilterBaseName, attempt) || ewm.XdsMatcher != nil || ewm.Matcher != nil {
		t.Fatalf("%s wrapper = %v", name, ewm)
	}
	w := &wasmfilterv3.Wasm{}
	if err := ewm.GetExtensionConfig().GetTypedConfig().UnmarshalTo(w); err != nil {
		t.Fatal(err)
	}
	return w.GetConfig()
}

func TestPluginFiltersInstalledOncePerPhaseDisabled(t *testing.T) {
	snap, err := BuildSnapshot("1", map[string]model.Route{}, pluginTestConfig(testPluginCatalog(t)))
	if err != nil {
		t.Fatal(err)
	}
	hcm := httpsHCM(t, snap)
	names := filterNames(hcm)
	got := subsequence(names, hstsRouteFilterName, pluginFilterName("early"), localRLFilterName,
		basicAuthRemoveFilterName, pluginFilterName("mid"), grpcWebFilterName,
		bufferLimitFilterName, pluginFilterName("hdr"), wellknown.Router)
	want := []string{hstsRouteFilterName, pluginFilterName("early"), localRLFilterName,
		basicAuthRemoveFilterName, pluginFilterName("mid"), grpcWebFilterName,
		bufferLimitFilterName, pluginFilterName("hdr"), wellknown.Router}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plugin slots:\n got %v\nwant %v\n(all %v)", got, want, names)
	}
	// Exactly once each; the invalid entry is not installed.
	n := 0
	for _, name := range names {
		if strings.HasPrefix(name, pluginFilterPrefix) {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d plugin filters in %v", n, names)
	}

	hdrF := httpFilterByName(t, hcm, pluginFilterName("hdr"))
	if !hdrF.Disabled {
		t.Error("plugin filter enabled listener-wide")
	}
	hdr := wasmOf(t, snap, "hdr")
	cfgStr := &wrapperspb.StringValue{}
	if err := hdr.GetConfiguration().UnmarshalTo(cfgStr); err != nil {
		t.Fatal(err)
	}
	if hdr.Name != "hdr" || hdr.RootId != "" || hdr.FailurePolicy != wasmv3.FailurePolicy_FAIL_CLOSED ||
		cfgStr.Value != `{"header":"x-plugin-test","value":"default"}` ||
		hdr.GetVmConfig().GetVmId() != "hdr" || hdr.GetVmConfig().GetRuntime() != wasmRuntime ||
		hdr.GetVmConfig().GetCode().GetLocal().GetFilename() != "/etc/envoy/plugins/hdr.wasm" || hdr.GetVmConfig().GetNackOnCodeCacheMiss() {
		t.Errorf("hdr plugin config = %v", hdr)
	}

	early := wasmOf(t, snap, "early")
	remote := early.GetVmConfig().GetCode().GetRemote()
	if early.FailurePolicy != wasmv3.FailurePolicy_FAIL_OPEN || early.RootId != "early_root" || early.GetVmConfig().GetVmId() != "shared" ||
		remote.GetSha256() != testPluginSHA || remote.GetHttpUri().GetUri() != "https://plugins.example.com/early.wasm" ||
		remote.GetHttpUri().GetCluster() != "plugin_source__early" || remote.GetHttpUri().GetTimeout().AsDuration().Seconds() != 7 ||
		remote.GetRetryPolicy().GetNumRetries().GetValue() != 2 || remote.GetRetryPolicy().GetRetryBackOff().GetBaseInterval() == nil ||
		!early.GetVmConfig().GetNackOnCodeCacheMiss() {
		t.Errorf("early plugin config = %v", early)
	}

	c, ok := snap.GetResources(resourcev3.ClusterType)["plugin_source__early"].(*clusterv3.Cluster)
	if !ok {
		t.Fatal("no source cluster for the remote plugin")
	}
	sa := c.GetLoadAssignment().GetEndpoints()[0].GetLbEndpoints()[0].GetEndpoint().GetAddress().GetSocketAddress()
	if sa.GetAddress() != "plugins.example.com" || sa.GetPortValue() != 443 || c.GetTransportSocket() == nil {
		t.Errorf("source cluster = %v", c)
	}
	if _, ok := snap.GetResources(resourcev3.ClusterType)["plugin_source__hdr"]; ok {
		t.Error("source cluster for a local plugin")
	}
}

func TestNoPluginFiltersWithoutCatalog(t *testing.T) {
	snap, err := BuildSnapshot("1", map[string]model.Route{}, pluginTestConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := filterNames(httpsHCM(t, snap)), fixedHTTPSFilterNames(); !reflect.DeepEqual(got, want) {
		t.Fatalf("chain without catalog:\n got %v\nwant %v", got, want)
	}
}

func TestPluginPerRouteEnableAndMergedConfig(t *testing.T) {
	routes := map[string]model.Route{
		"on":    pluginRoute("on", model.PluginMiddleware{Name: "hdr", Config: `{"value":"route-on"}`}),
		"plain": pluginRoute("plain", model.PluginMiddleware{Name: "hdr"}),
		"off":   pluginRoute("off"),
	}
	for name, build := range map[string]func() (cachev3.ResourceSnapshot, error){
		"legacy": func() (cachev3.ResourceSnapshot, error) {
			return BuildSnapshot("1", routes, pluginTestConfig(testPluginCatalog(t)))
		},
		"config": func() (cachev3.ResourceSnapshot, error) {
			return BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: routes}, pluginTestConfig(testPluginCatalog(t)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			snap, err := build()
			if err != nil {
				t.Fatal(err)
			}
			byName := routesByName(httpsRouteConfig(t, snap))
			check := func(route, wantCfg string) {
				t.Helper()
				er := byName[route]
				if er == nil {
					t.Fatalf("route %s missing", route)
				}
				enable := er.GetTypedPerFilterConfig()[pluginFilterName("hdr")]
				md := er.GetMetadata().GetFilterMetadata()[pluginMetadataNamespace]
				if wantCfg == "" {
					if enable != nil || md != nil {
						t.Errorf("%s: plugin enabled (%v, %v)", route, enable, md)
					}
					return
				}
				if enable == nil || !enable.MessageIs(&matchingv3.ExtensionWithMatcherPerRoute{}) {
					t.Fatalf("%s: enable = %v", route, enable)
				}
				if got := md.GetFields()["hdr"].GetStringValue(); got != wantCfg {
					t.Errorf("%s: metadata config = %q, want %q", route, got, wantCfg)
				}
				for k := range er.GetTypedPerFilterConfig() {
					if strings.HasPrefix(k, pluginFilterPrefix) && k != pluginFilterName("hdr") {
						t.Errorf("%s: other plugin %s enabled", route, k)
					}
				}
			}
			check("on", `{"header":"x-plugin-test","value":"route-on"}`)
			check("plain", `{"header":"x-plugin-test","value":"default"}`)
			check("off", "")
		})
	}
}

func TestPluginRoutesRejectedIndividually(t *testing.T) {
	routes := map[string]model.Route{
		"good":    pluginRoute("good", model.PluginMiddleware{Name: "hdr"}),
		"unknown": pluginRoute("unknown", model.PluginMiddleware{Name: "nope"}),
		"invalid": pluginRoute("invalid", model.PluginMiddleware{Name: "later"}),
		"sibling": pluginRoute("sibling"),
	}
	obs := &recordingRouters{RouterCounts: &metrics.RouterCounts{}}
	cfg := pluginTestConfig(testPluginCatalog(t))
	cfg.Routers = obs
	snap, err := BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: routes}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	byName := routesByName(httpsRouteConfig(t, snap))
	for _, served := range []string{"good", "sibling"} {
		if byName[served] == nil {
			t.Errorf("%s not served", served)
		}
	}
	for _, gone := range []string{"unknown", "invalid"} {
		if byName[gone] != nil {
			t.Errorf("%s served", gone)
		}
	}
	if got, want := rejectionRows(obs.records), "docker|router|invalid|plugin\ndocker|router|unknown|plugin\n"; got != want {
		t.Errorf("records:\n%s\nwant:\n%s", got, want)
	}
	for _, r := range obs.records {
		want := map[string]string{"unknown": `plugin "nope" is not declared in the plugin catalog`, "invalid": `plugin "later" is invalid in the catalog: module is required`}[r.Name]
		if !strings.Contains(r.Message, want) {
			t.Errorf("%s message = %q, want %q", r.Name, r.Message, want)
		}
	}

	// Without a catalog every plugin router is rejected, the rest served.
	obs = &recordingRouters{RouterCounts: &metrics.RouterCounts{}}
	cfg = pluginTestConfig(nil)
	cfg.Routers = obs
	if _, err := BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: routes}, cfg); err != nil {
		t.Fatal(err)
	}
	if len(obs.records) != 3 || !strings.Contains(obs.records[0].Message, "PLUGINS_CONFIG_PATH is not set") {
		t.Errorf("no catalog records = %+v", obs.records)
	}
}

// TestListenerUnchangedWhenPluginRoutesComeAndGo: enabling a plugin on a
// router (with or without a config override) changes RDS only.
func TestListenerUnchangedWhenPluginRoutesComeAndGo(t *testing.T) {
	cat := testPluginCatalog(t)
	base := map[string]model.Route{"www": pluginRoute("www")}
	with := func(extra ...model.Route) map[string]model.Route {
		out := map[string]model.Route{}
		for k, v := range base {
			out[k] = v
		}
		for _, r := range extra {
			out[r.Subdomain] = r
		}
		return out
	}
	for name, build := range map[string]func(map[string]model.Route) (cachev3.ResourceSnapshot, error){
		"legacy": func(r map[string]model.Route) (cachev3.ResourceSnapshot, error) {
			return BuildSnapshot("1", r, pluginTestConfig(cat))
		},
		"config": func(r map[string]model.Route) (cachev3.ResourceSnapshot, error) {
			return BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: r}, pluginTestConfig(cat))
		},
	} {
		t.Run(name, func(t *testing.T) {
			baseSnap, err := build(with())
			if err != nil {
				t.Fatal(err)
			}
			before := listenerBytes(t, baseSnap)
			added, err := build(with(
				pluginRoute("a", model.PluginMiddleware{Name: "hdr", Config: `{"value":"a"}`}),
				pluginRoute("b", model.PluginMiddleware{Name: "early"}, model.PluginMiddleware{Name: "mid"}),
			))
			if err != nil {
				t.Fatal(err)
			}
			after := listenerBytes(t, added)
			if !reflect.DeepEqual(keysOf(before), keysOf(after)) {
				t.Fatalf("listener set changed")
			}
			for l, b := range before {
				if !bytes.Equal(after[l], b) {
					t.Errorf("adding plugin routers changed listener %s", l)
				}
			}
			if reflect.DeepEqual(httpsRouteConfig(t, added).String(), httpsRouteConfig(t, baseSnap).String()) {
				t.Error("plugin routers did not change RDS")
			}
		})
	}
}

func TestResolveRoutePluginsDoesNotMutateInput(t *testing.T) {
	cat := testPluginCatalog(t)
	chain := []model.Middleware{{Name: "x", Plugin: &model.PluginMiddleware{Name: "hdr", Config: `{"value":"v"}`}}}
	out, err := resolveRoutePlugins(chain, cat)
	if err != nil {
		t.Fatal(err)
	}
	if chain[0].Plugin.ResolvedConfig != "" {
		t.Error("input chain mutated")
	}
	if out[0].Plugin.ResolvedConfig != `{"header":"x-plugin-test","value":"v"}` {
		t.Errorf("resolved = %q", out[0].Plugin.ResolvedConfig)
	}
	if none, err := resolveRoutePlugins([]model.Middleware{{Name: "c", CORS: &model.CORSMiddleware{AllowOrigins: []string{"*"}}}}, nil); none != nil || err != nil {
		t.Errorf("no plugins: %v %v", none, err)
	}
}

func TestRecompiledRouteDropsStalePluginEnable(t *testing.T) {
	er := &routev3.Route{}
	applyRoutePlugin(er, &model.PluginMiddleware{Name: "hdr", ResolvedConfig: "{}"})
	if err := applyRouteMiddlewares(er, []model.Middleware{{Name: "c", CORS: &model.CORSMiddleware{AllowOrigins: []string{"*"}}}}); err != nil {
		t.Fatal(err)
	}
	if er.TypedPerFilterConfig[pluginFilterName("hdr")] != nil || er.GetMetadata().GetFilterMetadata()[pluginMetadataNamespace] != nil {
		t.Errorf("stale plugin enable kept: %v", er)
	}
}

func TestPluginUsage(t *testing.T) {
	got := PluginUsage(map[string]model.Route{
		"a": pluginRoute("a", model.PluginMiddleware{Name: "hdr"}),
		"b": pluginRoute("b", model.PluginMiddleware{Name: "hdr"}, model.PluginMiddleware{Name: "mid"}),
		"c": pluginRoute("c"),
	})
	if !reflect.DeepEqual(got, map[string]int{"hdr": 2, "mid": 1}) {
		t.Errorf("usage = %v", got)
	}
}
