package xds

import (
	"log/slog"
	"reflect"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	matchingv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/common/matching/v3"
	dynamicmodulefilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/dynamic_modules/v3"
	headermutationv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/header_mutation/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	discoverygrpc "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
)

const dmEnvoyVersion = "1.37.0"

// dmBase is a catalog with a closed and an open dynamic module, sharing a
// library, next to a wasm plugin.
const dmBase = `plugins:
  - name: banner
    kind: dynamic_module
    module: header
    envoy_version: "1.37.0"
    config: {header: x-banner, value: default}
  - name: tagger
    kind: dynamic_module
    module: header
    envoy_version: "1.37.0"
    filter_name: tag
    phase: pre_auth
    failure_mode: open
  - name: hdr
    kind: wasm
    source: {path: /p/hdr.wasm}
`

func dmCatalog(t *testing.T, catalog string) *plugins.Config {
	t.Helper()
	return dmCatalogFor(t, catalog, dmEnvoyVersion)
}

func dmCatalogFor(t *testing.T, catalog, envoyVersion string) *plugins.Config {
	t.Helper()
	c := plugins.Parse("/etc/plugins.yaml", []byte(catalog), plugins.Options{EnvoyVersion: envoyVersion})
	if c.LoadErr != nil || len(c.Invalid) > 0 {
		t.Fatalf("catalog: %v %v", c.LoadErr, c.Invalid)
	}
	return c
}

// dynamicModuleOf decodes a dynamic module plugin's ECDS resource at
// attempt.
func dynamicModuleOf(t *testing.T, snap cachev3.ResourceSnapshot, plugin string, attempt int) *dynamicmodulefilterv3.DynamicModuleFilter {
	t.Helper()
	name := dynamicModuleFilterName(plugin)
	ewm := &matchingv3.ExtensionWithMatcher{}
	if err := extensionConfig(t, snap, name).GetTypedConfig().UnmarshalTo(ewm); err != nil {
		t.Fatalf("%s is not a match_delegate wrapper: %v", name, err)
	}
	if ewm.GetExtensionConfig().GetName() != innerExtensionName(dynamicModuleFilterBaseName, attempt) || ewm.XdsMatcher != nil || ewm.Matcher != nil {
		t.Fatalf("%s wrapper = %v", name, ewm)
	}
	dm := &dynamicmodulefilterv3.DynamicModuleFilter{}
	if err := ewm.GetExtensionConfig().GetTypedConfig().UnmarshalTo(dm); err != nil {
		t.Fatal(err)
	}
	return dm
}

func TestDynamicModuleFiltersAndECDS(t *testing.T) {
	cat := dmCatalog(t, dmBase)
	for bname, build := range ecdsBuilders {
		t.Run(bname, func(t *testing.T) {
			snap, err := build(map[string]model.Route{}, pluginTestConfig(cat))
			if err != nil {
				t.Fatal(err)
			}
			hcm := httpsHCM(t, snap)
			names := filterNames(hcm)
			want := []string{hstsRouteFilterName, dynamicModuleFilterName("tagger"), localRLFilterName, bufferLimitFilterName,
				dynamicModuleFilterName("banner"), pluginFilterName("hdr"), "envoy.filters.http.router"}
			if got := subsequence(names, want...); !reflect.DeepEqual(got, want) {
				t.Fatalf("plugin slots:\n got %v\nwant %v\n(all %v)", got, want, names)
			}
			for _, tc := range []struct {
				plugin string
				open   bool
			}{{"banner", false}, {"tagger", true}} {
				f := httpFilterByName(t, hcm, dynamicModuleFilterName(tc.plugin))
				src := f.GetConfigDiscovery()
				if !f.Disabled || src == nil || f.GetTypedConfig() != nil || src.ApplyDefaultConfigWithoutWarming ||
					!reflect.DeepEqual(src.TypeUrls, []string{"type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcher"}) {
					t.Fatalf("%s = %v", tc.plugin, f)
				}
				if !tc.open {
					if src.DefaultConfig != nil {
						t.Errorf("%s: failure_mode closed has a default config", tc.plugin)
					}
					continue
				}
				// The open default is the wasm no-op: it never loads the module.
				ewm := &matchingv3.ExtensionWithMatcher{}
				hm := &headermutationv3.HeaderMutation{}
				if src.GetDefaultConfig().UnmarshalTo(ewm) != nil || ewm.GetExtensionConfig().GetName() != noopFilterName ||
					ewm.GetExtensionConfig().GetTypedConfig().UnmarshalTo(hm) != nil || proto.Size(hm) != 0 {
					t.Errorf("%s default = %v", tc.plugin, src.DefaultConfig)
				}
			}

			banner := dynamicModuleOf(t, snap, "banner", 0)
			cfg := &wrapperspb.StringValue{}
			if err := banner.GetFilterConfig().UnmarshalTo(cfg); err != nil {
				t.Fatal(err)
			}
			mc := banner.GetDynamicModuleConfig()
			if mc.GetName() != "header" || mc.GetDoNotClose() || mc.GetLoadGlobally() || banner.GetTerminalFilter() ||
				banner.GetFilterName() != "banner" || cfg.Value != `{"header":"x-banner","value":"default"}` {
				t.Errorf("banner = %v", banner)
			}
			tagger := dynamicModuleOf(t, snap, "tagger", 0)
			if err := tagger.GetFilterConfig().UnmarshalTo(cfg); err != nil {
				t.Fatal(err)
			}
			if tagger.GetFilterName() != "tag" || tagger.GetDynamicModuleConfig().GetName() != "header" || cfg.Value != "{}" {
				t.Errorf("tagger = %v", tagger)
			}

			// No cluster for a dynamic module.
			for name := range snap.GetResources(resourcev3.ClusterType) {
				if strings.HasPrefix(name, pluginSourceClusterPrefix) || strings.HasPrefix(name, pluginServiceClusterPrefix) {
					t.Errorf("plugin cluster %s", name)
				}
			}
		})
	}
}

func TestDynamicModuleRouteMetadata(t *testing.T) {
	cat := dmCatalog(t, dmBase)
	routes := map[string]model.Route{
		"on":    pluginRoute("on", model.PluginMiddleware{Name: "banner", Config: `{"value":"route-on"}`}),
		"plain": pluginRoute("plain", model.PluginMiddleware{Name: "banner"}),
		"both":  pluginRoute("both", model.PluginMiddleware{Name: "tagger", Config: `{"a":1}`}, model.PluginMiddleware{Name: "hdr"}),
		"off":   pluginRoute("off"),
	}
	for bname, build := range ecdsBuilders {
		t.Run(bname, func(t *testing.T) {
			snap, err := build(routes, pluginTestConfig(cat))
			if err != nil {
				t.Fatal(err)
			}
			byName := routesByName(httpsRouteConfig(t, snap))
			check := func(route, plugin, key, wantCfg string) {
				t.Helper()
				er := byName[route]
				if er == nil {
					t.Fatalf("route %s missing", route)
				}
				enable := er.GetTypedPerFilterConfig()[dynamicModuleFilterName(plugin)]
				md := er.GetMetadata().GetFilterMetadata()[dynamicModuleMetadataNamespace]
				if wantCfg == "" {
					if enable != nil || md.GetFields()[key] != nil {
						t.Errorf("%s: %s enabled (%v, %v)", route, plugin, enable, md)
					}
					return
				}
				// An empty match_delegate per-route config, never the
				// module's native DynamicModuleFilterPerRoute.
				epr := &matchingv3.ExtensionWithMatcherPerRoute{}
				if enable == nil || enable.UnmarshalTo(epr) != nil || proto.Size(epr) != 0 {
					t.Fatalf("%s: enable = %v", route, enable)
				}
				if got := md.GetFields()[key].GetStringValue(); got != wantCfg {
					t.Errorf("%s: metadata %s = %q, want %q", route, key, got, wantCfg)
				}
				if er.GetMetadata().GetFilterMetadata()[pluginMetadataNamespace].GetFields()[plugin] != nil {
					t.Errorf("%s: dynamic module config in the wasm namespace", route)
				}
			}
			check("on", "banner", "banner", `{"header":"x-banner","value":"route-on"}`)
			check("plain", "banner", "banner", `{"header":"x-banner","value":"default"}`)
			// Keyed by filter_name, not by plugin name.
			check("both", "tagger", "tag", `{"a":1}`)
			if byName["both"].GetMetadata().GetFilterMetadata()[dynamicModuleMetadataNamespace].GetFields()["tagger"] != nil {
				t.Error("tagger keyed by plugin name")
			}
			if byName["both"].GetMetadata().GetFilterMetadata()[pluginMetadataNamespace].GetFields()["hdr"] == nil {
				t.Error("wasm plugin next to a dynamic module lost its config")
			}
			check("off", "banner", "banner", "")
			for _, er := range byName {
				for _, a := range er.GetTypedPerFilterConfig() {
					if a.MessageIs(&dynamicmodulefilterv3.DynamicModuleFilterPerRoute{}) {
						t.Errorf("%s uses DynamicModuleFilterPerRoute", er.Name)
					}
				}
			}
		})
	}
}

func TestRecompiledRouteDropsStaleDynamicModuleEnable(t *testing.T) {
	er := &routev3.Route{}
	if err := applyRoutePlugin(er, &model.PluginMiddleware{Name: "banner", ResolvedKind: plugins.KindDynamicModule, ResolvedFilterName: "banner", ResolvedConfig: "{}"}); err != nil {
		t.Fatal(err)
	}
	if er.TypedPerFilterConfig[dynamicModuleFilterName("banner")] == nil || er.GetMetadata().GetFilterMetadata()[dynamicModuleMetadataNamespace] == nil {
		t.Fatalf("not applied: %v", er)
	}
	if err := applyRouteMiddlewares(er, []model.Middleware{{Name: "c", CORS: &model.CORSMiddleware{AllowOrigins: []string{"*"}}}}); err != nil {
		t.Fatal(err)
	}
	if er.TypedPerFilterConfig[dynamicModuleFilterName("banner")] != nil || er.GetMetadata().GetFilterMetadata()[dynamicModuleMetadataNamespace] != nil {
		t.Errorf("stale dynamic module enable kept: %v", er)
	}
	if err := applyRoutePlugin(&routev3.Route{}, &model.PluginMiddleware{Name: "banner", ResolvedKind: plugins.KindDynamicModule}); err == nil {
		t.Error("dynamic module without a filter_name applied")
	}
}

// TestDynamicModuleFilterNameConflict: two dynamic modules with the same
// filter_name on one router reject that router only.
func TestDynamicModuleFilterNameConflict(t *testing.T) {
	cat := dmCatalog(t, dmBase+`  - {name: banner2, kind: dynamic_module, module: other, envoy_version: "1.37.0", filter_name: banner}
`)
	routes := map[string]model.Route{
		"clash":  pluginRoute("clash", model.PluginMiddleware{Name: "banner"}, model.PluginMiddleware{Name: "banner2"}),
		"one":    pluginRoute("one", model.PluginMiddleware{Name: "banner"}),
		"other":  pluginRoute("other", model.PluginMiddleware{Name: "banner2"}),
		"mixed":  pluginRoute("mixed", model.PluginMiddleware{Name: "banner"}, model.PluginMiddleware{Name: "tagger"}),
		"plain0": pluginRoute("plain0"),
	}
	obs := &recordingRouters{RouterCounts: &metrics.RouterCounts{}}
	cfg := pluginTestConfig(cat)
	cfg.Routers = obs
	snap, err := BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: routes}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	byName := routesByName(httpsRouteConfig(t, snap))
	for _, served := range []string{"one", "other", "mixed", "plain0"} {
		if byName[served] == nil {
			t.Errorf("%s not served", served)
		}
	}
	if byName["clash"] != nil {
		t.Error("clash served")
	}
	if got, want := rejectionRows(obs.records), "docker|router|clash|plugin\n"; got != want {
		t.Fatalf("records:\n%s\nwant:\n%s", got, want)
	}
	if msg := obs.records[0].Message; !strings.Contains(msg, `plugins "banner" and "banner2" are both dynamic modules with filter_name "banner"`) ||
		!strings.Contains(msg, "envoy-control-plane.dynamic_modules/banner") {
		t.Errorf("message = %q", msg)
	}
}

// TestDynamicModuleEditsOnlyChangeECDS: a dynamic module's module, config,
// filter_name and envoy_version (with ENVOY_VERSION) never change the
// listeners; routes coming and going only change RDS.
func TestDynamicModuleEditsOnlyChangeECDS(t *testing.T) {
	routes := map[string]model.Route{
		"a":   pluginRoute("a", model.PluginMiddleware{Name: "banner"}, model.PluginMiddleware{Name: "tagger"}),
		"www": pluginRoute("www"),
	}
	edit := func(old, new string) string {
		if !strings.Contains(dmBase, old) {
			t.Fatalf("base catalog has no %q", old)
		}
		return strings.Replace(dmBase, old, new, 1)
	}
	bannerVersion := "    module: header\n    envoy_version: \"1.37.0\"\n    config"
	for _, tc := range []struct {
		name, catalog, envoyVersion string
		ecds                        []string
		rds                         bool
		listener                    bool
	}{
		{name: "module", catalog: edit(bannerVersion, "    module: header_v2\n    envoy_version: \"1.37.0\"\n    config"), ecds: []string{dynamicModuleFilterName("banner")}},
		{name: "config", catalog: edit("value: default", "value: other"), ecds: []string{dynamicModuleFilterName("banner")}, rds: true},
		{name: "filter_name", catalog: edit("filter_name: tag", "filter_name: tag2"), ecds: []string{dynamicModuleFilterName("tagger")}, rds: true},
		{name: "envoy_version", catalog: strings.ReplaceAll(dmBase, `"1.37.0"`, `"1.37.11"`), envoyVersion: "1.37.11"},
		{name: "failure_mode", catalog: edit("failure_mode: open", "failure_mode: closed"), listener: true},
		{name: "phase", catalog: edit("phase: pre_auth", "phase: post_auth"), listener: true},
		{name: "kind", catalog: edit("kind: dynamic_module\n    module: header\n    envoy_version: \"1.37.0\"\n    filter_name: tag\n", "kind: wasm\n    source: {path: /p/t.wasm}\n"), listener: true},
	} {
		for bname, build := range ecdsBuilders {
			t.Run(tc.name+"/"+bname, func(t *testing.T) {
				ev := tc.envoyVersion
				if ev == "" {
					ev = dmEnvoyVersion
				}
				a, err := build(routes, pluginTestConfig(dmCatalog(t, dmBase)))
				if err != nil {
					t.Fatal(err)
				}
				b, err := build(routes, pluginTestConfig(dmCatalogFor(t, tc.catalog, ev)))
				if err != nil {
					t.Fatal(err)
				}
				lchanged := changedResources(resourceBytes(t, a, resourcev3.ListenerType), resourceBytes(t, b, resourcev3.ListenerType))
				if tc.listener {
					if len(lchanged) == 0 {
						t.Error("listener unchanged")
					}
					return
				}
				if len(lchanged) > 0 {
					t.Errorf("listeners changed: %v", lchanged)
				}
				if got := changedResources(resourceBytes(t, a, resourcev3.ExtensionConfigType), resourceBytes(t, b, resourcev3.ExtensionConfigType)); !reflect.DeepEqual(got, tc.ecds) {
					t.Errorf("ECDS changed %v, want %v", got, tc.ecds)
				}
				if got := changedResources(resourceBytes(t, a, resourcev3.RouteType), resourceBytes(t, b, resourcev3.RouteType)); (len(got) > 0) != tc.rds {
					t.Errorf("RDS changed %v, want changed=%v", got, tc.rds)
				}
				for _, typeURL := range []string{resourcev3.ClusterType, resourcev3.EndpointType} {
					if got := changedResources(resourceBytes(t, a, typeURL), resourceBytes(t, b, typeURL)); len(got) > 0 {
						t.Errorf("%s changed %v", typeURL, got)
					}
				}
			})
		}
	}

	// Routers enabling dynamic modules come and go: RDS only.
	cat := dmCatalog(t, dmBase)
	for bname, build := range ecdsBuilders {
		t.Run("routes/"+bname, func(t *testing.T) {
			a, err := build(map[string]model.Route{"www": pluginRoute("www")}, pluginTestConfig(cat))
			if err != nil {
				t.Fatal(err)
			}
			b, err := build(routes, pluginTestConfig(cat))
			if err != nil {
				t.Fatal(err)
			}
			for _, typeURL := range []string{resourcev3.ListenerType, resourcev3.ExtensionConfigType} {
				if got := changedResources(resourceBytes(t, a, typeURL), resourceBytes(t, b, typeURL)); len(got) > 0 {
					t.Errorf("%s changed: %v", typeURL, got)
				}
			}
			if got := changedResources(resourceBytes(t, a, resourcev3.RouteType), resourceBytes(t, b, resourcev3.RouteType)); len(got) == 0 {
				t.Error("RDS unchanged")
			}
		})
	}
}

// TestDynamicModuleBuildDeterministic: the same inputs build byte-identical
// resources, attempts included.
func TestDynamicModuleBuildDeterministic(t *testing.T) {
	routes := map[string]model.Route{
		"a": pluginRoute("a", model.PluginMiddleware{Name: "banner", Config: `{"z":1,"a":{"y":2,"b":3}}`}, model.PluginMiddleware{Name: "tagger"}),
		"b": pluginRoute("b", model.PluginMiddleware{Name: "tagger", Config: `{"k":"v"}`}),
	}
	for bname, build := range ecdsBuilders {
		t.Run(bname, func(t *testing.T) {
			var first map[string]map[string][]byte
			for i := 0; i < 5; i++ {
				cfg := pluginTestConfig(dmCatalog(t, dmBase))
				cfg.PluginAttempts = map[string]int{"banner": 2}
				snap, err := build(routes, cfg)
				if err != nil {
					t.Fatal(err)
				}
				got := map[string]map[string][]byte{}
				for _, typeURL := range []string{resourcev3.ListenerType, resourcev3.RouteType, resourcev3.ExtensionConfigType, resourcev3.ClusterType} {
					got[typeURL] = resourceBytes(t, snap, typeURL)
				}
				if first == nil {
					first = got
					continue
				}
				for typeURL := range got {
					if c := changedResources(first[typeURL], got[typeURL]); len(c) > 0 {
						t.Fatalf("build %d: %s differs: %v", i, typeURL, c)
					}
				}
			}
		})
	}
}

// TestDynamicModuleAttempts: a retry attempt only renames that plugin's
// wrapped extension.
func TestDynamicModuleAttempts(t *testing.T) {
	cat := dmCatalog(t, dmBase)
	a, err := BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: map[string]model.Route{}}, pluginTestConfig(cat))
	if err != nil {
		t.Fatal(err)
	}
	cfg := pluginTestConfig(cat)
	cfg.PluginAttempts = map[string]int{"banner": 2}
	b, err := BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: map[string]model.Route{}}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := changedResources(resourceBytes(t, a, resourcev3.ExtensionConfigType), resourceBytes(t, b, resourcev3.ExtensionConfigType)); !reflect.DeepEqual(got, []string{dynamicModuleFilterName("banner")}) {
		t.Errorf("ECDS changed %v", got)
	}
	if got := changedResources(resourceBytes(t, a, resourcev3.ListenerType), resourceBytes(t, b, resourcev3.ListenerType)); len(got) > 0 {
		t.Errorf("listeners changed %v", got)
	}
	if !proto.Equal(dynamicModuleOf(t, b, "banner", 2), dynamicModuleOf(t, a, "banner", 0)) {
		t.Error("attempt changed the module config")
	}
	if got := innerExtensionName(dynamicModuleFilterBaseName, 2); got != "envoy.filters.http.dynamic_modules.retry-2" {
		t.Errorf("inner name %s", got)
	}
}

// TestStaticBootstrapNeverLoadsDynamicModules: the validate bootstrap
// replaces every dynamic module by the no-op filter, and
// DynamicModulePlugins reports them.
func TestStaticBootstrapNeverLoadsDynamicModules(t *testing.T) {
	cat := dmCatalog(t, dmBase)
	snap, err := BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: map[string]model.Route{
		"a": pluginRoute("a", model.PluginMiddleware{Name: "banner"}),
	}}, pluginTestConfig(cat))
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := StaticBootstrap(snap, "/tmp/cert.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var hcm *hcmv3.HttpConnectionManager
	for _, l := range b.StaticResources.Listeners {
		if l.Name == httpsListenerName {
			hcm = staticHCM(t, l)
		}
	}
	n := 0
	for _, f := range hcm.HttpFilters {
		if !strings.HasPrefix(f.Name, dynamicModuleFilterPrefix) {
			continue
		}
		n++
		ewm := &matchingv3.ExtensionWithMatcher{}
		hm := &headermutationv3.HeaderMutation{}
		if f.GetConfigDiscovery() != nil || !f.Disabled || f.GetTypedConfig().UnmarshalTo(ewm) != nil ||
			ewm.GetExtensionConfig().GetName() != noopFilterName || ewm.GetExtensionConfig().GetTypedConfig().UnmarshalTo(hm) != nil {
			t.Errorf("%s not replaced: %v", f.Name, f)
		}
	}
	if n != 2 {
		t.Errorf("%d dynamic module filters", n)
	}
	if raw, err := protojson.Marshal(b); err != nil || strings.Contains(string(raw), "dynamic_modules.v3") {
		t.Error("bootstrap still has a dynamic module config")
	}
	// The snapshot is untouched.
	if dynamicModuleOf(t, snap, "banner", 0).GetDynamicModuleConfig().GetName() != "header" {
		t.Error("StaticBootstrap modified the snapshot")
	}
	if got, want := DynamicModulePlugins(snap), []string{"banner (libheader.so)", "tagger (libheader.so)"}; !reflect.DeepEqual(got, want) {
		t.Errorf("DynamicModulePlugins = %v, want %v", got, want)
	}

	// An unwrapped DynamicModuleFilter is replaced too.
	direct := &corev3.TypedExtensionConfig{Name: "x", TypedConfig: mustAny(&dynamicmodulefilterv3.DynamicModuleFilter{FilterName: "x"})}
	cfg, err := inlineDiscoveredConfig(direct)
	if err != nil || !cfg.MessageIs(&headermutationv3.HeaderMutation{}) {
		t.Errorf("direct = %v, %v", cfg, err)
	}
}

func TestPluginRetrierDynamicModules(t *testing.T) {
	cat := dmCatalog(t, `plugins:
  - {name: banner, kind: dynamic_module, module: header, envoy_version: "1.37.0"}
  - {name: tagger, kind: dynamic_module, module: header, envoy_version: "1.37.0", filter_name: tag}
  - {name: two, kind: dynamic_module, module: header2, envoy_version: "1.37.0"}
  - {name: mine, kind: dynamic_module, module: myheader, envoy_version: "1.37.0"}
  - {name: prefixed, kind: dynamic_module, module: x_libheader, envoy_version: "1.37.0"}
  - {name: header, kind: wasm, source: {path: /p/libheader.so}}
`)
	notFound := func(lib string) string {
		return "Error adding or updating filter config: Failed to load dynamic module: Failed to load dynamic module: " + lib +
			" not found in any search path: /usr/lib/envoy/modules/" + lib + " or standard library paths such as LD_LIBRARY_PATH, /usr/lib, etc."
	}
	for _, tc := range []struct {
		name, typeURL, err string
		want               map[string]int
	}{
		{"shared library retries both", resourcev3.ExtensionConfigType, notFound("libheader.so"), map[string]int{"banner": 1, "tagger": 1}},
		{"suffix name", resourcev3.ExtensionConfigType, notFound("libheader2.so"), map[string]int{"two": 1}},
		{"prefix name", resourcev3.ExtensionConfigType, notFound("libmyheader.so"), map[string]int{"mine": 1}},
		{"embedded lib", resourcev3.ExtensionConfigType, notFound("libx_libheader.so"), map[string]int{"prefixed": 1}},
		{"listener", resourcev3.ListenerType, "Error adding/updating listener(s) https_listener: " + notFound("libheader2.so"), map[string]int{"two": 1}},
		{"library without the search path text", resourcev3.ExtensionConfigType, "something about libheader.so", map[string]int{}},
		{"module refused its config", resourcev3.ExtensionConfigType, "Failed to create filter config: Failed to initialize dynamic module", map[string]int{}},
		{"wasm plugin name is not a library", resourcev3.ExtensionConfigType, "Unable to create Wasm plugin banner", map[string]int{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, timers, _, _, buf := newTestRetrier()
			r.Attempts(cat)
			r.EnvoyNacked(tc.typeURL, "v1", tc.err)
			if got := r.Attempts(cat); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("attempts %v, want %v", got, tc.want)
			}
			if len(timers.delays()) != len(tc.want) {
				t.Errorf("%d timers for %d plugins", len(timers.delays()), len(tc.want))
			}
			if len(tc.want) > 0 {
				log := buf.String()
				for _, want := range []string{"envoy could not load plugin; retrying", "kind=dynamic_module", "ABI mismatch"} {
					if !strings.Contains(log, want) {
						t.Errorf("log missing %q:\n%s", want, log)
					}
				}
			}
		})
	}

	// A retry renames the module's wrapped extension.
	r, _, _, _, _ := newTestRetrier()
	r.Attempts(cat)
	r.EnvoyNacked(resourcev3.ExtensionConfigType, "v1", notFound("libheader2.so"))
	cfg := pluginTestConfig(cat)
	cfg.PluginAttempts = r.Attempts(cat)
	snap, err := BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: map[string]model.Route{}}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	dynamicModuleOf(t, snap, "two", 1)
}

// TestCallbacksEnvoyVersionGuard: a node reporting another version than
// ENVOY_VERSION is logged once per node and version, on sotw and delta
// streams; nothing is logged without ENVOY_VERSION or on a match.
func TestCallbacksEnvoyVersionGuard(t *testing.T) {
	node := func(id string, major, minor, patch uint32) *corev3.Node {
		return &corev3.Node{Id: id, UserAgentVersionType: &corev3.Node_UserAgentBuildVersion{UserAgentBuildVersion: &corev3.BuildVersion{
			Version: &typev3.SemanticVersion{MajorNumber: major, MinorNumber: minor, Patch: patch},
		}}}
	}
	logs := &syncBuffer{}
	cb := NewCallbacks(slog.New(slog.NewTextHandler(logs, nil)), nil, nil)
	cb.SetEnvoyVersion("1.37.0")
	sotw := func(n *corev3.Node) {
		t.Helper()
		if err := cb.OnStreamRequest(1, &discoverygrpc.DiscoveryRequest{Node: n, TypeUrl: resourcev3.ListenerType}); err != nil {
			t.Fatal(err)
		}
	}
	delta := func(n *corev3.Node) {
		t.Helper()
		if err := cb.OnStreamDeltaRequest(1, &discoverygrpc.DeltaDiscoveryRequest{Node: n, TypeUrl: resourcev3.ListenerType}); err != nil {
			t.Fatal(err)
		}
	}
	sotw(node("edge", 1, 37, 0))
	sotw(&corev3.Node{Id: "old"}) // no build version
	sotw(nil)
	if logs.String() != "" {
		t.Fatalf("logged for a matching node:\n%s", logs.String())
	}
	sotw(node("edge", 1, 37, 11))
	sotw(node("edge", 1, 37, 11))
	delta(node("edge", 1, 37, 11))
	if n := strings.Count(logs.String(), "level=ERROR"); n != 1 {
		t.Fatalf("%d errors, want 1:\n%s", n, logs.String())
	}
	for _, want := range []string{"node=edge", "envoy_version=1.37.11", "ENVOY_VERSION=1.37.0", "may crash it"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log missing %q:\n%s", want, logs.String())
		}
	}
	delta(node("edge-2", 1, 38, 0))
	sotw(node("edge", 1, 36, 0))
	if n := strings.Count(logs.String(), "level=ERROR"); n != 3 {
		t.Errorf("%d errors, want 3:\n%s", n, logs.String())
	}

	unset := &syncBuffer{}
	cb = NewCallbacks(slog.New(slog.NewTextHandler(unset, nil)), nil, nil)
	if err := cb.OnStreamRequest(1, &discoverygrpc.DiscoveryRequest{Node: node("edge", 1, 38, 0), TypeUrl: resourcev3.ListenerType}); err != nil {
		t.Fatal(err)
	}
	if unset.String() != "" {
		t.Errorf("logged without ENVOY_VERSION:\n%s", unset.String())
	}
}
