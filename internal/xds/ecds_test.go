package xds

import (
	"bytes"
	"reflect"
	"sort"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	matchingv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/common/matching/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	headermutationv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/header_mutation/v3"
	wasmfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/wasm/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	cachetypes "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/proto"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
)

// ecdsBuilders are both snapshot builders, for a route map and a config.
var ecdsBuilders = map[string]func(map[string]model.Route, Config) (cachev3.ResourceSnapshot, error){
	"legacy": func(r map[string]model.Route, cfg Config) (cachev3.ResourceSnapshot, error) {
		return BuildSnapshot("1", r, cfg)
	},
	"config": func(r map[string]model.Route, cfg Config) (cachev3.ResourceSnapshot, error) {
		return BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: r}, cfg)
	},
}

// resourceBytes marshals every resource of typeURL in snap, by name.
func resourceBytes(t *testing.T, snap cachev3.ResourceSnapshot, typeURL string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for name, res := range snap.GetResources(typeURL) {
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = b
	}
	return out
}

// changedResources lists the names whose bytes differ between a and b
// (including names only in one of them), sorted.
func changedResources(a, b map[string][]byte) []string {
	var out []string
	for name, ab := range a {
		if bb, ok := b[name]; !ok || !bytes.Equal(ab, bb) {
			out = append(out, name)
		}
	}
	for name := range b {
		if _, ok := a[name]; !ok {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func TestPluginFiltersAreECDSReferences(t *testing.T) {
	cat := plugins.Parse("/etc/plugins.yaml", []byte(`plugins:
  - {name: closedw, kind: wasm, source: {path: /p/a.wasm}}
  - {name: openw, kind: wasm, failure_mode: open, source: {path: /p/b.wasm}}
  - {name: closedp, kind: ext_proc, service: {address: "p:9000"}}
  - {name: openp, kind: ext_proc, failure_mode: open, service: {address: "q:9000", tls: true}}
`), plugins.Options{})

	if len(cat.Plugins) != 4 {
		t.Fatalf("catalog: %v", cat.Invalid)
	}
	for bname, build := range ecdsBuilders {
		t.Run(bname, func(t *testing.T) {
			snap, err := build(map[string]model.Route{}, pluginTestConfig(cat))
			if err != nil {
				t.Fatal(err)
			}
			hcm := httpsHCM(t, snap)
			for _, tc := range []struct {
				filter, typeURL string
				open            bool
			}{
				{pluginFilterName("closedw"), "type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcher", false},
				{pluginFilterName("openw"), "type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcher", true},
				{extProcFilterName("closedp"), "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor", false},
				{extProcFilterName("openp"), "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor", true},
			} {
				f := httpFilterByName(t, hcm, tc.filter)
				src := f.GetConfigDiscovery()
				if !f.Disabled || src == nil || f.GetTypedConfig() != nil {
					t.Fatalf("%s = %v", tc.filter, f)
				}
				if !proto.Equal(src.GetConfigSource(), adsConfigSource()) || !reflect.DeepEqual(src.TypeUrls, []string{tc.typeURL}) || src.ApplyDefaultConfigWithoutWarming {
					t.Errorf("%s config source = %v", tc.filter, src)
				}
				if !tc.open {
					if src.DefaultConfig != nil {
						t.Errorf("%s: failure_mode closed has a default config %v", tc.filter, src.DefaultConfig)
					}
				} else if got := "type.googleapis.com/" + string(mustUnmarshalAny(t, src.DefaultConfig).ProtoReflect().Descriptor().FullName()); got != tc.typeURL {
					t.Errorf("%s default config type %s", tc.filter, got)
				}
				// The ECDS resource has the filter's name and the accepted type.
				if ec := extensionConfig(t, snap, tc.filter); ec.GetTypedConfig().GetTypeUrl() != tc.typeURL {
					t.Errorf("%s resource type %s", tc.filter, ec.GetTypedConfig().GetTypeUrl())
				}
			}

			// The open defaults are the proven no-ops.
			ewm := &matchingv3.ExtensionWithMatcher{}
			if err := httpFilterByName(t, hcm, pluginFilterName("openw")).GetConfigDiscovery().GetDefaultConfig().UnmarshalTo(ewm); err != nil {
				t.Fatal(err)
			}
			hm := &headermutationv3.HeaderMutation{}
			if ewm.GetExtensionConfig().GetName() != noopFilterName || ewm.GetExtensionConfig().GetTypedConfig().UnmarshalTo(hm) != nil || proto.Size(hm) != 0 {
				t.Errorf("wasm no-op default = %v", ewm)
			}
			ep := &extprocv3.ExternalProcessor{}
			if err := httpFilterByName(t, hcm, extProcFilterName("openp")).GetConfigDiscovery().GetDefaultConfig().UnmarshalTo(ep); err != nil {
				t.Fatal(err)
			}
			g := ep.GetGrpcService().GetEnvoyGrpc()
			if g.GetClusterName() != "plugin_service__openp" || g.GetAuthority() != "" || !ep.ObservabilityMode || !ep.FailureModeAllow ||
				!ep.DisableImmediateResponse || !ep.GetMutationRules().GetDisallowAll().GetValue() ||
				ep.GetProcessingMode().GetRequestHeaderMode() != extprocv3.ProcessingMode_SKIP || ep.GetProcessingMode().GetResponseHeaderMode() != extprocv3.ProcessingMode_SKIP {
				t.Errorf("ext_proc no-op default = %v", ep)
			}

			// One resource per plugin, nothing else.
			want := []string{extProcFilterName("closedp"), extProcFilterName("openp"), pluginFilterName("closedw"), pluginFilterName("openw")}
			if got := sortedResourceNames(snap.GetResources(resourcev3.ExtensionConfigType)); !reflect.DeepEqual(got, want) {
				t.Errorf("ECDS resources %v, want %v", got, want)
			}
		})
	}
}

func mustUnmarshalAny(t *testing.T, a interface {
	UnmarshalNew() (proto.Message, error)
}) proto.Message {
	t.Helper()
	m, err := a.UnmarshalNew()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPluginExtensionConfigsSortedByResourceName(t *testing.T) {
	plugs := []plugins.Plugin{
		{Name: "a", Kind: plugins.KindWasm, Source: plugins.Source{Path: "/a.wasm"}},
		{Name: "b", Kind: plugins.KindExtProc, ExtProc: &plugins.ExtProc{Service: plugins.Service{Host: "b", Port: 1}}},
	}
	var got []string
	for _, r := range pluginExtensionConfigs(plugs, nil) {
		got = append(got, r.(*corev3.TypedExtensionConfig).Name)
	}
	if want := []string{extProcFilterName("b"), pluginFilterName("a")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
}

const ecdsEditBase = `plugins:
  - name: loc
    kind: wasm
    source: {path: /p/loc.wasm}
    config: {a: 1}
  - name: rem
    kind: wasm
    phase: pre_auth
    source: {url: "https://plugins.example.com/rem.wasm", sha256: 1111111111111111111111111111111111111111111111111111111111111111}
  - name: proc
    kind: ext_proc
    phase: post_auth
    service: {address: "proc:9000"}
`

// TestCatalogEditsOnlyChangeECDS: every plugin edit but its name, kind,
// phase and failure_mode leaves the listeners byte-identical and changes
// only that plugin's ECDS resource (plus CDS when its source or service
// host changes, and RDS when the routes' merged config legitimately
// changes).
func TestCatalogEditsOnlyChangeECDS(t *testing.T) {
	routes := map[string]model.Route{
		"a":   pluginRoute("a", model.PluginMiddleware{Name: "loc"}, model.PluginMiddleware{Name: "rem"}),
		"b":   pluginRoute("b", model.PluginMiddleware{Name: "proc"}),
		"www": pluginRoute("www"),
	}
	edit := func(old, new string) string {
		if !strings.Contains(ecdsEditBase, old) {
			t.Fatalf("base catalog has no %q", old)
		}
		return strings.Replace(ecdsEditBase, old, new, 1)
	}
	locSrc := "    source: {path: /p/loc.wasm}\n"
	procSvc := "    service: {address: \"proc:9000\"}\n"
	for _, tc := range []struct {
		name, catalog string
		ecds          []string // the ECDS resources that must change
		cds, rds      bool     // whether CDS/RDS may change
		listener      bool     // the listener must change
	}{
		{name: "sha", catalog: edit("sha256: 1111", "sha256: 2222"), ecds: []string{pluginFilterName("rem")}},
		{name: "url path", catalog: edit("rem.wasm", "rem-v2.wasm"), ecds: []string{pluginFilterName("rem")}},
		{name: "url host", catalog: edit("plugins.example.com", "cdn.example.com"), ecds: []string{pluginFilterName("rem")}, cds: true},
		{name: "path", catalog: edit("/p/loc.wasm", "/p/loc-v2.wasm"), ecds: []string{pluginFilterName("loc")}},
		{name: "config", catalog: edit("config: {a: 1}", "config: {a: 2}"), ecds: []string{pluginFilterName("loc")}, rds: true},
		{name: "vm_id", catalog: edit(locSrc, "    vm_id: shared\n"+locSrc), ecds: []string{pluginFilterName("loc")}},
		{name: "root_id", catalog: edit(locSrc, "    root_id: other\n"+locSrc), ecds: []string{pluginFilterName("loc")}},
		{name: "ext_proc timeouts", catalog: edit(procSvc, procSvc+"    timeouts: {message: 1s, max_message: 2s}\n"), ecds: []string{extProcFilterName("proc")}},
		{name: "ext_proc mode", catalog: edit(procSvc, procSvc+"    processing_mode: {request_body: buffered}\n"), ecds: []string{extProcFilterName("proc")}, rds: true},
		{name: "ext_proc mutation rules", catalog: edit(procSvc, procSvc+"    mutation_rules: {headers: false, deny: \"^x-a\"}\n"), ecds: []string{extProcFilterName("proc")}},
		{name: "ext_proc service", catalog: edit(`"proc:9000"`, `"proc2:9001"`), ecds: []string{extProcFilterName("proc")}, cds: true},
		{name: "name", catalog: edit("name: loc", "name: loc2"), listener: true},
		{name: "kind", catalog: edit("  - name: proc\n    kind: ext_proc\n    phase: post_auth\n"+procSvc, "  - name: proc\n    kind: wasm\n    phase: post_auth\n    source: {path: /p/proc.wasm}\n"), listener: true},
		{name: "phase", catalog: edit("phase: pre_auth", "phase: pre_router"), listener: true},
		{name: "failure_mode", catalog: edit(locSrc, "    failure_mode: open\n"+locSrc), listener: true},
		{name: "add", catalog: ecdsEditBase + "  - {name: zz, kind: wasm, source: {path: /p/zz.wasm}}\n", listener: true},
		{name: "remove", catalog: strings.Replace(ecdsEditBase, "  - name: proc\n    kind: ext_proc\n    phase: post_auth\n"+procSvc, "", 1), listener: true},
	} {
		for bname, build := range ecdsBuilders {
			t.Run(tc.name+"/"+bname, func(t *testing.T) {
				before := plugins.Parse("/etc/plugins.yaml", []byte(ecdsEditBase), plugins.Options{})
				after := plugins.Parse("/etc/plugins.yaml", []byte(tc.catalog), plugins.Options{})
				if len(after.Invalid) > 0 || after.LoadErr != nil {
					t.Fatalf("edited catalog: %v %v", after.LoadErr, after.Invalid)
				}
				a, err := build(routes, pluginTestConfig(before))
				if err != nil {
					t.Fatal(err)
				}
				b, err := build(routes, pluginTestConfig(after))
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
				if got := changedResources(resourceBytes(t, a, resourcev3.ClusterType), resourceBytes(t, b, resourcev3.ClusterType)); (len(got) > 0) != tc.cds {
					t.Errorf("CDS changed %v, want changed=%v", got, tc.cds)
				}
				if got := changedResources(resourceBytes(t, a, resourcev3.RouteType), resourceBytes(t, b, resourcev3.RouteType)); (len(got) > 0) != tc.rds {
					t.Errorf("RDS changed %v, want changed=%v", got, tc.rds)
				}
				if got := changedResources(resourceBytes(t, a, resourcev3.EndpointType), resourceBytes(t, b, resourcev3.EndpointType)); len(got) > 0 {
					t.Errorf("EDS changed %v", got)
				}
			})
		}
	}
}

// TestPluginRoutesComeAndGoKeepListenerAndECDS: enabling plugins on routers
// only changes RDS.
func TestPluginRoutesComeAndGoKeepListenerAndECDS(t *testing.T) {
	cat := plugins.Parse("/etc/plugins.yaml", []byte(ecdsEditBase), plugins.Options{})
	for bname, build := range ecdsBuilders {
		t.Run(bname, func(t *testing.T) {
			a, err := build(map[string]model.Route{"www": pluginRoute("www")}, pluginTestConfig(cat))
			if err != nil {
				t.Fatal(err)
			}
			b, err := build(map[string]model.Route{
				"www": pluginRoute("www"),
				"a":   pluginRoute("a", model.PluginMiddleware{Name: "loc", Config: `{"a":3}`}, model.PluginMiddleware{Name: "rem"}),
				"b":   pluginRoute("b", model.PluginMiddleware{Name: "proc", Config: `{"processing_mode":{"response_headers":"skip"}}`}),
			}, pluginTestConfig(cat))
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

// TestPluginAttemptsOnlyChangeTheirECDSResource: a retry attempt renames
// the wrapped wasm extension of that plugin's ECDS resource and nothing
// else; ext_proc plugins ignore attempts.
func TestPluginAttemptsOnlyChangeTheirECDSResource(t *testing.T) {
	cat := plugins.Parse("/etc/plugins.yaml", []byte(ecdsEditBase), plugins.Options{})
	routes := map[string]model.Route{"a": pluginRoute("a", model.PluginMiddleware{Name: "loc"})}
	for bname, build := range ecdsBuilders {
		t.Run(bname, func(t *testing.T) {
			a, err := build(routes, pluginTestConfig(cat))
			if err != nil {
				t.Fatal(err)
			}
			cfg := pluginTestConfig(cat)
			cfg.PluginAttempts = map[string]int{"rem": 3, "proc": 2, "gone": 1}
			b, err := build(routes, cfg)
			if err != nil {
				t.Fatal(err)
			}
			for _, typeURL := range []string{resourcev3.ListenerType, resourcev3.RouteType, resourcev3.ClusterType} {
				if got := changedResources(resourceBytes(t, a, typeURL), resourceBytes(t, b, typeURL)); len(got) > 0 {
					t.Errorf("%s changed: %v", typeURL, got)
				}
			}
			if got := changedResources(resourceBytes(t, a, resourcev3.ExtensionConfigType), resourceBytes(t, b, resourcev3.ExtensionConfigType)); !reflect.DeepEqual(got, []string{pluginFilterName("rem")}) {
				t.Errorf("ECDS changed %v", got)
			}
			rem := wasmOfAttempt(t, b, "rem", 3)
			if !proto.Equal(rem, wasmOf(t, a, "rem")) {
				t.Errorf("attempt changed the wasm config: %v", rem)
			}
			if got := innerExtensionName(wasmFilterBaseName, 3); got != "envoy.filters.http.wasm.retry-3" {
				t.Errorf("innerExtensionName(wasmFilterBaseName, 3) = %s", got)
			}
		})
	}
}

// TestStaticBootstrapInlinesECDS: the validate bootstrap carries each
// plugin's ECDS config inline, with nack_on_code_cache_miss cleared, and
// a reference to a missing resource is an error.
func TestStaticBootstrapInlinesECDS(t *testing.T) {
	cat := plugins.Parse("/etc/plugins.yaml", []byte(ecdsEditBase), plugins.Options{})
	snap, err := BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: map[string]model.Route{}}, pluginTestConfig(cat))
	if err != nil {
		t.Fatal(err)
	}
	if !wasmOf(t, snap, "rem").GetVmConfig().GetNackOnCodeCacheMiss() {
		t.Fatal("remote plugin without nack_on_code_cache_miss")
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
	if hcm == nil {
		t.Fatal("no https listener")
	}
	n := 0
	for _, f := range hcm.HttpFilters {
		if !strings.HasPrefix(f.Name, pluginFilterPrefix) && !strings.HasPrefix(f.Name, extProcFilterPrefix) {
			continue
		}
		n++
		if f.GetConfigDiscovery() != nil || !f.Disabled {
			t.Fatalf("%s not inlined: %v", f.Name, f)
		}
		ec := extensionConfig(t, snap, f.Name)
		if f.Name != pluginFilterName("rem") {
			if !proto.Equal(f.GetTypedConfig(), ec.GetTypedConfig()) {
				t.Errorf("%s inline config differs from its ECDS resource", f.Name)
			}
			continue
		}
		ewm := &matchingv3.ExtensionWithMatcher{}
		w := &wasmfilterv3.Wasm{}
		if err := f.GetTypedConfig().UnmarshalTo(ewm); err != nil {
			t.Fatal(err)
		}
		if err := ewm.GetExtensionConfig().GetTypedConfig().UnmarshalTo(w); err != nil {
			t.Fatal(err)
		}
		if w.GetConfig().GetVmConfig().GetNackOnCodeCacheMiss() || w.GetConfig().GetVmConfig().GetCode().GetRemote().GetSha256() == "" {
			t.Errorf("inlined remote plugin = %v", w)
		}
	}
	if n != 3 {
		t.Errorf("%d plugin filters inlined", n)
	}
	// The snapshot itself is untouched.
	if !wasmOf(t, snap, "rem").GetVmConfig().GetNackOnCodeCacheMiss() {
		t.Error("StaticBootstrap modified the snapshot")
	}

	var listeners, rcs []cachetypes.Resource
	for _, r := range snap.GetResources(resourcev3.ListenerType) {
		listeners = append(listeners, r)
	}
	for _, r := range snap.GetResources(resourcev3.RouteType) {
		rcs = append(rcs, r)
	}
	noECDS, err := cachev3.NewSnapshot("1", map[resourcev3.Type][]cachetypes.Resource{resourcev3.ListenerType: listeners, resourcev3.RouteType: rcs})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := StaticBootstrap(noECDS, "/tmp/cert.yaml"); err == nil || !strings.Contains(err.Error(), "missing extension config") {
		t.Errorf("missing ECDS resource: err = %v", err)
	}
}

func staticHCM(t *testing.T, l *listenerv3.Listener) *hcmv3.HttpConnectionManager {
	t.Helper()
	for _, fc := range l.FilterChains {
		for _, f := range fc.Filters {
			hcm := &hcmv3.HttpConnectionManager{}
			if f.GetTypedConfig().UnmarshalTo(hcm) == nil {
				return hcm
			}
		}
	}
	t.Fatalf("listener %s has no HCM", l.Name)
	return nil
}
