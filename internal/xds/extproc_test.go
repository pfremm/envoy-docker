package xds

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	upstreamhttpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/envoyproxy/go-control-plane/pkg/wellknown"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
)

func testExtProcCatalog(t *testing.T) *plugins.Config {
	t.Helper()
	c := plugins.Parse("/etc/plugins.yaml", []byte(`plugins:
  - name: tagger
    kind: ext_proc
    service: {address: "ext-proc:9000"}
  - name: guard
    kind: ext_proc
    phase: post_auth
    failure_mode: open
    service: {address: "proc.example.com:8443", tls: true}
    processing_mode: {response_headers: skip, request_body: buffered}
    timeouts: {message: 1s, max_message: 3s}
    mutation_rules: {routing_headers: true, deny: "^x-secret", reject_disallowed: true, immediate_response: false}
  - name: hdr
    kind: wasm
    source: {path: /etc/envoy/plugins/hdr.wasm}
`), plugins.Options{})

	if c.LoadErr != nil || len(c.Plugins) != 3 {
		t.Fatalf("catalog: %v %v", c.LoadErr, c.Invalid)
	}
	return c
}

func TestExtProcFilterInstalledDisabledInPhase(t *testing.T) {
	snap, err := BuildSnapshot("1", map[string]model.Route{}, pluginTestConfig(testExtProcCatalog(t)))
	if err != nil {
		t.Fatal(err)
	}
	hcm := httpsHCM(t, snap)
	names := filterNames(hcm)
	want := []string{hstsRouteFilterName, localRLFilterName, basicAuthRemoveFilterName, extProcFilterName("guard"),
		grpcWebFilterName, bufferLimitFilterName, pluginFilterName("hdr"), extProcFilterName("tagger"), wellknown.Router}
	if got := subsequence(names, want...); !reflect.DeepEqual(got, want) {
		t.Fatalf("ext_proc slots:\n got %v\nwant %v\n(all %v)", got, want, names)
	}
	n := 0
	for _, name := range names {
		if strings.HasPrefix(name, extProcFilterPrefix) {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d ext_proc filters in %v", n, names)
	}

	decode := func(name string) *extprocv3.ExternalProcessor {
		t.Helper()
		f := httpFilterByName(t, hcm, extProcFilterName(name))
		if !f.Disabled {
			t.Errorf("%s enabled listener-wide", name)
		}
		ep := &extprocv3.ExternalProcessor{}
		if err := extensionConfig(t, snap, extProcFilterName(name)).GetTypedConfig().UnmarshalTo(ep); err != nil {
			t.Fatal(err)
		}
		return ep
	}
	tg := decode("tagger")
	g := tg.GetGrpcService().GetEnvoyGrpc()
	if g.GetClusterName() != "plugin_service__tagger" || g.GetAuthority() != "ext-proc:9000" || tg.FailureModeAllow ||
		tg.GetMessageTimeout().AsDuration().Milliseconds() != 200 || tg.MaxMessageTimeout != nil || tg.StatPrefix != "tagger" || tg.DisableImmediateResponse {
		t.Errorf("tagger = %v", tg)
	}
	m := tg.GetProcessingMode()
	if m.RequestHeaderMode != extprocv3.ProcessingMode_SEND || m.ResponseHeaderMode != extprocv3.ProcessingMode_SEND ||
		m.RequestBodyMode != extprocv3.ProcessingMode_NONE || m.ResponseBodyMode != extprocv3.ProcessingMode_NONE ||
		m.RequestTrailerMode != extprocv3.ProcessingMode_SKIP || m.ResponseTrailerMode != extprocv3.ProcessingMode_SKIP {
		t.Errorf("tagger mode = %v", m)
	}
	r := tg.GetMutationRules()
	if r.GetDisallowAll().GetValue() || r.GetAllowAllRouting().GetValue() || r.GetAllowEnvoy().GetValue() || r.GetDisallowIsError().GetValue() || r.AllowExpression != nil || r.DisallowExpression != nil {
		t.Errorf("tagger rules = %v", r)
	}

	gd := decode("guard")
	if !gd.FailureModeAllow || gd.GetGrpcService().GetEnvoyGrpc().GetAuthority() != "proc.example.com" || gd.GetMessageTimeout().AsDuration().Seconds() != 1 ||
		gd.GetMaxMessageTimeout().AsDuration().Seconds() != 3 || !gd.DisableImmediateResponse ||
		gd.GetProcessingMode().ResponseHeaderMode != extprocv3.ProcessingMode_SKIP || gd.GetProcessingMode().RequestBodyMode != extprocv3.ProcessingMode_BUFFERED {
		t.Errorf("guard = %v", gd)
	}
	if r := gd.GetMutationRules(); !r.GetAllowAllRouting().GetValue() || !r.GetDisallowIsError().GetValue() || r.GetDisallowExpression().GetRegex() != "^x-secret" {
		t.Errorf("guard rules = %v", r)
	}

	clusters := snap.GetResources(resourcev3.ClusterType)
	h2 := func(c *clusterv3.Cluster) bool {
		opts := &upstreamhttpv3.HttpProtocolOptions{}
		a := c.GetTypedExtensionProtocolOptions()[httpProtocolOptionsName]
		return a != nil && a.UnmarshalTo(opts) == nil && opts.GetExplicitHttpConfig().GetHttp2ProtocolOptions() != nil
	}
	tc, ok := clusters["plugin_service__tagger"].(*clusterv3.Cluster)
	if !ok || !h2(tc) || tc.TransportSocket != nil {
		t.Fatalf("tagger cluster = %v", tc)
	}
	sa := tc.GetLoadAssignment().GetEndpoints()[0].GetLbEndpoints()[0].GetEndpoint().GetAddress().GetSocketAddress()
	if sa.GetAddress() != "ext-proc" || sa.GetPortValue() != 9000 || tc.GetType() != clusterv3.Cluster_STRICT_DNS {
		t.Errorf("tagger endpoint = %v", sa)
	}
	gc, ok := clusters["plugin_service__guard"].(*clusterv3.Cluster)
	if !ok || !h2(gc) || gc.TransportSocket == nil {
		t.Fatalf("guard cluster = %v", gc)
	}
	tlsCtx := &tlsv3.UpstreamTlsContext{}
	if err := gc.GetTransportSocket().GetTypedConfig().UnmarshalTo(tlsCtx); err != nil {
		t.Fatal(err)
	}
	if tlsCtx.Sni != "proc.example.com" || !reflect.DeepEqual(tlsCtx.GetCommonTlsContext().GetAlpnProtocols(), []string{"h2"}) ||
		tlsCtx.GetCommonTlsContext().GetValidationContext().GetMatchTypedSubjectAltNames()[0].GetMatcher().GetExact() != "proc.example.com" {
		t.Errorf("guard tls = %v", tlsCtx)
	}
	if _, ok := clusters["plugin_source__tagger"]; ok {
		t.Error("source cluster for an ext_proc plugin")
	}
}

func TestExtProcPerRouteEnable(t *testing.T) {
	routes := map[string]model.Route{
		"on":       pluginRoute("on", model.PluginMiddleware{Name: "tagger"}),
		"override": pluginRoute("override", model.PluginMiddleware{Name: "tagger", Config: `{"processing_mode":{"response_headers":"skip","request_body":"streamed"}}`}),
		"guarded":  pluginRoute("guarded", model.PluginMiddleware{Name: "guard"}),
		"off":      pluginRoute("off"),
	}
	for name, build := range map[string]func() (cachev3.ResourceSnapshot, error){
		"legacy": func() (cachev3.ResourceSnapshot, error) {
			return BuildSnapshot("1", routes, pluginTestConfig(testExtProcCatalog(t)))
		},
		"config": func() (cachev3.ResourceSnapshot, error) {
			return BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: routes}, pluginTestConfig(testExtProcCatalog(t)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			snap, err := build()
			if err != nil {
				t.Fatal(err)
			}
			byName := routesByName(httpsRouteConfig(t, snap))
			mode := func(route, plugin string) *extprocv3.ProcessingMode {
				t.Helper()
				er := byName[route]
				if er == nil {
					t.Fatalf("route %s missing", route)
				}
				a := er.GetTypedPerFilterConfig()[extProcFilterName(plugin)]
				if a == nil {
					return nil
				}
				pr := &extprocv3.ExtProcPerRoute{}
				if err := a.UnmarshalTo(pr); err != nil {
					t.Fatalf("%s: %v", route, err)
				}
				if pr.GetOverrides() == nil {
					t.Fatalf("%s: per-route config without overrides: %v", route, pr)
				}
				return pr.GetOverrides().GetProcessingMode()
			}
			if m := mode("on", "tagger"); m == nil || m.ResponseHeaderMode != extprocv3.ProcessingMode_SEND || m.RequestBodyMode != extprocv3.ProcessingMode_NONE {
				t.Errorf("on: %v", m)
			}
			if m := mode("override", "tagger"); m == nil || m.ResponseHeaderMode != extprocv3.ProcessingMode_SKIP || m.RequestBodyMode != extprocv3.ProcessingMode_STREAMED || m.RequestHeaderMode != extprocv3.ProcessingMode_SEND {
				t.Errorf("override: %v", m)
			}
			if m := mode("on", "guard"); m != nil {
				t.Errorf("on enables guard: %v", m)
			}
			if mode("off", "tagger") != nil || mode("off", "guard") != nil {
				t.Error("off route enables an ext_proc plugin")
			}
			if byName["on"].GetMetadata().GetFilterMetadata()[pluginMetadataNamespace] != nil {
				t.Error("ext_proc config written to route metadata")
			}
			// WebSockets: a buffered body mode disables the upgrade (it
			// would wait forever for the end of the body); header-only and
			// streamed modes keep it.
			upgradeOff := func(route string) bool {
				u := byName[route].GetRoute().GetUpgradeConfigs()
				return len(u) == 1 && u[0].GetUpgradeType() == websocketUpgradeType && u[0].GetEnabled() != nil && !u[0].GetEnabled().GetValue()
			}
			if !upgradeOff("guarded") {
				t.Errorf("guarded (buffered) keeps websocket upgrades: %v", byName["guarded"].GetRoute().GetUpgradeConfigs())
			}
			for _, r := range []string{"on", "override", "off"} {
				if upgradeOff(r) {
					t.Errorf("%s: websocket upgrade disabled", r)
				}
			}
		})
	}
}

func TestExtProcRouteOverrideRejectedIndividually(t *testing.T) {
	routes := map[string]model.Route{
		"good":   pluginRoute("good", model.PluginMiddleware{Name: "tagger", Config: `{"processing_mode":{"request_body":"buffered"}}`}),
		"badkey": pluginRoute("badkey", model.PluginMiddleware{Name: "tagger", Config: `{"value":"x"}`}),
		"badval": pluginRoute("badval", model.PluginMiddleware{Name: "tagger", Config: `{"processing_mode":{"request_body":"everything"}}`}),
	}
	obs := &recordingRouters{RouterCounts: &metrics.RouterCounts{}}
	cfg := pluginTestConfig(testExtProcCatalog(t))
	cfg.Routers = obs
	snap, err := BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: routes}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	byName := routesByName(httpsRouteConfig(t, snap))
	if byName["good"] == nil || byName["badkey"] != nil || byName["badval"] != nil {
		t.Fatalf("served: good=%v badkey=%v badval=%v", byName["good"] != nil, byName["badkey"] != nil, byName["badval"] != nil)
	}
	if got, want := rejectionRows(obs.records), "docker|router|badkey|plugin\ndocker|router|badval|plugin\n"; got != want {
		t.Errorf("records:\n%s\nwant:\n%s", got, want)
	}
}

// TestListenerUnchangedWhenExtProcRoutesComeAndGo: enabling an ext_proc
// plugin on a router (with or without a processing mode override) changes
// RDS only.
func TestListenerUnchangedWhenExtProcRoutesComeAndGo(t *testing.T) {
	cat := testExtProcCatalog(t)
	base := map[string]model.Route{"www": pluginRoute("www")}
	with := map[string]model.Route{
		"www": pluginRoute("www"),
		"a":   pluginRoute("a", model.PluginMiddleware{Name: "tagger", Config: `{"processing_mode":{"response_body":"streamed"}}`}),
		"b":   pluginRoute("b", model.PluginMiddleware{Name: "guard"}, model.PluginMiddleware{Name: "tagger"}, model.PluginMiddleware{Name: "hdr"}),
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
			before, err := build(base)
			if err != nil {
				t.Fatal(err)
			}
			after, err := build(with)
			if err != nil {
				t.Fatal(err)
			}
			b, a := listenerBytes(t, before), listenerBytes(t, after)
			if !reflect.DeepEqual(keysOf(b), keysOf(a)) {
				t.Fatal("listener set changed")
			}
			for l := range b {
				if !bytes.Equal(a[l], b[l]) {
					t.Errorf("adding ext_proc routers changed listener %s", l)
				}
			}
			if reflect.DeepEqual(httpsRouteConfig(t, after).String(), httpsRouteConfig(t, before).String()) {
				t.Error("ext_proc routers did not change RDS")
			}
		})
	}
}

func TestRecompiledRouteDropsStaleExtProcEnable(t *testing.T) {
	er := &routev3.Route{}
	if err := applyRoutePlugin(er, &model.PluginMiddleware{Name: "tagger", ResolvedKind: plugins.KindExtProc, ResolvedConfig: plugins.DefaultProcessingMode.ResolvedJSON()}); err != nil {
		t.Fatal(err)
	}
	if er.TypedPerFilterConfig[extProcFilterName("tagger")] == nil {
		t.Fatal("not enabled")
	}
	if err := applyRouteMiddlewares(er, []model.Middleware{{Name: "c", CORS: &model.CORSMiddleware{AllowOrigins: []string{"*"}}}}); err != nil {
		t.Fatal(err)
	}
	if er.TypedPerFilterConfig[extProcFilterName("tagger")] != nil {
		t.Errorf("stale ext_proc enable kept: %v", er)
	}
	if err := applyRoutePlugin(&routev3.Route{}, &model.PluginMiddleware{Name: "tagger", ResolvedKind: plugins.KindExtProc, ResolvedConfig: "{}x"}); err == nil {
		t.Error("garbage resolved config accepted")
	}
}
