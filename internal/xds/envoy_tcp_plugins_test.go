package xds_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	netsetfilterstatev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/set_filter_state/v3"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
	"github.com/bryanpfremm/envoy-control-plane/internal/xds"
)

// nastyRouterConfig is a plugin.config label exercising every character
// that could matter in an Envoy format string or in JSON: Envoy commands,
// a doubled and an escaped '%', quotes, backslashes, a newline and
// non-ASCII text.
const nastyRouterConfig = `{"env":"%ENVIRONMENT(HOME)%","pct":"%%","bs_pct":"\\%","quote":"a\"b","bs":"c:\\d","nl":"x\ny","uni":"zürich ☃ \u2028","%key%":"%START_TIME%","n":42}`

// tcpPluginSnapshot builds a snapshot whose TCP routers enable network
// wasm and dynamic module plugins (open and closed, with and without a
// router config, raw and passthrough) next to an HTTP wasm plugin.
func tcpPluginSnapshot(t *testing.T, module string) cachev3.ResourceSnapshot {
	t.Helper()
	cat := plugins.Parse("plugins.yaml", []byte(`plugins:
  - {name: http-hdr, kind: wasm, source: {path: `+module+`}}
  - {name: tcp-closed, kind: wasm, layer: network, source: {path: `+module+`}, config: {tag: default}}
  - {name: tcp-open, kind: wasm, layer: network, failure_mode: open, vm_id: shared-tcp, source: {path: `+module+`}}
  - {name: tcp-shared, kind: wasm, layer: network, vm_id: shared-tcp, root_id: other, source: {path: `+module+`}}
  - name: tcp-remote
    kind: wasm
    layer: network
    source: {url: "https://plugins.example.com/tcp.wasm", sha256: "`+strings.Repeat("0", 64)+`"}
  - {name: tcp-native, kind: dynamic_module, layer: network, module: tcpstats, envoy_version: "1.37.0", config: {tag: x}}
  - {name: tcp-native-open, kind: dynamic_module, layer: network, failure_mode: open, module: tcpstats, filter_name: other, envoy_version: "1.37.0"}
`), plugins.Options{EnvoyVersion: "1.37.0"})
	if len(cat.Plugins) != 7 {
		t.Fatalf("catalog: %v %v", cat.LoadErr, cat.Invalid)
	}
	mw := func(router string, names ...string) []model.Middleware {
		var out []model.Middleware
		for _, n := range names {
			pm := &model.PluginMiddleware{Name: n}
			if n == "tcp-closed" || n == "tcp-native" || n == "tcp-open" {
				pm.Config = nastyRouterConfig
			}
			out = append(out, model.Middleware{Name: router + "-" + n, Plugin: pm})
		}
		return out
	}
	tcp := model.TCPConfiguration{
		Routers: map[string]model.TCPRouter{
			"raw": {Name: "raw", Rule: hostSNIRule("*"), RuleExpr: "HostSNI(`*`)", ServiceName: "db", Entrypoints: []string{"db"},
				Middlewares: mw("raw", "tcp-closed", "tcp-open", "tcp-native", "tcp-remote")},
			"tls": {Name: "tls", Rule: hostSNIRule("db.example.com"), RuleExpr: "HostSNI(`db.example.com`)", ServiceName: "db", Entrypoints: []string{"tls"}, TLSPassthrough: true,
				Middlewares: mw("tls", "tcp-shared", "tcp-native-open")},
			"plain": {Name: "plain", Rule: hostSNIRule("*"), RuleExpr: "HostSNI(`*`)", ServiceName: "db", Entrypoints: []string{"tls"}, TLSPassthrough: true},
		},
		Services: map[string]model.TCPService{"db": {Name: "db", Endpoints: []model.Endpoint{{Address: "127.0.0.1", Port: 5432}}}},
	}
	snap, err := xds.BuildSnapshotForConfigWithTCP("1", model.HTTPConfiguration{Routes: map[string]model.Route{
		"a": {Subdomain: "a", RouterName: "a", Source: model.SourceDocker, Endpoints: []model.Endpoint{{Address: "127.0.0.1", Port: 1}},
			Middlewares: []model.Middleware{{Name: "h", Plugin: &model.PluginMiddleware{Name: "http-hdr"}}}},
	}}, tcp, xds.Config{
		BaseDomain: "example.com", HTTPPort: envPort(t, "ENVOY_VALIDATE_HTTP_PORT", 18080), HTTPSPort: envPort(t, "ENVOY_VALIDATE_HTTPS_PORT", 18443),
		CertSecretName: "cert", ACMESDSClusterName: "acme", Plugins: cat,
		TCPEntrypoints: map[string]uint32{"db": envPort(t, "ENVOY_VALIDATE_TCP_PORT", 18432), "tls": envPort(t, "ENVOY_VALIDATE_TCP_TLS_PORT", 18433)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func hostSNIRule(v string) model.Rule { return model.Rule{Node: model.AtomNode(model.NewSNI(v))} }

// TestEnvoyValidatesTCPPluginSnapshot renders TCP routers with network
// wasm and dynamic module plugins, failing open and closed, with router
// configs full of format-string and JSON specials, and runs `envoy --mode
// validate` on it: the network wasm VM is created from
// xds.PlaceholderWasmModule, every dynamic module is replaced by the no-op
// RBAC filter, and the set_filter_state format strings are parsed. Same
// environment as TestEnvoyValidatesHTTPSStaticRoutes.
func TestEnvoyValidatesTCPPluginSnapshot(t *testing.T) {
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin == "" {
		t.Skip("ENVOY_BIN not set")
	}
	dir := t.TempDir()
	module := filepath.Join(dir, "plugin.wasm")
	if err := os.WriteFile(module, xds.PlaceholderWasmModule, 0o644); err != nil {
		t.Fatal(err)
	}
	snap := tcpPluginSnapshot(t, module)
	if got, want := xds.DynamicModulePlugins(snap), []string{"tcp-native (libtcpstats.so)", "tcp-native-open (libtcpstats.so)"}; !reflect.DeepEqual(got, want) {
		t.Errorf("DynamicModulePlugins = %v, want %v", got, want)
	}
	runEnvoyValidate(t, envoyBin, dir, snap)

	// The escaping is what makes the router configs valid: with the '%'
	// left in, Envoy refuses the format strings (and would expand the
	// ones it knows).
	if _, err := envoyValidate(t, envoyBin, t.TempDir(), snap, func(b *bootstrapv3.Bootstrap) {
		unescapeFilterStateFormats(t, b)
	}); err == nil {
		t.Error("envoy accepted router configs with raw '%' commands")
	}

	// A local module that only exists in the Envoy container is
	// validated with the placeholder module, as for HTTP plugins.
	missing := tcpPluginSnapshot(t, "/nonexistent/tcp.wasm")
	if _, err := envoyValidate(t, envoyBin, t.TempDir(), missing, nil); err == nil {
		t.Error("envoy accepted a missing network module")
	}
	var replaced []string
	pdir := t.TempDir()
	if out, err := envoyValidate(t, envoyBin, pdir, missing, func(b *bootstrapv3.Bootstrap) {
		var perr error
		if replaced, perr = xds.PlaceholderMissingPluginFiles(b, pdir); perr != nil {
			t.Fatal(perr)
		}
	}); err != nil {
		t.Fatalf("placeholder network module rejected: %v\n%s", err, out)
	}
	if !reflect.DeepEqual(replaced, []string{"/nonexistent/tcp.wasm"}) {
		t.Errorf("replaced = %v", replaced)
	}
}

// unescapeFilterStateFormats turns every \u0025 of the bootstrap's
// set_filter_state format strings back into a raw '%'.
func unescapeFilterStateFormats(t *testing.T, b *bootstrapv3.Bootstrap) {
	t.Helper()
	n := 0
	for _, l := range b.GetStaticResources().GetListeners() {
		for _, fc := range l.GetFilterChains() {
			for _, f := range fc.GetFilters() {
				cfg := &netsetfilterstatev3.Config{}
				if !f.GetTypedConfig().MessageIs(cfg) {
					continue
				}
				if err := f.GetTypedConfig().UnmarshalTo(cfg); err != nil {
					t.Fatal(err)
				}
				for _, v := range cfg.OnNewConnection {
					ds := v.GetFormatString().GetTextFormatSource()
					ds.Specifier = &corev3.DataSource_InlineString{InlineString: strings.ReplaceAll(ds.GetInlineString(), `\u0025`, "%")}
					n++
				}
				a, err := anypb.New(cfg)
				if err != nil {
					t.Fatal(err)
				}
				f.ConfigType = &listenerv3.Filter_TypedConfig{TypedConfig: a}
			}
		}
	}
	if n == 0 {
		t.Fatal("no set_filter_state values in the bootstrap")
	}
}
