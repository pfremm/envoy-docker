package xds_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	fileaccesslogv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/file/v3"
	tcpproxyv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
	"github.com/bryanpfremm/envoy-control-plane/internal/xds"
)

// TestEnvoyLiveTCPPluginFilterState starts a real Envoy on the static
// bootstrap of a TCP router enabling a network wasm plugin and a network
// dynamic module (replaced by the no-op, as the check command does), both
// with the nasty router config, proxies one connection to a local upstream
// and logs both filter state values with the tcp_proxy access log: what
// Envoy stored must decode to exactly the merged config, '%' commands
// unexpanded. Needs ENVOY_BIN and a free loopback port.
func TestEnvoyLiveTCPPluginFilterState(t *testing.T) {
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin == "" {
		t.Skip("ENVOY_BIN not set")
	}
	dir := t.TempDir()
	module := filepath.Join(dir, "plugin.wasm")
	if err := os.WriteFile(module, xds.PlaceholderWasmModule, 0o644); err != nil {
		t.Fatal(err)
	}
	cat := plugins.Parse("plugins.yaml", []byte(`plugins:
  - {name: tcp-wasm, kind: wasm, layer: network, failure_mode: open, source: {path: `+module+`}, config: {tag: default, keep: 1}}
  - {name: tcp-native, kind: dynamic_module, layer: network, module: tcpstats, filter_name: stats, envoy_version: "1.37.0", config: {tag: native}}
`), plugins.Options{EnvoyVersion: "1.37.0"})
	if len(cat.Plugins) != 2 {
		t.Fatalf("catalog: %v %v", cat.LoadErr, cat.Invalid)
	}

	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	port := freePort(t)
	tcp := model.TCPConfiguration{
		Routers: map[string]model.TCPRouter{"db": {Name: "db", Rule: hostSNIRule("*"), RuleExpr: "HostSNI(`*`)", ServiceName: "db", Entrypoints: []string{"db"},
			Middlewares: []model.Middleware{
				{Name: "w", Plugin: &model.PluginMiddleware{Name: "tcp-wasm", Config: nastyRouterConfig}},
				{Name: "n", Plugin: &model.PluginMiddleware{Name: "tcp-native", Config: nastyRouterConfig}},
			}}},
		Services: map[string]model.TCPService{"db": {Name: "db", Endpoints: []model.Endpoint{{Address: "127.0.0.1", Port: uint32(upstream.Addr().(*net.TCPAddr).Port)}}}},
	}
	snap, err := xds.BuildSnapshotForConfigWithTCP("1", model.HTTPConfiguration{}, tcp, xds.Config{
		BaseDomain: "example.com", HTTPPort: 1, HTTPSPort: 2, CertSecretName: "cert", ACMESDSClusterName: "acme", Plugins: cat,
		TCPEntrypoints: map[string]uint32{"db": port},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := xds.StaticBootstrap(snap, filepath.Join(dir, "cert.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// Keep only the TCP listener and its cluster; log the filter state.
	logPath := filepath.Join(dir, "access.log")
	var listeners []*listenerv3.Listener
	for _, l := range b.StaticResources.Listeners {
		if l.Name != "tcp_listener__db" {
			continue
		}
		l.Address.GetSocketAddress().Address = "127.0.0.1"
		filters := l.FilterChains[0].Filters
		proxy := &tcpproxyv3.TcpProxy{}
		if err := filters[len(filters)-1].GetTypedConfig().UnmarshalTo(proxy); err != nil {
			t.Fatal(err)
		}
		proxy.AccessLog = []*accesslogv3.AccessLog{{Name: "envoy.access_loggers.file", ConfigType: &accesslogv3.AccessLog_TypedConfig{TypedConfig: mustMarshal(t, &fileaccesslogv3.FileAccessLog{
			Path: logPath,
			AccessLogFormat: &fileaccesslogv3.FileAccessLog_LogFormat{LogFormat: &corev3.SubstitutionFormatString{
				Format: &corev3.SubstitutionFormatString_TextFormatSource{TextFormatSource: &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{
					InlineString: "%FILTER_STATE(envoy-control-plane.plugins.tcp-wasm:PLAIN)%\n%FILTER_STATE(envoy-control-plane.dynamic_modules.stats:PLAIN)%\n",
				}}},
			}},
		})}}}
		filters[len(filters)-1].ConfigType = &listenerv3.Filter_TypedConfig{TypedConfig: mustMarshal(t, proxy)}
		listeners = append(listeners, l)
	}
	var clusters []*clusterv3.Cluster
	for _, c := range b.StaticResources.Clusters {
		if c.Name == model.NamedTCPServiceClusterName("db") {
			clusters = append(clusters, c)
		}
	}
	b.StaticResources.Listeners, b.StaticResources.Clusters = listeners, clusters
	out, err := protojson.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := filepath.Join(dir, "bootstrap.json")
	if err := os.WriteFile(bootstrap, out, 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, envoyBin, "-c", bootstrap, "--disable-hot-restart", "--use-dynamic-base-id", "--log-level", "warn")
	var stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stderr, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	var conn net.Conn
	for deadline := time.Now().Add(15 * time.Second); ; {
		if conn, err = net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(int(port)), time.Second); err == nil {
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err = conn.Write([]byte("ping\n")); err == nil {
				var line string
				if line, err = bufio.NewReader(conn).ReadString('\n'); err == nil && line == "ping\n" {
					break
				}
			}
			conn.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("no echo through envoy: %v\n%s", err, stderr.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	conn.Close()

	var logged []string
	for deadline := time.Now().Add(10 * time.Second); len(logged) < 2; time.Sleep(100 * time.Millisecond) {
		data, _ := os.ReadFile(logPath)
		logged = strings.FieldsFunc(string(data), func(r rune) bool { return r == '\n' })
		if time.Now().After(deadline) {
			t.Fatalf("access log %q\n%s", data, stderr.String())
		}
	}
	for i, plugin := range []string{"tcp-wasm", "tcp-native"} {
		want, err := cat.Plugins[plugin].MergedConfigJSON(nastyRouterConfig)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(logged[i], "%") {
			t.Errorf("%s: a raw '%%' reached Envoy: %s", plugin, logged[i])
		}
		var got, exp any
		if err := json.Unmarshal([]byte(logged[i]), &got); err != nil {
			t.Fatalf("%s: logged value is not JSON: %v: %s", plugin, err, logged[i])
		}
		if err := json.Unmarshal([]byte(want), &exp); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, exp) {
			t.Errorf("%s filter state decodes to\n%v\nwant\n%v", plugin, got, exp)
		}
	}
}

func freePort(t *testing.T) uint32 {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return uint32(l.Addr().(*net.TCPAddr).Port)
}
