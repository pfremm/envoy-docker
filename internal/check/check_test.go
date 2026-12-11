package check

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	cachetypes "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"gopkg.in/yaml.v3"

	"github.com/bryanpfremm/envoy-control-plane/internal/config"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/pipeline"
)

// baseEnv is the settings every fixture is checked with.
var baseEnv = map[string]string{
	"BASE_DOMAIN":     "example.com",
	"DOCKER_NETWORK":  "proxy",
	"TCP_ENTRYPOINTS": "db=5432",
}

type result struct {
	code           int
	stdout, stderr string
}

// run runs the check command with args (fixture paths relative to
// testdata) and env over baseEnv; a "" value unsets a variable.
func run(t *testing.T, env map[string]string, args ...string) result {
	t.Helper()
	vars := map[string]string{}
	for k, v := range baseEnv {
		vars[k] = v
	}
	for k, v := range env {
		if v == "" {
			delete(vars, k)
		} else {
			vars[k] = v
		}
	}
	lookup := func(k string) (string, bool) {
		v, ok := vars[k]
		return v, ok
	}
	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr, lookup)
	return result{code, stdout.String(), stderr.String()}
}

func td(name string) string { return filepath.Join("testdata", name) }

func mustContain(t *testing.T, what, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			t.Errorf("%s does not contain %q:\n%s", what, sub, s)
		}
	}
}

// TestCheckClean: a clean compose + static config exits 0 and lists every
// route with its upstream, entrypoints and source.
func TestCheckClean(t *testing.T) {
	r := run(t, nil, "--compose", td("compose.yml"), "--static", td("static.yaml"))
	if r.code != ExitOK {
		t.Fatalf("exit %d, stderr:\n%s\nstdout:\n%s", r.code, r.stderr, r.stdout)
	}
	mustContain(t, "report", r.stdout,
		"Accepted routes (4):",
		"app.example.com", "Host(app.example.com) && PathPrefix(/api)", "api (http-service/api)", "192.0.2.1:8080", "api-ratelimit",
		"whoami.example.com", "192.0.2.4:80", "demo-whoami-1/whoami",
		"nas.example.com", "192.168.1.10:5000", "static", "testdata/static.yaml[0]",
		"router.example.com",
		"Accepted TCP routers (1):", "pg", "HostSNI(*)", "192.0.2.3:5432", "db",
		"Rejected (0):",
		"5 routes accepted, 0 rejected, snapshot version ",
	)
	if strings.Contains(r.stdout, "internal.example.com") {
		t.Error("envoy.enable=false service was routed")
	}
	// Rows are sorted by host.
	if strings.Index(r.stdout, "app.example.com") > strings.Index(r.stdout, "whoami.example.com") {
		t.Error("routes are not sorted by host")
	}
	if r.stderr != "" {
		t.Errorf("stderr = %q", r.stderr)
	}
}

// TestCheckInterpolationFromEnv: label values are interpolated from the
// environment.
func TestCheckInterpolationFromEnv(t *testing.T) {
	r := run(t, map[string]string{"WHOAMI_SUBDOMAIN": "hello"}, "--compose", td("compose.yml"))
	if r.code != ExitOK || !strings.Contains(r.stdout, "hello.example.com") || strings.Contains(r.stdout, "whoami.example.com") {
		t.Fatalf("exit %d:\n%s%s", r.code, r.stdout, r.stderr)
	}
}

// TestCheckRejections: a bad label and a bad static router exit 1, print
// both rejections with their reasons, and reject only those routers.
func TestCheckRejections(t *testing.T) {
	r := run(t, nil, "--compose", td("compose-bad.yml"), "--static", td("static-bad.yaml"))
	if r.code != ExitRejected {
		t.Fatalf("exit %d, want 1:\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "report", r.stdout,
		"Accepted routes (3):", "fine.example.com", "whoami.example.com", "nas.example.com",
		"Rejected (2):",
		"compose", "demo-broken-1 (", "router", "bad", "invalid_label", `router "bad": invalid port "not-a-port"`,
		"static", "testdata/static-bad.yaml[1]", "oops", "static_config", `unsupported protocol "gopher"`,
		"3 routes accepted, 2 rejected",
	)
}

// TestCheckNegativeRetryPerTryTimeout: a retry middleware with a negative
// pertrytimeout (which Envoy would NACK) is caught without --envoy-bin. Only
// the router using it is rejected; the clean router is still accepted.
func TestCheckNegativeRetryPerTryTimeout(t *testing.T) {
	r := run(t, nil, "--compose", td("compose-negative-retry.yml"))
	if r.code != ExitRejected {
		t.Fatalf("exit %d, want 1:\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "report", r.stdout,
		"Accepted routes (1):", "clean.example.com",
		"Rejected (2):",
		"middleware", "flaky", "invalid_label",
		"router", "flakyapp", "invalid_reference", `references invalid middleware "flaky"`,
		`retry.pertrytimeout "-1s" must be a positive duration`,
		"1 routes accepted, 2 rejected",
	)
	rejected := r.stdout[strings.Index(r.stdout, "Rejected ("):]
	if strings.Contains(rejected, " clean ") {
		t.Errorf("clean router reported as rejected:\n%s", r.stdout)
	}
}

// TestCheckOversizedRegex: a replacepathregex whose RE2 program would
// exceed Envoy's size limit (which Envoy would NACK) is caught without
// --envoy-bin. Only the router using it is rejected; the clean router is
// still accepted.
func TestCheckOversizedRegex(t *testing.T) {
	r := run(t, nil, "--compose", td("compose-re2-size.yml"))
	if r.code != ExitRejected {
		t.Fatalf("exit %d, want 1:\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "report", r.stdout,
		"Accepted routes (1):", "clean.example.com",
		"Rejected (2):",
		"middleware", "bigrewrite", "invalid_label",
		"router", "legacyapp", "invalid_reference", `references invalid middleware "bigrewrite"`,
		"RE2 program size estimate 804 exceeds Envoy's max program size of 100",
		"1 routes accepted, 2 rejected",
	)
	rejected := r.stdout[strings.Index(r.stdout, "Rejected ("):]
	if strings.Contains(rejected, " clean ") {
		t.Errorf("clean router reported as rejected:\n%s", r.stdout)
	}
}

// TestCheckUnsupportedUnicodeClass: a forwardauth authresponseheaderregex
// with a \p name Envoy's RE2 does not support (\p{ASCII}) is caught by the
// control plane. Only the router using it is rejected.
func TestCheckUnsupportedUnicodeClass(t *testing.T) {
	r := run(t, nil, "--compose", td("compose-re2-unicode-class.yml"))
	if r.code != ExitRejected {
		t.Fatalf("exit %d, want 1:\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "report", r.stdout,
		"Accepted routes (1):", "clean.example.com",
		"Rejected (2):",
		"middleware", "fa", "invalid_label",
		"router", "authapp", "invalid_reference", `references invalid middleware "fa"`,
		`Unicode class \p{ASCII} is not supported by Envoy's RE2`,
		"1 routes accepted, 2 rejected",
	)
	rejected := r.stdout[strings.Index(r.stdout, "Rejected ("):]
	if strings.Contains(rejected, " clean ") {
		t.Errorf("clean router reported as rejected:\n%s", r.stdout)
	}
}

// TestCheckLoadErrors: inputs that cannot be loaded, and usage errors,
// exit 2 with the reason.
func TestCheckLoadErrors(t *testing.T) {
	dir := t.TempDir()
	needsVar := filepath.Join(dir, "needs-var.yml")
	if err := os.WriteFile(needsVar, []byte("services:\n  web:\n    labels:\n      envoy.enable: ${ENABLE:?set ENABLE}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		env  map[string]string
		args []string
		want string
	}{
		"compose bad yaml":        {args: []string{"--compose", td("compose-invalid.yml")}, want: "parsing YAML"},
		"compose missing":         {args: []string{"--compose", td("nope.yml")}, want: "no such file"},
		"compose interpolation":   {args: []string{"--compose", needsVar}, want: "required variable ENABLE is missing a value: set ENABLE"},
		"static duplicate":        {args: []string{"--static", td("static-invalid.yaml")}, want: "loading static config"},
		"static missing":          {args: []string{"--static", td("nope.yaml")}, want: "no such file"},
		"static from env":         {env: map[string]string{"STATIC_CONFIG_PATH": td("nope.yaml")}, want: "no such file"},
		"no base domain":          {env: map[string]string{"BASE_DOMAIN": ""}, want: "BASE_DOMAIN is required"},
		"bad entrypoints":         {env: map[string]string{"TCP_DEFAULT_ENTRYPOINT": "nope"}, want: "TCP_DEFAULT_ENTRYPOINT"},
		"docker unreachable":      {env: map[string]string{"DOCKER_HOST": "unix://" + filepath.Join(dir, "no.sock")}, args: []string{"--docker"}, want: "docker: listing containers"},
		"unknown flag":            {args: []string{"--bogus"}, want: "flag provided but not defined: -bogus"},
		"bad dump format":         {args: []string{"--dump", "xml"}, want: "--dump must be json or yaml"},
		"bad report format":       {args: []string{"--report", "html"}, want: "--report must be text or json"},
		"positional argument":     {args: []string{"compose.yml"}, want: `unexpected argument "compose.yml"`},
		"envoy binary not found":  {args: []string{"--envoy-bin", filepath.Join(dir, "no-envoy")}, want: "envoy validate: running"},
		"bad tracing sampling":    {env: map[string]string{"TRACING_OTLP_ENDPOINT": "otel:4317", "TRACING_SAMPLING": "200"}, want: "TRACING_SAMPLING"},
		"both tracing collectors": {env: map[string]string{"TRACING_OTLP_ENDPOINT": "otel:4317", "TRACING_OTLP_CLUSTER": "otel"}, want: "TRACING_OTLP_CLUSTER"},
	} {
		t.Run(name, func(t *testing.T) {
			r := run(t, tc.env, tc.args...)
			if r.code != ExitError {
				t.Fatalf("exit %d, want 2:\n%s%s", r.code, r.stdout, r.stderr)
			}
			mustContain(t, "stderr", r.stderr, tc.want)
		})
	}
}

// TestCheckTracing: the TRACING_* settings reach the checked snapshot
// (the generated collector cluster, the tracer on the HTTPS listener).
func TestCheckTracing(t *testing.T) {
	args := []string{"--compose", td("compose.yml"), "--dump", "json"}
	r := run(t, map[string]string{"TRACING_OTLP_ENDPOINT": "otel-collector:4317", "TRACING_SERVICE_NAME": "edge"}, args...)
	if r.code != ExitOK {
		t.Fatalf("exit %d:\n%s", r.code, r.stderr)
	}
	mustContain(t, "dump", r.stdout, `"envoy-control-plane/otel-collector"`, "envoy.tracers.opentelemetry", `"edge"`)
	if r = run(t, nil, args...); strings.Contains(r.stdout, "envoy.tracers.opentelemetry") || strings.Contains(r.stdout, "otel-collector") {
		t.Error("tracing in the dump while TRACING_* is unset")
	}
}

// TestCheckIgnoresServerOnlySettings: settings only the server uses (an
// incomplete xDS mTLS setup, ports, intervals) cannot fail a check.
func TestCheckIgnoresServerOnlySettings(t *testing.T) {
	r := run(t, map[string]string{
		"XDS_TLS_CERT_FILE": "/does/not/exist.crt",
		"XDS_PORT":          "not-a-port",
		"RESYNC_INTERVAL":   "soon",
		"METRICS_ENABLED":   "maybe",
	}, "--static", td("static.yaml"))
	if r.code != ExitOK {
		t.Fatalf("exit %d:\n%s%s", r.code, r.stdout, r.stderr)
	}
	// Values the server rejects at startup (RESYNC_INTERVAL must be
	// positive, DOCKER_EVENT_DEBOUNCE not negative) are ignored too, and
	// --docker still builds its one-shot watcher from the defaults instead
	// of failing or panicking.
	dir := t.TempDir()
	r = run(t, map[string]string{
		"RESYNC_INTERVAL":       "0s",
		"DOCKER_EVENT_DEBOUNCE": "-1s",
		"DOCKER_HOST":           "unix://" + filepath.Join(dir, "no.sock"),
	}, "--docker")
	if r.code != ExitError || strings.Contains(r.stderr, "RESYNC_INTERVAL") || strings.Contains(r.stderr, "resync interval") {
		t.Fatalf("exit %d, want 2 from the unreachable daemon only:\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "stderr", r.stderr, "docker: listing containers")
}

// TestCheckNoInput: no input at all builds the base listeners only.
func TestCheckNoInput(t *testing.T) {
	r := run(t, nil, "--dump", "json")
	if r.code != ExitOK {
		t.Fatalf("exit %d:\n%s", r.code, r.stderr)
	}
	mustContain(t, "report", r.stderr, "Accepted routes (0):", "0 routes accepted, 0 rejected")
	mustContain(t, "dump", r.stdout, `"http_listener"`, `"https_listener"`)
}

func dumpNames(t *testing.T, group []any) []string {
	t.Helper()
	var out []string
	for _, res := range group {
		m := res.(map[string]any)
		name, _ := m["name"].(string)
		if name == "" {
			name, _ = m["clusterName"].(string)
		}
		out = append(out, name)
	}
	return out
}

// TestCheckDump: the dump is byte-identical across runs, valid JSON with
// the expected resources sorted by name, valid YAML, and moves the report
// to stderr when written to stdout.
func TestCheckDump(t *testing.T) {
	args := []string{"--compose", td("compose.yml"), "--static", td("static.yaml"), "--dump", "json"}
	first, second := run(t, nil, args...), run(t, nil, args...)
	if first.code != ExitOK {
		t.Fatalf("exit %d:\n%s", first.code, first.stderr)
	}
	if first.stdout != second.stdout {
		t.Fatal("dump differs between runs")
	}
	mustContain(t, "report on stderr", first.stderr, "Accepted routes (4):", "snapshot version ")

	var doc map[string]any
	if err := json.Unmarshal([]byte(first.stdout), &doc); err != nil {
		t.Fatalf("dump is not JSON: %v", err)
	}
	version := doc["version"].(string)
	if !strings.Contains(first.stderr, "snapshot version "+version) {
		t.Errorf("dump version %q is not the report's", version)
	}
	for group, want := range map[string][]string{
		"listeners": {"http_listener", "https_listener", "tcp_listener__db"},
		"clusters":  {"nas", "router", "http-service/api", "tcp-service/pg", "whoami"},
		"routes":    {"https_routes"},
		"endpoints": {"nas", "router", "http-service/api", "tcp-service/pg", "whoami"},
	} {
		list, ok := doc[group].([]any)
		if !ok {
			t.Fatalf("dump has no %s list", group)
		}
		got := dumpNames(t, list)
		for _, name := range want {
			found := false
			for _, g := range got {
				found = found || g == name
			}
			if !found {
				t.Errorf("%s = %v, missing %q", group, got, name)
			}
		}
		for i := 1; i < len(got); i++ {
			if got[i-1] > got[i] {
				t.Errorf("%s not sorted: %v", group, got)
			}
		}
		if typ, _ := list[0].(map[string]any)["@type"].(string); !strings.HasPrefix(typ, "type.googleapis.com/envoy.") {
			t.Errorf("%s[0] @type = %q", group, typ)
		}
	}

	y := run(t, nil, "--compose", td("compose.yml"), "--static", td("static.yaml"), "--dump", "yaml")
	var ydoc map[string]any
	if err := yaml.Unmarshal([]byte(y.stdout), &ydoc); err != nil {
		t.Fatalf("yaml dump does not parse: %v", err)
	}
	// Compare through JSON: YAML decodes numbers as int, JSON as float64.
	yj, err := json.Marshal(ydoc)
	if err != nil {
		t.Fatal(err)
	}
	var yjdoc map[string]any
	if err := json.Unmarshal(yj, &yjdoc); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(yjdoc, doc) {
		t.Error("yaml dump differs from the json dump")
	}
	if !strings.HasPrefix(y.stdout, "version: ") {
		t.Errorf("yaml dump does not start with the version: %.40q", y.stdout)
	}

	// A dump file keeps the report on stdout.
	file := filepath.Join(t.TempDir(), "dump.json")
	f := run(t, nil, "--compose", td("compose.yml"), "--static", td("static.yaml"), "--dump", "json", "--dump-file", file)
	b, err := os.ReadFile(file)
	if err != nil || f.code != ExitOK || string(b) != first.stdout {
		t.Fatalf("dump file: exit %d, err %v, same %v", f.code, err, string(b) == first.stdout)
	}
	mustContain(t, "stdout", f.stdout, "Accepted routes (4):")
}

// TestCheckDumpRedactsBasicAuth: basic auth users (inline in the listener
// config) never appear in a dump.
func TestCheckDumpRedactsBasicAuth(t *testing.T) {
	compose := filepath.Join(t.TempDir(), "c.yml")
	const hash = "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="
	if err := os.WriteFile(compose, []byte(`services:
  web:
    labels:
      envoy.enable: "true"
      envoy.http.routers.web.subdomain: web
      envoy.http.routers.web.port: "80"
      envoy.http.routers.web.middlewares: auth
      envoy.http.middlewares.auth.basicauth.users: "`+hash+`"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "yaml"} {
		r := run(t, nil, "--compose", compose, "--dump", format)
		if r.code != ExitOK {
			t.Fatalf("exit %d:\n%s", r.code, r.stderr)
		}
		if strings.Contains(r.stdout, "W6ph5Mm5") {
			t.Errorf("%s dump contains the basic auth hash", format)
		}
		mustContain(t, format+" dump", r.stdout, redactedValue)
	}
}

// TestDumpRedactsSecrets: inline secret material in Secret resources is
// replaced; SDS file paths are kept.
func TestDumpRedactsSecrets(t *testing.T) {
	snap, err := cachev3.NewSnapshot("1", map[resourcev3.Type][]cachetypes.Resource{
		resourcev3.SecretType: {
			&tlsv3.Secret{Name: "generic", Type: &tlsv3.Secret_GenericSecret{GenericSecret: &tlsv3.GenericSecret{
				Secret: &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: []byte("s3cr3t-bytes")}},
			}}},
			&tlsv3.Secret{Name: "cert", Type: &tlsv3.Secret_TlsCertificate{TlsCertificate: &tlsv3.TlsCertificate{
				CertificateChain: &corev3.DataSource{Specifier: &corev3.DataSource_Filename{Filename: "/certs/tls.crt"}},
				PrivateKey:       &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: "-----BEGIN PRIVATE KEY-----"}},
			}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Dump(snap, "v", "json")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "PRIVATE KEY") || strings.Contains(s, "s3cr3t") || strings.Contains(s, "czNjcjN0") {
		t.Fatalf("dump leaks secrets:\n%s", s)
	}
	mustContain(t, "dump", s, `"/certs/tls.crt"`, `"secrets": [`, `"name": "cert"`, `"name": "generic"`, redactedValue)
	// The snapshot itself is untouched.
	if got := snap.GetResources(resourcev3.SecretType)["generic"].(*tlsv3.Secret).GetGenericSecret().GetSecret().GetInlineBytes(); string(got) != "s3cr3t-bytes" {
		t.Fatal("Dump modified the snapshot")
	}
}

// TestCheckJSONReport: the JSON report's shape.
func TestCheckJSONReport(t *testing.T) {
	r := run(t, nil, "--compose", td("compose-bad.yml"), "--static", td("static.yaml"), "--report", "json")
	if r.code != ExitRejected {
		t.Fatalf("exit %d:\n%s", r.code, r.stderr)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(r.stdout), &raw); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, r.stdout)
	}
	for _, k := range []string{"version", "routes", "tcp_routers", "rejections", "errors", "envoy_validate"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("missing key %q", k)
		}
	}
	if string(raw["envoy_validate"]) != "null" || string(raw["tcp_routers"]) != "[]" || string(raw["errors"]) != "[]" {
		t.Errorf("envoy_validate %s tcp_routers %s errors %s", raw["envoy_validate"], raw["tcp_routers"], raw["errors"])
	}
	var rep Report
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Version) != 16 || len(rep.Routes) != 4 || len(rep.Rejections) != 1 {
		t.Fatalf("report = %+v", rep)
	}
	if got := rep.Rejections[0]; got.Source != "compose" || got.Kind != model.KindRouter || got.Name != "bad" || got.Reason != "invalid_label" || !strings.HasPrefix(got.Origin, "demo-broken-1 (") {
		t.Errorf("rejection = %+v", got)
	}
	var whoami RouteRow
	for _, rt := range rep.Routes {
		if rt.Host == "whoami.example.com" {
			whoami = rt
		}
	}
	want := RouteRow{Host: "whoami.example.com", Router: "whoami", Cluster: "whoami", Endpoints: []string{"192.0.2.2:80"}, Entrypoints: []string{"default"}, Source: "compose", Origin: "demo-whoami-1/whoami"}
	if !reflect.DeepEqual(whoami, want) {
		t.Errorf("whoami = %+v, want %+v", whoami, want)
	}
}

// TestCheckSSO: an SSO file that fails to load rejects the sso routers
// (only), reports the load error and exits 1; a valid one accepts them.
func TestCheckSSO(t *testing.T) {
	r := run(t, nil, "--compose", td("compose-sso.yml"), "--sso", td("sso.yaml"))
	if r.code != ExitOK {
		t.Fatalf("valid sso: exit %d:\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "report", r.stdout, "dashboard.example.com", "nas")

	for _, path := range []string{td("sso-invalid.yaml"), td("nope.yaml")} {
		r := run(t, nil, "--compose", td("compose-sso.yml"), "--sso", path)
		if r.code != ExitRejected {
			t.Fatalf("%s: exit %d, want 1:\n%s%s", path, r.code, r.stdout, r.stderr)
		}
		mustContain(t, "report", r.stdout,
			"Accepted routes (1):", "whoami.example.com",
			"Rejected (1):", "dashboard", "sso", `sso profile "nas" requested but the SSO config failed to load`,
			"Errors (1):", "sso: ", "(every sso-labeled router is rejected)",
		)
	}

	// From the environment too.
	r = run(t, map[string]string{"SSO_CONFIG_PATH": td("sso-invalid.yaml")}, "--compose", td("compose-sso.yml"))
	if r.code != ExitRejected {
		t.Fatalf("SSO_CONFIG_PATH: exit %d", r.code)
	}
}

// TestCheckHelp: -h and --help print the usage and exit 0.
func TestCheckHelp(t *testing.T) {
	for _, arg := range []string{"-h", "--help"} {
		r := run(t, nil, arg)
		if r.code != ExitOK || !strings.HasPrefix(r.stdout, "Usage: envoy-control-plane check") {
			t.Errorf("%s: exit %d stdout %.60q", arg, r.code, r.stdout)
		}
	}
}

// TestReportRedactsMessages: rejection messages are redacted like on the
// info page.
func TestReportRedactsMessages(t *testing.T) {
	rep := newReport(&baseConfig, model.Configuration{}, resultWith(model.Rejection{
		Source: "docker", Origin: "web-1 (abc)", Kind: model.KindMiddleware, Name: "auth", Reason: "invalid_label",
		Message: `label envoy.http.middlewares.auth.basicauth.users has invalid value "alice:hunter2"`,
	}), "v", map[string]bool{"web-1": true})
	if len(rep.Rejections) != 1 || strings.Contains(rep.Rejections[0].Message, "hunter2") || rep.Rejections[0].Source != "compose" {
		t.Fatalf("rejections = %+v", rep.Rejections)
	}
}

var baseConfig = config.Config{BaseDomain: "example.com"}

func resultWith(recs ...model.Rejection) pipeline.Result {
	return pipeline.Result{Rejections: recs}
}
