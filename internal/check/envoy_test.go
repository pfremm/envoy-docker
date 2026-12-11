package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeEnvoy writes a shell script standing in for envoy that prints out
// and exits with code.
func fakeEnvoy(t *testing.T, out string, code int) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "envoy")
	script := "#!/bin/sh\necho '" + out + "'\nexit " + string(rune('0'+code)) + "\n"
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestCheckEnvoyFake: Envoy's verdict decides the exit code, its output is
// printed on failure, and $ENVOY_BIN is the default binary.
func TestCheckEnvoyFake(t *testing.T) {
	ok := fakeEnvoy(t, "configuration OK", 0)
	r := run(t, nil, "--compose", td("compose.yml"), "--envoy-bin", ok)
	if r.code != ExitOK {
		t.Fatalf("passing envoy: exit %d:\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "report", r.stdout, "Envoy validation ("+ok+"): passed")

	bad := fakeEnvoy(t, "error initializing configuration: bogus", 1)
	r = run(t, map[string]string{"ENVOY_BIN": bad}, "--compose", td("compose.yml"))
	if r.code != ExitRejected {
		t.Fatalf("failing envoy: exit %d:\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "report", r.stdout, "Envoy validation ("+bad+"): FAILED", "  error initializing configuration: bogus", "3 routes accepted, 0 rejected")

	r = run(t, map[string]string{"ENVOY_BIN": bad}, "--compose", td("compose.yml"), "--report", "json")
	mustContain(t, "json report", r.stdout, `"passed": false`, `"output": "error initializing configuration: bogus"`)
}

// TestCheckEnvoyValidate runs the real Envoy (ENVOY_BIN) on a fixture with
// docker HTTP routes, a named service with a middleware, static routes
// (one HTTPS upstream), a TCP router and an SSO router (its sds_path files
// replaced by placeholders), with and without tracing (TRACING_OTLP_ENDPOINT),
// then makes Envoy alone reject the config (an
// access log file in a directory that does not exist).
func TestCheckEnvoyValidate(t *testing.T) {
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin == "" {
		t.Skip("ENVOY_BIN not set")
	}
	args := []string{"--compose", td("compose.yml"), "--compose", td("compose-sso.yml"), "--static", td("static.yaml"), "--sso", td("sso.yaml"), "--envoy-bin", envoyBin}
	r := run(t, nil, args...)
	if r.code != ExitOK {
		t.Fatalf("exit %d:\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "report", r.stdout,
		"dashboard.example.com", "nas.example.com", "router.example.com", "app.example.com", "Accepted TCP routers (1):",
		"validated with placeholders: /etc/envoy/secrets/sso-nas-client.yaml, /etc/envoy/secrets/sso-nas-hmac.yaml",
		"Envoy validation ("+envoyBin+"): passed",
	)

	r = run(t, map[string]string{"TRACING_OTLP_ENDPOINT": "otel-collector:4317", "TRACING_SAMPLING": "10"}, args...)
	if r.code != ExitOK {
		t.Fatalf("tracing on: exit %d:\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "report", r.stdout, "Envoy validation ("+envoyBin+"): passed")

	r = run(t, map[string]string{"ACCESS_LOG_PATH": filepath.Join(t.TempDir(), "missing", "access.log")}, args...)
	if r.code != ExitRejected {
		t.Fatalf("exit %d, want 1:\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "report", r.stdout, "FAILED", "access.log")
	if !strings.Contains(r.stdout, "Rejected (0):") {
		t.Errorf("the build itself rejected something:\n%s", r.stdout)
	}
}

// TestCheckEnvoyUnsupportedUnicodeClass: with --envoy-bin the forwardauth
// \p{ASCII} regex still exits 1. `envoy --mode validate` does not compile
// the per-route ext_authz regex (a live Envoy would crash on the first
// request), so the control plane's own rejection is what catches it: the
// generated config, without the router, passes Envoy.
func TestCheckEnvoyUnsupportedUnicodeClass(t *testing.T) {
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin == "" {
		t.Skip("ENVOY_BIN not set")
	}
	r := run(t, nil, "--compose", td("compose-re2-unicode-class.yml"), "--envoy-bin", envoyBin)
	if r.code != ExitRejected {
		t.Fatalf("exit %d, want 1:\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "report", r.stdout,
		"Rejected (2):", `Unicode class \p{ASCII} is not supported by Envoy's RE2`,
		"Envoy validation ("+envoyBin+"): passed",
	)
}

// TestCheckEnvoySDSPlaceholders: the bootstrap handed to Envoy points the
// SSO secrets' missing sds_path files at placeholder files that exist.
func TestCheckEnvoySDSPlaceholders(t *testing.T) {
	p := filepath.Join(t.TempDir(), "envoy")
	// $4 is the bootstrap (envoy --mode validate -c <file> ...).
	script := `#!/bin/sh
if grep -q /etc/envoy/secrets "$4"; then echo "original sds_path still referenced"; exit 1; fi
n=0
for f in $(grep -o '"path": *"[^"]*sds-placeholder-[0-9]*.yaml"' "$4" | sed 's/.*"\([^"]*\)"$/\1/' | sort -u); do
  grep -q '"name": *"sso-nas-' "$f" || { echo "bad placeholder $f"; exit 1; }
  n=$((n+1))
done
[ "$n" = 2 ] || { echo "found $n placeholders"; exit 1; }
`
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	r := run(t, nil, "--compose", td("compose-sso.yml"), "--sso", td("sso.yaml"), "--envoy-bin", p)
	if r.code != ExitOK {
		t.Fatalf("exit %d:\n%s%s", r.code, r.stdout, r.stderr)
	}
	mustContain(t, "report", r.stdout, "validated with placeholders: /etc/envoy/secrets/sso-nas-client.yaml, /etc/envoy/secrets/sso-nas-hmac.yaml", "passed")
}
