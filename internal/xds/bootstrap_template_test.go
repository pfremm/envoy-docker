package xds_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/bryanpfremm/envoy-control-plane/internal/testpki"
)

const (
	plainTemplate = "../../envoy/bootstrap.yaml.tmpl"
	mtlsTemplate  = "../../envoy/bootstrap-mtls.yaml.tmpl"
)

// mtlsPlaceholders are the placeholders only the mTLS template uses.
var mtlsPlaceholders = []string{"XDS_CA_FILE", "XDS_CLIENT_CERT_FILE", "XDS_CLIENT_KEY_FILE", "XDS_SERVER_NAME"}

var placeholderRE = regexp.MustCompile(`\$\{([A-Z0-9_]+)\}`)

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// placeholders lists the ${VAR}s a template's YAML (not its comments) uses.
func placeholders(tmpl string) []string {
	var out []string
	for _, line := range strings.Split(tmpl, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, m := range placeholderRE.FindAllStringSubmatch(line, -1) {
			if !slices.Contains(out, m[1]) {
				out = append(out, m[1])
			}
		}
	}
	slices.Sort(out)
	return out
}

// stripXDSTransportSocket removes xds_cluster's transport_socket block,
// with the comment lines directly above it, from the mTLS template.
func stripXDSTransportSocket(t *testing.T, tmpl string) string {
	t.Helper()
	lines := strings.Split(tmpl, "\n")
	start := slices.Index(lines, "    - name: xds_cluster")
	if start < 0 {
		t.Fatal("no xds_cluster in the mTLS template")
	}
	end := start + 1
	for end < len(lines) && !strings.HasPrefix(lines[end], "    - name: ") {
		end++
	}
	if n := strings.Count(tmpl, "transport_socket:"); n != 1 {
		t.Fatalf("mTLS template has %d transport_socket blocks, want exactly 1 (in xds_cluster)", n)
	}
	ts := slices.Index(lines[start:end], "      transport_socket:")
	if ts < 0 {
		t.Fatal("xds_cluster in the mTLS template has no transport_socket")
	}
	ts += start
	from := ts
	for from > start && strings.HasPrefix(lines[from-1], "      #") {
		from--
	}
	to := ts + 1
	for to < end && strings.HasPrefix(lines[to], "       ") {
		to++
	}
	return strings.Join(slices.Delete(lines, from, to), "\n")
}

// TestBootstrapTemplatesDoNotDrift guards that the mTLS template is the
// plaintext one plus xds_cluster's transport_socket, and nothing else.
func TestBootstrapTemplatesDoNotDrift(t *testing.T) {
	plain, mtls := readFile(t, plainTemplate), readFile(t, mtlsTemplate)
	if stripped := stripXDSTransportSocket(t, mtls); stripped != plain {
		t.Fatalf("%s minus xds_cluster's transport_socket differs from %s; keep them identical otherwise.\n--- stripped mTLS template:\n%s", mtlsTemplate, plainTemplate, stripped)
	}
	var extra []string
	for _, p := range placeholders(mtls) {
		if !slices.Contains(placeholders(plain), p) {
			extra = append(extra, p)
		}
	}
	if !slices.Equal(extra, mtlsPlaceholders) {
		t.Fatalf("mTLS-only placeholders %v, want %v", extra, mtlsPlaceholders)
	}
}

func TestBootstrapTemplatesBindAdminToLoopback(t *testing.T) {
	for _, path := range []string{plainTemplate, mtlsTemplate} {
		var doc struct {
			Admin struct {
				Address struct {
					SocketAddress struct {
						Address string `yaml:"address"`
					} `yaml:"socket_address"`
				} `yaml:"address"`
			} `yaml:"admin"`
		}
		if err := yaml.Unmarshal([]byte(readFile(t, path)), &doc); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if got := doc.Admin.Address.SocketAddress.Address; got != "127.0.0.1" {
			t.Errorf("%s: admin binds %q, want 127.0.0.1", path, got)
		}
	}
}

// renderTemplate substitutes every ${VAR} in the template at path from vars,
// failing on a placeholder without a value.
func renderTemplate(t *testing.T, path string, vars map[string]string) string {
	t.Helper()
	tmpl := readFile(t, path)
	for _, p := range placeholders(tmpl) {
		v, ok := vars[p]
		if !ok {
			t.Fatalf("%s: no test value for ${%s}", path, p)
		}
		tmpl = strings.ReplaceAll(tmpl, "${"+p+"}", v)
	}
	return tmpl
}

// TestEnvoyValidatesBootstrapTemplates renders both bootstrap templates
// (the mTLS one with real certificate files) and runs `envoy --mode
// validate` on them. Skipped unless ENVOY_BIN is set.
func TestEnvoyValidatesBootstrapTemplates(t *testing.T) {
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin == "" {
		t.Skip("ENVOY_BIN not set")
	}
	dir := t.TempDir()
	ca := testpki.NewCA(t, "xds CA")
	ca.Client(t, "envoy").Write(t, filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key"))
	testpki.WriteFile(t, filepath.Join(dir, "ca.crt"), ca.PEM)

	vars := map[string]string{
		"ENVOY_NODE_ID":         "envoy-validate",
		"ENVOY_ADMIN_PORT":      "0",
		"CONTROL_PLANE_HOST":    "envoy-control-plane",
		"XDS_PORT":              "18000",
		"ACME_SDS_HOST":         "envoy-acme",
		"ACME_SDS_PORT":         "19000",
		"ACME_SDS_CLUSTER_NAME": "acme_sds_cluster",
		"XDS_SERVER_NAME":       "envoy-control-plane",
		"XDS_CLIENT_CERT_FILE":  filepath.Join(dir, "client.crt"),
		"XDS_CLIENT_KEY_FILE":   filepath.Join(dir, "client.key"),
		"XDS_CA_FILE":           filepath.Join(dir, "ca.crt"),
	}
	validate := func(name, rendered string) ([]byte, error) {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(rendered), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(envoyBin, "--mode", "validate", "-c", path, "--log-level", "warn").CombinedOutput()
		t.Logf("envoy --mode validate -c %s:\n%s", path, out)
		return out, err
	}
	for name, tmpl := range map[string]string{"bootstrap.yaml": plainTemplate, "bootstrap-mtls.yaml": mtlsTemplate} {
		if out, err := validate(name, renderTemplate(t, tmpl, vars)); err != nil {
			t.Fatalf("envoy rejected %s: %v\n%s", tmpl, err, out)
		}
	}

	// The mTLS template's certificate files are really loaded: a missing CA
	// file is rejected.
	missing := map[string]string{}
	for k, v := range vars {
		missing[k] = v
	}
	missing["XDS_CA_FILE"] = filepath.Join(dir, "missing-ca.crt")
	if _, err := validate("bootstrap-mtls-missing-ca.yaml", renderTemplate(t, mtlsTemplate, missing)); err == nil {
		t.Fatal("envoy accepted the mTLS bootstrap with a missing CA file")
	}
}
