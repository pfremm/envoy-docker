package compose

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/docker/docker/api/types/container"
)

func env(vars map[string]string) LookupFunc {
	return func(k string) (string, bool) {
		v, ok := vars[k]
		return v, ok
	}
}

func TestInterpolate(t *testing.T) {
	lookup := env(map[string]string{"SET": "value", "EMPTY": "", "PORT": "8080", "OTHER": "o"})
	for _, tc := range []struct {
		in, want, err string
	}{
		{in: "plain", want: "plain"},
		{in: "$$", want: "$"},
		{in: "a$$b$$$$", want: "a$b$$"},
		{in: "$$SET", want: "$SET"},
		{in: "$SET", want: "value"},
		{in: "${SET}", want: "value"},
		{in: "x-$SET-y", want: "x-value-y"},
		{in: "$SET.example.com", want: "value.example.com"},
		{in: "$UNSET", want: ""},
		{in: "${UNSET}", want: ""},
		{in: "${UNSET:-dflt}", want: "dflt"},
		{in: "${EMPTY:-dflt}", want: "dflt"},
		{in: "${SET:-dflt}", want: "value"},
		{in: "${UNSET-dflt}", want: "dflt"},
		{in: "${EMPTY-dflt}", want: ""},
		{in: "${SET-dflt}", want: "value"},
		{in: "${UNSET:-}", want: ""},
		{in: "${UNSET:-${PORT}}", want: "8080"},
		{in: "${UNSET:-${ALSO:-deep}}", want: "deep"},
		{in: "${UNSET:-a b}", want: "a b"},
		{in: "${SET:?boom}", want: "value"},
		{in: "${EMPTY?boom}", want: ""},
		{in: "${UNSET:?boom}", err: "required variable UNSET is missing a value: boom"},
		{in: "${EMPTY:?must be set}", err: "required variable EMPTY is missing a value: must be set"},
		{in: "${UNSET?boom}", err: "required variable UNSET is missing a value: boom"},
		{in: "${UNSET?}", err: "required variable UNSET is missing a value: variable is not set"},
		{in: "${SET:+alt}", want: "alt"},
		{in: "${EMPTY:+alt}", want: ""},
		{in: "${EMPTY+alt}", want: "alt"},
		{in: "${UNSET+alt}", want: ""},
		{in: "trailing$", err: "trailing $"},
		{in: "${SET", err: "unterminated"},
		{in: "${}", err: "missing variable name"},
		{in: "${1X}", err: "missing variable name"},
		{in: "$1", err: "$ must start"},
		{in: "${SET*x}", err: "unsupported operator"},
	} {
		got, err := Interpolate(tc.in, lookup)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("Interpolate(%q) error = %v, want %q", tc.in, err, tc.err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("Interpolate(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestLoadLabels: map and list labels, scalar values, null values and
// interpolation in each form.
func TestLoadLabels(t *testing.T) {
	dir := t.TempDir()
	f := write(t, dir, "docker-compose.yml", `
name: demo
services:
  web:
    image: nginx
    labels:
      envoy.enable: true
      envoy.http.routers.web.subdomain: ${SUB:-www}
      envoy.http.routers.web.port: 8080
      envoy.http.middlewares.x.headers.customresponseheaders.X-Price: "$$5"
      empty:
  api:
    labels:
      - "envoy.enable=true"
      - envoy.http.routers.api.subdomain=$API_SUB
      - envoy.http.routers.api.rule=Host(`+"`a.example.com`"+`) && Path(`+"`/x=y`"+`)
      - bare
`)
	p, err := Load([]string{f}, "", env(map[string]string{"API_SUB": "api"}))
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "demo" {
		t.Errorf("project = %q", p.Name)
	}
	want := map[string]map[string]string{
		"web": {
			"envoy.enable":                     "true",
			"envoy.http.routers.web.subdomain": "www",
			"envoy.http.routers.web.port":      "8080",
			"envoy.http.middlewares.x.headers.customresponseheaders.X-Price": "$5",
			"empty": "",
		},
		"api": {
			"envoy.enable":                     "true",
			"envoy.http.routers.api.subdomain": "api",
			"envoy.http.routers.api.rule":      "Host(`a.example.com`) && Path(`/x=y`)",
			"bare":                             "",
		},
	}
	for sn, labels := range want {
		if got := p.Services[sn].Labels; !reflect.DeepEqual(got, labels) {
			t.Errorf("%s labels = %v, want %v", sn, got, labels)
		}
	}
}

func TestLoadErrors(t *testing.T) {
	for name, tc := range map[string]struct{ content, err string }{
		"bad yaml":          {"services: [", "parsing YAML"},
		"required variable": {"services:\n  web:\n    labels:\n      a: ${NOPE:?set NOPE}\n", "services.web.labels: label \"a\": required variable NOPE is missing a value: set NOPE"},
		"required list":     {"services:\n  web:\n    labels:\n      - a=${NOPE?}\n", "required variable NOPE"},
		"bad syntax":        {"services:\n  web:\n    labels:\n      a: ${NOPE\n", "unterminated"},
		"labels scalar":     {"services:\n  web:\n    labels: x\n", "labels must be a map or a list"},
		"label map value":   {"services:\n  web:\n    labels:\n      a: [1]\n", "must have a string value"},
		"empty list key":    {"services:\n  web:\n    labels:\n      - =v\n", "empty key"},
		"networks scalar":   {"services:\n  web:\n    networks: x\n", "networks must be a list or a map"},
		"bad project name":  {"name: Not_Valid!\nservices: {}\n", "invalid compose project name"},
		"bad container":     {"services:\n  web:\n    container_name: $\n", "container_name"},
	} {
		t.Run(name, func(t *testing.T) {
			f := write(t, t.TempDir(), "c.yml", tc.content)
			_, err := Load([]string{f}, "", env(nil))
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err = %v, want %q", err, tc.err)
			}
		})
	}
	if _, err := Load([]string{filepath.Join(t.TempDir(), "missing.yml")}, "", env(nil)); err == nil || !strings.Contains(err.Error(), "reading compose file") {
		t.Fatalf("missing file err = %v", err)
	}
}

// TestLoadMerge: a later file merges over an earlier one per service:
// labels per key, container_name replaced, networks added, new services
// added, name overridden.
func TestLoadMerge(t *testing.T) {
	dir := t.TempDir()
	a := write(t, dir, "a.yml", `
name: first
services:
  web:
    container_name: web
    labels:
      envoy.enable: "true"
      envoy.http.routers.web.subdomain: www
      envoy.http.routers.web.port: "80"
    networks: [front]
  db:
    labels: ["keep=1"]
`)
	b := write(t, dir, "b.yml", `
name: second
services:
  web:
    container_name: web-override
    labels:
      - envoy.http.routers.web.port=8080
    networks:
      back:
        aliases: [w]
  cache: {}
`)
	p, err := Load([]string{a, b}, "", env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "second" {
		t.Errorf("project = %q, want second", p.Name)
	}
	web := p.Services["web"]
	if web.ContainerName != "web-override" {
		t.Errorf("container_name = %q", web.ContainerName)
	}
	if want := map[string]string{"envoy.enable": "true", "envoy.http.routers.web.subdomain": "www", "envoy.http.routers.web.port": "8080"}; !reflect.DeepEqual(web.Labels, want) {
		t.Errorf("labels = %v, want %v", web.Labels, want)
	}
	if !reflect.DeepEqual(web.Networks, []string{"back", "front"}) {
		t.Errorf("networks = %v", web.Networks)
	}
	if p.Services["db"].Labels["keep"] != "1" || p.Services["cache"] == nil {
		t.Errorf("services = %+v", p.Services)
	}
}

// TestProjectName: the flag beats the top-level name, which beats the
// (normalized) directory name.
func TestProjectName(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "My.Stack")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	noName := write(t, dir, "c.yml", "services: {web: {}}\n")
	p, err := Load([]string{noName}, "", env(nil))
	if err != nil || p.Name != "mystack" {
		t.Fatalf("dir name = %q, %v; want mystack", p.Name, err)
	}
	named := write(t, dir, "n.yml", "name: ${PROJ}\nservices: {web: {}}\n")
	p, err = Load([]string{named}, "", env(map[string]string{"PROJ": "fromenv"}))
	if err != nil || p.Name != "fromenv" {
		t.Fatalf("top-level name = %q, %v", p.Name, err)
	}
	p, err = Load([]string{named}, "flag", env(map[string]string{"PROJ": "fromenv"}))
	if err != nil || p.Name != "flag" {
		t.Fatalf("flag name = %q, %v", p.Name, err)
	}
}

func networks(c container.Summary) []string {
	var out []string
	for n := range c.NetworkSettings.Networks {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// TestContainers: names (container_name vs generated), deterministic
// placeholder addresses by sorted service, the network set and the
// synthetic container state.
func TestContainers(t *testing.T) {
	dir := t.TempDir()
	f := write(t, dir, "c.yml", `
name: demo
networks:
  front:
    name: proxy
services:
  zeta:
    labels: {envoy.enable: "true"}
    networks:
      front: {}
      back:
  alpha:
    container_name: alpha-ctr
    labels:
      envoy.enable: "true"
      envoy.http.routers.a.network: custom
      envoy.tcp.routers.t.network: tcpnet
  mid: {}
`)
	p, err := Load([]string{f}, "", env(nil))
	if err != nil {
		t.Fatal(err)
	}
	cs, err := p.Containers("dockernet", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 3 {
		t.Fatalf("containers = %d", len(cs))
	}
	want := []struct {
		name, ip string
		nets     []string
	}{
		{"alpha-ctr", "192.0.2.1", []string{"custom", "default", "demo_default", "dockernet", "tcpnet"}},
		{"demo-mid-1", "192.0.2.2", []string{"default", "demo_default", "dockernet"}},
		{"demo-zeta-1", "192.0.2.3", []string{"back", "demo_back", "dockernet", "front", "proxy"}},
	}
	for i, w := range want {
		c := cs[i]
		if !reflect.DeepEqual(c.Names, []string{"/" + w.name}) {
			t.Errorf("container %d names = %v, want %s", i, c.Names, w.name)
		}
		if got := networks(c); !reflect.DeepEqual(got, w.nets) {
			t.Errorf("%s networks = %v, want %v", w.name, got, w.nets)
		}
		for n, ep := range c.NetworkSettings.Networks {
			if ep.IPAddress != w.ip {
				t.Errorf("%s on %s = %s, want %s", w.name, n, ep.IPAddress, w.ip)
			}
		}
		if c.State != container.StateRunning || c.Status != "Up" || len(c.ID) != 64 {
			t.Errorf("%s state = %q status = %q id = %q", w.name, c.State, c.Status, c.ID)
		}
	}

	again, err := p.Containers("dockernet", "")
	if err != nil || !reflect.DeepEqual(cs, again) {
		t.Fatalf("Containers is not deterministic: %v", err)
	}
}

func TestContainersDuplicateName(t *testing.T) {
	f := write(t, t.TempDir(), "c.yml", "services:\n  a: {container_name: x}\n  b: {container_name: x}\n")
	p, err := Load([]string{f}, "p", env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Containers(); err == nil || !strings.Contains(err.Error(), `both use the container name "x"`) {
		t.Fatalf("err = %v", err)
	}
}
