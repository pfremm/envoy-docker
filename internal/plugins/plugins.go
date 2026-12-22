// Package plugins loads and validates the operator's plugin catalog
// (PLUGINS_CONFIG_PATH). A catalog entry declares one piece of proxy code
// and the slot of the HTTPS filter chain it runs in: a proxy-wasm module
// (where Envoy loads it from, and its default configuration), an ext_proc
// gRPC service (its address, processing mode, timeouts and mutation rules)
// or an Envoy dynamic module (the name of a native shared library Envoy
// loads from its search path, the exact Envoy version it was built for,
// and its default configuration).
// Middlewares of type plugin (envoy.http.middlewares.<m>.plugin.name) enable
// a declared plugin on the routers that use them; labels can only reference
// a plugin by name, never supply code. A wasm or dynamic_module entry with
// layer: network is a network filter instead, enabled on TCP routers by
// envoy.tcp.middlewares.<m>.plugin.name.
//
// Validation is per entry: one broken entry is recorded with its error and
// never prevents the others from loading, so only the routers whose
// middlewares reference it are rejected (mirroring the SSO profiles).
package plugins

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

// Plugin kinds.
const (
	KindWasm          = "wasm"
	KindExtProc       = "ext_proc"
	KindDynamicModule = "dynamic_module"
)

// Layers: where a plugin runs. An HTTP-layer plugin is an HTTP filter of
// the HTTPS listeners, enabled per router by an envoy.http.middlewares
// plugin middleware; a network-layer plugin is a network filter of the TCP
// routers' filter chains, enabled by an envoy.tcp.middlewares one. Only
// wasm and dynamic_module plugins exist at the network layer.
const (
	LayerHTTP    = "http"
	LayerNetwork = "network"
)

// Phases: the slot of the fixed HTTPS filter chain a plugin runs in.
const (
	// PhasePreAuth runs after the HSTS filters and before every
	// authentication/authorization filter (SSO, basic auth, IP lists,
	// forwardauth): the plugin sees unauthenticated requests.
	PhasePreAuth = "pre_auth"
	// PhasePostAuth runs after every auth filter (and the request
	// mutations): the plugin only sees requests that passed them.
	PhasePostAuth = "post_auth"
	// PhasePreRouter runs last, right before the router (after CORS,
	// compression and buffering): on the response path it is the first
	// filter to see the upstream response.
	PhasePreRouter = "pre_router"
)

// Phases lists the phases in filter chain order.
var Phases = []string{PhasePreAuth, PhasePostAuth, PhasePreRouter}

// Failure modes: what happens to a request when the plugin cannot run (a
// Wasm VM failed to load or crashed; an ext_proc service is unreachable,
// errors or times out; a dynamic module could not be loaded). Open lets the
// request through unprocessed, closed fails it. A dynamic module that
// crashes or panics takes the whole Envoy process down: no failure mode
// covers that.
const (
	FailOpen   = "open"
	FailClosed = "closed"
)

// Defaults applied to optional entry fields.
const (
	DefaultPhase       = PhasePreRouter
	DefaultFailureMode = FailClosed
	// DefaultFetchTimeout and DefaultFetchRetries apply to remote sources.
	DefaultFetchTimeout = 10 * time.Second
	DefaultFetchRetries = 3
	// MaxFetchRetries bounds source.retries.
	MaxFetchRetries = 10
)

// Source is where Envoy loads a plugin's code from: a local Path (inside
// the Envoy container), or a remote URL whose content must hash to SHA256.
type Source struct {
	Path string
	URL  string
	// SHA256 is the lowercase hex digest the fetched content must match.
	SHA256  string
	Timeout time.Duration
	Retries uint32
	// Host, Port and TLS are the URL's upstream, for the fetch cluster.
	Host string
	Port uint32
	TLS  bool
}

// IsRemote reports whether the source is fetched over HTTP(S).
func (s Source) IsRemote() bool { return s.URL != "" }

// Authority is the URL's host:port (remote sources only).
func (s Source) Authority() string {
	return net.JoinHostPort(s.Host, strconv.FormatUint(uint64(s.Port), 10))
}

// Display renders the source for the info page and logs: the local path,
// or the URL without userinfo, query or fragment (which could carry
// signed-URL tokens).
func (s Source) Display() string {
	if !s.IsRemote() {
		return s.Path
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		return "(invalid url)"
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	return u.String()
}

// key identifies the code a source loads, for vm_id sharing checks.
func (s Source) key() string {
	if s.IsRemote() {
		return "sha256:" + s.SHA256
	}
	return "path:" + s.Path
}

// Plugin is one validated catalog entry. Source, VMID, RootID and Config
// are the wasm fields; ExtProc is set (only) for an ext_proc plugin, and
// DynamicModule (with Config) only for a dynamic_module plugin.
type Plugin struct {
	Name string
	Kind string
	// Layer is LayerHTTP or LayerNetwork, never empty.
	Layer string
	// Phase is the HTTPS filter chain slot of an HTTP-layer plugin, ""
	// for a network-layer one (which runs in the order of its TCP
	// router's middlewares label).
	Phase         string
	FailureMode   string
	Source        Source
	ExtProc       *ExtProc
	DynamicModule *DynamicModule
	// VMID is the Wasm VM id; plugins with the same VMID (and code) share
	// a VM. It defaults to the plugin name.
	VMID   string
	RootID string
	// Config is the default plugin configuration (a JSON object), never
	// nil.
	Config map[string]any
}

// IsNetwork reports whether p is a network-layer (TCP router) plugin.
func (p Plugin) IsNetwork() bool { return p.Layer == LayerNetwork }

// Location renders where the plugin's code runs, for the info page and
// logs: the redacted module source, the ext_proc service address, or the
// shared library file a dynamic module is loaded from.
func (p Plugin) Location() string {
	if p.ExtProc != nil {
		return p.ExtProc.Service.Display()
	}
	if p.DynamicModule != nil {
		return p.DynamicModule.Library()
	}
	return p.Source.Display()
}

// DynamicModule is a dynamic_module plugin: a native shared library
// (lib<Module>.so) Envoy loads into its own process and runs as an HTTP
// filter. Envoy finds it by name only: in the directory named by
// ENVOY_DYNAMIC_MODULES_SEARCH_PATH (its working directory when unset),
// then through the dynamic linker's standard paths. There is no URL source
// and no digest check.
type DynamicModule struct {
	// Module is the library name without the lib prefix and .so suffix.
	Module string
	// FilterName selects the filter inside the module (one module may
	// implement several); it defaults to the plugin name. It is also the
	// route metadata key of the routers' merged configs.
	FilterName string
	// EnvoyVersion is the exact Envoy version (x.y.z) whose SDK the module
	// was built against; it equals the configured ENVOY_VERSION.
	EnvoyVersion string
}

// Library is the shared library file name Envoy loads.
func (d DynamicModule) Library() string { return "lib" + d.Module + ".so" }

// Options are the deployment settings catalog entries are validated
// against.
type Options struct {
	// EnvoyVersion is the exact version (x.y.z) of the Envoy this control
	// plane configures (ENVOY_VERSION), "" when unset. A dynamic_module
	// entry requires it, and must have been built for it.
	EnvoyVersion string
}

var envoyVersionRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// ParseEnvoyVersion validates an exact Envoy version x.y.z, accepting (and
// stripping) a leading 'v'. Anything less exact, such as "1.37" or an image
// tag like "v1.37-latest", is an error: a dynamic module only works with the
// exact release whose SDK it was built against.
func ParseEnvoyVersion(s string) (string, error) {
	v := strings.TrimPrefix(strings.TrimSpace(s), "v")
	if !envoyVersionRE.MatchString(v) {
		return "", fmt.Errorf("%q is not an exact Envoy version: use major.minor.patch such as 1.37.0 (a dynamic module only works with the exact Envoy release whose SDK it was built against, so 1.37 or v1.37-latest is not enough)", s)
	}
	return v, nil
}

// ConfigJSON is the plugin's default configuration as canonical JSON
// (object keys sorted).
func (p Plugin) ConfigJSON() string {
	return canonicalJSON(p.Config)
}

// MergedConfigJSON returns the plugin's default configuration with override
// (a JSON object, typically a router's plugin.config label) merged over it
// as an RFC 7386 JSON merge patch: objects merge recursively, any other
// value replaces, and null removes a key. An empty override yields the
// default configuration.
func (p Plugin) MergedConfigJSON(override string) (string, error) {
	if strings.TrimSpace(override) == "" {
		return p.ConfigJSON(), nil
	}
	patch, err := ParseConfigObject(override)
	if err != nil {
		return "", err
	}
	return canonicalJSON(mergePatch(cloneJSON(p.Config).(map[string]any), patch)), nil
}

// ParseConfigObject parses a JSON object (a plugin config). Anything else
// (an array, a scalar, invalid JSON) is an error.
func ParseConfigObject(raw string) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("is not valid JSON: %v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("must be a single JSON value")
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("must be a JSON object")
	}
	return obj, nil
}

func mergePatch(target map[string]any, patch map[string]any) map[string]any {
	for k, pv := range patch {
		if pv == nil {
			delete(target, k)
			continue
		}
		if pobj, ok := pv.(map[string]any); ok {
			tobj, ok := target[k].(map[string]any)
			if !ok {
				tobj = map[string]any{}
			}
			target[k] = mergePatch(tobj, pobj)
			continue
		}
		target[k] = pv
	}
	return target
}

func cloneJSON(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = cloneJSON(e)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = cloneJSON(e)
		}
		return out
	default:
		return v
	}
}

// canonicalJSON marshals v deterministically (encoding/json sorts map keys)
// without HTML escaping.
func canonicalJSON(v any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		// Config values come from JSON or YAML decoding into plain types,
		// which always marshal.
		panic(fmt.Sprintf("plugins: marshaling config: %v", err))
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// Config is the result of loading PLUGINS_CONFIG_PATH.
type Config struct {
	// Path is the file the catalog was loaded from.
	Path string
	// LoadErr is non-nil when the file could not be read or parsed at all
	// and no earlier version of it loaded: every router referencing any
	// plugin is then rejected with it.
	LoadErr error
	// Plugins holds the valid entries by name.
	Plugins map[string]Plugin
	// Invalid holds the rejected entries by name (or "#<index>" for an
	// entry without a usable name), with the reason.
	Invalid map[string]error
	// origin locates each entry in the file, by the same key as Plugins
	// and Invalid.
	origin map[string]string
}

// Lookup resolves a plugin middleware's plugin.name to a catalog entry, or
// returns the actionable reason the routers using it must be rejected. A
// nil Config means PLUGINS_CONFIG_PATH is not set.
func (c *Config) Lookup(name string) (Plugin, error) {
	if c == nil {
		return Plugin{}, fmt.Errorf("plugin %q requested but PLUGINS_CONFIG_PATH is not set", name)
	}
	if c.LoadErr != nil {
		return Plugin{}, fmt.Errorf("plugin %q requested but the plugin catalog failed to load: %w", name, c.LoadErr)
	}
	if err, bad := c.Invalid[name]; bad {
		return Plugin{}, fmt.Errorf("plugin %q is invalid in the catalog: %w", name, err)
	}
	p, ok := c.Plugins[name]
	if !ok {
		declared := strings.Join(c.SortedNames(), ",")
		if declared == "" {
			declared = "none"
		}
		return Plugin{}, fmt.Errorf("plugin %q is not declared in the plugin catalog %s (declared plugins: %s)", name, c.Path, declared)
	}
	return p, nil
}

// SortedNames returns the valid plugin names in sorted order.
func (c *Config) SortedNames() []string {
	if c == nil {
		return nil
	}
	return sortedKeys(c.Plugins)
}

// Sorted returns the valid plugins sorted by name (none when the catalog
// is unset or failed to load).
func (c *Config) Sorted() []Plugin {
	if c == nil || c.LoadErr != nil {
		return nil
	}
	out := make([]Plugin, 0, len(c.Plugins))
	for _, name := range c.SortedNames() {
		out = append(out, c.Plugins[name])
	}
	return out
}

// Rejections returns the info-page records of the invalid entries, sorted
// by name. They are not routers: they are never counted in the
// routers_rejected metric.
func (c *Config) Rejections() []model.Rejection {
	if c == nil {
		return nil
	}
	out := make([]model.Rejection, 0, len(c.Invalid))
	for _, name := range sortedKeys(c.Invalid) {
		out = append(out, model.Rejection{
			Source:  SourceName,
			Origin:  c.origin[name],
			Kind:    model.KindPlugin,
			Name:    name,
			Reason:  ReasonName,
			Message: c.Invalid[name].Error(),
		})
	}
	return out
}

// SourceName and ReasonName label the catalog's rejection records.
const (
	SourceName = "plugins"
	ReasonName = "plugin"
)

type entryYAML struct {
	Name        string    `yaml:"name"`
	Kind        string    `yaml:"kind"`
	Source      *srcYAML  `yaml:"source"`
	Layer       string    `yaml:"layer"`
	Phase       string    `yaml:"phase"`
	FailureMode string    `yaml:"failure_mode"`
	VMID        string    `yaml:"vm_id"`
	RootID      string    `yaml:"root_id"`
	Config      yaml.Node `yaml:"config"`
	// dynamic_module fields.
	Module       string `yaml:"module"`
	EnvoyVersion string `yaml:"envoy_version"`
	FilterName   string `yaml:"filter_name"`
	// ext_proc fields.
	Service        *extProcServiceYAML `yaml:"service"`
	ProcessingMode *processingModeYAML `yaml:"processing_mode"`
	Timeouts       *timeoutsYAML       `yaml:"timeouts"`
	MutationRules  *mutationRulesYAML  `yaml:"mutation_rules"`
}

type srcYAML struct {
	Path    string  `yaml:"path"`
	URL     string  `yaml:"url"`
	SHA256  string  `yaml:"sha256"`
	Timeout string  `yaml:"timeout"`
	Retries *uint32 `yaml:"retries"`
}

// Parse validates catalog file contents against opts. It never fails as a
// whole except for a file-level problem (recorded in LoadErr); individual
// entry problems are recorded in Invalid.
func Parse(path string, data []byte, opts Options) *Config {
	cfg := &Config{Path: path, Plugins: map[string]Plugin{}, Invalid: map[string]error{}, origin: map[string]string{}}
	var file struct {
		Plugins []yaml.Node `yaml:"plugins"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		cfg.LoadErr = fmt.Errorf("parsing plugin catalog %s: %w", path, err)
		return cfg
	}
	vmSource := map[string]string{}
	vmOwner := map[string]string{}
	for i := range file.Plugins {
		origin := fmt.Sprintf("%s[%d]", path, i)
		p, name, err := parseEntry(&file.Plugins[i], opts)
		if name == "" {
			name = fmt.Sprintf("#%d", i)
		}
		if first, dup := cfg.origin[name]; dup {
			// The first entry with a name wins; a later one never replaces
			// (or invalidates) it.
			name = fmt.Sprintf("%s#%d", name, i)
			err = fmt.Errorf("duplicate plugin name (already declared at %s)", first)
		}
		cfg.origin[name] = origin
		if err == nil && p.Kind == KindWasm {
			if src, ok := vmSource[p.VMID]; ok && src != p.Source.key() {
				err = fmt.Errorf("vm_id %q is already used by plugin %q with different code; plugins share a VM only when they load the same module", p.VMID, vmOwner[p.VMID])
			}
		}
		if err != nil {
			cfg.Invalid[name] = err
			continue
		}
		vmSource[p.VMID], vmOwner[p.VMID] = p.Source.key(), p.Name
		cfg.Plugins[name] = p
	}
	return cfg
}

// idRE keeps vm_id and root_id to a conservative charset.
var idRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// parseEntry validates one entry, returning its name ("" when it has no
// usable name) alongside any error.
func parseEntry(node *yaml.Node, opts Options) (Plugin, string, error) {
	raw, err := yaml.Marshal(node)
	if err != nil {
		return Plugin{}, "", fmt.Errorf("re-encoding entry: %w", err)
	}
	var y entryYAML
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&y); err != nil {
		// Report the name when it can still be read, so the rejection is
		// attributed to the right entry.
		var named struct {
			Name string `yaml:"name"`
		}
		_ = node.Decode(&named)
		if !model.ValidPluginName(named.Name) {
			named.Name = ""
		}
		return Plugin{}, named.Name, fmt.Errorf("decoding entry: %w", err)
	}
	if strings.TrimSpace(y.Name) == "" {
		return Plugin{}, "", fmt.Errorf("name is required")
	}
	if !model.ValidPluginName(y.Name) {
		return Plugin{}, "", fmt.Errorf("name %q is invalid (use 1-63 lowercase letters, digits or '-', starting with a letter or digit)", y.Name)
	}
	p := Plugin{Name: y.Name, Kind: strings.TrimSpace(y.Kind), Phase: y.Phase, FailureMode: y.FailureMode, VMID: y.VMID, RootID: y.RootID}
	switch p.Kind {
	case KindWasm, KindExtProc, KindDynamicModule:
	case "":
		return Plugin{}, p.Name, fmt.Errorf("kind is required (%q, %q or %q)", KindWasm, KindExtProc, KindDynamicModule)
	default:
		return Plugin{}, p.Name, fmt.Errorf("kind %q is invalid (use %q, %q or %q)", p.Kind, KindWasm, KindExtProc, KindDynamicModule)
	}
	switch p.Layer = strings.TrimSpace(y.Layer); p.Layer {
	case "":
		p.Layer = LayerHTTP
	case LayerHTTP, LayerNetwork:
	default:
		return Plugin{}, p.Name, fmt.Errorf("layer %q is invalid (use %q, the default, or %q)", p.Layer, LayerHTTP, LayerNetwork)
	}
	if p.Layer == LayerNetwork {
		if p.Kind == KindExtProc {
			return Plugin{}, p.Name, fmt.Errorf("layer %q does not apply to %q plugins: only HTTP-layer ext_proc is supported (Envoy's network ext_proc filter is not); use kind %q or %q for a TCP router plugin, or remove layer", LayerNetwork, KindExtProc, KindWasm, KindDynamicModule)
		}
		// A network plugin has no slot in a fixed chain: it runs where its
		// TCP router's middlewares label puts it.
		if p.Phase != "" {
			return Plugin{}, p.Name, fmt.Errorf("phase does not apply to layer %q plugins: they run in the order of the TCP router's envoy.tcp.routers.<router>.middlewares label; remove phase", LayerNetwork)
		}
	} else {
		if p.Phase == "" {
			p.Phase = DefaultPhase
		}
		if !contains(Phases, p.Phase) {
			return Plugin{}, p.Name, fmt.Errorf("phase %q is invalid (use %s)", p.Phase, strings.Join(Phases, ", "))
		}
	}
	switch p.FailureMode {
	case "":
		p.FailureMode = DefaultFailureMode
	case FailOpen, FailClosed:
	default:
		return Plugin{}, p.Name, fmt.Errorf("failure_mode %q is invalid (use %q or %q)", p.FailureMode, FailOpen, FailClosed)
	}
	dynamicModuleFields := map[string]bool{"module": y.Module != "", "envoy_version": y.EnvoyVersion != "", "filter_name": y.FilterName != ""}
	switch p.Kind {
	case KindExtProc:
		if err := onlyFor(KindExtProc, withFields(dynamicModuleFields, map[string]bool{"source": y.Source != nil, "vm_id": y.VMID != "", "root_id": y.RootID != "", "config": y.Config.Kind != 0})); err != nil {
			return Plugin{}, p.Name, err
		}
		if p.ExtProc, err = parseExtProc(&y); err != nil {
			return Plugin{}, p.Name, err
		}
		return p, p.Name, nil
	case KindDynamicModule:
		if y.Source != nil {
			return Plugin{}, p.Name, fmt.Errorf("source does not apply to %q plugins: Envoy loads a dynamic module by name from its search path (ENVOY_DYNAMIC_MODULES_SEARCH_PATH), never from a path or URL; use module", KindDynamicModule)
		}
		if err := onlyFor(KindDynamicModule, map[string]bool{"vm_id": y.VMID != "", "root_id": y.RootID != "", "service": y.Service != nil, "processing_mode": y.ProcessingMode != nil, "timeouts": y.Timeouts != nil, "mutation_rules": y.MutationRules != nil}); err != nil {
			return Plugin{}, p.Name, err
		}
		if p.DynamicModule, err = parseDynamicModule(&y, opts); err != nil {
			return Plugin{}, p.Name, err
		}
		if p.Config, err = parseConfigNode(&y.Config); err != nil {
			return Plugin{}, p.Name, err
		}
		return p, p.Name, nil
	}
	if err := onlyFor(KindWasm, withFields(dynamicModuleFields, map[string]bool{"service": y.Service != nil, "processing_mode": y.ProcessingMode != nil, "timeouts": y.Timeouts != nil, "mutation_rules": y.MutationRules != nil})); err != nil {
		return Plugin{}, p.Name, err
	}
	if p.Source, err = parseSource(y.Source); err != nil {
		return Plugin{}, p.Name, fmt.Errorf("source: %w", err)
	}
	if p.VMID == "" {
		p.VMID = p.Name
	}
	if !idRE.MatchString(p.VMID) {
		return Plugin{}, p.Name, fmt.Errorf("vm_id %q is invalid (use 1-128 letters, digits, '_', '.' or '-')", p.VMID)
	}
	if p.RootID != "" && !idRE.MatchString(p.RootID) {
		return Plugin{}, p.Name, fmt.Errorf("root_id %q is invalid (use 1-128 letters, digits, '_', '.' or '-')", p.RootID)
	}
	if p.Config, err = parseConfigNode(&y.Config); err != nil {
		return Plugin{}, p.Name, err
	}
	return p, p.Name, nil
}

// moduleRE is a dynamic module's library name: no path, no extension.
var moduleRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,127}$`)

// parseDynamicModule validates the dynamic_module fields of an entry
// against the configured Envoy version.
func parseDynamicModule(y *entryYAML, opts Options) (*DynamicModule, error) {
	d := &DynamicModule{Module: strings.TrimSpace(y.Module), FilterName: y.FilterName}
	switch {
	case d.Module == "":
		return nil, fmt.Errorf("module is required: the name of the shared library Envoy loads (module: header loads libheader.so from ENVOY_DYNAMIC_MODULES_SEARCH_PATH)")
	case strings.ContainsAny(d.Module, "/."):
		hint := ""
		if base := filepath.Base(d.Module); strings.HasPrefix(base, "lib") && strings.HasSuffix(base, ".so") && moduleRE.MatchString(strings.TrimSuffix(strings.TrimPrefix(base, "lib"), ".so")) {
			hint = fmt.Sprintf("; use module: %s", strings.TrimSuffix(strings.TrimPrefix(base, "lib"), ".so"))
		}
		return nil, fmt.Errorf("module %q must be a name, not a path or file name: Envoy looks up lib<module>.so in the directory ENVOY_DYNAMIC_MODULES_SEARCH_PATH names (then the standard library paths)%s", d.Module, hint)
	case !moduleRE.MatchString(d.Module):
		return nil, fmt.Errorf("module %q is invalid (use 1-128 letters, digits, '_' or '-', not starting with '-')", d.Module)
	}
	if d.FilterName == "" {
		d.FilterName = y.Name
	}
	if !idRE.MatchString(d.FilterName) {
		return nil, fmt.Errorf("filter_name %q is invalid (use 1-128 letters, digits, '_', '.' or '-')", d.FilterName)
	}
	if strings.TrimSpace(y.EnvoyVersion) == "" {
		return nil, fmt.Errorf(`envoy_version is required: the exact Envoy version x.y.z the module was built against (e.g. envoy_version: "1.37.0")`)
	}
	v, err := ParseEnvoyVersion(y.EnvoyVersion)
	if err != nil {
		return nil, fmt.Errorf("envoy_version %w; quote it in YAML (e.g. \"1.37.0\")", err)
	}
	d.EnvoyVersion = v
	if opts.EnvoyVersion == "" {
		return nil, fmt.Errorf("a %q plugin requires ENVOY_VERSION (the exact version of the Envoy this control plane configures, e.g. 1.37.0) to be set", KindDynamicModule)
	}
	if d.EnvoyVersion != opts.EnvoyVersion {
		return nil, fmt.Errorf("envoy_version %s does not match ENVOY_VERSION %s: a dynamic module only works with the exact Envoy version whose SDK it was built against; rebuild the module against Envoy %s's SDK (and set envoy_version: %q)", d.EnvoyVersion, opts.EnvoyVersion, opts.EnvoyVersion, opts.EnvoyVersion)
	}
	return d, nil
}

// withFields merges field presence maps.
func withFields(a, b map[string]bool) map[string]bool {
	out := make(map[string]bool, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = out[k] || v
	}
	return out
}

// onlyFor rejects the set fields (by YAML key) that do not apply to kind.
func onlyFor(kind string, set map[string]bool) error {
	var bad []string
	for _, k := range sortedKeys(set) {
		if set[k] {
			bad = append(bad, k)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	verb := "does"
	if len(bad) > 1 {
		verb = "do"
	}
	return fmt.Errorf("%s %s not apply to %q plugins", strings.Join(bad, ", "), verb, kind)
}

func parseSource(y *srcYAML) (Source, error) {
	if y == nil {
		return Source{}, fmt.Errorf("is required ({path} or {url, sha256})")
	}
	switch {
	case y.Path != "" && y.URL != "":
		return Source{}, fmt.Errorf("set either path or url, not both")
	case y.Path != "":
		if y.SHA256 != "" || y.Timeout != "" || y.Retries != nil {
			return Source{}, fmt.Errorf("sha256, timeout and retries only apply to a url source")
		}
		if !filepath.IsAbs(y.Path) {
			return Source{}, fmt.Errorf("path %q must be an absolute path (inside the Envoy container)", y.Path)
		}
		return Source{Path: filepath.Clean(y.Path)}, nil
	case y.URL != "":
	default:
		return Source{}, fmt.Errorf("set path (a file inside the Envoy container) or url (with sha256)")
	}
	s := Source{URL: y.URL, Timeout: DefaultFetchTimeout, Retries: DefaultFetchRetries}
	u, err := url.Parse(y.URL)
	if err != nil {
		return Source{}, fmt.Errorf("url is not a valid URL: %v", err)
	}
	switch u.Scheme {
	case "https":
		s.TLS, s.Port = true, 443
	case "http":
		s.Port = 80
	default:
		return Source{}, fmt.Errorf("url must be an absolute http:// or https:// URL")
	}
	if u.Hostname() == "" {
		return Source{}, fmt.Errorf("url has no host")
	}
	if u.User != nil {
		return Source{}, fmt.Errorf("url must not contain credentials")
	}
	if u.Fragment != "" {
		return Source{}, fmt.Errorf("url must not contain a fragment")
	}
	s.Host = u.Hostname()
	if ps := u.Port(); ps != "" {
		n, err := strconv.ParseUint(ps, 10, 16)
		if err != nil || n == 0 {
			return Source{}, fmt.Errorf("url has an invalid port")
		}
		s.Port = uint32(n)
	}
	sum := strings.ToLower(strings.TrimSpace(y.SHA256))
	if sum == "" {
		return Source{}, fmt.Errorf("sha256 is required for a url source (the hex SHA-256 of the module, so Envoy rejects tampered or changed content)")
	}
	if !sha256RE.MatchString(sum) {
		return Source{}, fmt.Errorf("sha256 must be 64 hex characters")
	}
	if _, err := hex.DecodeString(sum); err != nil {
		return Source{}, fmt.Errorf("sha256 must be 64 hex characters")
	}
	s.SHA256 = sum
	if y.Timeout != "" {
		d, err := time.ParseDuration(y.Timeout)
		if err != nil || d <= 0 {
			return Source{}, fmt.Errorf("timeout %q must be a positive duration such as 10s", y.Timeout)
		}
		s.Timeout = d
	}
	if y.Retries != nil {
		if *y.Retries > MaxFetchRetries {
			return Source{}, fmt.Errorf("retries must be at most %d", MaxFetchRetries)
		}
		s.Retries = *y.Retries
	}
	return s, nil
}

// parseConfigNode decodes an entry's config: omitted means {}, a YAML
// mapping is converted to JSON, and a string must hold a JSON object.
func parseConfigNode(n *yaml.Node) (map[string]any, error) {
	if n.Kind == 0 {
		return map[string]any{}, nil
	}
	if n.Kind == yaml.ScalarNode && n.Tag == "!!str" {
		obj, err := ParseConfigObject(n.Value)
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		return obj, nil
	}
	if n.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("config must be a mapping or a string holding a JSON object")
	}
	var v any
	if err := n.Decode(&v); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	// Round-trip through JSON so the config holds only JSON types (and
	// YAML-only values such as non-string map keys are rejected).
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("config cannot be represented as JSON: %v", err)
	}
	obj, err := ParseConfigObject(string(b))
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return obj, nil
}

func contains(list []string, v string) bool {
	for _, e := range list {
		if e == v {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
