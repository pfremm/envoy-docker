// Package infoserver serves an optional, read-only HTML page showing the
// control plane's current settings, discovered/configured routes, the
// routers/middlewares/services that were rejected and why, and the ACK/NACK
// state of every connected Envoy; plus the same state as JSON at /api/state.
package infoserver

import (
	"encoding/json"
	"html/template"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/tracing"
)

// Settings mirrors the subset of config.Config worth showing on the page.
type Settings struct {
	BaseDomain         string
	HTTPPort           uint32
	HTTPSPort          uint32
	XDSPort            uint32
	DockerNetwork      string
	CertSecretName     string
	ACMESDSClusterName string
	StaticConfigPath   string
	// PluginsConfigPath is the plugin catalog file ("" when unset).
	PluginsConfigPath string
	// EnvoyVersion is the exact Envoy version the control plane configures
	// (ENVOY_VERSION), "" when unset.
	EnvoyVersion string
	// Tracing is the OpenTelemetry tracing of the HTTPS listeners
	// (TRACING_*).
	Tracing tracing.Settings
}

// Route is one row of the rendered routing table.
type Route struct {
	Subdomain string
	Host      string
	Source    string
	Endpoints []string
	Origin    string
}

// Plugin is one row of the Plugins table: a loaded catalog plugin. It never
// shows the plugin's config (which may carry secrets); Source is already
// redacted (plugins.Plugin.Location: no URL userinfo, query or fragment;
// an ext_proc plugin shows its grpc:// or grpcs:// service address, a
// dynamic_module plugin the lib<module>.so file Envoy loads).
type Plugin struct {
	Name string
	Kind string
	// Layer is "http" or "network".
	Layer string
	// Phase is "" for a network-layer plugin (shown as "-").
	Phase       string
	FailureMode string
	Source      string
	// SHA256 is the expected module digest of a remote source ("" for a
	// local file).
	SHA256 string
	// VMID is the Wasm VM id ("" for an ext_proc or dynamic_module plugin).
	VMID string
	// Routers is the number of published routers (HTTP or TCP) enabling
	// the plugin.
	Routers int
}

// Rejection is one row of the Rejected table: a router, middleware,
// service or container dropped by discovery, the static config or the
// snapshot build (see model.Rejection).
type Rejection struct {
	Source string
	Origin string
	Kind   string
	Name   string
	// Reason is the routers_rejected reason class; Message the human
	// reason. Update redacts secrets from Message.
	Reason  string
	Message string
}

// View is the full snapshot of state the page renders. It's replaced
// wholesale on every update, so rendering never observes a partial update.
type View struct {
	Settings Settings
	Routes   []Route
	// Plugins is the loaded plugin catalog, sorted by name.
	Plugins []Plugin
	// Rejections is expected sorted (model.SortRejections order).
	Rejections []Rejection
	Version    string
	UpdatedAt  time.Time
}

// XDSStatus is one row of the Envoy config status table: whether one Envoy
// node accepted the latest config of one xDS resource type.
type XDSStatus struct {
	Node string
	// Connected reports whether the node has an open xDS stream.
	Connected bool
	// Type is the short type name (e.g. "cluster"); TypeURL the full one.
	Type    string
	TypeURL string

	AckedVersion string
	AckedAt      time.Time

	// The last NACK (zero if none): the rejected version, its nonce,
	// Envoy's error message and the time.
	NackedVersion string
	NackNonce     string
	NackError     string
	NackedAt      time.Time
	// Nacked: the latest response was rejected and Envoy still runs an
	// older config of this type.
	Nacked bool
}

// Server holds the latest View and serves it as HTML. The zero value (via
// New) is ready to use; Update and the HTTP handler are safe to call
// concurrently.
type Server struct {
	view atomic.Pointer[View]

	// xds returns the live Envoy config status rows; set with SetXDSStatus.
	xds func() []XDSStatus

	// extra holds additional handlers mounted with Mount, by pattern.
	extra map[string]http.Handler
}

func New() *Server {
	return &Server{}
}

// Update publishes a new View for subsequent requests to render. Rejection
// messages are redacted here (model.RedactSecrets), so neither the page
// nor /api/state can show a secret label value.
func (s *Server) Update(v View) {
	if len(v.Rejections) > 0 {
		rs := make([]Rejection, len(v.Rejections))
		for i, r := range v.Rejections {
			r.Message = model.RedactSecrets(r.Message)
			rs[i] = r
		}
		v.Rejections = rs
	}
	s.view.Store(&v)
}

// SetXDSStatus installs the source of the Envoy config status table. It
// is called on every page render (the status changes between snapshot
// builds), so it must be safe for concurrent use. Call it before Handler.
func (s *Server) SetXDSStatus(f func() []XDSStatus) {
	s.xds = f
}

// page is the template data: the latest View plus the live xDS status.
type page struct {
	View
	XDSEnabled bool
	XDS        []XDSStatus
}

// Mount adds h at pattern (e.g. "/metrics") to the mux Handler returns, so
// another endpoint can share the info page's listener. Call it before
// Handler; it is not safe for concurrent use.
func (s *Server) Mount(pattern string, h http.Handler) {
	if s.extra == nil {
		s.extra = map[string]http.Handler{}
	}
	s.extra[pattern] = h
}

// Handler returns the http.Handler serving the info page at "/" and its
// JSON form at "/api/state", plus any handlers added with Mount.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/state", s.handleState)
	for pattern, h := range s.extra {
		mux.Handle(pattern, h)
	}
	return mux
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	p := s.current()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pageTemplate.Execute(w, p); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// current returns the latest View plus the live xDS status, with Envoy's
// NACK messages redacted (they can echo rejected config values).
func (s *Server) current() page {
	var p page
	if v := s.view.Load(); v != nil {
		p.View = *v
	}
	if s.xds != nil {
		p.XDSEnabled = true
		p.XDS = s.xds()
		for i := range p.XDS {
			p.XDS[i].NackError = model.RedactSecrets(p.XDS[i].NackError)
		}
	}
	return p
}

// The /api/state JSON document. Field names are a stable API: snake_case,
// every field always present, lists never null, unset times null.
type (
	stateJSON struct {
		Version    string          `json:"version"`
		UpdatedAt  *time.Time      `json:"updated_at"`
		Settings   settingsJSON    `json:"settings"`
		Routes     []routeJSON     `json:"routes"`
		Plugins    []pluginJSON    `json:"plugins"`
		Rejections []rejectionJSON `json:"rejections"`
		XDSStatus  []xdsStatusJSON `json:"xds_status"`
	}
	settingsJSON struct {
		BaseDomain         string      `json:"base_domain"`
		HTTPPort           uint32      `json:"http_port"`
		HTTPSPort          uint32      `json:"https_port"`
		XDSPort            uint32      `json:"xds_port"`
		DockerNetwork      string      `json:"docker_network"`
		CertSecretName     string      `json:"cert_secret_name"`
		ACMESDSClusterName string      `json:"acme_sds_cluster_name"`
		StaticConfigPath   string      `json:"static_config_path"`
		PluginsConfigPath  string      `json:"plugins_config_path"`
		EnvoyVersion       string      `json:"envoy_version"`
		Tracing            tracingJSON `json:"tracing"`
	}
	// pluginJSON is one loaded catalog plugin; layer is "http" or
	// "network", phase "" for a network plugin, sha256 "" for a local
	// source (and for ext_proc and dynamic_module plugins), vm_id "" for
	// ext_proc and dynamic_module plugins. The config is never included.
	pluginJSON struct {
		Name        string `json:"name"`
		Kind        string `json:"kind"`
		Layer       string `json:"layer"`
		Phase       string `json:"phase"`
		FailureMode string `json:"failure_mode"`
		Source      string `json:"source"`
		SHA256      string `json:"sha256"`
		VMID        string `json:"vm_id"`
		Routers     int    `json:"routers"`
	}
	// tracingJSON is the tracing settings: otlp_endpoint and otlp_cluster
	// are "" when unset (at most one is set; tracing is enabled iff one is).
	tracingJSON struct {
		Enabled      bool    `json:"enabled"`
		OTLPEndpoint string  `json:"otlp_endpoint"`
		OTLPCluster  string  `json:"otlp_cluster"`
		ServiceName  string  `json:"service_name"`
		Sampling     float64 `json:"sampling"`
	}
	routeJSON struct {
		Subdomain string   `json:"subdomain"`
		Host      string   `json:"host"`
		Source    string   `json:"source"`
		Endpoints []string `json:"endpoints"`
		Origin    string   `json:"origin"`
	}
	rejectionJSON struct {
		Source  string `json:"source"`
		Origin  string `json:"origin"`
		Kind    string `json:"kind"`
		Name    string `json:"name"`
		Reason  string `json:"reason"`
		Message string `json:"message"`
	}
	xdsStatusJSON struct {
		Node          string     `json:"node"`
		Connected     bool       `json:"connected"`
		Type          string     `json:"type"`
		TypeURL       string     `json:"type_url"`
		Nacked        bool       `json:"nacked"`
		AckedVersion  string     `json:"acked_version"`
		AckedAt       *time.Time `json:"acked_at"`
		NackedVersion string     `json:"nacked_version"`
		NackNonce     string     `json:"nack_nonce"`
		NackError     string     `json:"nack_error"`
		NackedAt      *time.Time `json:"nacked_at"`
	}
)

func timeOrNil(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// handleState serves the page's state as JSON: the same View (latest
// successful build) and live xDS status, in the same order.
func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p := s.current()
	st := stateJSON{
		Version:   p.Version,
		UpdatedAt: timeOrNil(p.UpdatedAt),
		Settings: settingsJSON{
			BaseDomain:         p.Settings.BaseDomain,
			HTTPPort:           p.Settings.HTTPPort,
			HTTPSPort:          p.Settings.HTTPSPort,
			XDSPort:            p.Settings.XDSPort,
			DockerNetwork:      p.Settings.DockerNetwork,
			CertSecretName:     p.Settings.CertSecretName,
			ACMESDSClusterName: p.Settings.ACMESDSClusterName,
			StaticConfigPath:   p.Settings.StaticConfigPath,
			PluginsConfigPath:  p.Settings.PluginsConfigPath,
			EnvoyVersion:       p.Settings.EnvoyVersion,
			Tracing: tracingJSON{
				Enabled:      p.Settings.Tracing.Enabled(),
				OTLPEndpoint: p.Settings.Tracing.Endpoint,
				OTLPCluster:  p.Settings.Tracing.Cluster,
				ServiceName:  p.Settings.Tracing.ServiceName,
				Sampling:     p.Settings.Tracing.Sampling,
			},
		},
		Routes:     make([]routeJSON, 0, len(p.Routes)),
		Plugins:    make([]pluginJSON, 0, len(p.Plugins)),
		Rejections: make([]rejectionJSON, 0, len(p.Rejections)),
		XDSStatus:  make([]xdsStatusJSON, 0, len(p.XDS)),
	}
	for _, rt := range p.Routes {
		eps := append([]string{}, rt.Endpoints...)
		st.Routes = append(st.Routes, routeJSON{Subdomain: rt.Subdomain, Host: rt.Host, Source: rt.Source, Endpoints: eps, Origin: rt.Origin})
	}
	for _, pl := range p.Plugins {
		st.Plugins = append(st.Plugins, pluginJSON(pl))
	}
	for _, rj := range p.Rejections {
		st.Rejections = append(st.Rejections, rejectionJSON(rj))
	}
	for _, x := range p.XDS {
		st.XDSStatus = append(st.XDSStatus, xdsStatusJSON{
			Node: x.Node, Connected: x.Connected, Type: x.Type, TypeURL: x.TypeURL, Nacked: x.Nacked,
			AckedVersion: x.AckedVersion, AckedAt: timeOrNil(x.AckedAt),
			NackedVersion: x.NackedVersion, NackNonce: x.NackNonce, NackError: x.NackError, NackedAt: timeOrNil(x.NackedAt),
		})
	}
	body, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(append(body, '\n'))
}

var pageTemplate = template.Must(template.New("index").Funcs(template.FuncMap{"formatSampling": tracing.FormatSampling}).Parse(pageHTML))

const pageHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="15">
<title>envoy-control-plane</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
         margin: 2rem auto; max-width: 960px; padding: 0 1rem; line-height: 1.4; }
  h1 { font-size: 1.4rem; margin-bottom: 0.25rem; }
  h2 { font-size: 1.1rem; margin-top: 2rem; }
  dl { display: grid; grid-template-columns: max-content 1fr; gap: 0.25rem 1.5rem; margin-top: 1rem; }
  dt { opacity: 0.65; }
  dd { margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  table { border-collapse: collapse; width: 100%; margin-top: 0.75rem; }
  th, td { text-align: left; padding: 0.45rem 0.6rem; border-bottom: 1px solid rgba(128,128,128,0.3); vertical-align: top; }
  th { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.02em; opacity: 0.65; }
  td code, dd code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.9em; }
  .badge { display: inline-block; padding: 0.1rem 0.55rem; border-radius: 1rem; font-size: 0.75rem; font-weight: 600; }
  .badge-docker { background: rgba(37,99,235,0.15); color: #2563eb; }
  .badge-static { background: rgba(124,58,237,0.15); color: #7c3aed; }
  .badge-ok { background: rgba(22,163,74,0.15); color: #16a34a; }
  .badge-nack { background: rgba(220,38,38,0.15); color: #dc2626; }
  .badge-reason { background: rgba(217,119,6,0.15); color: #d97706; }
  tr.nacked td { background: rgba(220,38,38,0.08); }
  .error { white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85em; }
  .empty { opacity: 0.6; font-style: italic; }
  a { color: inherit; }
</style>
</head>
<body>
<h1>envoy-control-plane</h1>
<p class="empty">Auto-refreshes every 15s. Read-only. As JSON: <a href="/api/state">/api/state</a>.</p>

<dl>
  <dt>Base domain</dt><dd>{{.Settings.BaseDomain}}</dd>
  <dt>HTTP port (redirects)</dt><dd>{{.Settings.HTTPPort}}</dd>
  <dt>HTTPS port</dt><dd>{{.Settings.HTTPSPort}}</dd>
  <dt>ADS (xDS) port</dt><dd>{{.Settings.XDSPort}}</dd>
  <dt>Docker network</dt><dd>{{if .Settings.DockerNetwork}}{{.Settings.DockerNetwork}}{{else}}<span class="empty">none (per-router only)</span>{{end}}</dd>
  <dt>Cert secret name</dt><dd>{{.Settings.CertSecretName}}</dd>
  <dt>ACME SDS cluster name</dt><dd>{{.Settings.ACMESDSClusterName}}</dd>
  <dt>Static config path</dt><dd>{{if .Settings.StaticConfigPath}}{{.Settings.StaticConfigPath}}{{else}}<span class="empty">none</span>{{end}}</dd>
  <dt>Plugin catalog</dt><dd>{{if .Settings.PluginsConfigPath}}{{.Settings.PluginsConfigPath}}{{else}}<span class="empty">none</span>{{end}}</dd>
  <dt>Envoy version</dt><dd>{{if .Settings.EnvoyVersion}}{{.Settings.EnvoyVersion}}{{else}}<span class="empty">not set</span>{{end}}</dd>
  <dt>Tracing (OpenTelemetry)</dt><dd>{{with .Settings.Tracing}}{{if .Endpoint}}collector {{.Endpoint}} (cluster {{.CollectorCluster}}), service {{.ServiceName}}, sampling {{formatSampling .Sampling}}%{{else if .Cluster}}collector cluster {{.Cluster}}, service {{.ServiceName}}, sampling {{formatSampling .Sampling}}%{{else}}<span class="empty">off</span>{{end}}{{end}}</dd>
  <dt>Snapshot version</dt><dd>{{if .Version}}{{.Version}}{{else}}<span class="empty">none published yet</span>{{end}}</dd>
  <dt>Last updated</dt><dd>{{if not .UpdatedAt.IsZero}}{{.UpdatedAt.Format "2006-01-02T15:04:05Z07:00"}}{{else}}<span class="empty">never</span>{{end}}</dd>
</dl>

<h2>Routes ({{len .Routes}})</h2>
{{if .Routes}}
<table>
  <tr><th>Subdomain</th><th>Host</th><th>Source</th><th>Endpoints</th><th>Origin</th></tr>
  {{range .Routes}}
  <tr>
    <td>{{.Subdomain}}</td>
    <td><a href="https://{{.Host}}">{{.Host}}</a></td>
    <td><span class="badge badge-{{.Source}}">{{.Source}}</span></td>
    <td>{{range .Endpoints}}<code>{{.}}</code><br>{{end}}</td>
    <td>{{.Origin}}</td>
  </tr>
  {{end}}
</table>
{{else}}
<p class="empty">No routes discovered or configured yet.</p>
{{end}}

{{if or .Plugins .Settings.PluginsConfigPath}}
<h2>Plugins ({{len .Plugins}})</h2>
{{if .Plugins}}
<table>
  <tr><th>Name</th><th>Kind</th><th>Layer</th><th>Phase</th><th>Failure mode</th><th>Source</th><th>VM id</th><th>Routers</th></tr>
  {{range .Plugins}}
  <tr>
    <td><code>{{.Name}}</code></td>
    <td>{{.Kind}}</td>
    <td>{{.Layer}}</td>
    <td>{{if .Phase}}{{.Phase}}{{else}}-{{end}}</td>
    <td>{{.FailureMode}}</td>
    <td><code>{{.Source}}</code>{{if .SHA256}}<br><span class="empty">sha256 {{.SHA256}}</span>{{end}}</td>
    <td><code>{{.VMID}}</code></td>
    <td>{{.Routers}}</td>
  </tr>
  {{end}}
</table>
{{else}}
<p class="empty">No valid plugins in the catalog.</p>
{{end}}
{{end}}

<h2>Rejected ({{len .Rejections}})</h2>
{{if .Rejections}}
<table>
  <tr><th>Source</th><th>Origin</th><th>Kind</th><th>Name</th><th>Reason</th><th>Message</th></tr>
  {{range .Rejections}}
  <tr>
    <td><span class="badge badge-{{.Source}}">{{.Source}}</span></td>
    <td>{{if .Origin}}{{.Origin}}{{else}}<span class="empty">unknown</span>{{end}}</td>
    <td>{{.Kind}}</td>
    <td><code>{{.Name}}</code></td>
    <td><span class="badge badge-reason">{{.Reason}}</span></td>
    <td><div class="error">{{.Message}}</div></td>
  </tr>
  {{end}}
</table>
{{else}}
<p class="empty">None: every router, middleware and service was accepted.</p>
{{end}}
{{if .XDSEnabled}}
<h2>Envoy config status ({{len .XDS}})</h2>
{{if .XDS}}
<table>
  <tr><th>Node</th><th>Type</th><th>State</th><th>Last ACKed version</th><th>Last NACK</th></tr>
  {{range .XDS}}
  <tr{{if .Nacked}} class="nacked"{{end}}>
    <td><code>{{if .Node}}{{.Node}}{{else}}(no node id){{end}}</code>{{if not .Connected}} <span class="empty">disconnected</span>{{end}}</td>
    <td title="{{.TypeURL}}">{{.Type}}</td>
    <td>{{if .Nacked}}<span class="badge badge-nack">NACKED</span>{{else}}<span class="badge badge-ok">ACKED</span>{{end}}</td>
    <td>{{if .AckedVersion}}<code>{{.AckedVersion}}</code>{{else}}<span class="empty">none</span>{{end}}{{if not .AckedAt.IsZero}}<br><span class="empty">{{.AckedAt.Format "2006-01-02T15:04:05Z07:00"}}</span>{{end}}</td>
    <td>{{if not .NackedAt.IsZero}}version <code>{{if .NackedVersion}}{{.NackedVersion}}{{else}}unknown{{end}}</code> (nonce <code>{{.NackNonce}}</code>) at {{.NackedAt.Format "2006-01-02T15:04:05Z07:00"}}<div class="error">{{.NackError}}</div>{{else}}<span class="empty">never</span>{{end}}</td>
  </tr>
  {{end}}
</table>
{{else}}
<p class="empty">No Envoy has ACKed or NACKed a config yet.</p>
{{end}}
{{end}}
</body>
</html>
`
