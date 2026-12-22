package check

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/bryanpfremm/envoy-control-plane/internal/config"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/pipeline"
)

// Source of a definition from a compose file (the model calls it docker).
const sourceCompose = "compose"

// Report is what one check found. Every list is sorted.
type Report struct {
	Version    string      `json:"version"`
	Routes     []RouteRow  `json:"routes"`
	TCPRouters []TCPRow    `json:"tcp_routers"`
	Rejections []Rejection `json:"rejections"`
	// Errors are problems that are not a single rejected router (an SSO
	// config that fails to load, an invalid SSO profile).
	Errors        []string     `json:"errors"`
	EnvoyValidate *EnvoyResult `json:"envoy_validate"`
	// ReplacedContainers are the live containers (--docker) left out
	// because a compose service of the same container name replaces them.
	ReplacedContainers []string `json:"replaced_containers,omitempty"`
}

// RouteRow is one accepted HTTP route.
type RouteRow struct {
	Host string `json:"host"`
	// Rule is the router's rule expression; empty for a subdomain-only
	// router (it matches every request to Host).
	Rule   string `json:"rule"`
	Router string `json:"router"`
	// Service is the named service the route selects; empty for a route
	// with its own endpoints.
	Service     string   `json:"service,omitempty"`
	Cluster     string   `json:"cluster"`
	Endpoints   []string `json:"endpoints"`
	Entrypoints []string `json:"entrypoints"`
	Middlewares []string `json:"middlewares,omitempty"`
	SSO         string   `json:"sso,omitempty"`
	// Source is static, docker or compose.
	Source string `json:"source"`
	Origin string `json:"origin"`
}

// TCPRow is one accepted TCP router.
type TCPRow struct {
	Router      string   `json:"router"`
	Rule        string   `json:"rule"`
	Service     string   `json:"service"`
	Endpoints   []string `json:"endpoints"`
	Entrypoints []string `json:"entrypoints"`
	// Mode is tls-passthrough or raw.
	Mode string `json:"mode"`
	// Middlewares is the router's middlewares label: its network plugins,
	// in order.
	Middlewares []string `json:"middlewares,omitempty"`
	Source      string   `json:"source"`
	Origin      string   `json:"origin"`
}

// Rejection is one rejection record, its message redacted.
type Rejection struct {
	Source  string `json:"source"`
	Origin  string `json:"origin"`
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

func newReport(cfg *config.Config, discovered model.Configuration, res pipeline.Result, version string, composeNames map[string]bool) *Report {
	rep := &Report{Version: version, Routes: []RouteRow{}, TCPRouters: []TCPRow{}, Rejections: []Rejection{}, Errors: []string{}}
	source := func(s, origin string) string {
		if s == string(model.SourceDocker) && composeNames[originContainer(origin)] {
			return sourceCompose
		}
		return s
	}

	httpCfg := discovered.HTTP
	defaultEntrypoints := cfg.DefaultHTTPEntrypoints
	if len(defaultEntrypoints) == 0 {
		defaultEntrypoints = []string{"default"}
	}
	for _, r := range res.Published {
		row := RouteRow{
			Host:        r.PublicHost(cfg.BaseDomain),
			Rule:        r.RuleExpr,
			Router:      r.RouterName,
			Service:     r.ServiceName,
			Cluster:     r.ClusterName(),
			Entrypoints: r.Entrypoints,
			Middlewares: r.MiddlewareNames,
			SSO:         r.SSOProfile,
			Source:      source(string(r.Source), r.Origin),
			Origin:      r.Origin,
		}
		if len(row.Entrypoints) == 0 {
			row.Entrypoints = defaultEntrypoints
		}
		if r.ServiceName != "" {
			row.Cluster = model.NamedServiceClusterName(r.ServiceName)
			row.Endpoints = []string{}
			resolved, _ := httpCfg.ResolveService(r.ServiceName)
			if len(resolved) > 1 || len(resolved) == 1 && resolved[0].Name != r.ServiceName {
				row.Cluster = "weighted:"
				for i, rs := range resolved {
					if i > 0 {
						row.Cluster += ","
					}
					row.Cluster += fmt.Sprintf("%s=%d", model.NamedServiceClusterName(rs.Name), rs.Weight)
				}
			}
			for _, rs := range resolved {
				row.Endpoints = append(row.Endpoints, endpoints(httpCfg.Services[rs.Name].Endpoints)...)
			}
		} else {
			row.Endpoints = endpoints(r.Endpoints)
		}
		rep.Routes = append(rep.Routes, row)
	}
	sort.Slice(rep.Routes, func(i, j int) bool {
		a, b := rep.Routes[i], rep.Routes[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		if a.Router != b.Router {
			return a.Router < b.Router
		}
		return a.Origin < b.Origin
	})

	tcp := discovered.TCP
	for _, name := range res.PublishedTCP {
		r := tcp.Routers[name]
		row := TCPRow{
			Router:      name,
			Rule:        r.RuleExpr,
			Service:     r.ServiceName,
			Endpoints:   []string{},
			Entrypoints: r.Entrypoints,
			Mode:        "raw",
			Middlewares: r.MiddlewareNames,
			Source:      source(string(model.SourceDocker), r.Origin),
			Origin:      r.Origin,
		}
		if r.TLSPassthrough {
			row.Mode = "tls-passthrough"
		}
		if len(row.Entrypoints) == 0 && cfg.DefaultTCPEntrypoint != "" {
			row.Entrypoints = []string{cfg.DefaultTCPEntrypoint}
		}
		resolved, _ := tcp.ResolveTCPService(r.ServiceName)
		for _, rs := range resolved {
			row.Endpoints = append(row.Endpoints, endpoints(tcp.Services[rs.Name].Endpoints)...)
		}
		rep.TCPRouters = append(rep.TCPRouters, row)
	}

	recs := make([]model.Rejection, 0, len(res.Rejections))
	for _, r := range res.Rejections {
		r.Source = source(r.Source, r.Origin)
		r.Message = model.RedactSecrets(r.Message)
		recs = append(recs, r)
	}
	model.SortRejections(recs)
	for _, r := range recs {
		rep.Rejections = append(rep.Rejections, Rejection(r))
	}
	return rep
}

// originContainer is the container name an origin starts with:
// "name (id)", "name/router" or "name,name2".
func originContainer(origin string) string {
	if i := strings.IndexAny(origin, "/ ,"); i >= 0 {
		return origin[:i]
	}
	return origin
}

func endpoints(eps []model.Endpoint) []string {
	out := make([]string, 0, len(eps))
	for _, ep := range eps {
		out = append(out, fmt.Sprintf("%s:%d", ep.Address, ep.Port))
	}
	return out
}

func (r *Report) writeJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func list(s []string) string {
	return orDash(strings.Join(s, ","))
}

func (r *Report) writeText(w io.Writer) error {
	var b strings.Builder
	tw := func(header string, rows [][]string) {
		t := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		fmt.Fprintln(t, "  "+header)
		for _, row := range rows {
			fmt.Fprintln(t, "  "+strings.Join(row, "\t"))
		}
		t.Flush()
	}

	fmt.Fprintf(&b, "Accepted routes (%d):\n", len(r.Routes))
	if len(r.Routes) > 0 {
		rows := make([][]string, 0, len(r.Routes))
		for _, rt := range r.Routes {
			upstream := rt.Cluster
			if rt.Service != "" {
				upstream = rt.Service + " (" + rt.Cluster + ")"
			}
			rows = append(rows, []string{rt.Host, orDash(rt.Rule), upstream, list(rt.Endpoints), list(rt.Entrypoints), list(rt.Middlewares), orDash(rt.SSO), rt.Source, rt.Origin})
		}
		tw("HOST\tRULE\tUPSTREAM\tENDPOINTS\tENTRYPOINTS\tMIDDLEWARES\tSSO\tSOURCE\tORIGIN", rows)
	}
	if len(r.TCPRouters) > 0 {
		fmt.Fprintf(&b, "\nAccepted TCP routers (%d):\n", len(r.TCPRouters))
		rows := make([][]string, 0, len(r.TCPRouters))
		for _, rt := range r.TCPRouters {
			rows = append(rows, []string{rt.Router, rt.Rule, rt.Service, list(rt.Endpoints), list(rt.Entrypoints), rt.Mode, list(rt.Middlewares), rt.Source, rt.Origin})
		}
		tw("ROUTER\tRULE\tSERVICE\tENDPOINTS\tENTRYPOINTS\tMODE\tMIDDLEWARES\tSOURCE\tORIGIN", rows)
	}

	fmt.Fprintf(&b, "\nRejected (%d):\n", len(r.Rejections))
	if len(r.Rejections) > 0 {
		rows := make([][]string, 0, len(r.Rejections))
		for _, rj := range r.Rejections {
			rows = append(rows, []string{rj.Source, rj.Origin, rj.Kind, rj.Name, rj.Reason, rj.Message})
		}
		tw("SOURCE\tORIGIN\tKIND\tNAME\tREASON\tMESSAGE", rows)
	}
	if len(r.Errors) > 0 {
		fmt.Fprintf(&b, "\nErrors (%d):\n", len(r.Errors))
		for _, e := range r.Errors {
			fmt.Fprintf(&b, "  %s\n", e)
		}
	}
	if len(r.ReplacedContainers) > 0 {
		fmt.Fprintf(&b, "\nLive containers replaced by compose services: %s\n", strings.Join(r.ReplacedContainers, ", "))
	}
	if ev := r.EnvoyValidate; ev != nil {
		if len(ev.PlaceholderSecrets) > 0 {
			fmt.Fprintf(&b, "\nSDS secret files not present here, validated with placeholders: %s\n", strings.Join(ev.PlaceholderSecrets, ", "))
		}
		if len(ev.PlaceholderPlugins) > 0 {
			fmt.Fprintf(&b, "\nPlugin modules not present here, validated with a do-nothing placeholder module: %s\n", strings.Join(ev.PlaceholderPlugins, ", "))
		}
		if len(ev.UnvalidatedDynamicModules) > 0 {
			fmt.Fprintf(&b, "\nDynamic modules NOT validated (check never loads native code; validated with a do-nothing filter in their place): %s\n", strings.Join(ev.UnvalidatedDynamicModules, ", "))
		}
		if ev.Passed {
			fmt.Fprintf(&b, "\nEnvoy validation (%s): passed\n", ev.Binary)
		} else {
			fmt.Fprintf(&b, "\nEnvoy validation (%s): FAILED\n", ev.Binary)
			for _, line := range strings.Split(ev.Output, "\n") {
				fmt.Fprintf(&b, "  %s\n", line)
			}
		}
	}
	fmt.Fprintf(&b, "\n%d routes accepted, %d rejected, snapshot version %s\n", len(r.Routes)+len(r.TCPRouters), len(r.Rejections), r.Version)
	_, err := io.WriteString(w, b.String())
	return err
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
