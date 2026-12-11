// Package compose reads the parts of docker-compose files the check command
// needs (each service's labels, container_name and networks) and turns
// every service into a synthetic running container, so the labels can go
// through the same discovery code as live containers.
//
// It is not a full compose implementation: only services.<name>.labels
// (map or list form), container_name and networks (list or map form), and
// the top-level name and networks.<key>.name are read; everything else is
// ignored. Variables are interpolated from the given lookup (the process
// environment); .env files are not read. Each service is one container
// (replicas, scale and profiles are ignored).
package compose

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/network"
	"gopkg.in/yaml.v3"
)

// LookupFunc returns an environment variable's value and whether it is set
// (os.LookupEnv).
type LookupFunc func(string) (string, bool)

// Project is the merged result of one or more compose files.
type Project struct {
	// Name is the compose project name: used for generated container names
	// (<project>-<service>-1) and project-scoped network names.
	Name string
	// Services holds every service by name.
	Services map[string]*Service
	// NetworkNames maps a top-level networks key to its explicit name
	// (networks.<key>.name; only keys that set one).
	NetworkNames map[string]string
}

// Service is one compose service.
type Service struct {
	Name string
	// ContainerName is the container_name ("" when unset).
	ContainerName string
	// Labels is the service's labels, interpolated.
	Labels map[string]string
	// Networks is the networks keys the service lists, sorted (nil when it
	// lists none: compose then attaches it to the project's default
	// network).
	Networks []string
}

type fileYAML struct {
	Name     string                  `yaml:"name"`
	Services map[string]*serviceYAML `yaml:"services"`
	Networks map[string]*networkYAML `yaml:"networks"`
}

type serviceYAML struct {
	ContainerName string    `yaml:"container_name"`
	Labels        yaml.Node `yaml:"labels"`
	Networks      yaml.Node `yaml:"networks"`
}

type networkYAML struct {
	Name string `yaml:"name"`
}

// projectName is a valid compose project name.
var projectName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// Load reads and merges the compose files at paths, in order: a later file
// merges over earlier ones per service (container_name replaced when set,
// labels merged per key, networks added), like `docker compose -f a -f b`.
// The project name is project when non-empty, else the last top-level
// name in the files, else the first file's directory name (normalized
// like compose does).
func Load(paths []string, project string, lookup LookupFunc) (*Project, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("no compose files")
	}
	p := &Project{Services: map[string]*Service{}, NetworkNames: map[string]string{}}
	topName := ""
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading compose file: %w", err)
		}
		name, err := p.merge(data, lookup)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if name != "" {
			topName = name
		}
	}
	switch {
	case project != "":
		p.Name = project
	case topName != "":
		p.Name = topName
	default:
		abs, err := filepath.Abs(paths[0])
		if err != nil {
			return nil, err
		}
		p.Name = normalizeProjectName(filepath.Base(filepath.Dir(abs)))
	}
	if !projectName.MatchString(p.Name) {
		return nil, fmt.Errorf("invalid compose project name %q: it must contain only lowercase letters, digits, dashes and underscores, and start with a letter or digit", p.Name)
	}
	return p, nil
}

// merge parses one compose file and merges it into p, returning its
// (interpolated) top-level name.
func (p *Project) merge(data []byte, lookup LookupFunc) (string, error) {
	var f fileYAML
	if err := yaml.Unmarshal(data, &f); err != nil {
		return "", fmt.Errorf("parsing YAML: %w", err)
	}
	name, err := Interpolate(f.Name, lookup)
	if err != nil {
		return "", fmt.Errorf("name: %w", err)
	}
	for _, key := range sortedKeys(f.Networks) {
		n := f.Networks[key]
		if n == nil || n.Name == "" {
			continue
		}
		v, err := Interpolate(n.Name, lookup)
		if err != nil {
			return "", fmt.Errorf("networks.%s.name: %w", key, err)
		}
		p.NetworkNames[key] = v
	}
	for _, sn := range sortedKeys(f.Services) {
		y := f.Services[sn]
		s := p.Services[sn]
		if s == nil {
			s = &Service{Name: sn, Labels: map[string]string{}}
			p.Services[sn] = s
		}
		if y == nil {
			continue
		}
		if y.ContainerName != "" {
			v, err := Interpolate(y.ContainerName, lookup)
			if err != nil {
				return "", fmt.Errorf("services.%s.container_name: %w", sn, err)
			}
			s.ContainerName = v
		}
		labels, err := parseLabels(&y.Labels, lookup)
		if err != nil {
			return "", fmt.Errorf("services.%s.labels: %w", sn, err)
		}
		for k, v := range labels {
			s.Labels[k] = v
		}
		nets, err := parseNetworks(&y.Networks)
		if err != nil {
			return "", fmt.Errorf("services.%s.networks: %w", sn, err)
		}
		s.Networks = mergeSorted(s.Networks, nets)
	}
	return name, nil
}

// parseLabels reads a labels node: a map (values interpolated; scalars
// such as true or 8080 are taken as written) or a list of "key=value"
// strings (each interpolated as a whole, then split at the first "="; a
// bare "key" is an empty value).
func parseLabels(n *yaml.Node, lookup LookupFunc) (map[string]string, error) {
	out := map[string]string{}
	switch n.Kind {
	case 0:
		return out, nil
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("line %d: label keys must be strings", k.Line)
			}
			val := ""
			switch {
			case v.Kind == yaml.ScalarNode && v.Tag != "!!null":
				val = v.Value
			case v.Kind == yaml.ScalarNode:
			default:
				return nil, fmt.Errorf("line %d: label %q must have a string value", v.Line, k.Value)
			}
			iv, err := Interpolate(val, lookup)
			if err != nil {
				return nil, fmt.Errorf("label %q: %w", k.Value, err)
			}
			out[k.Value] = iv
		}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			if item.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("line %d: list labels must be \"key=value\" strings", item.Line)
			}
			iv, err := Interpolate(item.Value, lookup)
			if err != nil {
				return nil, fmt.Errorf("label %q: %w", item.Value, err)
			}
			k, v, _ := strings.Cut(iv, "=")
			if k == "" {
				return nil, fmt.Errorf("line %d: label %q has an empty key", item.Line, item.Value)
			}
			out[k] = v
		}
	default:
		return nil, fmt.Errorf("line %d: labels must be a map or a list of \"key=value\" strings", n.Line)
	}
	return out, nil
}

// parseNetworks reads a service's networks node: a list of keys, or a map
// keyed by network (the per-network settings are ignored).
func parseNetworks(n *yaml.Node) ([]string, error) {
	var out []string
	switch n.Kind {
	case 0:
		return nil, nil
	case yaml.MappingNode:
		for i := 0; i < len(n.Content); i += 2 {
			out = append(out, n.Content[i].Value)
		}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			if item.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("line %d: list networks must be names", item.Line)
			}
			out = append(out, item.Value)
		}
	default:
		return nil, fmt.Errorf("line %d: networks must be a list or a map", n.Line)
	}
	sort.Strings(out)
	return out, nil
}

// PlaceholderNet is the documentation-only TEST-NET-1 range synthetic
// container addresses are taken from (RFC 5737).
var PlaceholderNet = netip.MustParsePrefix("192.0.2.0/24")

// networkLabel matches the router labels that select a docker network.
var networkLabel = regexp.MustCompile(`^envoy\.(?:http|tcp)\.routers\.[^.]+\.network$`)

// ContainerName is the name of s's container: its container_name, or
// <project>-<service>-1.
func (p *Project) ContainerName(s *Service) string {
	if s.ContainerName != "" {
		return s.ContainerName
	}
	return p.Name + "-" + s.Name + "-1"
}

// Containers turns every service into a synthetic running container, in
// sorted service order: ID a hash of the project and service, the
// container's name, state running with status "Up" (no health status, so
// it is never health-filtered), the service's labels, and one address,
// 192.0.2.<n> for the n-th service (TEST-NET-1, so it can never be a real
// backend), on every network it could be reached through: each network
// the service lists (by key, and by its explicit name or else as
// <project>_<key>; <project>_default when it lists none), every name in
// extraNetworks (DOCKER_NETWORK) and every network a router label of the
// service selects.
func (p *Project) Containers(extraNetworks ...string) ([]container.Summary, error) {
	names := sortedKeys(p.Services)
	if len(names) > 254 {
		return nil, fmt.Errorf("%d services: placeholder addresses (%s) only cover 254", len(names), PlaceholderNet)
	}
	seen := map[string]string{}
	out := make([]container.Summary, 0, len(names))
	addr := PlaceholderNet.Addr()
	for _, sn := range names {
		s := p.Services[sn]
		addr = addr.Next()
		name := p.ContainerName(s)
		if other, dup := seen[name]; dup {
			return nil, fmt.Errorf("services %q and %q both use the container name %q", other, sn, name)
		}
		seen[name] = sn

		nets := map[string]struct{}{}
		keys := s.Networks
		if len(keys) == 0 {
			keys = []string{"default"}
		}
		for _, k := range keys {
			nets[k] = struct{}{}
			if n, ok := p.NetworkNames[k]; ok {
				nets[n] = struct{}{}
			} else {
				nets[p.Name+"_"+k] = struct{}{}
			}
		}
		for _, n := range extraNetworks {
			if n != "" {
				nets[n] = struct{}{}
			}
		}
		for k, v := range s.Labels {
			if networkLabel.MatchString(k) && v != "" {
				nets[v] = struct{}{}
			}
		}
		settings := &container.NetworkSettingsSummary{Networks: map[string]*network.EndpointSettings{}}
		for n := range nets {
			settings.Networks[n] = &network.EndpointSettings{IPAddress: addr.String()}
		}

		labels := make(map[string]string, len(s.Labels))
		for k, v := range s.Labels {
			labels[k] = v
		}
		id := sha256.Sum256([]byte("compose:" + p.Name + "/" + sn))
		out = append(out, container.Summary{
			ID:              hex.EncodeToString(id[:]),
			Names:           []string{"/" + name},
			Labels:          labels,
			State:           container.StateRunning,
			Status:          "Up",
			NetworkSettings: settings,
		})
	}
	return out, nil
}

// normalizeProjectName lowercases name and drops every character compose
// does not allow in a project name.
func normalizeProjectName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	return strings.TrimLeft(b.String(), "_-")
}

func mergeSorted(a, b []string) []string {
	set := map[string]struct{}{}
	for _, s := range a {
		set[s] = struct{}{}
	}
	for _, s := range b {
		set[s] = struct{}{}
	}
	if len(set) == 0 {
		return nil
	}
	return sortedKeys(set)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
