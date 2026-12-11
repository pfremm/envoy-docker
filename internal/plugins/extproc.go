package plugins

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

// Header and body processing modes of an ext_proc plugin (Envoy's
// ProcessingMode, lowercased).
const (
	HeaderSend = "send"
	HeaderSkip = "skip"

	BodyNone     = "none"
	BodyBuffered = "buffered"
	BodyStreamed = "streamed"
)

// Defaults of an ext_proc entry's optional fields. The processing mode
// defaults are Envoy's: both header phases sent, no bodies.
const (
	DefaultMessageTimeout = 200 * time.Millisecond
	// MaxExtProcTimeout bounds message_timeout and max_message_timeout: a
	// request waits up to that long per message for the service.
	MaxExtProcTimeout = time.Hour
)

// DefaultProcessingMode is the processing mode of an entry without one.
var DefaultProcessingMode = ProcessingMode{
	RequestHeaders:  HeaderSend,
	ResponseHeaders: HeaderSend,
	RequestBody:     BodyNone,
	ResponseBody:    BodyNone,
}

// ExtProc is an ext_proc plugin: an external gRPC service
// (envoy.service.ext_proc.v3.ExternalProcessor) Envoy streams the selected
// parts of each request and response to, and that may mutate them or reply
// in Envoy's place.
type ExtProc struct {
	Service Service
	Mode    ProcessingMode
	// MessageTimeout is how long Envoy waits for the service's answer to
	// each message; MaxMessageTimeout (0: disabled) is the most the service
	// may extend it to with override_message_timeout.
	MessageTimeout    time.Duration
	MaxMessageTimeout time.Duration
	Mutations         MutationRules
}

// Service is the ext_proc gRPC service address (always HTTP/2).
type Service struct {
	Host string
	Port uint32
	TLS  bool
	// ServerName is the TLS SNI and the DNS SAN the certificate must carry
	// (TLS only; it defaults to Host).
	ServerName string
}

// Authority is the service's host:port.
func (s Service) Authority() string {
	return net.JoinHostPort(s.Host, strconv.FormatUint(uint64(s.Port), 10))
}

// Display renders the service for the info page and logs.
func (s Service) Display() string {
	if s.TLS {
		return "grpcs://" + s.Authority()
	}
	return "grpc://" + s.Authority()
}

// ProcessingMode selects what Envoy sends the service: each header phase
// (send | skip) and each body (none | buffered | streamed). Trailers are
// never sent.
type ProcessingMode struct {
	RequestHeaders  string `json:"request_headers"`
	ResponseHeaders string `json:"response_headers"`
	RequestBody     string `json:"request_body"`
	ResponseBody    string `json:"response_body"`
}

// BuffersBody reports whether the mode buffers a whole request or response
// body before the service sees it. Such a body never ends on a WebSocket
// connection, so routes with such a mode do not upgrade WebSockets.
func (m ProcessingMode) BuffersBody() bool {
	return m.RequestBody == BodyBuffered || m.ResponseBody == BodyBuffered
}

// MutationRules is what the service may change. Envoy offers no separate
// body switch: the service can replace a body it was sent (and, from a
// headers response, with CONTINUE_AND_REPLACE).
type MutationRules struct {
	// Headers false forbids every header mutation.
	Headers bool
	// RoutingHeaders allows changing host, :authority, :scheme and
	// :method; EnvoyHeaders allows x-envoy-* headers.
	RoutingHeaders bool
	EnvoyHeaders   bool
	// Allow and Deny are RE2 patterns over header names (Deny wins); empty
	// means unset.
	Allow string
	Deny  string
	// RejectDisallowed turns a disallowed mutation into an error (the
	// request fails) instead of ignoring it.
	RejectDisallowed bool
	// ImmediateResponse allows the service to answer the request itself
	// (e.g. a 403); false makes Envoy ignore such a reply.
	ImmediateResponse bool
}

type extProcServiceYAML struct {
	Address    string `yaml:"address"`
	TLS        bool   `yaml:"tls"`
	ServerName string `yaml:"server_name"`
}

type processingModeYAML struct {
	RequestHeaders  string `yaml:"request_headers"`
	ResponseHeaders string `yaml:"response_headers"`
	RequestBody     string `yaml:"request_body"`
	ResponseBody    string `yaml:"response_body"`
}

type timeoutsYAML struct {
	Message    string `yaml:"message"`
	MaxMessage string `yaml:"max_message"`
}

type mutationRulesYAML struct {
	Headers           *bool  `yaml:"headers"`
	RoutingHeaders    bool   `yaml:"routing_headers"`
	EnvoyHeaders      bool   `yaml:"envoy_headers"`
	Allow             string `yaml:"allow"`
	Deny              string `yaml:"deny"`
	RejectDisallowed  bool   `yaml:"reject_disallowed"`
	ImmediateResponse *bool  `yaml:"immediate_response"`
}

// parseExtProc validates the ext_proc fields of an entry.
func parseExtProc(y *entryYAML) (*ExtProc, error) {
	svc, err := parseService(y.Service)
	if err != nil {
		return nil, fmt.Errorf("service: %w", err)
	}
	e := &ExtProc{Service: svc, Mode: DefaultProcessingMode, MessageTimeout: DefaultMessageTimeout}
	if y.ProcessingMode != nil {
		e.Mode, err = applyProcessingMode(DefaultProcessingMode, map[string]string{
			"request_headers":  y.ProcessingMode.RequestHeaders,
			"response_headers": y.ProcessingMode.ResponseHeaders,
			"request_body":     y.ProcessingMode.RequestBody,
			"response_body":    y.ProcessingMode.ResponseBody,
		})
		if err != nil {
			return nil, fmt.Errorf("processing_mode: %w", err)
		}
	}
	if t := y.Timeouts; t != nil {
		if t.Message != "" {
			if e.MessageTimeout, err = parseTimeout(t.Message); err != nil {
				return nil, fmt.Errorf("timeouts.message: %w", err)
			}
		}
		if t.MaxMessage != "" {
			if e.MaxMessageTimeout, err = parseTimeout(t.MaxMessage); err != nil {
				return nil, fmt.Errorf("timeouts.max_message: %w", err)
			}
			if e.MaxMessageTimeout < e.MessageTimeout {
				return nil, fmt.Errorf("timeouts.max_message (%s) must not be below timeouts.message (%s)", e.MaxMessageTimeout, e.MessageTimeout)
			}
		}
	}
	e.Mutations = MutationRules{Headers: true, ImmediateResponse: true}
	if m := y.MutationRules; m != nil {
		if m.Headers != nil {
			e.Mutations.Headers = *m.Headers
		}
		if m.ImmediateResponse != nil {
			e.Mutations.ImmediateResponse = *m.ImmediateResponse
		}
		e.Mutations.RoutingHeaders, e.Mutations.EnvoyHeaders, e.Mutations.RejectDisallowed = m.RoutingHeaders, m.EnvoyHeaders, m.RejectDisallowed
		for _, f := range []struct{ name, re string }{{"allow", m.Allow}, {"deny", m.Deny}} {
			if f.re == "" {
				continue
			}
			if err := model.ValidateEnvoyRegex(f.re); err != nil {
				return nil, fmt.Errorf("mutation_rules.%s: %w", f.name, err)
			}
		}
		e.Mutations.Allow, e.Mutations.Deny = m.Allow, m.Deny
	}
	return e, nil
}

func parseService(y *extProcServiceYAML) (Service, error) {
	if y == nil || strings.TrimSpace(y.Address) == "" {
		return Service{}, fmt.Errorf("address (host:port of the ext_proc gRPC service) is required")
	}
	host, ps, err := net.SplitHostPort(strings.TrimSpace(y.Address))
	if err != nil || host == "" {
		return Service{}, fmt.Errorf("address %q must be host:port", y.Address)
	}
	if strings.ContainsAny(host, "/@?#% ") {
		return Service{}, fmt.Errorf("address %q has an invalid host", y.Address)
	}
	n, err := strconv.ParseUint(ps, 10, 16)
	if err != nil || n == 0 {
		return Service{}, fmt.Errorf("address %q has an invalid port", y.Address)
	}
	s := Service{Host: host, Port: uint32(n), TLS: y.TLS, ServerName: strings.TrimSpace(y.ServerName)}
	if !s.TLS {
		if s.ServerName != "" {
			return Service{}, fmt.Errorf("server_name only applies with tls: true")
		}
		return s, nil
	}
	if s.ServerName == "" {
		if net.ParseIP(host) != nil {
			return Service{}, fmt.Errorf("server_name is required with tls: true and an IP address (the DNS name the service certificate carries)")
		}
		s.ServerName = host
	}
	if strings.ContainsAny(s.ServerName, "/:@?#% ") {
		return Service{}, fmt.Errorf("server_name %q is invalid", s.ServerName)
	}
	return s, nil
}

func parseTimeout(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 || d > MaxExtProcTimeout {
		return 0, fmt.Errorf("%q must be a positive duration of at most %s, such as 200ms", s, MaxExtProcTimeout)
	}
	return d, nil
}

// applyProcessingMode returns base with the non-empty fields of set
// (processing_mode keys to values) applied.
func applyProcessingMode(base ProcessingMode, set map[string]string) (ProcessingMode, error) {
	fields := map[string]*string{
		"request_headers":  &base.RequestHeaders,
		"response_headers": &base.ResponseHeaders,
		"request_body":     &base.RequestBody,
		"response_body":    &base.ResponseBody,
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := set[k]
		dst, ok := fields[k]
		if !ok {
			return ProcessingMode{}, fmt.Errorf("unknown key %q (use request_headers, response_headers, request_body, response_body)", k)
		}
		if v == "" {
			continue
		}
		allowed := []string{BodyNone, BodyBuffered, BodyStreamed}
		if strings.HasSuffix(k, "_headers") {
			allowed = []string{HeaderSend, HeaderSkip}
		}
		if !contains(allowed, v) {
			return ProcessingMode{}, fmt.Errorf("%s %q is invalid (use %s)", k, v, strings.Join(allowed, ", "))
		}
		*dst = v
	}
	return base, nil
}

// RouteProcessingMode resolves an ext_proc plugin middleware's plugin.config
// (a JSON object whose only key is processing_mode, an object of the
// processing_mode fields to override) against the catalog mode.
func (p Plugin) RouteProcessingMode(override string) (ProcessingMode, error) {
	if strings.TrimSpace(override) == "" {
		return p.ExtProc.Mode, nil
	}
	obj, err := ParseConfigObject(override)
	if err != nil {
		return ProcessingMode{}, err
	}
	set := map[string]string{}
	for k, v := range obj {
		if k != "processing_mode" {
			return ProcessingMode{}, fmt.Errorf("key %q is not supported for an ext_proc plugin (only processing_mode can be overridden per router)", k)
		}
		pm, ok := v.(map[string]any)
		if !ok {
			return ProcessingMode{}, fmt.Errorf("processing_mode must be an object")
		}
		for f, fv := range pm {
			s, ok := fv.(string)
			if !ok || s == "" {
				return ProcessingMode{}, fmt.Errorf("processing_mode.%s must be a non-empty string", f)
			}
			set[f] = s
		}
	}
	mode, err := applyProcessingMode(p.ExtProc.Mode, set)
	if err != nil {
		return ProcessingMode{}, fmt.Errorf("processing_mode: %w", err)
	}
	return mode, nil
}

// ResolvedJSON is the resolved config of an ext_proc plugin middleware
// with this mode: {"processing_mode": {...}} as canonical JSON.
func (m ProcessingMode) ResolvedJSON() string {
	return canonicalJSON(map[string]ProcessingMode{"processing_mode": m})
}

// ResolvedProcessingMode decodes ProcessingMode.ResolvedJSON.
func ResolvedProcessingMode(resolved string) (ProcessingMode, error) {
	var v struct {
		ProcessingMode ProcessingMode `json:"processing_mode"`
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(resolved)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return ProcessingMode{}, fmt.Errorf("resolved ext_proc config %q: %w", resolved, err)
	}
	if dec.More() {
		return ProcessingMode{}, fmt.Errorf("resolved ext_proc config %q: trailing data", resolved)
	}
	return v.ProcessingMode, nil
}
