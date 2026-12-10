package xds

import (
	"fmt"

	mutationrulesv3 "github.com/envoyproxy/go-control-plane/envoy/config/common/mutation_rules/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	headermutationv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/header_mutation/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/bryanpfremm/envoy-control-plane/internal/frontdoor"
	"github.com/bryanpfremm/envoy-control-plane/internal/sso"
)

const (
	// hstsFilterName adds the listener's global Strict-Transport-Security
	// policy to every response that lacks one. Installed (always enabled)
	// only when the policy is on.
	hstsFilterName = "envoy.filters.http.header_mutation.hsts"
	// hstsRouteFilterName adds a router's own policy (headers.stsseconds).
	// Always installed, disabled; a route enables it with its policy.
	hstsRouteFilterName = "envoy.filters.http.header_mutation.hsts_route"

	hstsHeaderName = "Strict-Transport-Security"
)

// frontDoor returns the operator's front-door settings (the defaults when
// the caller set none).
func (cfg Config) frontDoor() (frontdoor.Settings, error) {
	if cfg.FrontDoor == nil {
		return frontdoor.Defaults(), nil
	}
	if err := cfg.FrontDoor.Validate(); err != nil {
		return frontdoor.Settings{}, fmt.Errorf("front-door settings: %w", err)
	}
	return *cfg.FrontDoor, nil
}

// hardenHCM applies the front-door settings shared by every generated HTTP
// connection manager (the HTTPS listeners and the plain-HTTP redirect
// listener).
//
// Path normalization makes the path Envoy routes on, and checks per-route
// policies (ipallowlist, forwardauth, basicauth, SSO) against, the same path
// the upstream will interpret: normalize_path resolves dot segments and
// percent-decoded unreserved characters (/x/../admin and /%61dmin become
// /admin), merge_slashes folds //admin into /admin. Escaped slashes (%2F,
// %5C) are not touched by RFC 3986 normalization; by default
// (UNESCAPE_AND_REDIRECT) Envoy answers them with a redirect to the
// unescaped path instead of forwarding the ambiguous one, so the request
// that is eventually routed and policy-checked is exactly the unescaped path
// the upstream sees. REJECT_REQUEST would close the bypass as well but breaks
// every client that legitimately sends %2F; clients follow the redirect
// transparently. KEEP_UNCHANGED is an explicit, unsafe opt-out for apps that
// need a literal %2F.
//
// Header names with underscores are dropped by default: CGI/WSGI-style
// upstreams fold X_Forwarded_For into X-Forwarded-For, so such a header can
// smuggle a value past a proxy that sanitized the dashed name; dropping
// (as nginx does) avoids that without failing the request like
// REJECT_REQUEST would.
func hardenHCM(hcm *hcmv3.HttpConnectionManager, fd frontdoor.Settings) {
	hcm.NormalizePath = wrapperspb.Bool(true)
	hcm.MergeSlashes = true
	hcm.PathWithEscapedSlashesAction = escapedSlashesAction(fd.PathWithEscapedSlashesAction)
	hcm.MaxRequestHeadersKb = wrapperspb.UInt32(fd.MaxRequestHeadersKB)
	hcm.CommonHttpProtocolOptions = &corev3.HttpProtocolOptions{
		HeadersWithUnderscoresAction: underscoresAction(fd.HeadersWithUnderscoresAction),
		MaxHeadersCount:              wrapperspb.UInt32(fd.MaxRequestHeadersCount),
	}
	if fd.RequestHeadersTimeout > 0 {
		hcm.RequestHeadersTimeout = durationpb.New(fd.RequestHeadersTimeout)
	}
}

func escapedSlashesAction(a string) hcmv3.HttpConnectionManager_PathWithEscapedSlashesAction {
	switch a {
	case frontdoor.EscapedSlashesRejectRequest:
		return hcmv3.HttpConnectionManager_REJECT_REQUEST
	case frontdoor.EscapedSlashesUnescapeAndForward:
		return hcmv3.HttpConnectionManager_UNESCAPE_AND_FORWARD
	case frontdoor.EscapedSlashesKeepUnchanged:
		return hcmv3.HttpConnectionManager_KEEP_UNCHANGED
	default:
		return hcmv3.HttpConnectionManager_UNESCAPE_AND_REDIRECT
	}
}

func underscoresAction(a string) corev3.HttpProtocolOptions_HeadersWithUnderscoresAction {
	switch a {
	case frontdoor.UnderscoresRejectRequest:
		return corev3.HttpProtocolOptions_REJECT_REQUEST
	case frontdoor.UnderscoresAllow:
		return corev3.HttpProtocolOptions_ALLOW
	default:
		return corev3.HttpProtocolOptions_DROP_HEADER
	}
}

// downstreamTLSParams is the HTTPS listeners' TLS version and cipher policy.
// The cipher suites only apply to TLS 1.2: BoringSSL's TLS 1.3 suites are
// not configurable.
func downstreamTLSParams(fd frontdoor.Settings) *tlsv3.TlsParameters {
	minVersion := tlsv3.TlsParameters_TLSv1_2
	if fd.TLSMinVersion == frontdoor.TLS13 {
		minVersion = tlsv3.TlsParameters_TLSv1_3
	}
	return &tlsv3.TlsParameters{
		TlsMinimumProtocolVersion: minVersion,
		TlsMaximumProtocolVersion: tlsv3.TlsParameters_TLSv1_3,
		CipherSuites:              append([]string(nil), fd.TLSCipherSuites...),
	}
}

// listenerHSTS is the Strict-Transport-Security value every response of an
// HTTPS listener gets unless the upstream or the router set one: the global
// policy, or, when it is off but SSO profiles are configured, the legacy
// policy SSO hosts always had. "" means none.
func listenerHSTS(fd frontdoor.Settings, ssoProfiles []sso.Profile) string {
	if v := fd.HSTS.Value(); v != "" {
		return v
	}
	if len(ssoProfiles) > 0 {
		return frontdoor.LegacyHSTS.Value()
	}
	return ""
}

// hstsHTTPFilters returns the two HSTS filters that lead every HTTPS
// listener's filter chain: the global policy (only when listenerValue is
// set) and the per-router policy (always installed, disabled).
//
// Both add the header with ADD_IF_ABSENT, so an upstream's own header wins.
// Encoders run in reverse filter order, so the router filter (second) sees a
// response before the global one (first): a router's policy is added first
// and the global filter then finds the header present, so a response never
// carries two. Being first in the chain, both see every response, including
// the local replies of oauth2, RBAC (ipallowlist), ext_authz and basic_auth,
// which bypass the route configuration's response_headers_to_add.
func hstsHTTPFilters(listenerValue string) []*hcmv3.HttpFilter {
	var filters []*hcmv3.HttpFilter
	if listenerValue != "" {
		filters = append(filters, &hcmv3.HttpFilter{
			Name:       hstsFilterName,
			ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: mustAny(&headermutationv3.HeaderMutation{Mutations: hstsMutations(listenerValue)})},
		})
	}
	return append(filters, disabledHTTPFilter(hstsRouteFilterName, &headermutationv3.HeaderMutation{}))
}

// hstsRouteConfig enables the per-router HSTS filter with value.
func hstsRouteConfig(value string) *anypb.Any {
	return mustAny(&headermutationv3.HeaderMutationPerRoute{Mutations: hstsMutations(value)})
}

func hstsMutations(value string) *headermutationv3.Mutations {
	return &headermutationv3.Mutations{ResponseMutations: []*mutationrulesv3.HeaderMutation{{
		Action: &mutationrulesv3.HeaderMutation_Append{Append: &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: hstsHeaderName, Value: value},
			AppendAction: corev3.HeaderValueOption_ADD_IF_ABSENT,
		}},
	}}}
}
