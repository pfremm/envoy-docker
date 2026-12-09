package xds

import (
	"encoding/json"
	"log/slog"
	"strings"

	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	mutationrulesv3 "github.com/envoyproxy/go-control-plane/envoy/config/common/mutation_rules/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	rbacv3 "github.com/envoyproxy/go-control-plane/envoy/config/rbac/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	celv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/filters/cel/v3"
	headermutationv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/header_mutation/v3"
	jwtauthnv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/jwt_authn/v3"
	oauth2v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/oauth2/v3"
	rbachttpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/rbac/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/sso"
)

// SSO filter names. Envoy has one oauth2 filter config per filter instance,
// so each profile used on a listener gets its own oauth2 filter
// (oauth2FilterPrefix + profile); a single jwt_authn filter carries one
// provider and one requirement per profile.
const (
	oauth2FilterPrefix = "envoy.filters.http.oauth2."
	// oauth2FilterBaseName is the extension name of the oauth2 filter each
	// per-profile match_delegate wrapper delegates to.
	oauth2FilterBaseName = "envoy.filters.http.oauth2"
	jwtAuthnFilterName   = "envoy.filters.http.jwt_authn"
	ssoHSTSFilterName    = "envoy.filters.http.header_mutation.sso_hsts"

	// ssoClientsRBACFilterName enforces profiles' allowed_client_ids. It is
	// distinct from the IP allow/deny RBAC filter (rbacFilterName) so the
	// two per-route policies never overwrite each other. Listener-wide it
	// has no rules (allow); routes of a restricted profile carry the policy.
	ssoClientsRBACFilterName = "envoy.filters.http.rbac.sso_clients"

	// ssoClientIDClaim is the token claim naming the issuing OAuth client.
	// Cognito access tokens carry it (they have no aud claim).
	ssoClientIDClaim = "client_id"

	// ssoCallbackVHPrefix names the virtual host synthesized for a
	// redirect_uri_host no router serves.
	ssoCallbackVHPrefix = "sso_callback__"

	// ssoProtectedResourceWellKnownPath is the RFC 9728 well-known path for
	// protected resource metadata, served on every sso-enabled virtual host.
	// The prefix form also covers the path-inserted variant (e.g.
	// /.well-known/oauth-protected-resource/mcp) MCP clients try for resource
	// URLs with a path component.
	ssoProtectedResourceWellKnownPath = "/.well-known/oauth-protected-resource"

	// ssoMetadataRoutePrefix names the virtual host routes serving the
	// protected resource metadata document.
	ssoMetadataRoutePrefix = "sso_prm__"
)

func oauth2FilterName(profile string) string { return oauth2FilterPrefix + profile }

// browserProfiles returns the profiles that run the oauth2 login flow
// (everything but mode: bearer), preserving order.
func browserProfiles(profiles []sso.Profile) []sso.Profile {
	out := make([]sso.Profile, 0, len(profiles))
	for _, p := range profiles {
		if !p.IsBearer() {
			out = append(out, p)
		}
	}
	return out
}

// applyHSTS enables HSTS on an HTTPS route configuration. It is only ever
// applied to the TLS listeners' RDS configs; the plain-HTTP redirect
// listener's inline route config never gets it (HSTS over plain HTTP is
// ignored by browsers and would be misleading).
func applyHSTS(rc *routev3.RouteConfiguration) {
	rc.ResponseHeadersToAdd = append(rc.ResponseHeadersToAdd, hstsHeader())
}

// hstsHeader is the HSTS response header. ADD_IF_ABSENT: an upstream that
// sets its own policy keeps it.
func hstsHeader() *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{
		Header:       &corev3.HeaderValue{Key: "Strict-Transport-Security", Value: "max-age=31536000; includeSubDomains"},
		AppendAction: corev3.HeaderValueOption_ADD_IF_ABSENT,
	}
}

// filterSSORoutes rejects (only) the routers whose .sso label (or static
// config sso field) cannot be honored: SSO_CONFIG_PATH unset, the file failed to load, or the profile is
// unknown or invalid. A rejected router is dropped entirely rather than
// served without SSO, so a misconfiguration fails closed.
//
// SSO also requires a TLS router; every HTTP entrypoint this control plane
// generates terminates TLS (see LABELS.md "HTTP entrypoints"), so any router
// that reaches this point qualifies. If a plain-HTTP entrypoint is ever
// added, sso routers on it must be rejected here.
func filterSSORoutes(routes map[string]model.Route, cfg Config, logger *slog.Logger) map[string]model.Route {
	out := make(map[string]model.Route, len(routes))
	for _, key := range sortedSubdomains(routes) {
		route := routes[key]
		if route.SSOProfile != "" {
			if _, err := cfg.SSO.Lookup(route.SSOProfile); err != nil {
				if logger != nil {
					logger.Warn("skipping router: sso profile cannot be applied",
						"source", route.Source, "router", route.RouterName, "subdomain", route.Subdomain, "origin", route.Origin,
						"sso", route.SSOProfile, "error", err)
				}
				continue
			}
		}
		out[key] = route
	}
	return out
}

// ssoPlan is the snapshot-wide SSO configuration: the profiles whose
// filters every HTTPS listener carries, and the IdP clusters to emit.
type ssoPlan struct {
	// profiles are every valid configured profile, sorted by name. They
	// come from the operator's SSO_CONFIG_PATH, never from labels, so the
	// listeners' SSO filters do not change when routers opt in or out.
	profiles []sso.Profile
	clusters []*clusterv3.Cluster
}

// configuredSSOProfiles returns every valid profile of cfg, sorted by name
// (none when SSO is not configured or the file failed to load).
func configuredSSOProfiles(cfg *sso.Config) []sso.Profile {
	if cfg == nil || cfg.LoadErr != nil {
		return nil
	}
	names := cfg.SortedProfileNames()
	profiles := make([]sso.Profile, 0, len(names))
	for _, name := range names {
		profiles = append(profiles, cfg.Profiles[name])
	}
	return profiles
}

// planSSO assigns profiles to virtual hosts, writes the per-route oauth2 /
// jwt_authn enables and overrides, and adds callback routes, mutating the
// route configs in place. It must run after per-route middleware
// compilation. Route configs with no opted-in router are left untouched.
//
// Every configured profile's filters are installed on every HTTPS listener
// (disabled; see ssoHTTPFilters) so a router opting in or out never changes
// a listener, and so every profile's IdP clusters are emitted too: Envoy
// rejects an oauth2 filter whose token endpoint cluster does not exist. An
// unused profile costs only the clusters' DNS resolution; the oauth2 and
// jwt_authn filters contact the IdP only for requests on opted-in routes.
func planSSO(rcs []*routev3.RouteConfiguration, published map[string]model.Route, cfg Config, logger *slog.Logger) *ssoPlan {
	plan := &ssoPlan{profiles: configuredSSOProfiles(cfg.SSO)}
	if len(plan.profiles) == 0 {
		return plan
	}
	all := make(map[string]sso.Profile, len(plan.profiles))
	for _, p := range plan.profiles {
		all[p.Name] = p
	}
	plan.clusters = ssoClusters(all)

	profileByRoute := map[string]string{}
	for _, route := range published {
		if route.SSOProfile != "" {
			profileByRoute[routeResourceName(route)] = route.SSOProfile
		}
	}
	if len(profileByRoute) == 0 {
		return plan
	}
	for _, rc := range rcs {
		applySSOToRouteConfig(rc, profileByRoute, cfg.SSO, logger)
	}
	return plan
}

// applySSOToRouteConfig applies SSO to one route configuration.
//
// SSO is whole-virtual-host: if any router on a virtual host opts in, every
// route on that host is protected, so a public router sharing a host with an
// SSO router cannot silently expose part of the subdomain. Should two
// routers on one host name different profiles, each keeps its own and the
// host's unlabeled routes take the alphabetically first one (logged).
func applySSOToRouteConfig(rc *routev3.RouteConfiguration, profileByRoute map[string]string, cfg *sso.Config, logger *slog.Logger) {
	assigned := map[*routev3.Route]string{}
	used := map[string]bool{}
	for _, vh := range rc.VirtualHosts {
		if vh.Name == catchAllVHName {
			// The catch-all copies of legacy routes are constrained to their
			// own host; protect each by its own router's label.
			for _, er := range vh.Routes {
				if p := profileByRoute[er.Name]; p != "" {
					assigned[er] = p
					used[p] = true
				}
			}
			continue
		}
		hostProfiles := map[string]bool{}
		for _, er := range vh.Routes {
			if p := profileByRoute[er.Name]; p != "" {
				hostProfiles[p] = true
			}
		}
		if len(hostProfiles) == 0 {
			continue
		}
		names := sortedStringKeys(hostProfiles)
		if len(names) > 1 && logger != nil {
			logger.Warn("virtual host has routers with different sso profiles; unlabeled routes use the first",
				"virtual_host", vh.Name, "profiles", strings.Join(names, ","), "default", names[0])
		}
		for _, er := range vh.Routes {
			p := profileByRoute[er.Name]
			if p == "" {
				p = names[0]
			}
			assigned[er] = p
			used[p] = true
		}
	}
	if len(used) == 0 {
		return
	}

	profiles := make([]sso.Profile, 0, len(used))
	for _, name := range sortedStringKeys(used) {
		p, err := cfg.Lookup(name)
		if err != nil {
			// filterSSORoutes already rejected routers with unusable
			// profiles; this is unreachable.
			continue
		}
		profiles = append(profiles, p)
	}

	browser := browserProfiles(profiles)
	byName := make(map[string]sso.Profile, len(profiles))
	for _, p := range profiles {
		byName[p.Name] = p
	}
	callbacks := addSSOCallbackRoutes(rc, browser)

	for _, vh := range rc.VirtualHosts {
		for _, er := range vh.Routes {
			enabled := assigned[er]
			if cb, ok := callbacks[er]; ok {
				enabled = cb
			}
			if er.TypedPerFilterConfig == nil {
				er.TypedPerFilterConfig = map[string]*anypb.Any{}
			}
			// The listener's SSO filters are disabled; a route enables its
			// own profile's oauth2 filter and keeps explicit disables for
			// the other profiles used on this route config. A bearer
			// profile's routes get every oauth2 filter disabled: no login
			// redirect, jwt_authn alone answers a missing token with 401
			// (plus the RFC 9728 challenge).
			for _, p := range browser {
				if p.Name != enabled {
					er.TypedPerFilterConfig[oauth2FilterName(p.Name)] = mustAny(&routev3.FilterConfig{Disabled: true})
				} else {
					er.TypedPerFilterConfig[oauth2FilterName(p.Name)] = matchDelegateRouteEnable()
				}
			}
			if _, isCallback := callbacks[er]; enabled != "" && !isCallback {
				er.TypedPerFilterConfig[jwtAuthnFilterName] = mustAny(&jwtauthnv3.PerRouteConfig{
					RequirementSpecifier: &jwtauthnv3.PerRouteConfig_RequirementName{RequirementName: enabled},
				})
				if p := byName[enabled]; len(p.AllowedClientIDs) > 0 {
					er.TypedPerFilterConfig[ssoClientsRBACFilterName] = mustAny(ssoClientsRBACPerRoute(p))
				}
			} else {
				er.TypedPerFilterConfig[jwtAuthnFilterName] = mustAny(&jwtauthnv3.PerRouteConfig{
					RequirementSpecifier: &jwtauthnv3.PerRouteConfig_Disabled{Disabled: true},
				})
			}
		}
	}

	// RFC 9728 protected resource metadata: served on every sso-enabled
	// virtual host so MCP clients can bootstrap OAuth discovery from a 401.
	firstProfileByHost := map[string]sso.Profile{}
	for _, vh := range rc.VirtualHosts {
		if vh.Name == catchAllVHName || strings.HasPrefix(vh.Name, ssoCallbackVHPrefix) || len(vh.Routes) == 0 {
			continue
		}
		for _, er := range vh.Routes {
			if name, ok := assigned[er]; ok {
				if p, err := cfg.Lookup(name); err == nil {
					firstProfileByHost[firstVirtualHostDomain(vh)] = p
				}
				break
			}
		}
	}
	addProtectedResourceMetadataRoutes(rc, firstProfileByHost, browser)
	addSSOChallengeMetadata(rc, firstProfileByHost)
}

// addSSOCallbackRoutes makes each profile's redirect_path and signout_path
// reachable on its redirect_uri_host. When a virtual host already serves
// that host, two exact-path routes are prepended to it; otherwise a minimal
// virtual host is synthesized whose only other route is a catch-all 404.
// On these routes only the owning profile's oauth2 filter is enabled (it
// intercepts the request, so the 404 direct response is never reached for
// the callback/signout paths) and jwt_authn is disabled. It returns the
// callback routes mapped to their profile.
//
// TLS: the HTTPS listeners present a single SDS certificate
// (CERT_SECRET_NAME, normally a wildcard), so a synthesized host needs no
// extra certificate wiring; it must simply be covered by that certificate.
func addSSOCallbackRoutes(rc *routev3.RouteConfiguration, profiles []sso.Profile) map[*routev3.Route]string {
	callbacks := map[*routev3.Route]string{}
	byHost := map[string][]sso.Profile{}
	for _, p := range profiles {
		host := strings.ToLower(p.RedirectHostname())
		byHost[host] = append(byHost[host], p)
	}
	hosts := sortedStringKeys(byHost)
	for _, host := range hosts {
		var cbRoutes []*routev3.Route
		for _, p := range byHost[host] {
			for _, path := range []string{p.RedirectPath, p.SignoutPath} {
				er := &routev3.Route{
					Match: &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Path{Path: path}},
					Action: &routev3.Route_DirectResponse{DirectResponse: &routev3.DirectResponseAction{
						Status: 404,
					}},
				}
				callbacks[er] = p.Name
				cbRoutes = append(cbRoutes, er)
			}
		}
		var existing *routev3.VirtualHost
		for _, vh := range rc.VirtualHosts {
			for _, d := range vh.Domains {
				if strings.EqualFold(d, host) {
					existing = vh
				}
			}
		}
		if existing != nil {
			existing.Routes = append(cbRoutes, existing.Routes...)
			continue
		}
		rc.VirtualHosts = append(rc.VirtualHosts, &routev3.VirtualHost{
			Name:    ssoCallbackVHPrefix + host,
			Domains: []string{host},
			Routes: append(cbRoutes, &routev3.Route{
				Match:  &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"}},
				Action: &routev3.Route_DirectResponse{DirectResponse: &routev3.DirectResponseAction{Status: 404}},
			}),
		})
	}
	return callbacks
}

// protectedResourceMetadataJSON builds the RFC 9728 protected resource
// metadata document for a virtual host protected by profile p. The document
// is public: it names the resource, the issuer whose tokens are accepted
// for it, and the scopes the browser flow requests. Clients resolve the
// authorization server metadata from the issuer (falling back to OIDC
// discovery where needed).
func protectedResourceMetadataJSON(domain string, p sso.Profile) string {
	doc := struct {
		Resource               string   `json:"resource"`
		AuthorizationServers   []string `json:"authorization_servers"`
		ScopesSupported        []string `json:"scopes_supported"`
		BearerMethodsSupported []string `json:"bearer_methods_supported"`
	}{
		Resource:               "https://" + domain,
		AuthorizationServers:   []string{p.Issuer},
		ScopesSupported:        append([]string(nil), p.AuthScopes...),
		BearerMethodsSupported: []string{"header"},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		// These field types cannot fail to marshal; keep the route servable.
		return "{}"
	}
	return string(b)
}

// addProtectedResourceMetadataRoutes serves the RFC 9728 protected resource
// metadata document on every sso-enabled virtual host (the root well-known
// path and the path-inserted variant), so MCP clients can bootstrap OAuth
// discovery from a bare 401. The document is public: on these routes every
// sso filter is disabled (oauth2 would otherwise redirect the metadata
// fetch to the login flow, and jwt_authn would reject it), and they are
// prepended so they take precedence over the host's prefix routes. They get
// no client-allowlist RBAC policy, so the listener-wide allow applies. Call
// after the per-route oauth2/jwt_authn assignments are complete; browser
// lists the profiles that have an oauth2 filter on the listener.
func addProtectedResourceMetadataRoutes(rc *routev3.RouteConfiguration, byHost map[string]sso.Profile, browser []sso.Profile) {
	if len(byHost) == 0 {
		return
	}
	for _, domain := range sortedStringKeys(byHost) {
		p := byHost[domain]
		body := protectedResourceMetadataJSON(domain, p)
		var metaRoutes []*routev3.Route
		for _, path := range []string{ssoProtectedResourceWellKnownPath, ssoProtectedResourceWellKnownPath + "/mcp"} {
			overrides := map[string]*anypb.Any{}
			for _, prof := range browser {
				overrides[oauth2FilterName(prof.Name)] = mustAny(&routev3.FilterConfig{Disabled: true})
			}
			overrides[jwtAuthnFilterName] = mustAny(&jwtauthnv3.PerRouteConfig{
				RequirementSpecifier: &jwtauthnv3.PerRouteConfig_Disabled{Disabled: true},
			})
			metaRoutes = append(metaRoutes, &routev3.Route{
				Name:  ssoMetadataRoutePrefix + domain + path,
				Match: &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: path}},
				Action: &routev3.Route_DirectResponse{DirectResponse: &routev3.DirectResponseAction{
					Status: 200,
					Body:   &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: body}},
				}},
				ResponseHeadersToAdd: []*corev3.HeaderValueOption{{
					Header:       &corev3.HeaderValue{Key: "Content-Type", Value: "application/json"},
					AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
				}},
				TypedPerFilterConfig: overrides,
			})
		}
		var existing *routev3.VirtualHost
		for _, vh := range rc.VirtualHosts {
			for _, d := range vh.Domains {
				if strings.EqualFold(d, domain) {
					existing = vh
				}
			}
		}
		if existing == nil {
			continue
		}
		existing.Routes = append(metaRoutes, existing.Routes...)
	}
}

// firstVirtualHostDomain returns the vhost's first domain (lowercased), the
// canonical public host name of the virtual host.
func firstVirtualHostDomain(vh *routev3.VirtualHost) string {
	if len(vh.Domains) == 0 {
		return ""
	}
	return strings.ToLower(vh.Domains[0])
}

// ssoChallengeRuntimeKey is the (optional) runtime override key for the
// status code the challenge mapper matches. It only exists because
// ComparisonFilter takes a RuntimeUInt32; nothing is expected to set it.
const ssoChallengeRuntimeKey = "sso_challenge.status_code"

// ssoRouteMetadataNamespace is the route-metadata namespace marking the routes
// of sso-enabled virtual hosts; ssoResourceMetadataKey holds the absolute
// URL of the host's RFC 9728 document there. The HCM's challenge mapper
// selects on the namespace and copies the URL, so the listener does not
// enumerate sso hosts.
const (
	ssoRouteMetadataNamespace = "envoy-control-plane.sso"
	ssoResourceMetadataKey    = "resource_metadata"
)

// protectedResourceMetadataURL is the absolute URL of the RFC 9728 document
// served on an sso host (see addProtectedResourceMetadataRoutes).
func protectedResourceMetadataURL(domain string) string {
	return "https://" + domain + ssoProtectedResourceWellKnownPath
}

// addSSOChallengeMetadata marks every route of the sso-enabled virtual hosts
// (byHost keys: their lowercased domains) with the route metadata the
// challenge mapper reads (ssoChallengeLocalReplyConfig).
func addSSOChallengeMetadata(rc *routev3.RouteConfiguration, byHost map[string]sso.Profile) {
	for _, vh := range rc.VirtualHosts {
		if vh.Name == catchAllVHName || strings.HasPrefix(vh.Name, ssoCallbackVHPrefix) {
			continue
		}
		domain := firstVirtualHostDomain(vh)
		if _, ok := byHost[domain]; !ok {
			continue
		}
		md := structpb.NewStringValue(protectedResourceMetadataURL(domain))
		for _, er := range vh.Routes {
			if er.Metadata == nil {
				er.Metadata = &corev3.Metadata{}
			}
			if er.Metadata.FilterMetadata == nil {
				er.Metadata.FilterMetadata = map[string]*structpb.Struct{}
			}
			er.Metadata.FilterMetadata[ssoRouteMetadataNamespace] = &structpb.Struct{Fields: map[string]*structpb.Value{ssoResourceMetadataKey: md}}
		}
	}
}

// ssoChallengeLocalReplyConfig makes every 401 local reply on an sso-enabled
// host carry the MCP / RFC 9728 challenge
//
//	WWW-Authenticate: Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource"
//
// so a client that receives a 401 learns where to discover the
// authorization server. On sso routes the 401 comes from jwt_authn (a
// missing or invalid bearer token); browsers never see it because the oauth2
// filter redirects them to the IdP first.
//
// The HCM is shared by every host on the listener, so the mapper only
// applies to routes carrying the sso route metadata (addSSOChallengeMetadata,
// selected with a CEL access-log filter) and takes the URL from that
// metadata: a basic-auth or ForwardAuth 401 on another host is left
// untouched, and the listener config does not depend on which hosts use SSO.
// The challenge is appended, not substituted, so jwt_authn's own
// WWW-Authenticate (with error="invalid_token" for a bad token) is kept.
// Returns nil when no SSO profile is configured.
func ssoChallengeLocalReplyConfig(profiles []sso.Profile) *hcmv3.LocalReplyConfig {
	if len(profiles) == 0 {
		return nil
	}
	return &hcmv3.LocalReplyConfig{Mappers: []*hcmv3.ResponseMapper{{
		Filter: &accesslogv3.AccessLogFilter{FilterSpecifier: &accesslogv3.AccessLogFilter_AndFilter{
			AndFilter: &accesslogv3.AndFilter{Filters: []*accesslogv3.AccessLogFilter{
				{FilterSpecifier: &accesslogv3.AccessLogFilter_StatusCodeFilter{StatusCodeFilter: &accesslogv3.StatusCodeFilter{
					Comparison: &accesslogv3.ComparisonFilter{
						Op:    accesslogv3.ComparisonFilter_EQ,
						Value: &corev3.RuntimeUInt32{DefaultValue: 401, RuntimeKey: ssoChallengeRuntimeKey},
					},
				}}},
				{FilterSpecifier: &accesslogv3.AccessLogFilter_ExtensionFilter{ExtensionFilter: &accesslogv3.ExtensionFilter{
					Name: "envoy.access_loggers.extension_filters.cel",
					ConfigType: &accesslogv3.ExtensionFilter_TypedConfig{TypedConfig: mustAny(&celv3.ExpressionFilter{
						Expression: `"` + ssoRouteMetadataNamespace + `" in xds.route_metadata.filter_metadata`,
					})},
				}}},
			}},
		}},
		HeadersToAdd: []*corev3.HeaderValueOption{{
			Header: &corev3.HeaderValue{
				Key:   "WWW-Authenticate",
				Value: `Bearer resource_metadata="%METADATA(ROUTE:` + ssoRouteMetadataNamespace + ":" + ssoResourceMetadataKey + `)%"`,
			},
			AppendAction: corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD,
		}},
	}}}
}

// ssoHTTPFilters returns the HSTS header_mutation filter, the oauth2
// filters (one per browser profile, sorted), the jwt_authn filter and, when
// a profile restricts client ids, the client-id RBAC filter for an HTTPS
// listener, or nil when no SSO profile is configured. profiles are every
// configured profile, so the chain does not depend on which routers opt in.
//
// Everything but HSTS is disabled and enabled per route by planSSO: a
// route of an opted-in virtual host enables its profile's oauth2 filter
// (matchDelegateRouteEnable: oauth2 has no per-route config, so it is
// wrapped in match_delegate), selects its jwt_authn requirement and, for a
// client-id-restricted profile, carries the RBAC policy.
//
// The oauth2 filter writes its login/signout redirects and callback errors
// directly, bypassing the route configuration's response_headers_to_add, so
// without the leading header_mutation filter (which sees every response
// encoded by a later filter, and is always enabled) the first response from
// an SSO host would lack HSTS.
func ssoHTTPFilters(profiles []sso.Profile) []*hcmv3.HttpFilter {
	if len(profiles) == 0 {
		return nil
	}
	filters := make([]*hcmv3.HttpFilter, 0, len(profiles)+3)
	filters = append(filters, &hcmv3.HttpFilter{
		Name: ssoHSTSFilterName,
		ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: mustAny(&headermutationv3.HeaderMutation{
			Mutations: &headermutationv3.Mutations{ResponseMutations: []*mutationrulesv3.HeaderMutation{{
				Action: &mutationrulesv3.HeaderMutation_Append{Append: hstsHeader()},
			}}},
		})},
	})
	jwt := &jwtauthnv3.JwtAuthentication{
		Providers:      map[string]*jwtauthnv3.JwtProvider{},
		RequirementMap: map[string]*jwtauthnv3.JwtRequirement{},
	}
	needClientsRBAC := false
	for _, p := range browserProfiles(profiles) {
		filters = append(filters, matchDelegateHTTPFilter(oauth2FilterName(p.Name), oauth2FilterBaseName, oauth2Config(p)))
	}
	for _, p := range profiles {
		provider := &jwtauthnv3.JwtProvider{
			Issuer: p.Issuer,
			JwksSourceSpecifier: &jwtauthnv3.JwtProvider_RemoteJwks{RemoteJwks: &jwtauthnv3.RemoteJwks{
				HttpUri:       ssoHTTPURI(p.JWKS),
				CacheDuration: durationpb.New(p.JWKSCacheDuration),
			}},
			Forward:     true,
			FromHeaders: []*jwtauthnv3.JwtHeader{{Name: "Authorization", ValuePrefix: "Bearer "}},
		}
		if len(p.AllowedClientIDs) > 0 {
			// Verified claims land in dynamic metadata under
			// envoy.filters.http.jwt_authn/<profile> for the RBAC check.
			provider.PayloadInMetadata = p.Name
			needClientsRBAC = true
		}
		jwt.Providers[p.Name] = provider
		jwt.RequirementMap[p.Name] = &jwtauthnv3.JwtRequirement{
			RequiresType: &jwtauthnv3.JwtRequirement_ProviderName{ProviderName: p.Name},
		}
	}
	filters = append(filters, disabledHTTPFilter(jwtAuthnFilterName, jwt))
	if needClientsRBAC {
		// Must follow jwt_authn: it reads the metadata jwt_authn writes.
		// No rules listener-wide = allow; restricted routes enable it with
		// their policy.
		filters = append(filters, disabledHTTPFilter(ssoClientsRBACFilterName, &rbachttpv3.RBAC{}))
	}
	return filters
}

// ssoClientsRBACPerRoute allows a request only when the client_id claim of
// the token jwt_authn verified for profile p is one of p.AllowedClientIDs
// (one principal per id; principals are OR'ed). A token from any other
// client of the same issuer gets 403. jwt_authn runs first and has already
// rejected a missing or invalid token with 401.
func ssoClientsRBACPerRoute(p sso.Profile) *rbachttpv3.RBACPerRoute {
	principals := make([]*rbacv3.Principal, 0, len(p.AllowedClientIDs))
	for _, id := range p.AllowedClientIDs {
		principals = append(principals, &rbacv3.Principal{Identifier: &rbacv3.Principal_Metadata{
			Metadata: &matcherv3.MetadataMatcher{
				Filter: jwtAuthnFilterName,
				Path: []*matcherv3.MetadataMatcher_PathSegment{
					{Segment: &matcherv3.MetadataMatcher_PathSegment_Key{Key: p.Name}},
					{Segment: &matcherv3.MetadataMatcher_PathSegment_Key{Key: ssoClientIDClaim}},
				},
				Value: &matcherv3.ValueMatcher{MatchPattern: &matcherv3.ValueMatcher_StringMatch{
					StringMatch: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: id}},
				}},
			},
		}})
	}
	return &rbachttpv3.RBACPerRoute{Rbac: &rbachttpv3.RBAC{Rules: &rbacv3.RBAC{
		Action: rbacv3.RBAC_ALLOW,
		Policies: map[string]*rbacv3.Policy{
			"sso_allowed_clients_" + p.Name: {
				Permissions: []*rbacv3.Permission{{Rule: &rbacv3.Permission_Any{Any: true}}},
				Principals:  principals,
			},
		},
	}}}
}

// oauth2Config builds the oauth2 filter config for a profile. Envoy v1.37
// always uses PKCE (code_verifier cookie) for the authorization code flow,
// so public clients work without a client secret; the token_secret SDS file
// then only needs to hold a dummy generic secret, because OAuth2Credentials
// requires the field. OAuth2Credentials.token_secret is Envoy's only
// client-secret slot, so a confidential client's credentials.client_secret
// is emitted there (taking precedence over token_secret).
func oauth2Config(p sso.Profile) *oauth2v3.OAuth2 {
	suffix := "-" + p.Name
	return &oauth2v3.OAuth2{Config: &oauth2v3.OAuth2Config{
		TokenEndpoint:         ssoHTTPURI(p.TokenEndpoint),
		AuthorizationEndpoint: p.AuthorizationEndpoint,
		Credentials: &oauth2v3.OAuth2Credentials{
			ClientId:       p.ClientID,
			TokenSecret:    sdsFileSecret(p.ClientSecretRef()),
			TokenFormation: &oauth2v3.OAuth2Credentials_HmacSecret{HmacSecret: sdsFileSecret(p.HMACSecret)},
			CookieDomain:   p.CookieDomain,
			// Per-profile cookie names: several profiles may share one
			// cookie_domain, and a cookie minted for one profile must not
			// be presented to (and fail HMAC validation in) another.
			CookieNames: &oauth2v3.OAuth2Credentials_CookieNames{
				BearerToken:  "BearerToken" + suffix,
				OauthHmac:    "OauthHMAC" + suffix,
				OauthExpires: "OauthExpires" + suffix,
				IdToken:      "IdToken" + suffix,
				RefreshToken: "RefreshToken" + suffix,
				OauthNonce:   "OauthNonce" + suffix,
				CodeVerifier: "CodeVerifier" + suffix,
			},
		},
		RedirectUri: p.RedirectURI(),
		RedirectPathMatcher: &matcherv3.PathMatcher{Rule: &matcherv3.PathMatcher_Path{Path: &matcherv3.StringMatcher{
			MatchPattern: &matcherv3.StringMatcher_Exact{Exact: p.RedirectPath},
		}}},
		SignoutPath: &matcherv3.PathMatcher{Rule: &matcherv3.PathMatcher_Path{Path: &matcherv3.StringMatcher{
			MatchPattern: &matcherv3.StringMatcher_Exact{Exact: p.SignoutPath},
		}}},
		// The access token is forwarded as Authorization: Bearer so the
		// following jwt_authn filter validates it on every request.
		ForwardBearerToken: true,
		PassThroughMatcher: []*routev3.HeaderMatcher{{
			Name: p.PassThrough.Header,
			HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: &matcherv3.StringMatcher{
				MatchPattern: &matcherv3.StringMatcher_Prefix{Prefix: p.PassThrough.Prefix},
			}},
		}},
		AuthScopes: append([]string(nil), p.AuthScopes...),
		StatPrefix: "sso_" + p.Name,
	}}
}

func ssoHTTPURI(e sso.Endpoint) *corev3.HttpUri {
	return &corev3.HttpUri{
		Uri:              e.URI,
		HttpUpstreamType: &corev3.HttpUri_Cluster{Cluster: e.Cluster},
		Timeout:          durationpb.New(e.Timeout),
	}
}

// sdsFileSecret references a secret Envoy reads from a local file (mounted
// into the Envoy container). The control plane never reads the file.
func sdsFileSecret(s sso.Secret) *tlsv3.SdsSecretConfig {
	return &tlsv3.SdsSecretConfig{
		Name: s.Name,
		SdsConfig: &corev3.ConfigSource{
			ResourceApiVersion: corev3.ApiVersion_V3,
			ConfigSourceSpecifier: &corev3.ConfigSource_PathConfigSource{
				PathConfigSource: &corev3.PathConfigSource{Path: s.SDSPath},
			},
		},
	}
}

// ssoClusters builds one upstream cluster per distinct IdP cluster name
// (sorted). sso.Parse already guarantees profiles sharing a cluster name
// agree on its https host:port. Each is STRICT_DNS (STATIC for a literal IP)
// with upstream TLS, SNI and SAN validation against the URI host.
func ssoClusters(profiles map[string]sso.Profile) []*clusterv3.Cluster {
	byName := map[string]sso.Endpoint{}
	for _, name := range sortedStringKeys(profiles) {
		p := profiles[name]
		for _, e := range p.Endpoints() {
			if _, seen := byName[e.Cluster]; !seen {
				byName[e.Cluster] = e
			}
		}
	}
	names := sortedStringKeys(byName)
	out := make([]*clusterv3.Cluster, 0, len(names))
	for _, name := range names {
		e := byName[name]
		out = append(out, buildAuthCluster(name, &authService{
			address:    e.Authority(),
			serverName: e.Host,
			useTLS:     true,
		}))
	}
	return out
}
