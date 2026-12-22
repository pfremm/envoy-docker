package xds

import (
	"fmt"
	"sort"
	"strings"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	cachetypes "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

func BuildSnapshotForConfig(version string, httpCfg model.HTTPConfiguration, cfg Config) (cachev3.ResourceSnapshot, error) {
	return BuildSnapshotForConfigWithTCP(version, httpCfg, model.TCPConfiguration{}, cfg)
}

// BuildSnapshotForConfigWithTCP extends BuildSnapshotForConfig with TCP
// routers/services. TCP resources never interact with the HTTP path: they
// contribute their own listeners (one per configured entrypoint carrying a
// TCP router) and their own clusters/endpoints, and are validated and built
// entirely independently of httpCfg.
func BuildSnapshotForConfigWithTCP(version string, httpCfg model.HTTPConfiguration, tcpCfg model.TCPConfiguration, cfg Config) (cachev3.ResourceSnapshot, error) {
	if httpCfg.Routes == nil {
		httpCfg.Routes = map[string]model.Route{}
	}
	if httpCfg.Services == nil {
		httpCfg.Services = map[string]model.HTTPService{}
	}
	if httpCfg.Middlewares == nil {
		httpCfg.Middlewares = map[string]model.Middleware{}
	}
	fd, err := cfg.frontDoor()
	if err != nil {
		return nil, err
	}
	al, err := cfg.accessLog()
	if err != nil {
		return nil, err
	}
	tr, err := cfg.tracing()
	if err != nil {
		return nil, err
	}
	for name, middleware := range httpCfg.Middlewares {
		if middleware.Name != name {
			return nil, fmt.Errorf("HTTP middleware map key %q does not match middleware name %q", name, middleware.Name)
		}
		if err := middleware.Validate(); err != nil {
			return nil, fmt.Errorf("invalid HTTP middleware %q: %w", name, err)
		}
	}
	// Router-level problems (an unknown middleware reference, an invalid
	// chain or timeout, an unresolvable service) reject only that router:
	// labels are untrusted input, and one bad router must not wedge the
	// snapshot for every other container.
	invalid := map[string]error{}
	invalidReason := map[string]metrics.Reason{}
	report := newRouterReport()
	for key, route := range httpCfg.Routes {
		if len(route.MiddlewareNames) == 0 {
			continue
		}
		resolved := make([]model.Middleware, 0, len(route.MiddlewareNames))
		for _, name := range route.MiddlewareNames {
			middleware, ok := httpCfg.Middlewares[name]
			if !ok {
				invalid[key] = fmt.Errorf("router %q references unknown middleware %q", route.RouterName, name)
				invalidReason[key] = metrics.ReasonInvalidReference
				break
			}
			resolved = append(resolved, middleware)
		}
		route.Middlewares = resolved
		httpCfg.Routes[key] = route
	}
	for name, service := range httpCfg.Services {
		if service.Name != name {
			return nil, fmt.Errorf("HTTP service map key %q does not match service name %q", name, service.Name)
		}
		if err := service.Validate(); err != nil {
			return nil, fmt.Errorf("invalid HTTP service %q: %w", name, err)
		}
		if _, err := httpCfg.ResolveService(name); err != nil {
			return nil, err
		}
	}
	for key, route := range httpCfg.Routes {
		if _, bad := invalid[key]; bad {
			continue
		}
		if err := validateRouteForConfig(route, httpCfg); err != nil {
			invalid[key] = err
			invalidReason[key] = validationReason(err)
		}
	}
	for key, err := range invalid {
		report.reject(routeRejection(httpCfg.Routes[key], invalidReason[key], err))
	}
	httpCfg.Routes = rejectRoutes(httpCfg.Routes, invalid, cfg.Logger)

	// Group the routes by HTTP entrypoint. The default entrypoint (the legacy
	// HTTP/HTTPS pair) always exists and carries every router that sets no
	// .entrypoints label (or the configured default); each configured extra
	// entrypoint carries only the routers that explicitly select it. A router
	// selecting an entrypoint the daemon did not configure is skipped on
	// that entrypoint with a warning: entrypoint addresses/ports are
	// operator configuration, so a label can only SELECT among them, never
	// conjure a new bound socket — and an invalid selection must not wedge
	// the whole snapshot.
	kept, why := reserveCollectorCluster(httpCfg.Routes, tr, cfg.Logger)
	httpCfg.Routes = report.dropped(httpCfg.Routes, kept, why, metrics.ReasonConflict)
	kept, why = dedupeRouteNames(httpCfg.Routes, cfg.Logger)
	httpCfg.Routes = report.dropped(httpCfg.Routes, kept, why, metrics.ReasonConflict)
	kept, why = filterSSORoutes(httpCfg.Routes, cfg, cfg.Logger)
	httpCfg.Routes = report.dropped(httpCfg.Routes, kept, why, metrics.ReasonSSO)
	kept, why = filterPluginRoutes(httpCfg.Routes, cfg, cfg.Logger)
	httpCfg.Routes = report.dropped(httpCfg.Routes, kept, why, metrics.ReasonPlugin)
	kept, why = rejectConflictingRoutes(httpCfg.Routes, true, cfg.Logger)
	httpCfg.Routes = report.dropped(httpCfg.Routes, kept, why, metrics.ReasonConflict)
	byEntrypoint, entrypointNames := groupRoutesByEntrypoint(httpCfg.Routes, cfg, cfg.Logger)
	// One RDS route configuration per entrypoint. The default entrypoint keeps
	// the legacy resource name (https_routes); extra entrypoints get a
	// namespaced name (https_routes__<entrypoint>).
	routeConfigs := make([]*routev3.RouteConfiguration, 0, len(entrypointNames))
	for _, ep := range entrypointNames {
		epRoutes := byEntrypoint[ep]
		name := httpsRouteConfigName
		if ep != defaultEntrypointName {
			name = httpsRouteConfigName + "__" + ep
		}
		rc := buildHTTPSRouteConfiguration(epRoutes, sortedSubdomains(epRoutes), cfg.BaseDomain, nil)
		rc.Name = name
		routeConfigs = append(routeConfigs, rc)
	}

	// The published set is the union across every entrypoint's route config:
	// a route is published (and gets a cluster/endpoint) if it is served on
	// any entrypoint.
	published := make(map[string]model.Route)
	for _, rc := range routeConfigs {
		for subdomain, route := range publishedRoutes(httpCfg.Routes, rc) {
			published[subdomain] = route
		}
	}
	report.unpublished(httpCfg.Routes, byEntrypoint, published)
	plan, err := planSecurity(published)
	if err != nil {
		return nil, fmt.Errorf("planning security middleware: %w", err)
	}

	clusterResources := []cachetypes.Resource{}
	endpointResources := []cachetypes.Resource{}
	clusterNames := map[string]string{}
	for _, name := range sortedSubdomains(published) {
		route := published[name]
		if route.ServiceName != "" {
			continue
		}
		clusterName := route.ClusterName()
		if prior, exists := clusterNames[clusterName]; exists {
			return nil, fmt.Errorf("xDS cluster name %q collides between %s and legacy route %q", clusterName, prior, route.RouterName)
		}
		clusterNames[clusterName] = fmt.Sprintf("legacy route %q", route.RouterName)
		clusterResources = append(clusterResources, buildRouteCluster(route, cfg.BaseDomain))
		endpointResources = append(endpointResources, buildClusterLoadAssignment(route))
	}
	serviceNames := make([]string, 0, len(httpCfg.Services))
	for name, s := range httpCfg.Services {
		if len(s.Weighted) == 0 {
			serviceNames = append(serviceNames, name)
		}
	}
	sort.Strings(serviceNames)
	for _, name := range serviceNames {
		s := httpCfg.Services[name]
		clusterName := model.NamedServiceClusterName(s.Name)
		if prior, exists := clusterNames[clusterName]; exists {
			return nil, fmt.Errorf("xDS cluster name %q collides between %s and named service %q", clusterName, prior, s.Name)
		}
		clusterNames[clusterName] = fmt.Sprintf("named service %q", s.Name)
		clusterResources = append(clusterResources, buildServiceCluster(s))
		endpointResources = append(endpointResources, buildServiceLoadAssignment(s))
	}
	for _, c := range plan.authClusters {
		if prior, exists := clusterNames[c.Name]; exists {
			return nil, fmt.Errorf("xDS cluster name %q collides between %s and a forwardauth service", c.Name, prior)
		}
		clusterNames[c.Name] = "forwardauth service"
		clusterResources = append(clusterResources, c)
	}

	// Circuit breakers are cluster-scoped: derive deterministic variant
	// clusters for routes whose circuitbreaker middleware policy differs
	// from sibling routes sharing the same base cluster, and apply the
	// policy directly when every sharer agrees (no variant needed). A
	// route's base cluster is its own dedicated cluster for legacy routes,
	// or the named service's cluster when the route selects a single
	// (non-weighted) named service. A route selecting a weighted service
	// has no single base cluster to vary, so circuitbreaker on such a
	// route is rejected rather than silently ignored.
	baseClusters := map[string]*clusterv3.Cluster{}
	baseEndpoints := map[string]*endpointv3.ClusterLoadAssignment{}
	for _, res := range clusterResources {
		if c, ok := res.(*clusterv3.Cluster); ok {
			baseClusters[c.Name] = c
		}
	}
	for _, res := range endpointResources {
		if ep, ok := res.(*endpointv3.ClusterLoadAssignment); ok {
			baseEndpoints[ep.ClusterName] = ep
		}
	}
	var cbRefs []circuitBreakerRef
	for _, name := range sortedSubdomains(published) {
		route := published[name]
		for _, m := range route.Middlewares {
			if m.CircuitBreaker == nil {
				continue
			}
			baseCluster := route.ClusterName()
			if route.ServiceName != "" {
				svc := httpCfg.Services[route.ServiceName]
				if len(svc.Weighted) > 0 {
					return nil, fmt.Errorf("router %q: circuitbreaker middleware cannot be combined with a weighted-service route; there is no single base cluster to vary", route.RouterName)
				}
				baseCluster = model.NamedServiceClusterName(route.ServiceName)
			}
			cbRefs = append(cbRefs, circuitBreakerRef{
				routeKey:    routeResourceName(route),
				baseCluster: baseCluster,
				policy:      m.CircuitBreaker,
			})
		}
	}
	var cbRouteOverride map[string]string
	if len(cbRefs) > 0 {
		variantClusters, variantEndpoints, routeOverride, err := planCircuitBreakerVariants(cbRefs, baseClusters, baseEndpoints)
		if err != nil {
			return nil, fmt.Errorf("planning circuit breaker variants: %w", err)
		}
		for _, c := range variantClusters {
			if prior, exists := clusterNames[c.Name]; exists {
				return nil, fmt.Errorf("xDS cluster name %q collides between %s and a circuit-breaker variant", c.Name, prior)
			}
			clusterNames[c.Name] = "circuit-breaker variant"
			clusterResources = append(clusterResources, c)
		}
		for _, ep := range variantEndpoints {
			endpointResources = append(endpointResources, ep)
		}
		cbRouteOverride = routeOverride
	}

	byRouteName := map[string]model.Route{}
	for _, r := range published {
		name := routeResourceName(r)
		if prior, exists := byRouteName[name]; exists {
			return nil, fmt.Errorf("xDS route name %q collides between routers %q and %q", name, prior.RouterName, r.RouterName)
		}
		byRouteName[name] = r
	}
	// The per-route middleware/security/observability compilation and the
	// circuit-breaker/error-service overrides apply to every entrypoint's
	// route config: a router served on several entrypoints must compile
	// identically on each.
	for _, rc := range routeConfigs {
		for _, vh := range rc.VirtualHosts {
			for _, er := range vh.Routes {
				old := er.GetRoute()
				if old == nil {
					continue
				}
				r, ok := byRouteName[er.Name]
				if !ok {
					continue
				}
				er.Action = &routev3.Route_Route{Route: configuredRouteAction(r, httpCfg)}
				if err := applyRouteMiddlewares(er, r.Middlewares); err != nil {
					return nil, fmt.Errorf("router %q middleware compilation: %w", r.RouterName, err)
				}
				applyRouteSecurity(er, r.Middlewares)
				applyRouteObservability(er, r)
				applyRouteWebSocket(er, r)
			}
		}
		if len(cbRouteOverride) > 0 {
			redirectRouteClusters(rc, cbRouteOverride)
		}
	}
	if len(plan.errorServiceNames) > 0 {
		errorVHosts := errorServiceVirtualHosts(plan.errorServiceNames, func(name string) (string, bool) {
			if _, ok := httpCfg.Services[name]; !ok {
				return "", false
			}
			return model.NamedServiceClusterName(name), true
		})
		for _, rc := range routeConfigs {
			rc.VirtualHosts = append(rc.VirtualHosts, errorVHosts...)
		}
	}
	// SSO runs after the error-service virtual hosts exist, so they get the
	// explicit disabled oauth2/jwt_authn overrides too.
	ssoP := planSSO(routeConfigs, published, cfg, cfg.Logger)
	for _, c := range ssoP.clusters {
		if prior, exists := clusterNames[c.Name]; exists {
			return nil, fmt.Errorf("xDS cluster name %q collides between %s and an SSO profile IdP cluster", c.Name, prior)
		}
		clusterNames[c.Name] = "SSO profile IdP cluster"
		clusterResources = append(clusterResources, c)
	}
	// plugs (both layers) get their ECDS resources and clusters; only the
	// HTTP-layer ones are HTTPS listener filters.
	plugs := configuredPlugins(cfg.Plugins)
	httpPlugs := httpLayerPlugins(plugs)
	for _, c := range pluginClusters(plugs) {
		if prior, exists := clusterNames[c.Name]; exists {
			return nil, fmt.Errorf("xDS cluster name %q collides between %s and a plugin source cluster", c.Name, prior)
		}
		clusterNames[c.Name] = "plugin source cluster"
		clusterResources = append(clusterResources, c)
	}
	inheritRouteSampling(routeConfigs, tr)

	tcpListeners, tcpClusters, tcpEndpoints, err := buildTCPResources(tcpCfg, cfg, cfg.Logger, report)
	if err != nil {
		return nil, fmt.Errorf("building tcp resources: %w", err)
	}
	for _, c := range tcpClusters {
		name := c.(*clusterv3.Cluster).Name
		if prior, exists := clusterNames[name]; exists {
			return nil, fmt.Errorf("xDS cluster name %q collides between %s and a tcp resource", name, prior)
		}
		clusterNames[name] = "tcp resource"
	}
	clusterResources = append(clusterResources, tcpClusters...)
	endpointResources = append(endpointResources, tcpEndpoints...)
	// The tracing collector cluster, when generated, always comes last.
	if c := collectorCluster(tr); c != nil {
		if prior, exists := clusterNames[c.Name]; exists {
			return nil, fmt.Errorf("xDS cluster name %q collides between %s and the tracing collector", c.Name, prior)
		}
		clusterResources = append(clusterResources, c)
	}

	// The default entrypoint's listeners are the legacy http_listener (plain
	// HTTP -> HTTPS redirect) and https_listener (TLS, RDS). Each extra
	// entrypoint gets its own TLS listener on its configured port, serving
	// its own RDS route config.
	listeners := []cachetypes.Resource{
		buildHTTPListener(cfg.HTTPPort, cfg.HTTPSPort, fd, al),
		buildHTTPSListener(httpsListenerName, cfg.HTTPSPort, httpsRouteConfigName, cfg.CertSecretName, cfg.ACMESDSClusterName, plan, ssoP.profiles, httpPlugs, fd, al, tr),
	}
	for _, ep := range entrypointNames {
		if ep == defaultEntrypointName {
			continue
		}
		port, ok := cfg.HTTPEntrypoints[ep]
		if !ok {
			return nil, fmt.Errorf("internal error: entrypoint %q has no configured port", ep)
		}
		listeners = append(listeners, buildHTTPSListener(
			httpsListenerName+"__"+ep, port, httpsRouteConfigName+"__"+ep,
			cfg.CertSecretName, cfg.ACMESDSClusterName, plan, ssoP.profiles, httpPlugs, fd, al, tr))
	}
	listeners = append(listeners, tcpListeners...)

	routeConfigResources := make([]cachetypes.Resource, 0, len(routeConfigs))
	for _, rc := range routeConfigs {
		routeConfigResources = append(routeConfigResources, rc)
	}

	resources := map[resourcev3.Type][]cachetypes.Resource{
		resourcev3.ClusterType:         clusterResources,
		resourcev3.EndpointType:        endpointResources,
		resourcev3.RouteType:           routeConfigResources,
		resourcev3.ListenerType:        listeners,
		resourcev3.ExtensionConfigType: pluginExtensionConfigs(plugs, cfg.PluginAttempts),
	}
	snap, err := cachev3.NewSnapshot(version, resources)
	if err != nil {
		return nil, fmt.Errorf("building snapshot: %w", err)
	}
	report.flush(cfg.Routers)
	return snap, nil
}

// validateRouteForConfig checks one router's own label-derived settings
// against the HTTP configuration. A non-nil error rejects just that router.
func validateRouteForConfig(route model.Route, httpCfg model.HTTPConfiguration) error {
	if err := model.ValidateMiddlewareChain(route.Middlewares); err != nil {
		return fmt.Errorf("router %q has invalid middleware chain: %w", route.RouterName, err)
	}
	if route.Timeout != nil && *route.Timeout < 0 {
		return fmt.Errorf("router %q has a negative timeout", route.RouterName)
	}
	if route.IdleTimeout != nil && *route.IdleTimeout < 0 {
		return fmt.Errorf("router %q has a negative idle timeout", route.RouterName)
	}
	if route.Retry != nil {
		if strings.TrimSpace(route.Retry.RetryOn) == "" {
			return fmt.Errorf("router %q retry policy requires retryon", route.RouterName)
		}
		if route.Retry.PerTryTimeout < 0 {
			return fmt.Errorf("router %q has a negative per-try timeout", route.RouterName)
		}
	}
	if route.ServiceName != "" {
		if _, err := httpCfg.ResolveService(route.ServiceName); err != nil {
			return referenceError{fmt.Errorf("router %q: %w", route.RouterName, err)}
		}
	}
	for _, m := range route.Middlewares {
		if m.Errors != nil {
			if _, ok := httpCfg.Services[m.Errors.Service]; !ok {
				return referenceError{fmt.Errorf("router %q: errors middleware %q references service %q, which is not a named HTTP service (envoy.http.services.%s.*)", route.RouterName, m.Name, m.Errors.Service, m.Errors.Service)}
			}
		}
		if m.GRPCWeb != nil {
			if err := validateGRPCWebUpstream(route, httpCfg); err != nil {
				return err
			}
		}
		if m.CircuitBreaker != nil && route.ServiceName != "" && len(httpCfg.Services[route.ServiceName].Weighted) > 0 {
			return fmt.Errorf("router %q: circuitbreaker middleware cannot be combined with a weighted-service route; there is no single base cluster to vary", route.RouterName)
		}
	}
	return nil
}

func buildServiceCluster(s model.HTTPService) *clusterv3.Cluster {
	name := model.NamedServiceClusterName(s.Name)
	c := buildCluster(name)
	if s.Sticky != nil {
		c.LbPolicy = clusterv3.Cluster_RING_HASH
	}
	if h := s.HealthCheck; h != nil {
		c.HealthChecks = []*corev3.HealthCheck{{Timeout: durationpb.New(h.Timeout), Interval: durationpb.New(h.Interval), UnhealthyThreshold: wrapperspb.UInt32(h.UnhealthyThreshold), HealthyThreshold: wrapperspb.UInt32(h.HealthyThreshold), HealthChecker: &corev3.HealthCheck_HttpHealthCheck_{HttpHealthCheck: &corev3.HealthCheck_HttpHealthCheck{Path: h.Path}}}}
	}
	if o := s.Outlier; o != nil {
		od := &clusterv3.OutlierDetection{}
		if o.Consecutive5xx > 0 {
			od.Consecutive_5Xx = wrapperspb.UInt32(o.Consecutive5xx)
		}
		if o.Interval > 0 {
			od.Interval = durationpb.New(o.Interval)
		}
		if o.BaseEjectionTime > 0 {
			od.BaseEjectionTime = durationpb.New(o.BaseEjectionTime)
		}
		if o.MaxEjectionPercent != nil {
			od.MaxEjectionPercent = wrapperspb.UInt32(*o.MaxEjectionPercent)
		}
		c.OutlierDetection = od
	}
	switch s.Protocol {
	case model.ProtocolHTTP2, model.ProtocolGRPC:
		c.Http2ProtocolOptions = &corev3.Http2ProtocolOptions{}
	case model.ProtocolHTTPS:
		validation := &tlsv3.CertificateValidationContext{TrustedCa: &corev3.DataSource{Specifier: &corev3.DataSource_Filename{Filename: systemCABundle}}}
		upstreamTLS := &tlsv3.UpstreamTlsContext{CommonTlsContext: &tlsv3.CommonTlsContext{ValidationContextType: &tlsv3.CommonTlsContext_ValidationContext{ValidationContext: validation}}}
		c.TransportSocket = &corev3.TransportSocket{Name: transportSocketTLS, ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: mustAny(upstreamTLS)}}
		c.UpstreamHttpProtocolOptions = &corev3.UpstreamHttpProtocolOptions{AutoSni: true, AutoSanValidation: true}
	}
	return c
}

func buildServiceLoadAssignment(s model.HTTPService) *endpointv3.ClusterLoadAssignment {
	r := model.Route{Subdomain: model.NamedServiceClusterName(s.Name), Endpoints: s.Endpoints}
	return buildClusterLoadAssignment(r)
}

func configuredRouteAction(route model.Route, cfg model.HTTPConfiguration) *routev3.RouteAction {
	a := &routev3.RouteAction{}
	if route.ServiceName == "" {
		a.ClusterSpecifier = &routev3.RouteAction_Cluster{Cluster: route.ClusterName()}
	} else {
		resolved, _ := cfg.ResolveService(route.ServiceName)
		if len(resolved) == 1 {
			a.ClusterSpecifier = &routev3.RouteAction_Cluster{Cluster: model.NamedServiceClusterName(resolved[0].Name)}
		} else {
			wc := &routev3.WeightedCluster{}
			for _, target := range resolved {
				wc.Clusters = append(wc.Clusters, &routev3.WeightedCluster_ClusterWeight{Name: model.NamedServiceClusterName(target.Name), Weight: wrapperspb.UInt32(target.Weight)})
			}
			a.ClusterSpecifier = &routev3.RouteAction_WeightedClusters{WeightedClusters: wc}
		}
		root := cfg.Services[route.ServiceName]
		if len(root.Weighted) == 0 && root.Sticky != nil {
			cookie := root.Sticky
			attrs := []*routev3.RouteAction_HashPolicy_CookieAttribute{}
			if cookie.Secure {
				attrs = append(attrs, &routev3.RouteAction_HashPolicy_CookieAttribute{Name: "Secure"})
			}
			if cookie.HTTPOnly {
				attrs = append(attrs, &routev3.RouteAction_HashPolicy_CookieAttribute{Name: "HttpOnly"})
			}
			if cookie.SameSite != "" {
				attrs = append(attrs, &routev3.RouteAction_HashPolicy_CookieAttribute{Name: "SameSite", Value: canonicalSameSite(cookie.SameSite)})
			}
			cp := &routev3.RouteAction_HashPolicy_Cookie{Name: cookie.Name, Path: "/", Attributes: attrs}
			if cookie.TTL >= 0 {
				cp.Ttl = durationpb.New(cookie.TTL)
			}
			a.HashPolicy = []*routev3.RouteAction_HashPolicy{{PolicySpecifier: &routev3.RouteAction_HashPolicy_Cookie_{Cookie: cp}, Terminal: true}}
		}
	}
	if route.Timeout != nil {
		a.Timeout = durationpb.New(*route.Timeout)
	}
	if route.IdleTimeout != nil {
		a.IdleTimeout = durationpb.New(*route.IdleTimeout)
	}
	if r := route.Retry; r != nil {
		a.RetryPolicy = &routev3.RetryPolicy{RetryOn: r.RetryOn}
		if r.Attempts > 1 {
			a.RetryPolicy.NumRetries = wrapperspb.UInt32(r.Attempts - 1)
		} else {
			a.RetryPolicy.NumRetries = wrapperspb.UInt32(0)
		}
		if r.PerTryTimeout > 0 {
			a.RetryPolicy.PerTryTimeout = durationpb.New(r.PerTryTimeout)
		}
	}
	return a
}

func canonicalSameSite(value string) string {
	switch value {
	case "lax":
		return "Lax"
	case "strict":
		return "Strict"
	case "none":
		return "None"
	default:
		return value
	}
}
