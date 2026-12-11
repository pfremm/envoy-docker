package xds

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

// rejectConflictingRoutes drops routers whose label-derived middleware
// settings conflict with other routers' settings for a resource the snapshot
// can only express once (a forwardauth cluster, the listener's XFF client-IP
// detection), or that would make error-page handling recursive. Like
// filterSSORoutes, each dropped router is logged and the rest of the snapshot
// still publishes: one bad container label must not wedge config updates for
// every other container.
//
// It runs before routes are grouped by entrypoint, so a rejected router never
// reaches a route configuration and contributes no cluster, endpoint or
// listener setting. Votes are therefore counted over every candidate router,
// including one later skipped for an unknown entrypoint or an untranslatable
// rule.
//
// The checks run in a fixed order (errors recursion, forwardauth, ipstrategy),
// each over the routers that survived the previous one, and every check walks
// routers in sorted route-key order, so the result never depends on map
// iteration order.
//
// It also returns why each dropped route (by key) was rejected.
//
// namedServices reports whether routers with a ServiceName are served by a
// named-service cluster (BuildSnapshotForConfig) rather than their own
// route cluster (the legacy BuildSnapshot path); it decides which route
// cluster names a forwardauth cluster could collide with.
func rejectConflictingRoutes(routes map[string]model.Route, namedServices bool, logger *slog.Logger) (map[string]model.Route, map[string]error) {
	why := map[string]error{}
	for _, check := range []func(map[string]model.Route) map[string]error{
		errorRecursionRejections,
		func(routes map[string]model.Route) map[string]error {
			return forwardAuthRejections(routes, namedServices)
		},
		ipStrategyRejections,
	} {
		rejected := check(routes)
		for key, err := range rejected {
			why[key] = err
		}
		routes = rejectRoutes(routes, rejected, logger)
	}
	return routes, why
}

// rejectRoutes returns routes without the keys in rejected, logging each
// rejection (in sorted key order) with its reason.
func rejectRoutes(routes map[string]model.Route, rejected map[string]error, logger *slog.Logger) map[string]model.Route {
	if len(rejected) == 0 {
		return routes
	}
	out := make(map[string]model.Route, len(routes))
	for _, key := range sortedSubdomains(routes) {
		route := routes[key]
		if err, ok := rejected[key]; ok {
			warnRejectedRoute(logger, route, err)
			continue
		}
		out[key] = route
	}
	return out
}

// warnRejectedRoute logs a router skipped because of an invalid or
// conflicting label, in the same shape as filterSSORoutes' warning.
func warnRejectedRoute(logger *slog.Logger, route model.Route, err error) {
	if logger == nil {
		return
	}
	logger.Warn("skipping router: invalid or conflicting labels",
		"source", route.Source, "router", route.RouterName, "subdomain", route.Subdomain, "origin", route.Origin,
		"error", err)
}

// errorRecursionRejections enforces that a named HTTP service used as an
// errors.service target is never itself served by a router that carries its
// own errors middleware. Without this, an error page backend that itself
// errors could re-trigger custom_response handling indefinitely (or at least
// unpredictably). The router serving the error target with an errors
// middleware is the one rejected; routers merely pointing their errors
// middleware at that service keep working.
//
// Targets are computed once from every candidate router, so two routers
// that target each other's services are both rejected regardless of order.
func errorRecursionRejections(routes map[string]model.Route) map[string]error {
	// errorTargets maps a named service used as an error target to the first
	// (sorted-order) middleware referencing it, for actionable messages.
	errorTargets := map[string]string{}
	names := sortedSubdomains(routes)
	for _, name := range names {
		for _, m := range routes[name].Middlewares {
			if m.Errors != nil {
				if _, exists := errorTargets[m.Errors.Service]; !exists {
					errorTargets[m.Errors.Service] = m.Name
				}
			}
		}
	}
	if len(errorTargets) == 0 {
		return nil
	}
	rejected := map[string]error{}
	for _, name := range names {
		route := routes[name]
		if route.ServiceName == "" {
			continue
		}
		target, isErrorTarget := errorTargets[route.ServiceName]
		if !isErrorTarget {
			continue
		}
		for _, m := range route.Middlewares {
			if m.Errors != nil {
				rejected[name] = fmt.Errorf(
					"router %q serves named service %q, which is also the errors.service target of middleware %q; an error-page service cannot itself carry an errors middleware (no recursive error handling)",
					route.RouterName, route.ServiceName, target)
				break
			}
		}
	}
	return rejected
}

// forwardAuthRejections finds routers whose forwardauth middlewares cannot be
// expressed by the snapshot's single static cluster per auth service.
//
// Every forwardauth middleware maps to one cluster (authClusterName), so all
// routers referencing a middleware that maps to the same cluster must agree
// on its address and TLS settings. The winner rule is per cluster: the
// setting referenced by the most routers wins, ties going to the setting
// referenced by the router whose route key sorts first. Routers referencing a
// losing setting are rejected, as is a router whose own chain maps two
// conflicting settings onto one cluster. A majority (rather than plain first
// claimant) means one newly labeled container cannot knock out every
// existing router that uses the established auth service.
//
// A router whose forwardauth cluster name would collide with an application
// route's cluster (e.g. subdomain "auth-sso" vs middleware "sso") is rejected
// too: the application route keeps its cluster.
func forwardAuthRejections(routes map[string]model.Route, namedServices bool) map[string]error {
	appClusters := map[string]string{}
	for _, name := range sortedSubdomains(routes) {
		route := routes[name]
		if namedServices && route.ServiceName != "" {
			continue
		}
		if _, exists := appClusters[route.ClusterName()]; !exists {
			appClusters[route.ClusterName()] = name
		}
	}

	rejected := map[string]error{}
	// perRoute maps route key -> auth cluster -> settings key, for routers
	// whose own chain is consistent.
	perRoute := map[string]map[string]string{}
	var votes []settingVote
	for _, name := range sortedSubdomains(routes) {
		route := routes[name]
		clusters := map[string]string{}
		for _, m := range route.Middlewares {
			if m.ForwardAuth == nil {
				continue
			}
			cluster := authClusterName(m.Name)
			if owner, collides := appClusters[cluster]; collides {
				rejected[name] = fmt.Errorf(
					"forwardauth middleware %q maps to xDS cluster %q, which collides with application route %q", m.Name, cluster, owner)
				break
			}
			key := forwardAuthSettingsKey(m.ForwardAuth)
			if prior, seen := clusters[cluster]; seen && prior != key {
				rejected[name] = fmt.Errorf(
					"forwardauth middlewares in this router map to cluster %q with conflicting address/TLS settings", cluster)
				break
			}
			clusters[cluster] = key
		}
		if _, bad := rejected[name]; bad || len(clusters) == 0 {
			continue
		}
		perRoute[name] = clusters
		for cluster, key := range clusters {
			votes = append(votes, settingVote{scope: cluster, setting: key, route: name})
		}
	}

	winners := electSettings(votes)
	for _, name := range sortedStringKeys(perRoute) {
		for _, cluster := range sortedStringKeys(perRoute[name]) {
			if perRoute[name][cluster] != winners[cluster] {
				rejected[name] = fmt.Errorf(
					"forwardauth cluster %q: conflicting address/TLS settings; the setting used by the most routers (%s) wins",
					cluster, winners[cluster])
				break
			}
		}
	}
	return rejected
}

func forwardAuthSettingsKey(fa *model.ForwardAuthMiddleware) string {
	return fmt.Sprintf("address=%q tls_insecure=%t tls_server_name=%q", fa.Address, fa.TLSInsecure, fa.TLSServerName)
}

// ipStrategyRejections finds routers whose ipallowlist/ipdenylist ipstrategy
// conflicts with the snapshot's single X-Forwarded-For client-IP detection
// setting.
//
// Original-IP detection is an HTTP connection manager (listener) property,
// and one setting is applied to every HTTPS listener, so all routers that
// opt into XFF (a non-zero depth or excludedips) must agree on one depth or
// one trusted CIDR set. Routers using the direct peer (no ipstrategy) never
// conflict. The winner rule: the strategy used by the most routers wins,
// ties going to the strategy of the router whose route key sorts first.
// Routers with any other strategy are rejected, as is a router whose own
// chain mixes two strategies.
func ipStrategyRejections(routes map[string]model.Route) map[string]error {
	rejected := map[string]error{}
	strategyOf := map[string]string{}
	var votes []settingVote
	for _, name := range sortedSubdomains(routes) {
		var key string
		for _, m := range routes[name].Middlewares {
			k, ok := xffStrategyKey(m)
			if !ok {
				continue
			}
			if key != "" && key != k {
				rejected[name] = fmt.Errorf("conflicting ipstrategy settings within the router (%s vs %s); XFF client-IP detection is listener-wide", key, k)
				break
			}
			key = k
		}
		if _, bad := rejected[name]; bad || key == "" {
			continue
		}
		strategyOf[name] = key
		votes = append(votes, settingVote{setting: key, route: name})
	}
	winner := electSettings(votes)[""]
	for _, name := range sortedStringKeys(strategyOf) {
		if strategyOf[name] != winner {
			rejected[name] = fmt.Errorf(
				"conflicting ipstrategy settings (%s); XFF client-IP detection is listener-wide and the strategy used by the most routers (%s) wins",
				strategyOf[name], winner)
		}
	}
	return rejected
}

// xffStrategyKey returns the canonical key of an ipallowlist/ipdenylist
// middleware's XFF strategy, matching planSecurity's comparison, and false
// when the middleware has none (direct-peer matching).
func xffStrategyKey(m model.Middleware) (string, bool) {
	var strategy model.IPStrategy
	switch {
	case m.IPAllowList != nil:
		strategy = m.IPAllowList.Strategy
	case m.IPDenyList != nil:
		strategy = m.IPDenyList.Strategy
	default:
		return "", false
	}
	if len(strategy.ExcludedIPs) > 0 {
		cidrs := append([]string(nil), strategy.ExcludedIPs...)
		sort.Strings(cidrs)
		return "excludedips:" + strings.Join(cidrs, ","), true
	}
	if strategy.Depth == 0 {
		return "", false
	}
	return fmt.Sprintf("depth:%d", strategy.Depth), true
}

// settingVote is one router's use of a setting within a scope (e.g. one
// forwardauth cluster) that must hold a single value snapshot-wide.
type settingVote struct {
	scope, setting, route string
}

// electSettings picks the winning setting per scope: the setting with the
// most distinct voting routers, ties broken by the smallest route key among
// each setting's voters. The result is independent of vote order.
func electSettings(votes []settingVote) map[string]string {
	type tally struct {
		routes   map[string]bool
		firstKey string
	}
	byScope := map[string]map[string]*tally{}
	for _, v := range votes {
		settings := byScope[v.scope]
		if settings == nil {
			settings = map[string]*tally{}
			byScope[v.scope] = settings
		}
		t := settings[v.setting]
		if t == nil {
			t = &tally{routes: map[string]bool{}, firstKey: v.route}
			settings[v.setting] = t
		}
		t.routes[v.route] = true
		if v.route < t.firstKey {
			t.firstKey = v.route
		}
	}
	winners := make(map[string]string, len(byScope))
	for scope, settings := range byScope {
		var best string
		var bestTally *tally
		for setting, t := range settings {
			if bestTally == nil || len(t.routes) > len(bestTally.routes) ||
				(len(t.routes) == len(bestTally.routes) && t.firstKey < bestTally.firstKey) {
				best, bestTally = setting, t
			}
		}
		winners[scope] = best
	}
	return winners
}
