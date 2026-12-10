package xds

import (
	"errors"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

// RouterObserver receives the router accounting of one snapshot build: how
// many routers it served per protocol, and how many it dropped per source
// and reason class. It is only called once the build has succeeded, so an
// observer never sees a partial build. *metrics.RouterCounts implements it.
type RouterObserver interface {
	RoutersAccepted(protocol metrics.Protocol, n int)
	RoutersRejected(source metrics.Source, reason metrics.Reason, n int)
}

// routerReport collects the router accounting of one build. It only ever
// diffs route maps that the build computes anyway, so it cannot change the
// snapshot. A nil *routerReport ignores everything.
type routerReport struct {
	httpAccepted, tcpAccepted int
	rejected                  map[metrics.Rejection]int
}

func newRouterReport() *routerReport {
	return &routerReport{rejected: map[metrics.Rejection]int{}}
}

func routeSource(route model.Route) metrics.Source {
	if route.Source == model.SourceStatic {
		return metrics.SourceStatic
	}
	return metrics.SourceDocker
}

func (r *routerReport) reject(source metrics.Source, reason metrics.Reason) {
	if r == nil {
		return
	}
	r.rejected[metrics.Rejection{Source: source, Reason: reason}]++
}

// dropped counts every route of before missing from after as rejected for
// reason, and returns after.
func (r *routerReport) dropped(before, after map[string]model.Route, reason metrics.Reason) map[string]model.Route {
	if r == nil || len(before) == len(after) {
		return after
	}
	for key, route := range before {
		if _, kept := after[key]; !kept {
			r.reject(routeSource(route), reason)
		}
	}
	return after
}

// unpublished counts every route of routes that reached no route
// configuration: unknown_entrypoint when no configured entrypoint selected
// it, invalid_rule otherwise (its rule or middleware chain could not be
// translated; see buildRoutesForRoute).
func (r *routerReport) unpublished(routes map[string]model.Route, byEntrypoint map[string]map[string]model.Route, published map[string]model.Route) {
	if r == nil {
		return
	}
	r.httpAccepted += len(published)
	for key, route := range routes {
		if _, ok := published[key]; ok {
			continue
		}
		grouped := false
		for _, epRoutes := range byEntrypoint {
			if _, ok := epRoutes[key]; ok {
				grouped = true
				break
			}
		}
		if grouped {
			r.reject(routeSource(route), metrics.ReasonInvalidRule)
		} else {
			r.reject(routeSource(route), metrics.ReasonUnknownEntrypoint)
		}
	}
}

// flush hands the counts to obs (a no-op for a nil obs).
func (r *routerReport) flush(obs RouterObserver) {
	if r == nil || obs == nil {
		return
	}
	obs.RoutersAccepted(metrics.ProtocolHTTP, r.httpAccepted)
	obs.RoutersAccepted(metrics.ProtocolTCP, r.tcpAccepted)
	for k, n := range r.rejected {
		obs.RoutersRejected(k.Source, k.Reason, n)
	}
}

// referenceError marks a router validation error caused by a reference to
// an unknown or invalid service, for the invalid_reference reason class. Its
// message is the wrapped error's.
type referenceError struct{ error }

func (e referenceError) Unwrap() error { return e.error }

func validationReason(err error) metrics.Reason {
	var ref referenceError
	if errors.As(err, &ref) {
		return metrics.ReasonInvalidReference
	}
	return metrics.ReasonInvalidLabel
}
