package xds

import (
	"errors"
	"fmt"
	"sort"
	"strings"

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

// RejectionObserver is optionally implemented by a RouterObserver to also
// receive one record per router the build (or MergeObserved) dropped, with
// its name, origin and reason message, for the info page. The records of
// one build arrive sorted (model.SortRejections), after its counts.
type RejectionObserver interface {
	RouterRejectedRecord(rec model.Rejection)
}

// PublishedObserver is optionally implemented by a RouterObserver to also
// receive what the build served: the HTTP routes published on at least one
// entrypoint (keyed like the build's route map, with their resolved
// middlewares) and the names of the TCP routers served on at least one
// entrypoint, sorted. It is called once per successful build, after the
// rejection records.
type PublishedObserver interface {
	RoutersPublished(http map[string]model.Route, tcp []string)
}

// routerReport collects the router accounting of one build. It only ever
// diffs route maps that the build computes anyway, so it cannot change the
// snapshot. A nil *routerReport ignores everything.
type routerReport struct {
	httpAccepted, tcpAccepted int
	rejected                  map[metrics.Rejection]int
	records                   []model.Rejection
	// published and publishedTCP are what the build served, for a
	// PublishedObserver.
	published    map[string]model.Route
	publishedTCP []string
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

// routeRejection is the record of an HTTP route dropped for reason. A
// route without a router name (a static route) is named by its subdomain.
func routeRejection(route model.Route, reason metrics.Reason, err error) model.Rejection {
	name := route.RouterName
	if name == "" {
		name = route.Subdomain
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	return model.Rejection{
		Source:  string(routeSource(route)),
		Origin:  route.Origin,
		Kind:    model.KindRouter,
		Name:    name,
		Reason:  string(reason),
		Message: msg,
	}
}

// reject counts and records one dropped router.
func (r *routerReport) reject(rec model.Rejection) {
	if r == nil {
		return
	}
	r.rejected[metrics.Rejection{Source: metrics.Source(rec.Source), Reason: metrics.Reason(rec.Reason)}]++
	r.records = append(r.records, rec)
}

// dropped counts every route of before missing from after as rejected for
// reason, with the message why[key] (or a generic one), and returns after.
func (r *routerReport) dropped(before map[string]model.Route, after map[string]model.Route, why map[string]error, reason metrics.Reason) map[string]model.Route {
	if r == nil || len(before) == len(after) {
		return after
	}
	for key, route := range before {
		if _, kept := after[key]; !kept {
			err := why[key]
			if err == nil {
				err = errors.New("dropped by the snapshot build")
			}
			r.reject(routeRejection(route, reason, err))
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
	r.published = published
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
			r.reject(routeRejection(route, metrics.ReasonInvalidRule,
				errors.New("the rule or middleware chain cannot be translated to an Envoy route")))
		} else {
			eps := "the default"
			if len(route.Entrypoints) > 0 {
				eps = strings.Join(route.Entrypoints, ",")
			}
			r.reject(routeRejection(route, metrics.ReasonUnknownEntrypoint,
				fmt.Errorf("selects no configured HTTP entrypoint (entrypoints: %s)", eps)))
		}
	}
}

// flush hands the counts, then the sorted records, to obs (a no-op for a
// nil obs).
func (r *routerReport) flush(obs RouterObserver) {
	if r == nil || obs == nil {
		return
	}
	obs.RoutersAccepted(metrics.ProtocolHTTP, r.httpAccepted)
	obs.RoutersAccepted(metrics.ProtocolTCP, r.tcpAccepted)
	for k, n := range r.rejected {
		obs.RoutersRejected(k.Source, k.Reason, n)
	}
	if ro, ok := obs.(RejectionObserver); ok {
		model.SortRejections(r.records)
		for _, rec := range r.records {
			ro.RouterRejectedRecord(rec)
		}
	}
	if po, ok := obs.(PublishedObserver); ok {
		tcp := append([]string(nil), r.publishedTCP...)
		sort.Strings(tcp)
		po.RoutersPublished(r.published, tcp)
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
