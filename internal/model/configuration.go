package model

// Configuration is the full docker-discovered routing table: HTTP routers/
// services/middlewares plus TCP routers/services. The two are independent
// label namespaces (envoy.http.* vs envoy.tcp.*) discovered from the same
// container scan and carried together so one watcher update publishes both.
type Configuration struct {
	HTTP HTTPConfiguration
	TCP  TCPConfiguration

	// Rejected counts the routers discovery dropped, keyed by rejection
	// reason class (the metrics.Reason values). It only feeds the
	// routers_rejected metric and never influences the snapshot.
	Rejected map[string]int
	// Rejections records every router, middleware, service or container
	// discovery dropped, sorted (model.SortRejections), for the info page.
	// Like Rejected it never influences the snapshot.
	Rejections []Rejection
}
