package xds

import (
	"context"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
)

// AckObserver is told about every ACK and NACK Envoy sends and about every
// (node, type) entering or leaving the NACKed state. typeURL is the xDS
// resource type URL. *metrics.Metrics implements it.
type AckObserver interface {
	XDSAck(typeURL string)
	XDSNack(typeURL string)
	// XDSNacking reports one node starting (nacking true) or stopping
	// (false) to reject typeURL; the calls for a type always pair up.
	XDSNacking(typeURL string, nacking bool)
}

const (
	// maxTrackedNodes bounds the per-node ACK/NACK state kept across
	// stream reconnects. Past it the least recently seen node is evicted,
	// preferring nodes with no open stream.
	maxTrackedNodes = 64
	// maxTypesPerNode bounds the type URLs tracked per node: type URLs
	// come from the client, so an unauthenticated peer must not be able
	// to grow the state without bound.
	maxTypesPerNode = 32
	// maxSentPerType is how many of the most recent responses per type a
	// stream remembers to resolve a later ACK/NACK nonce. Envoy answers
	// responses in order, so only the newest few can still be pending.
	maxSentPerType = 4
	// maxNodeIDLen and maxErrorLen truncate client-supplied strings
	// before they are stored, logged or shown on the info page.
	maxNodeIDLen = 256
	maxErrorLen  = 2048
	// maxECDSResends bounds how often one stream is re-sent the same ECDS
	// version it NACKed before the watch is held (see Request).
	maxECDSResends = 64
	// maxNackErrors bounds the distinct errors kept for one NACKed ECDS
	// version.
	maxNackErrors = 16
)

// AckState is the ACK/NACK state of one xDS type for one Envoy node.
type AckState struct {
	// Node is the Envoy node ID ("" if Envoy never sent one).
	Node string
	// Connected reports whether the node currently has an open stream.
	Connected bool
	TypeURL   string

	// AckedVersion is the last version Envoy ACKed, at AckedAt.
	AckedVersion string
	AckedAt      time.Time

	// The last NACK: the rejected version (the version of the response
	// the NACK answered; "" if that response is no longer known), its
	// nonce, Envoy's error message and the time. Zero if never NACKed.
	// For ECDS, every distinct error NACKed for the same version is kept,
	// joined with "; " (Envoy reports one failing plugin per NACK).
	NackedVersion string
	NackNonce     string
	NackError     string
	NackedAt      time.Time

	// Nacked reports whether the newest response of this type was
	// NACKed and no ACK has superseded it yet: Envoy is still running an
	// older config for this type. For ECDS only an ACK of a version other
	// than NackedVersion supersedes it: Envoy records a resource's hash
	// before applying it, so when the rejected version is sent again it
	// skips the rejected resource and ACKs, still running the old config.
	Nacked bool
}

// sentResponse is one response sent on a stream.
type sentResponse struct {
	nonce, version string
}

// ackStream is the per-stream state: the node it belongs to, the type it
// was opened for and the newest responses sent per type.
type ackStream struct {
	node    string
	hasNode bool
	// attached reports whether the stream is counted in its node's
	// openStreams; evicting the node detaches it.
	attached bool
	typeURL  string
	sent     map[string][]sentResponse
	// resends counts, per type, the NACKs of the same version answered
	// with a re-send (ECDS only).
	resends map[string]resendCount
}

// resendCount is how many NACKs of version were answered with a re-send.
type resendCount struct {
	version string
	n       int
}

// ackNode is the per-node state kept across stream reconnects.
type ackNode struct {
	openStreams int
	lastSeen    time.Time
	types       map[string]*AckState
	// nackErrors holds, per ECDS type, the distinct errors NACKed for
	// the type's NackedVersion.
	nackErrors map[string][]string
}

type ackStreamKey struct {
	id    int64
	delta bool
}

// AckTracker classifies the discovery requests Envoy sends as ACKs or
// NACKs of earlier responses and keeps the per-node, per-type result. It
// logs every NACK and every recovery from one, and reports both to an
// optional AckObserver. All methods are safe for concurrent use; a nil
// *AckTracker ignores everything.
type AckTracker struct {
	logger   *slog.Logger
	observer AckObserver
	now      func() time.Time

	mu      sync.Mutex
	streams map[ackStreamKey]*ackStream
	nodes   map[string]*ackNode
}

// NewAckTracker returns a tracker logging to logger (nil discards) and
// reporting to observer (nil: none).
func NewAckTracker(logger *slog.Logger, observer AckObserver) *AckTracker {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &AckTracker{
		logger:   logger,
		observer: observer,
		now:      time.Now,
		streams:  map[ackStreamKey]*ackStream{},
		nodes:    map[string]*ackNode{},
	}
}

// StreamOpened starts tracking a stream opened for typeURL ("" for ADS).
func (t *AckTracker) StreamOpened(id int64, delta bool, typeURL string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.streams[ackStreamKey{id, delta}] = &ackStream{typeURL: typeURL, sent: map[string][]sentResponse{}, resends: map[string]resendCount{}}
}

// StreamClosed drops the stream's state. The node's ACK/NACK state stays.
func (t *AckTracker) StreamClosed(id int64, delta bool) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	key := ackStreamKey{id, delta}
	s, ok := t.streams[key]
	if !ok {
		return
	}
	delete(t.streams, key)
	if s.attached {
		if n := t.nodes[s.node]; n != nil {
			n.openStreams--
			n.lastSeen = t.now()
		}
	}
}

// Sent records a response with nonce and version of typeURL sent on a
// stream, so a later NACK of that nonce can name the rejected version.
func (t *AckTracker) Sent(id int64, delta bool, typeURL, nonce, version string) {
	if t == nil || nonce == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.stream(id, delta)
	if typeURL == "" {
		typeURL = s.typeURL
	}
	sent := append(s.sent[typeURL], sentResponse{nonce: nonce, version: version})
	if len(sent) > maxSentPerType {
		sent = append(sent[:0:0], sent[len(sent)-maxSentPerType:]...)
	}
	s.sent[typeURL] = sent
}

// stream returns the state of a stream, creating it if OnStreamOpen was
// never seen (e.g. a tracker installed mid-stream in tests). Callers hold
// t.mu.
func (t *AckTracker) stream(id int64, delta bool) *ackStream {
	key := ackStreamKey{id, delta}
	s := t.streams[key]
	if s == nil {
		s = &ackStream{sent: map[string][]sentResponse{}, resends: map[string]resendCount{}}
		t.streams[key] = s
	}
	return s
}

// Request is the part of a (delta) discovery request the tracker needs.
type Request struct {
	// NodeID is the request's node ID; HasNode is false when the request
	// carried no Node (Envoy only sends it on a stream's first request).
	NodeID  string
	HasNode bool
	TypeURL string
	// VersionInfo is the last version Envoy accepted (state of the world
	// only; "" for delta).
	VersionInfo   string
	ResponseNonce string
	// ErrorDetail is the NACK's error message; Nack reports whether the
	// request carried one at all.
	ErrorDetail string
	Nack        bool
}

type ackKind int

const (
	kindNone ackKind = iota // initial request
	kindAck
	kindNack
)

// ackEvent is what one request changed, reported after t.mu is released.
type ackEvent struct {
	kind ackKind
	// recovered: an ACK ending a NACK; nackingStarted: a NACK starting
	// one. Both are false for types past maxTypesPerNode. repeat: a NACK
	// identical (version and error) to the one before it (for ECDS: to
	// any one of the same version). stillNacked: an ECDS ACK of the
	// NACKed version, which does not end the NACK. resend: an ECDS NACK
	// to answer with a re-send of the same version.
	recovered, nackingStarted, repeat, stillNacked, resend bool
	// found: the nonce named a response the stream still remembers.
	found bool
	// evicted lists the type URLs an evicted node was still NACKing.
	evicted                         []string
	node, typeURL                   string
	version, nonce, accepted, error string
}

// Request classifies a discovery request received on a stream: a request
// carrying an error detail NACKs the response named by its nonce, one
// with a nonce and no error ACKs it, and an initial request (no nonce) is
// neither.
//
// For a state-of-the-world NACK of a response the stream still remembers,
// it returns the rejected version and hold true: the caller should present
// that version to the cache as the request's version_info (see
// Callbacks.OnStreamRequest), so the cache holds the watch until the next
// snapshot instead of re-sending the rejected one at once.
//
// ECDS is the exception: Envoy applies an ECDS response's resources one by
// one and stops at the first it rejects, so the plugins after it were not
// updated. Re-sending the same version makes Envoy skip the rejected one
// (it already has its hash) and apply the rest, so an ECDS NACK is
// answered with a re-send (hold false), at most maxECDSResends times per
// version and stream; past that the watch is held like any other type.
//
// Every NACK, held or not, returns the rejected version ("" if unknown).
func (t *AckTracker) Request(id int64, delta bool, req Request) (rejected string, hold bool) {
	if t == nil {
		return "", false
	}
	ev := t.request(id, delta, req)
	for _, typeURL := range ev.evicted {
		t.notifyNacking(typeURL, false)
	}
	switch ev.kind {
	case kindNack:
		hold = !delta && ev.found && !ev.resend
		// Envoy NACKs the same version again only if it is sent again
		// (a reconnect, or an unknown nonce): only the first of a run is
		// an error.
		level := slog.LevelError
		if ev.repeat {
			level = slog.LevelDebug
		}
		t.logger.Log(context.Background(), level, "envoy rejected xds config (NACK)",
			"node", ev.node, "type", ev.typeURL, "rejected_version", ev.version,
			"nonce", ev.nonce, "accepted_version", ev.accepted, "error", ev.error,
			"held_until_next_snapshot", hold, "resent", ev.resend)
		if t.observer != nil {
			t.observer.XDSNack(ev.typeURL)
		}
		if ev.nackingStarted {
			t.notifyNacking(ev.typeURL, true)
		}
		return ev.version, hold
	case kindAck:
		switch {
		case ev.recovered:
			t.logger.Info("envoy accepted xds config after NACK",
				"node", ev.node, "type", ev.typeURL, "version", ev.version, "nonce", ev.nonce)
			t.notifyNacking(ev.typeURL, false)
		case ev.stillNacked:
			t.logger.Debug("envoy acked the version it rejected; the rejected resource is still not applied",
				"node", ev.node, "type", ev.typeURL, "version", ev.version, "nonce", ev.nonce)
		default:
			t.logger.Debug("envoy acked xds config",
				"node", ev.node, "type", ev.typeURL, "version", ev.version, "nonce", ev.nonce)
		}
		if t.observer != nil {
			t.observer.XDSAck(ev.typeURL)
		}
	}
	return "", false
}

func (t *AckTracker) notifyNacking(typeURL string, nacking bool) {
	if t.observer != nil {
		t.observer.XDSNacking(typeURL, nacking)
	}
}

func (t *AckTracker) request(id int64, delta bool, req Request) ackEvent {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	s := t.stream(id, delta)

	var ev ackEvent
	if req.HasNode && !s.hasNode {
		s.node, s.hasNode = truncate(req.NodeID, maxNodeIDLen), true
	}
	if !req.Nack && req.ResponseNonce == "" {
		if s.hasNode && !s.attached {
			ev.evicted = t.attach(s, now)
		}
		return ev // initial request: neither ACK nor NACK
	}

	typeURL := req.TypeURL
	if typeURL == "" {
		typeURL = s.typeURL
	}
	version, found := "", false
	for _, r := range s.sent[typeURL] {
		if r.nonce == req.ResponseNonce {
			version, found = r.version, true
		}
	}

	// A stream whose requests never named a node is tracked as node "".
	s.hasNode = true
	if !s.attached {
		ev.evicted = t.attach(s, now)
	}
	n := t.nodes[s.node]
	n.lastSeen = now
	st, tracked := n.types[typeURL]
	if !tracked {
		st = &AckState{Node: s.node, TypeURL: typeURL}
		if len(n.types) < maxTypesPerNode {
			n.types[typeURL], tracked = st, true
		}
		// Past the bound the request is still logged and counted, just
		// not tracked per type.
	}

	ev.node, ev.typeURL, ev.nonce, ev.found = s.node, typeURL, req.ResponseNonce, found
	ecds := typeURL == resourcev3.ExtensionConfigType
	if req.Nack {
		ev.kind, ev.version, ev.accepted = kindNack, version, req.VersionInfo
		ev.error = truncate(req.ErrorDetail, maxErrorLen)
		ev.nackingStarted = tracked && !st.Nacked
		sameVersion := tracked && st.Nacked && st.NackedVersion == version
		if ecds && !delta && found {
			r := s.resends[typeURL]
			if r.version != version {
				r = resendCount{version: version}
			}
			r.n++
			s.resends[typeURL] = r
			ev.resend = r.n <= maxECDSResends
		}
		errorText := ev.error
		switch {
		case ecds && tracked && sameVersion && version != "":
			errs := n.nackErrors[typeURL]
			ev.repeat = slices.Contains(errs, ev.error)
			if !ev.repeat && len(errs) < maxNackErrors {
				errs = append(errs, ev.error)
				n.nackErrors[typeURL] = errs
			}
			errorText = truncate(strings.Join(errs, "; "), maxErrorLen)
		case ecds && tracked:
			n.nackErrors[typeURL] = []string{ev.error}
		default:
			ev.repeat = sameVersion && st.NackError == ev.error
		}
		st.NackedVersion, st.NackNonce, st.NackError, st.NackedAt = version, req.ResponseNonce, errorText, now
		st.Nacked = true
		return ev
	}
	// An ACK's version info is the accepted version; delta requests carry
	// none, so fall back to the version the nonce was sent with.
	if req.VersionInfo != "" || !found {
		version = req.VersionInfo
	}
	ev.kind, ev.version = kindAck, version
	// An ECDS ACK of the version this node NACKed (a re-send, or after a
	// reconnect) does not mean the rejected resource was applied.
	ev.stillNacked = ecds && st.Nacked && version != "" && version == st.NackedVersion
	ev.recovered = st.Nacked && !ev.stillNacked
	st.AckedVersion, st.AckedAt = version, now
	if !ev.stillNacked {
		st.Nacked = false
		delete(n.nackErrors, typeURL)
	}
	return ev
}

// attach counts s as an open stream of its node, creating (and if needed
// evicting another node to make room for) the node's state. It returns
// the type URLs an evicted node was still NACKing. Callers hold t.mu.
func (t *AckTracker) attach(s *ackStream, now time.Time) []string {
	s.attached = true
	if n := t.nodes[s.node]; n != nil {
		n.openStreams++
		n.lastSeen = now
		return nil
	}
	var evicted []string
	if len(t.nodes) >= maxTrackedNodes {
		evicted = t.evictOne()
	}
	t.nodes[s.node] = &ackNode{openStreams: 1, lastSeen: now, types: map[string]*AckState{}, nackErrors: map[string][]string{}}
	return evicted
}

// evictOne drops the least recently seen node, preferring nodes without
// an open stream; ties break on the node ID so eviction is deterministic.
// Callers hold t.mu.
func (t *AckTracker) evictOne() []string {
	var victim string
	var vn *ackNode
	for id, n := range t.nodes {
		if vn == nil || evictBefore(id, n, victim, vn) {
			victim, vn = id, n
		}
	}
	if vn == nil {
		return nil
	}
	delete(t.nodes, victim)
	// Streams of the evicted node re-attach (recreating it) on their
	// next request.
	for _, s := range t.streams {
		if s.attached && s.node == victim {
			s.attached = false
		}
	}
	var nacking []string
	for typeURL, st := range vn.types {
		if st.Nacked {
			nacking = append(nacking, typeURL)
		}
	}
	sort.Strings(nacking)
	return nacking
}

func evictBefore(id string, n *ackNode, victim string, vn *ackNode) bool {
	if (n.openStreams > 0) != (vn.openStreams > 0) {
		return n.openStreams == 0
	}
	if !n.lastSeen.Equal(vn.lastSeen) {
		return n.lastSeen.Before(vn.lastSeen)
	}
	return id < victim
}

// States returns a copy of every tracked (node, type) state, sorted by
// node ID and then type URL.
func (t *AckTracker) States() []AckState {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []AckState
	for _, n := range t.nodes {
		for _, st := range n.types {
			s := *st
			s.Connected = n.openStreams > 0
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Node != out[j].Node {
			return out[i].Node < out[j].Node
		}
		return out[i].TypeURL < out[j].TypeURL
	})
	return out
}

// truncate cuts s to at most n bytes (on a UTF-8 boundary), marking the
// cut.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
