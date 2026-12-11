package xds

import (
	"context"
	"log/slog"
	"sync"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoverygrpc "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	serverv3 "github.com/envoyproxy/go-control-plane/pkg/server/v3"
)

// StreamObserver is told about every xDS stream Envoy opens and closes.
// typeURL is the type the stream was opened for ("" for an aggregated ADS
// stream); delta reports an incremental (delta xDS) stream. *metrics.Metrics
// implements it.
type StreamObserver interface {
	XDSStreamOpened(typeURL string, delta bool)
	XDSStreamClosed(typeURL string, delta bool)
}

// Callbacks implements the go-control-plane server callbacks: it reports
// stream lifecycles to an optional StreamObserver and feeds every request
// and response to an AckTracker, which detects (and logs) Envoy's ACKs
// and NACKs. Install it with NewServerWithCallbacks. A nil *Callbacks
// ignores everything.
type Callbacks struct {
	observer StreamObserver
	acks     *AckTracker

	mu sync.Mutex
	// sotw and delta map an open stream's ID to the type URL it was
	// opened with (OnStreamClosed only carries the ID). The state-of-the-
	// world and delta servers number their streams independently, so they
	// get separate maps.
	sotw  map[int64]string
	delta map[int64]string
}

var _ serverv3.Callbacks = (*Callbacks)(nil)

// NewCallbacks returns server callbacks reporting stream lifecycles to
// streams and ACKs/NACKs to acks (either may be nil), logging NACKs to
// logger.
func NewCallbacks(logger *slog.Logger, streams StreamObserver, acks AckObserver) *Callbacks {
	return &Callbacks{
		observer: streams,
		acks:     NewAckTracker(logger, acks),
		sotw:     map[int64]string{},
		delta:    map[int64]string{},
	}
}

// AckStates returns the per-node, per-type ACK/NACK state, sorted by node
// and type (see AckTracker.States).
func (c *Callbacks) AckStates() []AckState {
	if c == nil {
		return nil
	}
	return c.acks.States()
}

// streams returns the open-stream map for sotw or delta streams. Callers
// hold c.mu.
func (c *Callbacks) streams(delta bool) map[int64]string {
	if delta {
		return c.delta
	}
	return c.sotw
}

func (c *Callbacks) opened(id int64, typeURL string, delta bool) {
	if c == nil {
		return
	}
	c.acks.StreamOpened(id, delta, typeURL)
	if c.observer == nil {
		return
	}
	c.mu.Lock()
	c.streams(delta)[id] = typeURL
	c.mu.Unlock()
	c.observer.XDSStreamOpened(typeURL, delta)
}

func (c *Callbacks) closed(id int64, delta bool) {
	if c == nil {
		return
	}
	c.acks.StreamClosed(id, delta)
	if c.observer == nil {
		return
	}
	c.mu.Lock()
	streams := c.streams(delta)
	typeURL, ok := streams[id]
	delete(streams, id)
	c.mu.Unlock()
	if ok {
		c.observer.XDSStreamClosed(typeURL, delta)
	}
}

// OnStreamOpen is called when a state-of-the-world stream opens.
func (c *Callbacks) OnStreamOpen(_ context.Context, id int64, typeURL string) error {
	c.opened(id, typeURL, false)
	return nil
}

// OnStreamClosed is called when a state-of-the-world stream closes.
func (c *Callbacks) OnStreamClosed(id int64, _ *corev3.Node) {
	c.closed(id, false)
}

// OnDeltaStreamOpen is called when a delta stream opens.
func (c *Callbacks) OnDeltaStreamOpen(_ context.Context, id int64, typeURL string) error {
	c.opened(id, typeURL, true)
	return nil
}

// OnDeltaStreamClosed is called when a delta stream closes.
func (c *Callbacks) OnDeltaStreamClosed(id int64, _ *corev3.Node) {
	c.closed(id, true)
}

// OnStreamRequest is called for every state-of-the-world DiscoveryRequest
// Envoy sends, before the server hands it to the cache: one with an error
// detail NACKs the response named by its nonce, one with just a nonce ACKs
// it.
//
// A NACK carries the last *accepted* version, which differs from the
// snapshot's, so the snapshot cache would re-send the rejected snapshot at
// once and Envoy would NACK it again, in a tight loop. A NACK of a known
// response therefore has its version_info rewritten to the rejected
// version (after the tracker recorded the original): the cache then holds
// the watch until the next snapshot is published, and still answers at
// once if the snapshot already moved on. Envoy keeps serving its last
// accepted config of that type meanwhile.
func (c *Callbacks) OnStreamRequest(id int64, req *discoverygrpc.DiscoveryRequest) error {
	if c == nil {
		return nil
	}
	rejected, hold := c.acks.Request(id, false, Request{
		NodeID:        req.GetNode().GetId(),
		HasNode:       req.GetNode() != nil,
		TypeURL:       req.GetTypeUrl(),
		VersionInfo:   req.GetVersionInfo(),
		ResponseNonce: req.GetResponseNonce(),
		ErrorDetail:   req.GetErrorDetail().GetMessage(),
		Nack:          req.GetErrorDetail() != nil,
	})
	if hold {
		req.VersionInfo = rejected
	}
	return nil
}

// OnStreamResponse is called for every state-of-the-world response, just
// before it is sent.
func (c *Callbacks) OnStreamResponse(_ context.Context, id int64, _ *discoverygrpc.DiscoveryRequest, resp *discoverygrpc.DiscoveryResponse) {
	if c == nil {
		return
	}
	c.acks.Sent(id, false, resp.GetTypeUrl(), resp.GetNonce(), resp.GetVersionInfo())
}

// OnStreamDeltaRequest is called for every DeltaDiscoveryRequest Envoy
// sends, classified exactly as in OnStreamRequest. Delta requests need no
// rewrite: the delta server records what it sent as delivered, so a NACK
// finds nothing new to send and the cache holds the watch on its own.
func (c *Callbacks) OnStreamDeltaRequest(id int64, req *discoverygrpc.DeltaDiscoveryRequest) error {
	if c == nil {
		return nil
	}
	c.acks.Request(id, true, Request{
		NodeID:        req.GetNode().GetId(),
		HasNode:       req.GetNode() != nil,
		TypeURL:       req.GetTypeUrl(),
		ResponseNonce: req.GetResponseNonce(),
		ErrorDetail:   req.GetErrorDetail().GetMessage(),
		Nack:          req.GetErrorDetail() != nil,
	})
	return nil
}

// OnStreamDeltaResponse is called for every delta response, just before it
// is sent.
func (c *Callbacks) OnStreamDeltaResponse(id int64, _ *discoverygrpc.DeltaDiscoveryRequest, resp *discoverygrpc.DeltaDiscoveryResponse) {
	if c == nil {
		return
	}
	c.acks.Sent(id, true, resp.GetTypeUrl(), resp.GetNonce(), resp.GetSystemVersionInfo())
}

// OnFetchRequest is called for every REST fetch request (not served here).
func (c *Callbacks) OnFetchRequest(context.Context, *discoverygrpc.DiscoveryRequest) error {
	return nil
}

// OnFetchResponse is called for every REST fetch response.
func (c *Callbacks) OnFetchResponse(*discoverygrpc.DiscoveryRequest, *discoverygrpc.DiscoveryResponse) {
}
