package xds

import (
	"context"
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

// Callbacks implements the go-control-plane server callbacks, reporting
// stream lifecycles to a StreamObserver. Install it with
// NewServerWithCallbacks. A nil observer makes every callback a no-op.
type Callbacks struct {
	observer StreamObserver

	mu sync.Mutex
	// sotw and delta map an open stream's ID to the type URL it was
	// opened with (OnStreamClosed only carries the ID). The state-of-the-
	// world and delta servers number their streams independently, so they
	// get separate maps.
	sotw  map[int64]string
	delta map[int64]string
}

var _ serverv3.Callbacks = (*Callbacks)(nil)

// NewCallbacks returns server callbacks reporting to observer.
func NewCallbacks(observer StreamObserver) *Callbacks {
	return &Callbacks{observer: observer, sotw: map[int64]string{}, delta: map[int64]string{}}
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
	if c == nil || c.observer == nil {
		return
	}
	c.mu.Lock()
	c.streams(delta)[id] = typeURL
	c.mu.Unlock()
	c.observer.XDSStreamOpened(typeURL, delta)
}

func (c *Callbacks) closed(id int64, delta bool) {
	if c == nil || c.observer == nil {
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
// Envoy sends. It currently does nothing.
//
// ACK/NACK accounting (backlog item 8) hooks in here: req.ErrorDetail != nil
// is a NACK of req.TypeUrl at req.ResponseNonce; otherwise a request with a
// non-empty ResponseNonce ACKs that response.
func (c *Callbacks) OnStreamRequest(int64, *discoverygrpc.DiscoveryRequest) error {
	return nil
}

// OnStreamResponse is called for every state-of-the-world response sent.
func (c *Callbacks) OnStreamResponse(context.Context, int64, *discoverygrpc.DiscoveryRequest, *discoverygrpc.DiscoveryResponse) {
}

// OnStreamDeltaRequest is called for every DeltaDiscoveryRequest Envoy
// sends. It currently does nothing.
//
// ACK/NACK accounting (backlog item 8) hooks in here: req.ErrorDetail != nil
// is a NACK, exactly as in OnStreamRequest.
func (c *Callbacks) OnStreamDeltaRequest(int64, *discoverygrpc.DeltaDiscoveryRequest) error {
	return nil
}

// OnStreamDeltaResponse is called for every delta response sent.
func (c *Callbacks) OnStreamDeltaResponse(int64, *discoverygrpc.DeltaDiscoveryRequest, *discoverygrpc.DeltaDiscoveryResponse) {
}

// OnFetchRequest is called for every REST fetch request (not served here).
func (c *Callbacks) OnFetchRequest(context.Context, *discoverygrpc.DiscoveryRequest) error {
	return nil
}

// OnFetchResponse is called for every REST fetch response.
func (c *Callbacks) OnFetchResponse(*discoverygrpc.DiscoveryRequest, *discoverygrpc.DiscoveryResponse) {
}
