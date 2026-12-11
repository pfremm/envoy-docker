package xds

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoverygrpc "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
)

// fakeAckObserver records AckObserver calls.
type fakeAckObserver struct {
	mu      sync.Mutex
	acks    map[string]int
	nacks   map[string]int
	nacking map[string]int
}

func newFakeAckObserver() *fakeAckObserver {
	return &fakeAckObserver{acks: map[string]int{}, nacks: map[string]int{}, nacking: map[string]int{}}
}

func (o *fakeAckObserver) XDSAck(typeURL string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.acks[typeURL]++
}

func (o *fakeAckObserver) XDSNack(typeURL string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.nacks[typeURL]++
}

func (o *fakeAckObserver) XDSNacking(typeURL string, nacking bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if nacking {
		o.nacking[typeURL]++
	} else {
		o.nacking[typeURL]--
	}
}

// syncBuffer is a bytes.Buffer safe for the concurrent writes of a logger
// shared with the gRPC server goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// newTestTracker returns a tracker logging at debug level to the returned
// buffer, with a fake observer and a clock advancing one second per call.
func newTestTracker() (*AckTracker, *fakeAckObserver, *syncBuffer) {
	buf := &syncBuffer{}
	obs := newFakeAckObserver()
	t := NewAckTracker(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})), obs)
	clock := time.Unix(1_700_000_000, 0)
	t.now = func() time.Time {
		clock = clock.Add(time.Second)
		return clock
	}
	return t, obs, buf
}

func state(t *testing.T, tr *AckTracker, node, typeURL string) AckState {
	t.Helper()
	for _, s := range tr.States() {
		if s.Node == node && s.TypeURL == typeURL {
			return s
		}
	}
	t.Fatalf("no state for %s/%s in %+v", node, typeURL, tr.States())
	return AckState{}
}

func TestAckTrackerInitialRequestIsNeither(t *testing.T) {
	tr, obs, buf := newTestTracker()
	tr.StreamOpened(1, false, "")
	tr.Request(1, false, Request{NodeID: "envoy-1", HasNode: true, TypeURL: resourcev3.ClusterType})
	if got := tr.States(); len(got) != 0 {
		t.Fatalf("states after initial request = %+v, want none", got)
	}
	if len(obs.acks)+len(obs.nacks) != 0 {
		t.Fatalf("observer saw acks %v nacks %v, want none", obs.acks, obs.nacks)
	}
	if buf.String() != "" {
		t.Fatalf("initial request logged:\n%s", buf)
	}
}

func TestAckTrackerAck(t *testing.T) {
	tr, obs, buf := newTestTracker()
	tr.StreamOpened(1, false, "")
	tr.Request(1, false, Request{NodeID: "envoy-1", HasNode: true, TypeURL: resourcev3.ClusterType})
	tr.Sent(1, false, resourcev3.ClusterType, "1", "v1")
	tr.Request(1, false, Request{TypeURL: resourcev3.ClusterType, VersionInfo: "v1", ResponseNonce: "1"})

	st := state(t, tr, "envoy-1", resourcev3.ClusterType)
	if st.AckedVersion != "v1" || st.AckedAt.IsZero() || st.Nacked || !st.NackedAt.IsZero() || !st.Connected {
		t.Fatalf("state = %+v", st)
	}
	if obs.acks[resourcev3.ClusterType] != 1 || len(obs.nacks) != 0 {
		t.Fatalf("acks %v nacks %v", obs.acks, obs.nacks)
	}
	if !strings.Contains(buf.String(), "level=DEBUG") || strings.Contains(buf.String(), "level=INFO") {
		t.Fatalf("a plain ACK must log at debug only:\n%s", buf)
	}
}

func TestAckTrackerNackReportsRejectedVersionAndRecovers(t *testing.T) {
	tr, obs, buf := newTestTracker()
	tr.StreamOpened(1, false, "")
	tr.Request(1, false, Request{NodeID: "envoy-1", HasNode: true, TypeURL: resourcev3.ListenerType})
	tr.Sent(1, false, resourcev3.ListenerType, "1", "v1")
	tr.Request(1, false, Request{TypeURL: resourcev3.ListenerType, VersionInfo: "v1", ResponseNonce: "1"})
	tr.Sent(1, false, resourcev3.ListenerType, "2", "v2")
	// A SotW NACK carries the last *accepted* version: the rejected one
	// must come from the nonce map.
	tr.Request(1, false, Request{TypeURL: resourcev3.ListenerType, VersionInfo: "v1", ResponseNonce: "2",
		Nack: true, ErrorDetail: "Proto constraint validation failed"})

	st := state(t, tr, "envoy-1", resourcev3.ListenerType)
	if !st.Nacked || st.NackedVersion != "v2" || st.NackNonce != "2" || st.NackError != "Proto constraint validation failed" ||
		st.AckedVersion != "v1" || st.NackedAt.IsZero() {
		t.Fatalf("state after NACK = %+v", st)
	}
	if obs.nacks[resourcev3.ListenerType] != 1 || obs.nacking[resourcev3.ListenerType] != 1 {
		t.Fatalf("nacks %v nacking %v", obs.nacks, obs.nacking)
	}
	log := buf.String()
	for _, want := range []string{"level=ERROR", "NACK", "node=envoy-1", "rejected_version=v2", "nonce=2", "accepted_version=v1", "Proto constraint validation failed"} {
		if !strings.Contains(log, want) {
			t.Errorf("NACK log missing %q:\n%s", want, log)
		}
	}

	// The server re-sends the rejected version at once and Envoy NACKs
	// it again: counted, but logged at debug only.
	tr.Sent(1, false, resourcev3.ListenerType, "3", "v2")
	tr.Request(1, false, Request{TypeURL: resourcev3.ListenerType, VersionInfo: "v1", ResponseNonce: "3",
		Nack: true, ErrorDetail: "Proto constraint validation failed"})
	if n := strings.Count(buf.String(), "level=ERROR"); n != 1 {
		t.Fatalf("repeated identical NACK logged at error (%d error lines):\n%s", n, buf)
	}
	if obs.nacks[resourcev3.ListenerType] != 2 {
		t.Fatalf("repeated NACK not counted: %v", obs.nacks)
	}

	// A NACK of another version does not count the node twice, and logs
	// at error again.
	tr.Sent(1, false, resourcev3.ListenerType, "4", "v3")
	tr.Request(1, false, Request{TypeURL: resourcev3.ListenerType, VersionInfo: "v1", ResponseNonce: "4", Nack: true, ErrorDetail: "again"})
	if obs.nacks[resourcev3.ListenerType] != 3 || obs.nacking[resourcev3.ListenerType] != 1 {
		t.Fatalf("after second NACK: nacks %v nacking %v", obs.nacks, obs.nacking)
	}
	if n := strings.Count(buf.String(), "level=ERROR"); n != 2 {
		t.Fatalf("NACK of a new version: %d error lines, want 2:\n%s", n, buf)
	}

	// Recovery: the next ACK clears the NACKed state, keeps the last NACK.
	tr.Sent(1, false, resourcev3.ListenerType, "4", "v4")
	tr.Request(1, false, Request{TypeURL: resourcev3.ListenerType, VersionInfo: "v4", ResponseNonce: "4"})
	st = state(t, tr, "envoy-1", resourcev3.ListenerType)
	if st.Nacked || st.AckedVersion != "v4" || st.NackedVersion != "v3" || st.NackError != "again" {
		t.Fatalf("state after recovery = %+v", st)
	}
	if obs.nacking[resourcev3.ListenerType] != 0 {
		t.Fatalf("nacking after recovery = %v, want 0", obs.nacking)
	}
	if !strings.Contains(buf.String(), `level=INFO msg="envoy accepted xds config after NACK"`) {
		t.Fatalf("recovery not logged at info:\n%s", buf)
	}
}

func TestAckTrackerNackOfUnknownNonce(t *testing.T) {
	tr, _, _ := newTestTracker()
	tr.StreamOpened(1, false, "")
	tr.Request(1, false, Request{NodeID: "n", HasNode: true, TypeURL: resourcev3.RouteType, VersionInfo: "v1", ResponseNonce: "99", Nack: true})
	st := state(t, tr, "n", resourcev3.RouteType)
	if !st.Nacked || st.NackedVersion != "" || st.NackNonce != "99" {
		t.Fatalf("state = %+v", st)
	}
}

func TestAckTrackerBoundsSentPerType(t *testing.T) {
	tr, _, _ := newTestTracker()
	tr.StreamOpened(1, false, "")
	for i := 1; i <= 10; i++ {
		tr.Sent(1, false, resourcev3.ClusterType, fmt.Sprint(i), fmt.Sprintf("v%d", i))
	}
	if got := len(tr.streams[ackStreamKey{1, false}].sent[resourcev3.ClusterType]); got != maxSentPerType {
		t.Fatalf("remembered %d responses, want %d", got, maxSentPerType)
	}
	tr.Request(1, false, Request{NodeID: "n", HasNode: true, TypeURL: resourcev3.ClusterType, ResponseNonce: "10", Nack: true})
	if st := state(t, tr, "n", resourcev3.ClusterType); st.NackedVersion != "v10" {
		t.Fatalf("rejected version = %q, want v10", st.NackedVersion)
	}
}

func TestAckTrackerDelta(t *testing.T) {
	tr, obs, _ := newTestTracker()
	tr.StreamOpened(7, true, "")
	tr.Request(7, true, Request{NodeID: "d", HasNode: true, TypeURL: resourcev3.ClusterType})
	tr.Sent(7, true, resourcev3.ClusterType, "1", "sys1")
	// Delta ACKs carry no version: it comes from the nonce.
	tr.Request(7, true, Request{TypeURL: resourcev3.ClusterType, ResponseNonce: "1"})
	if st := state(t, tr, "d", resourcev3.ClusterType); st.AckedVersion != "sys1" || st.Nacked {
		t.Fatalf("state after delta ACK = %+v", st)
	}
	tr.Sent(7, true, resourcev3.ClusterType, "2", "sys2")
	tr.Request(7, true, Request{TypeURL: resourcev3.ClusterType, ResponseNonce: "2", Nack: true, ErrorDetail: "bad"})
	if st := state(t, tr, "d", resourcev3.ClusterType); !st.Nacked || st.NackedVersion != "sys2" {
		t.Fatalf("state after delta NACK = %+v", st)
	}
	// Delta and SotW streams number independently: a SotW stream 7 is a
	// different stream.
	tr.StreamOpened(7, false, "")
	tr.Request(7, false, Request{NodeID: "s", HasNode: true, TypeURL: resourcev3.ClusterType, ResponseNonce: "2", VersionInfo: "x"})
	if st := state(t, tr, "s", resourcev3.ClusterType); st.AckedVersion != "x" {
		t.Fatalf("sotw stream state = %+v", st)
	}
	if obs.acks[resourcev3.ClusterType] != 2 || obs.nacks[resourcev3.ClusterType] != 1 {
		t.Fatalf("acks %v nacks %v", obs.acks, obs.nacks)
	}
}

func TestAckTrackerRemembersNodeAndStreamType(t *testing.T) {
	tr, _, _ := newTestTracker()
	// A non-ADS stream: the type comes from the stream when a request
	// omits it; the node from the stream's first request.
	tr.StreamOpened(1, false, resourcev3.EndpointType)
	tr.Request(1, false, Request{NodeID: "first", HasNode: true})
	tr.Sent(1, false, "", "1", "v1")
	tr.Request(1, false, Request{ResponseNonce: "1", VersionInfo: "v1"})
	// A later Node is ignored: the stream belongs to its first node.
	tr.Request(1, false, Request{NodeID: "other", HasNode: true, ResponseNonce: "1", VersionInfo: "v1"})
	got := tr.States()
	if len(got) != 1 || got[0].Node != "first" || got[0].TypeURL != resourcev3.EndpointType || got[0].AckedVersion != "v1" {
		t.Fatalf("states = %+v", got)
	}
}

func TestAckTrackerStreamCloseKeepsNodeState(t *testing.T) {
	tr, _, _ := newTestTracker()
	tr.StreamOpened(1, false, "")
	tr.Request(1, false, Request{NodeID: "n", HasNode: true, TypeURL: resourcev3.ClusterType})
	tr.Sent(1, false, resourcev3.ClusterType, "1", "v1")
	tr.Request(1, false, Request{TypeURL: resourcev3.ClusterType, ResponseNonce: "1", Nack: true, ErrorDetail: "e"})
	tr.StreamClosed(1, false)

	if len(tr.streams) != 0 {
		t.Fatalf("stream state not dropped on close: %+v", tr.streams)
	}
	st := state(t, tr, "n", resourcev3.ClusterType)
	if st.Connected || !st.Nacked {
		t.Fatalf("state after close = %+v", st)
	}

	// The reconnected node keeps its history and is connected again.
	tr.StreamOpened(2, false, "")
	tr.Request(2, false, Request{NodeID: "n", HasNode: true, TypeURL: resourcev3.ClusterType})
	if st := state(t, tr, "n", resourcev3.ClusterType); !st.Connected || !st.Nacked || st.NackError != "e" {
		t.Fatalf("state after reconnect = %+v", st)
	}
	tr.StreamClosed(2, false)
	tr.StreamClosed(2, false) // a double close is harmless
	if n := tr.nodes["n"]; n.openStreams != 0 {
		t.Fatalf("openStreams = %d, want 0", n.openStreams)
	}
}

func TestAckTrackerEvictsDisconnectedNodesFirst(t *testing.T) {
	tr, obs, _ := newTestTracker()
	// Node "a" connects first (oldest) and stays connected; "b" NACKs,
	// then disconnects.
	tr.StreamOpened(1, false, "")
	tr.Request(1, false, Request{NodeID: "a", HasNode: true, TypeURL: resourcev3.ClusterType, ResponseNonce: "1"})
	tr.StreamOpened(2, false, "")
	tr.Request(2, false, Request{NodeID: "b", HasNode: true, TypeURL: resourcev3.ClusterType, ResponseNonce: "1", Nack: true})
	tr.StreamClosed(2, false)
	for i := 0; i < maxTrackedNodes-2; i++ {
		id := int64(100 + i)
		tr.StreamOpened(id, false, "")
		tr.Request(id, false, Request{NodeID: fmt.Sprintf("n%02d", i), HasNode: true, TypeURL: resourcev3.ClusterType, ResponseNonce: "1"})
	}
	if len(tr.nodes) != maxTrackedNodes || obs.nacking[resourcev3.ClusterType] != 1 {
		t.Fatalf("nodes = %d, nacking = %v", len(tr.nodes), obs.nacking)
	}

	// One more node evicts "b" (disconnected) rather than the older "a",
	// and the NACKed gauge forgets it.
	tr.StreamOpened(999, false, "")
	tr.Request(999, false, Request{NodeID: "new", HasNode: true, TypeURL: resourcev3.ClusterType})
	if len(tr.nodes) != maxTrackedNodes {
		t.Fatalf("nodes = %d, want %d", len(tr.nodes), maxTrackedNodes)
	}
	if _, ok := tr.nodes["b"]; ok {
		t.Fatal("disconnected node b not evicted")
	}
	if _, ok := tr.nodes["a"]; !ok {
		t.Fatal("connected node a evicted")
	}
	if obs.nacking[resourcev3.ClusterType] != 0 {
		t.Fatalf("nacking after evicting b = %v, want 0", obs.nacking)
	}

	// With every node connected, the least recently seen one ("a") goes,
	// and its stream re-attaches on its next request.
	tr.StreamOpened(1000, false, "")
	tr.Request(1000, false, Request{NodeID: "newer", HasNode: true})
	if _, ok := tr.nodes["a"]; ok {
		t.Fatal("least recently seen node a not evicted")
	}
	tr.Request(1, false, Request{TypeURL: resourcev3.ClusterType, ResponseNonce: "2"})
	if n := tr.nodes["a"]; n == nil || n.openStreams != 1 {
		t.Fatalf("node a not re-attached: %+v", n)
	}
	if len(tr.nodes) != maxTrackedNodes {
		t.Fatalf("nodes = %d, want %d", len(tr.nodes), maxTrackedNodes)
	}
}

func TestAckTrackerBoundsTypesPerNode(t *testing.T) {
	tr, obs, _ := newTestTracker()
	tr.StreamOpened(1, false, "")
	for i := 0; i < maxTypesPerNode+5; i++ {
		tr.Request(1, false, Request{NodeID: "n", HasNode: true, TypeURL: fmt.Sprintf("type.example/%02d", i), ResponseNonce: "1", Nack: true})
	}
	if got := len(tr.States()); got != maxTypesPerNode {
		t.Fatalf("tracked types = %d, want %d", got, maxTypesPerNode)
	}
	total := 0
	for _, n := range obs.nacking {
		total += n
	}
	if total != maxTypesPerNode {
		t.Fatalf("nacking total = %d, want %d (untracked types must not move the gauge)", total, maxTypesPerNode)
	}
}

func TestAckTrackerTruncatesClientStrings(t *testing.T) {
	tr, _, _ := newTestTracker()
	tr.StreamOpened(1, false, "")
	long := strings.Repeat("é", maxErrorLen)
	tr.Request(1, false, Request{NodeID: strings.Repeat("x", 1000), HasNode: true, TypeURL: resourcev3.ClusterType, ResponseNonce: "1", Nack: true, ErrorDetail: long})
	st := tr.States()[0]
	if len(st.Node) > maxNodeIDLen+len("…") || len(st.NackError) > maxErrorLen+len("…") {
		t.Fatalf("not truncated: node %d bytes, error %d bytes", len(st.Node), len(st.NackError))
	}
	if !strings.HasSuffix(st.NackError, "é…") {
		t.Fatalf("truncated error does not end on a rune boundary: %q", st.NackError[len(st.NackError)-8:])
	}
}

func TestAckTrackerStatesSorted(t *testing.T) {
	tr, _, _ := newTestTracker()
	for i, node := range []string{"zeta", "alpha", "mid"} {
		id := int64(i + 1)
		tr.StreamOpened(id, false, "")
		for _, typ := range []string{resourcev3.RouteType, resourcev3.ClusterType, resourcev3.ListenerType} {
			tr.Request(id, false, Request{NodeID: node, HasNode: true, TypeURL: typ, ResponseNonce: "1"})
		}
	}
	var got []string
	for _, s := range tr.States() {
		got = append(got, s.Node+" "+s.TypeURL)
	}
	var want []string
	for _, node := range []string{"alpha", "mid", "zeta"} {
		for _, typ := range []string{resourcev3.ClusterType, resourcev3.ListenerType, resourcev3.RouteType} {
			want = append(want, node+" "+typ)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
}

func TestAckTrackerNilSafe(t *testing.T) {
	var tr *AckTracker
	tr.StreamOpened(1, false, "")
	tr.Sent(1, false, "", "1", "v")
	tr.Request(1, false, Request{ResponseNonce: "1", Nack: true})
	tr.StreamClosed(1, false)
	if tr.States() != nil {
		t.Fatal("nil tracker has states")
	}
	var c *Callbacks
	c.OnStreamResponse(context.Background(), 1, nil, &discoverygrpc.DiscoveryResponse{Nonce: "1"})
	c.OnStreamDeltaResponse(1, nil, &discoverygrpc.DeltaDiscoveryResponse{Nonce: "1"})
	if c.AckStates() != nil {
		t.Fatal("nil callbacks have states")
	}
	// A tracker without observer or logger still tracks.
	tr = NewAckTracker(nil, nil)
	tr.Request(1, false, Request{NodeID: "n", HasNode: true, TypeURL: resourcev3.ClusterType, ResponseNonce: "1", Nack: true})
	if len(tr.States()) != 1 {
		t.Fatal("tracker without observer did not track")
	}
}

func TestAckTrackerConcurrent(t *testing.T) {
	tr, _, _ := newTestTracker()
	var wg sync.WaitGroup
	for s := 0; s < 8; s++ {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			tr.StreamOpened(id, false, "")
			tr.Request(id, false, Request{NodeID: fmt.Sprint("n", id), HasNode: true, TypeURL: resourcev3.ClusterType})
			for i := 1; i <= 50; i++ {
				nonce := fmt.Sprint(i)
				tr.Sent(id, false, resourcev3.ClusterType, nonce, "v"+nonce)
				tr.Request(id, false, Request{TypeURL: resourcev3.ClusterType, ResponseNonce: nonce, Nack: i%2 == 0})
				_ = tr.States()
			}
			tr.StreamClosed(id, false)
		}(int64(s))
	}
	wg.Wait()
	if got := len(tr.States()); got != 8 {
		t.Fatalf("states = %d, want 8", got)
	}
}

// TestCallbacksDetectNackEndToEnd drives a real go-control-plane ADS server
// over gRPC: a client ACKs one snapshot, NACKs the next and recovers on
// the third, and the tracker, metrics and logs follow.
func TestCallbacksDetectNackEndToEnd(t *testing.T) {
	m := metrics.New()
	logs := &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	cb := NewCallbacks(logger, m, m)
	s := NewServerWithCallbacks(logger, cb)
	setSnap := func(version string) {
		t.Helper()
		snap, err := cachev3.NewSnapshot(version, map[resourcev3.Type][]types.Resource{resourcev3.ClusterType: {}})
		if err != nil {
			t.Fatalf("new snapshot: %v", err)
		}
		if err := s.SetSnapshot(context.Background(), snap); err != nil {
			t.Fatalf("set snapshot: %v", err)
		}
	}
	setSnap("v1")
	addr, serveErrCh := startTestServer(t, s)
	defer assertStopsWithin(t, s, serveErrCh, 200*time.Millisecond, 2*time.Second)

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream, err := discoverygrpc.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(ctx)
	if err != nil {
		t.Fatalf("open ADS stream: %v", err)
	}
	send := func(req *discoverygrpc.DiscoveryRequest) {
		t.Helper()
		req.TypeUrl = resourcev3.ClusterType
		if err := stream.Send(req); err != nil {
			t.Fatalf("send: %v", err)
		}
	}
	recv := func(wantVersion string) *discoverygrpc.DiscoveryResponse {
		t.Helper()
		resp, err := stream.Recv()
		if err != nil {
			t.Fatalf("recv: %v", err)
		}
		if resp.GetVersionInfo() != wantVersion {
			t.Fatalf("response version = %q, want %q", resp.GetVersionInfo(), wantVersion)
		}
		return resp
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s; states %+v", what, cb.AckStates())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	clusterState := func() (AckState, bool) {
		for _, st := range cb.AckStates() {
			if st.Node == "edge-1" && st.TypeURL == resourcev3.ClusterType {
				return st, true
			}
		}
		return AckState{}, false
	}
	// Only the first request names the node.
	send(&discoverygrpc.DiscoveryRequest{Node: &corev3.Node{Id: "edge-1"}})
	r1 := recv("v1")
	send(&discoverygrpc.DiscoveryRequest{VersionInfo: "v1", ResponseNonce: r1.GetNonce()})
	waitFor("ACK of v1", func() bool { st, ok := clusterState(); return ok && st.AckedVersion == "v1" })

	setSnap("v2")
	r2 := recv("v2")
	// A NACK's version (v1) differs from the snapshot's, so the server
	// answers it with the current snapshot at once: publish the fix (v3)
	// first, as the operator would.
	setSnap("v3")
	send(&discoverygrpc.DiscoveryRequest{VersionInfo: "v1", ResponseNonce: r2.GetNonce(),
		ErrorDetail: &status.Status{Code: 3, Message: "Proto constraint validation failed (ClusterValidationError.Name: <script>)"}})
	r3 := recv("v3")
	st, _ := clusterState()
	if !st.Nacked || st.NackedVersion != "v2" || st.AckedVersion != "v1" || st.NackNonce != r2.GetNonce() || !st.Connected {
		t.Fatalf("state after NACK = %+v", st)
	}
	if got, _ := metricValue(t, m.Registry(), "envoy_cp_xds_nacked", map[string]string{"type": "cluster"}); got != 1 {
		t.Fatalf("envoy_cp_xds_nacked{type=cluster} = %v while NACKed, want 1", got)
	}

	send(&discoverygrpc.DiscoveryRequest{VersionInfo: "v3", ResponseNonce: r3.GetNonce()})
	waitFor("recovery", func() bool { st, _ := clusterState(); return !st.Nacked && st.AckedVersion == "v3" })

	reg := m.Registry()
	for name, want := range map[string]float64{"envoy_cp_xds_ack_total": 2, "envoy_cp_xds_nack_total": 1, "envoy_cp_xds_nacked": 0} {
		if got, _ := metricValue(t, reg, name, map[string]string{"type": "cluster"}); got != want {
			t.Errorf("%s{type=cluster} = %v, want %v", name, got, want)
		}
	}
	out := logs.String()
	for _, want := range []string{"level=ERROR", "node=edge-1", "rejected_version=v2", "accepted_version=v1", "envoy accepted xds config after NACK"} {
		if !strings.Contains(out, want) {
			t.Errorf("logs missing %q:\n%s", want, out)
		}
	}

	cancel()
	waitFor("disconnect", func() bool { st, ok := clusterState(); return ok && !st.Connected })
}

// metricValue returns the value of the counter or gauge series of family
// name whose labels include every pair in labels, and whether it exists.
func metricValue(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) (float64, bool) {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
	next:
		for _, m := range f.GetMetric() {
			have := map[string]string{}
			for _, lp := range m.GetLabel() {
				have[lp.GetName()] = lp.GetValue()
			}
			for k, v := range labels {
				if have[k] != v {
					continue next
				}
			}
			if c := m.GetCounter(); c != nil {
				return c.GetValue(), true
			}
			return m.GetGauge().GetValue(), true
		}
	}
	return 0, false
}

func TestCallbacksRewriteNackVersionToHoldWatch(t *testing.T) {
	logs := &syncBuffer{}
	cb := NewCallbacks(slog.New(slog.NewTextHandler(logs, nil)), nil, nil)
	ctx := context.Background()
	if err := cb.OnStreamOpen(ctx, 1, ""); err != nil {
		t.Fatal(err)
	}
	nack := &status.Status{Code: 3, Message: "bad"}
	send := func(req *discoverygrpc.DiscoveryRequest) *discoverygrpc.DiscoveryRequest {
		t.Helper()
		req.TypeUrl = resourcev3.RouteType
		if err := cb.OnStreamRequest(1, req); err != nil {
			t.Fatal(err)
		}
		return req
	}
	send(&discoverygrpc.DiscoveryRequest{Node: &corev3.Node{Id: "edge"}})
	cb.OnStreamResponse(ctx, 1, nil, &discoverygrpc.DiscoveryResponse{TypeUrl: resourcev3.RouteType, Nonce: "1", VersionInfo: "v1"})

	// ACK: untouched.
	if req := send(&discoverygrpc.DiscoveryRequest{VersionInfo: "v1", ResponseNonce: "1"}); req.GetVersionInfo() != "v1" {
		t.Fatalf("ACK version rewritten to %q", req.GetVersionInfo())
	}

	// NACK of a known nonce: rewritten to the rejected version, while the
	// tracker keeps the accepted one.
	cb.OnStreamResponse(ctx, 1, nil, &discoverygrpc.DiscoveryResponse{TypeUrl: resourcev3.RouteType, Nonce: "2", VersionInfo: "v2"})
	if req := send(&discoverygrpc.DiscoveryRequest{VersionInfo: "v1", ResponseNonce: "2", ErrorDetail: nack}); req.GetVersionInfo() != "v2" {
		t.Fatalf("NACK version = %q, want the rejected v2", req.GetVersionInfo())
	}
	st := cb.AckStates()[0]
	if !st.Nacked || st.NackedVersion != "v2" || st.AckedVersion != "v1" {
		t.Fatalf("state = %+v", st)
	}
	if !strings.Contains(logs.String(), "accepted_version=v1") || !strings.Contains(logs.String(), "held_until_next_snapshot=true") {
		t.Fatalf("NACK log:\n%s", logs)
	}

	// NACK of an unknown nonce: untouched (the cache re-sends, as before).
	if req := send(&discoverygrpc.DiscoveryRequest{VersionInfo: "v1", ResponseNonce: "99", ErrorDetail: nack}); req.GetVersionInfo() != "v1" {
		t.Fatalf("unknown-nonce NACK version rewritten to %q", req.GetVersionInfo())
	}
	if !strings.Contains(logs.String(), "held_until_next_snapshot=false") {
		t.Fatalf("unknown-nonce NACK log:\n%s", logs)
	}

	// Delta: never rewritten.
	if err := cb.OnDeltaStreamOpen(ctx, 1, ""); err != nil {
		t.Fatal(err)
	}
	cb.OnStreamDeltaResponse(1, nil, &discoverygrpc.DeltaDiscoveryResponse{TypeUrl: resourcev3.RouteType, Nonce: "1", SystemVersionInfo: "v2"})
	dreq := &discoverygrpc.DeltaDiscoveryRequest{Node: &corev3.Node{Id: "edge"}, TypeUrl: resourcev3.RouteType, ResponseNonce: "1", ErrorDetail: nack}
	want := proto.Clone(dreq)
	if err := cb.OnStreamDeltaRequest(1, dreq); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(dreq, want) {
		t.Fatalf("delta request modified: %v", dreq)
	}
}

// holdTestServer starts an ADS server with tracking callbacks and a
// one-cluster snapshot at version.
func holdTestServer(t *testing.T, logs *syncBuffer) (*Server, string, func(version string)) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(logs, nil))
	s := NewServerWithCallbacks(logger, NewCallbacks(logger, nil, nil))
	setSnap := func(version string) {
		t.Helper()
		snap, err := cachev3.NewSnapshot(version, map[resourcev3.Type][]types.Resource{
			resourcev3.ClusterType: {&clusterv3.Cluster{Name: "c-" + version}},
		})
		if err != nil {
			t.Fatalf("new snapshot: %v", err)
		}
		if err := s.SetSnapshot(context.Background(), snap); err != nil {
			t.Fatalf("set snapshot: %v", err)
		}
	}
	setSnap("v1")
	addr, serveErrCh := startTestServer(t, s)
	t.Cleanup(func() { assertStopsWithin(t, s, serveErrCh, 200*time.Millisecond, 2*time.Second) })
	return s, addr, setSnap
}

// recvLoop forwards every message received on a stream to a channel.
func recvLoop[T any](recv func() (T, error)) <-chan T {
	ch := make(chan T, 16)
	go func() {
		defer close(ch)
		for {
			m, err := recv()
			if err != nil {
				return
			}
			ch <- m
		}
	}()
	return ch
}

func expectNone[T any](t *testing.T, ch <-chan T, d time.Duration) {
	t.Helper()
	select {
	case m, ok := <-ch:
		if ok {
			t.Fatalf("unexpected response within %v: %v", d, m)
		}
		t.Fatal("stream closed")
	case <-time.After(d):
	}
}

func expectOne[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case m, ok := <-ch:
		if !ok {
			t.Fatal("stream closed")
		}
		return m
	case <-time.After(2 * time.Second):
		t.Fatal("no response within 2s")
	}
	var zero T
	return zero
}

// TestNackHoldsWatchUntilNextSnapshot reproduces the NACK loop against the
// real go-control-plane server: a NACK of the current snapshot must not be
// answered with the same snapshot, only with the next one.
func TestNackHoldsWatchUntilNextSnapshot(t *testing.T) {
	logs := &syncBuffer{}
	_, addr, setSnap := holdTestServer(t, logs)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream, err := discoverygrpc.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(ctx)
	if err != nil {
		t.Fatalf("open ADS stream: %v", err)
	}
	responses := recvLoop(stream.Recv)
	send := func(req *discoverygrpc.DiscoveryRequest) {
		t.Helper()
		req.TypeUrl = resourcev3.ClusterType
		if err := stream.Send(req); err != nil {
			t.Fatalf("send: %v", err)
		}
	}
	recv := func(want string) *discoverygrpc.DiscoveryResponse {
		t.Helper()
		r := expectOne(t, responses)
		if r.GetVersionInfo() != want {
			t.Fatalf("response version = %q, want %q", r.GetVersionInfo(), want)
		}
		return r
	}
	nack := func(r *discoverygrpc.DiscoveryResponse, accepted string) {
		t.Helper()
		send(&discoverygrpc.DiscoveryRequest{VersionInfo: accepted, ResponseNonce: r.GetNonce(), ErrorDetail: &status.Status{Code: 3, Message: "rejected"}})
	}

	send(&discoverygrpc.DiscoveryRequest{Node: &corev3.Node{Id: "edge-1"}})
	r1 := recv("v1")
	send(&discoverygrpc.DiscoveryRequest{VersionInfo: "v1", ResponseNonce: r1.GetNonce()})

	// v2 is rejected: the watch is held, nothing is re-sent.
	setSnap("v2")
	nack(recv("v2"), "v1")
	expectNone(t, responses, 300*time.Millisecond)
	if !strings.Contains(logs.String(), "held_until_next_snapshot=true") {
		t.Fatalf("hold not logged:\n%s", logs)
	}

	// The next snapshot is sent as soon as it is published.
	setSnap("v3")
	r3 := recv("v3")

	// v3 is rejected too, but the snapshot moved on to v4 before the NACK
	// arrived: v4 is sent at once.
	setSnap("v4")
	nack(r3, "v1")
	r4 := recv("v4")
	send(&discoverygrpc.DiscoveryRequest{VersionInfo: "v4", ResponseNonce: r4.GetNonce()})
	expectNone(t, responses, 100*time.Millisecond)
}

// TestDeltaNackDoesNotLoop checks the delta server needs no rewrite: it
// treats what it sent as delivered, so a NACK gets no re-send.
func TestDeltaNackDoesNotLoop(t *testing.T) {
	logs := &syncBuffer{}
	_, addr, setSnap := holdTestServer(t, logs)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream, err := discoverygrpc.NewAggregatedDiscoveryServiceClient(conn).DeltaAggregatedResources(ctx)
	if err != nil {
		t.Fatalf("open delta ADS stream: %v", err)
	}
	responses := recvLoop(stream.Recv)
	send := func(req *discoverygrpc.DeltaDiscoveryRequest) {
		t.Helper()
		req.TypeUrl = resourcev3.ClusterType
		if err := stream.Send(req); err != nil {
			t.Fatalf("send: %v", err)
		}
	}

	send(&discoverygrpc.DeltaDiscoveryRequest{Node: &corev3.Node{Id: "edge-1"}})
	r1 := expectOne(t, responses)
	send(&discoverygrpc.DeltaDiscoveryRequest{ResponseNonce: r1.GetNonce()})

	setSnap("v2")
	r2 := expectOne(t, responses)
	if len(r2.GetResources()) != 1 || r2.GetResources()[0].GetName() != "c-v2" {
		t.Fatalf("delta response = %v", r2)
	}
	send(&discoverygrpc.DeltaDiscoveryRequest{ResponseNonce: r2.GetNonce(), ErrorDetail: &status.Status{Code: 3, Message: "rejected"}})
	expectNone(t, responses, 300*time.Millisecond)

	setSnap("v3")
	if r3 := expectOne(t, responses); len(r3.GetResources()) != 1 || r3.GetResources()[0].GetName() != "c-v3" {
		t.Fatalf("delta response after new snapshot = %v", r3)
	}
}
