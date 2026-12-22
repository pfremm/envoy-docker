package xds

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoverygrpc "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/bryanpfremm/envoy-control-plane/internal/metrics"
)

const ecdsType = resourcev3.ExtensionConfigType

// ecdsNack sends version on a new nonce and NACKs it with msg, returning
// the tracker's verdict.
func ecdsNack(tr *AckTracker, id int64, delta bool, nonce, version, msg string) (string, bool) {
	tr.Sent(id, delta, ecdsType, nonce, version)
	return tr.Request(id, delta, Request{TypeURL: ecdsType, VersionInfo: "old", ResponseNonce: nonce, Nack: true, ErrorDetail: msg})
}

func ecdsAck(tr *AckTracker, id int64, delta bool, nonce, version string) {
	tr.Sent(id, delta, ecdsType, nonce, version)
	info := version
	if delta {
		info = ""
	}
	tr.Request(id, delta, Request{TypeURL: ecdsType, VersionInfo: info, ResponseNonce: nonce})
}

func TestAckTrackerECDSNackResendsThenHolds(t *testing.T) {
	tr, _, _ := newTestTracker()
	tr.StreamOpened(1, false, "")
	tr.Request(1, false, Request{NodeID: "edge", HasNode: true, TypeURL: ecdsType})
	nonce := 0
	next := func() string { nonce++; return string(rune('a'+nonce%26)) + strings.Repeat("x", nonce/26) }
	for i := 1; i <= maxECDSResends; i++ {
		if rejected, hold := ecdsNack(tr, 1, false, next(), "e1", "bad"); hold || rejected != "e1" {
			t.Fatalf("NACK %d: rejected %q hold %v, want a re-send of e1", i, rejected, hold)
		}
	}
	if _, hold := ecdsNack(tr, 1, false, next(), "e1", "bad"); !hold {
		t.Fatalf("NACK %d of the same version not held", maxECDSResends+1)
	}
	// A new version gets its own budget.
	if _, hold := ecdsNack(tr, 1, false, next(), "e2", "bad"); hold {
		t.Fatal("NACK of a new version held at once")
	}
	// Per stream: a new stream starts over.
	tr.StreamOpened(2, false, "")
	tr.Request(2, false, Request{NodeID: "edge", HasNode: true, TypeURL: ecdsType})
	for i := 1; i <= maxECDSResends; i++ {
		ecdsNack(tr, 2, false, next(), "e2", "bad")
	}
	if _, hold := ecdsNack(tr, 1, false, next(), "e2", "bad"); hold {
		t.Fatal("another stream's re-sends counted")
	}
	// An unknown nonce is never held (the cache re-sends anyway), and
	// other types are held at once.
	if _, hold := tr.Request(1, false, Request{TypeURL: ecdsType, ResponseNonce: "unknown", Nack: true, ErrorDetail: "bad"}); hold {
		t.Fatal("unknown nonce held")
	}
	tr.Sent(1, false, resourcev3.ListenerType, "l1", "v1")
	if _, hold := tr.Request(1, false, Request{TypeURL: resourcev3.ListenerType, ResponseNonce: "l1", Nack: true, ErrorDetail: "bad"}); !hold {
		t.Fatal("LDS NACK not held at once")
	}
	// Delta never holds (nor re-sends).
	tr.StreamOpened(1, true, "")
	if _, hold := ecdsNack(tr, 1, true, "d1", "e1", "bad"); hold {
		t.Fatal("delta NACK held")
	}
}

func TestAckTrackerECDSAckOfNackedVersionStaysNacked(t *testing.T) {
	tr, obs, buf := newTestTracker()
	tr.StreamOpened(1, false, "")
	tr.Request(1, false, Request{NodeID: "edge", HasNode: true, TypeURL: ecdsType})
	ecdsAck(tr, 1, false, "1", "e0")
	ecdsNack(tr, 1, false, "2", "e1", "Unable to create Wasm plugin a")
	// The re-send of e1 is ACKed: Envoy skipped the rejected resource.
	ecdsAck(tr, 1, false, "3", "e1")
	st := state(t, tr, "edge", ecdsType)
	if !st.Nacked || st.AckedVersion != "e1" || st.NackedVersion != "e1" || obs.nacking[ecdsType] != 1 {
		t.Fatalf("after ACK of the NACKed version: %+v nacking %v", st, obs.nacking)
	}
	if strings.Contains(buf.String(), "accepted xds config after NACK") {
		t.Fatalf("ACK of the NACKed version logged as a recovery:\n%s", buf)
	}

	// Still after a reconnect.
	tr.StreamClosed(1, false)
	tr.StreamOpened(2, false, "")
	tr.Request(2, false, Request{NodeID: "edge", HasNode: true, TypeURL: ecdsType, VersionInfo: "e1"})
	ecdsAck(tr, 2, false, "1", "e1")
	if st := state(t, tr, "edge", ecdsType); !st.Nacked || obs.nacking[ecdsType] != 1 {
		t.Fatalf("after reconnect: %+v nacking %v", st, obs.nacking)
	}

	// An ACK of another version recovers.
	ecdsAck(tr, 2, false, "2", "e2")
	if st := state(t, tr, "edge", ecdsType); st.Nacked || st.AckedVersion != "e2" || obs.nacking[ecdsType] != 0 {
		t.Fatalf("after ACK of e2: %+v nacking %v", st, obs.nacking)
	}

	// Delta, where the nonce names the version: the same rule.
	tr.StreamOpened(3, true, "")
	tr.Request(3, true, Request{NodeID: "edge", HasNode: true, TypeURL: ecdsType})
	ecdsNack(tr, 3, true, "1", "e3", "Invalid path: /p/x.wasm")
	ecdsAck(tr, 3, true, "2", "e3")
	if st := state(t, tr, "edge", ecdsType); !st.Nacked || obs.nacking[ecdsType] != 1 {
		t.Fatalf("delta ACK of the NACKed version: %+v nacking %v", st, obs.nacking)
	}
	ecdsAck(tr, 3, true, "3", "e4")
	if st := state(t, tr, "edge", ecdsType); st.Nacked || obs.nacking[ecdsType] != 0 {
		t.Fatalf("delta ACK of e4: %+v nacking %v", st, obs.nacking)
	}

	// Other types: an ACK of the NACKed version recovers as before.
	tr.Sent(2, false, resourcev3.ClusterType, "c1", "v1")
	tr.Request(2, false, Request{TypeURL: resourcev3.ClusterType, ResponseNonce: "c1", Nack: true, ErrorDetail: "bad"})
	tr.Sent(2, false, resourcev3.ClusterType, "c2", "v1")
	tr.Request(2, false, Request{TypeURL: resourcev3.ClusterType, VersionInfo: "v1", ResponseNonce: "c2"})
	if st := state(t, tr, "edge", resourcev3.ClusterType); st.Nacked || obs.nacking[resourcev3.ClusterType] != 0 {
		t.Fatalf("CDS: %+v nacking %v", st, obs.nacking)
	}
}

func TestAckTrackerECDSJoinsErrors(t *testing.T) {
	tr, obs, buf := newTestTracker()
	tr.StreamOpened(1, false, "")
	tr.Request(1, false, Request{NodeID: "edge", HasNode: true, TypeURL: ecdsType})
	ecdsNack(tr, 1, false, "1", "e1", "Unable to create Wasm plugin a")
	ecdsNack(tr, 1, false, "2", "e1", "Unable to create Wasm plugin b")
	st := state(t, tr, "edge", ecdsType)
	if st.NackError != "Unable to create Wasm plugin a; Unable to create Wasm plugin b" || st.NackNonce != "2" {
		t.Fatalf("joined error = %q", st.NackError)
	}
	if n := strings.Count(buf.String(), "level=ERROR"); n != 2 {
		t.Fatalf("distinct errors: %d error lines, want 2:\n%s", n, buf)
	}
	// A repeated one is a repeat (debug) and not joined again.
	ecdsNack(tr, 1, false, "3", "e1", "Unable to create Wasm plugin a")
	if st := state(t, tr, "edge", ecdsType); st.NackError != "Unable to create Wasm plugin a; Unable to create Wasm plugin b" {
		t.Fatalf("after repeat: %q", st.NackError)
	}
	if n := strings.Count(buf.String(), "level=ERROR"); n != 2 {
		t.Fatalf("repeat logged at error:\n%s", buf)
	}
	if obs.nacks[ecdsType] != 3 || obs.nacking[ecdsType] != 1 {
		t.Fatalf("nacks %v nacking %v", obs.nacks, obs.nacking)
	}
	// A new version starts over.
	ecdsNack(tr, 1, false, "4", "e2", "Invalid path: /p/c.wasm")
	if st := state(t, tr, "edge", ecdsType); st.NackError != "Invalid path: /p/c.wasm" {
		t.Fatalf("new version: %q", st.NackError)
	}
	// Bounded by maxErrorLen.
	for i := 0; i < 10; i++ {
		ecdsNack(tr, 1, false, "5"+strings.Repeat("x", i), "e2", strings.Repeat(string(rune('a'+i)), maxErrorLen/4))
	}
	if st := state(t, tr, "edge", ecdsType); len(st.NackError) > maxErrorLen+len("…") || !strings.HasPrefix(st.NackError, "Invalid path: /p/c.wasm; ") {
		t.Fatalf("joined error len %d: %.80q", len(st.NackError), st.NackError)
	}
}

// recordingNackListener records NackListener calls.
type recordingNackListener struct {
	mu    sync.Mutex
	calls [][3]string
}

func (r *recordingNackListener) EnvoyNacked(typeURL, version, detail string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, [3]string{typeURL, version, detail})
}

func (r *recordingNackListener) get() [][3]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][3]string(nil), r.calls...)
}

// TestECDSNackResentThenAckedEndToEnd runs a fake Envoy against the real
// go-control-plane server: it NACKs an ECDS version once and ACKs the
// re-sent same version. The server must re-send that version at once, the
// node must stay NACKed (gauge and info state labelled extension_config)
// until a different version is ACKed, and the NackListener must hear of
// the NACK.
func TestECDSNackResentThenAckedEndToEnd(t *testing.T) {
	m := metrics.New()
	logs := &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	cb := NewCallbacks(logger, m, m)
	nl := &recordingNackListener{}
	cb.SetNackListener(nl)
	s := NewServerWithCallbacks(logger, cb)
	setSnap := func(version string) {
		t.Helper()
		snap, err := cachev3.NewSnapshot(version, map[resourcev3.Type][]types.Resource{ecdsType: {
			&corev3.TypedExtensionConfig{Name: "p1", TypedConfig: mustAny(wrapperspb.String("p1-" + version))},
			&corev3.TypedExtensionConfig{Name: "p2", TypedConfig: mustAny(wrapperspb.String("p2-" + version))},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetSnapshot(context.Background(), snap); err != nil {
			t.Fatal(err)
		}
	}
	setSnap("e1")
	addr, serveErrCh := startTestServer(t, s)
	defer assertStopsWithin(t, s, serveErrCh, 200*time.Millisecond, 2*time.Second)

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream, err := discoverygrpc.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	responses := recvLoop(stream.Recv)
	send := func(req *discoverygrpc.DiscoveryRequest) {
		t.Helper()
		req.TypeUrl = ecdsType
		req.ResourceNames = []string{"p1", "p2"}
		if err := stream.Send(req); err != nil {
			t.Fatal(err)
		}
	}
	recv := func(want string) *discoverygrpc.DiscoveryResponse {
		t.Helper()
		r := expectOne(t, responses)
		if r.GetVersionInfo() != want || len(r.GetResources()) != 2 {
			t.Fatalf("response %q with %d resources, want %q", r.GetVersionInfo(), len(r.GetResources()), want)
		}
		return r
	}
	ecdsState := func() AckState {
		for _, st := range cb.AckStates() {
			if st.Node == "edge-1" && st.TypeURL == ecdsType {
				return st
			}
		}
		return AckState{}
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
	gauge := func() float64 {
		v, _ := metricValue(t, m.Registry(), "envoy_cp_xds_nacked", map[string]string{"type": "extension_config"})
		return v
	}

	send(&discoverygrpc.DiscoveryRequest{Node: &corev3.Node{Id: "edge-1"}})
	r1 := recv("e1")
	const msg = "Error adding or updating filter config: Unable to create Wasm plugin p1"
	send(&discoverygrpc.DiscoveryRequest{ResponseNonce: r1.GetNonce(), ErrorDetail: &status.Status{Code: 13, Message: msg}})
	// Re-sent at once, same version.
	r2 := recv("e1")
	send(&discoverygrpc.DiscoveryRequest{VersionInfo: "e1", ResponseNonce: r2.GetNonce()})
	waitFor("ACK of the re-send", func() bool { return ecdsState().AckedVersion == "e1" })
	if st := ecdsState(); !st.Nacked || st.NackedVersion != "e1" || st.NackError != msg {
		t.Fatalf("state after the re-send's ACK = %+v", st)
	}
	if gauge() != 1 {
		t.Fatalf("envoy_cp_xds_nacked{type=extension_config} = %v, want 1", gauge())
	}
	if got := metrics.ResourceType(ecdsType); got != "extension_config" {
		t.Fatalf("ECDS label %q", got)
	}
	// Envoy has the version: nothing more is sent.
	expectNone(t, responses, 200*time.Millisecond)
	if got := nl.get(); len(got) != 1 || got[0] != [3]string{ecdsType, "e1", msg} {
		t.Fatalf("NackListener calls %v", got)
	}

	// The retry (a new version) is ACKed: recovered.
	setSnap("e2")
	r3 := recv("e2")
	send(&discoverygrpc.DiscoveryRequest{VersionInfo: "e2", ResponseNonce: r3.GetNonce()})
	waitFor("recovery", func() bool { st := ecdsState(); return !st.Nacked && st.AckedVersion == "e2" })
	if gauge() != 0 {
		t.Fatalf("gauge after recovery = %v", gauge())
	}
	if !strings.Contains(logs.String(), "resent=true") {
		t.Errorf("re-send not logged:\n%s", logs)
	}
}
