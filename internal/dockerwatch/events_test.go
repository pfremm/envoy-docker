package dockerwatch

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/docker/docker/api/types/events"
)

func TestRelevantEvent(t *testing.T) {
	tests := []struct {
		typ    events.Type
		action events.Action
		want   bool
	}{
		{events.ContainerEventType, "start", true},
		{events.ContainerEventType, "die", true},
		{events.ContainerEventType, "stop", true},
		{events.ContainerEventType, "kill", true},
		{events.ContainerEventType, "destroy", true},
		{events.ContainerEventType, "rename", true},
		{events.ContainerEventType, "update", true},
		{events.ContainerEventType, "pause", true},
		{events.ContainerEventType, "unpause", true},
		{events.ContainerEventType, "health_status: healthy", true},
		{events.ContainerEventType, "health_status: unhealthy", true},
		{events.ContainerEventType, "health_status", true},
		{"", "start", true},
		{events.ContainerEventType, "exec_create: /bin/sh -c curl -f localhost", false},
		{events.ContainerEventType, "exec_start: /bin/sh -c curl -f localhost", false},
		{events.ContainerEventType, "exec_die", false},
		{events.ContainerEventType, "attach", false},
		{events.ContainerEventType, "create", false},
		{events.ContainerEventType, "top", false},
		{events.ContainerEventType, "resize", false},
		{events.ContainerEventType, "starting", false},
		{events.NetworkEventType, "start", false},
		{events.ImageEventType, "destroy", false},
	}
	for _, tt := range tests {
		got := relevantEvent(events.Message{Type: tt.typ, Action: tt.action})
		if got != tt.want {
			t.Errorf("relevantEvent(type=%q, action=%q) = %v, want %v", tt.typ, tt.action, got, tt.want)
		}
	}
}

func TestEventFiltersCoverRelevantActions(t *testing.T) {
	args := eventFilters()
	if got := args.Get("type"); !slices.Equal(got, []string{"container"}) {
		t.Fatalf("type filter = %v, want [container]", got)
	}
	got := args.Get("event")
	slices.Sort(got)
	want := []string{"die", "destroy", "health_status", "kill", "pause", "rename", "start", "stop", "unpause", "update"}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("event filter = %v, want %v", got, want)
	}
}

// fakeClock is a manually advanced clock. Timers fire (a non-blocking send
// on a 1-buffered channel, like time.Timer) when Advance moves the clock to
// or past their deadline.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	clock    *fakeClock
	deadline time.Time
	c        chan time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1_000_000, 0)} }

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fakeClock) NewTimer(d time.Duration) clockTimer {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := &fakeTimer{clock: f, deadline: f.now.Add(d), c: make(chan time.Time, 1)}
	if d <= 0 {
		t.c <- f.now
		return t
	}
	f.timers = append(f.timers, t)
	return t
}

func (f *fakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
	kept := f.timers[:0]
	for _, t := range f.timers {
		if !t.deadline.After(f.now) {
			t.c <- f.now
			continue
		}
		kept = append(kept, t)
	}
	f.timers = kept
}

func (t *fakeTimer) C() <-chan time.Time { return t.c }

func (t *fakeTimer) Stop() bool {
	f := t.clock
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, other := range f.timers {
		if other == t {
			f.timers = append(f.timers[:i], f.timers[i+1:]...)
			return true
		}
	}
	return false
}

// loopHarness drives eventLoop.run with unbuffered channels. Because the
// loop is a single goroutine, a completed send on evCh or errCh proves the
// loop has finished handling everything sent before it; sync() uses that
// (a nil error is a no-op) to wait for the loop to go idle.
type loopHarness struct {
	t       *testing.T
	clock   *fakeClock
	evCh    chan events.Message
	errCh   chan error
	resync  chan time.Time
	scans   chan struct{}
	cancel  context.CancelFunc
	done    chan error
	scanned int
}

func startLoop(t *testing.T, debounce time.Duration) *loopHarness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	h := &loopHarness{
		t:      t,
		clock:  newFakeClock(),
		evCh:   make(chan events.Message),
		errCh:  make(chan error),
		resync: make(chan time.Time),
		scans:  make(chan struct{}, 1000),
		cancel: cancel,
		done:   make(chan error, 1),
	}
	loop := eventLoop{debounce: debounce, clock: h.clock, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	go func() {
		h.done <- loop.run(ctx, h.evCh, h.errCh, h.resync, func() bool {
			h.scans <- struct{}{}
			return true
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-h.done:
		case <-time.After(5 * time.Second):
			t.Error("event loop did not return after cancel")
		}
	})
	return h
}

func (h *loopHarness) send(action events.Action) {
	h.t.Helper()
	select {
	case h.evCh <- events.Message{Type: events.ContainerEventType, Action: action, Actor: events.Actor{ID: "abc"}}:
	case <-time.After(5 * time.Second):
		h.t.Fatalf("event loop did not accept %q", action)
	}
}

func (h *loopHarness) sync() {
	h.t.Helper()
	for i := 0; i < 8; i++ {
		select {
		case h.errCh <- nil:
		case <-time.After(5 * time.Second):
			h.t.Fatal("event loop did not go idle")
		}
	}
}

// waitScans waits until exactly want scans have run in total, then checks
// that no further scan is queued once the loop is idle again.
func (h *loopHarness) waitScans(want int) {
	h.t.Helper()
	deadline := time.After(5 * time.Second)
	for h.scanned < want {
		select {
		case <-h.scans:
			h.scanned++
		case <-deadline:
			h.t.Fatalf("got %d scans, want %d", h.scanned, want)
		}
	}
	h.sync()
	select {
	case <-h.scans:
		h.t.Fatalf("got more than %d scans", want)
	default:
	}
}

func TestEventLoopIgnoresIrrelevantEvents(t *testing.T) {
	h := startLoop(t, 300*time.Millisecond)
	for i := 0; i < 50; i++ {
		h.send("exec_create: /bin/sh -c curl -f localhost")
		h.send("exec_start: /bin/sh -c curl -f localhost")
		h.send("exec_die")
	}
	h.sync()
	h.clock.Advance(time.Hour)
	h.waitScans(0)
}

func TestEventLoopEachRelevantActionScans(t *testing.T) {
	for _, action := range []events.Action{
		"start", "die", "stop", "kill", "destroy", "rename", "update", "pause", "unpause",
		"health_status: healthy", "health_status: unhealthy",
	} {
		t.Run(string(action), func(t *testing.T) {
			h := startLoop(t, 300*time.Millisecond)
			h.send(action)
			h.sync()
			h.waitScans(0)
			h.clock.Advance(300 * time.Millisecond)
			h.waitScans(1)
		})
	}
}

func TestEventLoopCoalescesBurst(t *testing.T) {
	const debounce = 300 * time.Millisecond
	h := startLoop(t, debounce)
	for i := 0; i < 20; i++ {
		h.send("start")
		h.sync()
		h.clock.Advance(10 * time.Millisecond)
	}
	// The last event arrived 10ms ago: the window has not elapsed yet.
	h.clock.Advance(debounce - 20*time.Millisecond)
	h.waitScans(0)
	h.clock.Advance(10 * time.Millisecond)
	h.waitScans(1)
	h.clock.Advance(time.Hour)
	h.waitScans(1)
}

func TestEventLoopMaxWaitCap(t *testing.T) {
	const debounce = 100 * time.Millisecond
	maxWait := debounce * MaxWaitFactor
	h := startLoop(t, debounce)

	// One event every half window keeps pushing the debounce back; without
	// the cap this would never scan.
	h.send("start")
	h.sync()
	elapsed := time.Duration(0)
	for elapsed+debounce/2 < maxWait {
		h.clock.Advance(debounce / 2)
		elapsed += debounce / 2
		h.waitScans(0)
		h.send("die")
		h.sync()
	}
	h.clock.Advance(maxWait - elapsed)
	h.waitScans(1)

	// The cap resets after the scan: the next burst starts a fresh window.
	h.send("start")
	h.sync()
	h.clock.Advance(debounce - time.Millisecond)
	h.waitScans(1)
	h.clock.Advance(time.Millisecond)
	h.waitScans(2)
}

func TestEventLoopZeroDebounceScansImmediately(t *testing.T) {
	h := startLoop(t, 0)
	for i := 1; i <= 5; i++ {
		h.send("start")
		h.waitScans(i)
	}
	h.send("exec_start: true")
	h.waitScans(5)
}

func TestEventLoopResyncCancelsPendingDebounce(t *testing.T) {
	h := startLoop(t, 300*time.Millisecond)
	h.send("start")
	h.sync()
	h.resync <- time.Time{}
	h.waitScans(1)
	h.clock.Advance(time.Hour)
	h.waitScans(1)

	// A resync with nothing pending simply scans.
	h.resync <- time.Time{}
	h.waitScans(2)
}

func TestEventLoopContextCancelReturns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	clk := newFakeClock()
	evCh := make(chan events.Message)
	done := make(chan error, 1)
	loop := eventLoop{debounce: 300 * time.Millisecond, clock: clk, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	go func() {
		done <- loop.run(ctx, evCh, make(chan error), make(chan time.Time), func() bool { return true })
	}()
	// Cancel with a debounced scan pending.
	evCh <- events.Message{Type: events.ContainerEventType, Action: "start"}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("run returned %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return after cancel")
	}
	clk.mu.Lock()
	defer clk.mu.Unlock()
	if len(clk.timers) != 0 {
		t.Fatalf("pending debounce timer not stopped on return (%d timers)", len(clk.timers))
	}
}

func TestEventLoopScanCancelledReturns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	loop := eventLoop{debounce: 0, clock: newFakeClock(), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	evCh := make(chan events.Message)
	go func() {
		done <- loop.run(ctx, evCh, make(chan error), make(chan time.Time), func() bool {
			cancel()
			return false
		})
	}()
	evCh <- events.Message{Type: events.ContainerEventType, Action: "start"}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("run returned %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return after a cancelled scan")
	}
}

func TestEventLoopClosedStreamErrors(t *testing.T) {
	evCh := make(chan events.Message)
	close(evCh)
	loop := eventLoop{debounce: 300 * time.Millisecond, clock: newFakeClock(), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	err := loop.run(context.Background(), evCh, make(chan error), make(chan time.Time), func() bool { return true })
	if err == nil {
		t.Fatal("run returned nil on a closed event stream")
	}
}
