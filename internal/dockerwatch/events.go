package dockerwatch

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/docker/docker/api/types/events"
	"github.com/docker/docker/api/types/filters"
)

// MaxWaitFactor caps how long a debounced rescan can be deferred: once the
// first relevant event of a burst arrives, the rescan runs no later than
// MaxWaitFactor times the debounce window, even if events keep arriving
// (3s with the default 300ms DOCKER_EVENT_DEBOUNCE).
const MaxWaitFactor = 10

// relevantActions are the container event actions that can change the
// routing table. Everything else (notably the exec_create/exec_start/
// exec_die events every healthcheck emits, plus attach, top, resize, ...)
// is ignored.
var relevantActions = []events.Action{
	events.ActionStart,
	events.ActionDie,
	events.ActionStop,
	events.ActionKill,
	events.ActionDestroy,
	events.ActionRename,
	events.ActionUpdate,
	events.ActionPause,
	events.ActionUnPause,
	events.ActionHealthStatus,
}

// eventFilters is the server-side filter for the docker event stream:
// container events with one of relevantActions. The daemon matches
// "health_status: healthy" against "health_status" (it strips the
// ": <status>" suffix), so the bare action names are enough.
func eventFilters() filters.Args {
	args := filters.NewArgs(filters.Arg("type", string(events.ContainerEventType)))
	for _, a := range relevantActions {
		args.Add("event", string(a))
	}
	return args
}

// relevantEvent reports whether a docker event should trigger a rescan. It
// repeats the server-side filter client-side as defence in depth (older
// daemons, or a filter the daemon silently ignores). Actions with a
// ": <detail>" suffix, such as "health_status: unhealthy", match on the
// part before the colon.
func relevantEvent(msg events.Message) bool {
	if msg.Type != "" && msg.Type != events.ContainerEventType {
		return false
	}
	action, _, _ := strings.Cut(string(msg.Action), ":")
	action = strings.TrimSpace(action)
	for _, a := range relevantActions {
		if action == string(a) {
			return true
		}
	}
	return false
}

// clock abstracts timer creation so the event loop can be tested without
// real sleeps.
type clock interface {
	Now() time.Time
	NewTimer(d time.Duration) clockTimer
}

type clockTimer interface {
	C() <-chan time.Time
	Stop() bool
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) NewTimer(d time.Duration) clockTimer { return realTimer{time.NewTimer(d)} }

type realTimer struct{ t *time.Timer }

func (r realTimer) C() <-chan time.Time { return r.t.C }
func (r realTimer) Stop() bool          { return r.t.Stop() }

// eventLoop turns docker events and resync ticks into rescans.
type eventLoop struct {
	// debounce is the trailing debounce window. Zero rescans on every
	// relevant event immediately.
	debounce time.Duration
	clock    clock
	logger   *slog.Logger
	// observer, when non-nil, is told about every event received,
	// relevant or not.
	observer Observer
}

// run blocks until ctx is cancelled or the event stream closes. scan does a
// full rescan and publish; it returns false when ctx was cancelled while
// publishing, which ends the loop.
//
// A relevant event arms a timer for debounce; each further relevant event
// pushes it back by debounce, but never past MaxWaitFactor*debounce after
// the first event of the burst. A resync tick always scans right away and
// cancels any pending debounced scan, since the resync scan is a full scan
// anyway.
func (l eventLoop) run(ctx context.Context, evCh <-chan events.Message, errCh <-chan error, resyncC <-chan time.Time, scan func() bool) error {
	var (
		timer      clockTimer
		timerC     <-chan time.Time // nil (blocks forever) while nothing is pending
		burstStart time.Time
	)
	cancelPending := func() {
		if timer != nil {
			timer.Stop()
		}
		timer, timerC = nil, nil
	}
	defer cancelPending()

	maxWait := l.debounce * MaxWaitFactor

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-resyncC:
			cancelPending()
			if !scan() {
				return ctx.Err()
			}
		case <-timerC:
			timer, timerC = nil, nil
			if !scan() {
				return ctx.Err()
			}
		case msg, ok := <-evCh:
			if !ok {
				return fmt.Errorf("docker event stream closed unexpectedly")
			}
			if l.observer != nil {
				l.observer.DockerEvent(string(msg.Action))
			}
			if !relevantEvent(msg) {
				l.logger.Debug("ignoring docker event", "type", msg.Type, "action", msg.Action, "id", msg.Actor.ID)
				continue
			}
			if l.debounce <= 0 {
				if !scan() {
					return ctx.Err()
				}
				continue
			}
			now := l.clock.Now()
			if timer == nil {
				burstStart = now
			}
			wait := l.debounce
			if remaining := burstStart.Add(maxWait).Sub(now); remaining < wait {
				wait = max(remaining, 0)
			}
			cancelPending()
			timer = l.clock.NewTimer(wait)
			timerC = timer.C()
		case err, ok := <-errCh:
			if !ok {
				errCh = nil
				continue
			}
			if err != nil {
				l.logger.Error("docker event stream error, relying on periodic resync", "error", err)
			}
		}
	}
}
