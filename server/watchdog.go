package server

import (
	"context"
	"errors"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// U11/U12 -- the Warden's in-process half.
//
// Before: ClaimIntent set state=running with no lease; nothing read the
// engine's lastAct; a hung LLM call or a tool that never returned held a worker
// slot until the per-run wall clock (default 20 min, often 0 = unlimited), and a
// process restart stranded every running intent forever (Frontier serves only
// 'open', and nothing reset 'running' at boot).
//
// Now: every run beats on each activity; a run with no activity for
// stall_after_seconds (default 900, 0 = off) is aborted with errWorkStalled and
// its intent returns to the frontier (max maxStallReclaims times, then blocked);
// at boot all 'running' intents are orphans and are reopened.

var errWorkStalled = errors.New("watchdog: no activity within stall_after_seconds; run aborted and intent reclaimed")

const (
	defaultStallAfter = 15 * time.Minute
	maxStallReclaims  = 2
	heartbeatEvery    = 60 * time.Second
)

type stallWatch struct {
	last     atomic.Int64 // unix nanos of last activity
	progress atomic.Int64 // unix nanos of last tool call/result (R7: liveness is not progress)
	lastDB   atomic.Int64 // unix nanos of last DB heartbeat
	stalled  atomic.Bool
	stopOnce sync.Once
	stop     chan struct{}
}

func (w *stallWatch) beat() { w.last.Store(time.Now().UnixNano()) }

// progressed marks real work (a tool call or its result), which also counts as liveness.
func (w *stallWatch) progressed() {
	now := time.Now().UnixNano()
	w.last.Store(now)
	w.progress.Store(now)
}

func (w *stallWatch) sinceProgress() time.Duration {
	return time.Since(time.Unix(0, w.progress.Load()))
}

func (w *stallWatch) idle() time.Duration { return time.Since(time.Unix(0, w.last.Load())) }

func (w *stallWatch) close() { w.stopOnce.Do(func() { close(w.stop) }) }

// stallAfter reads setting stall_after_seconds (0/negative = disabled).
func (e *Engine) stallAfter() time.Duration {
	if e == nil || e.m == nil || e.m.pg == nil {
		return defaultStallAfter
	}
	v, ok, err := e.m.pg.GetSetting("stall_after_seconds")
	if err != nil || !ok || strings.TrimSpace(v) == "" {
		return defaultStallAfter
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return defaultStallAfter
	}
	if n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}

// startStallWatch arms a watchdog for one run. cancel aborts just this work.
// heartbeat persists liveness (intent updated_at) at most once per minute so an
// out-of-process observer can tell a live run from an orphan.
func (e *Engine) startStallWatch(label string, after time.Duration, cancel context.CancelCauseFunc, heartbeat func()) *stallWatch {
	w := &stallWatch{stop: make(chan struct{})}
	w.progressed()
	if after <= 0 {
		return w
	}
	tick := after / 6
	if tick < 5*time.Second {
		tick = 5 * time.Second
	}
	if tick > 30*time.Second {
		tick = 30 * time.Second
	}
	go func() {
		t := time.NewTicker(tick)
		defer t.Stop()
		for {
			select {
			case <-w.stop:
				return
			case <-t.C:
				if heartbeat != nil && time.Since(time.Unix(0, w.lastDB.Load())) >= heartbeatEvery && w.idle() < after {
					w.lastDB.Store(time.Now().UnixNano())
					heartbeat()
				}
				if idle := w.idle(); idle >= after {
					w.stalled.Store(true)
					log.Printf("[watchdog] %s: no activity for %s (limit %s) -- aborting run", label, idle.Round(time.Second), after)
					cancel(errWorkStalled)
					return
				}
				// R7: streaming thoughts without ever calling a tool is liveness, not progress.
				if sp := w.sinceProgress(); sp >= 2*after {
					w.stalled.Store(true)
					log.Printf("[watchdog] %s: no tool progress for %s (limit %s) despite activity -- aborting run", label, sp.Round(time.Second), 2*after)
					cancel(errWorkStalled)
					return
				}
			}
		}
	}()
	return w
}

// stallReclaims counts watchdog aborts per intent (process-local).
func (e *Engine) noteStall(intentID int64) int {
	v, _ := e.stallCounts.LoadOrStore(intentID, new(atomic.Int64))
	return int(v.(*atomic.Int64).Add(1))
}

// ReclaimOrphanIntents reopens every intent left 'running' by a previous
// process. Called once at engine start, before any worker claims.
//
// Fleet mode (ARTEX_FLEET_COORD) REPLACES this boot-global reclaim with the
// expiry-driven reaper: the "all running intents are orphans" assumption is unsafe
// once a fleet shares the frontier (a live sibling's intent is also 'running'), so
// when coordination is on we start the reaper — which reopens an intent only after
// its lease expires in the shared ledger — and do NOT force-reopen every running
// row at boot.
func (e *Engine) ReclaimOrphanIntents() {
	if e == nil || e.m == nil || e.m.pg == nil {
		return
	}
	if e.coordStore() != nil {
		e.StartFleetReaper()
		return
	}
	// R12: the restart counts as one abnormal end per intent; a deterministic crasher is dead-lettered.
	n, dead, err := e.m.pg.ReclaimRunningIntents(0)
	if err != nil {
		log.Printf("[watchdog] orphan reclaim failed: %v", err)
		return
	}
	if n > 0 || dead > 0 {
		log.Printf("[watchdog] reopened %d intent(s) left running by a previous process; dead-lettered %d", n, dead)
	}
}

// U12b anti-idle: a worker that finds nothing to claim used to sleep 800 ms and
// poll again until the planner's next edge or its 10-minute heartbeat; measured
// on the first range run, 4 of 6 workers sat idle with an empty frontier while
// the planner reviewed. Now an idle worker wakes the planner, at most once per
// idle_kick_seconds (default 90, 0 = off) per task.
const defaultIdleKick = 90 * time.Second

func (e *Engine) idleKickEvery() time.Duration {
	if e == nil || e.m == nil || e.m.pg == nil {
		return defaultIdleKick
	}
	v, ok, err := e.m.pg.GetSetting("idle_kick_seconds")
	if err != nil || !ok || strings.TrimSpace(v) == "" {
		return defaultIdleKick
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return defaultIdleKick
	}
	if n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}

// noteIdle is called when a pool worker found nothing claimable.
func (e *Engine) noteIdle(t *Task, worker string) {
	every := e.idleKickEvery()
	if every <= 0 || t == nil {
		return
	}
	now := time.Now().UnixNano()
	v, _ := e.idleKicks.LoadOrStore(t.ID, new(atomic.Int64))
	last := v.(*atomic.Int64)
	prev := last.Load()
	if time.Duration(now-prev) < every || !last.CompareAndSwap(prev, now) {
		return
	}
	if prev != 0 { // the very first idle poll right after start is not news
		log.Printf("[warden] task %s: worker %s idle with nothing claimable -- waking the planner", t.ID, worker)
		t.Notify()
	}
}
