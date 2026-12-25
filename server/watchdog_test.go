package server

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestStallWatchAbortsSilentRun(t *testing.T) {
	e := &Engine{}
	ctx, cancel := context.WithCancelCause(context.Background())
	var beats atomic.Int64
	w := e.startStallWatch("test", 300*time.Millisecond, cancel, func() { beats.Add(1) })
	defer w.close()
	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("watchdog never fired")
	}
	if !errors.Is(context.Cause(ctx), errWorkStalled) {
		t.Fatalf("cause %v", context.Cause(ctx))
	}
	if !w.stalled.Load() {
		t.Fatal("stalled flag not set")
	}
}

func TestStallWatchSparesActiveRun(t *testing.T) {
	e := &Engine{}
	ctx, cancel := context.WithCancelCause(context.Background())
	w := e.startStallWatch("test", 2*time.Second, cancel, nil)
	defer w.close()
	for i := 0; i < 12; i++ {
		time.Sleep(500 * time.Millisecond)
		w.progressed() // an active run makes tool calls (R7)
	}
	if ctx.Err() != nil {
		t.Fatal("active run was aborted")
	}
}

func TestStallWatchDisabled(t *testing.T) {
	e := &Engine{}
	ctx, cancel := context.WithCancelCause(context.Background())
	w := e.startStallWatch("test", 0, cancel, nil)
	defer w.close()
	time.Sleep(200 * time.Millisecond)
	if ctx.Err() != nil {
		t.Fatal("disabled watchdog fired")
	}
}

func TestNoteStallCounts(t *testing.T) {
	e := &Engine{}
	if e.noteStall(7) != 1 || e.noteStall(7) != 2 || e.noteStall(8) != 1 {
		t.Fatal("per-intent stall counting broken")
	}
}

func TestNoteIdleKicksPlannerRateLimited(t *testing.T) {
	e := &Engine{}
	task := &Task{ID: "t1", notify: make(chan struct{}, 1)}
	e.noteIdle(task, "w1") // first idle poll: arms, does not kick
	select {
	case <-task.notify:
		t.Fatal("first idle poll must not kick")
	default:
	}
	e.idleKicks.Store("t1", func() *atomic.Int64 { a := new(atomic.Int64); a.Store(time.Now().Add(-2 * defaultIdleKick).UnixNano()); return a }())
	e.noteIdle(task, "w1")
	select {
	case <-task.notify:
	default:
		t.Fatal("idle worker did not wake the planner")
	}
	e.noteIdle(task, "w2") // within the window: no second kick
	select {
	case <-task.notify:
		t.Fatal("kick not rate-limited")
	default:
	}
}

func TestStallWatchAbortsChattyRunWithoutToolProgress(t *testing.T) {
	e := &Engine{}
	ctx, cancel := context.WithCancelCause(context.Background())
	w := e.startStallWatch("chatty", 500*time.Millisecond, cancel, nil)
	defer w.close()
	deadline := time.After(10 * time.Second)
	for ctx.Err() == nil {
		select {
		case <-deadline:
			t.Fatal("chatty run without tool progress was never aborted")
		case <-time.After(100 * time.Millisecond):
			w.beat() // thoughts keep streaming, no tool calls
		}
	}
	if !errors.Is(context.Cause(ctx), errWorkStalled) {
		t.Fatal(context.Cause(ctx))
	}
}
