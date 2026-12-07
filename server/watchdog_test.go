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
		w.beat()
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
