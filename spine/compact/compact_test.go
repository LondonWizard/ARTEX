package compact

import (
	"errors"
	"testing"
)

// TestD8_EmptyBodyContinuesDegradedOnce is the acceptance test: inject an empty model
// response; assert the pipeline continues (the original input is returned) and the
// degradation is recorded exactly once.
func TestD8_EmptyBodyContinuesDegradedOnce(t *testing.T) {
	var logCount int
	var calls int
	empty := func(in string) (string, error) {
		calls++
		return "", nil // the "empty body from model" failure
	}

	res := Run(empty, "original pipeline input", func(string) { logCount++ })

	if !res.Degraded {
		t.Fatal("empty body must mark the step degraded")
	}
	if res.Output != "original pipeline input" {
		t.Fatalf("pipeline must continue with the original input, got %q", res.Output)
	}
	if res.Reason != ErrEmptyBody.Error() {
		t.Fatalf("reason = %q", res.Reason)
	}
	if logCount != 1 {
		t.Fatalf("degradation must be recorded exactly once, got %d", logCount)
	}
	if calls != 1 {
		t.Fatalf("must not retry the compactor, called %d times", calls)
	}
}

func TestD8_SuccessPassesThrough(t *testing.T) {
	var logCount int
	res := Run(func(in string) (string, error) { return "small", nil }, "big", func(string) { logCount++ })
	if res.Degraded || res.Output != "small" || logCount != 0 {
		t.Fatalf("success path wrong: %+v log=%d", res, logCount)
	}
}

func TestD8_ErrorIsSoft(t *testing.T) {
	res := Run(func(in string) (string, error) { return "", errors.New("boom") }, "in", nil)
	if !res.Degraded || res.Output != "in" || res.Reason != "boom" {
		t.Fatalf("error must be soft: %+v", res)
	}
}

func TestD8_PanicIsSoft(t *testing.T) {
	res := Run(func(in string) (string, error) { panic("kaboom") }, "in", nil)
	if !res.Degraded || res.Output != "in" {
		t.Fatalf("panic must be caught and softened: %+v", res)
	}
}

func TestD8_NilCompactorDegrades(t *testing.T) {
	res := Run(nil, "in", nil)
	if !res.Degraded || res.Output != "in" {
		t.Fatalf("nil compactor must degrade: %+v", res)
	}
}
