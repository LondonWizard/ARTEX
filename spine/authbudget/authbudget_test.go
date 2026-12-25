package authbudget

import (
	"testing"
	"time"
)

// TestD4_ReplayFiveThen429 is the acceptance test: replay the observed sequence —
// five failures followed by a 429 — and assert the sixth attempt is refused locally,
// the refusal is recorded with the reason, and no further request reaches the target
// until the window clears.
func TestD4_ReplayFiveThen429(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	b := New(WithClock(clock)) // default 10/hour; the refusal here is the 429 backoff
	k := Key{Host: "console.appliance.example", Account: "operator"}

	// Five authentication attempts, each admitted (budget not yet exhausted).
	for i := 0; i < 5; i++ {
		if d := b.Admit(k); !d.Allowed {
			t.Fatalf("attempt %d should be admitted, got refusal %q", i+1, d.Reason)
		}
	}

	// The target returns 429 with Retry-After: 900s.
	b.Observe429(k, 900*time.Second)

	// The sixth attempt must be refused locally, before composing a request.
	d := b.Admit(k)
	if d.Allowed {
		t.Fatal("sixth attempt must be refused locally after the 429")
	}
	if d.Reason != "backoff_429" {
		t.Fatalf("expected reason backoff_429, got %q", d.Reason)
	}
	wantRetry := now.Add(900 * time.Second)
	if !d.RetryAt.Equal(wantRetry) {
		t.Fatalf("RetryAt = %v, want %v", d.RetryAt, wantRetry)
	}

	// The refusal is recorded with its reason.
	var foundRefusal bool
	for _, r := range b.Records() {
		if r.Event == "refused" && r.Reason == "backoff_429" {
			foundRefusal = true
		}
	}
	if !foundRefusal {
		t.Fatal("refusal must be recorded with its reason")
	}

	// No further request reaches the target until the window clears: still refused
	// at 899s, admitted again at 900s.
	now = now.Add(899 * time.Second)
	if b.Admit(k).Allowed {
		t.Fatal("still within backoff window at 899s, must be refused")
	}
	now = now.Add(time.Second) // now exactly at the retry instant
	if !b.Admit(k).Allowed {
		t.Fatal("after the window clears the target may be contacted again")
	}
}

// TestD4_HourlyCap: the default cap of 10/hour refuses the 11th attempt as
// "rate_limited", independent of any 429.
func TestD4_HourlyCap(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	b := New(WithClock(func() time.Time { return now }), WithAttemptsPerHour(10))
	k := Key{Host: "h"}
	for i := 0; i < 10; i++ {
		if !b.Admit(k).Allowed {
			t.Fatalf("attempt %d should be allowed", i+1)
		}
	}
	d := b.Admit(k)
	if d.Allowed || d.Reason != "rate_limited" {
		t.Fatalf("11th must be rate_limited, got allowed=%v reason=%q", d.Allowed, d.Reason)
	}
	// An hour later the window has rolled and attempts are allowed again.
	now = now.Add(time.Hour + time.Second)
	if !b.Admit(k).Allowed {
		t.Fatal("after an hour the cap window should have rolled")
	}
}

// TestD4_PerTargetBackoff: a 429 on one target does not back off another (per target,
// not global).
func TestD4_PerTargetBackoff(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	b := New(WithClock(func() time.Time { return now }))
	a := Key{Host: "a"}
	c := Key{Host: "c"}
	b.Observe429(a, time.Minute)
	if b.Admit(a).Allowed {
		t.Fatal("target a must be backed off")
	}
	if !b.Admit(c).Allowed {
		t.Fatal("target c must be unaffected by a's 429")
	}
}

// TestD4_Override: an explicit override exceeds the budget and is recorded.
func TestD4_Override(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	b := New(WithClock(func() time.Time { return now }))
	k := Key{Host: "h"}
	b.Observe429(k, time.Hour)
	if b.Admit(k).Allowed {
		t.Fatal("precondition: should be backed off")
	}
	d := b.AdmitWithOverride(k, "operator authorised manual retry")
	if !d.Allowed || !d.Overridden {
		t.Fatalf("override should allow and flag Overridden, got %+v", d)
	}
	var found bool
	for _, r := range b.Records() {
		if r.Event == "override" {
			found = true
		}
	}
	if !found {
		t.Fatal("override must be recorded")
	}
}

// TestD4_NoRetryAfterUsesDefault: a 429 with no Retry-After uses DefaultBackoff.
func TestD4_NoRetryAfterUsesDefault(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	b := New(WithClock(func() time.Time { return now }))
	k := Key{Host: "h"}
	b.Observe429(k, 0)
	until, ok := b.BackoffUntil(k)
	if !ok || !until.Equal(now.Add(DefaultBackoff)) {
		t.Fatalf("default backoff not applied: ok=%v until=%v", ok, until)
	}
}
