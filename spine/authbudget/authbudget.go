// Package authbudget implements D4: an authentication-attempt budget consulted
// *before* every attempt, scoped per target (and per account when one is known).
//
// The defect: there was no budget, so the scanner drove a console into
// "429 AUTHENTICATION_FAILED_LIMIT_REACHED" and locked the operator out of his own
// device until the window expired. The budget is checked before the request is
// composed, not after a 429 arrives.
//
// Rules:
//
//	attempts_per_host_per_hour   default 10
//	honour Retry-After           always; back off that target for the stated interval
//	global_backoff_on_429        yes, per target, not global
//	explicit_override            required to exceed the budget; must be recorded
package authbudget

import (
	"sync"
	"time"
)

// Default budget parameters.
const (
	DefaultAttemptsPerHour = 10
	// DefaultBackoff is used when a 429 carries no Retry-After.
	DefaultBackoff = time.Hour
)

// Key identifies a budget scope: a target host, optionally narrowed by account.
type Key struct {
	Host    string
	Account string // "" when no account identifier is known
}

// Decision is the result of an admission check.
type Decision struct {
	Allowed bool
	// Reason on refusal: "backoff_429" or "rate_limited". Empty on allow.
	Reason string
	// RetryAt, on a backoff refusal, is when the target may be contacted again.
	RetryAt time.Time
	// Overridden is true when the attempt was allowed only because of an explicit override.
	Overridden bool
}

// Record is an audit entry. Every refusal, every override, and every observed 429
// is recorded, so a local refusal is never silent.
type Record struct {
	TS     time.Time
	Key    Key
	Event  string // "refused", "override", "observed_429", "attempt"
	Reason string
	Detail string
}

// Budget is the per-target attempt budget. It performs no I/O; a caller consults
// Admit before composing a request and reports outcomes back via Observe429.
type Budget struct {
	mu           sync.Mutex
	perHour      int
	now          func() time.Time
	attempts     map[Key][]time.Time
	backoffUntil map[Key]time.Time
	records      []Record
}

// Option configures a Budget.
type Option func(*Budget)

// WithAttemptsPerHour overrides the default hourly cap.
func WithAttemptsPerHour(n int) Option { return func(b *Budget) { b.perHour = n } }

// WithClock injects a clock, for deterministic tests.
func WithClock(now func() time.Time) Option { return func(b *Budget) { b.now = now } }

// New builds a Budget.
func New(opts ...Option) *Budget {
	b := &Budget{
		perHour:      DefaultAttemptsPerHour,
		now:          time.Now,
		attempts:     map[Key][]time.Time{},
		backoffUntil: map[Key]time.Time{},
	}
	for _, o := range opts {
		o(b)
	}
	return b
}

// pruneLocked drops attempt timestamps older than one hour for a key.
func (b *Budget) pruneLocked(k Key, now time.Time) {
	cutoff := now.Add(-time.Hour)
	in := b.attempts[k]
	out := in[:0]
	for _, t := range in {
		if t.After(cutoff) {
			out = append(out, t)
		}
	}
	b.attempts[k] = out
}

// Admit decides whether an authentication attempt may be made against k, and — on
// allow — records the attempt so it counts toward the hourly cap. It is the single
// gate a caller consults before composing a request.
//
// Order of checks: an active 429 backoff refuses first ("backoff_429"); then the
// hourly cap ("rate_limited"). On allow the attempt timestamp is recorded.
func (b *Budget) Admit(k Key) Decision {
	return b.admit(k, false)
}

// AdmitWithOverride is like Admit but, when the budget would refuse, allows the
// attempt anyway and records the override. An override bypasses both the backoff
// and the hourly cap — it is the explicit, recorded escape hatch the spec requires.
func (b *Budget) AdmitWithOverride(k Key, reason string) Decision {
	d := b.admit(k, true)
	if d.Overridden {
		b.mu.Lock()
		b.records = append(b.records, Record{
			TS: b.now(), Key: k, Event: "override", Reason: "explicit_override", Detail: reason,
		})
		b.mu.Unlock()
	}
	return d
}

func (b *Budget) admit(k Key, override bool) Decision {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()

	// 1. 429 backoff.
	if until, ok := b.backoffUntil[k]; ok && now.Before(until) {
		if override {
			b.recordAttemptLocked(k, now)
			return Decision{Allowed: true, Overridden: true}
		}
		b.records = append(b.records, Record{
			TS: now, Key: k, Event: "refused", Reason: "backoff_429",
			Detail: "backing off until " + until.Format(time.RFC3339),
		})
		return Decision{Allowed: false, Reason: "backoff_429", RetryAt: until}
	}

	// 2. Hourly cap.
	b.pruneLocked(k, now)
	if len(b.attempts[k]) >= b.perHour {
		if override {
			b.recordAttemptLocked(k, now)
			return Decision{Allowed: true, Overridden: true}
		}
		b.records = append(b.records, Record{
			TS: now, Key: k, Event: "refused", Reason: "rate_limited",
			Detail: "hourly cap reached",
		})
		return Decision{Allowed: false, Reason: "rate_limited"}
	}

	// Allowed: count it.
	b.recordAttemptLocked(k, now)
	return Decision{Allowed: true}
}

func (b *Budget) recordAttemptLocked(k Key, now time.Time) {
	b.attempts[k] = append(b.attempts[k], now)
	b.records = append(b.records, Record{TS: now, Key: k, Event: "attempt"})
}

// Observe429 records that the target returned a 429 and backs that target off. If
// retryAfter > 0 it is honoured exactly; otherwise DefaultBackoff is used. The
// backoff is per target, never global.
func (b *Budget) Observe429(k Key, retryAfter time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	d := retryAfter
	if d <= 0 {
		d = DefaultBackoff
	}
	until := now.Add(d)
	// Never shorten an existing, longer backoff.
	if cur, ok := b.backoffUntil[k]; !ok || until.After(cur) {
		b.backoffUntil[k] = until
	}
	b.records = append(b.records, Record{
		TS: now, Key: k, Event: "observed_429", Reason: "429",
		Detail: "retry_after=" + d.String(),
	})
}

// BackoffUntil returns the current backoff expiry for a key and whether one is set.
func (b *Budget) BackoffUntil(k Key) (time.Time, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.backoffUntil[k]
	return t, ok
}

// Records returns a copy of the audit log.
func (b *Budget) Records() []Record {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Record(nil), b.records...)
}
