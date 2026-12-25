// Package finding implements D7 (the candidate -> refuted | verified state machine
// with an evidence gate) and D9 (differential evidence with a control). The two
// belong together: the control that D9 requires for a claim to be reportable is the
// same control the D7 gate requires before a candidate may be verified.
//
// D7: a candidate is promoted to `verified` only when ALL of the following hold:
//   - at least three INDEPENDENT evidence items (distinct sources),
//   - an empirical replay that reproduces the observation,
//   - a recorded control showing the baseline when the condition is absent.
//
// A candidate that cannot satisfy the gate stays `candidate` and is reported as
// such. It is never silently upgraded and never silently dropped. `refuted` is an
// explicit, recorded transition.
//
// D9: every claim carries the observation that proves its own baseline. A claim
// whose control is missing or itself failing is DOWNGRADED, not reported.
package finding

import (
	"fmt"
	"time"
)

// State is a finding's position in the state machine.
type State string

const (
	Candidate  State = "candidate"
	Verified   State = "verified"
	Refuted    State = "refuted"
	Downgraded State = "downgraded" // D9: control missing or failing
)

// Evidence is one supporting item. Independence is by Source: three items from the
// same source count as one for the gate.
type Evidence struct {
	Ref    string
	Source string
}

// Replay records an empirical attempt to reproduce the observation.
type Replay struct {
	Attempted  bool
	Reproduced bool
}

// Control is the differential baseline: the same probe with the condition absent
// (or, for an access-control claim, from a principal that should fail). Present says
// a control was recorded at all; Valid says the baseline behaved as a baseline must
// (i.e. the control itself did not fail).
type Control struct {
	Present bool
	Valid   bool
}

// Finding is a candidate finding moving through the state machine.
type Finding struct {
	ID    string
	State State

	Evidence []Evidence
	Replay   Replay
	Control  *Control

	// Reason records why the finding is in its current state (why it did not verify,
	// why it was downgraded, or why it was refuted). Never silent.
	Reason string

	RefutedBy string
	RefutedAt time.Time
}

// NewCandidate builds a finding in the candidate state.
func NewCandidate(id string) *Finding {
	return &Finding{ID: id, State: Candidate}
}

// independentEvidence counts distinct, non-empty evidence sources.
func (f *Finding) independentEvidence() int {
	seen := map[string]struct{}{}
	for _, e := range f.Evidence {
		if e.Source == "" {
			continue
		}
		seen[e.Source] = struct{}{}
	}
	return len(seen)
}

// GateResult explains a verification attempt.
type GateResult struct {
	Pass   bool
	Reason string // "" on pass; otherwise the first unmet condition
}

// EvaluateGate reports whether the D7 evidence gate is satisfied, without mutating
// state. The conditions are checked in a fixed order so the reason names the first
// one that fails.
func (f *Finding) EvaluateGate() GateResult {
	if n := f.independentEvidence(); n < 3 {
		return GateResult{false, fmt.Sprintf("insufficient_independent_evidence (have %d, need 3)", n)}
	}
	if !f.Replay.Attempted || !f.Replay.Reproduced {
		return GateResult{false, "replay_did_not_reproduce"}
	}
	if f.Control == nil || !f.Control.Present {
		return GateResult{false, "control_missing"}
	}
	if !f.Control.Valid {
		return GateResult{false, "control_failing"}
	}
	return GateResult{Pass: true}
}

// Verify attempts the candidate -> verified transition (D7). On success the state
// becomes Verified. On failure the finding STAYS in its current state (candidate)
// with Reason set — never silently upgraded, never dropped. Verify only acts on a
// candidate; calling it on any other state is a no-op that returns the current state.
func (f *Finding) Verify() State {
	if f.State != Candidate {
		return f.State
	}
	g := f.EvaluateGate()
	if !g.Pass {
		f.Reason = g.Reason
		return f.State // stays candidate
	}
	f.State = Verified
	f.Reason = ""
	return f.State
}

// Refute is the explicit, recorded candidate|verified -> refuted transition.
func (f *Finding) Refute(agent, reason string, at time.Time) State {
	f.State = Refuted
	f.RefutedBy = agent
	f.Reason = reason
	f.RefutedAt = at
	return f.State
}
