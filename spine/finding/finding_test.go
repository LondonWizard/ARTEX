package finding

import (
	"testing"
	"time"
)

func threeIndependent() []Evidence {
	return []Evidence{
		{Ref: "e1", Source: "nmap"},
		{Ref: "e2", Source: "tls-probe"},
		{Ref: "e3", Source: "http-probe"},
	}
}

// TestD7_StateMachine is the table-driven acceptance test over every transition,
// including the negative cases the spec names: two evidence items must not verify, a
// failed replay must not verify, a missing control must not verify.
func TestD7_StateMachine(t *testing.T) {
	okReplay := Replay{Attempted: true, Reproduced: true}
	okControl := &Control{Present: true, Valid: true}

	cases := []struct {
		name       string
		ev         []Evidence
		replay     Replay
		control    *Control
		wantState  State
		wantReason string // substring expected in Reason on non-verify
	}{
		{
			name: "full gate verifies", ev: threeIndependent(), replay: okReplay,
			control: okControl, wantState: Verified,
		},
		{
			name: "two evidence does not verify",
			ev:   []Evidence{{Ref: "e1", Source: "nmap"}, {Ref: "e2", Source: "tls-probe"}},
			replay: okReplay, control: okControl,
			wantState: Candidate, wantReason: "insufficient_independent_evidence",
		},
		{
			name: "three refs one source is not independent",
			ev: []Evidence{
				{Ref: "e1", Source: "nmap"}, {Ref: "e2", Source: "nmap"}, {Ref: "e3", Source: "nmap"},
			},
			replay: okReplay, control: okControl,
			wantState: Candidate, wantReason: "insufficient_independent_evidence",
		},
		{
			name: "failed replay does not verify", ev: threeIndependent(),
			replay:  Replay{Attempted: true, Reproduced: false},
			control: okControl, wantState: Candidate, wantReason: "replay_did_not_reproduce",
		},
		{
			name: "missing control does not verify", ev: threeIndependent(),
			replay: okReplay, control: nil,
			wantState: Candidate, wantReason: "control_missing",
		},
		{
			name: "failing control does not verify", ev: threeIndependent(),
			replay: okReplay, control: &Control{Present: true, Valid: false},
			wantState: Candidate, wantReason: "control_failing",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := NewCandidate("f-" + c.name)
			f.Evidence, f.Replay, f.Control = c.ev, c.replay, c.control
			got := f.Verify()
			if got != c.wantState {
				t.Fatalf("state = %q, want %q (reason %q)", got, c.wantState, f.Reason)
			}
			if c.wantReason != "" && !contains(f.Reason, c.wantReason) {
				t.Fatalf("reason = %q, want substring %q", f.Reason, c.wantReason)
			}
			if c.wantState == Candidate && got == Verified {
				t.Fatal("must not silently upgrade")
			}
		})
	}
}

// TestD7_Refute: refutation is explicit and recorded.
func TestD7_Refute(t *testing.T) {
	f := NewCandidate("f1")
	at := time.Now()
	if f.Refute("reviewer", "banner was a honeypot", at) != Refuted {
		t.Fatal("expected refuted")
	}
	if f.RefutedBy != "reviewer" || f.Reason == "" {
		t.Fatal("refutation must record who and why")
	}
}

// TestD7_VerifyOnlyActsOnCandidate: Verify on a refuted finding is a no-op.
func TestD7_VerifyOnlyActsOnCandidate(t *testing.T) {
	f := NewCandidate("f1")
	f.Refute("r", "why", time.Now())
	if f.Verify() != Refuted {
		t.Fatal("Verify must not resurrect a refuted finding")
	}
}

// TestD9_DowngradeWithoutControl is the D9 acceptance test: a claim submitted without
// a control is downgraded and the reason is recorded.
func TestD9_DowngradeWithoutControl(t *testing.T) {
	f := NewCandidate("claim-1")
	f.Evidence = threeIndependent()
	f.Replay = Replay{Attempted: true, Reproduced: true}
	f.Control = nil // no control submitted

	if ok := f.EnforceDifferential(); ok {
		t.Fatal("a claim with no control must not be reportable")
	}
	if f.State != Downgraded {
		t.Fatalf("state = %q, want downgraded", f.State)
	}
	if f.Reason != "control_missing" {
		t.Fatalf("reason = %q, want control_missing", f.Reason)
	}
}

// TestD9_DowngradeFailingControl: a present-but-failing control is also downgraded.
func TestD9_DowngradeFailingControl(t *testing.T) {
	f := NewCandidate("claim-2")
	f.Control = &Control{Present: true, Valid: false}
	if f.EnforceDifferential() {
		t.Fatal("a failing control must downgrade")
	}
	if f.State != Downgraded || f.Reason != "control_failing" {
		t.Fatalf("got state=%q reason=%q", f.State, f.Reason)
	}
}

// TestD9_ValidControlPasses: a valid control leaves the finding reportable.
func TestD9_ValidControlPasses(t *testing.T) {
	f := NewCandidate("claim-3")
	f.Control = &Control{Present: true, Valid: true}
	if !f.EnforceDifferential() {
		t.Fatal("a valid control must be reportable")
	}
	if f.State == Downgraded {
		t.Fatal("must not downgrade a valid control")
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
