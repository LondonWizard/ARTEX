package replay

import (
	"context"
	"testing"
)

// A concurrent double-spend separates from the sequential control: the Trials
// predicate CONFIRMS it, where a single-shot assertion on a seeded balance was
// the brittle pattern leg 1 withheld as STALE.
func TestTrialsRaceReproduced(t *testing.T) {
	s := labApp(t)
	defer s.Close()
	b := &Bundle{
		Target: s.URL, Class: "race-condition", Title: "double-spend",
		Setup: []Step{{Name: "register", Method: "POST", URL: "/register", Body: "user=t{{nonce}}",
			Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, Expect: &Assertion{Status: 200}}},
		Trials: &Trials{
			N: 20, Concurrent: true,
			Marker:     Step{Name: "withdraw_concurrent", Method: "POST", URL: "/withdraw"},
			Control:    Step{Name: "withdraw_sequential", Method: "POST", URL: "/withdraw"},
			Success:    Assertion{Status: 200},
			MinSuccess: 2,
		},
	}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), b, Options{})
	if res.Verdict != Reproduced {
		t.Fatalf("verdict %s: %s (trial=%+v)", res.Verdict, res.Reason, res.Trial)
	}
	if res.Trial == nil || res.Trial.OracleVerdict != "CONFIRMED" {
		t.Fatalf("trial result not confirmed: %+v", res.Trial)
	}
	if res.Trial.MarkerWins <= res.Trial.ControlWins {
		t.Fatalf("marker did not beat control: %+v", res.Trial)
	}
	if res.Trial.Predicate == "" {
		t.Fatalf("predicate version not recorded")
	}
}

// A benign endpoint where both arms behave identically must NOT confirm: the
// control is a coin flip, so no separation is trusted.
func TestTrialsNoSeparation(t *testing.T) {
	s := labApp(t)
	defer s.Close()
	b := &Bundle{
		Target: s.URL, Class: "race-condition",
		Setup: []Step{{Name: "register", Method: "POST", URL: "/register", Body: "user=n{{nonce}}",
			Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, Expect: &Assertion{Status: 200}}},
		Trials: &Trials{
			N: 10, Concurrent: false,
			Marker:  Step{Name: "bal_a", Method: "GET", URL: "/balance"},
			Control: Step{Name: "bal_b", Method: "GET", URL: "/balance"},
			Success: Assertion{Status: 200}, // both always 200 -> no separation
		},
	}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), b, Options{})
	if res.Verdict == Reproduced {
		t.Fatalf("benign endpoint must not reproduce: %s (trial=%+v)", res.Reason, res.Trial)
	}
}

// trials is mutually exclusive with race / top-level control.
func TestTrialsValidationMutualExclusion(t *testing.T) {
	b := &Bundle{
		Target: "https://x", Class: "race-condition",
		Trials:  &Trials{N: 10, Marker: Step{Name: "m", Method: "GET", URL: "/"}, Control: Step{Name: "c", Method: "GET", URL: "/"}, Success: Assertion{Status: 200}},
		Control: &Control{Steps: []Step{{Name: "z", Method: "GET", URL: "/"}}},
	}
	if err := b.Validate(); err == nil {
		t.Fatal("trials + top-level control must be rejected")
	}
}
