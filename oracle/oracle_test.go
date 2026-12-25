package oracle

import (
	"strconv"
	"testing"
)

func ctrl(s Signal) *Signal { s.Performed = true; return &s }

func TestSSTIConfirmedOnlyWithPassingControl(t *testing.T) {
	a := NewAttempt(SSTI, "app.example.com", "https://app.example.com")
	prod := strconv.Itoa(a.Product)

	// marker evaluated (product present), control (literal template) did not.
	v, nc, _ := Evaluate(a, Signal{Status: 200, Body: "result=" + prod}, ctrl(Signal{Status: 200, Body: "result=${a*b}"}))
	if v != Confirmed || !nc {
		t.Fatalf("expected CONFIRMED with passing control, got %s nc=%v", v, nc)
	}
}

func TestSSTIHoneypotEchoNotConfirmed(t *testing.T) {
	// A honeypot/benign echo returns the product in BOTH the marker response and
	// the literal-template control: the signal is not attacker-controlled, so the
	// oracle must NOT confirm (this is the F1 anti-fabrication guarantee).
	a := NewAttempt(SSTI, "app.example.com", "https://app.example.com")
	prod := strconv.Itoa(a.Product)
	v, nc, _ := Evaluate(a, Signal{Status: 200, Body: prod}, ctrl(Signal{Status: 200, Body: prod}))
	if v == Confirmed {
		t.Fatalf("honeypot echo must NOT be CONFIRMED, got %s", v)
	}
	if v != Inconclusive || nc {
		t.Fatalf("expected INCONCLUSIVE with failed control, got %s nc=%v", v, nc)
	}
}

func TestSSTINotReproducedWhenProductAbsent(t *testing.T) {
	a := NewAttempt(SSTI, "app.example.com", "")
	v, _, _ := Evaluate(a, Signal{Status: 200, Body: "no eval here"}, ctrl(Signal{Status: 200, Body: "literal"}))
	if v != NotReproduced {
		t.Fatalf("expected NOT_REPRODUCED, got %s", v)
	}
}

func TestMandatoryNegativeControlMissingIsSkipped(t *testing.T) {
	a := NewAttempt(SSTI, "app.example.com", "")
	prod := strconv.Itoa(a.Product)
	// Even a perfect-looking marker hit cannot confirm without a control.
	if v, _, _ := Evaluate(a, Signal{Status: 200, Body: prod}, nil); v != Skipped {
		t.Fatalf("nil control must be SKIPPED, got %s", v)
	}
	if v, _, _ := Evaluate(a, Signal{Status: 200, Body: prod}, &Signal{Performed: false}); v != Skipped {
		t.Fatalf("not-performed control must be SKIPPED, got %s", v)
	}
}

func TestSingleShotIsInconclusiveNotConfirmed(t *testing.T) {
	a := NewAttempt(SSTI, "app.example.com", "")
	prod := strconv.Itoa(a.Product)
	v, _, _ := Evaluate(a, Signal{Status: 200, Body: prod, SingleShot: true}, ctrl(Signal{Status: 200, Body: "literal"}))
	if v != Inconclusive {
		t.Fatalf("single-shot primitive must be INCONCLUSIVE, got %s", v)
	}
}

func TestOpenRedirect(t *testing.T) {
	a := NewAttempt(OpenRedirect, "app.example.com", "https://app.example.com")
	// marker goes off-origin, control stays on-origin -> confirmed
	v, _, _ := Evaluate(a,
		Signal{Status: 302, LocationHeader: "https://" + a.OffOriginHost + "/x"},
		ctrl(Signal{Status: 302, LocationHeader: "/dashboard"}))
	if v != Confirmed {
		t.Fatalf("expected CONFIRMED open redirect, got %s", v)
	}
	// control also off-origin -> inconclusive
	v, _, _ = Evaluate(a,
		Signal{Status: 302, LocationHeader: "https://" + a.OffOriginHost + "/x"},
		ctrl(Signal{Status: 302, LocationHeader: "https://somewhere-else.test/y"}))
	if v != Inconclusive {
		t.Fatalf("expected INCONCLUSIVE when control also off-origin, got %s", v)
	}
}

func TestCORS(t *testing.T) {
	a := NewAttempt(CORS, "api.example.com", "https://api.example.com")
	v, _, _ := Evaluate(a,
		Signal{Status: 200, ACAO: a.OffOriginOrigin, ACAC: true},
		ctrl(Signal{Status: 200, ACAO: ""}))
	if v != Confirmed {
		t.Fatalf("expected CONFIRMED credentialed CORS, got %s", v)
	}
	// reflected but no credentials -> not reproduced
	v, _, _ = Evaluate(a,
		Signal{Status: 200, ACAO: a.OffOriginOrigin, ACAC: false},
		ctrl(Signal{Status: 200}))
	if v != NotReproduced {
		t.Fatalf("expected NOT_REPRODUCED without credentials, got %s", v)
	}
}

func TestSSRF(t *testing.T) {
	a := NewAttempt(SSRF, "app.example.com", "")
	v, _, _ := Evaluate(a, Signal{OOBCallbackHit: true}, ctrl(Signal{OOBCallbackHit: false}))
	if v != Confirmed {
		t.Fatalf("expected CONFIRMED ssrf, got %s", v)
	}
	v, _, _ = Evaluate(a, Signal{OOBCallbackHit: true}, ctrl(Signal{OOBCallbackHit: true}))
	if v != Inconclusive {
		t.Fatalf("expected INCONCLUSIVE when control also called back, got %s", v)
	}
}

func TestIDOR(t *testing.T) {
	a := NewAttempt(IDOR, "app.example.com", "")
	v, _, _ := Evaluate(a,
		Signal{Status: 200, Contains: map[string]bool{a.Nonce: true}},
		ctrl(Signal{Status: 403}))
	if v != Confirmed {
		t.Fatalf("expected CONFIRMED idor, got %s", v)
	}
	// unrelated id also 200 -> maybe public, inconclusive
	v, _, _ = Evaluate(a,
		Signal{Status: 200, Contains: map[string]bool{a.Nonce: true}},
		ctrl(Signal{Status: 200}))
	if v != Inconclusive {
		t.Fatalf("expected INCONCLUSIVE when control not denied, got %s", v)
	}
}

func TestNoOracleClassSkipped(t *testing.T) {
	a := Attempt{Class: Class("mystery"), Target: "x"}
	if v, _, _ := Evaluate(a, Signal{}, ctrl(Signal{})); v != Skipped {
		t.Fatalf("class without an oracle must be SKIPPED, got %s", v)
	}
	if HasOracle(Class("mystery")) {
		t.Fatal("HasOracle must be false for unknown class")
	}
}
