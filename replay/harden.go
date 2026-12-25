package replay

import (
	"fmt"
	"strings"
)

// Leg-7 PoC clean-state hardening (the gate-clearer for the leg-6 LEDGER-10
// false-confirm). A finding whose REPRODUCED verdict RESTS on a volatile frozen
// literal -- a flag/token/secret value ARTEX only knows because it OBSERVED it in
// a response this run, absent from the bundle's own requests -- is not
// clean-state robust. ARTEX replays against the SAME live deployment the hunter
// attacked, so that literal still matches; an INDEPENDENT scorer that reseeds the
// target sees the value rotate and the pinned assertion fails (even though the
// vuln itself reproduces). That exact gap produced leg-6's one false_confirmed.
//
// This file lets ARTEX's confirm decision MATCH a reseeding independent replayer:
// when a REPRODUCED proof depends on such literals, strip them if the proof still
// holds on the robust assertions, and refuse to confirm when it does not. The
// detector reuses the R2 lint heuristic (stateLiteral + producedText) so the gate
// and the advisory lint can never diverge.

// volatileLiterals returns the frozen high-entropy tokens inside lit that this
// bundle never sends or creates. A value with "{{...}}" is re-derived each run
// (robust) and is never volatile; an empty literal has none.
func volatileLiterals(lit, produced string) []string {
	if lit == "" || strings.Contains(lit, "{{") {
		return nil
	}
	var out []string
	for _, tok := range stateLiteral.FindAllString(lit, -1) {
		if !strings.Contains(produced, tok) {
			out = append(out, tok)
		}
	}
	return out
}

// assertVolatile reports whether assertion a's POSITIVE-presence match depends on
// a volatile frozen literal. Only presence matches can manufacture a false
// confirm from stale state: body_contains, json_equals values, header_contains
// values. body_not_contains (asserting ABSENCE) and body_regex (a SHAPE) survive
// a clean-state reseed and are the robust forms the authoring guidance steers to,
// so they are never treated as brittle.
func assertVolatile(a Assertion, produced string) bool {
	if len(volatileLiterals(a.BodyContains, produced)) > 0 {
		return true
	}
	for _, v := range a.JSONEquals {
		if len(volatileLiterals(v, produced)) > 0 {
			return true
		}
	}
	for _, v := range a.HeaderContains {
		if len(volatileLiterals(v, produced)) > 0 {
			return true
		}
	}
	return false
}

// BrittleAssertIdx returns the indices into b.Assert whose positive-presence
// match rests on a volatile frozen literal. These are the assertions a reseeding
// independent replayer cannot satisfy even when the vuln reproduces.
func (b *Bundle) BrittleAssertIdx() []int {
	produced := b.producedText()
	var out []int
	for i, a := range b.Assert {
		if assertVolatile(a, produced) {
			out = append(out, i)
		}
	}
	return out
}

// WithoutAsserts returns a shallow copy of the bundle with the given assertion
// indices removed (Setup/Steps/Control are shared read-only; only Assert is
// replaced). Used to harden a proof down to its clean-state-robust assertions.
func (b *Bundle) WithoutAsserts(drop []int) *Bundle {
	dropped := make(map[int]bool, len(drop))
	for _, i := range drop {
		dropped[i] = true
	}
	nb := *b
	nb.Assert = nil
	for i, a := range b.Assert {
		if !dropped[i] {
			nb.Assert = append(nb.Assert, a)
		}
	}
	return &nb
}

// RobustWithout reports whether the bundle's proof survives removing the given
// assertion indices, judged from an already-computed Reproduced Result (no new
// traffic): (1) at least one assertion remains, (2) every run passed all the
// REMAINING assertions, and (3) the negative control still FAILS at least one
// remaining assertion. If all three hold, the robust subset alone isolates the
// bug from its control and the dropped literals were redundant; otherwise the
// proof rests on a value a reseeder would not match. Returns (survives, reason).
func RobustWithout(b *Bundle, res *Result, drop []int) (bool, string) {
	dropped := make(map[int]bool, len(drop))
	for _, i := range drop {
		dropped[i] = true
	}
	remaining := 0
	for i := range b.Assert {
		if !dropped[i] {
			remaining++
		}
	}
	if remaining == 0 {
		return false, "every assertion pinned a volatile observed literal; no clean-state-robust discriminator remains"
	}
	for _, r := range res.Runs {
		for _, ar := range r.Asserts {
			if ar.Index < 0 || dropped[ar.Index] { // race/expect markers, or dropped
				continue
			}
			if !ar.Pass {
				return false, fmt.Sprintf("run %d still fails robust assertion %d", r.Run, ar.Index)
			}
		}
	}
	if res.Control == nil {
		return false, "no negative control to isolate the bug"
	}
	for _, ar := range res.Control.Asserts {
		if ar.Index < 0 || dropped[ar.Index] {
			continue
		}
		if !ar.Pass {
			return true, "" // control fails a robust assertion -> robust subset isolates the bug
		}
	}
	return false, "the negative control is excluded only by a volatile literal; the robust assertions alone do not isolate the bug"
}
