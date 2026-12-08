package oracle

import "testing"

func TestTrialSeparation(t *testing.T) {
	cases := []struct {
		name                   string
		mWin, mN, cWin, cN     int
		params                 TrialParams
		want                   Verdict
	}{
		{"too few trials", 1, 1, 0, 1, TrialParams{}, Skipped},
		{"exploit never fired", 0, 10, 0, 10, TrialParams{}, NotReproduced},
		{"below min success", 1, 10, 0, 10, TrialParams{MinSuccess: 3}, NotReproduced},
		{"clean separation 10/10 vs 0/10", 10, 10, 0, 10, TrialParams{}, Confirmed},
		{"race 20/20 vs 0/20", 20, 20, 0, 20, TrialParams{}, Confirmed},
		{"race 15/20 vs 0/20", 15, 20, 0, 20, TrialParams{}, Confirmed},
		{"control is a coin flip", 8, 10, 7, 10, TrialParams{}, Inconclusive},
		{"marker barely fires 2/20 vs 0/20", 2, 20, 0, 20, TrialParams{}, Inconclusive},
		{"counts out of range", 11, 10, 0, 10, TrialParams{}, Skipped},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, p0, pval, why := TrialSeparation(c.mWin, c.mN, c.cWin, c.cN, c.params)
			if v != c.want {
				t.Fatalf("verdict = %q, want %q (p0=%.4f pval=%.4g) why=%v", v, c.want, p0, pval, why)
			}
			if v == Confirmed && pval > c.params.withDefaults().PValueMax {
				t.Fatalf("confirmed but pval %.4g exceeds max", pval)
			}
			if len(why) == 0 {
				t.Fatalf("no reasons returned")
			}
		})
	}
}

// A clean control (0 wins) must still never confirm a single flaky marker shot.
func TestTrialSeparationNoSingleShotConfirm(t *testing.T) {
	// 1 win in 20 marker trials, control clean: must NOT confirm.
	if v, _, _, _ := TrialSeparation(1, 20, 0, 20, TrialParams{}); v == Confirmed {
		t.Fatalf("1/20 marker wins should never be CONFIRMED, got %q", v)
	}
}

// Monotonicity sanity: more marker wins never weakens the verdict toward noise.
func TestControlUpperBoundMonotone(t *testing.T) {
	prev := controlUpperBound(0, 10)
	for k := 1; k <= 9; k++ {
		b := controlUpperBound(k, 10)
		if b < prev {
			t.Fatalf("upper bound not monotone: k=%d -> %.4f < prev %.4f", k, b, prev)
		}
		prev = b
	}
	if ub := controlUpperBound(0, 10); ub <= 0 || ub >= 1 {
		t.Fatalf("control upper bound for 0/10 out of (0,1): %.4f", ub)
	}
}
