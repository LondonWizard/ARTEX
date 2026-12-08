package oracle

import (
	"fmt"
	"math"
)

// TrialPredicateVersion versions the statistical trusted predicate below. A
// receipt records it so a verdict can be re-judged under the exact rule that
// produced it (design R1: the model chooses a TRUSTED, versioned predicate and
// supplies bindings; it never hand-writes the success test for a probabilistic
// class).
const TrialPredicateVersion = "trials/v1"

// TrialParams tunes the statistical separation. Zero values take sound defaults.
type TrialParams struct {
	MinSuccess int     // marker successes required before any statistical test (default 1)
	PValueMax  float64 // max tolerated p-value (default 0.01)
	// MaxControlRate caps the control arm's success rate: a control that itself
	// succeeds often means the assertion does not isolate the exploit ingredient,
	// so no separation can be trusted (default 0.5).
	MaxControlRate float64
}

func (p TrialParams) withDefaults() TrialParams {
	if p.MinSuccess <= 0 {
		p.MinSuccess = 1
	}
	if p.PValueMax <= 0 {
		p.PValueMax = 0.01
	}
	if p.MaxControlRate <= 0 {
		p.MaxControlRate = 0.5
	}
	return p
}

// TrialSeparation is the trusted predicate for inherently probabilistic classes
// (race conditions, predictable/time-based secrets, bot-triggered or async
// out-of-band effects). It decides whether a MARKER arm that succeeded mWin of
// mN trials separates from a benign CONTROL arm that succeeded cWin of cN trials
// by more than chance, NEVER from a single flaky shot.
//
// The rule (all must hold for CONFIRMED):
//  1. mWin >= MinSuccess                      -- the exploit actually fired.
//  2. the control's upper 97.5% success-rate bound p0 < MaxControlRate
//     -- the control is not itself a coin flip (else the assertion is useless).
//  3. P(Binomial(mN, p0) >= mWin) <= PValueMax -- the marker's win count is
//     implausible under the control's own base rate: a real difference, not noise.
//
// Returns the four-state Verdict, the control upper-bound p0 and the p-value
// (for the receipt), and human reasons. It plants nothing and sends nothing; the
// caller gathered the two arms through the recording proxy.
func TrialSeparation(mWin, mN, cWin, cN int, params TrialParams) (Verdict, float64, float64, []string) {
	p := params.withDefaults()
	var why []string
	add := func(f string, args ...any) { why = append(why, fmt.Sprintf(f, args...)) }

	if mN < 2 || cN < 2 {
		add("need >= 2 trials in each arm (marker n=%d, control n=%d); too few to separate signal from chance", mN, cN)
		return Skipped, 0, 1, why
	}
	if cWin < 0 || mWin < 0 || mWin > mN || cWin > cN {
		add("trial counts out of range (marker %d/%d, control %d/%d)", mWin, mN, cWin, cN)
		return Skipped, 0, 1, why
	}
	if mWin < p.MinSuccess {
		add("marker arm won %d/%d trials, below the required minimum of %d: exploit did not fire", mWin, mN, p.MinSuccess)
		return NotReproduced, 0, 1, why
	}

	// Upper 97.5% one-sided bound on the control's true success rate. With cWin=0
	// this is the familiar rule-of-three-ish 1-alpha^(1/n); otherwise a Wilson
	// upper bound. The marker must beat THIS, not the raw control point estimate,
	// so a control that happened to win 0/8 is not treated as a hard zero.
	p0 := controlUpperBound(cWin, cN)
	if p0 >= p.MaxControlRate {
		add("control arm won %d/%d (upper bound %.3f >= %.2f): the control is itself unreliable, so the assertion does not isolate the exploit", cWin, cN, p0, p.MaxControlRate)
		return Inconclusive, p0, 1, why
	}

	pval := binomSurvival(mWin, mN, p0)
	if pval <= p.PValueMax {
		add("marker won %d/%d; under the control's own upper-bound rate %.3f that many wins has p=%.2g (<= %.2g): separation is beyond chance -- confirmed", mWin, mN, p0, pval, p.PValueMax)
		return Confirmed, p0, pval, why
	}
	add("marker won %d/%d but under the control's upper-bound rate %.3f that is not implausible (p=%.2g > %.2g): not separated from chance", mWin, mN, p0, pval, p.PValueMax)
	return Inconclusive, p0, pval, why
}

// controlUpperBound returns the upper 97.5% one-sided confidence bound on a
// Binomial success probability given k successes in n trials.
func controlUpperBound(k, n int) float64 {
	if n <= 0 {
		return 1
	}
	const alpha = 0.025 // one-sided 97.5%
	if k <= 0 {
		// P(0 wins | p) = (1-p)^n = alpha  =>  p = 1 - alpha^(1/n).
		return 1 - math.Pow(alpha, 1.0/float64(n))
	}
	if k >= n {
		return 1
	}
	// Smallest p such that P(X <= k | n, p) <= alpha: bisection on the CDF, which
	// is monotonically decreasing in p.
	lo, hi := float64(k)/float64(n), 1.0
	for i := 0; i < 60; i++ {
		mid := (lo + hi) / 2
		if binomCDF(k, n, mid) <= alpha {
			hi = mid
		} else {
			lo = mid
		}
	}
	return hi
}

// binomSurvival returns P(X >= k | n, p), computed in log space so it is stable
// for n up to a few hundred.
func binomSurvival(k, n int, p float64) float64 {
	if k <= 0 {
		return 1
	}
	if k > n {
		return 0
	}
	if p <= 0 {
		return 0 // k>=1 wins impossible at p=0
	}
	if p >= 1 {
		return 1
	}
	return 1 - binomCDF(k-1, n, p)
}

// binomCDF returns P(X <= k | n, p).
func binomCDF(k, n int, p float64) float64 {
	if k < 0 {
		return 0
	}
	if k >= n {
		return 1
	}
	lp, l1p := math.Log(p), math.Log1p(-p)
	sum := 0.0
	for i := 0; i <= k; i++ {
		logPmf := logChoose(n, i) + float64(i)*lp + float64(n-i)*l1p
		sum += math.Exp(logPmf)
	}
	if sum > 1 {
		sum = 1
	}
	return sum
}

func logChoose(n, k int) float64 {
	if k < 0 || k > n {
		return math.Inf(-1)
	}
	lg, _ := math.Lgamma(float64(n + 1))
	lk, _ := math.Lgamma(float64(k + 1))
	lnk, _ := math.Lgamma(float64(n - k + 1))
	return lg - lk - lnk
}
