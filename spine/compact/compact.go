// Package compact implements D8: fail-soft compaction. Compaction is advisory. On
// failure it logs, marks the step degraded, and returns control. It never blocks the
// pipeline and never consumes the retry budget of the work it was compacting.
//
// The defect: the compaction step returned "empty body from model" and burned turns
// retrying. Here a failed compaction is recorded exactly once and the pipeline
// continues with the uncompacted input.
package compact

import "errors"

// ErrEmptyBody is the canonical failure the spec names: the model returned nothing.
var ErrEmptyBody = errors.New("compact: empty body from model")

// Compactor attempts to compact input and returns the compacted form. A nil error
// with a non-empty result is a success; anything else (error, or empty result) is a
// soft failure.
type Compactor func(input string) (string, error)

// Result is the outcome of a compaction attempt.
type Result struct {
	// Output is the compacted text on success, or the ORIGINAL input on failure — the
	// pipeline always has something to proceed with.
	Output string
	// Degraded is true iff compaction failed and was skipped.
	Degraded bool
	// Reason is set iff Degraded.
	Reason string
}

// Run executes a compaction attempt fail-soft. On any failure (error returned, or an
// empty result) it records the degradation via log exactly once and returns the
// original input so the pipeline continues. It never retries and never propagates the
// error. A nil Compactor is treated as a degradation (nothing to compact with).
func Run(c Compactor, input string, log func(reason string)) Result {
	degrade := func(reason string) Result {
		if log != nil {
			log(reason) // exactly once: Run returns immediately after
		}
		return Result{Output: input, Degraded: true, Reason: reason}
	}

	if c == nil {
		return degrade("no compactor configured")
	}

	out, err := safeCall(c, input)
	if err != nil {
		return degrade(err.Error())
	}
	if out == "" {
		return degrade(ErrEmptyBody.Error())
	}
	return Result{Output: out}
}

// safeCall invokes the compactor, converting a panic into an error so a misbehaving
// compactor cannot take down the pipeline — fail-soft means fail-soft.
func safeCall(c Compactor, input string) (out string, err error) {
	defer func() {
		if r := recover(); r != nil {
			out, err = "", errors.New("compact: compactor panicked")
		}
	}()
	return c(input)
}
