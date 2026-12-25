package finding

// D9 — differential evidence with a control.
//
// Every claim must carry the observation that proves its own baseline:
//   - for an access-control observation, the control is the same request from a
//     principal that should succeed and one that should not;
//   - for an error-based observation, the control is the same request with the
//     condition absent.
//
// A claim whose control is missing or itself failing is DOWNGRADED, not reported.
// The downgrade is recorded with its reason. This is deliberately a separate check
// from the D7 gate: the gate decides whether a candidate may be verified, while the
// differential check decides whether a claim may be reported at all. A claim can be
// stopped here before it ever reaches the gate.

// DifferentialResult explains a differential check.
type DifferentialResult struct {
	Reportable bool
	Reason     string // "" when reportable; otherwise why it was downgraded
}

// CheckDifferential reports whether a finding's control lets it be reported, without
// mutating state.
func (f *Finding) CheckDifferential() DifferentialResult {
	if f.Control == nil || !f.Control.Present {
		return DifferentialResult{false, "control_missing"}
	}
	if !f.Control.Valid {
		return DifferentialResult{false, "control_failing"}
	}
	return DifferentialResult{Reportable: true}
}

// EnforceDifferential applies D9: if the control is missing or failing, the finding
// is moved to the Downgraded state with the reason recorded, and false is returned.
// A verified or candidate finding with a valid control is left untouched and true is
// returned. A finding already refuted is left as-is (refutation outranks downgrade).
func (f *Finding) EnforceDifferential() bool {
	if f.State == Refuted {
		return false
	}
	d := f.CheckDifferential()
	if !d.Reportable {
		f.State = Downgraded
		f.Reason = d.Reason
		return false
	}
	return true
}
