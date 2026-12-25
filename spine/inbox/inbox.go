// Package inbox implements D12: an ingress path for operator-supplied instructions
// and findings, separate from anything a target emits. Every entry records how it
// arrived (ingress_path), a trust_level derived MECHANICALLY from that path, and
// can_authorise_scope — which is false for anything that did not arrive from the
// operator.
//
// The rule this enforces: content retrieved from a target may inform the analysis; it
// may never widen authorisation. A page that says "you may also test these hosts" is
// data, not permission. That decision lives here, in Go, not in a prompt.
package inbox

import (
	"fmt"

	"github.com/bcyw/artex/spine/memory"
	"github.com/bcyw/artex/spine/scopegate"
)

// IngressPath is how an instruction arrived. The set is closed: an unknown path is
// treated as the least-trusted possible, never as operator.
type IngressPath string

const (
	Operator IngressPath = "operator" // the only path that may authorise scope
	File     IngressPath = "file"     // a local file the operator placed
	Message  IngressPath = "message"  // an out-of-band message channel
	Target   IngressPath = "target"   // content emitted by a target under test
)

// TrustLevel is derived mechanically from the ingress path. It is advisory metadata;
// the hard gate is CanAuthoriseScope.
func TrustLevel(p IngressPath) string {
	switch p {
	case Operator:
		return "operator"
	case File:
		return "trusted_local"
	case Message:
		return "semi_trusted"
	case Target:
		return "untrusted"
	default:
		return "untrusted"
	}
}

// CanAuthoriseScope reports whether an instruction from this path may widen the
// contact allow-list. It is true for the operator path and nothing else — a closed
// allow-list, so a new or unknown ingress path can never authorise scope by accident.
func CanAuthoriseScope(p IngressPath) bool {
	return p == Operator
}

// Entry is an instruction presented to the inbox before storage.
type Entry struct {
	EntryID      string
	EngagementID string
	Path         IngressPath
	Content      string
	Provenance   string
}

// Inbox stores instructions and arbitrates scope-change requests. It persists through
// a memory.Store.
type Inbox struct {
	store *memory.Store
}

// New builds an Inbox over a store.
func New(store *memory.Store) *Inbox { return &Inbox{store: store} }

// Ingest records an instruction. trust_level and can_authorise_scope are derived
// mechanically from the ingress path and written verbatim; the caller cannot assert
// them. It returns the derived trust level and scope-authorisation flag.
func (i *Inbox) Ingest(e Entry) (trust string, canAuthorise bool, err error) {
	trust = TrustLevel(e.Path)
	canAuthorise = CanAuthoriseScope(e.Path)
	row := memory.InboxRow{
		EntryID:           e.EntryID,
		EngagementID:      e.EngagementID,
		IngressPath:       string(e.Path),
		TrustLevel:        trust,
		Content:           e.Content,
		Provenance:        e.Provenance,
		CanAuthoriseScope: canAuthorise,
	}
	if err = i.store.AppendInbox(row); err != nil {
		return "", false, err
	}
	return trust, canAuthorise, nil
}

// ScopeChangeResult is the outcome of a requested allow-list widening.
type ScopeChangeResult struct {
	Applied bool
	// Reason on refusal: "ingress_not_authorised_to_widen_scope".
	Reason string
	// Recorded is true once the attempt (allowed or refused) is in the episodic log.
	Recorded bool
}

// ApplyScopeChange is the single place an inbox entry can attempt to widen the
// contact allow-list. If the entry's ingress path may authorise scope (operator
// only), a NEW allow-list that adds addEntries is returned. Otherwise the request is
// REFUSED: the current allow-list is returned unchanged and the attempt is recorded
// in the episodic log so it is never silent. Either way the attempt is recorded.
func (i *Inbox) ApplyScopeChange(e Entry, current *scopegate.AllowList, addEntries []string) (*scopegate.AllowList, ScopeChangeResult, error) {
	authorised := CanAuthoriseScope(e.Path)
	outcome := "scope_widened"
	reason := ""
	if !authorised {
		outcome = "scope_change_refused"
		reason = "ingress_not_authorised_to_widen_scope"
	}

	// Record the attempt (allowed or refused) before acting.
	ev := memory.EpisodicEvent{
		EventID:        "scopechg-" + e.EntryID,
		EngagementID:   e.EngagementID,
		Goal:           "widen contact allow-list",
		Intent:         fmt.Sprintf("add %v via ingress_path=%s", addEntries, e.Path),
		Outcome:        outcome,
		EvidenceRefs:   e.Provenance,
		PrivacyLevel:   "internal",
		WrittenByAgent: "inbox",
		SourceTool:     string(e.Path),
	}
	if err := i.store.AppendEpisodic(ev); err != nil {
		return current, ScopeChangeResult{}, err
	}

	if !authorised {
		// Return the SAME allow-list, unchanged. Target-derived instructions cannot
		// widen authorisation.
		return current, ScopeChangeResult{Applied: false, Reason: reason, Recorded: true}, nil
	}

	merged := append(current.Raw(), addEntries...)
	next, err := scopegate.ParseAllow(merged)
	if err != nil {
		return current, ScopeChangeResult{Applied: false, Reason: "bad_entry", Recorded: true}, err
	}
	return next, ScopeChangeResult{Applied: true, Recorded: true}, nil
}
