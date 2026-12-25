package memory

import (
	"database/sql"
	"fmt"
	"time"
)

// This file carries the mechanical write/read helpers for the remaining tables, so
// the full D11 schema is exercised rather than merely declared. Every write is plain
// parameterised SQL; no model is in any path.

// EpisodicEvent is one row of the episodic log.
type EpisodicEvent struct {
	EventID        string
	EngagementID   string
	TS             time.Time
	Goal           string
	Intent         string
	ActionsJSON    string
	Outcome        string
	EvidenceRefs   string
	PrivacyLevel   string
	WrittenByAgent string
	SourceTool     string
}

// AppendEpisodic inserts an episodic event.
func (s *Store) AppendEpisodic(e EpisodicEvent) error {
	ts := e.TS
	if ts.IsZero() {
		ts = s.now()
	}
	_, err := s.db.Exec(`
INSERT INTO episodic (event_id, engagement_id, ts, goal, intent, actions_json,
    outcome, evidence_refs, privacy_level, written_by_agent, source_tool)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.EventID, e.EngagementID, ts.UTC().Format(time.RFC3339Nano), e.Goal, e.Intent,
		e.ActionsJSON, e.Outcome, e.EvidenceRefs, e.PrivacyLevel, e.WrittenByAgent, e.SourceTool)
	if err != nil {
		return fmt.Errorf("memory: append episodic: %w", err)
	}
	return nil
}

// SemanticFact is one row of semantic memory.
type SemanticFact struct {
	MemoryID     string
	Subject      string
	Predicate    string
	Value        string
	Confidence   float64
	Source       string
	TrustLevel   string
	ActClass     string
	EvidenceRefs string
	ValidFrom    time.Time
	ValidTo      time.Time // zero => open-ended
}

// PutSemantic inserts a semantic fact.
func (s *Store) PutSemantic(f SemanticFact) error {
	var validTo any
	if !f.ValidTo.IsZero() {
		validTo = f.ValidTo.UTC().Format(time.RFC3339Nano)
	}
	vf := f.ValidFrom
	if vf.IsZero() {
		vf = s.now()
	}
	_, err := s.db.Exec(`
INSERT INTO semantic (memory_id, subject, predicate, value, confidence, source,
    trust_level, act_class, evidence_refs, valid_from, valid_to, access_count)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		f.MemoryID, f.Subject, f.Predicate, f.Value, f.Confidence, f.Source,
		f.TrustLevel, f.ActClass, f.EvidenceRefs, vf.UTC().Format(time.RFC3339Nano), validTo)
	if err != nil {
		return fmt.Errorf("memory: put semantic: %w", err)
	}
	return nil
}

// InboxRow is one instruction-inbox entry. The inbox package (D12) owns the policy
// for trust_level and can_authorise_scope; this is the mechanical storage it uses.
type InboxRow struct {
	EntryID           string
	EngagementID      string
	IngressPath       string
	TrustLevel        string
	Content           string
	Provenance        string
	CanAuthoriseScope bool
	ValidAt           time.Time
	InvalidAt         time.Time
}

// AppendInbox stores an inbox entry exactly as presented. It does NOT interpret
// trust: can_authorise_scope is written verbatim, so the caller (D12) is the single
// place that decides it.
func (s *Store) AppendInbox(r InboxRow) error {
	validAt := r.ValidAt
	if validAt.IsZero() {
		validAt = s.now()
	}
	var invalidAt any
	if !r.InvalidAt.IsZero() {
		invalidAt = r.InvalidAt.UTC().Format(time.RFC3339Nano)
	}
	authz := 0
	if r.CanAuthoriseScope {
		authz = 1
	}
	_, err := s.db.Exec(`
INSERT INTO inbox (entry_id, engagement_id, ingress_path, trust_level, content,
    provenance, can_authorise_scope_bool, valid_at, invalid_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.EntryID, r.EngagementID, r.IngressPath, r.TrustLevel, r.Content,
		r.Provenance, authz, validAt.UTC().Format(time.RFC3339Nano), invalidAt)
	if err != nil {
		return fmt.Errorf("memory: append inbox: %w", err)
	}
	return nil
}

// GetInbox reads back an inbox entry by id.
func (s *Store) GetInbox(entryID string) (InboxRow, bool, error) {
	var r InboxRow
	var authz int
	var validAt string
	var invalidAt sql.NullString
	err := s.db.QueryRow(`
SELECT entry_id, engagement_id, ingress_path, trust_level, content, provenance,
       can_authorise_scope_bool, valid_at, invalid_at
FROM inbox WHERE entry_id = ?`, entryID).Scan(
		&r.EntryID, &r.EngagementID, &r.IngressPath, &r.TrustLevel, &r.Content,
		&r.Provenance, &authz, &validAt, &invalidAt)
	if err == sql.ErrNoRows {
		return InboxRow{}, false, nil
	}
	if err != nil {
		return InboxRow{}, false, fmt.Errorf("memory: get inbox: %w", err)
	}
	r.CanAuthoriseScope = authz == 1
	if t, e := time.Parse(time.RFC3339Nano, validAt); e == nil {
		r.ValidAt = t
	}
	if invalidAt.Valid {
		if t, e := time.Parse(time.RFC3339Nano, invalidAt.String); e == nil {
			r.InvalidAt = t
		}
	}
	return r, true, nil
}

// LinkLineage records that derivedID was derived from premiseID.
func (s *Store) LinkLineage(derivedID, premiseID string) error {
	_, err := s.db.Exec(
		`INSERT OR IGNORE INTO lineage (derived_id, premise_id) VALUES (?, ?)`,
		derivedID, premiseID)
	if err != nil {
		return fmt.Errorf("memory: link lineage: %w", err)
	}
	return nil
}

// Premises returns the premise ids a derived id depends on.
func (s *Store) Premises(derivedID string) ([]string, error) {
	rows, err := s.db.Query(`SELECT premise_id FROM lineage WHERE derived_id = ? ORDER BY premise_id`, derivedID)
	if err != nil {
		return nil, fmt.Errorf("memory: premises: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
