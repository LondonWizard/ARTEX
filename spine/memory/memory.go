// Package memory implements D11: three-layer memory (episodic / semantic) plus a
// refutation ledger (fp_ledger), an instruction inbox, and a lineage table, with
// migrations. The write path is mechanical and there is NO model in the read path —
// retrieval is deterministic SQL.
//
// fp_ledger is the reason this item is in P0/P1: without a durable record of what has
// already been disproved for a target, a reviewer re-reports it indefinitely.
//
// The only non-stdlib dependency is modernc.org/sqlite (pure-Go, cgo-free), which the
// spec explicitly sanctions for SQLite.
package memory

import (
	"database/sql"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

// Store is a handle to the control-plane database.
type Store struct {
	db  *sql.DB
	now func() time.Time
}

// Open opens (creating if absent) the database at dsn and runs all migrations. dsn is
// a modernc.org/sqlite DSN, e.g. a file path, "file:/path/db.sqlite", or
// "file::memory:?cache=shared". Use ":memory:" only with a single connection.
func Open(dsn string) (*Store, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("memory: open: %w", err)
	}
	// SQLite tolerates one writer; keep the pool small and predictable.
	db.SetMaxOpenConns(1)
	s := &Store{db: db, now: time.Now}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying database.
func (s *Store) Close() error { return s.db.Close() }

// DB exposes the handle for callers that need their own queries. The read path is
// plain SQL by design.
func (s *Store) DB() *sql.DB { return s.db }

func (s *Store) migrate() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("memory: bootstrap migrations table: %w", err)
	}
	for _, m := range migrations {
		var exists int
		if err := s.db.QueryRow(
			`SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, m.version,
		).Scan(&exists); err != nil {
			return fmt.Errorf("memory: check migration %d: %w", m.version, err)
		}
		if exists > 0 {
			continue
		}
		if _, err := s.db.Exec(m.sql); err != nil {
			return fmt.Errorf("memory: apply migration %d: %w", m.version, err)
		}
		if _, err := s.db.Exec(
			`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
			m.version, s.now().UTC().Format(time.RFC3339Nano),
		); err != nil {
			return fmt.Errorf("memory: record migration %d: %w", m.version, err)
		}
	}
	return nil
}

// Refutation is a durable record that a claim signature was disproved for a target.
type Refutation struct {
	FPID            string
	TargetKey       string
	VendorKey       string
	StackKey        string
	ClaimSignature  string
	CWEFamily       string
	SinkPatternHash string
	EvidenceRef     string
	RefutedByAgent  string
	RefutedAt       time.Time
}

// RecordRefutation inserts (or, on a repeat, bumps the recurrence count of) a
// refutation. A second submission of the same fp_id increments recurrence_count and
// keeps the row active — re-seeing a refuted claim is itself signal.
func (s *Store) RecordRefutation(r Refutation) error {
	at := r.RefutedAt
	if at.IsZero() {
		at = s.now()
	}
	_, err := s.db.Exec(`
INSERT INTO fp_ledger (fp_id, target_key, vendor_key, stack_key, claim_signature,
    cwe_family, sink_pattern_hash, refutation_evidence_ref, refuted_by_agent,
    refuted_at, active_bool, recurrence_count)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0)
ON CONFLICT(fp_id) DO UPDATE SET
    recurrence_count = recurrence_count + 1,
    active_bool = 1`,
		r.FPID, r.TargetKey, r.VendorKey, r.StackKey, r.ClaimSignature,
		r.CWEFamily, r.SinkPatternHash, r.EvidenceRef, r.RefutedByAgent,
		at.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("memory: record refutation: %w", err)
	}
	return nil
}

// LookupRefutation returns the active refutation for a claim signature (scoped to a
// target key), if one exists. The second return value reports whether the claim has
// been previously refuted. The read is deterministic SQL — no model.
func (s *Store) LookupRefutation(targetKey, claimSignature string) (Refutation, bool, error) {
	var r Refutation
	var refutedAt string
	err := s.db.QueryRow(`
SELECT fp_id, target_key, vendor_key, stack_key, claim_signature, cwe_family,
       sink_pattern_hash, refutation_evidence_ref, refuted_by_agent, refuted_at
FROM fp_ledger
WHERE claim_signature = ? AND target_key = ? AND active_bool = 1
LIMIT 1`, claimSignature, targetKey).Scan(
		&r.FPID, &r.TargetKey, &r.VendorKey, &r.StackKey, &r.ClaimSignature,
		&r.CWEFamily, &r.SinkPatternHash, &r.EvidenceRef, &r.RefutedByAgent, &refutedAt,
	)
	if err == sql.ErrNoRows {
		return Refutation{}, false, nil
	}
	if err != nil {
		return Refutation{}, false, fmt.Errorf("memory: lookup refutation: %w", err)
	}
	if t, perr := time.Parse(time.RFC3339Nano, refutedAt); perr == nil {
		r.RefutedAt = t
	}
	return r, true, nil
}

// RecurrenceCount returns how many times a given fp_id has been re-seen after its
// refutation.
func (s *Store) RecurrenceCount(fpID string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT recurrence_count FROM fp_ledger WHERE fp_id = ?`, fpID).Scan(&n)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return n, err
}
