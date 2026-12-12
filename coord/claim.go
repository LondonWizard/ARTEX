package coord

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// migrate creates the coordination tables. DDL is dialect-branched only where the
// two engines differ (timestamp type); the claim/checkpoint SQL in the methods
// below is written once and runs on both.
func (s *Store) migrate(ctx context.Context) error {
	ts := "TIMESTAMPTZ"
	if s.dialect == DialectSQLite {
		ts = "TEXT"
	}
	stmts := []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS coord_lease (
  resource_kind TEXT   NOT NULL,
  resource_id   TEXT   NOT NULL,
  owner         TEXT   NOT NULL,
  fencing_token BIGINT NOT NULL,
  state         TEXT   NOT NULL,
  claimed_at    %[1]s  NOT NULL,
  heartbeat_at  %[1]s  NOT NULL,
  lease_expiry  %[1]s  NOT NULL,
  PRIMARY KEY (resource_kind, resource_id)
)`, ts),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS coord_checkpoint (
  resource_kind TEXT   NOT NULL,
  resource_id   TEXT   NOT NULL,
  step_key      TEXT   NOT NULL,
  fencing_token BIGINT NOT NULL,
  payload       TEXT,
  applied_at    %[1]s  NOT NULL,
  PRIMARY KEY (resource_kind, resource_id, step_key)
)`, ts),
		`CREATE INDEX IF NOT EXISTS ix_coord_lease_expiry ON coord_lease (state, lease_expiry)`,
	}
	for _, q := range stmts {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("migrate %q: %w", firstLine(q), err)
		}
	}
	return nil
}

func firstLine(s string) string {
	for i, r := range s {
		if r == '\n' {
			return s[:i]
		}
	}
	return s
}

// expiryExpr returns the dialect-specific SQL that evaluates to "now + ttl
// seconds", using the DB clock so lease expiry is judged by ONE clock across all
// fleet processes (never a worker's wall clock). $%d is the seconds parameter.
func (s *Store) expiryExpr(paramIdx int) string {
	if s.dialect == DialectSQLite {
		return fmt.Sprintf("time_add(now(), $%d)", paramIdx)
	}
	return fmt.Sprintf("now() + make_interval(secs => $%d)", paramIdx)
}

// ttlSeconds is the lease length each claim/heartbeat writes.
func ttlSeconds() float64 { return LeaseTTL.Seconds() }

// Claim atomically acquires (or reclaims an expired/released) lease on one unit
// of work and returns its NEW fencing token. A live lease held by someone else is
// refused with ErrNotHeld. Reclaiming always BUMPS the fencing token, so the
// prior holder (if it comes back to life) is fenced out.
func (s *Store) Claim(ctx context.Context, kind, id, owner string) (token int64, err error) {
	// Postgres can do the whole thing in one upsert; SQLite's modernc engine
	// supports the same upsert-with-WHERE + RETURNING (SQLite >= 3.35).
	q := fmt.Sprintf(`
INSERT INTO coord_lease (resource_kind, resource_id, owner, fencing_token, state, claimed_at, heartbeat_at, lease_expiry)
VALUES ($1, $2, $3, 1, 'held', now(), now(), %s)
ON CONFLICT (resource_kind, resource_id) DO UPDATE
   SET owner=$3, fencing_token=coord_lease.fencing_token+1, state='held',
       claimed_at=now(), heartbeat_at=now(), lease_expiry=%s
   WHERE coord_lease.state='released' OR coord_lease.lease_expiry < now()
RETURNING fencing_token`, s.expiryExpr(4), s.expiryExpr(4))
	err = s.db.QueryRowContext(ctx, q, kind, id, owner, ttlSeconds()).Scan(&token)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotHeld
	}
	if err != nil {
		return 0, fmt.Errorf("coord claim: %w", err)
	}
	return token, nil
}

// Heartbeat renews the lease. It succeeds only while the caller still holds the
// CURRENT lease (matching owner + fencing token, state held); otherwise it
// returns ErrFenced and the caller MUST stop all work on the resource.
func (s *Store) Heartbeat(ctx context.Context, kind, id, owner string, token int64) error {
	q := fmt.Sprintf(`UPDATE coord_lease SET heartbeat_at=now(), lease_expiry=%s
WHERE resource_kind=$1 AND resource_id=$2 AND owner=$3 AND fencing_token=$4 AND state='held'`, s.expiryExpr(5))
	res, err := s.db.ExecContext(ctx, q, kind, id, owner, token, ttlSeconds())
	if err != nil {
		return fmt.Errorf("coord heartbeat: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrFenced
	}
	return nil
}

// Release voluntarily gives up the lease (e.g. the unit finished). Only the
// current holder may release; a stale token is a no-op reported as ErrFenced.
func (s *Store) Release(ctx context.Context, kind, id, owner string, token int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE coord_lease SET state='released'
WHERE resource_kind=$1 AND resource_id=$2 AND owner=$3 AND fencing_token=$4 AND state='held'`,
		kind, id, owner, token)
	if err != nil {
		return fmt.Errorf("coord release: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrFenced
	}
	return nil
}

// Checkpoint records that a named step for a unit of work has been applied, and
// reports whether THIS call is the one that applied it (applied=true) or whether
// it was already applied by a prior attempt (applied=false, a replay). The caller
// gates its real side-effect on applied==true, giving at-most-once execution
// across a kill/reclaim/resume.
//
// Fencing: a caller whose token is not the current lease token is rejected with
// ErrFenced and records nothing — a reclaimed-out worker cannot perform or
// re-perform a side-effect. Idempotency is keyed on step_key alone, so the
// SUCCESSOR holder (new token) correctly sees a prior holder's step as applied
// and skips it.
func (s *Store) Checkpoint(ctx context.Context, kind, id string, token int64, stepKey, payload string) (applied bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("coord checkpoint begin: %w", err)
	}
	defer tx.Rollback()

	// Lock the lease row and verify the caller holds the current lease. FOR UPDATE
	// on Postgres; SQLite's IMMEDIATE/serialized writer makes the read-then-write
	// atomic without it.
	sel := `SELECT fencing_token, state FROM coord_lease WHERE resource_kind=$1 AND resource_id=$2`
	if s.dialect == DialectPostgres {
		sel += " FOR UPDATE"
	}
	var cur int64
	var state string
	err = tx.QueryRowContext(ctx, sel, kind, id).Scan(&cur, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrFenced
	}
	if err != nil {
		return false, fmt.Errorf("coord checkpoint lease read: %w", err)
	}
	if state != "held" || cur != token {
		return false, ErrFenced
	}

	res, err := tx.ExecContext(ctx, `INSERT INTO coord_checkpoint
  (resource_kind, resource_id, step_key, fencing_token, payload, applied_at)
VALUES ($1, $2, $3, $4, $5, now())
ON CONFLICT (resource_kind, resource_id, step_key) DO NOTHING`,
		kind, id, stepKey, token, payload)
	if err != nil {
		return false, fmt.Errorf("coord checkpoint insert: %w", err)
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("coord checkpoint commit: %w", err)
	}
	return n == 1, nil
}

// Expired returns the resources whose held lease has passed its expiry — the set
// a reaper hands back to the frontier (reopening the corresponding intents). The
// token returned is the EXPIRED holder's token; the next Claim bumps past it.
type ExpiredLease struct {
	Kind, ID, Owner string
	Token           int64
	ExpiredFor      time.Duration
}

func (s *Store) Expired(ctx context.Context) ([]ExpiredLease, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT resource_kind, resource_id, owner, fencing_token
FROM coord_lease WHERE state='held' AND lease_expiry < now()`)
	if err != nil {
		return nil, fmt.Errorf("coord expired: %w", err)
	}
	defer rows.Close()
	var out []ExpiredLease
	for rows.Next() {
		var e ExpiredLease
		if err := rows.Scan(&e.Kind, &e.ID, &e.Owner, &e.Token); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// LeaseInfo is a read of one lease, for tests and diagnostics.
type LeaseInfo struct {
	Owner string
	Token int64
	State string
	Held  bool
}

func (s *Store) Lease(ctx context.Context, kind, id string) (LeaseInfo, bool, error) {
	var li LeaseInfo
	var expired int // 0/1 on both engines (Postgres bool and SQLite comparison both scan as int)
	q := `SELECT owner, fencing_token, state, CASE WHEN lease_expiry < now() THEN 1 ELSE 0 END FROM coord_lease WHERE resource_kind=$1 AND resource_id=$2`
	err := s.db.QueryRowContext(ctx, q, kind, id).Scan(&li.Owner, &li.Token, &li.State, &expired)
	if errors.Is(err, sql.ErrNoRows) {
		return LeaseInfo{}, false, nil
	}
	if err != nil {
		return LeaseInfo{}, false, err
	}
	li.Held = li.State == "held" && expired == 0
	return li, true, nil
}
