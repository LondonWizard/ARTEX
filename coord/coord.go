// Package coord is the ARTEX fleet COORDINATION LEDGER (design Phase 1).
//
// It is the SPLIT HANDLE described in ARCHITECTURE §9: coordination state
// (who owns which unit of work, the lease over it, the fencing token that makes
// a reclaimed worker's stale write unacceptable, and the idempotent checkpoints
// that make a side-effect run at-most-once) lives in Postgres, SEPARATE from the
// legacy SQLite business store (assets/blobs/findings) which this package never
// touches. The two never share a *sql.DB.
//
// Why a new package and not a refactor of db.DB: the legacy handle has ~19
// non-test call sites and its coordination model is SINGLE-PROCESS (boot-time
// "all running intents are orphans" reclaim, no fencing). A real fleet runs many
// engine processes; coordination must be authoritative in ONE shared store that
// expiry — not process boot — reclaims, and a fencing token must let a reclaimed
// lease's old holder be rejected. That is exactly what this package provides, and
// it is gated behind ARTEX_FLEET_COORD so default-off is a reversible no-op.
package coord

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver "pgx" for Postgres
)

// Dialect is the SQL flavour of the handle backing a Store. The coordination SQL
// is written once in Postgres style ($1 placeholders, now()); for Postgres it is
// used verbatim, for SQLite (tests / single-process) it is run through the host's
// already-registered "artex-sqlite" driver, which shims $n->? and now().
type Dialect int

const (
	DialectPostgres Dialect = iota
	DialectSQLite
)

// Store is the coordination ledger handle. It wraps its OWN *sql.DB — never the
// legacy db.DB. Nothing in package db is imported here (enforced by a contract
// test), so a coordination write cannot accidentally be issued through the
// legacy handle.
type Store struct {
	db      *sql.DB
	dialect Dialect
}

// Tunables. The design fixes a 20s heartbeat; the lease TTL is chosen so a dead
// holder's lease expires — and the unit becomes reclaimable — comfortably inside
// the 90s acceptance bound, while surviving a couple of missed beats.
const (
	HeartbeatInterval = 20 * time.Second
	LeaseTTL          = 75 * time.Second
)

var (
	// ErrFenced is returned when a heartbeat/checkpoint/release is attempted by a
	// holder whose fencing token is no longer current: the lease was reclaimed and
	// (re)granted. The caller MUST stop touching the resource.
	ErrFenced = errors.New("coord: fenced — lease reclaimed, fencing token is stale")
	// ErrNotHeld is returned when a claim is refused because a live lease is held
	// by someone else.
	ErrNotHeld = errors.New("coord: resource lease is held by another owner")
	// ErrSQLiteCoordInFleet is the boot-refuse: fleet mode will not run
	// coordination on a SQLite DSN (the single-writer store the design forbids as
	// the coordination authority).
	ErrSQLiteCoordInFleet = errors.New("coord: fleet mode refuses a SQLite coordination DSN (ARCH §9 boot-refuse) — set a postgres:// ARTEX_COORD_DSN")
)

// isPostgresDSN reports whether a DSN names a Postgres endpoint.
func isPostgresDSN(dsn string) bool {
	s := strings.ToLower(strings.TrimSpace(dsn))
	return strings.HasPrefix(s, "postgres://") || strings.HasPrefix(s, "postgresql://") ||
		strings.HasPrefix(s, "host=") || strings.Contains(s, " host=") || strings.Contains(s, "dbname=")
}

// Open opens a coordination Store. fleet=true enforces the boot-refuse: a
// non-Postgres DSN is rejected (ErrSQLiteCoordInFleet). fleet=false permits a
// SQLite DSN (":memory:", "file:...") for single-process operation and tests.
//
// A SQLite DSN is any dsn that is not a Postgres DSN; it is opened through the
// host's "artex-sqlite" driver so the coordination SQL's $n/now() work unchanged.
func Open(dsn string, fleet bool) (*Store, error) {
	pg := isPostgresDSN(dsn)
	if fleet && !pg {
		return nil, ErrSQLiteCoordInFleet
	}
	var (
		h   *sql.DB
		err error
		dia Dialect
	)
	if pg {
		h, err = sql.Open("pgx", dsn)
		dia = DialectPostgres
	} else {
		h, err = sql.Open("artex-sqlite", sqliteCoordDSN(dsn))
		dia = DialectSQLite
	}
	if err != nil {
		return nil, fmt.Errorf("coord open: %w", err)
	}
	// A coordination store is low-cardinality and latency-sensitive; a small pool
	// avoids starving the host but keeps claims from queueing behind one conn.
	h.SetMaxOpenConns(16)
	h.SetMaxIdleConns(8)
	h.SetConnMaxLifetime(30 * time.Minute)
	s := &Store{db: h, dialect: dia}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := h.PingContext(ctx); err != nil {
		h.Close()
		return nil, fmt.Errorf("coord ping: %w", err)
	}
	if err := s.migrate(ctx); err != nil {
		h.Close()
		return nil, fmt.Errorf("coord migrate: %w", err)
	}
	return s, nil
}

// sqliteCoordDSN gives a bare SQLite path the same pragmas db.Open uses, so the
// coord tables behave (WAL, busy_timeout) like the rest of the host in the
// single-process path.
func sqliteCoordDSN(dsn string) string {
	if dsn == ":memory:" {
		return dsn
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + "_pragma=busy_timeout(30000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_txlock=immediate"
}

// DB exposes the underlying handle for tests that need to assert on raw rows.
func (s *Store) DB() *sql.DB { return s.db }

// Dialect reports the backing SQL flavour.
func (s *Store) Dialect() Dialect { return s.dialect }

// Close releases the handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// now returns the DB-side "now" expression for the active dialect. Both drivers
// accept now(); kept as a function so a future dialect can override.
func (s *Store) nowExpr() string { return "now()" }
