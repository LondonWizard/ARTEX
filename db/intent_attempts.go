package db

import (
	"database/sql"
	"fmt"
	"strings"
)

// R12 dead-letter queue (RND #40: "crashes loop forever"). See intent_attempts in schema.sql.

// IntentDeadLetterAfter is the number of CONSECUTIVE abnormal ends after which an intent is
// dead-lettered instead of being handed back to the frontier.
const IntentDeadLetterAfter = 5

// IntentDeadLetterPrefix marks blocked_reason of a dead-lettered intent.
const IntentDeadLetterPrefix = "dead-letter:"

// IsDeadLetterReason reports whether a blocked_reason is a dead-letter parking.
func IsDeadLetterReason(reason string) bool { return strings.HasPrefix(reason, IntentDeadLetterPrefix) }

func deadLetterReason(failures int, lastErr string) string {
	lastErr = strings.TrimSpace(lastErr)
	if len(lastErr) > 200 {
		lastErr = lastErr[:200]
	}
	return fmt.Sprintf("%s %d consecutive abnormal ends; last: %s", IntentDeadLetterPrefix, failures, lastErr)
}

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
	QueryRow(query string, args ...any) *sql.Row
}

// noteFailure bumps the consecutive and total failure counters for one intent and returns the new
// consecutive count.
func noteFailure(x execer, id int64, errText string) (int, error) {
	if len(errText) > 500 {
		errText = errText[:500]
	}
	if _, err := x.Exec(`INSERT INTO intent_attempts(node_id, failures, total_failures, last_error) VALUES($1, 1, 1, $2)
ON CONFLICT(node_id) DO UPDATE SET failures=failures+1, total_failures=total_failures+1, last_error=excluded.last_error, updated_at=now()`, id, errText); err != nil {
		return 0, err
	}
	var n int
	err := x.QueryRow(`SELECT failures FROM intent_attempts WHERE node_id=$1`, id).Scan(&n)
	return n, err
}

// NoteIntentFailure records one abnormal end of an intent run (worker error, stall). When the
// consecutive count reaches IntentDeadLetterAfter the intent is parked as a dead letter (state
// blocked, reason 'dead-letter: ...') and deadLettered is true. The caller has already moved the
// intent to its terminal/open state; dead-lettering overrides that.
func (s *ExplorationStore) NoteIntentFailure(id int64, errText string) (failures int, deadLettered bool, err error) {
	failures, err = noteFailure(s.db, id, errText)
	if err != nil || failures < IntentDeadLetterAfter {
		return failures, false, err
	}
	if err = s.deadLetter(s.db, id, failures, errText); err != nil {
		return failures, false, err
	}
	return failures, true, nil
}

func (s *ExplorationStore) deadLetter(x execer, id int64, failures int, errText string) error {
	if _, err := x.Exec(`UPDATE exploration_nodes SET state='blocked', blocked_reason=$1, owner='', completed_at=now(), updated_at=now()
WHERE id=$2 AND exploration_id=$3 AND kind='intent'`, deadLetterReason(failures, errText), id, s.expID); err != nil {
		return err
	}
	_, err := x.Exec(`UPDATE intent_attempts SET dead_lettered_at=now(), updated_at=now() WHERE node_id=$1`, id)
	return err
}

// NoteIntentSuccess clears the consecutive-failure counter after a normal end (done/exhausted).
func (s *ExplorationStore) NoteIntentSuccess(id int64) error {
	_, err := s.db.Exec(`UPDATE intent_attempts SET failures=0, updated_at=now() WHERE node_id=$1 AND failures<>0`, id)
	return err
}

// IntentFailures returns (consecutive, total) abnormal ends recorded for an intent.
func (s *ExplorationStore) IntentFailures(id int64) (int, int, error) {
	var c, t int
	err := s.db.QueryRow(`SELECT failures, total_failures FROM intent_attempts WHERE node_id=$1`, id).Scan(&c, &t)
	if err == sql.ErrNoRows {
		return 0, 0, nil
	}
	return c, t, err
}

// clearDeadLetter resets the counters when a human explicitly reruns one intent.
func (s *ExplorationStore) clearDeadLetter(id int64) error {
	_, err := s.db.Exec(`UPDATE intent_attempts SET failures=0, dead_lettered_at=NULL, updated_at=now() WHERE node_id=$1`, id)
	return err
}

// ReclaimExpiredIntent hands ONE intent — named by id because its coordination lease EXPIRED — back
// to the frontier, counting the expiry as one abnormal end of that intent, and dead-lettering a
// deterministic crasher after IntentDeadLetterAfter consecutive ends (identical accounting to the
// boot-global ReclaimRunningIntents, but scoped to a single id).
//
// This is the FRONTIER-FROM-LEDGER reaper's write half (design Phase 1, ARCH §9). The boot-global
// reclaim assumes "every running intent is an orphan", which is TRUE for a single process at boot but
// FALSE once a fleet shares the frontier: a sibling's live, heartbeating intent is also 'running'.
// Here the caller has already proven the intent's holder is dead — its lease passed expiry in the
// shared coord ledger — so reopening is safe and never touches a live sibling's work.
//
// It reopens only a row still in state='running' (the WHERE guard), so a concurrent legitimate
// settle (running->done) that lands first makes this a no-op: outcome booleans are false, no state is
// forced. Returns (reopened, deadLettered); both false when the intent was not a running intent.
func (d *DB) ReclaimExpiredIntent(id int64) (reopened bool, deadLettered bool, err error) {
	tx, err := d.Begin()
	if err != nil {
		return false, false, err
	}
	defer tx.Rollback()
	var expID int64
	row := tx.QueryRow(`SELECT exploration_id FROM exploration_nodes WHERE id=$1 AND kind='intent' AND state='running'`, id)
	switch scanErr := row.Scan(&expID); {
	case scanErr == sql.ErrNoRows:
		// Not a running intent (already settled, reopened, or never existed) — nothing to reclaim.
		return false, false, nil
	case scanErr != nil:
		return false, false, scanErr
	}
	const why = "coordination lease expired while the intent was running"
	n, err := noteFailure(tx, id, why)
	if err != nil {
		return false, false, err
	}
	if n >= IntentDeadLetterAfter {
		if err := (&ExplorationStore{db: d, expID: expID}).deadLetter(tx, id, n, why); err != nil {
			return false, false, err
		}
		return false, true, tx.Commit()
	}
	if _, err := tx.Exec(`UPDATE exploration_nodes SET state='open', owner='', completed_at=NULL, blocked_reason=NULL, updated_at=now()
WHERE id=$1 AND kind='intent' AND state='running'`, id); err != nil {
		return false, false, err
	}
	return true, false, tx.Commit()
}

// ReclaimRunningIntents hands every intent left 'running' by a dead process back to the frontier,
// counting the restart as one abnormal end of that intent. An intent whose consecutive count reaches
// IntentDeadLetterAfter is dead-lettered instead (a deterministic crasher stops being re-run on every
// boot). expID 0 = every exploration. Returns (reopened, deadLettered).
func (d *DB) ReclaimRunningIntents(expID int64) (int64, int64, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	q := `SELECT id, exploration_id FROM exploration_nodes WHERE kind='intent' AND state='running'`
	args := []any{}
	if expID > 0 {
		q += ` AND exploration_id=$1`
		args = append(args, expID)
	}
	rows, err := tx.Query(q, args...)
	if err != nil {
		return 0, 0, err
	}
	type pair struct{ id, exp int64 }
	var running []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.id, &p.exp); err != nil {
			rows.Close()
			return 0, 0, err
		}
		running = append(running, p)
	}
	rows.Close()
	var reopened, dead int64
	const why = "process restart while the intent was running"
	for _, p := range running {
		n, err := noteFailure(tx, p.id, why)
		if err != nil {
			return 0, 0, err
		}
		if n >= IntentDeadLetterAfter {
			if err := (&ExplorationStore{db: d, expID: p.exp}).deadLetter(tx, p.id, n, why); err != nil {
				return 0, 0, err
			}
			dead++
			continue
		}
		if _, err := tx.Exec(`UPDATE exploration_nodes SET state='open', owner='', completed_at=NULL, blocked_reason=NULL, updated_at=now()
WHERE id=$1 AND kind='intent' AND state='running'`, p.id); err != nil {
			return 0, 0, err
		}
		reopened++
	}
	return reopened, dead, tx.Commit()
}
