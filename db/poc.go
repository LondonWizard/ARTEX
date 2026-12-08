package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/bcyw/artex/oracle"
)

// pocSchema stores the machine-replayable proof of each finding (U1), every
// replay of it (U2/U3) and its dedupe fingerprint (U8). Additive only.
const pocSchema = `
CREATE TABLE IF NOT EXISTS finding_pocs (
  finding_id   INTEGER PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
  bundle       TEXT NOT NULL,
  bundle_sha   TEXT NOT NULL,
  submitted_by TEXT NOT NULL DEFAULT '',
  created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  updated_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TABLE IF NOT EXISTS replay_receipts (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id     INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  bundle_sha     TEXT NOT NULL,
  verdict        TEXT NOT NULL,
  reason         TEXT NOT NULL DEFAULT '',
  fresh_identity INTEGER NOT NULL DEFAULT 1,
  runs           INTEGER NOT NULL DEFAULT 0,
  control_failed INTEGER NOT NULL DEFAULT 0,
  egress         TEXT NOT NULL DEFAULT '',
  replayer       TEXT NOT NULL DEFAULT '',
  result         TEXT NOT NULL DEFAULT '{}',
  created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_replay_receipts_finding ON replay_receipts(finding_id, id DESC);
CREATE TABLE IF NOT EXISTS finding_fingerprints (
  finding_id   INTEGER PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
  fingerprint  TEXT NOT NULL,
  canonical_id INTEGER NOT NULL,
  route        TEXT NOT NULL DEFAULT '',
  created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_finding_fingerprints_fp ON finding_fingerprints(fingerprint);
CREATE TABLE IF NOT EXISTS finding_reviews (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id  INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  reviewer    TEXT NOT NULL,
  real        INTEGER NOT NULL,
  severity    TEXT NOT NULL DEFAULT '',
  reason      TEXT NOT NULL DEFAULT '',
  receipt_id  INTEGER,
  created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_finding_reviews_finding ON finding_reviews(finding_id, id DESC);
`

// VerdictReproduced is the only replay verdict that can confirm a finding.
const VerdictReproduced = "REPRODUCED"

// ErrNotReproduced is returned when something tries to confirm a finding that
// has no passing fresh-identity replay receipt while the gate is on.
var ErrNotReproduced = errors.New("finding has no passing replay receipt (REPRODUCED from a fresh identity with a failing negative control); submit_poc first, or set repro_gate=off")

// ReplayReceipt is one recorded replay of a finding's bundle.
type ReplayReceipt struct {
	ID            int64  `json:"id"`
	FindingID     int64  `json:"finding_id"`
	BundleSHA     string `json:"bundle_sha"`
	Verdict       string `json:"verdict"`
	Reason        string `json:"reason"`
	FreshIdentity bool   `json:"fresh_identity"`
	Runs          int    `json:"runs"`
	ControlFailed bool   `json:"control_failed"`
	Egress        string `json:"egress"`
	Replayer      string `json:"replayer"`
	Result        string `json:"-"`
	CreatedAt     string `json:"created_at"`
	// Hold records the receipt but does not promote (U26: the Skeptic disputed it).
	Hold bool `json:"-"`
}

// SavePoC upserts the finding's bundle.
func (d *DB) SavePoC(ctx context.Context, findingID int64, bundle []byte, sha, by string) error {
	_, err := d.ExecContext(ctx, `INSERT INTO finding_pocs(finding_id,bundle,bundle_sha,submitted_by) VALUES($1,$2,$3,$4)
ON CONFLICT(finding_id) DO UPDATE SET bundle=excluded.bundle, bundle_sha=excluded.bundle_sha,
submitted_by=excluded.submitted_by, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')`, findingID, string(bundle), sha, by)
	return err
}

// GetPoC returns the stored bundle ("" when none).
func (d *DB) GetPoC(ctx context.Context, findingID int64) (bundle, sha string, err error) {
	err = d.QueryRowContext(ctx, `SELECT bundle, bundle_sha FROM finding_pocs WHERE finding_id=$1`, findingID).Scan(&bundle, &sha)
	if err == sql.ErrNoRows {
		return "", "", nil
	}
	return bundle, sha, err
}

// AddReplayReceipt records a replay. When it is a passing fresh-identity replay
// and the finding is still pending, the finding is promoted to confirmed in the
// same transaction. Returns the receipt id and whether a promotion happened.
func (d *DB) AddReplayReceipt(ctx context.Context, r ReplayReceipt) (id int64, promoted bool, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if e := tx.QueryRowContext(ctx, `INSERT INTO replay_receipts(finding_id,bundle_sha,verdict,reason,fresh_identity,runs,control_failed,egress,replayer,result)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`, r.FindingID, r.BundleSHA, r.Verdict, r.Reason, b2i(r.FreshIdentity), r.Runs,
			b2i(r.ControlFailed), r.Egress, r.Replayer, r.Result).Scan(&id); e != nil {
			return e
		}
		if !receiptPasses(r) || r.Hold {
			return nil
		}
		var status string
		if e := tx.QueryRowContext(ctx, `SELECT status FROM findings WHERE id=$1`, r.FindingID).Scan(&status); e != nil {
			return e
		}
		if status != FindingPending {
			return nil
		}
		_, found, changed, _, e := SetFindingStatusTx(ctx, tx, r.FindingID, FindingConfirmed)
		if e != nil {
			return e
		}
		promoted = found && changed
		return nil
	})
	return id, promoted, err
}

func receiptPasses(r ReplayReceipt) bool {
	return r.Verdict == VerdictReproduced && r.FreshIdentity && r.ControlFailed && r.Runs >= 1
}

// ReplayAttempts counts replays recorded for a finding.
func (d *DB) ReplayAttempts(ctx context.Context, findingID int64) (int, error) {
	var n int
	err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM replay_receipts WHERE finding_id=$1`, findingID).Scan(&n)
	return n, err
}

// LatestReplayReceipt returns the newest receipt (nil when none).
func (d *DB) LatestReplayReceipt(ctx context.Context, findingID int64) (*ReplayReceipt, error) {
	r := &ReplayReceipt{}
	var fresh, ctl int
	err := d.QueryRowContext(ctx, `SELECT id,finding_id,bundle_sha,verdict,reason,fresh_identity,runs,control_failed,egress,replayer,result,created_at
FROM replay_receipts WHERE finding_id=$1 ORDER BY id DESC LIMIT 1`, findingID).Scan(&r.ID, &r.FindingID, &r.BundleSHA, &r.Verdict, &r.Reason,
		&fresh, &r.Runs, &ctl, &r.Egress, &r.Replayer, &r.Result, &r.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	r.FreshIdentity, r.ControlFailed = fresh == 1, ctl == 1
	return r, err
}

// hasPassingReceiptTx reports whether the finding's CURRENT bundle has a
// passing receipt (a receipt for an older bundle does not count).
func hasPassingReceiptTx(ctx context.Context, tx *sql.Tx, findingID int64) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM replay_receipts r JOIN finding_pocs p ON p.finding_id=r.finding_id AND p.bundle_sha=r.bundle_sha
WHERE r.finding_id=$1 AND r.verdict=$2 AND r.fresh_identity=1 AND r.control_failed=1`, findingID, VerdictReproduced).Scan(&n)
	return n > 0, err
}

// reproGateOnTx reads setting repro_gate (default ON; "off"/"0"/"false" disables).
func reproGateOnTx(ctx context.Context, tx *sql.Tx) bool {
	var v string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key='repro_gate'`).Scan(&v); err != nil {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off", "0", "false", "no":
		return false
	}
	return true
}

// checkReproGateTx is called by SetFindingStatusTx before any move to confirmed.
func checkReproGateTx(ctx context.Context, tx *sql.Tx, findingID int64) error {
	if !reproGateOnTx(ctx, tx) {
		return nil
	}
	ok, err := hasPassingReceiptTx(ctx, tx, findingID)
	if err != nil {
		return fmt.Errorf("repro gate: %w", err)
	}
	if !ok {
		return ErrNotReproduced
	}
	return nil
}

// ReproGateViolations counts confirmed findings without a passing receipt for
// their current bundle -- the invariant the Warden checks (must be 0 when the
// gate has been on since the findings were created).
func (d *DB) ReproGateViolations(ctx context.Context) (int, error) {
	var n int
	err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings f WHERE f.status='confirmed' AND NOT EXISTS (
SELECT 1 FROM replay_receipts r JOIN finding_pocs p ON p.finding_id=r.finding_id AND p.bundle_sha=r.bundle_sha
WHERE r.finding_id=f.id AND r.verdict='REPRODUCED' AND r.fresh_identity=1 AND r.control_failed=1)`).Scan(&n)
	return n, err
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// RecordReplayOracle commits a passing replay into the (previously caller-less)
// oracle spine (U4): a signed, hash-chained receipt in oracle_receipts, and the
// finding's bug-memory primitive elevated to 'confirmed' with that receipt id.
// The verdict comes from the deterministic replay (fresh identities + failing
// negative control), never from a model. Best-effort; returns the receipt id.
func (d *DB) RecordReplayOracle(findingID, replayReceiptID int64, class, target, markerBody, controlBody string) (int64, error) {
	var vulnclass, name, summary string
	if err := d.QueryRow(`SELECT vulnclass, name, summary FROM findings WHERE id=$1`, findingID).Scan(&vulnclass, &name, &summary); err != nil {
		return 0, err
	}
	kind, tech := ClassifyPrimitive(vulnclass, name, summary)
	fp := primitiveFingerprint(kind, tech, vulnclass)
	if class == "" {
		class = vulnclass
	}
	return d.RecordOracleVerdict(OracleVerdictInput{
		Attempt:               oracle.NewAttempt(oracle.Class(class), target, target),
		FindingID:             findingID,
		PrimitiveFingerprint:  fp,
		Verdict:               oracle.Confirmed,
		NegativeControlPassed: true,
		Reasons:               []string{fmt.Sprintf("deterministic replay receipt #%d: REPRODUCED from fresh identities, negative control failed", replayReceiptID)},
		PlannedMethod:         "REPLAY",
		PlannedURL:            target,
		MarkerBody:            markerBody,
		ControlBody:           controlBody,
		ExpectedVsObserved:    "bundle assertions held on every run and failed on the control",
	})
}

// SaveReview records an independent review (U26 Skeptic) of a finding.
func (d *DB) SaveReview(ctx context.Context, findingID, receiptID int64, reviewer string, real bool, severity, reason string) error {
	_, err := d.ExecContext(ctx, `INSERT INTO finding_reviews(finding_id,reviewer,real,severity,reason,receipt_id) VALUES($1,$2,$3,$4,$5,$6)`,
		findingID, reviewer, b2i(real), severity, reason, receiptID)
	return err
}
