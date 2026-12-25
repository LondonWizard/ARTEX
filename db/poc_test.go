package db

import (
	"context"
	"errors"
	"testing"
)

func newPoCFinding(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("SQLite unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })
	tk, err := d.CreateTask("poc gate", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(tk.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": "x"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(tk.ID, nodeID, "IDOR", "idor", "high", "s", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	return d, fid
}

func statusOf(t *testing.T, d *DB, id int64) string {
	var s string
	if err := d.QueryRow(`SELECT status FROM findings WHERE id=$1`, id).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestReproGateRefusesManualConfirm(t *testing.T) {
	d, fid := newPoCFinding(t)
	ctx := context.Background()
	if _, _, _, err := d.SetFindingStatusWithNotify(ctx, fid, FindingConfirmed); !errors.Is(err, ErrNotReproduced) {
		t.Fatalf("want ErrNotReproduced, got %v", err)
	}
	if statusOf(t, d, fid) != FindingPending {
		t.Fatal("status changed despite gate")
	}
	// other transitions are untouched
	if _, _, _, err := d.SetFindingStatusWithNotify(ctx, fid, FindingDuplicate); err != nil {
		t.Fatal(err)
	}
}

func TestFailingReceiptDoesNotPromote(t *testing.T) {
	d, fid := newPoCFinding(t)
	ctx := context.Background()
	if err := d.SavePoC(ctx, fid, []byte(`{}`), "sha1", "w"); err != nil {
		t.Fatal(err)
	}
	for _, r := range []ReplayReceipt{
		{FindingID: fid, BundleSHA: "sha1", Verdict: "NOT_REPRODUCED", FreshIdentity: true, Runs: 2},
		{FindingID: fid, BundleSHA: "sha1", Verdict: "CONTROL_PASSED", FreshIdentity: true, Runs: 2},
		{FindingID: fid, BundleSHA: "sha1", Verdict: VerdictReproduced, FreshIdentity: true, Runs: 2, ControlFailed: false},
		{FindingID: fid, BundleSHA: "sha1", Verdict: VerdictReproduced, FreshIdentity: false, Runs: 2, ControlFailed: true},
	} {
		if _, promoted, err := d.AddReplayReceipt(ctx, r); err != nil || promoted {
			t.Fatalf("receipt %+v promoted=%v err=%v", r, promoted, err)
		}
	}
	if statusOf(t, d, fid) != FindingPending {
		t.Fatal("non-passing receipts promoted the finding")
	}
	if n, _ := d.ReplayAttempts(ctx, fid); n != 4 {
		t.Fatalf("attempts %d", n)
	}
}

func TestPassingReceiptPromotesAndStaleBundleDoesNot(t *testing.T) {
	d, fid := newPoCFinding(t)
	ctx := context.Background()
	_ = d.SavePoC(ctx, fid, []byte(`{"v":1}`), "shaA", "w")
	if _, promoted, err := d.AddReplayReceipt(ctx, ReplayReceipt{FindingID: fid, BundleSHA: "shaA", Verdict: VerdictReproduced, FreshIdentity: true, Runs: 2, ControlFailed: true}); err != nil || !promoted {
		t.Fatalf("promoted=%v err=%v", promoted, err)
	}
	if statusOf(t, d, fid) != FindingConfirmed {
		t.Fatal("not confirmed")
	}
	if n, _ := d.ReproGateViolations(ctx); n != 0 {
		t.Fatalf("violations %d", n)
	}
	// the bundle is replaced; the old receipt no longer vouches for it
	_ = d.SavePoC(ctx, fid, []byte(`{"v":2}`), "shaB", "w")
	if n, _ := d.ReproGateViolations(ctx); n != 1 {
		t.Fatalf("stale bundle must count as a violation, got %d", n)
	}
	_, _, _, _ = d.SetFindingStatusWithNotify(ctx, fid, FindingPending)
	if _, _, _, err := d.SetFindingStatusWithNotify(ctx, fid, FindingConfirmed); !errors.Is(err, ErrNotReproduced) {
		t.Fatalf("re-confirm with stale receipt: %v", err)
	}
}

func TestReproGateOffSetting(t *testing.T) {
	d, fid := newPoCFinding(t)
	if err := d.SetSetting("repro_gate", "off"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := d.SetFindingStatusWithNotify(context.Background(), fid, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
}

func TestRecordReplayOracleSignsAndConfirmsPrimitive(t *testing.T) {
	d, fid := newPoCFinding(t)
	var task int64
	_ = d.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, fid).Scan(&task)
	d.AfterFindingRecorded(RecordFindingInput{TaskID: task, VulnClass: "IDOR", Name: "idor", Summary: "s"}, nil, fid)
	oid, err := d.RecordReplayOracle(fid, 1, "idor", "https://x.test", "marker", "control")
	if err != nil || oid == 0 {
		t.Fatalf("oid=%d err=%v", oid, err)
	}
	var n int
	_ = d.QueryRow(`SELECT COUNT(*) FROM oracle_receipts WHERE finding_id=$1 AND verdict='CONFIRMED' AND negative_control_passed=1`, fid).Scan(&n)
	if n != 1 {
		t.Fatalf("receipts %d", n)
	}
	// (chain verification is covered by the oracle tests; this DB is shared and
	// another test deliberately tampers a receipt.)
	var sig string
	_ = d.QueryRow(`SELECT signature FROM oracle_receipts WHERE id=$1`, oid).Scan(&sig)
	if sig == "" {
		t.Fatal("receipt not signed")
	}
}
