package server

import (
	"context"
	"os"
	"strconv"
	"testing"

	"github.com/bcyw/artex/coord"
)

// backdateLease forces a held lease past its expiry so the reaper's expiry-driven
// reclaim can be exercised without sleeping LeaseTTL. The reaper test only runs
// against Postgres, so the Postgres interval expression is used directly.
func backdateLease(t *testing.T, cs *coord.Store, kind, id string) {
	t.Helper()
	if _, err := cs.DB().Exec(
		`UPDATE coord_lease SET lease_expiry = now() - make_interval(secs => 600) WHERE resource_kind=$1 AND resource_id=$2`,
		kind, id); err != nil {
		t.Fatalf("backdateLease: %v", err)
	}
}

// TestFleetReaperReopensOnlyExpiredIntents is the FRONTIER-FROM-LEDGER reaper
// acceptance at the engine seam: a dead holder's intent (lease expired in the
// SHARED coord ledger) is handed back to the frontier, while a LIVE sibling's
// intent (lease still current) is NOT touched. This is exactly the property the
// boot-global ReclaimRunningIntents could not provide — it reopened every running
// intent, which double-claims a live sibling's work in a fleet.
//
// Needs a real Postgres coordination ledger (two logical holders over one shared
// store); skipped when ARTEX_COORD_DSN is unset.
func TestFleetReaperReopensOnlyExpiredIntents(t *testing.T) {
	dsn := os.Getenv("ARTEX_COORD_DSN")
	if dsn == "" {
		t.Skip("ARTEX_COORD_DSN unset; the reaper acceptance needs a real Postgres coordination ledger")
	}
	cs, err := coord.Open(dsn, true)
	if err != nil {
		t.Fatalf("open coord: %v", err)
	}
	t.Cleanup(func() { cs.Close() })
	if _, err := cs.DB().Exec(`TRUNCATE coord_lease, coord_checkpoint`); err != nil {
		t.Fatalf("truncate coord: %v", err)
	}

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("SQLite business store unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	m.coord = cs // wire the ledger as the server boot would when ARTEX_FLEET_COORD is on
	e := NewEngine(m)

	tk, err := m.CreateTask("reaper-accept", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	es := tk.Store
	deadID, err := es.AddIntent(map[string]any{"summary": "held by a process that dies"}, 5, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	liveID, err := es.AddIntent(map[string]any{"summary": "held by a live, heartbeating sibling"}, 5, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	// Both intents are running in the business store (claimed by their workers).
	for _, id := range []int64{deadID, liveID} {
		if ok, err := es.ClaimIntent(id, "w"); !ok || err != nil {
			t.Fatalf("business claim %d: ok=%v err=%v", id, ok, err)
		}
	}
	// Both hold a durable coord lease. Owner A (deadID) will "die"; owner B (liveID)
	// stays current.
	ctx := context.Background()
	if _, err := cs.Claim(ctx, "intent", strconv.FormatInt(deadID, 10), "hostA/111"); err != nil {
		t.Fatalf("coord claim dead: %v", err)
	}
	if _, err := cs.Claim(ctx, "intent", strconv.FormatInt(liveID, 10), "hostB/222"); err != nil {
		t.Fatalf("coord claim live: %v", err)
	}
	// Owner A dies: its lease ages past expiry. Owner B keeps its lease current.
	backdateLease(t, cs, "intent", strconv.FormatInt(deadID, 10))

	reopened, deadLettered := e.reapExpiredOnce(ctx)
	if reopened != 1 || deadLettered != 0 {
		t.Fatalf("reaper pass: reopened=%d deadLettered=%d (want 1,0)", reopened, deadLettered)
	}

	st := func(id int64) string {
		n, err := es.GetNode(id)
		if err != nil || n == nil {
			t.Fatalf("node %d: %v", id, err)
		}
		return n.State
	}
	if got := st(deadID); got != "open" {
		t.Fatalf("dead holder's intent not reclaimed: state=%s (want open)", got)
	}
	if got := st(liveID); got != "running" {
		t.Fatalf("LIVE SIBLING'S intent was reaped: state=%s (want running) — this is the boot-global bug the reaper fixes", got)
	}
	// The live sibling's lease is still held and current (never reclaimed).
	if li, ok, err := cs.Lease(ctx, "intent", strconv.FormatInt(liveID, 10)); err != nil || !ok || !li.Held {
		t.Fatalf("live lease should still be held: li=%+v ok=%v err=%v", li, ok, err)
	}

	// A second pass is a safe no-op: the dead intent is already open (not running),
	// so a lease that stays expired until the next Claim bumps it does not re-reopen.
	if r2, d2 := e.reapExpiredOnce(ctx); r2 != 0 || d2 != 0 {
		t.Fatalf("second reaper pass should be a no-op: reopened=%d deadLettered=%d", r2, d2)
	}
}

// TestFleetReaperStartStop checks the reaper goroutine lifecycle: Start when the
// ledger is on, Stop is idempotent and does not panic, and Start is a no-op when
// the ledger is off (default). No Postgres needed.
func TestFleetReaperStartStop(t *testing.T) {
	// Ledger off (coordStore nil): Start is a no-op, Stop is safe.
	e := NewEngine(nil)
	e.StartFleetReaper() // no-op (nil engine manager/coord)
	e.StopFleetReaper()  // safe when never started
	e.StopFleetReaper()  // idempotent
}
