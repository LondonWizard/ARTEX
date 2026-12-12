package db

import (
	"strings"
	"testing"
)

// ReclaimExpiredIntent is the write half of the FRONTIER-FROM-LEDGER reaper (design
// Phase 1). Unlike the boot-global ReclaimRunningIntents, it reopens ONE named
// intent — the one whose coordination lease expired — and leaves every other
// running intent (a live sibling's) untouched. It must:
//   - reopen a running intent and count the expiry as one abnormal end,
//   - be a safe no-op on an intent that is no longer 'running' (already reopened or
//     legitimately settled by a concurrent winner),
//   - dead-letter a deterministic crasher after IntentDeadLetterAfter consecutive
//     expiries, exactly like the boot-global path.
func TestReclaimExpiredIntent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tk, _ := d.CreateTask("reaper", "g", nil, 0, 0)
	es := d.Exploration(tk.ExplorationID)
	dead, err := es.AddIntent(map[string]any{"summary": "its holder keeps dying"}, 5, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	live, err := es.AddIntent(map[string]any{"summary": "a live sibling"}, 5, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	state := func(id int64) string {
		n, err := es.GetNode(id)
		if err != nil || n == nil {
			t.Fatalf("node %d: %v", id, err)
		}
		return n.State
	}
	claim := func(id int64) {
		if ok, err := es.ClaimIntent(id, "w"); !ok || err != nil {
			t.Fatalf("claim %d: ok=%v err=%v", id, ok, err)
		}
	}

	// Both intents are running; only `dead`'s lease is expired. Reaping it reopens
	// ONLY it; the live sibling stays running — the property the boot-global reclaim
	// could not provide.
	claim(dead)
	claim(live)
	reopened, dl, err := d.ReclaimExpiredIntent(dead)
	if err != nil {
		t.Fatal(err)
	}
	if !reopened || dl {
		t.Fatalf("first reclaim: reopened=%v deadLettered=%v (want true,false)", reopened, dl)
	}
	if got := state(dead); got != "open" {
		t.Fatalf("expired intent not reopened: state=%s", got)
	}
	if got := state(live); got != "running" {
		t.Fatalf("LIVE SIBLING was reaped: state=%s (want running)", got)
	}

	// Reaping an already-reopened (open) intent is a no-op: the running-state guard
	// means a lease that stays expired across several reaper ticks never re-reopens
	// or re-counts.
	reopened, dl, err = d.ReclaimExpiredIntent(dead)
	if err != nil {
		t.Fatal(err)
	}
	if reopened || dl {
		t.Fatalf("no-op reclaim of an open intent: reopened=%v deadLettered=%v (want false,false)", reopened, dl)
	}
	if c, _, _ := es.IntentFailures(dead); c != 1 {
		t.Fatalf("no-op reclaim double-counted the failure: consecutive=%d (want 1)", c)
	}

	// A deterministic crasher: its holder's lease expires on every attempt. After
	// IntentDeadLetterAfter consecutive expiries it is dead-lettered, not re-handed
	// to the frontier — identical accounting to the boot-global path. (It already
	// has 1 failure from the first reclaim above, so it dead-letters at the attempt
	// that brings the consecutive count to IntentDeadLetterAfter.)
	var sawDead bool
	for i := 1; i < IntentDeadLetterAfter; i++ {
		claim(dead) // running again
		reopened, dl, err = d.ReclaimExpiredIntent(dead)
		if err != nil {
			t.Fatal(err)
		}
		if dl {
			sawDead = true
			break
		}
		if !reopened {
			t.Fatalf("attempt %d: expected reopen before dead-letter", i)
		}
	}
	if !sawDead {
		t.Fatalf("crasher was never dead-lettered after %d consecutive expiries", IntentDeadLetterAfter)
	}
	n, reason := func() (string, string) {
		nd, _ := es.GetNode(dead)
		return nd.State, nd.BlockedReason
	}()
	if n != "blocked" || !IsDeadLetterReason(reason) || !strings.Contains(reason, "lease expired") {
		t.Fatalf("dead-letter state/reason wrong: state=%s reason=%q", n, reason)
	}
	// The live sibling is STILL running throughout — never once touched by the reaper.
	if got := state(live); got != "running" {
		t.Fatalf("live sibling disturbed by crasher reaping: state=%s", got)
	}
}
