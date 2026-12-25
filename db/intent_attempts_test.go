package db

import (
	"strings"
	"testing"
)

// R12: a deterministic crasher (an intent that is 'running' at every restart) is reopened at most
// IntentDeadLetterAfter-1 times, then parked as a dead letter that no automatic path revives; an
// explicit single rerun revives it with a fresh counter; a normal end clears the consecutive count.
func TestIntentDeadLetterQueue(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tk, _ := d.CreateTask("dlq", "g", nil, 0, 0)
	es := d.Exploration(tk.ExplorationID)
	crasher, err := es.AddIntent(map[string]any{"summary": "crashes the process"}, 5, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	healthy, _ := es.AddIntent(map[string]any{"summary": "healthy"}, 5, nil, "")
	state := func(id int64) (string, string) {
		n, err := es.GetNode(id)
		if err != nil || n == nil {
			t.Fatalf("node %d: %v", id, err)
		}
		return n.State, n.BlockedReason
	}
	run := func(id int64) {
		if ok, err := es.ClaimIntent(id, "w"); !ok || err != nil {
			t.Fatalf("claim %d: %v %v", id, ok, err)
		}
	}
	for boot := 1; boot <= IntentDeadLetterAfter; boot++ {
		run(crasher)
		reopened, dead, err := d.ReclaimRunningIntents(tk.ExplorationID)
		if err != nil {
			t.Fatal(err)
		}
		st, reason := state(crasher)
		if boot < IntentDeadLetterAfter {
			if reopened != 1 || dead != 0 || st != "open" {
				t.Fatalf("boot %d: reopened=%d dead=%d state=%s", boot, reopened, dead, st)
			}
			continue
		}
		if reopened != 0 || dead != 1 || st != "blocked" || !IsDeadLetterReason(reason) || !strings.Contains(reason, "process restart") {
			t.Fatalf("boot %d: want dead letter, got reopened=%d dead=%d state=%s reason=%q", boot, reopened, dead, st, reason)
		}
	}
	// a dead letter is not claimable, not reclaimed, and not revived by a batch rerun
	if fr, _ := es.Frontier(20); len(fr) != 1 || fr[0].ID != healthy {
		t.Fatalf("frontier should hold only the healthy intent: %+v", fr)
	}
	if n, err := es.ReopenBlockedIntents(); err != nil || n != 0 {
		t.Fatalf("batch rerun revived a dead letter: n=%d err=%v", n, err)
	}
	// an ordinary blocked intent IS still revived by the batch rerun
	run(healthy)
	if err := es.SetIntentBlockedReason(healthy, ""); err != nil {
		t.Fatal(err)
	}
	if n, _ := es.ReopenBlockedIntents(); n != 1 {
		t.Fatalf("batch rerun should revive an ordinary blocked intent, n=%d", n)
	}
	// explicit single rerun revives the dead letter with a fresh consecutive counter
	if ok, err := es.ReopenIntent(crasher); !ok || err != nil {
		t.Fatalf("explicit rerun: %v %v", ok, err)
	}
	if c, total, _ := es.IntentFailures(crasher); c != 0 || total != IntentDeadLetterAfter {
		t.Fatalf("after explicit rerun failures=%d total=%d", c, total)
	}
	// worker-error path: consecutive failures dead-letter; a success in between resets the streak
	for i := 1; i < IntentDeadLetterAfter; i++ {
		if _, dl, _ := es.NoteIntentFailure(healthy, "worker finalization failed"); dl {
			t.Fatalf("dead-lettered early at %d", i)
		}
	}
	if err := es.NoteIntentSuccess(healthy); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := es.IntentFailures(healthy); c != 0 {
		t.Fatalf("success did not reset the streak: %d", c)
	}
	var dl bool
	for i := 1; i <= IntentDeadLetterAfter; i++ {
		_, dl, _ = es.NoteIntentFailure(healthy, "boom")
	}
	if st, reason := state(healthy); !dl || st != "blocked" || !strings.Contains(reason, "last: boom") {
		t.Fatalf("worker-error dead letter: dl=%v state=%s reason=%q", dl, st, reason)
	}
}
