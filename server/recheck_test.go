package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/bcyw/artex/db"
)

func TestRecheckDemotesFindingThatStoppedReproducing(t *testing.T) {
	var patched atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/leak" && !patched.Load() {
			fmt.Fprint(w, "secret-of-victim")
			return
		}
		fmt.Fprint(w, "nothing")
	}))
	defer srv.Close()
	d, err := db.Open(filepath.Join(t.TempDir(), "a.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tk, _ := d.CreateTask("rc", "g", nil, 0, 0)
	es := d.Exploration(tk.ExplorationID)
	node, _ := es.AddNode(db.KindFinding, map[string]any{"summary": "x"}, 5, "confirmed", "worker", nil)
	fid, _ := d.AddFinding(tk.ID, node, "info", "leak", "high", "s", "poc", "worker", nil)
	bundle := fmt.Sprintf(`{"version":1,"target":%q,"setup":[{"name":"s","method":"GET","url":"/"}],"steps":[{"name":"a","method":"GET","url":"/leak"}],"assert":[{"step":"a","body_contains":"secret-of-victim"}],"control":{"steps":[{"name":"a","method":"GET","url":"/other"}]},"runs":2}`, srv.URL)
	_ = d.SavePoC(context.Background(), fid, []byte(bundle), "sha", "w")
	if _, promoted, err := d.AddReplayReceipt(context.Background(), db.ReplayReceipt{FindingID: fid, BundleSHA: "sha", Verdict: "REPRODUCED", FreshIdentity: true, Runs: 2, ControlFailed: true}); err != nil || !promoted {
		t.Fatalf("setup promote: %v %v", promoted, err)
	}
	_, _ = d.Exec(`UPDATE replay_receipts SET created_at=strftime('%Y-%m-%dT%H:%M:%fZ','now','-30 minutes')`)
	rc := &rechecker{pg: d, proxy: func() string { return "" }, ca: func() string { return "" }, setting: func(string, int) int { return 10 }}

	rc.pass(context.Background(), 10) // still reproduces -> stays confirmed, gets a warden receipt
	var st string
	_ = d.QueryRow(`SELECT status FROM findings WHERE id=$1`, fid).Scan(&st)
	if st != db.FindingConfirmed {
		t.Fatalf("still-reproducing finding changed to %s", st)
	}
	// already rechecked for this bundle -> a second pass does nothing even if patched
	patched.Store(true)
	rc.pass(context.Background(), 10)
	_ = d.QueryRow(`SELECT status FROM findings WHERE id=$1`, fid).Scan(&st)
	if st != db.FindingConfirmed {
		t.Fatal("rechecked twice for the same bundle")
	}
	// new bundle version (resubmitted) that is now patched -> demoted on recheck
	_, _ = d.Exec(`UPDATE finding_pocs SET bundle_sha='sha2' WHERE finding_id=$1`, fid)
	_, _ = d.Exec(`UPDATE replay_receipts SET bundle_sha='sha2', created_at=strftime('%Y-%m-%dT%H:%M:%fZ','now','-30 minutes') WHERE replayer<>'warden/recheck'`)
	// a paused task produces no recheck traffic
	_, _ = d.Exec(`UPDATE tasks SET paused=1 WHERE id=$1`, tk.ID)
	rc.pass(context.Background(), 10)
	_ = d.QueryRow(`SELECT status FROM findings WHERE id=$1`, fid).Scan(&st)
	if st != db.FindingConfirmed {
		t.Fatal("recheck ran for a paused task")
	}
	_, _ = d.Exec(`UPDATE tasks SET paused=0 WHERE id=$1`, tk.ID)
	rc.pass(context.Background(), 10)
	_ = d.QueryRow(`SELECT status FROM findings WHERE id=$1`, fid).Scan(&st)
	if st != db.FindingPending {
		t.Fatalf("patched finding not demoted, status %s", st)
	}
	var n int
	_ = d.QueryRow(`SELECT COUNT(*) FROM finding_reviews WHERE finding_id=$1 AND reviewer='warden/recheck' AND real=0`, fid).Scan(&n)
	if n != 1 {
		t.Fatalf("demotion review rows %d", n)
	}
}
