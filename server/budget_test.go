package server

import (
	"path/filepath"
	"strconv"
	"testing"

	"github.com/bcyw/artex/db"
)

func TestDecideBudget(t *testing.T) {
	if d := decideBudget(5, 1, 0, 0); d.pause {
		t.Fatal("both off must never pause")
	}
	if d := decideBudget(10.5, 0, 10, 0); !d.pause {
		t.Fatal("budget reached must pause")
	}
	if d := decideBudget(3, 2.1, 10, 2); !d.pause {
		t.Fatal("stale spend must pause")
	}
	if d := decideBudget(3, 1.9, 10, 2); d.pause {
		t.Fatal("under both limits must not pause")
	}
}

func TestTaskTokensSinceLastConfirm(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "b.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tk, _ := d.CreateTask("b", "g", nil, 0, 0)
	tid := strconv.FormatInt(tk.ID, 10)
	ins := func(ts string, in, out int) {
		if _, err := d.Exec(`INSERT INTO llm_usage(ts, task_id, worker, model, latency_ms, input_tokens, output_tokens, status) VALUES($1,$2,'worker','m',1,$3,$4,'ok')`, ts, tid, in, out); err != nil {
			t.Fatal(err)
		}
	}
	ins("2026-12-08 00:10:00.000000000+00:00", 1000, 10)
	ins("2026-12-08 00:30:00.000000000+00:00", 2000, 20)
	es := d.Exploration(tk.ExplorationID)
	node, _ := es.AddNode(db.KindFinding, map[string]any{"summary": "x"}, 5, "confirmed", "worker", nil)
	fid, _ := d.AddFinding(tk.ID, node, "x", "x", "high", "s", "p", "w", nil)
	_, _ = d.Exec(`INSERT INTO replay_receipts(finding_id,bundle_sha,verdict,created_at) VALUES($1,'s','REPRODUCED','2026-12-08T00:20:00.000Z')`, fid)
	in, out, inS, outS := taskTokens(d, tid)
	if in != 3000 || out != 30 || inS != 2000 || outS != 20 {
		t.Fatalf("got %v %v %v %v", in, out, inS, outS)
	}
}
