package agent

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/bcyw/artex/db"
)

func TestCapacityLine(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "c.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tk, _ := d.CreateTask("c", "g", nil, 0, 0)
	ts := d.Exploration(tk.ExplorationID)
	p := &Planner{}
	if p.capacityLine(ts) != "" {
		t.Fatal("no capacity fn -> no line")
	}
	p.SetWorkerCapacity(func() int { return 6 })
	_, _ = ts.AddIntent(map[string]any{"summary": "a"}, 5, nil, "")
	if l := p.capacityLine(ts); !strings.Contains(l, "5 worker(s) are IDLE") || !strings.Contains(l, "up to 7 new intents") {
		t.Fatalf("line: %q", l)
	}
	p.SetWorkerCapacity(func() int { return 1 })
	if l := p.capacityLine(ts); !strings.Contains(l, "already covers every worker") {
		t.Fatalf("line: %q", l)
	}
}
