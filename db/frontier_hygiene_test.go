package db

import (
	"strings"
	"testing"
)

func TestFrontierHygiene(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tk, _ := d.CreateTask("fh", "g", nil, 0, 0)
	es := d.Exploration(tk.ExplorationID)
	if _, err := es.AddIntent(map[string]any{"summary": "Test IDOR on /api/invoices/{id}", "novelty_key": IntentNoveltyKey("Test IDOR on /api/invoices/{id}", "r1")}, 5, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := es.CheckIntentAdmission(IntentNoveltyKey("test idor on  /API/invoices/{ID}!", "r1")); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("want duplicate, got %v", err)
	}
	if err := es.CheckIntentAdmission(IntentNoveltyKey("test idor on /api/invoices/{id}", "r2")); err != nil {
		t.Fatalf("novel intent refused: %v", err)
	}
	_ = d.SetSetting("frontier_open_cap", "2")
	_, _ = es.AddIntent(map[string]any{"summary": "second"}, 5, nil, "")
	if err := es.CheckIntentAdmission(IntentNoveltyKey("third", "")); err == nil || !strings.Contains(err.Error(), "frontier full") {
		t.Fatalf("want cap error, got %v", err)
	}
	_ = d.SetSetting("frontier_intent_ttl_hours", "1")
	_, _ = d.Exec(`UPDATE exploration_nodes SET created_at=strftime('%Y-%m-%d %H:%M:%f','now','-3 hours') || '000000+00:00' WHERE kind='intent'`)
	n, err := es.ExpireStaleIntents()
	if err != nil || n != 2 {
		t.Fatalf("expired %d err %v", n, err)
	}
	if err := es.CheckIntentAdmission(IntentNoveltyKey("third", "")); err != nil {
		t.Fatalf("after expiry cap should have room: %v", err)
	}
}
