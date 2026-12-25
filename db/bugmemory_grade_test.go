package db

import "testing"

// A finding-derived primitive must be recorded at grade 'likely' (write-time
// origin binding, design §2.7) and surfaced that way by Recall — never
// 'confirmed' without an oracle receipt.
func TestFindingPrimitiveIsLikelyNotConfirmed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("SQLite unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("grade", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	es := d.Exploration(task.ExplorationID)

	if _, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID,
		VulnClass: "Server-Side Template Injection", Name: "SSTI in render",
		Severity: "high", Summary: "template injection",
	}); err != nil {
		t.Fatal(err)
	}

	fp := primitiveFingerprint("ssti", "", "Server-Side Template Injection")
	if g, _ := d.PrimitiveGrade(fp); g != "likely" {
		t.Fatalf("finding-derived primitive grade=%q, want likely", g)
	}
	if d.PrimitiveConfirmed(fp) {
		t.Fatal("a finding alone must never be 'confirmed' (needs an oracle receipt)")
	}

	rec, err := d.Recall("ssti", "", 0, 12)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, pr := range rec.Primitives {
		if pr.Fingerprint == fp {
			found = true
			if pr.Confirmation != "likely" {
				t.Fatalf("recall surfaced confirmation=%q, want likely", pr.Confirmation)
			}
		}
	}
	if !found {
		t.Fatal("recall did not return the ssti primitive")
	}
}
