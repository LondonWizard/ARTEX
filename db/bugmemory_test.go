package db

import "testing"

func TestClassifyPrimitive(t *testing.T) {
	cases := []struct{ vc, name, sum, wantKind, wantTech string }{
		{"SQL Injection", "SQLi in login", "union-based", "sqli", ""},
		{"Broken Access Control", "Supabase table has no RLS", "service_role reads auth_sessions", "auth_gap", "supabase"},
		{"Secret", "Leaked Stripe API key in JS bundle", "sk_live key", "leaked_key", "stripe"},
		{"SSRF", "Server-Side Request Forgery", "fetch internal", "ssrf", ""},
		{"Open Redirect", "unvalidated redirect", "?next=", "open_redirect", ""},
	}
	for _, c := range cases {
		k, tech := ClassifyPrimitive(c.vc, c.name, c.sum)
		if k != c.wantKind || tech != c.wantTech {
			t.Errorf("ClassifyPrimitive(%q,%q)=(%s,%s) want (%s,%s)", c.vc, c.name, k, tech, c.wantKind, c.wantTech)
		}
	}
}

func TestBugMemoryRecordRecallChain(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("SQLite unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("bugmem", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	es := d.Exploration(task.ExplorationID)
	ctx := t.Context()

	// Two SQLi findings (same kind+no-tech) must aggregate into one primitive seen twice.
	for i := 0; i < 2; i++ {
		if _, err := es.RecordFinding(ctx, RecordFindingInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID,
			VulnClass: "SQL Injection", Name: "SQLi", Severity: "high", Summary: "union based",
		}); err != nil {
			t.Fatal(err)
		}
	}
	// A distinct provider-scoped auth gap.
	if _, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID,
		VulnClass: "Broken Access Control", Name: "Supabase no RLS", Severity: "critical", Summary: "service_role readable",
	}); err != nil {
		t.Fatal(err)
	}

	rec, err := d.Recall("", "", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	var sqli *Primitive
	for i := range rec.Primitives {
		if rec.Primitives[i].Kind == "sqli" {
			sqli = &rec.Primitives[i]
		}
	}
	if sqli == nil {
		t.Fatal("sqli primitive not recalled")
	}
	if sqli.TimesSeen != 2 {
		t.Errorf("sqli times_seen=%d want 2 (two findings must aggregate into one primitive)", sqli.TimesSeen)
	}
	// The recall must surface what sqli chains into (from the seeded playbook).
	foundExfil := false
	for _, k := range sqli.ChainsInto {
		if k == "data_exfil" {
			foundExfil = true
		}
	}
	if !foundExfil {
		t.Errorf("sqli.ChainsInto=%v, expected it to include data_exfil (chain reasoning)", sqli.ChainsInto)
	}

	chains, err := d.SuggestChains([]string{"leaked_key"})
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) == 0 {
		t.Fatal("no chain suggestions for leaked_key; seed playbook missing")
	}
}
