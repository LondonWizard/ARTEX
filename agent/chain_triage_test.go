package agent

import (
	"strings"
	"testing"
)

func TestFamilyBase(t *testing.T) {
	cases := map[string]string{
		"/api/invoices":               "/api/invoices",
		"/api/invoices/{id}":          "/api/invoices",
		"/api/invoices/{id}/approve":  "/api/invoices",
		"/api/orders/{id}/ship":       "/api/orders",
		"/login":                      "/login",
		"/{id}":                       "/",
		"/a/b/c":                      "/a/b/c",
	}
	for in, want := range cases {
		if got := familyBase(in); got != want {
			t.Errorf("familyBase(%q)=%q want %q", in, got, want)
		}
	}
}

func TestChainFamiliesGrouping(t *testing.T) {
	db := triageTestDB(t)
	// invoices family: collection + instance + action
	addExchange(t, db, "h", "GET", "/api/invoices", "/api/invoices", 200, sessHead("session=P1"))
	addExchange(t, db, "h", "GET", "/api/invoices/{id}", "/api/invoices/7", 200, sessHead("session=P1"))
	addExchange(t, db, "h", "POST", "/api/invoices/{id}/approve", "/api/invoices/7/approve", 200, sessHead("session=P1"))
	// unrelated single-template resource: must NOT become a family
	addExchange(t, db, "h", "GET", "/api/users/{id}", "/api/users/3", 200, sessHead("session=P1"))
	fams := chainFamilies(mineRoutes(db))
	var bases []string
	for _, f := range fams {
		bases = append(bases, f.base)
	}
	if len(fams) != 1 || fams[0].base != "/api/invoices" {
		t.Fatalf("expected exactly the /api/invoices family, got %v", bases)
	}
}

func TestChainSegregationOfDuties(t *testing.T) {
	db := triageTestDB(t)
	// p1 both creates and approves -> SoD (no divergence, no anon)
	addExchange(t, db, "h", "POST", "/api/invoices", "/api/invoices", 201, sessHead("session=P1"))
	addExchange(t, db, "h", "POST", "/api/invoices/{id}/approve", "/api/invoices/7/approve", 200, sessHead("session=P1"))
	out := renderChainTriage(db)
	if out == "" || !strings.Contains(out, "SEGREGATION-OF-DUTIES") {
		t.Fatalf("expected SoD hypothesis, got:\n%s", out)
	}
}

func TestChainCrossPrincipalDivergence(t *testing.T) {
	db := triageTestDB(t)
	addExchange(t, db, "h", "POST", "/api/orders", "/api/orders", 201, sessHead("session=P1"))
	addExchange(t, db, "h", "POST", "/api/orders/{id}/ship", "/api/orders/9/ship", 200, sessHead("session=P1"))
	addExchange(t, db, "h", "POST", "/api/orders/{id}/ship", "/api/orders/9/ship", 403, sessHead("session=P2"))
	out := renderChainTriage(db)
	if out == "" || !strings.Contains(out, "BROKEN WORKFLOW BOUNDARY") {
		t.Fatalf("expected cross-principal broken boundary, got:\n%s", out)
	}
}

func TestChainAnonMissingAuthRanksHighest(t *testing.T) {
	db := triageTestDB(t)
	// family 1: anon can DELETE an instance (missing-auth action) -> score 110
	addExchange(t, db, "h", "GET", "/api/files", "/api/files", 200, sessHead("session=P1"))
	addExchange(t, db, "h", "DELETE", "/api/files/{id}", "/api/files/2", 204, "Host: h\nUser-Agent: x\n")
	// family 2: a mere SoD -> score 60
	addExchange(t, db, "h", "POST", "/api/notes", "/api/notes", 201, sessHead("session=P1"))
	addExchange(t, db, "h", "POST", "/api/notes/{id}/publish", "/api/notes/3/publish", 200, sessHead("session=P1"))
	out := renderChainTriage(db)
	if !strings.Contains(out, "MISSING-AUTH WORKFLOW") {
		t.Fatalf("expected missing-auth workflow present, got:\n%s", out)
	}
	// the anon/missing-auth family must be rendered before the SoD family
	iAnon := strings.Index(out, "MISSING-AUTH WORKFLOW")
	iSoD := strings.Index(out, "SEGREGATION-OF-DUTIES")
	if iSoD >= 0 && iAnon > iSoD {
		t.Errorf("missing-auth (score 110) must rank before SoD (score 60): anon@%d sod@%d", iAnon, iSoD)
	}
}

func TestChainNoActionStepNoSignal(t *testing.T) {
	db := triageTestDB(t)
	// read-only family: collection + instance GET, no mutating action step
	addExchange(t, db, "h", "GET", "/api/reports", "/api/reports", 200, sessHead("session=P1"))
	addExchange(t, db, "h", "GET", "/api/reports/{id}", "/api/reports/5", 200, sessHead("session=P1"))
	if out := renderChainTriage(db); out != "" {
		t.Fatalf("read-only family must yield no chain, got:\n%s", out)
	}
}

func TestChainSingleTemplateNotAFamily(t *testing.T) {
	db := triageTestDB(t)
	// many ids, one template -> not a multi-step family
	addExchange(t, db, "h", "POST", "/api/widgets/{id}", "/api/widgets/1", 200, sessHead("session=P1"))
	addExchange(t, db, "h", "POST", "/api/widgets/{id}", "/api/widgets/2", 200, sessHead("session=P1"))
	if fams := chainFamilies(mineRoutes(db)); len(fams) != 0 {
		t.Fatalf("single-template resource must not be a family, got %d", len(fams))
	}
}

func TestChainTriageDisabledByDefault(t *testing.T) {
	// env unset -> OFF (planner guards the call with chainTriageEnabled()).
	t.Setenv("ARTEX_CHAIN_TRIAGE", "")
	if chainTriageEnabled() {
		t.Error("ARTEX_CHAIN_TRIAGE must default OFF")
	}
	t.Setenv("ARTEX_CHAIN_TRIAGE", "1")
	if !chainTriageEnabled() {
		t.Error("ARTEX_CHAIN_TRIAGE=1 must enable")
	}
	t.Setenv("ARTEX_CHAIN_TRIAGE", "on")
	if !chainTriageEnabled() {
		t.Error("ARTEX_CHAIN_TRIAGE=on must enable")
	}
}
