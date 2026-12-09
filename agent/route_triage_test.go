package agent

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func triageTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	for _, s := range []string{
		`CREATE TABLE exchanges (id TEXT PRIMARY KEY, ts INTEGER, host TEXT, method TEXT, url_template TEXT, url TEXT, status INTEGER, path TEXT)`,
		`CREATE TABLE exchange_bodies (id TEXT PRIMARY KEY, req_head TEXT NOT NULL DEFAULT '')`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("schema: %v", err)
		}
	}
	return db
}

var triageSeq int

func addExchange(t *testing.T, db *sql.DB, host, method, tmpl, url string, status int, reqHead string) {
	t.Helper()
	triageSeq++
	id := fmt.Sprintf("ex%d", triageSeq)
	if _, err := db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,path) VALUES(?,?,?,?,?,?,?,?)`,
		id, triageSeq, host, method, tmpl, url, status, ""); err != nil {
		t.Fatalf("ins ex: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO exchange_bodies(id,req_head) VALUES(?,?)`, id, reqHead); err != nil {
		t.Fatalf("ins body: %v", err)
	}
}

func sessHead(cookie string) string {
	return "Host: h\nUser-Agent: ARTEX\nCookie: " + cookie + "\n"
}

func TestPrincipalFingerprint(t *testing.T) {
	if principalFingerprint("Host: h\nUser-Agent: x\n") != "" {
		t.Error("no-auth should be anonymous")
	}
	// CSRF-only cookie is NOT a session -> still anonymous.
	if principalFingerprint(sessHead("csrftoken=abc123")) != "" {
		t.Error("csrf-only cookie should not fingerprint a principal")
	}
	a := principalFingerprint(sessHead("session=AAA; csrftoken=zzz"))
	a2 := principalFingerprint(sessHead("session=AAA; csrftoken=DIFFERENT"))
	if a == "" || a != a2 {
		t.Errorf("same session must give same fp regardless of csrf churn: %q vs %q", a, a2)
	}
	b := principalFingerprint(sessHead("session=BBB"))
	if b == a {
		t.Error("different sessions must differ")
	}
	auth := principalFingerprint("Authorization: Bearer tok123\n")
	if auth == "" || auth == a {
		t.Error("authorization header must fingerprint and differ from cookie principal")
	}
}

func TestTriageNormPath(t *testing.T) {
	cases := map[string]string{
		"https://h/api/apps/123/secrets":                "/api/apps/{id}/secrets",
		"/users/42?x=1":                                 "/users/{id}",
		"/orders/9f8e7d6c5b4a3210/items":                "/orders/{id}/items",
		"/static/app.css":                               "/static/app.css",
		"":                                              "/",
	}
	for in, want := range cases {
		if got := triageNormPath(in); got != want {
			t.Errorf("normPath(%q)=%q want %q", in, got, want)
		}
	}
}

func TestRenderRouteTriage_NilAndEmpty(t *testing.T) {
	if renderRouteTriage(nil) != "" {
		t.Error("nil db must render empty")
	}
	db := triageTestDB(t)
	// Only a plain public all-200 route -> no signal -> empty.
	addExchange(t, db, "h", "GET", "/", "https://h/", 200, "Host: h\n")
	addExchange(t, db, "h", "GET", "/about", "https://h/about", 200, "Host: h\n")
	if out := renderRouteTriage(db); out != "" {
		t.Errorf("public routes should surface nothing, got:\n%s", out)
	}
}

func TestRenderRouteTriage_AccessControlDivergence(t *testing.T) {
	db := triageTestDB(t)
	// p1 (session AAA) succeeds on an object route; p2 (session BBB) is forbidden.
	addExchange(t, db, "h", "GET", "/api/orders/{id}", "https://h/api/orders/7", 200, sessHead("session=AAA"))
	addExchange(t, db, "h", "GET", "/api/orders/{id}", "https://h/api/orders/8", 403, sessHead("session=BBB"))
	out := renderRouteTriage(db)
	if !strings.Contains(out, "BROKEN ACCESS CONTROL") {
		t.Errorf("expected access-control signal, got:\n%s", out)
	}
	if !strings.Contains(out, "/api/orders/{id}") {
		t.Errorf("expected route template in output, got:\n%s", out)
	}
	// principals must be anonymised labels, never raw cookie values.
	if strings.Contains(out, "AAA") || strings.Contains(out, "BBB") {
		t.Errorf("raw credential leaked into triage output:\n%s", out)
	}
}

func TestRenderRouteTriage_Locked(t *testing.T) {
	db := triageTestDB(t)
	addExchange(t, db, "h", "GET", "/admin/config", "https://h/admin/config", 403, sessHead("session=AAA"))
	addExchange(t, db, "h", "GET", "/admin/config", "https://h/admin/config", 401, "Host: h\n")
	out := renderRouteTriage(db)
	if !strings.Contains(out, "LOCKED") {
		t.Errorf("expected LOCKED signal, got:\n%s", out)
	}
}

func TestRenderRouteTriage_WrongMethodAndParams(t *testing.T) {
	db := triageTestDB(t)
	addExchange(t, db, "h", "GET", "/api/export", "https://h/api/export", 405, "Host: h\n")
	out := renderRouteTriage(db)
	if !strings.Contains(out, "WRONG METHOD") {
		t.Errorf("expected WRONG METHOD, got:\n%s", out)
	}

	db2 := triageTestDB(t)
	addExchange(t, db2, "h", "POST", "/api/transfer", "https://h/api/transfer?amount=1", 422, sessHead("session=AAA"))
	out2 := renderRouteTriage(db2)
	if !strings.Contains(out2, "PARAM ERROR") {
		t.Errorf("expected PARAM ERROR, got:\n%s", out2)
	}
	if !strings.Contains(out2, "amount") {
		t.Errorf("expected observed param name, got:\n%s", out2)
	}
}

func TestRenderRouteTriage_FloodDoesNotStarve(t *testing.T) {
	db := triageTestDB(t)
	// A real cross-principal signal, inserted FIRST (oldest ts).
	addExchange(t, db, "h", "GET", "/api/orders/{id}", "https://h/api/orders/7", 200, sessHead("session=AAA"))
	addExchange(t, db, "h", "GET", "/api/orders/{id}", "https://h/api/orders/8", 403, sessHead("session=BBB"))
	// Then a discovery flood of 404 probes (newest ts) that would fill a naive
	// recent-N window and hide the signal above.
	for i := 0; i < triageMaxRows+500; i++ {
		addExchange(t, db, "h", "GET", fmt.Sprintf("/zz-probe-%d", i), fmt.Sprintf("https://h/zz-probe-%d", i), 404, "Host: h\n")
	}
	out := renderRouteTriage(db)
	if !strings.Contains(out, "BROKEN ACCESS CONTROL") || !strings.Contains(out, "/api/orders/{id}") {
		t.Errorf("signal starved by 404 flood -- fix regressed:\n%s", out)
	}
}

func TestRouteTriageEnabled(t *testing.T) {
	t.Setenv("ARTEX_ROUTE_TRIAGE", "1")
	if !routeTriageEnabled() {
		t.Error("=1 should enable")
	}
	t.Setenv("ARTEX_ROUTE_TRIAGE", "0")
	if routeTriageEnabled() {
		t.Error("=0 should disable")
	}
	t.Setenv("ARTEX_ROUTE_TRIAGE", "off")
	if routeTriageEnabled() {
		t.Error("=off should disable")
	}
	t.Setenv("ARTEX_ROUTE_TRIAGE", "")
	if !routeTriageEnabled() {
		t.Error("leg 7: unset should default ON")
	}
}
