package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/bcyw/artex/db"
)

func TestIntentRouteEntry(t *testing.T) {
	n := &db.Node{Payload: json.RawMessage(`{"route":{"entry":"https://app.test/api/v1/invoices/12","method":"get"},"vuln_type":"idor"}`)}
	entry, method := intentRouteEntry(n)
	if entry != "https://app.test/api/v1/invoices/12" || method != "GET" {
		t.Fatalf("got entry=%q method=%q", entry, method)
	}
	// no route -> empty
	if e, m := intentRouteEntry(&db.Node{Payload: json.RawMessage(`{"vuln_type":"x"}`)}); e != "" || m != "" {
		t.Fatalf("expected empty for no route, got %q/%q", e, m)
	}
	if e, _ := intentRouteEntry(&db.Node{Payload: json.RawMessage(`not json`)}); e != "" {
		t.Fatal("malformed payload must yield empty")
	}
}

// buildRoute makes a triageRoute with a single method/principal/status cell.
func buildRoute(host, tmpl string, cells map[string]map[string][]int) *triageRoute {
	r := &triageRoute{host: host, tmpl: tmpl, methods: map[string]map[string]map[int]bool{}, params: map[string]bool{}}
	for m, byp := range cells {
		r.methods[m] = map[string]map[int]bool{}
		for p, sts := range byp {
			r.methods[m][p] = map[int]bool{}
			for _, s := range sts {
				r.methods[m][p][s] = true
			}
		}
	}
	return r
}

func TestMatchWorkerRouteLine_templateMatchAndBOLA(t *testing.T) {
	// GET /api/v1/invoices/{id}: p1 gets 200, p2 gets 403 -> BROKEN ACCESS CONTROL.
	r := buildRoute("app.test", "/api/v1/invoices/{id}", map[string]map[string][]int{
		"GET": {"p1": {200}, "p2": {403}},
	})
	routes := map[string]*triageRoute{"app.test\x00/api/v1/invoices/{id}": r}
	// a concrete id in the entry must normalize to {id} and match.
	line := matchWorkerRouteLine(routes, "https://app.test/api/v1/invoices/12", "GET", 0)
	if !strings.Contains(line, "BROKEN ACCESS CONTROL") {
		t.Fatalf("expected the BOLA line for the matched route, got %q", line)
	}
}

func TestMatchWorkerRouteLine_hostFilterAndNoSignal(t *testing.T) {
	// A route with a single anon 200 on a non-object, non-mutating path carries no
	// signal (score 0) -> no line.
	r := buildRoute("app.test", "/public", map[string]map[string][]int{"GET": {"anon": {200}}})
	routes := map[string]*triageRoute{"app.test\x00/public": r}
	if l := matchWorkerRouteLine(routes, "https://app.test/public", "GET", 0); l != "" {
		t.Fatalf("a no-signal route must yield no line, got %q", l)
	}
	// host in the entry that does not match any mined route -> no line.
	r2 := buildRoute("other.test", "/api/v1/invoices/{id}", map[string]map[string][]int{"GET": {"p1": {200}, "p2": {403}}})
	routes2 := map[string]*triageRoute{"other.test\x00/api/v1/invoices/{id}": r2}
	if l := matchWorkerRouteLine(routes2, "https://app.test/api/v1/invoices/5", "GET", 0); l != "" {
		t.Fatalf("host mismatch must yield no line, got %q", l)
	}
	// same mined route, matching host -> matches (path-only entry also matches since no host).
	if l := matchWorkerRouteLine(routes2, "/api/v1/invoices/5", "GET", 0); !strings.Contains(l, "BROKEN ACCESS CONTROL") {
		t.Fatalf("path-only entry should match across hosts, got %q", l)
	}
}

func TestMatchWorkerRouteLine_divergenceCap(t *testing.T) {
	// A WRONG-METHOD route (signal score 45) and a BOLA/divergence route (score 100).
	// With minScore=0 both yield a line; with minScore=100 (cap) only the divergence
	// route yields a line -- the weaker-signal intent is left uncapped to explore broadly.
	wrongMethod := buildRoute("app.test", "/api/v1/files/{id}", map[string]map[string][]int{
		"GET": {"p1": {405}}, // a 405 -> WRONG METHOD, score 45, no cross-principal divergence
	})
	rw := map[string]*triageRoute{"app.test\x00/api/v1/files/{id}": wrongMethod}
	if l := matchWorkerRouteLine(rw, "/api/v1/files/9", "GET", 0); l == "" {
		t.Fatal("wrong-method route should yield a line uncapped")
	}
	if l := matchWorkerRouteLine(rw, "/api/v1/files/9", "GET", workerDivergenceScore); l != "" {
		t.Fatalf("cap must drop the sub-divergence (wrong-method) line, got %q", l)
	}
	bola := buildRoute("app.test", "/api/v1/invoices/{id}", map[string]map[string][]int{
		"GET": {"p1": {200}, "p2": {403}},
	})
	rb := map[string]*triageRoute{"app.test\x00/api/v1/invoices/{id}": bola}
	if l := matchWorkerRouteLine(rb, "/api/v1/invoices/3", "GET", workerDivergenceScore); !strings.Contains(l, "BROKEN ACCESS CONTROL") {
		t.Fatalf("cap must keep the divergence line, got %q", l)
	}
}

func TestWorkerTriageDivOnlyToggle(t *testing.T) {
	// leg-8: DIVONLY defaults ON (capped). minScore = divergence score by default.
	t.Setenv("ARTEX_ROUTE_TRIAGE_WORKER_DIVONLY", "")
	if !workerTriageDivOnly() || workerTriageMinScore() != workerDivergenceScore {
		t.Error("DIVONLY must default ON (minScore = divergence score)")
	}
	t.Setenv("ARTEX_ROUTE_TRIAGE_WORKER_DIVONLY", "0")
	if workerTriageDivOnly() || workerTriageMinScore() != 0 {
		t.Error("DIVONLY=0 must uncap (minScore 0)")
	}
}

func TestWorkerRouteTriageToggle(t *testing.T) {
	// leg-8: worker-side delivery defaults ON.
	t.Setenv("ARTEX_ROUTE_TRIAGE_WORKER", "")
	if !workerRouteTriageEnabled() {
		t.Fatal("default must be ON")
	}
	t.Setenv("ARTEX_ROUTE_TRIAGE_WORKER", "1")
	if !workerRouteTriageEnabled() {
		t.Fatal("=1 must enable")
	}
	// disabled -> renderWorkerRouteTriage returns "" even with a nil DB path.
	t.Setenv("ARTEX_ROUTE_TRIAGE_WORKER", "0")
	if renderWorkerRouteTriage(nil, "/x", "GET") != "" {
		t.Fatal("disabled toggle must render nothing")
	}
}
