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
	line := matchWorkerRouteLine(routes, "https://app.test/api/v1/invoices/12", "GET")
	if !strings.Contains(line, "BROKEN ACCESS CONTROL") {
		t.Fatalf("expected the BOLA line for the matched route, got %q", line)
	}
}

func TestMatchWorkerRouteLine_hostFilterAndNoSignal(t *testing.T) {
	// A route with a single anon 200 on a non-object, non-mutating path carries no
	// signal (score 0) -> no line.
	r := buildRoute("app.test", "/public", map[string]map[string][]int{"GET": {"anon": {200}}})
	routes := map[string]*triageRoute{"app.test\x00/public": r}
	if l := matchWorkerRouteLine(routes, "https://app.test/public", "GET"); l != "" {
		t.Fatalf("a no-signal route must yield no line, got %q", l)
	}
	// host in the entry that does not match any mined route -> no line.
	r2 := buildRoute("other.test", "/api/v1/invoices/{id}", map[string]map[string][]int{"GET": {"p1": {200}, "p2": {403}}})
	routes2 := map[string]*triageRoute{"other.test\x00/api/v1/invoices/{id}": r2}
	if l := matchWorkerRouteLine(routes2, "https://app.test/api/v1/invoices/5", "GET"); l != "" {
		t.Fatalf("host mismatch must yield no line, got %q", l)
	}
	// same mined route, matching host -> matches (path-only entry also matches since no host).
	if l := matchWorkerRouteLine(routes2, "/api/v1/invoices/5", "GET"); !strings.Contains(l, "BROKEN ACCESS CONTROL") {
		t.Fatalf("path-only entry should match across hosts, got %q", l)
	}
}

func TestWorkerRouteTriageToggle(t *testing.T) {
	t.Setenv("ARTEX_ROUTE_TRIAGE_WORKER", "")
	if workerRouteTriageEnabled() {
		t.Fatal("default must be OFF")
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
