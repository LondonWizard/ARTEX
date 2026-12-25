package server

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

var rgSampleObserved = []string{
	"https://app.example.com/api/v1/users/42",
	"https://app.example.com/api/v1/users",
	"https://app.example.com/login",
	"https://app.example.com/api/v1/invoices/100/items",
	"https://app.example.com/dashboard",
	"/api/v1/orders",
	"/static/app.js",
}

func TestRoutegenInvariants(t *testing.T) {
	cands := routegenCandidates(rgSampleObserved, 6000)
	if len(cands) == 0 {
		t.Fatal("no candidates")
	}
	set := map[string]bool{}
	for _, c := range cands {
		if strings.HasPrefix(c, "/") {
			t.Fatalf("candidate has leading slash: %q", c)
		}
		if set[c] {
			t.Fatalf("duplicate candidate: %q", c)
		}
		set[c] = true
	}
	// observed paths must be excluded
	for _, o := range []string{"api/v1/users", "api/v1/orders", "login"} {
		if set[o] {
			t.Errorf("observed path %q leaked into candidates", o)
		}
	}
	// version/namespace twins of observed prefixes
	for _, want := range []string{"api/v2/users", "api/v2/users/42", "internal/v1/users/42"} {
		_ = want
	}
	if !set["api/v2/users"] {
		t.Error("missing version twin api/v2/users")
	}
	// resource/action candidates the target should be probed for
	for _, want := range []string{"api/v1/users/export", "api/v1/invoices/export", "api/v1/users/bulk"} {
		if !set[want] {
			t.Errorf("missing resource/action candidate %q", want)
		}
	}
	// cap is honoured
	small := routegenCandidates(rgSampleObserved, 50)
	if len(small) != 50 {
		t.Errorf("cap not honoured: got %d want 50", len(small))
	}
	// dump for offline parity diff vs routegen.py
	if p := os.Getenv("ROUTEGEN_DUMP"); p != "" {
		_ = os.WriteFile(p, []byte(strings.Join(cands, "\n")+"\n"), 0o644)
	}
}

// A crawled app with many concrete item ids under one collection. v1's twin
// family emits a twin per concrete id and fills the budget before it reaches the
// item-level-action family; v2 templates the twins (one per route template) and
// round-robins families so item-level actions are generated within a small cap.
func crawledObserved() []string {
	obs := []string{
		"https://app.example.com/api/v1/invoices",
		"https://app.example.com/api/v1/customers",
		"https://app.example.com/login",
	}
	for i := 1; i <= 300; i++ {
		obs = append(obs, "https://app.example.com/api/v1/invoices/"+strconv.Itoa(i))
		obs = append(obs, "https://app.example.com/api/v1/invoices/"+strconv.Itoa(i)+"/lines")
	}
	return obs
}

func TestRoutegenV2Invariants(t *testing.T) {
	cands := routegenCandidatesV2(rgSampleObserved, 6000)
	if len(cands) == 0 {
		t.Fatal("no candidates")
	}
	set := map[string]bool{}
	for _, c := range cands {
		if strings.HasPrefix(c, "/") {
			t.Fatalf("v2 candidate has leading slash: %q", c)
		}
		if set[c] {
			t.Fatalf("v2 duplicate candidate: %q", c)
		}
		set[c] = true
	}
	for _, o := range []string{"api/v1/users", "api/v1/orders", "login"} {
		if set[o] {
			t.Errorf("v2: observed path %q leaked into candidates", o)
		}
	}
	for _, want := range []string{"api/v2/users", "api/v1/users/export", "api/v1/invoices/export"} {
		if !set[want] {
			t.Errorf("v2 missing expected candidate %q", want)
		}
	}
	if small := routegenCandidatesV2(rgSampleObserved, 50); len(small) != 50 {
		t.Errorf("v2 cap not honoured: got %d want 50", len(small))
	}
}

// The ordering defect leg 5 fixes: at a small cap, v2 reaches item-level actions
// and base x action on a heavily-crawled app where v1 does not.
func TestRoutegenV2OrderingBeatsV1OnCrawledApp(t *testing.T) {
	obs := crawledObserved()
	const cap = 400
	v1set := map[string]bool{}
	for _, c := range routegenCandidates(obs, cap) {
		v1set[c] = true
	}
	v2set := map[string]bool{}
	for _, c := range routegenCandidatesV2(obs, cap) {
		v2set[c] = true
	}
	// the valuable item/collection-action candidates
	wants := []string{"api/v1/invoices/export", "api/v1/invoices/bulk", "api/v1/customers/export"}
	v2hits, v1hits := 0, 0
	for _, w := range wants {
		if v2set[w] {
			v2hits++
		}
		if v1set[w] {
			v1hits++
		}
	}
	if v2hits <= v1hits {
		t.Errorf("v2 should reach more valuable candidates within cap %d: v2=%d v1=%d (wants=%v)", cap, v2hits, v1hits, wants)
	}
	if v2hits < len(wants) {
		t.Errorf("v2 missed a valuable candidate within cap %d: got %d/%d", cap, v2hits, len(wants))
	}
}

func TestMethodsFromProbe(t *testing.T) {
	cases := []struct {
		status int
		allow  string
		want   []string
	}{
		{405, "OPTIONS, POST", []string{"POST"}},
		{405, "GET, HEAD, OPTIONS, POST, PUT", []string{"GET", "POST", "PUT"}},
		{405, "", nil},
		{401, "OPTIONS, POST", nil}, // only 405 carries a trustworthy Allow for our purpose
		{200, "GET", nil},
	}
	for _, c := range cases {
		got := methodsFromProbe(c.status, c.allow)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("methodsFromProbe(%d,%q)=%v want %v", c.status, c.allow, got, c.want)
		}
	}
}
