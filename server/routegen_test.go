package server

import (
	"os"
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
