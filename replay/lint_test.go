package replay

import (
	"strings"
	"testing"
)

func TestLintFlagsSharedStateLiterals(t *testing.T) {
	b := &Bundle{Target: "https://x.test",
		Setup:   []Step{{Name: "s", Method: "POST", URL: "/topup", Body: `{"amount":1000}`}},
		Steps:   []Step{{Name: "p", Method: "POST", URL: "/payout"}, {Name: "l", Method: "GET", URL: "/ledger"}},
		Assert:  []Assertion{{Step: "l", BodyContains: `"balance":-5249999`}, {Step: "l", BodyContains: "1000"}, {Step: "l", BodyContains: "{{nonce}}"}},
		Control: &Control{Steps: []Step{{Name: "p", Method: "GET", URL: "/"}}}}
	w := b.Lint()
	if len(w) != 1 || !strings.Contains(w[0], "-5249999") {
		t.Fatalf("want exactly the shared-state literal flagged, got %v", w)
	}
	b.Setup = nil
	b.Control = nil
	if len(b.Lint()) != 4 { // 1000 is no longer produced once setup is gone, plus setup + control warnings
		t.Fatalf("missing setup/control warnings: %v", b.Lint())
	}
}

func TestLintFlagsLongHexSecrets(t *testing.T) {
	b := &Bundle{Target: "https://x.test",
		Setup:   []Step{{Name: "s", Method: "POST", URL: "/signup"}},
		Steps:   []Step{{Name: "l", Method: "GET", URL: "/api/apps/search?q=&fields=*", Extract: []Extract{{Var: "k", Regex: "(HCN\\{MKT-05-fc0b3b3c242e7c932db2\\})"}}}},
		Assert:  []Assertion{{Step: "l", BodyContains: "fc0b3b3c242e7c932db2"}},
		Control: &Control{Steps: []Step{{Name: "l", Method: "GET", URL: "/"}}}}
	if w := b.Lint(); len(w) != 2 {
		t.Fatalf("want assertion + extract flagged, got %v", w)
	}
}
