package agent

import "testing"

func TestDeriveFindingTitle(t *testing.T) {
	if got := deriveFindingTitle("SSRF in import. Reads metadata.", ""); got != "SSRF in import" {
		t.Fatalf("%q", got)
	}
	if got := deriveFindingTitle("", "XXE in ledger\nmore"); got != "XXE in ledger" {
		t.Fatalf("%q", got)
	}
	if deriveFindingTitle("", "") != "Untitled finding" {
		t.Fatal("empty")
	}
}
