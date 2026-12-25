package agent

import (
	"testing"

	"github.com/bcyw/artex/db"
)

// After this package is imported, the db fingerprint must fold vulnclass labels.
// These three spellings differ only by case and -/_/space separators, which the
// old raw lower+trim did NOT collapse, so they fingerprinted as three distinct
// bugs on one route. srcFoldKey collapses them mechanically (no alias table
// needed), so the fix is exercised independent of the hot-loaded standard file.
func TestFingerprintFoldsVulnClassSpellings(t *testing.T) {
	const route = "api.example.com/v1/invoices/{id}"
	base := db.FindingFingerprint(route, "SQL Injection")
	for _, spelling := range []string{"sql-injection", "sql_injection", "SQL_INJECTION", "  SqlInjection "} {
		if got := db.FindingFingerprint(route, spelling); got != base {
			t.Errorf("fingerprint(%q)=%s != fingerprint(%q)=%s; dedupe would miss the duplicate", spelling, got, "SQL Injection", base)
		}
	}
	// A genuinely different class must still fingerprint differently.
	if db.FindingFingerprint(route, "xss") == base {
		t.Error("distinct classes collapsed to one fingerprint")
	}
}

func TestVulnClassNormalizerWired(t *testing.T) {
	// identity default would leave internal separators in place
	if db.VulnClassNormalizer("a b-c_d") == "a b-c_d" {
		t.Error("db.VulnClassNormalizer was not wired to the folder (still identity)")
	}
}
