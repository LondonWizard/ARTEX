package promote

import (
	"testing"
	"time"
)

func sampleSet() []Observation {
	ts := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	return []Observation{
		{Host: "a.example", Port: 443, Service: "https", Banner: "nginx", EvidenceRef: "ev-1", Tool: "scan", TS: ts},
		{Host: "a.example", Port: 22, Service: "ssh", Banner: "OpenSSH_9", EvidenceRef: "ev-2", Tool: "scan", TS: ts},
		{Host: "b.example", Port: 443, Service: "https", Banner: "caddy", EvidenceRef: "ev-3", Tool: "scan", TS: ts},
		// Exact duplicate tuple of row 1 (different evidence ref / tool) -> same fingerprint.
		{Host: "A.EXAMPLE", Port: 443, Service: "HTTPS", Banner: "nginx", EvidenceRef: "ev-4", Tool: "other", TS: ts},
	}
}

// TestD6_Acceptance: feed a recorded discovery set through the engine and assert the
// candidate count equals the distinct tuple count, re-feeding produces zero new
// candidates (fingerprint stability), and every candidate carries a valid evidence ref.
func TestD6_Acceptance(t *testing.T) {
	e := NewEngine()
	set := sampleSet()

	res := e.Promote(set)

	// Distinct tuples in the sample: (a:443 https nginx), (a:22 ssh), (b:443 https).
	// Row 4 is a case-folded duplicate of row 1.
	const distinct = 3
	if len(res.New) != distinct {
		t.Fatalf("candidate count = %d, want distinct tuple count %d", len(res.New), distinct)
	}
	if res.DuplicateCount != 1 {
		t.Fatalf("duplicate count = %d, want 1", res.DuplicateCount)
	}
	for _, c := range res.New {
		if c.EvidenceRef == "" {
			t.Fatalf("candidate %s carries no evidence reference", c.Fingerprint)
		}
	}

	// Re-feed the same set: zero new candidates (fingerprint stability across passes).
	res2 := e.Promote(set)
	if len(res2.New) != 0 {
		t.Fatalf("re-feeding must produce 0 new candidates, got %d", len(res2.New))
	}
	if e.Known() != distinct {
		t.Fatalf("known fingerprints = %d, want %d", e.Known(), distinct)
	}
}

// TestD6_SkipNoEvidence: an observation with no evidence ref is skipped and reported,
// never silently promoted.
func TestD6_SkipNoEvidence(t *testing.T) {
	e := NewEngine()
	res := e.Promote([]Observation{
		{Host: "a", Port: 1, Service: "x", Banner: "y", EvidenceRef: ""},
		{Host: "a", Port: 2, Service: "x", Banner: "y", EvidenceRef: "ev"},
	})
	if len(res.New) != 1 {
		t.Fatalf("expected 1 promoted, got %d", len(res.New))
	}
	if len(res.Skipped) != 1 {
		t.Fatalf("expected 1 skipped (no evidence), got %d", len(res.Skipped))
	}
}

// TestD6_FingerprintStable: the fingerprint is independent of evidence ref, tool, and
// timestamp, and case-insensitive on host/service.
func TestD6_FingerprintStable(t *testing.T) {
	a := Fingerprint("Host.Example", 443, "HTTPS", "banner")
	b := Fingerprint("host.example", 443, "https", "banner")
	if a != b {
		t.Fatal("fingerprint must be case-insensitive on host/service")
	}
	if Fingerprint("h", 443, "https", "b") == Fingerprint("h", 8443, "https", "b") {
		t.Fatal("different port must change the fingerprint")
	}
}
