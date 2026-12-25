package memory

import (
	"path/filepath"
	"testing"
	"time"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "spine.sqlite")
	s, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// TestD11_RefutationIsDurable is the acceptance test: insert a refutation, then submit
// the same claim signature; assert it is retrieved and marked as previously refuted.
func TestD11_RefutationIsDurable(t *testing.T) {
	s := openTest(t)

	ref := Refutation{
		FPID:            "fp-001",
		TargetKey:       "appliance.example:443",
		VendorKey:       "acme",
		StackKey:        "nginx/1.25",
		ClaimSignature:  "CWE-89:sqli:/api/login:username",
		CWEFamily:       "CWE-89",
		SinkPatternHash: "abc123",
		EvidenceRef:     "ev-replay-7",
		RefutedByAgent:  "reviewer-1",
		RefutedAt:       time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC),
	}
	if err := s.RecordRefutation(ref); err != nil {
		t.Fatalf("RecordRefutation: %v", err)
	}

	// Submit the same claim signature again (a reviewer re-reporting).
	got, previously, err := s.LookupRefutation(ref.TargetKey, ref.ClaimSignature)
	if err != nil {
		t.Fatalf("LookupRefutation: %v", err)
	}
	if !previously {
		t.Fatal("claim must be marked as previously refuted")
	}
	if got.FPID != "fp-001" || got.RefutedByAgent != "reviewer-1" {
		t.Fatalf("retrieved refutation wrong: %+v", got)
	}
	if !got.RefutedAt.Equal(ref.RefutedAt) {
		t.Fatalf("refuted_at round-trip: got %v want %v", got.RefutedAt, ref.RefutedAt)
	}

	// A different claim signature on the same target is NOT refuted.
	_, prev2, err := s.LookupRefutation(ref.TargetKey, "CWE-79:xss:/search:q")
	if err != nil {
		t.Fatal(err)
	}
	if prev2 {
		t.Fatal("an unrelated claim must not be reported as refuted")
	}

	// Re-seeing the same fp bumps recurrence_count.
	if err := s.RecordRefutation(ref); err != nil {
		t.Fatal(err)
	}
	n, err := s.RecurrenceCount("fp-001")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("recurrence_count = %d, want 1 after one re-see", n)
	}
}

// TestD11_MigrationsIdempotent: opening the same database twice does not re-apply
// migrations or error.
func TestD11_MigrationsIdempotent(t *testing.T) {
	dsn := "file:" + filepath.Join(t.TempDir(), "idem.sqlite")
	s1, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	s1.Close()
	s2, err := Open(dsn)
	if err != nil {
		t.Fatalf("second Open must succeed (idempotent migrations): %v", err)
	}
	defer s2.Close()
	var version int
	if err := s2.DB().QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 1 {
		t.Fatalf("schema version = %d, want 1", version)
	}
}

// TestD11_AllTablesUsable exercises every table so the schema is proven, not merely
// declared.
func TestD11_AllTablesUsable(t *testing.T) {
	s := openTest(t)
	if err := s.AppendEpisodic(EpisodicEvent{EventID: "e1", EngagementID: "g1", Goal: "enumerate"}); err != nil {
		t.Fatalf("episodic: %v", err)
	}
	if err := s.PutSemantic(SemanticFact{MemoryID: "m1", Subject: "host", Predicate: "runs", Value: "nginx", Confidence: 0.9}); err != nil {
		t.Fatalf("semantic: %v", err)
	}
	if err := s.AppendInbox(InboxRow{EntryID: "i1", IngressPath: "operator", TrustLevel: "operator", CanAuthoriseScope: true}); err != nil {
		t.Fatalf("inbox: %v", err)
	}
	row, ok, err := s.GetInbox("i1")
	if err != nil || !ok || !row.CanAuthoriseScope {
		t.Fatalf("inbox round-trip: ok=%v err=%v row=%+v", ok, err, row)
	}
	if err := s.LinkLineage("derived-1", "premise-1"); err != nil {
		t.Fatalf("lineage: %v", err)
	}
	prem, err := s.Premises("derived-1")
	if err != nil || len(prem) != 1 || prem[0] != "premise-1" {
		t.Fatalf("lineage read: %v %v", prem, err)
	}
}
