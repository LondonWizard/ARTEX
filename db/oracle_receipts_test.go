package db

import (
	"testing"

	"github.com/bcyw/artex/oracle"
)

func TestOracleReceiptCorroborationGate(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("SQLite unavailable (%v)", err)
	}
	defer d.Close()

	fp := "ssti:app.example.com"

	// A tool-written primitive is capped at 'likely' and cannot satisfy a chain.
	if err := d.MarkPrimitiveLikely(fp, "tool_output"); err != nil {
		t.Fatal(err)
	}
	if g, _ := d.PrimitiveGrade(fp); g != "likely" {
		t.Fatalf("tool-written primitive grade = %q, want likely", g)
	}
	if d.PrimitiveConfirmed(fp) {
		t.Fatal("tool-written primitive must NOT be confirmed before an oracle receipt")
	}

	// An oracle CONFIRMED verdict (with passing negative control) elevates it.
	a := oracle.NewAttempt(oracle.SSTI, "app.example.com", "https://app.example.com")
	rid, err := d.RecordOracleVerdict(OracleVerdictInput{
		Attempt: a, PrimitiveFingerprint: fp,
		Verdict: oracle.Confirmed, NegativeControlPassed: true,
		Reasons:       []string{"product present only in marker response"},
		PlannedMethod: "POST", PlannedURL: "https://app.example.com/render",
		MarkerBody: "result=123456", ControlBody: "result=${a*b}",
	})
	if err != nil {
		t.Fatalf("RecordOracleVerdict: %v", err)
	}
	if !d.PrimitiveConfirmed(fp) {
		t.Fatal("oracle CONFIRMED receipt must elevate the primitive to confirmed")
	}
	if g, got := d.PrimitiveGrade(fp); g != "confirmed" || got != rid {
		t.Fatalf("grade=%q receipt=%d, want confirmed/%d", g, got, rid)
	}

	// A later NOT_REPRODUCED for a different primitive stays 'likely' (never confirmed).
	fp2 := "open_redirect:app.example.com"
	ar := oracle.NewAttempt(oracle.OpenRedirect, "app.example.com", "https://app.example.com")
	if _, err := d.RecordOracleVerdict(OracleVerdictInput{
		Attempt: ar, PrimitiveFingerprint: fp2,
		Verdict: oracle.NotReproduced, NegativeControlPassed: true,
	}); err != nil {
		t.Fatal(err)
	}
	if d.PrimitiveConfirmed(fp2) {
		t.Fatal("NOT_REPRODUCED must not confirm")
	}
	if g, _ := d.PrimitiveGrade(fp2); g != "likely" {
		t.Fatalf("NOT_REPRODUCED primitive grade=%q, want likely", g)
	}

	// A late tool-write cannot downgrade the confirmed primitive.
	if err := d.MarkPrimitiveLikely(fp, "tool_output"); err != nil {
		t.Fatal(err)
	}
	if !d.PrimitiveConfirmed(fp) {
		t.Fatal("tool-write must not downgrade a confirmed primitive")
	}

	// The whole receipt chain verifies (2 receipts), and tampering breaks it.
	n, err := d.VerifyReceiptChain()
	if err != nil || n != 2 {
		t.Fatalf("VerifyReceiptChain n=%d err=%v, want 2/nil", n, err)
	}
	if _, err := d.Exec(`UPDATE oracle_receipts SET verdict='NOT_REPRODUCED' WHERE id = ?`, rid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.VerifyReceiptChain(); err == nil {
		t.Fatal("tampering a stored receipt field must break chain verification")
	}
}
