package db

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bcyw/artex/oracle"
)

// TestConfirmedRequiresReceiptTrigger is the Phase-1 §7 acceptance "forged
// confirmed with null receipt fails at the DB". It drives the bug_memory_confirmations
// table DIRECTLY (bypassing RecordOracleVerdict) to prove the DB trigger — not just
// the app layer — rejects a 'confirmed' grade without a backing CONFIRMED receipt.
func TestConfirmedRequiresReceiptTrigger(t *testing.T) {
	d, err := Open(":memory:")
	if err != nil {
		t.Fatalf("SQLite unavailable (%v)", err)
	}
	defer d.Close()

	// (1) confirmed + NULL receipt -> rejected at the DB.
	if _, err := d.Exec(`INSERT INTO bug_memory_confirmations(primitive_fingerprint, grade, receipt_id, origin)
		VALUES ('fp-null', 'confirmed', NULL, 'forged')`); err == nil {
		t.Fatal("forged confirmed with NULL receipt_id was accepted; trigger did not fire")
	}

	// (2) confirmed + dangling receipt id (no such receipt) -> rejected.
	if _, err := d.Exec(`INSERT INTO bug_memory_confirmations(primitive_fingerprint, grade, receipt_id, origin)
		VALUES ('fp-dangling', 'confirmed', 999999, 'forged')`); err == nil {
		t.Fatal("forged confirmed with a dangling receipt_id was accepted; trigger did not fire")
	}

	// A receipt that is NOT a CONFIRMED+passing-negative-control verdict must not
	// satisfy the guard. Record a NOT_REPRODUCED receipt and point a forged
	// confirmation at it.
	ar := oracle.NewAttempt(oracle.OpenRedirect, "app.example.com", "https://app.example.com")
	ridNR, err := d.RecordOracleVerdict(OracleVerdictInput{
		Attempt: ar, PrimitiveFingerprint: "", // no elevation
		Verdict: oracle.NotReproduced, NegativeControlPassed: true,
	})
	if err != nil {
		t.Fatalf("record NOT_REPRODUCED: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO bug_memory_confirmations(primitive_fingerprint, grade, receipt_id, origin)
		VALUES ('fp-notrep', 'confirmed', ?, 'forged')`, ridNR); err == nil {
		t.Fatal("confirmed pointing at a NOT_REPRODUCED receipt was accepted; trigger did not fire")
	}

	// (3) A real CONFIRMED + passing-negative-control receipt -> the confirmation
	// is accepted (both via the direct path and, implicitly, the app path).
	ac := oracle.NewAttempt(oracle.SSTI, "app.example.com", "https://app.example.com")
	ridOK, err := d.RecordOracleVerdict(OracleVerdictInput{
		Attempt: ac, PrimitiveFingerprint: "", // record receipt only; elevate manually below
		Verdict: oracle.Confirmed, NegativeControlPassed: true,
		MarkerBody: "x=1", ControlBody: "x=0",
	})
	if err != nil {
		t.Fatalf("record CONFIRMED: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO bug_memory_confirmations(primitive_fingerprint, grade, receipt_id, origin)
		VALUES ('fp-ok', 'confirmed', ?, 'oracle')`, ridOK); err != nil {
		t.Fatalf("confirmed with a valid CONFIRMED receipt was REJECTED: %v", err)
	}

	// (4) UPDATE path: a 'likely' row cannot be flipped to 'confirmed' with no receipt.
	if _, err := d.Exec(`INSERT INTO bug_memory_confirmations(primitive_fingerprint, grade, origin)
		VALUES ('fp-upd', 'likely', 'tool_output')`); err != nil {
		t.Fatalf("seed likely: %v", err)
	}
	if _, err := d.Exec(`UPDATE bug_memory_confirmations SET grade='confirmed', receipt_id=NULL WHERE primitive_fingerprint='fp-upd'`); err == nil {
		t.Fatal("UPDATE to confirmed with NULL receipt was accepted; update trigger did not fire")
	}
	// and the legitimate flip succeeds.
	if _, err := d.Exec(`UPDATE bug_memory_confirmations SET grade='confirmed', receipt_id=? WHERE primitive_fingerprint='fp-upd'`, ridOK); err != nil {
		t.Fatalf("legitimate UPDATE to confirmed was REJECTED: %v", err)
	}
}

// TestRecordOracleVerdictStillElevates confirms the trigger does not break the
// normal app path: a CONFIRMED verdict with a fingerprint still elevates it.
func TestRecordOracleVerdictStillElevates(t *testing.T) {
	d, err := Open(":memory:")
	if err != nil {
		t.Fatalf("SQLite unavailable (%v)", err)
	}
	defer d.Close()
	fp := "ssti:elevate.example.com"
	a := oracle.NewAttempt(oracle.SSTI, "elevate.example.com", "https://elevate.example.com")
	if _, err := d.RecordOracleVerdict(OracleVerdictInput{
		Attempt: a, PrimitiveFingerprint: fp,
		Verdict: oracle.Confirmed, NegativeControlPassed: true,
		MarkerBody: "r=1", ControlBody: "r=0",
	}); err != nil {
		t.Fatalf("RecordOracleVerdict: %v", err)
	}
	if !d.PrimitiveConfirmed(fp) {
		t.Fatal("CONFIRMED verdict did not elevate the primitive through the app path")
	}
}

// TestExternalOracleKey proves the signing seed can be custodied OUTSIDE the data
// store: with ARTEX_ORACLE_KEY_FILE set, the receipt is signed by the file's key
// and the in-store oracle_signing_key table is never populated; two independent
// data stores sharing the key file sign with the SAME identity.
func TestExternalOracleKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "oracle.seed")
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(seed)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvOracleKeyFile, keyPath)

	sign := func() (pubkey string, inStoreRows int) {
		d, err := Open(":memory:")
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer d.Close()
		a := oracle.NewAttempt(oracle.SSTI, "k.example.com", "https://k.example.com")
		rid, err := d.RecordOracleVerdict(OracleVerdictInput{
			Attempt: a, Verdict: oracle.Confirmed, NegativeControlPassed: true,
			MarkerBody: "m", ControlBody: "c",
		})
		if err != nil {
			t.Fatalf("record: %v", err)
		}
		if err := d.QueryRow(`SELECT pubkey FROM oracle_receipts WHERE id=?`, rid).Scan(&pubkey); err != nil {
			t.Fatalf("read pubkey: %v", err)
		}
		_ = d.QueryRow(`SELECT COUNT(*) FROM oracle_signing_key`).Scan(&inStoreRows)
		return pubkey, inStoreRows
	}

	pub1, rows1 := sign()
	pub2, rows2 := sign()
	if pub1 == "" {
		t.Fatal("receipt pubkey empty")
	}
	if pub1 != pub2 {
		t.Fatalf("external key should give one identity across stores: %q != %q", pub1, pub2)
	}
	if rows1 != 0 || rows2 != 0 {
		t.Fatalf("in-store signing key was minted despite external key file (rows=%d,%d)", rows1, rows2)
	}
	if strings.TrimSpace(pub1) == "" {
		t.Fatal("pubkey blank")
	}
}
