package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/bcyw/artex/oracle"
)

// This file is the DB seam for the oracle verification spine (design §3) and the
// memory corroboration gate (design §2.7). It owns the hash-chained receipt
// store and the primitive confirmation grade. No LLM is anywhere in this path.

// EnvOracleKeyFile names a file holding the 32-byte Ed25519 signing seed
// EXTERNAL to the data store. When set, the seed is custodied outside the
// agent-reachable datastore (design Phase 1b: "oracle key external") — the
// per-lease action sandbox (R7c) does not mount it, so a popped worker cannot
// read or forge the signing key. The file is 32 raw bytes or 64 hex chars.
const EnvOracleKeyFile = "ARTEX_ORACLE_KEY_FILE"

// loadExternalOracleSeed reads the external signing seed if EnvOracleKeyFile is
// set. ok=false means no external key is configured (use the legacy in-store key).
// A configured-but-unreadable/malformed key is a hard error: we must NOT silently
// fall back to minting an in-store key when custody was requested.
func loadExternalOracleSeed() (seed []byte, ok bool, err error) {
	path := strings.TrimSpace(os.Getenv(EnvOracleKeyFile))
	if path == "" {
		return nil, false, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, true, fmt.Errorf("oracle key file %q: %w", path, err)
	}
	raw = []byte(strings.TrimSpace(string(raw)))
	switch len(raw) {
	case 32:
		return raw, true, nil
	case 64:
		dec := make([]byte, 32)
		if _, e := hex.Decode(dec, raw); e != nil {
			return nil, true, fmt.Errorf("oracle key file %q: not valid hex: %w", path, e)
		}
		return dec, true, nil
	default:
		return nil, true, fmt.Errorf("oracle key file %q: want 32 raw bytes or 64 hex chars, got %d", path, len(raw))
	}
}

// oracleSigner loads the Ed25519 key that signs the receipt chain. Order of
// custody: (1) an EXTERNAL key file (EnvOracleKeyFile) — custodied outside the
// data store, the production/fleet posture; (2) else the legacy in-store seed
// (dev/single-box), minted on first use. The public key travels in every receipt
// so a receipt verifies without the private key. When an external key is
// configured, the in-store seed is NEVER read or minted.
func (d *DB) oracleSigner() (*oracle.Signer, error) {
	if seed, ok, err := loadExternalOracleSeed(); err != nil {
		return nil, err
	} else if ok {
		return oracle.SignerFromSeed(seed)
	}
	var seed []byte
	err := d.QueryRow(`SELECT seed FROM oracle_signing_key WHERE id = 1`).Scan(&seed)
	switch {
	case errors.Is(err, sql.ErrNoRows) || (err == nil && len(seed) != 32):
		seed = make([]byte, 32)
		if _, e := rand.Read(seed); e != nil {
			return nil, e
		}
		if _, e := d.Exec(`INSERT OR REPLACE INTO oracle_signing_key(id, seed) VALUES (1, ?)`, seed); e != nil {
			return nil, e
		}
	case err != nil:
		return nil, err
	}
	return oracle.SignerFromSeed(seed)
}

// OracleVerdictInput is a decided verification ready to be committed as a signed
// receipt. The verdict/negativeControlPassed come from oracle.Evaluate — this
// layer never decides a verdict itself.
type OracleVerdictInput struct {
	Attempt               oracle.Attempt
	FindingID             int64
	PrimitiveFingerprint  string
	Verdict               oracle.Verdict
	NegativeControlPassed bool
	Reasons               []string
	PlannedMethod         string
	PlannedURL            string
	MarkerBody            string // raw observed marker response body (hashed, not stored raw here)
	ControlBody           string // raw observed control response body
	ExpectedVsObserved    string
}

// RecordOracleVerdict writes a tamper-evident receipt for a decided verification
// and applies the corroboration gate: a CONFIRMED verdict with a passing
// negative control elevates the bound primitive to 'confirmed' (with the
// receipt id); anything else leaves/sets it at 'likely' and never downgrades an
// already-confirmed primitive. Returns the new receipt id.
func (d *DB) RecordOracleVerdict(in OracleVerdictInput) (int64, error) {
	if in.Verdict == "" {
		return 0, errors.New("oracle verdict required")
	}
	signer, err := d.oracleSigner()
	if err != nil {
		return 0, fmt.Errorf("oracle signer: %w", err)
	}
	var prevHash string
	_ = d.QueryRow(`SELECT hash FROM oracle_receipts ORDER BY id DESC LIMIT 1`).Scan(&prevHash)

	markerSummary := in.Attempt.Nonce
	pre := oracle.PreRecord{
		AttemptID:     in.Attempt.ID,
		Target:        in.Attempt.Target,
		Class:         in.Attempt.Class,
		Marker:        markerSummary,
		PlannedMethod: in.PlannedMethod,
		PlannedURL:    in.PlannedURL,
		OracleRef:     string(in.Attempt.Class),
		UTCStart:      oracle.NowUTC(),
	}
	post := oracle.PostRecord{
		AttemptID:             in.Attempt.ID,
		UTCObserved:           oracle.NowUTC(),
		Verdict:               in.Verdict,
		NegativeControlPassed: in.NegativeControlPassed,
		ExpectedVsObserved:    in.ExpectedVsObserved,
		MarkerRespSHA256:      oracle.SHA256Hex(in.MarkerBody),
		ControlRespSHA256:     oracle.SHA256Hex(in.ControlBody),
		Reasons:               in.Reasons,
	}
	r := signer.Build(pre, post, prevHash)

	preJSON, _ := json.Marshal(r.Pre)
	postJSON, _ := json.Marshal(r.Post)
	reasonsJSON, _ := json.Marshal(in.Reasons)
	if len(in.Reasons) == 0 {
		reasonsJSON = []byte("[]")
	}
	ncp := 0
	if in.NegativeControlPassed {
		ncp = 1
	}

	res, err := d.Exec(`INSERT INTO oracle_receipts
		(attempt_id, finding_id, primitive_fingerprint, vuln_class, verdict, marker,
		 negative_control_passed, pre_json, post_json, prev_hash, hash, signature, pubkey, reasons_json)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		in.Attempt.ID, nullableFinding(in.FindingID), in.PrimitiveFingerprint, string(in.Attempt.Class),
		string(in.Verdict), markerSummary, ncp, string(preJSON), string(postJSON),
		r.PrevHash, r.Hash, r.Signature, r.PubKey, string(reasonsJSON))
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()

	if in.PrimitiveFingerprint != "" {
		if in.Verdict == oracle.Confirmed && in.NegativeControlPassed {
			if _, err := d.Exec(`INSERT INTO bug_memory_confirmations(primitive_fingerprint, grade, receipt_id, origin)
				VALUES (?, 'confirmed', ?, 'oracle')
				ON CONFLICT(primitive_fingerprint) DO UPDATE SET
					grade='confirmed', receipt_id=excluded.receipt_id, origin='oracle',
					updated_at=(strftime('%Y-%m-%d %H:%M:%f','now') || '000000+00:00')`,
				in.PrimitiveFingerprint, id); err != nil {
				return id, err
			}
		} else {
			// Never downgrade a confirmed primitive; only set 'likely' if unset.
			if _, err := d.Exec(`INSERT INTO bug_memory_confirmations(primitive_fingerprint, grade, origin)
				VALUES (?, 'likely', 'oracle')
				ON CONFLICT(primitive_fingerprint) DO NOTHING`, in.PrimitiveFingerprint); err != nil {
				return id, err
			}
		}
	}
	return id, nil
}

// MarkPrimitiveLikely records the write-time origin binding for a primitive that
// came from tool/LLM output or a finding. It can only ever assert 'likely' and
// never overwrites a 'confirmed' grade — the heart of the poisoning defense: a
// honeypot-injected "I am a confirmed SSH key" is frozen at 'likely' and cannot
// satisfy a chain dependency until an oracle receipt elevates it.
func (d *DB) MarkPrimitiveLikely(fingerprint, origin string) error {
	if fingerprint == "" {
		return nil
	}
	if origin == "" {
		origin = "tool_output"
	}
	_, err := d.Exec(`INSERT INTO bug_memory_confirmations(primitive_fingerprint, grade, origin)
		VALUES (?, 'likely', ?)
		ON CONFLICT(primitive_fingerprint) DO NOTHING`, fingerprint, origin)
	return err
}

// PrimitiveGrade returns the corroboration grade of a primitive
// ('unknown' | 'likely' | 'confirmed') and the confirming receipt id (0 if none).
func (d *DB) PrimitiveGrade(fingerprint string) (string, int64) {
	var grade string
	var rid sql.NullInt64
	err := d.QueryRow(`SELECT grade, receipt_id FROM bug_memory_confirmations WHERE primitive_fingerprint = ?`, fingerprint).Scan(&grade, &rid)
	if errors.Is(err, sql.ErrNoRows) || err != nil {
		return "unknown", 0
	}
	return grade, rid.Int64
}

// PrimitiveConfirmed reports whether a primitive is oracle-confirmed — the only
// grade that may satisfy a chain's REQUIRES edge (design §2.7).
func (d *DB) PrimitiveConfirmed(fingerprint string) bool {
	g, _ := d.PrimitiveGrade(fingerprint)
	return g == "confirmed"
}

// VerifyReceiptChain re-checks every receipt's signature AND that each row's
// prev_hash matches the immediately preceding row's hash. Returns the number of
// receipts verified. A tamper anywhere breaks the chain and errors.
func (d *DB) VerifyReceiptChain() (int, error) {
	rows, err := d.Query(`SELECT pre_json, post_json, prev_hash, hash, signature, pubkey, verdict, negative_control_passed FROM oracle_receipts ORDER BY id ASC`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	prev := ""
	for rows.Next() {
		var preJSON, postJSON, colVerdict string
		var colNCP int
		var r oracle.Receipt
		if err := rows.Scan(&preJSON, &postJSON, &r.PrevHash, &r.Hash, &r.Signature, &r.PubKey, &colVerdict, &colNCP); err != nil {
			return n, err
		}
		if err := json.Unmarshal([]byte(preJSON), &r.Pre); err != nil {
			return n, err
		}
		if err := json.Unmarshal([]byte(postJSON), &r.Post); err != nil {
			return n, err
		}
		if r.PrevHash != prev {
			return n, fmt.Errorf("receipt chain break at #%d: prev_hash=%q expected %q", n+1, r.PrevHash, prev)
		}
		if err := oracle.Verify(r); err != nil {
			return n, fmt.Errorf("receipt #%d: %w", n+1, err)
		}
		// The denormalized columns must agree with the signed JSON; a direct
		// UPDATE of verdict/negative_control_passed that query paths trust is a
		// tamper even though it leaves the cryptographic receipt intact.
		if string(r.Post.Verdict) != colVerdict {
			return n, fmt.Errorf("receipt #%d: verdict column %q disagrees with signed receipt %q", n+1, colVerdict, r.Post.Verdict)
		}
		if (colNCP == 1) != r.Post.NegativeControlPassed {
			return n, fmt.Errorf("receipt #%d: negative_control_passed column disagrees with signed receipt", n+1)
		}
		prev = r.Hash
		n++
	}
	return n, rows.Err()
}
