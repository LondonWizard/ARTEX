package oracle

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Two-part receipt (design §3.3). The PRE record is written BEFORE the request
// fires — it is the anti-injection anchor: a prompt-injection cannot fabricate
// what is already committed. The POST record is written AFTER and carries the
// observation and verdict. Both are SHA-256 hash-chained and Ed25519-signed, so
// the audit trail is append-only and tamper-evident. No contradiction between
// "written before" and "captures the response": intent precedes execution, the
// observation follows it.

// PreRecord is committed before the marker request is sent.
type PreRecord struct {
	AttemptID     string `json:"attempt_id"`
	Target        string `json:"target"` // pinned in-scope target
	Class         Class  `json:"class"`
	Marker        string `json:"marker"` // the engine-chosen nonce/operands summary
	PlannedMethod string `json:"planned_method"`
	PlannedURL    string `json:"planned_url"`
	OracleRef     string `json:"oracle_ref"`
	UTCStart      string `json:"utc_start"`
}

// PostRecord is committed after the request and the negative control.
type PostRecord struct {
	AttemptID             string   `json:"attempt_id"`
	UTCObserved           string   `json:"utc_observed"`
	Verdict               Verdict  `json:"verdict"`
	NegativeControlPassed bool     `json:"negative_control_passed"`
	ExpectedVsObserved    string   `json:"expected_vs_observed"`
	MarkerRespSHA256      string   `json:"marker_resp_sha256"`
	ControlRespSHA256     string   `json:"control_resp_sha256"`
	Reasons               []string `json:"reasons"`
}

// Receipt is the signed, hash-chained pair.
type Receipt struct {
	Pre       PreRecord  `json:"pre"`
	Post      PostRecord `json:"post"`
	PrevHash  string     `json:"prev_hash"`
	Hash      string     `json:"hash"`
	Signature string     `json:"signature"` // hex ed25519 over Hash bytes
	PubKey    string     `json:"pubkey"`    // hex ed25519 public key
}

// Signer holds an Ed25519 keypair used to sign receipts.
type Signer struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

// NewSigner generates a fresh keypair.
func NewSigner() (*Signer, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	return &Signer{priv: priv, pub: pub}, nil
}

// SignerFromSeed deterministically derives a signer from a 32-byte seed, so the
// signing key can be persisted (sealed / custodied) and reloaded.
func SignerFromSeed(seed []byte) (*Signer, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("oracle: seed must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return &Signer{priv: priv, pub: priv.Public().(ed25519.PublicKey)}, nil
}

// PubKeyHex returns the hex-encoded public key.
func (s *Signer) PubKeyHex() string { return hex.EncodeToString(s.pub) }

// SHA256Hex is the canonical body hash helper used for request/response bodies.
func SHA256Hex(b string) string {
	h := sha256.Sum256([]byte(b))
	return hex.EncodeToString(h[:])
}

func receiptDigest(pre PreRecord, post PostRecord, prevHash string) string {
	pj, _ := json.Marshal(pre)
	qj, _ := json.Marshal(post)
	h := sha256.New()
	h.Write(pj)
	h.Write([]byte{0})
	h.Write(qj)
	h.Write([]byte{0})
	h.Write([]byte(prevHash))
	return hex.EncodeToString(h.Sum(nil))
}

// Build assembles a hash-chained, signed receipt. prevHash links it to the
// previous receipt in the chain ("" for the first).
func (s *Signer) Build(pre PreRecord, post PostRecord, prevHash string) Receipt {
	digest := receiptDigest(pre, post, prevHash)
	db, _ := hex.DecodeString(digest)
	sig := ed25519.Sign(s.priv, db)
	return Receipt{
		Pre:       pre,
		Post:      post,
		PrevHash:  prevHash,
		Hash:      digest,
		Signature: hex.EncodeToString(sig),
		PubKey:    s.PubKeyHex(),
	}
}

// Verify recomputes the chain link and checks the signature. It does NOT verify
// the prevHash points at a real prior receipt (that is the store's job); it
// proves this receipt's pre+post+prevHash were signed by PubKey and untampered.
func Verify(r Receipt) error {
	if receiptDigest(r.Pre, r.Post, r.PrevHash) != r.Hash {
		return errors.New("oracle: receipt hash does not match pre+post+prevHash (tampered)")
	}
	pub, err := hex.DecodeString(r.PubKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("oracle: bad public key")
	}
	sig, err := hex.DecodeString(r.Signature)
	if err != nil {
		return errors.New("oracle: bad signature encoding")
	}
	db, err := hex.DecodeString(r.Hash)
	if err != nil {
		return errors.New("oracle: bad hash encoding")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), db, sig) {
		return errors.New("oracle: signature verification failed")
	}
	return nil
}

// NowUTC is the RFC3339 millisecond timestamp used in receipts.
func NowUTC() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z07:00") }
