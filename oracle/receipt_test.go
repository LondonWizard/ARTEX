package oracle

import "testing"

func TestReceiptSignAndVerify(t *testing.T) {
	s, err := NewSigner()
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	pre := PreRecord{AttemptID: "atk_1", Target: "app.example.com", Class: SSTI, Marker: "m", PlannedMethod: "POST", PlannedURL: "https://app.example.com/x", OracleRef: "ssti", UTCStart: NowUTC()}
	post := PostRecord{AttemptID: "atk_1", UTCObserved: NowUTC(), Verdict: Confirmed, NegativeControlPassed: true, MarkerRespSHA256: SHA256Hex("marker-body"), ControlRespSHA256: SHA256Hex("control-body")}

	r := s.Build(pre, post, "")
	if err := Verify(r); err != nil {
		t.Fatalf("fresh receipt must verify: %v", err)
	}
}

func TestReceiptTamperDetected(t *testing.T) {
	s, _ := NewSigner()
	pre := PreRecord{AttemptID: "atk_2", Target: "t", Class: CORS, UTCStart: NowUTC()}
	post := PostRecord{AttemptID: "atk_2", Verdict: Confirmed, NegativeControlPassed: true}
	r := s.Build(pre, post, "prev-hash-xyz")

	// Flip the verdict after signing: Verify must reject (hash no longer matches).
	bad := r
	bad.Post.Verdict = NotReproduced
	if err := Verify(bad); err == nil {
		t.Fatal("tampered verdict must fail verification")
	}

	// Break the chain link.
	bad2 := r
	bad2.PrevHash = "something-else"
	if err := Verify(bad2); err == nil {
		t.Fatal("tampered prev_hash must fail verification")
	}

	// Swap signature with a different key's signature.
	other, _ := NewSigner()
	r2 := other.Build(pre, post, "prev-hash-xyz")
	bad3 := r
	bad3.Signature = r2.Signature
	if err := Verify(bad3); err == nil {
		t.Fatal("signature from a different key must fail verification")
	}
}

func TestReceiptChainLinks(t *testing.T) {
	s, _ := NewSigner()
	r1 := s.Build(PreRecord{AttemptID: "a1", UTCStart: NowUTC()}, PostRecord{AttemptID: "a1", Verdict: NotReproduced}, "")
	r2 := s.Build(PreRecord{AttemptID: "a2", UTCStart: NowUTC()}, PostRecord{AttemptID: "a2", Verdict: Confirmed}, r1.Hash)
	if r2.PrevHash != r1.Hash {
		t.Fatal("r2 must chain to r1.Hash")
	}
	if err := Verify(r1); err != nil {
		t.Fatalf("r1 verify: %v", err)
	}
	if err := Verify(r2); err != nil {
		t.Fatalf("r2 verify: %v", err)
	}
}

func TestSignerFromSeedStable(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	a, err := SignerFromSeed(seed)
	if err != nil {
		t.Fatalf("SignerFromSeed: %v", err)
	}
	b, _ := SignerFromSeed(seed)
	if a.PubKeyHex() != b.PubKeyHex() {
		t.Fatal("same seed must yield the same public key")
	}
	if _, err := SignerFromSeed(seed[:16]); err == nil {
		t.Fatal("short seed must error")
	}
}
