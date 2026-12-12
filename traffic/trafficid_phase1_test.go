package traffic

import (
	"fmt"
	"testing"
	"time"
)

// TestTrafficIDFix_Phase1 is the Phase-1 acceptance test for the traffic-id UUIDv7 fix.
// It proves BOTH halves of the claim in one test:
//  1. the OLD scheme ("<unix>-<seq%10000>") collides once >10000 exchanges land in one
//     second -- the exact condition a large fleet hits -- which, with INSERT OR REPLACE,
//     silently overwrote a previously captured exchange (evidence loss on the north star);
//  2. the DEFAULT scheme (UUIDv7) produces zero collisions over the same volume.
func TestTrafficIDFix_Phase1(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	const volume = 10001 // one past the legacy 10000-wide per-second id space
	now := time.Unix(1797000000, 0)

	// (1) legacy scheme MUST collide within a single second -- documents the bug.
	old := trafficIDLegacy
	trafficIDLegacy = true
	tr.seq.Store(0)
	seen := make(map[string]bool, volume)
	legacyCollided := false
	for i := 0; i < volume; i++ {
		id := tr.nextTrafficID(now)
		if seen[id] {
			legacyCollided = true
			break
		}
		seen[id] = true
	}
	trafficIDLegacy = old
	if !legacyCollided {
		t.Fatal("expected the legacy <unix>-<seq%10000> id to collide within one second (the bug) but it did not")
	}

	// (2) the fix: UUIDv7 ids over the same volume and the same wall-second -> zero collisions.
	trafficIDLegacy = false
	seen2 := make(map[string]bool, volume)
	for i := 0; i < volume; i++ {
		id := tr.nextTrafficID(now)
		if seen2[id] {
			t.Fatalf("UUIDv7 traffic id collided at i=%d: %s (fix failed)", i, id)
		}
		seen2[id] = true
	}
}

// TestRecordRetainsEveryExchange proves the end-to-end record() path keeps every captured
// exchange with the default (UUIDv7 + plain INSERT) scheme -- no row is lost to replace.
func TestRecordRetainsEveryExchange(t *testing.T) {
	if trafficIDLegacy {
		t.Skip("ARTEX_TRAFFIC_ID_LEGACY set; this asserts the default scheme")
	}
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	const n = 3000
	host := "vol.example.com"
	for i := 0; i < n; i++ {
		tr.record(newFlow(host, "GET", fmt.Sprintf("/p/%d", i), nil, []byte("ok")))
	}
	var count int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE host=?`, host).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != n {
		t.Fatalf("evidence loss: recorded %d exchanges, store has %d", n, count)
	}
	// bodies must be retained 1:1 too (both tables keyed by the same id).
	var bodies int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchange_bodies`).Scan(&bodies); err != nil {
		t.Fatal(err)
	}
	if bodies < n {
		t.Fatalf("evidence loss in bodies: want >= %d, got %d", n, bodies)
	}
}
