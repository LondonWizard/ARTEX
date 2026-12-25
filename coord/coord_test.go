package coord

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"

	_ "github.com/bcyw/artex/db" // registers the "artex-sqlite" driver via its init()
)

// backend is one (name, open) pair the parametrized tests run against. SQLite
// always runs; Postgres runs only when ARTEX_COORD_DSN is set (the acceptance
// gate needs a REAL Postgres for true cross-connection concurrency + FOR UPDATE).
type backend struct {
	name string
	open func(t *testing.T) *Store
}

func backends(t *testing.T) []backend {
	t.Helper()
	bs := []backend{{
		name: "sqlite",
		open: func(t *testing.T) *Store {
			// A shared-cache in-memory DB so multiple connections see one store.
			s, err := Open("file:coordtest?mode=memory&cache=shared", false)
			if err != nil {
				t.Fatalf("open sqlite coord: %v", err)
			}
			t.Cleanup(func() { s.Close() })
			return s
		},
	}}
	if dsn := os.Getenv("ARTEX_COORD_DSN"); dsn != "" {
		bs = append(bs, backend{
			name: "postgres",
			open: func(t *testing.T) *Store {
				s, err := Open(dsn, true)
				if err != nil {
					t.Fatalf("open pg coord: %v", err)
				}
				// Each test gets a clean slate.
				if _, err := s.DB().Exec(`TRUNCATE coord_lease, coord_checkpoint`); err != nil {
					t.Fatalf("truncate: %v", err)
				}
				t.Cleanup(func() { s.Close() })
				return s
			},
		})
	}
	return bs
}

// forceExpire backdates a lease so expiry-driven reclaim can be tested without
// sleeping LeaseTTL. Dialect-aware (both accept a negative-seconds offset).
func forceExpire(t *testing.T, s *Store, kind, id string) {
	t.Helper()
	var q string
	if s.Dialect() == DialectSQLite {
		q = `UPDATE coord_lease SET lease_expiry=time_add(now(), -600) WHERE resource_kind=$1 AND resource_id=$2`
	} else {
		q = `UPDATE coord_lease SET lease_expiry=now() - make_interval(secs => 600) WHERE resource_kind=$1 AND resource_id=$2`
	}
	if _, err := s.DB().Exec(q, kind, id); err != nil {
		t.Fatalf("forceExpire: %v", err)
	}
}

func TestBootRefuse(t *testing.T) {
	// Fleet mode MUST refuse a SQLite coordination DSN (ARCH §9 boot-refuse).
	for _, dsn := range []string{":memory:", "file:/tmp/x.db", "/tmp/x.db"} {
		if _, err := Open(dsn, true); !errors.Is(err, ErrSQLiteCoordInFleet) {
			t.Fatalf("fleet Open(%q): want ErrSQLiteCoordInFleet, got %v", dsn, err)
		}
	}
	// Non-fleet mode permits SQLite (single-process / tests).
	s, err := Open(":memory:", false)
	if err != nil {
		t.Fatalf("non-fleet sqlite Open: %v", err)
	}
	s.Close()
	// A Postgres DSN is accepted in fleet mode (string-shape check; no connect here
	// if unset — Open would try to dial, so only assert when a DSN is provided).
	if dsn := os.Getenv("ARTEX_COORD_DSN"); dsn != "" {
		if !isPostgresDSN(dsn) {
			t.Fatalf("ARTEX_COORD_DSN %q not recognized as postgres", dsn)
		}
	}
}

func TestClaimExclusive(t *testing.T) {
	ctx := context.Background()
	for _, b := range backends(t) {
		t.Run(b.name, func(t *testing.T) {
			s := b.open(t)
			tok, err := s.Claim(ctx, "intent", "i1", "A")
			if err != nil || tok != 1 {
				t.Fatalf("first claim: tok=%d err=%v", tok, err)
			}
			if _, err := s.Claim(ctx, "intent", "i1", "B"); !errors.Is(err, ErrNotHeld) {
				t.Fatalf("second claim while live: want ErrNotHeld, got %v", err)
			}
			// A different resource is independent.
			if tok2, err := s.Claim(ctx, "intent", "i2", "B"); err != nil || tok2 != 1 {
				t.Fatalf("claim i2: tok=%d err=%v", tok2, err)
			}
		})
	}
}

func TestReclaimAfterExpiryBumpsToken(t *testing.T) {
	ctx := context.Background()
	for _, b := range backends(t) {
		t.Run(b.name, func(t *testing.T) {
			s := b.open(t)
			t1, _ := s.Claim(ctx, "intent", "i1", "A")
			forceExpire(t, s, "intent", "i1")
			exp, err := s.Expired(ctx)
			if err != nil || len(exp) != 1 || exp[0].ID != "i1" {
				t.Fatalf("Expired: %v exp=%+v", err, exp)
			}
			t2, err := s.Claim(ctx, "intent", "i1", "B")
			if err != nil {
				t.Fatalf("reclaim: %v", err)
			}
			if t2 <= t1 {
				t.Fatalf("fencing token not bumped on reclaim: t1=%d t2=%d", t1, t2)
			}
		})
	}
}

func TestFencingBlocksOldHolder(t *testing.T) {
	ctx := context.Background()
	for _, b := range backends(t) {
		t.Run(b.name, func(t *testing.T) {
			s := b.open(t)
			t1, _ := s.Claim(ctx, "intent", "i1", "A")
			// A heartbeats fine while current.
			if err := s.Heartbeat(ctx, "intent", "i1", "A", t1); err != nil {
				t.Fatalf("heartbeat while current: %v", err)
			}
			forceExpire(t, s, "intent", "i1")
			t2, _ := s.Claim(ctx, "intent", "i1", "B") // reclaim bumps token
			// The OLD holder (token t1) is now fenced on every mutating op.
			if err := s.Heartbeat(ctx, "intent", "i1", "A", t1); !errors.Is(err, ErrFenced) {
				t.Fatalf("old-holder heartbeat: want ErrFenced, got %v", err)
			}
			if err := s.Release(ctx, "intent", "i1", "A", t1); !errors.Is(err, ErrFenced) {
				t.Fatalf("old-holder release: want ErrFenced, got %v", err)
			}
			if _, err := s.Checkpoint(ctx, "intent", "i1", t1, "step-1", ""); !errors.Is(err, ErrFenced) {
				t.Fatalf("old-holder checkpoint: want ErrFenced, got %v", err)
			}
			// The new holder (token t2) works.
			if err := s.Heartbeat(ctx, "intent", "i1", "B", t2); err != nil {
				t.Fatalf("new-holder heartbeat: %v", err)
			}
		})
	}
}

// TestCheckpointIdempotentNoDoubleSideEffect is the §7 acceptance core: a
// kill/reclaim/resume must not run a side-effect twice. We model a side-effect as
// a counter incremented ONLY when Checkpoint reports applied==true.
func TestCheckpointIdempotentNoDoubleSideEffect(t *testing.T) {
	ctx := context.Background()
	for _, b := range backends(t) {
		t.Run(b.name, func(t *testing.T) {
			s := b.open(t)
			sideEffects := map[string]int{}
			perform := func(owner string, token int64, step string) error {
				applied, err := s.Checkpoint(ctx, "intent", "i1", token, step, owner)
				if err != nil {
					return err
				}
				if applied {
					sideEffects[step]++ // the real capture/write happens here, once
				}
				return nil
			}

			// Holder A claims and performs steps 1..5 (simulating captures).
			tA, _ := s.Claim(ctx, "intent", "i1", "A")
			for i := 1; i <= 5; i++ {
				if err := perform("A", tA, fmt.Sprintf("capture-%d", i)); err != nil {
					t.Fatalf("A perform %d: %v", i, err)
				}
			}
			// A is "kill -9"'d mid-step-6 (never checkpoints 6). Lease expires.
			forceExpire(t, s, "intent", "i1")

			// Successor B reclaims and RE-RUNS from step 1 (a resume replays the unit).
			tB, _ := s.Claim(ctx, "intent", "i1", "B")
			for i := 1; i <= 7; i++ {
				if err := perform("B", tB, fmt.Sprintf("capture-%d", i)); err != nil {
					t.Fatalf("B perform %d: %v", i, err)
				}
			}
			// A zombie wakes up and tries to finish step 6 with its STALE token: fenced.
			if err := perform("A", tA, "capture-6"); !errors.Is(err, ErrFenced) {
				t.Fatalf("zombie A step-6: want ErrFenced, got %v", err)
			}

			// Every step ran EXACTLY once: 1..5 by A, 6..7 by B. No double side-effect.
			for i := 1; i <= 7; i++ {
				step := fmt.Sprintf("capture-%d", i)
				if sideEffects[step] != 1 {
					t.Fatalf("step %s ran %d times, want 1", step, sideEffects[step])
				}
			}
			if len(sideEffects) != 7 {
				t.Fatalf("distinct steps=%d, want 7", len(sideEffects))
			}
		})
	}
}

// TestCoordinationAuthorityIsShared is the contract property: coordination is
// authoritative in the SHARED coord store, not in any per-process legacy handle.
// Two Store handles on the SAME backend (as two fleet processes would be) cannot
// both claim one resource. On SQLite this uses one shared-cache memory DB; on
// Postgres it uses two independent connections to the same server.
func TestCoordinationAuthorityIsShared(t *testing.T) {
	ctx := context.Background()
	dsn := os.Getenv("ARTEX_COORD_DSN")
	if dsn == "" {
		t.Skip("ARTEX_COORD_DSN unset; shared-authority test needs a real Postgres for two processes")
	}
	s1, err := Open(dsn, true)
	if err != nil {
		t.Fatalf("open s1: %v", err)
	}
	defer s1.Close()
	if _, err := s1.DB().Exec(`TRUNCATE coord_lease, coord_checkpoint`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	s2, err := Open(dsn, true)
	if err != nil {
		t.Fatalf("open s2: %v", err)
	}
	defer s2.Close()

	// 50 contenders split across the two handles race for ONE resource; exactly
	// one wins.
	const n = 50
	var wg sync.WaitGroup
	wins := make([]int64, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s := s1
			if i%2 == 1 {
				s = s2
			}
			tok, err := s.Claim(ctx, "intent", "hot", fmt.Sprintf("w%d", i))
			wins[i], errs[i] = tok, err
		}(i)
	}
	wg.Wait()
	won := 0
	for i := 0; i < n; i++ {
		switch {
		case errs[i] == nil && wins[i] == 1:
			won++
		case errors.Is(errs[i], ErrNotHeld):
			// lost the race, correct
		default:
			t.Fatalf("contender %d: unexpected tok=%d err=%v", i, wins[i], errs[i])
		}
	}
	if won != 1 {
		t.Fatalf("shared-authority violated: %d winners, want exactly 1", won)
	}
}
