package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/bcyw/artex/coord"
)

// Fleet coordination wiring (design Phase 1). All behaviour here is gated behind
// ARTEX_FLEET_COORD; with it unset (the default) openFleetCoord returns (nil,nil)
// and every helper below is a no-op, so the engine runs exactly as before. This
// is the rollback flag: unset it and the durable coordination path disappears.
//
// When ON, the shared Postgres coordination ledger (coord.Store) is the authority
// for who owns an intent. A worker takes the durable lease BEFORE it flips its
// local SQLite row, an independent 20s goroutine renews the lease, a reclaimed
// (fenced) worker is aborted, and the lease is released when the run settles.

// fleetCoordEnabled reports whether the fleet coordination ledger is turned on.
func fleetCoordEnabled() bool {
	v := strings.TrimSpace(os.Getenv("ARTEX_FLEET_COORD"))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "on")
}

// openFleetCoord opens the coordination ledger when the flag is set. In fleet
// mode the boot-refuse is enforced: a missing or non-Postgres ARTEX_COORD_DSN
// fails startup (ARCH §9 — coordination must not run on a single-writer SQLite
// store). Returns (nil,nil) when disabled.
func openFleetCoord() (*coord.Store, error) {
	if !fleetCoordEnabled() {
		return nil, nil
	}
	dsn := strings.TrimSpace(os.Getenv("ARTEX_COORD_DSN"))
	if dsn == "" {
		return nil, fmt.Errorf("ARTEX_FLEET_COORD is set but ARTEX_COORD_DSN is empty — set a postgres:// coordination DSN")
	}
	s, err := coord.Open(dsn, true) // fleet=true enforces the SQLite boot-refuse
	if err != nil {
		return nil, err
	}
	log.Printf("[coord] fleet coordination ledger ENABLED (postgres) — lease ttl=%s heartbeat=%s", coord.LeaseTTL, coord.HeartbeatInterval)
	return s, nil
}

// coordStore returns the active ledger, or nil when coordination is off.
func (e *Engine) coordStore() *coord.Store {
	if e == nil || e.m == nil {
		return nil
	}
	return e.m.coord
}

// ownerID is a stable identity for THIS engine process, written into every lease
// so the ledger (and a human reading it) can tell which process holds what.
func (e *Engine) ownerID() string {
	e.ownerOnce.Do(func() {
		host, _ := os.Hostname()
		if host == "" {
			host = "host"
		}
		e.ownerStr = fmt.Sprintf("%s/%d", host, os.Getpid())
	})
	return e.ownerStr
}

func intentKey(id int64) string { return strconv.FormatInt(id, 10) }

const coordOpTimeout = 5 * time.Second

// fleetClaim takes the durable lease for an intent. Returns ok=false when another
// fleet process holds it (the caller skips the intent). When the ledger is off it
// returns ok=true (no-op). A coordination ERROR fails CLOSED — ok=false — so a
// ledger blip never lets two workers double-claim; the intent is simply retried
// on the next poll.
func (e *Engine) fleetClaim(intentID int64) (ok bool) {
	cs := e.coordStore()
	if cs == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), coordOpTimeout)
	defer cancel()
	tok, err := cs.Claim(ctx, "intent", intentKey(intentID), e.ownerID())
	switch {
	case errors.Is(err, coord.ErrNotHeld):
		return false
	case err != nil:
		log.Printf("[coord] claim intent #%d failed (fail-closed, will retry): %v", intentID, err)
		return false
	}
	e.leaseTokens.Store(intentID, tok)
	return true
}

// fleetHeartbeat renews the lease every HeartbeatInterval on an INDEPENDENT
// goroutine (not gated on agent activity, unlike the stall watch). If the lease
// is fenced — reclaimed and re-granted to someone else — it calls onFenced to
// abort this now-illegitimate run and stops.
func (e *Engine) fleetHeartbeat(ctx context.Context, intentID int64, onFenced func()) {
	cs := e.coordStore()
	if cs == nil {
		return
	}
	tokV, ok := e.leaseTokens.Load(intentID)
	if !ok {
		return
	}
	token := tokV.(int64)
	t := time.NewTicker(coord.HeartbeatInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			hbctx, cancel := context.WithTimeout(context.Background(), coordOpTimeout)
			err := cs.Heartbeat(hbctx, "intent", intentKey(intentID), e.ownerID(), token)
			cancel()
			if errors.Is(err, coord.ErrFenced) {
				log.Printf("[coord] intent #%d FENCED — lease reclaimed by another holder; aborting this run", intentID)
				if onFenced != nil {
					onFenced()
				}
				return
			}
			if err != nil {
				log.Printf("[coord] heartbeat intent #%d: %v", intentID, err)
			}
		}
	}
}

// reapInterval is how often the FRONTIER-FROM-LEDGER reaper polls for expired
// leases. With LeaseTTL=75s, detecting an expiry within one interval keeps the
// total reclaim time (expiry + detection) under the §7 90s acceptance bound:
// 75 + 10 = 85s worst case.
const reapInterval = 10 * time.Second

// StartFleetReaper launches the expiry-driven reaper that REPLACES the boot-global
// ReclaimRunningIntents when coordination is on (ARCH §9, design Phase 1). It is a
// no-op when the ledger is off.
//
// Why it replaces boot-reclaim: ReclaimOrphanIntents reopens EVERY intent left
// 'running', on the assumption that a running intent whose process restarted is an
// orphan. That assumption is TRUE for a single process at boot and FALSE once a
// fleet shares the frontier — a sibling's live, heartbeating intent is also
// 'running', and reopening it double-claims live work. The reaper instead reopens
// an intent ONLY when its lease has passed expiry in the shared ledger (its holder
// is provably dead), so a live sibling's work is never touched, and reclaim is
// driven by EXPIRY, not by any process's boot.
func (e *Engine) StartFleetReaper() {
	if e.coordStore() == nil {
		return
	}
	e.reaperStop = make(chan struct{})
	go func() {
		t := time.NewTicker(reapInterval)
		defer t.Stop()
		log.Printf("[coord] FRONTIER-FROM-LEDGER reaper started (interval=%s, lease ttl=%s) — expiry, not boot, reclaims intents", reapInterval, coord.LeaseTTL)
		for {
			select {
			case <-e.reaperStop:
				return
			case <-t.C:
				e.reapExpiredOnce(context.Background())
			}
		}
	}()
}

// StopFleetReaper stops the reaper goroutine (idempotent; safe when never started).
func (e *Engine) StopFleetReaper() {
	e.reaperOnce.Do(func() {
		if e.reaperStop != nil {
			close(e.reaperStop)
		}
	})
}

// reapExpiredOnce performs one reaper pass: read the expired-lease set from the
// shared ledger and hand each corresponding intent back to the frontier. Reopening
// is idempotent — an intent already reopened (or legitimately settled) by the time
// the reaper reaches it is a no-op (db.ReclaimExpiredIntent's running-state guard),
// so a lease that stays expired across several ticks (until the next Claim bumps it)
// does not re-reopen or re-count. Returns the number reopened and dead-lettered this
// pass, for the test and for diagnostics.
func (e *Engine) reapExpiredOnce(ctx context.Context) (reopened, deadLettered int) {
	cs := e.coordStore()
	if cs == nil || e.m == nil || e.m.pg == nil {
		return 0, 0
	}
	rctx, cancel := context.WithTimeout(ctx, coordOpTimeout)
	defer cancel()
	expired, err := cs.Expired(rctx)
	if err != nil {
		log.Printf("[coord] reaper: read expired leases failed: %v", err)
		return 0, 0
	}
	for _, lease := range expired {
		if lease.Kind != "intent" {
			continue // only intent leases map to frontier rows today
		}
		id, perr := strconv.ParseInt(lease.ID, 10, 64)
		if perr != nil {
			log.Printf("[coord] reaper: skip non-numeric intent lease id %q", lease.ID)
			continue
		}
		ro, dl, rerr := e.m.pg.ReclaimExpiredIntent(id)
		if rerr != nil {
			log.Printf("[coord] reaper: reclaim intent #%d failed: %v", id, rerr)
			continue
		}
		if ro {
			reopened++
			log.Printf("[coord] reaper: intent #%d reopened — holder %s lease expired %s ago", id, lease.Owner, lease.ExpiredFor.Round(time.Second))
		}
		if dl {
			deadLettered++
			log.Printf("[coord] reaper: intent #%d dead-lettered after repeated expiry (holder %s)", id, lease.Owner)
		}
	}
	return reopened, deadLettered
}

// fleetRelease gives up the lease when the run settles. Safe to call when the
// ledger is off or the lease was already lost.
func (e *Engine) fleetRelease(intentID int64) {
	cs := e.coordStore()
	if cs == nil {
		return
	}
	tokV, ok := e.leaseTokens.LoadAndDelete(intentID)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), coordOpTimeout)
	defer cancel()
	if err := cs.Release(ctx, "intent", intentKey(intentID), e.ownerID(), tokV.(int64)); err != nil && !errors.Is(err, coord.ErrFenced) {
		log.Printf("[coord] release intent #%d: %v", intentID, err)
	}
}
