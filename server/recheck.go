package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/bcyw/artex/db"
	"github.com/bcyw/artex/internal/envsecret"
	"github.com/bcyw/artex/replay"
)

// R4-lite / U6 in-engine: the Warden re-replays every confirmed finding a while
// after it was confirmed, from fresh identities again. A finding that no longer
// reproduces goes back to pending with a review row explaining why.
//
// Why: on the first range run the independent scorer could not reproduce one
// "confirmed" finding (F7): its race bundle asserted a seeded account balance,
// which moved after the hunter's own replay. A single replay right after the
// exploit is the weakest moment to test reproducibility; a later one catches
// state-dependent proofs before anyone reports them.
//
// settings: recheck_after_minutes (default 10; 0 = off), recheck_every_minutes (default 5)
type rechecker struct {
	pg      *db.DB
	proxy   func() string
	ca      func() string
	setting func(key string, def int) int
}

func newRechecker(s *Server) *rechecker {
	return &rechecker{pg: s.m.pg, proxy: s.m.ProxyAddr, ca: s.m.ProxyCACert, setting: s.recheckSetting}
}

func (s *Server) recheckSetting(key string, def int) int {
	v, ok, err := s.m.pg.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func (r *rechecker) Run(ctx context.Context) {
	for {
		every := r.setting("recheck_every_minutes", 5)
		if every < 1 {
			every = 1
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(every) * time.Minute):
		}
		after := r.setting("recheck_after_minutes", 10)
		if after <= 0 {
			continue
		}
		r.pass(ctx, after)
	}
}

type recheckRow struct {
	id     int64
	bundle string
	sha    string
}

func (r *rechecker) pass(ctx context.Context, afterMin int) {
	pg := r.pg
	// confirmed findings whose newest receipt is older than afterMin and that were
	// never re-checked by the warden for this bundle.
	// Only findings of tasks that are RUNNING: a paused or finished engagement must
	// produce no target traffic at all (found live: a recheck fired after pause).
	rows, err := pg.QueryContext(ctx, `SELECT f.id, p.bundle, p.bundle_sha FROM findings f JOIN finding_pocs p ON p.finding_id=f.id
JOIN tasks t ON t.id=f.task_id
WHERE f.status='confirmed' AND NOT t.paused AND t.status NOT IN ('done','failed','timeout')
AND NOT EXISTS (SELECT 1 FROM replay_receipts r WHERE r.finding_id=f.id AND r.bundle_sha=p.bundle_sha AND r.replayer='warden/recheck')
AND (SELECT MAX(created_at) FROM replay_receipts r WHERE r.finding_id=f.id AND r.bundle_sha=p.bundle_sha) < strftime('%Y-%m-%dT%H:%M:%fZ','now',$1)
ORDER BY f.id LIMIT 5`, "-"+strconv.Itoa(afterMin)+" minutes")
	if err != nil {
		log.Printf("[recheck] query: %v", err)
		return
	}
	var todo []recheckRow
	for rows.Next() {
		var x recheckRow
		if rows.Scan(&x.id, &x.bundle, &x.sha) == nil {
			todo = append(todo, x)
		}
	}
	rows.Close()
	for _, x := range todo {
		r.one(ctx, x)
	}
}

func (r *rechecker) one(ctx context.Context, x recheckRow) {
	pg := r.pg
	b, err := replay.Parse([]byte(x.bundle))
	if err != nil {
		return
	}
	opt := replay.Options{Proxy: r.proxy(), StepTimeout: 30 * time.Second}
	if ca := r.ca(); ca != "" {
		if pem, err := os.ReadFile(ca); err == nil {
			opt.CACertPEM = pem
		}
	}
	if raw := strings.TrimSpace(envsecret.Get("ARTEX_REQUIRED_HEADERS")); raw != "" {
		var h map[string]string
		if json.Unmarshal([]byte(raw), &h) == nil {
			opt.ExtraHeaders = h
		}
	}
	rctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	res := replay.Run(rctx, b, opt)
	cancel()
	full, _ := json.Marshal(res)
	ctlFailed := res.Control != nil && !res.Control.Pass && res.Control.Error == ""
	// Hold: a recheck never promotes; it can only confirm or demote.
	rid, _, err := pg.AddReplayReceipt(ctx, db.ReplayReceipt{FindingID: x.id, BundleSHA: x.sha, Verdict: string(res.Verdict), Reason: res.Reason,
		FreshIdentity: res.FreshJars, Runs: len(res.Runs), ControlFailed: ctlFailed, Egress: res.EgressProxy,
		Replayer: "warden/recheck", Result: string(full), Hold: true})
	if err != nil {
		log.Printf("[recheck] finding %d receipt: %v", x.id, err)
		return
	}
	if res.Verdict == replay.Reproduced {
		log.Printf("[recheck] finding %d still reproduces (receipt %d)", x.id, rid)
		return
	}
	if res.Verdict == replay.Errored {
		// transport/setup error is not evidence of non-reproduction; leave it.
		log.Printf("[recheck] finding %d: replay error, status unchanged: %s", x.id, res.Reason)
		return
	}
	reason := "warden re-replay " + string(res.Verdict) + ": " + res.Reason + " -- the proof did not survive a later replay from fresh identities (state-dependent or flaky); fix the bundle and resubmit"
	if _, _, _, err := pg.SetFindingStatusWithNotify(ctx, x.id, db.FindingPending); err != nil && err != sql.ErrNoRows {
		log.Printf("[recheck] demote %d: %v", x.id, err)
	}
	_ = pg.SaveReview(ctx, x.id, rid, "warden/recheck", false, "", reason)
	log.Printf("[recheck] finding %d DEMOTED to pending: %s", x.id, res.Verdict)
}
