package server

import (
	"context"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/bcyw/artex/db"
)

// U17 -- Director-lite: spend caps and diminishing returns.
//
// ARTEX had no notion of money: a task ran until its wall clock or goal, and at
// hundreds of workers a stuck campaign burns real budget. Every minute the
// Warden estimates each running task's spend from llm_usage and pauses it when
//
//   - task_budget_usd  (0 = off) is reached, or
//   - stale_spend_usd  (0 = off) has been spent since the task's last
//     replay-confirmed finding (or since it started): diminishing returns.
//
// Prices are per million tokens: settings price_in_per_m / price_out_per_m, or
// env ARTEX_PRICE_IN_PER_M / ARTEX_PRICE_OUT_PER_M (default DeepInfra list price
// for deepseek-v4.1-flash, 2026-12-07: 0.098 / 0.294). It is an estimate and is
// logged as one. A paused task is resumed by a human (or main) as usual.

type budgetDecision struct {
	pause  bool
	reason string
}

func decideBudget(spend, sinceLastConfirm, budget, stale float64) budgetDecision {
	if budget > 0 && spend >= budget {
		return budgetDecision{true, "task_budget_usd reached: est. $" + f2(spend) + " >= $" + f2(budget)}
	}
	if stale > 0 && sinceLastConfirm >= stale {
		return budgetDecision{true, "diminishing returns: est. $" + f2(sinceLastConfirm) + " spent since the last replay-confirmed finding (stale_spend_usd $" + f2(stale) + ")"}
	}
	return budgetDecision{}
}

func f2(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) }

// taskTokens returns total input/output tokens of a task and the tokens spent
// after its newest REPRODUCED replay receipt. llm_usage.ts is "YYYY-MM-DD hh:mm:ss..."
// while receipts use ISO "YYYY-MM-DDThh:mm:ss.sssZ"; the receipt time is normalised
// before the string comparison.
func taskTokens(pg *db.DB, taskID string) (in, out, inSince, outSince float64) {
	_ = pg.QueryRow(`SELECT COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0) FROM llm_usage WHERE task_id=$1`, taskID).Scan(&in, &out)
	_ = pg.QueryRow(`SELECT COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0) FROM llm_usage WHERE task_id=$1 AND ts > COALESCE(
 (SELECT REPLACE(REPLACE(MAX(r.created_at),'T',' '),'Z','') FROM replay_receipts r JOIN findings f ON f.id=r.finding_id
  WHERE f.task_id=CAST($1 AS INTEGER) AND r.verdict='REPRODUCED'), '')`, taskID).Scan(&inSince, &outSince)
	return
}

func (s *Server) floatSetting(key, env string, def float64) float64 {
	if v, ok, err := s.m.pg.GetSetting(key); err == nil && ok && strings.TrimSpace(v) != "" {
		if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			return f
		}
	}
	if env != "" {
		if f, err := strconv.ParseFloat(strings.TrimSpace(os.Getenv(env)), 64); err == nil {
			return f
		}
	}
	return def
}

func (s *Server) runBudgetWarden(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		budget := s.floatSetting("task_budget_usd", "ARTEX_TASK_BUDGET_USD", 0)
		stale := s.floatSetting("stale_spend_usd", "ARTEX_STALE_SPEND_USD", 0)
		if budget <= 0 && stale <= 0 {
			continue
		}
		pin := s.floatSetting("price_in_per_m", "ARTEX_PRICE_IN_PER_M", 0.098)
		pout := s.floatSetting("price_out_per_m", "ARTEX_PRICE_OUT_PER_M", 0.294)
		for _, task := range s.m.List() {
			lc := task.lifecycleSnapshot()
			if lc.Paused || lc.Queued || isTerminalStatus(lc.Status) {
				continue
			}
			in, out, inS, outS := taskTokens(s.m.pg, task.ID)
			d := decideBudget(in/1e6*pin+out/1e6*pout, inS/1e6*pin+outS/1e6*pout, budget, stale)
			if !d.pause {
				continue
			}
			if _, err := s.applyTaskControl(task, "pause"); err != nil {
				log.Printf("[director] task %s: pause failed: %v", task.ID, err)
				continue
			}
			log.Printf("[director] task %s PAUSED -- %s (estimate)", task.ID, d.reason)
		}
	}
}
