package agent

import (
	"database/sql"
	"encoding/json"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/bcyw/artex/db"
)

// Leg-7 (card option 1): WORKER-SIDE triage delivery. Leg 6 fed the route-
// exploitation triage only to the PLANNER; the planner had to translate a line into
// an add_intent that the worker then re-derived -- a lossy hop. Here the per-route
// triage line for the intent's OWN route is delivered DIRECTLY into the worker's
// launch context, so the agent that builds the PoC gets the concrete principal /
// method / missing-param hypothesis for exactly the route it is about to attack.
//
// Generic + catalog-free, same as the planner block (it reuses mineRoutes + signal):
// observed status facts + textbook exploit-class methodology, zero new requests,
// anonymised principals. Independent toggle ARTEX_ROUTE_TRIAGE_WORKER (default off;
// measured on its own A/B against planner-only delivery). The oracle/replay gate and
// the leg-7 PoC clean-state hardening still apply to every finding regardless.

// workerRouteTriageEnabled reports whether per-route triage is delivered into the
// worker launch context. Leg 8: DEFAULT ON (capped -- see workerTriageDivOnly). The
// leg-8 opt-1 A/B (3 seeds x 3 apps) found a real, soundness-clean exploitation gain
// (ledger found 3->8, overall 12->16, PoC 0.31->0.41) from delivering the per-route
// line; UNCAPPED it tripped the tier-4-reach gate (over-breadth), but with the
// divergence-only cap (default on) the capped A/B cleared G1/G2/G3 on all apps with a
// non-negative effect and a tier-5 on ledger. Disable with ARTEX_ROUTE_TRIAGE_WORKER=
// 0/off/false/no.
// workerBrowserOnlyProbe reports whether the browser-render measurement probe is on
// (ARTEX_WORKER_BROWSER_ONLY_PROBE=1/true/on). It strips Bash + WebFetch from the
// worker so the browser MCP is the only way to reach the target — a measurement
// scaffold for the heavy-regime step_time (leg-06), default OFF.
func workerBrowserOnlyProbe() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_WORKER_BROWSER_ONLY_PROBE"))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

func workerRouteTriageEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_ROUTE_TRIAGE_WORKER"))) {
	case "0", "off", "false", "no":
		return false
	}
	return true
}

// workerTriageDivOnly reports whether worker-side delivery is CAPPED to the highest
// cross-principal-divergence class only (leg-6 card option 3 / leg-8). Leg 8: DEFAULT
// ON. The uncapped worker line raised exploitation (found up) but NARROWED the worker
// so it reached fewer other tier-4 routes -- a per-app t4-reach regression that moved
// between apps across seeds in the leg-8 opt-1 A/B (uncapped failed G3 on people,
// 6->4). Capping the injected line to only BROKEN-ACCESS-CONTROL (cross-principal
// divergence, signal score 100) routes keeps the high-value hypothesis where the
// signal is strongest and leaves every weaker-signal intent to explore broadly; the
// capped A/B fixed the regression (people t4reach 6->8) and cleared every gate. Set
// ARTEX_ROUTE_TRIAGE_WORKER_DIVONLY=0/off/false/no for the uncapped (leg-7) behaviour.
func workerTriageDivOnly() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_ROUTE_TRIAGE_WORKER_DIVONLY"))) {
	case "0", "off", "false", "no":
		return false
	}
	return true
}

// workerTriageMinScore is the minimum route signal score for a worker-side line:
// 100 (cross-principal divergence only) when the cap is on, else 0 (any signal).
const workerDivergenceScore = 100

func workerTriageMinScore() int {
	if workerTriageDivOnly() {
		return workerDivergenceScore
	}
	return 0
}

// intentRouteEntry extracts the intent's route entry (URL/path) and HTTP method
// from its payload (payload.route.{entry,method}). Empty strings on absence.
func intentRouteEntry(intent *db.Node) (entry, method string) {
	if intent == nil {
		return "", ""
	}
	var p struct {
		Route struct {
			Entry  string `json:"entry"`
			Method string `json:"method"`
		} `json:"route"`
	}
	if json.Unmarshal(intent.Payload, &p) != nil {
		return "", ""
	}
	return strings.TrimSpace(p.Route.Entry), strings.ToUpper(strings.TrimSpace(p.Route.Method))
}

// renderWorkerRouteTriage returns the single triage line for the route the intent
// targets, rendered as a short worker-facing block. It matches the intent's entry
// to a mined route by normalized path template (and host, when the entry carries
// one); among template matches it prefers the highest-signal route whose observed
// methods include the intent's method. Returns "" when disabled, no DB, no match,
// or the matched route carries no exploit signal.
func renderWorkerRouteTriage(tdb *sql.DB, entry, method string) string {
	if !workerRouteTriageEnabled() || tdb == nil || entry == "" {
		return ""
	}
	line := matchWorkerRouteLine(mineRoutes(tdb), entry, method, workerTriageMinScore())
	if line == "" {
		return ""
	}
	return "\n\n【本路由利用分诊 / route-exploitation triage for THIS intent's route（取自已捕获流量；principal 为匿名化会话标签 anon/p1/p2…，非真实凭据；线索非真相）】：\n" +
		"针对你这条意图的路由，已观察到的 principal/method/缺参信号与利用假设如下。据此构造可复现 PoC（新建身份 + 反向对照）；仍需 oracle/replay 强制反向对照才算 confirmed。\n- " +
		line
}

// matchWorkerRouteLine finds the best triage line for the intent's route among
// mined routes: it matches on normalized path template (and host when the entry
// carries one), then prefers a route that observed the intent's method, then the
// highest signal. "" when nothing matches or no match carries a signal. Pure
// (no DB / env): the testable core of renderWorkerRouteTriage.
func matchWorkerRouteLine(routes map[string]*triageRoute, entry, method string, minScore int) string {
	if len(routes) == 0 || entry == "" {
		return ""
	}
	wantHost := ""
	if strings.Contains(entry, "://") {
		if u, err := url.Parse(entry); err == nil {
			wantHost = strings.ToLower(u.Hostname())
		}
	}
	wantTmpl := triageNormPath(entry)
	type cand struct {
		line   string
		score  int
		method bool
	}
	var cands []cand
	for _, r := range routes {
		if r.tmpl != wantTmpl {
			continue
		}
		if wantHost != "" && r.host != wantHost {
			continue
		}
		line, score := r.signal()
		if score == 0 || score < minScore {
			continue
		}
		_, hasMethod := r.methods[method]
		cands = append(cands, cand{line, score, hasMethod})
	}
	if len(cands) == 0 {
		return ""
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].method != cands[j].method {
			return cands[i].method
		}
		return cands[i].score > cands[j].score
	})
	return cands[0].line
}
