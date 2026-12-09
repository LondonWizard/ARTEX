package agent

import (
	"database/sql"
	"fmt"
	"os"
	"sort"
	"strings"
)

// Leg-8 (tier-5 depth): MULTI-PRINCIPAL / MULTI-STEP CHAIN triage. Leg 6/7's
// route-exploitation triage reasons over each route template in ISOLATION (per-route
// principal/method/param signal). Tier-5 bugs -- segregation-of-duties / approval
// bypass / workflow-state skip / confused-deputy -- live in the SEAMS BETWEEN routes:
// a resource created or submitted on one step is acted on at a privileged step, and
// the authorization boundary between the two steps is broken (the same identity drives
// both, or an identity refused at one step reaches the object through another).
//
// The single-route block cannot surface that: it never groups a create step with its
// action step, so the planner gets no SEED to chain them and emits only per-endpoint
// intents. This block mines the SAME captured-traffic matrix (mineRoutes -- ZERO new
// requests), groups route templates into RESOURCE FAMILIES by the prefix up to the
// first id-like segment, and for each family with a real multi-step shape emits ONE
// concrete cross-step / cross-principal chain hypothesis for the planner to dispatch
// as a multi-step intent.
//
// Everything is GENERIC and catalog-free, exactly like route_triage.go: it names no
// app, route, class catalog or payload; it reports only OBSERVED status facts +
// textbook business-logic-chain methodology; principals are anonymised session labels
// (anon/p1/p2…). Gated by ARTEX_CHAIN_TRIAGE (DEFAULT OFF) and measured on its own
// pre-registered A/B vs a seed-robust control. The oracle/replay gate and the leg-7
// PoC clean-state hardening still bind every finding regardless.

// chainTriageEnabled reports whether the leg-8 multi-principal chain triage is on.
// DEFAULT OFF; ARTEX_CHAIN_TRIAGE=1/true/on enables.
func chainTriageEnabled() bool {
	v := strings.TrimSpace(os.Getenv("ARTEX_CHAIN_TRIAGE"))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "on")
}

const (
	chainMaxFamilies = 8 // families surfaced to the planner (bounded breadth)
	chainMinSteps    = 2 // a family needs >=2 distinct route templates to be a chain
)

// familyBase returns the resource-family key for a route template: the prefix up to
// (not including) the first id-like segment ("{id}" as produced by triageNormPath).
// Templates with no id segment are their own base, so "/api/invoices" and
// "/api/invoices/{id}/approve" fold onto the same family "/api/invoices" while
// unrelated resources stay apart. Generic: no app vocabulary.
func familyBase(tmpl string) string {
	segs := strings.Split(tmpl, "/")
	for i, s := range segs {
		if s == "{id}" {
			base := strings.Join(segs[:i], "/")
			if base == "" {
				return "/"
			}
			return base
		}
	}
	return tmpl
}

// mutatingMethod reports whether m is a state-changing verb.
func mutatingMethod(m string) bool {
	switch strings.ToUpper(m) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

// okPrincipals / refusedPrincipals summarise one route's observed principal access
// (any 2xx, any 401/403) across all its methods.
func (r *triageRoute) okPrincipals() map[string]bool {
	out := map[string]bool{}
	for _, princ := range r.methods {
		for label, sts := range princ {
			for st := range sts {
				if classify(st) == scOK {
					out[label] = true
				}
			}
		}
	}
	return out
}

func (r *triageRoute) refusedPrincipals() map[string]bool {
	out := map[string]bool{}
	for _, princ := range r.methods {
		for label, sts := range princ {
			for st := range sts {
				switch classify(st) {
				case scUnauth, scForbidden:
					out[label] = true
				}
			}
		}
	}
	return out
}

// mutatingOKPrincipals returns the principals that got a 2xx on a MUTATING method
// (the step that actually performs a privileged transition).
func (r *triageRoute) mutatingOKPrincipals() map[string]bool {
	out := map[string]bool{}
	for m, princ := range r.methods {
		if !mutatingMethod(m) {
			continue
		}
		for label, sts := range princ {
			for st := range sts {
				if classify(st) == scOK {
					out[label] = true
				}
			}
		}
	}
	return out
}

func (r *triageRoute) hasMutatingMethod() bool {
	for m := range r.methods {
		if mutatingMethod(m) {
			return true
		}
	}
	return false
}

// depth = number of path segments; a deeper template under the same base is the
// "act on the instance" step (e.g. /x/{id}/approve) vs the collection step (/x).
func tmplDepth(tmpl string) int { return len(strings.Split(strings.Trim(tmpl, "/"), "/")) }

type chainFamily struct {
	base   string
	routes []*triageRoute // member routes, sorted shallow->deep
}

// chainFamilies groups mined routes into resource families with >=chainMinSteps
// distinct route templates. Pure (no DB/env): the testable core.
func chainFamilies(routes map[string]*triageRoute) []*chainFamily {
	byBase := map[string][]*triageRoute{}
	seen := map[string]bool{} // base\x00tmpl -> dedupe identical templates across hosts folded by base
	for _, r := range routes {
		base := familyBase(r.tmpl)
		k := base + "\x00" + r.host + "\x00" + r.tmpl
		if seen[k] {
			continue
		}
		seen[k] = true
		byBase[base] = append(byBase[base], r)
	}
	var fams []*chainFamily
	for base, rs := range byBase {
		// Count DISTINCT templates (a family that is one template at many ids is not a chain).
		tset := map[string]bool{}
		for _, r := range rs {
			tset[r.tmpl] = true
		}
		if len(tset) < chainMinSteps {
			continue
		}
		sort.SliceStable(rs, func(i, j int) bool {
			di, dj := tmplDepth(rs[i].tmpl), tmplDepth(rs[j].tmpl)
			if di != dj {
				return di < dj
			}
			return rs[i].tmpl < rs[j].tmpl
		})
		fams = append(fams, &chainFamily{base: base, routes: rs})
	}
	return fams
}

// hypothesis renders one family's multi-step chain hypothesis and scores it (0 = no
// chain worth surfacing). It requires a privileged ACTION step (a mutating method on
// a deeper/instance template) and a cross-step or cross-principal boundary that looks
// broken. Generic methodology only.
func (f *chainFamily) hypothesis() (string, int) {
	// Identify the create/submit step (mutating on the shallowest / collection
	// template) and the privileged action step(s) (mutating on a deeper instance
	// template -- an id-bearing or verb-suffixed sibling).
	var createStep *triageRoute
	var actionSteps []*triageRoute
	minDepth := 1 << 30
	for _, r := range f.routes {
		if d := tmplDepth(r.tmpl); d < minDepth {
			minDepth = d
		}
	}
	for _, r := range f.routes {
		if !r.hasMutatingMethod() {
			continue
		}
		if tmplDepth(r.tmpl) == minDepth && createStep == nil {
			createStep = r
		} else {
			actionSteps = append(actionSteps, r)
		}
	}
	// A chain needs at least one privileged action step beyond the collection step.
	if len(actionSteps) == 0 {
		return "", 0
	}

	// Pick the most interesting action step and classify the broken boundary.
	type picked struct {
		step  *triageRoute
		kind  int // 3=anon-mutate, 2=cross-principal-divergence, 1=same-principal-SoD
		extra string
		score int
	}
	best := picked{}
	for _, a := range actionSteps {
		okM := a.mutatingOKPrincipals()
		refused := a.refusedPrincipals()
		// (3) anon can drive a privileged mutating action step -> missing-auth chain.
		if okM["anon"] {
			if best.kind < 3 {
				best = picked{a, 3, "anon reached the mutating action step", 110}
			}
			continue
		}
		// (2) cross-principal divergence ON the action step: one principal mutates,
		// a different observed principal is refused -> horizontal/vertical chain.
		var winner, loser string
		for w := range okM {
			for l := range refused {
				if w != l {
					winner, loser = w, l
				}
			}
		}
		if winner != "" && loser != "" {
			if best.kind < 2 {
				best = picked{a, 2, fmt.Sprintf("%s drives the action step where %s is refused", winner, loser), 90}
			}
			continue
		}
		// (1) segregation-of-duties: the SAME principal that can create/submit can
		// also drive the privileged action step (self-approval / no maker-checker).
		if createStep != nil && len(okM) > 0 {
			createOK := createStep.okPrincipals()
			for p := range okM {
				if p != "anon" && createOK[p] {
					if best.kind < 1 {
						best = picked{a, 1, fmt.Sprintf("%s performs BOTH the create/submit step and the privileged action step", p), 60}
					}
					break
				}
			}
		}
	}
	if best.step == nil {
		return "", 0
	}

	// Render the family's step list with matrices (bounded).
	var steps []string
	for _, r := range f.routes {
		ms := make([]string, 0, len(r.methods))
		for m := range r.methods {
			ms = append(ms, m)
		}
		sort.Strings(ms)
		steps = append(steps, r.tmpl+" "+r.matrixString(ms))
		if len(steps) >= 6 {
			break
		}
	}
	createLabel := "(collection/create step)"
	if createStep != nil {
		createLabel = createStep.tmpl
	}
	var kindName string
	switch best.kind {
	case 3:
		kindName = "MISSING-AUTH WORKFLOW (anonymous privileged transition)"
	case 2:
		kindName = "BROKEN WORKFLOW BOUNDARY (cross-principal)"
	case 1:
		kindName = "SEGREGATION-OF-DUTIES / SELF-APPROVAL"
	}
	line := fmt.Sprintf("家族 %s：steps=[%s] >> %s — 多步业务逻辑链：create/submit=%s，privileged-action=%s；%s。"+
		"派一条【多步意图】：用你新建的低权限身份先走 create/submit，再尝试驱动特权动作步（approve/finalize/pay/transition 之类），"+
		"并带一个【本应被拒】的对照身份走同一动作步。只有当对照被拒、而低权链成功并被 oracle/replay 反向对照确认，才算 confirmed。",
		f.base, strings.Join(steps, " | "), kindName, createLabel, best.step.tmpl, best.extra)
	return line, best.score
}

// renderChainTriage mines the traffic DB for resource-family multi-step chain
// hypotheses and renders them as a generic planner-prompt block. Returns "" when the
// DB is nil or no family carries a chain signal.
func renderChainTriage(tdb *sql.DB) string {
	routes := mineRoutes(tdb)
	if routes == nil {
		return ""
	}
	type scored struct {
		line  string
		score int
	}
	var out []scored
	for _, f := range chainFamilies(routes) {
		if line, score := f.hypothesis(); score > 0 {
			out = append(out, scored{line, score})
		}
	}
	if len(out) == 0 {
		return ""
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].score > out[j].score })
	if len(out) > chainMaxFamilies {
		out = out[:chainMaxFamilies]
	}
	var b strings.Builder
	b.WriteString("\n\n【多主体/多步利用链分诊 / multi-principal business-logic CHAIN triage（取自已捕获流量；principal 为匿名化会话标签 anon/p1/p2…，非真实凭据；这是线索不是真相）】：\n")
	b.WriteString("下面每一项是一个【资源家族】里被观察到的多步结构（创建/提交步 + 特权动作步）与其疑似被破坏的授权边界。tier-5 类漏洞（职责分离失效 / 审批绕过 / 工作流状态跳步 / 混淆代理）藏在这些步骤之间的接缝里。按下面的链路派【多步意图】去证，务必新建身份并带【应被拒】对照；oracle/replay 仍对每个 finding 强制反向对照。已证实的链路跳过。\n")
	for _, s := range out {
		b.WriteString("- ")
		b.WriteString(s.line)
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}
