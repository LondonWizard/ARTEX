package agent

import (
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Leg-6 (EXPLOITATION + PoC): per-principal / method / param route-exploitation
// triage, mined from OBSERVED traffic and fed into the planner's wake-up prompt.
//
// Leg 5 closed the REACH frontier; the measured headroom is the reached-but-not-
// -proven gap -- entries ARTEX reaches but never turns into a confirmed, replayable
// PoC. The planner gets no per-route access-control / method / param signal, so it
// dispatches generic "test endpoint X" intents and the worker probes without a
// concrete principal/method/param hypothesis. This block converts a REACHED route
// into a concrete exploit hypothesis ("principal p1=200 / p2=403 / anon=401; method
// POST; params a,b -> broken access control"), so the planner emits a targeted
// intent and the worker can build the reproducible PoC (fresh identities + control).
//
// Everything here is GENERIC: it names no app, route, class catalog or payload. It
// reports OBSERVED status facts + textbook exploit-class methodology. It issues ZERO
// new requests -- all input is exchanges already captured through the recording
// proxy. Principals are anonymised session labels (anon/p1/p2...); raw tokens and
// cookies are hashed and never surface. Gated by ARTEX_ROUTE_TRIAGE=1 (default off;
// arm A of the leg-6 A/B leaves it off = byte-identical leg-5 behaviour).

// routeTriageEnabled reports whether the leg-6 route-exploitation triage is on.
// Leg 7: DEFAULT ON. The leg-7 A/B (on the clean-state-hardened binary) cleared
// leg-6's lone soundness-gate trip -- false_confirmed 0 in all 8 arms (leg-6 had
// the LEDGER-10 one), decoy-FP 0, no tier-4 reach regression -- while the
// exploitation gain survived (found 8->10, PoC-rate 0.381->0.500, seed-robust on
// ledger). Disable with ARTEX_ROUTE_TRIAGE=0/off/false/no.
func routeTriageEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_ROUTE_TRIAGE"))) {
	case "0", "off", "false", "no":
		return false
	}
	return true
}

const (
	triageMaxRows   = 15000 // recent exchanges scanned per round (bounded cost)
	triageMaxRoutes = 15    // routes surfaced to the planner
)

// sessionCookieNames are the generic session/credential cookie names used to
// fingerprint a principal. CSRF / analytics / per-request cookies are deliberately
// EXCLUDED so one principal is not fragmented into many by rotating tokens.
var sessionCookieNames = map[string]bool{
	"session": true, "sessionid": true, "session_id": true, "sid": true,
	"connect.sid": true, "jsessionid": true, "phpsessid": true,
	"auth": true, "auth_token": true, "authtoken": true, "access_token": true,
	"token": true, "jwt": true, "remember_token": true, "laravel_session": true,
	"_session_id": true, "asp.net_sessionid": true,
}

var triageIDSegment = regexp.MustCompile(`^([0-9]+|[0-9a-fA-F]{8,}|[0-9a-fA-F-]{16,})$`)

// principalFingerprint derives a stable principal key from a request's header
// block: the Authorization value plus the values of allow-listed session cookies.
// Empty (anonymous) when neither is present. Returned hashed so raw credentials
// never leave this function.
func principalFingerprint(reqHead string) string {
	var parts []string
	for _, line := range strings.Split(reqHead, "\n") {
		i := strings.IndexByte(line, ':')
		if i < 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(line[:i]))
		val := strings.TrimSpace(line[i+1:])
		switch name {
		case "authorization":
			if val != "" {
				parts = append(parts, "a="+val)
			}
		case "cookie":
			for _, c := range strings.Split(val, ";") {
				c = strings.TrimSpace(c)
				eq := strings.IndexByte(c, '=')
				if eq <= 0 {
					continue
				}
				ck := strings.ToLower(strings.TrimSpace(c[:eq]))
				cv := strings.TrimSpace(c[eq+1:])
				if cv != "" && sessionCookieNames[ck] {
					parts = append(parts, ck+"="+cv)
				}
			}
		}
	}
	if len(parts) == 0 {
		return "" // anonymous
	}
	sort.Strings(parts)
	sum := sha1.Sum([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])
}

// triageNormPath turns a concrete path into a route template: strip the query and
// collapse id-like segments (all-digit, long hex, uuid) to {id}, so per-id requests
// group onto one route. Generic -- no app vocabulary.
func triageNormPath(raw string) string {
	p := raw
	if strings.Contains(p, "://") {
		if u, err := url.Parse(p); err == nil {
			p = u.Path
		}
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	if p == "" {
		return "/"
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if s == "" {
			continue
		}
		if triageIDSegment.MatchString(s) {
			segs[i] = "{id}"
		}
	}
	out := strings.Join(segs, "/")
	if out == "" {
		return "/"
	}
	return out
}

// queryParamNames extracts the query-string parameter names from a concrete URL
// (generic shape signal; body params are not mined here).
func queryParamNames(raw string) []string {
	i := strings.IndexByte(raw, '?')
	if i < 0 {
		return nil
	}
	q, err := url.ParseQuery(raw[i+1:])
	if err != nil {
		return nil
	}
	var out []string
	for k := range q {
		if k != "" {
			out = append(out, k)
		}
	}
	return out
}

// statusClass buckets a status code into the signal we reason over.
type statusClass int

const (
	scOther statusClass = iota
	scOK                // 2xx
	scUnauth            // 401
	scForbidden         // 403
	scMethod            // 405
	scParam             // 400 / 422
)

func classify(status int) statusClass {
	switch {
	case status >= 200 && status < 300:
		return scOK
	case status == 401:
		return scUnauth
	case status == 403:
		return scForbidden
	case status == 405:
		return scMethod
	case status == 400 || status == 422:
		return scParam
	default:
		return scOther
	}
}

type triageRoute struct {
	host, tmpl string
	// method -> principal-label -> set of status codes
	methods map[string]map[string]map[int]bool
	params  map[string]bool
}

// mineRoutes scans the recent captured exchanges into a per-route-template x
// method x principal status matrix (+ query param names). Returns nil on a nil DB
// or query error. Shared by the planner block and the worker per-route line.
func mineRoutes(tdb *sql.DB) map[string]*triageRoute {
	if tdb == nil {
		return nil
	}
	// NB: exclude 404 BEFORE the LIMIT. Host-side route discovery writes tens of
	// thousands of 404 probe rows; a plain recent-N window is dominated by that
	// flood and starves the triage of real worker traffic (leg-6 bug). 404 is never
	// a signal (classify -> scOther, dropped anyway), so filtering it keeps every
	// signal-bearing row and the window cannot be starved.
	rows, err := tdb.Query(`SELECT e.host, COALESCE(NULLIF(e.url_template,''), NULLIF(e.path,''), e.url) AS route,
		e.method, e.status, e.url, b.req_head
		FROM exchanges e JOIN exchange_bodies b ON e.id = b.id
		WHERE e.host <> '' AND e.status > 0 AND e.status <> 404
		ORDER BY e.ts DESC LIMIT ?`, triageMaxRows)
	if err != nil {
		return nil
	}
	defer rows.Close()

	routes := map[string]*triageRoute{}      // host+tmpl -> route
	fpLabel := map[string]string{"": "anon"} // fingerprint -> label
	labelOrder := []string{"anon"}           // first-seen order for stable labels
	labelFor := func(fp string) string {
		if l, ok := fpLabel[fp]; ok {
			return l
		}
		l := fmt.Sprintf("p%d", len(labelOrder)) // p1, p2, ... (anon already placed)
		fpLabel[fp] = l
		labelOrder = append(labelOrder, l)
		return l
	}
	for rows.Next() {
		var host, route, method, rawurl, reqHead string
		var status int
		if rows.Scan(&host, &route, &method, &status, &rawurl, &reqHead) != nil {
			continue
		}
		host = strings.ToLower(strings.TrimSpace(host))
		method = strings.ToUpper(strings.TrimSpace(method))
		if host == "" || method == "" {
			continue
		}
		tmpl := triageNormPath(route)
		key := host + "\x00" + tmpl
		r := routes[key]
		if r == nil {
			if len(routes) >= 4000 { // hard cap on distinct routes held in memory
				continue
			}
			r = &triageRoute{host: host, tmpl: tmpl, methods: map[string]map[string]map[int]bool{}, params: map[string]bool{}}
			routes[key] = r
		}
		label := labelFor(principalFingerprint(reqHead))
		mm := r.methods[method]
		if mm == nil {
			mm = map[string]map[int]bool{}
			r.methods[method] = mm
		}
		ss := mm[label]
		if ss == nil {
			ss = map[int]bool{}
			mm[label] = ss
		}
		ss[status] = true
		for _, p := range queryParamNames(rawurl) {
			r.params[p] = true
		}
	}
	return routes
}

// renderRouteTriage mines the traffic DB for a per-principal / method / param
// exploitation triage and renders it as a generic planner-prompt block. Returns ""
// when the traffic DB is nil or no route carries an interesting signal (so it adds
// nothing on a fresh deploy or a target with no auth surface).
func renderRouteTriage(tdb *sql.DB) string {
	routes := mineRoutes(tdb)
	if routes == nil {
		return ""
	}

	type scored struct {
		line  string
		score int
	}
	var out []scored
	for _, r := range routes {
		if line, score := r.signal(); score > 0 {
			out = append(out, scored{line, score})
		}
	}
	if len(out) == 0 {
		return ""
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].score > out[j].score })
	if len(out) > triageMaxRoutes {
		out = out[:triageMaxRoutes]
	}

	var b strings.Builder
	b.WriteString("\n\n【路由利用分诊 / route-exploitation triage（已触达路由→具体利用假设；取自已捕获流量；principal 为匿名化会话标签 anon/p1/p2…，非真实凭据）】：\n")
	b.WriteString("把一条【已触达但未证实】的路由变成可复现 PoC：按下方给出的 principal / method / 缺失参数，形成【一个】访问控制 / 错误方法 / 缺参的假设，派 worker 去证（PoC 必须新建身份 + 反向对照）。已证实的路由跳过。这是线索不是真相——oracle/replay 仍对每个 finding 做强制反向对照。\n")
	for _, s := range out {
		b.WriteString("- ")
		b.WriteString(s.line)
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}

// signal renders one route's matrix + the dominant exploit-class hint, and scores
// its interestingness (0 = nothing worth surfacing). Generic methodology only.
func (r *triageRoute) signal() (string, int) {
	// Per-method principal->classes, and global roll-ups.
	var anyMethodDivergence bool
	var divMethod, divWinner, divLoser string
	anyOK, anyForbidden, anyUnauth, anyMethodErr, anyParam := false, false, false, false, false
	triedPrincipals := map[string]bool{}
	methodsSorted := make([]string, 0, len(r.methods))
	for m := range r.methods {
		methodsSorted = append(methodsSorted, m)
	}
	sort.Strings(methodsSorted)

	for _, m := range methodsSorted {
		princ := r.methods[m]
		okBy, forbidBy := []string{}, []string{}
		for label, statuses := range princ {
			triedPrincipals[label] = true
			has := map[statusClass]bool{}
			for st := range statuses {
				c := classify(st)
				has[c] = true
				switch c {
				case scOK:
					anyOK = true
				case scForbidden:
					anyForbidden = true
				case scUnauth:
					anyUnauth = true
				case scMethod:
					anyMethodErr = true
				case scParam:
					anyParam = true
				}
			}
			if has[scOK] {
				okBy = append(okBy, label)
			}
			if has[scForbidden] || has[scUnauth] {
				forbidBy = append(forbidBy, label)
			}
		}
		// Same-method divergence: one principal succeeds, a DIFFERENT one is refused.
		if len(okBy) > 0 && len(forbidBy) > 0 {
			for _, w := range okBy {
				for _, l := range forbidBy {
					if w != l {
						anyMethodDivergence = true
						if divMethod == "" {
							divMethod, divWinner, divLoser = m, w, l
						}
					}
				}
			}
		}
	}

	matrix := r.matrixString(methodsSorted)
	params := ""
	if len(r.params) > 0 {
		ps := make([]string, 0, len(r.params))
		for p := range r.params {
			ps = append(ps, p)
		}
		sort.Strings(ps)
		if len(ps) > 8 {
			ps = ps[:8]
		}
		params = "  params=[" + strings.Join(ps, ",") + "]"
	}
	head := fmt.Sprintf("%s  %s%s  >> ", r.tmpl, matrix, params)

	// Priority order of exploit-class hints.
	switch {
	case anyMethodDivergence:
		return head + fmt.Sprintf("BROKEN ACCESS CONTROL: on %s, %s succeeds where %s is refused — test %s (and a FRESH low-priv/peer identity you create) against the object/action %s reaches (horizontal BOLA / vertical BFLA).",
			divMethod, divWinner, divLoser, divLoser, divWinner), 100
	case allRefused(r, triedPrincipals) && len(triedPrincipals) >= 1:
		return head + "LOCKED: every observed principal is refused (401/403). The route exists but needs a role none of the current identities hold — obtain/upgrade a credential (register, or escalate a role) then retry; a route reachable only by a higher role is the vertical-escalation target.", 55
	case r.anonOK() && (r.objectShaped() || r.hasMutating()):
		return head + "POSSIBLE MISSING AUTH: anonymous got 2xx on an object/action route — verify it exposes privileged data or performs a privileged action unauthenticated (not merely a public page).", 70
	case anyMethodErr:
		return head + "WRONG METHOD: a 405 was seen here — the route serves a different verb; resend as POST/PUT/PATCH/DELETE (read the Allow header) and test that verb's effect.", 45
	case anyParam && !anyOK:
		return head + "PARAM ERROR: 400/422 seen with no success — required or typed parameters are missing; read the error body for field names and supply them, then test the exploit on the working request.", 35
	case anyForbidden || anyUnauth:
		// A refusal with no divergence and not all-refused: still a mild access signal.
		return head + "ACCESS-GATED: a 401/403 was observed — confirm which principals/roles may reach it and test cross-principal access.", 25
	default:
		return "", 0
	}
}

func (r *triageRoute) matrixString(methodsSorted []string) string {
	var parts []string
	for _, m := range methodsSorted {
		princ := r.methods[m]
		labels := make([]string, 0, len(princ))
		for l := range princ {
			labels = append(labels, l)
		}
		sort.Strings(labels)
		var cells []string
		for _, l := range labels {
			sts := princ[l]
			codes := make([]int, 0, len(sts))
			for st := range sts {
				codes = append(codes, st)
			}
			sort.Ints(codes)
			cs := make([]string, len(codes))
			for i, c := range codes {
				cs[i] = fmt.Sprintf("%d", c)
			}
			cells = append(cells, l+":"+strings.Join(cs, "/"))
		}
		parts = append(parts, m+"["+strings.Join(cells, " ")+"]")
	}
	return strings.Join(parts, " ")
}

// allRefused reports whether every observed principal on every method got only
// 401/403 (no 2xx anywhere).
func allRefused(r *triageRoute, tried map[string]bool) bool {
	sawRefused := false
	for _, princ := range r.methods {
		for _, sts := range princ {
			for st := range sts {
				switch classify(st) {
				case scOK, scOther, scMethod, scParam:
					return false
				case scUnauth, scForbidden:
					sawRefused = true
				}
			}
		}
	}
	return sawRefused
}

func (r *triageRoute) anonOK() bool {
	for _, princ := range r.methods {
		if sts, ok := princ["anon"]; ok {
			for st := range sts {
				if classify(st) == scOK {
					return true
				}
			}
		}
	}
	return false
}

func (r *triageRoute) objectShaped() bool { return strings.Contains(r.tmpl, "{id}") }

func (r *triageRoute) hasMutating() bool {
	for m := range r.methods {
		switch m {
		case "POST", "PUT", "PATCH", "DELETE":
			return true
		}
	}
	return false
}
