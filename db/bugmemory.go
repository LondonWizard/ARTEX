package db

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"strconv"
	"strings"
)

// Bug memory turns confirmed findings into durable, CROSS-target EXPLOIT
// PRIMITIVES and remembers how primitives chain into higher-impact bugs. The
// planner consults it when planning a new target so prior bugs feed new chains.
// See schema.sql (bug_memory_primitives / _edges / _chains).

// Primitive is one reusable exploit primitive, aggregated across every target it
// has been seen on (times_seen). It is what the planner recalls.
type Primitive struct {
	ID            int64    `json:"id,string"`
	Kind          string   `json:"kind"`
	Title         string   `json:"title"`
	VulnClass     string   `json:"vulnclass,omitempty"`
	Severity      string   `json:"severity,omitempty"`
	Tech          string   `json:"tech,omitempty"`
	TimesSeen     int      `json:"times_seen"`
	ChainsInto    []string `json:"chains_into,omitempty"`
	LastSeen      string   `json:"last_seen,omitempty"`
	SourceFinding int64    `json:"source_finding_id,string,omitempty"`
	// Fingerprint is the stable kind+tech id used to join the corroboration grade.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Confirmation is the oracle corroboration grade (design S2.7):
	// unknown | likely | confirmed. Only "confirmed" (an oracle receipt) may
	// satisfy a chain prerequisite; "likely" primitives only propose candidates.
	Confirmation string `json:"confirmation,omitempty"`
}

// ChainSuggestion is a known "primitive X unlocks higher-impact Y" edge.
type ChainSuggestion struct {
	FromKind  string `json:"from_kind"`
	ToKind    string `json:"to_kind"`
	Rationale string `json:"rationale"`
	Weight    int    `json:"weight"`
}

// BugMemoryRecall is what the planner/worker gets back from a recall: the
// relevant primitives plus the chain steps they unlock.
type BugMemoryRecall struct {
	Primitives []Primitive       `json:"primitives"`
	Chains     []ChainSuggestion `json:"chains"`
}

// primitiveKinds maps keyword signals (found in a finding's vulnclass/name/
// summary) to a normalized primitive kind. Order matters: more specific first.
var primitiveKindSignals = []struct {
	kind     string
	keywords []string
}{
	{"rce", []string{"remote code execution", "rce", "command injection", "code execution", "deserialization"}},
	{"ssti", []string{"ssti", "template injection"}},
	{"sqli", []string{"sql injection", "sqli"}},
	{"ssrf", []string{"ssrf", "server-side request forgery", "server side request forgery"}},
	{"xss", []string{"xss", "cross-site scripting", "cross site scripting"}},
	{"open_redirect", []string{"open redirect", "open-redirect", "unvalidated redirect"}},
	{"subdomain_takeover", []string{"subdomain takeover", "dangling dns", "takeover"}},
	{"idor", []string{"idor", "insecure direct object", "bola", "broken object level"}},
	{"auth_gap", []string{"missing authorization", "missing authentication", "broken access control", "auth bypass", "authentication bypass", "authorization bypass", "no rls", "missing rls", "row level security", "improper access"}},
	{"token_theft", []string{"token leak", "token theft", "session token", "oauth token", "reset token", "jwt"}},
	{"account_takeover", []string{"account takeover", "ato", "password reset"}},
	{"leaked_key", []string{"api key", "leaked key", "secret key", "access key", "private key", "credential leak", "hardcoded credential", "service_role", "service role key"}},
	{"secret", []string{"secret", "exposed .env", "exposed env", "hardcoded secret", "exposed credential"}},
	{"data_exfil", []string{"data exposure", "data leak", "pii", "information disclosure", "bulk data"}},
	{"credential", []string{"password", "credential"}},
}

// techSignals maps keywords to an associated technology/provider so primitives
// aggregate by provider (e.g. all Supabase leaked_key findings share a row).
var techSignals = []string{
	"supabase", "firebase", "firestore", "convex", "instantdb", "postgrest",
	"jwt", "oauth", "saml", "s3", "gcs", "azure blob", "cloudflare", "vercel",
	"nextjs", "next.js", "graphql", "nginx", "apache", "wordpress", "laravel",
	"django", "rails", "spring", "express", "mongodb", "redis", "elasticsearch",
	"kubernetes", "docker", "jenkins", "gitlab", "stripe", "twilio", "sendgrid",
}

// ClassifyPrimitive reduces a finding to (kind, tech). Deterministic and cheap.
func ClassifyPrimitive(vulnclass, name, summary string) (kind, tech string) {
	hay := strings.ToLower(strings.Join([]string{vulnclass, name, summary}, " \n "))
	kind = "misc"
	for _, sig := range primitiveKindSignals {
		for _, kw := range sig.keywords {
			if strings.Contains(hay, kw) {
				kind = sig.kind
				break
			}
		}
		if kind != "misc" {
			break
		}
	}
	for _, t := range techSignals {
		if strings.Contains(hay, t) {
			tech = t
			break
		}
	}
	return kind, tech
}

func primitiveFingerprint(kind, tech, vulnclass string) string {
	sig := tech
	if sig == "" {
		sig = strings.ToLower(strings.TrimSpace(vulnclass))
	}
	sum := sha256.Sum256([]byte(kind + "|" + sig))
	return hex.EncodeToString(sum[:8])
}

const bmTimeExpr = `(strftime('%Y-%m-%d %H:%M:%f','now') || '000000+00:00')`

// recordPrimitiveFromFinding upserts a bug-memory primitive for a finding. It is
// best-effort: bug memory is a secondary index, so an error here must never fail
// the finding write. Aggregates by fingerprint (kind+tech), bumping times_seen so
// a recurring class is remembered across targets.
func (d *DB) recordPrimitiveFromFinding(in RecordFindingInput, findingID int64) {
	kind, tech := ClassifyPrimitive(in.VulnClass, in.Name, in.Summary)
	fp := primitiveFingerprint(kind, tech, in.VulnClass)
	title := strings.TrimSpace(in.Name)
	if title == "" {
		title = strings.TrimSpace(in.Summary)
	}
	title = truncate(title, 200)
	detail, _ := json.Marshal(map[string]any{
		"example_summary": truncate(in.Summary, 500),
		"vulnclass":       in.VulnClass,
	})
	var companyID any
	if cid := d.companyForTask(in.TaskID); cid > 0 {
		companyID = cid
	}
	var assetID any
	if len(in.AssetIDs) > 0 {
		assetID = in.AssetIDs[0]
	}
	_, err := d.Exec(`
INSERT INTO bug_memory_primitives(kind,fingerprint,title,detail,vulnclass,severity,tech,company_id,asset_id,source_finding_id,source_task_id,times_seen,first_seen,last_seen)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,1,`+bmTimeExpr+`,`+bmTimeExpr+`)
ON CONFLICT(fingerprint) DO UPDATE SET
  times_seen = bug_memory_primitives.times_seen + 1,
  last_seen  = `+bmTimeExpr+`,
  severity   = CASE WHEN bug_memory_primitives.severity='' THEN EXCLUDED.severity ELSE bug_memory_primitives.severity END,
  title      = CASE WHEN bug_memory_primitives.title='' THEN EXCLUDED.title ELSE bug_memory_primitives.title END`,
		kind, fp, title, string(detail), in.VulnClass, in.Severity, tech, companyID, assetID, nullableFinding(findingID), in.TaskID)
	if err != nil {
		log.Printf("[bugmemory] record primitive (finding %d, kind %s): %v", findingID, kind, err)
		return
	}
	// Write-time origin binding (design S2.7): a finding-derived primitive is
	// "likely", never "confirmed". Only an oracle receipt (RecordOracleVerdict)
	// can elevate it, so an injected/poisoned "confirmed" claim cannot satisfy a
	// chain prerequisite. Best-effort; never fails the finding write.
	if e := d.MarkPrimitiveLikely(fp, "finding"); e != nil {
		log.Printf("[bugmemory] mark primitive likely (finding %d): %v", findingID, e)
	}
}

func nullableFinding(id int64) any {
	if id <= 0 {
		return nil
	}
	return id
}

// companyForTask resolves a task's company id (0 if none/unknown). Best-effort.
func (d *DB) companyForTask(taskID int64) int64 {
	if taskID <= 0 {
		return 0
	}
	var cid int64
	// A task's company is whichever company owns an asset in the task's scope;
	// take the first task_scope company binding if present.
	_ = d.QueryRow(`SELECT company_id FROM task_scope WHERE task_id=$1 AND company_id IS NOT NULL LIMIT 1`, taskID).Scan(&cid)
	return cid
}

// Recall returns the most relevant primitives plus the chains they unlock. When
// kind/tech are given they filter; otherwise the most-recurring active primitives
// are returned. companyID, when >0, boosts same-company primitives to the top.
func (d *DB) Recall(kind, tech string, companyID int64, limit int) (BugMemoryRecall, error) {
	if limit <= 0 || limit > 50 {
		limit = 12
	}
	q := `SELECT id,kind,title,vulnclass,severity,tech,times_seen,last_seen,COALESCE(source_finding_id,0),fingerprint,
  COALESCE((SELECT grade FROM bug_memory_confirmations c WHERE c.primitive_fingerprint=bug_memory_primitives.fingerprint),'unknown')
FROM bug_memory_primitives WHERE status='active'`
	var args []any
	n := 0
	add := func(v any) string { n++; args = append(args, v); return "$" + strconv.Itoa(n) }
	if kind != "" {
		q += ` AND kind=` + add(strings.ToLower(strings.TrimSpace(kind)))
	}
	if tech != "" {
		q += ` AND tech=` + add(strings.ToLower(strings.TrimSpace(tech)))
	}
	// same-company first, then most-seen, then most-recent.
	if companyID > 0 {
		q += ` ORDER BY (company_id=` + add(companyID) + `) DESC, times_seen DESC, last_seen DESC LIMIT ` + add(limit)
	} else {
		q += ` ORDER BY times_seen DESC, last_seen DESC LIMIT ` + add(limit)
	}
	rows, err := d.Query(q, args...)
	if err != nil {
		return BugMemoryRecall{}, err
	}
	var out BugMemoryRecall
	kinds := map[string]bool{}
	for rows.Next() {
		var p Primitive
		if err := rows.Scan(&p.ID, &p.Kind, &p.Title, &p.VulnClass, &p.Severity, &p.Tech, &p.TimesSeen, &p.LastSeen, &p.SourceFinding, &p.Fingerprint, &p.Confirmation); err != nil {
			rows.Close()
			return out, err
		}
		kinds[p.Kind] = true
		out.Primitives = append(out.Primitives, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}
	// attach the chain steps each recalled kind unlocks.
	var ks []string
	for k := range kinds {
		ks = append(ks, k)
	}
	chains, cerr := d.SuggestChains(ks)
	if cerr != nil {
		return out, cerr
	}
	out.Chains = chains
	// annotate each primitive with the kinds it chains into (from the edges).
	into := map[string][]string{}
	for _, c := range chains {
		into[c.FromKind] = append(into[c.FromKind], c.ToKind)
	}
	for i := range out.Primitives {
		out.Primitives[i].ChainsInto = into[out.Primitives[i].Kind]
	}
	return out, nil
}

// SuggestChains returns the outgoing chain edges for a set of primitive kinds.
func (d *DB) SuggestChains(kinds []string) ([]ChainSuggestion, error) {
	if len(kinds) == 0 {
		return nil, nil
	}
	var ph []string
	var args []any
	for i, k := range kinds {
		ph = append(ph, "$"+strconv.Itoa(i+1))
		args = append(args, strings.ToLower(strings.TrimSpace(k)))
	}
	rows, err := d.Query(`SELECT from_kind,to_kind,rationale,weight FROM bug_memory_edges
WHERE from_kind IN (`+strings.Join(ph, ",")+`) ORDER BY weight DESC, from_kind`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChainSuggestion
	for rows.Next() {
		var c ChainSuggestion
		if err := rows.Scan(&c.FromKind, &c.ToKind, &c.Rationale, &c.Weight); err != nil {
			return out, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RecordChain records a realized exploit chain (old primitives -> new finding).
func (d *DB) RecordChain(name string, steps any, sourceFindingIDs []int64, resultFindingID, taskID, companyID int64) error {
	st, _ := json.Marshal(steps)
	src, _ := json.Marshal(sourceFindingIDs)
	_, err := d.Exec(`INSERT INTO bug_memory_chains(name,steps,source_finding_ids,result_finding_id,task_id,company_id,created_at)
VALUES($1,$2,$3,$4,$5,$6,`+bmTimeExpr+`)`,
		name, string(st), string(src), nullableFinding(resultFindingID), taskID, nullableCompany(companyID))
	return err
}

func nullableCompany(id int64) any {
	if id <= 0 {
		return nil
	}
	return id
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// ---- ExplorationStore wrappers (so the agent package, which only holds an
// *ExplorationStore, can reach bug memory without a raw *DB handle) ----

// RecallBugMemory recalls primitives + chains for this task's company context.
func (s *ExplorationStore) RecallBugMemory(kind, tech string, limit int) (BugMemoryRecall, error) {
	return s.db.Recall(kind, tech, s.companyID(), limit)
}

// companyID resolves the company owning this exploration's task (0 if unknown).
func (s *ExplorationStore) companyID() int64 {
	var taskID int64
	_ = s.db.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1`, s.expID).Scan(&taskID)
	return s.db.companyForTask(taskID)
}

// RecordExploitChain records a realized chain from this exploration.
func (s *ExplorationStore) RecordExploitChain(name string, steps any, sourceFindingIDs []int64, resultFindingID, taskID int64) error {
	return s.db.RecordChain(name, steps, sourceFindingIDs, resultFindingID, taskID, s.companyID())
}
