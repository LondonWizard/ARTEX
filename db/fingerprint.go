package db

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// U8 + U9: what happens after a finding row exists, on EVERY recording path
// (the evidence store and the legacy path). Before this, the bug-memory hook
// only ran on the legacy path, which production never takes -> 0 primitives.

var (
	firstURL   = regexp.MustCompile(`https?://[^\s"'<>\x60)]+`)
	segNumeric = regexp.MustCompile(`^[0-9]+$`)
	segUUID    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	segHexish  = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	segToken   = regexp.MustCompile(`^[A-Za-z0-9_-]{24,}$`)
	segEmail   = regexp.MustCompile(`^[^@/]+@[^@/]+$`)
)

// RouteTemplate normalises a URL to host + templated path + sorted query keys:
// https://api.x.com/v1/invoices/123?x=1&a=2 -> api.x.com/v1/invoices/{id}?a&x
func RouteTemplate(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	var segs []string
	for _, s := range strings.Split(strings.Trim(u.EscapedPath(), "/"), "/") {
		switch {
		case s == "":
			continue
		case segNumeric.MatchString(s), segUUID.MatchString(s), segHexish.MatchString(s), segToken.MatchString(s), segEmail.MatchString(s):
			segs = append(segs, "{id}")
		default:
			segs = append(segs, strings.ToLower(s))
		}
	}
	keys := make([]string, 0, len(u.Query()))
	for k := range u.Query() {
		keys = append(keys, strings.ToLower(k))
	}
	sort.Strings(keys)
	out := host + "/" + strings.Join(segs, "/")
	if len(keys) > 0 {
		out += "?" + strings.Join(keys, "&")
	}
	return out
}

// VulnClassNormalizer folds a raw vulnclass label to a canonical family key
// before it is fingerprinted. The model emits the class in any language or
// spelling (leg 3: labels came out in Chinese and varied per finding), so the
// SAME bug on the SAME route was fingerprinted differently and never deduped.
// The agent package wires this to its hot-loaded standard-file folder at init
// (agent.SrcFoldVulnClass); db must not import agent (cycle), so the default is
// the identity -- db-only callers and the scorer keep the raw behaviour.
var VulnClassNormalizer = func(s string) string { return s }

// FindingFingerprint = sha256(route template | vulnerability family)[:16].
// Same route + same class from the same task = the same bug reported again.
func FindingFingerprint(route, vulnclass string) string {
	if route == "" {
		return ""
	}
	fam := strings.ToLower(strings.TrimSpace(VulnClassNormalizer(vulnclass)))
	sum := sha256.Sum256([]byte(route + "|" + fam))
	return hex.EncodeToString(sum[:])[:16]
}

// routeForFinding picks the most specific URL available: the first proof
// snapshot, else any snapshot, else the first URL in the evidence text.
func routeForFinding(in RecordFindingInput, prepared []PreparedTrafficEvidence) string {
	for _, p := range prepared {
		if p.Ref.Role == "proof" && p.Snapshot.URL != "" {
			return RouteTemplate(p.Snapshot.URL)
		}
	}
	for _, p := range prepared {
		if p.Snapshot.URL != "" {
			return RouteTemplate(p.Snapshot.URL)
		}
	}
	for _, txt := range []string{in.Evidence, in.Summary, in.Description} {
		if m := firstURL.FindString(txt); m != "" {
			return RouteTemplate(m)
		}
	}
	return ""
}

// AfterFindingRecorded runs the best-effort post-write hooks: bug-memory
// primitive (U9) and fingerprint dedupe (U8). A duplicate is marked
// status=duplicate and the canonical id is returned. Never fails the write.
func (d *DB) AfterFindingRecorded(in RecordFindingInput, prepared []PreparedTrafficEvidence, findingID int64) (duplicateOf int64) {
	if findingID <= 0 {
		return 0
	}
	d.recordPrimitiveFromFinding(in, findingID)
	route := routeForFinding(in, prepared)
	fp := FindingFingerprint(route, in.VulnClass)
	if fp == "" {
		return 0
	}
	var canonical int64
	err := d.QueryRow(`SELECT ff.canonical_id FROM finding_fingerprints ff JOIN findings f ON f.id=ff.finding_id
WHERE ff.fingerprint=$1 AND f.task_id=$2 AND f.id<>$3 AND f.status NOT IN ('false_positive','ignored') ORDER BY ff.finding_id LIMIT 1`,
		fp, in.TaskID, findingID).Scan(&canonical)
	if err != nil {
		canonical = 0
	}
	cid := findingID
	if canonical > 0 {
		cid = canonical
	}
	if _, err := d.Exec(`INSERT OR REPLACE INTO finding_fingerprints(finding_id,fingerprint,canonical_id,route) VALUES($1,$2,$3,$4)`, findingID, fp, cid, route); err != nil {
		log.Printf("[dedupe] fingerprint write failed finding=%d: %v", findingID, err)
		return 0
	}
	if canonical > 0 {
		if _, err := d.Exec(`UPDATE findings SET status=$2 WHERE id=$1 AND status='pending'`, findingID, FindingDuplicate); err != nil {
			log.Printf("[dedupe] mark duplicate failed finding=%d: %v", findingID, err)
		}
		return canonical
	}
	return 0
}
