// Command artex-export writes the triage pack (U7 + U10): one directory per
// reportable finding whose reproduction section is RENDERED FROM THE REPLAYED
// BUNDLE, never from model prose, plus a standalone run.sh, the bundle, the
// passing receipt and a sha256 manifest.
//
//	artex-export --db artex.sqlite --out DIR [--status confirmed] [--task N] [--header 'K: V']
//
// --recheck (U6) re-replays each bundle at export time; a finding that no longer
// reproduces is withheld as STALE, because a target that patched within hours
// (measured on whop: 34 flipped OPEN->PATCHED in 45 min) must not receive a dead report.
//
// It opens the database read-only. A finding is exported only if its current
// bundle has a passing fresh-identity receipt (the U3 invariant); anything else
// is listed in SKIPPED.md with the reason, so nothing disappears silently.
package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bcyw/artex/replay"
)

type finding struct {
	ID                                         int64
	Task                                       sql.NullInt64
	Class, Name, Severity, Summary, Status     string
	Description, Impact, Remediation, Session  string
	Bundle, BundleSHA                          sql.NullString
	ReceiptID                                  sql.NullInt64
	Verdict, Reason, Egress, Result, ReceiptAt sql.NullString
	Review                                     string // latest independent (Skeptic) review, rendered
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func slug(s string) string {
	s = strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(s) > 60 {
		s = s[:60]
	}
	if s == "" {
		s = "finding"
	}
	return s
}

func main() {
	dbPath := flag.String("db", "", "ARTEX sqlite (opened read-only)")
	out := flag.String("out", "", "output directory")
	status := flag.String("status", "confirmed", "finding status to export")
	task := flag.Int64("task", 0, "only this task id (0 = all)")
	header := flag.String("header", "", "program header the triager must send, e.g. 'X-Program: value' (rendered into run.sh as a variable, never the value)")
	recheck := flag.Bool("recheck", false, "U6: replay every bundle NOW (2 runs + control) and withhold any that no longer reproduce (likely patched)")
	proxy := flag.String("proxy", os.Getenv("ARTEX_REPLAY_PROXY"), "proxy for --recheck replays")
	flag.Parse()
	if *dbPath == "" || *out == "" {
		flag.Usage()
		os.Exit(2)
	}
	db, err := sql.Open("sqlite", "file:"+*dbPath+"?mode=ro")
	if err != nil {
		fail(err)
	}
	defer db.Close()
	q := `SELECT f.id, f.task_id, f.vulnclass, f.name, f.severity, f.summary, f.status,
 COALESCE(s.description,''), COALESCE(s.impact,''), COALESCE(s.remediation,''), COALESCE(s.session,''),
 p.bundle, p.bundle_sha, r.id, r.verdict, r.reason, r.egress, r.result, r.created_at
FROM findings f
LEFT JOIN finding_report_sections s ON s.finding_id=f.id
LEFT JOIN finding_pocs p ON p.finding_id=f.id
LEFT JOIN replay_receipts r ON r.id=(SELECT r2.id FROM replay_receipts r2 WHERE r2.finding_id=f.id AND r2.bundle_sha=p.bundle_sha
  AND r2.verdict='REPRODUCED' AND r2.fresh_identity=1 AND r2.control_failed=1 ORDER BY r2.id DESC LIMIT 1)
WHERE f.status=? AND (?=0 OR f.task_id=?) ORDER BY f.id`
	rows, err := db.Query(q, *status, *task, *task)
	if err != nil {
		fail(err)
	}
	var list []finding
	for rows.Next() {
		var f finding
		if err := rows.Scan(&f.ID, &f.Task, &f.Class, &f.Name, &f.Severity, &f.Summary, &f.Status, &f.Description, &f.Impact,
			&f.Remediation, &f.Session, &f.Bundle, &f.BundleSHA, &f.ReceiptID, &f.Verdict, &f.Reason, &f.Egress, &f.Result, &f.ReceiptAt); err != nil {
			fail(err)
		}
		list = append(list, f)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fail(err)
	}
	var index, skipped []string
	sevRank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}
	sort.SliceStable(list, func(i, j int) bool { return sevRank[list[i].Severity] < sevRank[list[j].Severity] })
	for _, f := range list {
		if !f.Bundle.Valid || !f.ReceiptID.Valid {
			skipped = append(skipped, fmt.Sprintf("- F%d %s: no passing fresh-identity replay receipt for its current bundle", f.ID, f.Name))
			continue
		}
		var rv, rsev, rreason string
		var rreal int
		if db.QueryRow(`SELECT reviewer, real, severity, reason FROM finding_reviews WHERE finding_id=? AND reviewer LIKE 'skeptic/%' ORDER BY id DESC LIMIT 1`, f.ID).Scan(&rv, &rreal, &rsev, &rreason) == nil {
			verdict := "accepted"
			if rreal == 0 {
				verdict = "DISPUTED"
			}
			f.Review = fmt.Sprintf("%s by %s, severity %s -- %s", verdict, strings.TrimPrefix(rv, "skeptic/"), rsev, rreason)
		}
		b, err := replay.Parse([]byte(f.Bundle.String))
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("- F%d %s: stored bundle no longer parses: %v", f.ID, f.Name, err))
			continue
		}
		if *recheck {
			opt := replay.Options{Proxy: *proxy, ExtraHeaders: map[string]string{}}
			if *header != "" {
				if k, v, ok := strings.Cut(*header, ":"); ok {
					opt.ExtraHeaders[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			fresh := replay.Run(ctx, b, opt)
			cancel()
			if fresh.Verdict != replay.Reproduced {
				skipped = append(skipped, fmt.Sprintf("- F%d %s: STALE -- re-replayed %s: %s (%s); likely patched or environment changed", f.ID, f.Name, fresh.FinishedAt, fresh.Verdict, fresh.Reason))
				continue
			}
			raw, _ := json.Marshal(fresh)
			f.Result = sql.NullString{String: string(raw), Valid: true}
			f.ReceiptAt = sql.NullString{String: fresh.FinishedAt + " (re-verified at export)", Valid: true}
			f.Reason = sql.NullString{String: fresh.Reason, Valid: true}
		}
		dir := filepath.Join(*out, fmt.Sprintf("F%d-%s", f.ID, slug(f.Name)))
		if err := writePack(dir, f, b, *header); err != nil {
			fail(err)
		}
		cls := f.Class
		if b.Class != "" {
			cls = b.Class
		}
		index = append(index, fmt.Sprintf("| [F%d](%s/REPORT.md) | %s | %s | %s | receipt #%d %s |", f.ID, filepath.Base(dir), f.Severity, cls, mdEsc(f.Name), f.ReceiptID.Int64, f.ReceiptAt.String))
	}
	idx := "# Findings -- triage pack\n\nEvery finding below was replayed by machine from fresh identities (2+ runs) with a failing negative control.\n" +
		"Each directory reproduces standalone: `./run.sh` (needs `artex-replay`), or the curl transcript in REPORT.md.\n\n" +
		"| id | severity | class | title | proof |\n|---|---|---|---|---|\n" + strings.Join(index, "\n") + "\n"
	if len(skipped) > 0 {
		_ = os.WriteFile(filepath.Join(*out, "SKIPPED.md"), []byte("# Not exported (no reproducible proof)\n\n"+strings.Join(skipped, "\n")+"\n"), 0o644)
	}
	_ = os.WriteFile(filepath.Join(*out, "INDEX.md"), []byte(idx), 0o644)
	fmt.Printf("exported %d, skipped %d -> %s\n", len(index), len(skipped), *out)
}

func writePack(dir string, f finding, b *replay.Bundle, header string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	pretty, _ := json.MarshalIndent(b, "", "  ")
	var res replay.Result
	_ = json.Unmarshal([]byte(f.Result.String), &res)
	files := map[string][]byte{
		"poc.json":     pretty,
		"receipt.json": []byte(f.Result.String),
		"run.sh":       []byte(runScript(header)),
		"REPORT.md":    []byte(report(f, b, &res)),
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var manifest strings.Builder
	for _, n := range names {
		mode := os.FileMode(0o644)
		if n == "run.sh" {
			mode = 0o755
		}
		if err := os.WriteFile(filepath.Join(dir, n), files[n], mode); err != nil {
			return err
		}
		sum := sha256.Sum256(files[n])
		fmt.Fprintf(&manifest, "%s  %s\n", hex.EncodeToString(sum[:]), n)
	}
	return os.WriteFile(filepath.Join(dir, "MANIFEST.sha256"), []byte(manifest.String()), 0o644)
}

func runScript(header string) string {
	h := ""
	if header != "" {
		name, _, _ := strings.Cut(header, ":")
		h = fmt.Sprintf(`HDR_ARGS=(); [ -n "${PROGRAM_HEADER_VALUE:-}" ] && HDR_ARGS=(--header "%s: ${PROGRAM_HEADER_VALUE}")
`, strings.TrimSpace(name))
	} else {
		h = "HDR_ARGS=()\n"
	}
	return "#!/usr/bin/env bash\n# Re-runs this finding from fresh identities: two runs + the negative control.\n" +
		"# Exit 0 = REPRODUCED. Optional: ARTEX_REPLAY_PROXY=http://proxy:port\nset -euo pipefail\ncd \"$(dirname \"$0\")\"\n" + h +
		"exec artex-replay run poc.json \"${HDR_ARGS[@]}\" \"$@\"\n"
}

func report(f finding, b *replay.Bundle, res *replay.Result) string {
	var w strings.Builder
	fmt.Fprintf(&w, "# %s\n\n", f.Name)
	class := f.Class
	if b.Class != "" {
		class = b.Class // the bundle's slug is English and specific; the catalog label may not be
	}
	fmt.Fprintf(&w, "**Severity:** %s  \n**Class:** %s  \n**Target:** %s  \n**Verified:** replay receipt %d at %s -- %s\n\n",
		f.Severity, class, b.Target, f.ReceiptID.Int64, f.ReceiptAt.String, f.Reason.String)
	if f.Review != "" {
		fmt.Fprintf(&w, "**Independent review:** %s\n\n", f.Review)
	}
	if f.Description != "" {
		fmt.Fprintf(&w, "## Description\n\n%s\n\n", f.Description)
	}
	if f.Impact != "" {
		fmt.Fprintf(&w, "## Impact\n\n%s\n\n", f.Impact)
	}
	w.WriteString("## Reproduction (generated from the replayed bundle)\n\n")
	w.WriteString("Run `./run.sh` in this directory, or follow the steps by hand. Values in `{{...}}` are produced by earlier steps; `{{nonce}}` is any fresh random string so every run uses new accounts.\n\n")
	n := 1
	section := func(title string, steps []replay.Step) {
		if len(steps) == 0 {
			return
		}
		fmt.Fprintf(&w, "### %s\n\n", title)
		for _, s := range steps {
			fmt.Fprintf(&w, "%d. **%s** (`%s`)\n\n```bash\n%s\n```\n", n, s.Name, jarName(s), curl(b, s))
			for _, e := range s.Extract {
				src := e.From
				if src == "" {
					src = "body"
				}
				sel := e.JSON
				if sel == "" {
					sel = e.Regex
				}
				fmt.Fprintf(&w, "   - save `%s` from %s `%s`\n", e.Var, src, sel)
			}
			w.WriteString("\n")
			n++
		}
	}
	section("Setup (fresh accounts and objects)", b.Setup)
	section("Exploit", b.Steps)
	if b.Race != nil {
		fmt.Fprintf(&w, "Step `%s` is sent **%d times concurrently**; at least %d must succeed.\n\n", b.Race.Step, b.Race.N, b.Race.MinSuccess)
	}
	w.WriteString("### Expected result (the bug)\n\n")
	for _, a := range b.Assert {
		fmt.Fprintf(&w, "- %s\n", describe(a))
	}
	if b.Control != nil {
		w.WriteString("\n### Negative control (must NOT show the result above)\n\n")
		for _, s := range b.Control.Steps {
			fmt.Fprintf(&w, "```bash\n%s\n```\n", curl(b, s))
		}
		if b.Control.Note != "" {
			fmt.Fprintf(&w, "%s\n", b.Control.Note)
		}
	}
	if len(res.Runs) > 0 {
		w.WriteString("\n## Observed during verification\n\n| run | step | status | body sha256 |\n|---|---|---|---|\n")
		all := append([]replay.RunResult{}, res.Runs...)
		if res.Control != nil {
			c := *res.Control
			c.Run = 0
			all = append(all, c)
		}
		for _, r := range all {
			label := fmt.Sprint(r.Run)
			if r.Run == 0 {
				label = "control"
			}
			for _, ex := range r.Exchanges {
				if ex.Phase == "setup" {
					continue
				}
				fmt.Fprintf(&w, "| %s | %s %s | %d | `%s` |\n", label, ex.Method, mdEsc(trim(ex.URL, 70)), ex.Status, trim(ex.BodySHA256, 16))
			}
		}
		if res.EgressProxy != "" {
			fmt.Fprintf(&w, "\nEgress during verification: %s\n", res.EgressProxy)
		}
	}
	if f.Remediation != "" {
		fmt.Fprintf(&w, "\n## Remediation\n\n%s\n", f.Remediation)
	}
	return w.String()
}

func jarName(s replay.Step) string {
	if s.Jar == "" {
		return "default session"
	}
	return s.Jar + " session"
}

func curl(b *replay.Bundle, s replay.Step) string {
	u := s.URL
	if strings.HasPrefix(u, "/") {
		u = strings.TrimRight(b.Target, "/") + u
	}
	var parts []string
	parts = append(parts, "curl -sS -i", "-X "+strings.ToUpper(s.Method))
	if s.NoRedirect {
		parts = append(parts, "--max-redirs 0")
	}
	parts = append(parts, fmt.Sprintf("-b jar-%s.txt -c jar-%s.txt", nz(s.Jar), nz(s.Jar)))
	keys := make([]string, 0, len(s.Headers))
	for k := range s.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, "-H "+shq(k+": "+s.Headers[k]))
	}
	if s.Body != "" {
		parts = append(parts, "--data-raw "+shq(s.Body))
	}
	parts = append(parts, shq(u))
	return strings.Join(parts, " \\\n  ")
}

func nz(s string) string {
	if s == "" {
		return "default"
	}
	return s
}

func describe(a replay.Assertion) string {
	var p []string
	if a.Step != "" {
		p = append(p, "step `"+a.Step+"`:")
	}
	if a.Status != 0 {
		p = append(p, fmt.Sprintf("status %d", a.Status))
	}
	if len(a.StatusIn) > 0 {
		p = append(p, fmt.Sprintf("status in %v", a.StatusIn))
	}
	if a.BodyContains != "" {
		p = append(p, fmt.Sprintf("body contains `%s`", a.BodyContains))
	}
	if a.BodyNotContains != "" {
		p = append(p, fmt.Sprintf("body does not contain `%s`", a.BodyNotContains))
	}
	if a.BodyRegex != "" {
		p = append(p, fmt.Sprintf("body matches `%s`", a.BodyRegex))
	}
	for k, v := range a.HeaderContains {
		p = append(p, fmt.Sprintf("header %s contains `%s`", k, v))
	}
	for k, v := range a.JSONEquals {
		p = append(p, fmt.Sprintf("JSON `%s` = `%s`", k, v))
	}
	for k, v := range a.VarEquals {
		p = append(p, fmt.Sprintf("`%s` equals `%s`", k, v))
	}
	if a.Note != "" {
		p = append(p, "("+a.Note+")")
	}
	return strings.Join(p, " ")
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func mdEsc(s string) string { return strings.ReplaceAll(s, "|", "\\|") }

func trim(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "artex-export:", err)
	os.Exit(1)
}
