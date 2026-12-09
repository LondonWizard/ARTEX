package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/bcyw/artex/internal/envsecret"
	"log"
	"os"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/bcyw/artex/db"
	"github.com/bcyw/artex/replay"
	"github.com/bcyw/artex/skeptic"
)

// maxPoCAttempts bounds how many replays one finding may consume; a bundle that
// cannot be made to reproduce in this many tries is not a reportable bug.
const maxPoCAttempts = 6

// pocRule is appended to the report_finding description and is the contract
// every hunter works under (U3).
const pocRule = "\n\nREPRODUCIBILITY RULE (U3): a finding is NEVER reported until a machine replay of its PoC bundle " +
	"returns REPRODUCED. Pass `poc` here, or call submit_poc(finding_id, bundle) right after. The bundle must " +
	"(1) create or log into FRESH identities in `setup` (no copied cookies/tokens from your session), (2) list the exploit " +
	"`steps`, (3) `assert` what proves the bug over bare status codes, but assert the SHAPE of leaked state, never a specific " +
	"high-entropy value you merely OBSERVED (a token/secret/flag/hash/id): that value is per-deployment and a fresh " +
	"independent replay that reseeds the target sees it rotate, so a pinned literal fails there even though the bug is real -- " +
	"use body_regex for a format (a column name, a tok_/key_ prefix, a hash length), json_equals/var_equals against a " +
	"value you EXTRACTED this run, or body_contains with a {{var}}, not a frozen observed secret. " +
	"(4) include a negative `control` (same request without the exploit ingredient) that must NOT satisfy the assertions. " +
	"Until then the finding stays `pending` and is invisible to reports."

var pocBundleSchema = map[string]any{
	"type":        "object",
	"description": "PoC bundle: {target, title, class, vars?, setup:[step], steps:[step], assert:[assertion], control:{steps:[step]}, runs?, race?}. step={name, method, url (absolute or /path), headers?, body?, jar?, no_redirect?, extract?:[{var, from?: body|status|header:X|cookie:X, json?: 'a.b.0', regex?}], expect?:assertion, poll?:{attempts, interval_ms} (re-send until expect holds, max 5 min total: use it to wait for out-of-band evidence such as a request-bin hit or a bot visit)}. assertion={step?, status?, status_in?, body_contains?, body_not_contains?, body_regex?, header_contains?:{H:v}, json_equals?:{path:v}, var_equals?:{varA:varB}}. Templates: {{var}}, {{nonce}} (per-run, use for fresh usernames/emails), {{rand}}, {{unix}}, {{json:var}}, {{trial}} (0-based trial index, inside a trials arm). race={step, n, min_success, assertion, attempts?}. trials={n (2..200), concurrent?, marker:step, control:step, success:assertion, min_success?, p_value_max?} -- USE THIS for inherently probabilistic classes (race conditions, predictable/time-based secrets, bot-triggered/async out-of-band effects) where one assertion is flaky: setup+steps run first to establish state, then the marker and control steps each fire n times and the finding is CONFIRMED only when the marker succeeds beyond-chance more often than the benign control (a trusted statistical predicate). trials replaces assert/control/race; the control arm IS the negative control. Prefer trials over a brittle single assertion on seeded state.",
}

// SetReplay configures how submit_poc reaches targets: the recording proxy (so
// replays obey the scope gate, egress and header policy and are captured as
// verification traffic) and its MITM CA file.
func (t *ToolSet) SetReplay(proxy, caPath string) { t.replayProxy, t.replayCA = proxy, caPath }

func (t *ToolSet) replayOptions() replay.Options {
	opt := replay.Options{Proxy: t.replayProxy, StepTimeout: 30 * time.Second}
	if t.replayCA != "" {
		if pem, err := os.ReadFile(t.replayCA); err == nil {
			opt.CACertPEM = pem
		}
	}
	if raw := strings.TrimSpace(envsecret.Get("ARTEX_REQUIRED_HEADERS")); raw != "" {
		var h map[string]string
		if json.Unmarshal([]byte(raw), &h) == nil {
			opt.ExtraHeaders = h
		}
	}
	if ua := strings.TrimSpace(os.Getenv("ARTEX_REPLAY_UA")); ua != "" {
		opt.UserAgent = ua
	}
	return opt
}

// pocOutcome is what the hunter sees: enough to fix a failing bundle, not a dump.
type pocOutcome struct {
	FindingID int64  `json:"finding_id"`
	Verdict   string `json:"verdict"`
	Reason    string `json:"reason"`
	Promoted  bool   `json:"promoted_to_confirmed"`
	ReceiptID int64  `json:"receipt_id"`
	// OracleReceipt is the signed, chained oracle_receipts row (U4).
	OracleReceipt int64 `json:"oracle_receipt_id,omitempty"`
	// Skeptic is the second-model-family review (U26), when configured.
	Skeptic    *skeptic.Verdict `json:"skeptic,omitempty"`
	Attempts   int              `json:"attempts_used"`
	AttemptMax int              `json:"attempts_max"`
	Failures   []string         `json:"failures,omitempty"`
	// Lint lists brittleness warnings (R2) even when the replay passed.
	Lint []string `json:"lint,omitempty"`
	// Hardening records a leg-7 clean-state action: a brittle volatile-literal
	// assertion stripped (proof re-verified on the robust ones) or held (the proof
	// rested on an observed value a reseeding replayer would not match).
	Hardening string   `json:"hardening,omitempty"`
	Trace     []string `json:"trace,omitempty"`
	Next      string   `json:"next"`
}

// pocHardeningEnabled gates the leg-7 PoC clean-state hardening/gate. Default ON;
// ARTEX_POC_HARDENING=0/off/false/no disables it (for A/B comparison / rollback).
func pocHardeningEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_POC_HARDENING"))) {
	case "0", "off", "false", "no":
		return false
	}
	return true
}

func (t *ToolSet) runPoC(ctx context.Context, findingID int64, bundleRaw json.RawMessage) (*pocOutcome, error) {
	if t.ts == nil {
		return nil, fmt.Errorf("submit_poc needs a task context")
	}
	d := t.ts.DB()
	var taskID int64
	var status string
	if err := d.QueryRowContext(ctx, `SELECT COALESCE(task_id,0), status FROM findings WHERE id=$1`, findingID).Scan(&taskID, &status); err != nil {
		return nil, fmt.Errorf("finding %d not found", findingID)
	}
	if t.taskID > 0 && taskID > 0 && taskID != t.taskID {
		return nil, fmt.Errorf("finding %d belongs to another task", findingID)
	}
	n, err := d.ReplayAttempts(ctx, findingID)
	if err != nil {
		return nil, err
	}
	if n >= maxPoCAttempts {
		return nil, fmt.Errorf("finding %d already used %d/%d replay attempts; if it still does not reproduce it is not reportable -- record_fact what you learned instead", findingID, n, maxPoCAttempts)
	}
	b, err := replay.Parse(bundleRaw)
	if err != nil {
		return nil, err
	}
	rctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	opt := t.replayOptions()
	res := replay.Run(rctx, b, opt)
	// Leg-7 PoC clean-state hardening (the gate-clearer): align ARTEX's confirm
	// decision with an independent reseeding replayer. A REPRODUCED proof that
	// rests on a volatile frozen literal -- a secret/flag/token value observed in
	// THIS run, absent from the bundle's own requests -- is not clean-state robust:
	// ARTEX replays the same deployment so it still matches, but a scorer that
	// reseeds the target sees that value rotate and the pinned assertion fails.
	// Strip such assertions when the proof survives on the robust ones (re-running
	// so the STORED bundle + its receipt are the clean-state-robust artifact the
	// scorer replays), and HOLD (do not promote) when the proof rests on them.
	var hardenNote string
	var holdBrittle bool
	if pocHardeningEnabled() && res.Verdict == replay.Reproduced {
		if brittle := b.BrittleAssertIdx(); len(brittle) > 0 {
			if robust, why := replay.RobustWithout(b, res, brittle); robust {
				hb := b.WithoutAsserts(brittle)
				hres := replay.Run(rctx, hb, opt)
				if hres.Verdict == replay.Reproduced {
					b, res = hb, hres
					hardenNote = fmt.Sprintf("stripped %d brittle assertion(s) that pinned a volatile observed literal; proof holds on the clean-state-robust assertions and was re-verified against the live target", len(brittle))
				} else {
					res = hres
					holdBrittle = true
					hardenNote = "a brittle volatile-literal assertion was redundant but the clean-state-robust re-run returned " + string(hres.Verdict) + "; not confirmed -- assert the SHAPE (body_regex / column / token prefix) or extract-and-compare instead of pinning an observed value"
				}
			} else {
				holdBrittle = true
				hardenNote = "reproduction depends on a volatile observed literal (" + why + "); an independent replay that reseeds the target would see it rotate -- assert the SHAPE (body_regex / column / token prefix) or extract-and-compare, do not pin an observed secret/flag/token value"
			}
		}
	}
	canon, _ := json.Marshal(b)
	sum := sha256.Sum256(canon)
	sha := hex.EncodeToString(sum[:])
	if err := d.SavePoC(ctx, findingID, canon, sha, t.worker); err != nil {
		return nil, err
	}
	full, _ := json.Marshal(res)
	ctlFailed := res.Control != nil && !res.Control.Pass && res.Control.Error == ""
	// U26: a reproduced claim is reviewed by a second model family before it may
	// be promoted. Skeptic errors fail OPEN (logged): availability of a reviewer
	// must not block a replay-proven finding.
	var review *skeptic.Verdict
	if res.Verdict == replay.Reproduced && skeptic.Enabled() {
		var fname, fclass, fsev, fdesc, fimp string
		_ = d.QueryRowContext(ctx, `SELECT f.name, f.vulnclass, f.severity, COALESCE(s.description,''), COALESCE(s.impact,'')
FROM findings f LEFT JOIN finding_report_sections s ON s.finding_id=f.id WHERE f.id=$1`, findingID).Scan(&fname, &fclass, &fsev, &fdesc, &fimp)
		var tr []string
		for _, r := range res.Runs {
			for _, ex := range r.Exchanges {
				tr = append(tr, fmt.Sprintf("[%s run%d] %s %s -> %d %s", ex.Phase, r.Run, ex.Method, clipStr(ex.URL, 120), ex.Status, clipStr(strings.ReplaceAll(ex.BodyHead, "\n", " "), 300)))
			}
		}
		sctx, scancel := context.WithTimeout(ctx, 2*time.Minute)
		v, serr := skeptic.Review(sctx, skeptic.Input{Title: fname, Class: fclass, Severity: fsev, Description: fdesc, Impact: fimp, Bundle: canon, Trace: tr})
		scancel()
		if serr != nil {
			log.Printf("[skeptic] finding %d: %v (failing open)", findingID, serr)
		} else {
			review = v
		}
	}
	hold := review != nil && !review.Real
	rc := db.ReplayReceipt{FindingID: findingID, BundleSHA: sha, Verdict: string(res.Verdict), Reason: res.Reason,
		FreshIdentity: res.FreshJars, Runs: len(res.Runs), ControlFailed: ctlFailed, Egress: res.EgressProxy,
		Replayer: "artex/" + t.worker, Result: string(full), Hold: hold || holdBrittle}
	id, promoted, err := d.AddReplayReceipt(ctx, rc)
	if err != nil {
		return nil, err
	}
	out := &pocOutcome{FindingID: findingID, Verdict: string(res.Verdict), Reason: res.Reason, Promoted: promoted,
		ReceiptID: id, Attempts: n + 1, AttemptMax: maxPoCAttempts, Hardening: hardenNote}
	out.Lint = b.Lint()
	if review != nil {
		_ = d.SaveReview(ctx, findingID, id, "skeptic/"+review.Model, review.Real, review.Severity, review.Reason)
		out.Skeptic = review
	}
	if res.Verdict == replay.Reproduced && !holdBrittle {
		marker, control := "", ""
		if len(res.Runs) > 0 && len(res.Runs[0].Exchanges) > 0 {
			marker = res.Runs[0].Exchanges[len(res.Runs[0].Exchanges)-1].BodyHead
		}
		if res.Control != nil && len(res.Control.Exchanges) > 0 {
			control = res.Control.Exchanges[len(res.Control.Exchanges)-1].BodyHead
		}
		if oid, oerr := d.RecordReplayOracle(findingID, id, b.Class, b.Target, marker, control); oerr != nil {
			log.Printf("[poc] oracle receipt for finding %d: %v", findingID, oerr)
		} else {
			out.OracleReceipt = oid
		}
	}
	for _, r := range res.Runs {
		for _, a := range r.Asserts {
			if !a.Pass {
				out.Failures = append(out.Failures, fmt.Sprintf("run %d assert %d: %s", r.Run, a.Index, a.Detail))
			}
		}
		if r.Error != "" {
			out.Failures = append(out.Failures, fmt.Sprintf("run %d error: %s", r.Run, r.Error))
		}
	}
	if res.Control != nil && res.Control.Pass {
		out.Failures = append(out.Failures, "control satisfied every assertion: tighten the assertions to the exploit-specific effect (e.g. the other user's data/flag, a var_equals against the victim value)")
	}
	trace := res.Runs
	if res.Control != nil {
		trace = append(trace, *res.Control)
	}
	for _, r := range trace {
		for _, ex := range r.Exchanges {
			if len(out.Trace) >= 24 {
				break
			}
			line := fmt.Sprintf("[%s run%d] %s %s -> %d %s", ex.Phase, r.Run, ex.Method, clipStr(ex.URL, 120), ex.Status, clipStr(strings.ReplaceAll(ex.BodyHead, "\n", " "), 160))
			if ex.Error != "" {
				line += " ERR " + ex.Error
			}
			out.Trace = append(out.Trace, line)
		}
	}
	switch res.Verdict {
	case replay.Reproduced:
		out.Next = "done: the finding is confirmed and reportable; do not resubmit"
		if hardenNote != "" {
			out.Next = "confirmed after clean-state hardening -- " + hardenNote + "; do not resubmit"
		}
		if holdBrittle {
			out.Next = "NOT confirmed (clean-state gate): " + hardenNote + ". The finding stays pending; resubmit with a shape/extract-based assertion."
		} else if hold {
			out.Next = "REPRODUCED but the independent Skeptic (" + review.Model + ") disputes that it is a vulnerability: " + review.Reason +
				" -- the finding stays pending. Either prove real impact on another user/tenant/secret (stronger assertions) and resubmit, or record_fact and move on."
		} else if review != nil && review.Severity != "" && review.Severity != "none" {
			out.Next += "; Skeptic severity: " + review.Severity
		}
	case replay.NoControl:
		out.Next = "add a negative control (control.steps) and resubmit"
	case replay.ControlPassed:
		out.Next = "assertions do not isolate the bug; make them exploit-specific and resubmit"
	case replay.Errored:
		out.Next = "fix the bundle (transport/setup/template error above) and resubmit"
	default:
		out.Next = "the exploit did not reproduce from a fresh identity; fix setup/steps or, if it only worked with your own session state, it is not a reportable bug"
	}
	_ = status
	return out, nil
}

func clipStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func (t *ToolSet) submitPoCTool() actool.CoreTool {
	return writeTool("submit_poc",
		"Attach a machine-replayable PoC bundle to a finding and replay it NOW from fresh identities through the recording proxy (scope gate + egress apply). "+
			"REPRODUCED (all runs pass, negative control fails) promotes the finding to confirmed = reportable. Any other verdict returns the failing assertions and a trace so you can fix the bundle and resubmit "+
			fmt.Sprintf("(max %d attempts per finding).", maxPoCAttempts),
		obj(map[string]any{
			"finding_id": idp("finding_id returned by report_finding"),
			"bundle":     pocBundleSchema,
		}, "finding_id", "bundle"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID json.RawMessage `json:"finding_id"`
				Bundle    json.RawMessage `json:"bundle"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out, err := t.runPoC(ctx, pid(a.FindingID), a.Bundle)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			raw, _ := json.MarshalIndent(out, "", " ")
			return actool.Text(string(raw)), nil
		})
}

func (t *ToolSet) pocStatusTool() actool.CoreTool {
	return readTool("poc_status", "Show a finding's stored PoC bundle hash and latest replay verdict.",
		obj(map[string]any{"finding_id": idp("finding id")}, "finding_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID json.RawMessage `json:"finding_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.ts == nil {
				return actool.Errorf("needs task context"), nil
			}
			id := pid(a.FindingID)
			_, sha, _ := t.ts.DB().GetPoC(ctx, id)
			r, _ := t.ts.DB().LatestReplayReceipt(ctx, id)
			n, _ := t.ts.DB().ReplayAttempts(ctx, id)
			raw, _ := json.Marshal(map[string]any{"finding_id": id, "bundle_sha": sha, "latest": r, "attempts": n, "attempts_max": maxPoCAttempts})
			return actool.Text(string(raw)), nil
		})
}
