---
name: h1-report
description: Turn a VERIFIED finding on an authorized target into a submission-ready report directory — a plain-English lead a non-technical reader understands first, a HackerOne-format submission, a "How the receiving company can confirm this" block (copy-paste repro + find-it-in-your-logs), raw evidence and remediation — with severity computed by CVSS 4.0. Use this for EVERY finding on any authorized target, in preference to the generic `report` skill. TRIGGER: a finding has been reproduced twice with a negative control and is ready to be written up; or before marking an intent done when it produced a new finding.
---

# h1-report — reproducible, plain-English report contract (CVSS 4.0)

This is ARTEX's report contract for ANY authorized target. Throughout, **"the receiving company"**
means the owner of the target you are authorized to test (the program running the bug bounty, the
customer who hired the test). Keep it target-neutral: never hard-code one program's name, hosts or
log stack into the skill — read them from the finding's own evidence.

This is the default report format. It replaces the generic `report` skill (which emits DOCX in
Chinese). Do not emit DOCX.

**Language rule:** everything the reviewer reads (`00`–`05`) is written in **plain English**. Any
original non-English analysis is preserved verbatim inside `04-evidence.md`, and the original title
is kept in `meta.json.title_original`. Never lose the original text.

**Severity rule:** severity is **not** a judgement call. It is the **CVSS v4.0 base score**,
computed with the bundled tool, and the directory it lands in is derived from that score:

| CVSS v4.0 score | Directory | Rating |
|---|---|---|
| 0.0 | `NONE/` (do not report) | None |
| 0.1 – 3.9 | `LOW/` | Low |
| 4.0 – 6.9 | `MEDIUM/` | Medium |
| 7.0 – 8.9 | `HIGH/` | High |
| 9.0 – 10.0 | `CRITICAL/` | Critical |

Compute it — never guess, never copy from this table:

```bash
/app/skills/h1-report/cvss_score.py 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
# -> 9.3	Critical	CVSS:4.0/...
/app/skills/h1-report/cvss_score.py --legend      # metric legend + the vector to use per bug class
/app/skills/h1-report/cvss_score.py --json <vec>  # machine-readable, for meta.json
```

If your score and your instinct disagree, **the score wins in the directory name**; explain any
business-impact mismatch in `01`'s Impact section rather than bending the vector. A public build
artifact still scores Medium under v4.0 (VC:L, no friction) even though it is a low-priority fix —
say exactly that.

---

## 0. Gate — do not write a report until all four are true

1. **Reproduced twice.** Two independent runs, from a clean state, both producing the same result.
   If the body is stable, record the sha256 of each and say `byte-identical`.
2. **A negative control exists.** One nearby request that *should* behave differently and does
   (random id → empty/404, a sibling table → 401, unauthenticated baseline → null). No control, no report.
3. **Impact is stated in units.** Numbers you measured: rows, users, dollars, tenants. Never
   "could potentially leak data" — count it.
4. **Evidence captured at the wire.** Raw request + status + body saved to files during verification.
   At write-up time **copy from those files**; do not re-issue the request and paraphrase.

Missing any of the four? Go back and get it. An unverified finding stays `pending` and gets no directory.

---

## 1. Output location and naming

```
/app/reports/<SEVERITY>/F<artex_finding_id zero-padded to 3>-<slug>/
```

- `<SEVERITY>` is the CVSS-band directory from the table above, uppercase.
- `F<id>` zero-padded: `F040`, `F106`.
- `<slug>`: lowercase ASCII kebab, ≤ 50 chars, **asset first** then defect:
  `acme-store-session-table-ato`, `media-proxy-stored-xss`, `graphql-userstat-earnings-leak`.

Each directory contains exactly:

```
00-overview.md              PLAIN-ENGLISH LEAD — read first by anyone (§2a). No jargon.
01-hackerone-report.md      the submission text, for a HackerOne triager
02-simple-description.md     plain language, for a non-technical employee of the receiving company
03-verification.md          reproduce-twice matrix, controls, "How the company can confirm this" (§4), gaps
04-evidence.md              evidence index + original Chinese analysis verbatim
05-remediation.md           what to change, with a code sketch
meta.json                   machine-readable record (§7)
evidence/                   raw captured exchanges (§6), incl. REQUESTS.jsonl from reverify.py
```

**Reading order matters.** A report must read top-to-bottom for a normal person first, then an
engineer. `00-overview.md` leads: a non-technical reader learns what someone can do, who is
affected, and how bad it is, with no status codes or acronyms. The technical `01`/`03`/`05`/`04`
and the detailed recreation steps come **after** it. The published single-file (built by the
reporting-side flatten step) is assembled in exactly that order.

**Duplicate rule.** Many targets run many instances (tenant apps, stores, regional sites) on one
template, so the same defect recurs. Before creating a directory, check `/app/reports/_index.tsv` (and skim existing `meta.json`) for the same
**root cause** on the same **asset family**.
- Same root cause, different instance (another tenant app / table / host) → **do not create a second
  directory.** Add a row to the existing report's `## Instances` table in `01` and to `03`, append the
  new evidence files, bump `meta.json.instances` and `evidence_count`. This is what makes a
  platform-wide template flaw legible instead of looking like N near-identical bugs.
- Different root cause → new directory.

After writing or appending, add one line under a lock:

```bash
flock /app/reports/.index.lock -c \
  "printf '%s\t%s\t%s\t%s\t%s\t%s\n' '<F-id>' '<SEV>' '<CVSS>' '<CWE>' '<asset>' '<slug>' >> /app/reports/_index.tsv"
```

---

## 2a. `00-overview.md` — the plain-English lead (read first by everyone)

This is the FIRST thing anyone reads — a security lead, a product manager, a lawyer, the engineer
who will fix it. It must stand on its own with **no status codes, no header names, no acronyms**
(no "RLS", "CORS", "JWT", "200", "PostgREST"). If a word needs a CS degree, it does not belong here.
Fold in the substance of `02`; `02` may remain as the standalone plain-language file.

```markdown
# <Plain-words title: what someone can do. "Anyone can sign in as any customer of a store">

**In one sentence:** <the problem, in ordinary words>

## What someone can do
<2-3 short sentences, a concrete story. "They open the store. Without signing in or paying, they
can read the list of everyone's sign-in passes and make a new one for any customer, then use it to
become that customer.">

## Who is affected, and how many
<Concrete and counted: customers? store owners? advertisers? the platform? Say the number you
measured — "596 sign-in passes for 4 customers in one store", "every one of ~2,000 apps built
on this template".>

## How bad is it, and why
<One short paragraph in ordinary terms. "This is the most serious kind: it needs no account and
hands over real customers' identities and contact details.">

## What to do about it (plain)
<1-3 imperative sentences a non-engineer can relay. The precise fix is in 05.>

## How confident are we (separate from how bad it is)
<Confidence is NOT severity. Severity = CVSS impact if real; confidence = how sure we are it is
real. State one: **Confirmed** (a deterministic oracle fired AND its negative control passed —
see 03/04), **High**, **Medium**, or **Low**. A Low-confidence finding is still reported, labelled
as such. Never raise severity to signal doubt, or lower it to signal confidence — they are two axes.>

## What this finding cost to confirm
<One line of unit economics when known: the model/compute spend to reach this confirmed finding
(cost-per-confirmed-finding). Omit the line if unmeasured — never invent a number.>

## Can the company confirm it right now?
<One line, filled from the re-verification pass: "Yes — we re-ran it on 2026-12-05 and it still
works" or "No longer reproducible as of 2026-12-05 — see 03 for why". If not yet re-verified, say
"Recorded by our scan; independent re-test pending".>
```

Rules for `00`: ≤ 350 words, no code blocks, every number is one you measured, one analogy at most.

---

## 2. `01-hackerone-report.md` — the submission

Kept intact for a HackerOne triager — it leads with the form table on purpose. In the published
report it sits **below** `00` and the "How the company can confirm this" block, not at the top.

```markdown
# <One sentence: asset — defect — consequence. Name the consequence, not the mechanism.>

| Field | Value |
|---|---|
| Program / target | `<the authorized program or company>` |
| Report ID | F<id> |
| Severity | **<Critical|High|Medium|Low>** — CVSS 4.0 **<score>** (`<vector>`) |
| Weakness | <CWE-id> — <CWE name> |
| Asset | `<exact host / project / endpoint>` |
| Authentication required | None (anonymous) | <or "any logged-in user"> |
| Verification | Independently re-tested | Verified by ARTEX only |
| Discovered | <YYYY-MM-DD> UTC |
| Tooling | ARTEX autonomous pentest harness (the configured LLM); egress source IP + User-Agent recorded for log correlation (§4) |

## Summary
<2-4 sentences: what is misconfigured, where, what it hands an attacker. No preamble.>

## Steps To Reproduce
1. <a numbered step a triager can paste into a terminal>
2. ...  (include the control as its own numbered step: "Control: ...")

## Impact
<Measured, in units. "819 lead records with 604 valid email addresses across 10 tenants";
"$0.50 debited per forged click"; "any of 118 users in one brand". One paragraph, then bullets.>

## CVSS 4.0 justification
| Metric | Value | Why |
|---|---|---|
| AV | N | reachable over the internet |
| AC | L | single request, no special conditions |
| AT | N | works cold, anonymously |
| PR | N | no account needed |
| UI | N | no victim action |
| VC/VI/VA | H/N/N | <what is exposed / changed / broken> |
| SC/SI/SA | N/N/N | <or justify the subsequent-system impact> |
**Score <score> — <rating>** (computed with `/app/skills/h1-report/cvss_score.py`, not by hand)

## Instances
<!-- only when the duplicate rule applied -->
| # | Asset / host | Instance-specific detail | Evidence |
|---|---|---|---|

## Supporting Material
- [`04-evidence.md`](04-evidence.md) · [`03-verification.md`](03-verification.md) ·
  `evidence/` · [`02-simple-description.md`](02-simple-description.md)

## Remediation
<One sentence pointing at the fix; detail in 05-remediation.md.>
```

Rules: the title names the **consequence**. No raw JSON blobs in `01` — reference `evidence/`. Every
metric in the justification table must survive the question "could a triager argue this down?".

---

## 3. `02-simple-description.md` — for a non-technical employee of the receiving company

The one file a PM, support lead or account manager can act on. Assume they do not know HTTP status
codes, JWTs, RLS or CORS. ≤ 400 words, no code blocks.

```markdown
# <Plain-English title, no jargon: "Anyone can sign in as any customer of a store">

**In one sentence:** <what is wrong, in ordinary words>

## What happens
<2-3 short paragraphs, a concrete story: "Someone opens the store. Without logging in or paying,
they can ... and then they see ...". Use "they/you", not "the attacker".>

## Why it happens
<One short paragraph, ONE everyday analogy. "The shop keeps everyone's coat-check tickets on the
counter, and anyone can write a new ticket and hand it in." No mechanism names.>

## Who this affects
<Customers? store owners? advertisers? How many? Say the number.>

## What we actually saw
<3-5 bullets, each an observation with its number attached.>

## How serious is it
<One paragraph: severity in ordinary terms and why. "This is high: it needs no account and exposes
real customer contact details, which carries legal obligations.">

## What to do about it
<2-4 imperative sentences.>
```

---

## 4. `03-verification.md`

```markdown
# Verification — F<id>

## Environment
- Date/time (UTC); anonymous (no cookie, no token) or the role used.
- Egress: the ARTEX egress source IP the target saw (captured into each exchange as
  `X-ARTEX-Egress-IP`; `unresolved` if ARTEX could not resolve it), and the upstream proxy/VPN
  descriptor if one is configured.

## Reproduce-twice matrix
| Run | Request | Status | Result | sha256 of body |
|---|---|---|---|---|
| 1 | `<what>` | 200 | `<one line>` | `<hash>` |
| 2 | `<what>` | 200 | `<one line>` | `<hash>` (identical) |

## Negative controls
| Control | Expected | Observed | Verdict |
|---|---|---|---|

## How the company can confirm this
<!-- REQUIRED in every report. This is the section that makes a finding recreatable on the company's side,
     even when they cannot re-run the exploit themselves. Five labelled parts, all present: -->

**Reproduce (copy-paste):**
```bash
<ONE exact curl block that works today. Explain every placeholder beneath it. Mark which values are
EXAMPLE ids the reader should swap for their own (e.g. "<ORDER_NO> — any order number in your DB").>
```

**Expected vs Observed:** A secure system returns `<what a fixed system does — 401 / empty / 404>`.
We observed `<what actually happened — 200 with N rows>`. If you now get the "expected" result, it
is already fixed; if you get neither, see "If you can't reproduce" below.

**Preconditions / setup:** <any account, installed app, tenant, or state required; "none —
anonymous" if so.>

**Find it in your own logs:** <THE KEY PART. Populated from REAL captured requests — never invented.
Filled from `evidence/REQUESTS.jsonl` (written by the re-verification pass) and the `X-ARTEX-*`
annotations ARTEX stamps on every captured exchange:
- our exact request timestamps (UTC) — `X-ARTEX-Captured-UTC`,
- our egress source IP — `X-ARTEX-Egress-IP` (this is the client IP your logs recorded),
- our stable User-Agent — the value of the `attack_user_agent` setting (identifies ARTEX traffic;
  set it to include a contact so your team can reach us),
- the target host + path, and any response correlation id (`cf-ray` / `x-request-id` /
  `x-amzn-request-id` / `x-vercel-id` — whichever your stack emits, copied from the real response),
- WHICH log to search on your side — pick from what the target actually runs: your reverse-proxy /
  CDN / load-balancer access log, your application access log, your database/API gateway log — and
  give a sample grep (by IP, by User-Agent, by the correlation id).
Only include a pointer backed by a real captured request. If this finding has not been re-verified,
write: "Not yet independently re-tested — no server-side pointers to offer yet.">

**If you can't reproduce:** patched (check `05`'s fix test) · needs a specific account/app/tenant ·
data since deleted · rate-limited · edge-cached · wrong region · the host now blocks all traffic
(we saw it return the same error to `/` under several User-Agents).

## Re-verification verdict
<!-- Set from the reporting-side reverify runner. One of: -->
- **VERIFIED (re-tested <UTC>)** — the recorded request still reproduces; fresh captures in
  `evidence/REQUESTS.jsonl`. (`VERIFIED-READ`: the read primitive reproduces; the state-changing
  half rests on the original evidence and was not re-issued.)
- **NOT-REPRODUCIBLE AS OF <UTC>** — give the concrete reason (patched / needs an account / data
  deleted / rate-limited / region / host offline). A finding in this state is moved OUT of the
  confirmed set: `meta.json.reproduce_status` is set, and it is listed separately in the index so
  the receiving company is never asked to recreate something we can no longer reproduce.

## What was NOT proven
<Honest gap list. A short truthful one beats a long confident one.>

## Independent re-test
<Second pass with its own sha256, or "verified by ARTEX only".>
```

Never fabricate a log pointer, a timestamp, a source IP or an "observed" value. Every one must come
from a request that actually happened — the re-verification runner (`run/reverify.py`) captures them
for you into `evidence/REQUESTS.jsonl`; copy from there.

---

## 5. `04-evidence.md` and `05-remediation.md`

`04-evidence.md`: an **index table** (`| File | Proves |`), then `## Original analysis (verbatim)`
with the ARTEX summary + evidence unchanged **in the original Chinese**.

`05-remediation.md`: `## Fix` (per layer: data model / server / client / config), `## Code sketch`
(short diff-like snippet or SQL such as `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;` plus the policy),
`## Verification after fix` (the exact request that must now return 401/empty), `## Systemic note`
(if this is a tenant-app template flaw, name how many instances and say the platform fix outranks the
per-app fix).

---

## 6. `evidence/` — raw captures

Three files per exchange, numbered in reading order:

```
evidence/01-read-request.http     exact request line + headers + body, replayable
evidence/02-read-body.json        response body, unedited
evidence/03-read-status.txt       status + key response headers, one per line
evidence/04-control-...           the negative control, same triple
```

Name by **what it proves** (`10-session-request.http` beats `req10.txt`). Copy bytes from the run's
capture; do not retype. Bodies over 8 KB: truncate with an explicit
`…[truncated, N bytes total]`. Redact nothing except secrets you created yourself — a leaked
third-party key **is** the finding. PII: keep the first 3 examples, summarise the rest as a count.

### `evidence/REQUESTS.jsonl` — the log-correlatable capture (one JSON object per request)

Written by the reporting-side re-verification runner `run/reverify.py` (not by hand). Each line is
one replayed request with everything the receiving company needs to locate it in their own logs:

```json
{"request_utc":"2026-12-05T20:29:42.153Z","method":"GET",
 "url":"https://api.example.com/v1/orders?all=true",
 "request_headers_sent":{"Authorization":"<token-or-none>","User-Agent":"<attack_user_agent value>"},
 "egress_source_ip":"203.0.113.7",
 "http_code":200,"response_status_line":"HTTP/2 200","correlation_id":"x-request-id: 9f2c…",
 "server_date":"Sat, 05 Dec 2026 20:29:42 GMT","target_remote_ip":"198.51.100.10",
 "response_size_bytes":59392,"response_body_sha256":"…","response_body":"…(PII-truncated)…"}
```

`egress_source_ip` is the IP the target logged as the client (ARTEX's egress; `X-ARTEX-Egress-IP`);
`correlation_id` copies whatever the real response carried (`cf-ray` / `x-request-id` / `x-amzn-request-id`
/ `x-vercel-id`). The re-verification pass also writes, in a sidecar **outside** `/app/reports` (so the
consolidator never clobbers it), `verdict.json` (the verdict + egress IP + UA actually used) and a
`NOTES.md` table. The "Find it in your own logs" block in `03` is filled from these — only from
requests that really happened. State-changing requests are recorded but NOT re-issued; a correlation
id / timestamp is captured only for requests that were actually sent.

---

## 7. `meta.json` — exact schema (CVSS 4.0)

```json
{
  "report_id": "F040",
  "artex_finding_id": "40",
  "severity": "critical",
  "cvss": {
    "version": "4.0",
    "score": 9.3,
    "rating": "Critical",
    "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
    "metrics": {"AV":"N","AC":"L","AT":"N","PR":"N","UI":"N",
                "VC":"H","VI":"H","VA":"N","SC":"N","SI":"N","SA":"N"},
    "engine": "cvss-py"
  },
  "cwe": "CWE-287",
  "title": "<English one-line title>",
  "title_original": "<ARTEX finding name, verbatim>",
  "vuln_class_original": "<ARTEX vulnclass, verbatim>",
  "asset": "<primary host or project>",
  "instances": ["<host>"],
  "auth_required": "none",
  "independently_verified": false,
  "verified_runs": 2,
  "has_negative_control": true,
  "discovered": "2026-12-04T20:42:00Z",
  "reported": "<now, ISO8601 Z>",
  "artex_task_ids": ["1"],
  "artex_status": "pending",
  "reproduce_status": "reverified | not-reproducible | needs-account | not-run | pending",
  "reproduction_state": "CONFIRMED | STILL_REPRODUCIBLE | FIXED | NOT_REPRODUCED | INCONCLUSIVE",
  "confidence": "Confirmed | High | Medium | Low",
  "oracle_receipt": {"id": 0, "hash": "<sha256>", "verdict": "CONFIRMED | NOT_REPRODUCED | INCONCLUSIVE | SKIPPED", "negative_control_passed": true, "signed": true},
  "cost_per_confirmed_finding_usd": null,
  "reverified_utc": "<UTC of the re-verification pass, or null>",
  "reverify_verdict": "VERIFIED | VERIFIED-READ | NOT-REPRODUCIBLE | NEEDS-ACCOUNT | NOT-RUN | null",
  "files": ["00-overview.md","01-hackerone-report.md","02-simple-description.md",
            "03-verification.md","04-evidence.md","05-remediation.md"],
  "evidence_count": 13
}
```

`severity` is lowercase and MUST equal the CVSS rating; the directory is uppercase and MUST equal it
too. All three agree or the report is wrong.

`reproduce_status` / `reverified_utc` / `reverify_verdict` are set by the reporting-side runner, not
by the discovery agent. Leave them `pending` / `null` at write time; the re-verification pass fills
them from a real re-test. A `not-reproducible` finding is kept (never deleted) but surfaced
separately in the index so the receiving company is not asked to recreate it.

---

## 7b. ARTEX-NG verification additions (design §6)

These apply to EVERY finding and are what separate a confirmed finding from a claimed one.

**Confidence is a separate axis from severity.** `confidence` ∈ {Confirmed, High, Medium, Low}
lives in `meta.json` and in `00`. `Confirmed` is reserved for a finding a deterministic oracle
verified with a passing negative control. Everything else is High/Medium/Low — reported, never
dropped. A finding with no reliable oracle ships at best as High confidence, never `Confirmed`.

**Four-state reproduction, honestly.** `reproduction_state` uses the engine's four-state
vocabulary, never a bare yes/no:
- `CONFIRMED` — oracle fired + negative control passed, re-reproduced from clean state.
- `STILL_REPRODUCIBLE` — re-ran later and it still works.
- `FIXED` — no longer reproduces (a 403 alone is NOT proof of a fix — stolen tokens may still work).
- `NOT_REPRODUCED` — did not re-fire. **NOT_REPRODUCED ≠ NOT_VULNERABLE**; a single-shot token or
  rate-limited bug that fired once is `INCONCLUSIVE: single-shot`, shipped with its original trace.
- `INCONCLUSIVE` — fired once but cannot be cleanly re-verified; keep the evidence, flag for manual review.
A non-reproducing finding is kept in an "Unverified / Requires Manual Review" appendix, never deleted.

**Oracle receipt is the proof of "confirmed" — no LLM in that path.** When the engine verified a
finding with a deterministic marker-injection oracle (SSTI arithmetic marker, off-origin redirect,
reflected-Origin+credentials CORS, out-of-band SSRF callback, A-reads-B IDOR), record its signed,
hash-chained receipt in `meta.json.oracle_receipt` and summarise it in `04-evidence.md`: the
verdict, that the **negative control passed**, the receipt hash, and that it is Ed25519-signed and
chained to the prior receipt. The marker was injected as input and observed in output — nothing
was planted in the company's data. **If a class has an oracle and there is no passing receipt, the
finding does not ship as `confidence: Confirmed`.** An LLM judgement is never the confirmation.

**Cost-per-confirmed-finding.** When the engagement tracked spend, put the model/compute cost of
reaching this confirmed finding in `meta.json.cost_per_confirmed_finding_usd` and one plain line in
`00`. Leave it `null` rather than guess.

---

## 8. Calibration — start from the class vector, then justify every delta

`cvss_score.py --legend` prints these with live scores. Start from the closest, then move a metric
**only with a reason you can defend**:

| Class | Starting vector | Score |
|---|---|---|
| anonymous account takeover (mint/forge a session) | `AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N` | 9.3 Critical |
| anonymous bulk PII (emails, phones, CRM rows) | `…/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` | 8.7 High |
| money movement / billing forgery | `…/VC:N/VI:H/VA:N/…` | 8.7 High |
| live credential / API key handed out | `…/VC:H/VI:L/VA:N/…` | 8.8 High |
| stored XSS on a tenant origin | `AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:N/SC:L/SI:L/SA:N` | 8.6 High |
| paywall / entitlement bypass | `…/VC:H/VI:N/VA:N/…` | 8.7 High |
| id you must already know / metadata / aggregates | `…/VC:L/VI:N/VA:N/…` | 6.9 Medium |
| SSRF (server fetches your URL) | `…/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N` | 6.9 Medium |
| requires a logged-in user | `…/PR:L/…` | 7.1 High |

Deltas that are almost always justified:
- `UI:P` when the victim must load a page (stored XSS).
- `SC:L/SI:L` when a tenant-app bug also stains the platform origin — **not** `SC:H` for a
  single-tenant bug.
- `AT:P` when the finding needs a pre-existing row/config (e.g. an app that happens to have a build).
- `PR:L` when any logged-in user suffices.

Deltas that need a fight to survive triage: `AC:H` without a race, `SC:H` on a tenant bug, `UI:A`
unless the victim really must confirm something.

---

## 9. Finish

1. `ls -R /app/reports/<SEV>/F<id>-<slug>` shows all seven files (`00`–`05` + `meta.json`) + `evidence/`.
2. `meta.json` severity == CVSS rating == directory name. Re-read the score you computed.
3. Re-read `00` and `02` and delete any word a non-engineer would not know (no status codes, no acronyms).
4. `03` has the "How the company can confirm this" section with all five labelled parts. The "Find it in
   your own logs" part is either filled from real captured requests or honestly says "not yet
   re-tested" — never an invented timestamp, IP or log line.
5. Every claim in `01` maps to a row in `04`'s index table.
6. Only then mark the intent done, quoting the directory path.
