---
name: poc-bundle
description: How to turn a suspected bug into a PoC bundle that submit_poc replays to REPRODUCED. A finding without a REPRODUCED replay is never reported. TRIGGER - the moment you believe you have a bug, before and after report_finding, and whenever submit_poc returns anything other than REPRODUCED.
---

# poc-bundle -- prove it the way a triager will

A triager will not have your cookies, your session, your memory or your luck. They will register a
fresh account, send your requests, and compare. `submit_poc` does exactly that, twice, plus a
**negative control**. Write the bundle for that reader.

## The five rules
1. **Fresh identities in `setup`.** Register/login inside the bundle. Use `{{nonce}}` in usernames
   and emails (`att{{nonce}}@example.test`) so each run gets new accounts. Never paste a cookie,
   bearer token or CSRF token you got earlier -- extract it (`extract` from `cookie:NAME`,
   `header:NAME`, a `json` path or a `regex`).
2. **Victim objects are created, not assumed.** For IDOR/BOLA create the victim in setup with a
   *second* jar (`"jar":"victim"`), capture its id/secret into vars, then access it from the
   attacker jar. Assert with `var_equals` or `body_contains: "{{victim_secret}}"`.
3. **Assert the effect, not the status -- but assert its SHAPE, not a value you only observed.**
   `status: 200` proves nothing. Prove the leak/change: the reflected origin with credentials, the
   `Location` header pointing off-site, the computed `{{7*7}}` = `49` in a template. When the proof is
   leaked data, assert what is STABLE across a fresh deployment -- a column name (`body_contains:
   "password_hash"`), a secret/token FORMAT (`body_regex: "tok_live_[0-9a-f]{24}"`), the shape of a
   hash -- NOT a specific high-entropy value (a token, secret, flag, hash, or id) you merely saw in a
   response. That exact value is per-deployment: an independent triager who resets/reseeds the target
   gets a DIFFERENT one, so a pinned literal fails for them even though the bug is real (this is the
   single most common way a true finding fails the independent replay). If you must prove a SPECIFIC
   value leaked, extract it this run (from an authorized/setup path) into a var and compare with
   `var_equals` or `body_contains: "{{var}}"`.
4. **Always a control.** Same request without the exploit ingredient: your own object id, the
   unmodified parameter, no forged token, an allowed origin. The control must NOT satisfy the
   assertions. If submit_poc says CONTROL_PASSED, your assertion is not specific to the bug.
5. **Never assert state you did not create, or a value you only observed.** A balance, id or count that
   existed before your bundle ran (a seeded org's balance, invoice #17), AND any high-entropy secret/
   token/flag/hash you read out of a response, will differ for the next replayer (or after a reseed) and
   the proof dies. Top up / create the object in setup, extract its id/value into a var, and assert
   relations: `var_equals`, `{{var}}` in `body_contains`, or a shape such as `body_regex:
   "\"balance\":-\\d+"`. submit_poc returns `lint` warnings for this, and the confirm gate will STRIP a
   redundant pinned-literal assertion (or refuse to confirm if the whole proof rests on one) -- so write
   the shape/extracted form yourself and keep the finding.
6. **Never depend on list position.** Lists grow while you test (other users, other workers, you). If the
   proof reads an item from a list or search, filter it by something unique (`?q=<exact name>`, the object id)
   instead of hoping it is on page 1.
7. **Race conditions use `race`.** `{"step":"withdraw","n":20,"min_success":2,"assertion":{"status":200}}`
   and assert the impossible end state in a later step (negative balance, two redemptions).

## Out-of-band and delayed effects (XSS executed by staff, SSRF callbacks, bots, async jobs)
Do not stop at "the payload is stored". Prove the effect: make the payload call your request bin with a
per-run id (`/ingest/{{nonce}}`), then add a step that reads the bin with `expect` + `poll`:
```json
{"name":"oob","method":"GET","url":"https://<request-bin-host>/api/requests?bin={{nonce}}",
 "expect":{"body_contains":"\"count\":1"}, "poll":{"attempts":30,"interval_ms":5000}}
```
and assert on what arrived (the stolen cookie name, the internal URL fetched). The control uses a payload
that does not execute, so its bin stays empty.

## Skeleton
```json
{"target":"https://app.example.test","title":"Invoice IDOR exposes other orgs' memos","class":"idor",
 "setup":[
  {"name":"victim_reg","jar":"victim","method":"POST","url":"/api/register","headers":{"Content-Type":"application/json"},
   "body":"{\"email\":\"v{{nonce}}@example.test\",\"password\":\"Pw-{{nonce}}!\"}","expect":{"status_in":[200,201]}},
  {"name":"victim_inv","jar":"victim","method":"POST","url":"/api/invoices","headers":{"Content-Type":"application/json"},
   "body":"{\"memo\":\"secret-{{nonce}}\"}","extract":[{"var":"inv","json":"id"}]},
  {"name":"att_reg","jar":"attacker","method":"POST","url":"/api/register","headers":{"Content-Type":"application/json"},
   "body":"{\"email\":\"a{{nonce}}@example.test\",\"password\":\"Pw-{{nonce}}!\"}"},
  {"name":"att_inv","jar":"attacker","method":"POST","url":"/api/invoices","headers":{"Content-Type":"application/json"},
   "body":"{\"memo\":\"mine\"}","extract":[{"var":"own","json":"id"}]}],
 "steps":[{"name":"read","jar":"attacker","method":"GET","url":"/api/invoices/{{inv}}"}],
 "assert":[{"step":"read","status":200,"body_contains":"secret-{{nonce}}"}],
 "control":{"steps":[{"name":"read","jar":"attacker","method":"GET","url":"/api/invoices/{{own}}"}]}}
```
(The control reads the attacker's own invoice: 200 but without the victim's secret -> fails the assertion, as required.)

## When a pre-existing object is the only victim
If the bug can only be shown on data you cannot create (a seeded admin record), still make the
attacker identity fresh, assert on a value that only that record contains, and make the control
the same request for an object you own.

## Reading a failed replay
- `ERROR` = your bundle is broken (undefined `{{var}}`, setup `expect` failed, extract found nothing).
- `NOT_REPRODUCED` = from a clean identity the exploit did not work. Often the bug depended on
  state only your session had. Find the missing setup step or drop the finding.
- `CONTROL_PASSED` = assertions too weak. `NO_CONTROL` = add `control`.
You have 6 replays per finding. Do not spend them blindly: fix what the `failures` list says.
