# spine — deterministic control plane

Merged into this repository as `github.com/bcyw/artex/spine`, with the application-side
opt-in isolated in `github.com/bcyw/artex/spinewire`.

## Why it exists

Two engagements produced **0 findings against 25,246 activity rows and 8,532 discovered
assets**. The diagnosis was not reasoning quality. Four facts that must be deterministic
were being left to an LLM loop:

1. **Which hosts may be contacted** — target selection and contact authorisation were the
   same variable, so a host named by hostname was authorised by resolved address. An
   appliance whose certificate carries a DNS SAN and no IP SAN could never be reached.
2. **How a certificate is validated** — policy fields existed in the binary but were
   unreachable.
3. **How many authentication attempts may be spent** — there was no budget, so the scanner
   drove a console into `429 AUTHENTICATION_FAILED_LIMIT_REACHED` and locked its own
   operator out of the device under test.
4. **When a discovered fact becomes a finding** — there was no promotion path at all.
   Discovery wrote assets; nothing converted them.

The rule that governs every item below: **if a behaviour must be guaranteed, it belongs in
Go, not in a prompt.** A prompt rule is a suggestion; a type is a constraint.

## Packages

| Package | Responsibility |
|---|---|
| `scopegate` | target selection vs contact authorisation; the allow-list (D1) |
| `tlspolicy` | name-to-address binding, per-target strict / pinned / skip (D2, D3) |
| `authbudget` | authentication attempt budget, 429 and Retry-After handling (D4) |
| `promote` | deterministic promotion of a discovery tuple to a candidate (D6) |
| `finding` | candidate → refuted \| verified, evidence gate, differential controls (D7, D9) |
| `memory` | episodic / semantic / fp_ledger / inbox / lineage + migrations (D11) |
| `inbox` | external instruction ingress with mechanical provenance (D12) |
| `dial` | the single choke point composing D1–D4 before any connection (D10) |
| `toolchain` | required-binary doctor (D5) |
| `compact` | fail-soft context compaction (D8) |
| `recipes` | request composition; receives a `Client`, never constructs one |
| `exploit` | known-vulnerability knowledge: CVE pool, attempt dedup, mapper adapters |

## The one rule

`dial` is the only package permitted to open a socket.
`TestD10_NoDirectDialOutsideChokePoint` enforces this statically over the whole subtree,
matching code with comments stripped.

## Opting in

Everything is gated on one variable:

```
ARTEX_SPINE=1        # unset = behave exactly as before
ARTEX_ALLOW=...      # contact authorisation. Falls back to ARTEX_SCOPE when unset.
ARTEX_AUTH_PER_HOUR=10
```

`spinewire` is the only place the application touches the spine, so the opt-in is
reviewable in one file. Two call sites are wired today:

- `server/route_discovery.go` — authorise a discovered host **by name** against
  `ARTEX_ALLOW` (D1).
- `server/assets.go` — promote a discovered `(host, port, service)` tuple to a candidate
  finding on asset ingest, carrying `asset:<id>` as the evidence reference (D6).

Both are no-ops with the flag unset.

## Tests

Every item has a named acceptance test. The ones that matter most:

```
TestD1_NameAuthorisedAddressIsNot   name permitted; the same address written literally refused
TestD1_ScopeFallsBackWhenAllowUnset  backward compatible with the pre-spine variable
TestD4_FiveThenBackoff              replays the real 5-attempt-then-429 lockout
TestD6_PromotesOnceAndRequiresEvidence  dedupes; refuses a tuple with no evidence
TestD10_NoDirectDialOutsideChokePoint   static, whole subtree
```

## Merge notes

The library was built in three independent lanes against a written spec, then merged.
The merge caught a real cross-lane defect: the recipe layer type-asserted to
`*http.Client` and rewired `CheckRedirect` to enforce its own redirect limit. Following a
`Location` is an outbound request to a host the scope gate never authorised, so that
policy was removed and two tests were rewritten to pin the boundary instead.
