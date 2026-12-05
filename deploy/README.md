# ARTEX — deploy & operate (artex-rebuild-01)

ARTEX is an autonomous LLM pentest system. This build adds four things on top of the
upstream bcyw/ARTEX fork: **durable bug-memory with exploit-chain reasoning**,
**instrumented-reproducibility evidence**, **plain-English reproducible reports**, and a
**mandatory, default-deny scope gate** that makes it safe to point at any *authorized*
target.

> **Authorization is required and enforced.** Attack egress is OFF by default. ARTEX
> refuses every target until you configure an explicit allow-scope **and** turn attack on.
> Only run it against targets you are authorized to test.

## One-command deploy

```bash
cd <repo root>                      # the directory with docker-compose.deploy.yml
cp .env.deploy.example .env         # then edit .env (LLM key; scope optional for now)
docker compose -f docker-compose.deploy.yml up -d --build
# open http://localhost:8787
```

The image builds entirely from source in Docker (`--target source`): the host needs only
Docker. Embedded SQLite, embedded web UI, and the one-click self-update flow are preserved.

On boot with attack OFF you will see:

```
[scopegate] ATTACK DISABLED (shipped default) — ALL attack/recon egress is refused.
```

That is the safe state: you can browse the UI, review findings, and configure, but nothing
is attacked.

## Arm it against an authorized target

Set **both** of these (in `.env`, or at runtime in the UI), then re-up:

```bash
# in .env
ARTEX_SCOPE=example.com,api.example.com,203.0.113.0/24
ARTEX_ATTACK_ENABLED=1
```
```bash
docker compose -f docker-compose.deploy.yml up -d
```

Now you will see:

```
[scopegate] ATTACK ENABLED — allow-scope: 0 hosts, 2 domain-suffixes, 0 ips, 1 cidrs. Out-of-scope egress is REFUSED.
[scopegate] attack enabled → traffic capture forced ON so all egress routes through the gate and is recorded
```

**What the gate does:** every attack/recon request is routed through ARTEX's recording
proxy, which checks the destination host against your allow-scope *before the request
leaves the container*. A host that is not in scope gets a local `403` with
`X-ARTEX-Scope-Block` and never egresses. A domain in scope covers all its subdomains; IPs
and CIDRs are matched numerically. The LLM provider connection is direct and never gated.

### Three ways to set scope (any combination; unioned)

1. **`ARTEX_SCOPE`** env — quickest for a single target.
2. **`data/scope.allow`** — one host/domain/IP/CIDR per line (`#` comments allowed).
   Hot-reloaded within ~20s; good for a longer list under version control.
3. **In the UI / during a run** — `add_task_scope` / `add_company_scope`. The gate reloads
   these from the database within ~20s.

To **disarm**: set `ARTEX_ATTACK_ENABLED=0` (or toggle `attack_enabled` off in settings) and
re-up. The gate denies everything again on the next refresh.

## The four upgrades (what you get)

- **Bug memory + exploit-chain reasoning.** Every confirmed finding is distilled into a
  durable, cross-target *exploit primitive* (leaked key, IDOR, open redirect, auth gap,
  SSRF, …) aggregated by type+tech with a recurrence count, plus a seeded "chains-into"
  playbook (e.g. leaked key → enumerate → privilege escalation; open redirect → token theft
  → account takeover). The planner is reminded of relevant primitives every round and can
  `recall_bug_memory` to chain a known primitive into a new multi-step finding on the
  current target. Stored in `bug_memory_primitives` / `_edges` / `_chains`.
- **Reproducibility.** Every captured request records the full request line + headers +
  body, the exact UTC time, the **egress source IP** the target saw, and a **stable
  identifiable User-Agent** (`ARTEX_ATTACK_UA`); every response records status + headers +
  body. ARTEX's clean-state re-verification re-runs a finding from a fresh session and marks
  it **reproduced** (verified now) or **fixed** (not reproducible) or **inconclusive**,
  honestly.
- **Readable reports.** Each report **leads in plain English** (what someone can do, who is
  affected, how bad) with the deep recreation steps lower down, plus a **"How the company
  can confirm this"** block: copy-paste repro, expected-vs-observed, preconditions,
  **find-it-in-your-logs** (our UTC time + egress IP + User-Agent + which log to search), and
  an "if you can't reproduce" list. See the `h1-report` skill.
- **Scope-gated container** — this document.

## Ports & data

- `8787` — web UI + API (bound to `127.0.0.1` by default; set `ARTEX_BIND=0.0.0.0` to expose).
- `8788` — the internal recording/attack proxy (NOT published; it is the egress chokepoint).
- `./data` — persistent SQLite business DB, traffic capture, `jwt.key`, and optional
  `scope.allow`. Back this up; it survives container rebuilds.

## Safety invariants

- The gate is **default-deny**: an empty/unset scope with attack on refuses every target
  (you will see a WARNING that the allow-scope is empty).
- The gate only intercepts egress routed through the recording proxy. Enabling attack
  **forces traffic capture on** so this always holds; do not disable capture while attack is
  enabled. If you run with `--proxy` unset, ARTEX warns loudly that egress cannot be gated.
- Scope changes take effect within ~20s (no restart needed).
