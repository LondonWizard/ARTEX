---
name: route-inference
description: Find UNLINKED endpoints -- routes no page, script or API response points to (exports, bulk/batch operations, previews, downloads/uploads, resets, admin or internal twins, v2 copies). TRIGGER - once the linked surface of a host is mapped (pages crawled, API calls seen) and before declaring a host covered; whenever a resource family is known but its operations are not; whenever flat wordlist fuzzing returned only the routes you already knew.
---

# route-inference -- the endpoints nobody links to

Crawling and reading the UI only finds what the app chooses to show. Real applications also serve routes that
no page references: a file download helper, a bulk import, a preview renderer, a password-reset step, an admin
twin of a user endpoint, an older API version. They are often where the medium-difficulty bugs live, because they
were written for one internal caller and never hardened. A flat wordlist misses them because they are TWO levels
deep (`<resource>/<action>`) and the parent `<resource>` is frequently not a route at all (it returns 404).

## Method
1. **Collect what you know.** Write every URL/path you have seen for the host (your own requests, crawl output,
   the endpoint assets, links and paths inside JSON/HTML/JS) into a file, one per line. More input = better guesses:
   the generator reuses the target's own prefixes and vocabulary first.
2. **Generate candidates from the target's own structure.**
   ```
   python3 /app/skills/route-inference/scripts/routegen.py --max 15000 < known.txt > cand.txt
   ```
   It emits, in priority order: version/namespace twins of observed routes (`/api/v1/x` -> `/api/v2/x`,
   `/internal/v1/x`, `/admin/...`); `<resource>/<action>` pairs under the site root and the main API roots (resources
   the target uses first, then common SaaS resources; the most common actions first); then every observed prefix and
   collection item x standard actions. Already-observed paths are excluded.
3. **Probe in the background, compare against the 404 baseline.**
   ```
   ffuf -u https://HOST/FUZZ -w cand.txt -mc all -fc 404 -t 20 -rate 30 -s -o routes-get.json -of json [-H 'Cookie: ...']
   ```
   Run it once unauthenticated and once with a normal user's session (many routes 404 or 401 differently per role).
   Check the wildcard baseline first (`/zz-<random>`): if unknown paths return 200, filter by size (`-fs`) instead.
4. **Read the status as an existence signal, not as success.** `405` = the path exists with another method (re-probe
   with POST/PUT); `401`/`403` = exists, needs a principal (try each identity you hold); `400`/`422` = exists and
   wants parameters (read the error body for parameter names); `200`/`302` = exists. Only `404` (and the wildcard
   size) means absent.
5. **Hand off.** Record each new route as an endpoint asset (method, status by identity, required parameters from
   the error body) and one fact. Then test it like any other endpoint: whose data does it return, which identity may
   call it, what does it do with file names, URLs, templates or amounts it accepts. Unlinked routes are where
   authorization checks and input handling are most often missing.

## Rules
- Stay within the program's rate limit (the defaults above are 30 rps); never fuzz destructive verbs (DELETE) blindly.
- Stay in scope: only the hosts you were given.
- A route that exists is not a finding. A finding still needs impact and a replayable PoC (submit_poc).
