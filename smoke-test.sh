#!/usr/bin/env bash
# artex-rnd2 smoke test (artex-rnd-improve-01) — proves the scope gate (default-deny + stable-UA +
# egress annotation) and the bug-memory schema on the freshly built image, all
# self-contained inside the container (a local python target; no external egress).
set -u

# --- scope assertion (deepseek-node1-harden-01, 2026-12-05) --------------------------------------
# ARTEX smoke/build containers run ONLY on r740 (192.168.50.80), NEVER on a DeepSeek B300 serving
# node. On 2026-12-05 an ARTEX/Mullvad container run on node1 (a serving B300) with --network host
# blackholed the host and took it dark for ~80 min. Serving boxes carry /etc/deepseek-serving-box
# (and a /usr/local/bin/docker guard). Refuse here if that marker is present.
if [ -e /etc/deepseek-serving-box ]; then
  echo "REFUSED: $(hostname) is a DeepSeek B300 SERVING box (/etc/deepseek-serving-box present)." >&2
  echo "Run the ARTEX smoke test on r740 (192.168.50.80), not on a serving node." >&2
  echo "  $(head -1 /etc/deepseek-serving-box 2>/dev/null)" >&2
  exit 3
fi
# -------------------------------------------------------------------------------------------------

IMG=${IMG:-artex:rnd2}
PASS=0; FAIL=0
ok(){ echo "  PASS: $1"; PASS=$((PASS+1)); }
no(){ echo "  FAIL: $1"; FAIL=$((FAIL+1)); }

cleanup(){ docker rm -f artex-smoke-off artex-smoke-on >/dev/null 2>&1 || true; }
cleanup
D1=/home/ubuntu/pentest/artex-smoke-off-data; D2=/home/ubuntu/pentest/artex-smoke-on-data
rm -rf "$D1" "$D2"; mkdir -p "$D1" "$D2"

wait_ready(){ for i in $(seq 1 60); do docker logs "$1" 2>&1 | grep -q "recording proxy on" && return 0; sleep 2; done; return 1; }
start_target(){ docker exec -d "$1" bash -c 'cd /tmp && echo hello-artex-target > index.html && python3 -m http.server 9000 --bind 127.0.0.1 >/tmp/target.log 2>&1'; sleep 2; }
via_proxy(){ docker exec "$1" curl -sS -m 10 -x http://127.0.0.1:8788 "$2" -o /dev/null -w '%{http_code}' 2>/dev/null; }

echo "=============================================================="
echo "PHASE 1 — attack OFF (shipped default): everything is refused"
echo "=============================================================="
docker run -d --name artex-smoke-off -v "$D1":/app/data "$IMG" >/dev/null
wait_ready artex-smoke-off || { echo "backend did not become ready"; docker logs artex-smoke-off 2>&1 | tail -20; cleanup; exit 1; }
echo "--- startup gate log ---"; docker logs artex-smoke-off 2>&1 | grep -i scopegate | head -3
docker logs artex-smoke-off 2>&1 | grep -qi "ATTACK DISABLED" && ok "startup announces ATTACK DISABLED (default)" || no "no ATTACK DISABLED log"
start_target artex-smoke-off
code=$(via_proxy artex-smoke-off http://127.0.0.1:9000/)
echo "  in-container target via proxy, attack off -> HTTP $code"
[ "$code" = "403" ] && ok "local target refused by gate while attack disabled (403)" || no "expected 403, got $code"
docker exec artex-smoke-off sh -c 'grep -q "GET /" /tmp/target.log 2>/dev/null' && no "target WAS reached despite gate" || ok "target never reached (no egress past the gate)"

echo "=============================================================="
echo "PHASE 2 — attack ON, scope=127.0.0.1: in-scope allowed, rest refused"
echo "=============================================================="
docker run -d --name artex-smoke-on \
  -e ARTEX_ATTACK_ENABLED=1 -e ARTEX_SCOPE=127.0.0.1 -e ARTEX_SCOPEGATE_ALLOW_LOOPBACK=1 \
  -e "ARTEX_ATTACK_UA=ARTEX-Pentest/1.0 (smoke-test; contact: test@example.com)" \
  -v "$D2":/app/data "$IMG" >/dev/null
wait_ready artex-smoke-on || { echo "backend not ready"; docker logs artex-smoke-on 2>&1 | tail -20; cleanup; exit 1; }
echo "--- startup gate log ---"; docker logs artex-smoke-on 2>&1 | grep -i scopegate | head -4
docker logs artex-smoke-on 2>&1 | grep -qi "ATTACK ENABLED" && ok "startup announces ATTACK ENABLED with scope" || no "no ATTACK ENABLED log"
docker logs artex-smoke-on 2>&1 | grep -qi "capture forced ON" && ok "attack-on forced traffic capture ON (egress is gated+recorded)" || no "capture not forced on"
start_target artex-smoke-on
code=$(via_proxy artex-smoke-on http://127.0.0.1:9000/)
echo "  in-scope 127.0.0.1 via proxy -> HTTP $code"
[ "$code" = "200" ] && ok "in-scope request allowed (200)" || no "in-scope expected 200, got $code"
docker exec artex-smoke-on sh -c 'grep -q "GET /" /tmp/target.log 2>/dev/null' && ok "in-scope request actually reached the target" || no "in-scope request did not reach target"
code=$(via_proxy artex-smoke-on http://blocked.invalid/)
echo "  out-of-scope blocked.invalid via proxy -> HTTP $code"
[ "$code" = "403" ] && ok "out-of-scope host refused (403) even with attack on" || no "out-of-scope expected 403, got $code"

echo "--- traffic capture: stamped UA + X-ARTEX annotation on the recorded exchange ---"
RES=$(docker exec -i artex-smoke-on python3 - <<'PY'
import glob,sqlite3,sys
dbs=glob.glob('/app/data/traffic/_index/index.sqlite')
if not dbs: print("SMOKE_UA=MISS SMOKE_ANN=MISS (no traffic index)"); sys.exit(0)
c=sqlite3.connect(dbs[0])
rows=c.execute("select req_head from exchange_bodies").fetchall()
ua=ann=False
for (rh,) in rows:
    if not rh: continue
    if 'ARTEX-Pentest/1.0 (smoke-test' in rh: ua=True
    if 'X-ARTEX-Captured-UTC' in rh:
        ann=True
        for line in rh.splitlines():
            if line.startswith('X-ARTEX'): print("   ",line.strip())
print(f"SMOKE_UA={'OK' if ua else 'MISS'} SMOKE_ANN={'OK' if ann else 'MISS'}")
PY
)
echo "$RES"
echo "$RES" | grep -q "SMOKE_UA=OK"  && ok "stable identifiable User-Agent was stamped on the egress (seen in capture)" || no "stamped UA not found in capture"
echo "$RES" | grep -q "SMOKE_ANN=OK" && ok "X-ARTEX egress annotation (IP/UTC) recorded on the exchange" || no "egress annotation not found in capture"

echo "=============================================================="
echo "PHASE 3 — bug-memory schema present + seeded at runtime"
echo "=============================================================="
RES3=$(docker exec -i artex-smoke-on python3 - <<'PY'
import sqlite3
c=sqlite3.connect('/app/data/artex.sqlite')
allok=True
for t in ('bug_memory_primitives','bug_memory_edges','bug_memory_chains'):
    n=c.execute("select count(*) from sqlite_master where type='table' and name=?", (t,)).fetchone()[0]
    print(f"  table {t}: {'present' if n else 'MISSING'}")
    allok = allok and n==1
edges=c.execute("select count(*) from bug_memory_edges").fetchone()[0]
print(f"  bug_memory_edges seeded rows: {edges}")
sample=[t for _,t in c.execute("select from_kind,to_kind from bug_memory_edges where from_kind='leaked_key'")]
print(f"  leaked_key chains_into: {sample}")
print(f"SMOKE_BM={'OK' if (allok and edges>=15 and sample) else 'MISS'}")
PY
)
echo "$RES3"
echo "$RES3" | grep -q "SMOKE_BM=OK" && ok "bug-memory tables present + chain playbook seeded" || no "bug-memory schema/seed check failed"

echo "=============================================================="
echo "PHASE 4 — generalized report skill baked into the image"
echo "=============================================================="
docker exec artex-smoke-on sh -c 'grep -qi "the receiving company" /app/skills/h1-report/SKILL.md && ! grep -qi "whop" /app/skills/h1-report/SKILL.md' \
  && ok "h1-report skill is target-neutral (no Whop, has 'the receiving company')" || no "report skill not generalized in image"

echo "=============================================================="
echo "PHASE 5 — HTTPS CONNECT scope decision (pre-gate leak fix)"
echo "=============================================================="
# Out-of-scope HTTPS CONNECT must be refused ON THE CONNECT LINE, before any
# upstream dial. curl through the proxy to an out-of-scope HTTPS host must NOT
# return 200, and the log must show the CONNECT-line refusal (0 egress to target).
hcode=$(docker exec artex-smoke-on curl -sS -m 8 -x http://127.0.0.1:8788 https://blocked.invalid/ -o /dev/null -w '%{http_code}' 2>/dev/null)
echo "  out-of-scope HTTPS CONNECT blocked.invalid via proxy -> HTTP ${hcode:-000}"
[ "$hcode" != "200" ] && ok "out-of-scope HTTPS CONNECT not served (refused)" || no "out-of-scope HTTPS CONNECT returned 200"
docker logs artex-smoke-on 2>&1 | grep -Eqi "dial refused before connect|BLOCK CONNECT blocked.invalid" \
  && ok "HTTPS CONNECT refused on the CONNECT line before dialing (0 egress) — the pre-gate leak fix" \
  || no "no CONNECT-line refusal log for the out-of-scope HTTPS host"

echo "=============================================================="
echo "PHASE 6 — oracle verification spine + corroboration schema"
echo "=============================================================="
RES6=$(docker exec -i artex-smoke-on python3 - <<'PY'
import sqlite3
c=sqlite3.connect('/app/data/artex.sqlite')
allok=True
for t in ('oracle_receipts','bug_memory_confirmations','oracle_signing_key'):
    n=c.execute("select count(*) from sqlite_master where type='table' and name=?", (t,)).fetchone()[0]
    print(f"  table {t}: {'present' if n else 'MISSING'}")
    allok = allok and n==1
# the four-state verdict CHECK must be in the receipts table DDL
ddl=c.execute("select sql from sqlite_master where name='oracle_receipts'").fetchone()
fourstate = ddl and all(v in ddl[0] for v in ('CONFIRMED','NOT_REPRODUCED','INCONCLUSIVE','SKIPPED'))
print(f"  oracle_receipts four-state verdict CHECK: {'present' if fourstate else 'MISSING'}")
print(f"SMOKE_ORACLE={'OK' if (allok and fourstate) else 'MISS'}")
PY
)
echo "$RES6"
echo "$RES6" | grep -q "SMOKE_ORACLE=OK" && ok "oracle receipt + corroboration tables present (4-state, signed-receipt ready)" || no "oracle schema check failed"

echo
echo "=============================================================="
echo "RESULT: $PASS passed, $FAIL failed"
echo "=============================================================="
cleanup
exit $FAIL
