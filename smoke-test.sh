#!/usr/bin/env bash
# artex-rebuild-01 smoke test — proves the scope gate (default-deny + stable-UA +
# egress annotation) and the bug-memory schema on the freshly built image, all
# self-contained inside the container (a local python target; no external egress).
set -u
IMG=artex:rebuild01
PASS=0; FAIL=0
ok(){ echo "  PASS: $1"; PASS=$((PASS+1)); }
no(){ echo "  FAIL: $1"; FAIL=$((FAIL+1)); }

cleanup(){ docker rm -f artex-smoke-off artex-smoke-on >/dev/null 2>&1 || true; }
cleanup
D1=/home/ubuntu/pentest/artex-smoke-off-data; D2=/home/ubuntu/pentest/artex-smoke-on-data
rm -rf "$D1" "$D2"; mkdir -p "$D1" "$D2"

wait_ready(){ # $1=container
  for i in $(seq 1 60); do
    docker logs "$1" 2>&1 | grep -q "recording proxy on" && return 0
    sleep 2
  done; return 1
}
start_target(){ # $1=container : benign local HTTP target on 127.0.0.1:9000
  docker exec -d "$1" bash -c 'cd /tmp && echo hello-artex-target > index.html && python3 -m http.server 9000 --bind 127.0.0.1 >/tmp/target.log 2>&1'
  sleep 2
}
# curl THROUGH the recording/attack proxy; prints the HTTP code (000 if blocked pre-connect)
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
# the target must NOT have been hit (gate blocks before upstream)
hits=$(docker exec artex-smoke-off sh -c 'wc -l < /tmp/target.log 2>/dev/null || echo 0')
echo "  target access-log lines: $hits"
docker exec artex-smoke-off sh -c 'grep -q "GET /" /tmp/target.log 2>/dev/null' && no "target WAS reached despite gate" || ok "target never reached (no egress past the gate)"

echo "=============================================================="
echo "PHASE 2 — attack ON, scope=127.0.0.1: in-scope allowed, rest refused"
echo "=============================================================="
docker run -d --name artex-smoke-on \
  -e ARTEX_ATTACK_ENABLED=1 -e ARTEX_SCOPE=127.0.0.1 \
  -e "ARTEX_ATTACK_UA=ARTEX-Pentest/1.0 (smoke-test; contact: test@example.com)" \
  -v "$D2":/app/data "$IMG" >/dev/null
wait_ready artex-smoke-on || { echo "backend not ready"; docker logs artex-smoke-on 2>&1 | tail -20; cleanup; exit 1; }
echo "--- startup gate log ---"; docker logs artex-smoke-on 2>&1 | grep -i scopegate | head -4
docker logs artex-smoke-on 2>&1 | grep -qi "ATTACK ENABLED" && ok "startup announces ATTACK ENABLED with scope" || no "no ATTACK ENABLED log"
docker logs artex-smoke-on 2>&1 | grep -qi "capture forced ON" && ok "attack-on forced traffic capture ON (egress is gated+recorded)" || no "capture not forced on"
start_target artex-smoke-on
# in-scope 127.0.0.1 -> allowed, reaches target
code=$(via_proxy artex-smoke-on http://127.0.0.1:9000/)
echo "  in-scope 127.0.0.1 via proxy -> HTTP $code"
[ "$code" = "200" ] && ok "in-scope request allowed (200)" || no "in-scope expected 200, got $code"
docker exec artex-smoke-on sh -c 'grep -q "GET /" /tmp/target.log 2>/dev/null' && ok "in-scope request actually reached the target" || no "in-scope request did not reach target"
# stable UA stamped?
docker exec artex-smoke-on sh -c 'grep -q "ARTEX-Pentest/1.0 (smoke-test" /tmp/target.log 2>/dev/null' && ok "stable identifiable User-Agent was stamped on the egress" || no "stable UA not seen by target"
# out-of-scope -> refused, no egress
code=$(via_proxy artex-smoke-on http://blocked.invalid/)
echo "  out-of-scope blocked.invalid via proxy -> HTTP $code"
[ "$code" = "403" ] && ok "out-of-scope host refused (403) even with attack on" || no "out-of-scope expected 403, got $code"
# egress annotation recorded in the traffic capture?
echo "--- traffic capture: X-ARTEX annotation on the recorded in-scope exchange ---"
docker exec artex-smoke-on python3 - <<'PY'
import glob,sqlite3,sys
dbs=glob.glob('/app/data/traffic/_index/index.sqlite')
if not dbs: print("  (no traffic index yet)"); sys.exit(0)
c=sqlite3.connect(dbs[0]);
try:
  rows=c.execute("select req_head from exchange_bodies where req_head like '%X-ARTEX-Captured-UTC%' limit 1").fetchall()
except Exception as e:
  print("  query err",e); sys.exit(0)
if rows:
  for line in rows[0][0].splitlines():
    if line.startswith('X-ARTEX'): print("   ",line)
  print("  ANNOTATION-PRESENT")
else:
  print("  no annotated exchange found")
PY

echo "=============================================================="
echo "PHASE 3 — bug-memory schema present + seeded at runtime"
echo "=============================================================="
docker exec artex-smoke-on python3 - <<'PY'
import sqlite3
c=sqlite3.connect('/app/data/artex.sqlite')
for t in ('bug_memory_primitives','bug_memory_edges','bug_memory_chains'):
    n=c.execute("select count(*) from sqlite_master where type='table' and name=?", (t,)).fetchone()[0]
    print(f"  table {t}: {'present' if n else 'MISSING'}")
edges=c.execute("select count(*) from bug_memory_edges").fetchone()[0]
print(f"  bug_memory_edges seeded rows: {edges}")
sample=c.execute("select from_kind,to_kind from bug_memory_edges where from_kind='leaked_key'").fetchall()
print(f"  leaked_key chains_into: {[t for _,t in sample]}")
PY

echo "=============================================================="
echo "PHASE 4 — generalized report skill baked into the image"
echo "=============================================================="
docker exec artex-smoke-on sh -c 'grep -qi "the receiving company" /app/skills/h1-report/SKILL.md && ! grep -qi "whop" /app/skills/h1-report/SKILL.md' \
  && ok "h1-report skill is target-neutral (no Whop, has 'the receiving company')" || no "report skill not generalized in image"

echo
echo "=============================================================="
echo "RESULT: $PASS passed, $FAIL failed"
echo "=============================================================="
cleanup
exit $FAIL
