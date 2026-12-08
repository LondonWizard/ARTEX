#!/usr/bin/env python3
"""routegen -- infer UNLINKED API routes from the routes you have already seen.

Real apps expose endpoints no page links to (exports, bulk/batch ops, previews, admin/internal twins, v2 copies).
Flat wordlists rarely hit them because they are multi-segment (/api/v1/<resource>/<action>). This builds candidates
from the target's OWN structure: every observed directory prefix x (observed path words + a standard action/sub-resource
vocabulary), every observed collection item (/x/<id>/...) x the same, and version/namespace twins of observed prefixes.

usage:  routegen.py [--vocab words.txt] [--max 6000] < urls.txt > candidates.txt
        urls.txt = any observed URLs or paths, one per line (your own requests, crawl output, the asset inventory,
                   links/JSON keys you saw). Output = paths WITHOUT the leading slash, ready for
        ffuf -u https://HOST/FUZZ -w candidates.txt -mc all -fc 404 [-X POST]
Stdlib only. Prints nothing but candidates (stats on stderr).
"""
import re
import sys
from urllib.parse import urlsplit

ACTIONS = """export exports import imports bulk batch search query filter preview render download downloads upload uploads
attachments files file sync report reports stats statistics summary history audit audit-log logs activity events admin
internal private debug config configuration settings preferences options webhooks webhook callback callbacks hooks test
verify validate check confirm approve approval approvals reject cancel void refund refunds reset invite invites share
shares sharing token tokens keys api-keys apikeys secret secrets credentials sessions members users roles permissions
notes comments templates template schedule scheduled jobs tasks queue retry replay resend simulate dry-run estimate quote
convert merge split clone copy duplicate archive restore transfer move assign link unlink metadata meta raw full detail
details legacy old new next beta v2 v3 health status ping metrics version info me self current all count export.csv
export.json csv json xml pdf print feed rss lookup resolve fetch proxy redirect url image avatar thumbnail notify
notifications messages email emails sms otp mfa 2fa recovery backup backups snapshot snapshots migrate import-status
graphql openapi.json swagger.json docs api-docs schema recent latest pending public shared bulk-import bulk-export
bulk-update bulk-delete""".split()
RESOURCES = """files documents docs templates shares password passwords account accounts users user admin settings config
features flags feature-flags reports exports imports invoices payments payouts transfers orders customers teams members
orgs organizations companies projects tickets webhooks tokens keys sessions auth oauth sso billing subscriptions plans
notifications messages uploads attachments media images logs audit jobs tasks search internal debug system health metrics
backup backups console support partners integrations apps vendors approvals workflows roles permissions groups invites
profile me wallet wallets ledger transactions refunds credits coupons discounts employees directory people records data
storage assets content pages posts comments reviews events calendar schedule devices""".split()
# the most common action/sub-resource names on REST-ish APIs; tried for every resource before the long tail
TOP = """export import download upload preview search reset verify confirm status history stats settings config share
recent bulk bulk-import batch approve cancel refund invite token keys admin""".split()
TWINS = {"v1": ["v2", "v0", "v3", "internal", "beta"], "v2": ["v1", "v3"], "api": ["internal", "admin", "private", "_api"],
         "public": ["internal", "private", "admin"], "user": ["admin"], "users": ["admin"], "app": ["admin", "internal"]}
IDLIKE = re.compile(r"^(\d+|[0-9a-f]{8,}|[0-9a-f-]{36}|[A-Za-z0-9_-]{22,})$", re.I)


def norm(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    p = urlsplit(line).path if "://" in line else line.split("?")[0].split("#")[0]
    p = "/" + p.strip("/")
    return p if len(p) < 300 else None


def main():
    args = sys.argv[1:]
    cap = int(args[args.index("--max") + 1]) if "--max" in args else 6000
    vocab = []
    if "--vocab" in args:
        vocab = [w.strip() for w in open(args[args.index("--vocab") + 1]) if re.fullmatch(r"[A-Za-z0-9_.-]{2,40}", w.strip())]
    seen, prefixes, words = set(), set(), set(vocab)
    items = {}  # collection path -> one representative item path (/x -> /x/123)
    for line in sys.stdin:
        p = norm(line)
        if not p:
            continue
        seen.add(p)
        segs = [s for s in p.split("/") if s]
        for i, s in enumerate(segs):
            if IDLIKE.match(s):
                if i:
                    items.setdefault("/" + "/".join(segs[:i]), "/" + "/".join(segs[: i + 1]))
                break  # deeper segments hang off a concrete item; its collection is enough
            if re.fullmatch(r"[A-Za-z0-9_-]{2,40}", s):
                words.add(s)
            prefixes.add("/" + "/".join(segs[: i + 1]))
    vocab_all = list(dict.fromkeys(ACTIONS + sorted(words)))
    out, outset = [], set()

    def add(path):
        path = re.sub(r"/+", "/", path)
        if path not in seen and path not in outset:
            outset.add(path)
            out.append(path)

    def rank(b):  # API-shaped and collection-like bases first, shallow before deep
        api = any(x in b.lower() for x in ("/api", "/v1", "/v2", "/internal", "/admin", "/graphql", "/rest"))
        return (0 if api else 1, 0 if b in items else 1, b.count("/"), b)
    bases = sorted(prefixes | {"/"}, key=rank)
    bases = bases[:400] + [items[c] for c in sorted(items, key=rank)][:200]
    # 1) twins of observed prefixes (version / namespace siblings), applied to observed routes
    for p in sorted(seen):
        segs = p.strip("/").split("/")
        for i, s in enumerate(segs):
            for alt in TWINS.get(s.lower(), []):
                add("/" + "/".join(segs[:i] + [alt] + segs[i + 1:]))
    # 2) two-level <resource>/<action> under each API root and the site root, even when <resource> itself is not a
    #    route (common in API frameworks). Resources the target itself uses come first, then generic SaaS resources.
    roots = ["/"] + [b for b in sorted(prefixes, key=rank) if b.count("/") <= 2 and rank(b)[0] == 0][:2]
    coll = {c.rsplit("/", 1)[-1] for c in items}
    own = sorted(words, key=lambda w: (w not in coll, w))
    nouns = list(dict.fromkeys(own[:60] + RESOURCES + own[60:]))[:220]
    for acts in (TOP, [a for a in ACTIONS if a not in TOP]):
        for n in nouns:
            for r in roots:
                base = (r.rstrip("/") + "/" + n) if r != "/" else "/" + n
                add(base)
                for w in acts:
                    add(base + "/" + w)
    # 3) base x standard actions (all observed bases), then base x the target's own vocabulary
    for vocab_set in (ACTIONS, sorted(words - set(ACTIONS))):
        for b in bases:
            for w in vocab_set:
                add((b.rstrip("/") + "/" + w) if b != "/" else "/" + w)
    out = out[:cap]
    print(f"routegen: {len(seen)} observed, {len(bases)} bases, {len(vocab_all)} words -> {len(out)} candidates", file=sys.stderr)
    for p in out:
        print(p.lstrip("/"))


if __name__ == "__main__":
    main()
