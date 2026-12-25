#!/usr/bin/env python3
"""cvss_score.py -- one CLI for CVSS v4.0 base scoring, used by the h1-report skill.

Prefers the reference `cvss` package (a faithful port of FIRST's cvss-v4-calculator,
which is what a triager pastes the vector into) and falls back to the bundled
stdlib-only implementation if the package is absent, so scoring never fails.

Usage:
    ./cvss_score.py CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N
    ./cvss_score.py --json <vector>     machine-readable
    ./cvss_score.py --self-test         compare both engines on the program's vectors
    ./cvss_score.py --legend           metric legend + the vector to use per class
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

try:
    from cvss import CVSS4 as _Ref
    ENGINE = "cvss-py"          # reference port of FIRST's calculator
except Exception:
    _Ref = None
    ENGINE = "embedded"

import cvss40 as _Emb            # stdlib fallback, always available


def _severity(s):
    if s == 0.0:
        return "None"
    if s < 4.0:
        return "Low"
    if s < 7.0:
        return "Medium"
    if s < 9.0:
        return "High"
    return "Critical"


def score(vector):
    """Return (score, severity, engine)."""
    if _Ref is not None:
        s = float(_Ref(vector).base_score)
        return s, _severity(s), ENGINE
    s = float(_Emb.score(vector))
    return s, _severity(s), ENGINE


# The vectors this program uses, so every report in a class scores identically.
CLASS_VECTORS = {
    "anonymous account takeover (mint/forge a session)":
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
    "anonymous account takeover, read+write as the user":
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "anonymous bulk PII (emails/phones/CRM rows)":
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
    "anonymous money movement / billing forgery":
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N",
    "credential/API-key exposure (live key handed out)":
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
    "stored XSS on a tenant app origin":
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:N/SC:L/SI:L/SA:N",
    "paywall/entitlement bypass (paid content readable)":
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
    "id you must already know (metadata, aggregates, private detail)":
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    "information disclosure with no path onward (maps, manifests, versions)":
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    "SSRF (server fetches a URL you choose)":
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N",
    "requires a logged-in user":
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
}

LEGEND = """CVSS v4.0 -- metric legend and the class vectors used on this program
=======================================================================
Exploitability
  AV  Attack Vector      N network (an HTTP request) | A adjacent | L local | P physical
  AC  Attack Complexity  L low (just send it) | H high (race, brute force, special state)
  AT  Attack Requirements P present (victim must hold a session, a row must pre-exist,
                          a non-default config) | N none (works cold, anonymously)
  PR  Privileges Required N none | L low (any logged-in user) | H admin
  UI  User Interaction   N none (server-to-server) | P passive (victim loads a page)
                          | A active (victim must click and confirm)

Vulnerable-system impact (the component you are reporting)
  VC/VI/VA  H high | L low | N none
    C = data readable, I = data/state changeable (money!), A = service availability

Subsequent-system impact (anything beyond that component -- replaces 3.1's Scope)
  SC/SI/SA  H high | L low | N none
  Use S ('Safety') only in environmental metrics, never in a base vector.

Two traps that change the score and are easy to get wrong
  * EQ3 in the scoring algorithm looks at VC and VI only; VA does not participate.
  * Adding SC:L/SI:L for "it also stains the platform" is legitimate; adding SC:H
    for a single-tenant bug is not.

Class vectors (scored live below, so no memorised numbers)
"""


def _selftest():
    print("engine: %s" % ENGINE)
    ok = True
    for name, vec in CLASS_VECTORS.items():
        s, sev, _ = score(vec)
        emb = float(_Emb.score(vec))
        agree = "same" if abs(s - emb) < 1e-9 else "fallback says %.1f" % emb
        print("%-62s %.1f %-8s %s" % (name[:62], s, sev, agree))
        if abs(s - emb) > 1e-9:
            ok = False
    # canonical anchors from FIRST's published examples
    for vec, want in (
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
    ):
        s, _, _ = score(vec)
        if abs(s - want) > 1e-9:
            print("ANCHOR MISMATCH %s want %.1f got %.1f" % (vec, want, s))
            ok = False
    print("anchors: %s" % ("ok" if ok else "FAILED"))
    return 0 if ok else 1


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    if argv[1] == "--legend":
        print(LEGEND)
        for name, vec in CLASS_VECTORS.items():
            s, sev, _ = score(vec)
            print("  %-62s %4.1f  %-8s  %s" % (name[:62], s, sev, vec.replace("CVSS:4.0/", "")))
        return 0
    if argv[1] == "--self-test":
        return _selftest()
    if argv[1] == "--json":
        s, sev, eng = score(argv[2])
        print(json.dumps({"vector": argv[2], "score": s, "severity": sev, "engine": eng}))
        return 0
    s, sev, eng = score(argv[1])
    print("%.1f\t%s\t%s\t%s" % (s, sev, argv[1], eng))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
