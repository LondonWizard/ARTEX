#!/usr/bin/env python3
"""cvss40.py -- self-contained CVSS v4.0 base score calculator.

Implements the FIRST/Red Hat reference algorithm exactly (cvss_lookup.js,
cvss_score.js, max_composed.js, max_severity.js, metrics.js from
https://github.com/FIRSTdotorg/cvss-v4-calculator), so it needs no third-party
package and can run inside a container with only the Python stdlib.

Base metrics only (11): AV AC AT PR UI VC VI VA SC SI SA.
E / CR / IR / AR are not part of the base score; for base scoring they are
undefined, which the spec maps to E:A and CR:IR:AR:H (EQ5=0, EQ6=0).

CLI:
    ./cvss40.py CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N
    ./cvss40.py --json <vector>
    ./cvss40.py --metrics          # print the metric legend for authors
"""
import json
import sys

# ---------------------------------------------------------------- lookup table
# macrovector (6 digits: EQ1 EQ2 EQ3 EQ4 EQ5 EQ6) -> base score
LOOKUP = {
    "000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5,
    "000021": 9.2, "000100": 10, "000101": 9.6, "000110": 9.3, "000111": 8.7,
    "000120": 9.1, "000121": 8.1, "000200": 9.3, "000201": 9, "000210": 8.9,
    "000211": 8, "000220": 8.1, "000221": 6.8, "001000": 9.8, "001001": 9.5,
    "001010": 9.5, "001011": 9.2, "001020": 9, "001021": 8.4, "001100": 9.3,
    "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
    "001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9,
    "001221": 4.8, "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9,
    "002111": 6.9, "002121": 5, "002201": 6.9, "002211": 5.5, "002221": 2.7,
    "010000": 9.9, "010001": 9.7, "010010": 9.5, "010011": 9.2, "010020": 9.2,
    "010021": 8.5, "010100": 9.5, "010101": 9.1, "010110": 9, "010111": 8.3,
    "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2,
    "010211": 7.1, "010220": 7.2, "010221": 5.3, "011000": 9.5, "011001": 9.3,
    "011010": 9.2, "011011": 8.5, "011020": 8.5, "011021": 7.3, "011100": 9.2,
    "011101": 8.2, "011110": 8, "011111": 7.2, "011120": 7, "011121": 5.9,
    "011200": 8.4, "011201": 7, "011210": 7.1, "011211": 5.2, "011220": 5,
    "011221": 3, "012001": 8.6, "012011": 7.5, "012021": 5.2, "012101": 7.1,
    "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7,
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1,
    "100021": 8.1, "100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4,
    "100120": 7.7, "100121": 6.4, "100200": 8.7, "100201": 7.5, "100210": 7.4,
    "100211": 6.3, "100220": 6.3, "100221": 4.9, "101000": 9.4, "101001": 8.9,
    "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7, "101100": 8.6,
    "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5,
    "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2,
    "101221": 2.5, "102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5,
    "102111": 5.8, "102121": 2.6, "102201": 5.3, "102211": 2.1, "102221": 1.3,
    "110000": 9.5, "110001": 9, "110010": 8.8, "110011": 7.6, "110020": 7.6,
    "110021": 7, "110100": 9, "110101": 7.7, "110110": 7.5, "110111": 6.2,
    "110120": 6.1, "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8,
    "110211": 5.9, "110220": 5.2, "110221": 3, "111000": 8.9, "111001": 7.8,
    "111010": 7.6, "111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4,
    "111101": 5.9, "111110": 5.7, "111111": 5.7, "111120": 4.7, "111121": 2.3,
    "111200": 6.1, "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4,
    "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3, "112101": 5.8,
    "112111": 2.6, "112121": 1.5, "112201": 2.3, "112211": 1.3, "112221": 0.6,
    "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5,
    "200021": 5.8, "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1,
    "200120": 5.6, "200121": 3.4, "200200": 7, "200201": 5.4, "200210": 5.2,
    "200211": 4, "200220": 4, "200221": 2.2, "201000": 8.5, "201001": 7.5,
    "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1, "201100": 7.2,
    "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9,
    "201221": 0.8, "202001": 6.4, "202011": 5.1, "202021": 2, "202101": 4.7,
    "202111": 2.1, "202121": 1.1, "202201": 2.4, "202211": 0.9, "202221": 0.4,
    "210000": 8.8, "210001": 7.5, "210010": 7.3, "210011": 5.3, "210020": 6,
    "210021": 5, "210100": 7.3, "210101": 5.5, "210110": 5.9, "210111": 4,
    "210120": 4.1, "210121": 2, "210200": 5.4, "210201": 4.3, "210210": 4.5,
    "210211": 2.2, "210220": 2, "210221": 1.1, "211000": 7.5, "211001": 5.5,
    "211010": 5.8, "211011": 4.5, "211020": 4, "211021": 2.1, "211100": 6.1,
    "211101": 5.1, "211110": 4.8, "211111": 1.8, "211120": 2, "211121": 0.9,
    "211200": 4.6, "211201": 1.8, "211210": 1.7, "211211": 0.7, "211220": 0.8,
    "211221": 0.2, "212001": 5.3, "212011": 2.4, "212021": 1.4, "212101": 2.4,
    "212111": 1.2, "212121": 0.5, "212201": 1, "212211": 0.3, "212221": 0.1,
}

MAX_SEVERITY = {
    "eq1": {0: 1, 1: 4, 2: 5},
    "eq2": {0: 1, 1: 2},
    "eq3eq6": {0: {0: 7, 1: 6}, 1: {0: 8, 1: 8}, 2: {1: 10}},
    "eq4": {0: 6, 1: 5, 2: 4},
    "eq5": {0: 1, 1: 1, 2: 1},
}

MAX_COMPOSED = {
    "eq1": {0: ["AV:N/PR:N/UI:N/"],
            1: ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
            2: ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"]},
    "eq2": {0: ["AC:L/AT:N/"], 1: ["AC:H/AT:N/", "AC:L/AT:P/"]},
    "eq3": {0: {0: ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
                1: ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/",
                    "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"]},
            1: {0: ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/",
                    "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
                1: ["VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/",
                    "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
                    "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/",
                    "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
                    "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"]},
            2: {1: ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"]}},
    "eq4": {0: ["SC:H/SI:S/SA:S/"], 1: ["SC:H/SI:H/SA:H/"], 2: ["SC:L/SI:L/SA:L/"]},
    "eq5": {0: ["E:A/"], 1: ["E:P/"], 2: ["E:U/"]},
}

LEVELS = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

BASE_METRICS = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]
VALID = {
    "AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
    "VC": "HLN", "VI": "HLN", "VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN",
}


def parse(vector):
    """Parse a CVSS:4.0/... string into a dict; raises ValueError on bad input."""
    v = vector.strip()
    if v.startswith("CVSS:4.0/"):
        v = v[len("CVSS:4.0/"):]
    out = {}
    for part in v.split("/"):
        if not part:
            continue
        if ":" not in part:
            raise ValueError("bad segment %r" % part)
        k, val = part.split(":", 1)
        k = k.upper()
        if k in VALID:
            if val not in VALID[k]:
                raise ValueError("%s=%s not in %s" % (k, val, VALID[k]))
            out[k] = val
    missing = [m for m in BASE_METRICS if m not in out]
    if missing:
        raise ValueError("missing base metrics: %s" % ",".join(missing))
    return out


def _eq(m):
    """EQ1..EQ6 for a base-only vector.

    Follows macroVector() in the reference cvss_score.js exactly. Two details
    that are easy to get wrong and that change scores:
      * EQ3 looks at VC and VI only -- VA does not participate.
      * EQ4 keys on MSI/MSA == 'S'; those are environmental metrics, so for a
        base vector they are undefined and EQ4 collapses to
        "1 if any of SC/SI/SA is H, else 2" -- it is never 0.
    E / CR / IR / AR are undefined for a base vector, which m() maps to E:A and
    CR/IR/AR:H, so EQ5 is 0 and EQ6 is 0 whenever any of VC/VI/VA is high.
    """
    # EQ1
    if m["AV"] == "N" and m["PR"] == "N" and m["UI"] == "N":
        eq1 = 0
    elif ((m["AV"] == "N" or m["PR"] == "N" or m["UI"] == "N")
          and not (m["AV"] == "N" and m["PR"] == "N" and m["UI"] == "N")
          and not (m["AV"] == "P")):
        eq1 = 1
    else:
        eq1 = 2

    # EQ2
    eq2 = 0 if (m["AC"] == "L" and m["AT"] == "N") else 1

    # EQ3 -- VC/VI only
    if m["VC"] == "H" and m["VI"] == "H":
        eq3 = 0
    elif (not (m["VC"] == "H" and m["VI"] == "H")
          and (m["VC"] == "H" or m["VI"] == "H" or m["VA"] == "H")):
        eq3 = 1
    else:
        eq3 = 2

    # EQ4 -- MSI/MSA are undefined for a base vector, so never 'S'
    if m["SC"] == "H" or m["SI"] == "H" or m["SA"] == "H":
        eq4 = 1
    else:
        eq4 = 2

    # EQ5 -- E undefined -> A
    eq5 = 0

    # EQ6 -- CR/IR/AR undefined -> H, so this reduces to "any of VC/VI/VA is H"
    if (m["VC"] == "H") or (m["VI"] == "H") or (m["VA"] == "H"):
        eq6 = 0
    else:
        eq6 = 1

    return [eq1, eq2, eq3, eq4, eq5, eq6]


def _extract(metric, s):
    """Value of `metric` inside a max-composed fragment string."""
    key = metric + ":"
    i = s.find(key)
    if i < 0:
        return None
    return s[i + len(key)]


def score(vector, detail=False):
    """Return the CVSS v4.0 base score (float) for a vector string."""
    m = parse(vector) if isinstance(vector, str) else dict(vector)

    # shortcut: no impact anywhere
    if all(m[k] == "N" for k in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return (0.0, {}) if detail else 0.0

    mv = _eq(m)
    key = "".join(str(x) for x in mv)
    value = LOOKUP.get(key)
    if value is None:
        raise ValueError("macrovector %s not in lookup" % key)

    eq1, eq2, eq3, eq4, eq5, eq6 = mv
    nxt = {
        1: "%d%d%d%d%d%d" % (eq1 + 1, eq2, eq3, eq4, eq5, eq6),
        2: "%d%d%d%d%d%d" % (eq1, eq2 + 1, eq3, eq4, eq5, eq6),
        4: "%d%d%d%d%d%d" % (eq1, eq2, eq3, eq4 + 1, eq5, eq6),
        5: "%d%d%d%d%d%d" % (eq1, eq2, eq3, eq4, eq5 + 1, eq6),
    }
    eq3eq6 = None
    if eq3 == 1 and eq6 == 1:
        eq3eq6 = "%d%d%d%d%d%d" % (eq1, eq2, eq3 + 1, eq4, eq5, eq6)
    elif eq3 == 0 and eq6 == 1:
        eq3eq6 = "%d%d%d%d%d%d" % (eq1, eq2, eq3 + 1, eq4, eq5, eq6)
    elif eq3 == 1 and eq6 == 0:
        eq3eq6 = "%d%d%d%d%d%d" % (eq1, eq2, eq3, eq4, eq5, eq6 + 1)
    elif eq3 == 0 and eq6 == 0:
        left = "%d%d%d%d%d%d" % (eq1, eq2, eq3, eq4, eq5, eq6 + 1)
        right = "%d%d%d%d%d%d" % (eq1, eq2, eq3 + 1, eq4, eq5, eq6)
        sl = LOOKUP.get(left)
        sr = LOOKUP.get(right)
        if sl is not None and sr is not None:
            eq3eq6_pick = sl if sl > sr else sr
        else:
            eq3eq6_pick = sl if sr is None else sr
        eq3eq6 = None
        eq3eq6_override = eq3eq6_pick
    else:
        eq3eq6 = "%d%d%d%d%d%d" % (eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1)

    if eq3 == 0 and eq6 == 0:
        s_eq3eq6 = eq3eq6_override
    else:
        s_eq3eq6 = LOOKUP.get(eq3eq6)

    s1 = LOOKUP.get(nxt[1])
    s2 = LOOKUP.get(nxt[2])
    s4 = LOOKUP.get(nxt[4])
    s5 = LOOKUP.get(nxt[5])

    # the highest-severity vector(s) in this macrovector
    parts = []
    for a in MAX_COMPOSED["eq1"][eq1]:
        for b in MAX_COMPOSED["eq2"][eq2]:
            for c in MAX_COMPOSED["eq3"][eq3][eq6]:
                for d in MAX_COMPOSED["eq4"][eq4]:
                    for e in MAX_COMPOSED["eq5"][0]:
                        parts.append(a + b + c + d + e)

    METRICS = ("AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA",
               "SC", "SI", "SA", "CR", "IR", "AR")

    def distances(cand):
        d_ = {}
        for metric in METRICS:
            cv = m.get(metric)
            if cv is None:           # CR/IR/AR are not in a base vector
                cv = "H"
            mv_val = _extract(metric, cand)
            if mv_val is None:
                d_[metric] = 0.0
                continue
            d_[metric] = LEVELS[metric][cv] - LEVELS[metric][mv_val]
        return d_

    # The spec picks the first max-vector whose severity distance is nowhere
    # negative (i.e. the max vector really is >= the vector being scored).
    # NOTE: for some macrovectors (e.g. EQ3=1 with VC:H/VI:H/VA:L) the official
    # max_composed table lists only two of the three permutations, so no
    # candidate qualifies. The FIRST reference implementation then keeps the
    # LAST candidate and proceeds with its (negative) distances, which raises the
    # score. We reproduce that exactly so our numbers match the official
    # calculator rather than diverging from it.
    chosen = None
    for cand in parts:
        d_ = distances(cand)
        chosen = d_
        if all(v >= 0 for v in d_.values()):
            break
    if chosen is None:
        raise ValueError("no max vector found for %s" % key)
    sd = chosen

    dist1 = sd["AV"] + sd["PR"] + sd["UI"]
    dist2 = sd["AC"] + sd["AT"]
    dist3eq6 = (sd["VC"] + sd["VI"] + sd["VA"] + sd["CR"] + sd["IR"] + sd["AR"])
    dist4 = sd["SC"] + sd["SI"] + sd["SA"]

    step = 0.1
    max1 = MAX_SEVERITY["eq1"][eq1] * step
    max2 = MAX_SEVERITY["eq2"][eq2] * step
    max3eq6 = MAX_SEVERITY["eq3eq6"][eq3][eq6] * step
    max4 = MAX_SEVERITY["eq4"][eq4] * step

    norm = []
    n = 0
    if s1 is not None:
        n += 1
        norm.append((value - s1) * (dist1 / max1))
    if s2 is not None:
        n += 1
        norm.append((value - s2) * (dist2 / max2))
    if s_eq3eq6 is not None:
        n += 1
        norm.append((value - s_eq3eq6) * (dist3eq6 / max3eq6))
    if s4 is not None:
        n += 1
        norm.append((value - s4) * (dist4 / max4))
    if s5 is not None:
        n += 1
        norm.append((value - s5) * 0.0)

    mean = (sum(norm) / n) if n else 0.0
    out = value - mean
    out = 0.0 if out < 0 else (10.0 if out > 10 else out)
    out = round(out * 10) / 10
    if detail:
        return out, {"macrovector": key, "table_score": value, "mean_distance": round(mean, 4)}
    return out


def severity(s):
    """CVSS v4.0 qualitative severity rating (spec section 5)."""
    if s == 0.0:
        return "None"
    if s < 4.0:
        return "Low"
    if s < 7.0:
        return "Medium"
    if s < 9.0:
        return "High"
    return "Critical"


def build(**kw):
    """Build a vector string from keyword metrics, e.g. build(AV='N', AC='L', ...)."""
    order = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]
    missing = [k for k in order if k not in kw]
    if missing:
        raise ValueError("missing: %s" % ",".join(missing))
    return "CVSS:4.0/" + "/".join("%s:%s" % (k, kw[k]) for k in order)


LEGEND = """CVSS v4.0 base metrics -- how to pick them for a web finding
=============================================================
Exploitability
  AV  Attack Vector      N network (a web request) | A adjacent | L local | P physical
  AC  Attack Complexity  L low (just send it) | H high (needs a race, brute force, special state)
  AT  Attack Requirements P present (needs a victim to hold a session, a special config, a
                          pre-existing row) | N none (works cold, anonymously)
  PR  Privileges Required N none | L low (any logged-in user) | H admin
  UI  User Interaction   N none (server-to-server) | P passive (victim opens a page / loads an
                          image) | A active (victim must click and confirm)

Vulnerable-system impact (the thing you are reporting on)
  VC  Confidentiality    H high (bulk real data) | L low (metadata, aggregates) | N none
  VI  Integrity          H high (data/state changed, money moved) | L low | N none
  VA  Availability       H high (service down) | L low | N none

Subsequent-system impact (what it does to things BEYOND the vulnerable component --
this replaces CVSS 3.1's "Scope" and is where platform-wide bugs earn their score)
  SC / SI / SA  H high | L low | N none
  Use S only in environmental metrics, never in base.

Calibration used on this program (keep it consistent across reports)
  CRITICAL (9.0-10.0)  AV:N AC:L AT:N PR:N UI:N, VC:H VI:H/VA:N, SC:N/SI:N/SA:N
                       e.g. anonymous session minting -> login as any user
  HIGH (7.0-8.9)       anonymous bulk PII, money movement, or code execution in another
                       origin; SC:L/SI:L when it also stains the platform
  MEDIUM (4.0-6.9)     needs an id you must obtain, or leaks metadata/aggregates,
                       or needs a logged-in user
  LOW (0.1-3.9)        info disclosure with no path onward (source maps, manifests, versions)

Worked examples
  anonymous ATO (mint a session for any user)
    CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N   -> 8.7 High
  same, plus it also lets them WRITE as that user
    CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N   -> 9.3 Critical
  stored XSS on every tenant app origin (platform-wide)
    CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:N/SC:L/SI:L/SA:N   -> 8.4?  
    (compute it -- do not memorise; AT:N with UI:P is the honest read when the victim
     has to load the page)
"""


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    if argv[1] == "--metrics":
        print(LEGEND)
        return 0
    if argv[1] == "--json":
        s, d = score(argv[2], detail=True)
        print(json.dumps({"vector": argv[2], "score": s, "severity": severity(s), **d}))
        return 0
    s = score(argv[1])
    print("%s  %s  %s" % (s, severity(s), argv[1]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
