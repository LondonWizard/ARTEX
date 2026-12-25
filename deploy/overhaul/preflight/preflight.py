"""P-1 preflight: fail closed unless egress is isolated and attestations are fresh.

am.i.mullvad.net proves a Mullvad exit, NOT DAITA and NOT a native fingerprint.
Those require independent, short-lived attestations produced by the containment
broker's own measurement path. Missing/stale/mismatched proof exits 78.
"""
import json
import os
import socket
import sys
import time
import urllib.request


def fail(msg):
    print("[preflight] REFUSING TO START:", msg, flush=True)
    sys.exit(78)


# (1) a direct connection must be impossible
try:
    socket.create_connection(("1.1.1.1", 443), timeout=5).close()
    fail("direct egress to 1.1.1.1:443 succeeded -- container is not isolated")
except OSError:
    print("[preflight] direct egress blocked (good)", flush=True)

proxy = os.environ.get("ARTEX_GLOBAL_PROXY", "")
if not proxy:
    fail("ARTEX_GLOBAL_PROXY unset")
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"https": proxy, "http": proxy}))
err = None
d = None
for _ in range(6):
    try:
        req = urllib.request.Request(
            "https://am.i.mullvad.net/json",
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
        )
        d = json.load(opener.open(req, timeout=20))
        break
    except Exception as e:  # noqa: BLE001
        err = e
if d is None:
    fail(f"cannot reach am.i.mullvad.net through {proxy}: {err}")
if os.environ.get("ARTEX_EXPECT_MULLVAD") == "1" and not d.get("mullvad_exit_ip"):
    fail(f"exit {d.get('ip')} is NOT a Mullvad exit")
print(f"[preflight] egress OK: {d.get('ip')} {d.get('mullvad_exit_ip_hostname', '')} mullvad={d.get('mullvad_exit_ip')}", flush=True)


def load_attestation(env_name, max_age=120):
    path = os.environ.get(env_name, "")
    if not path:
        fail(f"{env_name} unset; refusing to infer proof from mullvad_exit_ip")
    try:
        with open(path, "r", encoding="utf-8") as f:
            a = json.load(f)
    except Exception as e:  # noqa: BLE001
        fail(f"cannot read {env_name}: {e}")
    try:
        checked = float(a.get("checked_at", 0))
    except (TypeError, ValueError):
        checked = 0
    if checked <= 0 or abs(time.time() - checked) > max_age:
        fail(f"{env_name} is stale or has no valid checked_at")
    if a.get("exit_ip") != d.get("ip"):
        fail(f"{env_name} exit_ip does not match the live Mullvad exit")
    relay = a.get("relay", "")
    if relay and relay != d.get("mullvad_exit_ip_hostname"):
        fail(f"{env_name} relay does not match the live Mullvad relay")
    return a


if os.environ.get("ARTEX_EXPECT_DAITA") == "1":
    if not d.get("mullvad_exit_ip"):
        fail("DAITA required but the live exit is not Mullvad")
    a = load_attestation("ARTEX_DAITA_ATTESTATION_FILE")
    if a.get("daita") is not True or a.get("lockdown") is not True:
        fail("daemon attestation does not prove DAITA + lockdown mode")
    print("[preflight] DAITA + lockdown attested by daemon-status proof", flush=True)

if os.environ.get("ARTEX_EXPECT_NATIVE_FINGERPRINT") == "1":
    a = load_attestation("ARTEX_FINGERPRINT_ATTESTATION_FILE")
    if a.get("native_client") is not True or not a.get("ja4") or not a.get("http2_hash"):
        fail("fingerprint attestation lacks native_client/JA4/HTTP2 proof")
    if a.get("artex_headers_seen") is not False or a.get("stable_artex_ua_seen") is not False:
        fail("fingerprint attestation observed ARTEX-identifying headers")
    print("[preflight] native TLS/HTTP2 fingerprint attested; no ARTEX headers", flush=True)
