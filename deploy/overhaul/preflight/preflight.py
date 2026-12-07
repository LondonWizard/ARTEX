"""U28 preflight: fail closed unless egress is isolated and exits via Mullvad (exit 78 = refused)."""
import json
import os
import socket
import sys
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
        d = json.load(opener.open("https://am.i.mullvad.net/json", timeout=20))
        break
    except Exception as e:  # noqa: BLE001
        err = e
if d is None:
    fail(f"cannot reach am.i.mullvad.net through {proxy}: {err}")
if os.environ.get("ARTEX_EXPECT_MULLVAD") == "1" and not d.get("mullvad_exit_ip"):
    fail(f"exit {d.get('ip')} is NOT a Mullvad exit")
print(f"[preflight] egress OK: {d.get('ip')} {d.get('mullvad_exit_ip_hostname', '')} mullvad={d.get('mullvad_exit_ip')}", flush=True)
