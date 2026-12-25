"""llmgw -- U29b: the LLM key lives ONLY here, never in the ARTEX container.

ARTEX (and the Skeptic) call http://llmgw:8080/api/v1/... with a dummy key. This
sidecar replaces the Authorization header with the real key and forwards to the
upstream (OpenRouter) through the egress proxy, streaming the response back
(SSE included). A worker that is prompt-injected inside the ARTEX container can
use the LLM through this door but cannot read the key: it is in another
container's environment and PID namespace.

env: LLMGW_UPSTREAM (default https://openrouter.ai), LLMGW_API_KEY, HTTPS_PROXY (host:port of CONNECT proxy)
"""
import http.client
import os
import ssl
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UP = urllib.parse.urlsplit(os.environ.get("LLMGW_UPSTREAM", "https://openrouter.ai"))
KEY = os.environ.get("LLMGW_API_KEY", "")
PROXY = os.environ.get("HTTPS_PROXY", "").replace("http://", "").rstrip("/")
ALLOWED_PREFIX = os.environ.get("LLMGW_PATH_PREFIX", "/api/v1/")
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "host", "authorization", "content-length"}


def upstream():
    ctx = ssl.create_default_context()
    if PROXY:
        host, _, port = PROXY.partition(":")
        c = http.client.HTTPSConnection(host, int(port or 3128), timeout=600, context=ctx)
        c.set_tunnel(UP.hostname, UP.port or 443)
        return c
    return http.client.HTTPSConnection(UP.hostname, UP.port or 443, timeout=600, context=ctx)


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _forward(self):
        if not self.path.startswith(ALLOWED_PREFIX):
            self.send_error(404)
            return
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else None
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        hdrs["Authorization"] = "Bearer " + KEY
        hdrs["Host"] = UP.hostname
        if body is not None:
            hdrs["Content-Length"] = str(len(body))
        try:
            c = upstream()
            c.request(self.command, self.path, body=body, headers=hdrs)
            r = c.getresponse()
        except Exception as e:  # noqa: BLE001
            self.send_error(502, "llmgw upstream: %s" % type(e).__name__)
            return
        self.send_response(r.status, r.reason)
        for k, v in r.getheaders():
            if k.lower() not in HOP:
                self.send_header(k, v)
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            while True:
                chunk = r.read1(65536) if hasattr(r, "read1") else r.read(65536)
                if not chunk:
                    break
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            c.close()
        self.close_connection = True

    do_GET = _forward
    do_POST = _forward

    def log_message(self, fmt, *a):
        sys.stderr.write("llmgw %s %s\n" % (self.command, self.path.split("?")[0]))


if __name__ == "__main__":
    if not KEY:
        sys.exit("LLMGW_API_KEY unset")
    ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
