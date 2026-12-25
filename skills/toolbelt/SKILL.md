---
name: toolbelt
description: How to fetch and install ANY tool you need, yourself, at runtime — and where to put it so it is on PATH. Use this whenever a probe needs a tool that is not installed (a fuzzer, a parser, a Go/Rust binary, a wordlist, a Python library, a headless browser). Covers apt / pip / npm / go install / raw GitHub-release static binaries, plus the egress and verification rules. TRIGGER: the moment you think "I wish I had <tool>", and before any broad sweep.
---

# toolbelt — get the tool, then get on with it

You are root in a Debian 12 container. **You can install anything you need.** Do not narrow your
hypothesis to fit the tools you happen to have — widen the tools to fit the hypothesis.

## 0. Two facts that save you ten minutes

- You run as **root**, and `/usr/local/bin` is **writable and already on PATH**. Install there and the
  tool is immediately runnable by every later turn.
- Your only egress is the **Mullvad tunnel** (DAITA). That is deliberate — never try to defeat it.
  Confirm it once per session before blaming the network:

```bash
curl -s -m 10 https://am.i.mullvad.net/json | head -c 120   # must say "mullvad_exit_ip":true
```

If that fails, the *tunnel* is down, not the internet — say so and stop, do not retry in a loop.

## 1. What is already installed (do not waste a call checking by hand)

```
curl wget tar unzip zip git jq nc nmap openssl
python3 (3.13) pip3   node npm
nmap nikto sqlmap gobuster whatweb   (after the toolkit layer)
ffuf nuclei subfinder httpx katana dnsx tlsx naabu semgrep rg   (after the toolkit layer)
/opt/wordlists/{common,raft-small-words,raft-small-directories,api-common}.txt
nuclei-templates in /root/nuclei-templates
```

Check once, cheaply, and only for what you need:

```bash
for t in ffuf nuclei httpx sqlmap arjun; do command -v $t >/dev/null && echo "have $t" || echo "MISSING $t"; done
```

## 2. The five install paths, in order of speed

### a) A static GitHub-release binary — fastest, no dependencies
Most Go/Rust security tools publish `linux_amd64` builds. Resolve the latest release, then download:

```bash
rel=$(curl -sSL -m 30 https://api.github.com/repos/ffuf/ffuf/releases/latest \
      | jq -r '.assets[].browser_download_url' | grep -E 'linux_amd64\.tar\.gz$' | head -1)
curl -sSL -m 120 "$rel" -o /tmp/t.tgz && tar xzf /tmp/t.tgz -C /tmp <name> && \
  install -m755 /tmp/<name> /usr/local/bin/<name>
```

Rules that matter: use `-L` (GitHub redirects), match `linux_amd64` — the host is **x86_64**, not arm64;
`.zip` needs `unzip`, `.tar.gz` needs `tar xzf`. **Always finish with `<name> -version`** — a
downloaded-but-broken binary has cost more time than a missing one.

### b) `go install` — the whole modern recon universe
Needs Go. If `command -v go` is empty, install it once (≈70 MB, ~15 s through the tunnel):

```bash
curl -sSL -m 180 https://go.dev/dl/go1.23.4.linux-amd64.tar.gz -o /tmp/go.tgz
tar -C /usr/local -xzf /tmp/go.tgz && ln -sf /usr/local/go/bin/go /usr/local/bin/go \
  && ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt && go version
```

Then any tool, at its latest version, with no release-URL guessing:

```bash
export GOFLAGS=-mod=mod GOBIN=/usr/local/bin
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/tomnomnom/waybackurls@latest
CGO_ENABLED=0 go install github.com/ropnop/kerbrute@latest     # set CGO_ENABLED=0 for portability
```

`go install` writes to `GOBIN` (=`/usr/local/bin`), so the tool is on PATH immediately. Budget ~10-30 s
per tool; do not install ten speculatively — install the one you are about to use.

### c) `apt-get` — distro packages, and libraries other tools need
```bash
apt-get update -qq
apt-get install -y -qq --no-install-recommends <pkg>
```
Use it for `libpcap-dev` (naabu/masscan builds), `chromium` (headless), `imagemagick`, `poppler-utils`
(`pdftotext`), `libreoffice` (office parsers), `default-mysql-client`/`postgresql-client` (direct DB
probes), `socat`, `dnsutils`, `whois`, `traceroute`, `netcat-openbsd`. Install **one at a time** and
ignore a single failure — a missing optional package must not abort your whole install.

### d) `pip3` — Python libs and tools
```bash
pip3 install --quiet --break-system-packages --no-input <pkg>
```
`--break-system-packages` is required on Debian 12 (PEP 668). Useful: `requests httpx[live] bs4 lxml
dnspython pyjwt websockets aiohttp graphql-core pyyaml jsonschema` for analysis; `arjun` (param
mining), `wafw00f`, `dirsearch`, `semgrep`, `name-that-hash`, `pyjsparser` for tools. If a package
needs building and fails, try `--only-binary=:all:` or fall back to the apt equivalent.

### e) `npm` — JS tooling
```bash
npm install -g --silent <pkg>        # lands in /usr/local/bin via /usr/local/lib/node_modules
```
Worth it for: `js-beautify`, `source-map`, `esprima`/`acorn` (AST-diff two client builds),
`@ast-grep/cli`, `puppeteer` (if chromium exists), `parse5`. Node 20+ is present, so modern packages
install cleanly.

## 3. Wordlists and data — fetch only the slice you need

SecLists is huge; never clone it whole into a probe loop. Fetch the one file:

```bash
curl -sSL -m 90 https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-small-directories.txt \
  -o /opt/wordlists/raft-small-directories.txt
```
`/opt/wordlists/api-common.txt` is already assembled for JSON-API endpoint fuzzing. For anything
larger, generate it from the target instead — a wordlist derived from the app's own JS chunks and
route names beats a generic list every time.

## 4. The rules that keep this from wasting the run

1. **Install what the next probe needs, not a wish-list.** Time spent installing is time not spent
   probing. One tool, then use it.
2. **Verify immediately**: `-version` / `--help` / a one-shot run against a known-good target.
3. **Prefer a static binary over a build chain.** If a `go install` is slow or needs cgo, look for the
   release asset instead.
4. **Never `pip install` into a venv inside the workspace you are about to `tar`** — it bloats evidence.
5. **Record what you installed in your intent result** ("installed go + nuclei v3.x; used `-t
   http/exposures`"), so the next agent does not repeat it.
6. **Do not upgrade or remove an existing tool** mid-run; pin and move on.
7. If a download fails twice, do not loop. Try a different path (b→a→c), then a different tool.

## 5. A ready recipe per bug class

| You are testing | Install this | Then |
|---|---|---|
| hidden endpoints / params | `arjun`, `ffuf` | fuzz with `/opt/wordlists/api-common.txt` + names mined from JS |
| known-CVE reachability | `nuclei` (`-update-templates`) | `-t http/cves/ -t http/exposures/` |
| GraphQL | `graphql-core` (py) or plain curl | introspection, then field-level authz |
| WebSocket authz | `websockets` (py), `websocat` binary | subscribe as A, receive B's messages |
| client bundle diffing | `js-beautify`, `esprima`, `source-map` | AST-diff two build IDs to find new routes |
| binary/protocol | `imagemagick`, `binwalk`, `poppler-utils` | decode, then re-probe |
| timing / race | `parallel`, `xargs -P`, `httpx` | N simultaneous, compare against N=1 control |
| JWT / crypto | `pyjwt`, `openssl`, `name-that-hash` | alg confusion, weak HMAC, kid injection |
| PDF/office render | `poppler-utils`, `libreoffice` | extract embedded URLs, then fetch them server-side |

## 6. If the internet truly is unreachable

Fall back to what is installed, note the limitation **inside the finding's `03-verification.md`**, and
do not silently narrow the claim. An honest "could not test X because the tunnel was down" is worth
more than a confident negative produced without the right instrument.
