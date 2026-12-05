#!/bin/bash
# Install a pentest toolkit into the ARTEX image (Debian 12 bookworm base).
# Runs at image-build time, on the r740, whose only egress is the Mullvad tunnel.
set -u
export DEBIAN_FRONTEND=noninteractive
mkdir -p /opt/tools /opt/wordlists

echo "=== apt: base CLIs ==="
apt-get update -qq
# install one at a time so a single unavailable package cannot abort the layer
for p in nmap nikto sqlmap gobuster whatweb dnsutils whois unzip zip jq git curl wget \
         ripgrep fd-find exiftool binwalk parallel p7zip-full file tree \
         python3-pip python3-venv libpcap-dev make gcc g++ chromium; do
  apt-get install -y -qq --no-install-recommends "$p" >/dev/null 2>&1 || echo "  skip: $p"
done

echo "=== pip: analysis + recon ==="
python3 -m pip install --quiet --break-system-packages --no-input \
  requests beautifulsoup4 lxml dnspython pyjwt semgrep arjun wafw00f dirsearch \
  jsbeautifier 2>/dev/null || true

echo "=== GitHub release binaries ==="
fetch_gh() {  # repo, name-pattern, local name
  local repo="$1" pat="$2" out="$3"
  local url
  url=$(curl -sSL --max-time 60 "https://api.github.com/repos/$repo/releases/latest" \
        | grep -oE '"browser_download_url": *"[^"]+"' \
        | sed 's/.*"\(https[^"]*\)"/\1/' \
        | grep -E "$pat" | head -1)
  if [ -z "$url" ]; then echo "  FAIL resolve $repo"; return; fi
  curl -sSL --max-time 240 "$url" -o /tmp/dl.zip || { echo "  FAIL dl $repo"; return; }
  unzip -oq /tmp/dl.zip -d /tmp/dl && cp /tmp/dl/"$out" /opt/tools/ 2>/dev/null \
    && chmod +x /opt/tools/"$out" && echo "  ok $out" || echo "  FAIL unpack $out"
  rm -rf /tmp/dl /tmp/dl.zip
}

fetch_gh projectdiscovery/nuclei      'nuclei_.*_linux_amd64\.zip'      nuclei
fetch_gh projectdiscovery/subfinder   'subfinder_.*_linux_amd64\.zip'   subfinder
fetch_gh projectdiscovery/httpx       'httpx_.*_linux_amd64\.zip'       httpx
fetch_gh projectdiscovery/katana      'katana_.*_linux_amd64\.zip'      katana
fetch_gh projectdiscovery/dnsx        'dnsx_.*_linux_amd64\.zip'        dnsx
fetch_gh projectdiscovery/tlsx        'tlsx_.*_linux_amd64\.zip'        tlsx
fetch_gh projectdiscovery/naabu       'naabu_.*_linux_amd64\.zip'       naabu
fetch_gh ffuf/ffuf                   'ffuf_.*linux_amd64\.tar\.gz'     ffuf

# ffuf ships a tar.gz, not a zip; handle it separately
if [ ! -x /opt/tools/ffuf ]; then
  u=$(curl -sSL --max-time 60 https://api.github.com/repos/ffuf/ffuf/releases/latest \
      | grep -oE '"browser_download_url": *"[^"]+"' | sed 's/.*"\(https[^"]*\)"/\1/' \
      | grep -E 'linux_amd64\.tar\.gz' | head -1)
  if [ -n "$u" ]; then
    curl -sSL --max-time 240 "$u" -o /tmp/f.tgz && tar xzf /tmp/f.tgz -C /opt/tools ffuf \
      && chmod +x /opt/tools/ffuf && echo "  ok ffuf (tgz)" || echo "  FAIL ffuf"
    rm -f /tmp/f.tgz
  fi
fi

echo "=== wordlists ==="
BASE=https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content
for f in common.txt raft-small-words.txt raft-small-directories.txt; do
  curl -sSL --max-time 90 "$BASE/$f" -o /opt/wordlists/"$f" && \
    echo "  $f $(wc -l < /opt/wordlists/"$f") lines" || echo "  FAIL $f"
done
# API-oriented list assembled locally (endpoint fuzzing on a JSON API)
printf '%s\n' api v1 v2 v3 graphql admin internal debug test dev staging private \
  config settings users user me accounts account members memberships payments \
  subscriptions invoices charges refunds payouts transfers balances wallets \
  webhooks keys tokens sessions auth oauth login logout signup register verify \
  upload uploads files media assets images documents exports reports metrics \
  health status version info docs swagger openapi schema > /opt/wordlists/api-common.txt
echo "  api-common.txt $(wc -l < /opt/wordlists/api-common.txt) lines"

echo "=== nuclei templates ==="
/opt/tools/nuclei -update-templates -silent >/dev/null 2>&1 && \
  echo "  templates: $(ls /root/nuclei-templates 2>/dev/null | wc -l) dirs" || echo "  FAIL templates"

echo "=== verify ==="
for t in nmap nikto sqlmap gobuster whatweb ffuf nuclei subfinder httpx katana dnsx tlsx naabu semgrep rg; do
  command -v "$t" >/dev/null 2>&1 && printf '%s ' "$t" || printf '[MISSING %s] ' "$t"
done
echo
echo "TOOLKIT-DONE"
