#!/usr/bin/env bash
# Deploy or remove the ARTEX net-scan-only AppArmor attachment.
# The shared /usr/bin/bwrap and bwrap-userns-restrict files are never modified.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROFILE=/etc/apparmor.d/artex-bwrap-netns
RAW_BWRAP=/usr/libexec/artex-bwrap-netns

if [[ ${1:-} == --rollback ]]; then
  sudo -n apparmor_parser -R "$PROFILE" 2>/dev/null || true
  sudo -n rm -f -- "$PROFILE" "$RAW_BWRAP"
  exit 0
fi
if [[ $# -ne 0 ]]; then
  printf 'usage: %s [--rollback]\n' "$0" >&2
  exit 2
fi

/usr/bin/bwrap --version | /usr/bin/grep -Eq '^bubblewrap ((0\.(1[2-9]|[2-9][0-9]))|([1-9][0-9]*\.[0-9]+))\.[0-9]+$' || {
  printf 'bubblewrap >=0.12.0 is required\n' >&2
  exit 1
}
sudo -n install -o root -g root -m 0755 /usr/bin/bwrap "$RAW_BWRAP"
sudo -n install -o root -g root -m 0644 "$ROOT/artex-bwrap-netns" "$PROFILE"
sudo -n apparmor_parser -r "$PROFILE"
"$RAW_BWRAP" --version
sudo -n aa-status | /usr/bin/grep -E '^   (artex_bwrap_netns|artex_netns_raw)$'
