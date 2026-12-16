#!/usr/bin/env bash
# Build/install the per-session recording proxy. It is executed only inside a
# broker-created netns by sandbox.Controller; installing it starts no service.
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
TARGET=/usr/libexec/artex-netns-proxy
if [[ ${1:-} == --rollback ]]; then
  sudo -n rm -f -- "$TARGET"
  exit 0
fi
if [[ $# -ne 0 ]]; then
  printf 'usage: %s [--rollback]\n' "$0" >&2
  exit 2
fi
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
go -C "$ROOT" build -trimpath -o "$TMP/artex-netns-proxy" ./cmd/artex-netns-proxy
sudo -n install -o root -g root -m 0755 "$TMP/artex-netns-proxy" "$TARGET"
sha256sum "$TARGET"
