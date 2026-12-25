#!/bin/bash
# Build the final ARTEX image: app -> toolkit -> Go, retag artex:local, recreate both lanes.
#
# CRITICAL: compose files carry `build:` + `pull_policy: build`, so a plain `compose up -d`
# REBUILDS artex:local from the app Dockerfile and silently discards the toolkit+Go layers.
# Always bring lanes up with --no-build after this chain.
set -eu
cd /home/ubuntu/pentest/ARTEX

echo "=== stage 1: toolkit ==="
if ! docker image inspect artex:tooled >/dev/null 2>&1; then
  docker build -f Dockerfile.toolkit -t artex:tooled .
else
  echo "artex:tooled present, skipping (delete the tag to force a rebuild)"
fi

echo "=== stage 2: go on top of toolkit ==="
docker build -f Dockerfile.go -t artex:local .

echo "=== recreate both lanes WITHOUT rebuilding ==="
cd /home/ubuntu/pentest/ARTEX        && docker compose up -d --no-build
cd /home/ubuntu/pentest/ARTEX-verify && docker compose up -d --no-build

echo "=== verify ==="
docker exec artex-artex-1 bash -c '
  echo -n "image tools: "; ls /opt/tools 2>/dev/null | tr "\n" " "; echo
  go version
  for t in ffuf nuclei httpx katana sqlmap nmap; do
    command -v $t >/dev/null && echo "  ok $t" || echo "  MISSING $t"
  done'
echo "IMAGE-CHAIN-DONE"
