#!/bin/sh
# U28 preflight: refuse to start ARTEX unless (1) there is NO direct route out and
# (2) the egress proxy exits through Mullvad. Then exec the normal entrypoint.
set -u
python3 /preflight/preflight.py || exit $?
exec /app/start.sh "$@"
