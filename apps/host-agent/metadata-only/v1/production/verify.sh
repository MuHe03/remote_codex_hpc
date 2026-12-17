#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
bin=$(type -P node)
box=$(mktemp -d /tmp/production-verify.XXXXXXXX)
trap 'rm -rf -- "$box"' EXIT
env -i HOME="$box" PATH=/usr/bin:/bin LC_ALL=C RELAY_SYNC_APPROVED=false \
  nice -n 15 timeout --kill-after=5s 120s "$bin" --disable-warning=ExperimentalWarning \
  --max-old-space-size=192 test.cjs
