#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
bin=$(type -P node)
tmp=$(mktemp -d /tmp/synthetic-tests.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
export RELAY_SYNC_APPROVED=false
bash ../verify.sh
env -i HOME="$tmp" PATH="$(dirname "$bin"):/usr/bin:/bin" LC_ALL=C RELAY_SYNC_APPROVED=false \
  nice -n 15 "$bin" --disable-warning=ExperimentalWarning selftest.cjs
