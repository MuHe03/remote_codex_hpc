#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
bin=$(type -P node)
tmp=$(mktemp -d /tmp/check-issue.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
run_isolated(){
  env -i PATH="$(dirname "$bin"):/usr/bin:/bin" HOME="$tmp" LC_ALL=C RELAY_SYNC_APPROVED=false \
    nice -n 15 "$bin" --disable-warning=ExperimentalWarning "$@"
}
run_isolated test.cjs
if [[ ${1-} == measure ]]; then
  for i in 1 2 3; do run_isolated measure.cjs; done
fi
