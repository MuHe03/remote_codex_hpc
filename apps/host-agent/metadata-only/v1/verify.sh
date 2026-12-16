#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
bin=$(type -P node)
box=$(mktemp -d /tmp/metadata-tests.XXXXXXXX)
trap 'rm -rf -- "$box"' EXIT
run_node(){
  env -i PATH="$(dirname "$bin"):/usr/bin:/bin" HOME="$box" LC_ALL=C RELAY_SYNC_APPROVED=false \
    nice -n 15 "$bin" --disable-warning=ExperimentalWarning --max-old-space-size=320 "$@"
}
bash ../verify.sh
run_node contract/test-contract.cjs
run_node test.cjs
if [[ ${1-} == bench ]]; then
  for n in 1000 5000 10000; do run_node benchmark.cjs "$n"; done
fi
