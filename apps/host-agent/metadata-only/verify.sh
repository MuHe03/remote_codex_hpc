#!/usr/bin/env bash
# Run from this directory with Node 24 on PATH. No package install is needed.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
node_bin=$(type -P node)
sandbox=$(mktemp -d /tmp/metadata-check.XXXXXXXX)
trap 'rm -rf -- "$sandbox"' EXIT
marker=SYNTH_PRIVATE_9F32
isolate() {
  env -i PATH=/usr/bin:/bin HOME="$sandbox" TMPDIR="$sandbox" LC_ALL=C \
    TEST_SENTINEL="$marker" "$node_bin" --require ./test-barrier.cjs "$@"
}
isolate test.cjs >"$sandbox/results" 2>"$sandbox/test-error" || { echo TEST_FAILED >&2; exit 1; }
isolate dry-run.cjs >"$sandbox/output" 2>"$sandbox/diagnostics"
if isolate dry-run.cjs "$sandbox/$marker" >"$sandbox/unexpected" 2>"$sandbox/rejected"; then
  echo UNEXPECTED_INPUT_ACCEPTED >&2
  exit 1
fi
[[ ! -s $sandbox/test-error && ! -s $sandbox/diagnostics && ! -s $sandbox/unexpected ]]
grep -qx 'OFFLINE_DRY_RUN_FAILED' "$sandbox/rejected"
if grep -qF -e "$marker" -e "$sandbox" -e '/sessions/' -e 'assistantCursor' -e 'previewText' -e 'rollout-' "$sandbox"/*; then
  echo DISCLOSURE_DETECTED >&2
  exit 1
fi
grep -Ex 'PASS [0-9]+ offline assertions' "$sandbox/results"
echo 'PASS isolated entry points, stdout/stderr, canary check, invalid input rejected'
