#!/usr/bin/env bash
# Mandatory wall-clock ceiling in addition to the internal grant and work limits.
set -euo pipefail
umask 077
[[ $# = 4 && $4 =~ ^[1-9][0-9]{0,3}$ && $4 -le 1800 && $4 -ge 10 ]]
[[ ${RELAY_SYNC_APPROVED-} = false ]]
bin=$(type -P node)
cd "$(dirname "$0")"
exec env -i PATH=/usr/bin:/bin LC_ALL=C RELAY_SYNC_APPROVED=false \
  timeout --foreground --preserve-status --signal=TERM --kill-after=5s "$(($4 - 5))s" \
  nice -n 15 "$bin" --disable-warning=ExperimentalWarning --max-old-space-size=192 \
  index.cjs "$1" "$2" "$3"
