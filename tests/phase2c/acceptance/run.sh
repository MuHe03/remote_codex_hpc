#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
test "$(id -u)" != 0
test "$HOME" = /tmp
test "$(ip -o link show | cut -d: -f2)" = ' lo'
test ! -w ../..
test ! -w "${SENDER_ROOT:-../..}"
unset CODEX_HOME NODE_OPTIONS NODE_PATH NODE_EXTRA_CA_CERTS SSLKEYLOGFILE
export RELAY_SYNC_APPROVED=false
if [[ -n "${SENDER_ROOT:-}" && -f "$SENDER_ROOT/DELIVERY.sha256" ]]; then
 (cd "$SENDER_ROOT" && sha256sum --quiet -c DELIVERY.sha256 && sha256sum --quiet -c RESULT.sha256)
fi
case "${1:?select a suite}" in
 first|faults|multi|privacy|journals) node "acceptance/$1.cjs" ;;
 browser) bash acceptance/browser.sh ;;
 regression) node ../metadata-response.test.cjs && node ../phase2b/contract/test-contract.cjs && node tests/state.cjs && timeout 300 node integration/protocol.cjs ;;
 performance) node acceptance/performance.cjs "${2:?size}" ;;
 ab1|ab2)
   trial=${1#ab}
   order="baseline source"
   if [ "$trial" = 2 ];then order="source baseline";fi
   for n in 1000 10000;do
    for v in $order;do node acceptance/ab.cjs "$v" "$n" "$trial";done
   done ;;
 *) exit 2 ;;
esac
