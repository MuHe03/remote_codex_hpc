#!/usr/bin/env bash
# Local, disposable CA and loopback only. Do not point at production.
set -euo pipefail
umask 077
[[ "$(ip -o link show | awk -F': ' '{print $2}')" = lo ]] || exit 2
K=$(cd "$(dirname "$0")/.." && pwd -P)
D=$(mktemp -d); trap 'rm -rf -- "$D"' EXIT
cd "$D"
for t in ui-root link-root; do
  openssl req -new -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
   -days 1 -keyout "$t.key" -out "$t.crt" -subj "/CN=TEST-ONLY-$t" \
   -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign' 2>/dev/null
done
for name in ui gateway lab-g3-cir lab-g1-cir; do
  bash "$K/tools/pki.sh" csr "$name" >/dev/null 2>&1
  case "$name" in
    ui) spec=(ui ui) ;;
    gateway) spec=(gateway gateway 127.0.0.1) ;;
    *) spec=(host "$name") ;;
  esac
  printf 'SIGN\n' | bash "$K/tools/pki.sh" sign "${spec[@]}" >/dev/null
done
openssl verify -purpose sslserver -verify_ip 192.0.2.1 -CAfile ui-root.crt ui.crt
openssl verify -purpose sslserver -verify_ip 127.0.0.1 -CAfile link-root.crt gateway.crt
openssl verify -purpose sslclient -CAfile link-root.crt lab-g3-cir.crt
node "$K/tests/ingress.cjs"
node "$K/tests/policy.cjs"
node "$K/tests/v1-http.cjs"
if [[ "${MEASURE:-0}" = 1 ]]; then
  for n in 1000 5000 10000; do
    node "$K/tests/v1-http.cjs" --capacity "$n"
  done
fi
