#!/bin/bash
set -euo pipefail
umask 077
test "$(id -u)" != 0
test "$(ip -o link show | cut -d: -f2)" = ' lo'
test "$HOME" = /tmp
D=$(mktemp -d /tmp/test-chain-XXXXXXXX)
cd "$D"
for ca in root other; do
 openssl req -new -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
   -days 1 -keyout "$ca.key" -out "$ca.crt" -subj "/CN=OFFLINE-$ca" \
   -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign' 2>/dev/null
done
for n in gateway wrongIP index legacy node runtime impostor; do
 case "$n" in
  gateway) ext=$'extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1';;
  wrongIP) ext=$'extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.2';;
  *) ext=extendedKeyUsage=clientAuth;;
 esac
 openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout "$n.key" -out "$n.csr" -subj "/CN=TEST-$n" 2>/dev/null
 printf '%s\n' "$ext" > ext
 openssl x509 -req -in "$n.csr" -CA root.crt -CAkey root.key -CAcreateserial -days 1 -out "$n.crt" -extfile ext 2>/dev/null
done
printf '%s\n' "$D"
