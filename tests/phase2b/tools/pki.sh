#!/usr/bin/env bash
# For throwaway test fixtures only. Bash + OpenSSL 3. Keys stay in the current directory. Use a private working directory.
set -euo pipefail
umask 077
die(){ printf '%s\n' "$*" >&2; exit 2; }
id_ok(){ [[ "$1" =~ ^[a-z][a-z0-9-]{0,61}$ ]] || die "invalid name"; }
fresh(){ for f in "$@"; do [[ ! -e "$f" && ! -L "$f" ]] || die "already exists: $f"; done; }
case "${1:-help}" in
  init)
    [[ $# == 1 ]] || die 'init takes no arguments'
    for ca in ui-root link-root; do
      fresh "$ca.key" "$ca.crt"
      openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -sha256 -days 1095 -keyout "$ca.key" -out "$ca.crt" \
        -subj "/CN=Codex Relay $ca" -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' -addext 'subjectKeyIdentifier=hash'
    done
    ;;
  csr)
    name=${2:?specify ui, gateway or host id}; id_ok "$name"
    fresh "$name.key" "$name.csr"
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout "$name.key" -out "$name.csr" -subj "/CN=$name"
    openssl dgst -sha256 "$name.csr"
    ;;
  sign)
    role=${2:?ui|gateway|host}; name=${3:?CSR basename}; id_ok "$name"
    fresh "$name.crt"
    ca=link-root
    case "$role" in
      ui) [[ "$name" == ui ]] || die 'expected ui'; ca=ui-root; eku=serverAuth; san=IP:192.0.2.1 ;;
      gateway)
        [[ "$name" == gateway ]] || die 'expected gateway'
        ip=${4:?supply public IPv4}
        [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || die 'bad IPv4'
        eku=serverAuth; san="IP:$ip" ;;
      host)
        [[ "$name" != gateway && "$name" != ui ]] || die 'reserved name'
        eku=clientAuth; san="URI:urn:codex-host:$name" ;;
      *) die 'bad role' ;;
    esac
    openssl req -in "$name.csr" -verify -noout
    openssl dgst -sha256 "$name.csr"
    printf 'Check the CSR SHA256 against the originating device, then enter SIGN: ' >&2
    read -r ans; [[ "$ans" == SIGN ]] || die 'cancelled'
    ext=$(mktemp); trap 'rm -f "$ext"' EXIT
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
      'keyUsage=critical,digitalSignature' "extendedKeyUsage=$eku" \
      "subjectAltName=$san" 'authorityKeyIdentifier=keyid,issuer' > "$ext"
    openssl x509 -req -days 180 -sha256 -in "$name.csr" -CA "$ca.crt" \
      -CAkey "$ca.key" -set_serial "0x$(openssl rand -hex 16)" \
      -subj "/CN=$name" -extfile "$ext" -out "$name.crt"
    openssl verify -CAfile "$ca.crt" "$name.crt"
    openssl x509 -in "$name.crt" -noout -sha256 -fingerprint -dates
    ;;
  *) die 'pki.sh init | csr NAME | sign ui ui | sign gateway gateway PUBLIC_IP | sign host HOST_ID' ;;
esac
