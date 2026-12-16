#!/usr/bin/env bash
# Run only in the disposable mount/network namespace created by the test operator.
set -euo pipefail
umask 077
[[ $(ip -o link show | cut -d: -f2) == ' lo' && $HOME == /tmp && $(id -u) != 0 ]]
app=$PWD
lab=$(mktemp -d /tmp/launcher.XXXXXXXX)
trap 'rm -rf -- "$lab"' EXIT
host=$(hostname -s | tr '[:upper:]' '[:lower:]')-test
tls=$lab/agents/$host/tls
mkdir -p "$tls" "$lab/work" "$lab/empty" "$lab/bin"
printf '#!/bin/bash\nexit 91\n' > "$lab/bin/codex"
cat > "$lab/bin/probe" <<'EOF'
#!/bin/bash
set -eu
if [[ $1 == --version ]]; then node --version; exit; fi
[[ $1 == apps/host-agent/agent.js && $RELAY_AGENT_MODE == observe ]]
[[ $RELAY_SYNC_APPROVED == true && $RELAY_H3_LAUNCH == approved-profile ]]
[[ $AUTO_START_SESSION == false && ! -v TEST_CANARY ]]
touch "$HOME/ok"
EOF
chmod 700 "$lab/bin/"*
(
 cd "$tls"
 openssl req -new -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 3 -subj /CN=Fixture -keyout ca.key -out link-root.crt -addext basicConstraints=critical,CA:TRUE
 openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -subj "/CN=$host" -keyout host.key -out host.csr
 echo extendedKeyUsage=clientAuth >ext
 openssl x509 -req -in host.csr -CA link-root.crt -CAkey ca.key -CAcreateserial -days 2 -extfile ext -out host.crt
) >/dev/null 2>&1
cat > "$lab/profile" <<EOF
PROJECT_SLUG=test
RELAY_AGENT_MODE=observe
AGENT_BASE=$lab/agents
WORKDIR=$lab/work
APP_DIR=$app
CODEX_HOME=$lab/empty
PUBLIC_IPV4=127.0.0.1
RELAY_SYNC_APPROVED=true
RELAY_NODE_BIN=$lab/bin/probe
EOF
env -i PATH="$lab/bin:$PATH" HOME="$lab" TEST_CANARY=1 bash hpc/start.sh "$lab/profile" >/dev/null
test -f "$lab/ok"
echo 'PASS launcher to isolated probe, no Agent execution'
