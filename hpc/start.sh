#!/usr/bin/env bash
# Foreground by design. Run in an allowed user terminal or tmux. Re-run on the intended node.
set -euo pipefail
umask 077
CONF=${1:-"$HOME/.config/codex-relay/agent.env"}
[[ -O "$CONF" && ! -L "$CONF" ]] || { echo 'Use an owned, private config file.' >&2; exit 1; }
source "$CONF"
NODE=$(hostname -s | tr '[:upper:]' '[:lower:]')
export HOST_ID="$NODE-$PROJECT_SLUG"
[[ $HOST_ID =~ ^[a-z][a-z0-9-]{0,61}$ ]] || { echo "Use a short DNS-safe node and project id"; exit 2; }
[[ $PUBLIC_IPV4 != 192.0.2.* && $PUBLIC_IPV4 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo 'Check PUBLIC_IPV4'; exit 2; }
[[ "$RELAY_AGENT_MODE" == observe || "$RELAY_AGENT_MODE" == managed ]] || exit 2
export RELAY_AGENT_MODE HOST_LABEL="$HOST_ID"
export RELAY_URL="https://$PUBLIC_IPV4"
export RELAY_LINK_DIR="$AGENT_BASE/$HOST_ID/tls"
export CODEX_HOME="$AGENT_BASE/$HOST_ID/codex"
export REMOTE_CODEX_STATE_ROOT="$AGENT_BASE/$HOST_ID/state"
export AGENTS_HOME="$AGENT_BASE/$HOST_ID/agents"
export CC_SWITCH_HOME="$AGENT_BASE/$HOST_ID/cc-switch"
export MANAGED_CWD
MANAGED_CWD=$(cd "$WORKDIR" && pwd -P)
[[ "$MANAGED_CWD" != / && "$MANAGED_CWD" != "$HOME" ]] || exit 2
export WORKSPACE_ROOTS="$MANAGED_CWD"
export CODEX_BIN
CODEX_BIN=$(command -v codex)
NODE_BIN=$(command -v node)
[[ -x $CODEX_BIN && -x $NODE_BIN ]]
export MANAGED_COMMAND=codex-app-server MANAGED_RUNTIME="" MANAGED_ARGS_JSON="[]"
unset SKILL_PLUGIN_ROOTS OPENAI_BASE_URL OPENAI_ORG_ID OPENAI_ORGANIZATION NODE_PATH
export AUTO_START_SESSION=false POLL_INTERVAL_MS=5000 DISCOVERY_INTERVAL_MS=60000 CODEX_TAIL_INTERVAL_MS=3000
export CODEX_DISCOVERY_LIST_PREVIEW=false AGENT_FETCH_RETRY_ATTEMPTS=1
export AGENT_MAX_FILE_TRANSFER_BYTES=4194304 AGENT_MAX_CHUNKED_FILE_TRANSFER_BYTES=4194304
unset RELAY_AUTH_TOKEN NODE_TLS_REJECT_UNAUTHORIZED NODE_OPTIONS NODE_EXTRA_CA_CERTS
unset OPENAI_API_KEY AZURE_OPENAI_API_KEY GOOGLE_APPLICATION_CREDENTIALS SSH_AUTH_SOCK
mkdir -p "$CODEX_HOME" "$REMOTE_CODEX_STATE_ROOT" "$AGENTS_HOME" "$CC_SWITCH_HOME"
chmod 700 "$CODEX_HOME" "$REMOTE_CODEX_STATE_ROOT" "$AGENTS_HOME" "$CC_SWITCH_HOME"
cd "$RELAY_LINK_DIR"
for f in host.key host.crt link-root.crt; do [[ -s "$f" && -O "$f" && ! -L "$f" ]] || exit 2; done
chmod 600 host.key
openssl verify -purpose sslclient -CAfile link-root.crt host.crt
openssl x509 -in host.crt -noout -checkend 86400
[[ "$(openssl x509 -in host.crt -noout -subject -nameopt RFC2253)" == "subject=CN=$HOST_ID" ]] || { echo 'wrong host'; exit 2; }
cd "$APP_DIR"
grep -q 'const linkAgent = new https.Agent' apps/host-agent/agent.js || { echo 'Agent patch absent'; exit 1; }
echo "Host $HOST_ID / $RELAY_AGENT_MODE / $MANAGED_CWD"
exec "$NODE_BIN" apps/host-agent/agent.js
