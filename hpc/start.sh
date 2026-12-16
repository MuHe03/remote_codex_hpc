#!/usr/bin/env bash
# Foreground by design. Run in an allowed user terminal or tmux. Re-run on the intended node.
set -euo pipefail
umask 077
die() { printf '%s\n' "$1" >&2; exit 2; }
check_only=false
if [[ ${1-} == --check ]]; then check_only=true; shift; fi
(( $# <= 1 )) || die 'Usage: start.sh [--check] [agent.env]'
CONF=${1:-"$HOME/.config/codex-relay/agent.env"}
[[ -f "$CONF" && -O "$CONF" && ! -L "$CONF" && $(stat -c %a -- "$CONF") =~ ^[46]00$ ]] ||
  die 'Use an owned, private config file (0600 or 0400).'
# Approval must come from the selected profile, never from the login environment.
RELAY_SYNC_APPROVED=false
RELAY_NODE_BIN=
EXPECTED_HOST_ID=
source "$(realpath -e -- "$CONF")"
NODE=$(hostname -s | tr '[:upper:]' '[:lower:]')
[[ $PROJECT_SLUG =~ ^[a-z0-9][a-z0-9-]*$ ]] || die 'Invalid project slug'
export HOST_ID="$NODE-$PROJECT_SLUG"
[[ $HOST_ID =~ ^[a-z][a-z0-9-]{0,61}$ ]] || { echo "Use a short DNS-safe node and project id"; exit 2; }
[[ -z "$EXPECTED_HOST_ID" || "$EXPECTED_HOST_ID" == "$HOST_ID" ]] || die 'Wrong node or project for profile'
[[ "$RELAY_AGENT_MODE" == observe ]] || die 'Only observe is enabled for existing Codex homes'
export RELAY_AGENT_MODE HOST_LABEL="$HOST_ID"

# A profile assignment takes precedence over an inherited CODEX_HOME. Never
# initialize, chmod or clean this directory, including during offline checks.
[[ ${CODEX_HOME-} == /* && -d "$CODEX_HOME" && -O "$CODEX_HOME" && -r "$CODEX_HOME" && -x "$CODEX_HOME" ]] ||
  die 'Select a readable, existing, owned CODEX_HOME by absolute path'
export CODEX_HOME
codex_real=$(realpath -e -- "$CODEX_HOME")
[[ $WORKDIR == /* && -d "$WORKDIR" && -O "$WORKDIR" ]] || die 'Check WORKDIR'
MANAGED_CWD=$(realpath -e -- "$WORKDIR")
[[ "$MANAGED_CWD" != / && "$MANAGED_CWD" != "$HOME" && "$codex_real" != / ]] || die 'Unsafe root'
if [[ ${REQUIRE_EMPTY_WORKDIR-false} == true ]]; then
  first_entry=$(find "$MANAGED_CWD" -mindepth 1 -maxdepth 1 -printf x -quit)
  [[ -z $first_entry ]] || die 'The initial test directory must be empty'
fi
[[ $AGENT_BASE == /* && $APP_DIR == /* && $AGENT_BASE != / ]] || die 'Use absolute Agent paths'
instance="$AGENT_BASE/$HOST_ID"
export RELAY_LINK_DIR="$instance/tls" REMOTE_CODEX_STATE_ROOT="$instance/state"
export AGENTS_HOME="$instance/agents" CC_SWITCH_HOME="$instance/cc-switch"
log_dir="$instance/logs"
private_dirs=("$AGENT_BASE" "$instance" "$RELAY_LINK_DIR" "$REMOTE_CODEX_STATE_ROOT" "$AGENTS_HOME" "$CC_SWITCH_HOME" "$log_dir")
for dir in "${private_dirs[@]}"; do
  [[ $(realpath -m -- "$dir") == "$dir" && ! -L "$dir" ]] || die 'Use canonical Agent directories'
  if [[ -e "$dir" ]]; then
    [[ -d "$dir" && -O "$dir" && $(stat -c %a -- "$dir") =~ ^2?700$ ]] || die 'Check Agent directory ownership and mode (0700)'
  fi
done
separate() {
  [[ "$1/" != "$2/"* && "$2/" != "$1/"* ]] || die 'Overlapping workspace, Codex or Agent paths'
}
separate "$codex_real" "$MANAGED_CWD"
for dir in "$AGENT_BASE" "$(realpath -m -- "$APP_DIR")"; do
  separate "$codex_real" "$dir"
  separate "$MANAGED_CWD" "$dir"
done
export MANAGED_CWD
export WORKSPACE_ROOTS="$MANAGED_CWD"
export MANAGED_COMMAND=codex-app-server MANAGED_RUNTIME="" MANAGED_ARGS_JSON="[]"
unset SKILL_PLUGIN_ROOTS OPENAI_BASE_URL OPENAI_ORG_ID OPENAI_ORGANIZATION NODE_PATH
export AUTO_START_SESSION=false POLL_INTERVAL_MS=5000 DISCOVERY_INTERVAL_MS=60000 CODEX_TAIL_INTERVAL_MS=3000
export CODEX_DISCOVERY_LIST_PREVIEW=false AGENT_FETCH_RETRY_ATTEMPTS=1
export AGENT_MAX_FILE_TRANSFER_BYTES=4194304 AGENT_MAX_CHUNKED_FILE_TRANSFER_BYTES=4194304
unset RELAY_AUTH_TOKEN NODE_TLS_REJECT_UNAUTHORIZED NODE_OPTIONS NODE_EXTRA_CA_CERTS
unset OPENAI_API_KEY AZURE_OPENAI_API_KEY GOOGLE_APPLICATION_CREDENTIALS SSH_AUTH_SOCK
if [[ -n $RELAY_NODE_BIN ]]; then
  [[ $RELAY_NODE_BIN == /* && -f $RELAY_NODE_BIN && -x $RELAY_NODE_BIN ]] || die 'Check RELAY_NODE_BIN'
  NODE_BIN=$RELAY_NODE_BIN
  PATH="${NODE_BIN%/*}:$PATH"
else
  NODE_BIN=$(type -P node)
fi
if [[ $check_only == true ]]; then
  printf '%s\n' "HOST_ID=$HOST_ID" "CODEX_HOME=$CODEX_HOME" "WORKDIR=$MANAGED_CWD" \
    "RELAY_AGENT_MODE=$RELAY_AGENT_MODE" "AUTO_START_SESSION=$AUTO_START_SESSION" \
    "RELAY_SYNC_APPROVED=$RELAY_SYNC_APPROVED" "AGENT_DIR=$instance" "NODE_BIN=$NODE_BIN"
  exit 0
fi
[[ "$RELAY_SYNC_APPROVED" == true ]] || die 'Relay sync disabled pending site and data review'
[[ ${PUBLIC_IPV4-} != 192.0.2.* && ${PUBLIC_IPV4-} =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || die 'Check PUBLIC_IPV4'
export RELAY_URL="https://$PUBLIC_IPV4"
CODEX_BIN=$(type -P codex)
[[ -x $CODEX_BIN && -x $NODE_BIN && $(env -i PATH="$PATH" "$NODE_BIN" --version) == v24.* ]] || die 'Requires Codex CLI and Node 24'
for dir in "${private_dirs[@]}"; do
  [[ -d "$dir" ]] || mkdir -m 700 -- "$dir"
done
cd "$RELAY_LINK_DIR"
for f in host.key host.crt link-root.crt; do [[ -f "$f" && -s "$f" && -O "$f" && ! -L "$f" ]] || exit 2; done
[[ $(stat -c %a host.key) == 600 ]] || die 'Check host.key permissions'
openssl verify -purpose sslclient -CAfile link-root.crt host.crt
openssl x509 -in host.crt -noout -checkend 86400
[[ "$(openssl x509 -in host.crt -noout -subject -nameopt RFC2253)" == "subject=CN=$HOST_ID" ]] || { echo 'wrong host'; exit 2; }
cd "$APP_DIR"
grep -q 'const linkAgent = new https.Agent' apps/host-agent/agent.js || { echo 'Agent patch absent'; exit 1; }
echo "Host $HOST_ID / $RELAY_AGENT_MODE / $MANAGED_CWD"
# Forward only the selected Agent settings. Keep provider and login secrets
# out of the child environment and foreground output out of the Codex home.
agent_vars=(HOME PATH HOST_ID HOST_LABEL RELAY_AGENT_MODE RELAY_URL RELAY_LINK_DIR CODEX_HOME
  REMOTE_CODEX_STATE_ROOT AGENTS_HOME CC_SWITCH_HOME MANAGED_CWD WORKSPACE_ROOTS CODEX_BIN
  MANAGED_COMMAND MANAGED_RUNTIME MANAGED_ARGS_JSON AUTO_START_SESSION POLL_INTERVAL_MS
  DISCOVERY_INTERVAL_MS CODEX_TAIL_INTERVAL_MS CODEX_DISCOVERY_LIST_PREVIEW AGENT_FETCH_RETRY_ATTEMPTS
  AGENT_MAX_FILE_TRANSFER_BYTES AGENT_MAX_CHUNKED_FILE_TRANSFER_BYTES)
agent_env=()
for name in "${agent_vars[@]}"; do agent_env+=("$name=${!name}"); done
log_file=$(mktemp "$log_dir/agent.XXXXXXXX")
grep -q 'H3_SYNC_DISABLED' apps/host-agent/agent.js || die 'Missing H3 safety guard'
exec env -i RELAY_SYNC_APPROVED=true RELAY_H3_LAUNCH=approved-profile "${agent_env[@]}" "$NODE_BIN" apps/host-agent/agent.js >>"$log_file" 2>&1
