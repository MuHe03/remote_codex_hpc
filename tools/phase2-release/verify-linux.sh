#!/usr/bin/env bash
# Run inside an operator-provided disposable, unprivileged network namespace only.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
[[ $(id -u) != 0 && $(uname -s) == Linux && ! -w . ]]
[[ $(stat -f -c %t /tmp) =~ ^(ef53|58465342)$ ]]
[[ -x /usr/bin/openssl ]]
[[ -z ${NODE_OPTIONS:-} && -z ${NODE_EXTRA_CA_CERTS:-} && -z ${NODE_TLS_REJECT_UNAUTHORIZED:-} ]]
python3 -I -B -c 'import json,subprocess,sys
sys.exit(0 if [i["ifname"] for i in json.loads(subprocess.check_output(["ip","-j","link"]))] == ["lo"] else 1)'
node -e 'if(process.versions.node.split(".")[0]!=="24")process.exit(1)'
export RELAY_SYNC_APPROVED=false NODE_NO_WARNINGS=1
v=apps/host-agent/metadata-only/v1
[[ -n ${CANDIDATE:-} && -r "$CANDIDATE/manifest.json" && ! -w "$CANDIDATE" && -r ${R1_LIBRARY:-} ]]
node tools/phase2-release/grant.test.cjs
node tests/phase2e/production.cjs
"${ROLLOUT_PYTHON:-python3}" -I -B tests/phase2e/rollout.py
node tests/h3/check.cjs
bash tests/h3/launcher.sh
bash apps/host-agent/metadata-only/verify.sh
bash "$v/production/verify.sh"
bash "$v/synthetic/preflight/verify.sh"
node tests/phase2c/fixture-parity.cjs
node staging/tests/network.cjs
node staging/tests/joint/remote-plan.cjs
node staging/tests/joint/dynamic.cjs
node staging/tests/joint/authority.cjs --laptop
echo 'PASS offline integration. Site operations and deployment remain on hold.'
