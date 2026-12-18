# Phase 2E production release for an existing r1 installation

## Scope

This is a manual, one-time upgrade from the six-table r1 catalogue. Keep the r1
release, its units, account, HTTPS proxy, WireGuard peers, address and firewall.
The existing private NIC receives Agent TLS on 443 for the existing public IPv4.
Nginx must listen only on the tunnel address for the Portal, pass the Host and
Origin headers intact, and block the entire Agent prefix including metadata.
The Relay stays on loopback port 8787. Check listeners, proxy rules, peers and
host filtering independently. No cloud resource or new listener is provisioned.
Never install the synthetic staging authority, bind a forwarding VIP or use a
staging database with this release.

The production entry keeps H3 observation and returns empty command polls.
Execution, queued delivery, automated recovery, local Agent startup and skill
automation stay disabled. Only the existing account and catalogue edit paths
accept Portal mutations. Existing H3 history can still be visible to the owner.
Metadata-only cards use an alias or short ID, classification and time. Opening a
card reads metadata only. The UI loads local scripts and falls back to text for
TeX. A single source can be denied without deleting its observations.

## Build and offline rehearsal

Use a reviewed Git commit with the intended unified parent. The build reads
tracked blobs, never the live installation. Use Node with built-in SQLite at
`/opt/node/bin/node`, Python 3.11+, OpenSSL, Linux and iproute2.

```sh
ID=rc-$(git rev-parse --short=12 HEAD)
OUT="$HOME/releases/$ID"
mkdir -p "$HOME/releases"
python3 -I -B production/build.py "$OUT"
sha256sum "$OUT/manifest.json"
python3 -I -B "$OUT/production/rollout.py" plan --id "$ID"
```

Use an unprivileged account in a disposable loopback-only network namespace
with private /tmp and a read-only checkout and release. Supply a source-only
copy of the approved r1 PortalLibrary module. Never point tests at live state.
Run from the checkout with the isolated release path in CANDIDATE.

```sh
export HOME=/tmp RELAY_SYNC_APPROVED=false
export R1_LIBRARY="$PWD/r1.cjs"
export CANDIDATE="$OUT"
node tests/phase2e/production.cjs
python3 -I -B tests/phase2e/rollout.py
```

The TLS test uses a temporary CA and the production Gateway factory on a random
loopback port, the production Relay entry, HTTP, cookies and SQLite. The rollout
test uses a committed WAL row, actual SQLite backup, the candidate migration,
and simulated unit management and failures. Host privileges, peer access,
service restarts on the VM and real certificates require a maintenance window.

## Private inputs for an approved window

1. Independently verify the commit and manifest digest. Extract to a new
   `/opt/relay-releases/$ID` owned by root with 0755 directories and 0644
   files. Preserve its exact inventory. Use Python with `-I -B` to avoid caches.
   Keep the entire r1 tree and previous unit fragments in place.
2. Provision root-owned `/etc/relay-releases` and its new `$ID` subdirectory
   with 0700, `/var/backups/relay-releases` with 0700 and
   `/etc/relay-activation` with 0711. Leave the backup and activation
   subdirectories absent. Reserve space for two full catalogues, SQLite
   journals, migration growth and the original database. Confirm that the
   release ID and the two `zz-phase2e.conf` drop-ins are unused.
3. Put `production.json`, `metadata.json` and `window.json` in the private
   configuration directory as root, mode 0600. Start from the examples.
   Pin the verified production Link root SHA-256 over DER, the exact existing
   H3 hosts file bytes, and the exact metadata file bytes. Use lowercase hex.
   Set portalOrigin to HTTPS and the WireGuard IPv4 without a path or port.
   The production root subject is `CN=Codex Relay link-root`. The Gateway needs
   `CN=gateway`, serverAuth and the unique public IP SAN. Each direct client
   leaf must use clientAuth and its hostId as CN. Keep the original H3 leaves
   and independent leaf fingerprints. Never load a second root or a CA bundle.
4. Keep `metadata.json` equal to the empty example for the first rollout.
   A future separately authorized enrollment needs a reviewed profile and
   activation plan. Entries are keyed by hostId with `mode` set to
   `metadata-only`, `fingerprint` over the leaf DER, `serverId`, `profileId`,
   `nodeId`, `projectIds`, `defaultProject`, explicit `nodeOnly` and
   `allowRuntime` false. List unclassified explicitly when needed. At most one
   Index is allowed per server and profile. No synthetic identities, fixtures
   or H3 pins. Source provenance must also be enforced at the client. A valid
   production sender could generate indistinguishable UUIDs and timestamps.
   The only v1 operations are POST register, heartbeat, events and release
   under `/api/agent/metadata/v1/`. Both roles check policy. Systemd supplies
   the separate metadata secret, created only during a switch.
5. Review the current effective units, credential sources, state path, existing
   account, service users, activation directory traversal and previous working
   directories privately. The tool expects the original separate service
   accounts, 0700 state and Gateway directories and private credential files.
   Record the hashes from inspect and the SHA-256 of the exact production
   profile in the window. The expiration is UTC Unix seconds within 1800
   seconds. Require explicit owner authorization for both backup and switch.
   Leave metadataApproved false when the mapping is empty. Keep the approved
   plan and release immutable for rollback.

## Maintenance window

The following commands use the installed and verified candidate. Run inspect
as root before finalizing the private window file. Preflight checks the
approvals, clock, current units and listeners, private inputs and public
certificate profile without opening the catalogue. The switch without
`--apply` is a dry run. Do not execute the live command before approval.

```sh
TOOL="/opt/relay-releases/$ID/production/rollout.py"
sudo python3 -I -B "$TOOL" inspect --id "$ID"
sudo python3 -I -B "$TOOL" preflight --id "$ID"
sudo python3 -I -B "$TOOL" switch --id "$ID"
# Approved outage only
sudo python3 -I -B "$TOOL" switch --id "$ID" --apply
```

Pause senders and user edits for the change. A lock serializes changes.
The tool stops the two services, takes a [SQLite backup](https://www.sqlite.org/backup.html)
in the private vault and migrates a second copy in the release-specific state
directory. It checks schema, integrity, foreign keys and ordered r1 row digests,
including annotations. The original catalogue stays in place. Account and H3
state outside the catalogue continue using the existing state directory.

Only two drop-ins are added, using the original service identities and
[systemd credentials](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html).
There is no enable operation. Before opening the gate the tool requires healthy
authenticated storage, the expected process-owned listeners, rejection of a
missing client certificate under TLS 1.3, the verified server leaf, matching
catalogue digest and an unexpired change window. The window bounds the
switch, not the lifetime of production services. Confirm health again after
opening. Test both tunnel devices, aliases, counts and a legitimate H3
reconnect. Confirm no public Portal and no metadata enrollment. Do not
resume writes until this review succeeds.

## Revocation, rollback and interruption

```sh
# Use only for an explicitly approved source or rollback
sudo python3 -I -B "$TOOL" revoke --id "$ID" --host "$HOST_ID" --apply
sudo python3 -I -B "$TOOL" rollback --id "$ID" --apply
```

Revocation creates a root-owned persistent denial marker. New requests for
that host fail at both roles. An already committed transaction is retained.
Never remove a denial as a shortcut to rollback. Remove any denied H3 pin
from the original authorization file under separate approval before restoring
r1, which lacks the denial marker mechanism.

A handled switch failure attempts rollback with the gate closed. On interruption
check the private vault markers and actual units before taking action. With
`started` present and `reverted` absent, use the same rollback command. Before
`started`, no service change has been requested. Preserve partial artifacts for
review and use a fresh approved release ID. If a digest, denial or unit check
fails, keep traffic paused and investigate in the private window. Do not
overwrite either database or restart blindly.

Rollback closes the gate, stops both roles, removes only matching drop-ins,
checks the original units, working directories and verified r1 digest against
the backup, then starts and probes r1. Recheck listeners and the two clients.
Preserve the candidate catalogue. Any catalogue writes after opening remain
there and require reviewed reconciliation before another upgrade. No reverse
import is performed. Retain the root-only backup under the owner's retention
policy. The tool does not rotate credentials, delete releases or manage B1.
