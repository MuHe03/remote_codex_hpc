# B1 short-window runbook

**Deployment hold.** The integrated [Laptop authority](../tools/staging-authority/README.md) has an offline entry point. The separately reviewed Laptop remote branch supplies an additional Windows operator entry point at `tools/staging-authority/remote.cjs`. Require the merged and reviewed version of both components before going live. Re-run the [joint checks](tests/joint/README.md#laptop-authority-and-preflight) on that checkout. Never edit a selftest into a remote campaign or set approval flags on its output. The operator controls below do not create cloud resources, change filters or enable boot services.

## Fixed scope

One `lab-index-01` on `node-01` in `lab-synthetic / profile-a`, with `project-a`, `project-b` and `unclassified`. Require 101 generated sessions, 120 requests including retries and release, 30-second heartbeats, a 10-minute default Sender window and a 30-minute maximum including VM margins. No runtime evidence, historical files, other Agents, H3, execution or automatic restarts. A successful short test does not authorize another campaign.

Use exactly the same reviewed runtime files at the issuer and VM. The runtime manifest now includes `staging/network.cjs`. Divergent trees must fail the code hash comparison. Keep all private material outside Git. The issuer computes the digest independently with the file list in `staging/ctl.py`. The workstation owns cloud creation, narrowing, deletion, device trust and the independent deadline alarm. VM controls manage only local assets. No extra instance credential is required.

## Source policy handoff and security checklist

Pin the same source policy in the Laptop plan, VPC and host review, issuer
inputs, cloud evidence and VM campaign. These are target and campaign fields,
never metadata-v1 request fields.

| Signed sourcePolicy | Signed egress array | Authorized sources on the single staging VIP /32, TCP 443 |
| --- | --- | --- |
| `allowlist` | 1–8 distinct reviewed public IPv4 strings | Individual /32s only |
| `dynamic-mtls` | `[]` | Any IPv4 on the primary NIC with mandatory dedicated mTLS |

The legacy single-address format without sourcePolicy still means allowlist.
Missing mode with an empty array, placeholder addresses, null, unknown modes
and mixed settings must fail. No historical address investigation is needed.
Use the reviewed source mode even in a dry run. Require a matching issuer
and control tool. A tool that still insists on a single address can only
prepare the allowlist mode. Never edit an output bundle to convert modes.
Before issuing, merge the VM branch, regenerate the 15-file runtime digest
from the exact chosen checkout, and update the Laptop lock and review.
A production UI change may also change the staging digest. The same public
CSRs can be used after verifying their original file and SPKI digests.

- Verify a destination-specific effective policy at both layers. Public source
  scope is permitted only on the temporary VIP /32 TCP 443. Deny other
  interfaces and services there. Never widen a VM-wide, production NAT or
  tunnel ingress rule. Require the two exact tunnel peers for Portal and
  loopback for Relay. Preserve separate test roots and leaf pins.
- Public reachability permits unauthenticated TCP and TLS work. Risks include
  SYN backlog pressure, CPU, memory, connection starvation, traffic charges
  and resource contention with production. Authentication does not prevent
  denial of service. Check counters, memory pressure and production health
  privately before, during and after the window. Never collect peer history.
- Gateway accepts six concurrent sockets, including handshakes. Dynamic mode
  admits an initial burst of eight connections and refills four per second
  globally before TLS. There is no per-address map. Handshake, header and
  request deadlines are 4, 6 and 12 seconds. The listen backlog hint is 32.
  Keep CPUQuota 15%, MemoryMax 72 MiB, swap zero, 128 descriptors and 32 tasks.
  TCP work in the kernel can precede these limits. Stop on sustained pressure,
  impaired release, unavailable production health or unexpected traffic.
  Revoke, stop and have Laptop withdraw the rule. Monitor expiry separately.
- A policy change requires fresh issuer evidence, exact campaign hash and
  VM review. Keep the 120-request authenticated counter and release reserve.
  A failed authenticated route check consumes its debit. Unauthenticated
  handshakes cannot spend a source's request budget.
- The existing production entry remains separate. It has no mandatory
  caller IP pin. Review its own mTLS, resource and firewall exposure before
  release. This staging approval never changes production connectivity.

## Before reserving an address

1. Ensure the test owner can retire the rule, target object and IP even if the VM fails. Obtain site permission for direct outbound mTLS. Select and approve one of the source policies below. Confirm regional Standard address and forwarding quotas, effective firewall precedence and no unintended existing ingress. Use the [operator queries](README.md#read-only-and-dry-run-workflow).
2. Freeze the read-only production baseline. Choose a private evidence path, a fresh `lab-` ID followed by twelve lowercase hex characters, and the reviewed production service names. Never substitute an external IP for a local interface address. The commands below use a Bash array `UNITS` and variables defined in the private operation record. Use root only on a trusted, immutable checkout, with a clean environment and restrictive file creation mask.
3. Confirm the production Agent listener is exactly on the primary private address and the production web listener is exactly on the tunnel IP. Check their process ownership separately. There must be no other TCP 443 listeners including IPv6 wildcards. Check two distinct WireGuard peers with one /32 each, routes via the tunnel, free staging ports, synchronized clocks, the guest environment and available memory. Review the local packet filter privately. The automated check deliberately omits cloud control-plane state.

```sh
umask 077
python3 -I -B staging/snapshot.py --units "${UNITS[@]}" > "$BASELINE"
/opt/node/bin/node staging/network.cjs before "$NIC" "$WG"
python3 -I -B staging/ctl.py manifest
for action in keys import review approve discard
do
  python3 -I -B staging/readiness.py "$action" --id "$ID"
done
for action in deploy start revoke stop cleanup
do
  python3 -I -B staging/ctl.py "$action" --id "$ID"
done
```

The loops display plans. They do not generate keys or change state. No real VIP is expected during the baseline check. A healthy pre-VIP result is insufficient for GO.

## Future authorized preparation

Run only after separate authorization. The root-owned registry `/etc/relay-lab` must be a real directory with mode 0700. Provision it once if absent. Never reuse a campaign ID. Use the following variables only on the VM.

```sh
ROOT="/etc/relay-lab/$ID"
PREP="$ROOT.prep"
python3 -I -B staging/readiness.py keys --id "$ID" --apply
```

This creates two independent EC P-256 private keys and two signed PKCS#10 requests under `$PREP/keys`. Only transfer `gateway.csr` and `portal.csr`. Independently compare their exact SHA-256 and DER SPKI digests. Both private keys stay on the VM. Never transfer a directory recursively. The site uses [Miyabi preflight](../apps/host-agent/metadata-only/v1/synthetic/preflight/README.md) to provide only `client.csr` and the unchanged `request.json`. Keep the original client binding and local state in place.

Have the workstation reserve a separate regional Standard IPv4. Before attaching traffic, review the effective VPC policy and install only separately approved, scoped protections. The following is a review checklist, not an installation script.

| Match | Required outcome |
|---|---|
| Staging VIP /32, TCP 443, primary NIC, sources selected by reviewed policy | Allow to dedicated mTLS listener |
| Staging VIP /32, TCP 443, all other sources or interfaces | Drop |
| Tunnel address /32, TCP 8443, tunnel interface, exactly the two approved /32 peers | Allow before the tunnel catch-all drop |
| Tunnel address /32, TCP 8443, all other ingress | Drop |
| Staging Relay | Loopback only |
| Primary production and existing tunnel 443 | Preserve both rules and listeners |

Record exact temporary rule IDs, order, comments and pre-change hashes. Do not flush a ruleset or replace a production chain. The review hash detects changes but does not infer semantics or validate VPC policy. The operator must inspect those separately. Do not rely on mTLS alone as the ingress source filter.

## After the address and rule exist

The workstation attaches a regional Standard TCP 443 forwarding rule to a zonal target instance pointing at the original VM's primary vNIC. [Standard-tier rule setup](https://docs.cloud.google.com/network-tiers/docs/set-network-tier) and [protocol forwarding](https://docs.cloud.google.com/load-balancing/docs/protocol-forwarding) describe this topology. Confirm the destination is preserved and the [guest agent](https://docs.cloud.google.com/vpc/docs/multiple-interfaces-concepts) supplies the local host route. Reject an address equal to the primary NAT, a configured interface address, a missing [forwarded-ips entry](https://docs.cloud.google.com/compute/docs/metadata/predefined-metadata-keys), a route on the wrong interface or nonlocal binding. For an allowlist verify the route back to the reviewed address with the VIP as source. In dynamic mode verify the single main default route via the primary device and its private next hop. For every authenticated and debited request check the actual socket peer route from the VIP on that device before forwarding. Reject any lookup failure, wrong device, wrong source or non-unicast route. No substitute destination is probed. These checks send no packets to the site. Only an authorized external connection can prove actual TCP source preservation and site policy.

The network check expects a complete VM campaign with certificate hashes and expanded time window. Do not pass an unsigned target file or use placeholder fingerprints. Inspect guest metadata, local routes and return paths privately before signing. Recheck automatically once the signed materials are available. No aliases, nonlocal bind, guest changes or firewall edits are performed by these commands.

### Remote issuance gates

Use the workstation instructions in `tools/staging-authority/remote.md` on the merged version. Require a trusted operator, separate authorization and a fresh cloud verification. Prepare only `target.json`, `gateway.csr`, `portal.csr`, `public/client.csr` and `public/request.json`. Preserve all bytes and LF endings. Use the selected source policy and the name `catalog-lab.test` resolved solely over the tunnel on both clients. Keep Link and UI roots separate. Arrange temporary trust removal. Confirm site permission, owner, keys and effective policy independently.

- The proposed start and end describe the Sender. Default 600 seconds, permitted range 120 to 1740 seconds. VM opens 30 seconds earlier and closes 30 seconds later, 660 seconds by default. The cloud cleanup deadline is at least 120 seconds past VM end and at most one hour away when verified.
- The Windows tool requires proof less than five minutes old, an interactive one-use approval consumed within 90 seconds, and at least three minutes before VM start at issuance. Plan ten minutes of transfer lead. A null operation in dry-run blocks signing. Refreshing evidence invalidates a pending approval. Do not retry a consumed operation.
- The issuer verifies its output with the original input and ledger. Confirm `inventory.json` field `configSha256` independently with the VM. Confirm `approverFileSha256` independently with the site. Send only the six public reply files including `server.crt` to the site. Do not transmit inventory, ledger, generated data or any private key. Wait for the Sender window before its inspect and install steps. Leave at least 60 seconds for client preflight and time to release. Abort on timing uncertainty.

The remote issuer must return exactly seven files for the VM. Place root-owned regular files with mode 0600 in `$PREP/inbox`. The files are `campaign.json`, `approval.json`, `link-ca.crt`, `ui-ca.crt`, `gateway.crt`, `portal.crt` and `lab-index-01.crt`. No private keys, symlinks, extra files or inventory belong there. Incoming approval flags must be false. The independent configuration digest binds both roots, all leaves, network scope and time. The importer checks exact filenames, CSR and key correspondence, CA separation, EKUs, SANs, source policy, validity and runtime hash. It creates three new role-scoped secrets privately. Provide only the independent Portal login secret to the owner through their protected channel. Never display it in logs, command arguments or reports.

```sh
python3 -I -B staging/readiness.py import --id "$ID" --expected-config "$CONFIG_SHA256" --apply
/opt/node/bin/node staging/network.cjs after "$ROOT/campaign.json"
python3 -I -B staging/readiness.py review --id "$ID" --apply
```

Review `$PREP/review.json` locally against independently approved values. It pins the exact NIC, VIP, source policy and exact egress array, two peers, private name, fingerprints via config digest, code digest, clock window and current filter digest. The VM owner alone changes `siteApproved`, `firewallReviewed` and `authorized` to true after checking site authorization, VPC and local policy and the explicit window. Preserve private ownership and mode. Any other change refuses approval. The approver checks a temporary copy before promoting it. A failed check leaves the inactive import untouched. Recheck the remaining window before continuing.

## Start, observe and abort

The following are future authorized commands. Use the approved ID only. The controller starts Relay, Portal and Gateway in order, checks readiness and exact listeners again and stops partial starts on failure. The units are transient. No boot activation is installed. Deploy may run in advance. Start only within the VM window, ideally during its first 30 seconds. Require the live check before the site sends any traffic.

```sh
python3 -I -B staging/readiness.py approve --id "$ID" --apply
python3 -I -B staging/ctl.py preflight --id "$ID"
python3 -I -B staging/ctl.py deploy --id "$ID" --apply
python3 -I -B staging/ctl.py start --id "$ID" --apply
/opt/node/bin/node staging/network.cjs live "$ROOT/campaign.json"
```

Look for three exact 443 destinations, the test Portal only on tunnel 8443, and Relay on loopback 18787. The site initiates TLS. Only the two enrolled devices may test the private web surface. A browser login does not authorize Agent operations. Stop for a mismatched address, filter drift, unexpected traffic, service failure, pressure on production, clock uncertainty or approaching deadline. Each application rejects expired access and stops on its own timer. The controller recomputes the systemd runtime limit per role at each start from the remaining seconds rounded up plus three seconds, capped at 1800. Keep a separate cloud cleanup alarm. Expiry does not release paid cloud assets.

## Revoke and clean up

1. Stop the source if reachable through its owner. Locally revoke first to close the Gateway and prevent restart. Stop all roles even if a previous step failed. If the controller is interrupted, inspect the exact three unit names in the approved inventory, check their descriptions, then retry scoped stop. Never restart a partial campaign with missing state or reset the quota.
2. Save only sanitized counters and hashes. Have the workstation delete the exact forwarding rule first, detach the target object and release only the temporary address. Never delete the VM. Verify route withdrawal and remove only recorded temporary filters after ingress is gone. The workstation also removes the device DNS overrides and temporary trust and records issuer revocation. Its ledger alone cannot invalidate a copied grant.
3. After approval to destroy local test evidence, set only `releaseLocalState` to true in the VM's private `$ROOT/approval.json`. The controller requires a revoked campaign and absent units. Then discard the exact preparation directory. For an abandoned, undeployed import, use discard only after confirming no installation, state or units exist. A partial code copy without a valid installation record requires manual manifest review. Do not delete by wildcard.
4. Compare the private baseline and recheck the original listeners. Any difference needs review. The local tools never restore a production database.

```sh
python3 -I -B staging/ctl.py revoke --id "$ID" --apply
python3 -I -B staging/ctl.py stop --id "$ID" --apply
# Pause here for the evidence, workstation and cleanup approvals above.
python3 -I -B staging/ctl.py cleanup --id "$ID" --apply
python3 -I -B staging/readiness.py discard --id "$ID" --apply
python3 -I -B staging/snapshot.py --units "${UNITS[@]}" --compare "$BASELINE"
/opt/node/bin/node staging/network.cjs before "$NIC" "$WG"
```
