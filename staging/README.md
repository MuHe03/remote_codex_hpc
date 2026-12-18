# Synthetic staging

For the first B1 window use the [current single-Index runbook](READINESS.md) and [signed offline acceptance](tests/joint/README.md#laptop-authority-and-preflight). The generic examples below describe broader capabilities. Do not hand-edit signed campaign inputs or deploy the example files.

This is a preparation kit for a bounded test on one small Linux VM. All resource identifiers in the examples are placeholders. The tools never call a cloud mutation API, change IAM, reconfigure a network or enable a boot service. No live test is authorized by this repository.

## B1 network

```text
site synthetic Index or Node -> dedicated regional IPv4 TCP 443
  -> external protocol forwarding rule -> zonal target instance -> primary VM interface
  -> staging Gateway bound to that IPv4 only, mTLS 1.3
  -> loopback Relay port 18787 -> one campaign catalog

two enrolled devices -> existing WireGuard -> private test name on tunnel address port 8443
  -> dedicated HTTPS Portal -> loopback Relay catalog API
```

The site initiates all Agent connections. No inbound site port, persistent SSH or Laptop relay is needed. B1 requires site permission and an explicit [source policy](READINESS.md#source-policy-handoff-and-security-checklist), direct TLS on TCP 443 and an independently reviewed **synthetic-only** network Sender. Keep the original loopback-only client separate. The synthetic remote CLI requires a dedicated signed remote grant. Do not use a real home, transcript, execution credential or production leaf as a test fixture.

[Protocol forwarding](https://docs.cloud.google.com/load-balancing/docs/protocol-forwarding) retains the forwarding destination and requires TCP replies from that same address. A primary one-to-one NAT listener sees its private address. The external VIP is an additional destination. Both can use 443 when every listener is bound exactly. Keep the production RFC1918 restriction. Do not enable nonlocal bind or add the VIP as an interface alias.

Use a normal primary vNIC on the target network. The [guest agent](https://docs.cloud.google.com/vpc/docs/multiple-interfaces-concepts) should create the local host route. Require the address in [forwarded-ips](https://docs.cloud.google.com/compute/docs/metadata/predefined-metadata-keys) on interface zero, a matching local /32 via the reviewed device and the source-policy return checks in the runbook. The launch check excludes the primary public NAT, assigned addresses, wildcard binds, collisions and mismatched SANs. If the guest reports a different shape or route, stop and collect read-only diagnostics. This procedure does not cover Dynamic NICs or multi-NIC policy routing.

Review [effective firewall rules](https://docs.cloud.google.com/firewall/docs/firewalls) before exposing any VIP. A target-wide 443 allow may cover both addresses. Require a destination-specific allow on VIP /32 TCP 443 for the approved source policy, plus a deny for other traffic to that destination. Review hierarchical rules and priority. Mirror this on the VM with an exact ingress interface and destination check. Deny unintended local access too. Allow the HTTPS test port only on the WireGuard interface to its tunnel IP from the two authorized peers. Add the exceptions before the tunnel catch-all drop. Deny all other ingress to that socket. Keep Relay loopback-only. No HTTP administration is exposed on the VIP. Review filters separately, the hash check detects drift and cannot judge rule semantics.

If any of these controls cannot be proved, leave staging off. A separate disposable target VM, IP and isolated firewall are the stronger but costlier alternative. A short site-approved TCP forward to a loopback harness is a fallback only with explicit site approval and a supervised connection.

## Inventory and trust

Keep the completed `inventory.example.json` outside the checkout and outside the local credentials directory. Record the owner, deadline, exact project, region, zone, network, rule priority and source constraints, resource self-links and numeric IDs. Record the existing VM only as a dependency. Never delete it as a target object.

Prepare two fresh, direct-signing test CAs with separate keys at the issuer. Use `leaf.example.cnf` for the extension profiles. Keep CA signing keys with the owner. Use one unique key per leaf. Set the client's subject to exactly `CN=<hostId>`. The link CA signs the Gateway with a single IP SAN and each client with only clientAuth. The UI CA signs a separate serverAuth leaf with one exact private DNS SAN. Use short validity covering the entire campaign. Verify DER SHA-256 fingerprints by a second channel. No production trust store or H3 mapping is loaded.

| hostId | nodeId | nodeOnly | allowRuntime |
|---|---|---|---|
| lab-index-01 | node-01 | false | false |
| lab-node-02 | node-02 | true | false |
| lab-node-03 | node-03 | true | false |

All are bound to `lab-synthetic`, `profile-a` and exactly `project-a`, `project-b`, `unclassified`. The default is `project-a`. Start with sources=1 and exactly the Index pin. A separately approved three-source campaign requires sources=3 and all three pins and leaves. The role is server policy. The v1 wire schema and fixed-length response encoder are unchanged. There is no H3 dispatcher, model, message, file, job or resume route. Only the Index may publish metadata. The Relay repeats authorization at ingest. The catalog never inspects site storage.

Use an entirely new private name under `.test` resolving only to the existing tunnel address on both devices. Arrange scoped client name resolution and temporary UI CA trust before the window. The phone may require an approved private DNS profile. Verify name resolution and remove trust afterwards. A port alone cannot scope cookies. The Portal checks TLS SNI, exact Host, peer IP and write Origin. It uses a campaign-specific host-only Secure HttpOnly SameSite=Strict cookie bound to the peer and an independent random login secret. Restart drops browser sessions. The minimal shell loads only local catalog resources under a same-origin CSP. It does not serve the general web application.

## Read-only and dry-run workflow

On the operator workstation, check the selected project locally. These are read-only commands for PowerShell. Set `$vm` and `$z` before running. Keep the raw inventory private.

```powershell
$p = gcloud config get-value project
gcloud compute instances describe $vm --zone=$z --project=$p --format="json(networkInterfaces,tags.items)"
gcloud compute instances network-interfaces get-effective-firewalls $vm --zone=$z --network-interface=nic0 --project=$p --format=json
gcloud compute addresses list --project=$p --format="table(name,region,address,status,networkTier,users)"
gcloud compute forwarding-rules list --project=$p --filter="region:*" --format="table(name,region,IPProtocol,portRange,target,loadBalancingScheme,networkTier)"
gcloud compute target-instances list --project=$p --format="table(name,zone,instance,network)"
```

Check target bindings, regional quota, address class, network tier, firewall precedence and the number of billable regional rules in the same project. Use the [effective policy command](https://docs.cloud.google.com/sdk/gcloud/reference/compute/instances/network-interfaces/get-effective-firewalls) with an already authorized operator. Do not install new VM credentials.

On Linux use a reviewed, root-owned, non-writable checkout. Read the production state with `python3 -I -B staging/snapshot.py --units <service-names>` and store the digest JSON privately. Re-run with `--compare <prior-file>` after rollback. Dynamic listeners can change independently. Review any differences. Preserve a second snapshot after approved temporary rules are installed and use its filters digest for startup.

```sh
python3 -I -B staging/ctl.py manifest
python3 -I -B staging/ctl.py deploy --id "$ID"
python3 -I -B staging/ctl.py start --id "$ID"
python3 -I -B staging/ctl.py revoke --id "$ID"
python3 -I -B staging/ctl.py stop --id "$ID"
python3 -I -B staging/ctl.py cleanup --id "$ID"
```

The five actions above only display plans. `preflight --id "$ID"` is read-only and requires the approved files, an installed VIP route, scoped filters, valid credentials and free exact endpoints. In a preparation-only environment it should refuse. No option creates cloud resources.

## Future authorized window only

1. Obtain separate authorization for paid resources, host and VPC policy changes, issuer work, device trust, site egress and transient service operation. Set independent cleanup alarms. Validate the owner and recipient of the new regional static IP. Do not allow an unfiltered interval. Install destination-specific restrictions before attaching the rule. Use the same region and network tier for the address and external TCP 443 rule. Use a zonal target pointing at the existing VM. No other protocol or port is needed. Verify the guest evidence and effective rules again.
2. Use Linux with systemd 252 or compatible, Python 3, iproute2, curl, nft and Node 24 at `/opt/node/bin/node`. The root-owned registry `/etc/relay-lab` and its fresh `lab-<12 lowercase hex>` subdirectory must have mode 0700. Keep individual regular files root-only, mode 0600 and without symlinks. For the single-Index run, use the protected importer in the runbook. It creates the campaign directory and installs the exact reviewed files. Start and end are absolute UTC epoch milliseconds. Use a synchronized clock. Approval expires at the exact end. Match the three unit names, VIP, exact campaign file SHA-256, reviewed runtime manifest digest and reviewed nft digest. Only the authorized operator may set the three approval booleans. Keep `releaseLocalState` false until evidence is saved.
3. Provide `link-ca.crt`, `ui-ca.crt`, `gateway.crt`, `gateway.key`, `portal.crt`, `portal.key`, and one `<hostId>.crt` for each permitted source. Only public client leaves belong here. Provision `login-secret`, `link-secret` and `web-secret` as three different random 32-byte values encoded as lowercase hex via private files. Never put their values in arguments, output or Git. The site retains all client private keys. Local approval is a root-controlled record, not a remote authorization service.
4. Run preflight, then only with separate explicit permission append `--apply` to the reviewed deploy and start plans in that order. Deploy copies the manifest only into a new `/opt/relay-lab/<id>`. Start is allowed during the window only. It creates three transient systemd units with separate dynamic users, role-specific credentials and private 0700 state under `/var/lib/<unit>`. Gateway has six concurrent connections. Relay and Portal each have 12. All have 32 tasks, no swap, no restart and a 30 minute upper bound. Relay, Portal and Gateway limits are respectively 120, 72 and 72 MiB and 30%, 15% and 15% of one CPU. Only Gateway receives the low-port capability. Monitor available memory, pressure and production readiness. Stop on unexpected contention.
5. Start with 101 synthetic rows. A later approved campaign can set up to 1000 distinct source records including missing observations. Only one Index writes. Set 120 requests for one Index. Set 300 when using three sources. The Gateway debits one global counter and one source counter atomically. The Index gets 120 and each Node 90 in the three-source plan. For a smaller three-source budget each Node gets the integer part of 30% and the Index receives the remainder. Each source's final slot accepts only the release route. A malformed release by that same source can consume its slot. Register, events, heartbeat, release, retries and invalid requests by admitted identities consume slots before validation. TLS failures and unmapped identities cannot synchronize. Keep the site heartbeat at 30 seconds. Reserve slots for release. For three agents over 30 minutes, budget about 180 heartbeats plus six register/release requests and at most ten initial pages at 1000 rows. Stop on denial, use bounded retries for transient failures, and never run beyond the absolute deadline. A full quota rejects further ingestion. It does not delete prior rows. The server cannot prove the physical provenance of valid metadata. Require a synthetic-only site sandbox and independent approval.
6. Verify exact address coexistence, remote TCP replies from the VIP, client pinning, rejected unauthorized clients, no public Portal, both devices over the tunnel, counts, release and baseline health. The clock and systemd limits stop services. They do not delete data or stop cloud billing.

## Revocation and recovery

Use approved `--apply` actions only against the original registered ID. Revoke marks the entire campaign unusable for restart and stops Gateway first. For a compromised source revoke the entire window, retire its leaf at the issuer and use a new campaign. Stop closes all three units in reverse order. Export only redacted counts and hashes. Never rotate or purge unrelated journal entries. The local service log contains only lifecycle times and process IDs.

If interrupted, check the registered units and deadline. Stop any partial launch. A restart inside the original window requires both original databases and the unchanged approval. New campaigns bind each SQLite file to a local state seal. A missing, replaced or empty file refuses restart. The seal detects accidental replacement, it cannot detect rollback of an entire filesystem. Never adopt a previous campaign or the older unsealed quota schema. Missing state, a partial deploy, an expired window or a changed digest require operator review. Do not reset a counter or adopt an existing directory. A partial deploy without an installation record requires manual comparison against the exact manifest before removal. Leave filters in place while investigating.

Remove the exact forwarding rule first. Verify detachment, remove the registered target object and release only the new static address promptly. Confirm numeric IDs, target links and ownership immediately before each action. Remove only the recorded filter exceptions and device name/trust overrides. Inspect the guest route withdrawal. No automatic cloud deletion is provided. After evidence review, set the separate local cleanup flag and run cleanup. It requires revocation and absent units. It checks the registered paths, file set, hashes and private directory links before deleting local state, code and campaign files. Compare the original production snapshot, verify no listeners or chargeable resources remain and retire all lab trust material. No production rollback or database restore should be needed.

See [offline reproduction](TESTS.md) and [price assumptions](COST.md).
