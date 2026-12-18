# Synthetic Sender and staging acceptance

This suite targets the exported `run` function of `apps/host-agent/metadata-only/v1/synthetic/run.cjs`. The command-line preparation step is real. A child loads only a `synthetic-selftest-v1` grant, then exercises the unmodified resources, approval, lifecycle, ticker, transport and client SQLite code. The remote CLI is tested separately and must reject this same grant. No command enables remote operation. The older `staging/tests/lab.cjs` remains a separate regression for the earlier client.

## Phase 2C-3B provenance

| Component | Reviewed revision |
|---|---|
| Staging parent | `61b9a978f7d624bc9baa13d58602d6523bb6f580` |
| Synthetic Sender | `0fd7f0efc599110efb98b21528a4ebcb5708df52` |
| Combined tree checked | `c7bf74b318107b186b290dc44f2cefa8bff3140e` |
| Original server with reproduction harness | `9032bb6e54c4378862536e78bae676785cb34dd4` |
| Server budget and state fix | `ac562ed77857a547dc3c6dd45b648f46d0a4aa2e` |

Both inputs were ancestors of the checked combined tree. The staging, cloud, relay and mobile web paths matched the staging parent. The metadata-only client subtree matched the reviewed Sender. Apply this test branch on top of the staging parent and integrate the new server changes before any live trial. No copy of the Sender is needed.

## Reproduction

Use a non-root disposable Linux process with an empty private home, a private node-local temporary directory on ext, XFS or tmpfs, only loopback and no external interfaces. Make the two trees read-only. Provide Node 24, iproute2, Python 3, OpenSSL 3 and a POSIX shell. The VM run used a private systemd network namespace, private temporary storage, protected home and system, a 380 MiB memory limit and 85% of one CPU. The browser needs sandboxed Chromium headless shell with working fonts and NSS. Do not disable certificate validation. Use sequential runs on small machines.

Set `SENDER_ROOT` to the root of the reviewed client tree, or omit it on a combined checkout. Set `BROWSER` to the absolute Chromium executable path for browser acceptance. Omitting it skips that part. Do not use real credentials, history directories, proxy helpers, Node preloads or certificate overrides.

```sh
set -eu
umask 077
export RELAY_SYNC_APPROVED=false
export NODE_NO_WARNINGS=1
python3 -B staging/tests/controls.py
node tests/metadata-response.test.cjs
node staging/tests/joint/run.cjs
node staging/tests/joint/faults.cjs
node staging/tests/joint/budget.cjs
node staging/tests/lab.cjs
```

The tests fail closed outside loopback. They use dedicated local endpoints and fresh private temporary roots, and remove fixtures on completion. The Sender requires the original filesystem binding throughout a campaign. Never copy a running sender directory to simulate a restart. For the shared-counter failure, run `node staging/tests/joint/budget.cjs baseline` only at the reproduction commit. This deliberately uses extra protocol calls by one fixture leaf, beyond the normal Sender quota. At the fixed revision run without `baseline`.

## Separate unit probe

On a reviewed, disposable systemd host with unified cgroups and Node at the path used by `staging/ctl.py`, an authorized operator can invoke `python3 -I -B staging/tests/joint/units.py --private-units` as root. This is a local integration test, separate from the non-root suite. It never invokes deploy or start in the controller. It uses three transient dynamic identities, unique state paths and temporary credentials. It runs the runtime file manifest plus one test entry. Each unit gets its own private loopback network and the original role properties, with the same deadline-based supervisor calculation and explicit read-only runtime paths. The Gateway binds only the private namespace's loopback 443. The three units do not exchange requests in this probe. The main joint suite tests the actual transport chain.

The real preflight must reject the test inputs. The test entry calls the role factories and shared expiry function directly. A false approval stays false. This proves the local service mechanisms separately from any live address, firewall or site approval. The probe checks distinct UIDs, exact credential names and access, actual cgroup CPU and memory controls, ready and stopping records, expiry before the supervisor timeout and removal of only the registered test states. A terminated probe may need manual review of the exact transient units and temporary state recorded for that invocation.

## External signing tool interface

Run `node staging/tests/joint/authority.cjs "$ISSUER_ADAPTER"` under the same non-root isolation. Use an absolute path to a separately reviewed executable. It receives one temporary exchange directory as its first argument and working directory. It has 30 seconds. The harness provides these files.

- `request.json` is the exact original Index request.
- `target.json` supplies selftest mode, numeric loopback IP and identical Host, port 19443, start and end in epoch milliseconds.
- `gateway.csr` and `client.csr` are the server and Index certificate requests. The private keys stay outside the exchange.

The adapter must validate the requested synthetic identity, sign the CSRs with its own temporary link root, and return `ca.crt`, `gateway.crt`, `client.crt`, `approver.pub`, `approval.json` and `approval.sig` in the directory. The Gateway must have one IP SAN matching the target. Require one clientAuth EKU on the client and one serverAuth EKU on the Gateway. The link root subject is exactly `CN=Synthetic Test Root`. The client CN is the approved host ID. The separate Portal DNS leaf and UI root stay in the harness.

Construct the signed JSON from the exact request and target fields plus `caSha256`, `clientSha256` and `serverSpkiSha256`. The first two are hashes of DER certificates. The last is the hash of the Gateway DER SubjectPublicKeyInfo. The VM's `linkLeaf` instead hashes the full Gateway DER certificate. Sign the exact UTF-8 bytes with Ed25519 and return a raw 64-byte signature. The executable's private control pipe must return only the lowercase SHA-256 of the issuer's original `approver.pub` bytes. No material is printed to the test report. Inputs and outputs are ephemeral. Use this interface only for a trusted offline adapter. A separately delivered trusted anchor is still required for future remote use.

The original reference issuer remains a comparison fixture. The separate Laptop adapter exercises the bridge with its own Link signer. The bridge cannot authorize a public endpoint and the standard CLI remains unchanged.

## Phase 2C-3B observed acceptance

| Scenario | Result |
|---|---|
| Unmodified Sender and unmodified staging parent | 101 records, two ACKs, first and 30-second heartbeats, release. Six attempts and six admitted requests. Same grant restart brought both counters to nine with no new page. |
| Fixed service repeat | 100 + 1, nextSeq 3, openScan cleared, fullComplete true, 101 committed client rows, 101 observations and 101 logical sessions. Measured heartbeat gap 30.056 s. No call during the next 31 s after exit. |
| Three signed sources | 5 + 3 + 3 attempts and 11 debits. Each Node sent register, heartbeat and release only. No Node events or empty full. |
| Connection cost | 11 distinct TLS 1.3 connections with Connection close. Median accepted socket to secure connection 6.12 ms and maximum 30.11 ms. Sequential child runs took 1.612 s including process overhead. These loopback observations exclude WAN latency. |
| ACK lost after commit | Seven attempts and seven debits with replay. With Sender SIGKILL plus server restarts, eight attempts and eight debits. Exactly one duplicate ACK in each run. Original observations and page data stayed unchanged. |
| Trust and privacy | Signed-byte tampering, wrong signature, changed anchor, wrong CA, Host, target, client identity, EKU, SAN, SPKI, expiry, unauthorized project and Node page were refused. Wrong SPKI consumed one client attempt and zero Gateway debits. Marker scans covered captured HTTP, queue and SQLite files present at checkpoints, child output, service lifecycle log checks, catalog responses and browser DOM. |
| State and budget | Missing client state, local quota, Gateway budget or Relay catalog refused restart. Single-source transport consumed the 120th slot for release. Three-source protocol stress consumed 120 + 90 + 90 with no cross-source starvation. |
| Portal | Separate 390 and 1350 CSS pixel Chromium contexts, distinct cookies, login, first page, next page, favorite refresh, private peer boundaries, saved alias and classification across Relay restart. No external page requests. |
| Private systemd | Three distinct users, credential scope, read-only runtime, persistent state, real 120/72/72 MiB and 30/15/15% limits for Relay/Portal/Gateway. All three exited independently and test paths were removed. |

The old Gateway admitted heartbeat 300 from one protocol client and denied both release and a second valid identity. The fix updates global and fixed-source usage in one SQLite update and reserves the last per-source slot for the release route. A malformed release can consume its own slot. A new state seal rejects missing or replaced database files. It does not protect against rollback of the entire filesystem. Start a fresh campaign rather than adopting a pre-fix database.

The short-window test observed a release about 2.97 seconds before expiry. A late request was refused. The Sender reserves the smaller of 10 seconds and one fifth of the grant. Network delay, clock skew and already-used slots can still prevent a final release. End the Sender early, reserve at least 15 seconds of server availability beyond the signed client deadline within the overall 30-minute limit, and rely on lease expiry if the final request is lost. Track both budgets independently. Client attempts include transport failures before any HTTP request arrives.

Live forwarding, guest route installation and return traffic, effective firewall policy, real WireGuard clients, mobile Safari, site approval and the operator's signing workflow remain separate acceptance items. No test here changes a live network.

## Laptop authority and preflight

Use the isolated non-root environment in Reproduction with a single combined checkout. Leave `SENDER_ROOT` unset. Make the browser executable available for both contexts. Run the following sequentially. Allow at least four minutes overall for the real heartbeat, exit observation, fault and expiry tests.

```sh
export RELAY_SYNC_APPROVED=false
unset SENDER_ROOT
node staging/tests/network.cjs
node staging/tests/joint/dynamic.cjs
python3 -B staging/tests/controls.py
node tests/metadata-response.test.cjs
bash apps/host-agent/metadata-only/v1/synthetic/preflight/verify.sh
node staging/tests/joint/authority.cjs --laptop
node staging/tests/joint/authority.cjs --laptop recovery
node staging/tests/joint/authority.cjs --laptop budget
node staging/tests/joint/authority.cjs --laptop expiry
```

The primary path starts with the actual synthetic prepare CLI, preflight CSR CLI, VM leaf key generator and the original public request. The Laptop `issue-local` and `verify-local` commands handle all three CSRs. They generate both roots, the Ed25519 grant, campaign, inactive VM approval and a disposable local ledger. The test compares the independent VM runtime digest, pins and keys, validates the unchanged files with Miyabi preflight and checks idempotent installation. It adds a public Gateway certificate copy for offline SPKI verification. There is no reference issuer fallback.

The dynamic test uses the same real local issuer and Sender with an in-memory
VM source policy. It uses real loopback TCP and TLS, no remote authorization,
and models only unicast routing in a process-local test double. It keeps
the actual peer and VIP from the socket, verifies the route lookup arguments
and injects a wrong device. A bounded silent-client and missing-certificate
test reports aggregate process RSS and CPU including test drivers. This
does not establish Internet availability or a standalone Gateway RSS limit.

The local issuer requires empty ACLs. Only in the isolated server factories, the fixture supplies loopback peers and egress in memory. The on-disk files are immutable inputs. Both the VM importer and public Sender CLI must reject this local grant. A separate root test, `python3 -I -B staging/tests/readiness.py`, requires a disposable private network containing only loopback, PrivateTmp and a read-only checkout. It redirects registry, install and state paths to private temporary storage. It checks refusal of unsafe or selftest material, independent review, default dry runs and scoped discard. Service absence for discard is simulated there. Use the separate unit probe for real process lifecycle evidence.

Require 101 committed client rows, 101 observations and 101 logical sessions. Check pages of 100 and one, ACKs 1 and 2, nextSeq 3, openScan null and fullComplete true. Expect six attempts through release, nine cumulative after restart and 111 remaining on both sides. Inspect the saved selection, annotation and pagination with separate Chromium clients. The recovery case kills the Sender after a committed page and drops its ACK. Budget exhaustion must preserve the release slot. The expiry case uses a 30-second issuance lead and an 85-second signed selftest with a real wait. Scan the captured traffic, SQLite files present at checkpoints, process output and browser DOM for the synthetic markers. A successful offline run does not establish real egress or device access.

### Additional remote-branch checks

Run these only on a reviewed combination with `laptop/phase2c3-remote-authority`. Its official bridge uses OpenSSL `req` and `x509` with `-not_before`. OpenSSL 3.0 lacks that option. Put a trusted compatible CLI first in the isolated PATH for all children. The tested version was 3.5.9. Do not modify the host installation.

```sh
node tools/staging-authority/remote.test.cjs
node tools/staging-authority/selftest.cjs
node staging/tests/joint/remote-plan.cjs
node staging/tests/joint/authority.cjs "$PWD/tools/staging-authority/joint-issuer.cjs"
```

The remote planner test supplies only public CSRs, request and target, calls the actual default dry-run with no cloud proof, and requires no operation or ledger. It checks byte digests, VM margins and scope against the resulting plan. It never signs for a remote endpoint. The official bridge independently exercises the two-CSR Link path with an isolated UI fixture. Run the three-CSR suite above as well. A Windows one-shot issuance, local operator approval, actual VIP, site connectivity and real devices remain separate gates in the [runbook](../../READINESS.md).
