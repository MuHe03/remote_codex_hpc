# Offline enrollment for the synthetic index client

This tool prepares one disposable index identity. It has no network transport, does not start the sender and never provisions a replacement budget or source database. It uses the parent client's existing approval, binding and data checks. Use a private, node-local Linux temporary filesystem, Node.js 24 with built-in SQLite and OpenSSL 3 at /usr/bin/openssl. Use a clean shell without proxy, preload, debugging or credential variables. Disable shell tracing.

## Local verification

From this directory, `bash verify.sh` runs the offline tests with network operations blocked in the test process. `bash verify.sh measure` adds three separate loopback measurements using ephemeral materials and the actual synthetic client. Only the measurement harness starts a test receiver and client. The parent regression suite remains available through `bash ../verify.sh`.

## Client and issuing authority

The first campaign uses the values in campaign.example.json. This file is planning input only. Do not copy it into the authorization root or add scheduling fields to approval.json. The approved source has 120 total HTTP attempts including retries, heartbeats and release. The default window is 600 seconds, with a strict 1800 second ceiling. The preflight requires at least 60 seconds remaining as a local safety margin. The server must separately enforce the campaign scope.

1. Use a newly prepared local root for a **new** campaign. For an existing campaign use its original ROOT without running prepare again. Never move the directory, change machines or recreate its SQLite file. These steps change the binding. From this directory the following commands generate synthetic data and the client CSR only.

```bash
set -eu
umask 077
unset CODEX_HOME NODE_OPTIONS NODE_PATH NODE_EXTRA_CA_CERTS SSLKEYLOGFILE
export RELAY_SYNC_APPROVED=false
ROOT=$(node --disable-warning=ExperimentalWarning ../run.cjs prepare lab-index-01 101)
node --disable-warning=ExperimentalWarning cli.cjs csr "$ROOT"
```

2. Record the local work path returned by csr as ISSUE. Every invocation creates a fresh private directory and a fresh EC P-256 key. Use the same ISSUE for this request. Share **only** the two files under ISSUE/public, client.csr and request.json, through the approved channel. The latter is a byte-for-byte copy of the generated UTF-8 request. Independently compare the reported file digests and client SPKI fingerprint with the signer. Do not send the directory containing client.key. The CSR subject must be exactly CN=lab-index-01. Verify its self-signature before signing.

3. The issuing side uses the closed schema in ../approval.example.json. Copy run, source, count, binding and digest from request.json exactly, including project ordering. No additional fields. Use the same approved numeric IPv4 for ip and host, port 443, and the remote approval capability. Use a single dedicated self-signed CA with subject CN=Synthetic Test Root. Sign the CSR key directly, with an exact matching subject, CA false and the clientAuth EKU. Both certificates must already be valid and cover the whole grant. Set start and end as UTC Unix milliseconds at issuance, taking transfer time into account. A grant beginning in the future cannot be imported yet.

| Value | SHA256 input |
| --- | --- |
| Independent approver pin | Exact bytes of the Ed25519 public key PEM file, including its final newline |
| caSha256 and clientSha256 | DER bytes of the corresponding full certificate |
| serverSpkiSha256 | DER SubjectPublicKeyInfo of the staging server public key |
| requestSha256 and approvalSha256 | Exact UTF-8 file bytes including whitespace and line endings |
| clientSpkiSha256 | DER SubjectPublicKeyInfo from the verified CSR |

All digests are lowercase hex. Sign the exact approval.json bytes with Ed25519. Return a raw 64-byte detached signature. Never convert newlines or reserialize a signed JSON file. The public request digest is for independent comparison only. The existing signed schema covers the request fields, without a new requestSha256 field.

4. Install only the following returned public materials in ISSUE/reply as owner-only 0600 single-link regular files. Keep the directories 0700. Do not put a private key into reply. The client reads its own local client.key. The mandatory files are approver.pub (one SPKI PEM), approval.json, approval.sig, ca.crt and client.crt (single PEM certificates). An optional server.crt enables offline verification of the dedicated test server leaf, its direct issuer, validity, serverAuth EKU, IP SAN and SPKI. Without that file only the signed server pin is available. A signed pin alone cannot prove what a live endpoint presents. Do not transfer any CA or server private key.

5. Obtain ANCHOR independently from the trusted approver. Never establish trust by hashing the key from the delivery itself. With ROOT, ISSUE and ANCHOR set explicitly, check before installing, then import and recheck.

```bash
node --disable-warning=ExperimentalWarning cli.cjs check "$ROOT" "$ANCHOR" "$ISSUE"
node --disable-warning=ExperimentalWarning cli.cjs import "$ROOT" "$ISSUE" "$ANCHOR"
node --disable-warning=ExperimentalWarning cli.cjs check "$ROOT" "$ANCHOR"
```

The check with ISSUE can also recheck an installed root against its CSR and optional server certificate. The root-only check reports signed-pin-only. Both checks are read-only. The CLI rejects the test harness's loopback approval. A passing check provides no permission to run a network test.

## Recovery and local handling

- The prepared root initially contains request.json, generated.ndjson, budget.sqlite and the empty host directory. Only the five mandatory returned files and the client key are installed. The CSR and optional server leaf remain outside. Both private key copies must be protected on this client until disposal. Do not archive or synchronize them.
- The import verifies all bytes before writing. Each new file is created exclusively and synced. The signature is installed last. Multi-file installation is not atomic. A crash can leave a partial set. Incomplete or inconsistent inventories are rejected. Stop and inspect, never overwrite or reset the state to clear an error.
- An identical repeat import returns unchanged even after a previous run. A different signed grant or different bytes are refused. Inspect only while the sender is stopped. Busy databases, unexpected journals, modified generated data, bad identity or lost state require investigation. The tool does not perform journal recovery, consume quota, start a lease or acknowledge any page. Reported remaining requests are a snapshot, not a guarantee that a pending run can finish.
- After separate site and operator approval only, prefer one foreground once run using the parent client's documented invocation. Use the established private root and digest. Keep the default 30-second heartbeat. Use a site-approved wall-time limit below the remaining authorization period, allow time for graceful release and keep retries inside the quota. Never enable background restart. On normal completion check released=true. If interrupted, reconcile with the test operator and let the lease expire if needed. Have the authority revoke test credentials. Dispose of only the verified temporary directories after reconciliation. Never recreate a lost root to resume a grant.
- The expected trust boundary is an uncompromised local account and private temporary directories. The checks do not protect against arbitrary same-user code modifying files concurrently. Do not run import during active use. Nothing in this workflow authorizes real data, production identities or execution.
