# Metadata-only v1 synthetic sender

This directory contains a standalone, loopback-only test client. It does not enable remote operation, control commands or session execution. It reuses the parent directory's metadata projection. The only routes are register, heartbeat, events and release under `/api/agent/metadata/v1/`.

## Reproduce

Use Linux with procfs, Node.js 24 with built-in SQLite, OpenSSL 3, Bash and a private local temporary filesystem. No package installation is required. Run from this directory in an isolated test environment with no real credentials.

```bash
umask 077
unset CODEX_HOME NODE_OPTIONS NODE_PATH NODE_EXTRA_CA_CERTS SSLKEYLOGFILE
export RELAY_SYNC_APPROVED=false
bash verify.sh
# Optional serial benchmarks with generated data and loopback mTLS
bash verify.sh bench
```

The suite includes the parent collector tests, contract fixtures, negative tests, a local mTLS receiver and recovery tests. Client and server certificates are temporary. The temporary-failure test uses real backoff and takes more than 30 seconds. The benchmarks run 1,000, 5,000 and 10,000 generated records in separate processes. Timings describe the local test environment.

## Isolation and progress

- Use only generated fixtures and disposable test identities. Never populate the temporary directory with real credentials or sessions. The synthetic-only approval strings select distinct dry-run and loopback capabilities.
- The index role scans synthetic input. The node role registers and renews a lease without traversing history. Role selection is local. Only one indexer should scan a shared profile.
- A host owns its own private SQLite store. A random source ID is distinct from a confirmed native thread ID. Candidate identifiers and runtime assumptions are excluded from the wire model.
- Pages are durable before transmission. A matching acknowledgement advances progress. Only the final acknowledgement commits the new snapshot. If the lease changes after a crash, replay preserves the original batch and observation times.
- Do not recreate lost state to bypass a progress conflict. Stop and reconcile it against the test receiver. No fallback to the legacy agent is available.

The contract directory contains the standalone validator and synthetic fixtures. Project aliases in the JSON examples follow the public integration fixtures. The historical sender omits runtime and writer evidence.
