# Phase 2C offline integration

These are synthetic tests. The normal path uses the real gateway factory, Relay process, SQLite store and Portal. The protocol suite deliberately constructs invalid requests. Sender acceptance runs the original sender CLI with disposable test roots. The harness never starts the legacy host agent.

## Requirements

Use a dedicated unprivileged Linux account with Node 24, OpenSSL, Bash, iproute2, coreutils and the project's installed dependencies. The browser suite needs Chromium headless shell with its sandbox available. Use a read-only checkout and a private temporary filesystem in a network namespace with **only loopback**. Leave real homes, credentials, databases and cloud metadata inaccessible. Keep any generated files outside the checkout. Run one suite at a time on memory-constrained machines.

The runner uses the repository's [v1 contract and fixtures](../phase2b/contract/AGENT-CONTRACT-V1.md). The sender's default location relative to the repository is `apps/host-agent/metadata-only/v1`. Alternatively set `SENDER_ROOT` to an absolute path to an independently reviewed read-only source tree with that layout. The server branch alone does not supply the sender. There is no simulated-client fallback.

For the original offline handoff, use `python3 tests/phase2c/integration/verify-agent.py "$ARCHIVE" "$NEW_DIRECTORY"` outside the repository, with an absolute script path if needed. This checks the original archive digest and two manifests and never executes the downloaded code. Review it before use. The runner rechecks both manifests when an external handoff has a delivery manifest. For a Git checkout independently verify the approved commit.

## Example isolated run

Start in the repository root. Set LAB_USER to a non-root test account, ARTIFACT_DIR to an empty private directory writable by that account and SENDER_ROOT to a reviewed source tree. For the browser set BROWSER to the absolute path of the headless shell. All required paths must be visible outside protected home directories.

```bash
run_suite() {
  sudo systemd-run --quiet --collect --wait --pipe --uid="$LAB_USER" \
    -p PrivateNetwork=yes -p PrivateTmp=yes -p ProtectHome=yes \
    -p ProtectSystem=strict -p NoNewPrivileges=yes -p LimitCORE=0 \
    -p CPUQuota=85% -p Nice=12 -p MemoryMax=420M -p MemorySwapMax=200M \
    -p ReadWritePaths="$ARTIFACT_DIR" --working-directory="$PWD" \
    --setenv=HOME=/tmp --setenv=PATH="$PATH" --setenv=SENDER_ROOT="$SENDER_ROOT" \
    --setenv=ARTIFACT_DIR="$ARTIFACT_DIR" --setenv=BROWSER="${BROWSER:-}" \
    --setenv=BASELINE_ROOT="${BASELINE_ROOT:-}" \
    bash tests/phase2c/acceptance/run.sh "$@"
}
run_suite regression
run_suite performance 101
run_suite faults
run_suite multi
run_suite privacy
run_suite journals
run_suite browser
```

The runner guards loopback isolation and disables synchronization approval. That variable alone does not secure older agent entry points. Never run the test gateway as a service. The harness binds disposable loopback ports 19443 and 18787, issues private test certificates, and removes the temporary state when the isolated unit exits.

| Suite | Coverage |
|---|---|
| regression | Fixed-length success and error responses, validation, permission isolation, runtime evidence, leases and real mTLS protocol tests |
| performance | Generated history, full, unchanged scan, single delta, lost ACK and metrics. The 101 case also checks 100+1 pages, annotations, forced full and restart |
| faults | SIGKILL after commit, restart, lease conflict, resume, duplicate observation times, injected 413 and five 503s, corrupt or missing state |
| multi | Separate certificates, shared identities, promotion, annotations, different servers and profiles, Index and Node scheduling |
| privacy, journals | Synthetic markers, actual outbound requests, pending state, failed replacement, normal heartbeat, sampled rollback journals |
| browser | Two independent Chromium contexts, synthetic login, desktop and mobile viewports, delta while paginating, mutations, merged identity, restart and DOM checks |

For capacity testing choose one of 101, 1000, 5000 or 10000. For storage comparisons set BASELINE_ROOT to the absolute path of a separate Phase 2B tree and run ab1 then ab2. Use identical resource limits for both runs. Prior non-browser measurements used 380 MiB and 120 MiB of swap. Large runs can take several minutes. Output contains synthetic identifiers and aggregate timings. Do not commit screenshots, key material, databases, traces or handoff archives.
