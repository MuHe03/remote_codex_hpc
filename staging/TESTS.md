# Reproduce the offline checks

For the single-Index Synthetic Sender, use the [Laptop authority and preflight suite](tests/joint/README.md#laptop-authority-and-preflight). The procedure below remains a regression for the earlier loopback client. On the current Gateway it also checks separate source allowances and release capacity.

Use an isolated disposable network namespace with only loopback, a non-root test identity, a temporary home and private temporary storage. Make this source tree and a separately verified Sender tree readable there. Provide Node 24, iproute2, Python 3, OpenSSL and a POSIX shell. No site storage or deployment credentials are inputs. Do not run a site Agent.

The reviewed server parent is `1df54ecfcff4fbcdda8c4a7055429f71e3f4f2ce`. The reviewed Sender tree is `apps/host-agent/metadata-only` from `069bc2178a97a5a732eb1fa0b44c157c49826d84`. All 43 Sender files matched. Use `SENDER_ROOT` to point to the separate repository root. If omitted, the test looks in this repository. The offline fixture generator creates ephemeral client and server keys, a private Sender queue and a synthetic history under a fresh temporary directory. The harness never edits the Sender checkout.

For the browser check, export `BROWSER` as an absolute path to a sandboxed Chromium headless shell with fonts and NSS libraries. A fresh private browser home contains only the temporary UI trust entry. The harness does not change the host browser trust database or disable TLS checks. Omitting the variable skips the browser step. Run these commands inside the isolated environment with a 180 second supervisor timeout. The two real Node heartbeats take about one minute in total.

```sh
set -eu
export RELAY_SYNC_APPROVED=false
for f in staging/*.cjs staging/tests/*.cjs staging/web/*.js
do
  node --check "$f"
done
python3 -B staging/tests/controls.py
node --disable-warning=ExperimentalWarning tests/metadata-response.test.cjs
timeout 180 node --disable-warning=ExperimentalWarning staging/tests/lab.cjs
```

## Observed results

- **Real offline chain passed.** The unmodified synthetic Index Sender initialized, registered, uploaded 101 source records in two pages, advanced nextSeq to 3, completed full and produced no extra page on the next scan. The real v1 Gateway transport, Relay transport, SQLite library and Portal ran on loopback. Data survived Relay restart. Both unmodified Node Senders each registered, emitted a 30-second heartbeat and released. Neither sent events. A short one-shot Node invocation exits before a scheduled heartbeat, so the harness runs a bounded worker and signals it after observing the beat.
- **Browser passed.** Chromium at 390 CSS pixels completed HTTPS login and showed 50 cards out of 101, then navigated to page two. No off-origin request was observed. A missing test font configuration was resolved using the existing local font directory. No real iPhone or external DNS participated.
- **Negative protocol tests passed.** Missing certificate, unknown leaf, wrong Host and simulated disallowed source, H3, execution, runtime evidence, over-capacity records, regular and empty Node uploads were denied. A separate fixed-length UTF-8 response test passed. All accepted history remained unknown with nullable writer state. Expiry was injected. The global counter survived two Gateway restarts and rejected the request after 300. The user interface rejected the wrong peer, production-style cookie, wrong Origin and logged-out requests.
- **Simulated infrastructure passed.** Distinct loopback addresses shared an unprivileged port. In-memory guest facts checked route, source, wildcard and address exclusions. Certificate mismatches failed before service use. Local tests exercised dry runs, unauthorized controls, stale filter approval, service plans and exact simulated revocation and deletion with an unrelated sentinel. Temporary listeners and fixture state were removed.
- **Pending authorization.** Real forwarding, route installation, source filtering, systemd runtime hardening on live bindings, site networking, private DNS, actual tunnel access, mobile Safari and billed cost have not been verified. The isolated tests do not constitute live acceptance.
