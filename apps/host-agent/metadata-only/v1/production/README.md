# Foreground metadata publisher

Linux, Node 24 with node:sqlite, ordinary user, GNU timeout, OpenSSL CLI for tests.
Run `bash verify.sh` here. It builds disposable fixtures and a private issuer under
the local temporary filesystem, and uses real mTLS on an ephemeral loopback port.
Only the test intercepts the destination port. No dependencies or service installation.

Use one designated physical index per server/profile. The issuer and Gateway must
authorize exactly that host, its own client fingerprint, actual short hostname
(lower case), project aliases and unclassified. Require fresh production PKI.
Keep the host inventory, display names, private roots and all credentials outside
Git. Never assign a legacy or test identity or reuse a key. Inventory uniqueness and
approval of the chosen node are operator responsibilities. The code checks the
current node and scoped certificate. No election, migration, job, execution, command
channel, legacy message imports or automatic start is present.

## Local policy

Each source has a fixed, canonical control directory on trusted persistent storage.
Keep the independent approval ledger and public key fingerprint outside it.
The operator supplies a trusted SHA256 of the original approver.pub bytes through a
separate authenticated channel. The CLI cannot decide which approver to trust.
Use an owner-only control directory, local state directory and separate durable archive
(all 0700). Files must be owner-only regular single-link files, mode 0600. Use
ancestors controlled by the operator. Do not colocate any of these with the input tree.
Use a dedicated account boundary against untrusted local code. A malicious process
running as the operator can replace the client or substitute a trust anchor.

Review config.example.json. Provide config.json locally. No environment-derived home,
fallback path or cloud lookup. The exact config digest includes the home path,
project mapping, limits, storage locations and identity. Exchange only digests and
approved public aliases with the signer. A signed grant is valid only for the
chosen directory and file bytes. Configure canonical, non-overlapping roots for
history and storage. Nested project roots are allowed. Aliases must be lower-case
slugs. Local project lookup uses longest component-boundary match. Only canonical
approved directories are examined. Missing or symlink descendants are unclassified.

Supply approver.pub (Ed25519 public PEM), grant.json and its raw 64-byte detached
Ed25519 signature grant.sig. Sign original UTF-8 bytes including the exact line
endings. Keep the signing key on the independent approver. SHA256 fields are
lowercase hex. Use the grant template, random 256-bit nonce, UTC epoch milliseconds
for start and end, at most 30 minutes. Sign control as the digest of the absolute
canonical control path with no newline. Sign config as the raw file digest.
Sign head as the current head.json file digest checked against the latest independently
recorded receipt. Never approve a lower revision or an unknown previous enrollment.
One nonce is consumed per attempt including failed attempts. The control directory
holds the exclusive operation marker and one-use receipts. Keep it across restores.

| Scope | history | network | head | preview and endpoint |
|---|---|---|---|---|
| metadata-local-audit | true | false | null | both null |
| provision | false | false | null | both null |
| metadata-preview | true | false | required | both null |
| metadata-publish | false | true | required | both required |
| restore | false | false | required | both null |

Set RELAY_SYNC_APPROVED=false. Run each authorized foreground operation separately.
From this directory, invoke `bash foreground.sh SCOPE CONTROL ANCHOR 120`, replacing
the three names with the exact approved scope, private directory and independent
public key digest. The last parameter is an outer wall-clock ceiling in seconds
(10 to 1800, including five seconds of termination grace). Use the same or a smaller
signed maxSeconds and confirm that the time window is sufficient. Quiesce on any
failure. The wrapper clears unrelated environment variables, sets low priority
and bounds the V8 old space to 192 MiB. The memory limit does not bound total RSS.
An uninterruptible kernel I/O wait may delay process exit.

1. Audit needs only a signed read grant. It prints aggregates and never opens
   SQLite or loads transport. It records the consumed nonce. It assigns no durable IDs.
2. Provision once, only after confirming this is a new host with empty remote
   progress and no old identity or enrollment. It requires empty state and archive.
3. Preview needs a new signed read grant. Review counts, field coverage, conflicts,
   project buckets, confirmation ratio, omitted times, overread and the frozen queue
   digest. A pending queue blocks further previews. If nothing changed, no publish
   is needed. Store the returned head digest and revision in the independent ledger.
4. Publish requires a distinct grant with the exact preview digest and SHA256 of
   endpoint.json. Provide ca.crt, client.crt and client.key here only for this mode.
   Pin a dedicated directly signing root and client by DER SHA256, server by
   SPKI DER SHA256. Verify CN equals hostId, clientAuth EKU and key match. The
   endpoint pin is fixed at first publish. Rotation requires separate review.
   TLS 1.3, IP SAN, numeric IPv4, exact Host, port 443 and four frozen POST routes
   only. No redirects or downgrade. Only reviewed pages are read. The process
   registers, sends pages serially, checks renewal between requests every 30 s,
   and attempts release on exit. There is no heartbeat after the foreground run.
   A transport stall can delay renewal. Confirm release or lease expiry remotely.

## Reading boundary

This version inventories active history files under sessions, with standard rollout
names and optional year/month/day components. Archived sessions and index-only rows
are excluded. It never opens an index, transcript tail, writer lock or skills database.
It opens a rollout only for the first LF-terminated session_meta header (64 KiB
including LF). Structural tokens and selected scalar spans are examined in memory.
Unknown strings are skipped without materializing their values. The first line
itself can contain private data. This cannot promise that no sensitive byte enters
RAM. The scratch area is cleared on return. The default readBlock of 1 stops
application reads exactly at LF. Kernel and filesystem read-ahead are outside that
guarantee. An explicitly signed 256-byte block may include at most 255 trailing
bytes per file. Only the prefix before LF is parsed. The report counts trailing
bytes. Invalid or excessively long headers, links, unstable files, exceeded limits,
ambiguous identities and an empty preview fail closed. Directory and file stat
checks detect changes during enumeration. For a coherent point-in-time view use
a quiescent source. Filesystem reads can update access times under local mount policy.

Only trusted header UUIDs with no conflicting fallback are confirmed. Unknown
observations retain independent random UUIDv4 source IDs. No candidate IDs, paths,
runtime status or writer evidence on the wire. The optional signed activity value
mtime permits only a weak chronological sort key. The default omit avoids exporting
filesystem timestamps. No inference about running sessions is performed. Audit
statistics describe this scan. Preview also checks prior durable identities and
refuses conflicts without printing identifying details. Privacy validation means
structural allowlisting, source checks and synthetic leak tests. Operators must vet
the semantics of their configured aliases.

## Single writer and recovery

Keep live SQLite on site-confirmed node-local XFS or ext storage. The filesystem
type check cannot attest physical locality. A persistent local disk is preferred.
Temporary local disk loss requires explicit recovery. Never open a database on
a shared filesystem. Use a dedicated protected persistent archive for immutable
closed SQLite images and a separate protected persistent control path for head,
enrollment and nonce receipts. The latter requires atomic exclusive creation,
rename and durable fsync. No cross-node SQLite locking is assumed. Only the
authorized node may write. A changed node, lost enrollment or missing head stops
the workflow. Do not provision again. Review with the registry owner.

A preview copies the last verified image into a local private database, uses an
exclusive DELETE-journal transaction with synchronous FULL, then commits, closes,
hashes and verifies local and archival copies before atomically replacing head.
Backups contain allowed private metadata and opaque keyed file references. Protect
and retain them under the project's policy. Older generations and interrupted
temporary copies require explicit housekeeping. Never remove the active image.
Do not roll back the control directory. A full rollback of all files is detectable
only with an independent latest ledger and server progress.

Incremental scans compare row digests against the last fully published image.
They reread bounded headers, so budget for filesystem calls even without changes.
The default 600 s is the earliest next manual scan, 86400 s makes a full due.
No scheduler is installed. Missing prior sources, moves, inode reuse with changed
birth, replacement, conflicting evidence or UUID downgrade stop staging for review.
Unconfirmed rows require usable birth time. Filesystems unable to distinguish
an identical reused inode and birth time require operator verification. The
publisher never removes records or takes over a session.

Only a valid page ACK advances the durable head. The frozen image stays identical.
Register progress must equal the cursor or exactly one matching page ahead.
The latter requires a duplicate ACK on replay. A fresh process changes only the
instance ID. Temporary errors back off with jitter and stop at five. An invalid
ACK, incompatible limits, authorization error or 413 stops for review. No silent
page split can change the approved digest. After an interruption, independently
reconcile the current head, last remote progress and immutable image before signing
another publish grant. If a killed process left exclusive, confirm it is gone
and reconcile before manually clearing only this operation marker. No automated
lock recovery. A missing local image requires a signed restore for the current
head. Restore verifies the exact archive and refuses to overwrite an existing
image. For corrupt state preserve the damaged file privately for investigation.
A stale snapshot, unavailable archive or ambiguous history requires a manual stop.
