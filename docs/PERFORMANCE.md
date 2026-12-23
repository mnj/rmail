# Performance Benchmarks

rMail uses Criterion benchmarks for repeatable storage and queue measurements. Run benchmarks on
an otherwise idle host with the same filesystem and build profile when comparing revisions; the
absolute results are not portable between machines or storage devices.

## Mailbox index

```bash
cargo bench -p rmail_common --bench mail_storage
```

The default fixture contains 10,000 messages of 4 KiB each and measures:

- loading an unchanged INBOX through the authoritative SQLite index;
- producing summaries for every account folder;
- calculating account-wide storage quota usage;
- opening an account (what every command pays before it does anything);
- the check an idle IMAP session makes every second (`unchanged_probe`);
- delivering a message to the large INBOX, with and without a quota;
- finding the few messages with a rare word through the full-text index.

The last four must not depend on the number of messages. Compare two corpus sizes to see that
they do not.

Use a larger corpus without editing the benchmark:

```bash
RMAIL_BENCH_MESSAGES=100000 cargo bench -p rmail_common --bench mail_storage
```

Fixture creation and the initial Maildir reconciliation happen before measurement. This keeps the
benchmark focused on steady-state operations rather than mixing setup cost into every sample.

### How the index scales

- A folder's directories are listed only when their timestamps differ from the ones stored with the
  index. rMail's own changes store the new timestamps in the transaction that updates the rows, and
  schedule a listing within a minute to find a file another program dropped at that very moment. A
  second listing confirms the first; then the folder is left alone until it changes.
  `crates/common/src/folder_sync.rs` explains why no file is missed.
- The schema version is read when an account is opened. Migrations run only when it is old.
- Storage use is a running total kept by triggers. It is recounted when another program changed a
  folder, and before a message is refused.

### Why the account database does not use WAL

A write-ahead log would let deliveries commit while a session reads a large folder, with one sync
per commit instead of several. The database keeps the rollback journal for now, because:

- SQLite before 3.51.3 can corrupt a WAL database when two connections write or checkpoint at the
  same instant ("the WAL-reset bug" in SQLite's WAL documentation). rMail bundles 3.54.1, which has
  the fix; it bundled 3.41.2 when this was decided, and this database, written by several
  processes, holds flags, UIDs, calendars and contacts that exist nowhere else.
- A commit with a rollback journal creates and deletes a file, which on ext4 and XFS also makes the
  rename of the delivered message durable. A WAL commit does not; each delivery would first have to
  sync the Maildir directory itself.
- WAL needs all processes on one machine, which rules out a mail root on a network file system.

Backups (`VACUUM INTO`), file permissions and deleted accounts already handle a WAL database. With
that directory sync added, the switch is worth measuring.

## Atomic queue publication

```bash
cargo bench -p rmail_common --bench queue_publication
```

This measures complete message and control-sidecar publication into a fresh spool at 4 KiB, 1 MiB,
and 16 MiB. Each iteration uses a separate temporary mail root, so old spool entries cannot make
later samples cheaper or more expensive.

## Smoke validation

For a quick harness check rather than a baseline run:

```bash
RMAIL_BENCH_MESSAGES=100 cargo bench -p rmail_common --bench mail_storage -- --quick
cargo bench -p rmail_common --bench queue_publication -- --quick
```

Criterion writes comparison data beneath `target/criterion`. Preserve that directory between two
revisions when using Criterion's statistical regression comparison.

Protocol-level concurrent IDLE, SEARCH/FETCH, SMTP fanout, BDAT relay, and end-to-end queue-drain
measurements use the `rmail_bench` live-daemon client. Run them against an isolated deployment:

```bash
# SEARCH and metadata FETCH latency over a verified IMAPS connection
cargo run --release -p rmail_bench -- imap-commands \
  --address 127.0.0.1:993 --server-name mail.example.test \
  --ca-cert /etc/rmail/benchmark-ca.pem \
  --username bench@example.test \
  --iterations 1000 --search UNSEEN --fetch '1:* (FLAGS RFC822.SIZE)'

# Delivery-to-notification latency across 500 simultaneous IDLE sessions
cargo run --release -p rmail_bench -- imap-idle \
  --address 127.0.0.1:993 --server-name mail.example.test \
  --ca-cert /etc/rmail/benchmark-ca.pem \
  --username bench@example.test \
  --connections 500 --rounds 50

# DATA recipient fanout and one-chunk BDAT throughput
cargo run --release -p rmail_bench -- smtp \
  --address 127.0.0.1:25 --recipients a@example.test,b@example.test \
  --iterations 1000 --payload-bytes 1048576
cargo run --release -p rmail_bench -- smtp \
  --address 127.0.0.1:25 --recipients a@example.test \
  --iterations 1000 --payload-bytes 16777216 --bdat

# Observe a preloaded spool until queue and inflight are empty
cargo run --release -p rmail_bench -- queue-drain \
  --mail-root /var/lib/rmail --timeout-seconds 900
```

Use the global `--json` flag for machine-readable result rows. IMAP authentication is deliberately
available only over certificate-verified TLS; the benchmark client does not add an insecure
certificate or plaintext-password shortcut. For an isolated self-signed listener, replace
`--ca-cert` with `--pinned-cert /path/to/exact-leaf.pem`; pin mode accepts only a byte-for-byte
match of that leaf certificate and is not a trust-all verifier. The password is read from
`RMAIL_BENCH_PASSWORD` by default; `--password-env NAME` selects another environment variable, so
the secret does not appear in the process argument list. SMTP workloads expect an isolated MTA
listener whose test recipients are valid and whose downstream delivery cannot affect real users. Queue-drain mode
does not enqueue or delete messages itself—it observes a spool that the operator prepared, so the
measurement includes the real worker, DNS, connection-pool, and remote-peer behavior.

Do not replace these workloads with timing-sensitive unit-test assertions. Their fake-daemon unit
tests validate protocol framing, while performance numbers come only from controlled live runs.
