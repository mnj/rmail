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

### Lists, counts and single messages

An IMAP session numbers every message of a folder, so SELECT reads all of them. Webmail and JMAP ask
for one page, one message or a count, and read only that (`crates/common/src/folder_view.rs`,
`crates/common/src/jmap/store.rs`):

- Each folder row holds its totals (messages, unread, deleted, bytes), kept by triggers like the
  storage use and recounted at the same occasions.
- A page is read from an index in the order of the list. Going to the middle walks over the index
  entries before it, but reads no message there.
- Email/query reads emails in the order of the result until the page is full, when the sort is by
  `receivedAt` and no condition needs a message file or the rest of a thread. A small folder of a
  large account is read as a whole and sorted instead. Every other query looks at all emails the
  filter may match, but only at the columns it needs. Both decide with the same code. Such a scan
  has a larger page cache (16 MB instead of 2): it looks emails up in random order.
- Mailbox/get counts emails and threads, which takes a walk through the indexes of the whole
  account. Clients ask for it after every change, and it still grows with the mailbox.

Tests compare these answers with loading everything, on randomly built mailboxes, and check that the
work of a request (`sqlite_pool::work`, in test builds only) does not grow with the folder.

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

## Webmail, JMAP and ActiveSync on a large mailbox

```bash
cargo build --release -p rmail_ctl -p rmail_webmail -p rmail_imapd
python3 scripts/bench/mailbox.py --bin target/release --messages 100000
```

The script makes a throwaway mail root with one account of 200 folders and that many messages in
the inbox, starts the two services on loopback ports and times the requests a mail app makes. Run it
with the binaries of two revisions to compare them. `--search` also searches the inbox, after the
index has been filled. `--root` keeps the mailbox for the next run; a newer revision upgrades it.

Before and after pages, messages and counts were read from indexes, with 100,000 messages in the
inbox and SQLite 3.54.1. The mailbox was in memory, on a busy machine: each time is the best median
of five alternating runs. Rows are those SQLite returned to the program.

| Request | Before | After | Rows |
|---|---|---|---|
| Webmail: open the inbox | 100 ms | 2 ms | 100,000 → 260 |
| Webmail: scroll to the middle | 94 ms | 3 ms | 100,000 → 260 |
| Webmail: scroll to the end | 99 ms | 5 ms | 100,000 → 260 |
| Webmail: open a message | 94 ms | 1 ms | 100,000 → 210 |
| Webmail: unread counts of all folders | 128 ms | 4 ms | 105,000 → 605 |
| Webmail: refresh, nothing changed | 226 ms | 6 ms | 205,000 → 865 |
| Webmail: mark a message read | 1 ms | 1 ms | 210 → 210 |
| Webmail: move 100 and show the folder | 129 ms | 51 ms | 101,000 → 1,100 |
| Webmail: search, rare word | 187 ms | 67 ms | 400,000 → 300,000 |
| Webmail: search, common word | 241 ms | 126 ms | 443,000 → 343,000 |
| JMAP: Mailbox/get | 384 ms | 85 ms | 105,000 → 222,000 |
| JMAP: Email/query, first page | 723 ms | 6 ms | 104,000 → 656 |
| JMAP: Email/query, with total | 727 ms | 15 ms | 104,000 → 658 |
| JMAP: Email/query, middle | 777 ms | 42 ms | 104,000 → 51,000 |
| JMAP: Email/query, anchor in the middle | 733 ms | 42 ms | 104,000 → 51,000 |
| JMAP: Email/query, conversations | 735 ms | 80 ms | 104,000 → 101,000 |
| JMAP: Email/query, subject | 699 ms | 221 ms | 104,000 → 101,000 |
| JMAP: Email/get, 50 for a list | 490 ms | 5 ms | 104,000 → 457 |
| JMAP: conversation view | 964 ms | 12 ms | 209,000 → 1,200 |
| JMAP: Email/set, mark one read | 1,841 ms | 10 ms | 417,000 → 1,400 |
| JMAP: Email/changes, Mailbox/get and Email/query after it | 2,964 ms | 110 ms | 726,000 → 224,000 |

The rows were counted with SQLite 3.41. `rmail_webmail` needed at most 52 MiB instead of 414 up to
the end of the JMAP requests. Email/changes with nothing new (3.5 ms, most of it checking the
password), ActiveSync Sync and IMAP SELECT (0.12 s each) did not change: the last two still read
the folder.

The upgrade to this schema (version 6) starts when an account is first opened. The account can be used
as soon as it has its totals. The indexes are made after that in the background, one at a time. Until
one is there, the queries it is for read the folder or the account once, which takes no longer than it
did before the upgrade. With the first 0 to 5 of the indexes, in memory:

| Milliseconds | Before | 0 | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|---|---|
| Webmail: open the inbox | 200 | 60 | 2 | 3 | 3 | 2 | 2 |
| Webmail: scroll to the middle | 188 | 150 | 4 | 5 | 5 | 3 | 3 |
| Webmail: refresh, nothing changed | 488 | 67 | 7 | 9 | 7 | 6 | 6 |
| JMAP: Mailbox/get | 613 | 400 | 308 | 217 | 131 | 83 | 93 |
| JMAP: Email/query, first page | 1,165 | 196 | 154 | 129 | 106 | 7 | 8 |
| JMAP: Email/query, unread | 1,018 | 201 | 149 | 135 | 93 | 7 | 8 |
| JMAP: Email/query, subject | 1,240 | 384 | 279 | 324 | 241 | 254 | 227 |
| JMAP: Email/get, 50 for a list | 696 | 7 | 5 | 8 | 5 | 8 | 5 |
| JMAP: Email/set, mark one read | 2,518 | 20 | 15 | 18 | 15 | 17 | 10 |
| JMAP: Email/changes and get after it | 4,192 | 706 | 440 | 290 | 260 | 130 | 95 |

The tables are read in small steps before each write lock is taken, and an index that would hold the
lock for too long is given up and tried again later. For this mailbox, while another program wrote and
read all the time:

| | Usable after | All indexes after | Longest wait of the other |
|---|---|---|---|
| In memory | 0.2 to 0.3 s | 1.7 to 1.8 s | 0.13 to 0.18 s |
| Hard disk, file not in memory | 1.1 to 1.7 s | 4.9 to 5.4 s | 0.5 to 1.1 s |
| The same disk, overloaded by others | 4 to 35 s | 19 to 140 s | 7 to 74 s |

On the overloaded disk every program waited. A second database next to this one, which nothing else
used, was written to at the same time: in the three runs with it, its longest writes took 9, 37 and
76 s, against waits of 8, 35 and 74 s here. The upgrade cannot do better than that, because a commit
ends only when the disk has written it. A writer gives up after 5 s; a delivery is then refused for
now, and the sending server tries again.

### Conversations

Webmail lists conversations from an index of their own (`crates/common/src/conversations.rs`): in each
folder the newest message of a conversation is marked, and triggers keep the mark. A page costs the
same at both ends of a folder. For the total, the marked entries of the folder are counted in that
index, as many as there are conversations. At most 1,000 messages are one conversation; the next one
begins another.

`scripts/bench/mailbox.py` measures this as well. With 100,000 messages in the inbox, 1,000 of them one
conversation and the others by five, in memory, on a machine with five times as much to do as it has
cores, so that only the comparison counts (one run each, the median of seven requests):

| Request | Schema 7 | Schema 8 |
|---|---|---|
| Webmail: open the inbox, by messages | 8 ms | 3 to 7 ms |
| Webmail: open the inbox, by conversations | | 16 to 44 ms |
| Webmail: conversations, middle and end | | 14 to 26 ms |
| Webmail: open a conversation of five | | 2 to 4 ms |
| Webmail: open a conversation of 1,000 | | 18 to 19 ms |
| Webmail: mark a message read | 2.4 ms | 3 to 4 ms |
| Webmail: move 100 and show the folder | 116 ms | 137 to 222 ms |

Messages are sorted into conversations when somebody first asks for a list of them: up to 200 of the
newest at once, for at most about 0.4 s, and the others in the background. Each write lock is for at
most 50 of them and ends after about 0.1 s, with a pause after it. A message connects at most 20
exchanges, however many it refers to, and no more once about 4,000 messages have moved for it; two
with more than 4,000 messages each stay two. So a single one cannot keep others from writing. The first page was there after 0.12 to 0.14 s, and all
104,000 messages were sorted after about two minutes. Sorting reads each message file once and keeps its
subject, sender and first words as JMAP does. For an account that was never used with JMAP that adds
about 0.75 kB for each message to its database, here 75 MB; otherwise next to nothing.

## Atomic queue publication

```bash
cargo bench -p rmail_common --bench queue_publication
```

This measures complete message and control-sidecar publication into a fresh spool at 4 KiB, 1 MiB,
and 16 MiB. Each iteration uses a separate temporary mail root, so old spool entries cannot make
later samples cheaper or more expensive.

## Finding the next queued message

```bash
cargo bench -p rmail_queue_manager --bench claim
```

This prints how long the outbound worker takes to claim from queues of 1,000, 10,000 and 50,000
messages, half of them waiting for a retry: the first message after a start, the following ones, a
claim while every destination is at its limit, and looking again after someone else changed the
queue. The queue is on `TMPDIR`.

Milliseconds per claim, before and with the index, on a file system in memory:

| Messages | Every claim, before | First | Next | All at their limit | Looking again |
|---|---|---|---|---|---|
| 1,000 | 12 | 12 | 0.04 | 0.6 | 2 |
| 10,000 | 118 | 118 | 0.04 | 0.6 | 21 |
| 50,000 | 592 | 553 | 0.04 | 0.5 | 120 |

The worker remembers what it read in the queue directory, sorted by delivery order and destination.
The files stay the only truth: what is about to be claimed is read again under the spool lock, and
the directory is listed again when it changed and once a minute. `crates/queue-manager/src/index.rs`
explains why this survives crashes, several workers and files changed by hand.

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
