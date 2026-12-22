use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rmail_common::search_index::{Field, SearchIndex};
use rmail_common::{folder_sync, imap_state};
use std::fs;

fn seeded_account(message_count: usize, message_size: usize) -> tempfile::TempDir {
    let temp = tempfile::tempdir().expect("benchmark tempdir");
    imap_state::init_account(temp.path(), "example.test", "bench").expect("initialize account");
    let inbox = imap_state::account_maildir(temp.path(), "example.test", "bench").join("new");
    for index in 0..message_count {
        // One message in a thousand has the rare word the search looks for.
        let word = if index % 1000 == 0 { "zebra" } else { "horse" };
        let mut message = format!("Subject: {word}\r\n\r\n").into_bytes();
        message.resize(message_size, b'x');
        fs::write(inbox.join(format!("benchmark-{index}")), &message).expect("seed message");
    }
    // Reconcile once so steady-state measurements exercise the authoritative index fast path.
    imap_state::load_folder(temp.path(), "example.test", "bench", "INBOX")
        .expect("initial reconciliation");
    temp
}

fn mailbox_index_benchmarks(criterion: &mut Criterion) {
    let message_count = std::env::var("RMAIL_BENCH_MESSAGES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(10_000usize);
    let message_size = 4 * 1024usize;
    let account = seeded_account(message_count, message_size);
    let mut group = criterion.benchmark_group("mailbox_index");
    group.sample_size(20);
    group.throughput(Throughput::Elements(message_count as u64));
    group.bench_with_input(
        BenchmarkId::new("load_unchanged_inbox", message_count),
        &message_count,
        |bencher, _| {
            bencher.iter(|| {
                imap_state::load_folder(account.path(), "example.test", "bench", "INBOX")
                    .expect("load inbox")
            });
        },
    );
    group.bench_with_input(
        BenchmarkId::new("list_folder_summaries", message_count),
        &message_count,
        |bencher, _| {
            bencher.iter(|| {
                imap_state::list_folder_summaries(account.path(), "example.test", "bench")
                    .expect("folder summaries")
            });
        },
    );
    group.bench_with_input(
        BenchmarkId::new("account_storage_usage", message_count),
        &message_count,
        |bencher, _| {
            bencher.iter(|| {
                imap_state::storage_quota(account.path(), "example.test", "bench")
                    .expect("storage usage")
            });
        },
    );
    group.finish();

    // Work that must cost the same however large the mailbox is.
    let mut group = criterion.benchmark_group("mailbox_constant");
    group.sample_size(20);
    group.bench_function(BenchmarkId::new("open_account", message_count), |bencher| {
        bencher.iter(|| {
            imap_state::list_subscriptions(account.path(), "example.test", "bench")
                .expect("subscriptions")
        });
    });
    group.bench_function(
        BenchmarkId::new("unchanged_probe", message_count),
        |bencher| {
            bencher.iter(|| {
                folder_sync::current_token(account.path(), "example.test", "bench", "INBOX")
                    .expect("token")
            });
        },
    );
    let index = SearchIndex::open(account.path(), "example.test", "bench").expect("search index");
    let (folder, messages) =
        imap_state::load_folder(account.path(), "example.test", "bench", "INBOX").expect("load");
    let files = messages
        .into_iter()
        .map(|message| (message.uid, message.path))
        .collect::<Vec<_>>();
    index
        .sync("INBOX", folder.uidvalidity, &files, usize::MAX)
        .expect("index messages");
    group.bench_function(
        BenchmarkId::new("search_rare_word", message_count),
        |bencher| {
            bencher.iter(|| {
                index
                    .query("INBOX", folder.uidvalidity, Field::Text, "zebra")
                    .expect("query")
            });
        },
    );
    // Last, because they add messages.
    for (name, quota) in [("deliver", None), ("deliver_with_quota", Some(1 << 50))] {
        imap_state::set_storage_quota(account.path(), "example.test", "bench", quota)
            .expect("quota");
        group.bench_function(BenchmarkId::new(name, message_count), |bencher| {
            bencher.iter(|| {
                imap_state::deliver_message(
                    account.path(),
                    "example.test",
                    "bench",
                    b"Subject: new\r\n\r\nbody\r\n",
                )
                .expect("deliver")
            });
        });
    }
    group.finish();
}

criterion_group!(benches, mailbox_index_benchmarks);
criterion_main!(benches);
