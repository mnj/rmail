//! How long the outbound worker takes to find the next message of a queue.
//!
//! Prints one line per queue size. Not a Criterion benchmark: a claim changes
//! the queue it measures, and the first one of a worker differs from the rest.

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use rmail_common::outbound::{QueueControl, control_path_for_eml};
use rmail_queue_manager::QueueIndex;

const CLAIMS: u32 = 200;

/// `count` messages of 4 KiB to `domains` destinations. Half of them wait for
/// a retry, as in a queue that grew because servers do not answer.
fn fill(maildrop: &Path, count: usize, domains: usize) {
    let queue = maildrop.join("queue");
    fs::create_dir_all(&queue).unwrap();
    for number in 0..count {
        let mut control = QueueControl::new(0);
        control.created_at = 1_000 + number as i64;
        control.next_try = (number % 2 == 0).then_some(i64::MAX);
        let eml = queue.join(format!("{number:09}.eml"));
        let domain = number / 2 % domains;
        let mut message = format!("X-RMail-Envelope-To: a@d{domain}.example.test\r\n\r\n");
        message.push_str(&"x".repeat(4096));
        fs::write(
            control_path_for_eml(&eml),
            serde_json::to_vec(&control).unwrap(),
        )
        .unwrap();
        fs::write(eml, message).unwrap();
    }
}

fn milliseconds(time: Duration) -> f64 {
    time.as_secs_f64() * 1000.0
}

fn main() {
    println!(
        "{:>8} {:>12} {:>12} {:>18} {:>12}",
        "messages", "first ms", "next ms", "at the limit ms", "listing ms"
    );
    for count in [1_000, 10_000, 50_000] {
        let dir = tempfile::tempdir().unwrap();
        let maildrop = dir.path().join("maildrop");
        fill(&maildrop, count, 100);
        let mut index = QueueIndex::new(&maildrop);
        let started = Instant::now();
        let claimed = index.claim(5).unwrap().expect("a message is due");
        let first = started.elapsed();

        // Deliveries end at once, so that no destination reaches its limit.
        let finish = |(eml, json): (std::path::PathBuf, std::path::PathBuf)| {
            fs::remove_file(json).unwrap();
            fs::remove_file(eml).unwrap();
        };
        finish(claimed);
        let started = Instant::now();
        for _ in 0..CLAIMS {
            finish(index.claim(5).unwrap().expect("a message is due"));
        }
        let next = started.elapsed() / CLAIMS;

        // Every destination has a delivery under way that takes its time.
        while index.claim(1).unwrap().is_some() {}
        let started = Instant::now();
        for _ in 0..CLAIMS {
            assert!(index.claim(1).unwrap().is_none());
        }
        let limited = started.elapsed() / CLAIMS;

        // What a change by someone else costs when it is looked for.
        std::thread::sleep(index.look_again().min(Duration::from_secs(5)));
        fs::write(maildrop.join("queue/new.eml"), "x").unwrap();
        let started = Instant::now();
        let _ = index.claim(1).unwrap();
        let listing = started.elapsed();
        println!(
            "{count:>8} {:>12.2} {:>12.3} {:>18.3} {:>12.2}",
            milliseconds(first),
            milliseconds(next),
            milliseconds(limited),
            milliseconds(listing)
        );
    }
}
