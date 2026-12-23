//! `systemctl reload` right after a start must not end the classifier.
#![cfg(unix)]

#[test]
fn a_reload_asked_for_during_the_start_does_not_end_the_service() {
    let mut daemon = rmail_common::test_support::Daemon::start_with_early_hangup(
        env!("CARGO_BIN_EXE_rmail_classifier"),
        &[],
    );
    // The first heartbeat comes at the end of the start.
    let heartbeat = daemon.mail_path("run/heartbeat/classifier.json");
    for _ in 0..2400 {
        if heartbeat.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(heartbeat.exists() && daemon.is_running());
}
