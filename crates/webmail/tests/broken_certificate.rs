//! Webmail must come up without a usable certificate, and never in
//! plaintext instead.

#[tokio::test]
async fn webmail_starts_with_a_broken_certificate_and_takes_the_repaired_one() {
    rmail_common::test_support::check_web_server_with_broken_pairs(
        env!("CARGO_BIN_EXE_rmail_webmail"),
        "webmail",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn a_reload_asked_for_during_the_start_does_not_end_the_service() {
    let address = rmail_common::test_support::free_address();
    let mut daemon = rmail_common::test_support::Daemon::start_with_early_hangup(
        env!("CARGO_BIN_EXE_rmail_webmail"),
        &[("webmail", &address)],
    );
    rmail_common::test_support::connect(&address).await;
    assert!(daemon.is_running());
}
