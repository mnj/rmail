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
