//! The console is where a certificate is repaired and renewed, so it must
//! come up without a usable one.

#[tokio::test]
async fn the_console_starts_with_a_broken_certificate_and_takes_the_repaired_one() {
    rmail_common::test_support::check_web_server_with_broken_pairs(
        env!("CARGO_BIN_EXE_rmail_web"),
        "admin",
    )
    .await;
}
