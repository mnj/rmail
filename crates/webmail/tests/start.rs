//! The service starts whatever the others do, or says why it cannot.
#![cfg(unix)]

use rmail_common::test_support::start;

const SERVICE: &str = env!("CARGO_BIN_EXE_rmail_webmail");
const LISTENER: Option<&str> = Some("webmail");

#[test]
fn it_waits_for_a_locked_database() {
    start::waits_for_a_locked_database(SERVICE, LISTENER);
}

#[test]
fn several_services_start_at_once() {
    start::several_start_at_once(SERVICE, LISTENER);
}

#[test]
fn it_refuses_to_start_when_waiting_does_not_help() {
    start::refuses_what_does_not_pass(SERVICE, LISTENER);
}
