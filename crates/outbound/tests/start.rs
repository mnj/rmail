//! The service starts whatever the others do, or says why it cannot.
#![cfg(unix)]

use rmail_common::test_support::{Daemon, start};

const SERVICE: &str = env!("CARGO_BIN_EXE_rmail_outbound");
const LISTENER: Option<&str> = None;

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

/// Before, any SIGHUP ended this service.
#[test]
fn a_reload_does_not_end_the_service() {
    let mut daemon = Daemon::start_with_early_hangup(SERVICE, &[]);
    daemon.hang_up();
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(daemon.is_running());
}
