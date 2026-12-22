//! A session ends with the sign-in it was started with: when the password
//! changes, an app password is removed or the account is deleted, also when
//! another account is given its address.

use super::sync::{Fixture, authenticated_session, selected_session};
use rmail_common::{accounts, db, imap_state, two_factor};
use std::path::PathBuf;

const WHO: &str = "user@example.test";
const BYE: &str = "* BYE Signed out";

fn accounts_db(session: &Fixture) -> PathBuf {
    session.mail_root.with_file_name("config.db")
}

/// Remove the account and make another with its address.
fn recreate_account(session: &Fixture) {
    let db = accounts_db(session);
    accounts::remove(&db, &session.mail_root, WHO).unwrap();
    db::add_mailbox(&db, WHO, Some("plain:other"), None, None).unwrap();
}

/// The same, with mail in the new account. Only while the session waits for
/// a command, not while it looks for changes by itself.
fn replace_account(session: &Fixture) {
    recreate_account(session);
    imap_state::deliver_message(
        &session.mail_root,
        "example.test",
        "user",
        b"Subject: private\r\n\r\nfor the new owner\r\n",
    )
    .unwrap();
}

fn messages(session: &Fixture) -> usize {
    imap_state::load_folder(&session.mail_root, "example.test", "user", "INBOX")
        .unwrap()
        .1
        .len()
}

/// Everything until the connection closes; the last line is the goodbye.
async fn ends(mut session: Fixture, command: &str) {
    let lines = session.command(command, BYE).await;
    assert!(
        !lines.concat().contains("private"),
        "of the new account: {lines:?}"
    );
    assert!(session.closed().await, "after the goodbye");
}

#[tokio::test]
async fn a_session_never_goes_on_in_a_new_account() {
    for command in [
        "A1 FETCH 1:* BODY[]",
        "A1 NOOP",
        "A1 SELECT INBOX",
        "A1 IDLE",
        "A1 LIST \"\" *",
    ] {
        let session = selected_session(1).await;
        replace_account(&session);
        ends(session, command).await;
    }
}

#[tokio::test]
async fn a_session_does_not_bring_a_removed_account_back() {
    let session = authenticated_session(1).await;
    let root = session.mail_root.clone();
    accounts::remove(&accounts_db(&session), &root, WHO).unwrap();
    ends(session, "A1 NOOP").await;
    assert!(!root.join("example.test/user").exists());
}

#[tokio::test]
async fn a_session_ends_when_the_password_changes_but_not_for_less() {
    let mut session = selected_session(1).await;
    let db = accounts_db(&session);
    db::add_mailbox(&db, "other@example.test", Some("plain:x"), None, None).unwrap();
    let (phone, _) = two_factor::create_app_password(&db, WHO, "Phone").unwrap();
    session.command("A1 NOOP", "A1 OK").await;
    let mut second = session.another_session().await;
    two_factor::revoke_app_password(&db, WHO, phone.id).unwrap();
    ends(session, "A2 NOOP").await;
    second.command("B1 NOOP", BYE).await;

    let session = selected_session(1).await;
    db::add_mailbox(accounts_db(&session), WHO, Some("plain:new"), None, None).unwrap();
    ends(session, "A1 NOOP").await;
}

#[tokio::test]
async fn waiting_sessions_end_without_a_command() {
    let mut idle = selected_session(0).await;
    idle.command("I1 IDLE", "+ idling").await;
    recreate_account(&idle);
    idle.expect(BYE).await;
    assert!(idle.closed().await);

    let mut notify = selected_session(0).await;
    notify
        .command(
            "N1 NOTIFY SET (personal (MessageNew MessageExpunge))",
            "N1 OK",
        )
        .await;
    recreate_account(&notify);
    notify.expect(BYE).await;
    assert!(notify.closed().await);
}

#[tokio::test]
async fn a_message_sent_before_the_change_is_not_stored_after_it() {
    let mut session = selected_session(0).await;
    session.command("A1 APPEND INBOX {14}", "+ ").await;
    replace_account(&session);
    session.send(b"Subject: x\r\n\r\n\r\n").await;
    session.expect(BYE).await;
    assert_eq!(messages(&session), 1);
}
