use super::*;
use std::cell::Cell;

thread_local! {
    /// Pretend that the file system cannot swap two directories.
    pub(crate) static NO_EXCHANGE: Cell<bool> = const { Cell::new(false) };
}

const ASIDE: &str = ".aside";

fn write(dir: &Path, text: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("file"), text).unwrap();
}

fn read(dir: &Path) -> String {
    fs::read_to_string(dir.join("file")).unwrap()
}

fn names(dir: &Path) -> Vec<String> {
    let mut names = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[test]
fn the_new_directory_takes_the_place_of_the_old_one() {
    for no_exchange in [false, true] {
        NO_EXCHANGE.with(|cell| cell.set(no_exchange));
        let td = tempfile::tempdir().unwrap();
        let target = td.path().join("a/b/Maildir");
        for round in 0..3 {
            let new = Replacement::begin(&target).unwrap();
            write(new.path(), &round.to_string());
            new.finish("db", Some(ASIDE)).unwrap();
            assert_eq!(read(&target), round.to_string());
        }
        // Every earlier one is kept, also when two were moved in one second.
        let home = target.parent().unwrap();
        assert_eq!(
            names(home),
            ["Maildir", "Maildir.aside", "Maildir.aside-2"],
            "no exchange: {no_exchange}"
        );
        assert_eq!(read(&home.join("Maildir.aside")), "0");
        assert_eq!(read(&home.join("Maildir.aside-2")), "1");
    }
}

#[test]
fn an_unfinished_one_leaves_nothing_behind() {
    let td = tempfile::tempdir().unwrap();
    let target = td.path().join("domain/user/Maildir");
    let new = Replacement::begin(&target).unwrap();
    write(new.path(), "new");
    assert!(
        crate::imap_state::list_accounts(td.path())
            .unwrap()
            .is_empty()
    );
    assert!(is_unfinished(
        new.path().file_name().unwrap().to_str().unwrap()
    ));
    drop(new);
    assert!(names(td.path()).is_empty());

    // Without permission to move what is there.
    write(&target, "old");
    let new = Replacement::begin(&target).unwrap();
    write(new.path(), "new");
    assert!(new.finish("db", None).is_err());
    assert_eq!(read(&target), "old");
    assert_eq!(names(target.parent().unwrap()), ["Maildir"]);
}

#[test]
fn what_a_session_creates_in_between_goes_aside_too() {
    NO_EXCHANGE.with(|cell| cell.set(true));
    let td = tempfile::tempdir().unwrap();
    let target = td.path().join("Maildir");
    write(&target, "old");
    let new = Replacement::begin(&target).unwrap();
    write(new.path(), "new");
    let (session, mut times) = (target.clone(), 0);
    crate::folder_sync::hooks::set(move |at| {
        if at == "replace:moved_aside" && times < 2 {
            times += 1;
            write(&session, &format!("session {times}"));
        }
    });
    new.finish("db", Some(ASIDE)).unwrap();
    assert_eq!(read(&target), "new");
    assert_eq!(read(&td.path().join("Maildir.aside")), "old");
    assert_eq!(read(&td.path().join("Maildir.aside-3")), "session 2");

    // It never stops: give up, with the old directory in place.
    let new = Replacement::begin(&target).unwrap();
    write(new.path(), "newer");
    let session = target.clone();
    crate::folder_sync::hooks::set(move |at| {
        if at == "replace:moved_aside" {
            write(&session, "again");
        }
    });
    assert!(new.finish("db", Some(ASIDE)).is_err());
    crate::folder_sync::hooks::clear();
    assert_eq!(read(&target), "new");
}

#[test]
fn a_failure_between_the_two_renames_puts_the_old_directory_back() {
    NO_EXCHANGE.with(|cell| cell.set(true));
    let td = tempfile::tempdir().unwrap();
    let target = td.path().join("Maildir");
    write(&target, "old");
    let new = Replacement::begin(&target).unwrap();
    let staged = new.path().to_path_buf();
    crate::folder_sync::hooks::set(move |at| {
        if at == "replace:moved_aside" {
            fs::remove_dir_all(&staged).unwrap();
        }
    });
    assert!(new.finish("db", Some(ASIDE)).is_err());
    crate::folder_sync::hooks::clear();
    assert_eq!(read(&target), "old");
    assert_eq!(names(td.path()), ["Maildir"]);
}

#[test]
fn it_waits_for_a_change_in_progress() {
    let td = tempfile::tempdir().unwrap();
    let target = td.path().join("Maildir");
    fs::create_dir(&target).unwrap();
    let writer = rusqlite::Connection::open(target.join("db")).unwrap();
    writer
        .execute_batch("CREATE TABLE t(v); BEGIN IMMEDIATE; INSERT INTO t VALUES (1);")
        .unwrap();
    let new = Replacement::begin(&target).unwrap();
    write(new.path(), "new");
    std::thread::scope(|scope| {
        let replaced = scope.spawn(|| new.finish("db", Some(ASIDE)));
        std::thread::sleep(Duration::from_millis(300));
        assert!(!target.join("file").exists());
        writer.execute_batch("COMMIT").unwrap();
        replaced.join().unwrap().unwrap();
    });
    assert_eq!(read(&target), "new");
    // A session that still has the old database cannot write to it.
    let error = writer
        .execute_batch("INSERT INTO t VALUES (2)")
        .unwrap_err();
    assert_eq!(
        error.sqlite_error().map(|error| error.extended_code),
        Some(rusqlite::ffi::SQLITE_READONLY_DBMOVED)
    );
}
