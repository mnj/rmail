use super::*;
use std::cell::Cell;
use std::rc::Rc;
use std::sync::mpsc::Receiver;

thread_local! {
    /// Makes [`linger`] keep the locks that this thread hands it next until the
    /// sender is dropped, however slow the disk is.
    pub(crate) static RELEASE: Cell<Option<Receiver<()>>> = const { Cell::new(None) };
    /// Pretend that the file system cannot swap two directories.
    pub(crate) static NO_EXCHANGE: Cell<bool> = const { Cell::new(false) };
    /// How many more changes to the file system succeed.
    pub(crate) static STEPS_LEFT: Cell<usize> = const { Cell::new(usize::MAX) };
}

/// `pause`, or waiting for the sender of [`RELEASE`] when there is one.
pub(super) fn until_released(pause: impl FnOnce() + Send) -> impl FnOnce() + Send {
    let release = RELEASE.take();
    move || match release {
        Some(release) => drop(release.recv()),
        None => pause(),
    }
}

pub(super) fn fail_when_asked() -> io::Result<()> {
    crate::folder_sync::hooks::at("replace:step");
    STEPS_LEFT.with(|left| match left.get() {
        0 => Err(io::Error::other("injected")),
        usize::MAX => Ok(()),
        n => {
            left.set(n - 1);
            Ok(())
        }
    })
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
            new.finish(Some(ASIDE), &mut |_| Ok(())).unwrap();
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
    assert!(new.finish(None, &mut |_| Ok(())).is_err());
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
    new.finish(Some(ASIDE), &mut |_| Ok(())).unwrap();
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
    assert!(new.finish(Some(ASIDE), &mut |_| Ok(())).is_err());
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
    assert!(new.finish(Some(ASIDE), &mut |_| Ok(())).is_err());
    crate::folder_sync::hooks::clear();
    assert_eq!(read(&target), "old");
    assert_eq!(names(td.path()), ["Maildir"]);
}

/// A process that is killed leaves what is on disk at that moment.
#[test]
fn no_name_is_wrong_when_it_is_killed() {
    let td = tempfile::tempdir().unwrap();
    let target = td.path().join("Maildir");
    write(&target, "old");
    let new = Replacement::begin(&target).unwrap();
    write(new.path(), "new");
    let (home, seen) = (td.path().to_path_buf(), Rc::new(Cell::new(0)));
    let count = seen.clone();
    crate::folder_sync::hooks::set(move |at| {
        let expected = match at {
            "replace:renamed" => ["old", "new"],
            "replace:exchanged" => ["new", "old"],
            _ => return,
        };
        // Neither one to delete nor certainly the old one.
        assert_eq!(names(&home), ["Maildir", "Maildir.swapping"]);
        assert!(!is_unfinished("Maildir.swapping"));
        assert_eq!(read(&home.join("Maildir")), expected[0]);
        assert_eq!(read(&home.join("Maildir.swapping")), expected[1]);
        count.set(count.get() + 1);
    });
    let moved = new.finish(Some(ASIDE), &mut |_| Ok(())).unwrap();
    crate::folder_sync::hooks::clear();
    assert_eq!(seen.get(), 2);
    assert_eq!(moved, [td.path().join("Maildir.aside")]);
    assert_eq!(read(&moved[0]), "old");
}

/// The same where the two cannot be exchanged.
#[test]
fn the_old_directory_is_not_called_deletable_before_the_new_one_is_there() {
    NO_EXCHANGE.with(|cell| cell.set(true));
    let td = tempfile::tempdir().unwrap();
    let target = td.path().join("Maildir");
    write(&target, "old");
    let new = Replacement::begin(&target).unwrap();
    write(new.path(), "new");
    let (home, seen) = (td.path().to_path_buf(), Rc::new(Cell::new(0)));
    let count = seen.clone();
    crate::folder_sync::hooks::set(move |_| {
        if !home.join("Maildir").exists() {
            assert_eq!(read(&home.join("Maildir.swapping-old")), "old");
            count.set(count.get() + 1);
        }
    });
    let moved = new.finish(Some(ASIDE), &mut |_| Ok(())).unwrap();
    crate::folder_sync::hooks::clear();
    assert!(seen.get() > 0);
    assert_eq!(moved, [td.path().join("Maildir.aside")]);
    assert_eq!(names(td.path()), ["Maildir", "Maildir.aside"]);
}

#[test]
fn the_old_directory_is_never_cleaned_up() {
    use std::os::unix::fs::PermissionsExt;
    let td = tempfile::tempdir().unwrap();
    let target = td.path().join("Maildir");
    write(&target, "old");
    let new = Replacement::begin(&target).unwrap();
    write(new.path(), "new");
    let home = td.path().to_path_buf();
    let allow = move |mode| fs::set_permissions(&home, fs::Permissions::from_mode(mode)).unwrap();
    let forbid = allow.clone();
    crate::folder_sync::hooks::set(move |at| {
        // Neither the last rename nor going back works (except for root).
        if at == "replace:exchanged" {
            forbid(0o500);
        }
    });
    let _ = new.finish(Some(ASIDE), &mut |_| Ok(()));
    crate::folder_sync::hooks::clear();
    allow(0o700);
    let left = names(td.path());
    assert!(
        left.iter().any(|name| read(&td.path().join(name)) == "old"),
        "{left:?}"
    );
}

#[test]
fn it_waits_for_a_change_in_progress() {
    for name in [".rmail-state.sqlite", "rmail-eas.sqlite"] {
        let td = tempfile::tempdir().unwrap();
        let target = td.path().join("Maildir");
        fs::create_dir(&target).unwrap();
        for name in [".rmail-state.sqlite", "rmail-eas.sqlite"] {
            rusqlite::Connection::open(target.join(name))
                .unwrap()
                .execute_batch("CREATE TABLE t(v)")
                .unwrap();
        }
        let writer = rusqlite::Connection::open(target.join(name)).unwrap();
        writer
            .execute_batch("BEGIN IMMEDIATE; INSERT INTO t VALUES (1);")
            .unwrap();
        let new = Replacement::begin(&target).unwrap();
        write(new.path(), "new");
        std::thread::scope(|scope| {
            let replaced = scope.spawn(|| new.finish(Some(ASIDE), &mut |_| Ok(())));
            std::thread::sleep(Duration::from_millis(300));
            assert!(!target.join("file").exists(), "{name}");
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
}
