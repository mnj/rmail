//! Service restart requests.
//!
//! The admin console runs unprivileged and cannot restart systemd units. It
//! writes the short names of the services to restart (one per line) to
//! `<mail_root>/restart-request`; the root-owned `rmail_restart.path` unit
//! notices the file and runs `rmail_ctl service apply-request`, which only
//! ever acts on names from [`crate::settings::SERVICES`], and on
//! [`BACKUP`], which starts the backup that the timer makes at night.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

pub const REQUEST_FILE: &str = "restart-request";
/// Asks for a backup now, among the names of services.
pub const BACKUP: &str = "backup";

/// Where units are, those of the package and others.
const UNIT_DIRS: &[&str] = &[
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/etc/systemd/system",
];

pub fn request_path(mail_root: &Path) -> PathBuf {
    mail_root.join(REQUEST_FILE)
}

/// True when the systemd unit that applies requests is installed.
pub fn helper_installed() -> bool {
    installed("rmail_restart.path")
}

/// True when it can also start a backup.
pub fn backup_installed() -> bool {
    helper_installed() && installed("rmail_backup.service")
}

fn installed(unit: &str) -> bool {
    UNIT_DIRS
        .iter()
        .any(|dir| Path::new(dir).join(unit).exists())
}

/// Validate `services` and queue them for restart, with what is waiting.
pub fn write_request(mail_root: &Path, services: &[String]) -> Result<()> {
    queue(mail_root, validate(services.iter().map(String::as_str))?)
}

/// Ask for a backup now.
pub fn request_backup(mail_root: &Path) -> Result<()> {
    queue(mail_root, vec![BACKUP.to_string()])
}

fn queue(mail_root: &Path, mut services: Vec<String>) -> Result<()> {
    let path = request_path(mail_root);
    for waiting in read_request(&path).unwrap_or_default() {
        if !services.contains(&waiting) {
            services.push(waiting);
        }
    }
    let staged = path.with_extension("tmp");
    let mut file = fs::File::create(&staged).with_context(|| format!("creating {staged:?}"))?;
    file.write_all(services.join("\n").as_bytes())?;
    file.sync_all()?;
    fs::rename(&staged, &path).with_context(|| format!("queueing {path:?}"))
}

/// Queue a restart of every service whose saved settings are not yet applied
/// and return their names. Errors when nothing is waiting.
pub fn queue_pending(db_path: &str, mail_root: &Path) -> Result<Vec<String>> {
    let conn = crate::settings::open(db_path)?;
    let pending = crate::settings::describe(&conn)?
        .services
        .into_iter()
        .filter(|service| service.restart_required)
        .map(|service| service.service)
        .collect::<Vec<_>>();
    if pending.is_empty() {
        bail!("no services are waiting for a restart");
    }
    write_request(mail_root, &pending)?;
    Ok(pending)
}

/// Read a queued request, rejecting anything but a small regular file of known
/// service names and [`BACKUP`].
pub fn read_request(path: &Path) -> Result<Vec<String>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    // Root reads it from a directory of the services: what was checked has to
    // be what is read, and neither a link nor a pipe may be waiting there.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("reading {path:?}"))?;
    let mut text = String::new();
    if file.metadata()?.is_file() {
        file.take(1025).read_to_string(&mut text)?;
    }
    if text.is_empty() || text.len() > 1024 {
        bail!("{path:?} is not a restart request");
    }
    known_names(text.lines(), &[BACKUP])
}

fn validate<'a>(names: impl Iterator<Item = &'a str>) -> Result<Vec<String>> {
    known_names(names, &[])
}

fn known_names<'a>(names: impl Iterator<Item = &'a str>, also: &[&str]) -> Result<Vec<String>> {
    let mut services = Vec::new();
    for name in names.map(str::trim).filter(|name| !name.is_empty()) {
        if !crate::settings::SERVICES.contains(&name) && !also.contains(&name) {
            bail!("unknown service {name:?}");
        }
        if !services.iter().any(|known| known == name) {
            services.push(name.to_string());
        }
    }
    if services.is_empty() {
        bail!("no services to restart");
    }
    Ok(services)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trips_and_rejects_unknown_services() {
        let dir = tempfile::tempdir().unwrap();
        let names = ["smtpd".to_string(), "web".to_string(), "smtpd".to_string()];
        write_request(dir.path(), &names).unwrap();
        assert_eq!(
            read_request(&request_path(dir.path())).unwrap(),
            ["smtpd", "web"]
        );
        assert!(write_request(dir.path(), &["sshd".to_string()]).is_err());
        assert!(write_request(dir.path(), &[]).is_err());
    }

    #[test]
    fn a_backup_and_restarts_can_wait_together() {
        let dir = tempfile::tempdir().unwrap();
        let web = ["web".to_string()];
        request_backup(dir.path()).unwrap();
        request_backup(dir.path()).unwrap();
        assert_eq!(read_request(&request_path(dir.path())).unwrap(), [BACKUP]);
        write_request(dir.path(), &web).unwrap();
        assert_eq!(
            read_request(&request_path(dir.path())).unwrap(),
            ["web", BACKUP]
        );
        // It is no service.
        assert!(write_request(dir.path(), &[BACKUP.to_string()]).is_err());
    }

    #[test]
    fn read_request_rejects_oversized_and_non_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big");
        fs::write(&big, "smtpd\n".repeat(400)).unwrap();
        assert!(read_request(&big).is_err());
        assert!(read_request(dir.path()).is_err());
        let link = dir.path().join("link");
        let target = dir.path().join("target");
        fs::write(&target, "smtpd").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(read_request(&link).is_err());
        assert!(read_request(&dir.path().join("missing")).is_err());
        // Opening a pipe to read it would wait for a writer.
        let pipe = dir.path().join("pipe");
        let name = std::ffi::CString::new(pipe.to_str().unwrap()).unwrap();
        // SAFETY: `name` is a C string that lives through the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(read_request(&pipe).is_err());
        assert_eq!(read_request(&target).unwrap(), ["smtpd"]);
    }

    #[test]
    fn queue_pending_lists_only_services_waiting_on_changes() {
        use serde_json::json;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        let text = format!(
            "[global]\nmail_root = \"m\"\ndb_path = \"{}\"\n",
            db.display()
        );
        let file = serde_json::to_value(toml::from_str::<toml::Value>(&text).unwrap()).unwrap();
        let config = crate::settings::resolve_config(file, "test").unwrap();
        let db_path = db.to_str().unwrap();
        crate::settings::record_service_start(&config, "smtpd").unwrap();
        assert!(queue_pending(db_path, dir.path()).is_err());
        assert!(!request_path(dir.path()).exists());

        let mut conn = crate::settings::open(db_path).unwrap();
        crate::settings::update(
            &mut conn,
            &std::collections::BTreeMap::from([(
                "security.smtp_max_recipients".to_string(),
                json!(5),
            )]),
        )
        .unwrap();
        assert_eq!(queue_pending(db_path, dir.path()).unwrap(), ["smtpd"]);
        assert_eq!(read_request(&request_path(dir.path())).unwrap(), ["smtpd"]);
    }
}
