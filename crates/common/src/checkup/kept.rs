//! What was found out from others, kept in `<mail_root>/run/` for after a
//! restart, like a heartbeat: files that say how things were, and that
//! nothing depends on.

use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Far more than the answers about a great many domains take.
const MAX_BYTES: u64 = 16 * 1024 * 1024;

fn path(mail_root: &Path, name: &str) -> PathBuf {
    mail_root.join("run").join(name).with_extension("json")
}

pub(crate) fn save(mail_root: &Path, name: &str, value: &impl Serialize) -> Result<()> {
    let path = path(mail_root, name);
    std::fs::create_dir_all(path.parent().expect("it is in a directory"))?;
    // Written aside and renamed, so a reader never finds half of it.
    let temporary = path.with_extension("tmp");
    let text = serde_json::to_vec(value)?;
    // Whatever was left there, which may not be a file.
    let _ = std::fs::remove_file(&temporary);
    std::fs::File::create_new(&temporary)
        .and_then(|mut file| file.write_all(&text))
        .and_then(|()| std::fs::rename(&temporary, &path))
        .with_context(|| format!("writing {}", path.display()))
}

/// The last one, unless there is none that can be read. Opening something
/// else than a file could take for ever, as a named pipe does.
pub(crate) fn load<T: DeserializeOwned>(mail_root: &Path, name: &str) -> Option<T> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path(mail_root, name))
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = Vec::new();
    file.take(MAX_BYTES).read_to_end(&mut text).ok()?;
    serde_json::from_slice(&text).ok()
}
