//! What was found out from others, kept in `<mail_root>/run/` for after a
//! restart, like a heartbeat: files that say how things were, and that
//! nothing depends on.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Far more than the answers about a great many domains take.
const MAX_BYTES: u64 = 16 * 1024 * 1024;

fn path(mail_root: &Path, name: &str) -> PathBuf {
    mail_root.join("run").join(name).with_extension("json")
}

pub(super) fn save(mail_root: &Path, name: &str, value: &impl Serialize) -> Result<()> {
    let path = path(mail_root, name);
    std::fs::create_dir_all(path.parent().expect("it is in a directory"))?;
    // Written aside and renamed, so a reader never finds half of it.
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, serde_json::to_vec(value)?)
        .and_then(|()| std::fs::rename(&temporary, &path))
        .with_context(|| format!("writing {}", path.display()))
}

/// The last one, unless there is none that can be read.
pub(super) fn load<T: DeserializeOwned>(mail_root: &Path, name: &str) -> Option<T> {
    use std::io::Read;
    let mut text = Vec::new();
    std::fs::File::open(path(mail_root, name))
        .ok()?
        .take(MAX_BYTES)
        .read_to_end(&mut text)
        .ok()?;
    serde_json::from_slice(&text).ok()
}
