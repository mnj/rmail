//! How outgoing mail can be encrypted, for the check.
//!
//! `rmail_outbound` is the only service that encrypts with the system's
//! OpenSSL, so only it can say what that is capable of. It notes it down
//! whenever it starts.

use std::path::Path;

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Library {
    /// Its name and version: `OpenSSL 3.5.1`.
    pub name: String,
    /// It knows the hybrid key exchange ([`crate::tls::provider`]).
    pub knows_hybrid: bool,
    /// It is offered to the servers mail is sent to. The settings of the
    /// system can leave it out.
    pub offers_hybrid: bool,
}

const NAME: &str = "outbound_tls";

impl Library {
    pub fn save(&self, mail_root: &Path) -> Result<()> {
        super::kept::save(mail_root, NAME, self)
    }

    /// The last one, unless there is none that can be read.
    pub fn load(mail_root: &Path) -> Option<Self> {
        super::kept::load(mail_root, NAME)
    }
}
