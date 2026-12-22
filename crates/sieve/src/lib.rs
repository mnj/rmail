//! A Sieve (RFC 5228) parser and interpreter with the `fileinto`, `envelope`,
//! `imap4flags`, `copy`, `body`, `relational`, `vacation`, `mailbox`,
//! `variables`, `subaddress`, `date`, `index`, `reject`, `ereject`,
//! `duplicate` and `special-use` extensions.
//!
//! The crate does no I/O: [`Script::parse`] validates a script and
//! [`Script::run_for`] returns the actions a delivery agent should carry out,
//! asking a [`Host`] about the account.
//!
//! Scripts come from users and messages from strangers. Everything a run
//! does is bounded (nesting, actions, redirects, and the work of comparing),
//! and a run that reaches a limit fails, which delivers the message as if
//! there were no script.

mod ast;
mod body;
mod date;
mod eval;
mod host;
mod lexer;
mod matching;
mod message;
mod parser;
mod text;
mod vacation;

use std::fmt;

use ast::Cmd;

pub use ast::Vacation;
pub use eval::{Action, Outcome};
pub use host::Host;
pub use message::Message;
pub use parser::SUPPORTED_EXTENSIONS;
pub use rmail_common::sieve_duplicates::TrackedId;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Syntax {
        line: usize,
        message: String,
    },
    Limit(&'static str),
    /// The account could not be asked.
    Host(String),
    /// Something only the running script could find out, such as an address
    /// put together from variables that is none.
    Runtime(String),
}

impl Error {
    pub(crate) fn syntax(line: usize, message: impl Into<String>) -> Self {
        Self::Syntax {
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { line, message } => write!(f, "line {line}: {message}"),
            Self::Limit(what) => write!(f, "script limit exceeded: {what}"),
            Self::Runtime(message) => f.write_str(message),
            Self::Host(error) => write!(f, "looking up the account: {error}"),
        }
    }
}

impl std::error::Error for Error {}

/// A parsed, validated script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub(crate) commands: Vec<Cmd>,
    /// `variables` is in effect.
    pub(crate) variables: bool,
}

impl Script {
    pub fn parse(source: &str) -> Result<Self, Error> {
        parser::parse(source)
    }

    /// Run against `message` without an account to ask about.
    pub fn run(&self, message: &Message<'_>) -> Result<Vec<Action>, Error> {
        self.run_for(message, &()).map(|outcome| outcome.actions)
    }

    /// Run against `message` for the account `host` answers for. On error the
    /// caller should fall back to delivering to the inbox.
    pub fn run_for(&self, message: &Message<'_>, host: &dyn Host) -> Result<Outcome, Error> {
        eval::run(self, message, host)
    }
}

#[cfg(test)]
mod tests;
