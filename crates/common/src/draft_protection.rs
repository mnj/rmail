//! How a draft is to be signed or encrypted when it is sent. The browser does
//! that at the end, so until then the draft carries what its author chose, in
//! a header field of its own.
//!
//! The field is for this account only. Every way of sending goes through
//! [`for_sending`], which takes it off, and which does not let a message go
//! that was to be protected and is not: another program that finds the draft
//! knows nothing of the choice.

use crate::mime;
use crate::trace_headers;

pub const HEADER: &str = "X-Rmail-Draft-Protection";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    None,
    Sign,
    Encrypt,
    SignEncrypt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Technology {
    Pgp,
    Smime,
}

/// What the author of a draft chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choice {
    pub security: Security,
    /// The kind of key; without one the author is asked when there are several.
    pub technology: Option<Technology>,
}

/// What a draft says about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Noted {
    Choice(Choice),
    /// Something, but not what: the author has to be asked. By a later version,
    /// say, or two fields that differ.
    Unclear,
}

impl Security {
    pub fn name(self) -> &'static str {
        match self {
            Security::None => "none",
            Security::Sign => "sign",
            Security::Encrypt => "encrypt",
            Security::SignEncrypt => "sign-encrypt",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        [
            Security::None,
            Security::Sign,
            Security::Encrypt,
            Security::SignEncrypt,
        ]
        .into_iter()
        .find(|security| security.name().eq_ignore_ascii_case(name))
    }
}

impl Technology {
    pub fn name(self) -> &'static str {
        match self {
            Technology::Pgp => "pgp",
            Technology::Smime => "smime",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        [Technology::Pgp, Technology::Smime]
            .into_iter()
            .find(|technology| technology.name().eq_ignore_ascii_case(name))
    }
}

impl std::fmt::Display for Choice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.security.name())?;
        match self.technology {
            Some(technology) => write!(f, "; {}", technology.name()),
            None => Ok(()),
        }
    }
}

impl std::str::FromStr for Choice {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, ()> {
        let (security, technology) = match value.split_once(';') {
            Some((security, technology)) => (security, Some(technology.trim())),
            None => (value, None),
        };
        Ok(Choice {
            security: Security::parse(security.trim()).ok_or(())?,
            technology: technology
                .map(|name| Technology::parse(name).ok_or(()))
                .transpose()?,
        })
    }
}

impl std::fmt::Display for Noted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Noted::Choice(choice) => choice.fmt(f),
            // Not a choice, so it is read as this again.
            Noted::Unclear => f.write_str("ask"),
        }
    }
}

impl Choice {
    /// Whether `message` is protected as much as that, going by what is around
    /// its content.
    fn is_done(&self, message: &[u8]) -> bool {
        match self.security {
            Security::None => true,
            // Whether there is a signature inside an encryption shows only to
            // the recipients.
            Security::Sign => is_signed(message) || is_encrypted(message),
            Security::Encrypt | Security::SignEncrypt => is_encrypted(message),
        }
    }
}

impl Noted {
    /// Nothing is known to be missing from `message`, as it is to be sent.
    pub fn is_done(&self, message: &[u8]) -> bool {
        match self {
            Noted::Choice(choice) => choice.is_done(message),
            Noted::Unclear => is_signed(message) || is_encrypted(message),
        }
    }

    /// Whether what is sent like this is protected as much as `other` says.
    /// Nothing is sent while it is not clear.
    pub fn covers(&self, other: Noted) -> bool {
        let security = |noted| match noted {
            Noted::Choice(choice) => Some(choice.security),
            Noted::Unclear => None,
        };
        match (security(*self), security(other)) {
            (None, _) | (_, Some(Security::None)) => true,
            (Some(Security::None), _) => false,
            (Some(Security::Sign), other) => matches!(other, None | Some(Security::Sign)),
            (Some(Security::Encrypt | Security::SignEncrypt), _) => true,
        }
    }
}

impl Noted {
    /// Nobody but the recipients is to read it, as far as anybody knows.
    pub fn may_encrypt(self) -> bool {
        !matches!(
            self,
            Noted::Choice(Choice {
                security: Security::None | Security::Sign,
                ..
            })
        )
    }
}

/// Whether webmail keeps in mind (`draft_choices`) that a draft is to be
/// encrypted, which another program may have changed since: then one that says
/// nothing itself may be that one. Which one it is takes a guess, and that is
/// for asking the author, not for giving the text away.
pub fn may_be_lost(root: &std::path::Path, domain: &str, local: &str) -> anyhow::Result<bool> {
    let conn = crate::imap_state::open_account(root, domain, local)?;
    let there = "SELECT EXISTS (SELECT 1 FROM sqlite_master
        WHERE type = 'table' AND name = 'draft_choices')";
    if !conn.query_row(there, [], |row| row.get::<_, bool>(0))? {
        return Ok(false);
    }
    // Nothing comes after one that was sent.
    let mut statement =
        conn.prepare("SELECT DISTINCT choice FROM draft_choices WHERE source != ?1")?;
    let choices = statement.query_map([KEPT_AS_SENT], |row| row.get::<_, String>(0))?;
    for choice in choices {
        if choice?
            .parse()
            .map_or(Noted::Unclear, Noted::Choice)
            .may_encrypt()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `draft_choices.source` of a draft that was sent.
pub const KEPT_AS_SENT: i64 = 3;

/// Of the message as a whole: a text can quote an armored block.
pub fn is_encrypted(message: &[u8]) -> bool {
    matches!(
        mime::protection(message),
        Some("pgp-encrypted" | "smime-encrypted")
    )
}

pub fn is_signed(message: &[u8]) -> bool {
    matches!(
        mime::protection(message),
        Some("pgp-signed" | "smime-signed" | "smime-opaque")
    )
}

/// What the draft says, if anything.
pub fn noted(message: &[u8]) -> Option<Noted> {
    let mut said = None;
    for value in trace_headers::values(message, HEADER) {
        let noted = std::str::from_utf8(value)
            .ok()
            .and_then(|value| value.parse().ok())
            .map_or(Noted::Unclear, Noted::Choice);
        if said.is_some_and(|before| before != noted) {
            return Some(Noted::Unclear);
        }
        said = Some(noted);
    }
    said
}

/// The message without what it says about it.
pub fn without(message: Vec<u8>) -> Vec<u8> {
    trace_headers::without(message, HEADER)
}

/// `message`, saying that and nothing else about it.
pub fn with(message: Vec<u8>, noted: Noted) -> Vec<u8> {
    let mut field = format!("{HEADER}: {noted}\r\n").into_bytes();
    field.append(&mut without(message));
    field
}

/// A message is not protected as its author chose, so it is not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotDone;

impl std::fmt::Display for NotDone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "This draft is to be signed or encrypted, as chosen in webmail, and it is not. \
             Nothing was sent: send it from webmail, or choose \"Not signed\" there first",
        )
    }
}

impl std::error::Error for NotDone {}

/// `message` as it may be sent: without the field, and only when what it says
/// has been done.
pub fn for_sending(message: Vec<u8>) -> Result<Vec<u8>, NotDone> {
    let Some(noted) = noted(&message) else {
        return Ok(message);
    };
    if noted.is_done(&message) {
        Ok(without(message))
    } else {
        Err(NotDone)
    }
}

/// The same for a message that was given with the choice, not in it.
pub fn check(choice: &Choice, message: &[u8]) -> Result<(), NotDone> {
    if choice.is_done(message) {
        Ok(())
    } else {
        Err(NotDone)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: &str = "Subject: hi\r\n\r\nX-Rmail-Draft-Protection: encrypt\r\n";
    const SIGNED: &str = "Subject: hi\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=b\r\n\r\n--b--\r\n";
    const ENCRYPTED: &str = "Subject: hi\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=b\r\n\r\n--b--\r\n";

    fn said(head: &str) -> Option<Noted> {
        noted(format!("{head}\r\n{PLAIN}").as_bytes())
    }

    #[test]
    fn a_choice_is_read_as_it_was_written() {
        for security in ["none", "sign", "encrypt", "sign-encrypt"] {
            for technology in ["", "; pgp", "; smime"] {
                let choice: Choice = format!("{security}{technology}").parse().unwrap();
                assert_eq!(choice.to_string(), format!("{security}{technology}"));
                let draft = with(PLAIN.into(), Noted::Choice(choice));
                assert_eq!(noted(&draft), Some(Noted::Choice(choice)));
                assert_eq!(without(draft.clone()), PLAIN.as_bytes());
                assert_eq!(noted(&with(draft, Noted::Unclear)), Some(Noted::Unclear));
            }
        }
        assert_eq!(
            said("x-rmail-draft-protection :\r\n\tSign-Encrypt ;\r\n SMIME"),
            Some(Noted::Choice(Choice {
                security: Security::SignEncrypt,
                technology: Some(Technology::Smime),
            }))
        );
    }

    #[test]
    fn only_as_much_or_more_covers_a_choice() {
        let noted = |name: &str| name.parse().map_or(Noted::Unclear, Noted::Choice);
        for (one, covered) in [
            ("none", &["none"][..]),
            ("sign", &["none", "sign", "ask"]),
            ("encrypt; pgp", &["none", "sign", "encrypt; smime", "ask"]),
            ("sign-encrypt", &["none", "sign", "encrypt; smime", "ask"]),
            ("ask", &["none", "sign", "encrypt; smime", "ask"]),
        ] {
            for other in ["none", "sign", "encrypt; smime", "ask"] {
                let wanted = covered.contains(&other);
                assert_eq!(noted(one).covers(noted(other)), wanted, "{one}, {other}");
            }
        }
    }

    #[test]
    fn what_is_not_known_is_not_taken_for_none() {
        // The one in the body says nothing.
        assert_eq!(noted(PLAIN.as_bytes()), None);
        for value in ["", "later", "encrypt; age", "encrypt; pgp; x", "\u{fffd}"] {
            let field = format!("{HEADER}: {value}");
            assert_eq!(said(&field), Some(Noted::Unclear), "{value:?}");
        }
        let twice = |a: &str, b: &str| said(&format!("{HEADER}: {a}\r\n{HEADER}: {b}"));
        assert_eq!(twice("none", "encrypt"), Some(Noted::Unclear));
        assert!(matches!(twice("sign", "sign"), Some(Noted::Choice(_))));
        assert_eq!(
            noted(b"X-Rmail-Draft-Protection: \xff\r\n\r\n"),
            Some(Noted::Unclear)
        );
    }

    #[test]
    fn a_message_leaves_as_chosen_or_not_at_all() {
        let send = |value: &str, message: &str| {
            let sent = for_sending(format!("{HEADER}: {value}\r\n{message}").into_bytes());
            // Either way the field stays behind.
            assert!(sent.as_deref().is_ok_and(|sent| sent == message.as_bytes()) || sent.is_err());
            sent.is_ok()
        };
        for (value, plain, signed) in [
            ("none", true, true),
            ("sign; pgp", false, true),
            ("encrypt; pgp", false, false),
            ("sign-encrypt; smime", false, false),
            ("later", false, true),
        ] {
            assert_eq!(send(value, PLAIN), plain, "{value}");
            assert_eq!(send(value, SIGNED), signed, "{value}");
            assert!(send(value, ENCRYPTED), "{value}");
        }
        assert_eq!(for_sending(PLAIN.into()).unwrap(), PLAIN.as_bytes());
        // Quoting an encrypted message does not encrypt this one.
        assert!(!send("encrypt", "\r\n-----BEGIN PGP MESSAGE-----\r\n"));
    }
}
