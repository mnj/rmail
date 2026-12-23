//! RFC 5322 address lists byte for byte, for the IMAP ENVELOPE (RFC 3501
//! section 7.4.2) and whatever else must see an address as the header
//! spells it: quoting and comments are resolved, encoded words and charsets
//! are not. [`crate::jmap::address`] is the decoded view for display.
//!
//! The parser is forgiving: an item without `@` is an address with an empty
//! host, so nothing a header says is lost.

use crate::mime_section::{quoted_string, skip_comment};

/// One address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mailbox {
    /// The display name, or the comment that stands in for one.
    pub name: Option<Vec<u8>>,
    /// The obsolete source route (`@a,@b`).
    pub route: Option<Vec<u8>>,
    /// The local part, without its quotes.
    pub local: Vec<u8>,
    /// The domain; empty when the address has none.
    pub host: Vec<u8>,
}

impl Mailbox {
    /// `local@host` in lower case, for comparing addresses.
    pub fn address(&self) -> String {
        format!(
            "{}@{}",
            String::from_utf8_lossy(&self.local),
            String::from_utf8_lossy(&self.host)
        )
        .to_lowercase()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Mailbox(Mailbox),
    /// `name:`; the members follow, up to [`Entry::GroupEnd`].
    GroupStart(Vec<u8>),
    GroupEnd,
}

/// Entries of one list that are kept. A list as long as a header may be
/// ([`crate::mime_section::MAX_PARSED_HEADER`]) reaches this only when its
/// addresses are shorter than real ones.
pub const MAX_ENTRIES: usize = 8_192;

/// Parse an unfolded address-list value. What follows the first
/// [`MAX_ENTRIES`] is left out.
pub fn parse(value: &[u8]) -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut in_group = false;
    let mut start = 0;
    let mut position = 0;
    let mut has_angle = false;
    while let Some(&byte) = value.get(position) {
        if entries.len() >= MAX_ENTRIES {
            start = value.len();
            break;
        }
        match byte {
            b'"' => position = quoted_string(value, position).1,
            b'(' => position = skip_comment(value, position),
            b'<' => {
                has_angle = true;
                position = angle_end(value, position);
            }
            b'[' => position = literal_end(value, position),
            b':' if !in_group && !has_angle => {
                entries.push(Entry::GroupStart(
                    phrase(&value[start..position]).unwrap_or_default(),
                ));
                in_group = true;
                position += 1;
                start = position;
            }
            b',' | b';' => {
                entries.extend(mailbox(&value[start..position]).map(Entry::Mailbox));
                if byte == b';' && std::mem::take(&mut in_group) {
                    entries.push(Entry::GroupEnd);
                }
                position += 1;
                start = position;
                has_angle = false;
            }
            _ => position += 1,
        }
    }
    entries.extend(mailbox(&value[start..]).map(Entry::Mailbox));
    if in_group {
        entries.push(Entry::GroupEnd);
    }
    entries
}

/// The first address, in a group or not.
pub fn first_mailbox(value: &[u8]) -> Option<Mailbox> {
    parse(value).into_iter().find_map(|entry| match entry {
        Entry::Mailbox(mailbox) => Some(mailbox),
        _ => None,
    })
}

/// The offset after the `>` that closes the `<` at `position`.
pub(crate) fn angle_end(value: &[u8], mut position: usize) -> usize {
    position += 1;
    while let Some(&byte) = value.get(position) {
        match byte {
            b'"' => position = quoted_string(value, position).1,
            b'>' => return position + 1,
            _ => position += 1,
        }
    }
    position
}

/// The offset after the domain literal that starts at `position`, or after
/// the bracket when it is not closed.
fn literal_end(value: &[u8], position: usize) -> usize {
    let inside = position + 1;
    value[inside..]
        .iter()
        .position(|byte| matches!(byte, b']' | b'[' | b',' | b';' | b'<' | b'"'))
        .filter(|length| value[inside + length] == b']')
        .map_or(inside, |length| inside + length + 1)
}

/// The address between two separators.
fn mailbox(item: &[u8]) -> Option<Mailbox> {
    let mut position = 0;
    let mut comment = None;
    while let Some(&byte) = item.get(position) {
        match byte {
            b'"' => position = quoted_string(item, position).1,
            b'(' => {
                let end = skip_comment(item, position);
                comment = comment.or_else(|| comment_text(&item[position..end]));
                position = end;
            }
            b'<' => {
                let end = angle_end(item, position);
                let inner = &item[position + 1..end];
                let inner = inner.strip_suffix(b">").unwrap_or(inner);
                let name = phrase(&item[..position])
                    .or(comment)
                    .or_else(|| first_comment(&item[end..]));
                return Some(Mailbox {
                    name,
                    ..address(inner)
                });
            }
            _ => position += 1,
        }
    }
    let mut mailbox = address(item);
    if mailbox.host.is_empty() {
        // Not an address: keep the words apart.
        mailbox.local = phrase(item)?;
    }
    mailbox.name = comment;
    Some(mailbox)
}

/// Split `route:local@host`, dropping white space, comments and quoting.
fn address(input: &[u8]) -> Mailbox {
    let mut input = input.trim_ascii();
    let mut route = None;
    if input.starts_with(b"@")
        && let Some(colon) = memchr::memchr(b':', input)
    {
        route = Some(input[..colon].trim_ascii().to_vec());
        input = &input[colon + 1..];
    }
    let mut text = Vec::with_capacity(input.len());
    let mut at = None;
    let mut position = 0;
    while let Some(&byte) = input.get(position) {
        match byte {
            b'"' => {
                let (quoted, end) = quoted_string(input, position);
                text.extend(quoted);
                position = end;
                continue;
            }
            b'(' => {
                position = skip_comment(input, position);
                continue;
            }
            b'@' => at = Some(text.len()),
            _ => {}
        }
        if !byte.is_ascii_whitespace() {
            text.push(byte);
        }
        position += 1;
    }
    let host = at.map(|at| text.split_off(at)[1..].to_vec());
    Mailbox {
        name: None,
        route,
        local: text,
        host: host.unwrap_or_default(),
    }
}

/// The text of a phrase: quoting resolved, comments dropped, and each run of
/// white space a single space. `None` when there is none.
fn phrase(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut space = false;
    let mut position = 0;
    while let Some(&byte) = input.get(position) {
        if byte == b'(' {
            position = skip_comment(input, position);
            space = true;
            continue;
        }
        if byte.is_ascii_whitespace() {
            position += 1;
            space = true;
            continue;
        }
        if std::mem::take(&mut space) && !out.is_empty() {
            out.push(b' ');
        }
        if byte == b'"' {
            let (quoted, end) = quoted_string(input, position);
            out.extend(quoted);
            position = end;
        } else {
            out.push(byte);
            position += 1;
        }
    }
    let text = out.trim_ascii();
    (!text.is_empty()).then(|| text.to_vec())
}

/// The first comment in what follows an address.
fn first_comment(input: &[u8]) -> Option<Vec<u8>> {
    let start = memchr::memchr(b'(', input)?;
    comment_text(&input[start..skip_comment(input, start)])
}

/// The text of a comment, given with its parentheses.
fn comment_text(comment: &[u8]) -> Option<Vec<u8>> {
    let inner = comment.strip_prefix(b"(").unwrap_or(comment);
    let inner = inner.strip_suffix(b")").unwrap_or(inner);
    let mut out = Vec::with_capacity(inner.len());
    let mut bytes = inner.iter();
    while let Some(&byte) = bytes.next() {
        match byte {
            b'\\' => out.extend(bytes.next()),
            _ => out.push(byte),
        }
    }
    let text = out.trim_ascii();
    (!text.is_empty()).then(|| text.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mailbox(name: Option<&str>, local: &str, host: &str) -> Entry {
        Entry::Mailbox(Mailbox {
            name: name.map(|name| name.as_bytes().to_vec()),
            route: None,
            local: local.as_bytes().to_vec(),
            host: host.as_bytes().to_vec(),
        })
    }

    #[test]
    fn separators_inside_quotes_comments_and_literals_do_not_split() {
        assert_eq!(
            parse(
                br#""Doe, John" <john@example.org>, "a \"b\" c" <q@x.test>, (Jane, really) jane@x.test (Jane; Doe), <u@[IPv6:2001:db8::1]>, v@[IPv6:::1]"#
            ),
            vec![
                mailbox(Some("Doe, John"), "john", "example.org"),
                mailbox(Some(r#"a "b" c"#), "q", "x.test"),
                mailbox(Some("Jane, really"), "jane", "x.test"),
                mailbox(None, "u", "[IPv6:2001:db8::1]"),
                mailbox(None, "v", "[IPv6:::1]"),
            ]
        );
    }

    #[test]
    fn quoting_is_removed_from_names_and_local_parts_only() {
        assert_eq!(
            parse(br#""john doe"@x.test, John  "Q." Public <"a@b"@x.test>, =?utf-8?Q?J=C3=B8rgen?= <j@x.test>, <k@x.test> (Kim)"#),
            vec![
                mailbox(None, "john doe", "x.test"),
                mailbox(Some("John Q. Public"), "a@b", "x.test"),
                mailbox(Some("=?utf-8?Q?J=C3=B8rgen?="), "j", "x.test"),
                mailbox(Some("Kim"), "k", "x.test"),
            ]
        );
        assert_eq!(
            parse(b"J\xf8rgen <j@x.test>"),
            vec![Entry::Mailbox(Mailbox {
                name: Some(b"J\xf8rgen".to_vec()),
                route: None,
                local: b"j".to_vec(),
                host: b"x.test".to_vec(),
            })]
        );
    }

    #[test]
    fn a_list_is_cut_off_after_so_many_entries() {
        let entries = parse("a@x.test,".repeat(MAX_ENTRIES + 10).as_bytes());
        assert_eq!(entries.len(), MAX_ENTRIES);
        assert_eq!(entries.last(), Some(&mailbox(None, "a", "x.test")));
        // A group that is cut off is closed.
        let group = format!("g: {}", "a@x.test,".repeat(MAX_ENTRIES + 10));
        let entries = parse(group.as_bytes());
        assert_eq!(entries.len(), MAX_ENTRIES + 1);
        assert_eq!(entries.last(), Some(&Entry::GroupEnd));
    }

    #[test]
    fn groups_routes_and_bare_words() {
        assert_eq!(
            parse(b"The Team: a@x.test, B <b@x.test>;, c@x.test"),
            vec![
                Entry::GroupStart(b"The Team".to_vec()),
                mailbox(None, "a", "x.test"),
                mailbox(Some("B"), "b", "x.test"),
                Entry::GroupEnd,
                mailbox(None, "c", "x.test"),
            ]
        );
        assert_eq!(
            parse(b"undisclosed-recipients:;"),
            vec![
                Entry::GroupStart(b"undisclosed-recipients".to_vec()),
                Entry::GroupEnd
            ]
        );
        assert_eq!(
            parse(b"<@relay.test,@hub.test:user@x.test>"),
            vec![Entry::Mailbox(Mailbox {
                name: None,
                route: Some(b"@relay.test,@hub.test".to_vec()),
                local: b"user".to_vec(),
                host: b"x.test".to_vec(),
            })]
        );
        assert_eq!(
            parse(b"root, Undisclosed Recipients, MAILER-DAEMON <>"),
            vec![
                mailbox(None, "root", ""),
                mailbox(None, "Undisclosed Recipients", ""),
                mailbox(Some("MAILER-DAEMON"), "", ""),
            ]
        );
    }

    #[test]
    fn malformed_lists_neither_panic_nor_lose_the_end_of_a_group() {
        for input in [
            &b""[..],
            b",;,",
            b"\"",
            b"\"\\",
            b"(",
            b"(\\",
            b"((a)",
            b"<",
            b"<\"",
            b"<@",
            b"<@a:",
            b"[",
            b"a@[",
            b"@",
            b"\xff\x00<\xff@\x00>",
        ] {
            let _ = parse(input);
        }
        assert_eq!(parse(b""), Vec::new());
        assert_eq!(parse(b" , (only a comment) ,"), Vec::new());
        assert_eq!(
            parse(b"g: a@x.test").last(),
            Some(&Entry::GroupEnd),
            "an unfinished group is closed"
        );
        // One pass, however many brackets are left open.
        for piece in ["[", "(", "<", "\"", ":", "[a", "(a) "] {
            let started = std::time::Instant::now();
            parse(piece.repeat(1_000_000 / piece.len()).as_bytes());
            assert!(started.elapsed().as_secs() < 10, "{piece:?}");
        }
    }
}
