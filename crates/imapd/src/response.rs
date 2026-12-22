use std::net::SocketAddr;

use crate::auth;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Ok,
    No,
    Bad,
    Bye,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::No => "NO",
            Self::Bad => "BAD",
            Self::Bye => "BYE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StatusLine {
    tag: Option<String>,
    status: Status,
    code: Option<String>,
    text: String,
}

impl StatusLine {
    pub(crate) fn tagged(tag: impl Into<String>, status: Status, text: impl Into<String>) -> Self {
        Self {
            tag: Some(tag.into()),
            status,
            code: None,
            text: text.into(),
        }
    }

    pub(crate) fn untagged(status: Status, text: impl Into<String>) -> Self {
        Self {
            tag: None,
            status,
            code: None,
            text: text.into(),
        }
    }

    pub(crate) fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    fn encode(&self, output: &mut String) {
        output.push_str(
            &self
                .tag
                .as_deref()
                .map(sanitize_component)
                .unwrap_or_else(|| "*".to_string()),
        );
        output.push(' ');
        output.push_str(self.status.as_str());
        if let Some(code) = &self.code {
            output.push_str(" [");
            output.push_str(&sanitize_code(code));
            output.push(']');
        }
        if !self.text.is_empty() {
            output.push(' ');
            output.push_str(&sanitize_component(&self.text));
        }
        output.push_str("\r\n");
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Line {
    Status(StatusLine),
    UntaggedData(String),
    /// Untagged data that may carry literals, written verbatim.
    UntaggedLiteralData(String),
    Continuation(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Response {
    lines: Vec<Line>,
}

impl Response {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn status(mut self, line: StatusLine) -> Self {
        self.lines.push(Line::Status(line));
        self
    }

    pub(crate) fn data(mut self, data: impl Into<String>) -> Self {
        self.lines.push(Line::UntaggedData(data.into()));
        self
    }

    /// Untagged data containing `{n}\r\n` literals. Unlike [`Self::data`] it
    /// is not sanitized, so the caller must frame every CR and LF inside a
    /// literal.
    pub(crate) fn literal_data(mut self, data: impl Into<String>) -> Self {
        self.lines.push(Line::UntaggedLiteralData(data.into()));
        self
    }

    /// Report an RFC 9738 MESSAGELIMIT code: on the tagged OK when it carries
    /// no other code, otherwise as an untagged NO before it.
    pub(crate) fn with_message_limit(mut self, code: String) -> Self {
        let tagged_ok = self.lines.iter().rposition(|line| {
            matches!(line, Line::Status(status) if status.tag.is_some() && status.status == Status::Ok)
        });
        match tagged_ok {
            Some(index) => {
                let Line::Status(status) = &mut self.lines[index] else {
                    unreachable!("matched a status line above");
                };
                if status.code.is_none() {
                    status.code = Some(code);
                } else {
                    let notice =
                        StatusLine::untagged(Status::No, "Message limit reached").with_code(code);
                    self.lines.insert(index, Line::Status(notice));
                }
            }
            None => self.lines.push(Line::Status(
                StatusLine::untagged(Status::No, "Message limit reached").with_code(code),
            )),
        }
        self
    }

    pub(crate) fn continuation(mut self, text: impl Into<String>) -> Self {
        self.lines.push(Line::Continuation(text.into()));
        self
    }

    pub(crate) fn encode(&self) -> String {
        let mut output = String::new();
        for line in &self.lines {
            match line {
                Line::Status(line) => line.encode(&mut output),
                Line::UntaggedData(data) => {
                    output.push_str("* ");
                    output.push_str(&sanitize_component(data));
                    output.push_str("\r\n");
                }
                Line::UntaggedLiteralData(data) => {
                    output.push_str("* ");
                    output.push_str(data);
                    output.push_str("\r\n");
                }
                Line::Continuation(text) => {
                    output.push_str("+ ");
                    if !text.is_empty() {
                        output.push_str(&sanitize_component(text));
                    }
                    output.push_str("\r\n");
                }
            }
        }
        output
    }
}

fn sanitize_component(value: &str) -> String {
    value
        .chars()
        .map(|character| match character {
            '\r' | '\n' | '\0' => ' ',
            character => character,
        })
        .collect()
}

fn sanitize_code(value: &str) -> String {
    value
        .chars()
        .map(|character| match character {
            '\r' | '\n' | '\0' | '[' | ']' => ' ',
            character => character,
        })
        .collect()
}

/// The tag as it may be logged: one that is long or has unusual characters
/// can be something else that ended up at the start of the line.
pub(crate) fn logged_tag(tag: &str) -> &str {
    let usual = tag.len() <= 16
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte));
    if usual { tag } else { "[not logged]" }
}

/// The status of a response and the first word of its code, such as `NO` and
/// `AUTHENTICATIONFAILED`. The rest repeats what the client sent or what the
/// mailbox holds, and is not logged.
pub(crate) fn logged_outcome(response: &str) -> (Option<&'static str>, Option<&str>) {
    let line = response.trim_end().lines().last().unwrap_or("");
    let mut words = line.splitn(3, ' ').skip(1);
    let status = words.next().and_then(|word| {
        ["OK", "NO", "BAD", "BYE"]
            .into_iter()
            .find(|status| *status == word)
    });
    let code = words
        .next()
        .filter(|_| status.is_some())
        .and_then(|text| text.strip_prefix('['))
        .and_then(|text| text.split([' ', ']']).next());
    (status, code)
}

pub(crate) fn log_imap_response(peer: Option<SocketAddr>, tag: &str, cmd: &str, response: &str) {
    let (status, code) = logged_outcome(response);
    rmail_common::structured_log!(
        "info", "imapd", "response_sent",
        {
            "peer": peer.map(|address| address.to_string()),
            "tag": logged_tag(tag),
            "command": cmd,
            "bytes": response.len(),
            "status": status,
            "code": code
        }
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapabilityPhase {
    NotAuthenticatedPlain,
    NotAuthenticatedTls,
    Authenticated,
    Selected,
}

#[cfg(test)]
pub(crate) fn capability_tokens(phase: CapabilityPhase, starttls_available: bool) -> String {
    capability_tokens_with_policy(phase, starttls_available, &auth::AuthPolicy::default())
}

pub(crate) fn capability_tokens_with_policy(
    phase: CapabilityPhase,
    starttls_available: bool,
    auth_policy: &auth::AuthPolicy,
) -> String {
    let mut caps = vec![
        "IMAP4rev1",
        "IMAP4rev2",
        "ID",
        "ENABLE",
        "IDLE",
        "INPROGRESS",
        "SASL-IR",
        "LITERAL+",
        "LITERAL-",
    ];
    match phase {
        CapabilityPhase::NotAuthenticatedPlain => {
            caps.push("LOGINDISABLED");
            if starttls_available {
                caps.push("STARTTLS");
            }
            caps.extend(
                auth_policy
                    .advertised_mechanisms(false, false)
                    .map(|mechanism| mechanism.capability),
            );
        }
        CapabilityPhase::NotAuthenticatedTls => {
            caps.extend(
                auth_policy
                    .advertised_mechanisms(true, starttls_available)
                    .map(|mechanism| mechanism.capability),
            );
        }
        CapabilityPhase::Authenticated | CapabilityPhase::Selected => caps.extend([
            "ACL",
            "RIGHTS=kxte",
            "URLAUTH",
            "UIDPLUS",
            "MULTIAPPEND",
            "CATENATE",
            "QUOTA",
            "QUOTA=RES-STORAGE",
            "NAMESPACE",
            "SPECIAL-USE",
            "LIST-EXTENDED",
            "CHILDREN",
            "LIST-STATUS",
            "CONDSTORE",
            "QRESYNC",
            "ESEARCH",
            "SEARCHRES",
            "PARTIAL",
            "SORT",
            "SORT=DISPLAY",
            "ESORT",
            "CONTEXT=SEARCH",
            "CONTEXT=SORT",
            "THREAD=ORDEREDSUBJECT",
            "THREAD=REFERENCES",
            "THREAD=REFS",
            "WITHIN",
            "STATUS=SIZE",
            "SAVEDATE",
            "PREVIEW",
            "SNIPPET=FUZZY",
            "BINARY",
            "UTF8=ACCEPT",
            "COMPRESS=DEFLATE",
            "MOVE",
            "UNSELECT",
            "UNAUTHENTICATE",
            "CREATE-SPECIAL-USE",
            "OBJECTID",
            "METADATA",
            "LIST-METADATA",
            "NOTIFY",
            "UIDONLY",
            "REPLACE",
        ]),
    }
    let mut caps = caps.join(" ");
    if matches!(
        phase,
        CapabilityPhase::Authenticated | CapabilityPhase::Selected
    ) {
        // RFC 7889: the largest message APPEND accepts.
        caps.push_str(&format!(
            " APPENDLIMIT={}",
            rmail_common::message_size::max_stored_bytes()
        ));
        if let Some(limit) = auth_policy.message_limit() {
            caps.push_str(&format!(" MESSAGELIMIT={limit}"));
        }
    }
    caps
}

pub(crate) fn greeting(capabilities: &str) -> String {
    Response::new()
        .status(StatusLine::untagged(Status::Ok, "rMail IMAPD ready"))
        .data(format!("CAPABILITY {capabilities}"))
        .encode()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_response_serializes_all_line_kinds() {
        let response = Response::new()
            .data("CAPABILITY IMAP4rev1")
            .status(StatusLine::untagged(Status::Ok, "ready").with_code("CAPABILITY IMAP4rev1"))
            .continuation("challenge")
            .status(StatusLine::tagged("A1", Status::No, "failed").with_code("TRYCREATE"))
            .encode();
        assert_eq!(
            response,
            "* CAPABILITY IMAP4rev1\r\n* OK [CAPABILITY IMAP4rev1] ready\r\n+ challenge\r\nA1 NO [TRYCREATE] failed\r\n"
        );
    }

    #[test]
    fn typed_response_cannot_inject_additional_protocol_lines() {
        let response = Response::new()
            .status(
                StatusLine::tagged("A1\r\n*", Status::Bad, "bad\r\n* BYE injected")
                    .with_code("CLIENTBUG] A2 OK [injected"),
            )
            .data("ID \0bad\nA2 OK injected")
            .encode();
        assert_eq!(
            response,
            "A1  * BAD [CLIENTBUG  A2 OK  injected] bad  * BYE injected\r\n* ID  bad A2 OK injected\r\n"
        );
    }
}
