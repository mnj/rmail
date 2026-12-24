use rmail_common::outbound::{DeliverByMode, DsnNotify, DsnReturn, decode_xtext};

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct MailFromArgs {
    pub(crate) sender: Option<String>,
    pub(crate) declared_size: Option<usize>,
    pub(crate) body: MailBody,
    pub(crate) smtp_utf8: bool,
    pub(crate) require_tls: bool,
    pub(crate) dsn_envelope_id: Option<String>,
    pub(crate) dsn_return: Option<DsnReturn>,
    /// RFC 4954 AUTH= parameter: `Some(None)` for `AUTH=<>`, `Some(Some(_))`
    /// for a decoded mailbox.
    pub(crate) auth_mailbox: Option<Option<String>>,
    pub(crate) has_esmtp_parameters: bool,
    /// RFC 4865 FUTURERELEASE: HOLDFOR or HOLDUNTIL.
    pub(crate) hold: Option<HoldRequest>,
    /// RFC 6710 MT-PRIORITY as requested (-9..=9).
    pub(crate) mt_priority: Option<i8>,
    /// RFC 2852 BY=.
    pub(crate) deliver_by: Option<ByRequest>,
}

/// RFC 2852 `BY=<by-time>;<by-mode>[T]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ByRequest {
    /// Seconds from now; zero or negative only with `N`.
    pub(crate) seconds: i64,
    pub(crate) mode: DeliverByMode,
    pub(crate) trace: bool,
}

/// The MT-PRIORITY policy (RFC 6710 Appendix B), advertised in EHLO.
pub(crate) const PRIORITY_POLICY: &str = "MIXER";

/// Map a requested priority onto the MIXER levels: non-urgent (-4), normal
/// (0) and urgent (4). RFC 6710 section 5 rounds values the policy does not
/// define up to the next level; there is none above urgent.
pub(crate) fn mixer_priority(requested: i8) -> i8 {
    match requested {
        i8::MIN..=-4 => -4,
        -3..=0 => 0,
        _ => 4,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HoldRequest {
    /// HOLDFOR: seconds from now.
    For(i64),
    /// HOLDUNTIL: a Unix time.
    Until(i64),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RcptToArgs {
    pub(crate) recipient: String,
    pub(crate) dsn_notify: Option<DsnNotify>,
    pub(crate) original_recipient: Option<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnvelopeError {
    Syntax,
    UnsupportedParameter,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum MailBody {
    #[default]
    SevenBit,
    EightBitMime,
    BinaryMime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BdatArgs {
    pub(crate) size: usize,
    pub(crate) last: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BurlArgs<'a> {
    pub(crate) url: &'a str,
    pub(crate) last: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command<'a> {
    Helo(&'a str),
    Ehlo(&'a str),
    Lhlo(&'a str),
    Mail(&'a str),
    Rcpt(&'a str),
    Data,
    Bdat(&'a str),
    /// RFC 4468 BURL: message content by IMAP URL.
    Burl(&'a str),
    Rset,
    Noop,
    Quit,
    StartTls,
    Auth(&'a str),
    Vrfy,
    Expn,
    Etrn(&'a str),
    Help,
    Unknown,
    BadSyntax,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionContext {
    pub(crate) greeted: bool,
    pub(crate) extended_smtp: bool,
    pub(crate) encrypted: bool,
    pub(crate) authenticated: bool,
    pub(crate) transaction_active: bool,
    pub(crate) recipients: usize,
}

pub(crate) fn preflight(command: &Command<'_>, session: SessionContext) -> Option<&'static [u8]> {
    match command {
        Command::Mail(_) if !session.greeted => Some(b"503 5.5.1 Send HELO/EHLO first\r\n"),
        // RFC 5321 section 4.1.4: MAIL must not be sent inside a transaction.
        Command::Mail(_) if session.transaction_active => {
            Some(b"503 5.5.1 Nested MAIL command\r\n")
        }
        Command::Rcpt(_) if !session.greeted => Some(b"503 5.5.1 Send HELO/EHLO first\r\n"),
        Command::Rcpt(_) if !session.transaction_active => {
            Some(b"503 5.5.1 MAIL required before RCPT\r\n")
        }
        Command::Data if !session.greeted => Some(b"503 5.5.1 Send HELO/EHLO first\r\n"),
        Command::Data if !session.transaction_active => {
            Some(b"503 5.5.1 MAIL required before DATA\r\n")
        }
        Command::Data if session.recipients == 0 => {
            Some(b"503 5.5.1 RCPT required before DATA\r\n")
        }
        Command::Bdat(_) if !session.extended_smtp => Some(b"503 5.5.1 Send EHLO first\r\n"),
        Command::Bdat(_) if !session.transaction_active => {
            Some(b"503 5.5.1 MAIL required before BDAT\r\n")
        }
        Command::Bdat(_) if session.recipients == 0 => {
            Some(b"503 5.5.1 RCPT required before BDAT\r\n")
        }
        Command::Burl(_) if !session.extended_smtp => Some(b"503 5.5.1 Send EHLO first\r\n"),
        Command::Burl(_) if !session.transaction_active => {
            Some(b"503 5.5.1 MAIL required before BURL\r\n")
        }
        // RFC 4468 section 3: a valid RCPT TO is required before BURL.
        Command::Burl(_) if session.recipients == 0 => {
            Some(b"503 5.5.0 Valid RCPT TO required before BURL\r\n")
        }
        Command::Auth(_) if !session.extended_smtp => Some(b"503 5.5.1 Send EHLO before AUTH\r\n"),
        Command::Auth(_) if session.authenticated => Some(b"503 5.5.0 Already authenticated\r\n"),
        Command::Auth(_) if session.transaction_active => {
            Some(b"503 5.5.1 AUTH not permitted during a mail transaction\r\n")
        }
        Command::Auth(_) if !session.encrypted => {
            Some(b"538 5.7.11 Encryption required for authentication\r\n")
        }
        Command::Etrn(_) if !session.greeted => Some(b"503 5.5.1 Send HELO/EHLO first\r\n"),
        // RFC 1985 section 5: not between MAIL and the end of DATA.
        Command::Etrn(_) if session.transaction_active => {
            Some(b"503 5.5.1 ETRN not permitted during a mail transaction\r\n")
        }
        Command::StartTls if !session.extended_smtp => {
            Some(b"503 5.5.1 Send EHLO before STARTTLS\r\n")
        }
        Command::StartTls if session.encrypted => Some(b"503 5.5.1 TLS already active\r\n"),
        Command::StartTls if session.transaction_active => {
            Some(b"503 5.5.1 STARTTLS not permitted during a mail transaction\r\n")
        }
        _ => None,
    }
}

pub(crate) fn parse_command(command: &str) -> Command<'_> {
    if command.is_empty()
        || command.starts_with([' ', '\t'])
        || command.chars().any(|character| character == '\0')
    {
        return Command::BadSyntax;
    }
    let trimmed = command;
    let (verb, args) = match trimmed.split_once([' ', '\t']) {
        Some((verb, rest)) => (verb, rest.trim_start()),
        None => (trimmed, ""),
    };
    let verb_upper = verb.to_ascii_uppercase();
    match verb_upper.as_str() {
        "HELO" if !args.is_empty() => Command::Helo(args),
        "EHLO" if !args.is_empty() => Command::Ehlo(args),
        "LHLO" if !args.is_empty() => Command::Lhlo(args),
        "MAIL" if !args.is_empty() => Command::Mail(args),
        "RCPT" if !args.is_empty() => Command::Rcpt(args),
        "DATA" if args.is_empty() => Command::Data,
        "BDAT" if !args.is_empty() => Command::Bdat(args),
        "BURL" if !args.is_empty() => Command::Burl(args),
        "RSET" if args.is_empty() => Command::Rset,
        "NOOP" => Command::Noop,
        "QUIT" if args.is_empty() => Command::Quit,
        "STARTTLS" if args.is_empty() => Command::StartTls,
        "AUTH" if !args.is_empty() => Command::Auth(args),
        "VRFY" if !args.is_empty() => Command::Vrfy,
        "EXPN" if !args.is_empty() => Command::Expn,
        "ETRN" if !args.is_empty() => Command::Etrn(args),
        "HELP" => Command::Help,
        "HELO" | "EHLO" | "LHLO" | "MAIL" | "RCPT" | "DATA" | "BDAT" | "BURL" | "RSET" | "QUIT"
        | "STARTTLS" | "AUTH" | "VRFY" | "EXPN" | "ETRN" => Command::BadSyntax,
        _ => Command::Unknown,
    }
}

/// What the log and the tracking history say about a command line. A client
/// may misspell AUTH, or send a password as a line of its own after AUTH was
/// refused, so only commands that carry no secret are recorded as they came.
/// AUTH arguments and BURL URLs (bearer credentials for a message) are left
/// out.
pub(crate) fn logged_command(command: &Command<'_>, raw: &str) -> String {
    let name = match command {
        Command::Helo(_)
        | Command::Ehlo(_)
        | Command::Lhlo(_)
        | Command::Mail(_)
        | Command::Rcpt(_)
        | Command::Bdat(_)
        | Command::Etrn(_) => raw,
        Command::Auth(args) => {
            let mechanism = args.split_ascii_whitespace().next().unwrap_or("");
            return format!("AUTH {}", logged_mechanism(mechanism));
        }
        Command::Burl(args) => match parse_burl_args(args) {
            Some(burl) if burl.last => "BURL [REDACTED] LAST",
            _ => "BURL [REDACTED]",
        },
        Command::Data => "DATA",
        Command::Rset => "RSET",
        Command::Noop => "NOOP",
        Command::Quit => "QUIT",
        Command::StartTls => "STARTTLS",
        Command::Vrfy => "VRFY",
        Command::Expn => "EXPN",
        Command::Help => "HELP",
        Command::Unknown => return format!("unknown [{} bytes]", raw.len()),
        Command::BadSyntax => return format!("invalid [{} bytes]", raw.len()),
    };
    name.to_string()
}

/// The mechanism an AUTH command names, if it is one: a client may leave it
/// out and send the credentials in its place.
pub(crate) fn logged_mechanism(mechanism: &str) -> &'static str {
    SMTP_SASL_MECHANISMS
        .iter()
        .chain(&[crate::authenticate::WEBMAIL_MECHANISM])
        .find(|known| known.eq_ignore_ascii_case(mechanism))
        .copied()
        .unwrap_or("[unknown mechanism]")
}

/// A reply as the tracking history records it. Those of an AUTH exchange
/// carry its challenges and proofs.
pub(crate) fn logged_reply(line: &str) -> &str {
    match line.get(..3) {
        Some("334") => "334 [REDACTED]",
        Some("235") => "235 2.7.0",
        _ => line,
    }
}

/// What an ETRN names (RFC 1985 section 5.3).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EtrnArgs {
    Node(rmail_common::etrn::Node),
    /// `#queue`: a named local queue.
    Queue(String),
}

pub(crate) fn parse_etrn_args(args: &str) -> Option<EtrnArgs> {
    use rmail_common::etrn::Node;
    let args = args.trim();
    if args.contains([' ', '\t']) {
        return None;
    }
    if let Some(queue) = args.strip_prefix('#') {
        let valid = !queue.is_empty()
            && queue.len() <= 64
            && queue
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        return valid.then(|| EtrnArgs::Queue(queue.to_string()));
    }
    let (subdomains, domain) = match args.strip_prefix('@') {
        Some(domain) => (true, domain),
        None => (false, args),
    };
    let domain = canonical_domain(domain, true)?;
    // A single label (`@com`) would release mail for a whole top-level
    // domain (RFC 1985 section 8).
    if !domain.contains('.') {
        return None;
    }
    Some(EtrnArgs::Node(if subdomains {
        Node::Subdomains(domain)
    } else {
        Node::Domain(domain)
    }))
}

pub(crate) fn parse_bdat_args(args: &str) -> Option<BdatArgs> {
    let mut parts = args.split_ascii_whitespace();
    let size_text = parts.next()?;
    if !size_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let size = size_text.parse().ok()?;
    let last = match parts.next() {
        None => false,
        Some(value) if value.eq_ignore_ascii_case("LAST") => true,
        Some(_) => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some(BdatArgs { size, last })
}

/// What follows a command line without waiting for the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Announced {
    Nothing,
    Chunk(usize),
    /// BDAT without a size that can be read: nobody can tell where its chunk
    /// ends.
    Unknown,
}

/// The chunk that a line announces, whatever else is wrong with it. The start
/// of the line is enough, as long as the size is whole.
pub(crate) fn announced_chunk(line: &[u8]) -> Announced {
    let word_end = |text: &[u8]| text.iter().position(u8::is_ascii_whitespace);
    let text = line.trim_ascii_start();
    if text.is_empty() && !line.ends_with(b"\n") {
        return Announced::Unknown;
    }
    let (verb, rest) = text.split_at(word_end(text).unwrap_or(text.len()));
    if !verb.eq_ignore_ascii_case(b"BDAT") {
        return Announced::Nothing;
    }
    let rest = rest.trim_ascii_start();
    word_end(rest)
        .map(|end| &rest[..end])
        .filter(|size| size.iter().all(u8::is_ascii_digit))
        .and_then(|size| std::str::from_utf8(size).ok()?.parse().ok())
        .map_or(Announced::Unknown, Announced::Chunk)
}

/// `BURL <absolute-URI> [LAST]` (RFC 4468 section 7).
pub(crate) fn parse_burl_args(args: &str) -> Option<BurlArgs<'_>> {
    let mut parts = args.split_ascii_whitespace();
    let url = parts.next()?;
    let last = match parts.next() {
        None => false,
        Some(value) if value.eq_ignore_ascii_case("LAST") => true,
        Some(_) => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some(BurlArgs { url, last })
}

pub(crate) fn valid_helo_domain(value: &str) -> bool {
    canonical_domain(value, false).is_some()
        || rmail_common::domain::canonicalize_address_literal(value).is_ok()
}

fn is_atext(character: char) -> bool {
    character.is_ascii_alphanumeric()
        || matches!(
            character,
            '!' | '#'
                | '$'
                | '%'
                | '&'
                | '\''
                | '*'
                | '+'
                | '-'
                | '/'
                | '='
                | '?'
                | '^'
                | '_'
                | '`'
                | '{'
                | '|'
                | '}'
                | '~'
        )
}

fn valid_local_part(value: &str, allow_utf8: bool) -> bool {
    if value.is_empty() || value.len() > 64 {
        return false;
    }
    if value.starts_with('"') {
        if !value.ends_with('"') || value.len() < 2 {
            return false;
        }
        let mut escaped = false;
        for character in value[1..value.len() - 1].chars() {
            if escaped {
                if character == '\r' || character == '\n' {
                    return false;
                }
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"'
                || character == '\r'
                || character == '\n'
                || (!allow_utf8 && !character.is_ascii())
                || character.is_control()
            {
                return false;
            }
        }
        return !escaped;
    }
    value.split('.').all(|atom| {
        !atom.is_empty()
            && atom
                .chars()
                .all(|character| is_atext(character) || (allow_utf8 && !character.is_ascii()))
    })
}

fn canonical_domain(value: &str, allow_utf8: bool) -> Option<String> {
    if !allow_utf8 && !value.is_ascii() {
        return None;
    }
    rmail_common::domain::canonicalize_domain(value).ok()
}

fn strip_source_route(value: &str) -> Option<&str> {
    if !value.starts_with('@') {
        return Some(value);
    }
    let (route, mailbox) = value.split_once(':')?;
    if route.split(',').all(|domain| {
        domain
            .strip_prefix('@')
            .is_some_and(|domain| canonical_domain(domain, false).is_some())
    }) {
        Some(mailbox)
    } else {
        None
    }
}

fn parse_mailbox(value: &str, allow_utf8: bool) -> Option<String> {
    let value = strip_source_route(value)?;
    let mut quoted = false;
    let mut escaped = false;
    let mut separator = None;
    for (index, character) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && character == '\\' {
            escaped = true;
        } else if character == '"' {
            quoted = !quoted;
        } else if character == '@' && !quoted {
            separator = Some(index);
        }
    }
    if quoted || escaped {
        return None;
    }
    let separator = separator?;
    let (local, domain_with_at) = value.split_at(separator);
    let domain = &domain_with_at[1..];
    if !valid_local_part(local, allow_utf8) {
        return None;
    }
    let domain = if domain.starts_with('[') {
        rmail_common::domain::canonicalize_address_literal(domain).ok()?
    } else {
        canonical_domain(domain, allow_utf8)?
    };
    Some(format!("{local}@{domain}"))
}

fn parse_path_with_params<'a>(args: &'a str, keyword: &str) -> Option<(&'a str, &'a str)> {
    let trimmed = args.trim_start();
    let prefix_len = keyword.len();
    if trimmed.len() < prefix_len || !trimmed[..prefix_len].eq_ignore_ascii_case(keyword) {
        return None;
    }
    let mut rest = trimmed[prefix_len..].trim_start();
    if !rest.starts_with('<') {
        return None;
    }
    let mut quoted = false;
    let mut escaped = false;
    let mut end = None;
    for (index, character) in rest.char_indices().skip(1) {
        if escaped {
            escaped = false;
        } else if quoted && character == '\\' {
            escaped = true;
        } else if character == '"' {
            quoted = !quoted;
        } else if character == '>' && !quoted {
            end = Some(index);
            break;
        }
    }
    let end = end?;
    let path = &rest[..=end];
    // The limit applies to the path alone, not to the ESMTP parameters.
    if path.len() > MAX_PATH_BYTES {
        return None;
    }
    rest = &rest[end + 1..];
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    rest = rest.trim_start_matches([' ', '\t']);
    Some((path, rest))
}

pub(crate) fn parse_mail_from_args(args: &str) -> Result<MailFromArgs, EnvelopeError> {
    let (path, params) = parse_path_with_params(args, "FROM:").ok_or(EnvelopeError::Syntax)?;
    let mut declared_size = None;
    let mut body = None;
    let mut smtp_utf8 = false;
    let mut require_tls = false;
    let mut dsn_envelope_id = None;
    let mut dsn_return = None;
    let mut auth_value: Option<String> = None;
    let mut hold = None;
    let mut mt_priority = None;
    let mut deliver_by = None;
    for parameter in params.split_whitespace() {
        let (name, value) = parameter.split_once('=').unwrap_or((parameter, ""));
        if name.eq_ignore_ascii_case("SIZE") && !value.is_empty() {
            if declared_size.is_some() {
                return Err(EnvelopeError::Syntax);
            }
            declared_size = Some(value.parse().map_err(|_| EnvelopeError::Syntax)?);
        } else if name.eq_ignore_ascii_case("BODY") && value.eq_ignore_ascii_case("7BIT") {
            if body.replace(MailBody::SevenBit).is_some() {
                return Err(EnvelopeError::Syntax);
            }
        } else if name.eq_ignore_ascii_case("BODY") && value.eq_ignore_ascii_case("8BITMIME") {
            if body.replace(MailBody::EightBitMime).is_some() {
                return Err(EnvelopeError::Syntax);
            }
        } else if name.eq_ignore_ascii_case("BODY") && value.eq_ignore_ascii_case("BINARYMIME") {
            if body.replace(MailBody::BinaryMime).is_some() {
                return Err(EnvelopeError::Syntax);
            }
        } else if parameter.eq_ignore_ascii_case("SMTPUTF8") {
            if smtp_utf8 {
                return Err(EnvelopeError::Syntax);
            }
            smtp_utf8 = true;
        } else if parameter.eq_ignore_ascii_case("REQUIRETLS") {
            if require_tls {
                return Err(EnvelopeError::Syntax);
            }
            require_tls = true;
        } else if name.eq_ignore_ascii_case("ENVID") && !value.is_empty() {
            if dsn_envelope_id.is_some() {
                return Err(EnvelopeError::Syntax);
            }
            dsn_envelope_id = Some(decode_xtext(value).map_err(|_| EnvelopeError::Syntax)?);
        } else if name.eq_ignore_ascii_case("AUTH") {
            if auth_value.is_some() {
                return Err(EnvelopeError::Syntax);
            }
            auth_value = Some(decode_xtext(value).map_err(|_| EnvelopeError::Syntax)?);
        } else if name.eq_ignore_ascii_case("HOLDFOR") {
            // RFC 4865: 1*9DIGIT seconds; only one of HOLDFOR/HOLDUNTIL.
            if hold.is_some()
                || value.is_empty()
                || value.len() > 9
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(EnvelopeError::Syntax);
            }
            hold = Some(HoldRequest::For(
                value.parse().map_err(|_| EnvelopeError::Syntax)?,
            ));
        } else if name.eq_ignore_ascii_case("HOLDUNTIL") {
            if hold.is_some() {
                return Err(EnvelopeError::Syntax);
            }
            let until =
                chrono::DateTime::parse_from_rfc3339(value).map_err(|_| EnvelopeError::Syntax)?;
            hold = Some(HoldRequest::Until(until.timestamp()));
        } else if name.eq_ignore_ascii_case("MT-PRIORITY") {
            // RFC 6710 section 7: priority-value = (["-"] NZDIGIT) / "0".
            let valid = matches!(
                value.as_bytes(),
                [b'0'] | [b'1'..=b'9'] | [b'-', b'1'..=b'9']
            );
            if mt_priority.is_some() || !valid {
                return Err(EnvelopeError::Syntax);
            }
            mt_priority = Some(value.parse().map_err(|_| EnvelopeError::Syntax)?);
        } else if name.eq_ignore_ascii_case("BY") {
            if deliver_by.is_some() {
                return Err(EnvelopeError::Syntax);
            }
            deliver_by = Some(parse_by_value(value).ok_or(EnvelopeError::Syntax)?);
        } else if name.eq_ignore_ascii_case("RET") {
            if dsn_return.is_some() {
                return Err(EnvelopeError::Syntax);
            }
            dsn_return = Some(if value.eq_ignore_ascii_case("FULL") {
                DsnReturn::Full
            } else if value.eq_ignore_ascii_case("HDRS") {
                DsnReturn::Headers
            } else {
                return Err(EnvelopeError::Syntax);
            });
        } else {
            return Err(EnvelopeError::UnsupportedParameter);
        }
    }
    let inner = path
        .strip_prefix('<')
        .and_then(|path| path.strip_suffix('>'))
        .ok_or(EnvelopeError::Syntax)?;
    let sender = if inner.is_empty() {
        None
    } else {
        Some(parse_mailbox(inner, smtp_utf8).ok_or(EnvelopeError::Syntax)?)
    };
    // RFC 4954 section 5: AUTH=<> or an xtext-encoded addr-spec.
    let auth_mailbox = match auth_value {
        None => None,
        Some(value) if value == "<>" => Some(None),
        Some(value) => Some(Some(
            parse_mailbox(&value, smtp_utf8).ok_or(EnvelopeError::Syntax)?,
        )),
    };
    Ok(MailFromArgs {
        sender,
        declared_size,
        body: body.unwrap_or_default(),
        smtp_utf8,
        require_tls,
        dsn_envelope_id,
        dsn_return,
        auth_mailbox,
        has_esmtp_parameters: !params.is_empty(),
        hold,
        mt_priority,
        deliver_by,
    })
}

/// RFC 2852 section 4: `by-time ";" by-mode [by-trace]`, where by-time is
/// `["-" / "+"] 1*9DIGIT` and a zero or negative time is a syntax error
/// with the R mode.
fn parse_by_value(value: &str) -> Option<ByRequest> {
    let (time, mode) = value.split_once(';')?;
    let digits = time.strip_prefix(['-', '+']).unwrap_or(time);
    if digits.is_empty() || digits.len() > 9 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let seconds: i64 = time.parse().ok()?;
    let (mode, trace) = match mode.to_ascii_uppercase().as_str() {
        "R" => (DeliverByMode::Return, false),
        "RT" => (DeliverByMode::Return, true),
        "N" => (DeliverByMode::Notify, false),
        "NT" => (DeliverByMode::Notify, true),
        _ => return None,
    };
    if mode == DeliverByMode::Return && seconds <= 0 {
        return None;
    }
    Some(ByRequest {
        seconds,
        mode,
        trace,
    })
}

pub(crate) fn parse_rcpt_to_args(args: &str, smtp_utf8: bool) -> Result<RcptToArgs, EnvelopeError> {
    let (path, params) = parse_path_with_params(args, "TO:").ok_or(EnvelopeError::Syntax)?;
    let mut dsn_notify = None;
    let mut original_recipient = None;
    for parameter in params.split_whitespace() {
        let (name, value) = parameter.split_once('=').ok_or(EnvelopeError::Syntax)?;
        if name.eq_ignore_ascii_case("NOTIFY") && !value.is_empty() {
            if dsn_notify.is_some() {
                return Err(EnvelopeError::Syntax);
            }
            let mut notify = DsnNotify::default();
            for item in value.split(',') {
                if item.eq_ignore_ascii_case("NEVER") {
                    if notify.never {
                        return Err(EnvelopeError::Syntax);
                    }
                    notify.never = true;
                } else if item.eq_ignore_ascii_case("SUCCESS") {
                    if notify.success {
                        return Err(EnvelopeError::Syntax);
                    }
                    notify.success = true;
                } else if item.eq_ignore_ascii_case("FAILURE") {
                    if notify.failure {
                        return Err(EnvelopeError::Syntax);
                    }
                    notify.failure = true;
                } else if item.eq_ignore_ascii_case("DELAY") {
                    if notify.delay {
                        return Err(EnvelopeError::Syntax);
                    }
                    notify.delay = true;
                } else {
                    return Err(EnvelopeError::Syntax);
                }
            }
            if notify.never == (notify.success || notify.failure || notify.delay)
                || (!notify.never && !notify.success && !notify.failure && !notify.delay)
            {
                return Err(EnvelopeError::Syntax);
            }
            dsn_notify = Some(notify);
        } else if name.eq_ignore_ascii_case("ORCPT") && !value.is_empty() {
            if original_recipient.is_some() {
                return Err(EnvelopeError::Syntax);
            }
            let (address_type, address) = value.split_once(';').ok_or(EnvelopeError::Syntax)?;
            if address_type.is_empty()
                || !address_type
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                return Err(EnvelopeError::Syntax);
            }
            original_recipient = Some((
                address_type.to_ascii_lowercase(),
                decode_xtext(address).map_err(|_| EnvelopeError::Syntax)?,
            ));
        } else {
            return Err(EnvelopeError::UnsupportedParameter);
        }
    }
    let inner = path
        .strip_prefix('<')
        .and_then(|path| path.strip_suffix('>'))
        .ok_or(EnvelopeError::Syntax)?;
    if inner.is_empty() {
        return Err(EnvelopeError::Syntax);
    }
    if inner.eq_ignore_ascii_case("postmaster") {
        return Ok(RcptToArgs {
            recipient: "postmaster".to_string(),
            dsn_notify,
            original_recipient,
        });
    }
    Ok(RcptToArgs {
        recipient: parse_mailbox(inner, smtp_utf8).ok_or(EnvelopeError::Syntax)?,
        dsn_notify,
        original_recipient,
    })
}

use tokio::io::{AsyncBufRead, AsyncBufReadExt};

/// RFC 5321 section 4.5.3.1.4: command line including CRLF.
pub(crate) const MAX_COMMAND_LINE_BYTES: usize = 512;
/// MAIL grows by the advertised extensions' allowances: SIZE (RFC 1870,
/// +26), ENVID/RET (RFC 3461, +100), AUTH= (RFC 4954, +500), MT-PRIORITY
/// (RFC 6710, +15), BY (RFC 2852, +17) and a margin for the keyword-only
/// parameters (BODY=, SMTPUTF8, REQUIRETLS).
pub(crate) const MAX_MAIL_LINE_BYTES: usize =
    MAX_COMMAND_LINE_BYTES + 26 + 100 + 500 + 15 + 17 + 50;
/// RCPT grows by 500 for NOTIFY and ORCPT (RFC 3461 section 4).
pub(crate) const MAX_RCPT_LINE_BYTES: usize = MAX_COMMAND_LINE_BYTES + 500;
/// Largest RFC 5321 path, including the angle brackets (section 4.5.3.1.3).
const MAX_PATH_BYTES: usize = 256;

/// Line length limit for a command; AUTH lines are bounded separately.
pub(crate) fn command_line_limit(command: &Command<'_>) -> usize {
    match command {
        Command::Mail(_) => MAX_MAIL_LINE_BYTES,
        Command::Rcpt(_) => MAX_RCPT_LINE_BYTES,
        // IMAP URLs with long mailbox names exceed 512 octets.
        Command::Auth(_) | Command::Burl(_) => MAX_AUTH_LINE_BYTES,
        _ => MAX_COMMAND_LINE_BYTES,
    }
}
pub(crate) const MAX_AUTH_LINE_BYTES: usize = 12 * 1024;
pub(crate) const SMTP_SASL_MECHANISMS: &[&str] = &[
    "PLAIN",
    "LOGIN",
    "SCRAM-SHA-256",
    "SCRAM-SHA-256-PLUS",
    "OAUTHBEARER",
    "XOAUTH2",
];
/// Mechanisms that need TLS channel-binding data (RFC 5802 section 6).
pub(crate) const CHANNEL_BINDING_MECHANISMS: &[&str] = &["SCRAM-SHA-256-PLUS"];

pub(crate) fn validate_sasl_mechanisms(
    configured: &[String],
    oauth_configured: bool,
) -> anyhow::Result<()> {
    if configured.is_empty() {
        anyhow::bail!("security.smtp_sasl_mechanisms must not be empty");
    }
    let mut seen = Vec::new();
    for mechanism in configured {
        let canonical = SMTP_SASL_MECHANISMS
            .iter()
            .copied()
            .find(|supported| supported.eq_ignore_ascii_case(mechanism))
            .ok_or_else(|| anyhow::anyhow!("unsupported SMTP SASL mechanism {mechanism:?}"))?;
        if seen.contains(&canonical) {
            anyhow::bail!("duplicate SMTP SASL mechanism {canonical:?}");
        }
        seen.push(canonical);
    }
    if !oauth_configured
        && seen
            .iter()
            .any(|mechanism| matches!(*mechanism, "OAUTHBEARER" | "XOAUTH2"))
    {
        anyhow::bail!("OAuth SMTP SASL mechanisms require security.oauth configuration");
    }
    Ok(())
}

/// Configured mechanisms in configuration order. Channel-binding
/// mechanisms are left out unless the session has TLS binding data.
pub(crate) fn advertised_sasl_mechanisms(
    configured: &[String],
    channel_binding_available: bool,
) -> String {
    configured
        .iter()
        .filter_map(|configured| {
            SMTP_SASL_MECHANISMS
                .iter()
                .copied()
                .find(|supported| supported.eq_ignore_ascii_case(configured))
        })
        .filter(|mechanism| {
            channel_binding_available || !CHANNEL_BINDING_MECHANISMS.contains(mechanism)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AuthArgs<'a> {
    pub(crate) mechanism: &'a str,
    pub(crate) initial_response: Option<&'a str>,
}

pub(crate) fn parse_auth_args(args: &str) -> Option<AuthArgs<'_>> {
    let mut parts = args.split_ascii_whitespace();
    let mechanism = parts.next()?;
    let initial_response = parts.next();
    if parts.next().is_some()
        || mechanism.is_empty()
        || !mechanism
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return None;
    }
    Some(AuthArgs {
        mechanism,
        initial_response,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    /// With its start, which says what follows (see [`announced_chunk`]).
    TooLong(Vec<u8>),
}

/// How much of a line that is too long is kept: more than a verb and a size.
const START_KEPT: usize = 64;

pub(crate) async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> std::io::Result<BoundedLine> {
    let mut line = Vec::new();
    let mut too_long = false;
    loop {
        let (consumed, newline) = {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                return if too_long {
                    Ok(BoundedLine::TooLong(line))
                } else if line.is_empty() {
                    Ok(BoundedLine::Eof)
                } else {
                    Ok(BoundedLine::Line(line))
                };
            }
            let consumed = available
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(available.len(), |index| index + 1);
            if !too_long {
                line.extend_from_slice(&available[..consumed]);
                if line.len() > limit {
                    too_long = true;
                    line.truncate(START_KEPT);
                }
            }
            (consumed, available[..consumed].ends_with(b"\n"))
        };
        reader.consume(consumed);
        if newline {
            return if too_long {
                Ok(BoundedLine::TooLong(line))
            } else {
                Ok(BoundedLine::Line(line))
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_are_never_logged() {
        for line in [
            "AUTH PLAIN aHVudGVyMg==",
            "AUTH aHVudGVyMg==",
            "auth\taHVudGVyMg== PLAIN",
            "AUTHPLAIN aHVudGVyMg==",
            "aHVudGVyMg==",
            " aHVudGVyMg==",
            "DATA aHVudGVyMg==",
            "NOOP aHVudGVyMg==",
            "HELP aHVudGVyMg==",
            "VRFY aHVudGVyMg==",
            "BURL aHVudGVyMg==",
        ] {
            let logged = logged_command(&parse_command(line), line);
            assert!(!logged.contains("aHVudGVyMg"), "{line}: {logged}");
        }
        for (line, expected) in [
            ("auth plain AHUAcA==", "AUTH PLAIN"),
            ("MAIL FROM:<a@example.test>", "MAIL FROM:<a@example.test>"),
            ("EHLO client.example", "EHLO client.example"),
            ("quit", "QUIT"),
            ("password", "unknown [8 bytes]"),
        ] {
            assert_eq!(logged_command(&parse_command(line), line), expected);
        }
        assert_eq!(logged_reply("334 cj1hYmM="), "334 [REDACTED]");
        assert_eq!(logged_reply("235 2.7.0 dj1hYmM="), "235 2.7.0");
        assert_eq!(logged_reply("250 2.0.0 OK"), "250 2.0.0 OK");
    }

    #[test]
    fn parses_lmtp_greeting_case_insensitively() {
        assert_eq!(
            parse_command("lHlO local.test"),
            Command::Lhlo("local.test")
        );
        assert_eq!(parse_command("LHLO"), Command::BadSyntax);
    }

    #[test]
    fn bdat_requires_a_decimal_size_and_optional_last() {
        assert_eq!(parse_command("BDAT 42 LAST"), Command::Bdat("42 LAST"));
        assert_eq!(
            parse_bdat_args("42 LAST"),
            Some(BdatArgs {
                size: 42,
                last: true
            })
        );
        assert_eq!(
            parse_bdat_args("0"),
            Some(BdatArgs {
                size: 0,
                last: false
            })
        );
        assert_eq!(parse_bdat_args("-1"), None);
        assert_eq!(parse_bdat_args("1 LAST extra"), None);
        assert_eq!(parse_command("BDAT"), Command::BadSyntax);
    }

    #[test]
    fn burl_takes_one_url_and_an_optional_last() {
        assert_eq!(
            parse_command("BURL imap://u@h/INBOX LAST"),
            Command::Burl("imap://u@h/INBOX LAST")
        );
        assert_eq!(
            parse_burl_args("imap://u@h/INBOX last"),
            Some(BurlArgs {
                url: "imap://u@h/INBOX",
                last: true
            })
        );
        assert_eq!(
            parse_burl_args("imap://u@h/INBOX"),
            Some(BurlArgs {
                url: "imap://u@h/INBOX",
                last: false
            })
        );
        assert_eq!(parse_burl_args("imap://u@h/INBOX LAST extra"), None);
        assert_eq!(parse_burl_args("imap://u@h/INBOX FIRST"), None);
        assert_eq!(parse_command("BURL"), Command::BadSyntax);
    }

    #[test]
    fn mail_from_accepts_binarymime_body_declaration() {
        let parsed = parse_mail_from_args("FROM:<sender@example.test> BODY=BINARYMIME").unwrap();
        assert_eq!(parsed.body, MailBody::BinaryMime);
    }

    #[test]
    fn mail_from_accepts_requiretls_once_without_a_value() {
        let parsed = parse_mail_from_args("FROM:<sender@example.test> REQUIRETLS").unwrap();
        assert!(parsed.require_tls);
        assert!(parse_mail_from_args("FROM:<sender@example.test> REQUIRETLS REQUIRETLS").is_err());
        assert_eq!(
            parse_mail_from_args("FROM:<sender@example.test> REQUIRETLS=yes"),
            Err(EnvelopeError::UnsupportedParameter)
        );
    }

    #[test]
    fn preflight_enforces_smtp_transaction_and_auth_states() {
        let initial = SessionContext {
            greeted: false,
            extended_smtp: false,
            encrypted: false,
            authenticated: false,
            transaction_active: false,
            recipients: 0,
        };
        assert!(preflight(&Command::Mail("FROM:<a@b>"), initial).is_some());
        assert!(preflight(&Command::Auth("PLAIN"), initial).is_some());
        assert!(preflight(&Command::StartTls, initial).is_some());

        let ready = SessionContext {
            greeted: true,
            extended_smtp: true,
            encrypted: true,
            ..initial
        };
        assert!(preflight(&Command::Auth("PLAIN"), ready).is_none());
        assert!(preflight(&Command::Data, ready).is_some());
        assert!(preflight(&Command::Mail("FROM:<a@b>"), ready).is_none());
        assert_eq!(
            preflight(
                &Command::Mail("FROM:<a@b>"),
                SessionContext {
                    transaction_active: true,
                    ..ready
                }
            ),
            Some(&b"503 5.5.1 Nested MAIL command\r\n"[..])
        );
        assert!(
            preflight(
                &Command::Auth("PLAIN"),
                SessionContext {
                    transaction_active: true,
                    ..ready
                }
            )
            .is_some()
        );
        assert!(
            preflight(
                &Command::Auth("PLAIN"),
                SessionContext {
                    authenticated: true,
                    ..ready
                }
            )
            .is_some()
        );
    }

    #[test]
    fn envelope_parser_rejects_duplicate_or_unknown_parameters() {
        assert!(parse_mail_from_args("FROM:<a@b> SIZE=1 SIZE=2").is_err());
        assert_eq!(
            parse_mail_from_args("FROM:<a@b> UNKNOWN=x"),
            Err(EnvelopeError::UnsupportedParameter)
        );
        assert_eq!(
            parse_mail_from_args("FROM:<a@b> SIZE=42 BODY=8BITMIME SMTPUTF8"),
            Ok(MailFromArgs {
                sender: Some("a@b".to_string()),
                declared_size: Some(42),
                body: MailBody::EightBitMime,
                smtp_utf8: true,
                require_tls: false,
                dsn_envelope_id: None,
                dsn_return: None,
                auth_mailbox: None,
                has_esmtp_parameters: true,
                hold: None,
                mt_priority: None,
                deliver_by: None,
            })
        );
        assert!(
            parse_rcpt_to_args("TO:<a@b> NOTIFY=SUCCESS", false)
                .unwrap()
                .dsn_notify
                .unwrap()
                .success
        );
        assert!(parse_mail_from_args("FROM:<a..b@example.test>").is_err());
        assert!(parse_mail_from_args("FROM:<a@example..test>").is_err());
        assert!(parse_mail_from_args("FROM:<ü@example.test>").is_err());
        assert!(parse_mail_from_args("FROM:<ü@example.test> SMTPUTF8").is_ok());
        assert_eq!(
            parse_mail_from_args("FROM:<user@BÜCHER.example> SMTPUTF8")
                .unwrap()
                .sender,
            Some("user@xn--bcher-kva.example".to_string())
        );
        assert_eq!(
            parse_rcpt_to_args("TO:<\"quoted local\"@[127.0.0.1]>", false)
                .unwrap()
                .recipient,
            "\"quoted local\"@[127.0.0.1]"
        );
        assert_eq!(
            parse_rcpt_to_args("TO:<\"quoted>local\"@[X-TEST:value]>", false)
                .unwrap()
                .recipient,
            "\"quoted>local\"@[x-test:value]"
        );
        assert_eq!(
            parse_rcpt_to_args("TO:<@old.example,@relay.example:user@Example.TEST>", false)
                .unwrap()
                .recipient,
            "user@example.test"
        );
        assert_eq!(
            parse_rcpt_to_args("TO:<Postmaster>", false)
                .unwrap()
                .recipient,
            "postmaster"
        );
        assert!(parse_mail_from_args("FROM:<a@example.test>SiZe=1").is_err());
        assert_eq!(
            parse_mail_from_args("FROM:<a@example.test> SiZe=42 BoDy=8bItMiMe"),
            Ok(MailFromArgs {
                sender: Some("a@example.test".to_string()),
                declared_size: Some(42),
                body: MailBody::EightBitMime,
                smtp_utf8: false,
                require_tls: false,
                dsn_envelope_id: None,
                dsn_return: None,
                auth_mailbox: None,
                has_esmtp_parameters: true,
                hold: None,
                mt_priority: None,
                deliver_by: None,
            })
        );
    }

    #[test]
    fn dsn_envelope_parameters_are_strict_and_decoded() {
        let mail = parse_mail_from_args("FROM:<sender@example.test> ENVID=job+20+2B+207 RET=HDRS")
            .unwrap();
        assert_eq!(mail.dsn_envelope_id.as_deref(), Some("job + 7"));
        assert_eq!(mail.dsn_return, Some(DsnReturn::Headers));

        let rcpt = parse_rcpt_to_args(
            "TO:<target@example.test> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;alias+40example.test",
            false,
        )
        .unwrap();
        let notify = rcpt.dsn_notify.unwrap();
        assert!(notify.success && notify.failure && !notify.delay && !notify.never);
        assert_eq!(
            rcpt.original_recipient,
            Some(("rfc822".into(), "alias@example.test".into()))
        );
        assert!(
            parse_rcpt_to_args("TO:<target@example.test> NOTIFY=NEVER,FAILURE", false).is_err()
        );
        assert!(parse_rcpt_to_args("TO:<target@example.test> NOTIFY=NEVER,NEVER", false).is_err());
        assert!(
            parse_rcpt_to_args("TO:<target@example.test> NOTIFY=NEVER", false)
                .unwrap()
                .dsn_notify
                .unwrap()
                .never
        );
        assert!(parse_mail_from_args("FROM:<sender@example.test> ENVID=bad+0Avalue").is_err());
    }

    #[test]
    fn path_limit_excludes_parameters_and_mail_rcpt_lines_are_extended() {
        let local = "l".repeat(64);
        let label = "d".repeat(60);
        let domain = format!("{label}.{label}.example.test");
        let address = format!("{local}@{domain}");
        assert!(address.len() + 2 <= 256);
        let envid = "e".repeat(100);
        let long_mail = format!("FROM:<{address}> SIZE=1000 ENVID={envid} RET=HDRS");
        assert!(long_mail.len() > 256);
        assert!(parse_mail_from_args(&long_mail).is_ok());
        let orcpt = format!("rfc822;{address}");
        let long_rcpt = format!("TO:<{address}> NOTIFY=SUCCESS,FAILURE,DELAY ORCPT={orcpt}");
        assert!(parse_rcpt_to_args(&long_rcpt, false).is_ok());

        // A syntactically valid mailbox whose path exceeds 256 octets.
        let long_domain = [label.as_str(); 4].join(".");
        assert!(rmail_common::domain::canonicalize_domain(&long_domain).is_ok());
        let overlong_path = format!("FROM:<{local}@{long_domain}>");
        assert!(parse_mail_from_args(&overlong_path).is_err());

        assert_eq!(command_line_limit(&Command::Mail("")), MAX_MAIL_LINE_BYTES);
        assert!(command_line_limit(&Command::Mail("")) >= 512 + 26 + 100 + 500);
        assert!(command_line_limit(&Command::Rcpt("")) >= 1012);
        assert_eq!(command_line_limit(&Command::Noop), 512);
    }

    #[test]
    fn mt_priority_parameter_is_strict() {
        let parsed = |value: &str| {
            parse_mail_from_args(&format!("FROM:<a@example.test> MT-PRIORITY={value}"))
                .map(|args| args.mt_priority)
        };
        assert_eq!(parsed("0"), Ok(Some(0)));
        assert_eq!(parsed("9"), Ok(Some(9)));
        assert_eq!(parsed("-9"), Ok(Some(-9)));
        assert_eq!(
            parse_mail_from_args("FROM:<a@example.test> mt-priority=3")
                .unwrap()
                .mt_priority,
            Some(3)
        );
        for invalid in ["", "-0", "+1", "10", "-10", "01", "x", "1.5"] {
            assert_eq!(parsed(invalid), Err(EnvelopeError::Syntax), "{invalid:?}");
        }
        assert_eq!(
            parse_mail_from_args("FROM:<a@example.test> MT-PRIORITY=1 MT-PRIORITY=1"),
            Err(EnvelopeError::Syntax)
        );
    }

    #[test]
    fn mixer_policy_rounds_up_to_its_three_levels() {
        let mapped = (-9..=9).map(mixer_priority).collect::<Vec<_>>();
        assert_eq!(
            mapped,
            [
                -4, -4, -4, -4, -4, -4, 0, 0, 0, 0, 4, 4, 4, 4, 4, 4, 4, 4, 4
            ]
        );
    }

    #[test]
    fn by_parameter_follows_rfc_2852_grammar() {
        let parsed = |value: &str| {
            parse_mail_from_args(&format!("FROM:<a@example.test> BY={value}"))
                .map(|args| args.deliver_by)
        };
        assert_eq!(
            parsed("120;R"),
            Ok(Some(ByRequest {
                seconds: 120,
                mode: DeliverByMode::Return,
                trace: false
            }))
        );
        assert_eq!(
            parsed("+3600;nt"),
            Ok(Some(ByRequest {
                seconds: 3600,
                mode: DeliverByMode::Notify,
                trace: true
            }))
        );
        // Zero and negative times are allowed with N only.
        assert_eq!(parsed("-30;N").unwrap().unwrap().seconds, -30);
        assert_eq!(parsed("0;N").unwrap().unwrap().seconds, 0);
        for invalid in [
            "0;R",
            "-5;R",
            "1000000000;N",
            "60",
            "60;",
            "60;X",
            "60;RTT",
            ";R",
            "--1;N",
            "+;N",
        ] {
            assert_eq!(parsed(invalid), Err(EnvelopeError::Syntax), "{invalid:?}");
        }
        assert_eq!(parsed("999999999;R").unwrap().unwrap().seconds, 999_999_999);
        assert_eq!(
            parse_mail_from_args("FROM:<a@example.test> BY=60;R BY=60;R"),
            Err(EnvelopeError::Syntax)
        );
    }

    #[test]
    fn etrn_arguments_name_a_domain_subdomains_or_queue() {
        use rmail_common::etrn::Node;
        assert_eq!(
            parse_command("etrn example.com"),
            Command::Etrn("example.com")
        );
        assert_eq!(parse_command("ETRN"), Command::BadSyntax);
        assert_eq!(
            parse_etrn_args("Example.COM"),
            Some(EtrnArgs::Node(Node::Domain("example.com".into())))
        );
        assert_eq!(
            parse_etrn_args("@example.com"),
            Some(EtrnArgs::Node(Node::Subdomains("example.com".into())))
        );
        assert_eq!(
            parse_etrn_args("#uucp"),
            Some(EtrnArgs::Queue("uucp".into()))
        );
        for invalid in [
            "@com",
            "com",
            "bad..example",
            "a b.example",
            "#",
            "#bad/queue",
            "@",
            "[192.0.2.1]",
        ] {
            assert_eq!(parse_etrn_args(invalid), None, "{invalid:?}");
        }
        let idle = SessionContext {
            greeted: false,
            extended_smtp: false,
            encrypted: false,
            authenticated: false,
            transaction_active: false,
            recipients: 0,
        };
        assert!(preflight(&Command::Etrn("example.com"), idle).is_some());
        let greeted = SessionContext {
            greeted: true,
            ..idle
        };
        assert!(preflight(&Command::Etrn("example.com"), greeted).is_none());
        assert!(
            preflight(
                &Command::Etrn("example.com"),
                SessionContext {
                    transaction_active: true,
                    ..greeted
                }
            )
            .is_some()
        );
    }

    #[test]
    fn mail_auth_parameter_is_decoded_strictly() {
        assert_eq!(
            parse_mail_from_args("FROM:<a@example.test> AUTH=<>")
                .unwrap()
                .auth_mailbox,
            Some(None)
        );
        assert_eq!(
            parse_mail_from_args("FROM:<a@example.test> AUTH=e+3Dmc2@Example.TEST")
                .unwrap()
                .auth_mailbox,
            Some(Some("e=mc2@example.test".to_string()))
        );
        assert_eq!(
            parse_mail_from_args("FROM:<a@example.test>")
                .unwrap()
                .auth_mailbox,
            None
        );
        for invalid in [
            "FROM:<a@example.test> AUTH=<> AUTH=<>",
            "FROM:<a@example.test> AUTH=",
            "FROM:<a@example.test> AUTH=bad+ZZ@example.test",
            "FROM:<a@example.test> AUTH=not-a-mailbox",
            "FROM:<a@example.test> AUTH=a=b@example.test",
        ] {
            assert_eq!(
                parse_mail_from_args(invalid),
                Err(EnvelopeError::Syntax),
                "{invalid}"
            );
        }
    }

    #[test]
    fn command_and_helo_grammar_reject_leading_space_missing_args_and_bad_domains() {
        assert_eq!(parse_command(" DATA"), Command::BadSyntax);
        assert_eq!(parse_command("VRFY"), Command::BadSyntax);
        assert_eq!(parse_command("QUITzzz"), Command::Unknown);
        assert_eq!(parse_command("HELP"), Command::Help);
        assert_eq!(parse_command("help MAIL"), Command::Help);
        assert!(valid_helo_domain("mail.example.test"));
        assert!(valid_helo_domain("[IPv6:2001:db8::1]"));
        assert!(!valid_helo_domain("-bad.example"));
        assert!(!valid_helo_domain("bad..example"));
    }

    #[test]
    fn a_refused_line_still_tells_how_much_follows() {
        for (line, announced) in [
            ("BDAT 15 LAST\r\n", Announced::Chunk(15)),
            (" bdat\t015 \0", Announced::Chunk(15)),
            ("BDAT 15\n", Announced::Chunk(15)),
            // Cut off, so there may be more digits or another verb.
            ("BDAT 15", Announced::Unknown),
            ("BDAT", Announced::Unknown),
            ("   ", Announced::Unknown),
            ("BDAT \r\n", Announced::Unknown),
            ("BDAT +15\r\n", Announced::Unknown),
            ("BDAT 99999999999999999999999\r\n", Announced::Unknown),
            ("\r\n", Announced::Nothing),
            ("DATA 15\r\n", Announced::Nothing),
            ("BDATA 15\r\n", Announced::Nothing),
            ("xxxxxxxx", Announced::Nothing),
        ] {
            assert_eq!(announced_chunk(line.as_bytes()), announced, "{line:?}");
        }
    }

    #[tokio::test]
    async fn only_the_start_of_an_overlong_line_is_kept() {
        let input = format!("BDAT 15{}\r\n", " ".repeat(20_000));
        let mut reader = tokio::io::BufReader::new(input.as_bytes());
        let read = read_bounded_line(&mut reader, 16).await.unwrap();
        assert_eq!(
            read,
            BoundedLine::TooLong(input.as_bytes()[..START_KEPT].to_vec())
        );
    }

    #[tokio::test]
    async fn bounded_reader_drains_an_overlong_line_and_preserves_the_next_command() {
        let input = format!("{}\r\nNOOP\r\n", "x".repeat(32));
        let mut reader = tokio::io::BufReader::new(input.as_bytes());
        assert_eq!(
            read_bounded_line(&mut reader, 16).await.unwrap(),
            BoundedLine::TooLong(format!("{}\r\n", "x".repeat(32)).into_bytes())
        );
        assert_eq!(
            read_bounded_line(&mut reader, 16).await.unwrap(),
            BoundedLine::Line(b"NOOP\r\n".to_vec())
        );
    }

    #[test]
    fn sasl_capabilities_are_validated_and_follow_configuration_order() {
        let configured = vec!["SCRAM-SHA-256".to_string(), "PLAIN".to_string()];
        validate_sasl_mechanisms(&configured, false).unwrap();
        assert_eq!(
            advertised_sasl_mechanisms(&configured, false),
            "SCRAM-SHA-256 PLAIN"
        );
        let with_plus = vec![
            "SCRAM-SHA-256-PLUS".to_string(),
            "scram-sha-256".to_string(),
        ];
        validate_sasl_mechanisms(&with_plus, false).unwrap();
        assert_eq!(
            advertised_sasl_mechanisms(&with_plus, true),
            "SCRAM-SHA-256-PLUS SCRAM-SHA-256"
        );
        assert_eq!(
            advertised_sasl_mechanisms(&with_plus, false),
            "SCRAM-SHA-256"
        );
        assert!(validate_sasl_mechanisms(&["XOAUTH2".to_string()], false).is_err());
        assert!(validate_sasl_mechanisms(&["XOAUTH2".to_string()], true).is_ok());
        assert!(
            validate_sasl_mechanisms(&["PLAIN".to_string(), "plain".to_string()], false).is_err()
        );
    }
}
