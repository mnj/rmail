use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct QueueControl {
    #[serde(default = "new_message_tracking_id")]
    pub tracking_id: String,
    pub attempts: u32,
    pub priority: i32,
    pub next_try: Option<i64>,
    pub last_error: Option<String>,
    #[serde(default)]
    pub last_smtp_code: Option<u16>,
    #[serde(default)]
    pub last_enhanced_status: Option<String>,
    #[serde(default)]
    pub delay_notification_sent: bool,
    /// The RFC 2852 BY;N deadline passed and the delay DSN went out.
    #[serde(default)]
    pub deliver_by_notified: bool,
    pub created_at: i64,
    /// When an administrator last put the message back in the queue, which
    /// starts its time to live again.
    #[serde(default)]
    pub requeued_at: Option<i64>,
    /// Whom the outbound worker gave the message to itself, when the address
    /// stands for several mailboxes of this server and others still wait.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filed_for: Vec<String>,
}

impl QueueControl {
    pub fn new(priority: i32) -> Self {
        Self::new_with_tracking_id(priority, new_message_tracking_id())
    }

    pub fn new_with_tracking_id(priority: i32, tracking_id: String) -> Self {
        QueueControl {
            tracking_id,
            priority,
            ..Self::default_with_timestamp(unix_now())
        }
    }

    pub fn default_with_timestamp(ts: i64) -> Self {
        QueueControl {
            tracking_id: new_message_tracking_id(),
            attempts: 0,
            priority: 0,
            next_try: None,
            last_error: None,
            last_smtp_code: None,
            last_enhanced_status: None,
            delay_notification_sent: false,
            deliver_by_notified: false,
            created_at: ts,
            requeued_at: None,
            filed_for: Vec::new(),
        }
    }

    /// Start of the message's time to live in the queue.
    pub fn queued_since(&self) -> i64 {
        self.requeued_at.unwrap_or(self.created_at)
    }

    /// Try the message again as if it had just been queued. Its arrival time
    /// is kept for reports; without a new time to live, a message that
    /// already expired would fail for good on the next attempt.
    pub fn requeue(&mut self) {
        self.attempts = 0;
        self.next_try = None;
        self.delay_notification_sent = false;
        self.requeued_at = Some(unix_now());
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn new_message_tracking_id() -> String {
    crate::tracking::new_tracking_id("message")
}

pub fn control_path_for_eml(eml_path: &Path) -> PathBuf {
    let parent = eml_path.parent().unwrap_or_else(|| Path::new("."));
    let fname = eml_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("message.eml");
    parent.join(format!("{}.json", fname))
}

/// Queue a message with default options, so without a signature.
///
/// Simple outbound queue: writes email files into <mail_root>/outbound/maildrop/queue with an atomic tmp->final move.
/// This is intentionally minimal — a more complete MTA would implement retry/backoff, SMTP delivery workers, and per-domain queuing.
pub fn queue_outbound(
    maildir_root: &Path,
    recipient: &str,
    data: &[u8],
    envelope_from: Option<&str>,
) -> anyhow::Result<PathBuf> {
    queue_outbound_with_options(
        maildir_root,
        recipient,
        data,
        envelope_from,
        QueueOptions::default(),
    )
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueueOptions {
    pub require_tls: bool,
    pub tracking_id: Option<String>,
    pub dsn: DsnOptions,
    /// RFC 6710 MT-PRIORITY as accepted (-9..=9). It orders the queue and
    /// is relayed to next hops that advertise the extension.
    pub mt_priority: Option<i8>,
    /// RFC 2852 DELIVERBY deadline.
    pub deliver_by: Option<DeliverBy>,
    /// The envelope sender was not authenticated (mail that arrived on the
    /// inbound service and is forwarded). A report about this message returns
    /// only its headers, whatever RET asked for: the sender may be forged, and
    /// the body would reach someone who never sent it.
    pub unverified_sender: bool,
    /// Whose DKIM keys sign the message. Neither its text nor its envelope
    /// says who wrote it, so whoever queues it has to; nothing said means no
    /// signature. Reports this server writes ([`queue_generated`]) are signed
    /// for their From domain instead.
    pub sign_as: Option<SignAs>,
}

/// The domain a message is signed for: this server answers for it coming from
/// there. Only for a sender who signed in, a program of this server, or mail
/// that arrived with a proof ([`AuthenticationResults::prove_sender`]). Make
/// it from the sender as given, never from an address rewritten for
/// forwarding.
///
/// [`AuthenticationResults::prove_sender`]: crate::mail_auth::AuthenticationResults::prove_sender
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignAs {
    pub(crate) domain: String,
    /// It was written elsewhere and goes on as it came.
    pub(crate) as_it_came: bool,
}

impl SignAs {
    /// For mail submitted here by the owner of `sender`. None for the null
    /// sender.
    pub fn own(sender: &str) -> Option<Self> {
        let (_, domain) = sender.rsplit_once('@')?;
        Some(Self {
            domain: crate::domain::canonicalize_domain(domain).ok()?,
            as_it_came: false,
        })
    }

    /// For mail from another server that proved to be from `sender`'s domain.
    pub fn proved(sender: &str) -> Option<Self> {
        Some(Self {
            as_it_came: true,
            ..Self::own(sender)?
        })
    }
}

/// Whether a report about a message that failed carries the whole message or
/// only its headers ([`crate::trace_headers::returned_headers`]). RET=HDRS
/// asks for headers. A message from an unauthenticated sender gets headers
/// regardless, because the report goes to an address anyone could have
/// written into MAIL FROM, and so does one sent with REQUIRETLS, to expose as
/// little as possible.
pub fn failure_returns_content(
    unverified_sender: bool,
    require_tls: bool,
    dsn: &DsnOptions,
) -> bool {
    !unverified_sender && !require_tls && dsn.return_content != Some(DsnReturn::Headers)
}

/// The smallest BY time accepted with the R (return) mode, advertised as
/// the DELIVERBY min-by-time. A delivery attempt, including DNS, MTA-STS
/// and TLS set-up, needs some time; shorter deadlines could not be met.
pub const DELIVERBY_MIN_SECONDS: i64 = 60;

/// RFC 2852 DELIVERBY: when a message has to be delivered and what happens
/// when that time passes before it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliverBy {
    /// Unix time of the deadline.
    pub deadline: i64,
    pub mode: DeliverByMode,
    /// The `T` modifier: relays report each hand-off with a relayed DSN.
    pub trace: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliverByMode {
    /// `R`: give up and return a failure DSN (5.4.7) at the deadline.
    Return,
    /// `N`: send a delay DSN (4.4.7) at the deadline and keep trying.
    Notify,
}

impl DeliverBy {
    /// The by-mode and trace flag as sent in `BY=<time>;<mode>`.
    pub fn mode_text(&self) -> &'static str {
        match (self.mode, self.trace) {
            (DeliverByMode::Return, false) => "R",
            (DeliverByMode::Return, true) => "RT",
            (DeliverByMode::Notify, false) => "N",
            (DeliverByMode::Notify, true) => "NT",
        }
    }

    /// Spool form: `<deadline>;<mode>`.
    pub fn encode(&self) -> String {
        format!("{};{}", self.deadline, self.mode_text())
    }

    pub fn decode(value: &str) -> anyhow::Result<Self> {
        let (deadline, mode) = value
            .trim()
            .split_once(';')
            .context("invalid DELIVERBY queue metadata")?;
        let deadline = deadline
            .parse()
            .context("invalid DELIVERBY deadline in queue metadata")?;
        let (mode, trace) = match mode {
            "R" => (DeliverByMode::Return, false),
            "RT" => (DeliverByMode::Return, true),
            "N" => (DeliverByMode::Notify, false),
            "NT" => (DeliverByMode::Notify, true),
            _ => anyhow::bail!("invalid DELIVERBY mode in queue metadata"),
        };
        Ok(Self {
            deadline,
            mode,
            trace,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsnReturn {
    Full,
    Headers,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DsnNotify {
    pub success: bool,
    pub failure: bool,
    pub delay: bool,
    pub never: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DsnOptions {
    /// Decoded RFC 3461 ENVID xtext value.
    pub envelope_id: Option<String>,
    pub return_content: Option<DsnReturn>,
    pub notify: Option<DsnNotify>,
    /// `(address-type, decoded generic-address)` from ORCPT.
    pub original_recipient: Option<(String, String)>,
}

pub fn encode_xtext(value: &str) -> anyhow::Result<String> {
    if value.is_empty() || value.len() > 500 {
        anyhow::bail!("DSN xtext value must contain 1-500 UTF-8 bytes");
    }
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if (33..=126).contains(&byte) && byte != b'+' && byte != b'=' {
            encoded.push(byte as char);
        } else {
            use std::fmt::Write as _;
            write!(&mut encoded, "+{byte:02X}").expect("writing to String cannot fail");
        }
    }
    Ok(encoded)
}

pub fn decode_xtext(value: &str) -> anyhow::Result<String> {
    if value.is_empty() || value.len() > 1500 || !value.is_ascii() {
        anyhow::bail!("invalid DSN xtext length or encoding");
    }
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                let hex = bytes
                    .get(index + 1..index + 3)
                    .context("truncated DSN xtext escape")?;
                let hex = std::str::from_utf8(hex)?;
                let byte = u8::from_str_radix(hex, 16).context("invalid DSN xtext escape")?;
                if byte == 0 || byte == b'\r' || byte == b'\n' {
                    anyhow::bail!("DSN xtext contains a prohibited control byte");
                }
                decoded.push(byte);
                index += 3;
            }
            byte if (33..=126).contains(&byte) && byte != b'=' => {
                decoded.push(byte);
                index += 1;
            }
            _ => anyhow::bail!("invalid unescaped byte in DSN xtext"),
        }
    }
    String::from_utf8(decoded).context("DSN xtext is not valid UTF-8")
}

/// A Message-ID for a message this server writes itself.
pub fn new_message_id(host: &str) -> String {
    format!("<{:032x}@{host}>", rand::random::<u128>())
}

/// Move a message and its control record, both complete and synced, from
/// `tmp` to `queue`. `between` runs between the two steps, for tests.
///
/// A worker that starts between them takes the message for one whose producer
/// was killed, and does the last step itself. The message is queued then, and
/// may even be delivered already: reporting an error would make the client
/// send it a second time.
#[doc(hidden)]
pub fn publish(tmp_path: &Path, final_path: &Path, between: impl FnOnce()) -> anyhow::Result<()> {
    let (tmp_json, final_json) = (
        control_path_for_eml(tmp_path),
        control_path_for_eml(final_path),
    );
    fs::rename(&tmp_json, &final_json)?;
    between();
    match fs::rename(tmp_path, final_path) {
        Ok(()) => Ok(()),
        // Nothing but that worker takes messages out of `tmp`.
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && matches!(tmp_path.try_exists(), Ok(false)) =>
        {
            Ok(())
        }
        Err(error) => {
            let _ = fs::rename(&final_json, &tmp_json);
            Err(error).context("publishing queued message")
        }
    }
}

pub fn queue_outbound_with_options(
    maildir_root: &Path,
    recipient: &str,
    data: &[u8],
    envelope_from: Option<&str>,
    options: QueueOptions,
) -> anyhow::Result<PathBuf> {
    let origin = Origin {
        envelope_from,
        own_report: false,
        sign: crate::mail_auth::sign_outbound,
    };
    enqueue(maildir_root, recipient, data, options, origin)
}

/// Queue a report that this server wrote. It gets a null envelope sender, so
/// that it can never bounce, and is signed for the domain in its From header;
/// if that fails nothing is queued. Never pass a message, or a From address,
/// that came from anyone else: this would sign it.
pub fn queue_generated(
    maildir_root: &Path,
    recipient: &str,
    data: &[u8],
    options: QueueOptions,
) -> anyhow::Result<PathBuf> {
    let origin = Origin::own_report(|data, _| crate::mail_auth::sign_generated(data));
    enqueue(maildir_root, recipient, data, options, origin)
}

type Sign = for<'a> fn(&'a [u8], Option<&SignAs>) -> anyhow::Result<Cow<'a, [u8]>>;

/// Whom a queued message is from.
struct Origin<'a> {
    envelope_from: Option<&'a str>,
    /// This server wrote it. The queue entry says so, as neither the text nor
    /// the lack of a sender proves it.
    own_report: bool,
    sign: Sign,
}

impl Origin<'_> {
    fn own_report(sign: Sign) -> Self {
        Self {
            envelope_from: None,
            own_report: true,
            sign,
        }
    }
}

/// Like [`queue_generated`], for a bounce: it goes out unsigned when signing
/// fails. It is written once, and without it nobody would hear of the
/// message it is about.
pub fn queue_bounce(
    maildir_root: &Path,
    recipient: &str,
    data: &[u8],
    options: QueueOptions,
) -> anyhow::Result<PathBuf> {
    let origin = Origin::own_report(|data, _| {
        Ok(
            crate::mail_auth::sign_generated(data).unwrap_or_else(|error| {
                crate::structured_log!(
                    "error", "outbound", "bounce_signing_failed",
                    { "error": format!("{error:#}") }
                );
                Cow::Borrowed(data)
            }),
        )
    });
    enqueue(maildir_root, recipient, data, options, origin)
}

fn enqueue(
    maildir_root: &Path,
    recipient: &str,
    data: &[u8],
    options: QueueOptions,
    origin: Origin<'_>,
) -> anyhow::Result<PathBuf> {
    let recipient = crate::domain::canonicalize_mailbox_address(recipient)?;
    let envelope_from = origin
        .envelope_from
        .map(crate::domain::canonicalize_mailbox_address)
        .transpose()?;
    if recipient.contains(['\r', '\n'])
        || envelope_from
            .as_deref()
            .is_some_and(|sender| sender.contains(['\r', '\n']))
    {
        anyhow::bail!("envelope addresses must not contain line breaks");
    }
    let data = (origin.sign)(data, options.sign_as.as_ref())?;
    let outbound_dir = maildir_root.join("outbound").join("maildrop");
    let tmp_dir = outbound_dir.join("tmp");
    let queue_dir = outbound_dir.join("queue");
    fs::create_dir_all(&tmp_dir)?;
    fs::create_dir_all(&queue_dir)?;

    // sanitize recipient for filename (keeps only alnum and replaces others with underscore)
    let safe: String = recipient
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let pid = std::process::id();
    let rand: u64 = rand::random();
    let filename = format!("{}.{}.{}.{}.eml", now, pid, rand, safe);
    let tmp_path = tmp_dir.join(&filename);
    let final_path = queue_dir.join(&filename);
    let mut f = File::create(&tmp_path)?;

    // Persist envelope metadata as an internal header so the outbound worker can reconstruct the SMTP envelope.
    // These headers are a spool format, not RFC 5322 headers, and are stripped by the delivery worker.
    if let Some(env) = envelope_from.as_deref() {
        write!(f, "X-RMail-Envelope-From: {env}\r\n")?;
    }
    if options.require_tls {
        write!(f, "X-RMail-Require-TLS: yes\r\n")?;
    }
    if origin.own_report {
        write!(f, "X-RMail-Own-Report: yes\r\n")?;
    }
    if options.unverified_sender {
        write!(f, "X-RMail-Unverified-Sender: yes\r\n")?;
    }
    if let Some(envelope_id) = options.dsn.envelope_id.as_deref() {
        writeln!(
            f,
            "X-RMail-DSN-Envelope-ID: {}\r",
            encode_xtext(envelope_id)?
        )?;
    }
    if let Some(return_content) = options.dsn.return_content {
        writeln!(
            f,
            "X-RMail-DSN-Return: {}\r",
            if return_content == DsnReturn::Full {
                "FULL"
            } else {
                "HDRS"
            }
        )?;
    }
    if let Some(notify) = options.dsn.notify.as_ref() {
        let requested = notify.success || notify.failure || notify.delay;
        if notify.never == requested {
            anyhow::bail!("DSN NOTIFY must be NEVER or one or more notification conditions");
        }
        let value = if notify.never {
            "NEVER".to_string()
        } else {
            [
                (notify.success, "SUCCESS"),
                (notify.failure, "FAILURE"),
                (notify.delay, "DELAY"),
            ]
            .into_iter()
            .filter_map(|(enabled, name)| enabled.then_some(name))
            .collect::<Vec<_>>()
            .join(",")
        };
        writeln!(f, "X-RMail-DSN-Notify: {value}\r")?;
    }
    if let Some(priority) = options.mt_priority {
        if !(-9..=9).contains(&priority) {
            anyhow::bail!("MT-PRIORITY must be between -9 and 9");
        }
        write!(f, "X-RMail-MT-Priority: {priority}\r\n")?;
    }
    if let Some(deliver_by) = options.deliver_by.as_ref() {
        write!(f, "X-RMail-Deliver-By: {}\r\n", deliver_by.encode())?;
    }
    if let Some((address_type, address)) = options.dsn.original_recipient.as_ref() {
        if address_type.is_empty()
            || !address_type
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            anyhow::bail!("invalid DSN original-recipient address type");
        }
        writeln!(
            f,
            "X-RMail-DSN-Original-Recipient: {};{}\r",
            address_type,
            encode_xtext(address)?
        )?;
    }
    write!(f, "X-RMail-Envelope-To: {recipient}\r\n\r\n")?;

    // write the original message bytes unchanged
    f.write_all(&data)?;
    // ensure data is flushed to disk before moving
    f.sync_all()?;

    // Write and sync the sidecar before publishing the message. The message rename is the
    // commit marker: a queue reader never sees an `.eml` without its control record.
    // Higher MT-PRIORITY values are claimed first (the queue orders by
    // `priority`, highest first).
    let control = QueueControl::new_with_tracking_id(
        options.mt_priority.map_or(0, i32::from),
        options.tracking_id.unwrap_or_else(new_message_tracking_id),
    );
    let control_json = serde_json::to_string(&control)?;
    let tmp_json = control_path_for_eml(&tmp_path);
    let mut control_file = File::create(&tmp_json)?;
    control_file.write_all(control_json.as_bytes())?;
    control_file.sync_all()?;

    publish(&tmp_path, &final_path, || {})?;
    // Persist directory entries as well as file contents before acknowledging the queue write.
    File::open(&queue_dir)?.sync_all()?;
    Ok(final_path)
}

#[cfg(test)]
mod tests {
    use super::{
        DeliverBy, DeliverByMode, DsnNotify, DsnOptions, DsnReturn, QueueControl, QueueOptions,
        SignAs, control_path_for_eml, decode_xtext, encode_xtext, queue_outbound,
        queue_outbound_with_options,
    };
    use std::path::Path;

    #[test]
    fn control_sidecar_uses_eml_json_suffix() {
        let path = Path::new("/tmp/message.eml");
        assert_eq!(
            control_path_for_eml(path),
            Path::new("/tmp/message.eml.json")
        );
    }

    #[test]
    fn sidecars_from_versions_with_an_attempt_limit_still_load() {
        let mut control: QueueControl = serde_json::from_str(
            r#"{"tracking_id":"message-1","attempts":4,"max_attempts":5,"priority":2,
                "next_try":1700000900,"last_error":"450 later","created_at":1700000000}"#,
        )
        .unwrap();
        assert_eq!((control.attempts, control.priority), (4, 2));
        assert_eq!(control.queued_since(), 1_700_000_000);

        control.delay_notification_sent = true;
        control.requeue();
        assert_eq!((control.attempts, control.next_try), (0, None));
        assert!(!control.delay_notification_sent);
        assert_eq!(control.created_at, 1_700_000_000);
        assert!(control.queued_since() > 1_700_000_000);
    }

    #[test]
    fn queue_metadata_canonicalizes_idn_envelope_domains() {
        let temp = tempfile::tempdir().unwrap();
        let queued = queue_outbound(
            temp.path(),
            "to@BÜCHER.example",
            b"Subject: test\r\n\r\nbody\r\n",
            Some("from@BÜCHER.example"),
        )
        .unwrap();
        let data = std::fs::read_to_string(queued).unwrap();
        assert!(data.starts_with(
            "X-RMail-Envelope-From: from@xn--bcher-kva.example\r\nX-RMail-Envelope-To: to@xn--bcher-kva.example\r\n\r\n"
        ));
        assert!(data.contains("X-RMail-Envelope-From: from@xn--bcher-kva.example"));
        assert!(data.contains("X-RMail-Envelope-To: to@xn--bcher-kva.example"));
    }

    #[test]
    fn requiretls_is_persisted_in_private_queue_metadata() {
        let temp = tempfile::tempdir().unwrap();
        let queued = queue_outbound_with_options(
            temp.path(),
            "to@example.test",
            b"Subject: secure\r\n\r\nbody\r\n",
            Some("from@example.test"),
            QueueOptions {
                require_tls: true,
                ..QueueOptions::default()
            },
        )
        .unwrap();
        let data = std::fs::read_to_string(queued).unwrap();
        assert!(data.starts_with(
            "X-RMail-Envelope-From: from@example.test\r\nX-RMail-Require-TLS: yes\r\nX-RMail-Envelope-To: to@example.test\r\n\r\n"
        ));
    }

    #[test]
    fn dsn_xtext_round_trips_and_rejects_injection() {
        let encoded = encode_xtext("id + equals= space").unwrap();
        assert_eq!(encoded, "id+20+2B+20equals+3D+20space");
        assert_eq!(decode_xtext(&encoded).unwrap(), "id + equals= space");
        assert!(decode_xtext("bad+0Avalue").is_err());
        assert!(decode_xtext("bad raw space").is_err());
        assert!(decode_xtext("truncated+").is_err());
    }

    #[test]
    fn dsn_preferences_are_private_spool_metadata() {
        let temp = tempfile::tempdir().unwrap();
        let queued = queue_outbound_with_options(
            temp.path(),
            "to@example.test",
            b"Subject: DSN\r\n\r\nbody\r\n",
            Some("from@example.test"),
            QueueOptions {
                require_tls: false,
                unverified_sender: false,
                tracking_id: None,
                dsn: DsnOptions {
                    envelope_id: Some("job + 7".into()),
                    return_content: Some(DsnReturn::Headers),
                    notify: Some(DsnNotify {
                        success: true,
                        failure: true,
                        delay: false,
                        never: false,
                    }),
                    original_recipient: Some(("rfc822".into(), "alias@example.test".into())),
                },
                ..QueueOptions::default()
            },
        )
        .unwrap();
        let data = std::fs::read_to_string(queued).unwrap();
        assert!(data.contains("X-RMail-DSN-Envelope-ID: job+20+2B+207\r\n"));
        assert!(data.contains("X-RMail-DSN-Return: HDRS\r\n"));
        assert!(data.contains("X-RMail-DSN-Notify: SUCCESS,FAILURE\r\n"));
        assert!(data.contains("X-RMail-DSN-Original-Recipient: rfc822;alias@example.test\r\n"));
    }

    #[test]
    fn priority_and_deadline_are_spooled_and_order_the_queue() {
        let temp = tempfile::tempdir().unwrap();
        let deliver_by = DeliverBy {
            deadline: 1_700_000_000,
            mode: DeliverByMode::Notify,
            trace: true,
        };
        let queued = queue_outbound_with_options(
            temp.path(),
            "to@example.test",
            b"Subject: urgent\r\n\r\nbody\r\n",
            Some("from@example.test"),
            QueueOptions {
                mt_priority: Some(4),
                deliver_by: Some(deliver_by),
                ..QueueOptions::default()
            },
        )
        .unwrap();
        let data = std::fs::read_to_string(&queued).unwrap();
        assert!(data.contains("X-RMail-MT-Priority: 4\r\n"));
        assert!(data.contains("X-RMail-Deliver-By: 1700000000;NT\r\n"));
        let control: QueueControl =
            serde_json::from_str(&std::fs::read_to_string(control_path_for_eml(&queued)).unwrap())
                .unwrap();
        assert_eq!(control.priority, 4);
        assert!(!control.deliver_by_notified);
        assert_eq!(DeliverBy::decode("1700000000;NT").unwrap(), deliver_by);
        assert!(DeliverBy::decode("1700000000;X").is_err());
        assert!(DeliverBy::decode("soon;R").is_err());
        assert!(
            queue_outbound_with_options(
                temp.path(),
                "to@example.test",
                b"Subject: x\r\n\r\nbody\r\n",
                None,
                QueueOptions {
                    mt_priority: Some(10),
                    ..QueueOptions::default()
                },
            )
            .is_err()
        );
    }

    #[test]
    fn null_sender_mail_is_signed_only_when_this_server_wrote_it() {
        // Signing keys are looked up in one database per process. Other tests
        // use other domains, which have no key here.
        static KEYS: std::sync::LazyLock<tempfile::TempDir> =
            std::sync::LazyLock::new(|| tempfile::tempdir().unwrap());
        let db = KEYS.path().join("rmail.db");
        crate::db::init_db(&db).unwrap();
        crate::dkim::add_key(
            &db,
            "generated.test",
            "s1",
            crate::dkim::Algorithm::Ed25519,
            None,
        )
        .unwrap();
        crate::dkim::use_database(&db);

        let temp = tempfile::tempdir().unwrap();
        let message = b"From: MAILER-DAEMON@mail.generated.test\r\n\r\nbody\r\n";
        let options = QueueOptions::default;
        let report =
            super::queue_generated(temp.path(), "a@example.test", message, options()).unwrap();
        let report = std::fs::read_to_string(report).unwrap();
        assert!(report.contains("d=generated.test"), "{report}");
        assert!(!report.contains("X-RMail-Envelope-From"), "{report}");
        assert!(report.contains("X-RMail-Own-Report: yes\r\n"), "{report}");

        // A client that sends with MAIL FROM:<> chose the From header itself.
        let submitted =
            queue_outbound_with_options(temp.path(), "a@example.test", message, None, options())
                .unwrap();
        let submitted = std::fs::read_to_string(submitted).unwrap();
        assert!(!submitted.contains("DKIM-Signature"), "{submitted}");
        assert!(!submitted.contains("X-RMail-Own-Report"), "{submitted}");

        // Nor does an address in the domain say that it is from there.
        let sender = Some("a@generated.test");
        for (sign_as, signed) in [(None, false), (SignAs::own("a@generated.test"), true)] {
            let options = QueueOptions {
                sign_as,
                ..QueueOptions::default()
            };
            let queued = queue_outbound_with_options(
                temp.path(),
                "a@example.test",
                message,
                sender,
                options,
            );
            let queued = std::fs::read_to_string(queued.unwrap()).unwrap();
            assert_eq!(queued.contains("d=generated.test"), signed, "{queued}");
        }

        // A key that cannot be used costs a bounce its signature, no more.
        let bounce = super::queue_bounce(temp.path(), "a@example.test", message, options());
        let bounce = std::fs::read_to_string(bounce.unwrap()).unwrap();
        assert!(bounce.contains("d=generated.test"), "{bounce}");
        assert!(bounce.contains("X-RMail-Own-Report: yes\r\n"), "{bounce}");
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute("UPDATE dkim_keys SET private_key = 'damaged'", [])
            .unwrap();
        assert!(super::queue_generated(temp.path(), "a@example.test", message, options()).is_err());
        let bounce = super::queue_bounce(temp.path(), "a@example.test", message, options());
        let bounce = std::fs::read_to_string(bounce.unwrap()).unwrap();
        assert!(bounce.ends_with(std::str::from_utf8(message).unwrap()));
        assert!(!bounce.contains("DKIM-Signature"), "{bounce}");
    }

    /// The addresses of a message say nothing about who wrote it.
    #[test]
    fn nothing_is_signed_unless_the_caller_says_for_whom() {
        assert_eq!(SignAs::own(""), None);
        assert_eq!(SignAs::proved("nobody"), None);
        assert_eq!(SignAs::own("a@"), None);
        let own = SignAs::own("a@B\u{dc}CHER.example").unwrap();
        assert_eq!(
            (&*own.domain, own.as_it_came),
            ("xn--bcher-kva.example", false)
        );
        assert!(SignAs::proved("a@b.test").unwrap().as_it_came);
        assert_eq!(QueueOptions::default().sign_as, None);
    }

    #[test]
    fn queue_marks_mail_from_an_unverified_sender() {
        let td = tempfile::tempdir().unwrap();
        let queued = super::queue_outbound_with_options(
            td.path(),
            "to@example.test",
            b"Subject: test\r\n\r\nbody\r\n",
            Some("from@example.test"),
            QueueOptions {
                unverified_sender: true,
                ..QueueOptions::default()
            },
        )
        .unwrap();
        let data = std::fs::read_to_string(queued).unwrap();
        assert!(data.starts_with(
            "X-RMail-Envelope-From: from@example.test\r\nX-RMail-Unverified-Sender: yes\r\nX-RMail-Envelope-To: to@example.test\r\n\r\n"
        ));
    }
}
