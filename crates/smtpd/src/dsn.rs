//! Delivery status notifications from the receiving side (RFC 3461): success
//! of a local delivery, and recipients an accepted message did not reach.

use rmail_common::tracking::new_tracking_id;

/// Queue a success DSN to the original sender when the recipient asked for
/// one. Returns its queue file.
pub(crate) fn queue_local_success_notification(
    mail_root: &std::path::Path,
    original_sender: &str,
    final_recipient: &str,
    dsn: &rmail_common::outbound::DsnOptions,
    options: rmail_common::outbound::QueueOptions,
) -> anyhow::Result<Option<std::path::PathBuf>> {
    let requested = dsn
        .notify
        .as_ref()
        .is_some_and(|notify| notify.success && !notify.never);
    if !requested {
        return Ok(None);
    }
    let boundary = new_tracking_id("dsn");
    let date = chrono::Utc::now().to_rfc2822();
    let envelope_id = dsn
        .envelope_id
        .as_deref()
        .map(|value| format!("Original-Envelope-Id: {}\r\n", dsn_header_value(value)))
        .unwrap_or_default();
    let original_recipient = dsn
        .original_recipient
        .as_ref()
        .map(|(address_type, address)| {
            format!(
                "Original-Recipient: {}; {}\r\n",
                dsn_header_value(address_type),
                dsn_header_value(address)
            )
        })
        .unwrap_or_default();
    let sender = dsn_header_value(original_sender);
    let recipient = dsn_header_value(final_recipient);
    // RFC 3464 §2.2.2: the reporting MTA's own name.
    let reporting_mta = dsn_header_value(crate::server_hostname());
    let notification = format!(
        "From: Mail Delivery Subsystem <MAILER-DAEMON@{reporting_mta}>\r\n\
         To: <{sender}>\r\n\
         Subject: Delivery Status Notification (Success)\r\n\
         Date: {date}\r\n\
         Auto-Submitted: auto-replied\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/report; report-type=delivery-status; boundary=\"{boundary}\"\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         Delivery to <{recipient}> was successful.\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: message/delivery-status\r\n\
         \r\n\
         Reporting-MTA: dns; {reporting_mta}\r\n\
         {envelope_id}\
         Arrival-Date: {date}\r\n\
         \r\n\
         {original_recipient}\
         Final-Recipient: rfc822; {recipient}\r\n\
         Action: delivered\r\n\
         Status: 2.0.0\r\n\
         \r\n\
         --{boundary}--\r\n"
    );
    rmail_common::outbound::queue_generated(
        mail_root,
        original_sender,
        notification.as_bytes(),
        options,
    )
    .map(Some)
}

/// A recipient the message did not reach although it was accepted.
pub(crate) struct FailedRecipient {
    /// The address the sender used, not what an alias expands to.
    pub address: String,
    /// The reply the client would have got, for example `452 4.2.2 Mailbox
    /// storage limit exceeded`. `None` when the address stands for several
    /// people and some of them got the message.
    pub status: Option<&'static str>,
    pub dsn: rmail_common::outbound::DsnOptions,
}

/// Queue one failure report about `failed` to the envelope sender, with the
/// null reverse-path so it can never bounce itself. Recipients the sender
/// wants no failure reports about are left out; `None` when none remain, or
/// else the queue file.
pub(crate) fn queue_failure_notification(
    mail_root: &std::path::Path,
    original_sender: &str,
    failed: &[FailedRecipient],
    message: &[u8],
    headers_only: bool,
    options: rmail_common::outbound::QueueOptions,
) -> anyhow::Result<Option<std::path::PathBuf>> {
    let failed: Vec<&FailedRecipient> = failed
        .iter()
        .filter(|recipient| {
            recipient
                .dsn
                .notify
                .as_ref()
                .is_none_or(|notify| notify.failure && !notify.never)
        })
        .collect();
    if failed.is_empty() {
        return Ok(None);
    }
    let boundary = new_tracking_id("dsn");
    let date = chrono::Utc::now().to_rfc2822();
    let sender = dsn_header_value(original_sender);
    let reporting_mta = dsn_header_value(crate::server_hostname());
    let message_id = rmail_common::outbound::new_message_id(&reporting_mta);
    let envelope_id = failed[0]
        .dsn
        .envelope_id
        .as_deref()
        .map(|value| format!("Original-Envelope-Id: {}\r\n", dsn_header_value(value)))
        .unwrap_or_default();
    let mut summary = String::new();
    let mut fields = String::new();
    let (subject, intro) = if failed.iter().any(|recipient| recipient.status.is_some()) {
        (
            "Undelivered mail returned to sender",
            "Your message could not be delivered to these recipients, and will not\r\n\
             be tried again. Any others received it.\r\n",
        )
    } else {
        (
            "Mail not delivered to everyone",
            "Your message was delivered, but not to everyone these addresses stand\r\n\
             for. It will not be tried again.\r\n",
        )
    };
    for recipient in failed {
        let address = dsn_header_value(&recipient.address);
        // "452 4.2.2 text". The enhanced code becomes permanent: nobody will
        // try again.
        let reply = recipient
            .status
            .unwrap_or("550 5.0.0 Not delivered to everyone this address stands for");
        let mut parts = reply.splitn(3, ' ');
        let _ = parts.next();
        let code = parts.next().unwrap_or("5.0.0");
        let code = format!("5{}", &code[1..]);
        let text = parts.next().unwrap_or("Delivery failed");
        summary.push_str(&format!("  <{address}>: {text}\r\n"));
        fields.push_str("\r\n");
        if let Some((address_type, original)) = &recipient.dsn.original_recipient {
            fields.push_str(&format!(
                "Original-Recipient: {}; {}\r\n",
                dsn_header_value(address_type),
                dsn_header_value(original)
            ));
        }
        fields.push_str(&format!(
            "Final-Recipient: rfc822; {address}\r\n\
             Action: failed\r\n\
             Status: {code}\r\n"
        ));
        if let Some(status) = recipient.status {
            fields.push_str(&format!("Diagnostic-Code: smtp; {status}\r\n"));
        }
    }
    // Returned content has to be fit to send as well.
    let returned = if headers_only {
        rmail_common::trace_headers::returned_headers(message)
    } else {
        message
    };
    let returned = rmail_common::relay_form::for_next_hop(returned, true);
    let returned_type = if headers_only {
        "text/rfc822-headers"
    } else {
        "message/rfc822"
    };
    let mut notification = format!(
        "From: Mail Delivery Subsystem <MAILER-DAEMON@{reporting_mta}>\r\n\
         To: <{sender}>\r\n\
         Subject: {subject}\r\n\
         Date: {date}\r\n\
         Message-ID: {message_id}\r\n\
         Auto-Submitted: auto-replied\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/report; report-type=delivery-status; boundary=\"{boundary}\"\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         {intro}\
         \r\n\
         {summary}\
         \r\n\
         --{boundary}\r\n\
         Content-Type: message/delivery-status\r\n\
         \r\n\
         Reporting-MTA: dns; {reporting_mta}\r\n\
         {envelope_id}\
         Arrival-Date: {date}\r\n\
         {fields}\
         \r\n\
         --{boundary}\r\n\
         Content-Type: {returned_type}\r\n\
         \r\n"
    )
    .into_bytes();
    notification.extend_from_slice(&returned);
    if !notification.ends_with(b"\r\n") {
        notification.extend_from_slice(b"\r\n");
    }
    notification.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    rmail_common::outbound::queue_bounce(mail_root, original_sender, &notification, options)
        .map(Some)
}

pub(crate) fn dsn_header_value(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character == '\r' || character == '\n' || character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(900)
        .collect::<String>()
        .trim()
        .to_string()
}
