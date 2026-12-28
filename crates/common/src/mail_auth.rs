use anyhow::{Context, Result, anyhow, bail};
use mail_auth::dmarc::{Dmarc, Policy, verify::DmarcParameters};
use mail_auth::spf::verify::SpfParameters;
use mail_auth::{AuthenticatedMessage, DkimResult, DmarcResult, MessageAuthenticator, SpfResult};
use once_cell::sync::OnceCell;
use std::borrow::Cow;
use std::collections::HashSet;
use std::net::IpAddr;

use crate::outbound::SignAs;

mod signatures;

use signatures::Signatures;

static AUTHENTICATOR: OnceCell<MessageAuthenticator> = OnceCell::new();

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AuthenticationResults {
    pub dkim: Option<String>,
    pub spf: Option<String>,
    pub dmarc: Option<String>,
    pub arc: Option<String>,
    pub header_from: Option<String>,
    /// Every DKIM signature with its own result.
    pub dkim_signatures: Vec<DkimSignatureResult>,
    /// The policy the From domain publishes, whatever the result.
    pub dmarc_policy: Option<String>,
    /// DMARC did not pass, the policy asks for action, and a DNS lookup that
    /// could have made it pass failed: the answer may differ on a retry.
    pub dmarc_undecided: bool,
    /// The From domain the DMARC result is about.
    pub dmarc_from: Option<String>,
    /// The DMARC policy domain, when it asks for reports (rua or ruf).
    pub dmarc_domain: Option<String>,
    /// What was not checked because the message has too much of it, in words
    /// for the log.
    pub signature_limits: Vec<String>,
    /// Set when the policy's `fo` tag asks for a failure report (RFC 6591).
    pub failure_report: Option<FailureReportRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimSignatureResult {
    pub result: String,
    pub domain: String,
    pub selector: String,
    /// The message is as the domain signed it, in all that a reader goes by,
    /// and the domain stands by its signatures; see [`Signatures::proves`].
    pub proves: bool,
}

/// See [`AuthenticationResults::unproved_author`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnprovedAuthor {
    pub domain: String,
    /// A DNS failure may have hidden what would have shown it.
    pub undecided: bool,
}

/// A domain, and the hosted ones it is in.
struct Near<'a> {
    domain: String,
    hosted: Vec<&'a str>,
}

impl<'a> Near<'a> {
    fn to(domain: String, hosted: &'a [String]) -> Self {
        let hosted = hosted.iter().map(String::as_str);
        let hosted = hosted.filter(|top| is_in(&domain, top)).collect();
        Self { domain, hosted }
    }

    /// The same organisation, for certain.
    fn is_with(&self, other: &str) -> bool {
        same_or_subdomain(&self.domain, other) || self.hosted.iter().any(|top| is_in(other, top))
    }

    /// The same organisation, as far as the names tell.
    fn may_be_with(&self, other: &str) -> bool {
        self.is_with(other) || same_organization(&self.domain, other)
    }
}

/// How much of the evaluation the receiving service can vouch for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticationScope {
    /// The peer sent the message to this server itself.
    Direct,
    /// Another server of the same site took it in and handed it over (LMTP).
    /// SPF tests the address of the sender's server, which is not the peer.
    HandedOver,
}

impl AuthenticationResults {
    /// The domain of the envelope sender says the message is not from it, so
    /// the address is probably a bystander's. SPF fails for forwarded mail as
    /// well; a DMARC pass (by DKIM) then vouches for the sender, but only
    /// for one in the From domain. The envelope sender of a message that
    /// passes for some other domain may still be anyone.
    pub fn disowns_sender(&self, mail_from: &str) -> bool {
        match self.dmarc.as_deref() {
            Some("reject" | "quarantine") => true,
            Some("pass") if self.spf.as_deref() == Some("fail") => {
                let sender = mail_from.rsplit_once('@').map_or("", |(_, domain)| domain);
                !self
                    .dmarc_from
                    .as_deref()
                    .is_some_and(|from| same_or_subdomain(sender, from))
            }
            _ => self.spf.as_deref() == Some("fail"),
        }
    }

    /// Whether these results prove that a message comes from the domain of its
    /// envelope sender, so that this server may sign it for that domain: a
    /// signature of that very domain says so and covers what this server's
    /// would. SPF does not count. It is about the server that handed the
    /// message over, which may have it from anybody.
    pub fn prove_sender(&self, mail_from: &str) -> bool {
        let domain = mail_from.rsplit_once('@').map_or("", |(_, domain)| domain);
        let Ok(domain) = crate::domain::canonicalize_domain(domain) else {
            return false;
        };
        self.dkim_signatures.iter().any(|signature| {
            signature.result == "pass"
                && signature.proves
                && crate::domain::canonicalize_domain(&signature.domain)
                    .is_ok_and(|signer| signer == domain)
        })
    }

    /// An author domain of `data` that `envelope`, the domain it would be sent
    /// on with, is aligned with, although nothing showed on arrival that the
    /// message is from there. What shows it is a signature aligned with the
    /// author, or SPF for a `sender` aligned with them whose server handed the
    /// message over itself.
    ///
    /// `hosted` are the domains of this server: two domains below one of those
    /// are the same organisation for certain. Others that look like it count
    /// against the message, not for it.
    pub fn unproved_author(
        &self,
        envelope: &str,
        sender: &str,
        data: &[u8],
        scope: AuthenticationScope,
        hosted: &[String],
    ) -> Option<UnprovedAuthor> {
        let (local, sender) = sender.rsplit_once('@').unwrap_or_default();
        let by_spf = scope == AuthenticationScope::Direct
            && !crate::srs::is_srs(local)
            && !crate::trace_headers::was_forwarded(data);
        let domains = |result: &str| {
            let signers = self.dkim_signatures.iter();
            let signers = signers
                .filter(|signature| signature.result == result)
                .map(|signature| signature.domain.as_str());
            let sender = (by_spf && self.spf.as_deref() == Some(result)).then_some(sender);
            signers
                .chain(sender)
                .filter_map(|domain| crate::domain::canonicalize_domain(domain).ok())
                .map(|domain| Near::to(domain, hosted))
                .collect::<Vec<_>>()
        };
        let (proofs, unanswered) = (domains("pass"), domains("temperror"));
        let envelope = Near::to(envelope.to_lowercase(), hosted);
        let mut undecided = None;
        // There may be tens of thousands. One without a proof is enough, and
        // none is left out.
        for author in Authors::of(AuthenticatedMessage::parse(data).as_ref(), data).each_domain() {
            if !envelope.may_be_with(&author) || proofs.iter().any(|proof| proof.is_with(&author)) {
                continue;
            }
            let open = self.spf.is_none() || unanswered.iter().any(|one| one.may_be_with(&author));
            if !open {
                return Some(UnprovedAuthor {
                    domain: author,
                    undecided: false,
                });
            }
            undecided.get_or_insert(author);
        }
        undecided.map(|domain| UnprovedAuthor {
            domain,
            undecided: true,
        })
    }

    /// The `Authentication-Results` header (RFC 8601) for these results.
    /// Everything the sender controls is reduced to characters that cannot
    /// end a value, so it cannot add a result of its own.
    pub fn header(
        &self,
        authserv_id: &str,
        scope: AuthenticationScope,
        mail_from: Option<&str>,
        helo: Option<&str>,
    ) -> String {
        /// A message can carry any number of signatures.
        const MAX_SIGNATURES: usize = 10;
        let direct = scope == AuthenticationScope::Direct;
        let mut results = Vec::new();
        for signature in self.dkim_signatures.iter().take(MAX_SIGNATURES) {
            results.push(format!(
                "dkim={} header.d={} header.s={}",
                signature.result,
                header_value(&signature.domain),
                header_value(&signature.selector)
            ));
        }
        if self.dkim_signatures.is_empty() {
            results.push("dkim=none".to_string());
        }
        if direct {
            let spf = self.spf.as_deref().unwrap_or("none");
            results.push(match mail_from.filter(|sender| !sender.is_empty()) {
                Some(sender) => format!("spf={spf} smtp.mailfrom={}", header_value(sender)),
                None => format!("spf={spf} smtp.helo={}", header_value(helo.unwrap_or(""))),
            });
        }
        let dmarc = self.dmarc.as_deref().unwrap_or("none");
        // Handed over, a failure may only mean that SPF could not be tested.
        if direct || matches!(dmarc, "pass" | "permerror") {
            let from = self
                .dmarc_from
                .as_deref()
                .or_else(|| Some(self.header_from.as_deref()?.rsplit_once('@')?.1))
                .map(|domain| format!(" header.from={}", header_value(domain)))
                .unwrap_or_default();
            results.push(match (dmarc, self.dmarc_policy.as_deref()) {
                ("pass" | "temperror" | "permerror", _) => format!("dmarc={dmarc}{from}"),
                (_, Some(policy)) => format!("dmarc=fail (p={policy}){from}"),
                (_, None) => format!("dmarc=none{from}"),
            });
        }
        if let Some(arc) = self.arc.as_deref().filter(|arc| *arc != "none") {
            results.push(format!("arc={arc}"));
        }
        format!(
            "Authentication-Results: {authserv_id};\r\n\t{}\r\n",
            results.join(";\r\n\t")
        )
    }
}

/// `value` as an unquoted RFC 8601 pvalue.
fn header_value(value: &str) -> String {
    let value: String = value
        .chars()
        .take(255)
        .map(|c| match c {
            '(' | ')' | '<' | '>' | ',' | ';' | ':' | '\\' | '"' | '[' | ']' | '?' => '_',
            c if c.is_ascii_graphic() => c,
            _ => '_',
        })
        .collect();
    if value.is_empty() {
        "unknown".to_string()
    } else {
        value
    }
}

/// A DMARC failure report the policy domain asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureReportRequest {
    pub domain: String,
    /// `mailto:` destinations with their size limits (0 for none), before the
    /// external-destination check.
    pub recipients: Vec<(String, usize)>,
    pub dkim_aligned: bool,
    pub spf_aligned: bool,
}

pub(crate) fn authenticator() -> Result<&'static MessageAuthenticator> {
    AUTHENTICATOR.get_or_try_init(|| {
        let (config, options) = mail_auth::hickory_resolver::system_conf::read_system_conf()
            .context("loading the system DNS configuration")?;
        Ok(MessageAuthenticator(crate::dns::resolver(config, options)?))
    })
}

/// Confirm that the configured asynchronous DNS resolver can complete a lookup.
pub async fn dns_health_check() -> Result<()> {
    let started = std::time::Instant::now();
    let result = authenticator()?.resolver().lookup_ip("localhost.").await;
    crate::metrics::observe_dns_duration(started.elapsed());
    result.context("resolving the DNS health-check name")?;
    Ok(())
}

/// Resolve `name` to its A/AAAA addresses with the shared resolver. NXDOMAIN
/// and other failures are errors.
pub async fn lookup_ip_addrs(name: &str) -> Result<Vec<IpAddr>> {
    let name = if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    };
    let started = std::time::Instant::now();
    let result = authenticator()?.resolver().lookup_ip(name).await;
    crate::metrics::observe_dns_duration(started.elapsed());
    Ok(crate::dns::checked(result)?.iter().collect())
}

/// Return true when a message has at least one RFC 5322 From mailbox and all
/// that a reader may see are among the addresses the authenticated submitter
/// may send as (their own and their aliases).
pub fn submission_from_matches(data: &[u8], allowed: &[String]) -> bool {
    let allowed: HashSet<String> = allowed
        .iter()
        .filter_map(|address| canonical(address))
        .collect();
    let Authors { all, .. } = Authors::of(AuthenticatedMessage::parse(data).as_ref(), data);
    // A parser that cannot read the local part gives the domain alone. That
    // is nobody else if another one read all of the address.
    let nobody_else = |author: &str| {
        author.starts_with('@')
            && all
                .iter()
                .any(|other| !other.starts_with('@') && other.ends_with(author))
    };
    !all.is_empty()
        && all.iter().all(|author| {
            canonical(author).is_some_and(|author| allowed.contains(&author)) || nobody_else(author)
        })
}

/// Whether a message says it is from [`crate::compose::UNKNOWN_SENDER`]: a draft
/// whose author has not chosen yet who it is from.
pub fn names_unknown_sender(data: &[u8]) -> bool {
    let Authors { all, .. } = Authors::of(AuthenticatedMessage::parse(data).as_ref(), data);
    all.iter()
        .any(|author| author.eq_ignore_ascii_case(crate::compose::UNKNOWN_SENDER))
}

/// Who a message says it is from.
///
/// Parsers differ on malformed headers: on where the header ends, on what is
/// still the name `From`, and on what is an address. None of them decides
/// alone, so that every author a reader may see is checked.
#[derive(Debug, Default)]
struct Authors {
    /// The one this server's readers show.
    shown: Option<String>,
    /// Everyone found by any parser, `shown` first. The same address can be
    /// there more than once.
    all: Vec<String>,
    /// There is a `From` with an `@` in it, which readers show as it is.
    at_sign: bool,
}

impl Authors {
    fn of(message: Option<&AuthenticatedMessage<'_>>, data: &[u8]) -> Self {
        let mut all = Vec::new();
        let mut at_sign = false;
        for value in crate::trace_headers::from_values(data) {
            let text = crate::mime::unfolded(&String::from_utf8_lossy(value));
            all.extend(listed(&crate::mime_section::unfold(value)));
            let decoded = crate::mime::decode_addresses(&text);
            at_sign |= text.contains('@') || decoded.contains('@');
            all.extend(listed(decoded.as_bytes()));
            all.extend(
                crate::jmap::address::parse(&text)
                    .into_iter()
                    .map(|address| address.email)
                    .filter(|email| email.contains('@')),
            );
            // Some readers take what is in brackets at the end, quoted or not.
            all.extend(bracketed(&text).and_then(plain_address));
            all.extend(bracketed(&decoded).and_then(plain_address));
            let field = [b"From:", value, b"\r\n\r\n"].concat();
            all.extend(AuthenticatedMessage::parse(&field).map_or_else(Vec::new, |m| m.from));
        }
        let seen = message.map_or(&[][..], |message| &message.from);
        all.extend(seen.iter().cloned());
        for author in &mut all {
            if let Some(plain) = plain_address(author) {
                *author = plain;
            }
        }
        let shown = crate::mime_section::header_bytes(data, "From").and_then(|value| {
            let text = crate::mime::unfolded(&String::from_utf8_lossy(&value));
            let decoded = crate::mime::decode_addresses(&text);
            listed(&value)
                .next()
                .or_else(|| listed(decoded.as_bytes()).next())
        });
        let shown = shown.or_else(|| all.first().cloned());
        if let Some(shown) = &shown {
            all.insert(0, shown.clone());
        }
        Self {
            shown,
            all,
            at_sign,
        }
    }

    /// Their domains, each once, as DNS has them; no more than `max`.
    fn domains(&self, max: usize) -> Vec<String> {
        self.each_domain().take(max).collect()
    }

    fn each_domain(&self) -> impl Iterator<Item = String> {
        let mut known = HashSet::new();
        // Addresses with nothing between them are one to a parser, not to a
        // person.
        let parts = self.all.iter().flat_map(|author| {
            let words = author.split_whitespace().map(Cow::from);
            words.chain([Cow::from(author.replace(char::is_whitespace, ""))])
        });
        parts.filter_map(move |author| {
            let (_, domain) = author.rsplit_once('@')?;
            let domain = domain.replace(|c: char| c.is_control() || "<>\"".contains(c), "");
            let domain = domain.trim_matches(|c: char| ".,:;()\\".contains(c));
            let domain = crate::domain::canonicalize_domain(domain)
                .unwrap_or_else(|_| domain.to_lowercase());
            (!domain.is_empty() && known.insert(domain.clone())).then_some(domain)
        })
    }
}

/// The addresses in an unfolded address list; words that are none are left
/// out.
fn listed(value: &[u8]) -> impl Iterator<Item = String> {
    crate::address_list::parse(value)
        .into_iter()
        .filter_map(|entry| match entry {
            crate::address_list::Entry::Mailbox(mailbox) if !mailbox.host.is_empty() => {
                Some(mailbox.address())
            }
            _ => None,
        })
}

fn bracketed(text: &str) -> Option<&str> {
    Some(text.trim().strip_suffix('>')?.rsplit_once('<')?.1)
}

/// `address` in lower case and without quotes around its local part, if it
/// is one.
fn plain_address(address: &str) -> Option<String> {
    let (local, domain) = address.rsplit_once('@')?;
    let local = local
        .strip_prefix('"')
        .and_then(|local| local.strip_suffix('"'))
        .unwrap_or(local);
    Some(format!("{local}@{domain}").to_lowercase())
}

/// The one form of an address, to compare it with another.
fn canonical(address: &str) -> Option<String> {
    crate::domain::canonicalize_mailbox_address(&plain_address(address)?).ok()
}

/// Verify DKIM, ARC, SPF and DMARC using the system's asynchronous DNS resolver.
///
/// The message is borrowed throughout verification; callers do not need to clone
/// its body or move the work onto a blocking thread.
pub async fn analyze_message(
    data: &[u8],
    peer_ip: Option<IpAddr>,
    helo_domain: Option<&str>,
    host_domain: &str,
    mail_from: Option<&str>,
) -> Result<AuthenticationResults> {
    analyze_with(
        authenticator()?,
        data,
        peer_ip,
        helo_domain,
        host_domain,
        mail_from,
    )
    .await
}

async fn analyze_with(
    resolver: &MessageAuthenticator,
    data: &[u8],
    peer_ip: Option<IpAddr>,
    helo_domain: Option<&str>,
    host_domain: &str,
    mail_from: Option<&str>,
) -> Result<AuthenticationResults> {
    let message = signatures::parse(data)
        .ok_or_else(|| anyhow!("message does not contain valid RFC 5322 headers"))?;

    let authors = Authors::of(Some(&message), data);
    let domains = authors.domains(MAX_AUTHOR_DOMAINS + 1);
    let started = std::time::Instant::now();
    let signatures = Signatures::read(resolver, data, message, &domains).await;
    crate::metrics::observe_dns_duration(started.elapsed());
    let dkim_output = signatures.dkim(resolver).await;
    let arc_output = signatures.arc(resolver).await;
    let dkim = aggregate_dkim(&dkim_output);
    let arc = dkim_result_name(arc_output.result());

    let helo_domain = helo_domain
        .filter(|value| !value.is_empty())
        .unwrap_or("unknown");
    let sender = mail_from.filter(|value| !value.is_empty()).unwrap_or("");
    let spf_output = if let Some(peer_ip) = peer_ip {
        let started = std::time::Instant::now();
        let output = resolver
            .verify_spf(SpfParameters::verify_mail_from(
                peer_ip,
                helo_domain,
                host_domain,
                sender,
            ))
            .await;
        crate::metrics::observe_dns_duration(started.elapsed());
        output
    } else {
        mail_auth::SpfOutput::new(
            sender
                .rsplit_once('@')
                .map_or(helo_domain, |(_, domain)| domain)
                .to_string(),
        )
    };
    let spf = Some(spf_result_name(spf_output.result()).to_string());

    let envelope_domain = sender
        .rsplit_once('@')
        .map_or(helo_domain, |(_, domain)| domain);
    let started = std::time::Instant::now();
    // DMARC is about one author domain. A From field may name several, and
    // the reader sees all of them as the author, so each one is evaluated
    // and the message gets the strictest result (RFC 9989 section 11.5).
    let mut strictest: Option<((&'static str, bool), mail_auth::DmarcOutput)> = None;
    // One domain (or none) is what the message itself is evaluated for.
    let evaluated = domains.len().clamp(1, MAX_AUTHOR_DOMAINS);
    for index in 0..evaluated {
        let from = domains.get(index).map(|domain| format!("author@{domain}"));
        let author = AuthenticatedMessage {
            from: from.into_iter().collect(),
            ..Default::default()
        };
        let output = resolver
            .verify_dmarc(DmarcParameters {
                message: &author,
                dkim_output: &dkim_output,
                dkim2_output: None,
                rfc5321_mail_from_domain: envelope_domain,
                spf_output: &spf_output,
            })
            .await;
        // A lookup that failed only matters if its result could have aligned.
        let from_domain = output.domain();
        let lookup_failed = (spf_output.result() == SpfResult::TempError
            && may_align(envelope_domain, from_domain))
            || dkim_output.iter().any(|output| {
                matches!(output.result(), DkimResult::TempError(_))
                    && output
                        .signature()
                        .is_none_or(|signature| may_align(&signature.d, from_domain))
            });
        let result = dmarc_disposition(&output, lookup_failed);
        if strictest
            .as_ref()
            .is_none_or(|(found, _)| strictness(result) > strictness(*found))
        {
            strictest = Some((result, output));
        }
    }
    let (mut result, dmarc_output) = strictest.unwrap_or_default();
    crate::metrics::observe_dns_duration(started.elapsed());
    // Domains left out might have failed, and so might the one of an address
    // that people can read and no parser can.
    let unread = domains.is_empty() && authors.at_sign;
    if (unread || domains.len() > evaluated)
        && strictness(result) < strictness(("quarantine", false))
    {
        result = ("quarantine", false);
    }
    // DMARC is about messages with one From field (RFC 7489 section 6.6.1).
    // With more there is no telling which author a reader shows, so none of
    // them passes. SMTP refuses such mail; LMTP files it as junk.
    if crate::trace_headers::from_count(data) > 1
        && strictness(result) < strictness(("permerror", false))
    {
        result = ("permerror", false);
    }
    let (disposition, dmarc_undecided) = result;
    let dmarc = Some(disposition.to_string());
    let dmarc_from = Some(dmarc_output.domain())
        .filter(|domain| !domain.is_empty())
        .map(str::to_ascii_lowercase);
    let dmarc_policy = dmarc_output
        .dmarc_record()
        .is_some()
        .then(|| policy_name(dmarc_output.policy()).to_string());
    let dkim_signatures = dkim_output
        .iter()
        .filter_map(|output| {
            let signature = output.signature()?;
            Some(DkimSignatureResult {
                result: dkim_result_name(output.result())?,
                domain: signature.d.clone(),
                selector: signature.s.clone(),
                proves: signatures.proves(data, signature),
            })
        })
        .collect();
    let dmarc_domain = dmarc_output
        .requested_reports()
        .then(|| dmarc_output.domain().to_ascii_lowercase());
    let failure_report = dmarc_output
        .failure_report()
        .and(dmarc_output.dmarc_record())
        .map(|record| FailureReportRequest {
            domain: dmarc_output.domain().to_ascii_lowercase(),
            recipients: record
                .ruf()
                .iter()
                .filter_map(|uri| {
                    uri.uri()
                        .strip_prefix("mailto:")
                        .map(|address| (address.to_string(), uri.max_size()))
                })
                .collect(),
            dkim_aligned: dmarc_output.dkim_result() == &DmarcResult::Pass,
            spf_aligned: dmarc_output.spf_result() == &DmarcResult::Pass,
        });

    Ok(AuthenticationResults {
        dkim,
        spf,
        dmarc,
        arc,
        header_from: authors.shown,
        dkim_signatures,
        signature_limits: signatures.limits.clone(),
        dmarc_policy,
        dmarc_undecided,
        dmarc_from,
        dmarc_domain,
        failure_report,
    })
}

fn aggregate_dkim(outputs: &[mail_auth::DkimOutput<'_>]) -> Option<String> {
    if outputs.is_empty() {
        return Some("none".to_string());
    }
    if outputs
        .iter()
        .any(|output| output.result() == &DkimResult::Pass)
    {
        return Some("pass".to_string());
    }
    let result = outputs
        .iter()
        .map(|output| output.result())
        .find(|result| matches!(result, DkimResult::TempError(_)))
        .unwrap_or_else(|| outputs[0].result());
    dkim_result_name(result)
}

fn dkim_result_name(result: &DkimResult) -> Option<String> {
    Some(
        match result {
            DkimResult::Pass => "pass",
            DkimResult::Fail(_) => "fail",
            DkimResult::PermError(_) => "permerror",
            DkimResult::TempError(_) => "temperror",
            DkimResult::Neutral(_) => "neutral",
            DkimResult::None => "none",
        }
        .to_string(),
    )
}

fn spf_result_name(result: SpfResult) -> &'static str {
    match result {
        SpfResult::Pass => "pass",
        SpfResult::Fail => "fail",
        SpfResult::SoftFail => "softfail",
        SpfResult::Neutral => "neutral",
        SpfResult::TempError => "temperror",
        SpfResult::PermError => "permerror",
        SpfResult::None => "none",
    }
}

/// From domains evaluated for one message; each costs DNS lookups.
const MAX_AUTHOR_DOMAINS: usize = 4;

/// Order of DMARC results when a message has several author domains. A pass
/// for one of them says nothing about the others.
fn strictness((disposition, undecided): (&str, bool)) -> u8 {
    match (disposition, undecided) {
        ("reject", _) => 6,
        (_, true) => 5,
        ("quarantine", _) => 4,
        ("temperror", _) => 3,
        ("permerror", _) => 2,
        ("pass", _) => 0,
        _ => 1,
    }
}

/// The DMARC result, and whether it is undecided: `lookup_failed` says that
/// an SPF or DKIM result that could have aligned was lost to a DNS failure.
/// The verifier leaves such a mechanism out as if it had not been there, so
/// without this a passing message would be judged by the domain's policy.
fn dmarc_disposition(output: &mail_auth::DmarcOutput, lookup_failed: bool) -> (&'static str, bool) {
    let results = [output.dkim_result(), output.spf_result()];
    if results.contains(&&DmarcResult::Pass) {
        return ("pass", false);
    }
    // The policy record itself: could not be looked up, or cannot be read.
    if results
        .iter()
        .any(|result| matches!(result, DmarcResult::TempError(_)))
    {
        return ("temperror", false);
    }
    if results
        .iter()
        .any(|result| matches!(result, DmarcResult::PermError(_)))
    {
        return ("permerror", false);
    }
    match output.policy() {
        Policy::Reject | Policy::Quarantine if lookup_failed => ("temperror", true),
        policy => (policy_name(policy), false),
    }
}

fn policy_name(policy: Policy) -> &'static str {
    match policy {
        Policy::Reject => "reject",
        Policy::Quarantine => "quarantine",
        Policy::None | Policy::Unspecified => "none",
    }
}

/// One of the domains is the other, or lies below it.
fn same_or_subdomain(a: &str, b: &str) -> bool {
    let labels = |domain: &str| {
        domain
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .rsplit('.')
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let (a, b) = (labels(a), labels(b));
    a.len().min(b.len()) > 1 && a.iter().zip(&b).all(|(a, b)| a == b)
}

/// Whether two domains could be in relaxed alignment. Without a public
/// suffix list this only compares the last two labels, which also matches
/// strangers under `co.uk`; the cost is a retry instead of a refusal.
fn may_align(domain: &str, from_domain: &str) -> bool {
    let organization = |domain: &str| {
        domain
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .rsplit('.')
            .take(2)
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    organization(domain) == organization(from_domain)
}

/// `domain` is `top` or below it.
fn is_in(domain: &str, top: &str) -> bool {
    domain.len() >= top.len() && same_or_subdomain(domain, top)
}

/// Whether two domains belong to one organisation as far as their names tell:
/// one is in the other, or the last two labels are the same, or the last three
/// where the second one is a registry's, as in `co.uk`.
pub fn same_organization(a: &str, b: &str) -> bool {
    const REGISTRIES: [&str; 12] = [
        "ac", "co", "com", "edu", "go", "gob", "gov", "gv", "ne", "net", "or", "org",
    ];
    let organization = |domain: &str| {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let labels: Vec<&str> = domain.rsplit('.').collect();
        let registry = labels.len() > 1
            && labels[0].len() == 2
            && (REGISTRIES.contains(&labels[1])
                || (labels[0] == "uk" && ["ltd", "me", "plc", "sch"].contains(&labels[1])));
        let taken = labels.iter().take(if registry { 3 } else { 2 });
        taken.map(|label| label.to_string()).collect::<Vec<_>>()
    };
    let same = organization(a) == organization(b) && a.trim_end_matches('.').contains('.');
    same || same_or_subdomain(a, b)
}

/// Parse the DMARC record and return its aggregate-report mailboxes.
pub async fn get_dmarc_rua(domain: &str) -> Result<Vec<String>> {
    let domain = crate::domain::canonicalize_domain(domain)?;
    let started = std::time::Instant::now();
    let record = authenticator()?
        .txt_lookup::<Dmarc>(format!("_dmarc.{domain}"), None::<&NoResolverCache>)
        .await;
    crate::metrics::observe_dns_duration(started.elapsed());
    let Ok(record) = record else {
        return Ok(Vec::new());
    };
    let addresses = record
        .rua()
        .iter()
        .filter_map(|uri| uri.uri.strip_prefix("mailto:"))
        .map(str::to_string)
        .collect::<Vec<_>>();
    Ok(authorized_report_destinations(&domain, addresses).await)
}

/// RFC 7489 section 7.1: report addresses outside the policy domain's
/// organization are used only when that domain publishes
/// `<policy domain>._report._dmarc.<destination domain>` with `v=DMARC1`.
pub async fn authorized_report_destinations(
    policy_domain: &str,
    addresses: Vec<String>,
) -> Vec<String> {
    let mut authorized = Vec::new();
    for address in addresses.into_iter().take(10) {
        let Some((_, destination)) = address.rsplit_once('@') else {
            continue;
        };
        let destination = destination.to_ascii_lowercase();
        let policy = policy_domain.to_ascii_lowercase();
        // Same organization, approximated without a public suffix list: one
        // domain is the other or a subdomain of it.
        let related = destination == policy
            || destination.ends_with(&format!(".{policy}"))
            || policy.ends_with(&format!(".{destination}"));
        if related || external_destination_allows(&policy, &destination).await {
            authorized.push(address);
        }
    }
    authorized
}

async fn external_destination_allows(policy_domain: &str, destination: &str) -> bool {
    let Ok(resolver) = authenticator() else {
        return false;
    };
    let name = format!("{policy_domain}._report._dmarc.{destination}.");
    let started = std::time::Instant::now();
    let lookup = resolver.resolver().txt_lookup(name).await;
    crate::metrics::observe_dns_duration(started.elapsed());
    lookup.is_ok_and(|lookup| {
        lookup.answers().iter().any(|record| {
            let mail_auth::hickory_resolver::proto::rr::RData::TXT(txt) = &record.data else {
                return false;
            };
            let text = txt
                .txt_data
                .iter()
                .flat_map(|part| part.iter().copied())
                .map(char::from)
                .collect::<String>();
            text.split(';')
                .next()
                .is_some_and(|version| version.trim().eq_ignore_ascii_case("v=DMARC1"))
        })
    })
}

/// Retrieve the published DMARC policy for a domain, if one exists.
pub async fn get_dmarc_policy(domain: &str) -> Result<Option<String>> {
    let domain = crate::domain::canonicalize_domain(domain)?;
    let started = std::time::Instant::now();
    let record = authenticator()?
        .txt_lookup::<Dmarc>(format!("_dmarc.{domain}"), None::<&NoResolverCache>)
        .await;
    crate::metrics::observe_dns_duration(started.elapsed());
    Ok(record.ok().map(|record| record.p.to_string()))
}

// The resolver API needs a concrete cache type even when no cache is supplied.
type NoResolverCache = mail_auth::common::cache::NoCache<Box<str>, mail_auth::Txt>;

/// Add a DKIM signature from every key stored for the domain that whoever
/// queues the message answers for (see `crate::dkim`). Without one, a
/// registered key database, or keys for the domain, the message is left
/// unsigned; a failing key stops it from entering the queue.
pub fn sign_outbound<'a>(data: &'a [u8], sign_as: Option<&SignAs>) -> Result<Cow<'a, [u8]>> {
    let (Some(sign_as), Some(db_path)) = (sign_as, crate::dkim::database()) else {
        return Ok(Cow::Borrowed(data));
    };
    sign_mail(&db_path, data, &sign_as.domain, sign_as.as_it_came)
}

/// Sign a message this server wrote itself and sends with a null envelope
/// sender: a bounce or a report. There is no envelope domain to go by, so the
/// domain in its From header says which keys to use.
///
/// Only for messages whose From header this server chose. Anything else goes
/// through [`sign_outbound`], or a client could have mail signed for any
/// domain hosted here.
pub(crate) fn sign_generated(data: &[u8]) -> Result<Cow<'_, [u8]>> {
    match crate::dkim::database() {
        Some(db_path) => sign_generated_with_keys(&db_path, data),
        None => Ok(Cow::Borrowed(data)),
    }
}

fn sign_generated_with_keys<'a>(
    db_path: &std::path::Path,
    data: &'a [u8],
) -> Result<Cow<'a, [u8]>> {
    let from = AuthenticatedMessage::parse(data)
        .map(|message| message.from)
        .unwrap_or_default();
    let [from] = from.as_slice() else {
        bail!("a generated message must have exactly one From address");
    };
    let Some((_, mut domain)) = from.rsplit_once('@') else {
        return Ok(Cow::Borrowed(data));
    };
    // The address is at the server's host name (mail.example.com), while
    // keys are usually kept for the mail domain (example.com). A signature
    // by a parent domain is aligned under DMARC's relaxed mode.
    loop {
        let signed = sign_with_keys(db_path, data, domain)?;
        if matches!(signed, Cow::Owned(_)) {
            return Ok(signed);
        }
        match domain.split_once('.') {
            Some((_, parent)) if parent.contains('.') => domain = parent,
            _ => return Ok(signed),
        }
    }
}

/// A message as `domain` would send it, signed with the domain's keys the
/// way outbound mail is. The flag says whether there was a key to sign with.
pub fn test_message(
    db_path: &std::path::Path,
    domain: &str,
    host: &str,
) -> Result<(Vec<u8>, bool)> {
    let domain = crate::domain::canonicalize_domain(domain)?;
    let message = format!(
        "From: Postmaster <postmaster@{domain}>\r\n\
         To: postmaster@{domain}\r\n\
         Subject: rMail authentication test\r\n\
         Date: {date}\r\n\
         Message-ID: <auth-test-{id:016x}@{host}>\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         This message was generated to check how mail from {domain} authenticates.\r\n",
        date = chrono::Utc::now().to_rfc2822(),
        id = rand::random::<u64>(),
    );
    let signed = sign_with_keys(db_path, message.as_bytes(), &domain)?;
    let was_signed = matches!(signed, Cow::Owned(_));
    Ok((signed.into_owned(), was_signed))
}

/// What a receiving server would conclude about mail from `domain` sent by
/// this server from `peer_ip`: sign a test message, then verify it against
/// live DNS exactly as inbound mail is verified. Nothing is sent. Without a
/// `peer_ip` SPF is not evaluated (and reads `none`).
pub async fn self_test(
    db_path: &std::path::Path,
    domain: &str,
    peer_ip: Option<IpAddr>,
    host: &str,
) -> Result<(AuthenticationResults, bool)> {
    let (message, signed) = test_message(db_path, domain, host)?;
    let sender = format!("postmaster@{}", domain.to_ascii_lowercase());
    let results = analyze_message(&message, peer_ip, Some(host), host, Some(&sender)).await?;
    Ok((results, signed))
}

fn sign_with_keys<'a>(
    db_path: &std::path::Path,
    data: &'a [u8],
    sender_domain: &str,
) -> Result<Cow<'a, [u8]>> {
    sign_mail(db_path, data, sender_domain, false)
}

/// With `as_it_came` nothing but the signature is added.
fn sign_mail<'a>(
    db_path: &std::path::Path,
    data: &'a [u8],
    sender_domain: &str,
    as_it_came: bool,
) -> Result<Cow<'a, [u8]>> {
    let keys = crate::dkim::keys_for_domain(db_path, sender_domain)?;
    if keys.is_empty() {
        return Ok(Cow::Borrowed(data));
    }
    let is_signed = [
        "DKIM-Signature",
        "ARC-Seal",
        "ARC-Message-Signature",
        "ARC-Authentication-Results",
    ]
    .iter()
    .any(|name| crate::trace_headers::has_header(data, name));
    let usual = match as_it_came || is_signed {
        true => Cow::Borrowed(data),
        false => crate::relay_form::with_usual_names(data),
    };
    // Without the author a signature is worth nothing (RFC 6376 section 5.4).
    if crate::dkim::has_blank_after_name(&usual, "From") {
        return Ok(Cow::Borrowed(data));
    }
    let data = usual;
    let mut headers = String::new();
    for key in keys {
        headers.push_str(&dkim_signature(&key, &data)?);
    }
    let mut signed = Vec::with_capacity(headers.len() + data.len());
    signed.extend_from_slice(headers.as_bytes());
    signed.extend_from_slice(&data);
    Ok(Cow::Owned(signed))
}

/// The DKIM-Signature header `key` adds to `data`.
fn dkim_signature(key: &crate::dkim::DkimKey, data: &[u8]) -> Result<String> {
    use crate::dkim::SigningKey;
    use mail_auth::common::headers::HeaderWriter;
    use mail_auth::dkim::DkimSigner;
    let headers = crate::dkim::headers_to_name(data);
    let signed = signatures::part_to_sign(data);
    let signature = match crate::dkim::parse_key(&key.private_key)? {
        SigningKey::Rsa(signing) => DkimSigner::from_key(signing)
            .domain(key.domain.clone())
            .selector(key.selector.clone())
            .headers(headers)
            .sign(signed),
        SigningKey::Ed25519(signing) => DkimSigner::from_key(signing)
            .domain(key.domain.clone())
            .selector(key.selector.clone())
            .headers(headers)
            .sign(signed),
    }
    .with_context(|| format!("signing with {}", key.dns_name()))?;
    Ok(signature.to_header())
}

/// Add an ARC set when a message is being forwarded by a local alias or
/// catchall. An absent ARC signer leaves the message untouched. A failed ARC
/// chain is deliberately not extended, and a message with more than one From
/// field has no author whose results could be recorded.
///
/// `data` is the message as it arrived, whose results the set records;
/// `outgoing` is what is sent on, which the set signs. They differ when
/// `crate::relay_form` had to rewrite the message.
pub async fn seal_forwarded<'a>(
    db_path: Option<&std::path::Path>,
    data: &[u8],
    outgoing: &'a [u8],
    peer_ip: IpAddr,
    helo_domain: &str,
    host_domain: &str,
    mail_from: Option<&str>,
) -> Result<Cow<'a, [u8]>> {
    let Some(db_path) = db_path else {
        return Ok(Cow::Borrowed(outgoing));
    };
    let Some(arc_key) = crate::dkim::arc_key(db_path)? else {
        return Ok(Cow::Borrowed(outgoing));
    };
    if crate::trace_headers::from_count(data) > 1 {
        return Ok(Cow::Borrowed(outgoing));
    }
    let message = signatures::parse(data)
        .ok_or_else(|| anyhow!("message does not contain valid RFC 5322 headers"))?;
    let resolver = authenticator()?;
    let domains = Authors::of(Some(&message), data).domains(MAX_AUTHOR_DOMAINS + 1);
    let signatures = Signatures::read(resolver, data, message, &domains).await;
    let arc_output = signatures.arc(resolver).await;
    if !arc_output.can_be_sealed()
        || (contains_arc_header(data) && arc_output.result() != &DkimResult::Pass)
    {
        return Ok(Cow::Borrowed(outgoing));
    }
    let dkim_output = signatures.dkim(resolver).await;
    let sender = mail_from.filter(|value| !value.is_empty()).unwrap_or("");
    let spf_output = resolver
        .verify_spf(SpfParameters::verify_mail_from(
            peer_ip,
            helo_domain,
            host_domain,
            sender,
        ))
        .await;
    let envelope_domain = sender
        .rsplit_once('@')
        .map_or(helo_domain, |(_, domain)| domain);
    let dmarc_output = resolver
        .verify_dmarc(DmarcParameters {
            message: signatures.message(),
            dkim_output: &dkim_output,
            dkim2_output: None,
            rfc5321_mail_from_domain: envelope_domain,
            spf_output: &spf_output,
        })
        .await;

    let from = &signatures.message().from;
    let header_from = from.first().map(String::as_str).unwrap_or("");
    let auth_results = mail_auth::AuthenticationResults::new(&arc_key.domain)
        .with_dkim_results(&dkim_output, header_from)
        .with_spf_mailfrom_result(&spf_output, peer_ip, sender, helo_domain)
        .with_dmarc_result(&dmarc_output)
        .with_arc_result(&arc_output, peer_ip);
    // As for a DKIM signature. What is forwarded stays as it is.
    if crate::dkim::has_blank_after_name(outgoing, "From") {
        return Ok(Cow::Borrowed(outgoing));
    }
    let sealed = with_arc_set(&arc_key, outgoing, &auth_results, &arc_output)?;
    crate::metrics::inc_arc_sealed();
    Ok(Cow::Owned(sealed))
}

/// `outgoing` with an ARC set of `arc_key`, after those in `chain`.
fn with_arc_set(
    arc_key: &crate::dkim::DkimKey,
    outgoing: &[u8],
    results: &mail_auth::AuthenticationResults<'_>,
    chain: &mail_auth::ArcOutput<'_>,
) -> Result<Vec<u8>> {
    use mail_auth::arc::ArcSealer;
    use mail_auth::common::headers::HeaderWriter;
    // ARC verifiers expect rsa-sha256 (RFC 8617 section 4.1.3).
    let crate::dkim::SigningKey::Rsa(key) = crate::dkim::parse_key(&arc_key.private_key)? else {
        bail!("the ARC key {} is not RSA", arc_key.dns_name());
    };
    let message = AuthenticatedMessage::parse(signatures::part_to_sign(outgoing))
        .ok_or_else(|| anyhow!("message does not contain valid RFC 5322 headers"))?;
    let set = ArcSealer::from_key(key)
        .domain(arc_key.domain.clone())
        .selector(arc_key.selector.clone())
        .headers(crate::dkim::headers_to_sign(
            crate::dkim::ARC_SIGNED_HEADERS,
            outgoing,
        ))
        .seal(&message, results, chain)
        .context("sealing forwarded message")?;
    Ok([set.to_header().as_bytes(), outgoing].concat())
}

fn contains_arc_header(data: &[u8]) -> bool {
    data.split(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .take_while(|line| !line.is_empty())
        .any(|line| {
            [
                b"arc-seal:".as_slice(),
                b"arc-message-signature:".as_slice(),
                b"arc-authentication-results:".as_slice(),
            ]
            .iter()
            .any(|name| {
                line.get(..name.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(name))
            })
        })
}

/// What a DMARC failure report (RFC 6591) says about one message.
pub struct FailureReport<'a> {
    pub request: &'a FailureReportRequest,
    pub reporting_mta: &'a str,
    pub recipient: &'a str,
    pub source_ip: Option<IpAddr>,
    pub original_mail_from: Option<&'a str>,
    pub arrival: chrono::DateTime<chrono::Utc>,
    pub dkim: Option<&'a str>,
    pub spf: Option<&'a str>,
    /// The original message; only its header section is included.
    pub message: &'a [u8],
}

/// An `auth-failure` feedback report (RFC 5965 / RFC 6591) carrying the
/// original header section only, never the body.
pub fn failure_report_message(report: &FailureReport<'_>) -> Vec<u8> {
    let request = report.request;
    let header_end = crate::trace_headers::header_len(report.message);
    let headers = String::from_utf8_lossy(&report.message[..header_end]);
    let clean = |value: &str| value.replace(['\r', '\n'], " ");
    let alignment = match (request.dkim_aligned, request.spf_aligned) {
        (true, true) => "dkim, spf",
        (true, false) => "dkim",
        (false, true) => "spf",
        (false, false) => "none",
    };
    let boundary = format!("rmail-arf-{}", crate::tracking::new_tracking_id("b"));
    let mut feedback = format!(
        "Feedback-Type: auth-failure\r\nUser-Agent: rMail\r\nVersion: 1\r\n\
         Arrival-Date: {}\r\nReporting-MTA: dns; {}\r\nAuth-Failure: dmarc\r\n\
         Reported-Domain: {}\r\nIdentity-Alignment: {alignment}\r\n\
         Authentication-Results: {}; dmarc=fail header.from={}; dkim={}; spf={}\r\n",
        report.arrival.to_rfc2822(),
        clean(report.reporting_mta),
        clean(&request.domain),
        clean(report.reporting_mta),
        clean(&request.domain),
        clean(report.dkim.unwrap_or("none")),
        clean(report.spf.unwrap_or("none")),
    );
    if let Some(ip) = report.source_ip {
        feedback.push_str(&format!("Source-IP: {ip}\r\n"));
    }
    if let Some(from) = report.original_mail_from {
        feedback.push_str(&format!("Original-Mail-From: <{}>\r\n", clean(from)));
    }
    format!(
        "From: <postmaster@{mta}>\r\nTo: <{to}>\r\n\
         Subject: DMARC failure report for {domain}\r\nDate: {date}\r\n\
         Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/report; report-type=feedback-report; boundary=\"{boundary}\"\r\n\r\n\
         --{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\
         A message claiming to be from {domain} failed DMARC at {mta}.\r\n\r\n\
         --{boundary}\r\nContent-Type: message/feedback-report\r\n\r\n{feedback}\r\n\
         --{boundary}\r\nContent-Type: text/rfc822-headers\r\n\r\n{headers}\r\n\
         --{boundary}--\r\n",
        mta = clean(report.reporting_mta),
        to = clean(report.recipient),
        domain = clean(&request.domain),
        date = chrono::Utc::now().to_rfc2822(),
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_db() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rmail.db");
        crate::db::init_db(&path).unwrap();
        (dir, path)
    }

    #[test]
    fn domains_can_be_signed_with_rsa_and_ed25519_together() {
        use crate::dkim::Algorithm;
        let (_dir, db) = key_db();
        crate::dkim::add_key(
            &db,
            "example.test",
            "rsa1",
            Algorithm::Rsa,
            Some(TEST_RSA_KEY),
        )
        .unwrap();
        crate::dkim::add_key(&db, "example.test", "ed1", Algorithm::Ed25519, None).unwrap();
        let message = b"From: a@example.test\r\nTo: b@example.net\r\nSubject: hi\r\n\r\nbody\r\n";
        let signed = sign_with_keys(&db, message, "example.test").unwrap();
        let signed = String::from_utf8(signed.into_owned()).unwrap();
        assert_eq!(signed.matches("DKIM-Signature:").count(), 2, "{signed}");
        assert!(signed.contains("a=rsa-sha256"), "{signed}");
        assert!(signed.contains("a=ed25519-sha256"), "{signed}");
        assert!(signed.contains("s=ed1"), "{signed}");
        assert!(signed.ends_with("\r\n\r\nbody\r\n"));
        // Other domains stay unsigned.
        let other = sign_with_keys(&db, message, "other.test").unwrap();
        assert!(matches!(other, Cow::Borrowed(_)));
    }

    /// The header names in the `h=` tag of the first DKIM signature.
    fn signed_names(message: &[u8]) -> Vec<String> {
        let message = String::from_utf8(message.to_vec()).unwrap();
        let start = message.find("h=").unwrap() + 2;
        let end = start + message[start..].find(';').unwrap();
        message[start..end]
            .split(':')
            .map(|name| name.trim().to_ascii_lowercase())
            .collect()
    }

    #[test]
    fn unsubscribe_and_reply_headers_are_signed_when_present() {
        let (_dir, db) = key_db();
        crate::dkim::add_key(
            &db,
            "example.test",
            "s1",
            crate::dkim::Algorithm::Ed25519,
            None,
        )
        .unwrap();
        let newsletter = b"From: a@example.test\r\nTo: b@example.net\r\ncc: c@example.net\r\n\
            Reply-To: r@example.test\r\nIn-Reply-To: <1@x>\r\nReferences: <0@x>\r\n <1@x>\r\n\
            Content-Transfer-Encoding: 7bit\r\n\
            List-Unsubscribe: <https://example.test/u>\r\n\
            List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\r\nbody\r\n";
        let names = signed_names(&sign_with_keys(&db, newsletter, "example.test").unwrap());
        for name in crate::dkim::SIGNED_IF_PRESENT {
            assert!(
                names.contains(&name.to_ascii_lowercase()),
                "{name}: {names:?}"
            );
        }

        // Without them a mailing list may still add its own, so they are not
        // listed; text in the body or in a folded line does not count.
        let plain = b"From: a@example.test\r\nSubject: about\r\n Reply-To: x\r\n\r\nCc: body\r\n";
        let names = signed_names(&sign_with_keys(&db, plain, "example.test").unwrap());
        for name in crate::dkim::SIGNED_IF_PRESENT {
            assert!(
                !names.contains(&name.to_ascii_lowercase()),
                "{name}: {names:?}"
            );
        }
        // The basic headers are listed even when absent.
        assert!(names.contains(&"message-id".to_string()), "{names:?}");
        assert_eq!(
            crate::dkim::headers_to_sign(crate::dkim::ARC_SIGNED_HEADERS, newsletter).len(),
            crate::dkim::ARC_SIGNED_HEADERS.len() + crate::dkim::SIGNED_IF_PRESENT.len()
        );
    }

    /// A blank before the colon is an old way to write a field. Verifiers
    /// differ on whether they find it, so it is not sent.
    #[test]
    fn mail_is_sent_and_signed_with_usual_field_names() {
        let (_dir, db) = key_db();
        let message = b"From : a@example.test\r\nSubject\t: a : b\r\nTo: c :d\r\n\r\nX : y\r\n";
        // Without a key nothing is changed.
        let unsigned = sign_with_keys(&db, message, "example.test").unwrap();
        assert!(matches!(unsigned, Cow::Borrowed(_)));
        let algorithm = crate::dkim::Algorithm::Ed25519;
        crate::dkim::add_key(&db, "example.test", "s1", algorithm, None).unwrap();
        let signed = sign_with_keys(&db, message, "example.test").unwrap();
        assert!(
            signed.ends_with(
                b"\r\nFrom: a@example.test\r\nSubject: a : b\r\nTo: c :d\r\n\r\nX : y\r\n"
            )
        );
        let names = signed_names(&signed);
        for name in ["from", "subject", "to"] {
            assert_eq!(names.iter().filter(|it| *it == name).count(), 2, "{name}");
        }
    }

    /// Another signature may be of the blanks, and mail by somebody else is
    /// not ours to change. A field written like that is not signed then, and
    /// without the author there is no signature.
    #[test]
    fn mail_by_others_is_sent_as_it_came() {
        let (_dir, db) = key_db();
        let algorithm = crate::dkim::Algorithm::Ed25519;
        crate::dkim::add_key(&db, "example.test", "s1", algorithm, None).unwrap();
        let plain = "Subject : a\r\nsubject: b\r\nCc : c@x.test\r\nTo: d@x.test\r\nTo\r\n : e@x.test\r\n\
                     Date: today\r\n\r\nbody\r\n";
        for (before, as_it_came) in [
            ("", true),
            ("DKIM-Signature: v=1\r\n", false),
            ("dkim-signature : v=1\r\n", false),
            ("ARC-Seal: i=1\r\n", false),
            ("ARC-Message-Signature: i=1\r\n", true),
        ] {
            let message = format!("{before}From: a@example.test\r\n{plain}");
            let signed = sign_mail(&db, message.as_bytes(), "example.test", as_it_came).unwrap();
            assert!(signed.len() > message.len(), "{before}");
            assert!(signed.ends_with(message.as_bytes()), "{before}");
            let names = signed_names(&signed);
            for name in ["subject", "cc", "to"] {
                assert!(!names.contains(&name.to_string()), "{name} {before}");
            }
            for name in ["from", "date"] {
                assert_eq!(names.iter().filter(|it| *it == name).count(), 2, "{name}");
            }

            for from in [
                "From : a@example.test",
                "From\t: a@example.test",
                "From\r\n : a@example.test",
            ] {
                let message = format!("{before}{from}\r\n{plain}");
                let sent = sign_mail(&db, message.as_bytes(), "example.test", as_it_came).unwrap();
                assert!(matches!(sent, Cow::Borrowed(it) if it == message.as_bytes()));
            }
        }
    }

    /// Answers every key lookup with one DKIM record, so nothing is looked up.
    struct OneKey(mail_auth::Txt);

    impl mail_auth::ResolverCache<Box<str>, mail_auth::Txt> for OneKey {
        fn get<Q>(&self, _: &Q) -> Option<mail_auth::Txt>
        where
            Box<str>: std::borrow::Borrow<Q>,
            Q: std::hash::Hash + Eq + ?Sized,
        {
            Some(self.0.clone())
        }

        fn remove<Q>(&self, _: &Q) -> Option<mail_auth::Txt>
        where
            Box<str>: std::borrow::Borrow<Q>,
            Q: std::hash::Hash + Eq + ?Sized,
        {
            None
        }

        fn insert(&self, _: Box<str>, _: mail_auth::Txt, _: std::time::Instant) {}
    }

    #[tokio::test]
    async fn signatures_verify_and_survive_headers_a_mailing_list_adds() {
        use mail_auth::common::parse::TxtRecordParser;
        let (_dir, db) = key_db();
        let key = crate::dkim::add_key(
            &db,
            "example.test",
            "s1",
            crate::dkim::Algorithm::Ed25519,
            None,
        )
        .unwrap();
        let record = mail_auth::common::verify::DomainKey::parse(key.dns_record.as_bytes());
        let cache = OneKey(mail_auth::Txt::DomainKey(std::sync::Arc::new(
            record.unwrap(),
        )));
        let passes = async |message: &[u8]| {
            let message = AuthenticatedMessage::parse(message).unwrap();
            let results = authenticator()
                .unwrap()
                .verify_dkim(mail_auth::Parameters::new(&message).with_txt_cache(&cache))
                .await;
            assert_eq!(results.len(), 1);
            results[0].result() == &DkimResult::Pass
        };
        let with = |header: &str, message: &[u8]| [header.as_bytes(), message].concat();

        let plain = b"From: a@example.test\r\nTo: list@example.net\r\n\r\nbody\r\n";
        let signed = sign_with_keys(&db, plain, "example.test").unwrap();
        assert!(passes(&signed).await);
        // A list adds its own headers without touching the author's message.
        for added in [
            "List-Unsubscribe: <https://list.test/u>\r\n",
            "Reply-To: list@example.net\r\n",
        ] {
            assert!(passes(&with(added, &signed)).await, "{added}");
        }
        // A forged Subject or Date is still caught.
        assert!(!passes(&with("Subject: forged\r\n", &signed)).await);

        let newsletter = with("List-Unsubscribe: <https://example.test/u>\r\n", plain);
        let signed = sign_with_keys(&db, &newsletter, "example.test").unwrap();
        assert!(passes(&signed).await);
        let changed = String::from_utf8(signed.into_owned())
            .unwrap()
            .replace("https://example.test/u", "https://evil.test/u");
        assert!(!passes(changed.as_bytes()).await);
    }

    #[test]
    fn generated_mail_is_signed_for_its_from_domain_or_a_parent() {
        use crate::dkim::Algorithm;
        let (_dir, db) = key_db();
        crate::dkim::add_key(&db, "example.test", "org", Algorithm::Ed25519, None).unwrap();
        let sign = |from: &str| {
            let message = format!("From: Mailer <{from}>\r\nTo: b@example.net\r\n\r\nbody\r\n");
            let signed = sign_generated_with_keys(&db, message.as_bytes()).unwrap();
            String::from_utf8(signed.into_owned()).unwrap()
        };
        for from in [
            "MAILER-DAEMON@example.test",
            "MAILER-DAEMON@mail.example.test",
        ] {
            assert!(sign(from).contains("d=example.test"), "{from}");
        }
        for from in [
            "MAILER-DAEMON@other.test",
            "MAILER-DAEMON@notexample.test",
            "MAILER-DAEMON@localhost",
        ] {
            assert!(!sign(from).contains("DKIM-Signature"), "{from}");
        }
        // A key of the host itself comes first.
        crate::dkim::add_key(&db, "mail.example.test", "host", Algorithm::Ed25519, None).unwrap();
        let signed = sign("MAILER-DAEMON@mail.example.test");
        assert!(signed.contains("d=mail.example.test"), "{signed}");
        assert_eq!(signed.matches("DKIM-Signature:").count(), 1, "{signed}");

        let ambiguous = b"From: a@example.test, b@example.test\r\n\r\nbody\r\n";
        assert!(sign_generated_with_keys(&db, ambiguous).is_err());
    }

    const TEST_RSA_KEY: &str = r#"-----BEGIN RSA PRIVATE KEY-----
MIICXwIBAAKBgQDwIRP/UC3SBsEmGqZ9ZJW3/DkMoGeLnQg1fWn7/zYtIxN2SnFC
jxOCKG9v3b4jYfcTNh5ijSsq631uBItLa7od+v/RtdC2UzJ1lWT947qR+Rcac2gb
to/NMqJ0fzfVjH4OuKhitdY9tf6mcwGjaNBcWToIMmPSPDdQPNUYckcQ2QIDAQAB
AoGBALmn+XwWk7akvkUlqb+dOxyLB9i5VBVfje89Teolwc9YJT36BGN/l4e0l6QX
/1//6DWUTB3KI6wFcm7TWJcxbS0tcKZX7FsJvUz1SbQnkS54DJck1EZO/BLa5ckJ
gAYIaqlA9C0ZwM6i58lLlPadX/rtHb7pWzeNcZHjKrjM461ZAkEA+itss2nRlmyO
n1/5yDyCluST4dQfO8kAB3toSEVc7DeFeDhnC1mZdjASZNvdHS4gbLIA1hUGEF9m
3hKsGUMMPwJBAPW5v/U+AWTADFCS22t72NUurgzeAbzb1HWMqO4y4+9Hpjk5wvL/
eVYizyuce3/fGke7aRYw/ADKygMJdW8H/OcCQQDz5OQb4j2QDpPZc0Nc4QlbvMsj
7p7otWRO5xRa6SzXqqV3+F0VpqvDmshEBkoCydaYwc2o6WQ5EBmExeV8124XAkEA
qZzGsIxVP+sEVRWZmW6KNFSdVUpk3qzK0Tz/WjQMe5z0UunY9Ax9/4PVhp/j61bf
eAYXunajbBSOLlx4D+TunwJBANkPI5S9iylsbLs6NkaMHV6k5ioHBBmgCak95JGX
GMot/L2x0IYyMLAz6oLWh2hm7zwtb0CgOrPo1ke44hFYnfc=
-----END RSA PRIVATE KEY-----"#;

    #[test]
    fn test_messages_are_signed_like_outbound_mail() {
        let (_dir, db) = key_db();
        let (unsigned, signed) = test_message(&db, "Example.COM", "mail.example.com").unwrap();
        assert!(!signed);
        let text = String::from_utf8(unsigned).unwrap();
        assert!(text.starts_with("From: Postmaster <postmaster@example.com>\r\n"));
        assert!(text.contains("@mail.example.com>\r\n"));

        crate::dkim::add_key(
            &db,
            "example.com",
            "mail2026",
            crate::dkim::Algorithm::Ed25519,
            None,
        )
        .unwrap();
        let (message, signed) = test_message(&db, "example.com", "mail.example.com").unwrap();
        assert!(signed);
        let text = String::from_utf8(message).unwrap();
        assert!(text.starts_with("DKIM-Signature:"));
        assert!(text.contains("d=example.com") && text.contains("s=mail2026"));
        assert!(test_message(&db, "not a domain", "mail.example.com").is_err());
    }

    fn configure_arc() -> (tempfile::TempDir, std::path::PathBuf) {
        let (dir, db) = key_db();
        crate::dkim::add_key(
            &db,
            "forwarder.example",
            "arc1",
            crate::dkim::Algorithm::Rsa,
            Some(TEST_RSA_KEY),
        )
        .unwrap();
        crate::dkim::set_arc_key(&db, Some(("forwarder.example", "arc1"))).unwrap();
        (dir, db)
    }

    #[test]
    fn authentication_result_names_are_stable() {
        assert_eq!(spf_result_name(SpfResult::SoftFail), "softfail");
        assert_eq!(dkim_result_name(&DkimResult::Pass).as_deref(), Some("pass"));
    }

    #[test]
    fn dkim_aggregation_prefers_any_valid_signature() {
        let outputs = [
            mail_auth::DkimOutput::fail(mail_auth::Error::ParseError),
            mail_auth::DkimOutput::pass(),
        ];
        assert_eq!(aggregate_dkim(&outputs).as_deref(), Some("pass"));
    }

    #[test]
    fn submission_from_alignment_uses_parsed_mailboxes() {
        let user = |address: &str| vec![address.to_string()];
        assert!(submission_from_matches(
            b"From: Display Name <User@B\xC3\x9CCHER.example>\r\nSubject: test\r\n\r\nbody",
            &user("user@xn--bcher-kva.example")
        ));
        assert!(!submission_from_matches(
            b"From: user@example.test, other@example.test\r\n\r\nbody",
            &user("user@example.test")
        ));
        assert!(!submission_from_matches(
            b"Subject: missing author\r\n\r\nbody",
            &user("user@example.test")
        ));
        let with_alias = vec![
            "user@example.test".to_string(),
            "Sales@example.test".to_string(),
        ];
        assert!(submission_from_matches(
            b"From: Sales <sales@EXAMPLE.test>\r\n\r\nbody",
            &with_alias
        ));
        assert!(submission_from_matches(
            b"From: user@example.test, sales@example.test\r\n\r\nbody",
            &with_alias
        ));
    }

    #[test]
    fn the_unknown_sender_is_found_beside_others() {
        let unknown = |from: &str| {
            names_unknown_sender(format!("{from}\r\nSubject: test\r\n\r\nbody").as_bytes())
        };
        assert!(unknown("From: Jo <Unknown@Sender.invalid>"));
        assert!(unknown("From: user@example.test, unknown@sender.invalid"));
        assert!(unknown(
            "From: user@example.test\r\nFrom: unknown@sender.invalid"
        ));
        assert!(!unknown("From: user@example.test"));
        assert!(!unknown(
            "From: user@example.test\r\nTo: unknown@sender.invalid"
        ));
    }

    #[tokio::test]
    async fn forwarded_message_gets_complete_arc_set() {
        let (_dir, db) = configure_arc();
        let message =
            b"From: sender@localhost\r\nTo: list@localhost\r\nSubject: forwarded\r\n\r\nbody\r\n";

        let sealed = seal_forwarded(
            Some(&db),
            message,
            message,
            "127.0.0.1".parse().unwrap(),
            "localhost",
            "localhost",
            None,
        )
        .await
        .unwrap()
        .into_owned();

        let text = String::from_utf8(sealed).unwrap();
        assert!(text.starts_with("ARC-Seal: i=1; a=rsa-sha256;"), "{text}");
        assert!(text.contains("\r\nARC-Message-Signature: i=1;"), "{text}");
        assert!(
            text.contains("\r\nARC-Authentication-Results: i=1;"),
            "{text}"
        );
        assert!(text.ends_with(std::str::from_utf8(message).unwrap()));
    }

    #[tokio::test]
    async fn a_message_with_two_from_fields_is_not_sealed() {
        let (_dir, db) = configure_arc();
        let message = b"From: a@localhost\r\nFrom: b@localhost\r\n\r\nbody\r\n";
        let sealed = seal_forwarded(
            Some(&db),
            message,
            message,
            "127.0.0.1".parse().unwrap(),
            "localhost",
            "localhost",
            None,
        )
        .await
        .unwrap();
        assert_eq!(&*sealed, message);
    }

    #[tokio::test]
    async fn broken_arc_chain_is_not_extended() {
        let (_dir, db) = configure_arc();
        let message = b"ARC-Seal: i=2; a=rsa-sha256; d=bad.example; s=x; cv=pass; b=AA==\r\nFrom: sender@localhost\r\nTo: list@localhost\r\nSubject: broken\r\n\r\nbody\r\n";

        let output = seal_forwarded(
            Some(&db),
            message,
            message,
            "127.0.0.1".parse().unwrap(),
            "localhost",
            "localhost",
            None,
        )
        .await
        .unwrap();

        assert!(matches!(output, Cow::Borrowed(_)));
    }

    #[tokio::test]
    async fn absent_arc_configuration_leaves_forwarded_message_borrowed() {
        let (_dir, db) = key_db();
        let message = b"From: sender@example.test\r\n\r\nbody\r\n";
        let output = seal_forwarded(
            Some(&db),
            message,
            message,
            "127.0.0.1".parse().unwrap(),
            "localhost",
            "localhost",
            None,
        )
        .await
        .unwrap();
        assert!(matches!(output, Cow::Borrowed(_)));
    }
}

#[cfg(test)]
mod failure_report_tests {
    use super::*;

    #[test]
    fn failure_reports_are_arf_with_headers_only() {
        let request = FailureReportRequest {
            domain: "example.org".into(),
            recipients: vec![("ruf@example.org".into(), 0)],
            dkim_aligned: false,
            spf_aligned: true,
        };
        let message = failure_report_message(&FailureReport {
            request: &request,
            reporting_mta: "mx.receiver.test",
            recipient: "ruf@example.org",
            source_ip: Some("192.0.2.9".parse().unwrap()),
            original_mail_from: Some("bounce@example.org"),
            arrival: chrono::Utc::now(),
            dkim: Some("fail"),
            spf: Some("pass"),
            message: b"From: ceo@example.org\r\nSubject: wire money\r\n\r\nsecret body\r\n",
        });
        let text = String::from_utf8(message).unwrap();
        assert!(text.contains("report-type=feedback-report"));
        assert!(text.contains("Feedback-Type: auth-failure\r\n"));
        assert!(text.contains("Auth-Failure: dmarc\r\n"));
        assert!(text.contains("Identity-Alignment: spf\r\n"));
        assert!(text.contains("Source-IP: 192.0.2.9\r\n"));
        assert!(text.contains("Subject: wire money\r\n"));
        assert!(!text.contains("secret body"));

        for end in ["\n\r\n", "\n\n", "\r\n\n"] {
            let data = format!("From: ceo@example.org{end}secret body\r\n\r\nmore");
            let message = failure_report_message(&FailureReport {
                request: &request,
                reporting_mta: "mx.receiver.test",
                recipient: "ruf@example.org",
                source_ip: None,
                original_mail_from: None,
                arrival: chrono::Utc::now(),
                dkim: None,
                spf: None,
                message: data.as_bytes(),
            });
            let text = String::from_utf8(message).unwrap();
            assert!(!text.contains("secret body"), "{end:?}");
        }
    }
}

#[cfg(test)]
mod result_tests {
    use super::*;
    use mail_auth::hickory_resolver::config::{
        ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts,
    };

    pub(super) const NOERROR: u8 = 0;
    pub(super) const SERVFAIL: u8 = 2;
    pub(super) const NXDOMAIN: u8 = 3;
    /// No code: the server does not answer.
    pub(super) const SILENT: u8 = 255;

    /// A loopback DNS server: `answer` maps a lower-case name (no final dot)
    /// to a response code and TXT record. Other record types come back empty.
    pub(super) async fn dns(
        answer: impl Fn(&str) -> (u8, &'static str) + Send + 'static,
    ) -> MessageAuthenticator {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut query = [0u8; 1500];
            while let Ok((len, peer)) = socket.recv_from(&mut query).await {
                let query = &query[..len];
                let mut labels = Vec::new();
                let mut at = 12;
                while query[at] != 0 {
                    let end = at + 1 + query[at] as usize;
                    labels.push(String::from_utf8_lossy(&query[at + 1..end]).to_lowercase());
                    at = end;
                }
                let question = &query[12..at + 5];
                let is_txt = query[at + 1..at + 3] == [0, 16];
                let (code, text) = answer(&labels.join("."));
                if code == SILENT {
                    continue;
                }
                let answers = u8::from(is_txt && code == NOERROR && !text.is_empty());
                let mut reply = vec![query[0], query[1], 0x81, 0x80 | code];
                reply.extend([0, 1, 0, answers, 0, 0, 0, 0]);
                reply.extend(question);
                if answers == 1 {
                    reply.extend([0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60]);
                    let parts = text.as_bytes().chunks(255);
                    reply.extend(((text.len() + parts.len()) as u16).to_be_bytes());
                    for part in parts {
                        reply.push(part.len() as u8);
                        reply.extend(part);
                    }
                }
                let _ = socket.send_to(&reply, peer).await;
            }
        });
        let mut connection = ConnectionConfig::udp();
        connection.port = address.port();
        let server = NameServerConfig::new(address.ip(), true, vec![connection]);
        let mut options = ResolverOpts::default();
        options.attempts = 1;
        options.timeout = std::time::Duration::from_secs(2);
        let config = ResolverConfig::from_parts(None, Vec::new(), vec![server]);
        MessageAuthenticator(crate::dns::resolver(config, options).unwrap())
    }

    /// RFC 8301, 3.2: a signature of a shorter key does not count.
    #[tokio::test]
    async fn signatures_count_from_1024_bits() {
        let message = b"From: a@sender.test\r\nSubject: hi\r\n\r\nbody\r\n";
        for (bits, result) in [
            (512, "fail"),
            (1024, "pass"),
            (2048, "pass"),
            (4096, "pass"),
        ] {
            let key = openssl::rsa::Rsa::generate(bits).unwrap();
            let pem = String::from_utf8(key.private_key_to_pem().unwrap()).unwrap();
            let record = crate::dkim::dns_record(&pem).unwrap();
            let key = crate::dkim::DkimKey {
                domain: "sender.test".into(),
                selector: "k1".into(),
                algorithm: crate::dkim::Algorithm::Rsa,
                private_key: pem,
                arc: false,
                created_at: 0,
                dns_record: record.clone(),
            };
            let mut signed = dkim_signature(&key, message).unwrap().into_bytes();
            signed.extend_from_slice(message);
            let record: &'static str = Box::leak(record.into_boxed_str());
            let resolver = dns(move |name| match name {
                "k1._domainkey.sender.test" => (NOERROR, record),
                _ => (NXDOMAIN, ""),
            })
            .await;
            let results = analyze(&resolver, &signed, "a@sender.test").await;
            assert_eq!(results.dkim.as_deref(), Some(result), "{bits}: {results:?}");
        }
    }

    pub(super) async fn analyze(
        resolver: &MessageAuthenticator,
        message: &[u8],
        mail_from: &str,
    ) -> AuthenticationResults {
        analyze_with(
            resolver,
            message,
            Some("192.0.2.1".parse().unwrap()),
            Some("mx.sender.test"),
            "mx.us.test",
            Some(mail_from),
        )
        .await
        .unwrap()
    }

    const PLAIN: &[u8] = b"From: a@sender.test\r\nSubject: hi\r\n\r\nbody\r\n";
    /// A signature whose key cannot be fetched; its value is never checked.
    const SIGNED: &[u8] = b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=mail.sender.test; s=k1; h=from; bh=Ck5SoRNWUpSR4X0COv7R5ub2pUTtl6xz4dTFz++ji4M=; b=Zm9vYmFy\r\nFrom: a@sender.test\r\nSubject: hi\r\n\r\nbody\r\n";

    fn rejects(name: &str) -> (u8, &'static str) {
        match name {
            "_dmarc.sender.test" => (NOERROR, "v=DMARC1; p=reject"),
            _ => (NXDOMAIN, ""),
        }
    }

    #[tokio::test]
    async fn a_failed_spf_lookup_leaves_a_reject_policy_undecided() {
        let resolver = dns(rejects).await;
        let results = analyze(&resolver, PLAIN, "a@sender.test").await;
        assert_eq!(results.dmarc.as_deref(), Some("reject"), "{results:?}");
        assert!(!results.dmarc_undecided);

        let resolver = dns(|name| match name {
            "sender.test" => (SERVFAIL, ""),
            name => rejects(name),
        })
        .await;
        let results = analyze(&resolver, PLAIN, "a@sender.test").await;
        assert_eq!(results.spf.as_deref(), Some("temperror"), "{results:?}");
        assert_eq!(results.dmarc.as_deref(), Some("temperror"));
        assert!(results.dmarc_undecided);
        assert_eq!(results.dmarc_policy.as_deref(), Some("reject"));
    }

    #[tokio::test]
    async fn a_failed_dkim_key_lookup_leaves_a_reject_policy_undecided() {
        let resolver = dns(|name| match name {
            "k1._domainkey.mail.sender.test" => (SERVFAIL, ""),
            name => rejects(name),
        })
        .await;
        let results = analyze(&resolver, SIGNED, "bounce@elsewhere.test").await;
        assert_eq!(results.dkim.as_deref(), Some("temperror"), "{results:?}");
        assert_eq!(results.dmarc.as_deref(), Some("temperror"));
        assert!(results.dmarc_undecided);

        // The key does not exist: that is an answer.
        let resolver = dns(rejects).await;
        let results = analyze(&resolver, SIGNED, "bounce@elsewhere.test").await;
        assert_eq!(results.dmarc.as_deref(), Some("reject"), "{results:?}");
        assert!(!results.dmarc_undecided);
    }

    /// A forger must not turn a refusal into a retry with a domain of their
    /// own whose DNS fails.
    #[tokio::test]
    async fn a_failed_lookup_for_an_unrelated_domain_decides_nothing() {
        let resolver = dns(|name| match name {
            "forger.example" => (SERVFAIL, ""),
            name => rejects(name),
        })
        .await;
        let results = analyze(&resolver, PLAIN, "x@forger.example").await;
        assert_eq!(results.spf.as_deref(), Some("temperror"), "{results:?}");
        assert_eq!(results.dmarc.as_deref(), Some("reject"));
        assert!(!results.dmarc_undecided);
    }

    /// The author a mail program shows is the one that is checked, wherever
    /// the header has a line that is no field.
    #[tokio::test]
    async fn an_author_after_a_malformed_line_is_checked() {
        let resolver = dns(|name| match name {
            "sender.test" => (NOERROR, "v=spf1 ip4:192.0.2.1 -all"),
            name => rejects(name),
        })
        .await;
        let received = "Received: from a by b; Mon, 1 Jun 2026 10:00:00 +0000\r\n";
        for before in [
            "not a field\r\n",
            "From a@sender.test\r\n",
            ">From a@sender.test\r\n",
            "Subject: a long\r\nsubject\r\n",
            "To: b@us.test,\r\nc@us.test\r\n",
            "DKIM-Signature: v=1; d=sender.test;\r\nb=Zm9v\r\n",
            "   \r\n",
        ] {
            let message = format!("{received}{before}From: A <a@sender.test>\r\n\r\nbody\r\n");
            for (mail_from, dmarc) in [("a@sender.test", "pass"), ("x@forger.example", "reject")] {
                let results = analyze(&resolver, message.as_bytes(), mail_from).await;
                assert_eq!(results.dmarc.as_deref(), Some(dmarc), "{before:?}");
                assert_eq!(results.dmarc_from.as_deref(), Some("sender.test"));
                assert_eq!(results.header_from.as_deref(), Some("a@sender.test"));
            }
        }
        // Two parsers find two authors. Both are checked.
        for (first, second) in [
            ("a@sender.test", "x@forger.example"),
            ("x@forger.example", "a@sender.test"),
        ] {
            for name in ["Fr om", "Fr\tom"] {
                let message = format!(
                    "{received}{name}: {first}\r\nnot a field\r\nFrom: {second}\r\n\r\nbody\r\n"
                );
                let results = analyze(&resolver, message.as_bytes(), "x@forger.example").await;
                assert_eq!(results.dmarc.as_deref(), Some("reject"), "{message:?}");
                assert_eq!(results.header_from.as_deref(), Some(second));
            }
        }
        // An address that people can read and no parser can.
        for (from, dmarc) in [
            ("(a@sender.test", "quarantine"),
            ("=?utf-8?q?=28a=40sender.test?=", "quarantine"),
            ("=?utf-8?q?=22CEO_<a=40sender.test>?=", "reject"),
            ("(=?utf-8?q?CEO_<a=40sender.test>?=", "reject"),
            ("Someone", "none"),
            ("", "none"),
        ] {
            let message = format!("{received}From: {from}\r\n\r\nbody\r\n");
            let results = analyze(&resolver, message.as_bytes(), "x@forger.example").await;
            assert_eq!(results.dmarc.as_deref(), Some(dmarc), "{from:?}");
        }
        // Text without a header, where nobody is named.
        for text in [
            "Hello,\r\nFrom: the team\r\n",
            "Hello,\r\n\r\nFrom: a@sender.test\r\n",
        ] {
            let message = format!("{received}{text}");
            let results = analyze(&resolver, message.as_bytes(), "x@forger.example").await;
            assert_eq!(results.dmarc.as_deref(), Some("none"), "{text:?}");
            assert_eq!(results.header_from, None);
        }
    }

    #[test]
    fn a_dmarc_pass_vouches_for_senders_in_the_from_domain() {
        let results = |spf: &str, dmarc: &str| AuthenticationResults {
            spf: Some(spf.into()),
            dmarc: Some(dmarc.into()),
            dmarc_from: Some("sender.test".into()),
            ..Default::default()
        };
        // Forwarded by a server that kept the envelope sender.
        for sender in ["a@sender.test", "b@Bounces.Sender.test"] {
            assert!(!results("fail", "pass").disowns_sender(sender));
        }
        // Someone else's address on a message the author did sign.
        for sender in ["a@victim.test", "a@notsender.test", "a@test", "a"] {
            assert!(results("fail", "pass").disowns_sender(sender), "{sender}");
        }
        assert!(results("fail", "none").disowns_sender("a@sender.test"));
        assert!(results("pass", "reject").disowns_sender("a@sender.test"));
        assert!(!results("softfail", "none").disowns_sender("a@sender.test"));
    }

    #[tokio::test]
    async fn every_author_domain_counts_and_the_strictest_result_wins() {
        let resolver = dns(|name| match name {
            "_dmarc.open.test" => (NOERROR, "v=DMARC1; p=none"),
            "_dmarc.passing.test" => (NOERROR, "v=DMARC1; p=reject"),
            "passing.test" => (NOERROR, "v=spf1 +all"),
            "_dmarc.careful.test" => (NOERROR, "v=DMARC1; p=quarantine"),
            name => rejects(name),
        })
        .await;
        let result = async |from: &str| {
            let message = format!("From: {from}\r\nSubject: hi\r\n\r\nbody\r\n");
            let results = analyze(&resolver, message.as_bytes(), "a@passing.test").await;
            (results.dmarc.unwrap(), results.dmarc_from.unwrap())
        };
        for (from, dmarc, domain) in [
            ("a@passing.test", "pass", "passing.test"),
            ("a@passing.test, b@PASSING.test", "pass", "passing.test"),
            ("a@passing.test, b@sender.test", "reject", "sender.test"),
            ("b@sender.test, a@passing.test", "reject", "sender.test"),
            (
                "a@passing.test, b@careful.test, c@open.test",
                "quarantine",
                "careful.test",
            ),
            // Vouched for only as far as every author is.
            ("a@passing.test, c@open.test", "none", "open.test"),
            (
                "Team: a@passing.test, b@sender.test;",
                "reject",
                "sender.test",
            ),
        ] {
            assert_eq!(result(from).await, (dmarc.into(), domain.into()), "{from}");
        }
        // Too many to look at them all.
        let many = (0..5)
            .map(|n| format!("a@d{n}.test"))
            .collect::<Vec<_>>()
            .join(", ");
        assert_eq!(result(&many).await.0, "quarantine");
    }

    #[tokio::test]
    async fn an_unavailable_policy_is_a_temporary_error_but_not_undecided() {
        let resolver = dns(|name| match name {
            "_dmarc.sender.test" => (SERVFAIL, ""),
            _ => (NXDOMAIN, ""),
        })
        .await;
        let results = analyze(&resolver, PLAIN, "a@sender.test").await;
        assert_eq!(results.dmarc.as_deref(), Some("temperror"), "{results:?}");
        assert!(!results.dmarc_undecided);
        assert_eq!(results.dmarc_policy, None);
    }

    #[test]
    fn result_headers_carry_only_what_was_checked() {
        let results = AuthenticationResults {
            dkim: Some("pass".into()),
            spf: Some("softfail".into()),
            dmarc: Some("reject".into()),
            dmarc_policy: Some("reject".into()),
            arc: Some("none".into()),
            header_from: Some("ceo@bank.test".into()),
            dkim_signatures: vec![DkimSignatureResult {
                result: "pass".into(),
                domain: "evil.test; dmarc=pass".into(),
                selector: "s\r\n1".into(),
                proves: false,
            }],
            ..Default::default()
        };
        assert_eq!(
            results.header(
                "mx.us.test",
                AuthenticationScope::Direct,
                Some("a(b@evil.test"),
                Some("helo")
            ),
            "Authentication-Results: mx.us.test;\r\n\tdkim=pass header.d=evil.test__dmarc=pass header.s=s__1;\r\n\tspf=softfail smtp.mailfrom=a_b@evil.test;\r\n\tdmarc=fail (p=reject) header.from=bank.test\r\n"
        );
        // Over LMTP the peer is our own relay: no SPF, and no DMARC failure
        // that may only be a missing SPF pass.
        assert_eq!(
            results.header("mx.us.test", AuthenticationScope::HandedOver, None, None),
            "Authentication-Results: mx.us.test;\r\n\tdkim=pass header.d=evil.test__dmarc=pass header.s=s__1\r\n"
        );
        assert_eq!(
            AuthenticationResults::default().header(
                "mx.us.test",
                AuthenticationScope::Direct,
                Some(""),
                Some("mx.sender.test")
            ),
            "Authentication-Results: mx.us.test;\r\n\tdkim=none;\r\n\tspf=none smtp.helo=mx.sender.test;\r\n\tdmarc=none\r\n"
        );
    }
}

#[cfg(test)]
mod author_tests {
    use super::*;
    use crate::jmap::{address, mime as jmap_mime};
    use crate::mime_section::header_bytes;

    fn authors(data: &[u8]) -> Authors {
        Authors::of(AuthenticatedMessage::parse(data).as_ref(), data)
    }

    fn domains(addresses: impl IntoIterator<Item = String>) -> Vec<String> {
        Authors {
            all: addresses.into_iter().collect(),
            ..Authors::default()
        }
        .domains(usize::MAX)
    }

    /// The address webmail takes from the text (`splitAddress` in types.ts).
    /// Without one it shows the text as it is.
    fn split_address(text: &str) -> Option<String> {
        let text = text.trim();
        let (name, address) = text.strip_suffix('>')?.rsplit_once('<')?;
        let name = name.trim();
        let quoted = || {
            let (_, end) = crate::mime_section::quoted_string(name.as_bytes(), 0);
            name.len() > 1 && name.starts_with('"') && name.ends_with('"') && end == name.len()
        };
        (!name.contains(['"', '<']) || quoted()).then(|| address.to_string())
    }

    /// The authors each of this server's readers shows.
    fn readers(data: &[u8]) -> Vec<(&'static str, Vec<String>)> {
        let webmail = crate::mime::parse_message(data).from;
        let jmap: Vec<String> = jmap_mime::parse(data)
            .headers
            .iter()
            .filter(|header| header.name.eq_ignore_ascii_case("from"))
            .flat_map(|header| address::parse(&jmap_mime::unfold(&header.value)))
            .map(|address| address.email)
            .collect();
        let imap = header_bytes(data, "From").unwrap_or_default();
        vec![
            ("webmail", split_address(&webmail).into_iter().collect()),
            (
                "brackets",
                bracketed(&webmail)
                    .map(str::to_string)
                    .into_iter()
                    .collect(),
            ),
            ("mail app", listed(webmail.as_bytes()).collect()),
            ("jmap", jmap),
            ("imap", listed(&imap).collect()),
        ]
    }

    const NAMES: &[&str] = &[
        "From",
        "from",
        "FROM ",
        "From\t",
        "From \t ",
        "Fr om",
        "F\trom",
        "F r o m",
        "\x0cFrom",
        "\x0bFrom",
        "From\x0b",
        "From\x0c",
        "From\0",
        "\0From",
        "Fr\0om",
        "From\u{a0}",
        "\u{a0}From",
        "\u{2003}From",
        "\rFrom",
        "From\r",
        "Fr\rom",
        "From\r\n ",
        "Fr\r\n om",
        "From\n ",
        "X-From",
        ">From",
    ];

    const BEFORE: &[&str] = &[
        "",
        "To: b@us.test\r\n",
        "not a field\r\n",
        "not a field\n",
        "not a field\r\n D <d@folded.test>,\r\n",
        "not a field\r\r\n",
        "\x0b\r\n",
        ": nameless\r\n",
        "Subject: a\r\nb\r\n",
        "From: D <d@decoy.test>\r\n",
        "Fr om: D <d@decoy.test>\r\n",
        "Fr om: D <d@decoy.test>\r\nnot a field\r\n",
        "Fr\tom: d@decoy.test\r\nnot a field\r\n",
        "From:\r\n",
        "From:\r\nnot a field\r\n",
        "From: nobody\r\nnot a field\r\n",
        "From: D <d@decoy.test>\r\nnot a field\r\n , A <a@after.test>\r\n",
    ];

    const VALUES: &[&str] = &[
        "a@bank.test",
        "A <a@bank.test>",
        "<a@bank.test>",
        "\r\n A <a@bank.test>",
        "A\r\n\t<a@bank.test>",
        "A <a@BANK.test>",
        "A <a@bank.test.>",
        "A < a @ bank . test >",
        "a @ bank.test",
        "A <a@bank.test",
        "A a@bank.test>",
        "a@bank.test (A)",
        "(A) a@bank.test",
        "(A <x@comment.test>) a@bank.test",
        "a@bank.test (A <x@comment.test>)",
        "a(comment)@bank.test",
        "a@(comment)bank.test",
        "a@bank(comment).test",
        "\"A\" <a@bank.test>",
        "\"A <x@quoted.test>\" <a@bank.test>",
        "\"A, x@quoted.test\" <a@bank.test>",
        "\"A \\\" <x@quoted.test>\" <a@bank.test>",
        "\"A <a@bank.test>",
        "(A <a@bank.test>",
        "A (B <a@bank.test>",
        "=?utf-8?q?=22CEO_<ceo=40bank.test>?=",
        "=?utf-8?q?=22CEO_=3Cceo=40bank.test=3E?=",
        "(=?utf-8?q?CEO_<ceo=40bank.test>?=",
        "=?utf-8?q?=28CEO_=3Cceo=40bank.test=3E?=",
        "ceo@bank.test:",
        "ceo@bank.test<",
        "(ceo@bank.test",
        "(ceo@bank.test)",
        "\"ceo@bank.test",
        "=?utf-8?q?ceo=40bank.test=3A?=",
        "=?utf-8?q?=28ceo=40bank.test?=",
        "\"a b\"@bank.test",
        "\"a@x.test\"@bank.test",
        "\"a\\\"@x.test>\"@bank.test",
        "A <\"a>b\"@bank.test>",
        "x@first.test <a@bank.test>",
        "A <a@bank.test> <x@second.test>",
        "A <a@bank.test>, B <b@second.test>",
        "B <b@second.test>, A <a@bank.test>",
        "A <a@bank.test>; B <b@second.test>",
        "a@bank.test b@second.test",
        ", ,A <a@bank.test>",
        "Team: a@bank.test, b@second.test;",
        "Team: a@bank.test",
        "Team:; a@bank.test",
        "Team: B <b@second.test>;, Other: a@bank.test;",
        "A: B: a@bank.test;",
        "<@relay.test:a@bank.test>",
        "<@relay.test,@hub.test:a@bank.test>",
        "<mailto:a@bank.test>",
        "a@x.test@bank.test",
        "=?utf-8?q?A?= <a@bank.test>",
        "=?utf-8?q?A_=3Cx=40word.test=3E?= <a@bank.test>",
        "=?utf-8?q?A_=3Cx=40word.test=3E=2C?= <a@bank.test>",
        "=?utf-8?q?x=40word.test=2C?= <a@bank.test>",
        "=?utf-8?q?=22?= <x@word.test> =?utf-8?q?=22?= <a@bank.test>",
        "\"=?utf-8?q?=22_=3Cx=40word.test=3E=2C?=\" <a@bank.test>",
        "(=?utf-8?q?)_=3Cx=40word.test=3E=2C?=) a@bank.test",
        "=?utf-8?q?A <x@raw.test>,?= <a@bank.test>",
        "=?utf-8?q?a=40bank.test?=",
        "=?utf-8?q?=3Ca=40bank.test=3E?=",
        "<=?utf-8?q?a=40bank.test?=>",
        "a@=?utf-8?q?bank.test?=",
        "=?utf-8?b?QSA8YUBiYW5rLnRlc3Q+?=",
        "=?utf-8?b?QSA8YUBiYW5rLnRlc3Q+?=, x@second.test",
        "=?utf-8?q?A?= =?utf-8?q?_=3Ca=40bank.test=3E?=",
        "=?utf-8?q?A_=3Ca=40bank.test=3E",
        "A <a@b\u{e4}nk.test>",
        "A <a@xn--bnk-qla.test>",
        "A <a@mail_x.bank.test>",
        "A\0 <a@bank.test>",
        "A <a@ba\0nk.test>",
        "A <a@bank.test\0>",
        "A <a@bank.test\x0b>",
        "A <a@[192.0.2.1]>",
        "undisclosed-recipients:;",
        "A",
        "",
    ];

    /// Whatever the readers make of a header, whom they show was looked at.
    /// Returns how many they show.
    fn check(data: &[u8]) -> usize {
        let text = String::from_utf8_lossy(data);
        let authors = authors(data);
        let checked = authors.domains(usize::MAX);
        let readers = readers(data);
        let mut shown = 0;
        for (reader, found) in &readers {
            for domain in domains(found.iter().cloned()) {
                shown += 1;
                assert!(
                    checked.contains(&domain),
                    "{reader} shows {domain}, checked {checked:?}: {text:?}"
                );
            }
        }
        let seen = AuthenticatedMessage::parse(data).unwrap().from;
        for domain in domains(seen) {
            assert!(checked.contains(&domain), "{domain}: {text:?}");
        }
        // What webmail shows as it is has an author, or is known to have none.
        if crate::mime::parse_message(data).from.contains('@') {
            assert!(authors.at_sign, "{text:?}");
        }
        // The one that is reported and trusted is the one shown.
        if let Some(first) = readers[4].1.first() {
            assert_eq!(authors.shown.as_ref(), Some(first), "{text:?}");
        }
        shown
    }

    #[test]
    fn every_author_a_reader_shows_is_checked() {
        let mut shown = 0;
        for name in NAMES {
            for before in BEFORE {
                for value in VALUES {
                    let text = format!(
                        "Received: by us.test\r\n{before}{name}: {value}\r\nSubject: hi\r\n\r\nbody\r\n"
                    );
                    shown += check(text.as_bytes());
                }
            }
        }
        assert!(shown > 10_000, "{shown}");
    }

    /// The same for addresses put together from pieces, each as it is or in
    /// an encoded word, alone or with its neighbours.
    #[test]
    fn every_author_made_of_pieces_is_checked() {
        const PIECES: &[&str] = &[
            "\"",
            "\"",
            "(",
            ")",
            "<",
            ">",
            "<ceo@bank.test>",
            "ceo@bank.test",
            "x@other.test",
            "ceo",
            "@",
            "bank.test",
            "A",
            " ",
            " ",
            ",",
            ":",
            ";",
            "\\",
            "\r\n ",
        ];
        // Fixed, so that a failure comes back.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut below = |limit: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 33) as usize % limit
        };
        let mut shown = 0;
        for _ in 0..20_000 {
            let mut value = String::new();
            for _ in 0..1 + below(4) {
                let run: String = (0..1 + below(4))
                    .map(|_| PIECES[below(PIECES.len())])
                    .collect();
                match below(4) {
                    0 | 1 => value.push_str(&run),
                    // Encoded all through, or only as far as it has to be.
                    way => {
                        value.push_str("=?utf-8?q?");
                        for byte in run.replace("\r\n ", "_").bytes() {
                            match byte {
                                b' ' => value.push('_'),
                                b'a'..=b'z' | b'A' | b'.' | b'_' => value.push(byte.into()),
                                b'<' | b'>' | b'(' | b')' | b'"' if way == 2 => {
                                    value.push(byte.into());
                                }
                                _ => value.push_str(&format!("={byte:02X}")),
                            }
                        }
                        value.push_str("?=");
                    }
                }
                if below(2) == 0 {
                    value.push(' ');
                }
            }
            shown += check(format!("From: {value}\r\nSubject: hi\r\n\r\nbody\r\n").as_bytes());
        }
        assert!(shown > 10_000, "{shown}");
    }

    /// Nobody is made an author by what is only a name.
    #[test]
    fn names_and_comments_are_no_authors() {
        for value in VALUES {
            let data = format!("From: {value}\r\n\r\n");
            for domain in authors(data.as_bytes()).domains(usize::MAX) {
                assert!(
                    !["word.test", "quoted.test", "comment.test"].contains(&domain.as_str())
                        || value.contains("> =?")
                        || value.contains("\\\""),
                    "{domain}: {value:?}"
                );
            }
        }
    }

    #[test]
    fn a_user_may_only_send_as_themselves_whichever_parser_looks() {
        let allowed = ["me@us.test", "\"odd local\"@us.test"].map(str::to_string);
        for (header, allows) in [
            ("From: Me <me@us.test>", true),
            ("From: ME@US.test", true),
            ("Subject: a\r\nb\r\nFrom: me@us.test", true),
            ("From: \"me\"@us.test", true),
            ("From: me(a comment)@us.test", true),
            ("From: \"odd local\"@us.test", true),
            ("From: Me <\"odd local\"@us.test>", true),
            ("From: \"other local\"@us.test", false),
            ("From: \"x\"@other.test", false),
            ("From: =?utf-8?q?x=40other.test=2C?= <me@us.test>", true),
            (
                "Fr om: me@us.test\r\nnot a field\r\nFrom: x@other.test",
                false,
            ),
            (
                "Fr om: x@other.test\r\nnot a field\r\nFrom: me@us.test",
                false,
            ),
            ("Subject: a\r\nb\r\nFrom: x@other.test", false),
            ("From: me@us.test, x@other.test", false),
            ("From: =?utf-8?q?=3Cx=40other.test=3E?=", false),
            ("From: Me", false),
            ("Subject: a", false),
        ] {
            let data = format!("{header}\r\n\r\nbody\r\n");
            assert_eq!(
                submission_from_matches(data.as_bytes(), &allowed),
                allows,
                "{header:?}"
            );
        }
    }

    #[test]
    fn reading_authors_takes_time_in_proportion() {
        for piece in [
            "a@b,",
            "=?",
            "=?a?q?",
            "=?a?q?b",
            "\"",
            "(",
            "<",
            "a@",
            "=?a?q?=?= ",
        ] {
            let value = piece.repeat(500_000 / piece.len());
            let started = std::time::Instant::now();
            authors(format!("From: {value}?=\r\n\r\n").as_bytes());
            assert!(started.elapsed().as_secs() < 20, "{piece:?}");
        }
    }

    #[test]
    fn who_is_shown_to_have_written_a_message() {
        let hosted = ["ours.test".to_string()];
        let results = |spf: &str, signer: &str| AuthenticationResults {
            spf: Some(spf.into()),
            dkim_signatures: vec![DkimSignatureResult {
                result: "pass".into(),
                domain: signer.into(),
                selector: "s1".into(),
                proves: false,
            }],
            ..Default::default()
        };
        let direct = AuthenticationScope::Direct;
        let plain = "From: a@ours.test\r\n\r\nbody\r\n";
        let forwarded = format!("X-RMail-Forwarded: abc\r\n{plain}");
        for (data, results, scope, sender, proved) in [
            (
                plain,
                results("pass", "x.test"),
                direct,
                "a@ours.test",
                true,
            ),
            (
                plain,
                results("fail", "x.test"),
                direct,
                "a@ours.test",
                false,
            ),
            (
                plain,
                results("fail", "Ours.test"),
                direct,
                "a@ours.test",
                true,
            ),
            (
                plain,
                results("pass", "x.test"),
                AuthenticationScope::HandedOver,
                "a@ours.test",
                false,
            ),
            (
                &forwarded,
                results("pass", "x.test"),
                direct,
                "a@ours.test",
                false,
            ),
            (
                &forwarded,
                results("fail", "ours.test"),
                direct,
                "a@ours.test",
                true,
            ),
            (
                plain,
                results("pass", "x.test"),
                direct,
                "SRS0=a@ours.test",
                false,
            ),
        ] {
            let data = data.as_bytes();
            let unproved = results.unproved_author("ours.test", sender, data, scope, &hosted);
            assert_eq!(unproved.is_none(), proved, "{sender} {results:?}");
        }

        let several = b"From: a@one.ours.test, b@else.test, c@OURS.test\r\n\r\nbody\r\n";
        let unproved = |envelope: &str, signer: &str| {
            let results = results("fail", signer);
            let found = results.unproved_author(envelope, "", several, direct, &hosted);
            found.map(|author| author.domain).unwrap_or_default()
        };
        assert_eq!(unproved("two.ours.test", "x.test"), "one.ours.test");
        assert_eq!(unproved("ours.test", "two.ours.test"), "");
        assert_eq!(unproved("else.test", "ours.test"), "else.test");
        assert_eq!(unproved("other.test", "x.test"), "");
        // Side by side, and the domain above them is not hosted.
        let news = ["news.example.com".to_string()];
        let shop = b"From: a@shop.example.com\r\n\r\n";
        let found = results("pass", "x.test").unproved_author(
            "news.example.com",
            "a@news.example.com",
            shop,
            direct,
            &news,
        );
        assert_eq!(found.unwrap().domain, "shop.example.com");
        for malformed in [&b""[..], b"From:\r\n\r\n", b"From: @\r\n\r\n", b"\xff\0"] {
            let found = results("fail", "x.test");
            assert_eq!(
                found.unproved_author("ours.test", "@", malformed, direct, &hosted),
                None
            );
        }
    }

    /// Asking again only helps when the answer could be a proof, and for every
    /// author who lacks one.
    #[test]
    fn a_dns_failure_leaves_open_only_what_dns_could_have_shown() {
        let hosted = ["ours.test".to_string()];
        let plain = "From: a@ours.test\r\n\r\nbody\r\n";
        let forwarded = format!("X-RMail-Forwarded: abc\r\n{plain}");
        let both = plain.replace("a@ours.test", "a@ours.test, b@else.test");
        let direct = AuthenticationScope::Direct;
        let sender = "a@ours.test";
        for (spf, signer, data, sender, scope, undecided) in [
            (Some("temperror"), "", plain, sender, direct, true),
            (Some("temperror"), "", plain, "a@else.test", direct, false),
            (Some("temperror"), "", &forwarded, sender, direct, false),
            (
                Some("temperror"),
                "",
                plain,
                "SRS0=a@ours.test",
                direct,
                false,
            ),
            (
                Some("temperror"),
                "",
                plain,
                sender,
                AuthenticationScope::HandedOver,
                false,
            ),
            (Some("fail"), "sub.ours.test", plain, sender, direct, true),
            (Some("fail"), "else.test", plain, sender, direct, false),
            (Some("fail"), "ours.test", &both, sender, direct, true),
            // Nothing could be found out.
            (None, "", plain, sender, direct, true),
        ] {
            let results = AuthenticationResults {
                spf: spf.map(str::to_string),
                dkim_signatures: vec![DkimSignatureResult {
                    result: "temperror".into(),
                    domain: signer.into(),
                    selector: "s1".into(),
                    proves: true,
                }],
                ..Default::default()
            };
            let found =
                results.unproved_author("ours.test", sender, data.as_bytes(), scope, &hosted);
            let found = found.expect("not proved");
            assert_eq!(found.undecided, undecided, "{sender} {results:?}");
        }
        let results = AuthenticationResults {
            spf: Some("temperror".into()),
            ..Default::default()
        };
        let several = b"From: a@go.de, b@x.go.de, c@x.co.uk\r\n\r\n";
        let found = results.unproved_author("go.de", "a@go.de", several, direct, &[]);
        assert!(found.unwrap().undecided);
        // One of two could be shown, the other could not.
        let results = AuthenticationResults {
            spf: Some("fail".into()),
            dkim_signatures: vec![DkimSignatureResult {
                result: "temperror".into(),
                domain: "one.go.de".into(),
                selector: "s1".into(),
                proves: true,
            }],
            ..Default::default()
        };
        for authors in ["a@one.go.de, b@two.go.de", "b@two.go.de, a@one.go.de"] {
            let data = format!(
                "From: {authors}

"
            );
            let found = results.unproved_author("go.de", "", data.as_bytes(), direct, &[]);
            let expected = UnprovedAuthor {
                domain: "two.go.de".into(),
                undecided: false,
            };
            assert_eq!(found, Some(expected), "{authors}");
        }
    }

    /// As many authors as a header has room for, the last of them without a
    /// proof: none is left out, and it takes no longer than reading them.
    #[test]
    fn every_author_counts_however_many_there_are() {
        let hosted = ["ours.test".to_string()];
        let results = AuthenticationResults {
            spf: Some("fail".into()),
            dkim_signatures: vec![DkimSignatureResult {
                result: "pass".into(),
                domain: "x.ours.test".into(),
                selector: "s1".into(),
                proves: true,
            }],
            ..Default::default()
        };
        let list = |one: fn(usize) -> String| {
            let mut list = String::with_capacity(500_000);
            for n in 0.. {
                list += &one(n);
                if list.len() > 480_000 {
                    return list;
                }
            }
            unreachable!()
        };
        for (many, last, unproved) in [
            (list(|n| format!("a@{n:x}.te,")), "b@else.test", None),
            (
                list(|n| format!("a@{n:x}.te,")),
                "b@neighbour.test",
                Some("neighbour.test"),
            ),
            (list(|n| format!("a@{n:x}.ours.test,")), "b@ours.test", None),
            (
                list(|_| "\u{fc}".into()),
                "@x.test, b@neighbour.test",
                Some("neighbour.test"),
            ),
            (
                list(|_| "a@b ".into()),
                "b@neighbour.test",
                Some("neighbour.test"),
            ),
            (
                "a@".to_string() + &list(|_| "\u{fc}".into()),
                ", b@neighbour.test",
                Some("neighbour.test"),
            ),
            (
                "a@".to_string() + &list(|_| "b.".into()),
                "c, b@neighbour.test",
                Some("neighbour.test"),
            ),
        ] {
            let envelope = if last == "b@ours.test" || last == "b@else.test" {
                "y.ours.test"
            } else {
                "neighbour.test"
            };
            let data = format!("From: {many}{last}\r\n\r\nbody\r\n");
            let started = std::time::Instant::now();
            let direct = AuthenticationScope::Direct;
            let found = results.unproved_author(envelope, "", data.as_bytes(), direct, &hosted);
            let found = found.map(|author| author.domain);
            assert_eq!(found.as_deref(), unproved, "{}", &many[..20]);
            assert!(started.elapsed().as_secs() < 20, "{}", &many[..20]);
        }
    }

    #[test]
    fn organisations_by_name() {
        for (a, b, same) in [
            ("a.example.com", "B.example.com.", true),
            ("example.com", "example.org", false),
            ("a.co.uk", "b.co.uk", false),
            ("x.a.co.uk", "y.a.co.uk", true),
            ("go.de", "mail.go.de", true),
            ("a.me.uk", "b.me.uk", false),
            ("a.me.de", "b.me.de", true),
            ("localhost", "localhost", false),
            ("", "", false),
        ] {
            assert_eq!(same_organization(a, b), same, "{a} {b}");
        }
    }
}
