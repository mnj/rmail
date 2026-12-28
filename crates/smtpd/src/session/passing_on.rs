//! Whether a message may be passed on to another server.
//!
//! A message that would leave with a domain this server sends for, and whose
//! author is in that domain's organisation, is passed on only when it arrived
//! with a proof that it is from there.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use rmail_common::dnscheck::{Dns, Host, Served, SystemDns, served_by};
use rmail_common::mail_auth::{
    AuthenticationResults, AuthenticationScope, UnprovedAuthor, same_organization,
};
use rmail_common::recipient::{Srs, leads_to};
use tokio::time::{Instant, timeout};

use super::delivery::{NOT_PASSED_ON, NOT_PASSED_ON_YET};
use super::{Session, session_log};

/// How long the client waits for DNS to say who takes the mail of the domains
/// here, for one message.
const DNS_LIMIT: Duration = Duration::from_secs(20);

/// Who takes the mail of the domains one message would go to. Each is looked
/// up once, whatever the answer.
#[derive(Default)]
pub(super) struct ServedDomains {
    host: tokio::sync::OnceCell<Host>,
    known: HashMap<String, Result<Served, String>>,
    spent: Duration,
}

impl ServedDomains {
    /// The error is why DNS did not say.
    async fn find(&mut self, dns: &impl Dns, domain: &str) -> Result<Served, String> {
        if let Some(known) = self.known.get(domain) {
            return known.clone();
        }
        let too_long = || Err("DNS took too long for this message".to_string());
        let left = DNS_LIMIT.saturating_sub(self.spent);
        if left.is_zero() {
            return too_long();
        }
        let started = Instant::now();
        let look = async {
            let host = || Host::resolve(dns, crate::server_hostname());
            served_by(dns, domain, self.host.get_or_init(host).await).await
        };
        let found = timeout(left, look).await.unwrap_or_else(|_| too_long());
        self.spent += started.elapsed();
        self.known.insert(domain.to_string(), found.clone());
        found
    }
}

impl Session {
    /// Why the message may not go to `target`, an alias' or a redirect's.
    pub(super) async fn held_back(
        &self,
        data: &Bytes,
        auth: &AuthenticationResults,
        target: &str,
    ) -> Option<&'static str> {
        if self.authenticated_user.is_some() {
            return None;
        }
        let looked = self
            .tx
            .held_back
            .get_or_try_init(|| self.look_for_proof(data, auth));
        let status = match looked.await {
            Ok(status) => (*status)?,
            // Not kept: the database may answer for the next target.
            Err(error) => {
                session_log!(self, "error", "recipient_lookup_failed", { "message_id": self.message_id, "error": format!("{error:#}") });
                return Some(NOT_PASSED_ON_YET);
            }
        };
        let status = match self.stays_here(target).await {
            Ok(true) => return None,
            Ok(false) => status,
            Err(error) => {
                session_log!(self, "warn", "recipient_lookup_failed", { "message_id": self.message_id, "rcpt": target, "error": format!("{error:#}") });
                NOT_PASSED_ON_YET
            }
        };
        session_log!(self, "warn", "not_passed_on", { "message_id": self.message_id, "rcpt": target, "status": status });
        Some(status)
    }

    /// Why the message may not go to other servers, whichever they are.
    async fn look_for_proof(
        &self,
        data: &Bytes,
        auth: &AuthenticationResults,
    ) -> anyhow::Result<Option<&'static str>> {
        let Some(db_path) = self.db_path.clone() else {
            return Ok(None);
        };
        let sender = self.tx.mail_from.clone().unwrap_or_default();
        // SPF goes by the name the client gave when there is no sender.
        let identity = match (sender.as_str(), self.helo_name.as_deref()) {
            ("", Some(helo)) => format!("postmaster@{helo}"),
            _ => sender.clone(),
        };
        let srs_domain = self.security.srs_domain.trim().to_string();
        let scope = self.authentication_scope();
        let (data, auth) = (data.clone(), auth.clone());
        // The header may have tens of thousands of authors.
        let unproved = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let hosted = rmail_common::db::local_domains(db_path)?;
            let hostname = crate::server_hostname();
            let Some(envelope) = leaves_with(&sender, &srs_domain, hostname, &hosted) else {
                return Ok(None);
            };
            // Without an SPF record there is nothing the author could be
            // aligned with. The result is about the identity's domain only.
            let (_, looked_up) = identity.rsplit_once('@').unwrap_or_default();
            if auth.spf.as_deref() == Some("none")
                && scope == AuthenticationScope::Direct
                && envelope == canonical(looked_up)
            {
                return Ok(None);
            }
            Ok(auth.unproved_author(&envelope, &identity, &data, scope, &hosted))
        })
        .await??;
        let Some(UnprovedAuthor { domain, undecided }) = unproved else {
            return Ok(None);
        };
        session_log!(self, "info", "author_not_proved", { "message_id": self.message_id, "from_domain": domain, "dns_failure": undecided });
        Ok(Some(match undecided {
            true => NOT_PASSED_ON_YET,
            false => NOT_PASSED_ON,
        }))
    }

    /// Whether what is queued for `target` comes back to this server and
    /// stays: the address leads to mailboxes here and nowhere else, and mail
    /// for its domain goes to no other server on the way.
    async fn stays_here(&self, target: &str) -> anyhow::Result<bool> {
        let (Some(db_path), Ok(target)) = (
            self.db_path.clone(),
            rmail_common::domain::canonicalize_mailbox_address(target),
        ) else {
            return Ok(false);
        };
        let Some((_, domain)) = target.rsplit_once('@') else {
            return Ok(false);
        };
        let domain = domain.to_string();
        let srs = Srs {
            domain: self.security.srs_domain.clone(),
            key: crate::srs_key().to_vec(),
        };
        let route_of = domain.clone();
        let ours = tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
            let db_path = Path::new(&db_path);
            // A smart host or a server that has the rest of the domain.
            if rmail_common::transport::lookup(db_path, &route_of)?.is_some() {
                return Ok(false);
            }
            let found = leads_to(db_path, &srs, &target)?;
            Ok(found.elsewhere.is_empty() && !found.mailboxes.is_empty())
        })
        .await??;
        if !ours {
            return Ok(false);
        }
        match self.served_by(&domain).await.map_err(anyhow::Error::msg)? {
            Served::Here => Ok(true),
            Served::Elsewhere(reason) => {
                session_log!(self, "info", "domain_served_elsewhere", { "message_id": self.message_id, "domain": domain, "reason": reason });
                Ok(false)
            }
        }
    }

    async fn served_by(&self, domain: &str) -> Result<Served, String> {
        let mut served = self.tx.served.lock().await;
        #[cfg(test)]
        if let Some(dns) = test_dns::of(&self.mail_root) {
            return served.find(&dns, domain).await;
        }
        served.find(&SystemDns, domain).await
    }
}

fn canonical(domain: &str) -> String {
    rmail_common::domain::canonicalize_domain(domain).unwrap_or_else(|_| domain.to_lowercase())
}

/// The domain a message from `sender` leaves with, when this server may be one
/// of those that send for it.
fn leaves_with(
    sender: &str,
    srs_domain: &str,
    hostname: &str,
    hosted: &[String],
) -> Option<String> {
    let Some((_, domain)) = sender.rsplit_once('@') else {
        return Some(canonical(hostname));
    };
    let is = |local: &String| local.eq_ignore_ascii_case(domain);
    if !srs_domain.is_empty() && !hosted.iter().any(is) {
        return Some(canonical(srs_domain));
    }
    let domain = canonical(domain);
    let ours = hosted
        .iter()
        .map(String::as_str)
        .chain([hostname])
        .any(|ours| same_organization(ours, &domain));
    ours.then_some(domain)
}

/// MX records and addresses for the session tests, set for a test's own mail
/// root.
#[cfg(test)]
pub(crate) mod test_dns {
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, LazyLock, Mutex};
    use std::time::Duration;

    use rmail_common::dnscheck::{Dns, Lookup, SpfVerdict, Srv};

    #[derive(Clone, Default)]
    pub(crate) struct Names {
        /// One server for each domain. Any other domain has no answer.
        pub(crate) mx: HashMap<String, String>,
        pub(crate) ips: HashMap<String, IpAddr>,
        pub(crate) delay: Duration,
        /// The names whose MX records were asked for, and those whose
        /// addresses were.
        pub(crate) asked: Arc<Mutex<(Vec<String>, Vec<String>)>>,
    }

    static NAMES: LazyLock<Mutex<HashMap<PathBuf, Names>>> = LazyLock::new(Mutex::default);

    pub(crate) fn set(mail_root: &Path, names: Names) {
        NAMES.lock().unwrap().insert(mail_root.into(), names);
    }

    pub(super) fn of(mail_root: &str) -> Option<Names> {
        let names = NAMES.lock().unwrap();
        names.get(Path::new(mail_root)).cloned()
    }

    impl Dns for Names {
        async fn mx(&self, name: &str) -> Lookup<(u16, String)> {
            self.asked.lock().unwrap().0.push(name.to_string());
            tokio::time::sleep(self.delay).await;
            match self.mx.get(name) {
                Some(server) => Lookup::Found(vec![(10, server.clone())]),
                None => Lookup::Failed("SERVFAIL".to_string()),
            }
        }
        async fn ips(&self, name: &str) -> Lookup<IpAddr> {
            self.asked.lock().unwrap().1.push(name.to_string());
            tokio::time::sleep(self.delay).await;
            let ip = self.ips.get(name);
            ip.map_or(Lookup::Missing, |ip| Lookup::Found(vec![*ip]))
        }
        async fn txt(&self, _name: &str) -> Lookup<String> {
            Lookup::Missing
        }
        async fn cname(&self, _name: &str) -> Lookup<String> {
            Lookup::Missing
        }
        async fn srv(&self, _name: &str) -> Lookup<Srv> {
            Lookup::Missing
        }
        async fn ptr(&self, _ip: IpAddr) -> Lookup<String> {
            Lookup::Missing
        }
        async fn spf(&self, _domain: &str, _ip: IpAddr, _helo: &str) -> SpfVerdict {
            SpfVerdict::NotPass("none")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The host name and each domain are looked up once, failures as well, and
    /// all of it together has an end.
    #[tokio::test(start_paused = true)]
    async fn dns_is_asked_once_and_not_for_longer_than_the_limit() {
        let ours = crate::server_hostname();
        let mut dns = test_dns::Names {
            delay: Duration::from_secs(3),
            ..Default::default()
        };
        dns.mx.insert("one.test".into(), ours.into());
        dns.mx.insert("two.test".into(), "gateway.test".into());
        dns.ips.insert(ours.into(), [192, 0, 2, 1].into());
        dns.ips.insert("gateway.test".into(), [192, 0, 2, 9].into());
        let mut served = ServedDomains::default();
        let started = Instant::now();
        for _ in 0..3 {
            assert_eq!(served.find(&dns, "one.test").await, Ok(Served::Here));
            let two = served.find(&dns, "two.test").await;
            assert!(matches!(two, Ok(Served::Elsewhere(_))), "{two:?}");
            assert!(served.find(&dns, "broken.test").await.is_err());
        }
        assert_eq!(started.elapsed(), Duration::from_secs(5 * 3));
        let asked = dns.asked.lock().unwrap().clone();
        assert_eq!(asked.0, ["one.test", "two.test", "broken.test"]);
        assert_eq!(asked.1, [ours, "gateway.test"]);

        dns.delay = Duration::from_secs(8);
        for n in 0..40 {
            assert!(served.find(&dns, &format!("{n}.test")).await.is_err());
        }
        assert_eq!(started.elapsed(), DNS_LIMIT);
        assert_eq!(dns.asked.lock().unwrap().0.len(), 4);
        // What is known stays known.
        assert_eq!(served.find(&dns, "one.test").await, Ok(Served::Here));
    }

    #[test]
    fn the_domain_spf_goes_by_at_the_next_server() {
        let hosted = ["example.com", "shop.co.uk", "go.de"].map(str::to_string);
        let host = "MX.example.net";
        for (sender, srs_domain, expected) in [
            ("", "", Some("mx.example.net")),
            ("", "fwd.example.org", Some("mx.example.net")),
            ("a@Example.com", "", Some("example.com")),
            ("a@example.com", "fwd.example.org", Some("example.com")),
            ("a@news.example.com", "", Some("news.example.com")),
            ("a@mail.go.de", "", Some("mail.go.de")),
            ("a@example.org", "Fwd.example.org", Some("fwd.example.org")),
            (
                "a@x.test",
                "b\u{fc}cher.example",
                Some("xn--bcher-kva.example"),
            ),
            // Another server's domain, which does not name this one.
            ("a@elsewhere.test", "", None),
            ("a@other.co.uk", "", None),
        ] {
            assert_eq!(
                leaves_with(sender, srs_domain, host, &hosted).as_deref(),
                expected,
                "{sender} {srs_domain}"
            );
        }
    }
}
