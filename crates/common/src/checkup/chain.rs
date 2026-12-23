//! Whether others can follow a certificate back to an authority they know.
//!
//! A server has to send the certificates between its own and the authority's
//! (the intermediates) along with its own. Browsers often make up for one
//! that is missing; mail apps and other mail servers mostly do not.

use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use tokio_rustls::rustls::RootCertStore;
use tokio_rustls::rustls::client::{WebPkiServerVerifier, danger::ServerCertVerifier};
use tokio_rustls::rustls::crypto::ring;
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::{FromDer, X509Certificate};

/// The authorities this machine trusts, which are those everybody trusts and
/// any that the administrator added.
const BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
];
/// More certificates than any chain has.
const MAX_CHAIN: usize = 16;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Chain {
    /// Nothing is wrong with it, as far as can be told: it leads to a trusted
    /// authority, or to one of the administrator's own.
    #[default]
    Complete,
    /// A certificate on the way has run out.
    Expired { name: String, not_after: i64 },
    /// The one that signed `name` is not in the file.
    Missing { issuer: String },
}

/// The certificates of the machine's trusted authorities. Empty when it keeps
/// them elsewhere.
pub(super) fn authorities() -> Vec<CertificateDer<'static>> {
    BUNDLES
        .iter()
        .find_map(|path| std::fs::read(path).ok())
        .map(|pem| certificates(&pem))
        .unwrap_or_default()
}

/// The certificates in a PEM file, as far as they can be read.
pub(super) fn certificates(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(pem)
        .map_while(Result::ok)
        .collect()
}

/// Whether software that knows `authorities` accepts the chain for `name`.
fn accepted(
    chain: &[CertificateDer<'_>],
    authorities: &[CertificateDer<'_>],
    name: &str,
    now: i64,
) -> bool {
    let mut roots = RootCertStore::empty();
    for authority in authorities {
        // Some are of a kind this library does not know.
        let _ = roots.add(authority.clone().into_owned());
    }
    let name = name.replacen("*.", "any.", 1);
    let (Ok(name), Some((own, between))) = (ServerName::try_from(name), chain.split_first()) else {
        return false;
    };
    let now = UnixTime::since_unix_epoch(Duration::from_secs(now.max(0) as u64));
    // Without any authority there is no such verifier.
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(ring::default_provider()))
        .build()
        .is_ok_and(|verifier| {
            verifier
                .verify_server_cert(own, between, &name, &[], now)
                .is_ok()
        })
}

/// Whether the certificate says where its issuer's own can be downloaded.
/// Public authorities put that in; one of somebody's own has no such place,
/// and its devices were given the root by hand.
fn names_issuer(certificate: &X509Certificate) -> bool {
    certificate.extensions().iter().any(|extension| {
        matches!(
            extension.parsed_extension(),
            ParsedExtension::AuthorityInfoAccess(access)
                if access.iter().any(|place| {
                    place.access_method.to_id_string() == "1.3.6.1.5.5.7.48.2"
                })
        )
    })
}

/// Judge the certificates that a server sends, its own first.
pub(super) fn judge(
    chain: &[CertificateDer<'_>],
    authorities: &[CertificateDer<'_>],
    name: &str,
    now: i64,
) -> Chain {
    if accepted(chain, authorities, name, now) {
        return Chain::Complete;
    }
    let parsed = chain
        .iter()
        .take(MAX_CHAIN)
        .filter_map(|der| Some(X509Certificate::from_der(der).ok()?.1))
        .collect::<Vec<_>>();
    let Some((own, between)) = parsed.split_first() else {
        return Chain::Complete;
    };
    // Say why, by going from each certificate to the one that signed it.
    let mut current = own;
    for _ in 0..parsed.len() {
        if current.subject() == current.issuer() {
            break;
        }
        let ends = |certificate: &X509Certificate| certificate.validity().not_after.timestamp();
        let next = between
            .iter()
            .filter(|candidate| candidate.subject() == current.issuer())
            // An authority may have several, of which one still works.
            .max_by_key(|candidate| ends(candidate));
        let Some(next) = next else {
            let known = authorities.iter().any(|der| {
                X509Certificate::from_der(der)
                    .is_ok_and(|(_, root)| root.subject() == current.issuer())
            });
            if !known && std::ptr::eq(current, own) && names_issuer(current) {
                return Chain::Missing {
                    issuer: current.issuer().to_string(),
                };
            }
            break;
        };
        if ends(next) <= now {
            return Chain::Expired {
                name: next.subject().to_string(),
                not_after: ends(next),
            };
        }
        current = next;
    }
    Chain::Complete
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, Certificate as Signed, CertificateParams, CustomExtension, DnType, IsCa,
        KeyPair, date_time_ymd,
    };

    const NAME: &str = "mail.example.com";
    /// In the middle of 2026.
    const NOW: i64 = 1_782_000_000;

    struct Authority {
        certificate: Signed,
        key: KeyPair,
    }

    /// `url` as the place to get the issuer's certificate from.
    fn issuer_at(url: &str) -> CustomExtension {
        let wrap = |tag: u8, content: &[u8]| {
            let mut der = vec![tag, u8::try_from(content.len()).unwrap()];
            der.extend_from_slice(content);
            der
        };
        let ca_issuers = wrap(0x06, &[0x2b, 6, 1, 5, 5, 7, 0x30, 2]);
        let place = [ca_issuers, wrap(0x86, url.as_bytes())].concat();
        CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 5, 5, 7, 1, 1],
            wrap(0x30, &wrap(0x30, &place)),
        )
    }

    fn params(name: &str, last_year: i32) -> CertificateParams {
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(last_year, 1, 1);
        params
    }

    fn authority(name: &str, last_year: i32, issuer: Option<&Authority>) -> Authority {
        let mut params = params(name, last_year);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let certificate = match issuer {
            Some(issuer) => params.signed_by(&key, &issuer.certificate, &issuer.key),
            None => params.self_signed(&key),
        }
        .unwrap();
        Authority { certificate, key }
    }

    fn server(issuer: &Authority, public: bool) -> String {
        let mut params = params(NAME, 2030);
        if public {
            params.custom_extensions = vec![issuer_at("http://ca.example.net/r1.der")];
        }
        let key = KeyPair::generate().unwrap();
        params
            .signed_by(&key, &issuer.certificate, &issuer.key)
            .unwrap()
            .pem()
    }

    #[test]
    fn a_chain_needs_every_certificate_up_to_an_authority() {
        let root = authority("Root", 2040, None);
        let trusted = [root.certificate.der().clone()];
        let between = authority("Between", 2035, Some(&root));
        let judge = |parts: &[&str]| {
            judge(
                &certificates(parts.concat().as_bytes()),
                &trusted,
                NAME,
                NOW,
            )
        };
        let own = server(&between, true);
        let between_pem = between.certificate.pem();

        assert_eq!(judge(&[&own, &between_pem]), Chain::Complete);
        assert_eq!(
            judge(&[&own, &between_pem, &root.certificate.pem()]),
            Chain::Complete
        );
        // What certbot calls cert.pem.
        assert!(matches!(judge(&[&own]), Chain::Missing { issuer } if issuer.contains("Between")));
        // Signed by the authority itself, so there is nothing between.
        assert_eq!(judge(&[&server(&root, true)]), Chain::Complete);

        let old = Authority {
            certificate: {
                let mut params = params("Between", 2025);
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                params
                    .signed_by(&between.key, &root.certificate, &root.key)
                    .unwrap()
            },
            key: KeyPair::generate().unwrap(),
        };
        let old_pem = old.certificate.pem();
        assert!(matches!(
            judge(&[&own, &old_pem]),
            Chain::Expired { name, not_after } if name.contains("Between") && not_after < NOW
        ));
        // An old one next to the current one does no harm.
        assert_eq!(judge(&[&own, &old_pem, &between_pem]), Chain::Complete);
    }

    /// Whoever runs an authority of their own has told their devices.
    #[test]
    fn an_authority_of_ones_own_is_left_alone() {
        let root = authority("Our own", 2040, None);
        let own = server(&root, false);
        let judge =
            |parts: &[&str]| judge(&certificates(parts.concat().as_bytes()), &[], NAME, NOW);
        assert_eq!(judge(&[&own]), Chain::Complete);
        assert_eq!(judge(&[&own, &root.certificate.pem()]), Chain::Complete);
        let alone = params(NAME, 2030)
            .self_signed(&KeyPair::generate().unwrap())
            .unwrap();
        assert_eq!(judge(&[&alone.pem()]), Chain::Complete);
        assert_eq!(judge(&["nonsense"]), Chain::Complete);
        assert_eq!(judge(&[]), Chain::Complete);
    }
}
