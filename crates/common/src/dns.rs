//! DNS resolvers.

use std::sync::Arc;

use mail_auth::hickory_resolver::TokioResolver;
use mail_auth::hickory_resolver::config::{ResolverConfig, ResolverOpts};
use mail_auth::hickory_resolver::net::NetError;
use mail_auth::hickory_resolver::net::runtime::TokioRuntimeProvider;
use tokio_rustls::rustls;

#[cfg(any(test, feature = "test-support"))]
pub mod stub;

/// A resolver that asks the servers in `config`.
///
/// They are asked without encryption, so it does without the machine's root
/// certificates. Left to itself it reads them all, and does not work on a
/// machine that has none.
pub fn resolver(config: ResolverConfig, options: ResolverOpts) -> Result<TokioResolver, NetError> {
    let provider = Arc::new(crate::tls::provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| NetError::from(error.to_string()))?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(options)
        .with_tls_config(tls)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run once more by itself, where there are no certificates to find.
    #[test]
    fn a_machine_without_certificates_can_look_up_names() {
        const ALONE: &str = "RMAIL_TEST_WITHOUT_CERTIFICATES";
        if std::env::var_os(ALONE).is_some() {
            let build = || resolver(ResolverConfig::default(), ResolverOpts::default());
            tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(async { build().unwrap() });
            return;
        }
        let name = "dns::tests::a_machine_without_certificates_can_look_up_names";
        let alone = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env(ALONE, "1")
            .env("SSL_CERT_FILE", "/nonexistent/certificates.pem")
            .env("SSL_CERT_DIR", "/nonexistent")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&alone.stdout);
        assert!(alone.status.success(), "{said}");
        assert!(said.contains("1 passed"), "{said}");
    }
}
