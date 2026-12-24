//! No process may end because rustls cannot tell which cryptography to use. A
//! program of its own, so that no other test has told it.

use tokio_rustls::rustls::{ClientConfig, RootCertStore};

#[test]
#[allow(clippy::disallowed_methods)]
fn a_library_that_does_not_name_a_provider_does_not_panic() {
    // Panics when nothing is installed and not exactly one is compiled in.
    let _ = ClientConfig::builder()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
}
