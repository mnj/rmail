//! Programs share one choice of cryptography, made by whoever asks first. A
//! program of its own, so that no other test has made it.

use tokio_rustls::rustls::crypto::CryptoProvider;

#[test]
fn our_https_clients_make_their_provider_the_one_of_the_process() {
    assert!(CryptoProvider::get_default().is_none());
    // Panics when nothing is installed.
    rmail_common::tls::https_client().build().unwrap();
    let names = |provider: &CryptoProvider| {
        let groups = provider.kx_groups.iter();
        groups.map(|it| it.name()).collect::<Vec<_>>()
    };
    assert_eq!(
        names(CryptoProvider::get_default().unwrap()),
        names(&rmail_common::tls::provider())
    );
}
