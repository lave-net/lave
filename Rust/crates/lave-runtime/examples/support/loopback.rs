//! Ephemeral peer trusted only by an explicit pin in the loopback profile.
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};
use tokio_rustls::TlsAcceptor;

/// The two ends of the synthetic connection live in the same process.
/// Generate once outside the timed path and keep the wire length fixed.
pub fn ephemeral_password() -> &'static str {
    static VALUE: OnceLock<String> = OnceLock::new();
    VALUE.get_or_init(|| {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).expect("loopback randomness");
        format!("{:032x}", u128::from_be_bytes(bytes))
    })
}

pub fn tls_server() -> (TlsAcceptor, String) {
    let ck = rcgen::generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
    let cert = ck.cert.der().clone();
    let pin = Sha256::digest(&cert)
        .iter()
        .fold(String::with_capacity(64), |mut result, b| {
            use std::fmt::Write as _;
            write!(result, "{b:02x}").unwrap();
            result
        });
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der());
    let mut config =
        rustls::ServerConfig::builder_with_provider(lave_runtime::tls::crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())
            .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    (acceptor, pin)
}
