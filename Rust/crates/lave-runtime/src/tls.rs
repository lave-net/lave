use std::fmt;
use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme,
};
use rustls_platform_verifier::Verifier;
use sha2::{Digest, Sha256};
use tokio_rustls::TlsConnector;

use crate::RuntimeError;

/// Detects whether the current CPU advertises hardware AES acceleration (`aes`/`aesni`/`pmull`).
/// On budget `OpenWrt` MIPS/ARM CPUs without AES instructions (e.g. MT7621, Cortex-A7), prioritizing
/// `ChaCha20-Poly1305` increases single-lane TLS 1.3 throughput by ~2-3x.
fn cpu_has_hardware_aes() -> bool {
    #[cfg(target_os = "linux")]
    {
        static HAS_AES: OnceLock<bool> = OnceLock::new();
        *HAS_AES.get_or_init(|| {
            let Ok(text) = std::fs::read_to_string("/proc/cpuinfo") else {
                return true;
            };
            text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|tok| matches!(tok, "aes" | "aesni" | "pmull"))
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

/// Shared `aws-lc-rs` crypto provider initialized once per process (zero per-node/per-probe rebuild).
/// - On CPUs with hardware AES-NI / `ARMv8` Crypto, prefers `AES_128_GCM` ahead of `AES_256_GCM`
///   (matching Chrome/Cloudflare/Go `crypto/tls`: 10 vs 14 AES rounds, ~25% lower TLS CPU/MB while
///   keeping all TLS 1.3/1.2 suites enabled for full compatibility).
/// - On Linux/OpenWrt CPUs lacking hardware AES, prefers `ChaCha20-Poly1305` (~2-3x faster).
pub fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        let preferred_token = if cpu_has_hardware_aes() {
            "TLS13_AES_128_GCM"
        } else {
            "CHACHA20"
        };
        let mut preferred = Vec::new();
        let mut rest = Vec::new();
        for suite in provider.cipher_suites {
            let name = format!("{:?}", suite.suite());
            if name.contains(preferred_token) {
                preferred.push(suite);
            } else {
                rest.push(suite);
            }
        }
        preferred.extend(rest);
        provider.cipher_suites = preferred;
        Arc::new(provider)
    }))
}

/// Process-wide cached native OS certificate verifier (`Security.framework` on Apple,
/// `/etc/ssl/certs` on Linux/OpenWrt) so multi-node profiles do not re-parse root CAs per node.
fn shared_platform_verifier() -> Result<Arc<Verifier>, RuntimeError> {
    static VERIFIER: OnceLock<Arc<Verifier>> = OnceLock::new();
    if let Some(cached) = VERIFIER.get() {
        return Ok(Arc::clone(cached));
    }
    let verifier =
        Arc::new(Verifier::new(crypto_provider()).map_err(|e| RuntimeError::Tls(e.to_string()))?);
    let _ = VERIFIER.set(Arc::clone(&verifier));
    Ok(verifier)
}

/// Returns a process-wide cached TLS connector backed by `aws-lc-rs`, TLS 1.3 session ticket
/// resumption, and the OS native certificate verifier (`ALPN = http/1.1`, for `DoH` & HTTPS probes).
pub fn build_platform_tls_connector() -> Result<TlsConnector, RuntimeError> {
    static CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();
    if let Some(cached) = CONNECTOR.get() {
        return Ok(cached.clone());
    }
    let provider = crypto_provider();
    let verifier = shared_platform_verifier()?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| RuntimeError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let _ = CONNECTOR.set(connector.clone());
    Ok(connector)
}

/// Returns a process-wide cached TLS connector for RFC 7858 DNS-over-TLS (`ALPN = dot`, port 853).
/// Kept distinct from [`build_platform_tls_connector`] so strict `DoT` servers never reject `http/1.1`.
pub fn build_dot_tls_connector() -> Result<TlsConnector, RuntimeError> {
    static CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();
    if let Some(cached) = CONNECTOR.get() {
        return Ok(cached.clone());
    }
    let provider = crypto_provider();
    let verifier = shared_platform_verifier()?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| RuntimeError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"dot".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let _ = CONNECTOR.set(connector.clone());
    Ok(connector)
}

/// Builds a TLS connector that strictly pins the server's leaf certificate DER SHA-256 digest
/// while verifying full TLS 1.2 / 1.3 handshake signatures via `aws-lc-rs` (zero `unsafe`).
pub fn build_pinned_tls_connector(
    alpn: &[String],
    expected_sha256: [u8; 32],
) -> Result<TlsConnector, RuntimeError> {
    let provider = crypto_provider();
    let algs = provider.signature_verification_algorithms;
    let verifier = Arc::new(PinnedLeafCertVerifier {
        expected_sha256,
        algs,
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| RuntimeError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    Ok(TlsConnector::from(Arc::new(config)))
}

/// How an outbound proxy node's TLS certificate is authenticated (mirrors mihomo semantics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeCertMode {
    /// Leaf certificate DER SHA-256 pin (`fingerprint`).
    Pinned([u8; 32]),
    /// OS trust store chain + hostname validation against the node's SNI.
    SystemCa,
    /// `skip-cert-verify: true`: no chain/hostname check, handshake signatures still verified.
    Insecure,
}

impl NodeCertMode {
    #[must_use]
    pub fn from_parts(pin: Option<[u8; 32]>, skip_cert_verify: bool) -> Self {
        match (pin, skip_cert_verify) {
            (Some(pin), _) => Self::Pinned(pin),
            (None, true) => Self::Insecure,
            (None, false) => Self::SystemCa,
        }
    }

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Pinned(_) => "pinned",
            Self::SystemCa => "system-ca",
            Self::Insecure => "insecure",
        }
    }
}

/// Builds the TLS connector for an `AnyTLS` / Trojan outbound node from its [`NodeCertMode`].
pub fn build_node_tls_connector(
    alpn: &[String],
    mode: NodeCertMode,
) -> Result<TlsConnector, RuntimeError> {
    match mode {
        NodeCertMode::Pinned(pin) => build_trojan_tls_connector(alpn, Some(pin), false),
        NodeCertMode::SystemCa => build_trojan_tls_connector(alpn, None, false),
        NodeCertMode::Insecure => build_trojan_tls_connector(alpn, None, true),
    }
}

/// Builds a TLS connector for Trojan outbound nodes:
/// - If `expected_sha256` is set, strictly pins the server's leaf certificate DER SHA-256 digest.
/// - Else if `skip_cert_verify` is `true`, skips CA chain/hostname validation while still
///   verifying TLS 1.2 / 1.3 handshake signatures via `aws-lc-rs`.
/// - Otherwise uses the OS platform CA certificate verifier.
pub fn build_trojan_tls_connector(
    alpn: &[String],
    expected_sha256: Option<[u8; 32]>,
    skip_cert_verify: bool,
) -> Result<TlsConnector, RuntimeError> {
    if let Some(pin) = expected_sha256 {
        return build_pinned_tls_connector(alpn, pin);
    }
    let provider = crypto_provider();
    let mut config = if skip_cert_verify {
        let algs = provider.signature_verification_algorithms;
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| RuntimeError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipCertVerifier { algs }))
            .with_no_client_auth()
    } else {
        let verifier = shared_platform_verifier()?;
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| RuntimeError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    };
    if !alpn.is_empty() {
        config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    }
    Ok(TlsConnector::from(Arc::new(config)))
}

struct SkipCertVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for SkipCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SkipCertVerifier").finish_non_exhaustive()
    }
}

impl ServerCertVerifier for SkipCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

struct PinnedLeafCertVerifier {
    expected_sha256: [u8; 32],
    algs: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for PinnedLeafCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedLeafCertVerifier")
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for PinnedLeafCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let digest = Sha256::digest(end_entity.as_ref());
        // Constant-time 32-byte comparison.
        let mut diff = 0u8;
        for (a, b) in digest.iter().zip(self.expected_sha256.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

#[cfg(test)]
pub(crate) async fn test_dual_listeners()
-> Option<(tokio::net::TcpListener, tokio::net::TcpListener, u16)> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::net::TcpListener;
    let mut retries = 7;
    loop {
        let fast = match TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await {
            Ok(listener) => listener,
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => return None,
            Err(e) => panic!("IPv6 listener failed: {e}"),
        };
        let port = fast.local_addr().unwrap().port();
        match TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
            Ok(slow) => return Some((slow, fast, port)),
            Err(e) if retries > 0 && e.kind() == std::io::ErrorKind::AddrInUse => retries -= 1,
            Err(e) => panic!("IPv4 listener failed: {e}"),
        }
    }
}

/// TLS 1.3 loopback endpoint for handshake and pool tests. Only this test's
/// freshly generated certificate is trusted.
#[cfg(test)]
pub(crate) fn test_tls_endpoints() -> (tokio_rustls::TlsConnector, tokio_rustls::TlsAcceptor) {
    let ck = rcgen::generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
    let cert = ck.cert.der().clone();
    let mut trust = rustls::RootCertStore::empty();
    trust.add(cert.clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(trust)
        .with_no_client_auth();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der());
    let mut server = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    server.send_tls13_tickets = 2;
    (
        tokio_rustls::TlsConnector::from(Arc::new(client)),
        tokio_rustls::TlsAcceptor::from(Arc::new(server)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_provider_prefers_x25519_mlkem768_post_quantum_kx() {
        let provider = crypto_provider();
        assert!(
            !provider.kx_groups.is_empty(),
            "TLS provider must expose key-exchange groups"
        );
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768,
            "hybrid post-quantum X25519MLKEM768 must be preferred first"
        );
    }
}
