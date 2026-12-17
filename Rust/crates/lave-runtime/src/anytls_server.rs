//! Built-in `AnyTLS` v2 Home Gate inbound server (`#![forbid(unsafe_code)]`).
//!
//! Lets an `OpenWrt` router running `laved` serve as a lightweight, zero-dependency,
//! TLS 1.3 leaf-cert-pinned `AnyTLS` v2 home gateway so mobile/desktop Lave clients can
//! reach LAN/NAS/HomeLab targets (`192.168.1.0/24`, `*.lan`, etc.) inside the **same single VPN
//! tunnel** without conflicting with iOS's single-VPN slot or third-party mesh overlays.
//!
//! Security boundaries:
//! - TLS 1.3 only (`rustls` + `aws-lc-rs`), exposing leaf DER SHA-256 fingerprint for pinning.
//! - Constant-time 32-byte `SHA-256(password)` verification (passwords never logged or debugged).
//! - Default-deny destination ACL (`allowed_cidrs` defaults to RFC 1918 + IPv6 ULA; `allow_all_targets`
//!   defaults to `false`) preventing accidental open-proxy exposure.
//! - DNS-rebinding defense: domain targets are resolved locally first, filtered through
//!   `allowed_cidrs` (including IPv4-mapped IPv6 canonicalization), and dialed strictly by the
//!   validated `SocketAddr`.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use lave_core::anytls::{
    ALIGNED_UPLINK_CHUNK, FrameCommand, FrameHeader, UOT_V2_DOMAIN, decode_uot_v2_datagram,
    encode_frame, encode_uot_v2_datagram, password_hash,
};
use lave_core::socks::{Address, SocksTarget};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::RuntimeError;

/// Default maximum concurrent `AnyTLS` sessions accepted by [`AnyTlsHomeGateServer`].
pub const DEFAULT_HOME_GATE_MAX_SESSIONS: usize = 64;
/// Default TLS + authentication handshake timeout (`10 s`).
pub const DEFAULT_HOME_GATE_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default idle session timeout (`180 s`).
pub const DEFAULT_HOME_GATE_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
/// Default Home Gate display name used in client snippets and `WRL v1` rules.
pub const DEFAULT_HOME_GATE_NODE_NAME: &str = "🏠 回家";
/// Placeholder token emitted in client snippets instead of any real password.
pub const HOME_GATE_PASSWORD_PLACEHOLDER: &str = "<YOUR_HOME_GATE_PASSWORD>";

const MAX_AUTH_PADDING_LEN: usize = 16_384;
/// Concurrent unauthenticated (TLS handshake + auth header) connections allowed per source IP.
const MAX_PREAUTH_PER_IP: usize = 4;
/// Global unauthenticated-connection budget, as a multiple of `max_sessions`.
const PREAUTH_SLOTS_PER_SESSION: usize = 4;
const MAX_STREAMS_PER_SESSION: usize = 128;
const MAX_TARGET_HEADER_BYTES: usize = 1024;
const MAX_UOT_RX_BUF: usize = 256 * 1024;
const TARGET_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const SERVER_SETTINGS_V2_PAYLOAD: &[u8] = b"v=2";

/// Canonicalized IPv4 or IPv6 CIDR prefix for Home Gate destination ACL matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpCidr {
    pub network: IpAddr,
    pub prefix_len: u8,
}

impl IpCidr {
    /// Parses a CIDR string (`"192.168.1.0/24"`, `"fd00::/8"`) or bare host IP (`"192.168.1.1"` -> `/32`).
    pub fn parse(raw: &str) -> Result<Self, RuntimeError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(RuntimeError::Protocol("empty CIDR".into()));
        }
        let (addr_part, prefix_opt) = match trimmed.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (trimmed, None),
        };
        let ip: IpAddr = addr_part
            .parse()
            .map_err(|_| RuntimeError::Protocol(format!("invalid CIDR IP '{trimmed}'")))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix_len = match prefix_opt {
                    Some(p) => p.parse::<u8>().map_err(|_| {
                        RuntimeError::Protocol(format!("invalid IPv4 prefix '{trimmed}'"))
                    })?,
                    None => 32,
                };
                if prefix_len > 32 {
                    return Err(RuntimeError::Protocol(format!(
                        "IPv4 prefix > 32 in '{trimmed}'"
                    )));
                }
                let mask = ipv4_mask(prefix_len);
                let net = Ipv4Addr::from(u32::from(v4) & mask);
                Ok(Self {
                    network: IpAddr::V4(net),
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                let prefix_len = match prefix_opt {
                    Some(p) => p.parse::<u8>().map_err(|_| {
                        RuntimeError::Protocol(format!("invalid IPv6 prefix '{trimmed}'"))
                    })?,
                    None => 128,
                };
                if prefix_len > 128 {
                    return Err(RuntimeError::Protocol(format!(
                        "IPv6 prefix > 128 in '{trimmed}'"
                    )));
                }
                let mask = ipv6_mask(prefix_len);
                let net = Ipv6Addr::from(u128::from(v6) & mask);
                Ok(Self {
                    network: IpAddr::V6(net),
                    prefix_len,
                })
            }
        }
    }

    /// Returns `true` if `ip` falls inside this CIDR (canonicalizing IPv4-mapped IPv6 addresses
    /// like `::ffff:10.0.0.1` to IPv4 so ACL rules cannot be bypassed via dual-stack encoding).
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let canonical = canonicalize_ip(ip);
        match (self.network, canonical) {
            (IpAddr::V4(net), IpAddr::V4(target)) => {
                let mask = ipv4_mask(self.prefix_len);
                (u32::from(target) & mask) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(target)) => {
                let mask = ipv6_mask(self.prefix_len);
                (u128::from(target) & mask) == u128::from(net)
            }
            _ => false,
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl FromStr for IpCidr {
    type Err = RuntimeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for IpCidr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for IpCidr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[inline]
const fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

#[inline]
const fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

#[inline]
const fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Default RFC 1918 + IPv6 ULA private CIDRs allowed by [`HomeGateConfig`].
/// Public internet targets and loopback (`127.0.0.0/8`, `::1`) are denied by default.
#[must_use]
pub fn default_home_gate_allowed_cidrs() -> Vec<IpCidr> {
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
        .into_iter()
        .map(|raw| IpCidr::parse(raw).expect("built-in CIDR must be valid"))
        .collect()
}

/// Configuration for [`AnyTlsHomeGateServer`].
///
/// Supports loading TLS certificates/keys either from disk (`cert_pem_path` / `key_pem_path`)
/// or directly from in-memory PEM bytes (`cert_pem_inline` / `key_pem_inline`) for hermetic
/// integration tests.
#[derive(Clone)]
pub struct HomeGateConfig {
    pub listen: SocketAddr,
    pub cert_pem_path: PathBuf,
    pub key_pem_path: PathBuf,
    /// Optional in-memory PEM certificate chain (overrides `cert_pem_path` when `Some`).
    pub cert_pem_inline: Option<Vec<u8>>,
    /// Optional in-memory PEM private key (overrides `key_pem_path` when `Some`).
    pub key_pem_inline: Option<Vec<u8>>,
    /// Pre-shared `AnyTLS` password (never logged or emitted by `Debug`).
    pub password: String,
    /// Allowed destination IP prefixes (default: RFC 1918 private + IPv6 ULA).
    pub allowed_cidrs: Vec<IpCidr>,
    /// Explicitly allow non-whitelisted public targets (default `false` — never an open proxy).
    pub allow_all_targets: bool,
    /// Enable `UoT` v2 (`sp.v2.udp-over-tcp.arpa:0`) UDP forwarding under the same ACL (default `true`).
    pub allow_udp: bool,
    /// Optional TLS ALPN list (empty = accept any client ALPN without rejecting).
    pub alpn: Vec<String>,
    /// Maximum concurrent authenticated sessions (default `64`).
    pub max_sessions: usize,
    /// Timeout covering TLS 1.3 handshake + `AnyTLS` auth header (default `10 s`).
    pub handshake_timeout: Duration,
    /// Idle session timeout without incoming frames (default `180 s`).
    pub idle_timeout: Duration,
}

impl fmt::Debug for HomeGateConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HomeGateConfig")
            .field("listen", &self.listen)
            .field("cert_pem_path", &self.cert_pem_path)
            .field("key_pem_path", &self.key_pem_path)
            .field("has_inline_pem", &self.cert_pem_inline.is_some())
            .field("has_inline_key", &self.key_pem_inline.is_some())
            .field("password", &"<redacted>")
            .field("allowed_cidrs", &self.allowed_cidrs)
            .field("allow_all_targets", &self.allow_all_targets)
            .field("allow_udp", &self.allow_udp)
            .field("alpn", &self.alpn)
            .field("max_sessions", &self.max_sessions)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .finish_non_exhaustive()
    }
}

impl HomeGateConfig {
    /// Constructs a disk-PEM configuration with safe private-network ACL defaults.
    #[must_use]
    pub fn from_pem_files(
        listen: SocketAddr,
        cert_pem_path: impl Into<PathBuf>,
        key_pem_path: impl Into<PathBuf>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            listen,
            cert_pem_path: cert_pem_path.into(),
            key_pem_path: key_pem_path.into(),
            cert_pem_inline: None,
            key_pem_inline: None,
            password: password.into(),
            allowed_cidrs: default_home_gate_allowed_cidrs(),
            allow_all_targets: false,
            allow_udp: true,
            alpn: Vec::new(),
            max_sessions: DEFAULT_HOME_GATE_MAX_SESSIONS,
            handshake_timeout: DEFAULT_HOME_GATE_HANDSHAKE_TIMEOUT,
            idle_timeout: DEFAULT_HOME_GATE_IDLE_TIMEOUT,
        }
    }

    /// Constructs an in-memory PEM configuration (ideal for hermetic unit/integration tests).
    #[must_use]
    pub fn from_pem_bytes(
        listen: SocketAddr,
        cert_pem: Vec<u8>,
        key_pem: Vec<u8>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            listen,
            cert_pem_path: PathBuf::new(),
            key_pem_path: PathBuf::new(),
            cert_pem_inline: Some(cert_pem),
            key_pem_inline: Some(key_pem),
            password: password.into(),
            allowed_cidrs: default_home_gate_allowed_cidrs(),
            allow_all_targets: false,
            allow_udp: true,
            alpn: Vec::new(),
            max_sessions: DEFAULT_HOME_GATE_MAX_SESSIONS,
            handshake_timeout: DEFAULT_HOME_GATE_HANDSHAKE_TIMEOUT,
            idle_timeout: DEFAULT_HOME_GATE_IDLE_TIMEOUT,
        }
    }
}

/// Sanitized runtime telemetry snapshot of [`AnyTlsHomeGateServer`] (never contains secrets).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HomeGateStatsSnapshot {
    pub running: bool,
    pub listen: String,
    pub cert_fingerprint: String,
    pub active_sessions: usize,
    pub total_sessions: u64,
    pub total_streams: u64,
    pub auth_failures: u64,
    pub acl_denied: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

#[derive(Debug)]
struct HomeGateStatsInner {
    running: AtomicBool,
    listen: String,
    cert_fingerprint: String,
    active_sessions: AtomicUsize,
    total_sessions: AtomicU64,
    total_streams: AtomicU64,
    auth_failures: AtomicU64,
    acl_denied: AtomicU64,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
}

impl HomeGateStatsInner {
    fn new(listen: SocketAddr, cert_fingerprint: String) -> Self {
        Self {
            running: AtomicBool::new(true),
            listen: listen.to_string(),
            cert_fingerprint,
            active_sessions: AtomicUsize::new(0),
            total_sessions: AtomicU64::new(0),
            total_streams: AtomicU64::new(0),
            auth_failures: AtomicU64::new(0),
            acl_denied: AtomicU64::new(0),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> HomeGateStatsSnapshot {
        HomeGateStatsSnapshot {
            running: self.running.load(Ordering::Acquire),
            listen: self.listen.clone(),
            cert_fingerprint: self.cert_fingerprint.clone(),
            active_sessions: self.active_sessions.load(Ordering::Relaxed),
            total_sessions: self.total_sessions.load(Ordering::Relaxed),
            total_streams: self.total_streams.load(Ordering::Relaxed),
            auth_failures: self.auth_failures.load(Ordering::Relaxed),
            acl_denied: self.acl_denied.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
        }
    }
}

/// Cloneable read-only handle to query [`HomeGateStatsSnapshot`] from control APIs.
#[derive(Debug, Clone)]
pub struct HomeGateStatsHandle {
    inner: Arc<HomeGateStatsInner>,
}

impl HomeGateStatsHandle {
    #[must_use]
    pub fn snapshot(&self) -> HomeGateStatsSnapshot {
        self.inner.snapshot()
    }
}

/// Safe client configuration snippet + `WRL v1` home-routing rule template (never contains a
/// plaintext password).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HomeGateClientSnippet {
    pub node_name: String,
    pub anytls_uri_template: String,
    pub profile_node: serde_json::Value,
    pub wrl_rule: String,
}

/// Generates a password-redacted client node snippet and a valid `WRL v1` home-routing rule
/// template for Lave mobile/desktop clients connecting back to [`AnyTlsHomeGateServer`].
#[must_use]
pub fn generate_home_gate_client_snippet(
    host: &str,
    port: u16,
    sni: &str,
    fingerprint_hex: &str,
    home_cidrs: &[&str],
    home_domains: &[&str],
) -> HomeGateClientSnippet {
    let host_clean = host.trim();
    let sni_clean = if sni.trim().is_empty() {
        host_clean
    } else {
        sni.trim()
    };
    let fp_clean = fingerprint_hex.trim().to_ascii_lowercase();
    let host_uri = if host_clean.contains(':') && !host_clean.starts_with('[') {
        format!("[{host_clean}]")
    } else {
        host_clean.to_owned()
    };
    let anytls_uri_template = format!(
        "anytls://{HOME_GATE_PASSWORD_PLACEHOLDER}@{host_uri}:{port}?sni={sni_clean}&fingerprint={fp_clean}&alpn=h2,http/1.1&udp=1#{DEFAULT_HOME_GATE_NODE_NAME}"
    );
    let mut profile_node = serde_json::json!({
        "name": DEFAULT_HOME_GATE_NODE_NAME,
        "kind": "anytls",
        "server": host_clean,
        "port": port,
        "sni": sni_clean,
        "fingerprint": fp_clean,
        "alpn": ["h2", "http/1.1"],
        "udp": true,
    });
    if let Some(obj) = profile_node.as_object_mut() {
        obj.insert(
            "password".to_owned(),
            serde_json::Value::String(HOME_GATE_PASSWORD_PLACEHOLDER.to_owned()),
        );
    }

    let mut clauses: Vec<String> = Vec::with_capacity(home_cidrs.len() + home_domains.len());
    for raw_cidr in home_cidrs {
        let c = raw_cidr.trim();
        if !c.is_empty() {
            clauses.push(format!("ip({c})"));
        }
    }
    for raw_domain in home_domains {
        let d = raw_domain.trim().trim_start_matches('.');
        if !d.is_empty() {
            clauses.push(format!("suffix({d})"));
        }
    }
    if clauses.is_empty() {
        clauses.push("ip(192.168.1.0/24)".to_owned());
    }
    let expr = clauses.join(" || ");
    let wrl_rule =
        format!("version 1\nrule {expr} -> \"{DEFAULT_HOME_GATE_NODE_NAME}\" @dns(real)");

    HomeGateClientSnippet {
        node_name: DEFAULT_HOME_GATE_NODE_NAME.to_owned(),
        anytls_uri_template,
        profile_node,
        wrl_rule,
    }
}

#[derive(Debug, Clone)]
struct HomeGateAcl {
    allowed_cidrs: Arc<[IpCidr]>,
    allow_all_targets: bool,
    allow_udp: bool,
}

impl HomeGateAcl {
    fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        if self.allow_all_targets {
            return true;
        }
        self.allowed_cidrs.iter().any(|cidr| cidr.contains(ip))
    }
}

/// Running native `AnyTLS` v2 Home Gate inbound server.
pub struct AnyTlsHomeGateServer {
    local_addr: SocketAddr,
    cert_fingerprint: String,
    stats: Arc<HomeGateStatsInner>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
    _self_reg: crate::local_guard::ListenRegistration,
}

impl fmt::Debug for AnyTlsHomeGateServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnyTlsHomeGateServer")
            .field("local_addr", &self.local_addr)
            .field("cert_fingerprint", &self.cert_fingerprint)
            .finish_non_exhaustive()
    }
}

impl AnyTlsHomeGateServer {
    /// Validates TLS PEM material & credentials, binds the listener, and spawns the `AnyTLS` v2
    /// accept loop.
    pub async fn start(config: HomeGateConfig) -> Result<Self, RuntimeError> {
        if config.password.is_empty() {
            return Err(RuntimeError::Protocol(
                "home gate password must not be empty".into(),
            ));
        }
        let (cert_chain, private_key) = load_pem_identity(&config)?;
        let cert_fingerprint = sha256_hex_lower(cert_chain[0].as_ref());

        let provider = crate::tls::crypto_provider();
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| RuntimeError::Tls(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)
            .map_err(|e| RuntimeError::Tls(e.to_string()))?;
        if !config.alpn.is_empty() {
            server_cfg.alpn_protocols = config.alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        }
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind(config.listen).await?;
        let local_addr = listener.local_addr()?;

        let expected_hash = password_hash(&config.password);
        let acl = Arc::new(HomeGateAcl {
            allowed_cidrs: config.allowed_cidrs.into_boxed_slice().into(),
            allow_all_targets: config.allow_all_targets,
            allow_udp: config.allow_udp,
        });
        let stats = Arc::new(HomeGateStatsInner::new(
            local_addr,
            cert_fingerprint.clone(),
        ));
        // Authenticated sessions and unauthenticated handshakes use separate budgets so idle
        // internet sockets that never authenticate cannot starve legitimate clients.
        let permits = Arc::new(Semaphore::new(config.max_sessions.max(1)));
        let preauth_permits = Arc::new(Semaphore::new(
            config
                .max_sessions
                .max(1)
                .saturating_mul(PREAUTH_SLOTS_PER_SESSION),
        ));
        let preauth_per_ip: Arc<std::sync::Mutex<HashMap<IpAddr, usize>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let handshake_timeout = config.handshake_timeout.max(Duration::from_millis(200));
        let idle_timeout = config.idle_timeout.max(Duration::from_secs(1));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let stats_loop = Arc::clone(&stats);
        let accept_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let Ok((tcp, peer)) = accepted else {
                    // EMFILE and friends: back off instead of spinning a core.
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                };
                let Some(ip_slot) = PreauthIpSlot::try_new(&preauth_per_ip, peer.ip()) else {
                    drop(tcp);
                    continue;
                };
                let Ok(preauth) = Arc::clone(&preauth_permits).try_acquire_owned() else {
                    drop(tcp);
                    continue;
                };
                let _ = tcp.set_nodelay(true);
                let acc = acceptor.clone();
                let acl_ref = Arc::clone(&acl);
                let st = Arc::clone(&stats_loop);
                let session_permits = Arc::clone(&permits);
                tokio::spawn(async move {
                    handle_home_gate_session(
                        tcp,
                        acc,
                        expected_hash,
                        acl_ref,
                        st,
                        handshake_timeout,
                        idle_timeout,
                        (preauth, ip_slot),
                        session_permits,
                    )
                    .await;
                });
            }
            stats_loop.running.store(false, Ordering::Release);
        });

        Ok(Self {
            local_addr,
            cert_fingerprint,
            stats,
            shutdown_tx,
            accept_task: Some(accept_task),
            _self_reg: crate::local_guard::register_listen_socket(local_addr),
        })
    }

    /// Returns the actual bound listening socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the lowercase 64-character SHA-256 hex fingerprint of the leaf TLS certificate
    /// for client pinning.
    #[must_use]
    pub fn cert_fingerprint_hex(&self) -> &str {
        &self.cert_fingerprint
    }

    /// Returns a current sanitized statistics snapshot.
    #[must_use]
    pub fn snapshot(&self) -> HomeGateStatsSnapshot {
        self.stats.snapshot()
    }

    /// Returns a cloneable read-only handle for control APIs to inspect Home Gate telemetry.
    #[must_use]
    pub fn stats_handle(&self) -> HomeGateStatsHandle {
        HomeGateStatsHandle {
            inner: Arc::clone(&self.stats),
        }
    }

    /// Gracefully stops the listener task and marks the server as stopped.
    pub async fn stop(mut self) {
        self.stats.running.store(false, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            let _ = handle.await;
        }
    }
}

fn load_pem_identity(
    config: &HomeGateConfig,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), RuntimeError> {
    let certs: Vec<CertificateDer<'static>> = if let Some(ref pem_bytes) = config.cert_pem_inline {
        CertificateDer::pem_slice_iter(pem_bytes)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| RuntimeError::Tls(format!("invalid inline certificate PEM: {e}")))?
    } else {
        load_certs_from_path(&config.cert_pem_path)?
    };
    if certs.is_empty() {
        return Err(RuntimeError::Tls(
            "home gate certificate PEM contains no certificates".into(),
        ));
    }
    let key: PrivateKeyDer<'static> = if let Some(ref key_bytes) = config.key_pem_inline {
        PrivateKeyDer::from_pem_slice(key_bytes)
            .map_err(|e| RuntimeError::Tls(format!("invalid inline private key PEM: {e}")))?
    } else {
        load_key_from_path(&config.key_pem_path)?
    };
    Ok((certs, key))
}

fn load_certs_from_path(path: &Path) -> Result<Vec<CertificateDer<'static>>, RuntimeError> {
    if path.as_os_str().is_empty() {
        return Err(RuntimeError::Tls(
            "home gate certificate path is empty".into(),
        ));
    }
    CertificateDer::pem_file_iter(path)
        .map_err(|e| {
            RuntimeError::Tls(format!(
                "failed to open certificate {}: {e}",
                path.display()
            ))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            RuntimeError::Tls(format!(
                "failed to parse certificate {}: {e}",
                path.display()
            ))
        })
}

fn load_key_from_path(path: &Path) -> Result<PrivateKeyDer<'static>, RuntimeError> {
    if path.as_os_str().is_empty() {
        return Err(RuntimeError::Tls(
            "home gate private key path is empty".into(),
        ));
    }
    PrivateKeyDer::from_pem_file(path).map_err(|e| {
        RuntimeError::Tls(format!(
            "failed to load private key {}: {e}",
            path.display()
        ))
    })
}

fn sha256_hex_lower(der: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

#[inline]
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Per-source-IP count of in-flight unauthenticated connections (released on drop).
struct PreauthIpSlot {
    map: Arc<std::sync::Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl PreauthIpSlot {
    fn try_new(map: &Arc<std::sync::Mutex<HashMap<IpAddr, usize>>>, ip: IpAddr) -> Option<Self> {
        let ip = canonicalize_ip(ip);
        let mut guard = map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = guard.entry(ip).or_insert(0);
        if *count >= MAX_PREAUTH_PER_IP {
            return None;
        }
        *count += 1;
        drop(guard);
        Some(Self {
            map: Arc::clone(map),
            ip,
        })
    }
}

impl Drop for PreauthIpSlot {
    fn drop(&mut self) {
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = guard.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.ip);
            }
        }
    }
}

struct SessionCounterGuard {
    stats: Arc<HomeGateStatsInner>,
}

impl Drop for SessionCounterGuard {
    fn drop(&mut self) {
        self.stats.active_sessions.fetch_sub(1, Ordering::AcqRel);
    }
}

enum OutboundFrame {
    ServerSettings,
    SynAck {
        stream_id: u32,
        error: Option<&'static str>,
    },
    Psh {
        stream_id: u32,
        data: Vec<u8>,
    },
    Fin {
        stream_id: u32,
    },
    HeartResponse {
        stream_id: u32,
    },
}

impl OutboundFrame {
    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::ServerSettings => {
                encode_frame(
                    FrameCommand::ServerSettings,
                    0,
                    SERVER_SETTINGS_V2_PAYLOAD,
                    out,
                );
            }
            Self::SynAck { stream_id, error } => {
                let payload = error.map_or(&[][..], str::as_bytes);
                encode_frame(FrameCommand::SynAck, *stream_id, payload, out);
            }
            Self::Psh { stream_id, data } => {
                for chunk in data.chunks(ALIGNED_UPLINK_CHUNK) {
                    encode_frame(FrameCommand::Psh, *stream_id, chunk, out);
                }
            }
            Self::Fin { stream_id } => {
                encode_frame(FrameCommand::Fin, *stream_id, &[], out);
            }
            Self::HeartResponse { stream_id } => {
                encode_frame(FrameCommand::HeartResponse, *stream_id, &[], out);
            }
        }
    }
}

enum StreamMsg {
    Data(Vec<u8>),
    ClientFin,
}

enum StreamEntry {
    AwaitingTarget { buf: Vec<u8> },
    Open(mpsc::Sender<StreamMsg>),
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn handle_home_gate_session(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    expected_hash: [u8; 32],
    acl: Arc<HomeGateAcl>,
    stats: Arc<HomeGateStatsInner>,
    handshake_timeout: Duration,
    idle_timeout: Duration,
    preauth: (tokio::sync::OwnedSemaphorePermit, PreauthIpSlot),
    session_permits: Arc<Semaphore>,
) {
    let Ok(Ok(mut tls)) = timeout(handshake_timeout, acceptor.accept(tcp)).await else {
        return;
    };

    // AnyTLS authentication prefix: 32-byte SHA-256(password) + 2-byte padding_len + padding.
    let auth_ok = timeout(handshake_timeout, async {
        let mut client_hash = [0u8; 32];
        tls.read_exact(&mut client_hash).await?;
        let mut pad_len_raw = [0u8; 2];
        tls.read_exact(&mut pad_len_raw).await?;
        let pad_len = usize::from(u16::from_be_bytes(pad_len_raw));
        if pad_len > MAX_AUTH_PADDING_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "auth padding too large",
            ));
        }
        if pad_len > 0 {
            let mut sink = vec![0u8; pad_len];
            tls.read_exact(&mut sink).await?;
        }
        Ok(constant_time_eq_32(&client_hash, &expected_hash))
    })
    .await;

    match auth_ok {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            stats.auth_failures.fetch_add(1, Ordering::Relaxed);
            let _ = tls.shutdown().await;
            return;
        }
        Ok(Err(_)) | Err(_) => {
            return;
        }
    }
    // Authenticated: release the unauthenticated budget and claim a real session slot.
    drop(preauth);
    let Ok(_session_permit) = session_permits.try_acquire_owned() else {
        let _ = tls.shutdown().await;
        return;
    };

    stats.total_sessions.fetch_add(1, Ordering::Relaxed);
    stats.active_sessions.fetch_add(1, Ordering::AcqRel);
    let _session_guard = SessionCounterGuard {
        stats: Arc::clone(&stats),
    };

    let (tls_read, mut tls_write) = tokio::io::split(tls);
    let mut reader = BufReader::with_capacity(16_384, tls_read);
    let (out_tx, mut out_rx) = mpsc::channel::<OutboundFrame>(128);

    let stats_writer = Arc::clone(&stats);
    let writer_task = tokio::spawn(async move {
        let mut wire = Vec::with_capacity(32_768);
        while let Some(first) = out_rx.recv().await {
            wire.clear();
            first.encode_into(&mut wire);
            let mut batched = 1usize;
            while batched < 16 && wire.len() < 49_152 {
                match out_rx.try_recv() {
                    Ok(next) => {
                        next.encode_into(&mut wire);
                        batched += 1;
                    }
                    Err(_) => break,
                }
            }
            if tls_write.write_all(&wire).await.is_err() || tls_write.flush().await.is_err() {
                break;
            }
            stats_writer
                .bytes_tx
                .fetch_add(wire.len() as u64, Ordering::Relaxed);
        }
        let _ = tls_write.shutdown().await;
    });

    let mut streams: HashMap<u32, StreamEntry> = HashMap::new();
    let mut hdr_buf = [0u8; FrameHeader::WIRE_LEN];

    loop {
        let read_res = timeout(idle_timeout, reader.read_exact(&mut hdr_buf)).await;
        match read_res {
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => break,
        }
        let hdr = FrameHeader::decode_infallible(hdr_buf);
        let payload_len = usize::from(hdr.length);
        let mut payload = if payload_len > 0 {
            let mut buf = vec![0u8; payload_len];
            match timeout(idle_timeout, reader.read_exact(&mut buf)).await {
                Ok(Ok(_)) => buf,
                Ok(Err(_)) | Err(_) => break,
            }
        } else {
            Vec::new()
        };
        stats.bytes_rx.fetch_add(
            (FrameHeader::WIRE_LEN + payload_len) as u64,
            Ordering::Relaxed,
        );

        match hdr.command {
            FrameCommand::Settings => {
                if out_tx.send(OutboundFrame::ServerSettings).await.is_err() {
                    break;
                }
            }
            FrameCommand::HeartRequest => {
                if out_tx
                    .send(OutboundFrame::HeartResponse {
                        stream_id: hdr.stream_id,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            FrameCommand::Alert => break,
            FrameCommand::Syn => {
                if streams.len() >= MAX_STREAMS_PER_SESSION {
                    let _ = out_tx
                        .send(OutboundFrame::SynAck {
                            stream_id: hdr.stream_id,
                            error: Some("too many streams"),
                        })
                        .await;
                    let _ = out_tx
                        .send(OutboundFrame::Fin {
                            stream_id: hdr.stream_id,
                        })
                        .await;
                    continue;
                }
                if streams.contains_key(&hdr.stream_id) {
                    continue;
                }
                stats.total_streams.fetch_add(1, Ordering::Relaxed);
                streams.insert(
                    hdr.stream_id,
                    StreamEntry::AwaitingTarget { buf: Vec::new() },
                );
            }
            FrameCommand::Psh => {
                let mut open_spec: Option<(SocksTarget, Vec<u8>)> = None;
                let mut reject_reason: Option<&'static str> = None;
                let mut forward_tx: Option<mpsc::Sender<StreamMsg>> = None;

                if let Some(entry) = streams.get_mut(&hdr.stream_id) {
                    match entry {
                        StreamEntry::AwaitingTarget { buf } => {
                            if buf.len().saturating_add(payload.len()) > MAX_TARGET_HEADER_BYTES {
                                reject_reason = Some("target header too large");
                            } else {
                                buf.extend_from_slice(&payload);
                                match decode_socks_target_wire(buf, true) {
                                    Ok(Some((target, consumed))) => {
                                        let early = if consumed < buf.len() {
                                            buf[consumed..].to_vec()
                                        } else {
                                            Vec::new()
                                        };
                                        open_spec = Some((target, early));
                                    }
                                    Ok(None) => {}
                                    Err(()) => {
                                        reject_reason = Some("invalid target address");
                                    }
                                }
                            }
                        }
                        StreamEntry::Open(tx) => {
                            forward_tx = Some(tx.clone());
                        }
                    }
                }

                if let Some(reason) = reject_reason {
                    streams.remove(&hdr.stream_id);
                    let _ = out_tx
                        .send(OutboundFrame::SynAck {
                            stream_id: hdr.stream_id,
                            error: Some(reason),
                        })
                        .await;
                    let _ = out_tx
                        .send(OutboundFrame::Fin {
                            stream_id: hdr.stream_id,
                        })
                        .await;
                } else if let Some((target, early)) = open_spec {
                    let (tx, rx) = mpsc::channel::<StreamMsg>(64);
                    if !early.is_empty() {
                        let _ = tx.try_send(StreamMsg::Data(early));
                    }
                    streams.insert(hdr.stream_id, StreamEntry::Open(tx));
                    let is_uot = matches!(
                        &target.address,
                        Address::Domain(d) if d.as_str().eq_ignore_ascii_case(UOT_V2_DOMAIN)
                    );
                    let sid = hdr.stream_id;
                    let out = out_tx.clone();
                    let acl_ref = Arc::clone(&acl);
                    let st = Arc::clone(&stats);
                    if is_uot {
                        tokio::spawn(async move {
                            handle_uot_v2_stream(sid, rx, out, acl_ref, st, idle_timeout).await;
                        });
                    } else {
                        tokio::spawn(async move {
                            handle_tcp_stream(sid, target, rx, out, acl_ref, st, idle_timeout)
                                .await;
                        });
                    }
                } else if let Some(tx) = forward_tx
                    && !payload.is_empty()
                    && tx
                        .send(StreamMsg::Data(std::mem::take(&mut payload)))
                        .await
                        .is_err()
                {
                    streams.remove(&hdr.stream_id);
                }
            }
            FrameCommand::Fin => {
                if let Some(entry) = streams.remove(&hdr.stream_id) {
                    match entry {
                        StreamEntry::Open(tx) => {
                            let _ = tx.send(StreamMsg::ClientFin).await;
                        }
                        StreamEntry::AwaitingTarget { .. } => {
                            let _ = out_tx
                                .send(OutboundFrame::Fin {
                                    stream_id: hdr.stream_id,
                                })
                                .await;
                        }
                    }
                }
            }
            FrameCommand::Waste
            | FrameCommand::UpdatePaddingScheme
            | FrameCommand::SynAck
            | FrameCommand::HeartResponse
            | FrameCommand::ServerSettings
            | FrameCommand::Unknown(_) => {}
        }
    }

    drop(streams);
    drop(out_tx);
    let _ = writer_task.await;
}

/// Decodes a SOCKS5 wire address (`ATYP + ADDR + PORT`) from the front of `buf`.
/// Returns `Ok(None)` if incomplete, `Ok(Some((target, consumed)))` on success, or `Err(())` if malformed.
fn decode_socks_target_wire(
    buf: &[u8],
    allow_zero_port: bool,
) -> Result<Option<(SocksTarget, usize)>, ()> {
    if buf.is_empty() {
        return Ok(None);
    }
    let atyp = buf[0];
    let (addr_slice, port_offset) = match atyp {
        1 => {
            if buf.len() < 1 + 4 + 2 {
                return Ok(None);
            }
            (&buf[1..5], 5usize)
        }
        4 => {
            if buf.len() < 1 + 16 + 2 {
                return Ok(None);
            }
            (&buf[1..17], 17usize)
        }
        3 => {
            if buf.len() < 2 {
                return Ok(None);
            }
            let len = usize::from(buf[1]);
            if len == 0 {
                return Err(());
            }
            if buf.len() < 2 + len + 2 {
                return Ok(None);
            }
            (&buf[2..2 + len], 2 + len)
        }
        _ => return Err(()),
    };
    let port_bytes = [buf[port_offset], buf[port_offset + 1]];
    let target = SocksTarget::parse_with_options(atyp, addr_slice, port_bytes, allow_zero_port)
        .map_err(|_| ())?;
    Ok(Some((target, port_offset + 2)))
}

enum AclResolveOutcome {
    Allowed(Vec<SocketAddr>),
    Denied,
    ResolveFailed,
}

/// Resolves `target` and validates every candidate IP against `acl` before any socket connects
/// (prevents DNS-rebinding bypass of private-LAN ACLs).
async fn resolve_and_check_acl(
    target: &SocksTarget,
    acl: &HomeGateAcl,
    stats: &HomeGateStatsInner,
) -> AclResolveOutcome {
    match &target.address {
        Address::Ipv4(ip) => {
            let ip_addr = IpAddr::V4(*ip);
            if acl.is_ip_allowed(ip_addr) {
                AclResolveOutcome::Allowed(vec![SocketAddr::new(ip_addr, target.port)])
            } else {
                stats.acl_denied.fetch_add(1, Ordering::Relaxed);
                AclResolveOutcome::Denied
            }
        }
        Address::Ipv6(ip) => {
            let ip_addr = IpAddr::V6(*ip);
            if acl.is_ip_allowed(ip_addr) {
                AclResolveOutcome::Allowed(vec![SocketAddr::new(ip_addr, target.port)])
            } else {
                stats.acl_denied.fetch_add(1, Ordering::Relaxed);
                AclResolveOutcome::Denied
            }
        }
        Address::Domain(domain) => {
            let Ok(Ok(addrs)) = timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host((domain.as_str(), target.port)),
            )
            .await
            else {
                return AclResolveOutcome::ResolveFailed;
            };
            let resolved: Vec<SocketAddr> = addrs.collect();
            if resolved.is_empty() {
                return AclResolveOutcome::ResolveFailed;
            }
            let allowed: Vec<SocketAddr> = resolved
                .into_iter()
                .filter(|sa| acl.is_ip_allowed(sa.ip()))
                .collect();
            if allowed.is_empty() {
                stats.acl_denied.fetch_add(1, Ordering::Relaxed);
                AclResolveOutcome::Denied
            } else {
                AclResolveOutcome::Allowed(allowed)
            }
        }
    }
}

async fn connect_first_allowed_tcp(addrs: &[SocketAddr]) -> std::io::Result<TcpStream> {
    let mut last_err = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no target addr");
    for &sa in addrs {
        match timeout(TARGET_DIAL_TIMEOUT, TcpStream::connect(sa)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = e,
            Err(_) => {
                last_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "target dial timeout");
            }
        }
    }
    Err(last_err)
}

#[allow(clippy::too_many_lines)]
async fn handle_tcp_stream(
    stream_id: u32,
    target: SocksTarget,
    mut rx: mpsc::Receiver<StreamMsg>,
    out_tx: mpsc::Sender<OutboundFrame>,
    acl: Arc<HomeGateAcl>,
    stats: Arc<HomeGateStatsInner>,
    idle_timeout: Duration,
) {
    if target.port == 0 {
        let _ = out_tx
            .send(OutboundFrame::SynAck {
                stream_id,
                error: Some("invalid port"),
            })
            .await;
        let _ = out_tx.send(OutboundFrame::Fin { stream_id }).await;
        return;
    }

    let addrs = match resolve_and_check_acl(&target, &acl, &stats).await {
        AclResolveOutcome::Allowed(a) => a,
        AclResolveOutcome::Denied => {
            let _ = out_tx
                .send(OutboundFrame::SynAck {
                    stream_id,
                    error: Some("acl denied"),
                })
                .await;
            let _ = out_tx.send(OutboundFrame::Fin { stream_id }).await;
            return;
        }
        AclResolveOutcome::ResolveFailed => {
            let _ = out_tx
                .send(OutboundFrame::SynAck {
                    stream_id,
                    error: Some("resolve failed"),
                })
                .await;
            let _ = out_tx.send(OutboundFrame::Fin { stream_id }).await;
            return;
        }
    };

    let Ok(dst_stream) = connect_first_allowed_tcp(&addrs).await else {
        let _ = out_tx
            .send(OutboundFrame::SynAck {
                stream_id,
                error: Some("dial failed"),
            })
            .await;
        let _ = out_tx.send(OutboundFrame::Fin { stream_id }).await;
        return;
    };

    if out_tx
        .send(OutboundFrame::SynAck {
            stream_id,
            error: None,
        })
        .await
        .is_err()
    {
        return;
    }

    let (mut dst_read, mut dst_write) = dst_stream.into_split();
    let mut read_buf = vec![0u8; 32_768];
    let mut uplink_closed = false;
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);

    loop {
        tokio::select! {
            () = &mut sleep => break,
            msg = rx.recv(), if !uplink_closed => {
                match msg {
                    Some(StreamMsg::Data(data)) => {
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        if dst_write.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    Some(StreamMsg::ClientFin) | None => {
                        uplink_closed = true;
                        let _ = dst_write.shutdown().await;
                        sleep.as_mut().reset(tokio::time::Instant::now() + HALF_CLOSE_DRAIN_TIMEOUT);
                    }
                }
            }
            res = dst_read.read(&mut read_buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let next_timeout = if uplink_closed {
                            HALF_CLOSE_DRAIN_TIMEOUT
                        } else {
                            idle_timeout
                        };
                        sleep.as_mut().reset(tokio::time::Instant::now() + next_timeout);
                        if out_tx
                            .send(OutboundFrame::Psh {
                                stream_id,
                                data: read_buf[..n].to_vec(),
                            })
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
        }
    }

    let _ = out_tx.send(OutboundFrame::Fin { stream_id }).await;
}

#[allow(clippy::too_many_lines)]
async fn handle_uot_v2_stream(
    stream_id: u32,
    mut rx: mpsc::Receiver<StreamMsg>,
    out_tx: mpsc::Sender<OutboundFrame>,
    acl: Arc<HomeGateAcl>,
    stats: Arc<HomeGateStatsInner>,
    idle_timeout: Duration,
) {
    if !acl.allow_udp {
        let _ = out_tx
            .send(OutboundFrame::SynAck {
                stream_id,
                error: Some("udp disabled"),
            })
            .await;
        let _ = out_tx.send(OutboundFrame::Fin { stream_id }).await;
        return;
    }

    if out_tx
        .send(OutboundFrame::SynAck {
            stream_id,
            error: None,
        })
        .await
        .is_err()
    {
        return;
    }

    let uot_idle = idle_timeout.min(Duration::from_secs(60));
    let mut in_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut setup_done = false;
    let mut is_connect = false;
    let mut connect_dst: Option<SocketAddr> = None;

    let Ok(udp_v4) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).await
    else {
        let _ = out_tx.send(OutboundFrame::Fin { stream_id }).await;
        return;
    };
    let udp_v6 = UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
        .await
        .ok();

    let mut ubuf_v4 = vec![0u8; 8192];
    let mut ubuf_v6 = vec![0u8; 8192];
    let sleep = tokio::time::sleep(uot_idle);
    tokio::pin!(sleep);

    loop {
        let recv_v6 = async {
            if let Some(ref s6) = udp_v6 {
                s6.recv_from(&mut ubuf_v6).await
            } else {
                std::future::pending().await
            }
        };

        tokio::select! {
            () = &mut sleep => break,
            msg = rx.recv() => {
                match msg {
                    Some(StreamMsg::Data(chunk)) => {
                        if in_buf.len().saturating_add(chunk.len()) > MAX_UOT_RX_BUF {
                            break;
                        }
                        in_buf.extend_from_slice(&chunk);
                        sleep.as_mut().reset(tokio::time::Instant::now() + uot_idle);

                        if !setup_done {
                            if in_buf.is_empty() {
                                continue;
                            }
                            let flag = in_buf[0];
                            if flag > 1 {
                                break;
                            }
                            match decode_socks_target_wire(&in_buf[1..], true) {
                                Ok(Some((default_target, consumed))) => {
                                    in_buf.drain(..=consumed);
                                    is_connect = flag == 1;
                                    if is_connect {
                                        if default_target.port == 0 {
                                            break;
                                        }
                                        match resolve_and_check_acl(&default_target, &acl, &stats).await {
                                            AclResolveOutcome::Allowed(addrs) => {
                                                connect_dst = addrs.first().copied();
                                            }
                                            AclResolveOutcome::Denied | AclResolveOutcome::ResolveFailed => {
                                                break;
                                            }
                                        }
                                    }
                                    setup_done = true;
                                }
                                Ok(None) => continue,
                                Err(()) => break,
                            }
                        }

                        if is_connect {
                            while in_buf.len() >= 2 {
                                let len = usize::from(u16::from_be_bytes([in_buf[0], in_buf[1]]));
                                if in_buf.len() < 2 + len {
                                    break;
                                }
                                let payload = in_buf[2..2 + len].to_vec();
                                in_buf.drain(..2 + len);
                                if let Some(dst) = connect_dst {
                                    let _ = send_udp_datagram(&udp_v4, udp_v6.as_ref(), dst, &payload).await;
                                }
                            }
                        } else {
                            let mut malformed = false;
                            loop {
                                match decode_uot_v2_datagram(&in_buf) {
                                    Ok(Some(dg)) => {
                                        let target = dg.target;
                                        let payload = dg.payload.to_vec();
                                        let consumed = dg.consumed;
                                        in_buf.drain(..consumed);
                                        if let AclResolveOutcome::Allowed(addrs) =
                                            resolve_and_check_acl(&target, &acl, &stats).await
                                            && let Some(&dst) = addrs.first()
                                        {
                                            let _ = send_udp_datagram(&udp_v4, udp_v6.as_ref(), dst, &payload).await;
                                        }
                                    }
                                    Ok(None) => break,
                                    Err(_) => {
                                        malformed = true;
                                        break;
                                    }
                                }
                            }
                            if malformed {
                                break;
                            }
                        }
                    }
                    Some(StreamMsg::ClientFin) | None => break,
                }
            }
            res4 = udp_v4.recv_from(&mut ubuf_v4), if setup_done => {
                if let Ok((n, src)) = res4
                    && n > 0
                {
                    sleep.as_mut().reset(tokio::time::Instant::now() + uot_idle);
                    if !send_uot_reply(&out_tx, stream_id, is_connect, src, &ubuf_v4[..n]).await {
                        return;
                    }
                }
            }
            res6 = recv_v6, if setup_done => {
                if let Ok((n, src)) = res6
                    && n > 0
                {
                    sleep.as_mut().reset(tokio::time::Instant::now() + uot_idle);
                    if !send_uot_reply(&out_tx, stream_id, is_connect, src, &ubuf_v6[..n]).await {
                        return;
                    }
                }
            }
        }
    }

    let _ = out_tx.send(OutboundFrame::Fin { stream_id }).await;
}

async fn send_udp_datagram(
    udp_v4: &UdpSocket,
    udp_v6: Option<&UdpSocket>,
    dst: SocketAddr,
    payload: &[u8],
) -> std::io::Result<usize> {
    match dst {
        SocketAddr::V4(_) => udp_v4.send_to(payload, dst).await,
        SocketAddr::V6(_) => {
            if let Some(s6) = udp_v6 {
                s6.send_to(payload, dst).await
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "IPv6 UDP socket unavailable",
                ))
            }
        }
    }
}

async fn send_uot_reply(
    out_tx: &mpsc::Sender<OutboundFrame>,
    stream_id: u32,
    is_connect: bool,
    src: SocketAddr,
    payload: &[u8],
) -> bool {
    let mut encoded = Vec::with_capacity(payload.len() + 32);
    if is_connect {
        if payload.len() > usize::from(u16::MAX) {
            return true;
        }
        encoded.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        encoded.extend_from_slice(payload);
    } else {
        let src_target = match canonicalize_ip(src.ip()) {
            IpAddr::V4(v4) => SocksTarget {
                address: Address::Ipv4(v4),
                port: src.port(),
            },
            IpAddr::V6(v6) => SocksTarget {
                address: Address::Ipv6(v6),
                port: src.port(),
            },
        };
        if encode_uot_v2_datagram(&src_target, payload, &mut encoded).is_err() {
            return true;
        }
    }
    out_tx
        .send(OutboundFrame::Psh {
            stream_id,
            data: encoded,
        })
        .await
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anytls_client::{
        AnyTlsNodeConfig, AnyTlsSessionPool, PoolPolicy, open_anytls_owned_cold_traced,
        open_anytls_stream, open_anytls_uot_v2, relay_tcp_anytls_owned,
        try_open_anytls_owned_pooled_traced,
    };
    use crate::smart_route::SmartRouteEngine;
    use lave_core::anytls::{encode_uot_v2_setup, md5_hex};
    use lave_core::profile::NetworkKind;
    use lave_core::wrl::{WrlAction, WrlDnsMode, WrlEngine, WrlQuery};

    /// Generates an ephemeral self-signed ECDSA P-256 cert + key PEM pair via `openssl` in a
    /// temporary directory and immediately removes all temp files (zero keys committed to git).
    fn generate_ephemeral_test_pem() -> (Vec<u8>, Vec<u8>) {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "lave-home-gate-pem-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp pem dir");
        let key_path = dir.join("key.pem");
        let cert_path = dir.join("cert.pem");
        let cnf_path = dir.join("ext.cnf");
        std::fs::write(
            &cnf_path,
            "[req]\ndistinguished_name = dn\nx509_extensions = v3_req\nprompt = no\n\
             [dn]\nCN = home-gate.test\n\
             [v3_req]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature\n\
             extendedKeyUsage = serverAuth\nsubjectAltName = DNS:home-gate.test,IP:127.0.0.1\n",
        )
        .expect("write openssl config");

        let st_key = std::process::Command::new("openssl")
            .args([
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
            ])
            .arg(&key_path)
            .status()
            .expect("openssl ecparam must run");
        assert!(st_key.success(), "openssl ecparam failed");

        let st_cert = std::process::Command::new("openssl")
            .args(["req", "-new", "-x509", "-key"])
            .arg(&key_path)
            .args(["-out"])
            .arg(&cert_path)
            .args(["-days", "1", "-config"])
            .arg(&cnf_path)
            .status()
            .expect("openssl req must run");
        assert!(st_cert.success(), "openssl req failed");

        let cert_pem = std::fs::read(&cert_path).expect("read cert pem");
        let key_pem = std::fs::read(&key_path).expect("read key pem");
        let _ = std::fs::remove_dir_all(&dir);
        (cert_pem, key_pem)
    }

    async fn spawn_tcp_echo_server() -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });
        (addr, task)
    }

    #[test]
    fn ip_cidr_matches_ipv4_ipv6_and_canonicalizes_ipv4_mapped_ipv6() {
        let lan = IpCidr::parse("10.0.0.0/24").unwrap();
        assert!(lan.contains("10.0.0.1".parse().unwrap()));
        assert!(lan.contains("10.0.0.254".parse().unwrap()));
        assert!(!lan.contains("10.0.1.1".parse().unwrap()));
        // IPv4-mapped IPv6 inside 10.0.0.0/24 matches, while mapped public IP is strictly rejected.
        assert!(lan.contains("::ffff:10.0.0.42".parse().unwrap()));
        assert!(!lan.contains("::ffff:1.1.1.1".parse().unwrap()));

        let ula = IpCidr::parse("fc00::/7").unwrap();
        assert!(ula.contains("fd12:3456::1".parse().unwrap()));
        assert!(!ula.contains("2001:db8::1".parse().unwrap()));
        assert!(IpCidr::parse("10.0.0.1/33").is_err());
        assert!(IpCidr::parse("fd00::/129").is_err());

        // Debug redaction check: password & private key must NEVER appear in Debug output!
        let cfg = HomeGateConfig::from_pem_bytes(
            "127.0.0.1:18443".parse().unwrap(),
            b"CERT_DATA".to_vec(),
            b"TOP_SECRET_PRIVATE_KEY_MATERIAL".to_vec(),
            "SuperSecretHomePass!2026",
        );
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("SuperSecretHomePass!2026"));
        assert!(!dbg.contains("TOP_SECRET_PRIVATE_KEY_MATERIAL"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn generate_home_gate_client_snippet_omits_password_and_compiles_in_wrl_v1() {
        let fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let snippet = generate_home_gate_client_snippet(
            "home.example.com",
            18443,
            "home.example.com",
            fp,
            &["10.0.0.0/24"],
            &["lan", "home.example.com"],
        );
        assert_eq!(snippet.node_name, DEFAULT_HOME_GATE_NODE_NAME);
        assert!(
            snippet
                .anytls_uri_template
                .contains(HOME_GATE_PASSWORD_PLACEHOLDER)
        );
        assert!(snippet.anytls_uri_template.contains(fp));
        assert_eq!(
            snippet.profile_node["password"],
            HOME_GATE_PASSWORD_PLACEHOLDER
        );
        assert_eq!(snippet.profile_node["fingerprint"], fp);

        // Generated WRL v1 rule MUST compile cleanly and route home targets with @dns(real)!
        let engine = WrlEngine::compile(&snippet.wrl_rule).expect("generated WRL must compile");
        let q_lan_ip = WrlQuery::simple("10.0.0.10", 443, NetworkKind::Tcp);
        let d1 = engine.decide(&q_lan_ip);
        let lave_core::WrlDecisionOutcome::Matched(m1) = d1 else {
            panic!("expected 10.0.0.10 to match home gate rule");
        };
        assert_eq!(m1.action, WrlAction::parse(DEFAULT_HOME_GATE_NODE_NAME));
        assert_eq!(m1.modifiers.dns, WrlDnsMode::Real);

        let q_lan_dom = WrlQuery::simple("nas.lan", 80, NetworkKind::Tcp);
        let lave_core::WrlDecisionOutcome::Matched(m2) = engine.decide(&q_lan_dom) else {
            panic!("expected nas.lan to match home gate rule");
        };
        assert_eq!(m2.action, WrlAction::parse(DEFAULT_HOME_GATE_NODE_NAME));

        let q_ddns = WrlQuery::simple("home.example.com", 443, NetworkKind::Tcp);
        assert!(matches!(
            engine.decide(&q_ddns),
            lave_core::WrlDecisionOutcome::Matched(_)
        ));

        // Unrelated public domain with resolved public IP must NOT match the home gate rule.
        let mut q_pub = WrlQuery::simple("example.com", 443, NetworkKind::Tcp);
        q_pub.resolved_ip = Some("93.184.216.34".parse().unwrap());
        assert!(matches!(
            engine.decide(&q_pub),
            lave_core::WrlDecisionOutcome::NoMatch
        ));
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn e2e_anytls_client_to_home_gate_pinned_pool_reuse_heartbeat_retrans_and_acl() {
        let (cert_pem, key_pem) = generate_ephemeral_test_pem();
        let test_auth = "example-home-gate-e2e";
        let mut cfg = HomeGateConfig::from_pem_bytes(
            "127.0.0.1:0".parse().unwrap(),
            cert_pem,
            key_pem,
            test_auth,
        );
        // Explicitly allow 127.0.0.1/32 for loopback echo testing while denying 1.1.1.1 / 8.8.8.8!
        cfg.allowed_cidrs = vec![IpCidr::parse("127.0.0.1/32").unwrap()];

        let server = AnyTlsHomeGateServer::start(cfg)
            .await
            .expect("start Home Gate server");
        let listen = server.local_addr();
        let fp = server.cert_fingerprint_hex().to_owned();
        assert_eq!(fp.len(), 64);

        let (echo_addr, echo_task) = spawn_tcp_echo_server().await;
        let echo_target = SocksTarget::from_host_port("127.0.0.1", echo_addr.port()).unwrap();

        let node = AnyTlsNodeConfig::new_direct(
            "HomeGate".to_owned(),
            "127.0.0.1".to_owned(),
            listen.port(),
            "home-gate.test".to_owned(),
            test_auth.to_owned(),
            vec!["h2".to_owned(), "http/1.1".to_owned()],
            &fp,
            true,
        )
        .expect("valid pinned AnyTlsNodeConfig");

        // Configure WP3 warm pool with fast 40 ms v2 heartbeat so we verify live HeartRequest/Response!
        let mut policy = PoolPolicy::openwrt();
        policy.heartbeat_interval = Duration::from_millis(40);
        let pool = Arc::new(AnyTlsSessionPool::with_policy(policy, true));
        let smart = Arc::new(SmartRouteEngine::new_with_seed(17));
        pool.attach_smart_route(Some(Arc::clone(&smart)));
        let _ = pool.record_proxy_flow_activity("HomeGate");

        // 1. Cold stream #1 with TLS-pinned handshake + full relay + clean recycle into warm pool!
        let (mut sess1, _t1) = open_anytls_owned_cold_traced(
            &node,
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            &echo_target,
            &[],
            Some(&pool),
        )
        .await
        .expect("cold dial to Home Gate must succeed");
        assert!(!sess1.is_from_pool());
        assert_eq!(sess1.peer_ip(), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));

        let (mut app1, relay_client1) = tokio::io::duplex(16_384);
        let app1_task = tokio::spawn(async move {
            let msg = b"hello-home-gate-stream-1";
            app1.write_all(msg).await.unwrap();
            let mut got = vec![0u8; msg.len()];
            app1.read_exact(&mut got).await.unwrap();
            app1.shutdown().await.unwrap();
            got
        });
        let out1 = relay_tcp_anytls_owned(relay_client1, &mut sess1, |_| {}).await;
        let echoed1 = app1_task.await.unwrap();
        assert_eq!(echoed1, b"hello-home-gate-stream-1");
        assert!(!out1.upstream_aborted);
        assert_eq!(
            sess1.server_settings().version,
            2,
            "Home Gate must advertise ServerSettings v=2"
        );
        // Clean finish (delta_retrans = 0) recycles the TLS session into the WP3 warm pool!
        sess1.finish_and_try_recycle_with_info(Some(crate::TcpInfoSnapshot {
            tcpi_rtt: 12_000,
            tcpi_min_rtt: 10_000,
            tcpi_total_retrans: 0,
        }));
        assert_eq!(pool.len_for("HomeGate"), 1);

        // Wait ~120 ms so the WP3 background monitor sends v2 HeartRequest and receives HeartResponse!
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            pool.heartbeats_ok() >= 1,
            "WP3 monitor must complete at least 1 v2 heartbeat against Home Gate, got {}",
            pool.heartbeats_ok()
        );

        // 2. Stream #2 reuses the SAME warm TLS session from pool (0-RTT hit, stream_id = 2)!
        let (mut sess2, _t2) =
            try_open_anytls_owned_pooled_traced("HomeGate", &echo_target, &[], &pool)
                .await
                .expect("stream #2 must hit the warm pool");
        assert!(sess2.is_from_pool());
        assert_eq!(sess2.stream_id(), 2);

        let (mut app2, relay_client2) = tokio::io::duplex(16_384);
        let app2_task = tokio::spawn(async move {
            let msg = b"reused-warm-stream-2";
            app2.write_all(msg).await.unwrap();
            let mut got = vec![0u8; msg.len()];
            app2.read_exact(&mut got).await.unwrap();
            app2.shutdown().await.unwrap();
            got
        });
        let _ = relay_tcp_anytls_owned(relay_client2, &mut sess2, |_| {}).await;
        assert_eq!(app2_task.await.unwrap(), b"reused-warm-stream-2");
        assert_eq!(pool.snapshot().hits, 1);

        // Now simulate severe TCP retransmissions (delta_retrans = 7) at stream #2 close:
        // MUST evict instead of recycling into pool, demote peer_ip, and feed SmartRoute!
        sess2.finish_and_try_recycle_with_info(Some(crate::TcpInfoSnapshot {
            tcpi_rtt: 180_000,
            tcpi_min_rtt: 10_000,
            tcpi_total_retrans: 7,
        }));
        assert_eq!(
            pool.len_for("HomeGate"),
            0,
            "high-retrans session must NOT be recycled back to warm pool"
        );
        assert_eq!(pool.snapshot().retrans_evicted, 1);
        assert_eq!(
            pool.warm_pool_snapshot(Some("HomeGate")).retrans_ip_demoted,
            1
        );

        // 3. Concurrent multiplexed streams over a SINGLE authenticated TLS session!
        let (mut raw_tls, _) =
            crate::anytls_client::connect_anytls_tls(&node, &[IpAddr::V4(Ipv4Addr::LOCALHOST)])
                .await
                .expect("connect raw mux TLS");
        let mut init_wire = Vec::new();
        lave_core::anytls::encode_prewarm_with_scheme(
            test_auth,
            &lave_core::anytls::PaddingScheme::default_scheme(),
            &mut init_wire,
        );
        lave_core::anytls::encode_open_stream(10, &echo_target, &mut init_wire);
        lave_core::anytls::encode_frame(FrameCommand::Psh, 10, b"mux-stream-10", &mut init_wire);
        lave_core::anytls::encode_frame(FrameCommand::Fin, 10, &[], &mut init_wire);
        lave_core::anytls::encode_open_stream(11, &echo_target, &mut init_wire);
        lave_core::anytls::encode_frame(FrameCommand::Psh, 11, b"mux-stream-11", &mut init_wire);
        lave_core::anytls::encode_frame(FrameCommand::Fin, 11, &[], &mut init_wire);
        raw_tls.write_all(&init_wire).await.unwrap();
        raw_tls.flush().await.unwrap();

        let mut got10 = Vec::new();
        let mut got11 = Vec::new();
        let mut fin10 = false;
        let mut fin11 = false;
        let mut hdr_raw = [0u8; FrameHeader::WIRE_LEN];
        timeout(Duration::from_secs(5), async {
            while !(fin10 && fin11) {
                raw_tls.read_exact(&mut hdr_raw).await.unwrap();
                let h = FrameHeader::decode_infallible(hdr_raw);
                let mut body = vec![0u8; usize::from(h.length)];
                if !body.is_empty() {
                    raw_tls.read_exact(&mut body).await.unwrap();
                }
                match (h.command, h.stream_id) {
                    (FrameCommand::Psh, 10) => got10.extend_from_slice(&body),
                    (FrameCommand::Psh, 11) => got11.extend_from_slice(&body),
                    (FrameCommand::Fin, 10) => fin10 = true,
                    (FrameCommand::Fin, 11) => fin11 = true,
                    _ => {}
                }
            }
        })
        .await
        .expect("concurrent mux streams must complete");
        assert_eq!(got10, b"mux-stream-10");
        assert_eq!(got11, b"mux-stream-11");
        drop(raw_tls);

        // 4. Wrong password MUST be rejected and increment auth_failures.
        let bad_pw_node = AnyTlsNodeConfig::new_direct(
            "HomeGate-BadPw".to_owned(),
            "127.0.0.1".to_owned(),
            listen.port(),
            "home-gate.test".to_owned(),
            "wrong-password".to_owned(),
            vec!["h2".to_owned()],
            &fp,
            true,
        )
        .unwrap();
        let bad_pw_res = open_anytls_stream(
            &bad_pw_node,
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            &echo_target,
        )
        .await;
        assert!(bad_pw_res.is_err(), "wrong password must be rejected");

        // 5. Wrong TLS cert fingerprint MUST be rejected at TLS handshake.
        let wrong_fp = format!("{}{}", md5_hex(b"wrong1"), md5_hex(b"wrong2"));
        let bad_fp_node = AnyTlsNodeConfig::new_direct(
            "HomeGate-BadFp".to_owned(),
            "127.0.0.1".to_owned(),
            listen.port(),
            "home-gate.test".to_owned(),
            test_auth.to_owned(),
            vec!["h2".to_owned()],
            &wrong_fp,
            true,
        )
        .unwrap();
        let bad_fp_res = open_anytls_stream(
            &bad_fp_node,
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            &echo_target,
        )
        .await;
        assert!(
            bad_fp_res.is_err(),
            "mismatched SHA-256 cert fingerprint must fail TLS pinning"
        );

        // 6. ACL MUST deny non-whitelisted public destination (1.1.1.1:80).
        let public_target = SocksTarget::from_host_port("1.1.1.1", 80).unwrap();
        let acl_res =
            open_anytls_stream(&node, &[IpAddr::V4(Ipv4Addr::LOCALHOST)], &public_target).await;
        assert!(
            acl_res.is_err(),
            "non-whitelisted public destination must be denied by Home Gate ACL"
        );

        // Wait briefly for server stats to settle and verify telemetry snapshot.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let snap = server.snapshot();
        assert!(snap.running);
        assert_eq!(snap.cert_fingerprint, fp);
        assert!(snap.total_sessions >= 3);
        assert!(snap.total_streams >= 5);
        assert!(snap.auth_failures >= 1);
        assert!(snap.acl_denied >= 1);
        assert!(snap.bytes_tx > 0);
        assert!(snap.bytes_rx > 0);

        echo_task.abort();
        server.stop().await;
    }

    #[tokio::test]
    async fn e2e_home_gate_uot_v2_udp_forwarding_and_acl_enforcement() {
        let (cert_pem, key_pem) = generate_ephemeral_test_pem();
        let test_auth = "example-home-gate-uot";
        let mut cfg = HomeGateConfig::from_pem_bytes(
            "127.0.0.1:0".parse().unwrap(),
            cert_pem,
            key_pem,
            test_auth,
        );
        cfg.allowed_cidrs = vec![IpCidr::parse("127.0.0.1/32").unwrap()];

        let server = AnyTlsHomeGateServer::start(cfg).await.unwrap();
        let fp = server.cert_fingerprint_hex().to_owned();

        // Spawn a local UDP echo target inside the allowed 127.0.0.1/32 CIDR.
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = udp_echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], peer).await;
            }
        });

        let node = AnyTlsNodeConfig::new_direct(
            "HomeGate-UDP".to_owned(),
            "127.0.0.1".to_owned(),
            server.local_addr().port(),
            "home-gate.test".to_owned(),
            test_auth.to_owned(),
            vec!["h2".to_owned()],
            &fp,
            true,
        )
        .unwrap();

        let allowed_target = SocksTarget::from_host_port("127.0.0.1", echo_addr.port()).unwrap();
        let denied_target = SocksTarget::from_host_port("8.8.8.8", 53).unwrap();
        let mut init_uot = Vec::new();
        encode_uot_v2_setup(&allowed_target, &mut init_uot);
        encode_uot_v2_datagram(&denied_target, b"blocked-dns", &mut init_uot).unwrap();
        encode_uot_v2_datagram(&allowed_target, b"home-udp-ping", &mut init_uot).unwrap();

        let (mut uot_r, uot_w, _) =
            open_anytls_uot_v2(&node, &[IpAddr::V4(Ipv4Addr::LOCALHOST)], &init_uot)
                .await
                .expect("open UoT v2 stream");

        let mut rx_buf = Vec::new();
        let reply = timeout(Duration::from_secs(5), async {
            loop {
                let chunk = uot_r.read_chunk().await.unwrap().expect("uot reply chunk");
                rx_buf.extend_from_slice(&chunk);
                if let Some(dg) = decode_uot_v2_datagram(&rx_buf).unwrap() {
                    break (dg.target, dg.payload.to_vec());
                }
            }
        })
        .await
        .expect("must receive echoed UoT v2 datagram");

        assert_eq!(reply.0, allowed_target);
        assert_eq!(reply.1, b"home-udp-ping");

        let _ = uot_w.send_fin().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            server.snapshot().acl_denied >= 1,
            "UoT v2 datagram to 8.8.8.8:53 must be blocked by Home Gate ACL"
        );

        echo_task.abort();
        server.stop().await;
    }
    /// Airport `AnyTLS` nodes rarely pin a leaf certificate: a fingerprint-less node must dial
    /// with `skip-cert-verify`, and must be refused under system-CA validation when the server
    /// presents an untrusted (self-signed) chain.
    #[tokio::test]
    async fn fingerprintless_anytls_nodes_use_insecure_or_system_ca_verification() {
        let (cert_pem, key_pem) = generate_ephemeral_test_pem();
        let test_auth = "example-ca-mode-e2e";
        let mut cfg = HomeGateConfig::from_pem_bytes(
            "127.0.0.1:0".parse().unwrap(),
            cert_pem,
            key_pem,
            test_auth,
        );
        cfg.allowed_cidrs = vec![IpCidr::parse("127.0.0.1/32").unwrap()];
        let server = AnyTlsHomeGateServer::start(cfg)
            .await
            .expect("start Home Gate server");
        let port = server.local_addr().port();
        let (echo_addr, echo_task) = spawn_tcp_echo_server().await;
        let echo_target = SocksTarget::from_host_port("127.0.0.1", echo_addr.port()).unwrap();

        let node_from = |extra: serde_json::Value| {
            let mut raw = serde_json::json!({
                "name": "Airport", "type": "anytls", "server": "127.0.0.1", "port": port,
                "password": test_auth, "sni": "home-gate.test", "alpn": ["h2", "http/1.1"]
            });
            raw.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let spec: lave_core::profile::ProfileNode = serde_json::from_value(raw).unwrap();
            AnyTlsNodeConfig::from_profile_node(&spec).expect("fingerprint is optional")
        };

        let insecure = node_from(serde_json::json!({ "skip-cert-verify": true }));
        assert_eq!(insecure.cert_mode, crate::tls::NodeCertMode::Insecure);
        let (mut reader, writer, _) =
            open_anytls_stream(&insecure, &[IpAddr::V4(Ipv4Addr::LOCALHOST)], &echo_target)
                .await
                .expect("skip-cert-verify node must dial a self-signed server");
        writer.write_payload(b"insecure-mode").await.unwrap();
        let mut got = [0u8; 13];
        reader.read_exact_logical(&mut got).await.unwrap();
        assert_eq!(&got, b"insecure-mode");
        drop((reader, writer));

        let system_ca = node_from(serde_json::json!({}));
        assert_eq!(system_ca.cert_mode, crate::tls::NodeCertMode::SystemCa);
        let refused =
            open_anytls_stream(&system_ca, &[IpAddr::V4(Ipv4Addr::LOCALHOST)], &echo_target).await;
        assert!(
            refused.is_err(),
            "system-CA mode must reject an untrusted self-signed certificate"
        );

        let pinned = node_from(serde_json::json!({ "fingerprint": server.cert_fingerprint_hex() }));
        assert!(matches!(
            pinned.cert_mode,
            crate::tls::NodeCertMode::Pinned(_)
        ));
        open_anytls_stream(&pinned, &[IpAddr::V4(Ipv4Addr::LOCALHOST)], &echo_target)
            .await
            .expect("pinned node still dials");

        echo_task.abort();
        server.stop().await;
    }

    /// AUDIT (pre-auth DoS): the session semaphore is taken *before* the TLS handshake and
    /// `AnyTLS` auth, so `max_sessions` idle TCP connections from an unauthenticated internet
    /// peer (re-opened every `handshake_timeout`) lock every legitimate client out.
    #[tokio::test]
    async fn audit_unauthenticated_idle_sockets_must_not_starve_home_gate_sessions() {
        let (cert_pem, key_pem) = generate_ephemeral_test_pem();
        let test_auth = "example-audit-preauth";
        let mut cfg = HomeGateConfig::from_pem_bytes(
            "127.0.0.1:0".parse().unwrap(),
            cert_pem,
            key_pem,
            test_auth,
        );
        cfg.allowed_cidrs = vec![IpCidr::parse("127.0.0.1/32").unwrap()];
        cfg.max_sessions = 2;
        let server = AnyTlsHomeGateServer::start(cfg).await.unwrap();
        let fp = server.cert_fingerprint_hex().to_owned();
        let (echo_addr, echo_task) = spawn_tcp_echo_server().await;

        // Attacker: two plain TCP connections that never speak TLS.
        let _idle_a = TcpStream::connect(server.local_addr()).await.unwrap();
        let _idle_b = TcpStream::connect(server.local_addr()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let node = AnyTlsNodeConfig::new_direct(
            "HomeGate".to_owned(),
            "127.0.0.1".to_owned(),
            server.local_addr().port(),
            "home-gate.test".to_owned(),
            test_auth.to_owned(),
            vec!["h2".to_owned()],
            &fp,
            true,
        )
        .unwrap();
        let target = SocksTarget::from_host_port("127.0.0.1", echo_addr.port()).unwrap();
        let res = timeout(
            Duration::from_secs(3),
            open_anytls_stream(&node, &[IpAddr::V4(Ipv4Addr::LOCALHOST)], &target),
        )
        .await;
        let ok = matches!(res, Ok(Ok(_)));
        echo_task.abort();
        server.stop().await;
        assert!(
            ok,
            "legitimate client was refused while 2 unauthenticated idle sockets hold all permits"
        );
    }
}
