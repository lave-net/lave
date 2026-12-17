//! Native Trojan (TLS + SHA-224 auth) TCP/UDP client, chained `SOCKS5`-over-Trojan
//! negotiation, and HTTP/HTTPS health probing (`#![forbid(unsafe_code)]`).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use lave_core::anytls::parse_cert_fingerprint_hex;
use lave_core::profile::ProfileNode;
use lave_core::socks::{Address, SocksTarget};
use rustls::pki_types::ServerName;
use sha2::{Digest as _, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::RuntimeError;
use crate::anytls_client::{Socks5HopConfig, WarmPoolSnapshot};
use crate::tls::{build_platform_tls_connector, build_trojan_tls_connector};

const TROJAN_CMD_CONNECT: u8 = 0x01;
const TROJAN_CMD_UDP_ASSOCIATE: u8 = 0x03;
const TROJAN_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const TROJAN_TLS_TIMEOUT: Duration = Duration::from_secs(8);
pub(crate) const TROJAN_SOCKS_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TROJAN_UDP_PAYLOAD: usize = 65_507;
/// Conservative idle TTL for pre-handshaked Trojan TLS 1.3 connections (`8 s`, below typical
/// Trojan server pre-auth handshake timeouts so idle sockets are evicted before server close).
pub const TROJAN_WARM_IDLE_TTL: Duration = Duration::from_secs(8);
/// Conservative idle TTL for pre-authenticated `Trojan -> SOCKS5` chained streams (`15 s`).
pub const CHAINED_SOCKS5_IDLE_TTL: Duration = Duration::from_secs(15);
const DEFAULT_TROJAN_MAX_PER_NODE: usize = 8;
const DEFAULT_CHAINED_MAX_PER_NODE: usize = 4;

/// Precompiled Trojan node configuration (SHA-224 hex password hash + reusable `TlsConnector`).
#[derive(Clone)]
pub struct TrojanNodeConfig {
    pub host: String,
    pub port: u16,
    pub sni: String,
    pub password_hash: [u8; 56],
    pub connector: TlsConnector,
    pub udp: bool,
}

impl std::fmt::Debug for TrojanNodeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrojanNodeConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("sni", &self.sni)
            .field("udp", &self.udp)
            .finish_non_exhaustive()
    }
}

/// Computes the 56-byte lowercase ASCII hex SHA-224 digest required by the Trojan protocol.
#[must_use]
pub fn trojan_password_hash(password: &str) -> [u8; 56] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha224::digest(password.as_bytes());
    let mut out = [0u8; 56];
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX[usize::from(b >> 4)];
        out[i * 2 + 1] = HEX[usize::from(b & 0x0f)];
    }
    out
}

impl TrojanNodeConfig {
    pub fn from_profile_node(node: &ProfileNode) -> Result<Self, RuntimeError> {
        if node.kind != "trojan" || node.port == 0 || node.server.trim().is_empty() {
            return Err(RuntimeError::Protocol("invalid trojan node".into()));
        }
        let password = node
            .password
            .as_deref()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| RuntimeError::Protocol("missing trojan password".into()))?;
        let sni = node
            .sni
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(node.server.trim())
            .to_owned();
        let pin = match node.fingerprint.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => Some(
                parse_cert_fingerprint_hex(raw)
                    .map_err(|_| RuntimeError::Protocol("invalid trojan fingerprint".into()))?,
            ),
            _ => None,
        };
        let alpn: Vec<String> = node.alpn.clone().unwrap_or_default();
        let skip_verify = node.skip_cert_verify.unwrap_or(false);
        let connector = build_trojan_tls_connector(&alpn, pin, skip_verify)?;
        Ok(Self {
            host: node.server.trim().to_owned(),
            port: node.port,
            sni,
            password_hash: trojan_password_hash(password),
            connector,
            udp: node.udp.unwrap_or(true),
        })
    }
}

/// Encodes a Trojan request header (`56B SHA224-hex + CRLF + CMD + SOCKS5_ADDR + CRLF + early`).
#[must_use]
pub fn encode_trojan_request(
    password_hash: &[u8; 56],
    cmd: u8,
    target: &SocksTarget,
    early_payload: &[u8],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(password_hash.len() + 5 + target.wire_len() + early_payload.len());
    out.extend_from_slice(password_hash);
    out.extend_from_slice(b"\r\n");
    out.push(cmd);
    target.encode_wire(&mut out);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(early_payload);
    out
}

/// Appends one Trojan UDP datagram frame (`SOCKS5_ADDR + LEN(2B BE) + CRLF + PAYLOAD`).
pub fn encode_trojan_udp_packet(
    target: &SocksTarget,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), RuntimeError> {
    if payload.len() > MAX_TROJAN_UDP_PAYLOAD {
        return Err(RuntimeError::Protocol(
            "trojan udp payload too large".into(),
        ));
    }
    let len = u16::try_from(payload.len())
        .map_err(|_| RuntimeError::Protocol("trojan udp payload too large".into()))?;
    target.encode_wire(out);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(payload);
    Ok(())
}

/// Parses one Trojan UDP datagram frame from the front of `buf`.
/// Returns `Ok(None)` when more bytes are needed from the TLS stream.
pub fn try_decode_trojan_udp_packet(
    buf: &[u8],
) -> Result<Option<(SocksTarget, Vec<u8>, usize)>, RuntimeError> {
    Ok(borrow_trojan_udp_packet(buf)?
        .map(|(target, payload, consumed)| (target, payload.to_vec(), consumed)))
}

type BorrowedDatagram<'a> = (SocksTarget, &'a [u8], usize);

/// A relay can validate the peer and strip an inner SOCKS header in the
/// receive buffer before allocating the final packet for delivery.
pub(crate) fn borrow_trojan_udp_packet(
    buf: &[u8],
) -> Result<Option<BorrowedDatagram<'_>>, RuntimeError> {
    if buf.is_empty() {
        return Ok(None);
    }
    let atyp = buf[0];
    let (addr_slice, after_addr) = match atyp {
        1 => {
            if buf.len() < 1 + 4 + 2 + 2 + 2 {
                return Ok(None);
            }
            (&buf[1..5], 5usize)
        }
        4 => {
            if buf.len() < 1 + 16 + 2 + 2 + 2 {
                return Ok(None);
            }
            (&buf[1..17], 17usize)
        }
        3 => {
            if buf.len() < 2 {
                return Ok(None);
            }
            let dlen = usize::from(buf[1]);
            let need = 2 + dlen + 2 + 2 + 2;
            if buf.len() < need {
                return Ok(None);
            }
            (&buf[2..2 + dlen], 2 + dlen)
        }
        _ => {
            return Err(RuntimeError::Protocol(format!(
                "invalid trojan udp atyp: {atyp}"
            )));
        }
    };
    let port_bytes = [buf[after_addr], buf[after_addr + 1]];
    let len = usize::from(u16::from_be_bytes([
        buf[after_addr + 2],
        buf[after_addr + 3],
    ]));
    if buf[after_addr + 4] != b'\r' || buf[after_addr + 5] != b'\n' {
        return Err(RuntimeError::Protocol("invalid trojan udp framing".into()));
    }
    let header_len = after_addr + 6;
    if buf.len() < header_len + len {
        return Ok(None);
    }
    let target = SocksTarget::parse_with_options(atyp, addr_slice, port_bytes, true)
        .map_err(|e| RuntimeError::Protocol(format!("invalid trojan udp addr: {e}")))?;
    let payload = &buf[header_len..header_len + len];
    Ok(Some((target, payload, header_len + len)))
}

/// Same spacing as the direct TCP and `AnyTLS` paths, including TLS setup.
const TROJAN_HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(100);

/// Returns `true` ONLY when `buf` is strictly safe to replay onto a fresh upstream Trojan stream
/// if an idle pooled TLS socket fails before delivering any downlink byte:
/// - Empty initial buffer (`0` bytes sent yet)
/// - Pure TLS `ClientHello` handshake record (`0x16 0x03 ...`, `HandshakeType::ClientHello == 0x01`)
///   with no trailing `0x17` (TLS 1.3 0-RTT `ApplicationData`)
///
/// Plaintext HTTP requests and TLS 1.3 0-RTT early data strictly return `false` so uncertain writes
/// are NEVER silently duplicated onto a second server!
#[must_use]
pub fn is_replayable_initial_payload(buf: &[u8]) -> bool {
    lave_core::sniff::is_strictly_replayable_tls_client_hello(buf)
}

/// RFC 8305 style IPv6/IPv4 address interleaving so 4 unreachable IPv6 records never starve IPv4.
fn interleave_trojan_addrs(addrs: &[IpAddr], limit: usize) -> Vec<IpAddr> {
    let prefer_v6 = addrs.first().is_some_and(IpAddr::is_ipv6);
    let mut preferred = addrs.iter().copied().filter(|ip| ip.is_ipv6() == prefer_v6);
    let mut other = addrs.iter().copied().filter(|ip| ip.is_ipv6() != prefer_v6);
    let mut out = Vec::with_capacity(addrs.len().min(limit));
    while out.len() < limit {
        let before = out.len();
        if let Some(ip) = preferred.find(|ip| !out.contains(ip)) {
            out.push(ip);
        }
        if out.len() < limit
            && let Some(ip) = other.find(|ip| !out.contains(ip))
        {
            out.push(ip);
        }
        if before == out.len() {
            break;
        }
    }
    out
}

/// Finish certificate-checked TLS before selecting the winner. No application
/// bytes are passed into a candidate, including during early TCP failures.
async fn handshake_candidate(
    connector: TlsConnector,
    sni: ServerName<'static>,
    addr: SocketAddr,
) -> Result<(TlsStream<TcpStream>, IpAddr), RuntimeError> {
    let tcp = crate::connect_tunnel_tcp(addr).await?;
    crate::configure_tunnel_tcp(&tcp);
    let stream = timeout(TROJAN_TLS_TIMEOUT, connector.connect(sni, tcp))
        .await
        .map_err(|_| RuntimeError::Tls("trojan tls handshake timeout".into()))?
        .map_err(|e| RuntimeError::Tls(e.to_string()))?;
    Ok((stream, addr.ip()))
}

async fn dial_trojan_tls(
    node: &TrojanNodeConfig,
    addrs: &[IpAddr],
    dial_deadline: Duration,
) -> Result<(TlsStream<TcpStream>, IpAddr), RuntimeError> {
    dial_trojan_candidates(node, addrs.into(), dial_deadline).await
}

async fn dial_trojan_candidates(
    node: &TrojanNodeConfig,
    addrs: crate::dial::Candidates<'_>,
    dial_deadline: Duration,
) -> Result<(TlsStream<TcpStream>, IpAddr), RuntimeError> {
    if addrs.initial.is_empty() {
        return Err(RuntimeError::Protocol("no trojan server addresses".into()));
    }
    let name = ServerName::try_from(node.sni.clone()).ok();
    let start = |ip: IpAddr| {
        let sni = name
            .clone()
            .unwrap_or_else(|| ServerName::IpAddress(ip.into()));
        handshake_candidate(node.connector.clone(), sni, SocketAddr::new(ip, node.port))
    };
    // Race only the authenticated transport, never the request or caller bytes.
    let race = crate::dial::Race {
        stagger: TROJAN_HAPPY_EYEBALLS_STAGGER,
        parallel: 4,
        limit: 4,
    };
    timeout(
        dial_deadline.min(TROJAN_DIAL_TIMEOUT),
        race.connect(addrs, |ips| interleave_trojan_addrs(ips, 4), start, |_| {}),
    )
    .await
    .map_err(|_| RuntimeError::Timeout)?
}

/// Poll through the TLS layer exactly once, without waiting for network I/O.
/// TLS 1.3 tickets are processed by rustls. EOF, errors or unsolicited
/// application bytes make the connection unusable even when freshly parked.
async fn clean_idle_tls(tls: &mut TlsStream<TcpStream>) -> bool {
    std::future::poll_fn(|cx| {
        let mut byte = [0u8; 1];
        let mut buf = ReadBuf::new(&mut byte);
        Poll::Ready(
            std::pin::Pin::new(&mut *tls)
                .poll_read(cx, &mut buf)
                .is_pending(),
        )
    })
    .await
}

// The router already returns a boxed stream. Keep it in that allocation
// from parking through checkout and relay. A TLS state no longer occupies
// every spare VecDeque slot or every suspended warm/failover future.
type ParkedTls = Box<TlsStream<TcpStream>>;

struct IdleTrojanTls {
    stream: ParkedTls,
    peer_ip: IpAddr,
    created_at: Instant,
}

/// Bounded per-node warm TLS 1.3 pool for Trojan egress nodes.
///
/// Pre-completes TCP + TLS 1.3 handshakes in the background (without transmitting any target
/// hostname or Trojan command), turning cold ~90–120 ms Trojan dials into 0-RTT stream opens.
pub struct TrojanTlsPool {
    generation: AtomicU64,
    idle: StdMutex<HashMap<String, VecDeque<IdleTrojanTls>>>,
    max_per_node: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    prewarmed: AtomicU64,
}

impl std::fmt::Debug for TrojanTlsPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrojanTlsPool")
            .field("max_per_node", &self.max_per_node.load(Ordering::Relaxed))
            .field("hits", &self.hits.load(Ordering::Relaxed))
            .field("misses", &self.misses.load(Ordering::Relaxed))
            .field("prewarmed", &self.prewarmed.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Default for TrojanTlsPool {
    fn default() -> Self {
        Self::new(DEFAULT_TROJAN_MAX_PER_NODE)
    }
}

impl TrojanTlsPool {
    #[must_use]
    pub fn new(max_per_node: usize) -> Self {
        Self {
            generation: AtomicU64::new(0),
            idle: StdMutex::new(HashMap::new()),
            max_per_node: AtomicUsize::new(max_per_node.max(1)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            prewarmed: AtomicU64::new(0),
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn clear(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        let old = std::mem::take(
            &mut *self
                .idle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        drop(old);
    }

    #[must_use]
    pub fn len_for(&self, node_name: &str) -> usize {
        let now = Instant::now();
        let mut map = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(q) = map.get_mut(node_name) else {
            return 0;
        };
        while q
            .front()
            .is_some_and(|e| now.duration_since(e.created_at) > TROJAN_WARM_IDLE_TTL)
        {
            q.pop_front();
        }
        q.len()
    }

    pub fn prune_expired(&self) {
        let now = Instant::now();
        let mut map = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.retain(|_, q| {
            while q
                .front()
                .is_some_and(|e| now.duration_since(e.created_at) > TROJAN_WARM_IDLE_TTL)
            {
                q.pop_front();
            }
            !q.is_empty()
        });
    }

    pub fn push_warm(&self, node_name: &str, stream: TlsStream<TcpStream>, peer_ip: IpAddr) {
        self.park(node_name, Box::new(stream), peer_ip, self.generation());
    }

    fn park(&self, node_name: &str, stream: ParkedTls, peer_ip: IpAddr, generation: u64) {
        let now = Instant::now();
        let cap = self.max_per_node.load(Ordering::Relaxed).max(1);
        let mut map = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.generation() != generation {
            return;
        }
        if map.len() > 16 {
            map.retain(|_, q| {
                while q
                    .front()
                    .is_some_and(|e| now.duration_since(e.created_at) > TROJAN_WARM_IDLE_TTL)
                {
                    q.pop_front();
                }
                !q.is_empty()
            });
        }
        let q = map.entry(node_name.to_owned()).or_default();
        while q
            .front()
            .is_some_and(|e| now.duration_since(e.created_at) > TROJAN_WARM_IDLE_TTL)
        {
            q.pop_front();
        }
        while q.len() >= cap {
            q.pop_front();
        }
        q.push_back(IdleTrojanTls {
            stream,
            peer_ip,
            created_at: now,
        });
        self.prewarmed.fetch_add(1, Ordering::Relaxed);
    }

    /// Pops the freshest live warm TLS stream for `node_name`, discarding expired or peer-closed sockets.
    pub async fn pop_live(&self, node_name: &str) -> Option<(TlsStream<TcpStream>, IpAddr)> {
        self.checkout(node_name)
            .await
            .map(|(stream, ip)| (*stream, ip))
    }

    async fn checkout(&self, node_name: &str) -> Option<(ParkedTls, IpAddr)> {
        loop {
            let mut candidate = {
                let now = Instant::now();
                let mut map = self
                    .idle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let q = map.get_mut(node_name)?;
                while q
                    .back()
                    .is_some_and(|e| now.duration_since(e.created_at) > TROJAN_WARM_IDLE_TTL)
                {
                    q.pop_back();
                }
                q.pop_back()?
            };
            if clean_idle_tls(&mut candidate.stream).await {
                return Some((candidate.stream, candidate.peer_ip));
            }
        }
    }

    pub async fn prewarm_one(
        &self,
        node_name: &str,
        node: &TrojanNodeConfig,
        addrs: &[IpAddr],
    ) -> Result<(), RuntimeError> {
        self.prewarm_current(node_name, node, addrs, self.generation())
            .await
    }

    pub(crate) async fn prewarm_current(
        &self,
        node_name: &str,
        node: &TrojanNodeConfig,
        addrs: &[IpAddr],
        generation: u64,
    ) -> Result<(), RuntimeError> {
        if self.generation() != generation {
            return Ok(());
        }
        let (tls, ip) = dial_trojan_tls(node, addrs, Duration::from_secs(6)).await?;
        self.park(node_name, Box::new(tls), ip, generation);
        Ok(())
    }

    pub fn record_hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn counters(&self) -> (u64, u64, u64) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
            self.prewarmed.load(Ordering::Relaxed),
        )
    }

    #[must_use]
    pub fn total_idle(&self) -> usize {
        let now = Instant::now();
        let mut map = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut total = 0usize;
        map.retain(|_, q| {
            while q
                .front()
                .is_some_and(|e| now.duration_since(e.created_at) > TROJAN_WARM_IDLE_TTL)
            {
                q.pop_front();
            }
            total += q.len();
            !q.is_empty()
        });
        total
    }

    #[must_use]
    pub fn warm_pool_snapshot(
        &self,
        enabled: bool,
        primary_node: Option<&str>,
        target_w: usize,
        chained_idle: usize,
    ) -> WarmPoolSnapshot {
        let idle = primary_node.map_or(0, |n| self.len_for(n));
        let total = self.total_idle().saturating_add(chained_idle);
        let cap = self.max_per_node.load(Ordering::Relaxed);
        WarmPoolSnapshot {
            enabled,
            active_state: if !enabled {
                "disabled"
            } else if total > 0 {
                "warm"
            } else {
                "idle"
            },
            target_w,
            aimd_cap: cap,
            warm_count: idle,
            total_warm_count: total,
            handshakes_last_sec: 0,
            handshakes_throttled: 0,
            heartbeats_sent: 0,
            heartbeats_ok: 0,
            idle_evicted: 0,
            idle_rotated: 0,
            draining_reused: 0,
            draining_aborted_budget: 0,
            stale_hedges: 0,
            stale_hedge_wins: 0,
            retrans_evicted: 0,
            retrans_ip_demoted: 0,
            node_srtt_ms: None,
        }
    }
}

struct IdleChainedSocks5 {
    entry: Option<Box<str>>,
    stream: ParkedTls,
    created_at: Instant,
}

/// Bounded per-exit-node warm pool of pre-authenticated `Trojan -> SOCKS5` tunnels (RFC 1929
/// greeting + username/password completed, ready to send `SOCKS5 CONNECT target` in 1 RTT).
pub struct ChainedSocks5Pool {
    generation: AtomicU64,
    idle: StdMutex<HashMap<String, VecDeque<IdleChainedSocks5>>>,
    max_per_node: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    prewarmed: AtomicU64,
}

impl std::fmt::Debug for ChainedSocks5Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainedSocks5Pool")
            .field("hits", &self.hits.load(Ordering::Relaxed))
            .field("misses", &self.misses.load(Ordering::Relaxed))
            .field("prewarmed", &self.prewarmed.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Default for ChainedSocks5Pool {
    fn default() -> Self {
        Self::new(DEFAULT_CHAINED_MAX_PER_NODE)
    }
}

impl ChainedSocks5Pool {
    #[must_use]
    pub fn new(max_per_node: usize) -> Self {
        Self {
            generation: AtomicU64::new(0),
            idle: StdMutex::new(HashMap::new()),
            max_per_node: AtomicUsize::new(max_per_node.max(1)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            prewarmed: AtomicU64::new(0),
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn clear(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        let old = std::mem::take(
            &mut *self
                .idle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        drop(old);
    }

    #[must_use]
    pub fn len_for(&self, exit_name: &str) -> usize {
        self.len_for_entry(exit_name, None)
    }

    pub(crate) fn len_for_entry(&self, exit_name: &str, entry: Option<&str>) -> usize {
        let now = Instant::now();
        let mut map = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(q) = map.get_mut(exit_name) else {
            return 0;
        };
        while q
            .front()
            .is_some_and(|e| now.duration_since(e.created_at) > CHAINED_SOCKS5_IDLE_TTL)
        {
            q.pop_front();
        }
        q.iter()
            .filter(|item| entry.is_none() || item.entry.as_deref() == entry)
            .count()
    }

    #[must_use]
    pub fn total_idle(&self) -> usize {
        let now = Instant::now();
        let mut map = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut total = 0usize;
        map.retain(|_, q| {
            while q
                .front()
                .is_some_and(|e| now.duration_since(e.created_at) > CHAINED_SOCKS5_IDLE_TTL)
            {
                q.pop_front();
            }
            total += q.len();
            !q.is_empty()
        });
        total
    }

    pub fn prune_expired(&self) {
        let now = Instant::now();
        let mut map = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.retain(|_, q| {
            while q
                .front()
                .is_some_and(|e| now.duration_since(e.created_at) > CHAINED_SOCKS5_IDLE_TTL)
            {
                q.pop_front();
            }
            !q.is_empty()
        });
    }

    pub fn push_warm(&self, exit_name: &str, stream: TlsStream<TcpStream>) {
        self.park(exit_name, Box::new(stream), self.generation(), None);
    }

    fn park(&self, exit_name: &str, stream: ParkedTls, generation: u64, entry: Option<&str>) {
        let now = Instant::now();
        let cap = self.max_per_node.load(Ordering::Relaxed).max(1);
        let mut map = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.generation() != generation {
            return;
        }
        if map.len() > 16 {
            map.retain(|_, q| {
                while q
                    .front()
                    .is_some_and(|e| now.duration_since(e.created_at) > CHAINED_SOCKS5_IDLE_TTL)
                {
                    q.pop_front();
                }
                !q.is_empty()
            });
        }
        let q = map.entry(exit_name.to_owned()).or_default();
        while q
            .front()
            .is_some_and(|e| now.duration_since(e.created_at) > CHAINED_SOCKS5_IDLE_TTL)
        {
            q.pop_front();
        }
        while q.len() >= cap {
            q.pop_front();
        }
        q.push_back(IdleChainedSocks5 {
            entry: entry.map(Into::into),
            stream,
            created_at: now,
        });
        self.prewarmed.fetch_add(1, Ordering::Relaxed);
    }

    pub async fn pop_live(&self, exit_name: &str) -> Option<TlsStream<TcpStream>> {
        self.pop_for_entry(exit_name, None)
            .await
            .map(|stream| *stream)
    }

    async fn pop_for_entry(&self, exit_name: &str, entry: Option<&str>) -> Option<ParkedTls> {
        loop {
            let mut candidate = {
                let now = Instant::now();
                let mut map = self
                    .idle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let q = map.get_mut(exit_name)?;
                while q
                    .front()
                    .is_some_and(|e| now.duration_since(e.created_at) > CHAINED_SOCKS5_IDLE_TTL)
                {
                    q.pop_front();
                }
                // An exit may be reached through a selectable entry group.
                // A warm chain is valid only for its actual parent.
                let slot = q
                    .iter()
                    .rposition(|item| entry.is_none() || item.entry.as_deref() == entry)?;
                q.remove(slot)?
            };
            if clean_idle_tls(&mut candidate.stream).await {
                return Some(candidate.stream);
            }
        }
    }

    /// Pre-warms one authenticated `Trojan -> SOCKS5` tunnel (ready for `SOCKS5 CONNECT`).
    pub async fn prewarm_one(
        &self,
        exit_name: &str,
        entry_name: &str,
        entry_node: &TrojanNodeConfig,
        entry_addrs: &[IpAddr],
        hop: &Socks5HopConfig,
        trojan_pool: Option<&TrojanTlsPool>,
    ) -> Result<(), RuntimeError> {
        self.prewarm_current(
            exit_name,
            entry_name,
            entry_node,
            entry_addrs,
            hop,
            trojan_pool,
            self.generation(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn prewarm_current(
        &self,
        exit_name: &str,
        entry_name: &str,
        entry_node: &TrojanNodeConfig,
        entry_addrs: &[IpAddr],
        hop: &Socks5HopConfig,
        trojan_pool: Option<&TrojanTlsPool>,
        generation: u64,
    ) -> Result<(), RuntimeError> {
        if self.generation() != generation {
            return Ok(());
        }
        let tls = open_socks5_entry(
            trojan_pool,
            entry_name,
            entry_node,
            async || Ok(entry_addrs.into()),
            hop,
            None,
        )
        .await?;
        self.park(exit_name, tls, generation, Some(entry_name));
        Ok(())
    }

    pub fn record_hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn counters(&self) -> (u64, u64, u64) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
            self.prewarmed.load(Ordering::Relaxed),
        )
    }
}

/// Opens a Trojan TCP tunnel (`CMD=0x01`) to `target`, piggybacking `early_payload` into the
/// initial TLS record for minimal TTFB.
pub async fn open_trojan_tcp_stream(
    node: &TrojanNodeConfig,
    addrs: &[IpAddr],
    target: &SocksTarget,
    early_payload: &[u8],
) -> Result<(TlsStream<TcpStream>, IpAddr), RuntimeError> {
    open_trojan_candidates(node, addrs.into(), target, early_payload).await
}

pub(crate) async fn open_trojan_candidates(
    node: &TrojanNodeConfig,
    addrs: crate::dial::Candidates<'_>,
    target: &SocksTarget,
    early_payload: &[u8],
) -> Result<(TlsStream<TcpStream>, IpAddr), RuntimeError> {
    let (mut tls, ip) = dial_trojan_candidates(node, addrs, TROJAN_DIAL_TIMEOUT).await?;
    let req = encode_trojan_request(
        &node.password_hash,
        TROJAN_CMD_CONNECT,
        target,
        early_payload,
    );
    timeout(TROJAN_SOCKS_TIMEOUT, async {
        tls.write_all(&req).await?;
        tls.flush().await
    })
    .await
    .map_err(|_| RuntimeError::Protocol("trojan initial write timeout".into()))??;
    Ok((tls, ip))
}

/// Attempts a 0-RTT Trojan TCP stream open using ONLY a warm pooled TLS session (zero DNS lookup).
/// Skips the pool when `early_payload` is non-replayable so uncertain writes are never duplicated.
pub async fn try_open_trojan_tcp_pooled(
    pool: &TrojanTlsPool,
    node_name: &str,
    node: &TrojanNodeConfig,
    target: &SocksTarget,
    early_payload: &[u8],
) -> Option<(TlsStream<TcpStream>, IpAddr)> {
    try_open_parked_trojan(pool, node_name, node, target, early_payload)
        .await
        .map(|(stream, ip)| (*stream, ip))
}

pub(crate) async fn try_open_parked_trojan(
    pool: &TrojanTlsPool,
    node_name: &str,
    node: &TrojanNodeConfig,
    target: &SocksTarget,
    early_payload: &[u8],
) -> Option<(ParkedTls, IpAddr)> {
    if !is_replayable_initial_payload(early_payload) {
        return None;
    }
    try_warm_request(pool, node_name, node, target, early_payload).await
}

// Only called after checking replayability, or with a locally generated
// SOCKS greeting that contains no caller-provided application data.
async fn try_warm_request(
    pool: &TrojanTlsPool,
    node_name: &str,
    node: &TrojanNodeConfig,
    target: &SocksTarget,
    payload: &[u8],
) -> Option<(ParkedTls, IpAddr)> {
    let mut request = None;
    while let Some((mut tls, ip)) = pool.checkout(node_name).await {
        // No work on a miss. A stale TLS stream may be replaced, but the
        // validated setup bytes are built at most once per pool checkout.
        let (req, deadline) = request.get_or_insert_with(|| {
            (
                encode_trojan_request(&node.password_hash, TROJAN_CMD_CONNECT, target, payload),
                tokio::time::Instant::now() + Duration::from_secs(3),
            )
        });
        let ok = tokio::time::timeout_at(*deadline, async {
            tls.write_all(req).await.is_ok() && tls.flush().await.is_ok()
        })
        .await
        .unwrap_or(false);
        if ok {
            pool.record_hit();
            return Some((tls, ip));
        }
        if tokio::time::Instant::now() >= *deadline {
            break;
        }
    }
    pool.record_miss();
    None
}

/// Attempts a 0-RTT chained `SOCKS5`-over-Trojan open using ONLY a pre-authenticated warm chain
/// stream (zero entry-node DNS lookup). Returns `None` on a miss or stale transport.
/// An explicit SOCKS rejection or a failed application write returns an error.
pub async fn try_open_chained_socks5_pooled(
    chain_pool: &ChainedSocks5Pool,
    exit_name: &str,
    target: &SocksTarget,
    early_payload: &[u8],
) -> Result<Option<TlsStream<TcpStream>>, RuntimeError> {
    try_open_chain_for_entry(chain_pool, exit_name, None, target, early_payload)
        .await
        .map(|hit| hit.map(|stream| *stream))
}

pub(crate) async fn try_open_chain_for_entry(
    chain_pool: &ChainedSocks5Pool,
    exit_name: &str,
    entry: Option<&str>,
    target: &SocksTarget,
    early_payload: &[u8],
) -> Result<Option<ParkedTls>, RuntimeError> {
    let deadline = tokio::time::Instant::now() + TROJAN_SOCKS_TIMEOUT;
    let Some(mut tls) =
        checkout_chain_until(chain_pool, exit_name, entry, target, deadline).await?
    else {
        chain_pool.record_miss();
        return Ok(None);
    };
    write_chain_payload(&mut tls, early_payload).await?;
    chain_pool.record_hit();
    Ok(Some(tls))
}

// The entire warm lookup gets one CONNECT budget. Broken idle sockets may
// be skipped before any application bytes are written. An explicit reply
// must not be retried through every spare connection to the same entry.
async fn checkout_chain_until(
    pool: &ChainedSocks5Pool,
    exit_name: &str,
    entry: Option<&str>,
    target: &SocksTarget,
    deadline: tokio::time::Instant,
) -> Result<Option<ParkedTls>, RuntimeError> {
    while tokio::time::Instant::now() < deadline
        && let Some(mut tls) = pool.pop_for_entry(exit_name, entry).await
    {
        match tokio::time::timeout_at(
            deadline,
            send_socks5_connect_and_read_reply(&mut tls, target),
        )
        .await
        {
            Ok(Ok(())) => return Ok(Some(tls)),
            Ok(Err(RuntimeError::Io(_))) => {}
            Ok(Err(error)) => return Err(error),
            Err(_) => break,
        }
    }
    Ok(None)
}

/// Opens a Trojan TCP tunnel preferring a pre-handshaked TLS stream from `pool` (0-RTT),
/// with transparent cold dial fallback if the pool is empty or a pooled stream fails on write.
/// Non-replayable `early_payload` skips idle warm sockets so uncertain writes are never duplicated.
/// Returns `(stream, peer_ip, was_warm_hit)`.
pub async fn open_trojan_tcp_stream_pooled(
    pool: Option<&TrojanTlsPool>,
    node_name: &str,
    node: &TrojanNodeConfig,
    addrs: &[IpAddr],
    target: &SocksTarget,
    early_payload: &[u8],
) -> Result<(TlsStream<TcpStream>, IpAddr, bool), RuntimeError> {
    if let Some(p) = pool
        && let Some((tls, ip)) =
            try_open_trojan_tcp_pooled(p, node_name, node, target, early_payload).await
    {
        return Ok((tls, ip, true));
    }
    let (tls, ip) = open_trojan_tcp_stream(node, addrs, target, early_payload).await?;
    Ok((tls, ip, false))
}

/// Outcome of validating a pooled warm Trojan TLS stream before handing off to normal relay.
pub enum TrojanWarmConfirm<S = TlsStream<TcpStream>> {
    /// Stream is ready for normal bidirectional relay (either first downlink bytes arrived on the
    /// warm stream, replay buffer filled without failure, or a dead warm stream was transparently
    /// replaced via `cold_redial` with all initial client bytes replayed).
    Ready {
        stream: S,
        answered: bool,
        redialed: bool,
        extra_up: u64,
        extra_down: u64,
        first_up_at: Option<Instant>,
        first_down_at: Option<Instant>,
    },
    /// Client disconnected before receiving any downlink bytes.
    ClientClosed {
        stream: S,
        extra_up: u64,
        first_up_at: Option<Instant>,
    },
    /// Both the warm stream and the cold redial failed before any downlink byte arrived.
    Failed {
        stream: S,
        extra_up: u64,
        first_up_at: Option<Instant>,
    },
}

impl<S> std::fmt::Debug for TrojanWarmConfirm<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ready {
                answered,
                redialed,
                extra_up,
                extra_down,
                ..
            } => f
                .debug_struct("TrojanWarmConfirm::Ready")
                .field("answered", answered)
                .field("redialed", redialed)
                .field("extra_up", extra_up)
                .field("extra_down", extra_down)
                .finish_non_exhaustive(),
            Self::ClientClosed { extra_up, .. } => f
                .debug_struct("TrojanWarmConfirm::ClientClosed")
                .field("extra_up", extra_up)
                .finish_non_exhaustive(),
            Self::Failed { extra_up, .. } => f
                .debug_struct("TrojanWarmConfirm::Failed")
                .field("extra_up", extra_up)
                .finish_non_exhaustive(),
        }
    }
}

/// Validates a pooled warm Trojan TLS stream by racing the first server downlink bytes against
/// additional initial client uplink chunks (e.g. 2nd segment of Post-Quantum TLS `ClientHello`),
/// buffering up to `max_replay_bytes`. If the idle pooled TLS socket was closed by the Trojan
/// server before any downlink byte arrived, transparently invokes `cold_redial(replay)` so the
/// client never observes a 0-byte `upstream_abort`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn confirm_trojan_warm_stream<C, S, F, Fut>(
    client: &mut C,
    mut remote: S,
    early_payload: &[u8],
    early_sent: bool,
    max_replay_bytes: usize,
    first_event_deadline: Duration,
    cold_redial: F,
) -> TrojanWarmConfirm<S>
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: FnOnce(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Result<S, RuntimeError>>,
{
    let mut replay = Vec::with_capacity(early_payload.len().min(max_replay_bytes));
    let mut can_replay =
        early_payload.len() <= max_replay_bytes && is_replayable_initial_payload(early_payload);
    if can_replay {
        replay.extend_from_slice(early_payload);
    }
    let mut extra_up = 0u64;
    let mut first_up_at: Option<Instant> = None;

    if !early_payload.is_empty() && !early_sent {
        first_up_at = Some(Instant::now());
        extra_up = extra_up.saturating_add(early_payload.len() as u64);
        if remote.write_all(early_payload).await.is_err() || remote.flush().await.is_err() {
            if can_replay && let Ok(fresh) = cold_redial(replay).await {
                return TrojanWarmConfirm::Ready {
                    stream: fresh,
                    answered: false,
                    redialed: true,
                    extra_up,
                    extra_down: 0,
                    first_up_at,
                    first_down_at: None,
                };
            }
            return TrojanWarmConfirm::Failed {
                stream: remote,
                extra_up,
                first_up_at,
            };
        }
    }

    if !can_replay {
        return TrojanWarmConfirm::Ready {
            stream: remote,
            answered: false,
            redialed: false,
            extra_up,
            extra_down: 0,
            first_up_at,
            first_down_at: None,
        };
    }

    let deadline = tokio::time::Instant::now() + first_event_deadline;
    let mut client_buf = vec![0u8; 4096];
    let mut remote_buf = vec![0u8; 8192];
    let mut client_eof = false;

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return TrojanWarmConfirm::Ready {
                stream: remote,
                answered: false,
                redialed: false,
                extra_up,
                extra_down: 0,
                first_up_at,
                first_down_at: None,
            };
        }
        tokio::select! {
            biased;
            res = remote.read(&mut remote_buf) => {
                match res {
                    Ok(0) | Err(_) => {
                        if let Ok(fresh) = cold_redial(replay).await {
                            return TrojanWarmConfirm::Ready {
                                stream: fresh,
                                answered: false,
                                redialed: true,
                                extra_up,
                                extra_down: 0,
                                first_up_at,
                                first_down_at: None,
                            };
                        }
                        return TrojanWarmConfirm::Failed {
                            stream: remote,
                            extra_up,
                            first_up_at,
                        };
                    }
                    Ok(n) => {
                        let first_down_at = Some(Instant::now());
                        if client.write_all(&remote_buf[..n]).await.is_err() {
                            return TrojanWarmConfirm::ClientClosed {
                                stream: remote,
                                extra_up,
                                first_up_at,
                            };
                        }
                        return TrojanWarmConfirm::Ready {
                            stream: remote,
                            answered: true,
                            redialed: false,
                            extra_up,
                            extra_down: n as u64,
                            first_up_at,
                            first_down_at,
                        };
                    }
                }
            }
            res = client.read(&mut client_buf), if !client_eof => {
                match res {
                    Ok(0) => {
                        if replay.is_empty() {
                            return TrojanWarmConfirm::ClientClosed {
                                stream: remote,
                                extra_up,
                                first_up_at,
                            };
                        }
                        // Do NOT call `remote.shutdown()` here: on an outer Trojan TLS stream,
                        // `shutdown()` emits a TLS `close_notify` alert that tears down both
                        // directions before the server can finish sending its response.
                        client_eof = true;
                        let _ = remote.flush().await;
                    }
                    Err(_) => {
                        return TrojanWarmConfirm::ClientClosed {
                            stream: remote,
                            extra_up,
                            first_up_at,
                        };
                    }
                    Ok(n) => {
                        if first_up_at.is_none() {
                            first_up_at = Some(Instant::now());
                        }
                        extra_up = extra_up.saturating_add(n as u64);
                        if replay.len().saturating_add(n) <= max_replay_bytes {
                            replay.extend_from_slice(&client_buf[..n]);
                            if !is_replayable_initial_payload(&replay) {
                                can_replay = false;
                            }
                        } else {
                            can_replay = false;
                        }
                        if remote.write_all(&client_buf[..n]).await.is_err()
                            || remote.flush().await.is_err()
                        {
                            if can_replay && let Ok(fresh) = cold_redial(replay).await {
                                return TrojanWarmConfirm::Ready {
                                    stream: fresh,
                                    answered: false,
                                    redialed: true,
                                    extra_up,
                                    extra_down: 0,
                                    first_up_at,
                                    first_down_at: None,
                                };
                            }
                            return TrojanWarmConfirm::Failed {
                                stream: remote,
                                extra_up,
                                first_up_at,
                            };
                        }
                        if !can_replay {
                            return TrojanWarmConfirm::Ready {
                                stream: remote,
                                answered: false,
                                redialed: false,
                                extra_up,
                                extra_down: 0,
                                first_up_at,
                                first_down_at: None,
                            };
                        }
                    }
                }
            }
            () = tokio::time::sleep_until(deadline) => {
                return TrojanWarmConfirm::Ready {
                    stream: remote,
                    answered: false,
                    redialed: false,
                    extra_up,
                    extra_down: 0,
                    first_up_at,
                    first_down_at: None,
                };
            }
        }
    }
}

/// Opens a Trojan UDP relay tunnel (`CMD=0x03`), optionally coalescing the first UDP datagram.
pub async fn open_trojan_udp_stream(
    node: &TrojanNodeConfig,
    addrs: &[IpAddr],
    target: &SocksTarget,
    first_payload: Option<&[u8]>,
) -> Result<(TlsStream<TcpStream>, IpAddr), RuntimeError> {
    let (mut tls, ip) = dial_trojan_tls(node, addrs, TROJAN_DIAL_TIMEOUT).await?;
    let mut req = encode_trojan_request(&node.password_hash, TROJAN_CMD_UDP_ASSOCIATE, target, &[]);
    if let Some(first) = first_payload {
        encode_trojan_udp_packet(target, first, &mut req)?;
    }
    tls.write_all(&req).await?;
    tls.flush().await?;
    Ok((tls, ip))
}

pub(crate) async fn negotiate_socks5_auth_after_method<S>(
    stream: &mut S,
    hop: &Socks5HopConfig,
    method_reply: [u8; 2],
) -> Result<(), RuntimeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let user_bytes = hop.username.as_bytes();
    let pass_bytes = hop.password.as_bytes();
    if user_bytes.is_empty()
        || user_bytes.len() > 255
        || pass_bytes.is_empty()
        || pass_bytes.len() > 255
    {
        return Err(RuntimeError::Protocol("invalid socks5 credentials".into()));
    }
    if method_reply != [0x05, 0x02] {
        return Err(RuntimeError::Protocol(
            "socks5 hop rejected username/password auth".into(),
        ));
    }

    let mut auth = Vec::with_capacity(3 + user_bytes.len() + pass_bytes.len());
    auth.push(0x01);
    auth.push(user_bytes.len() as u8);
    auth.extend_from_slice(user_bytes);
    auth.push(pass_bytes.len() as u8);
    auth.extend_from_slice(pass_bytes);
    stream.write_all(&auth).await?;
    stream.flush().await?;

    let mut auth_reply = [0u8; 2];
    stream.read_exact(&mut auth_reply).await?;
    if auth_reply != [0x01, 0x00] {
        return Err(RuntimeError::Protocol("socks5 hop auth failed".into()));
    }
    Ok(())
}

async fn negotiate_socks5_auth_stream<S>(
    stream: &mut S,
    hop: &Socks5HopConfig,
) -> Result<(), RuntimeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let user_bytes = hop.username.as_bytes();
    let pass_bytes = hop.password.as_bytes();
    if user_bytes.is_empty()
        || user_bytes.len() > 255
        || pass_bytes.is_empty()
        || pass_bytes.len() > 255
    {
        return Err(RuntimeError::Protocol("invalid socks5 credentials".into()));
    }
    stream.write_all(&[0x05, 0x01, 0x02]).await?;
    stream.flush().await?;
    let mut method_reply = [0; 2];
    stream.read_exact(&mut method_reply).await?;
    negotiate_socks5_auth_after_method(stream, hop, method_reply).await
}

pub(crate) async fn send_socks5_connect_and_read_reply<S>(
    stream: &mut S,
    target: &SocksTarget,
) -> Result<(), RuntimeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut req = Vec::with_capacity(3 + target.wire_len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    target.encode_wire(&mut req);
    stream.write_all(&req).await?;
    stream.flush().await?;
    let _ = read_socks5_reply_stream(stream).await?;
    Ok(())
}

/// Opens a chained `SOCKS5 CONNECT` tunnel over a Trojan entry node:
/// - Fast path: pops a pre-authenticated `Trojan -> SOCKS5` stream from `chain_pool` (1 RTT
///   `SOCKS5 CONNECT` only; transparent fallback to cold if the idle upstream closed).
/// - Cold path: uses `trojan_pool` when available and coalesces `[0x05, 0x01, 0x02]` directly
///   into the Trojan CONNECT frame, then finishes auth + `SOCKS5 CONNECT`.
/// - Writes `early_payload` (e.g. TLS `ClientHello`) immediately once `SOCKS5 CONNECT` succeeds.
///
/// Returns `(stream, was_warm_chain_hit)`.
#[allow(clippy::too_many_arguments)]
pub async fn open_chained_socks5_over_trojan_pooled(
    chain_pool: Option<&ChainedSocks5Pool>,
    trojan_pool: Option<&TrojanTlsPool>,
    exit_name: &str,
    entry_name: &str,
    entry_node: &TrojanNodeConfig,
    entry_addrs: &[IpAddr],
    hop: &Socks5HopConfig,
    target: &SocksTarget,
    early_payload: &[u8],
) -> Result<(TlsStream<TcpStream>, bool), RuntimeError> {
    if let Some(cp) = chain_pool
        && let Some(tls) =
            try_open_chain_for_entry(cp, exit_name, Some(entry_name), target, early_payload).await?
    {
        return Ok((*tls, true));
    }
    let tls = open_socks5_via_entry(
        trojan_pool,
        entry_name,
        entry_node,
        async || Ok(entry_addrs.into()),
        hop,
        target,
        early_payload,
    )
    .await?;
    Ok((*tls, false))
}

// Only the fixed method offer can be retried on a stale entry. Authentication
// rejection is final, and caller bytes are held until after CONNECT succeeds.
async fn open_socks5_entry<'a>(
    pool: Option<&TrojanTlsPool>,
    name: &str,
    node: &TrojanNodeConfig,
    resolve: impl AsyncFnOnce() -> Result<crate::dial::Candidates<'a>, RuntimeError>,
    hop: &Socks5HopConfig,
    connect: Option<&SocksTarget>,
) -> Result<ParkedTls, RuntimeError> {
    const GREETING: &[u8] = &[0x05, 0x01, 0x02];
    let target = hop.target()?;
    let warm = if let Some(pool) = pool {
        try_warm_request(pool, name, node, &target, GREETING).await
    } else {
        None
    };
    // Retry only a stale connection that failed before method selection.
    // Authentication and CONNECT share a single budget with the method reply.
    let mut method = [0; 2];
    let warm_reply = if let Some((mut tls, _)) = warm {
        let deadline = tokio::time::Instant::now() + TROJAN_SOCKS_TIMEOUT;
        tokio::time::timeout_at(deadline, tls.read_exact(&mut method))
            .await
            .map_err(|_| RuntimeError::Timeout)?
            .ok()
            .map(|_| (tls, deadline))
    } else {
        None
    };
    let (mut tls, deadline) = if let Some(ready) = warm_reply {
        ready
    } else {
        let addrs = resolve().await?;
        let (tls, _) = open_trojan_candidates(node, addrs, &target, GREETING).await?;
        let mut tls = Box::new(tls);
        let deadline = tokio::time::Instant::now() + TROJAN_SOCKS_TIMEOUT;
        tokio::time::timeout_at(deadline, tls.read_exact(&mut method))
            .await
            .map_err(|_| RuntimeError::Timeout)??;
        (tls, deadline)
    };
    tokio::time::timeout_at(deadline, async {
        negotiate_socks5_auth_after_method(&mut tls, hop, method).await?;
        if let Some(target) = connect {
            send_socks5_connect_and_read_reply(&mut tls, target).await?;
        }
        Ok::<_, RuntimeError>(())
    })
    .await
    .map_err(|_| RuntimeError::Timeout)??;
    Ok(tls)
}

pub(crate) async fn open_socks5_via_entry<'a>(
    pool: Option<&TrojanTlsPool>,
    name: &str,
    node: &TrojanNodeConfig,
    resolve: impl AsyncFnOnce() -> Result<crate::dial::Candidates<'a>, RuntimeError>,
    hop: &Socks5HopConfig,
    target: &SocksTarget,
    early_payload: &[u8],
) -> Result<ParkedTls, RuntimeError> {
    let mut tls = open_socks5_entry(pool, name, node, resolve, hop, Some(target)).await?;
    write_chain_payload(&mut tls, early_payload).await?;
    Ok(tls)
}

async fn write_chain_payload(
    tls: &mut TlsStream<TcpStream>,
    early_payload: &[u8],
) -> Result<(), RuntimeError> {
    if !early_payload.is_empty() {
        timeout(TROJAN_SOCKS_TIMEOUT, async {
            tls.write_all(early_payload).await?;
            tls.flush().await
        })
        .await
        .map_err(|_| RuntimeError::Protocol("chained socks5 early write timeout".into()))??;
    }
    Ok(())
}

async fn read_socks5_reply_stream<S>(stream: &mut S) -> Result<SocksTarget, RuntimeError>
where
    S: AsyncRead + Unpin,
{
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(RuntimeError::Protocol(format!(
            "socks5 hop command failed (rep={})",
            head[1]
        )));
    }
    let atyp = head[3];
    let mut addr = [0u8; 255];
    let len = match atyp {
        1 => 4,
        4 => 16,
        3 => usize::from(stream.read_u8().await?),
        _ => {
            return Err(RuntimeError::Protocol(format!(
                "unsupported socks5 reply atyp: {atyp}"
            )));
        }
    };
    stream.read_exact(&mut addr[..len]).await?;
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    SocksTarget::parse_with_options(atyp, &addr[..len], port, true)
        .map_err(|e| RuntimeError::Protocol(format!("invalid socks5 bound addr: {e}")))
}

/// Negotiates RFC 1928/1929 `SOCKS5 CONNECT` over an established stream (e.g. Trojan TLS tunnel).
pub async fn negotiate_socks5_connect_over_stream<S>(
    stream: &mut S,
    hop: &Socks5HopConfig,
    target: &SocksTarget,
) -> Result<(), RuntimeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    timeout(TROJAN_SOCKS_TIMEOUT, async {
        negotiate_socks5_auth_stream(stream, hop).await?;
        send_socks5_connect_and_read_reply(stream, target).await
    })
    .await
    .map_err(|_| RuntimeError::Protocol("chained socks5 connect timeout".into()))?
}

/// Negotiates RFC 1928/1929 `SOCKS5 UDP ASSOCIATE` over an established stream.
pub async fn negotiate_socks5_udp_associate_over_stream<S>(
    stream: &mut S,
    hop: &Socks5HopConfig,
) -> Result<SocksTarget, RuntimeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    timeout(TROJAN_SOCKS_TIMEOUT, async {
        negotiate_socks5_auth_stream(stream, hop).await?;
        associate_authenticated_udp(stream, hop).await
    })
    .await
    .map_err(|_| RuntimeError::Protocol("chained socks5 udp associate timeout".into()))?
}

/// Issue one UDP ASSOCIATE on a freshly negotiated SOCKS stream.
/// The caller owns the timeout and keeps this control stream alive.
pub(crate) async fn associate_authenticated_udp<S>(
    stream: &mut S,
    hop: &Socks5HopConfig,
) -> Result<SocksTarget, RuntimeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = [0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    stream.write_all(&req).await?;
    stream.flush().await?;
    let mut bound = read_socks5_reply_stream(stream).await?;
    if bound.port == 0 {
        return Err(RuntimeError::Protocol(
            "socks5 hop returned zero udp port".into(),
        ));
    }
    let unspecified = match bound.address {
        Address::Ipv4(ip) => ip == Ipv4Addr::UNSPECIFIED,
        Address::Ipv6(ip) => ip == Ipv6Addr::UNSPECIFIED,
        Address::Domain(_) => false,
    };
    if unspecified {
        bound = SocksTarget::from_host_port(&hop.host, bound.port)
            .map_err(|e| RuntimeError::Protocol(e.to_string()))?;
    }
    Ok(bound)
}

fn parse_probe_url(url: &str) -> Result<(bool, String, u16, String), RuntimeError> {
    let (is_https, rest, default_port) = if let Some(r) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("HTTPS://"))
    {
        (true, r, 443u16)
    } else if let Some(r) = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("HTTP://"))
    {
        (false, r, 80u16)
    } else {
        return Err(RuntimeError::Protocol(
            "unsupported probe url scheme".into(),
        ));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (ip, after) = bracketed
            .split_once(']')
            .ok_or_else(|| RuntimeError::Protocol("invalid ipv6 probe host".into()))?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| RuntimeError::Protocol("invalid probe port".into()))?
        } else {
            default_port
        };
        (ip.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| RuntimeError::Protocol("invalid probe port".into()))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };
    if host.is_empty() || port == 0 {
        return Err(RuntimeError::Protocol("invalid probe authority".into()));
    }
    Ok((is_https, host, port, path))
}

/// Measures end-to-end HTTP/HTTPS health check latency (ms) through a Trojan node.
pub async fn measure_trojan_https_health(
    node: &TrojanNodeConfig,
    addrs: &[IpAddr],
    url: &str,
    deadline: Duration,
    unified_delay: bool,
) -> Result<f64, RuntimeError> {
    measure_proxy_health(
        ProbeTransport::Trojan(node),
        addrs,
        url,
        deadline,
        unified_delay,
    )
    .await
}

#[derive(Clone, Copy)]
pub(crate) enum ProbeTransport<'a> {
    Trojan(&'a TrojanNodeConfig),
    Shadowsocks(&'a crate::shadowsocks_client::ShadowsocksNode),
}

pub(crate) async fn measure_proxy_health(
    node: ProbeTransport<'_>,
    addrs: &[IpAddr],
    url: &str,
    deadline: Duration,
    unified_delay: bool,
) -> Result<f64, RuntimeError> {
    let (is_https, host, port, path) = parse_probe_url(url)?;
    let target = SocksTarget::from_host_port(&host, port)
        .map_err(|e| RuntimeError::Protocol(e.to_string()))?;
    let total_start = Instant::now();
    timeout(deadline, async {
        let http_req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Lave/0.1\r\nConnection: close\r\n\r\n"
        );
        let early=if is_https { &[][..] } else {http_req.as_bytes()};
        let mut tls:Box<dyn crate::shadowsocks_client::ProxyIo> = match node {
            ProbeTransport::Trojan(n) => Box::new(open_trojan_tcp_stream(n,addrs,&target,early).await?.0),
            ProbeTransport::Shadowsocks(n) => {
                let tos = n.egress_tos(0, crate::wanfuse_tunnel_tos());
                n.open(addrs, &target, tos, early).await?
            }
        };
        if is_https {
            let inner_connector = build_platform_tls_connector()?;
            let sni = ServerName::try_from(host.clone())
                .map_err(|_| RuntimeError::Tls("invalid probe sni".into()))?;
            let mut inner = inner_connector
                .connect(sni, tls)
                .await
                .map_err(|e| RuntimeError::Tls(e.to_string()))?;
            let req_start = Instant::now();
            inner.write_all(http_req.as_bytes()).await?;
            inner.flush().await?;
            let mut resp = [0u8; 64];
            let n = inner.read(&mut resp).await?;
            if n < 12 || !resp[..n].starts_with(b"HTTP/") {
                return Err(RuntimeError::Protocol("invalid probe http response".into()));
            }
            let elapsed = if unified_delay {
                req_start.elapsed()
            } else {
                total_start.elapsed()
            };
            Ok(elapsed.as_secs_f64() * 1000.0)
        } else {

            let mut resp = [0u8; 64];
            let n = tls.read(&mut resp).await?;
            if n < 12 || !resp[..n].starts_with(b"HTTP/") {
                return Err(RuntimeError::Protocol("invalid probe http response".into()));
            }
            Ok(total_start.elapsed().as_secs_f64() * 1000.0)
        }
    })
    .await
    .map_err(|_| RuntimeError::Protocol("proxy health probe timeout".into()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loop_node(port: u16) -> (TrojanNodeConfig, tokio_rustls::TlsAcceptor) {
        let (connector, acceptor) = crate::tls::test_tls_endpoints();
        (
            TrojanNodeConfig {
                host: "loop.test".into(),
                port,
                sni: "loop.test".into(),
                password_hash: [0; 56],
                connector,
                udp: false,
            },
            acceptor,
        )
    }

    async fn loop_pair() -> (
        TlsStream<TcpStream>,
        tokio_rustls::server::TlsStream<TcpStream>,
    ) {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (node, acceptor) = loop_node(addr.port());
        let addrs = [addr.ip()];
        let (client, server) = tokio::join!(
            dial_trojan_tls(&node, &addrs, Duration::from_secs(2)),
            async {
                acceptor
                    .accept(listener.accept().await.unwrap().0)
                    .await
                    .unwrap()
            }
        );
        (client.unwrap().0, server)
    }

    #[tokio::test]
    async fn warm_chain_timeout_or_rejection_does_not_consume_spare_or_send_user_data() {
        for reject in [true, false] {
            let (spare, _unused) = loop_pair().await;
            let (active, mut peer) = loop_pair().await;
            let pool = ChainedSocks5Pool::default();
            pool.push_warm("exit", spare);
            pool.push_warm("exit", active);
            let target = SocksTarget::from_host_port("example.test", 443).unwrap();
            let mut expected = vec![5, 1, 0];
            target.encode_wire(&mut expected);
            let server = tokio::spawn(async move {
                let mut bytes = vec![0; expected.len()];
                peer.read_exact(&mut bytes).await.unwrap();
                assert_eq!(bytes, expected);
                if reject {
                    peer.write_all(&[5, 2, 0, 1]).await.unwrap();
                    peer.flush().await.unwrap();
                }
                let mut buf = [0; 1];
                assert!(!matches!(peer.read(&mut buf).await, Ok(1)));
            });
            if reject {
                let result =
                    try_open_chained_socks5_pooled(&pool, "exit", &target, b"not-yet").await;
                assert!(matches!(result, Err(RuntimeError::Protocol(_))));
            } else {
                let deadline = tokio::time::Instant::now() + Duration::from_millis(40);
                assert!(
                    checkout_chain_until(&pool, "exit", None, &target, deadline)
                        .await
                        .unwrap()
                        .is_none()
                );
            }
            assert_eq!(pool.total_idle(), 1);
            assert_eq!(pool.counters().0, 0);
            timeout(Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn prewarm_cannot_repopulate_trojan_after_clear() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let (node, acceptor) = loop_node(listener.local_addr().unwrap().port());
        let pool = TrojanTlsPool::default();
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let (result, _) = tokio::join!(pool.prewarm_one("entry", &node, &ips), async {
            let (tcp, _) = listener.accept().await.unwrap();
            pool.clear();
            acceptor.accept(tcp).await
        });
        result.unwrap();
        assert_eq!(pool.total_idle(), 0);
        assert_eq!(pool.counters().2, 0);
    }

    #[tokio::test]
    async fn prewarmed_chain_matches_selected_parent_and_current_generation() {
        let pool = ChainedSocks5Pool::default();
        let stale = pool.generation();
        pool.clear();
        let (old, _peer) = loop_pair().await;
        pool.park("exit", Box::new(old), stale, Some("A"));
        assert_eq!(pool.total_idle(), 0);
        let (a, _a) = loop_pair().await;
        let (b, _b) = loop_pair().await;
        let a_port = a.get_ref().0.local_addr().unwrap();
        pool.park("exit", Box::new(a), pool.generation(), Some("A"));
        pool.park("exit", Box::new(b), pool.generation(), Some("B"));
        assert_eq!(pool.len_for_entry("exit", Some("A")), 1);
        assert!(pool.pop_for_entry("exit", Some("C")).await.is_none());
        let hit = pool.pop_for_entry("exit", Some("A")).await.unwrap();
        assert_eq!(hit.get_ref().0.local_addr().unwrap(), a_port);
        assert_eq!(pool.len_for_entry("exit", Some("B")), 1);
    }

    #[tokio::test]
    async fn latency_tls_ticket_is_not_a_closed_or_dirty_stream() {
        let (client, mut server) = loop_pair().await;
        server.flush().await.unwrap();
        timeout(Duration::from_secs(1), client.get_ref().0.readable())
            .await
            .unwrap()
            .unwrap();
        let pool = TrojanTlsPool::new(2);
        pool.push_warm("N", client, Ipv4Addr::LOCALHOST.into());
        pool.idle.lock().unwrap().get_mut("N").unwrap()[0].created_at -= Duration::from_secs(2);
        let now = Instant::now();
        let hit = pool.pop_live("N").await;
        eprintln!(
            "ticket hit={} checkout_us={}",
            hit.is_some(),
            now.elapsed().as_micros()
        );
        let (mut stream, _) = hit.expect("queued TLS tickets are not application data");
        stream.write_all(b"ok").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0; 2];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
    }

    #[test]
    fn latency_duplicate_answers_do_not_exhaust_the_address_budget() {
        let a = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let b = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let c = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        let d = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        assert_eq!(
            interleave_trojan_addrs(&[a, a, a, c, b, b, d], 3),
            [a, b, c]
        );
        assert_eq!(interleave_trojan_addrs(&[b, b, d, c, a], 4), [b, c, d, a]);
    }

    #[tokio::test]
    async fn latency_handshake_rejects_wrong_server_name() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (mut node, acceptor) = loop_node(addr.port());
        node.sni = "different.test".into();
        let server =
            tokio::spawn(async move { acceptor.accept(listener.accept().await.unwrap().0).await });
        assert!(matches!(
            dial_trojan_tls(&node, &[addr.ip()], Duration::from_secs(2)).await,
            Err(RuntimeError::Tls(_))
        ));
        server.abort();
    }

    #[tokio::test]
    async fn latency_pool_rejects_close_notify_and_unsolicited_data() {
        for unexpected_bytes in [false, true] {
            let (mut client, mut server) = loop_pair().await;
            server.flush().await.unwrap();
            timeout(Duration::from_secs(1), client.get_ref().0.readable())
                .await
                .unwrap()
                .unwrap();
            assert!(clean_idle_tls(&mut client).await);
            if unexpected_bytes {
                server.write_all(b"unsolicited").await.unwrap();
                server.flush().await.unwrap();
            } else {
                server.shutdown().await.unwrap();
            }
            timeout(Duration::from_secs(1), client.get_ref().0.readable())
                .await
                .unwrap()
                .unwrap();
            let pool = ChainedSocks5Pool::new(2);
            pool.push_warm("exit", client);
            assert!(pool.pop_live("exit").await.is_none());
        }
    }

    fn loop_hop() -> Socks5HopConfig {
        Socks5HopConfig {
            host: "hop.test".into(),
            port: 1080,
            username: "a".into(),
            password: "b".into(),
        }
    }

    #[tokio::test]
    async fn latency_retry_stale_entry_but_stop_on_explicit_method_rejection() {
        for closed in [false, true] {
            let (client, mut server) = loop_pair().await;
            let (node, _) = loop_node(1);
            let pool = TrojanTlsPool::new(2);
            pool.push_warm("entry", client, Ipv4Addr::LOCALHOST.into());
            let hop = loop_hop();
            let req = encode_trojan_request(
                &node.password_hash,
                TROJAN_CMD_CONNECT,
                &hop.target().unwrap(),
                &[5, 1, 2],
            );
            let peer = tokio::spawn(async move {
                let mut got = vec![0; req.len()];
                server.read_exact(&mut got).await.unwrap();
                assert_eq!(got, req);
                if !closed {
                    server.write_all(&[5, 0xff]).await.unwrap();
                    server.flush().await.unwrap();
                }
                server.shutdown().await.unwrap();
            });
            let mut queries = 0;
            let result = open_socks5_entry(
                Some(&pool),
                "entry",
                &node,
                async || {
                    queries += 1;
                    Err(RuntimeError::Rejected)
                },
                &hop,
                None,
            )
            .await;
            peer.await.unwrap();
            assert_eq!(queries, usize::from(closed));
            if closed {
                assert!(matches!(result, Err(RuntimeError::Rejected)));
            } else {
                assert!(matches!(result, Err(RuntimeError::Protocol(_))));
            }
        }
    }

    #[tokio::test]
    async fn latency_socks_hop_reuses_entry_without_replaying_user_bytes() {
        let (client, mut server) = loop_pair().await;
        let (node, _) = loop_node(1);
        let pool = TrojanTlsPool::new(2);
        let hop = loop_hop();
        let target = SocksTarget::from_host_port("target.test", 443).unwrap();
        let payload = b"once";
        pool.push_warm("entry", client, Ipv4Addr::LOCALHOST.into());
        assert!(
            try_open_trojan_tcp_pooled(&pool, "entry", &node, &target, payload)
                .await
                .is_none()
        );
        let greeting = encode_trojan_request(
            &node.password_hash,
            TROJAN_CMD_CONNECT,
            &hop.target().unwrap(),
            &[5, 1, 2],
        );
        let mut connect = vec![5, 1, 0];
        target.encode_wire(&mut connect);
        let peer = tokio::spawn(async move {
            for (expect, reply) in [
                (greeting, vec![5, 2]),
                (vec![1, 1, b'a', 1, b'b'], vec![1, 0]),
                (connect, vec![5, 0, 0, 1, 127, 0, 0, 1, 0, 1]),
            ] {
                let mut got = vec![0; expect.len()];
                server.read_exact(&mut got).await.unwrap();
                assert_eq!(got, expect);
                server.write_all(&reply).await.unwrap();
                server.flush().await.unwrap();
            }
            let mut got = Vec::new();
            server.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, payload);
        });
        let (mut stream, chain_hit) = open_chained_socks5_over_trojan_pooled(
            None,
            Some(&pool),
            "exit",
            "entry",
            &node,
            &[],
            &hop,
            &target,
            payload,
        )
        .await
        .unwrap();
        assert!(!chain_hit);
        assert_eq!(pool.counters().0, 1);
        stream.shutdown().await.unwrap();
        timeout(Duration::from_secs(2), peer)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn latency_fast_tcp_slow_tls_must_not_block_ready_second_address() {
        let Some((slow, fast, port)) = crate::tls::test_dual_listeners().await else {
            return;
        };
        let (node, acceptor) = loop_node(port);
        let stalled = tokio::spawn(async move {
            let (mut stream, _) = slow.accept().await.unwrap();
            let mut data = Vec::new();
            let _ = stream.read_to_end(&mut data).await;
            data.len()
        });
        let healthy = tokio::spawn(async move {
            acceptor
                .accept(fast.accept().await.unwrap().0)
                .await
                .unwrap()
        });
        let now = Instant::now();
        let result = dial_trojan_tls(
            &node,
            &[Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()],
            Duration::from_millis(800),
        )
        .await;
        eprintln!(
            "fallback ready={} elapsed_us={}",
            result.is_ok(),
            now.elapsed().as_micros()
        );
        let (_client, chosen) = result.unwrap();
        assert_eq!(chosen, IpAddr::V6(Ipv6Addr::LOCALHOST));
        let _server = healthy.await.unwrap();
        assert!(
            timeout(Duration::from_secs(1), stalled)
                .await
                .unwrap()
                .unwrap()
                > 0
        );
    }

    #[test]
    fn trojan_password_hash_matches_sha224_hex() {
        // SHA-224("password") per FIPS 180-4
        let h = trojan_password_hash("password");
        assert_eq!(
            std::str::from_utf8(&h).unwrap(),
            "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
        );
    }

    #[test]
    fn trojan_udp_frame_roundtrip_v4_domain_and_partial() {
        let tgt = SocksTarget::from_host_port("1.1.1.1", 53).unwrap();
        let mut buf = Vec::new();
        encode_trojan_udp_packet(&tgt, b"hello-dns", &mut buf).unwrap();
        assert!(
            try_decode_trojan_udp_packet(&buf[..buf.len() - 1])
                .unwrap()
                .is_none()
        );
        let (decoded_tgt, payload, used) = try_decode_trojan_udp_packet(&buf).unwrap().unwrap();
        assert_eq!(decoded_tgt, tgt);
        assert_eq!(payload, b"hello-dns");
        assert_eq!(used, buf.len());

        let dom = SocksTarget::from_host_port("dns.google", 443).unwrap();
        buf.clear();
        encode_trojan_udp_packet(&dom, b"quic", &mut buf).unwrap();
        let (d2, p2, u2) = try_decode_trojan_udp_packet(&buf).unwrap().unwrap();
        assert_eq!(d2, dom);
        assert_eq!(p2, b"quic");
        assert_eq!(u2, buf.len());
    }

    #[test]
    fn wanfuse_egress_intent_to_tos_matches_schema_v1_dscp() {
        use lave_core::WrlEgressIntent;
        assert_eq!(
            crate::egress_intent_to_tos(&WrlEgressIntent::WanIspAuto),
            10 << 2
        );
        assert_eq!(
            crate::egress_intent_to_tos(&WrlEgressIntent::WanBalance),
            12 << 2
        );
        assert_eq!(
            crate::egress_intent_to_tos(&WrlEgressIntent::BondDwb),
            18 << 2
        );
        assert_eq!(
            crate::egress_intent_to_tos(&WrlEgressIntent::BondFusion),
            18 << 2
        );
        assert_eq!(
            crate::egress_intent_to_tos(&WrlEgressIntent::WanPrimary),
            26 << 2
        );
        assert_eq!(
            crate::egress_intent_to_tos(&WrlEgressIntent::WanLowestLatency),
            34 << 2
        );
        assert_eq!(
            crate::egress_intent_to_tos(&WrlEgressIntent::BondSmoothing),
            46 << 2
        );
        assert_eq!(
            crate::egress_intent_to_tos(&WrlEgressIntent::WanTarget("ctcc".into())),
            26 << 2
        );
    }

    #[tokio::test]
    async fn trojan_pool_and_chained_pool_counters_and_snapshot() {
        let tpool = TrojanTlsPool::new(4);
        let cpool = ChainedSocks5Pool::new(2);
        assert_eq!(tpool.len_for("node-a"), 0);
        assert_eq!(cpool.len_for("chain-a"), 0);
        assert!(tpool.pop_live("node-a").await.is_none());
        assert!(cpool.pop_live("chain-a").await.is_none());
        tpool.record_hit();
        tpool.record_miss();
        cpool.record_hit();
        assert_eq!(tpool.counters(), (1, 1, 0));
        assert_eq!(cpool.counters(), (1, 0, 0));
        let snap = tpool.warm_pool_snapshot(true, Some("node-a"), 4, 2);
        assert!(snap.enabled);
        assert_eq!(snap.active_state, "warm");
        assert_eq!(snap.warm_count, 0);
        assert_eq!(snap.total_warm_count, 2);
        assert_eq!(TROJAN_WARM_IDLE_TTL, Duration::from_secs(8));
        assert_eq!(CHAINED_SOCKS5_IDLE_TTL, Duration::from_secs(15));
    }

    #[tokio::test]
    async fn confirm_trojan_warm_stream_redials_and_replays_on_stale_eof() {
        use tokio::net::TcpListener;

        let client_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_ln.local_addr().unwrap();
        // Replayable TLS ClientHello prefix (`0x16 0x03 0x01 ... 0x01`) across 2 client segments!
        let seg1 = b"\x16\x03\x01\x00\x0a\x01\x00\x00\x06";
        let seg2 = b"-seg2";
        let client_task = tokio::spawn(async move {
            let mut app = TcpStream::connect(client_addr).await.unwrap();
            app.write_all(seg2).await.unwrap();
            let mut resp = [0u8; 32];
            let n = app.read(&mut resp).await.unwrap();
            resp[..n].to_vec()
        });
        let (mut proxy_client, _) = client_ln.accept().await.unwrap();

        // Stale upstream closes immediately after receiving bytes (0-byte downlink EOF).
        let stale_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stale_addr = stale_ln.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = stale_ln.accept().await.unwrap();
            let mut sink = [0u8; 32];
            let _ = s.read(&mut sink).await;
            drop(s);
        });
        let stale_remote = TcpStream::connect(stale_addr).await.unwrap();

        // Fresh cold-redial upstream verifies full replayed TLS ClientHello and replies.
        let fresh_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fresh_addr = fresh_ln.local_addr().unwrap();
        let fresh_task = tokio::spawn(async move {
            let (mut s, _) = fresh_ln.accept().await.unwrap();
            let mut got = [0u8; 32];
            let n = s.read(&mut got).await.unwrap();
            s.write_all(b"fresh-ok").await.unwrap();
            got[..n].to_vec()
        });

        let outcome = confirm_trojan_warm_stream(
            &mut proxy_client,
            stale_remote,
            seg1,
            true,
            16_384,
            Duration::from_millis(1800),
            |replay| async move {
                let mut fresh = TcpStream::connect(fresh_addr).await?;
                fresh.write_all(&replay).await?;
                fresh.flush().await?;
                Ok(fresh)
            },
        )
        .await;

        let TrojanWarmConfirm::Ready {
            mut stream,
            answered,
            redialed,
            extra_up,
            extra_down,
            ..
        } = outcome
        else {
            panic!("expected transparent cold redial Ready outcome");
        };
        assert!(redialed);
        assert!(!answered);
        assert_eq!(extra_up, 5);
        assert_eq!(extra_down, 0);

        let mut reply = [0u8; 32];
        let n = stream.read(&mut reply).await.unwrap();
        proxy_client.write_all(&reply[..n]).await.unwrap();
        let mut expected = seg1.to_vec();
        expected.extend_from_slice(seg2);
        assert_eq!(fresh_task.await.unwrap(), expected);
        assert_eq!(client_task.await.unwrap(), b"fresh-ok");
    }

    #[tokio::test]
    async fn confirm_trojan_warm_stream_never_replays_non_idempotent_plaintext_post() {
        use tokio::net::TcpListener;

        assert!(is_replayable_initial_payload(b""));
        assert!(is_replayable_initial_payload(
            b"\x16\x03\x01\x00\x20\x01hello"
        ));
        assert!(!is_replayable_initial_payload(
            b"GET /index.html HTTP/1.1\r\n"
        ));
        assert!(!is_replayable_initial_payload(b"POST /pay HTTP/1.1\r\n"));
        assert!(!is_replayable_initial_payload(
            b"DELETE /item/1 HTTP/1.1\r\n"
        ));

        let client_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_ln.local_addr().unwrap();
        let _client_task = tokio::spawn(async move {
            let _app = TcpStream::connect(client_addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let (mut proxy_client, _) = client_ln.accept().await.unwrap();

        let stale_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stale_addr = stale_ln.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = stale_ln.accept().await.unwrap();
            drop(s);
        });
        let stale_remote = TcpStream::connect(stale_addr).await.unwrap();

        let outcome = confirm_trojan_warm_stream(
            &mut proxy_client,
            stale_remote,
            b"POST /charge HTTP/1.1\r\nHost: api.example\r\n\r\n",
            true,
            16_384,
            Duration::from_millis(500),
            |_replay| async move {
                panic!("non-idempotent POST payload must NEVER be replayed onto a cold redial");
            },
        )
        .await;
        match outcome {
            TrojanWarmConfirm::Ready { redialed, .. } => assert!(!redialed),
            other => {
                panic!("expected non-redialed passthrough for non-replayable POST, got {other:?}")
            }
        }
    }

    #[tokio::test]
    async fn confirm_trojan_warm_stream_passes_live_response_without_redial() {
        use tokio::net::TcpListener;

        let client_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_ln.local_addr().unwrap();
        let client_task = tokio::spawn(async move {
            let mut app = TcpStream::connect(client_addr).await.unwrap();
            let mut resp = [0u8; 32];
            let n = app.read(&mut resp).await.unwrap();
            resp[..n].to_vec()
        });
        let (mut proxy_client, _) = client_ln.accept().await.unwrap();

        let live_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_ln.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = live_ln.accept().await.unwrap();
            s.write_all(b"server-hello").await.unwrap();
        });
        let live_remote = TcpStream::connect(live_addr).await.unwrap();

        let outcome = confirm_trojan_warm_stream(
            &mut proxy_client,
            live_remote,
            b"\x16\x03\x01\x00\x0d\x01client-hello",
            true,
            16_384,
            Duration::from_millis(1800),
            |_replay| async move {
                panic!("live warm stream must never trigger cold redial");
            },
        )
        .await;

        let TrojanWarmConfirm::Ready {
            answered,
            redialed,
            extra_down,
            ..
        } = outcome
        else {
            panic!("expected Ready outcome");
        };
        assert!(answered);
        assert!(!redialed);
        assert_eq!(extra_down, 12);
        assert_eq!(client_task.await.unwrap(), b"server-hello");
    }
}
