//! Original Rust 2024 `AnyTLS` v2 client transport with **warm idle session pooling**,
//! **0-RTT coalesced early payload**, Happy-Eyeballs multi-address racing, chained
//! RFC 1928/1929 `SOCKS5` over `AnyTLS`, and zero-loopback in-process HTTPS health probes.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::IoSlice;
use std::net::{IpAddr, SocketAddr};
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use crate::dial::{AddressTail, Candidates, Race};
use lave_core::anytls::{
    ALIGNED_UPLINK_CHUNK, FrameCommand, FrameHeader, PaddingScheme, PaddingSessionState,
    PaddingWritePlan, ServerSettings, encode_frame, encode_open_stream, encode_prewarm_with_scheme,
    encode_session_open, encode_session_open_with_scheme, parse_cert_fingerprint_hex,
    uot_v2_service_target,
};
use lave_core::profile::ProfileNode;
use lave_core::socks::{
    Address, Command, SOCKS5_VERSION, SocksTarget, encode_client_request, encode_userpass_auth,
};
use rustls::pki_types::ServerName;
use serde::Serialize;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf, ReadHalf, WriteHalf,
};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, oneshot};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::RuntimeError;
use crate::tls::{
    NodeCertMode, build_node_tls_connector, build_pinned_tls_connector,
    build_platform_tls_connector,
};

static DEFAULT_SCHEME: std::sync::LazyLock<Arc<PaddingScheme>> =
    std::sync::LazyLock::new(|| Arc::new(PaddingScheme::default_scheme()));
const CONNECT_DEADLINE: Duration = Duration::from_secs(6);
const HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(100);
const PROBE_HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(80);
/// After the server finishes, how long the client may keep sending before the relay closes.
const DRAIN_AFTER_FIN: Duration = Duration::from_secs(2);
/// After the client half-closes, the response keeps flowing until the server finishes or
/// stays silent this long. A fixed cap would truncate slow responses to `nc -N`-style clients.
const HALF_CLOSE_IDLE: Duration = Duration::from_secs(30);
/// WP3 fast half-close grace window after the client has ALREADY received response bytes and sent
/// `FIN`: resets on any arriving downlink chunk, releasing idle `anytls-go`/`mihomo` streams back
/// to the warm pool in ~80 ms instead of blocking 30 seconds.
const HALF_CLOSE_GRACE_AFTER_RX: Duration = Duration::from_millis(80);
/// WP3 upper bound on residual downlink bytes tolerated from an already-FIN'd prior stream.
pub const DRAINING_MAX_RESIDUAL_BYTES: usize = 65_536;
/// WP3 upper bound on residual downlink duration tolerated from an already-FIN'd prior stream.
pub const DRAINING_MAX_DURATION: Duration = Duration::from_secs(2);
const V2_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
const V2_HEARTBEAT_PONG_TIMEOUT: Duration = Duration::from_secs(5);
const V2_MAX_IDLE_ROTATION: Duration = Duration::from_secs(120);
/// Total budget for local handoffs between the dialer and parked monitors.
const WP3_CHECKOUT_TIMEOUT: Duration = Duration::from_millis(50);
/// Leave time to try a spare session when a monitor is busy.
const WP3_CHECKOUT_SLICE: Duration = Duration::from_millis(12);
const V1_DEFAULT_MAX_IDLE: Duration = Duration::from_secs(20);
const STALE_IDLE_THRESHOLD: Duration = Duration::from_secs(8);
const STALE_HEDGE_MIN: Duration = Duration::from_millis(150);
const STALE_HEDGE_MAX: Duration = Duration::from_millis(250);
const IP_WINNER_TTL: Duration = Duration::from_secs(300);
const IP_DEMOTE_TTL: Duration = Duration::from_secs(60);
const ACTIVITY_FLOW_WINDOW: Duration = Duration::from_secs(30);
const IDLE_DECAY_WINDOW: Duration = Duration::from_secs(60);
const BURST_BUCKET_WINDOW: Duration = Duration::from_millis(300);
const BURST_HISTORY_WINDOW: Duration = Duration::from_mins(30);
const DNS_RATE_WINDOW: Duration = Duration::from_secs(10);
const AIMD_HALVE_COOLDOWN: Duration = Duration::from_secs(15);
const MAX_IDLE_PER_NODE: usize = 4;
const MAX_TOTAL_IDLE_SESSIONS: usize = 12;
/// Keep pooled warm TLS sessions under 18s so they expire cleanly BEFORE common 20–30s 5G carrier/NAT
/// idle eviction cliffs (eliminating stale half-open session reuse & 1s TCP RTO stalls).
const IDLE_SESSION_TTL: Duration = Duration::from_secs(18);
/// WP6 bulk-flow byte threshold: proxy streams exceeding `1 MiB` demote from `CS4` to `CS1`.
pub const WP6_BULK_BYTES_THRESHOLD: u64 = 1_048_576;
/// WP6 bulk-flow duration threshold: proxy streams lasting `>= 2 s` demote from `CS4` to `CS1`.
pub const WP6_BULK_DURATION_THRESHOLD: Duration = Duration::from_secs(2);
/// Transport `QoS` closed-loop: interactive (non-bulk) streams with `delta_retrans >= 3` are
/// evicted instead of recycled into the warm pool (prevents collapsed `cwnd` pollution).
pub const RETRANS_EVICT_INTERACTIVE_THRESHOLD: u32 = 3;
/// Transport `QoS` closed-loop: bulk-demoted streams with `delta_retrans >= 2` are evicted on close.
pub const RETRANS_EVICT_BULK_THRESHOLD: u32 = 2;
/// Transport `QoS` closed-loop: any stream with `delta_retrans >= 8` is unconditionally evicted.
pub const RETRANS_EVICT_ANY_THRESHOLD: u32 = 8;
/// Transport `QoS` closed-loop: severe single-flow `delta_retrans >= 6` immediately demotes `peer_ip`.
pub const RETRANS_DEMOTE_SINGLE_FLOW_THRESHOLD: u32 = 6;
/// Transport `QoS` closed-loop: per-flow `delta_retrans` floor counted toward burst IP demotion.
pub const RETRANS_DEMOTE_BURST_MIN_DELTA: u32 = 2;
/// Transport `QoS` closed-loop: consecutive high-retransmit flows within [`RETRANS_DEMOTE_WINDOW`]
/// triggering `demote_ip` on the degraded entry IP.
pub const RETRANS_DEMOTE_BURST_COUNT: u8 = 3;
/// Transport `QoS` closed-loop: sliding window for burst retransmit IP demotion (`60 s`).
pub const RETRANS_DEMOTE_WINDOW: Duration = Duration::from_secs(60);

/// Predicate identifying mainland-China (CN) entry IPs for anti-drift ingress prioritization.
pub type CnIpPredicate = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// Evaluates whether an `AnyTLS` session experienced enough TCP retransmissions during this
/// stream to be evicted instead of recycled into the warm pool.
#[must_use]
pub const fn should_evict_session_for_retrans(delta_retrans: u32, demoted_to_bulk: bool) -> bool {
    if delta_retrans >= RETRANS_EVICT_ANY_THRESHOLD {
        return true;
    }
    if demoted_to_bulk {
        delta_retrans >= RETRANS_EVICT_BULK_THRESHOLD
    } else {
        delta_retrans >= RETRANS_EVICT_INTERACTIVE_THRESHOLD
    }
}

/// Per-stream DSCP/TOS control hook for WP6 CAKE `diffserv4` marking on tunnel sockets
/// (`CS4` interactive -> `CS1` bulk after `> 1 MiB` or `>= 2 s`), keeping `lave-runtime`
/// completely free of `unsafe` and allowing mock streams in unit tests.
pub trait SocketTosControl {
    fn set_socket_tos(&self, tos: u8) -> bool {
        let _ = tos;
        false
    }
}

impl SocketTosControl for AnyTlsTransport {
    #[inline]
    fn set_socket_tos(&self, tos: u8) -> bool {
        crate::apply_tunnel_socket_tos(self.get_ref().0.get_ref(), tos)
    }
}

impl SocketTosControl for TcpStream {
    #[inline]
    fn set_socket_tos(&self, tos: u8) -> bool {
        crate::apply_tunnel_socket_tos(self, tos)
    }
}

impl SocketTosControl for tokio::io::DuplexStream {}

use crate::relay_buffer::PooledBuf;
pub use crate::relay_buffer::{
    LOCAL_BUF_SIZE, local_buf_pool_cap, set_local_buf_pool_cap, warm_local_buf_pool,
};

/// Maximum number of downlink `IoSlice` spans batched into a single `write_vectored` syscall.
const MAX_DOWNLINK_IOV: usize = 32;
/// TLS 1.3 maximum plaintext fragment size (RFC 8446 §5.1).
const TLS_RECORD_MAX_PLAINTEXT: usize = 16_384;

/// Ciphertext read buffer size underneath `tokio_rustls::TlsStream` (`64 KiB` = ~4 TLS 1.3
/// records per kernel `read(2)` syscall, bounded per thread and released when idle).
const TLS_READ_BUF_SIZE: usize = 65_536;
const TLS_READ_BUF_POOL_CAP: usize = 4;

static TLS_READ_BUF_POOL_CAP_ATOMIC: AtomicUsize = AtomicUsize::new(TLS_READ_BUF_POOL_CAP);

/// Adjusts the maximum number of 64 KiB TLS ciphertext read buffers retained per worker thread.
pub fn set_tls_read_buf_pool_cap(cap: usize) {
    TLS_READ_BUF_POOL_CAP_ATOMIC.store(cap.min(16), Ordering::Relaxed);
}

/// Returns the active per-thread 64 KiB TLS ciphertext read buffer pool cap.
#[must_use]
pub fn tls_read_buf_pool_cap() -> usize {
    TLS_READ_BUF_POOL_CAP_ATOMIC.load(Ordering::Relaxed)
}

thread_local! {
    static TLS_READ_BUF_POOL: RefCell<Vec<Box<[u8; TLS_READ_BUF_SIZE]>>> =
        const { RefCell::new(Vec::new()) };
}

fn alloc_zeroed_tls_read_buf() -> Box<[u8; TLS_READ_BUF_SIZE]> {
    vec![0u8; TLS_READ_BUF_SIZE]
        .into_boxed_slice()
        .try_into()
        .expect("exact TLS_READ_BUF_SIZE allocation")
}

struct PooledTlsReadBuf {
    inner: Option<Box<[u8; TLS_READ_BUF_SIZE]>>,
}

impl PooledTlsReadBuf {
    #[inline]
    fn take() -> Self {
        let reused = TLS_READ_BUF_POOL.with(|cell| cell.borrow_mut().pop());
        Self {
            inner: Some(reused.unwrap_or_else(alloc_zeroed_tls_read_buf)),
        }
    }
}

impl Deref for PooledTlsReadBuf {
    type Target = [u8; TLS_READ_BUF_SIZE];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.inner
            .as_ref()
            .expect("PooledTlsReadBuf alive until Drop")
    }
}

impl DerefMut for PooledTlsReadBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner
            .as_mut()
            .expect("PooledTlsReadBuf alive until Drop")
    }
}

impl Drop for PooledTlsReadBuf {
    fn drop(&mut self) {
        if let Some(buf) = self.inner.take() {
            let cap =
                local_buf_pool_cap().min(TLS_READ_BUF_POOL_CAP_ATOMIC.load(Ordering::Relaxed));
            if cap > 0 {
                let _ = TLS_READ_BUF_POOL.try_with(|cell| {
                    if let Ok(mut pool) = cell.try_borrow_mut()
                        && pool.len() < cap
                    {
                        pool.push(buf);
                    }
                });
            }
        }
    }
}

/// Thin read-buffered wrapper around [`TcpStream`] placed underneath `tokio_rustls::TlsStream`.
///
/// `rustls`'s `DeframerVecBuffer` shrinks back to 4 KiB whenever empty and reads in 4 KiB chunks,
/// causing ~4–5 kernel `read(2)` syscalls per 16 KiB TLS record. Buffering reads in a thread-local
/// 64 KiB pooled buffer cuts tunnel `read(2)` syscalls by ~16x while adding zero latency
/// (`TcpStream::poll_read` returns immediately with whatever bytes are ready) and releasing the
/// buffer back to `TLS_READ_BUF_POOL` when entering the idle warm pool.
pub struct ReadBufferedTcp {
    // Remains attached through checkout, split, recycle and asynchronous
    // drains. A stream from an older network may finish, never re-park.
    pool_generation: u64,
    inner: TcpStream,
    idle_monitor: bool,
    buf: Option<PooledTlsReadBuf>,
    pos: usize,
    filled: usize,
}

impl std::fmt::Debug for ReadBufferedTcp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadBufferedTcp")
            .field("buffered", &(self.filled - self.pos))
            .finish_non_exhaustive()
    }
}

impl ReadBufferedTcp {
    #[inline]
    #[must_use]
    pub const fn new(inner: TcpStream) -> Self {
        Self {
            pool_generation: 0,
            inner,
            idle_monitor: false,
            buf: None,
            pos: 0,
            filled: 0,
        }
    }

    #[inline]
    #[must_use]
    pub const fn get_ref(&self) -> &TcpStream {
        &self.inner
    }

    /// Returns the 64 KiB buffer back to `TLS_READ_BUF_POOL` if no unread bytes remain (used when
    /// parking a warm TLS session into `AnyTlsSessionPool` so idle sessions pin 0 extra bytes).
    #[inline]
    pub fn release_idle_buf(&mut self) {
        if self.pos == self.filled {
            self.buf = None;
            self.pos = 0;
            self.filled = 0;
        }
    }

    // Monitoring has no bulk reads. Preserve any ciphertext still buffered
    // when parking, then read directly into the TLS deframer until checkout.
    fn set_idle_monitor(&mut self, idle: bool) {
        self.idle_monitor = idle;
        self.release_idle_buf();
    }
}

impl AsyncRead for ReadBufferedTcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.pos < this.filled
            && let Some(buf) = this.buf.as_ref()
        {
            let take = dst.remaining().min(this.filled - this.pos);
            dst.put_slice(&buf[this.pos..this.pos + take]);
            this.pos += take;
            if this.pos == this.filled {
                this.pos = 0;
                this.filled = 0;
                if this.idle_monitor {
                    this.buf = None;
                }
            }
            return Poll::Ready(Ok(()));
        }
        if this.idle_monitor || dst.remaining() >= TLS_READ_BUF_SIZE {
            return Pin::new(&mut this.inner).poll_read(cx, dst);
        }
        // Poll readiness before borrowing a large slab. A client-only wake
        // frequently polls an idle downlink as well.
        if this.buf.is_none() {
            std::task::ready!(this.inner.poll_read_ready(cx))?;
        }
        let buf = this.buf.get_or_insert_with(PooledTlsReadBuf::take);
        let mut rbuf = ReadBuf::new(&mut buf[..]);
        match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
            Poll::Ready(Ok(())) => {
                let n = rbuf.filled().len();
                if n == 0 {
                    this.release_idle_buf();
                    return Poll::Ready(Ok(()));
                }
                let take = dst.remaining().min(n);
                dst.put_slice(&buf[..take]);
                if take < n {
                    this.pos = take;
                    this.filled = n;
                } else {
                    this.pos = 0;
                    this.filled = 0;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                this.release_idle_buf();
                Poll::Ready(Err(e))
            }
            Poll::Pending => {
                // The ciphertext carried over from the previous read was
                // drained above. Idle open sockets need no 64 KiB scratch.
                if tls_read_buf_pool_cap() != 0 && local_buf_pool_cap() != 0 {
                    this.release_idle_buf();
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for ReadBufferedTcp {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Default `AnyTLS` encrypted transport: `tokio_rustls::client::TlsStream` over a 32 KiB
/// read-buffered [`TcpStream`].
pub type AnyTlsTransport = TlsStream<ReadBufferedTcp>;

/// Live atomic telemetry for the WP2 `AnyTLS` data plane (exposed via `/api/v1/telemetry`).
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AnyTlsDataPlaneSnapshot {
    pub owned_relays: u64,
    pub legacy_relays: u64,
    pub uplink_frames: u64,
    pub uplink_bytes: u64,
    pub uplink_tls_records: u64,
    pub downlink_frames: u64,
    pub downlink_bytes: u64,
    pub unknown_commands_ignored: u64,
    pub server_settings_parsed: u64,
    pub padding_updates_applied: u64,
    pub bbr_applied: u64,
    pub bbr_fallback: u64,
    pub tfo_applied: u64,
    pub tfo_fallback: u64,
}

static DP_OWNED_RELAYS: AtomicU64 = AtomicU64::new(0);
static DP_LEGACY_RELAYS: AtomicU64 = AtomicU64::new(0);
static DP_UPLINK_FRAMES: AtomicU64 = AtomicU64::new(0);
static DP_UPLINK_BYTES: AtomicU64 = AtomicU64::new(0);
static DP_UPLINK_TLS_RECORDS: AtomicU64 = AtomicU64::new(0);
static DP_DOWNLINK_FRAMES: AtomicU64 = AtomicU64::new(0);
static DP_DOWNLINK_BYTES: AtomicU64 = AtomicU64::new(0);
static DP_UNKNOWN_CMDS: AtomicU64 = AtomicU64::new(0);
static DP_SERVER_SETTINGS: AtomicU64 = AtomicU64::new(0);
static DP_PADDING_UPDATES: AtomicU64 = AtomicU64::new(0);

/// Returns a snapshot of global `AnyTLS` data-plane counters.
#[must_use]
pub fn anytls_data_plane_snapshot() -> AnyTlsDataPlaneSnapshot {
    let (bbr_applied, bbr_fallback) = crate::tide_bbr_stats();
    let (tfo_applied, tfo_fallback) = crate::tide_tfo_stats();
    AnyTlsDataPlaneSnapshot {
        owned_relays: DP_OWNED_RELAYS.load(Ordering::Relaxed),
        legacy_relays: DP_LEGACY_RELAYS.load(Ordering::Relaxed),
        uplink_frames: DP_UPLINK_FRAMES.load(Ordering::Relaxed),
        uplink_bytes: DP_UPLINK_BYTES.load(Ordering::Relaxed),
        uplink_tls_records: DP_UPLINK_TLS_RECORDS.load(Ordering::Relaxed),
        downlink_frames: DP_DOWNLINK_FRAMES.load(Ordering::Relaxed),
        downlink_bytes: DP_DOWNLINK_BYTES.load(Ordering::Relaxed),
        unknown_commands_ignored: DP_UNKNOWN_CMDS.load(Ordering::Relaxed),
        server_settings_parsed: DP_SERVER_SETTINGS.load(Ordering::Relaxed),
        padding_updates_applied: DP_PADDING_UPDATES.load(Ordering::Relaxed),
        bbr_applied,
        bbr_fallback,
        tfo_applied,
        tfo_fallback,
    }
}

/// Resets data-plane telemetry counters (intended for isolated unit/integration tests).
pub fn reset_anytls_data_plane_counters() {
    DP_OWNED_RELAYS.store(0, Ordering::Relaxed);
    DP_LEGACY_RELAYS.store(0, Ordering::Relaxed);
    DP_UPLINK_FRAMES.store(0, Ordering::Relaxed);
    DP_UPLINK_BYTES.store(0, Ordering::Relaxed);
    DP_UPLINK_TLS_RECORDS.store(0, Ordering::Relaxed);
    DP_DOWNLINK_FRAMES.store(0, Ordering::Relaxed);
    DP_DOWNLINK_BYTES.store(0, Ordering::Relaxed);
    DP_UNKNOWN_CMDS.store(0, Ordering::Relaxed);
    DP_SERVER_SETTINGS.store(0, Ordering::Relaxed);
    DP_PADDING_UPDATES.store(0, Ordering::Relaxed);
}

#[inline]
fn tls_records_for_write(wire_len: usize) -> u64 {
    if wire_len == 0 {
        0
    } else {
        wire_len.div_ceil(TLS_RECORD_MAX_PLAINTEXT) as u64
    }
}

/// Validated `AnyTLS` node configuration with pre-built leaf-cert-pinned TLS connector.
#[derive(Clone)]
pub struct AnyTlsNodeConfig {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub sni: String,
    pub password: String,
    pub alpn: Vec<String>,
    /// Leaf certificate pin, CA-validated, or `skip-cert-verify` (see [`NodeCertMode`]).
    pub cert_mode: NodeCertMode,
    pub udp: bool,
    pub tls_connector: TlsConnector,
}

impl std::fmt::Debug for AnyTlsNodeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsNodeConfig")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("sni", &self.sni)
            .field("udp", &self.udp)
            .field("cert_mode", &self.cert_mode.label())
            .finish_non_exhaustive()
    }
}

impl AnyTlsNodeConfig {
    pub fn from_profile_node(node: &ProfileNode) -> Result<Self, RuntimeError> {
        if node.kind != "anytls" || node.port == 0 {
            return Err(RuntimeError::Protocol("invalid anytls node".into()));
        }
        let password = node
            .password
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| RuntimeError::Protocol("missing anytls password".into()))?;
        let sni = node
            .sni
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| RuntimeError::Protocol("missing anytls sni".into()))?;
        let alpn = node
            .alpn
            .as_ref()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| RuntimeError::Protocol("missing anytls alpn".into()))?;
        // A pinned leaf fingerprint wins; without one the node is validated against the system
        // CA store with its SNI, or only handshake-signature-checked under `skip-cert-verify`.
        let pin = match node.fingerprint.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => {
                Some(parse_cert_fingerprint_hex(raw).map_err(|_| {
                    RuntimeError::Protocol("invalid anytls sha256 fingerprint".into())
                })?)
            }
            _ => None,
        };
        let cert_mode = NodeCertMode::from_parts(pin, node.skip_cert_verify.unwrap_or(false));
        let tls_connector = build_node_tls_connector(alpn, cert_mode)?;
        Ok(Self {
            name: node.name.clone(),
            host: node.server.clone(),
            port: node.port,
            sni: sni.to_owned(),
            password: String::from(password),
            alpn: alpn.clone(),
            cert_mode,
            udp: node.udp.unwrap_or(true),
            tls_connector,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_direct(
        name: String,
        host: String,
        port: u16,
        sni: String,
        password: String,
        alpn: Vec<String>,
        fingerprint_hex: &str,
        udp: bool,
    ) -> Result<Self, RuntimeError> {
        if port == 0 || host.is_empty() || sni.is_empty() || password.is_empty() || alpn.is_empty()
        {
            return Err(RuntimeError::Protocol("invalid anytls parameters".into()));
        }
        let cert_sha256 = parse_cert_fingerprint_hex(fingerprint_hex)
            .map_err(|_| RuntimeError::Protocol("invalid anytls sha256 fingerprint".into()))?;
        let tls_connector = build_pinned_tls_connector(&alpn, cert_sha256)?;
        Ok(Self {
            name,
            host,
            port,
            sni,
            password,
            alpn,
            cert_mode: NodeCertMode::Pinned(cert_sha256),
            udp,
            tls_connector,
        })
    }
}

/// Chained upstream `SOCKS5` hop dialed inside an `AnyTLS` tunnel.
#[derive(Clone)]
pub struct Socks5HopConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for Socks5HopConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks5HopConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl Socks5HopConfig {
    pub fn target(&self) -> Result<SocksTarget, RuntimeError> {
        SocksTarget::from_host_port(&self.host, self.port)
            .map_err(|_| RuntimeError::Protocol("invalid socks5 hop address".into()))
    }
}

// ---------------------------------------------------------------------------
// Warm Idle AnyTLS v2 Session Pool (0-RTT TCP+TLS Reuse)
// ---------------------------------------------------------------------------

/// 16 KiB buffered read half dramatically cuts `tokio::io::split` `BiLock` contention and
/// per-frame `read_exact` wakeups on multiplexed `AnyTLS` v2 streams.
type AnyTlsBufferedRead = BufReader<ReadHalf<AnyTlsTransport>>;
const ANYTLS_READ_BUF_CAP: usize = 16_384;
const ANYTLS_PROBE_READ_BUF_CAP: usize = 2_048;

/// Sub-microsecond non-blocking liveness probe via `MSG_PEEK`: immediately detects remote TCP
/// FIN (`Ok(0)`) or RST (`Err`) sitting in the OS socket buffer without consuming any TLS bytes.
#[inline]
fn is_idle_tcp_alive(tcp: &TcpStream) -> bool {
    if tcp.take_error().ok().flatten().is_some() {
        return false;
    }
    let mut byte = [0u8; 1];
    let mut read_buf = tokio::io::ReadBuf::new(&mut byte);
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    match tcp.poll_peek(&mut cx, &mut read_buf) {
        std::task::Poll::Ready(Ok(0) | Err(_)) => false,
        std::task::Poll::Pending | std::task::Poll::Ready(Ok(_)) => true,
    }
}

struct IdleAnyTlsSession<S = AnyTlsTransport> {
    tls_stream: S,
    next_stream_id: u32,
    last_used: Instant,
    /// Wall-clock timestamp checked alongside `Instant` because iOS `CLOCK_UPTIME_RAW`
    /// pauses while the device sleeps (prevents reusing dead pre-sleep TLS sockets).
    last_used_wall: SystemTime,
    server_settings: ServerSettings,
    padding_scheme: Arc<PaddingScheme>,
    padding_state: PaddingSessionState,
    peer_ip: Option<IpAddr>,
}

trait IdleStreamRelease {
    fn release_idle_read_buf(&mut self) {}
}

impl IdleStreamRelease for AnyTlsTransport {
    #[inline]
    fn release_idle_read_buf(&mut self) {
        self.get_mut().0.release_idle_buf();
    }
}

#[cfg(test)]
impl IdleStreamRelease for tokio::io::DuplexStream {}

impl IdleAnyTlsSession {
    #[inline]
    fn is_fresh(&self, now_mono: Instant, now_wall: SystemTime) -> bool {
        if now_mono.duration_since(self.last_used) > IDLE_SESSION_TTL {
            return false;
        }
        match now_wall.duration_since(self.last_used_wall) {
            Ok(wall_age) => wall_age <= IDLE_SESSION_TTL,
            Err(_) => false, // Clock jumped backward; discard defensively.
        }
    }

    #[inline]
    fn is_healthy(&self, now_mono: Instant, now_wall: SystemTime) -> bool {
        self.is_fresh(now_mono, now_wall)
            && is_idle_tcp_alive(self.tls_stream.get_ref().0.get_ref())
    }
}

/// Snapshot of `AnyTLS` session pool efficiency counters.
#[derive(Debug, Clone, Copy, Default)]
pub struct AnyTlsPoolSnapshot {
    pub hits: u64,
    pub misses: u64,
    pub recycled: u64,
    pub prewarmed: u64,
    pub retrans_evicted: u64,
}

/// Tracks residual downlink bytes and age for a prior stream whose local `FIN` has already been
/// sent on a reused TLS session (WP3 / Iron Rule #3: at most one client-writable active stream).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainingStreamGuard {
    pub stream_id: u32,
    pub since: Instant,
    pub discarded_bytes: usize,
}

impl DrainingStreamGuard {
    #[inline]
    #[must_use]
    pub const fn new(stream_id: u32, since: Instant) -> Self {
        Self {
            stream_id,
            since,
            discarded_bytes: 0,
        }
    }

    /// Records `len` residual payload bytes for the drained stream.
    /// Returns `true` while within WP3 limits (`<= 64 KiB` and `<= 2 s`), or `false` when the
    /// session must be abandoned and closed immediately.
    #[inline]
    pub fn record_residual(&mut self, len: usize, now: Instant) -> bool {
        self.discarded_bytes = self.discarded_bytes.saturating_add(len);
        self.discarded_bytes <= DRAINING_MAX_RESIDUAL_BYTES
            && now.saturating_duration_since(self.since) <= DRAINING_MAX_DURATION
    }
}

/// Platform-tuned warm pool limits and handshake rate budgets (WP3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolPolicy {
    pub max_per_node: usize,
    pub max_total: usize,
    pub idle_floor: usize,
    pub initial_w: usize,
    pub max_handshakes_per_sec: usize,
    /// When `Some(cutoff)`, stops v2 idle heartbeats once no proxy flow has been active for
    /// `cutoff` (and drops the warm pool to `idle_floor`, i.e. `0` on iOS, so cellular baseband
    /// and CPU stay asleep). `None` on always-powered `OpenWrt` routers; `Some(60 s)` on iOS.
    pub idle_flow_cutoff: Option<Duration>,
    /// Interval between v2 `HeartRequest` probes on parked warm sessions (`10 s` default).
    pub heartbeat_interval: Duration,
}

impl PoolPolicy {
    /// `OpenWrt` soft-router defaults: 16/node, 48 global, floor 2, initial W 4, ≤ 8 handshakes/s.
    #[must_use]
    pub const fn openwrt() -> Self {
        Self {
            max_per_node: 16,
            max_total: 48,
            idle_floor: 2,
            initial_w: 4,
            max_handshakes_per_sec: 8,
            idle_flow_cutoff: None,
            heartbeat_interval: V2_HEARTBEAT_INTERVAL,
        }
    }

    /// iOS Network Extension memory- & battery-bounded defaults: 4/node, 6 global, floor 0
    /// (decays to 0 and stops v2 heartbeats after 60 s without proxy flows), ≤ 4 handshakes/s.
    #[must_use]
    pub const fn ios() -> Self {
        Self {
            max_per_node: 4,
            max_total: 6,
            idle_floor: 0,
            initial_w: 2,
            max_handshakes_per_sec: 4,
            idle_flow_cutoff: Some(IDLE_DECAY_WINDOW),
            heartbeat_interval: V2_HEARTBEAT_INTERVAL,
        }
    }
}

impl Default for PoolPolicy {
    fn default() -> Self {
        Self::openwrt()
    }
}

/// Computes the WP3 stale-session concurrent cold-hedge delay: `max(3 * srtt, 150 ms)` capped at
/// `250 ms` (replacing the old 1800 ms `POOLED_FIRST_EVENT_DEADLINE`).
#[must_use]
pub fn stale_hedge_delay(srtt: Option<Duration>) -> Duration {
    srtt.unwrap_or(Duration::from_millis(50))
        .saturating_mul(3)
        .clamp(STALE_HEDGE_MIN, STALE_HEDGE_MAX)
}

/// Snapshot of WP3 warm pool health, adaptive capacity, AIMD caps, and draining reuse telemetry.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmPoolSnapshot {
    pub enabled: bool,
    pub active_state: &'static str,
    pub target_w: usize,
    pub aimd_cap: usize,
    pub warm_count: usize,
    pub total_warm_count: usize,
    pub handshakes_last_sec: usize,
    pub handshakes_throttled: u64,
    pub heartbeats_sent: u64,
    pub heartbeats_ok: u64,
    pub idle_evicted: u64,
    pub idle_rotated: u64,
    pub draining_reused: u64,
    pub draining_aborted_budget: u64,
    pub stale_hedges: u64,
    pub stale_hedge_wins: u64,
    pub retrans_evicted: u64,
    pub retrans_ip_demoted: u64,
    pub node_srtt_ms: Option<f64>,
}

struct CheckedOutSession<S = AnyTlsTransport> {
    tls_stream: S,
    next_stream_id: u32,
    server_settings: ServerSettings,
    padding_scheme: Arc<PaddingScheme>,
    padding_state: PaddingSessionState,
    draining: Option<DrainingStreamGuard>,
    rx_carry: Vec<u8>,
    idle_duration: Duration,
    last_rtt: Option<Duration>,
    peer_ip: Option<IpAddr>,
}

impl From<IdleAnyTlsSession> for CheckedOutSession {
    fn from(idle: IdleAnyTlsSession) -> Self {
        Self {
            tls_stream: idle.tls_stream,
            next_stream_id: idle.next_stream_id,
            server_settings: idle.server_settings,
            padding_scheme: idle.padding_scheme,
            padding_state: idle.padding_state,
            draining: None,
            rx_carry: Vec::new(),
            idle_duration: idle.last_used.elapsed(),
            last_rtt: None,
            peer_ip: idle.peer_ip,
        }
    }
}

// There is always one owner. On a clean frame boundary the monitor moves
// the entire transport here *after* a pending read. A dial can take it
// without waking the monitor for a round trip. Partial frames, drains and
// writes stay local to the monitor and use the normal channel handshake.
struct QuietSession<S> {
    session: Box<IdleAnyTlsSession<S>>,
    last_rtt: Option<Duration>,
}

type QuietSlot<S = AnyTlsTransport> = Arc<StdMutex<Option<QuietSession<S>>>>;

struct MonitoredSession<S> {
    local: Option<Box<IdleAnyTlsSession<S>>>,
    slot: QuietSlot<S>,
}

impl<S: AsyncRead + Unpin> MonitoredSession<S> {
    fn new(session: IdleAnyTlsSession<S>, immediately_available: bool) -> Self {
        let mut this = Self {
            local: Some(Box::new(session)),
            slot: Arc::default(),
        };
        if immediately_available {
            this.offer(None);
        }
        this
    }

    fn offer(&mut self, last_rtt: Option<Duration>) {
        let session = self.local.take().expect("monitor owns the session");
        *self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(QuietSession { session, last_rtt });
    }

    fn reclaim(&mut self) -> bool {
        if self.local.is_none() {
            self.local = self
                .slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
                .map(|s| s.session);
        }
        self.local.is_some()
    }

    // No lock is held while polling TLS, including when rustls writes a
    // response to a control record. If checkout won, there is nothing to read.
    async fn read(
        &mut self,
        dst: &mut [u8],
        lend: bool,
        rtt: Option<Duration>,
    ) -> std::io::Result<usize> {
        std::future::poll_fn(|cx| {
            if !self.reclaim() {
                return Poll::Ready(Ok(0));
            }
            let session = self.local.as_mut().expect("reclaimed");
            let mut buf = ReadBuf::new(dst);
            match Pin::new(&mut session.tls_stream).poll_read(cx, &mut buf) {
                Poll::Pending => {
                    if lend {
                        self.offer(rtt);
                    }
                    Poll::Pending
                }
                Poll::Ready(result) => Poll::Ready(result.map(|()| buf.filled().len())),
            }
        })
        .await
    }
}

impl ParkedSessionHandle {
    fn take_quiet(&self) -> Option<CheckedOutSession> {
        let quiet = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()?;
        self.alive.store(false, Ordering::Release);
        let mut checked = CheckedOutSession::from(*quiet.session);
        checked.last_rtt = quiet.last_rtt;
        checked.idle_duration = self
            .idle_since
            .elapsed()
            .max(self.idle_since_wall.elapsed().unwrap_or_default());
        Some(checked)
    }
}

struct ParkedSessionHandle {
    slot: QuietSlot,
    id: u64,
    checkout_tx: Option<oneshot::Sender<oneshot::Sender<CheckedOutSession>>>,
    alive: Arc<AtomicBool>,
    idle_since: Instant,
    idle_since_wall: SystemTime,
}

#[derive(Debug)]
struct NodeAimdState {
    cap: usize,
    /// `(timestamp, is_failure_or_disconnect)` sliding window for AIMD error rate.
    events: VecDeque<(Instant, bool)>,
    consecutive_ok: u32,
    last_halved: Option<Instant>,
    srtt: Option<Duration>,
    v1_idle_timeout: Option<Duration>,
    known_v2: bool,
}

impl NodeAimdState {
    fn new(max_cap: usize) -> Self {
        Self {
            cap: max_cap,
            events: VecDeque::with_capacity(32),
            consecutive_ok: 0,
            last_halved: None,
            srtt: None,
            v1_idle_timeout: None,
            known_v2: false,
        }
    }

    fn record_event(&mut self, ok: bool, now: Instant, floor: usize, max_cap: usize) {
        while self
            .events
            .front()
            .is_some_and(|(ts, _)| now.saturating_duration_since(*ts) > Duration::from_secs(60))
        {
            self.events.pop_front();
        }
        while self.events.len() >= 32 {
            self.events.pop_front();
        }
        self.events.push_back((now, !ok));
        if ok {
            self.consecutive_ok = self.consecutive_ok.saturating_add(1);
            if self.consecutive_ok >= 16 && self.cap < max_cap {
                self.cap = (self.cap + 1).min(max_cap);
                self.consecutive_ok = 0;
            }
        } else {
            self.consecutive_ok = 0;
            let total = self.events.len();
            let bad = self.events.iter().filter(|(_, is_bad)| *is_bad).count();
            let cooled = self
                .last_halved
                .is_none_or(|t| now.saturating_duration_since(t) >= AIMD_HALVE_COOLDOWN);
            if total >= 6 && bad.saturating_mul(4) > total && cooled {
                self.cap = (self.cap / 2).max(floor);
                self.last_halved = Some(now);
            }
        }
    }
}

#[derive(Debug, Default)]
struct NodeIpMemory {
    winner: Option<(IpAddr, Instant)>,
    demoted: HashMap<IpAddr, Instant>,
    /// Short-window high-retransmission strike counter `(strikes, window_started)` per entry IP.
    retrans_strikes: HashMap<IpAddr, (u8, Instant)>,
}

#[derive(Debug)]
struct PoolActivityTracker {
    started_at: Instant,
    last_flow_at: Option<Instant>,
    last_dns_at: Option<Instant>,
    dns_queries_10s: VecDeque<Instant>,
    cur_bucket_start: Option<Instant>,
    cur_bucket_count: u16,
    /// Completed non-zero 300 ms burst buckets over the last 30 minutes (capped at 4096).
    history_30m: VecDeque<(Instant, u16)>,
    /// The same completed counts in rank order. At most 8 KiB, updated
    /// only when a 300 ms bucket closes or leaves the window.
    counts: Vec<u16>,
}

impl Default for PoolActivityTracker {
    fn default() -> Self {
        Self {
            started_at: Instant::now(),
            last_flow_at: None,
            last_dns_at: None,
            dns_queries_10s: VecDeque::new(),
            cur_bucket_start: None,
            cur_bucket_count: 0,
            history_30m: VecDeque::new(),
            counts: Vec::new(),
        }
    }
}

impl PoolActivityTracker {
    fn expire_bucket(&mut self) {
        let (_, count) = self.history_30m.pop_front().expect("completed bucket");
        let index = self
            .counts
            .binary_search(&count)
            .expect("bucket has a rank");
        self.counts.remove(index);
    }

    /// Exact original floor((n - 1) * 90 / 100) order statistic, including
    /// the open bucket without inserting its changing count into the history.
    fn p90(&self) -> Option<u16> {
        let current = self.cur_bucket_count;
        let n = self.counts.len() + usize::from(current > 0);
        let rank = n.checked_sub(1)? * 90 / 100;
        if current == 0 {
            return self.counts.get(rank).copied();
        }
        // Virtual insertion: only the two values straddling the rank can
        // occupy it after one new measurement is added.
        let lo = rank.checked_sub(1).map_or(0, |i| self.counts[i]);
        let hi = self.counts.get(rank).copied().unwrap_or(u16::MAX);
        Some(current.clamp(lo, hi))
    }

    fn prune(&mut self, now: Instant) {
        while self
            .dns_queries_10s
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) > DNS_RATE_WINDOW)
        {
            self.dns_queries_10s.pop_front();
        }
        // Clear in one pass after a long sleep, without shifting the rank
        // array once for every expired bucket.
        if self
            .history_30m
            .back()
            .is_some_and(|(t, _)| now.saturating_duration_since(*t) > BURST_HISTORY_WINDOW)
        {
            self.history_30m.clear();
            self.counts.clear();
        }
        while self
            .history_30m
            .front()
            .is_some_and(|(t, _)| now.saturating_duration_since(*t) > BURST_HISTORY_WINDOW)
        {
            self.expire_bucket();
        }
        if let Some(start) = self.cur_bucket_start
            && now.saturating_duration_since(start) >= BURST_BUCKET_WINDOW
        {
            if self.cur_bucket_count > 0
                && now.saturating_duration_since(start) <= BURST_HISTORY_WINDOW
            {
                if self.history_30m.len() >= 4096 {
                    self.expire_bucket();
                }
                self.history_30m.push_back((start, self.cur_bucket_count));
                let pos = self.counts.partition_point(|&v| v < self.cur_bucket_count);
                self.counts.insert(pos, self.cur_bucket_count);
            }
            self.cur_bucket_start = None;
            self.cur_bucket_count = 0;
        }
    }

    fn record_flow(&mut self, now: Instant) -> bool {
        self.prune(now);
        self.last_flow_at = Some(now);
        match self.cur_bucket_start {
            Some(start) if now.saturating_duration_since(start) < BURST_BUCKET_WINDOW => {
                self.cur_bucket_count = self.cur_bucket_count.saturating_add(1);
            }
            _ => {
                self.cur_bucket_start = Some(now);
                self.cur_bucket_count = 1;
            }
        }
        self.cur_bucket_count >= 3
    }

    fn record_dns(&mut self, now: Instant) {
        self.prune(now);
        self.last_dns_at = Some(now);
        if self.dns_queries_10s.len() >= 256 {
            self.dns_queries_10s.pop_front();
        }
        self.dns_queries_10s.push_back(now);
    }

    fn proxy_flow_idle_for(&self, now: Instant) -> Duration {
        self.last_flow_at.map_or_else(
            || now.saturating_duration_since(self.started_at),
            |t| now.saturating_duration_since(t),
        )
    }

    fn state(&mut self, now: Instant) -> &'static str {
        self.prune(now);
        if self.cur_bucket_count >= 3 {
            return "burst";
        }
        let recent_flow = self
            .last_flow_at
            .is_some_and(|t| now.saturating_duration_since(t) <= ACTIVITY_FLOW_WINDOW);
        let active_dns = self.dns_queries_10s.len() >= 2;
        if recent_flow || active_dns {
            "active"
        } else {
            let idle_expired = self.last_flow_at.map_or_else(
                || now.saturating_duration_since(self.started_at) >= IDLE_DECAY_WINDOW,
                |t| now.saturating_duration_since(t) >= IDLE_DECAY_WINDOW,
            ) && self
                .last_dns_at
                .is_none_or(|t| now.saturating_duration_since(t) >= IDLE_DECAY_WINDOW);
            if idle_expired { "idle" } else { "active" }
        }
    }

    fn state_for_policy(&mut self, now: Instant, policy: PoolPolicy) -> &'static str {
        self.prune(now);
        if let Some(cutoff) = policy.idle_flow_cutoff
            && self.proxy_flow_idle_for(now) >= cutoff
        {
            return "idle";
        }
        self.state(now)
    }

    fn target_w(&mut self, now: Instant, policy: PoolPolicy, aimd_cap: usize) -> usize {
        let active_floor = policy.idle_floor.max(1);
        let cap = aimd_cap.min(policy.max_per_node).max(active_floor);
        let st = self.state_for_policy(now, policy);
        if st == "idle" {
            return policy.idle_floor.min(cap);
        }
        let p90 = self.p90().map_or(policy.initial_w, usize::from);
        let burst_now = usize::from(self.cur_bucket_count);
        if p90.max(burst_now).max(policy.initial_w) >= cap {
            return cap;
        }
        // Count rapid DNS bursts in the last 300 ms so an 8-domain page load warms before Wave B.
        let dns_burst = self
            .dns_queries_10s
            .iter()
            .rev()
            .take(cap)
            .take_while(|t| now.saturating_duration_since(**t) <= BURST_BUCKET_WINDOW)
            .count();
        p90.max(burst_now)
            .max(dns_burst)
            .max(policy.initial_w)
            .clamp(active_floor, cap)
    }
}

/// Per-node bounded idle session pool storing warm, already-authenticated `AnyTLS` v2 TLS
/// connections, WP3 background-monitored healthy sessions, adaptive capacity `W`, AIMD caps,
/// multi-IP 5-min winner memory, handshake rate budgeting, and per-node `PaddingScheme` rules.
pub struct AnyTlsSessionPool {
    generation: AtomicU64,
    policy: StdMutex<PoolPolicy>,
    wp3_enabled: AtomicBool,
    next_session_id: AtomicU64,
    pools: StdMutex<HashMap<String, VecDeque<IdleAnyTlsSession>>>,
    wp3_pools: StdMutex<HashMap<String, VecDeque<ParkedSessionHandle>>>,
    active_counts: StdMutex<HashMap<String, usize>>,
    padding_schemes: StdMutex<HashMap<String, Arc<PaddingScheme>>>,
    default_padding: Arc<PaddingScheme>,
    node_aimd: StdMutex<HashMap<String, NodeAimdState>>,
    ip_memory: StdMutex<HashMap<String, NodeIpMemory>>,
    cn_ip_predicate: StdMutex<Option<CnIpPredicate>>,
    smart_route: StdMutex<Option<Arc<crate::smart_route::SmartRouteEngine>>>,
    activity: StdMutex<PoolActivityTracker>,
    handshake_times: StdMutex<VecDeque<Instant>>,
    hits: AtomicU64,
    misses: AtomicU64,
    recycled: AtomicU64,
    prewarmed: AtomicU64,
    handshakes_throttled: AtomicU64,
    heartbeats_sent: AtomicU64,
    heartbeats_ok: AtomicU64,
    idle_evicted: AtomicU64,
    idle_rotated: AtomicU64,
    draining_reused: AtomicU64,
    draining_aborted_budget: AtomicU64,
    stale_hedges: AtomicU64,
    stale_hedge_wins: AtomicU64,
    retrans_evicted: AtomicU64,
    retrans_ip_demoted: AtomicU64,
    aborted_drains_in_flight: AtomicUsize,
}

impl Default for AnyTlsSessionPool {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for AnyTlsSessionPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsSessionPool")
            .field("snapshot", &self.snapshot())
            .field("wp3_enabled", &self.is_wp3_enabled())
            .finish_non_exhaustive()
    }
}

impl AnyTlsSessionPool {
    pub fn new() -> Self {
        Self::with_policy(PoolPolicy::openwrt(), false)
    }

    #[must_use]
    pub fn with_policy(policy: PoolPolicy, wp3_enabled: bool) -> Self {
        Self {
            generation: AtomicU64::new(0),
            policy: StdMutex::new(policy),
            wp3_enabled: AtomicBool::new(wp3_enabled),
            next_session_id: AtomicU64::new(1),
            pools: StdMutex::new(HashMap::new()),
            wp3_pools: StdMutex::new(HashMap::new()),
            active_counts: StdMutex::new(HashMap::new()),
            padding_schemes: StdMutex::new(HashMap::new()),
            default_padding: Arc::clone(&DEFAULT_SCHEME),
            node_aimd: StdMutex::new(HashMap::new()),
            ip_memory: StdMutex::new(HashMap::new()),
            cn_ip_predicate: StdMutex::new(None),
            smart_route: StdMutex::new(None),
            activity: StdMutex::new(PoolActivityTracker::default()),
            handshake_times: StdMutex::new(VecDeque::with_capacity(16)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            recycled: AtomicU64::new(0),
            prewarmed: AtomicU64::new(0),
            handshakes_throttled: AtomicU64::new(0),
            heartbeats_sent: AtomicU64::new(0),
            heartbeats_ok: AtomicU64::new(0),
            idle_evicted: AtomicU64::new(0),
            idle_rotated: AtomicU64::new(0),
            draining_reused: AtomicU64::new(0),
            draining_aborted_budget: AtomicU64::new(0),
            stale_hedges: AtomicU64::new(0),
            stale_hedge_wins: AtomicU64::new(0),
            retrans_evicted: AtomicU64::new(0),
            retrans_ip_demoted: AtomicU64::new(0),
            aborted_drains_in_flight: AtomicUsize::new(0),
        }
    }

    /// Registers a mainland-China (CN) IP predicate used by [`Self::order_addresses_for_node`]
    /// to prioritize domestic IEPL/transit entry IPs ahead of overseas direct IPs when no active
    /// `IP_WINNER` is pinned (Ingress Guard).
    pub fn set_cn_ip_predicate(&self, predicate: Option<CnIpPredicate>) {
        *self
            .cn_ip_predicate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = predicate;
    }

    /// Attaches the router's [`crate::smart_route::SmartRouteEngine`] so per-stream TCP
    /// retransmission spikes automatically penalize silently lossy nodes in `url-test` groups.
    pub fn attach_smart_route(
        &self,
        smart_route: Option<Arc<crate::smart_route::SmartRouteEngine>>,
    ) {
        *self
            .smart_route
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = smart_route;
    }

    pub fn set_policy(&self, policy: PoolPolicy) {
        *self
            .policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = policy;
    }

    #[must_use]
    pub fn policy(&self) -> PoolPolicy {
        *self
            .policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn set_wp3_enabled(&self, enabled: bool) {
        if self.wp3_enabled.swap(enabled, Ordering::AcqRel) != enabled {
            self.clear();
        }
    }

    #[must_use]
    pub fn is_wp3_enabled(&self) -> bool {
        self.wp3_enabled.load(Ordering::Acquire)
    }

    /// Returns the active [`PaddingScheme`] for `node_name` (server-updated or default 8-packet).
    #[must_use]
    pub fn padding_scheme_for(&self, node_name: &str) -> Arc<PaddingScheme> {
        let map = self
            .padding_schemes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(node_name)
            .cloned()
            .unwrap_or_else(|| Arc::clone(&self.default_padding))
    }

    /// Stores a server-provided `UpdatePaddingScheme` for `node_name`.
    pub fn update_padding_scheme(
        &self,
        node_name: &str,
        scheme: PaddingScheme,
    ) -> Arc<PaddingScheme> {
        let shared = Arc::new(scheme);
        let mut map = self
            .padding_schemes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.insert(node_name.to_owned(), Arc::clone(&shared));
        shared
    }

    pub fn snapshot(&self) -> AnyTlsPoolSnapshot {
        AnyTlsPoolSnapshot {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            recycled: self.recycled.load(Ordering::Relaxed),
            prewarmed: self.prewarmed.load(Ordering::Relaxed),
            retrans_evicted: self.retrans_evicted.load(Ordering::Relaxed),
        }
    }

    /// Returns a detailed WP3 warm-pool telemetry snapshot for `active_node`.
    #[must_use]
    pub fn warm_pool_snapshot(&self, active_node: Option<&str>) -> WarmPoolSnapshot {
        let now = Instant::now();
        let policy = self.policy();
        let aimd_cap = active_node.map_or(policy.max_per_node, |n| self.aimd_cap_for(n));
        let (active_state, target_w) = {
            let mut act = self
                .activity
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let st = act.state_for_policy(now, policy);
            let w = act.target_w(now, policy, aimd_cap);
            (st, w)
        };
        let warm_count = active_node.map_or(0, |n| self.len_for(n));
        let total_warm_count = self.total_len();
        let handshakes_last_sec = {
            let mut hs = self
                .handshake_times
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while hs
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) > Duration::from_secs(1))
            {
                hs.pop_front();
            }
            hs.len()
        };
        let node_srtt_ms = active_node
            .and_then(|n| self.node_srtt(n))
            .map(|d| (d.as_secs_f64() * 1000.0 * 10.0).round() / 10.0);
        WarmPoolSnapshot {
            enabled: self.is_wp3_enabled(),
            active_state,
            target_w,
            aimd_cap,
            warm_count,
            total_warm_count,
            handshakes_last_sec,
            handshakes_throttled: self.handshakes_throttled.load(Ordering::Relaxed),
            heartbeats_sent: self.heartbeats_sent.load(Ordering::Relaxed),
            heartbeats_ok: self.heartbeats_ok.load(Ordering::Relaxed),
            idle_evicted: self.idle_evicted.load(Ordering::Relaxed),
            idle_rotated: self.idle_rotated.load(Ordering::Relaxed),
            draining_reused: self.draining_reused.load(Ordering::Relaxed),
            draining_aborted_budget: self.draining_aborted_budget.load(Ordering::Relaxed),
            stale_hedges: self.stale_hedges.load(Ordering::Relaxed),
            stale_hedge_wins: self.stale_hedge_wins.load(Ordering::Relaxed),
            retrans_evicted: self.retrans_evicted.load(Ordering::Relaxed),
            retrans_ip_demoted: self.retrans_ip_demoted.load(Ordering::Relaxed),
            node_srtt_ms,
        }
    }

    fn record_hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_stale_hedge(&self, cold_won: bool) {
        self.stale_hedges.fetch_add(1, Ordering::Relaxed);
        if cold_won {
            self.stale_hedge_wins.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Returns total v2 `HeartRequest` frames sent by warm-pool monitors.
    #[must_use]
    pub fn heartbeats_sent(&self) -> u64 {
        self.heartbeats_sent.load(Ordering::Relaxed)
    }

    /// Returns total v2 `HeartResponse` pongs verified by warm-pool monitors.
    #[must_use]
    pub fn heartbeats_ok(&self) -> u64 {
        self.heartbeats_ok.load(Ordering::Relaxed)
    }

    /// Total number of currently checked-out active `AnyTLS` sessions across all nodes.
    #[must_use]
    pub fn total_active_sessions(&self) -> usize {
        self.active_counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .sum()
    }

    /// Elapsed duration since the most recent proxy flow activity (`Duration::ZERO` while any
    /// proxy session is actively open).
    #[must_use]
    pub fn proxy_flow_idle_for(&self, now: Instant) -> Duration {
        if self.total_active_sessions() > 0 {
            return Duration::ZERO;
        }
        self.activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .proxy_flow_idle_for(now)
    }

    /// Returns `true` when the active [`PoolPolicy`] defines an `idle_flow_cutoff` (iOS: 60 s)
    /// and no proxy flow has been active for at least that duration.
    #[must_use]
    pub fn is_flow_idle(&self, now: Instant) -> bool {
        self.policy()
            .idle_flow_cutoff
            .is_some_and(|cutoff| self.proxy_flow_idle_for(now) >= cutoff)
    }

    #[cfg(test)]
    fn backdate_activity_for_test(&self, age: Duration) {
        let mut act = self
            .activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let past = Instant::now().checked_sub(age).unwrap_or_else(Instant::now);
        act.started_at = past;
        if act.last_flow_at.is_some() {
            act.last_flow_at = Some(past);
        }
        if act.last_dns_at.is_some() {
            act.last_dns_at = Some(past);
        }
    }

    /// Records a new proxy flow arrival and returns `(target_w, is_burst)`.
    pub fn record_proxy_flow_activity(&self, node_name: &str) -> (usize, bool) {
        let now = Instant::now();
        let policy = self.policy();
        let cap = self.aimd_cap_for(node_name);
        let mut act = self
            .activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let is_burst = act.record_flow(now);
        let w = act.target_w(now, policy, cap);
        (w, is_burst)
    }

    /// Records a proxy-domain DNS query and returns current `target_w` for `node_name`.
    pub fn record_proxy_dns_activity(&self, node_name: &str) -> usize {
        let now = Instant::now();
        let policy = self.policy();
        let cap = self.aimd_cap_for(node_name);
        let mut act = self
            .activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        act.record_dns(now);
        act.target_w(now, policy, cap)
    }

    /// Computes current target warm capacity `W` for `node_name` (`idle_floor` after 60s idle).
    #[must_use]
    pub fn target_w_for_node(&self, node_name: &str) -> usize {
        let now = Instant::now();
        let policy = self.policy();
        let cap = self.aimd_cap_for(node_name);
        let mut act = self
            .activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        act.target_w(now, policy, cap)
    }

    #[must_use]
    pub fn aimd_cap_for(&self, node_name: &str) -> usize {
        let policy = self.policy();
        let map = self
            .node_aimd
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(node_name)
            .map_or(policy.max_per_node, |s| s.cap.min(policy.max_per_node))
    }

    #[must_use]
    pub fn node_srtt(&self, node_name: &str) -> Option<Duration> {
        let map = self
            .node_aimd
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(node_name).and_then(|s| s.srtt)
    }

    pub fn record_node_srtt(&self, node_name: &str, sample: Duration) {
        if sample.is_zero() || sample > Duration::from_secs(5) {
            return;
        }
        let policy = self.policy();
        let mut map = self
            .node_aimd
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let st = map
            .entry(node_name.to_owned())
            .or_insert_with(|| NodeAimdState::new(policy.max_per_node));
        st.srtt = Some(match st.srtt {
            None => sample,
            Some(prev) => {
                // Standard 7/8 + 1/8 EWMA srtt.
                let us = (prev.as_micros() * 7 + sample.as_micros()) / 8;
                Duration::from_micros(u64::try_from(us).unwrap_or(u64::MAX))
            }
        });
    }

    pub fn record_node_handshake_result(&self, node_name: &str, ok: bool) {
        let now = Instant::now();
        let policy = self.policy();
        let mut map = self
            .node_aimd
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let st = map
            .entry(node_name.to_owned())
            .or_insert_with(|| NodeAimdState::new(policy.max_per_node));
        st.record_event(ok, now, policy.idle_floor.max(1), policy.max_per_node);
    }

    pub fn record_node_server_disconnect(&self, node_name: &str) {
        self.record_node_handshake_result(node_name, false);
    }

    #[must_use]
    fn v1_rollover_for(&self, node_name: &str) -> Duration {
        let map = self
            .node_aimd
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(node_name)
            .and_then(|s| s.v1_idle_timeout)
            .map_or(V1_DEFAULT_MAX_IDLE, |learned| {
                // Roll over at 80% of the server's observed v1 idle timeout, clamped [8s, 45s].
                let secs = (learned.as_secs_f64() * 0.8).clamp(8.0, 45.0);
                Duration::from_secs_f64(secs)
            })
    }

    fn learn_v1_idle_timeout(&self, node_name: &str, observed: Duration) {
        if observed < Duration::from_secs(5) || observed > Duration::from_secs(180) {
            return;
        }
        let policy = self.policy();
        let mut map = self
            .node_aimd
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let st = map
            .entry(node_name.to_owned())
            .or_insert_with(|| NodeAimdState::new(policy.max_per_node));
        st.v1_idle_timeout = Some(match st.v1_idle_timeout {
            None => observed,
            Some(prev) => prev.min(observed),
        });
    }

    fn record_node_is_v2(&self, node_name: &str) {
        let policy = self.policy();
        let mut map = self
            .node_aimd
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let st = map
            .entry(node_name.to_owned())
            .or_insert_with(|| NodeAimdState::new(policy.max_per_node));
        st.known_v2 = true;
    }

    #[must_use]
    fn node_known_v2(&self, node_name: &str) -> bool {
        let map = self
            .node_aimd
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(node_name).is_some_and(|s| s.known_v2)
    }

    /// Records a live user cold handshake in the 1-second budget window (never blocks live dials,
    /// but counts toward the global `max_handshakes_per_sec` ceiling for background prewarms).
    pub fn record_live_handshake(&self) {
        let now = Instant::now();
        let mut hs = self
            .handshake_times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while hs
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) > Duration::from_secs(1))
        {
            hs.pop_front();
        }
        hs.push_back(now);
    }

    /// Acquires up to `want` background prewarm handshake permits within the 1-second budget.
    pub fn try_acquire_handshake_budget(&self, want: usize) -> usize {
        if want == 0 {
            return 0;
        }
        let now = Instant::now();
        let limit = self.policy().max_handshakes_per_sec.max(1);
        let mut hs = self
            .handshake_times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while hs
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) > Duration::from_secs(1))
        {
            hs.pop_front();
        }
        let avail = limit.saturating_sub(hs.len());
        let granted = want.min(avail);
        for _ in 0..granted {
            hs.push_back(now);
        }
        if granted < want {
            self.handshakes_throttled
                .fetch_add((want - granted) as u64, Ordering::Relaxed);
        }
        granted
    }

    /// Preserve explicit entry ordering when a late AAAA could outrank the
    /// available A addresses. Otherwise a usable A can start TLS immediately.
    fn wait_for_entry_preference(&self, node: &str, initial: &[IpAddr]) -> bool {
        let now = Instant::now();
        let mut healthy = std::borrow::Cow::Borrowed(initial);
        {
            let memory = self
                .ip_memory
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(mem) = memory.get(node) {
                let demoted = |ip: &IpAddr| {
                    mem.demoted
                        .get(ip)
                        .is_some_and(|ts| now.saturating_duration_since(*ts) <= IP_DEMOTE_TTL)
                };
                if self.is_wp3_enabled()
                    && let Some((ip, at)) = mem.winner
                    && now.saturating_duration_since(at) <= IP_WINNER_TTL
                    && !demoted(&ip)
                {
                    if ip.is_ipv6() {
                        return true;
                    }
                    if initial.contains(&ip) {
                        return false;
                    }
                }
                if initial.iter().any(demoted) {
                    healthy.to_mut().retain(|ip| !demoted(ip));
                    if healthy.is_empty() {
                        return true;
                    }
                }
            }
        }
        let pred = self
            .cn_ip_predicate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        pred.is_some_and(|is_cn| !healthy.iter().any(|&ip| is_cn(ip)))
    }

    /// Orders candidate entry IPs for `node_name`:
    /// 1. Demoted (failed / high-retransmit) IPs are pushed to the tail while within `IP_DEMOTE_TTL`.
    /// 2. Among healthy (non-demoted) candidates, if a CN IP predicate is installed (Ingress Guard),
    ///    mainland-China (CN) entry IPs are placed ahead of overseas direct IPs while preserving
    ///    Happy-Eyeballs fallback if all CN entries fail.
    /// 3. If WP3 is enabled and an active non-demoted 5-min `IP_WINNER` exists, it is promoted to
    ///    index 0.
    #[must_use]
    pub fn order_addresses_for_node(&self, node_name: &str, addresses: &[IpAddr]) -> Vec<IpAddr> {
        let mut ordered = interleave_addresses(addresses);
        if ordered.len() <= 1 {
            return ordered;
        }
        let wp3_on = self.is_wp3_enabled();
        let now = Instant::now();
        let (winner, demoted): (Option<IpAddr>, Vec<IpAddr>) = {
            let mut map = self
                .ip_memory
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(mem) = map.get_mut(node_name) {
                mem.demoted
                    .retain(|_, ts| now.saturating_duration_since(*ts) <= IP_DEMOTE_TTL);
                if mem
                    .winner
                    .is_some_and(|(_, ts)| now.saturating_duration_since(ts) > IP_WINNER_TTL)
                {
                    mem.winner = None;
                }
                let w = if wp3_on {
                    mem.winner.map(|(ip, _)| ip)
                } else {
                    None
                };
                let d = mem.demoted.keys().copied().collect();
                (w, d)
            } else {
                (None, Vec::new())
            }
        };

        let mut healthy = Vec::with_capacity(ordered.len());
        let mut bad = Vec::new();
        for ip in ordered {
            if demoted.contains(&ip) {
                bad.push(ip);
            } else {
                healthy.push(ip);
            }
        }

        // Ingress Guard: prefer healthy CN transit entry IPs over overseas direct IPs while
        // keeping overseas IPs behind them for Happy-Eyeballs failover.
        let cn_pred = self
            .cn_ip_predicate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(is_cn) = cn_pred {
            let mut cn_first = Vec::with_capacity(healthy.len());
            let mut non_cn = Vec::new();
            for ip in healthy {
                if is_cn(ip) {
                    cn_first.push(ip);
                } else {
                    non_cn.push(ip);
                }
            }
            cn_first.extend(non_cn);
            healthy = cn_first;
        }

        healthy.extend(bad);
        ordered = healthy;

        if let Some(win_ip) = winner
            && !demoted.contains(&win_ip)
            && let Some(pos) = ordered.iter().position(|&ip| ip == win_ip)
            && pos > 0
        {
            ordered.remove(pos);
            ordered.insert(0, win_ip);
        }
        ordered
    }

    pub fn record_ip_winner(&self, node_name: &str, ip: IpAddr) {
        let now = Instant::now();
        let mut map = self
            .ip_memory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mem = map.entry(node_name.to_owned()).or_default();
        mem.demoted.remove(&ip);
        mem.winner = Some((ip, now));
    }

    /// Demotes a degraded or failed entry IP for `node_name`, clearing it as `IP_WINNER` and
    /// moving it to the tail of [`Self::order_addresses_for_node`] for `IP_DEMOTE_TTL` (60 s).
    pub fn demote_ip(&self, node_name: &str, ip: IpAddr) {
        let now = Instant::now();
        let mut map = self
            .ip_memory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mem = map.entry(node_name.to_owned()).or_default();
        if mem.winner.is_some_and(|(w, _)| w == ip) {
            mem.winner = None;
        }
        mem.demoted.insert(ip, now);
    }

    pub fn record_ip_failure(&self, node_name: &str, ip: IpAddr) {
        self.demote_ip(node_name, ip);
    }

    /// Evaluates per-stream TCP retransmission degradation (`delta_retrans`) at stream close:
    /// - Feeds `SmartRouteEngine::observe_transport_retrans` (when attached) so `url-test` groups
    ///   route around silently lossy nodes.
    /// - Returns `true` when the session MUST be evicted instead of recycled into the warm pool
    ///   (and increments `retrans_evicted`).
    /// - Automatically triggers [`Self::demote_ip`] on severe single-flow retransmission (`>= 6`)
    ///   or repeated high-retransmission bursts (`>= 2` across `3` flows within `60 s`) on the same
    ///   `(node_name, peer_ip)`.
    pub fn record_stream_retrans(
        &self,
        node_name: &str,
        peer_ip: Option<IpAddr>,
        delta_retrans: u32,
        demoted_to_bulk: bool,
        transferred_bytes: u64,
    ) -> bool {
        if delta_retrans > 0 {
            let sr = self
                .smart_route
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(engine) = sr {
                engine.observe_transport_retrans(node_name, delta_retrans, transferred_bytes);
            }
        }
        let evict = should_evict_session_for_retrans(delta_retrans, demoted_to_bulk);
        if evict {
            self.retrans_evicted.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(ip) = peer_ip {
            let now = Instant::now();
            let mut demoted_now = false;
            {
                let mut map = self
                    .ip_memory
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // On a healthy close only a previous strike for this peer
                // can change. Do not populate an empty history for every node.
                if delta_retrans == 0 {
                    if let Some(mem) = map.get_mut(node_name) {
                        mem.retrans_strikes.remove(&ip);
                    }
                    return evict;
                }
                let mem = map.entry(node_name.to_owned()).or_default();
                mem.retrans_strikes.retain(|_, (_, ts)| {
                    now.saturating_duration_since(*ts) <= RETRANS_DEMOTE_WINDOW
                });
                if delta_retrans >= RETRANS_DEMOTE_SINGLE_FLOW_THRESHOLD {
                    if mem.winner.is_some_and(|(w, _)| w == ip) {
                        mem.winner = None;
                    }
                    mem.demoted.insert(ip, now);
                    mem.retrans_strikes.remove(&ip);
                    demoted_now = true;
                } else if delta_retrans >= RETRANS_DEMOTE_BURST_MIN_DELTA {
                    if mem.retrans_strikes.len() >= 16
                        && !mem.retrans_strikes.contains_key(&ip)
                        && let Some(oldest_ip) = mem
                            .retrans_strikes
                            .iter()
                            .min_by_key(|(_, (_, ts))| *ts)
                            .map(|(k, _)| *k)
                    {
                        mem.retrans_strikes.remove(&oldest_ip);
                    }
                    let entry = mem.retrans_strikes.entry(ip).or_insert((0, now));
                    if now.saturating_duration_since(entry.1) > RETRANS_DEMOTE_WINDOW {
                        *entry = (1, now);
                    } else {
                        entry.0 = entry.0.saturating_add(1);
                    }
                    if entry.0 >= RETRANS_DEMOTE_BURST_COUNT {
                        if mem.winner.is_some_and(|(w, _)| w == ip) {
                            mem.winner = None;
                        }
                        mem.demoted.insert(ip, now);
                        mem.retrans_strikes.remove(&ip);
                        demoted_now = true;
                    }
                }
            }
            if demoted_now {
                self.retrans_ip_demoted.fetch_add(1, Ordering::Relaxed);
            }
        }
        evict
    }

    fn take(&self, node_name: &str) -> Option<IdleAnyTlsSession> {
        let now = Instant::now();
        let now_wall = SystemTime::now();
        let mut map = self
            .pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let queue = map.get_mut(node_name)?;
        // Evict stale oldest entries from front (dual monotonic + wall-clock check), then pop
        // LIFO from back after verifying the underlying TCP socket hasn't received FIN/RST.
        while queue.front().is_some_and(|s| !s.is_fresh(now, now_wall)) {
            queue.pop_front();
        }
        while let Some(sess) = queue.pop_back() {
            if sess.tls_stream.get_ref().0.pool_generation == self.generation()
                && sess.is_healthy(now, now_wall)
            {
                return Some(sess);
            }
        }
        None
    }

    fn put(&self, node_name: &str, mut sess: IdleAnyTlsSession, is_prewarm: bool) {
        sess.tls_stream.get_mut().0.release_idle_buf();
        let now = Instant::now();
        let now_wall = SystemTime::now();
        let mut map = self
            .pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if sess.tls_stream.get_ref().0.pool_generation != self.generation() {
            return;
        }

        for q in map.values_mut() {
            q.retain(|s| s.is_fresh(now, now_wall));
        }
        let total: usize = map.values().map(VecDeque::len).sum();
        if total >= MAX_TOTAL_IDLE_SESSIONS
            && let Some(oldest_key) = map
                .iter()
                .filter_map(|(k, q)| q.front().map(|s| (k.clone(), s.last_used)))
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k)
            && let Some(q) = map.get_mut(&oldest_key)
        {
            q.pop_front();
        }
        let queue = map.entry(node_name.to_owned()).or_default();
        while queue.len() >= MAX_IDLE_PER_NODE {
            queue.pop_front();
        }
        queue.push_back(sess);
        if is_prewarm {
            self.prewarmed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.recycled.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Parks a warm (or FIN'd draining) session under a WP3 background monitor task that actively
    /// reads control frames, answers `HeartRequest`, detects `close_notify`/EOF, sends v2 10s
    /// heartbeats up to 120s rotation, and enforces the 64 KiB / 2s draining residual guard.
    fn put_wp3(
        self: &Arc<Self>,
        node_name: &str,
        mut sess: IdleAnyTlsSession,
        draining: Option<DrainingStreamGuard>,
        rx_carry: Vec<u8>,
        is_prewarm: bool,
    ) {
        if !self.is_wp3_enabled() || tokio::runtime::Handle::try_current().is_err() {
            if draining.is_none() && rx_carry.is_empty() {
                self.put(node_name, sess, is_prewarm);
            }
            return;
        }
        sess.tls_stream.get_mut().0.set_idle_monitor(true);
        let now = Instant::now();
        let now_wall = SystemTime::now();
        let policy = self.policy();
        if policy.idle_floor == 0 && self.is_flow_idle(now) {
            return;
        }
        let id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let alive = Arc::new(AtomicBool::new(true));
        let (checkout_tx, checkout_rx) = oneshot::channel();
        let node_cap = self.aimd_cap_for(node_name).min(policy.max_per_node).max(1);
        let generation = sess.tls_stream.get_ref().0.pool_generation;
        let monitor = MonitoredSession::new(sess, draining.is_none() && rx_carry.is_empty());

        {
            let mut map = self
                .wp3_pools
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if generation != self.generation() {
                return;
            }

            for q in map.values_mut() {
                q.retain(|h| h.alive.load(Ordering::Acquire));
            }
            let total: usize = map.values().map(VecDeque::len).sum();
            if total >= policy.max_total
                && let Some(oldest_key) = map
                    .iter()
                    .filter_map(|(k, q)| q.front().map(|h| (k.clone(), h.idle_since)))
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k)
                && let Some(q) = map.get_mut(&oldest_key)
            {
                q.pop_front();
            }
            let queue = map.entry(node_name.to_owned()).or_default();
            while queue.len() >= node_cap {
                queue.pop_front();
            }
            queue.push_back(ParkedSessionHandle {
                slot: Arc::clone(&monitor.slot),
                id,
                checkout_tx: Some(checkout_tx),
                alive: Arc::clone(&alive),
                idle_since: now,
                idle_since_wall: now_wall,
            });
        }

        if is_prewarm {
            self.prewarmed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.recycled.fetch_add(1, Ordering::Relaxed);
        }

        let pool = Arc::clone(self);
        let node_owned = node_name.to_owned();
        tokio::spawn(async move {
            run_idle_session_monitor(
                pool,
                node_owned,
                id,
                alive,
                checkout_rx,
                monitor,
                draining,
                rx_carry,
            )
            .await;
        });
    }

    /// Checks out the freshest live background-monitored session for `node_name`.
    async fn take_wp3(self: &Arc<Self>, node_name: &str) -> Option<CheckedOutSession> {
        self.take_wp3_until(
            node_name,
            tokio::time::Instant::now() + WP3_CHECKOUT_TIMEOUT,
        )
        .await
    }

    async fn take_wp3_until(
        self: &Arc<Self>,
        node_name: &str,
        deadline: tokio::time::Instant,
    ) -> Option<CheckedOutSession> {
        loop {
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            let maybe_tx = {
                let now_wall = SystemTime::now();
                let mut map = self
                    .wp3_pools
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let queue = map.get_mut(node_name)?;
                let mut found = None;
                while let Some(mut handle) = queue.pop_back() {
                    let wall_ok = now_wall
                        .duration_since(handle.idle_since_wall)
                        .is_ok_and(|d| d <= V2_MAX_IDLE_ROTATION);
                    if handle.alive.load(Ordering::Acquire)
                        && wall_ok
                        && let Some(tx) = handle.checkout_tx.take()
                    {
                        found = Some((handle, tx, !queue.is_empty()));
                        break;
                    }
                }
                found
            };
            let (handle, checkout_tx, has_spare) = maybe_tx?;
            let mut checked_out = if let Some(session) = handle.take_quiet() {
                // Dropping the request sender also lets the monitor exit.
                drop(checkout_tx);
                session
            } else {
                let (reply_tx, reply_rx) = oneshot::channel();
                if checkout_tx.send(reply_tx).is_err() {
                    continue;
                }
                let until = if has_spare {
                    deadline.min(tokio::time::Instant::now() + WP3_CHECKOUT_SLICE)
                } else {
                    deadline
                };
                let Ok(Ok(session)) = tokio::time::timeout_at(until, reply_rx).await else {
                    continue;
                };
                session
            };
            if checked_out.tls_stream.get_ref().0.pool_generation != self.generation() {
                continue;
            }
            if checked_out.draining.is_some() {
                self.draining_reused.fetch_add(1, Ordering::Relaxed);
            }
            checked_out.tls_stream.get_mut().0.set_idle_monitor(false);
            return Some(checked_out);
        }
    }

    fn remove_parked_handle(&self, node_name: &str, id: u64) {
        let mut map = self
            .wp3_pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(q) = map.get_mut(node_name) {
            q.retain(|h| h.id != id && h.alive.load(Ordering::Acquire));
        }
    }

    /// Trims excess idle sessions above `max_keep` (called on 60s idle decay).
    pub fn trim_idle_excess(&self, node_name: &str, max_keep: usize) {
        let mut map = self
            .wp3_pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(q) = map.get_mut(node_name) {
            q.retain(|h| h.alive.load(Ordering::Acquire));
            while q.len() > max_keep {
                q.pop_front();
            }
        }
    }

    /// Bounded background drain-before-reuse for sessions aborted mid-transfer by the client
    /// (`client_write_err`): discards at most 64 KiB over at most 2 seconds while awaiting peer
    /// `FIN`. Abandons and closes immediately on budget overflow so big downloads never clog new
    /// requests.
    #[allow(clippy::too_many_lines)]
    fn spawn_aborted_drain(self: &Arc<Self>, draining: DrainingAnyTlsSession<AnyTlsTransport>) {
        struct DrainSlotGuard(Arc<AnyTlsSessionPool>);
        impl Drop for DrainSlotGuard {
            fn drop(&mut self) {
                self.0
                    .aborted_drains_in_flight
                    .fetch_sub(1, Ordering::AcqRel);
            }
        }
        const MAX_ABORTED_DRAINS: usize = 16;
        if !self.is_wp3_enabled() || tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let prev = self.aborted_drains_in_flight.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_ABORTED_DRAINS {
            self.aborted_drains_in_flight.fetch_sub(1, Ordering::AcqRel);
            self.draining_aborted_budget.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let pool = Arc::clone(self);
        let slot_guard = DrainSlotGuard(Arc::clone(self));
        tokio::spawn(async move {
            let _slot = slot_guard;
            let DrainingAnyTlsSession {
                mut stream,
                drained_stream_id,
                since,
                mut server_settings,
                mut padding_scheme,
                mut padding_state,
                rx_carry,
                node_name,
                peer_ip,
                ..
            } = draining;
            let mut guard = DrainingStreamGuard::new(drained_stream_id, since);
            let mut buf = [0u8; 4096];
            let mut carry = rx_carry;
            let mut hdr_buf = [0u8; FrameHeader::WIRE_LEN];
            let mut hdr_filled = 0usize;
            let mut active_cmd: Option<(FrameCommand, u32, usize, Vec<u8>)> = None;

            let drain_ok = timeout(DRAINING_MAX_DURATION, async {
                loop {
                    let data = if carry.is_empty() {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return false,
                            Ok(n) => buf[..n].to_vec(),
                        }
                    } else {
                        std::mem::take(&mut carry)
                    };
                    let mut pos = 0usize;
                    while pos < data.len() {
                        if let Some((cmd, sid, rem, ref mut ctrl)) = active_cmd {
                            let take = rem.min(data.len() - pos);
                            if matches!(
                                cmd,
                                FrameCommand::ServerSettings | FrameCommand::UpdatePaddingScheme
                            ) && ctrl.len() < 1024
                            {
                                let copy_n = take.min(1024 - ctrl.len());
                                ctrl.extend_from_slice(&data[pos..pos + copy_n]);
                            }
                            pos += take;
                            let left = rem - take;
                            if left == 0 {
                                if matches!(
                                    cmd,
                                    FrameCommand::ServerSettings
                                        | FrameCommand::UpdatePaddingScheme
                                ) {
                                    apply_control_frame(
                                        cmd,
                                        ctrl,
                                        &mut server_settings,
                                        &mut padding_scheme,
                                        &mut padding_state,
                                        &node_name,
                                        Some(&pool),
                                    );
                                }
                                let _ = sid;
                                active_cmd = None;
                            } else if let Some((_, _, r, _)) = active_cmd.as_mut() {
                                *r = left;
                            }
                            continue;
                        }
                        let need = FrameHeader::WIRE_LEN - hdr_filled;
                        let take = need.min(data.len() - pos);
                        hdr_buf[hdr_filled..hdr_filled + take]
                            .copy_from_slice(&data[pos..pos + take]);
                        hdr_filled += take;
                        pos += take;
                        if hdr_filled < FrameHeader::WIRE_LEN {
                            break;
                        }
                        let h = FrameHeader::decode_infallible(hdr_buf);
                        hdr_filled = 0;
                        let len = usize::from(h.length);
                        match h.command {
                            FrameCommand::Fin if h.stream_id == drained_stream_id => {
                                if pos < data.len() {
                                    carry = data[pos..].to_vec();
                                }
                                return true;
                            }
                            FrameCommand::Psh if h.stream_id == drained_stream_id => {
                                if !guard.record_residual(len, Instant::now()) {
                                    return false;
                                }
                                if len > 0 {
                                    active_cmd = Some((h.command, h.stream_id, len, Vec::new()));
                                }
                            }
                            FrameCommand::Alert => return false,
                            FrameCommand::HeartRequest => {
                                let pong = FrameHeader {
                                    command: FrameCommand::HeartResponse,
                                    stream_id: h.stream_id,
                                    length: 0,
                                }
                                .encode();
                                if stream.write_all(&pong).await.is_err()
                                    || stream.flush().await.is_err()
                                {
                                    return false;
                                }
                                if len > 0 {
                                    active_cmd = Some((h.command, h.stream_id, len, Vec::new()));
                                }
                            }
                            _ => {
                                if len > 0 {
                                    active_cmd = Some((h.command, h.stream_id, len, Vec::new()));
                                }
                            }
                        }
                    }
                }
            })
            .await
            .unwrap_or(false);

            if drain_ok && drained_stream_id < u32::MAX - 1 {
                pool.put_wp3(
                    &node_name,
                    IdleAnyTlsSession {
                        tls_stream: stream,
                        next_stream_id: drained_stream_id + 1,
                        last_used: Instant::now(),
                        last_used_wall: SystemTime::now(),
                        server_settings,
                        padding_scheme,
                        padding_state,
                        peer_ip,
                    },
                    None,
                    carry,
                    false,
                );
            } else {
                pool.draining_aborted_budget.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    pub fn active_len_for(&self, node_name: &str) -> usize {
        self.active_counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(node_name)
            .copied()
            .unwrap_or(0)
    }

    fn track_active_session(self: &Arc<Self>, node_name: &str) -> ActiveSessionGuard {
        let mut map = self
            .active_counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = map.get_mut(node_name) {
            *count += 1;
        } else {
            map.insert(node_name.to_owned(), 1);
        }
        ActiveSessionGuard {
            pool: Arc::clone(self),
            node_name: node_name.to_owned(),
        }
    }

    pub fn len_for(&self, node_name: &str) -> usize {
        if self.is_wp3_enabled() {
            let map = self
                .wp3_pools
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return map.get(node_name).map_or(0, |q| {
                q.iter().filter(|h| h.alive.load(Ordering::Acquire)).count()
            });
        }
        let now = Instant::now();
        let now_wall = SystemTime::now();
        let map = self
            .pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(node_name).map_or(0, |q| {
            q.iter().filter(|s| s.is_fresh(now, now_wall)).count()
        })
    }

    #[must_use]
    pub fn total_len(&self) -> usize {
        if self.is_wp3_enabled() {
            let map = self
                .wp3_pools
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return map
                .values()
                .map(|q| q.iter().filter(|h| h.alive.load(Ordering::Acquire)).count())
                .sum();
        }
        let now = Instant::now();
        let now_wall = SystemTime::now();
        let map = self
            .pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.values()
            .map(|q| q.iter().filter(|s| s.is_fresh(now, now_wall)).count())
            .sum()
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn clear(&self) {
        // Invalidate before taking either queue lock. Publishers recheck
        // while holding the same lock, so no stale insertion can outlive clear.
        self.generation.fetch_add(1, Ordering::AcqRel);
        let legacy = std::mem::take(
            &mut *self
                .pools
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let monitored = std::mem::take(
            &mut *self
                .wp3_pools
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        drop((legacy, monitored));
        self.ip_memory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        {
            let mut aimd = self
                .node_aimd
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if aimd.len() > 64 {
                aimd.clear();
            }
        }
        {
            let mut active = self
                .active_counts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            active.retain(|_, count| *count > 0);
        }
        {
            let mut pads = self
                .padding_schemes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if pads.len() > 64 {
                pads.clear();
            }
        }
    }

    /// Prunes cached per-node metadata and idle sessions for nodes removed across subscription reloads.
    pub fn retain_nodes(&self, keep: &std::collections::HashSet<String>) {
        self.pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|k, _| keep.contains(k));
        self.wp3_pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|k, _| keep.contains(k));
        self.active_counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|k, c| *c > 0 || keep.contains(k));
        self.padding_schemes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|k, _| keep.contains(k));
        self.node_aimd
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|k, _| keep.contains(k));
        self.ip_memory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|k, _| keep.contains(k));
    }
}

// A half-open connection can block the heartbeat write itself. A failed
// write must retire the entire session, including any partial control frame.
async fn send_idle_control(
    stream: &mut (impl AsyncWrite + Unpin),
    frame: &[u8],
    budget: Duration,
) -> bool {
    matches!(
        timeout(budget, async {
            stream.write_all(frame).await?;
            stream.flush().await
        })
        .await,
        Ok(Ok(()))
    )
}

/// WP3 background monitor owning one idle (or draining) `AnyTLS` session:
/// - Drives `tls_stream.read` to consume `NewSessionTicket`, `ServerSettings`, `UpdatePaddingScheme`
/// - Immediately replies to server `HeartRequest` and records `HeartResponse` RTT
/// - Detects TLS `close_notify` / EOF / `Alert` and immediately evicts (replaces `MSG_PEEK`)
/// - Sends v2 `HeartRequest` every `policy.heartbeat_interval` (10 s) up to 120 s rotation; rolls
///   v1 over before learned idle timeout
/// - On battery-constrained platforms (`policy.idle_flow_cutoff = Some(60 s)` on iOS), stops
///   sending heartbeats once no proxy flow has been active for `cutoff` and exits cleanly when
///   `idle_floor == 0` so the warm pool drops to 0 with zero baseband/CPU wakeups
/// - Enforces the `64 KiB` / `2 s` residual downlink guard on `draining` prior streams
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_idle_session_monitor<S>(
    pool: Arc<AnyTlsSessionPool>,
    node_name: String,
    session_id: u64,
    alive: Arc<AtomicBool>,
    mut checkout_rx: oneshot::Receiver<oneshot::Sender<CheckedOutSession<S>>>,
    mut monitor: MonitoredSession<S>,
    mut draining: Option<DrainingStreamGuard>,
    mut rx_carry: Vec<u8>,
) where
    S: AsyncRead + AsyncWrite + Unpin + IdleStreamRelease,
{
    enum Wake<S> {
        Checkout(Result<oneshot::Sender<CheckedOutSession<S>>, oneshot::error::RecvError>),
        Read(std::io::Result<usize>),
        Idle,
        Ping,
        Rotate,
    }
    enum IdleExit<S> {
        CheckedOut(oneshot::Sender<CheckedOutSession<S>>),
        ClosedByPeer,
        DrainingBudgetExceeded,
        Rotated,
        Evicted,
    }

    if !monitor.reclaim() {
        return;
    }
    let sess = monitor.local.as_mut().expect("new monitor");
    let idle_since = Instant::now();
    let idle_since_wall = SystemTime::now();
    let policy = pool.policy();
    let hb_interval = policy.heartbeat_interval.max(Duration::from_millis(10));
    let idle_cutoff = policy.idle_flow_cutoff;
    let mut idle_cutoff_triggered = false;
    let mut next_ping_id: u32 = 1;
    let mut pending_ping: Option<(u32, Instant)> = None;
    let mut last_rtt: Option<Duration> = None;
    let mut scratch = [0u8; 1024];

    // Parser state preserved across reads for control/draining frames while idle.
    let mut hdr_buf = [0u8; FrameHeader::WIRE_LEN];
    let mut hdr_filled = 0usize;
    let mut active_payload: Option<(FrameCommand, u32, usize, Vec<u8>)> = None;

    let rotate_after = if sess.server_settings.version == 1 {
        pool.v1_rollover_for(&node_name)
    } else {
        V2_MAX_IDLE_ROTATION
    };
    let rotate_sleep = tokio::time::sleep(rotate_after);
    tokio::pin!(rotate_sleep);

    let hb_sleep = tokio::time::sleep(hb_interval);
    tokio::pin!(hb_sleep);

    let initial_idle_wait = idle_cutoff.map_or(V2_MAX_IDLE_ROTATION, |cutoff| {
        cutoff.saturating_sub(pool.proxy_flow_idle_for(Instant::now()))
    });
    let idle_sleep = tokio::time::sleep(initial_idle_wait);
    tokio::pin!(idle_sleep);

    // Parse the initial carry first, then consume socket reads in place. No
    // allocation or copy is needed for heartbeats or discarded stream data.
    let mut read_len = 0;

    let exit_reason = loop {
        let sess = monitor.local.as_mut().expect("monitor owns the session");
        // First process any seeded carry bytes synchronously without blocking.
        if !rx_carry.is_empty() || read_len != 0 {
            let chunk = if read_len == 0 {
                rx_carry.as_slice()
            } else {
                &scratch[..std::mem::take(&mut read_len)]
            };
            let mut pos = 0usize;
            let mut fatal = None;
            while pos < chunk.len() {
                if let Some((cmd, _sid, rem, ref mut ctrl)) = active_payload {
                    let take = rem.min(chunk.len() - pos);
                    if matches!(
                        cmd,
                        FrameCommand::ServerSettings | FrameCommand::UpdatePaddingScheme
                    ) && ctrl.len() < 1024
                    {
                        let copy_n = take.min(1024 - ctrl.len());
                        ctrl.extend_from_slice(&chunk[pos..pos + copy_n]);
                    }
                    pos += take;
                    let left = rem - take;
                    if left == 0 {
                        if matches!(
                            cmd,
                            FrameCommand::ServerSettings | FrameCommand::UpdatePaddingScheme
                        ) {
                            apply_control_frame(
                                cmd,
                                ctrl,
                                &mut sess.server_settings,
                                &mut sess.padding_scheme,
                                &mut sess.padding_state,
                                &node_name,
                                Some(&pool),
                            );
                            if sess.server_settings.version == 1 {
                                let v1_dur = pool.v1_rollover_for(&node_name);
                                rotate_sleep
                                    .as_mut()
                                    .reset(tokio::time::Instant::from_std(idle_since) + v1_dur);
                            } else {
                                rotate_sleep.as_mut().reset(
                                    tokio::time::Instant::from_std(idle_since)
                                        + V2_MAX_IDLE_ROTATION,
                                );
                            }
                        }
                        active_payload = None;
                    } else if let Some((_, _, r, _)) = active_payload.as_mut() {
                        *r = left;
                    }
                    continue;
                }
                let need = FrameHeader::WIRE_LEN - hdr_filled;
                let take = need.min(chunk.len() - pos);
                hdr_buf[hdr_filled..hdr_filled + take].copy_from_slice(&chunk[pos..pos + take]);
                hdr_filled += take;
                pos += take;
                if hdr_filled < FrameHeader::WIRE_LEN {
                    break;
                }
                let h = FrameHeader::decode_infallible(hdr_buf);
                hdr_filled = 0;
                let len = usize::from(h.length);
                match h.command {
                    FrameCommand::Alert => {
                        fatal = Some(IdleExit::ClosedByPeer);
                        break;
                    }
                    FrameCommand::HeartRequest => {
                        let pong = FrameHeader {
                            command: FrameCommand::HeartResponse,
                            stream_id: h.stream_id,
                            length: 0,
                        }
                        .encode();
                        if !send_idle_control(
                            &mut sess.tls_stream,
                            &pong,
                            V2_HEARTBEAT_PONG_TIMEOUT,
                        )
                        .await
                        {
                            fatal = Some(IdleExit::ClosedByPeer);
                            break;
                        }
                        if len > 0 {
                            active_payload = Some((h.command, h.stream_id, len, Vec::new()));
                        }
                    }
                    FrameCommand::HeartResponse => {
                        if let Some((expected_id, sent_at)) = pending_ping
                            && h.stream_id == expected_id
                        {
                            pending_ping = None;
                            let rtt = sent_at.elapsed();
                            last_rtt = Some(rtt);
                            pool.record_node_srtt(&node_name, rtt);
                            pool.heartbeats_ok.fetch_add(1, Ordering::Relaxed);
                            hb_sleep
                                .as_mut()
                                .reset(tokio::time::Instant::now() + hb_interval);
                        }
                        if len > 0 {
                            active_payload = Some((h.command, h.stream_id, len, Vec::new()));
                        }
                    }
                    FrameCommand::Fin if draining.is_some_and(|d| d.stream_id == h.stream_id) => {
                        draining = None;
                        if len > 0 {
                            active_payload = Some((h.command, h.stream_id, len, Vec::new()));
                        }
                    }
                    FrameCommand::Psh if draining.is_some_and(|d| d.stream_id == h.stream_id) => {
                        if let Some(ref mut d) = draining
                            && !d.record_residual(len, Instant::now())
                        {
                            fatal = Some(IdleExit::DrainingBudgetExceeded);
                            break;
                        }
                        if len > 0 {
                            active_payload = Some((h.command, h.stream_id, len, Vec::new()));
                        }
                    }
                    FrameCommand::Unknown(_) => {
                        DP_UNKNOWN_CMDS.fetch_add(1, Ordering::Relaxed);
                        if len > 0 {
                            active_payload = Some((h.command, h.stream_id, len, Vec::new()));
                        }
                    }
                    _ => {
                        if len > 0 {
                            active_payload = Some((h.command, h.stream_id, len, Vec::new()));
                        }
                    }
                }
            }
            if let Some(reason) = fatal {
                break reason;
            }
            if !rx_carry.is_empty() {
                rx_carry = Vec::new();
            }
            continue;
        }

        let hb_enabled = sess.server_settings.version != 1 && !idle_cutoff_triggered;
        let lend = active_payload.is_none() && hdr_filled == 0 && draining.is_none();
        let wake = tokio::select! {
            biased;
            res = &mut checkout_rx => Wake::Checkout(res),
            read = monitor.read(&mut scratch, lend, last_rtt) => Wake::Read(read),
            () = &mut idle_sleep, if idle_cutoff.is_some() && !idle_cutoff_triggered => Wake::Idle,
            () = &mut hb_sleep, if hb_enabled => Wake::Ping,
            () = &mut rotate_sleep => Wake::Rotate,
        };
        // The dial may have taken the transport while the monitor slept.
        if !monitor.reclaim() {
            return;
        }
        let sess = monitor.local.as_mut().expect("monitor owns the session");
        match wake {
            Wake::Checkout(res) => {
                match res {
                    Ok(reply_tx) => {
                        // Only hand back cleanly if we're not mid-frame; if mid-frame, reconstruct
                        // exact header bytes into rx_carry so the stream parser never loses alignment.
                        if active_payload.is_some() {
                            // Mid-control/discard frame at exact checkout instant: safest to abort
                            // checkout and let caller pick next clean session.
                            break IdleExit::Evicted;
                        }
                        if hdr_filled > 0 {
                            rx_carry.extend_from_slice(&hdr_buf[..hdr_filled]);
                        }
                        break IdleExit::CheckedOut(reply_tx);
                    }
                    Err(_) => break IdleExit::Evicted,
                }
            }
            Wake::Read(read_res) => {
                match read_res {
                    Ok(0) | Err(_) => break IdleExit::ClosedByPeer,
                    Ok(n) => {
                        read_len = n;
                        // Release 64 KiB ReadBufferedTcp buffer right back when empty so idle RAM stays 0.
                        sess.tls_stream.release_idle_read_buf();
                    }
                }
            }
            Wake::Idle => {
                if let Some(cutoff) = idle_cutoff {
                    let idle_for = pool.proxy_flow_idle_for(Instant::now());
                    if idle_for >= cutoff {
                        idle_cutoff_triggered = true;
                        if pool.policy().idle_floor == 0 {
                            break IdleExit::Evicted;
                        }
                    } else {
                        idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + cutoff.saturating_sub(idle_for));
                    }
                }
            }
            Wake::Ping => {
                if pending_ping.is_some() {
                    // HeartResponse did not arrive within V2_HEARTBEAT_PONG_TIMEOUT -> dead peer!
                    break IdleExit::ClosedByPeer;
                }
                if pool.is_flow_idle(Instant::now()) {
                    idle_cutoff_triggered = true;
                    if pool.policy().idle_floor == 0 {
                        break IdleExit::Evicted;
                    }
                    continue;
                }
                let ping_id = next_ping_id;
                let ping = FrameHeader {
                    command: FrameCommand::HeartRequest,
                    stream_id: ping_id,
                    length: 0,
                }
                .encode();
                next_ping_id = next_ping_id.wrapping_add(1).max(1);
                if !send_idle_control(&mut sess.tls_stream, &ping, V2_HEARTBEAT_PONG_TIMEOUT).await
                {
                    break IdleExit::ClosedByPeer;
                }
                pending_ping = Some((ping_id, Instant::now()));
                pool.heartbeats_sent.fetch_add(1, Ordering::Relaxed);
                hb_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + V2_HEARTBEAT_PONG_TIMEOUT);
            }
            Wake::Rotate => {
                break IdleExit::Rotated;
            }
        }
    };

    let mut sess = monitor.local.expect("monitor did not hand off");
    alive.store(false, Ordering::Release);
    match exit_reason {
        IdleExit::CheckedOut(reply_tx) => {
            sess.tls_stream.release_idle_read_buf();
            let wall_elapsed = SystemTime::now()
                .duration_since(idle_since_wall)
                .unwrap_or_default();
            let _ = reply_tx.send(CheckedOutSession {
                tls_stream: sess.tls_stream,
                next_stream_id: sess.next_stream_id,
                server_settings: sess.server_settings,
                padding_scheme: sess.padding_scheme,
                padding_state: sess.padding_state,
                draining,
                rx_carry,
                idle_duration: idle_since.elapsed().max(wall_elapsed),
                last_rtt,
                peer_ip: sess.peer_ip,
            });
        }
        IdleExit::ClosedByPeer => {
            pool.remove_parked_handle(&node_name, session_id);
            pool.idle_evicted.fetch_add(1, Ordering::Relaxed);
            let age = idle_since.elapsed();
            if sess.server_settings.version == 1 {
                pool.learn_v1_idle_timeout(&node_name, age);
            }
            if age < Duration::from_secs(15) {
                pool.record_node_server_disconnect(&node_name);
            }
        }
        IdleExit::DrainingBudgetExceeded => {
            pool.remove_parked_handle(&node_name, session_id);
            pool.draining_aborted_budget.fetch_add(1, Ordering::Relaxed);
        }
        IdleExit::Rotated => {
            pool.remove_parked_handle(&node_name, session_id);
            pool.idle_rotated.fetch_add(1, Ordering::Relaxed);
        }
        IdleExit::Evicted => {
            pool.remove_parked_handle(&node_name, session_id);
        }
    }
}

/// Interleaves IPv4 and IPv6 addresses for Happy-Eyeballs racing.
pub(crate) fn interleave_addresses(addresses: &[IpAddr]) -> Vec<IpAddr> {
    if addresses.len() <= 1 {
        return addresses.to_vec();
    }
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for &addr in addresses {
        match addr {
            IpAddr::V4(_) if !v4.contains(&addr) => v4.push(addr),
            IpAddr::V6(_) if !v6.contains(&addr) => v6.push(addr),
            _ => {}
        }
    }
    let mut out = Vec::with_capacity(v4.len() + v6.len());
    let max_len = v4.len().max(v6.len());
    for i in 0..max_len {
        if let Some(&a) = v4.get(i) {
            out.push(a);
        }
        if let Some(&a) = v6.get(i) {
            out.push(a);
        }
    }
    out
}

/// Happy-Eyeballs direct TCP connector (interleaved IPv4/IPv6, 100ms stagger, max 2 concurrent)
/// with `TCP_NODELAY` + 15s/5s `TCP_KEEPALIVE` — eliminates 10-second IPv6 blackhole stalls.
pub async fn dial_tcp_happy_eyeballs(
    addresses: &[IpAddr],
    port: u16,
    deadline: Duration,
) -> Result<TcpStream, RuntimeError> {
    dial_tcp_happy_eyeballs_with_tos(addresses, port, deadline, 0).await
}

/// Happy-Eyeballs direct TCP connector applying an optional pre-connect `IP_TOS`/`IPV6_TCLASS`
/// byte (e.g. `WanFuse` Schema v1 DSCP intent) BEFORE `connect(2)`.
pub async fn dial_tcp_happy_eyeballs_with_tos(
    addresses: &[IpAddr],
    port: u16,
    deadline: Duration,
    tos: u8,
) -> Result<TcpStream, RuntimeError> {
    dial_tcp_with_tail(addresses, port, deadline, tos, None).await
}

/// Race TCP against the remaining AAAA collection window. The first socket
/// stays alive when DNS completes. Only connection attempts are raced, never
/// the application payload. At most two sockets are in flight per dial.
pub(crate) async fn dial_tcp_with_tail(
    addresses: &[IpAddr],
    port: u16,
    deadline: Duration,
    tos: u8,
    tail: Option<AddressTail<'_>>,
) -> Result<TcpStream, RuntimeError> {
    let Some(&first) = addresses.first() else {
        return Err(RuntimeError::Protocol("no direct dial addresses".into()));
    };
    let connect = move |ip| async move {
        let tcp = crate::connect_outbound_tcp_with_tos(SocketAddr::new(ip, port), tos).await?;
        crate::configure_outbound_tcp(&tcp);
        Ok::<_, RuntimeError>(tcp)
    };
    if addresses.len() == 1 && tail.is_none() {
        return timeout(deadline, connect(first))
            .await
            .map_err(|_| RuntimeError::Timeout)?;
    }
    let candidates = Candidates {
        initial: addresses.into(),
        tail,
    };
    let race = Race {
        stagger: HAPPY_EYEBALLS_STAGGER,
        parallel: 2,
        limit: usize::MAX,
    };
    timeout(
        deadline,
        race.connect(candidates, interleave_addresses, connect, |_| {}),
    )
    .await
    .map_err(|_| RuntimeError::Timeout)?
}

/// Exact timestamps recorded while opening an `AnyTLS` session/stream.
#[derive(Debug, Clone, Copy)]
pub struct AnyTlsDialTimings {
    pub session_acquired_at: Instant,
    pub tcp_connected_at: Option<Instant>,
    pub tls_done_at: Option<Instant>,
    pub stream_open_sent_at: Instant,
}

/// Happy-Eyeballs multi-address TCP + pinned TLS connector (stagger 100ms, max 2 concurrent).
pub async fn connect_anytls_tls(
    node: &AnyTlsNodeConfig,
    addresses: &[IpAddr],
) -> Result<(AnyTlsTransport, IpAddr), RuntimeError> {
    connect_anytls_tls_with_options(node, addresses, CONNECT_DEADLINE, HAPPY_EYEBALLS_STAGGER, 6)
        .await
}

/// Configurable Happy-Eyeballs TCP + pinned TLS connector allowing tight deadlines and fast
/// stagger during high-concurrency node speed tests.
pub async fn connect_anytls_tls_with_options(
    node: &AnyTlsNodeConfig,
    addresses: &[IpAddr],
    deadline: Duration,
    stagger: Duration,
    max_addrs: usize,
) -> Result<(AnyTlsTransport, IpAddr), RuntimeError> {
    let (stream, addr, _, _) =
        connect_anytls_tls_with_options_traced(node, addresses, deadline, stagger, max_addrs)
            .await?;
    Ok((stream, addr))
}

/// Configurable Happy-Eyeballs TCP + pinned TLS connector returning exact `(tcp_connected_at, tls_done_at)`
/// timestamps for the winning dial attempt.
pub async fn connect_anytls_tls_with_options_traced(
    node: &AnyTlsNodeConfig,
    addresses: &[IpAddr],
    deadline: Duration,
    stagger: Duration,
    max_addrs: usize,
) -> Result<(AnyTlsTransport, IpAddr, Instant, Instant), RuntimeError> {
    connect_anytls_tls_with_pool_traced(node, addresses, deadline, stagger, max_addrs, None).await
}

/// Happy-Eyeballs TCP + pinned TLS connector integrated with WP3 multi-IP 5-min winner memory,
/// failure demotion, per-node AIMD handshake feedback, srtt tracking, and optional `tide_tfo`.
async fn connect_anytls_tls_with_pool_traced(
    node: &AnyTlsNodeConfig,
    addresses: &[IpAddr],
    deadline: Duration,
    stagger: Duration,
    max_addrs: usize,
    pool: Option<&AnyTlsSessionPool>,
) -> Result<(AnyTlsTransport, IpAddr, Instant, Instant), RuntimeError> {
    connect_anytls_candidates(node, addresses.into(), deadline, stagger, max_addrs, pool).await
}

async fn connect_anytls_candidates(
    node: &AnyTlsNodeConfig,
    mut addresses: Candidates<'_>,
    deadline: Duration,
    stagger: Duration,
    max_addrs: usize,
    pool: Option<&AnyTlsSessionPool>,
) -> Result<(AnyTlsTransport, IpAddr, Instant, Instant), RuntimeError> {
    let generation = pool.map_or(0, AnyTlsSessionPool::generation);
    if addresses.initial.is_empty() {
        return Err(RuntimeError::Protocol(
            "no dial addresses for anytls".into(),
        ));
    }
    if addresses.tail.is_some()
        && pool.is_some_and(|p| p.wait_for_entry_preference(&node.name, &addresses.initial))
    {
        addresses.collect_tail().await;
    }
    let order = |ips: &[IpAddr]| match pool {
        Some(p) => p.order_addresses_for_node(&node.name, ips),
        None => interleave_addresses(ips),
    };
    let server_name = ServerName::try_from(node.sni.clone())
        .map_err(|_| RuntimeError::Tls("invalid anytls SNI".into()))?;
    let start = |addr: IpAddr| {
        let tls = node.tls_connector.clone();
        let sni = server_name.clone();
        async move {
            let started = Instant::now();
            let tcp = crate::connect_tunnel_tcp(SocketAddr::new(addr, node.port)).await?;
            let tcp_connected_at = Instant::now();
            crate::configure_tunnel_tcp(&tcp);
            let mut transport = ReadBufferedTcp::new(tcp);
            transport.pool_generation = generation;
            let stream = tls
                .connect(sni, transport)
                .await
                .map_err(|e| RuntimeError::Tls(e.to_string()))?;
            let tcp_rtt = tcp_connected_at.saturating_duration_since(started);
            Ok((stream, addr, tcp_connected_at, Instant::now(), tcp_rtt))
        }
    };
    let failed = |addr| {
        if let Some(p) = pool.filter(|p| p.generation() == generation) {
            p.record_ip_failure(&node.name, addr);
        }
    };
    let race = Race {
        stagger,
        parallel: 2,
        limit: max_addrs.max(1),
    };
    let res = timeout(deadline, race.connect(addresses, order, start, failed))
        .await
        .unwrap_or(Err(RuntimeError::Timeout));

    match res {
        Ok((stream, addr, tcp_connected_at, tls_done_at, tcp_rtt)) => {
            if let Some(p) = pool.filter(|p| p.generation() == generation) {
                p.record_ip_winner(&node.name, addr);
                p.record_node_handshake_result(&node.name, true);
                if !tcp_rtt.is_zero() {
                    p.record_node_srtt(&node.name, tcp_rtt);
                }
            }
            Ok((stream, addr, tcp_connected_at, tls_done_at))
        }
        Err(err) => {
            if let Some(p) = pool.filter(|p| p.generation() == generation) {
                p.record_node_handshake_result(&node.name, false);
            }
            Err(err)
        }
    }
}

/// Shared writer half of a single `AnyTLS` v2 multiplexed stream.
#[derive(Clone)]
pub struct AnyTlsWriter {
    stream_id: u32,
    inner: Arc<Mutex<WriteHalf<AnyTlsTransport>>>,
    local_fin_sent: Arc<AtomicBool>,
    flags: Arc<WriterFlags>,
}

/// Writer state shared by every handle of one `AnyTLS` connection.
#[derive(Default)]
struct WriterFlags {
    /// A frame write failed or was cancelled half-way: the stream may be mid-frame and must
    /// never be recycled.
    poisoned: AtomicBool,
    /// A `HeartResponse` is already queued; further `HeartRequest`s coalesce into it.
    pong_in_flight: AtomicBool,
}

/// Poisons the connection unless [`FrameWrite::done`] is reached, so an error or a cancelled
/// future between the first and the last byte of a frame can never be mistaken for a clean one.
struct FrameWrite<'a>(Option<&'a AtomicBool>);

impl<'a> FrameWrite<'a> {
    fn begin(flags: &'a WriterFlags) -> Self {
        Self(Some(&flags.poisoned))
    }

    fn done(mut self) {
        self.0 = None;
    }
}

impl Drop for FrameWrite<'_> {
    fn drop(&mut self) {
        if let Some(poisoned) = self.0 {
            poisoned.store(true, Ordering::Release);
        }
    }
}

impl std::fmt::Debug for AnyTlsWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsWriter")
            .field("stream_id", &self.stream_id)
            .finish_non_exhaustive()
    }
}

impl AnyTlsWriter {
    /// Sends application payload wrapped in one or more `AnyTLS` `PSH` frames.
    pub async fn write_payload(&self, data: &[u8]) -> Result<(), RuntimeError> {
        if data.is_empty() {
            return Ok(());
        }
        let mut framed = Vec::with_capacity(data.len() + 14);
        self.write_payload_with_buf(data, &mut framed).await
    }

    /// Zero-allocation hot-path payload writer reusing caller-owned `scratch` buffer across frames.
    pub async fn write_payload_with_buf(
        &self,
        data: &[u8],
        scratch: &mut Vec<u8>,
    ) -> Result<(), RuntimeError> {
        if data.is_empty() {
            return Ok(());
        }
        scratch.clear();
        encode_frame(FrameCommand::Psh, self.stream_id, data, scratch);
        self.write_framed_payload(scratch, data.len()).await
    }

    async fn write_framed_payload(
        &self,
        scratch: &[u8],
        payload_len: usize,
    ) -> Result<(), RuntimeError> {
        DP_UPLINK_FRAMES.fetch_add(1, Ordering::Relaxed);
        DP_UPLINK_BYTES.fetch_add(payload_len as u64, Ordering::Relaxed);
        DP_UPLINK_TLS_RECORDS.fetch_add(tls_records_for_write(scratch.len()), Ordering::Relaxed);
        let mut guard = self.inner.lock().await;
        let frame = FrameWrite::begin(&self.flags);
        guard.write_all(scratch).await?;
        guard.flush().await?;
        frame.done();
        Ok(())
    }

    /// Sends a logical `AnyTLS` `FIN` frame signaling half-close to the remote server.
    /// The FIN only counts as sent (and the session as recyclable) once the frame is written.
    pub async fn send_fin(&self) -> Result<(), RuntimeError> {
        if self.local_fin_sent.load(Ordering::Acquire) {
            return Ok(());
        }
        let header = FrameHeader {
            command: FrameCommand::Fin,
            stream_id: self.stream_id,
            length: 0,
        }
        .encode();
        let mut guard = self.inner.lock().await;
        if self.local_fin_sent.load(Ordering::Acquire) {
            return Ok(());
        }
        let frame = FrameWrite::begin(&self.flags);
        guard.write_all(&header).await?;
        guard.flush().await?;
        frame.done();
        self.local_fin_sent.store(true, Ordering::Release);
        Ok(())
    }

    /// Sends a `HeartResponse` frame matching an incoming `HeartRequest` stream ID.
    async fn send_pong(&self, ping_stream_id: u32) -> Result<(), RuntimeError> {
        let header = FrameHeader {
            command: FrameCommand::HeartResponse,
            stream_id: ping_stream_id,
            length: 0,
        }
        .encode();
        let mut guard = self.inner.lock().await;
        let frame = FrameWrite::begin(&self.flags);
        guard.write_all(&header).await?;
        guard.flush().await?;
        frame.done();
        Ok(())
    }
}

/// Events decoded by [`AnyTlsReader`].
#[derive(Debug)]
pub enum AnyTlsFrameEvent {
    Opened,
    Data(Vec<u8>),
    End,
}

/// Reader half of an `AnyTLS` v2 stream supporting idle-pool recycling and 0-RTT streams.
pub struct AnyTlsReader {
    stream_id: u32,
    reader: AnyTlsBufferedRead,
    writer: AnyTlsWriter,
    pending: Vec<u8>,
    pending_pos: usize,
    /// Partially read frame, kept across `next_event` calls so the future is cancel-safe.
    frame: Box<FrameReadState>,
    remote_fin_seen: bool,
    saw_any_server_event: bool,
    from_pool: bool,
    node_name: String,
    pool: Option<Arc<AnyTlsSessionPool>>,
    peer_ip: Option<IpAddr>,
    retrans_start: u32,
    transferred_bytes: u64,
}

/// Progress of the frame currently being read. Living in the reader (not in the `next_event`
/// future) means a caller racing `next_event` inside `select!` and dropping it mid-frame resumes
/// exactly where it stopped instead of losing header or payload bytes and desynchronising.
#[derive(Default)]
struct FrameReadState {
    // A parked monitor may have already read part of the next header.
    // Preserve raw wire bytes separately from logical application data.
    carry: std::io::Cursor<Vec<u8>>,
    previous: Option<DrainingStreamGuard>,
    server_settings: ServerSettings,
    _active_guard: Option<ActiveSessionGuard>,
    header_raw: [u8; FrameHeader::WIRE_LEN],
    header_filled: usize,
    header: Option<FrameHeader>,
    payload: Vec<u8>,
    payload_filled: usize,
}

impl FrameReadState {
    fn clean_boundary(&self) -> bool {
        self.carry.position() == self.carry.get_ref().len() as u64
            && self.header_filled == 0
            && self.header.is_none()
            && self.previous.is_none()
    }

    // Typically the cursor is empty. Avoid chaining a second reader on
    // every poll, and release any handoff storage as soon as it is consumed.
    async fn read_part<R: AsyncRead + Unpin>(
        carry: &mut std::io::Cursor<Vec<u8>>,
        reader: &mut R,
        dst: &mut [u8],
    ) -> std::io::Result<usize> {
        if carry.position() >= carry.get_ref().len() as u64 {
            return reader.read(dst).await;
        }
        let n = std::io::Read::read(carry, dst)?;
        if carry.position() == carry.get_ref().len() as u64 {
            *carry = std::io::Cursor::default();
        }
        Ok(n)
    }

    async fn read_next<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        pool: Option<&AnyTlsSessionPool>,
    ) -> Result<Option<FrameHeader>, RuntimeError> {
        // Every await below is a cancel-safe `read`; all progress is stored in the frame state.
        // An orderly TLS close (close_notify) at a frame boundary ends the stream like a
        // FIN. A TCP close without close_notify, or one that cuts a frame in half, is a
        // truncation: report it as an error so the client is reset instead of being told
        // the response ended normally.
        if self.header.is_none() {
            while self.header_filled < FrameHeader::WIRE_LEN {
                match Self::read_part(
                    &mut self.carry,
                    reader,
                    &mut self.header_raw[self.header_filled..],
                )
                .await
                {
                    Ok(0) if self.header_filled == 0 => return Ok(None),
                    Ok(0) => {
                        return Err(RuntimeError::Io(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "anytls frame header truncated",
                        )));
                    }
                    Ok(n) => self.header_filled += n,
                    Err(e) => return Err(RuntimeError::Io(e)),
                }
            }
            self.header_filled = 0;
            let header = FrameHeader::decode(self.header_raw)
                .map_err(|_| RuntimeError::Protocol("invalid anytls frame header".into()))?;
            if header.command == FrameCommand::Psh
                && let Some(ref mut old) = self.previous
                && old.stream_id == header.stream_id
                && !old.record_residual(usize::from(header.length), Instant::now())
            {
                if let Some(pool) = pool {
                    pool.draining_aborted_budget.fetch_add(1, Ordering::Relaxed);
                }
                return Err(RuntimeError::Protocol(
                    "anytls previous stream exceeded drain budget".into(),
                ));
            }
            self.payload.resize(usize::from(header.length), 0);
            self.payload_filled = 0;
            self.header = Some(header);
        }

        while self.payload_filled < self.payload.len() {
            match Self::read_part(
                &mut self.carry,
                reader,
                &mut self.payload[self.payload_filled..],
            )
            .await
            {
                Ok(0) => {
                    return Err(RuntimeError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "anytls frame payload truncated",
                    )));
                }
                Ok(n) => self.payload_filled += n,
                Err(e) => return Err(RuntimeError::Io(e)),
            }
        }

        let header = self.header.take().expect("header decoded before payload");
        match header.command {
            FrameCommand::Fin
                if self
                    .previous
                    .is_some_and(|old| old.stream_id == header.stream_id) =>
            {
                self.previous = None;
            }
            FrameCommand::ServerSettings => {
                self.server_settings = ServerSettings::parse(&self.payload);
            }
            _ => {}
        }
        Ok(Some(header))
    }
}

impl std::fmt::Debug for AnyTlsReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsReader")
            .field("stream_id", &self.stream_id)
            .field("from_pool", &self.from_pool)
            .finish_non_exhaustive()
    }
}

impl AnyTlsReader {
    pub fn is_from_pool(&self) -> bool {
        self.from_pool
    }

    /// Chained CONNECT already consumed a server response. Never run a
    /// second confirmation or a direct redial on this authenticated stream.
    pub fn needs_pool_confirmation(&self) -> bool {
        self.is_from_pool() && !self.saw_server_response()
    }

    pub fn saw_server_response(&self) -> bool {
        self.saw_any_server_event
    }

    /// Reads the next meaningful stream event (`Opened`, `Data`, or `End`), automatically
    /// answering `HeartRequest` pings, rejecting non-empty error `SynAck` frames, and
    /// skipping padding/settings frames.
    #[allow(clippy::too_many_lines)]
    pub async fn next_event(&mut self) -> Result<AnyTlsFrameEvent, RuntimeError> {
        if self.pending_pos < self.pending.len() {
            let mut chunk = std::mem::take(&mut self.pending);
            chunk.drain(..self.pending_pos);
            self.pending_pos = 0;
            return Ok(AnyTlsFrameEvent::Data(chunk));
        }
        loop {
            let Some(header) = self
                .frame
                .read_next(&mut self.reader, self.pool.as_deref())
                .await
                .inspect_err(|_| self.writer.flags.poisoned.store(true, Ordering::Release))?
            else {
                return Ok(AnyTlsFrameEvent::End);
            };
            let payload = &mut self.frame.payload;
            match header.command {
                FrameCommand::SynAck if header.stream_id == self.stream_id => {
                    self.saw_any_server_event = true;
                    if !payload.is_empty() {
                        // Per AnyTLS v2 spec: non-empty SynAck carries an error description.
                        return Err(RuntimeError::Protocol("anytls synack remote error".into()));
                    }
                    return Ok(AnyTlsFrameEvent::Opened);
                }
                FrameCommand::Psh if header.stream_id == self.stream_id => {
                    self.saw_any_server_event = true;
                    DP_DOWNLINK_FRAMES.fetch_add(1, Ordering::Relaxed);
                    DP_DOWNLINK_BYTES.fetch_add(payload.len() as u64, Ordering::Relaxed);
                    self.transferred_bytes =
                        self.transferred_bytes.saturating_add(payload.len() as u64);
                    if !payload.is_empty() {
                        return Ok(AnyTlsFrameEvent::Data(std::mem::take(payload)));
                    }
                }
                FrameCommand::Fin if header.stream_id == self.stream_id => {
                    self.saw_any_server_event = true;
                    self.remote_fin_seen = true;
                    return Ok(AnyTlsFrameEvent::End);
                }
                FrameCommand::Alert => {
                    return Err(RuntimeError::Protocol("anytls server alert".into()));
                }
                FrameCommand::HeartRequest => {
                    // Detached so a cancelled `next_event` can never leave a half-written pong
                    // on the shared stream (the writer lock keeps frames whole). At most one
                    // pong is in flight, so a peer flooding pings cannot pile up tasks.
                    if !self
                        .writer
                        .flags
                        .pong_in_flight
                        .swap(true, Ordering::AcqRel)
                    {
                        let writer = self.writer.clone();
                        tokio::spawn(async move {
                            let _ = writer.send_pong(header.stream_id).await;
                            writer.flags.pong_in_flight.store(false, Ordering::Release);
                        });
                    }
                }
                FrameCommand::ServerSettings => {
                    DP_SERVER_SETTINGS.fetch_add(1, Ordering::Relaxed);
                }
                FrameCommand::UpdatePaddingScheme => {
                    if let Ok(text) = std::str::from_utf8(payload)
                        && let Ok(parsed) = PaddingScheme::parse(text)
                        && let Some(ref pool) = self.pool
                    {
                        pool.update_padding_scheme(&self.node_name, parsed);
                        DP_PADDING_UPDATES.fetch_add(1, Ordering::Relaxed);
                    }
                }
                FrameCommand::Unknown(_) => {
                    DP_UNKNOWN_CMDS.fetch_add(1, Ordering::Relaxed);
                }
                FrameCommand::Waste
                | FrameCommand::HeartResponse
                | FrameCommand::Settings
                | FrameCommand::Syn
                | FrameCommand::SynAck
                | FrameCommand::Psh
                | FrameCommand::Fin => {}
            }
        }
    }

    /// Return a consumed frame only between reads. Do not retain unusually
    /// large packets on long-lived low-volume sessions.
    pub(crate) fn recycle_chunk(&mut self, chunk: Vec<u8>) {
        if self.frame.header.is_none()
            && chunk.capacity() <= 32 * 1024
            && chunk.capacity() > self.frame.payload.capacity()
        {
            self.frame.payload = chunk;
        }
    }

    /// Reads the next data chunk (ignoring `Opened` confirmations), or `None` on EOF.
    pub async fn read_chunk(&mut self) -> Result<Option<Vec<u8>>, RuntimeError> {
        loop {
            match self.next_event().await? {
                AnyTlsFrameEvent::Data(bytes) => return Ok(Some(bytes)),
                AnyTlsFrameEvent::End => return Ok(None),
                AnyTlsFrameEvent::Opened => {}
            }
        }
    }

    /// Reads exactly `buf.len()` logical payload bytes across `AnyTLS` frames, buffering extras.
    pub async fn read_exact_logical(&mut self, mut buf: &mut [u8]) -> Result<(), RuntimeError> {
        while !buf.is_empty() {
            if self.pending_pos < self.pending.len() {
                let avail = self.pending.len() - self.pending_pos;
                let take = avail.min(buf.len());
                buf[..take]
                    .copy_from_slice(&self.pending[self.pending_pos..self.pending_pos + take]);
                self.pending_pos += take;
                if self.pending_pos == self.pending.len() {
                    let consumed = std::mem::take(&mut self.pending);
                    self.pending_pos = 0;
                    self.recycle_chunk(consumed);
                }
                buf = &mut buf[take..];
                continue;
            }
            let Some(chunk) = self.read_chunk().await? else {
                return Err(RuntimeError::Protocol("unexpected anytls EOF".into()));
            };
            self.pending = chunk;
            self.pending_pos = 0;
        }
        Ok(())
    }

    /// Reads kernel `TCP_INFO` from the underlying tunnel socket and returns the warm TLS session
    /// back to the idle pool if both halves finished cleanly with `FIN` and no leftovers remain.
    #[allow(clippy::too_many_lines)]
    pub fn finish_and_try_recycle(self) -> Option<crate::TcpInfoSnapshot> {
        let can_recycle = self.remote_fin_seen
            && self.writer.local_fin_sent.load(Ordering::Acquire)
            && !self.writer.flags.poisoned.load(Ordering::Acquire)
            && self.pending_pos == self.pending.len()
            && self.reader.buffer().is_empty()
            && self.frame.clean_boundary()
            && self.stream_id < u32::MAX - 1;
        let Ok(write_mutex) = Arc::try_unwrap(self.writer.inner) else {
            return None;
        };
        let write_half = write_mutex.into_inner();
        let read_half = self.reader.into_inner();
        let tls_stream = read_half.unsplit(write_half);
        let tcp_info = crate::read_tcp_info(tls_stream.get_ref().0.get_ref());
        if self
            .pool
            .as_ref()
            .is_some_and(|p| p.generation() != tls_stream.get_ref().0.pool_generation)
        {
            return tcp_info;
        }
        let peer_ip = self.peer_ip.or_else(|| {
            tls_stream
                .get_ref()
                .0
                .get_ref()
                .peer_addr()
                .ok()
                .map(|a| a.ip())
        });
        if let Some(ref pool) = self.pool
            && let Some(info) = tcp_info
        {
            if info.tcpi_rtt > 0 {
                pool.record_node_srtt(
                    &self.node_name,
                    Duration::from_micros(u64::from(info.tcpi_rtt)),
                );
            }
            let delta_retrans = info.tcpi_total_retrans.saturating_sub(self.retrans_start);
            if pool.record_stream_retrans(
                &self.node_name,
                peer_ip,
                delta_retrans,
                false,
                self.transferred_bytes,
            ) {
                return tcp_info;
            }
        }
        if can_recycle
            && let Some(pool) = self.pool
            && is_idle_tcp_alive(tls_stream.get_ref().0.get_ref())
        {
            let padding_scheme = pool.padding_scheme_for(&self.node_name);
            pool.put_wp3(
                &self.node_name,
                IdleAnyTlsSession {
                    tls_stream,
                    next_stream_id: self.stream_id + 1,
                    last_used: Instant::now(),
                    last_used_wall: SystemTime::now(),
                    server_settings: self.frame.server_settings,
                    padding_scheme,
                    padding_state: PaddingSessionState::completed(),
                    peer_ip,
                },
                None,
                Vec::new(),
                false,
            );
        }
        tcp_info
    }

    /// Returns the warm underlying TLS session back to the idle pool if both halves finished
    /// cleanly with `FIN` and no buffered leftovers remain.
    pub fn try_recycle(self) {
        let _ = self.finish_and_try_recycle();
    }
}

/// Attempts to open a 0-RTT `AnyTLS` v2 stream on a warm pooled session, returning exact timings.
pub async fn try_open_anytls_pooled_traced(
    node_name: &str,
    target: &SocksTarget,
    early_data: &[u8],
    pool: &Arc<AnyTlsSessionPool>,
) -> Option<(AnyTlsReader, AnyTlsWriter, AnyTlsDialTimings)> {
    let (session, timings) = open_pooled_session(
        node_name,
        target,
        PooledOpening::Client(early_data),
        pool,
        usize::from(u16::MAX),
    )
    .await?;
    let (reader, writer) = session.into_split_legacy();
    Some((reader, writer, timings))
}

/// Attempts to open a 0-RTT `AnyTLS` v2 stream on a warm pooled session without DNS resolution
/// or TCP/TLS/auth handshakes. Discards dead/FIN'd idle sockets in `< 1 µs` via `MSG_PEEK`.
pub async fn try_open_anytls_pooled(
    node_name: &str,
    target: &SocksTarget,
    early_data: &[u8],
    pool: &Arc<AnyTlsSessionPool>,
) -> Option<(AnyTlsReader, AnyTlsWriter)> {
    try_open_anytls_pooled_traced(node_name, target, early_data, pool)
        .await
        .map(|(r, w, _)| (r, w))
}

/// Cold-dials an `AnyTLS` v2 stream with Happy-Eyeballs TCP + pinned TLS + coalesced
/// `auth + settings + SYN + PSH(target) + PSH(early_data)`, returning exact stage timings.
pub async fn open_anytls_stream_cold_traced(
    node: &AnyTlsNodeConfig,
    addresses: &[IpAddr],
    target: &SocksTarget,
    early_data: &[u8],
    pool: Option<&Arc<AnyTlsSessionPool>>,
) -> Result<(AnyTlsReader, AnyTlsWriter, AnyTlsDialTimings), RuntimeError> {
    open_anytls_stream_candidates(node, addresses.into(), target, early_data, pool).await
}

pub(crate) async fn open_anytls_stream_candidates(
    node: &AnyTlsNodeConfig,
    addresses: Candidates<'_>,
    target: &SocksTarget,
    early_data: &[u8],
    pool: Option<&Arc<AnyTlsSessionPool>>,
) -> Result<(AnyTlsReader, AnyTlsWriter, AnyTlsDialTimings), RuntimeError> {
    let (session, timings) =
        open_anytls_owned_candidates(node, addresses, target, early_data, pool).await?;
    let (reader, writer) = session.into_split_legacy();
    Ok((reader, writer, timings))
}

/// Cold-dials an `AnyTLS` v2 stream with Happy-Eyeballs TCP + pinned TLS + coalesced
/// `auth + settings + SYN + PSH(target) + PSH(early_data)` in one flight, attaching `pool`
/// so the connection recycles cleanly when done.
pub async fn open_anytls_stream_cold(
    node: &AnyTlsNodeConfig,
    addresses: &[IpAddr],
    target: &SocksTarget,
    early_data: &[u8],
    pool: Option<&Arc<AnyTlsSessionPool>>,
) -> Result<(AnyTlsReader, AnyTlsWriter), RuntimeError> {
    let (r, w, _) =
        open_anytls_stream_cold_traced(node, addresses, target, early_data, pool).await?;
    Ok((r, w))
}

/// Pre-warms a single authenticated `AnyTLS` v2 TLS session (`auth + padding + cmdSettings`)
/// and stores it in `pool` ready at `next_stream_id = 1` for instant 0-RTT stream open.
pub async fn prewarm_anytls_session(
    node: &AnyTlsNodeConfig,
    addresses: &[IpAddr],
    pool: &Arc<AnyTlsSessionPool>,
) -> Result<(), RuntimeError> {
    prewarm_anytls_current(node, addresses, pool, pool.generation()).await
}

pub(crate) async fn prewarm_anytls_current(
    node: &AnyTlsNodeConfig,
    addresses: &[IpAddr],
    pool: &Arc<AnyTlsSessionPool>,
    generation: u64,
) -> Result<(), RuntimeError> {
    if generation != pool.generation() {
        return Ok(());
    }
    let (mut tls_stream, selected_ip, _, _) = connect_anytls_tls_with_pool_traced(
        node,
        addresses,
        CONNECT_DEADLINE,
        HAPPY_EYEBALLS_STAGGER,
        6,
        Some(pool),
    )
    .await?;
    if pool.generation() != generation {
        return Ok(());
    }
    let padding_scheme = pool.padding_scheme_for(&node.name);
    let mut auth_wire = Vec::with_capacity(192);
    encode_prewarm_with_scheme(&node.password, &padding_scheme, &mut auth_wire);
    timeout(CONNECT_DEADLINE, async {
        tls_stream.write_all(&auth_wire).await?;
        tls_stream.flush().await
    })
    .await
    .map_err(|_| RuntimeError::Timeout)??;

    let padding_state = PaddingSessionState::new(&padding_scheme);
    let mut server_settings = ServerSettings::default();
    if pool.node_known_v2(&node.name) {
        server_settings.version = 2;
    }
    let idle = IdleAnyTlsSession {
        tls_stream,
        next_stream_id: 1,
        last_used: Instant::now(),
        last_used_wall: SystemTime::now(),
        server_settings,
        padding_scheme,
        padding_state,
        peer_ip: Some(selected_ip),
    };
    if pool.is_wp3_enabled() {
        pool.put_wp3(&node.name, idle, None, Vec::new(), true);
    } else {
        pool.put(&node.name, idle, true);
    }
    Ok(())
}

/// Opens a 0-RTT `AnyTLS` v2 stream using a warm pooled session if available, falling back
/// to a cold coalesced dial.
pub async fn open_anytls_stream_fast(
    node: &AnyTlsNodeConfig,
    addresses: &[IpAddr],
    target: &SocksTarget,
    early_data: &[u8],
    pool: Option<&Arc<AnyTlsSessionPool>>,
) -> Result<(AnyTlsReader, AnyTlsWriter), RuntimeError> {
    if let Some(p) = pool
        && let Some(pair) = try_open_anytls_pooled(&node.name, target, early_data, p).await
    {
        return Ok(pair);
    }
    open_anytls_stream_cold(node, addresses, target, early_data, pool).await
}

/// A new stream can be acknowledged either by an empty `SynAck` or directly
/// by the first response. Keep early data for the SOCKS reader.
async fn wait_for_entry(reader: &mut AnyTlsReader) -> Result<bool, RuntimeError> {
    match reader.next_event().await? {
        AnyTlsFrameEvent::Opened => Ok(true),
        AnyTlsFrameEvent::Data(early) => {
            reader.pending = early;
            Ok(true)
        }
        AnyTlsFrameEvent::End => Ok(false),
    }
}

/// Opens an `AnyTLS` stream to the target, waiting for the first server event.
pub async fn open_anytls_stream(
    node: &AnyTlsNodeConfig,
    addresses: &[IpAddr],
    target: &SocksTarget,
) -> Result<(AnyTlsReader, AnyTlsWriter, IpAddr), RuntimeError> {
    let (mut reader, writer, _) =
        open_anytls_stream_candidates(node, addresses.into(), target, &[], None).await?;
    confirm_new_entry(&mut reader).await?;
    let ip = reader.peer_ip.expect("cold TLS dial selected an address");
    Ok((reader, writer, ip))
}

async fn confirm_new_entry(reader: &mut AnyTlsReader) -> Result<(), RuntimeError> {
    if timeout(CONNECT_DEADLINE, wait_for_entry(reader))
        .await
        .map_err(|_| RuntimeError::Timeout)??
    {
        Ok(())
    } else {
        Err(RuntimeError::Protocol("anytls closed before synack".into()))
    }
}

/// Open `UoT` with the setup and any first datagram in the opening flight.
pub async fn open_anytls_uot_v2(
    node: &AnyTlsNodeConfig,
    addresses: &[IpAddr],
    initial_frames: &[u8],
) -> Result<(AnyTlsReader, AnyTlsWriter, IpAddr), RuntimeError> {
    let (reader, writer, _) = open_anytls_stream_candidates(
        node,
        addresses.into(),
        &uot_v2_service_target(),
        initial_frames,
        None,
    )
    .await?;
    let ip = reader.peer_ip.expect("cold TLS dial selected an address");
    Ok((reader, writer, ip))
}

const SOCKS5_OFFER: &[u8] = &[SOCKS5_VERSION, 1, 2];

/// Send only the fixed method offer in the opening TLS write. The peer can
/// process it as soon as it connects. Credentials still require an affirmative
/// method selection, and application bytes require a successful CONNECT.
pub(crate) async fn open_anytls_socks5_entry(
    node: &AnyTlsNodeConfig,
    addresses: Candidates<'_>,
    target: &SocksTarget,
    pool: Option<&Arc<AnyTlsSessionPool>>,
) -> Result<OfferedSocks5, RuntimeError> {
    let (mut reader, writer, timings) =
        open_anytls_stream_candidates(node, addresses, target, SOCKS5_OFFER, pool).await?;
    confirm_new_entry(&mut reader).await?;
    Ok(OfferedSocks5 {
        reader,
        writer,
        timings,
    })
}

/// Only the entry connection is reused. A stale entry can be discarded
/// before the first acknowledgement. Negative replies are terminal, and
/// neither SOCKS credentials nor any application bytes enter this step.
pub(crate) async fn try_pooled_socks5_entry(
    node_name: &str,
    hop: &SocksTarget,
    pool: &Arc<AnyTlsSessionPool>,
) -> Result<Option<OfferedSocks5>, RuntimeError> {
    let Some((session, timings)) = open_pooled_session(
        node_name,
        hop,
        PooledOpening::Socks5Offer,
        pool,
        ALIGNED_UPLINK_CHUNK,
    )
    .await
    else {
        return Ok(None);
    };
    let (mut reader, writer) = session.into_split_legacy();
    match timeout(Duration::from_millis(1800), wait_for_entry(&mut reader)).await {
        Ok(Ok(true)) => Ok(Some(OfferedSocks5 {
            reader,
            writer,
            timings,
        })),
        Ok(Ok(false)) if reader.saw_server_response() => {
            Err(RuntimeError::Protocol("anytls closed before synack".into()))
        }
        Ok(Err(RuntimeError::Io(_)) | Ok(false)) | Err(_) => Ok(None),
        Ok(Err(e)) => Err(e),
    }
}

/// Consuming the offer ensures we never greet this hop a second time.
pub(crate) struct OfferedSocks5 {
    reader: AnyTlsReader,
    writer: AnyTlsWriter,
    pub timings: AnyTlsDialTimings,
}

impl OfferedSocks5 {
    pub(crate) async fn connect(
        mut self,
        hop: &Socks5HopConfig,
        target: &SocksTarget,
    ) -> Result<(AnyTlsReader, AnyTlsWriter), RuntimeError> {
        chained_request(
            &mut self.reader,
            &self.writer,
            hop,
            Command::Connect,
            target,
            Greeting::Sent,
        )
        .await?;
        Ok((self.reader, self.writer))
    }

    pub(crate) async fn udp_associate(
        mut self,
        hop: &Socks5HopConfig,
    ) -> Result<(AnyTlsReader, AnyTlsWriter, IpAddr, SocksTarget), RuntimeError> {
        let bound = chained_request(
            &mut self.reader,
            &self.writer,
            hop,
            Command::UdpAssociate,
            &UDP_ASSOCIATE_TARGET,
            Greeting::Sent,
        )
        .await?;
        let ip = self
            .reader
            .peer_ip
            .ok_or_else(|| RuntimeError::Protocol("missing anytls peer address".into()))?;
        Ok((self.reader, self.writer, ip, bound))
    }
}

const UDP_ASSOCIATE_TARGET: SocksTarget = SocksTarget {
    address: Address::Ipv4(std::net::Ipv4Addr::UNSPECIFIED),
    port: 0,
};

enum Greeting {
    Send,
    Sent,
}

/// Negotiates RFC 1928/1929 SOCKS5 authentication and CONNECT on a fresh stream.
pub async fn negotiate_chained_socks5_connect(
    reader: &mut AnyTlsReader,
    writer: &AnyTlsWriter,
    hop: &Socks5HopConfig,
    target: &SocksTarget,
) -> Result<(), RuntimeError> {
    chained_request(
        reader,
        writer,
        hop,
        Command::Connect,
        target,
        Greeting::Send,
    )
    .await?;
    Ok(())
}

/// Negotiates SOCKS5 UDP ASSOCIATE on a fresh stream and returns the relay address.
pub async fn negotiate_chained_socks5_udp_associate(
    reader: &mut AnyTlsReader,
    writer: &AnyTlsWriter,
    hop: &Socks5HopConfig,
) -> Result<SocksTarget, RuntimeError> {
    chained_request(
        reader,
        writer,
        hop,
        Command::UdpAssociate,
        &UDP_ASSOCIATE_TARGET,
        Greeting::Send,
    )
    .await
}

async fn chained_request(
    reader: &mut AnyTlsReader,
    writer: &AnyTlsWriter,
    hop: &Socks5HopConfig,
    command: Command,
    target: &SocksTarget,
    greeting: Greeting,
) -> Result<SocksTarget, RuntimeError> {
    // A silent hop cannot hold the flow, its permit or the UDP budget forever.
    let mut bound = timeout(CONNECT_DEADLINE, async {
        if matches!(greeting, Greeting::Send) {
            writer.write_payload(SOCKS5_OFFER).await?;
        }
        negotiate_socks5_userpass(reader, writer, hop).await?;
        let mut req = Vec::with_capacity(3 + target.wire_len());
        encode_client_request(command, target, &mut req);
        writer.write_payload(&req).await?;
        read_socks5_reply(reader).await
    })
    .await
    .map_err(|_| RuntimeError::Timeout)??;
    let unspecified = matches!(bound.address, Address::Ipv4(ip) if ip.is_unspecified())
        || matches!(bound.address, Address::Ipv6(ip) if ip.is_unspecified());
    if command == Command::UdpAssociate && unspecified {
        bound = SocksTarget::from_host_port(&hop.host, bound.port)
            .map_err(|_| RuntimeError::Protocol("invalid chained udp bound host".into()))?;
    }
    Ok(bound)
}

async fn negotiate_socks5_userpass(
    reader: &mut AnyTlsReader,
    writer: &AnyTlsWriter,
    hop: &Socks5HopConfig,
) -> Result<(), RuntimeError> {
    let mut sel = [0u8; 2];
    reader.read_exact_logical(&mut sel).await?;
    if sel != [SOCKS5_VERSION, 2] {
        return Err(RuntimeError::Protocol(
            "chained socks5 rejected userpass".into(),
        ));
    }
    let mut auth = Vec::with_capacity(3 + hop.username.len() + hop.password.len());
    encode_userpass_auth(&hop.username, &hop.password, &mut auth)
        .map_err(|_| RuntimeError::Protocol("invalid socks5 hop credentials".into()))?;
    writer.write_payload(&auth).await?;
    let mut status = [0u8; 2];
    reader.read_exact_logical(&mut status).await?;
    if status != [1, 0] {
        return Err(RuntimeError::Protocol("chained socks5 auth failed".into()));
    }
    Ok(())
}

async fn read_socks5_reply(reader: &mut AnyTlsReader) -> Result<SocksTarget, RuntimeError> {
    let mut hdr = [0u8; 4];
    reader.read_exact_logical(&mut hdr).await?;
    if hdr[0] != SOCKS5_VERSION || hdr[1] != 0 || hdr[2] != 0 {
        return Err(RuntimeError::Protocol(format!(
            "chained socks5 failed status={}",
            hdr[1]
        )));
    }
    let atyp = hdr[3];
    let mut addr = [0u8; 255];
    let addr_len = match atyp {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            reader.read_exact_logical(&mut len).await?;
            if len[0] == 0 {
                return Err(RuntimeError::Protocol("empty socks5 bound domain".into()));
            }
            usize::from(len[0])
        }
        _ => {
            return Err(RuntimeError::Protocol(
                "unsupported socks5 bound atyp".into(),
            ));
        }
    };
    reader.read_exact_logical(&mut addr[..addr_len]).await?;
    let mut port = [0u8; 2];
    reader.read_exact_logical(&mut port).await?;
    SocksTarget::parse(atyp, &addr[..addr_len], port)
        .map_err(|_| RuntimeError::Protocol("invalid socks5 bound address".into()))
}

/// Byte counts of a finished relay, and whether the upstream ended abnormally (TLS error,
/// alert, truncated session) rather than with a clean `FIN`. The caller resets the client
/// connection in that case, so a cut-off response is never mistaken for a complete one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayOutcome {
    pub up: u64,
    pub down: u64,
    pub upstream_aborted: bool,
    pub first_up_at: Option<Instant>,
    pub first_down_at: Option<Instant>,
    pub tcp_info: Option<crate::TcpInfoSnapshot>,
}

/// Copies a bidirectional TCP stream over `(AnyTlsReader, AnyTlsWriter)` with clean
/// half-close and recycles the session to the pool on clean close. After the client's FIN the
/// response keeps flowing until the server ends or idles for [`HALF_CLOSE_IDLE`]; after the
/// server's FIN the client gets [`DRAIN_AFTER_FIN`] to finish.
#[allow(clippy::too_many_lines)]
pub async fn relay_tcp_over_anytls<R, W>(
    mut local_read: R,
    mut local_write: W,
    mut remote_read: AnyTlsReader,
    remote_write: AnyTlsWriter,
    mut on_received: impl FnMut(usize) + Send,
) -> RelayOutcome
where
    R: tokio::io::AsyncRead + Unpin + Send,
    W: tokio::io::AsyncWrite + Unpin + Send,
{
    DP_LEGACY_RELAYS.fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();
    let last_download_ms = AtomicU64::new(0);
    let saw_down_payload = AtomicBool::new(false);
    let upstream_aborted = AtomicBool::new(false);
    let first_up_at: StdMutex<Option<Instant>> = StdMutex::new(None);
    let first_down_at: StdMutex<Option<Instant>> = StdMutex::new(None);
    let (up_done, down_done) = {
        let upload = async {
            let mut total = 0u64;
            loop {
                // Leave seven bytes in the same 32 KiB lease for the frame
                // header. Full writes fit two TLS records without copying.
                match crate::RelayChunk::read_framed(&mut local_read, FrameHeader::WIRE_LEN).await {
                    Ok(None) => {
                        // AnyTLS `cmdFIN` is bidirectional stream close (NOT TCP half-close).
                        // Defer `cmdFIN` when the client half-closes before any response payload
                        // arrives so real AnyTLS servers (`mihomo`/`sing-box`) do not tear down
                        // the origin socket before the delayed response is delivered.
                        if saw_down_payload.load(Ordering::Acquire) {
                            let _ = remote_write.send_fin().await;
                        }
                        break;
                    }
                    Err(_) => {
                        let _ = remote_write.send_fin().await;
                        break;
                    }
                    Ok(Some(mut framed)) => {
                        let n = framed.len() - FrameHeader::WIRE_LEN;
                        let header = FrameHeader {
                            command: FrameCommand::Psh,
                            stream_id: remote_write.stream_id,
                            length: n as u16,
                        }
                        .encode();
                        framed.bytes_mut()[..FrameHeader::WIRE_LEN].copy_from_slice(&header);
                        if total == 0 {
                            *first_up_at
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                Some(Instant::now());
                        }
                        if remote_write.write_framed_payload(&framed, n).await.is_err() {
                            break;
                        }
                        total += n as u64;
                    }
                }
            }
            total
        };

        let download = async {
            let mut total = 0u64;
            loop {
                match remote_read.read_chunk().await {
                    Ok(Some(chunk)) => {
                        if !chunk.is_empty() {
                            saw_down_payload.store(true, Ordering::Release);
                        }
                        if total == 0 {
                            *first_down_at
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                Some(Instant::now());
                        }
                        if local_write.write_all(&chunk).await.is_err() {
                            break;
                        }
                        total += chunk.len() as u64;
                        on_received(chunk.len());
                        remote_read.recycle_chunk(chunk);
                        last_download_ms
                            .store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                    }
                    Ok(None) => {
                        let _ = local_write.shutdown().await;
                        break;
                    }
                    Err(_) => {
                        // No FIN: the caller resets the client instead.
                        upstream_aborted.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
            total
        };

        tokio::pin!(upload);
        tokio::pin!(download);
        let mut up_done = None;
        let mut down_done = None;

        tokio::select! {
            u = &mut upload => {
                up_done = Some(u);
                // The idle window starts at the half-close, not at the start of the relay.
                last_download_ms.fetch_max(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                loop {
                    let last = Duration::from_millis(last_download_ms.load(Ordering::Relaxed));
                    let idle = started.elapsed().saturating_sub(last);
                    let Some(left) = HALF_CLOSE_IDLE.checked_sub(idle).filter(|d| !d.is_zero()) else {
                        break;
                    };
                    if let Ok(d) = timeout(left, &mut download).await {
                        down_done = Some(d);
                        break;
                    }
                }
            }
            d = &mut download => {
                down_done = Some(d);
                if let Ok(u) = timeout(DRAIN_AFTER_FIN, &mut upload).await {
                    up_done = Some(u);
                }
            }
        }
        (up_done.unwrap_or(0), down_done.unwrap_or(0))
    };

    if !upstream_aborted.load(Ordering::Acquire)
        && !remote_write.local_fin_sent.load(Ordering::Acquire)
    {
        let _ = timeout(Duration::from_millis(100), remote_write.send_fin()).await;
    }
    drop(remote_write);
    let tcp_info = remote_read.finish_and_try_recycle();
    RelayOutcome {
        up: up_done,
        down: down_done,
        upstream_aborted: upstream_aborted.into_inner(),
        first_up_at: first_up_at
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        first_down_at: first_down_at
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        tcp_info,
    }
}

// ---------------------------------------------------------------------------
// WP2 Single-Task Owned Zero-Allocation Data Plane & WP3 Explicit Draining
// ---------------------------------------------------------------------------

/// Lifecycle state of an owned `AnyTLS` v2 session.
///
/// The explicit [`Self::Draining`] state is entered immediately when local `FIN` is sent so
/// WP3 can hand half-closed sessions off to background drain-to-warm-pool reclamation without
/// refactoring the relay loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnyTlsSessionState {
    /// Actively carrying bidirectional traffic on `stream_id`.
    Active { stream_id: u32 },
    /// Local `FIN` has been sent for `drained_stream_id`; awaiting peer `FIN` before `WarmIdle`.
    Draining {
        drained_stream_id: u32,
        since: Instant,
    },
    /// Cleanly idle at a frame boundary and eligible for 0-RTT reuse.
    WarmIdle,
    /// Aborted, alerted, EOF'd, or desynchronized; must not be recycled.
    Dead,
}

/// Classification of one decoded frame header while an `AnyTLS` session is in `Draining` state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainingFrameAction {
    /// Late payload/ack belonging to `drained_stream_id`; discard payload safely.
    DiscardLateStreamFrame,
    /// Peer `FIN` arrived for `drained_stream_id`; session is clean and ready for `WarmIdle`.
    PeerFinComplete,
    /// Server heartbeat request requiring an immediate `HeartResponse` with the echoed ID.
    SendPong(u32),
    /// Benign or session-wide control frame (`ServerSettings`, `UpdatePaddingScheme`, `Waste`, `Unknown`).
    HandleControl,
    /// Fatal `Alert` or protocol error; transition session to `Dead`.
    AbortDead,
}

/// Owned `AnyTLS` session handed off in explicit `Draining` state (reserved for WP3 warm-pool
/// background draining). Discards late frames for `drained_stream_id` while answering control
/// frames until peer `FIN` arrives.
pub struct DrainingAnyTlsSession<S = AnyTlsTransport> {
    pub stream: S,
    pub drained_stream_id: u32,
    pub since: Instant,
    pub server_settings: ServerSettings,
    pub padding_scheme: Arc<PaddingScheme>,
    pub padding_state: PaddingSessionState,
    pub rx_carry: Vec<u8>,
    pub node_name: String,
    pub pool: Option<Arc<AnyTlsSessionPool>>,
    pub peer_ip: Option<IpAddr>,
}

impl<S> std::fmt::Debug for DrainingAnyTlsSession<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DrainingAnyTlsSession")
            .field("drained_stream_id", &self.drained_stream_id)
            .field("node_name", &self.node_name)
            .field("server_settings", &self.server_settings)
            .finish_non_exhaustive()
    }
}

impl<S> DrainingAnyTlsSession<S> {
    /// Classifies an incoming frame header while draining `self.drained_stream_id`.
    #[must_use]
    pub const fn classify_frame(&self, header: FrameHeader) -> DrainingFrameAction {
        match header.command {
            FrameCommand::Fin if header.stream_id == self.drained_stream_id => {
                DrainingFrameAction::PeerFinComplete
            }
            FrameCommand::Psh | FrameCommand::SynAck
                if header.stream_id == self.drained_stream_id =>
            {
                DrainingFrameAction::DiscardLateStreamFrame
            }
            FrameCommand::HeartRequest => DrainingFrameAction::SendPong(header.stream_id),
            FrameCommand::Alert => DrainingFrameAction::AbortDead,
            FrameCommand::Waste
            | FrameCommand::Settings
            | FrameCommand::UpdatePaddingScheme
            | FrameCommand::HeartResponse
            | FrameCommand::ServerSettings
            | FrameCommand::Unknown(_)
            | FrameCommand::Syn
            | FrameCommand::Psh
            | FrameCommand::SynAck
            | FrameCommand::Fin => DrainingFrameAction::HandleControl,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> DrainingAnyTlsSession<S> {
    /// Drains late frames for `drained_stream_id` until peer `FIN` arrives or `max_wait` elapses.
    /// Answers `HeartRequest`, parses `ServerSettings` / `UpdatePaddingScheme`, and ignores unknown
    /// commands. Returns `true` when peer `FIN` completed cleanly at a frame boundary.
    #[allow(clippy::too_many_lines)]
    pub async fn drain_until_peer_fin(&mut self, max_wait: Duration) -> bool {
        let fut = async {
            let mut buf = PooledBuf::take();
            let mut filled = self.rx_carry.len().min(LOCAL_BUF_SIZE);
            if filled > 0 {
                buf[..filled].copy_from_slice(&self.rx_carry[..filled]);
                self.rx_carry.drain(..filled);
            }
            let mut pos = 0usize;
            let mut hdr_buf = [0u8; FrameHeader::WIRE_LEN];
            let mut hdr_filled = 0usize;
            let mut active_hdr: Option<FrameHeader> = None;
            let mut payload_rem = 0usize;
            let mut ctrl_buf = [0u8; 1024];
            let mut ctrl_filled = 0usize;
            let mut ctrl_trunc = false;

            loop {
                while pos < filled {
                    if active_hdr.is_none() {
                        let need = FrameHeader::WIRE_LEN - hdr_filled;
                        let take = need.min(filled - pos);
                        hdr_buf[hdr_filled..hdr_filled + take]
                            .copy_from_slice(&buf[pos..pos + take]);
                        hdr_filled += take;
                        pos += take;
                        if hdr_filled < FrameHeader::WIRE_LEN {
                            break;
                        }
                        hdr_filled = 0;
                        let header = FrameHeader::decode_infallible(hdr_buf);
                        match self.classify_frame(header) {
                            DrainingFrameAction::PeerFinComplete => {
                                if pos < filled {
                                    self.rx_carry.extend_from_slice(&buf[pos..filled]);
                                }
                                return true;
                            }
                            DrainingFrameAction::AbortDead => return false,
                            DrainingFrameAction::SendPong(ping_id) => {
                                let pong = FrameHeader {
                                    command: FrameCommand::HeartResponse,
                                    stream_id: ping_id,
                                    length: 0,
                                }
                                .encode();
                                if self.stream.write_all(&pong).await.is_err()
                                    || self.stream.flush().await.is_err()
                                {
                                    return false;
                                }
                            }
                            DrainingFrameAction::DiscardLateStreamFrame
                            | DrainingFrameAction::HandleControl => {
                                if matches!(header.command, FrameCommand::Unknown(_)) {
                                    DP_UNKNOWN_CMDS.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        if header.length > 0 {
                            active_hdr = Some(header);
                            payload_rem = usize::from(header.length);
                            ctrl_filled = 0;
                            ctrl_trunc = false;
                        }
                    } else {
                        let take = payload_rem.min(filled - pos);
                        if let Some(h) = active_hdr
                            && matches!(
                                h.command,
                                FrameCommand::ServerSettings | FrameCommand::UpdatePaddingScheme
                            )
                        {
                            let room = ctrl_buf.len().saturating_sub(ctrl_filled);
                            let copy_n = take.min(room);
                            ctrl_buf[ctrl_filled..ctrl_filled + copy_n]
                                .copy_from_slice(&buf[pos..pos + copy_n]);
                            ctrl_filled += copy_n;
                            if copy_n < take {
                                ctrl_trunc = true;
                            }
                        }
                        pos += take;
                        payload_rem -= take;
                        if payload_rem == 0
                            && let Some(h) = active_hdr.take()
                            && !ctrl_trunc
                        {
                            apply_control_frame(
                                h.command,
                                &ctrl_buf[..ctrl_filled],
                                &mut self.server_settings,
                                &mut self.padding_scheme,
                                &mut self.padding_state,
                                &self.node_name,
                                self.pool.as_deref(),
                            );
                        }
                    }
                }
                pos = 0;
                if !self.rx_carry.is_empty() {
                    let take = self.rx_carry.len().min(LOCAL_BUF_SIZE);
                    buf[..take].copy_from_slice(&self.rx_carry[..take]);
                    self.rx_carry.drain(..take);
                    filled = take;
                    continue;
                }
                match self.stream.read(&mut buf[..]).await {
                    Ok(0) | Err(_) => return false,
                    Ok(n) => filled = n,
                }
            }
        };
        timeout(max_wait, fut).await.unwrap_or(false)
    }
}

struct ActiveSessionGuard {
    pool: Arc<AnyTlsSessionPool>,
    node_name: String,
}

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        {
            let mut map = self
                .pool
                .active_counts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cnt) = map.get_mut(&self.node_name) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    map.remove(&self.node_name);
                }
            }
        }
        // Start the idle countdown from when the last active proxy flow finished (not when a
        // long-lived stream opened), so finishing a 2-minute stream doesn't appear immediately idle.
        self.pool
            .activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last_flow_at = Some(Instant::now());
    }
}

/// Exclusively owned single-task `AnyTLS` v2 session eliminating `tokio::io::split`, `BiLock`,
/// `AsyncMutex`, and `BufReader` from the hot data path.
#[allow(clippy::struct_excessive_bools)]
pub struct AnyTlsSession<S = AnyTlsTransport> {
    stream: S,
    stream_id: u32,
    state: AnyTlsSessionState,
    from_pool: bool,
    saw_any_server_event: bool,
    /// `true` ONLY after real `FrameCommand::Psh` response payload bytes have been received
    /// (NEVER set by `SynAck`, `ServerSettings`, `HeartRequest`, or other control frames).
    saw_payload_rx: bool,
    /// Snapshot of `(down_bytes > 0 || saw_payload_rx)` at the instant the client sent `FIN`.
    /// Fast half-close (`80 ms`) is ONLY permitted when the client already received payload
    /// BEFORE closing its write half; clients that half-close right after sending a request
    /// (`nc -N`, HTTP/1.0, IoT/RPC) always preserve full `HALF_CLOSE_IDLE` (30 s).
    fin_sent_after_payload_rx: bool,
    /// `true` when the client cleanly half-closed its write side (`shutdown(SHUT_WR)`) BEFORE any
    /// origin payload arrived. Because `AnyTLS` `cmdFIN` tears down the entire bidirectional stream
    /// on real servers (`mihomo`/`sing-box`), we defer `cmdFIN` until the server finishes responding.
    client_half_closed_early: bool,
    local_fin_sent: bool,
    remote_fin_seen: bool,
    allow_fast_half_close: bool,
    client_aborted_write: bool,
    draining_budget_exceeded: bool,
    idle_duration: Duration,
    peer_srtt: Option<Duration>,
    draining_prev: Option<DrainingStreamGuard>,
    server_settings: ServerSettings,
    padding_scheme: Arc<PaddingScheme>,
    padding_state: PaddingSessionState,
    rx_carry: Vec<u8>,
    rx_carry_pos: usize,
    pending_client_data: Vec<u8>,
    pending_client_pos: usize,
    node_name: String,
    pool: Option<Arc<AnyTlsSessionPool>>,
    active_guard: Option<ActiveSessionGuard>,
    /// WP6 per-stream start time for `>= 2 s` `CS4 -> CS1` bulk demotion.
    flow_started: Instant,
    /// WP6 cumulative payload bytes transferred by this logical stream for `> 1 MiB` demotion.
    dscp_bytes: u64,
    /// WP6 latch so `setsockopt(IP_TOS=CS1)` fires at most once per logical stream.
    bulk_dscp_demoted: bool,
    /// Keeps interactive AI streams in CAKE `CS4` past the 2-second time threshold
    /// while still demoting genuine `> 1 MiB` bulk transfers to `CS1`.
    interactive_ai: bool,
    /// Remote entry IP of the underlying tunnel TCP socket (for per-IP retransmission demotion).
    peer_ip: Option<IpAddr>,
    /// Baseline `tcpi_total_retrans` recorded when this logical stream started or was checked out.
    retrans_start: u32,
}

impl<S> std::fmt::Debug for AnyTlsSession<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsSession")
            .field("stream_id", &self.stream_id)
            .field("state", &self.state)
            .field("from_pool", &self.from_pool)
            .field("server_settings", &self.server_settings)
            .finish_non_exhaustive()
    }
}

impl<S> AnyTlsSession<S> {
    /// Creates an owned session over an arbitrary transport (for unit/integration/zero-alloc tests).
    #[must_use]
    pub fn new_for_test(
        stream: S,
        stream_id: u32,
        padding_scheme: Arc<PaddingScheme>,
        padding_active: bool,
    ) -> Self {
        let padding_state = if padding_active {
            PaddingSessionState::new(&padding_scheme)
        } else {
            PaddingSessionState::completed()
        };
        Self {
            stream,
            stream_id,
            state: AnyTlsSessionState::Active { stream_id },
            from_pool: false,
            saw_any_server_event: false,
            saw_payload_rx: false,
            fin_sent_after_payload_rx: false,
            client_half_closed_early: false,
            local_fin_sent: false,
            remote_fin_seen: false,
            allow_fast_half_close: false,
            client_aborted_write: false,
            draining_budget_exceeded: false,
            idle_duration: Duration::ZERO,
            peer_srtt: None,
            draining_prev: None,
            server_settings: ServerSettings::default(),
            padding_scheme,
            padding_state,
            rx_carry: Vec::new(),
            rx_carry_pos: 0,
            pending_client_data: Vec::new(),
            pending_client_pos: 0,
            node_name: "test".to_owned(),
            pool: None,
            active_guard: None,
            flow_started: Instant::now(),
            dscp_bytes: 0,
            bulk_dscp_demoted: false,
            interactive_ai: false,
            peer_ip: None,
            retrans_start: 0,
        }
    }

    /// Marks this logical stream as interactive AI traffic, preventing 2-second time-only `CS1` demotion.
    pub const fn set_interactive_ai(&mut self, interactive_ai: bool) {
        self.interactive_ai = interactive_ai;
    }

    /// Overrides the logical stream start instant (used by WP6 duration-demotion unit tests).
    pub fn set_flow_started_for_test(&mut self, started: Instant) {
        self.flow_started = started;
    }

    /// Overrides transport metadata (`node_name`, `peer_ip`, `retrans_start`, `pool`) for unit tests.
    pub fn set_transport_context_for_test(
        &mut self,
        node_name: String,
        peer_ip: Option<IpAddr>,
        retrans_start: u32,
        pool: Option<Arc<AnyTlsSessionPool>>,
    ) {
        self.node_name = node_name;
        self.peer_ip = peer_ip;
        self.retrans_start = retrans_start;
        self.pool = pool;
    }

    /// Returns whether this stream has already been demoted from `CS4` to `CS1` under WP6.
    #[must_use]
    pub const fn bulk_dscp_demoted(&self) -> bool {
        self.bulk_dscp_demoted
    }

    /// Alias for [`Self::bulk_dscp_demoted`] indicating whether this stream triggered WP6 Bulk demotion.
    #[must_use]
    pub const fn demoted_to_bulk(&self) -> bool {
        self.bulk_dscp_demoted
    }

    /// Remote entry IP of the underlying tunnel TCP connection, if known.
    #[must_use]
    pub const fn peer_ip(&self) -> Option<IpAddr> {
        self.peer_ip
    }

    /// Baseline `tcpi_total_retrans` recorded at stream start / warm-pool checkout.
    #[must_use]
    pub const fn retrans_start(&self) -> u32 {
        self.retrans_start
    }

    #[must_use]
    pub const fn state(&self) -> AnyTlsSessionState {
        self.state
    }

    #[must_use]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }

    #[must_use]
    pub const fn is_from_pool(&self) -> bool {
        self.from_pool
    }

    /// How long this session sat idle in the warm pool before checkout (`Duration::ZERO` if cold).
    #[must_use]
    pub const fn idle_duration(&self) -> Duration {
        self.idle_duration
    }

    /// Returns the WP3 concurrent cold-hedge delay if this pooled session was idle for > 8 s
    /// and WP3 warm-pool mode is enabled; returns `None` for fresh sessions or legacy mode.
    #[must_use]
    pub fn wp3_stale_hedge_delay(&self) -> Option<Duration> {
        let wp3_on = self
            .pool
            .as_deref()
            .is_some_and(AnyTlsSessionPool::is_wp3_enabled);
        if !wp3_on || !self.from_pool || self.idle_duration <= STALE_IDLE_THRESHOLD {
            return None;
        }
        let srtt = self.peer_srtt.or_else(|| {
            self.pool
                .as_deref()
                .and_then(|p| p.node_srtt(&self.node_name))
        });
        Some(stale_hedge_delay(srtt))
    }

    #[must_use]
    pub const fn saw_server_response(&self) -> bool {
        self.saw_any_server_event
    }

    #[must_use]
    pub const fn server_settings(&self) -> ServerSettings {
        self.server_settings
    }

    #[must_use]
    pub fn padding_scheme(&self) -> &Arc<PaddingScheme> {
        &self.padding_scheme
    }

    #[must_use]
    pub const fn client_aborted_write(&self) -> bool {
        self.client_aborted_write
    }

    #[must_use]
    pub const fn draining_prev(&self) -> Option<DrainingStreamGuard> {
        self.draining_prev
    }

    pub fn set_draining_prev_for_test(&mut self, guard: DrainingStreamGuard) {
        self.draining_prev = Some(guard);
    }

    pub fn set_allow_fast_half_close_for_test(&mut self, allow: bool) {
        self.allow_fast_half_close = allow;
    }

    pub fn set_pooled_idle_for_test(&mut self, idle: Duration, srtt: Option<Duration>) {
        self.from_pool = true;
        self.idle_duration = idle;
        self.peer_srtt = srtt;
    }

    #[inline]
    fn enter_draining(&mut self, since: Instant) {
        if matches!(self.state, AnyTlsSessionState::Active { .. }) {
            self.state = AnyTlsSessionState::Draining {
                drained_stream_id: self.stream_id,
                since,
            };
        }
    }

    /// Hands off a session that has already entered explicit [`AnyTlsSessionState::Draining`]
    /// (local `FIN` sent, peer `FIN` not yet observed) to WP3 background drain-to-warm-pool.
    #[must_use]
    pub fn into_draining_handoff(self) -> Option<DrainingAnyTlsSession<S>> {
        let AnyTlsSessionState::Draining {
            drained_stream_id,
            since,
        } = self.state
        else {
            return None;
        };
        if self.remote_fin_seen {
            return None;
        }
        let rx_carry = if self.rx_carry_pos < self.rx_carry.len() {
            self.rx_carry[self.rx_carry_pos..].to_vec()
        } else {
            Vec::new()
        };
        Some(DrainingAnyTlsSession {
            stream: self.stream,
            drained_stream_id,
            since,
            server_settings: self.server_settings,
            padding_scheme: self.padding_scheme,
            padding_state: self.padding_state,
            rx_carry,
            node_name: self.node_name,
            pool: self.pool,
            peer_ip: self.peer_ip,
        })
    }
}

impl<S: SocketTosControl> AnyTlsSession<S> {
    /// Resets per-stream WP6 DSCP state back to `CS4` (interactive) and refreshes the baseline
    /// retransmission counter when reusing a warm pooled session for a new logical stream.
    pub fn reset_for_reused_stream(
        &mut self,
        next_stream_id: u32,
        early_data_len: u64,
        retrans_start: u32,
    ) -> bool {
        self.stream_id = next_stream_id;
        self.state = AnyTlsSessionState::Active {
            stream_id: next_stream_id,
        };
        self.flow_started = Instant::now();
        self.dscp_bytes = early_data_len;
        self.bulk_dscp_demoted = false;
        self.interactive_ai = false;
        self.retrans_start = retrans_start;
        self.stream.set_socket_tos(crate::TOS_CS4)
    }

    #[inline]
    pub(crate) fn maybe_demote_bulk_dscp(&mut self, added_bytes: u64) {
        self.dscp_bytes = self.dscp_bytes.saturating_add(added_bytes);
        let time_demote =
            !self.interactive_ai && self.flow_started.elapsed() >= WP6_BULK_DURATION_THRESHOLD;
        if !self.bulk_dscp_demoted && (self.dscp_bytes > WP6_BULK_BYTES_THRESHOLD || time_demote) {
            self.bulk_dscp_demoted = true;
            let _ = self.stream.set_socket_tos(crate::TOS_CS1);
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AnyTlsSession<S> {
    /// Writes application payload framed in `ALIGNED_UPLINK_CHUNK` (`32761`-byte) `PSH` frames
    /// directly onto the owned stream (coalescing small header + payload into one record).
    pub async fn write_payload_owned(&mut self, data: &[u8]) -> Result<(), RuntimeError>
    where
        S: SocketTosControl,
    {
        if data.is_empty() {
            return Ok(());
        }
        self.maybe_demote_bulk_dscp(data.len() as u64);
        let mut buf = PooledBuf::take();
        for chunk in data.chunks(ALIGNED_UPLINK_CHUNK) {
            let hdr = FrameHeader {
                command: FrameCommand::Psh,
                stream_id: self.stream_id,
                length: chunk.len() as u16,
            }
            .encode();
            buf[..FrameHeader::WIRE_LEN].copy_from_slice(&hdr);
            buf[FrameHeader::WIRE_LEN..FrameHeader::WIRE_LEN + chunk.len()].copy_from_slice(chunk);
            let mut stops = [0usize; 18];
            let stop_count = build_uplink_tx_stops(
                &mut buf,
                FrameHeader::WIRE_LEN + chunk.len(),
                &self.padding_scheme,
                &mut self.padding_state,
                &mut stops,
            );
            let mut prev = 0usize;
            let mut recs = 0u64;
            for &stop_end in &stops[..stop_count] {
                if stop_end > prev {
                    self.stream.write_all(&buf[prev..stop_end]).await?;
                    self.stream.flush().await?;
                    recs = recs.saturating_add(tls_records_for_write(stop_end - prev));
                    prev = stop_end;
                }
            }
            DP_UPLINK_FRAMES.fetch_add(1, Ordering::Relaxed);
            DP_UPLINK_BYTES.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            DP_UPLINK_TLS_RECORDS.fetch_add(recs, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Sends a logical `AnyTLS` `FIN` frame and transitions to [`AnyTlsSessionState::Draining`].
    /// Marks the session [`AnyTlsSessionState::Dead`] if writing or flushing fails so a half-written
    /// or timed-out TLS record is NEVER recycled back into the warm pool.
    pub async fn send_fin_owned(&mut self) -> Result<(), RuntimeError> {
        if self.local_fin_sent {
            return Ok(());
        }
        let fin = FrameHeader {
            command: FrameCommand::Fin,
            stream_id: self.stream_id,
            length: 0,
        }
        .encode();
        if let Err(err) = self.stream.write_all(&fin).await {
            self.state = AnyTlsSessionState::Dead;
            return Err(err.into());
        }
        if let Err(err) = self.stream.flush().await {
            self.state = AnyTlsSessionState::Dead;
            return Err(err.into());
        }
        self.local_fin_sent = true;
        self.enter_draining(Instant::now());
        Ok(())
    }
}

impl AnyTlsSession<AnyTlsTransport> {
    /// Converts this owned session into the legacy `(AnyTlsReader, AnyTlsWriter)` split pair
    /// (used by packet-plane TUN channel bridge while keeping `padding-md5` / `ServerSettings`).
    #[must_use]
    pub fn into_split_legacy(self) -> (AnyTlsReader, AnyTlsWriter) {
        let (read_half, write_half) = tokio::io::split(self.stream);
        let writer = AnyTlsWriter {
            stream_id: self.stream_id,
            inner: Arc::new(Mutex::new(write_half)),
            local_fin_sent: Arc::new(AtomicBool::new(self.local_fin_sent)),
            flags: Arc::default(),
        };
        let mut carry = std::io::Cursor::new(self.rx_carry);
        carry.set_position(self.rx_carry_pos as u64);
        let reader = AnyTlsReader {
            stream_id: self.stream_id,
            reader: BufReader::with_capacity(ANYTLS_READ_BUF_CAP, read_half),
            writer: writer.clone(),
            pending: self.pending_client_data,
            pending_pos: self.pending_client_pos,
            frame: Box::new(FrameReadState {
                carry,
                previous: self.draining_prev,
                server_settings: self.server_settings,
                _active_guard: self.active_guard,
                ..FrameReadState::default()
            }),
            remote_fin_seen: self.remote_fin_seen,
            saw_any_server_event: self.saw_any_server_event,
            from_pool: self.from_pool,
            node_name: self.node_name,
            pool: self.pool,
            peer_ip: self.peer_ip,
            retrans_start: self.retrans_start,
            transferred_bytes: self.dscp_bytes,
        };
        (reader, writer)
    }

    /// Reads kernel `TCP_INFO` from the underlying tunnel socket and returns the warm TLS session
    /// back to the pool:
    /// - Transport `QoS` closed-loop: computes `delta_retrans = tcpi_total_retrans - retrans_start`,
    ///   evicts degraded sessions instead of recycling, triggers `demote_ip` on severe/repeated
    ///   retransmissions, and notifies `SmartRouteEngine`.
    /// - WP3 enabled: recycles clean `WarmIdle` and clean client-FIN `Draining` sessions into the
    ///   background-monitored pool (with `DrainingStreamGuard`), and routes mid-download client
    ///   aborts (`client_aborted_write`) through a bounded `<= 64 KiB / <= 2 s` drain-before-reuse
    ///   so residual download traffic can never clog subsequent requests.
    /// - Legacy mode (`tide_warm_pool = false`): only recycles mutual-FIN `WarmIdle` sessions.
    pub fn finish_and_try_recycle(self) -> Option<crate::TcpInfoSnapshot> {
        let tcp_info = crate::read_tcp_info(self.stream.get_ref().0.get_ref());
        self.finish_and_try_recycle_with_info(tcp_info)
    }

    /// Core recycle/eviction decision parameterized by `tcp_info` (enables deterministic unit
    /// tests on all platforms including macOS without mutating global `TCP_INFO` hooks).
    #[allow(clippy::too_many_lines)]
    pub fn finish_and_try_recycle_with_info(
        self,
        tcp_info: Option<crate::TcpInfoSnapshot>,
    ) -> Option<crate::TcpInfoSnapshot> {
        let Some(pool) = self.pool.clone() else {
            return tcp_info;
        };
        if self.stream.get_ref().0.pool_generation != pool.generation() {
            return tcp_info;
        }
        let peer_ip = self.peer_ip.or_else(|| {
            self.stream
                .get_ref()
                .0
                .get_ref()
                .peer_addr()
                .ok()
                .map(|a| a.ip())
        });
        if let Some(info) = tcp_info {
            if info.tcpi_rtt > 0 {
                pool.record_node_srtt(
                    &self.node_name,
                    Duration::from_micros(u64::from(info.tcpi_rtt)),
                );
            }
            let delta_retrans = info.tcpi_total_retrans.saturating_sub(self.retrans_start);
            if pool.record_stream_retrans(
                &self.node_name,
                peer_ip,
                delta_retrans,
                self.bulk_dscp_demoted,
                self.dscp_bytes,
            ) {
                // Evict degraded TCP connection instead of polluting the warm pool with a
                // collapsed congestion window.
                return tcp_info;
            }
        }

        if pool.is_wp3_enabled() {
            if self.draining_budget_exceeded || self.stream_id >= u32::MAX - 1 {
                return tcp_info;
            }
            let rx_carry = if self.rx_carry_pos < self.rx_carry.len() {
                self.rx_carry[self.rx_carry_pos..].to_vec()
            } else {
                Vec::new()
            };
            // Client aborted mid-transfer while server may still be streaming: NEVER put straight
            // into the reusable warm pool; run bounded background drain (<= 64 KiB / <= 2 s).
            if self.client_aborted_write && self.local_fin_sent && !self.remote_fin_seen {
                let since = match self.state {
                    AnyTlsSessionState::Draining { since, .. } => since,
                    _ => Instant::now(),
                };
                pool.spawn_aborted_drain(DrainingAnyTlsSession {
                    stream: self.stream,
                    drained_stream_id: self.stream_id,
                    since,
                    server_settings: self.server_settings,
                    padding_scheme: self.padding_scheme,
                    padding_state: self.padding_state,
                    rx_carry,
                    node_name: self.node_name,
                    pool: Some(Arc::clone(&pool)),
                    peer_ip,
                });
                return tcp_info;
            }
            // Clean mutual FIN -> immediately ready warm session.
            if self.state == AnyTlsSessionState::WarmIdle
                && self.remote_fin_seen
                && self.local_fin_sent
                && self.pending_client_pos == self.pending_client_data.len()
            {
                pool.put_wp3(
                    &self.node_name,
                    IdleAnyTlsSession {
                        tls_stream: self.stream,
                        next_stream_id: self.stream_id + 1,
                        last_used: Instant::now(),
                        last_used_wall: SystemTime::now(),
                        server_settings: self.server_settings,
                        padding_scheme: self.padding_scheme,
                        padding_state: self.padding_state,
                        peer_ip,
                    },
                    None,
                    rx_carry,
                    false,
                );
                return tcp_info;
            }
            // Clean client FIN (server silent after response; e.g. anytls-go / mihomo doesn't echo
            // FIN back): hand back to pool in explicit Draining with 64 KiB / 2s guard!
            if let AnyTlsSessionState::Draining {
                drained_stream_id,
                since,
            } = self.state
                && self.local_fin_sent
                && !self.remote_fin_seen
                && !self.client_aborted_write
            {
                pool.put_wp3(
                    &self.node_name,
                    IdleAnyTlsSession {
                        tls_stream: self.stream,
                        next_stream_id: self.stream_id + 1,
                        last_used: Instant::now(),
                        last_used_wall: SystemTime::now(),
                        server_settings: self.server_settings,
                        padding_scheme: self.padding_scheme,
                        padding_state: self.padding_state,
                        peer_ip,
                    },
                    Some(DrainingStreamGuard::new(drained_stream_id, since)),
                    rx_carry,
                    false,
                );
            }
            return tcp_info;
        }

        let can_recycle = self.state == AnyTlsSessionState::WarmIdle
            && self.remote_fin_seen
            && self.local_fin_sent
            && self.rx_carry_pos == self.rx_carry.len()
            && self.pending_client_pos == self.pending_client_data.len()
            && self.stream_id < u32::MAX - 1;
        if can_recycle && is_idle_tcp_alive(self.stream.get_ref().0.get_ref()) {
            pool.put(
                &self.node_name,
                IdleAnyTlsSession {
                    tls_stream: self.stream,
                    next_stream_id: self.stream_id + 1,
                    last_used: Instant::now(),
                    last_used_wall: SystemTime::now(),
                    server_settings: self.server_settings,
                    padding_scheme: self.padding_scheme,
                    padding_state: self.padding_state,
                    peer_ip,
                },
                false,
            );
        }
        tcp_info
    }

    pub fn try_recycle(self) {
        let _ = self.finish_and_try_recycle();
    }
}

/// Attempts to open a 0-RTT owned `AnyTLS` v2 stream on a warm pooled session (no `split`).
#[allow(clippy::too_many_lines)]
pub async fn try_open_anytls_owned_pooled_traced(
    node_name: &str,
    target: &SocksTarget,
    early_data: &[u8],
    pool: &Arc<AnyTlsSessionPool>,
) -> Option<(AnyTlsSession<AnyTlsTransport>, AnyTlsDialTimings)> {
    open_pooled_session(
        node_name,
        target,
        PooledOpening::Client(early_data),
        pool,
        ALIGNED_UPLINK_CHUNK,
    )
    .await
}

fn encode_pooled_open(
    wire: &mut Vec<u8>,
    sid: u32,
    target: &SocksTarget,
    early_data: &[u8],
    chunk_size: usize,
) {
    wire.clear();
    wire.reserve(
        target.wire_len()
            + early_data.len()
            + (2 + early_data.len().div_ceil(chunk_size)) * FrameHeader::WIRE_LEN,
    );
    encode_open_stream(sid, target, wire);
    for chunk in early_data.chunks(chunk_size) {
        encode_frame(FrameCommand::Psh, sid, chunk, wire);
    }
}

// The internal method offer has a fixed wire value. All caller data
// still passes the same strict ClientHello-only check.
enum PooledOpening<'a> {
    Client(&'a [u8]),
    Socks5Offer,
}

impl<'a> PooledOpening<'a> {
    fn replayable_bytes(self) -> Option<&'a [u8]> {
        match self {
            Self::Client(bytes) => {
                lave_core::sniff::is_strictly_replayable_tls_client_hello(bytes).then_some(bytes)
            }
            Self::Socks5Offer => Some(SOCKS5_OFFER),
        }
    }
}

// Both the split and owned relays must check the same pool that prewarm
// fills. Never allocate a wire buffer or resolve a node on an empty checkout.
async fn open_pooled_session(
    node_name: &str,
    target: &SocksTarget,
    opening: PooledOpening<'_>,
    pool: &Arc<AnyTlsSessionPool>,
    chunk_size: usize,
) -> Option<(AnyTlsSession<AnyTlsTransport>, AnyTlsDialTimings)> {
    let early_data = opening.replayable_bytes()?;
    let monitored = pool.is_wp3_enabled();
    let now = tokio::time::Instant::now();
    let checkout_deadline = now + WP3_CHECKOUT_TIMEOUT;
    let write_deadline = now + Duration::from_secs(2);
    let mut wire = Vec::new();
    loop {
        // Stale sessions share one checkout budget and one write budget.
        let mut checked = if monitored {
            pool.take_wp3_until(node_name, checkout_deadline).await?
        } else {
            pool.take(node_name)?.into()
        };
        let session_acquired_at = Instant::now();
        // WP6: fresh stream on a reused warm tunnel always starts in CS4 (interactive).
        let _ = crate::apply_tunnel_socket_tos(
            checked.tls_stream.get_ref().0.get_ref(),
            crate::TOS_CS4,
        );
        encode_pooled_open(
            &mut wire,
            checked.next_stream_id,
            target,
            early_data,
            chunk_size,
        );
        let write_ok = tokio::time::timeout_at(write_deadline, async {
            checked.tls_stream.write_all(&wire).await.is_ok()
                && checked.tls_stream.flush().await.is_ok()
        })
        .await
        .unwrap_or(false);
        if write_ok {
            let stream_open_sent_at = Instant::now();
            pool.record_hit();
            let tcp_ref = checked.tls_stream.get_ref().0.get_ref();
            let retrans_start = crate::read_tcp_info(tcp_ref).map_or(0, |i| i.tcpi_total_retrans);
            let peer_ip = checked
                .peer_ip
                .or_else(|| tcp_ref.peer_addr().ok().map(|a| a.ip()));
            let sid = checked.next_stream_id;
            let session = AnyTlsSession {
                stream: checked.tls_stream,
                stream_id: sid,
                state: AnyTlsSessionState::Active { stream_id: sid },
                from_pool: true,
                saw_any_server_event: false,
                saw_payload_rx: false,
                fin_sent_after_payload_rx: false,
                client_half_closed_early: false,
                local_fin_sent: false,
                remote_fin_seen: false,
                allow_fast_half_close: monitored,
                client_aborted_write: false,
                draining_budget_exceeded: false,
                idle_duration: checked.idle_duration,
                peer_srtt: checked.last_rtt.or_else(|| {
                    if monitored {
                        pool.node_srtt(node_name)
                    } else {
                        None
                    }
                }),
                draining_prev: checked.draining,
                server_settings: checked.server_settings,
                padding_scheme: checked.padding_scheme,
                padding_state: checked.padding_state,
                rx_carry: checked.rx_carry,
                rx_carry_pos: 0,
                pending_client_data: Vec::new(),
                pending_client_pos: 0,
                node_name: node_name.to_owned(),
                pool: Some(Arc::clone(pool)),
                active_guard: Some(pool.track_active_session(node_name)),
                flow_started: stream_open_sent_at,
                dscp_bytes: early_data.len() as u64,
                bulk_dscp_demoted: false,
                interactive_ai: false,
                peer_ip,
                retrans_start,
            };
            return Some((
                session,
                AnyTlsDialTimings {
                    session_acquired_at,
                    tcp_connected_at: None,
                    tls_done_at: None,
                    stream_open_sent_at,
                },
            ));
        }
        if monitored {
            pool.record_node_server_disconnect(node_name);
        }
        if tokio::time::Instant::now() >= write_deadline {
            return None;
        }
    }
}

/// Cold-dials an owned `AnyTLS` v2 stream with Happy-Eyeballs TCP + pinned TLS + coalesced
/// `auth + padding(pkt 0) + Settings(v=2, padding-md5) + SYN + PSH(target) [+ PSH(early_data)]`.
pub async fn open_anytls_owned_cold_traced(
    node: &AnyTlsNodeConfig,
    addresses: &[IpAddr],
    target: &SocksTarget,
    early_data: &[u8],
    pool: Option<&Arc<AnyTlsSessionPool>>,
) -> Result<(AnyTlsSession<AnyTlsTransport>, AnyTlsDialTimings), RuntimeError> {
    open_anytls_owned_candidates(node, addresses.into(), target, early_data, pool).await
}

pub(crate) async fn open_anytls_owned_candidates(
    node: &AnyTlsNodeConfig,
    addresses: Candidates<'_>,
    target: &SocksTarget,
    early_data: &[u8],
    pool: Option<&Arc<AnyTlsSessionPool>>,
) -> Result<(AnyTlsSession<AnyTlsTransport>, AnyTlsDialTimings), RuntimeError> {
    if let Some(p) = pool {
        p.record_live_handshake();
    }
    let (mut tls_stream, selected_ip, tcp_connected_at, tls_done_at) = connect_anytls_candidates(
        node,
        addresses,
        CONNECT_DEADLINE,
        HAPPY_EYEBALLS_STAGGER,
        6,
        pool.map(Arc::as_ref),
    )
    .await?;
    let retrans_start =
        crate::read_tcp_info(tls_stream.get_ref().0.get_ref()).map_or(0, |i| i.tcpi_total_retrans);
    let scheme = pool.map_or_else(
        || Arc::clone(&DEFAULT_SCHEME),
        |p| p.padding_scheme_for(&node.name),
    );
    let mut open_wire = Vec::new();
    encode_session_open_with_scheme(
        &node.password,
        1,
        target,
        early_data,
        &scheme,
        &mut open_wire,
    );
    timeout(CONNECT_DEADLINE, async {
        tls_stream.write_all(&open_wire).await?;
        tls_stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| RuntimeError::Timeout)??;
    let stream_open_sent_at = Instant::now();

    let padding_state = PaddingSessionState::new(&scheme);
    let allow_fast_half_close = pool.is_some_and(|p| p.is_wp3_enabled());
    let session = AnyTlsSession {
        stream: tls_stream,
        stream_id: 1,
        state: AnyTlsSessionState::Active { stream_id: 1 },
        from_pool: false,
        saw_any_server_event: false,
        saw_payload_rx: false,
        fin_sent_after_payload_rx: false,
        client_half_closed_early: false,
        local_fin_sent: false,
        remote_fin_seen: false,
        allow_fast_half_close,
        client_aborted_write: false,
        draining_budget_exceeded: false,
        idle_duration: Duration::ZERO,
        peer_srtt: pool.and_then(|p| p.node_srtt(&node.name)),
        draining_prev: None,
        server_settings: ServerSettings::default(),
        padding_scheme: scheme,
        padding_state,
        rx_carry: Vec::new(),
        rx_carry_pos: 0,
        pending_client_data: Vec::new(),
        pending_client_pos: 0,
        node_name: node.name.clone(),
        pool: pool.cloned(),
        active_guard: pool.map(|p| p.track_active_session(&node.name)),
        flow_started: stream_open_sent_at,
        dscp_bytes: early_data.len() as u64,
        bulk_dscp_demoted: false,
        interactive_ai: false,
        peer_ip: Some(selected_ip),
        retrans_start,
    };
    Ok((
        session,
        AnyTlsDialTimings {
            session_acquired_at: tls_done_at,
            tcp_connected_at: Some(tcp_connected_at),
            tls_done_at: Some(tls_done_at),
            stream_open_sent_at,
        },
    ))
}

/// Applies a parsed control frame (`ServerSettings` or `UpdatePaddingScheme`) to session/pool state.
fn apply_control_frame(
    cmd: FrameCommand,
    payload: &[u8],
    server_settings: &mut ServerSettings,
    padding_scheme: &mut Arc<PaddingScheme>,
    padding_state: &mut PaddingSessionState,
    node_name: &str,
    pool: Option<&AnyTlsSessionPool>,
) {
    match cmd {
        FrameCommand::ServerSettings => {
            *server_settings = ServerSettings::parse(payload);
            if server_settings.version >= 2
                && let Some(p) = pool
            {
                p.record_node_is_v2(node_name);
            }
            DP_SERVER_SETTINGS.fetch_add(1, Ordering::Relaxed);
        }
        FrameCommand::UpdatePaddingScheme => {
            if let Ok(text) = std::str::from_utf8(payload)
                && let Ok(parsed) = PaddingScheme::parse(text)
            {
                let stop = parsed.stop();
                let shared = if let Some(p) = pool {
                    p.update_padding_scheme(node_name, parsed)
                } else {
                    Arc::new(parsed)
                };
                *padding_scheme = shared;
                padding_state.update_stop(stop);
                DP_PADDING_UPDATES.fetch_add(1, Ordering::Relaxed);
            }
        }
        _ => {}
    }
}

/// Computes TLS-write stop offsets inside `tx_buf` for an encoded uplink `PSH` frame of length
/// `wire_end`. When `padding_state` is active (packets `1..stop`), splits/pads at exact frame
/// boundaries (appending `Waste` frames ONLY after `wire_end`) with zero heap allocations.
fn build_uplink_tx_stops(
    tx_buf: &mut [u8; LOCAL_BUF_SIZE],
    mut wire_end: usize,
    scheme: &PaddingScheme,
    padding_state: &mut PaddingSessionState,
    stops: &mut [usize; 18],
) -> usize {
    let Some(plan) = padding_state.next_plan(scheme) else {
        stops[0] = wire_end;
        return 1;
    };
    let mut cursor = 0usize;
    let mut count = 0usize;
    for &item in plan.as_slice() {
        if item == PaddingWritePlan::CHECK_MARK {
            if cursor >= wire_end {
                break;
            }
            continue;
        }
        let target_len = usize::try_from(item).unwrap_or(0);
        let rem = wire_end.saturating_sub(cursor);
        if rem > target_len {
            if target_len > 0 && count + 1 < stops.len() {
                cursor += target_len;
                stops[count] = cursor;
                count += 1;
            }
        } else {
            let pad = target_len - rem;
            if pad >= FrameHeader::WIRE_LEN && wire_end + pad <= LOCAL_BUF_SIZE {
                let waste_len = (pad - FrameHeader::WIRE_LEN) as u16;
                let hdr = FrameHeader {
                    command: FrameCommand::Waste,
                    stream_id: 0,
                    length: waste_len,
                }
                .encode();
                tx_buf[wire_end..wire_end + FrameHeader::WIRE_LEN].copy_from_slice(&hdr);
                tx_buf[wire_end + FrameHeader::WIRE_LEN..wire_end + pad].fill(0);
                wire_end += pad;
            }
            if wire_end > cursor && count + 1 < stops.len() {
                cursor = wire_end;
                stops[count] = cursor;
                count += 1;
            }
        }
    }
    if cursor < wire_end {
        stops[count] = wire_end;
        count += 1;
    }
    if count == 0 {
        stops[0] = wire_end;
        return 1;
    }
    count
}

/// Outcome of confirming liveness of a warm pooled [`AnyTlsSession`].
#[derive(Debug)]
pub enum OwnedPooledConfirm {
    Ready {
        answered: bool,
        extra_up: u64,
        extra_down: u64,
        first_up_at: Option<Instant>,
        first_down_at: Option<Instant>,
    },
    Finished {
        extra_up: u64,
        extra_down: u64,
    },
    StaleNeedsRedial {
        replay: Vec<u8>,
        client_closed: bool,
        can_replay: bool,
        extra_up: u64,
    },
    Failed {
        extra_up: u64,
        extra_down: u64,
    },
}

/// Outcome of WP3 pooled-session confirmation with optional concurrent stale-session cold hedge.
#[derive(Debug)]
pub enum OwnedPooledConfirmWithHedge<S = AnyTlsTransport> {
    Confirmed(OwnedPooledConfirm),
    /// Concurrent cold dial beat the stalled (> 8 s idle) pooled session after `max(3*srtt, 150ms)`
    /// (capped at 250 ms) with safe replay.
    HedgedCold {
        cold: Box<AnyTlsSession<S>>,
        timings: AnyTlsDialTimings,
        extra_up: u64,
    },
}

/// WP3 pooled-session confirmation with concurrent stale-session cold hedge (`150–250 ms`) and
/// safe replay (`MAX_REPLAY_BYTES`, TLS `ClientHello` / empty only — never replays plaintext POST).
#[allow(clippy::too_many_lines)]
pub async fn confirm_pooled_anytls_owned_with_hedge<C, S, F, Fut>(
    client: &mut C,
    session: &mut AnyTlsSession<S>,
    initial_replay: &[u8],
    max_replay_bytes: usize,
    hedge_delay: Option<Duration>,
    fallback_deadline: Duration,
    start_cold_redial: F,
) -> OwnedPooledConfirmWithHedge<S>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(Vec<u8>) -> Fut,
    Fut: Future<Output = Result<(AnyTlsSession<S>, AnyTlsDialTimings), RuntimeError>>,
{
    let Some(delay) = hedge_delay.filter(|d| *d < fallback_deadline) else {
        return OwnedPooledConfirmWithHedge::Confirmed(
            confirm_pooled_anytls_owned(
                client,
                session,
                initial_replay,
                fallback_deadline,
                max_replay_bytes,
            )
            .await,
        );
    };

    // Phase 1: Wait up to `hedge_delay` (150–250 ms) on the pooled session.
    let first = confirm_pooled_anytls_owned_inner(
        client,
        session,
        initial_replay,
        delay,
        max_replay_bytes,
        false,
        true,
    )
    .await;

    match first {
        ConfirmPhaseOutcome::Done(confirm) => OwnedPooledConfirmWithHedge::Confirmed(confirm),
        ConfirmPhaseOutcome::HedgeTimerFired {
            replay,
            client_closed,
            overflow,
            extra_up,
        } => {
            let remaining = fallback_deadline.saturating_sub(delay);
            let can_replay =
                !overflow && lave_core::sniff::is_strictly_replayable_tls_client_hello(&replay);
            if !can_replay {
                // Non-replayable plaintext payload (Iron Rule #2): never double-send; wait on pooled.
                let mut rest = confirm_pooled_anytls_owned(
                    client,
                    session,
                    &replay,
                    remaining,
                    max_replay_bytes,
                )
                .await;
                add_extra_up(&mut rest, extra_up);
                return OwnedPooledConfirmWithHedge::Confirmed(rest);
            }

            // Phase 2: Concurrently race a cold dial (with replay) against the stalled pooled session!
            // Pass `allow_client_read = false` so `pooled_fut` never steals new client bytes that
            // `cold_fut` did not include in `replay`.
            let pool_ref = session.pool.clone();
            let node_name = session.node_name.clone();
            let cold_fut = start_cold_redial(replay.clone());
            tokio::pin!(cold_fut);
            let pooled_fut = confirm_pooled_anytls_owned_server_only(
                client,
                session,
                &replay,
                remaining,
                max_replay_bytes,
            );
            tokio::pin!(pooled_fut);

            tokio::select! {
                cold_res = &mut cold_fut => {
                    if let Ok((mut cold, timings)) = cold_res {
                        if let Some(ref p) = pool_ref {
                            p.record_stale_hedge(true);
                            p.record_node_server_disconnect(&node_name);
                        }
                        if client_closed {
                            let _ = cold.send_fin_owned().await;
                        }
                        OwnedPooledConfirmWithHedge::HedgedCold {
                            cold: Box::new(cold),
                            timings,
                            extra_up,
                        }
                    } else {
                        if let Some(ref p) = pool_ref {
                            p.record_stale_hedge(false);
                        }
                        let mut rest = pooled_fut.await;
                        add_extra_up(&mut rest, extra_up);
                        OwnedPooledConfirmWithHedge::Confirmed(rest)
                    }
                }
                mut pooled_res = &mut pooled_fut => {
                    add_extra_up(&mut pooled_res, extra_up);
                    match pooled_res {
                        OwnedPooledConfirm::StaleNeedsRedial { .. } => {
                            // Pooled died while cold hedge is already in-flight: await the in-flight cold dial!
                            if let Ok((mut cold, timings)) = cold_fut.await {
                                if let Some(ref p) = pool_ref {
                                    p.record_stale_hedge(true);
                                    p.record_node_server_disconnect(&node_name);
                                }
                                if client_closed {
                                    let _ = cold.send_fin_owned().await;
                                }
                                return OwnedPooledConfirmWithHedge::HedgedCold {
                                    cold: Box::new(cold),
                                    timings,
                                    extra_up,
                                };
                            }
                            if let Some(ref p) = pool_ref {
                                p.record_stale_hedge(false);
                            }
                            OwnedPooledConfirmWithHedge::Confirmed(pooled_res)
                        }
                        other => {
                            if let Some(ref p) = pool_ref {
                                p.record_stale_hedge(false);
                            }
                            OwnedPooledConfirmWithHedge::Confirmed(other)
                        }
                    }
                }
            }
        }
    }
}

fn add_extra_up(confirm: &mut OwnedPooledConfirm, delta: u64) {
    match confirm {
        OwnedPooledConfirm::Ready { extra_up, .. }
        | OwnedPooledConfirm::Finished { extra_up, .. }
        | OwnedPooledConfirm::StaleNeedsRedial { extra_up, .. }
        | OwnedPooledConfirm::Failed { extra_up, .. } => {
            *extra_up = extra_up.saturating_add(delta);
        }
    }
}

enum ConfirmPhaseOutcome {
    Done(OwnedPooledConfirm),
    HedgeTimerFired {
        replay: Vec<u8>,
        client_closed: bool,
        overflow: bool,
        extra_up: u64,
    },
}

/// Single-task confirmation loop for a warm pooled [`AnyTlsSession`] (zero `split` / `BiLock`).
/// Races the server's first event (`SynAck` / `Psh` / `Fin`) against incoming client bytes while
/// buffering up to `max_replay_bytes` for safe cold redial on silent carrier-NAT blackholes.
pub async fn confirm_pooled_anytls_owned<C, S>(
    client: &mut C,
    session: &mut AnyTlsSession<S>,
    initial_replay: &[u8],
    first_event_deadline: Duration,
    max_replay_bytes: usize,
) -> OwnedPooledConfirm
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    confirm_pooled_anytls_owned_mode(
        client,
        session,
        initial_replay,
        first_event_deadline,
        max_replay_bytes,
        true,
    )
    .await
}

async fn confirm_pooled_anytls_owned_server_only<C, S>(
    client: &mut C,
    session: &mut AnyTlsSession<S>,
    initial_replay: &[u8],
    first_event_deadline: Duration,
    max_replay_bytes: usize,
) -> OwnedPooledConfirm
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    confirm_pooled_anytls_owned_mode(
        client,
        session,
        initial_replay,
        first_event_deadline,
        max_replay_bytes,
        false,
    )
    .await
}

async fn confirm_pooled_anytls_owned_mode<C, S>(
    client: &mut C,
    session: &mut AnyTlsSession<S>,
    initial_replay: &[u8],
    first_event_deadline: Duration,
    max_replay_bytes: usize,
    allow_client_read: bool,
) -> OwnedPooledConfirm
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    match confirm_pooled_anytls_owned_inner(
        client,
        session,
        initial_replay,
        first_event_deadline,
        max_replay_bytes,
        true,
        allow_client_read,
    )
    .await
    {
        ConfirmPhaseOutcome::Done(c) => c,
        ConfirmPhaseOutcome::HedgeTimerFired {
            replay,
            client_closed,
            overflow,
            extra_up,
        } => {
            let can_replay =
                !overflow && lave_core::sniff::is_strictly_replayable_tls_client_hello(&replay);
            OwnedPooledConfirm::StaleNeedsRedial {
                replay,
                client_closed,
                can_replay,
                extra_up,
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn confirm_pooled_anytls_owned_inner<C, S>(
    client: &mut C,
    session: &mut AnyTlsSession<S>,
    initial_replay: &[u8],
    first_event_deadline: Duration,
    max_replay_bytes: usize,
    mark_dead_on_timeout: bool,
    allow_client_read: bool,
) -> ConfirmPhaseOutcome
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    enum ConfirmParse {
        Header {
            hdr: [u8; FrameHeader::WIRE_LEN],
            filled: usize,
        },
        Payload {
            header: FrameHeader,
            buf: Vec<u8>,
            filled: usize,
        },
    }

    enum ConfirmResult {
        Opened,
        FirstData(Vec<u8>),
        ServerFin,
        SilentFail,
        HedgeTimeout,
        FatalAfterResponse,
    }

    let mut replay = Vec::with_capacity(initial_replay.len().min(max_replay_bytes));
    let mut overflow = false;
    if initial_replay.len() <= max_replay_bytes {
        replay.extend_from_slice(initial_replay);
    } else {
        overflow = true;
    }

    let mut rx_buf = PooledBuf::take();
    let mut rx_filled = 0usize;
    let mut rx_pos = 0usize;
    // Seed any leftover carry bytes preserved from idle background monitoring.
    if session.rx_carry_pos < session.rx_carry.len() {
        let avail = (session.rx_carry.len() - session.rx_carry_pos).min(4096);
        rx_buf[..avail]
            .copy_from_slice(&session.rx_carry[session.rx_carry_pos..session.rx_carry_pos + avail]);
        session.rx_carry_pos += avail;
        if session.rx_carry_pos == session.rx_carry.len() {
            session.rx_carry.clear();
            session.rx_carry_pos = 0;
        }
        rx_filled = avail;
    }
    let mut parse = ConfirmParse::Header {
        hdr: [0u8; FrameHeader::WIRE_LEN],
        filled: 0,
    };

    let mut tx_buf = PooledBuf::take();
    let mut tx_pos = 0usize;
    let mut tx_len = 0usize;
    let mut tx_need_flush = false;
    let mut pong_queue = [0u32; 8];
    let mut pong_head = 0usize;
    let mut pong_tail = 0usize;

    let mut client_closed = session.local_fin_sent;
    let mut extra_up = 0u64;
    let mut first_up_at: Option<Instant> = None;

    let sleep = tokio::time::sleep(first_event_deadline);
    tokio::pin!(sleep);

    let res = std::future::poll_fn(|cx: &mut Context<'_>| {
        for _ in 0..32 {
            let mut made_progress = false;

            // 1. Parse buffered tunnel bytes for the first event.
            while rx_pos < rx_filled {
                match &mut parse {
                    ConfirmParse::Header { hdr, filled } => {
                        let take = (FrameHeader::WIRE_LEN - *filled).min(rx_filled - rx_pos);
                        hdr[*filled..*filled + take]
                            .copy_from_slice(&rx_buf[rx_pos..rx_pos + take]);
                        *filled += take;
                        rx_pos += take;
                        made_progress = true;
                        if *filled < FrameHeader::WIRE_LEN {
                            break;
                        }
                        let header = FrameHeader::decode_infallible(*hdr);
                        *filled = 0;
                        if header.length == 0 {
                            match header.command {
                                FrameCommand::SynAck if header.stream_id == session.stream_id => {
                                    session.saw_any_server_event = true;
                                    return Poll::Ready(ConfirmResult::Opened);
                                }
                                FrameCommand::Fin if header.stream_id == session.stream_id => {
                                    session.saw_any_server_event = true;
                                    session.remote_fin_seen = true;
                                    return Poll::Ready(ConfirmResult::ServerFin);
                                }
                                FrameCommand::Fin
                                    if session
                                        .draining_prev
                                        .is_some_and(|d| d.stream_id == header.stream_id) =>
                                {
                                    session.draining_prev = None;
                                }
                                FrameCommand::Alert => {
                                    session.state = AnyTlsSessionState::Dead;
                                    return Poll::Ready(if session.saw_any_server_event {
                                        ConfirmResult::FatalAfterResponse
                                    } else {
                                        ConfirmResult::SilentFail
                                    });
                                }
                                FrameCommand::HeartRequest => {
                                    if pong_tail.wrapping_sub(pong_head) < pong_queue.len() {
                                        pong_queue[pong_tail % pong_queue.len()] = header.stream_id;
                                        pong_tail = pong_tail.wrapping_add(1);
                                    }
                                }
                                FrameCommand::Unknown(_) => {
                                    DP_UNKNOWN_CMDS.fetch_add(1, Ordering::Relaxed);
                                }
                                _ => {}
                            }
                        } else {
                            // Enforce WP3 64 KiB / 2s residual guard on old FIN'd stream frames!
                            if header.command == FrameCommand::Psh
                                && let Some(ref mut d) = session.draining_prev
                                && d.stream_id == header.stream_id
                                && !d.record_residual(usize::from(header.length), Instant::now())
                            {
                                session.draining_budget_exceeded = true;
                                session.state = AnyTlsSessionState::Dead;
                                if let Some(ref p) = session.pool {
                                    p.draining_aborted_budget.fetch_add(1, Ordering::Relaxed);
                                }
                                return Poll::Ready(ConfirmResult::SilentFail);
                            }
                            parse = ConfirmParse::Payload {
                                header,
                                buf: vec![0u8; usize::from(header.length)],
                                filled: 0,
                            };
                        }
                    }
                    ConfirmParse::Payload {
                        header,
                        buf,
                        filled,
                    } => {
                        let take = (buf.len() - *filled).min(rx_filled - rx_pos);
                        buf[*filled..*filled + take]
                            .copy_from_slice(&rx_buf[rx_pos..rx_pos + take]);
                        *filled += take;
                        rx_pos += take;
                        made_progress = true;
                        if *filled < buf.len() {
                            break;
                        }
                        let h = *header;
                        let payload = std::mem::take(buf);
                        parse = ConfirmParse::Header {
                            hdr: [0u8; FrameHeader::WIRE_LEN],
                            filled: 0,
                        };
                        match h.command {
                            FrameCommand::SynAck if h.stream_id == session.stream_id => {
                                session.saw_any_server_event = true;
                                session.state = AnyTlsSessionState::Dead;
                                return Poll::Ready(ConfirmResult::FatalAfterResponse);
                            }
                            FrameCommand::Psh if h.stream_id == session.stream_id => {
                                session.saw_any_server_event = true;
                                if !payload.is_empty() {
                                    session.saw_payload_rx = true;
                                }
                                DP_DOWNLINK_FRAMES.fetch_add(1, Ordering::Relaxed);
                                DP_DOWNLINK_BYTES
                                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
                                return Poll::Ready(ConfirmResult::FirstData(payload));
                            }
                            FrameCommand::Fin if h.stream_id == session.stream_id => {
                                session.saw_any_server_event = true;
                                session.remote_fin_seen = true;
                                return Poll::Ready(ConfirmResult::ServerFin);
                            }
                            FrameCommand::Fin
                                if session
                                    .draining_prev
                                    .is_some_and(|d| d.stream_id == h.stream_id) =>
                            {
                                session.draining_prev = None;
                            }
                            FrameCommand::Alert => {
                                session.state = AnyTlsSessionState::Dead;
                                return Poll::Ready(if session.saw_any_server_event {
                                    ConfirmResult::FatalAfterResponse
                                } else {
                                    ConfirmResult::SilentFail
                                });
                            }
                            FrameCommand::ServerSettings | FrameCommand::UpdatePaddingScheme => {
                                apply_control_frame(
                                    h.command,
                                    &payload,
                                    &mut session.server_settings,
                                    &mut session.padding_scheme,
                                    &mut session.padding_state,
                                    &session.node_name,
                                    session.pool.as_deref(),
                                );
                            }
                            FrameCommand::Unknown(_) => {
                                DP_UNKNOWN_CMDS.fetch_add(1, Ordering::Relaxed);
                            }
                            _ => {}
                        }
                    }
                }
            }

            // 2. Refill tunnel rx_buf (at most 4 KiB during confirm so carry stays tiny).
            if rx_pos == rx_filled {
                rx_pos = 0;
                rx_filled = 0;
                if session.rx_carry_pos < session.rx_carry.len() {
                    let avail = (session.rx_carry.len() - session.rx_carry_pos).min(4096);
                    rx_buf[..avail].copy_from_slice(
                        &session.rx_carry[session.rx_carry_pos..session.rx_carry_pos + avail],
                    );
                    session.rx_carry_pos += avail;
                    if session.rx_carry_pos == session.rx_carry.len() {
                        session.rx_carry.clear();
                        session.rx_carry_pos = 0;
                    }
                    rx_filled = avail;
                    continue;
                }
                let mut rbuf = ReadBuf::new(&mut rx_buf[..4096]);
                match Pin::new(&mut session.stream).poll_read(cx, &mut rbuf) {
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            session.state = AnyTlsSessionState::Dead;
                            return Poll::Ready(if session.saw_any_server_event {
                                ConfirmResult::ServerFin
                            } else {
                                ConfirmResult::SilentFail
                            });
                        }
                        rx_filled = n;
                        continue;
                    }
                    Poll::Ready(Err(_)) => {
                        session.state = AnyTlsSessionState::Dead;
                        return Poll::Ready(if session.saw_any_server_event {
                            ConfirmResult::FatalAfterResponse
                        } else {
                            ConfirmResult::SilentFail
                        });
                    }
                    Poll::Pending => {}
                }
            }

            // 3. Flush pending tunnel writes (client early bytes or HeartResponse pongs).
            if tx_pos < tx_len {
                match Pin::new(&mut session.stream).poll_write(cx, &tx_buf[tx_pos..tx_len]) {
                    Poll::Ready(Ok(0) | Err(_)) => {
                        session.state = AnyTlsSessionState::Dead;
                        return Poll::Ready(ConfirmResult::SilentFail);
                    }
                    Poll::Ready(Ok(w)) => {
                        tx_pos += w;
                        if tx_pos == tx_len {
                            tx_pos = 0;
                            tx_len = 0;
                            tx_need_flush = true;
                        }
                        made_progress = true;
                    }
                    Poll::Pending => {}
                }
            } else if tx_need_flush {
                match Pin::new(&mut session.stream).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        tx_need_flush = false;
                        made_progress = true;
                    }
                    Poll::Ready(Err(_)) => {
                        session.state = AnyTlsSessionState::Dead;
                        return Poll::Ready(ConfirmResult::SilentFail);
                    }
                    Poll::Pending => {}
                }
            } else if pong_head != pong_tail {
                let ping_id = pong_queue[pong_head % pong_queue.len()];
                pong_head = pong_head.wrapping_add(1);
                let pong = FrameHeader {
                    command: FrameCommand::HeartResponse,
                    stream_id: ping_id,
                    length: 0,
                }
                .encode();
                tx_buf[..FrameHeader::WIRE_LEN].copy_from_slice(&pong);
                tx_pos = 0;
                tx_len = FrameHeader::WIRE_LEN;
                made_progress = true;
            } else if allow_client_read && !client_closed {
                let mut rbuf =
                    ReadBuf::new(&mut tx_buf[FrameHeader::WIRE_LEN..4096 + FrameHeader::WIRE_LEN]);
                match Pin::new(&mut *client).poll_read(cx, &mut rbuf) {
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            client_closed = true;
                            if session.saw_payload_rx {
                                session.fin_sent_after_payload_rx = true;
                                session.local_fin_sent = true;
                                session.enter_draining(Instant::now());
                                let fin = FrameHeader {
                                    command: FrameCommand::Fin,
                                    stream_id: session.stream_id,
                                    length: 0,
                                }
                                .encode();
                                tx_buf[..FrameHeader::WIRE_LEN].copy_from_slice(&fin);
                                tx_pos = 0;
                                tx_len = FrameHeader::WIRE_LEN;
                            } else {
                                // AnyTLS `cmdFIN` is bidirectional stream close on real servers
                                // (`mihomo`/`sing-box`). Defer `cmdFIN` until the server finishes
                                // delivering its response!
                                session.client_half_closed_early = true;
                                session.fin_sent_after_payload_rx = false;
                            }
                            made_progress = true;
                        } else {
                            if first_up_at.is_none() {
                                first_up_at = Some(Instant::now());
                            }
                            extra_up = extra_up.saturating_add(n as u64);
                            let payload = &tx_buf[FrameHeader::WIRE_LEN..FrameHeader::WIRE_LEN + n];
                            if replay.len() + n <= max_replay_bytes {
                                replay.extend_from_slice(payload);
                            } else {
                                overflow = true;
                            }
                            let hdr = FrameHeader {
                                command: FrameCommand::Psh,
                                stream_id: session.stream_id,
                                length: n as u16,
                            }
                            .encode();
                            tx_buf[..FrameHeader::WIRE_LEN].copy_from_slice(&hdr);
                            tx_pos = 0;
                            tx_len = FrameHeader::WIRE_LEN + n;
                            DP_UPLINK_FRAMES.fetch_add(1, Ordering::Relaxed);
                            DP_UPLINK_BYTES.fetch_add(n as u64, Ordering::Relaxed);
                            DP_UPLINK_TLS_RECORDS
                                .fetch_add(tls_records_for_write(tx_len), Ordering::Relaxed);
                            made_progress = true;
                        }
                    }
                    Poll::Ready(Err(_)) => {
                        client_closed = true;
                        made_progress = true;
                    }
                    Poll::Pending => {}
                }
            }

            // 4. First-event silence deadline.
            if sleep.as_mut().poll(cx).is_ready() {
                if mark_dead_on_timeout {
                    session.state = AnyTlsSessionState::Dead;
                    return Poll::Ready(ConfirmResult::SilentFail);
                }
                return Poll::Ready(ConfirmResult::HedgeTimeout);
            }

            if !made_progress {
                return Poll::Pending;
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;

    // Preserve any unparsed trailing bytes read into rx_buf for the subsequent relay/phase loop!
    if rx_pos < rx_filled {
        let mut leftover = Vec::with_capacity(
            (rx_filled - rx_pos) + session.rx_carry.len().saturating_sub(session.rx_carry_pos),
        );
        leftover.extend_from_slice(&rx_buf[rx_pos..rx_filled]);
        if session.rx_carry_pos < session.rx_carry.len() {
            leftover.extend_from_slice(&session.rx_carry[session.rx_carry_pos..]);
        }
        session.rx_carry = leftover;
        session.rx_carry_pos = 0;
    }

    match res {
        ConfirmResult::HedgeTimeout => ConfirmPhaseOutcome::HedgeTimerFired {
            replay,
            client_closed,
            overflow,
            extra_up,
        },
        ConfirmResult::Opened => ConfirmPhaseOutcome::Done(OwnedPooledConfirm::Ready {
            answered: false,
            extra_up,
            extra_down: 0,
            first_up_at,
            first_down_at: None,
        }),
        ConfirmResult::FirstData(chunk) => {
            let down_len = chunk.len() as u64;
            let now = Instant::now();
            if client.write_all(&chunk).await.is_err() {
                session.state = AnyTlsSessionState::Dead;
                return ConfirmPhaseOutcome::Done(OwnedPooledConfirm::Failed {
                    extra_up,
                    extra_down: 0,
                });
            }
            ConfirmPhaseOutcome::Done(OwnedPooledConfirm::Ready {
                answered: true,
                extra_up,
                extra_down: down_len,
                first_up_at,
                first_down_at: Some(now),
            })
        }
        ConfirmResult::ServerFin => ConfirmPhaseOutcome::Done(OwnedPooledConfirm::Finished {
            extra_up,
            extra_down: 0,
        }),
        ConfirmResult::FatalAfterResponse => {
            ConfirmPhaseOutcome::Done(OwnedPooledConfirm::Failed {
                extra_up,
                extra_down: 0,
            })
        }
        ConfirmResult::SilentFail => {
            // Only replay empty or strict TLS ClientHello payloads — never replay plaintext or 0-RTT!
            let can_replay =
                !overflow && lave_core::sniff::is_strictly_replayable_tls_client_hello(&replay);
            ConfirmPhaseOutcome::Done(OwnedPooledConfirm::StaleNeedsRedial {
                replay,
                client_closed,
                can_replay,
                extra_up,
            })
        }
    }
}

/// WP2 single-task, zero-heap-allocation-per-frame bidirectional `AnyTLS` v2 relay.
///
/// - Exclusively owns `client` and `session` (zero `split`, zero `BiLock`, zero `AsyncMutex`).
/// - Uplink reads up to `32761` bytes directly into `tx_buf[7..32768]`, stamps the 7-byte header
///   in place (`32768` bytes = exact `2 × 16 KiB` TLS records, ~33% fewer uplink TLS records).
/// - Downlink reads into a thread-local 32 KiB `rx_buf`, parses frames in place, batches payloads
///   via `poll_write_vectored`, and strictly halts tunnel reads while the client is not writable.
/// - Transitions `session.state` into explicit [`AnyTlsSessionState::Draining`] on local `FIN`.
#[allow(clippy::too_many_lines)]
pub async fn relay_tcp_anytls_owned<C, S>(
    mut client: C,
    session: &mut AnyTlsSession<S>,
    mut on_received: impl FnMut(usize) + Send,
) -> RelayOutcome
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin + SocketTosControl,
{
    enum DownlinkParseState {
        Header {
            hdr_buf: [u8; FrameHeader::WIRE_LEN],
            hdr_filled: usize,
        },
        StreamPsh {
            remaining: usize,
        },
        Discard {
            remaining: usize,
        },
        Control {
            cmd: FrameCommand,
            stream_id: u32,
            remaining: usize,
            filled: usize,
            truncated: bool,
        },
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TimerMode {
        None,
        HalfCloseIdle,
        DrainAfterFin,
    }

    DP_OWNED_RELAYS.fetch_add(1, Ordering::Relaxed);

    let mut up_bytes = 0u64;
    let mut down_bytes = 0u64;
    let mut first_up_at: Option<Instant> = None;
    let mut first_down_at: Option<Instant> = None;

    // Flush any pre-buffered logical data carried over from handshake/confirm.
    if session.pending_client_pos < session.pending_client_data.len() {
        let pending = &session.pending_client_data[session.pending_client_pos..];
        if client.write_all(pending).await.is_err() {
            session.state = AnyTlsSessionState::Dead;
            return RelayOutcome {
                up: 0,
                down: 0,
                upstream_aborted: false,
                first_up_at: None,
                first_down_at: None,
                tcp_info: None,
            };
        }
        first_down_at = Some(Instant::now());
        down_bytes = down_bytes.saturating_add(pending.len() as u64);
        on_received(pending.len());
        session.pending_client_data.clear();
        session.pending_client_pos = 0;
    }

    let mut tx_slot = PooledBuf::default();
    let mut rx_slot = PooledBuf::default();
    let mut ctrl_buf = [0u8; 1024];

    // Seed rx_buf with any unparsed carry bytes from confirm_pooled_anytls_owned.
    let mut rx_filled = 0usize;
    let mut rx_parse_pos = 0usize;
    if session.rx_carry_pos < session.rx_carry.len() {
        let avail = (session.rx_carry.len() - session.rx_carry_pos).min(LOCAL_BUF_SIZE);
        rx_slot = PooledBuf::take();
        rx_slot[..avail]
            .copy_from_slice(&session.rx_carry[session.rx_carry_pos..session.rx_carry_pos + avail]);
        session.rx_carry_pos += avail;
        if session.rx_carry_pos == session.rx_carry.len() {
            session.rx_carry.clear();
            session.rx_carry_pos = 0;
        }
        rx_filled = avail;
    }

    let mut rx_state = DownlinkParseState::Header {
        hdr_buf: [0u8; FrameHeader::WIRE_LEN],
        hdr_filled: 0,
    };
    let mut iov_spans = [(0usize, 0usize); MAX_DOWNLINK_IOV];
    let mut iov_head = 0usize;
    let mut iov_tail = 0usize;

    let mut tx_pos = 0usize;
    let mut tx_stops = [0usize; 18];
    let mut tx_stop_idx = 0usize;
    let mut tx_stop_count = 0usize;
    let mut tx_need_flush = false;
    let mut tx_fin_queued = session.local_fin_sent;
    let mut uplink_done = session.local_fin_sent || session.client_half_closed_early;
    let mut defer_local_fin = session.client_half_closed_early && !session.local_fin_sent;

    let mut pong_queue = [0u32; 8];
    let mut pong_head = 0usize;
    let mut pong_tail = 0usize;

    let mut remote_done = session.remote_fin_seen;
    let mut tunnel_eof = false;
    let mut tunnel_err = false;
    let mut need_client_shutdown = false;
    let mut client_write_err = false;
    let mut tunnel_write_err = false;
    let mut upstream_aborted = false;

    // Accumulate hot-path counters in local registers and flush atomics once on relay exit.
    let mut local_up_frames = 0u64;
    let mut local_up_bytes = 0u64;
    let mut local_up_records = 0u64;
    let mut local_down_frames = 0u64;
    let mut local_down_bytes = 0u64;
    let mut local_unknown_cmds = 0u64;

    let mut timer_mode = TimerMode::None;
    let sleep = tokio::time::sleep(HALF_CLOSE_IDLE);
    tokio::pin!(sleep);

    let stream_id = session.stream_id;

    std::future::poll_fn(|cx: &mut Context<'_>| {
        let (tx_buf, rx_buf) = PooledBuf::acquire_pair(&mut tx_slot, &mut rx_slot);
        // Per-poll short-circuit flags: once a socket returns `Pending`, its readiness bit is
        // cleared until the next epoll wakeup, so never re-poll it inside the same `poll_fn` turn.
        let mut client_rd_pending = false;
        let mut client_wr_pending = false;
        let mut tunnel_rd_pending = false;
        let mut tunnel_wr_pending = false;

        for _ in 0..64 {
            let mut made_progress = false;

            // Phase A: Flush parsed downlink payload slices to client (single-slice `poll_write`
            // fast path, `poll_write_vectored` when multiple non-contiguous spans are queued).
            if iov_head < iov_tail && !client_write_err && !client_wr_pending {
                let count = iov_tail - iov_head;
                let write_res = if count == 1 {
                    let (start, len) = iov_spans[iov_head];
                    Pin::new(&mut client).poll_write(cx, &rx_buf[start..start + len])
                } else {
                    let mut slices = [IoSlice::new(&[]); MAX_DOWNLINK_IOV];
                    for (dst, &(start, len)) in slices[..count]
                        .iter_mut()
                        .zip(&iov_spans[iov_head..iov_tail])
                    {
                        *dst = IoSlice::new(&rx_buf[start..start + len]);
                    }
                    Pin::new(&mut client).poll_write_vectored(cx, &slices[..count])
                };
                match write_res {
                    Poll::Ready(Ok(0) | Err(_)) => {
                        client_write_err = true;
                        iov_head = 0;
                        iov_tail = 0;
                        remote_done = true;
                        need_client_shutdown = false;
                        made_progress = true;
                    }
                    Poll::Ready(Ok(mut written)) => {
                        if first_down_at.is_none() {
                            first_down_at = Some(Instant::now());
                        }
                        down_bytes = down_bytes.saturating_add(written as u64);
                        session.saw_payload_rx = true;
                        session.maybe_demote_bulk_dscp(written as u64);
                        local_down_bytes = local_down_bytes.saturating_add(written as u64);
                        on_received(written);
                        while written > 0 && iov_head < iov_tail {
                            let span = &mut iov_spans[iov_head];
                            if written >= span.1 {
                                written -= span.1;
                                iov_head += 1;
                            } else {
                                span.0 += written;
                                span.1 -= written;
                                written = 0;
                            }
                        }
                        if iov_head == iov_tail {
                            iov_head = 0;
                            iov_tail = 0;
                        }
                        if timer_mode == TimerMode::HalfCloseIdle {
                            let hc_window = if session.allow_fast_half_close
                                && session.fin_sent_after_payload_rx
                            {
                                HALF_CLOSE_GRACE_AFTER_RX
                            } else {
                                HALF_CLOSE_IDLE
                            };
                            sleep
                                .as_mut()
                                .reset(tokio::time::Instant::now() + hc_window);
                        }
                        made_progress = true;
                    }
                    Poll::Pending => {
                        client_wr_pending = true;
                    }
                }
            }

            // Phase B: Refill & parse in-place ONLY when all queued slices are flushed (exact backpressure!).
            if !remote_done && !client_write_err && iov_head == iov_tail {
                if rx_parse_pos == rx_filled {
                    rx_parse_pos = 0;
                    rx_filled = 0;
                    if session.rx_carry_pos < session.rx_carry.len() {
                        let avail =
                            (session.rx_carry.len() - session.rx_carry_pos).min(LOCAL_BUF_SIZE);
                        rx_buf[..avail].copy_from_slice(
                            &session.rx_carry[session.rx_carry_pos..session.rx_carry_pos + avail],
                        );
                        session.rx_carry_pos += avail;
                        if session.rx_carry_pos == session.rx_carry.len() {
                            session.rx_carry.clear();
                            session.rx_carry_pos = 0;
                        }
                        rx_filled = avail;
                        made_progress = true;
                    } else if tunnel_err {
                        upstream_aborted = true;
                        remote_done = true;
                        made_progress = true;
                    } else if tunnel_eof {
                        if matches!(rx_state, DownlinkParseState::Header { hdr_filled: 0, .. }) {
                            remote_done = true;
                            need_client_shutdown = true;
                        } else {
                            upstream_aborted = true;
                            remote_done = true;
                        }
                        made_progress = true;
                    } else if !tunnel_rd_pending {
                        // Drain up to 2 TLS records (~32 KiB) non-blockingly so bulk downloads
                        // issue one 32 KiB client write instead of two 16 KiB writes, while
                        // interactive traffic returns immediately on `Poll::Pending` (0 latency).
                        while rx_filled < 24_576 {
                            let mut rbuf = ReadBuf::new(&mut rx_buf[rx_filled..]);
                            match Pin::new(&mut session.stream).poll_read(cx, &mut rbuf) {
                                Poll::Ready(Ok(())) => {
                                    let n = rbuf.filled().len();
                                    if n == 0 {
                                        if rx_filled == 0 {
                                            if matches!(
                                                rx_state,
                                                DownlinkParseState::Header { hdr_filled: 0, .. }
                                            ) {
                                                remote_done = true;
                                                need_client_shutdown = true;
                                            } else {
                                                upstream_aborted = true;
                                                remote_done = true;
                                            }
                                            made_progress = true;
                                        } else {
                                            tunnel_eof = true;
                                        }
                                        break;
                                    }
                                    rx_filled += n;
                                    made_progress = true;
                                }
                                Poll::Ready(Err(_)) => {
                                    if rx_filled == 0 {
                                        upstream_aborted = true;
                                        remote_done = true;
                                        made_progress = true;
                                    } else {
                                        tunnel_err = true;
                                    }
                                    break;
                                }
                                Poll::Pending => {
                                    tunnel_rd_pending = true;
                                    break;
                                }
                            }
                        }
                    }
                }

                while !remote_done && rx_parse_pos < rx_filled {
                    match &mut rx_state {
                        DownlinkParseState::Header {
                            hdr_buf,
                            hdr_filled,
                        } => {
                            made_progress = true;
                            // A complete header usually arrives with its payload. Only a
                            // split header needs to be carried between socket reads.
                            let unparsed = &rx_buf[rx_parse_pos..rx_filled];
                            let header = if *hdr_filled == 0
                                && let Some(raw) =
                                    unparsed.first_chunk::<{ FrameHeader::WIRE_LEN }>()
                            {
                                rx_parse_pos += FrameHeader::WIRE_LEN;
                                FrameHeader::decode_infallible(*raw)
                            } else {
                                let take =
                                    (FrameHeader::WIRE_LEN - *hdr_filled).min(unparsed.len());
                                hdr_buf[*hdr_filled..*hdr_filled + take]
                                    .copy_from_slice(&unparsed[..take]);
                                *hdr_filled += take;
                                rx_parse_pos += take;
                                if *hdr_filled < FrameHeader::WIRE_LEN {
                                    break;
                                }
                                *hdr_filled = 0;
                                FrameHeader::decode_infallible(*hdr_buf)
                            };
                            let len = usize::from(header.length);
                            match header.command {
                                FrameCommand::Psh if header.stream_id == stream_id => {
                                    session.saw_any_server_event = true;
                                    local_down_frames = local_down_frames.saturating_add(1);
                                    if len > 0 {
                                        if len <= rx_filled - rx_parse_pos
                                            && iov_tail < MAX_DOWNLINK_IOV
                                        {
                                            iov_spans[iov_tail] = (rx_parse_pos, len);
                                            iov_tail += 1;
                                            rx_parse_pos += len;
                                        } else {
                                            rx_state =
                                                DownlinkParseState::StreamPsh { remaining: len };
                                        }
                                    }
                                }
                                FrameCommand::Fin if header.stream_id == stream_id => {
                                    session.saw_any_server_event = true;
                                    session.remote_fin_seen = true;
                                    remote_done = true;
                                    need_client_shutdown = true;
                                    break;
                                }
                                FrameCommand::SynAck if header.stream_id == stream_id => {
                                    session.saw_any_server_event = true;
                                    if len > 0 {
                                        rx_state = DownlinkParseState::Control {
                                            cmd: FrameCommand::SynAck,
                                            stream_id: header.stream_id,
                                            remaining: len,
                                            filled: 0,
                                            truncated: false,
                                        };
                                    }
                                }
                                FrameCommand::Alert => {
                                    upstream_aborted = true;
                                    remote_done = true;
                                    break;
                                }
                                FrameCommand::HeartRequest => {
                                    if pong_tail.wrapping_sub(pong_head) < pong_queue.len() {
                                        pong_queue[pong_tail % pong_queue.len()] = header.stream_id;
                                        pong_tail = pong_tail.wrapping_add(1);
                                    }
                                    if len > 0 {
                                        rx_state = DownlinkParseState::Discard { remaining: len };
                                    }
                                }
                                FrameCommand::ServerSettings
                                | FrameCommand::UpdatePaddingScheme => {
                                    if len > 0 {
                                        rx_state = DownlinkParseState::Control {
                                            cmd: header.command,
                                            stream_id: header.stream_id,
                                            remaining: len,
                                            filled: 0,
                                            truncated: false,
                                        };
                                    }
                                }
                                FrameCommand::Unknown(_) => {
                                    local_unknown_cmds = local_unknown_cmds.saturating_add(1);
                                    if len > 0 {
                                        rx_state = DownlinkParseState::Discard { remaining: len };
                                    }
                                }
                                FrameCommand::Fin
                                    if session
                                        .draining_prev
                                        .is_some_and(|d| d.stream_id == header.stream_id) =>
                                {
                                    session.draining_prev = None;
                                    if len > 0 {
                                        rx_state = DownlinkParseState::Discard { remaining: len };
                                    }
                                }
                                FrameCommand::Psh
                                    if session
                                        .draining_prev
                                        .is_some_and(|d| d.stream_id == header.stream_id) =>
                                {
                                    if let Some(ref mut d) = session.draining_prev
                                        && !d.record_residual(len, Instant::now())
                                    {
                                        session.draining_budget_exceeded = true;
                                        if let Some(ref p) = session.pool {
                                            p.draining_aborted_budget
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    if len > 0 {
                                        rx_state = DownlinkParseState::Discard { remaining: len };
                                    }
                                }
                                FrameCommand::Waste
                                | FrameCommand::HeartResponse
                                | FrameCommand::Settings
                                | FrameCommand::Syn
                                | FrameCommand::SynAck
                                | FrameCommand::Psh
                                | FrameCommand::Fin => {
                                    if len > 0 {
                                        rx_state = DownlinkParseState::Discard { remaining: len };
                                    }
                                }
                            }
                        }
                        DownlinkParseState::StreamPsh { remaining } => {
                            let avail = rx_filled - rx_parse_pos;
                            if avail == 0 {
                                break;
                            }
                            let take = avail.min(*remaining);
                            if iov_tail > iov_head {
                                let last = &mut iov_spans[iov_tail - 1];
                                if last.0 + last.1 == rx_parse_pos {
                                    last.1 += take;
                                    rx_parse_pos += take;
                                    *remaining -= take;
                                    made_progress = true;
                                    if *remaining == 0 {
                                        rx_state = DownlinkParseState::Header {
                                            hdr_buf: [0u8; FrameHeader::WIRE_LEN],
                                            hdr_filled: 0,
                                        };
                                    }
                                    continue;
                                }
                            }
                            if iov_tail >= MAX_DOWNLINK_IOV {
                                break;
                            }
                            iov_spans[iov_tail] = (rx_parse_pos, take);
                            iov_tail += 1;
                            rx_parse_pos += take;
                            *remaining -= take;
                            made_progress = true;
                            if *remaining == 0 {
                                rx_state = DownlinkParseState::Header {
                                    hdr_buf: [0u8; FrameHeader::WIRE_LEN],
                                    hdr_filled: 0,
                                };
                            }
                        }
                        DownlinkParseState::Discard { remaining } => {
                            let take = (*remaining).min(rx_filled - rx_parse_pos);
                            rx_parse_pos += take;
                            *remaining -= take;
                            made_progress = true;
                            if *remaining == 0 {
                                rx_state = DownlinkParseState::Header {
                                    hdr_buf: [0u8; FrameHeader::WIRE_LEN],
                                    hdr_filled: 0,
                                };
                            }
                        }
                        DownlinkParseState::Control {
                            cmd,
                            stream_id: ctrl_sid,
                            remaining,
                            filled,
                            truncated,
                        } => {
                            let take = (*remaining).min(rx_filled - rx_parse_pos);
                            let room = ctrl_buf.len().saturating_sub(*filled);
                            let copy_n = take.min(room);
                            ctrl_buf[*filled..*filled + copy_n]
                                .copy_from_slice(&rx_buf[rx_parse_pos..rx_parse_pos + copy_n]);
                            *filled += copy_n;
                            if copy_n < take {
                                *truncated = true;
                            }
                            rx_parse_pos += take;
                            *remaining -= take;
                            made_progress = true;
                            if *remaining == 0 {
                                let c = *cmd;
                                let c_sid = *ctrl_sid;
                                let c_len = *filled;
                                let c_trunc = *truncated;
                                if c == FrameCommand::SynAck && c_sid == stream_id && c_len > 0 {
                                    upstream_aborted = true;
                                    remote_done = true;
                                    break;
                                }
                                if !c_trunc {
                                    apply_control_frame(
                                        c,
                                        &ctrl_buf[..c_len],
                                        &mut session.server_settings,
                                        &mut session.padding_scheme,
                                        &mut session.padding_state,
                                        &session.node_name,
                                        session.pool.as_deref(),
                                    );
                                }
                                rx_state = DownlinkParseState::Header {
                                    hdr_buf: [0u8; FrameHeader::WIRE_LEN],
                                    hdr_filled: 0,
                                };
                            }
                        }
                    }
                }

                // Jump straight to Phase A to flush queued downlink slices whenever uplink has
                // nothing to do in this poll turn (prevents wasted `client.poll_read` syscalls
                // on bulk downloads while preserving full-duplex fairness when client is active).
                let uplink_needs_turn = !tunnel_write_err
                    && (tx_need_flush
                        || tx_stop_idx < tx_stop_count
                        || pong_head != pong_tail
                        || (!client_rd_pending
                            && !uplink_done
                            && !tx_fin_queued
                            && !upstream_aborted));
                if iov_head < iov_tail && !client_wr_pending && !uplink_needs_turn {
                    continue;
                }
            }

            // Phase C: Half-close client write half once all downlink slices are flushed.
            if need_client_shutdown && iov_head == iov_tail && !client_write_err {
                match Pin::new(&mut client).poll_shutdown(cx) {
                    Poll::Ready(_) => {
                        need_client_shutdown = false;
                        made_progress = true;
                    }
                    Poll::Pending => {
                        client_wr_pending = true;
                    }
                }
            }

            // Phase D: Uplink pump (client -> 32761+7=32768 aligned frames / padding / pongs / Fin).
            if !tunnel_write_err {
                if tx_need_flush {
                    if !tunnel_wr_pending {
                        match Pin::new(&mut session.stream).poll_flush(cx) {
                            Poll::Ready(Ok(())) => {
                                tx_need_flush = false;
                                if tx_fin_queued && tx_stop_idx == tx_stop_count {
                                    uplink_done = true;
                                }
                                made_progress = true;
                            }
                            Poll::Ready(Err(_)) => {
                                tunnel_write_err = true;
                                uplink_done = true;
                                made_progress = true;
                            }
                            Poll::Pending => {
                                tunnel_wr_pending = true;
                            }
                        }
                    }
                } else if tx_stop_idx < tx_stop_count {
                    let stop_end = tx_stops[tx_stop_idx];
                    if tx_pos < stop_end {
                        if !tunnel_wr_pending {
                            match Pin::new(&mut session.stream)
                                .poll_write(cx, &tx_buf[tx_pos..stop_end])
                            {
                                Poll::Ready(Ok(0) | Err(_)) => {
                                    tunnel_write_err = true;
                                    uplink_done = true;
                                    made_progress = true;
                                }
                                Poll::Ready(Ok(w)) => {
                                    tx_pos += w;
                                    if tx_pos == stop_end {
                                        tx_need_flush = true;
                                        tx_stop_idx += 1;
                                    }
                                    made_progress = true;
                                }
                                Poll::Pending => {
                                    tunnel_wr_pending = true;
                                }
                            }
                        }
                    } else {
                        tx_stop_idx += 1;
                        made_progress = true;
                    }
                } else if pong_head != pong_tail {
                    let ping_id = pong_queue[pong_head % pong_queue.len()];
                    pong_head = pong_head.wrapping_add(1);
                    let pong = FrameHeader {
                        command: FrameCommand::HeartResponse,
                        stream_id: ping_id,
                        length: 0,
                    }
                    .encode();
                    tx_buf[..FrameHeader::WIRE_LEN].copy_from_slice(&pong);
                    tx_pos = 0;
                    tx_stops[0] = FrameHeader::WIRE_LEN;
                    tx_stop_idx = 0;
                    tx_stop_count = 1;
                    made_progress = true;
                } else if !client_rd_pending
                    && !client_write_err
                    && !uplink_done
                    && !tx_fin_queued
                    && !upstream_aborted
                {
                    let max_read = if session.padding_state.is_active() {
                        TLS_RECORD_MAX_PLAINTEXT - FrameHeader::WIRE_LEN
                    } else {
                        ALIGNED_UPLINK_CHUNK
                    };
                    let mut rbuf = ReadBuf::new(
                        &mut tx_buf[FrameHeader::WIRE_LEN..FrameHeader::WIRE_LEN + max_read],
                    );
                    match Pin::new(&mut client).poll_read(cx, &mut rbuf) {
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                if down_bytes > 0 || session.saw_payload_rx {
                                    tx_fin_queued = true;
                                    session.fin_sent_after_payload_rx = true;
                                    session.local_fin_sent = true;
                                    session.enter_draining(Instant::now());
                                    let fin = FrameHeader {
                                        command: FrameCommand::Fin,
                                        stream_id,
                                        length: 0,
                                    }
                                    .encode();
                                    tx_buf[..FrameHeader::WIRE_LEN].copy_from_slice(&fin);
                                    tx_pos = 0;
                                    tx_stops[0] = FrameHeader::WIRE_LEN;
                                    tx_stop_idx = 0;
                                    tx_stop_count = 1;
                                } else {
                                    // Fix #0: Client called `shutdown(SHUT_WR)` BEFORE receiving
                                    // any origin payload. AnyTLS `cmdFIN` is full bidirectional
                                    // stream close on real servers (`mihomo`/`sing-box`), so defer
                                    // `cmdFIN` until the server finishes sending its response!
                                    uplink_done = true;
                                    defer_local_fin = true;
                                    session.client_half_closed_early = true;
                                    session.fin_sent_after_payload_rx = false;
                                }
                                made_progress = true;
                            } else {
                                if first_up_at.is_none() {
                                    first_up_at = Some(Instant::now());
                                }
                                up_bytes = up_bytes.saturating_add(n as u64);
                                session.maybe_demote_bulk_dscp(n as u64);
                                let hdr = FrameHeader {
                                    command: FrameCommand::Psh,
                                    stream_id,
                                    length: n as u16,
                                }
                                .encode();
                                tx_buf[..FrameHeader::WIRE_LEN].copy_from_slice(&hdr);
                                let wire_end = FrameHeader::WIRE_LEN + n;
                                tx_stop_count = build_uplink_tx_stops(
                                    tx_buf,
                                    wire_end,
                                    &session.padding_scheme,
                                    &mut session.padding_state,
                                    &mut tx_stops,
                                );
                                tx_pos = 0;
                                tx_stop_idx = 0;
                                let mut prev = 0usize;
                                let mut recs = 0u64;
                                for &s_end in &tx_stops[..tx_stop_count] {
                                    recs = recs.saturating_add(tls_records_for_write(
                                        s_end.saturating_sub(prev),
                                    ));
                                    prev = s_end;
                                }
                                local_up_frames = local_up_frames.saturating_add(1);
                                local_up_bytes = local_up_bytes.saturating_add(n as u64);
                                local_up_records = local_up_records.saturating_add(recs);
                                made_progress = true;
                            }
                        }
                        Poll::Ready(Err(_)) => {
                            tx_fin_queued = true;
                            session.fin_sent_after_payload_rx =
                                down_bytes > 0 || session.saw_payload_rx;
                            session.local_fin_sent = true;
                            session.enter_draining(Instant::now());
                            let fin = FrameHeader {
                                command: FrameCommand::Fin,
                                stream_id,
                                length: 0,
                            }
                            .encode();
                            tx_buf[..FrameHeader::WIRE_LEN].copy_from_slice(&fin);
                            tx_pos = 0;
                            tx_stops[0] = FrameHeader::WIRE_LEN;
                            tx_stop_idx = 0;
                            tx_stop_count = 1;
                            made_progress = true;
                        }
                        Poll::Pending => {
                            client_rd_pending = true;
                        }
                    }
                }
            }

            // Phase E: Termination & Half-Close / Drain-After-FIN idle timers.
            // On `client_write_err`, wait until any in-progress uplink frame (or queued cmdFIN)
            // finishes flushing so the tunnel stays strictly frame-aligned before exiting.
            let tx_flushed = tunnel_write_err || (tx_stop_idx == tx_stop_count && !tx_need_flush);
            if upstream_aborted
                || (client_write_err && tx_flushed)
                || (tunnel_write_err && remote_done && iov_head == iov_tail)
            {
                return Poll::Ready(());
            }

            let uplink_quiescent = uplink_done
                && !tx_need_flush
                && tx_stop_idx == tx_stop_count
                && pong_head == pong_tail;
            let downlink_quiescent = remote_done && !need_client_shutdown && iov_head == iov_tail;
            if uplink_quiescent && downlink_quiescent {
                return Poll::Ready(());
            }

            if uplink_quiescent && !downlink_quiescent {
                if timer_mode != TimerMode::HalfCloseIdle {
                    timer_mode = TimerMode::HalfCloseIdle;
                    let hc_window =
                        if session.allow_fast_half_close && session.fin_sent_after_payload_rx {
                            HALF_CLOSE_GRACE_AFTER_RX
                        } else {
                            HALF_CLOSE_IDLE
                        };
                    sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + hc_window);
                }
                if sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
            } else if downlink_quiescent && !uplink_quiescent {
                if timer_mode != TimerMode::DrainAfterFin {
                    timer_mode = TimerMode::DrainAfterFin;
                    sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + DRAIN_AFTER_FIN);
                }
                if sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
            }

            if !made_progress {
                // Only discard scratch at a clean boundary. A short write
                // still owns its frame, and vectored slices can refer to
                // bytes that have already been parsed but not yet sent.
                PooledBuf::park_pair(
                    &mut tx_slot,
                    &mut rx_slot,
                    tx_stop_idx == tx_stop_count && !tx_need_flush,
                    rx_parse_pos == rx_filled && iov_head == iov_tail,
                );
                return Poll::Pending;
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;

    // Fix #0: When client cleanly half-closed before receiving payload, we deferred `cmdFIN` so
    // the AnyTLS server kept the origin connection alive. Now that the server finished (or idle
    // timeout fired), send `cmdFIN` so mutual close completes and the warm session recycles cleanly!
    // If writing/flushing `FIN` times out or errors, mark `tunnel_write_err` so the potentially
    // half-written TLS stream is strictly marked `Dead` and NEVER recycled back into the warm pool.
    if defer_local_fin
        && !session.local_fin_sent
        && !upstream_aborted
        && !tunnel_write_err
        && !matches!(
            timeout(Duration::from_millis(100), session.send_fin_owned()).await,
            Ok(Ok(()))
        )
    {
        tunnel_write_err = true;
        session.state = AnyTlsSessionState::Dead;
    }

    // On client mid-transfer write abort (`EPIPE`/`ECONNRESET`) under WP3, send a bounded `FIN`
    // so the server stops sending and `finish_and_try_recycle` can run the bounded 64 KiB / 2 s
    // drain-before-reuse guard (dropping the session if residual download bytes exceed budget).
    if client_write_err && !upstream_aborted && !tunnel_write_err && session.allow_fast_half_close {
        session.client_aborted_write = true;
        if !session.local_fin_sent
            && !matches!(
                timeout(Duration::from_millis(100), session.send_fin_owned()).await,
                Ok(Ok(()))
            )
        {
            tunnel_write_err = true;
            session.state = AnyTlsSessionState::Dead;
        }
    }

    if local_up_frames > 0 {
        DP_UPLINK_FRAMES.fetch_add(local_up_frames, Ordering::Relaxed);
    }
    if local_up_bytes > 0 {
        DP_UPLINK_BYTES.fetch_add(local_up_bytes, Ordering::Relaxed);
    }
    if local_up_records > 0 {
        DP_UPLINK_TLS_RECORDS.fetch_add(local_up_records, Ordering::Relaxed);
    }
    if local_down_frames > 0 {
        DP_DOWNLINK_FRAMES.fetch_add(local_down_frames, Ordering::Relaxed);
    }
    if local_down_bytes > 0 {
        DP_DOWNLINK_BYTES.fetch_add(local_down_bytes, Ordering::Relaxed);
    }
    if local_unknown_cmds > 0 {
        DP_UNKNOWN_CMDS.fetch_add(local_unknown_cmds, Ordering::Relaxed);
    }

    // Preserve any unparsed trailing bytes after remote FIN (empty in normal close -> 0 alloc).
    if rx_parse_pos < rx_filled {
        let mut leftover = Vec::with_capacity(
            (rx_filled - rx_parse_pos)
                + session.rx_carry.len().saturating_sub(session.rx_carry_pos),
        );
        leftover.extend_from_slice(&rx_slot[rx_parse_pos..rx_filled]);
        if session.rx_carry_pos < session.rx_carry.len() {
            leftover.extend_from_slice(&session.rx_carry[session.rx_carry_pos..]);
        }
        session.rx_carry = leftover;
        session.rx_carry_pos = 0;
    }

    if upstream_aborted || tunnel_write_err || session.draining_budget_exceeded {
        session.state = AnyTlsSessionState::Dead;
    } else if client_write_err {
        if session.client_aborted_write && session.local_fin_sent && !session.remote_fin_seen {
            session.enter_draining(Instant::now());
        } else {
            session.state = AnyTlsSessionState::Dead;
        }
    } else if session.local_fin_sent
        && session.remote_fin_seen
        && session.rx_carry_pos == session.rx_carry.len()
    {
        session.state = AnyTlsSessionState::WarmIdle;
    } else if session.local_fin_sent && !session.remote_fin_seen {
        session.enter_draining(Instant::now());
    } else {
        session.state = AnyTlsSessionState::Dead;
    }

    RelayOutcome {
        up: up_bytes,
        down: down_bytes,
        upstream_aborted,
        first_up_at,
        first_down_at,
        tcp_info: None,
    }
}

/// Zero-loopback, ultra-low-memory (`~28 KiB`) `AnyTLS` v2 node latency probe supporting BOTH
/// plain `http://` (zero inner TLS, zero `duplex`, zero extra task, 1-flight coalesced `GET /generate_204`)
/// and `https://` URLs.
///
/// When `unified_delay` is `true` (matching Mihomo `unified-delay: true` / Loon / Shadowrocket),
/// reports the true post-handshake 1-RTT HTTP 204 round-trip latency instead of inflating the
/// reading with 3–5× cold TCP + outer/inner TLS handshakes.
#[allow(clippy::too_many_lines)]
pub async fn probe_anytls_node_fast(
    node: &AnyTlsNodeConfig,
    addresses: &[IpAddr],
    url_str: &str,
    probe_timeout: Duration,
    unified_delay: bool,
    pool: Option<&Arc<AnyTlsSessionPool>>,
) -> Result<f64, RuntimeError> {
    let (is_https, host, port, path) = parse_probe_url(url_str)?;
    let target = SocksTarget::from_host_port(&host, port)
        .map_err(|_| RuntimeError::Protocol("invalid health probe target".into()))?;
    let authority = if (!is_https && port == 80) || (is_https && port == 443) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Lave/2.0\r\nConnection: close\r\n\r\n"
    );
    let cold_started = Instant::now();

    timeout(probe_timeout, async {
        if !is_https {
            // Fast Path 1: Plain HTTP inside TLS-1.3 AnyTLS tunnel (ZERO inner TLS, ZERO duplex,
            // ZERO extra task, ~28 KiB total RAM -> supports 24-48 concurrent probes effortlessly!).
            let attempt = PlainProbe {
                password: &node.password,
                target: &target,
                request: req.as_bytes(),
                unified_delay,
                cold_started,
            };
            // A warm pooled session is borrowed, not consumed: once the probe has its answer the
            // session goes back to the pool, so a full sweep no longer empties the active node's
            // 0-RTT pool. A session that died while idle gets one cold retry.
            if let Some(p) = pool {
                let borrowed = if p.is_wp3_enabled() {
                    p.take_wp3(&node.name).await
                } else {
                    p.take(&node.name).map(CheckedOutSession::from)
                };
                if let Some(checked) = borrowed {
                    let stream_id = checked.next_stream_id;
                    let frame = FrameReadState {
                        carry: std::io::Cursor::new(checked.rx_carry),
                        previous: checked.draining,
                        server_settings: checked.server_settings,
                        ..FrameReadState::default()
                    };
                    match attempt
                        .run(checked.tls_stream, stream_id, Some(frame))
                        .await
                    {
                        Ok((ms, reader)) => {
                            let pool = Arc::clone(p);
                            let node_name = node.name.clone();
                            tokio::spawn(async move {
                                return_probe_session(reader, stream_id, &node_name, &pool).await;
                            });
                            return Ok(ms);
                        }
                        Err(ProbeFailure {
                            stale: false,
                            error,
                        }) => return Err(error),
                        Err(ProbeFailure { stale: true, .. }) => p.record_miss(),
                    }
                }
            }
            let (tls_stream, _) = connect_anytls_tls_with_options(
                node,
                addresses,
                probe_timeout,
                PROBE_HAPPY_EYEBALLS_STAGGER,
                2,
            )
            .await?;
            return attempt
                .run(tls_stream, 1, None)
                .await
                .map(|(ms, _)| ms)
                .map_err(|f| f.error);
        }

        // Fast Path 2: HTTPS probe URL using 0-RTT coalesced AnyTLS open (skips wasted SynAck RTT).
        // The inner TLS session is torn down after the status line, which would destroy a
        // pooled session, so HTTPS probes always use a fresh connection.
        let (any_reader, any_writer) = {
            let (mut tls_stream, _) = connect_anytls_tls_with_options(
                node,
                addresses,
                probe_timeout,
                PROBE_HAPPY_EYEBALLS_STAGGER,
                2,
            )
            .await?;
            let mut open_wire = Vec::with_capacity(140);
            encode_session_open(&node.password, 1, &target, &[], &mut open_wire);
            tls_stream.write_all(&open_wire).await?;
            tls_stream.flush().await?;
            let (read_half, write_half) = tokio::io::split(tls_stream);
            let writer = AnyTlsWriter {
                stream_id: 1,
                inner: Arc::new(Mutex::new(write_half)),
                local_fin_sent: Arc::new(AtomicBool::new(false)),
                flags: Arc::default(),
            };
            let reader = AnyTlsReader {
                stream_id: 1,
                reader: BufReader::with_capacity(ANYTLS_PROBE_READ_BUF_CAP, read_half),
                writer: writer.clone(),
                pending: Vec::new(),
                pending_pos: 0,
                frame: Box::default(),
                remote_fin_seen: false,
                saw_any_server_event: false,
                from_pool: false,
                node_name: node.name.clone(),
                pool: None,
                peer_ip: None,
                retrans_start: 0,
                transferred_bytes: 0,
            };
            (reader, writer)
        };

        let (mut app_side, mut bridge_side) = tokio::io::duplex(8_192);
        let pump = tokio::spawn(async move {
            let (br, bw) = tokio::io::split(&mut bridge_side);
            let _ = relay_tcp_over_anytls(br, bw, any_reader, any_writer, |_| {}).await;
        });

        let connector = build_platform_tls_connector()?;
        let sni = ServerName::try_from(host.clone())
            .map_err(|_| RuntimeError::Tls("invalid health probe SNI".into()))?;
        let mut tls = connector
            .connect(sni, &mut app_side)
            .await
            .map_err(|e| RuntimeError::Tls(e.to_string()))?;

        let rtt_started = Instant::now();
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;

        let mut resp = Vec::with_capacity(256);
        let mut chunk = [0u8; 512];
        loop {
            let n = tls.read(&mut chunk).await?;
            if n == 0 {
                pump.abort();
                return Err(RuntimeError::Protocol(
                    "health probe EOF before headers".into(),
                ));
            }
            resp.extend_from_slice(&chunk[..n]);
            if let Some(line_end) = resp.windows(2).position(|w| w == b"\r\n") {
                let elapsed = if unified_delay {
                    rtt_started.elapsed()
                } else {
                    cold_started.elapsed()
                };
                pump.abort();
                validate_http_status_line(&resp[..line_end])?;
                return Ok(elapsed.as_secs_f64() * 1000.0);
            }
            if resp.len() > 8_192 {
                pump.abort();
                return Err(RuntimeError::Protocol(
                    "health probe oversized headers".into(),
                ));
            }
        }
    })
    .await
    .map_err(|_| RuntimeError::Timeout)?
}

/// A plain-HTTP health probe over one `AnyTLS` stream.
struct PlainProbe<'a> {
    password: &'a str,
    target: &'a SocksTarget,
    request: &'a [u8],
    unified_delay: bool,
    cold_started: Instant,
}

/// Why a probe attempt failed. `stale` marks a warm session that died before the server
/// answered anything, which deserves a cold retry rather than a failed verdict.
#[derive(Debug)]
struct ProbeFailure {
    stale: bool,
    error: RuntimeError,
}

async fn answer_heartbeat<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    stream_id: u32,
) -> std::io::Result<()> {
    let pong = FrameHeader {
        command: FrameCommand::HeartResponse,
        stream_id,
        length: 0,
    }
    .encode();
    stream.write_all(&pong).await?;
    stream.flush().await
}

/// Reads one frame, returning its header and payload.
#[cfg(test)]
async fn read_frame<S: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
) -> Result<(FrameHeader, Vec<u8>), RuntimeError> {
    let mut raw = [0u8; FrameHeader::WIRE_LEN];
    reader.read_exact(&mut raw).await?;
    let header = FrameHeader::decode(raw)
        .map_err(|_| RuntimeError::Protocol("invalid anytls probe header".into()))?;
    let mut payload = vec![0u8; usize::from(header.length)];
    if !payload.is_empty() {
        reader.read_exact(&mut payload).await?;
    }
    Ok((header, payload))
}

struct ProbeReader<S> {
    io: BufReader<S>,
    frame: FrameReadState,
}

impl<S> std::fmt::Debug for ProbeReader<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbeReader").finish_non_exhaustive()
    }
}

impl<S: AsyncRead + Unpin> ProbeReader<S> {
    async fn read(&mut self) -> Result<FrameHeader, RuntimeError> {
        self.frame
            .read_next(&mut self.io, None)
            .await?
            .ok_or_else(|| RuntimeError::Protocol("probe EOF before FIN".into()))
    }
}

impl PlainProbe<'_> {
    /// Sends the request on `stream_id` and returns the latency plus the stream (positioned
    /// after the status line) so a warm session can be returned to the pool.
    async fn run<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        mut stream: S,
        stream_id: u32,
        warm_frame: Option<FrameReadState>,
    ) -> Result<(f64, ProbeReader<S>), ProbeFailure> {
        let is_warm = warm_frame.is_some();
        let fail = |answered: bool, error: RuntimeError| ProbeFailure {
            stale: is_warm && !answered,
            error,
        };
        let rtt_started = Instant::now();
        let mut wire = Vec::with_capacity(192 + self.request.len());
        if is_warm {
            encode_open_stream(stream_id, self.target, &mut wire);
            encode_frame(FrameCommand::Psh, stream_id, self.request, &mut wire);
        } else {
            encode_session_open(
                self.password,
                stream_id,
                self.target,
                self.request,
                &mut wire,
            );
        }
        let sent = async {
            stream.write_all(&wire).await?;
            stream.flush().await
        };
        if let Err(e) = sent.await {
            return Err(fail(false, e.into()));
        }

        let mut reader = ProbeReader {
            io: BufReader::with_capacity(ANYTLS_PROBE_READ_BUF_CAP, stream),
            frame: warm_frame.unwrap_or_default(),
        };
        let mut answered = false;
        let mut resp = Vec::new();
        loop {
            let header = reader.read().await.map_err(|e| fail(answered, e))?;
            let payload = &reader.frame.payload;
            let ours = header.stream_id == stream_id;
            match header.command {
                FrameCommand::SynAck if ours => {
                    answered = true;
                    if !payload.is_empty() {
                        let e = RuntimeError::Protocol("anytls probe synack error".into());
                        return Err(fail(true, e));
                    }
                }
                FrameCommand::Psh if ours => {
                    answered = true;
                    let scan_from = resp.len().saturating_sub(1);
                    let bytes = if resp.is_empty() {
                        payload.as_slice()
                    } else {
                        resp.extend_from_slice(payload);
                        resp.as_slice()
                    };
                    if let Some(end) = bytes[scan_from..].windows(2).position(|w| w == b"\r\n") {
                        let line_end = scan_from + end;
                        let elapsed = if self.unified_delay {
                            rtt_started.elapsed()
                        } else {
                            self.cold_started.elapsed()
                        };
                        validate_http_status_line(&bytes[..line_end]).map_err(|e| fail(true, e))?;
                        return Ok((elapsed.as_secs_f64() * 1000.0, reader));
                    }
                    if bytes.len() > 8_192 {
                        let e = RuntimeError::Protocol("probe oversized headers".into());
                        return Err(fail(true, e));
                    }
                    if resp.is_empty() {
                        resp.extend_from_slice(payload);
                    }
                }
                FrameCommand::Fin if ours => {
                    let e = RuntimeError::Protocol("probe EOF before status".into());
                    return Err(fail(answered, e));
                }
                FrameCommand::Alert => {
                    let e = RuntimeError::Protocol("anytls probe alert".into());
                    return Err(fail(answered, e));
                }
                FrameCommand::HeartRequest => {
                    let _ = answer_heartbeat(reader.io.get_mut(), header.stream_id).await;
                }
                _ => {}
            }
        }
    }
}

/// Reads the rest of a probe stream up to its `FIN` (bounded in time and size) and closes our
/// side. Returns `true` when the session is clean and can carry another stream.
async fn finish_probe_stream<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    reader: &mut ProbeReader<S>,
    stream_id: u32,
) -> bool {
    timeout(Duration::from_millis(800), async {
        let mut budget = 16_384usize;
        loop {
            let header = reader.read().await.ok()?;
            budget = budget.checked_sub(reader.frame.payload.len())?;
            match header.command {
                FrameCommand::Fin if header.stream_id == stream_id => break,
                FrameCommand::Alert => return None,
                FrameCommand::HeartRequest => {
                    answer_heartbeat(reader.io.get_mut(), header.stream_id)
                        .await
                        .ok()?;
                }
                _ => {}
            }
        }
        if !reader.io.buffer().is_empty() || !reader.frame.clean_boundary() {
            return None;
        }
        let fin = FrameHeader {
            command: FrameCommand::Fin,
            stream_id,
            length: 0,
        }
        .encode();
        let stream = reader.io.get_mut();
        stream.write_all(&fin).await.ok()?;
        stream.flush().await.ok()
    })
    .await
    .is_ok_and(|out| out.is_some())
}

/// Returns a warm session borrowed by a probe to the pool for the next business stream.
async fn return_probe_session(
    mut reader: ProbeReader<AnyTlsTransport>,
    stream_id: u32,
    node_name: &str,
    pool: &Arc<AnyTlsSessionPool>,
) {
    if stream_id >= u32::MAX - 1 || !finish_probe_stream(&mut reader, stream_id).await {
        return;
    }
    let tls_stream = reader.io.into_inner();
    let peer_ip = tls_stream
        .get_ref()
        .0
        .get_ref()
        .peer_addr()
        .ok()
        .map(|a| a.ip());
    let padding_scheme = pool.padding_scheme_for(node_name);
    let idle = IdleAnyTlsSession {
        tls_stream,
        next_stream_id: stream_id + 1,
        last_used: Instant::now(),
        last_used_wall: SystemTime::now(),
        server_settings: reader.frame.server_settings,
        padding_scheme,
        padding_state: PaddingSessionState::completed(),
        peer_ip,
    };
    if pool.is_wp3_enabled() {
        pool.put_wp3(node_name, idle, None, Vec::new(), false);
    } else {
        pool.put(node_name, idle, false);
    }
}

fn validate_http_status_line(line_bytes: &[u8]) -> Result<(), RuntimeError> {
    let line = std::str::from_utf8(line_bytes)
        .map_err(|_| RuntimeError::Protocol("non-utf8 health status".into()))?;
    let code: u16 = line
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| RuntimeError::Protocol("malformed health status".into()))?;
    if !(200..400).contains(&code) {
        return Err(RuntimeError::Protocol(format!("health HTTP {code}")));
    }
    Ok(())
}

/// Zero-loopback HTTP/HTTPS health probe directly inside `AnyTLS` (unified 1-RTT delay).
pub async fn measure_anytls_https_health(
    node: &AnyTlsNodeConfig,
    addresses: &[IpAddr],
    url_str: &str,
    probe_timeout: Duration,
) -> Result<f64, RuntimeError> {
    probe_anytls_node_fast(node, addresses, url_str, probe_timeout, true, None).await
}

/// Strict `http://` or `https://` URL parser for node probes.
pub fn parse_probe_url(url: &str) -> Result<(bool, String, u16, String), RuntimeError> {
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
        return Err(RuntimeError::Protocol("expected http or https URL".into()));
    };
    let (host, port, path) = parse_authority_and_path(rest, default_port)?;
    Ok((is_https, host, port, path))
}

/// Minimal strict `https://host[:port][/path[?query]]` parser (rejects userinfo/fragments).
pub fn parse_https_url(url: &str) -> Result<(String, u16, String), RuntimeError> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("HTTPS://"))
        .ok_or_else(|| RuntimeError::Protocol("expected https URL".into()))?;
    parse_authority_and_path(rest, 443)
}

fn parse_authority_and_path(
    rest: &str,
    default_port: u16,
) -> Result<(String, u16, String), RuntimeError> {
    if rest.contains('#') {
        return Err(RuntimeError::Protocol("URL fragment not allowed".into()));
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(RuntimeError::Protocol("invalid URL authority".into()));
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (ip_part, after) = bracketed
            .split_once(']')
            .ok_or_else(|| RuntimeError::Protocol("unclosed IPv6 host".into()))?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| RuntimeError::Protocol("invalid URL port".into()))?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(RuntimeError::Protocol("invalid IPv6 authority".into()));
        };
        (ip_part.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| RuntimeError::Protocol("invalid URL port".into()))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };
    if host.is_empty() || port == 0 {
        return Err(RuntimeError::Protocol("empty host or zero port".into()));
    }
    Ok((host, port, path))
}

#[cfg(all(test, feature = "perf-probe"))]
mod history_probe;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn first_connected_socket_does_not_wait_for_aaaa() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer = listener.local_addr().unwrap();
        let tcp = dial_tcp_with_tail(
            &[peer.ip()],
            peer.port(),
            Duration::from_secs(2),
            0,
            Some(Box::pin(std::future::pending())),
        )
        .await
        .unwrap();
        assert_eq!(tcp.peer_addr().unwrap(), peer);
        assert!(tcp.nodelay().unwrap());
        let (_, addr) = listener.accept().await.unwrap();
        assert_eq!(addr, tcp.local_addr().unwrap());
    }

    #[tokio::test]
    async fn refused_first_socket_still_uses_late_ipv6_candidate() {
        // IPv4 and IPv6 ephemeral allocations are independent. Reserve the
        // IPv4 socket without listening so another service cannot answer.
        let mut retries = 7;
        let (_listener, _reserved, peer) = loop {
            let listener = match TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await {
                Ok(listener) => listener,
                Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => return,
                Err(e) => panic!("IPv6 listener failed: {e}"),
            };
            let peer = listener.local_addr().unwrap();
            let reserved = tokio::net::TcpSocket::new_v4().unwrap();
            match reserved.bind(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), peer.port())) {
                Ok(()) => break (listener, reserved, peer),
                Err(e) if retries > 0 && e.kind() == std::io::ErrorKind::AddrInUse => retries -= 1,
                Err(e) => panic!("IPv4 reservation failed: {e}"),
            }
        };
        let tcp = dial_tcp_with_tail(
            &[Ipv4Addr::LOCALHOST.into()],
            peer.port(),
            Duration::from_secs(2),
            0,
            Some(Box::pin(async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                vec![peer.ip()]
            })),
        )
        .await
        .unwrap();
        assert_eq!(tcp.peer_addr().unwrap(), peer);
        assert!(tcp.nodelay().unwrap());
    }

    /// Shape of the fingerprint-less `AnyTLS` nodes 织渡 serves to `anytls-ca` clients (seen live
    /// on 2026-12-03): bare-IP server, unrelated SNI, `h2` only, `skip-cert-verify`, and a
    /// `client-fingerprint` hint. They must compile into a profile and dial in insecure mode.
    #[test]
    fn zhidu_fingerprintless_anytls_profile_nodes_compile_to_insecure_mode() {
        let profile = br#"{
            "version": 1, "sourceSHA256": "x",
            "nodes": [
                {"name": "HK Edge 01", "type": "anytls", "server": "203.0.113.7", "port": 8443,
                 "password": "p", "sni": "edge.example.net", "alpn": ["h2"], "udp": true,
                 "skip-cert-verify": true, "client-fingerprint": "chrome"},
                {"name": "JP Edge 01", "type": "anytls", "server": "jp.example.org", "port": 443,
                 "password": "p", "sni": "cdn.example.com", "alpn": ["h2"], "udp": true,
                 "client-fingerprint": "chrome"}
            ],
            "groups": [{"name": "Proxy", "type": "select", "proxies": ["HK Edge 01", "JP Edge 01"]}],
            "rules": [{"target": "Proxy", "atoms": []}],
            "providers": {}, "geo": {}, "settings": {"mode": "rule"}
        }"#;
        let compiled = lave_core::profile::CompiledRoutingProfile::from_json_bytes(profile)
            .expect("fingerprint-less AnyTLS profile compiles");
        let hk = AnyTlsNodeConfig::from_profile_node(&compiled.nodes["HK Edge 01"]).unwrap();
        assert_eq!(hk.cert_mode, NodeCertMode::Insecure);
        assert_eq!(
            (hk.host.as_str(), hk.sni.as_str()),
            ("203.0.113.7", "edge.example.net")
        );
        let jp = AnyTlsNodeConfig::from_profile_node(&compiled.nodes["JP Edge 01"]).unwrap();
        assert_eq!(jp.cert_mode, NodeCertMode::SystemCa);
    }

    #[tokio::test]
    async fn happy_eyeballs_races_past_unreachable_address() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        // Interleave an unreachable TEST-NET IPv4/IPv6 with real localhost;
        // Happy-Eyeballs must succeed in well under 1s instead of stalling 10s.
        let addrs = [
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ];
        let t0 = Instant::now();
        let stream = dial_tcp_happy_eyeballs(&addrs, port, Duration::from_secs(3))
            .await
            .expect("happy eyeballs should connect via localhost");
        assert!(t0.elapsed() < Duration::from_secs(2));
        drop(stream);
        let _ = accept.await;
    }

    #[tokio::test]
    async fn idle_tcp_liveness_detects_peer_fin() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let client = client.unwrap();
        let (server_stream, _) = server.unwrap();

        // Live idle TCP socket must report alive via non-blocking peek.
        assert!(is_idle_tcp_alive(&client));

        // After peer closes cleanly (FIN), the pooled socket must immediately read dead
        // so it is evicted before falsely claiming a 0-RTT pool hit.
        drop(server_stream);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!is_idle_tcp_alive(&client));
    }

    fn frame(command: FrameCommand, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = FrameHeader {
            command,
            stream_id,
            length: u16::try_from(payload.len()).unwrap(),
        }
        .encode()
        .to_vec();
        out.extend_from_slice(payload);
        out
    }

    fn probe(target: &SocksTarget) -> PlainProbe<'_> {
        PlainProbe {
            password: "pw",
            target,
            request: b"GET /generate_204 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            unified_delay: true,
            cold_started: Instant::now(),
        }
    }

    #[tokio::test]
    async fn probe_borrows_a_warm_stream_and_hands_it_back_clean() {
        let target = SocksTarget::from_host_port("www.gstatic.com", 80).unwrap();
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut seen = vec![0u8; 512];
            let _ = server.read(&mut seen).await.unwrap();
            let mut reply = frame(FrameCommand::SynAck, 7, &[]);
            reply.extend(frame(
                FrameCommand::Psh,
                7,
                b"HTTP/1.1 204 No Content\r\n\r\n",
            ));
            reply.extend(frame(FrameCommand::Fin, 7, &[]));
            server.write_all(&reply).await.unwrap();
            // The client must close its side of stream 7 before the session is pooled again.
            let mut fin = [0u8; FrameHeader::WIRE_LEN];
            server.read_exact(&mut fin).await.unwrap();
            FrameHeader::decode(fin).unwrap()
        });
        let (ms, mut reader) = probe(&target)
            .run(client, 7, Some(FrameReadState::default()))
            .await
            .unwrap();
        assert!(ms >= 0.0);
        assert!(finish_probe_stream(&mut reader, 7).await);
        let fin = server_task.await.unwrap();
        assert_eq!((fin.command, fin.stream_id), (FrameCommand::Fin, 7));
    }

    #[tokio::test]
    async fn probe_preserves_monitor_carry_previous_budget_and_status_fragments() {
        let target = SocksTarget::from_host_port("probe.example", 80).unwrap();
        for exceeded in [false, true] {
            let mut wire = frame(FrameCommand::Psh, 6, b"HTTP/1.1 500 old\r\n");
            wire.extend(frame(FrameCommand::Fin, 6, &[]));
            wire.extend(frame(FrameCommand::ServerSettings, 0, b"v=2\n"));
            wire.extend(frame(FrameCommand::Psh, 7, b"HTTP/1.1 204 OK\r"));
            wire.extend(frame(FrameCommand::Psh, 7, b"\n\r\n"));
            wire.extend(frame(FrameCommand::Fin, 7, &[]));
            let mut previous = DrainingStreamGuard::new(6, Instant::now());
            if exceeded {
                previous.discarded_bytes = DRAINING_MAX_RESIDUAL_BYTES;
            }
            let state = FrameReadState {
                carry: std::io::Cursor::new(wire[..4].to_vec()),
                previous: Some(previous),
                ..FrameReadState::default()
            };
            let (client, mut server) = tokio::io::duplex(4096);
            server.write_all(&wire[4..]).await.unwrap();
            let result = probe(&target).run(client, 7, Some(state)).await;
            if exceeded {
                let e = result.unwrap_err();
                assert!(e.stale && e.error.to_string().contains("drain budget"));
            } else {
                let (_, mut reader) = result.unwrap();
                assert_eq!(reader.frame.server_settings.version, 2);
                assert!(finish_probe_stream(&mut reader, 7).await);
            }
        }
    }

    #[tokio::test]
    async fn dead_warm_stream_is_stale_but_a_dead_cold_one_is_a_failure() {
        let target = SocksTarget::from_host_port("www.gstatic.com", 80).unwrap();
        for warm in [true, false] {
            let (client, server) = tokio::io::duplex(4096);
            drop(server);
            let failure = probe(&target)
                .run(client, 3, warm.then(FrameReadState::default))
                .await
                .unwrap_err();
            assert_eq!(failure.stale, warm);
        }
        // Once the server has answered, a later failure is the node's fault, not staleness.
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut seen = vec![0u8; 512];
            let _ = server.read(&mut seen).await;
            let _ = server.write_all(&frame(FrameCommand::SynAck, 3, &[])).await;
        });
        let failure = probe(&target)
            .run(client, 3, Some(FrameReadState::default()))
            .await
            .unwrap_err();
        assert!(!failure.stale);
    }

    /// Adversarial partial-read / partial-write wrapper over `DuplexStream` that fragments reads
    /// and writes into pseudorandom `1..=max_step` byte pieces and injects `Poll::Pending` yields.
    struct AdversarialIo {
        inner: tokio::io::DuplexStream,
        rng: u64,
        max_step: usize,
        inject_pending: bool,
    }

    impl AdversarialIo {
        fn new(inner: tokio::io::DuplexStream, seed: u64, max_step: usize) -> Self {
            Self {
                inner,
                rng: seed,
                max_step: max_step.max(1),
                inject_pending: true,
            }
        }

        fn next_step(&mut self) -> usize {
            self.rng = self
                .rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            1 + ((self.rng >> 33) as usize % self.max_step)
        }
    }

    impl AsyncRead for AdversarialIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.inject_pending && self.next_step().is_multiple_of(5) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let cap = buf.remaining().min(self.next_step());
            let mut sub = ReadBuf::new(&mut buf.initialize_unfilled()[..cap]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
                Poll::Ready(Ok(())) => {
                    let n = sub.filled().len();
                    buf.advance(n);
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        }
    }

    impl AsyncWrite for AdversarialIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.inject_pending && self.next_step().is_multiple_of(5) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let cap = buf.len().min(self.next_step());
            Pin::new(&mut self.inner).poll_write(cx, &buf[..cap])
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl SocketTosControl for AdversarialIo {}

    #[tokio::test]
    async fn wp2_fuzz_partial_write_and_short_read_byte_exact_integrity() {
        let (client_app, client_side) = tokio::io::duplex(16_384);
        let (tunnel_side, mock_server) = tokio::io::duplex(16_384);

        let scheme = Arc::new(PaddingScheme::default_scheme());
        let mut session = AnyTlsSession::new_for_test(
            AdversarialIo::new(tunnel_side, 0xCAFE, 23),
            11,
            scheme,
            false,
        );
        let adv_client = AdversarialIo::new(client_side, 0xBEEF, 19);

        let up_expected: Vec<u8> = (0..131_072u32)
            .map(|i| (i.wrapping_mul(73).wrapping_add(17) & 0xFF) as u8)
            .collect();
        let down_expected: Vec<u8> = (0..131_072u32)
            .map(|i| (i.wrapping_mul(41).wrapping_add(99) & 0xFF) as u8)
            .collect();

        let relay = tokio::spawn(async move {
            let outcome = relay_tcp_anytls_owned(adv_client, &mut session, |_| {}).await;
            (outcome, session.state())
        });

        let down_to_send = down_expected.clone();
        let srv = tokio::spawn(async move {
            let mut got_up = Vec::new();
            let mut rng = 0x1357_2468_u64;
            let mut sent_pos = 0usize;
            // Drive interleaved server downlink writes (including >32 KiB 65535B jumbo frame!)
            // and uplink reads simultaneously.
            let (mut sr, mut sw) = tokio::io::split(mock_server);
            let reader_fut = async move {
                loop {
                    let mut raw = [0u8; FrameHeader::WIRE_LEN];
                    sr.read_exact(&mut raw).await.unwrap();
                    let h = FrameHeader::decode_infallible(raw);
                    let mut body = vec![0u8; usize::from(h.length)];
                    if !body.is_empty() {
                        sr.read_exact(&mut body).await.unwrap();
                    }
                    match h.command {
                        FrameCommand::Psh if h.stream_id == 11 => got_up.extend_from_slice(&body),
                        FrameCommand::Fin if h.stream_id == 11 => break,
                        _ => {}
                    }
                }
                got_up
            };
            let writer_fut = async move {
                // First send one maximum-size 65535-byte frame to exercise >32 KiB StreamPsh!
                let first_len = down_to_send.len().min(65_535);
                sw.write_all(&frame(FrameCommand::Psh, 11, &down_to_send[..first_len]))
                    .await
                    .unwrap();
                sent_pos += first_len;
                while sent_pos < down_to_send.len() {
                    rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    let step =
                        (1 + ((rng >> 33) as usize % 4096)).min(down_to_send.len() - sent_pos);
                    sw.write_all(&frame(
                        FrameCommand::Psh,
                        11,
                        &down_to_send[sent_pos..sent_pos + step],
                    ))
                    .await
                    .unwrap();
                    sent_pos += step;
                }
                sw.write_all(&frame(FrameCommand::Fin, 11, &[]))
                    .await
                    .unwrap();
                sw.flush().await.unwrap();
            };
            let (got_up, ()) = tokio::join!(reader_fut, writer_fut);
            got_up
        });

        let up_to_send = up_expected.clone();
        let (mut cr, mut cw) = tokio::io::split(client_app);
        let client_write = async move {
            cw.write_all(&up_to_send).await.unwrap();
            cw.shutdown().await.unwrap();
        };
        let client_read = async move {
            let mut got = Vec::new();
            cr.read_to_end(&mut got).await.unwrap();
            got
        };
        let ((), got_down) = tokio::join!(client_write, client_read);
        let got_up = srv.await.unwrap();
        let (outcome, final_state) = relay.await.unwrap();

        assert_eq!(got_up, up_expected);
        assert_eq!(got_down, down_expected);
        assert_eq!(outcome.up, up_expected.len() as u64);
        assert_eq!(outcome.down, down_expected.len() as u64);
        assert!(!outcome.upstream_aborted);
        assert_eq!(final_state, AnyTlsSessionState::WarmIdle);
    }

    #[tokio::test]
    async fn wp2_coalesced_frames_span_multiple_full_iov_batches_and_keep_post_fin_bytes() {
        let (mut app, client) = tokio::io::duplex(5);
        let (tunnel, mut peer) = tokio::io::duplex(4096);
        let mut session = AnyTlsSession::new_for_test(
            tunnel,
            11,
            Arc::new(PaddingScheme::default_scheme()),
            false,
        );
        let mut wire = Vec::new();
        let mut expected = Vec::new();
        for i in 0..=(MAX_DOWNLINK_IOV * 3) {
            let body = (i as u32).to_be_bytes();
            wire.extend(frame(FrameCommand::Psh, 11, &body));
            expected.extend_from_slice(&body);
            if i % 8 == 0 {
                wire.extend(frame(FrameCommand::Psh, 11, &[]));
                wire.extend(frame(FrameCommand::Waste, 0, b"ignored"));
            }
        }
        wire.extend(frame(FrameCommand::Fin, 11, &[]));
        let after_fin = frame(FrameCommand::HeartRequest, 0, &[]);
        wire.extend_from_slice(&after_fin);
        session.rx_carry.extend_from_slice(&wire[..3]);
        peer.write_all(&wire[3..]).await.unwrap();
        let mut received = Vec::new();
        let drain = async {
            app.shutdown().await.unwrap();
            app.read_to_end(&mut received).await.unwrap();
        };
        let (outcome, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(relay_tcp_anytls_owned(client, &mut session, |_| {}), drain)
        })
        .await
        .unwrap();
        assert!(!outcome.upstream_aborted);
        assert_eq!(outcome.down, expected.len() as u64);
        assert_eq!(received, expected);
        assert_eq!(&session.rx_carry[session.rx_carry_pos..], after_fin);
    }

    #[tokio::test]
    async fn wp2_slow_reader_backpressure_never_drops_or_aborts() {
        // Small duplex buffers ensure the relay MUST pause tunnel reads when the client stalls.
        let (mut client_app, relay_client) = tokio::io::duplex(4096);
        let (relay_tunnel, mut mock_server) = tokio::io::duplex(4096);

        let scheme = Arc::new(PaddingScheme::default_scheme());
        let mut session = AnyTlsSession::new_for_test(relay_tunnel, 5, scheme, false);

        let payload: Vec<u8> = (0..262_144u32).map(|i| ((i * 13) & 0xFF) as u8).collect();
        let expected = payload.clone();

        let relay = tokio::spawn(async move {
            let outcome = relay_tcp_anytls_owned(relay_client, &mut session, |_| {}).await;
            (outcome, session.state())
        });

        let server = tokio::spawn(async move {
            for chunk in payload.chunks(16_384) {
                mock_server
                    .write_all(&frame(FrameCommand::Psh, 5, chunk))
                    .await
                    .unwrap();
            }
            mock_server
                .write_all(&frame(FrameCommand::Fin, 5, &[]))
                .await
                .unwrap();
            mock_server.flush().await.unwrap();
            // Consume client Fin.
            let mut raw = [0u8; FrameHeader::WIRE_LEN];
            mock_server.read_exact(&mut raw).await.unwrap();
            assert_eq!(
                FrameHeader::decode_infallible(raw).command,
                FrameCommand::Fin
            );
        });

        // Slow reader: read 4 KiB every 2 ms so tunnel must exert backpressure across 64 iterations.
        let mut got = Vec::with_capacity(expected.len());
        let mut chunk = [0u8; 4096];
        loop {
            let n = client_app.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&chunk[..n]);
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        client_app.shutdown().await.unwrap();
        server.await.unwrap();
        let (outcome, state) = relay.await.unwrap();

        assert_eq!(got, expected);
        assert!(!outcome.upstream_aborted);
        assert_eq!(state, AnyTlsSessionState::WarmIdle);
    }

    #[tokio::test]
    async fn wp2_uplink_record_alignment_reduces_tls_records_by_one_third() {
        // Compare 32 × 32768 B (1 MiB) saturated uplink buffer:
        // Legacy writes 32768 + 7 = 32775 B => ceil(32775 / 16384) = 3 TLS records per chunk (96 total).
        // WP2 reads 32761 + 7 = 32768 B => ceil(32768 / 16384) = 2 TLS records per chunk (65 total, -32.3%; 33.3% per full frame).
        const TOTAL_BYTES: usize = 32 * 32_768; // 1 MiB
        let legacy_records_per_1m: u64 = (0..32)
            .map(|_| tls_records_for_write(32_768 + FrameHeader::WIRE_LEN))
            .sum();
        assert_eq!(legacy_records_per_1m, 96);

        // Pre-fill the entire 1 MiB into client_app before starting relay so every client read
        // reflects a saturated TCP receive buffer (matching bulk upload on OpenWrt).
        let (mut client_app, relay_client) = tokio::io::duplex(TOTAL_BYTES + 65_536);
        let (relay_tunnel, mut mock_server) = tokio::io::duplex(TOTAL_BYTES + 65_536);
        let block = vec![0x5Au8; 65_536];
        for _ in 0..(TOTAL_BYTES / block.len()) {
            client_app.write_all(&block).await.unwrap();
        }
        client_app.shutdown().await.unwrap();

        let scheme = Arc::new(PaddingScheme::default_scheme());
        let mut session = AnyTlsSession::new_for_test(relay_tunnel, 1, scheme, false);

        let relay = tokio::spawn(async move {
            relay_tcp_anytls_owned(relay_client, &mut session, |_| {}).await
        });

        let server = tokio::spawn(async move {
            let mut records = 0u64;
            let mut total = 0usize;
            let mut full_aligned_frames = 0usize;
            let mut hdr = [0u8; FrameHeader::WIRE_LEN];
            while total < TOTAL_BYTES {
                mock_server.read_exact(&mut hdr).await.unwrap();
                let h = FrameHeader::decode_infallible(hdr);
                let len = usize::from(h.length);
                let mut body = vec![0u8; len];
                if len > 0 {
                    mock_server.read_exact(&mut body).await.unwrap();
                }
                match h.command {
                    FrameCommand::Psh => {
                        assert!(len <= ALIGNED_UPLINK_CHUNK);
                        if len == ALIGNED_UPLINK_CHUNK {
                            full_aligned_frames += 1;
                            assert_eq!(tls_records_for_write(FrameHeader::WIRE_LEN + len), 2);
                        }
                        total += len;
                        records += tls_records_for_write(FrameHeader::WIRE_LEN + len);
                    }
                    FrameCommand::Fin => break,
                    _ => {}
                }
            }
            mock_server
                .write_all(&frame(FrameCommand::Fin, 1, &[]))
                .await
                .unwrap();
            mock_server.flush().await.unwrap();
            let _ = mock_server.read_exact(&mut hdr).await;
            (total, records, full_aligned_frames)
        });

        let (total, owned_records, full_aligned_frames) = server.await.unwrap();
        let outcome = relay.await.unwrap();
        assert_eq!(total, TOTAL_BYTES);
        assert_eq!(outcome.up, TOTAL_BYTES as u64);
        assert_eq!(full_aligned_frames, 32);
        // 32 × 32761 B (64 records) + 1 × 224 B remainder (1 record) = exact 65 records vs 96 legacy!
        assert_eq!(owned_records, 65);
        assert!(
            (legacy_records_per_1m - owned_records) * 100 >= legacy_records_per_1m * 32,
            "expected >= 32% uplink TLS record reduction ({owned_records} vs {legacy_records_per_1m})"
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn wp2_protocol_compliance_padding_server_settings_unknown_cmd_and_draining() {
        // 1. Test PaddingScheme frame-boundary safety, ServerSettings, UpdatePaddingScheme,
        //    HeartRequest pong, and Unknown(u8) discard in live relay.
        let (mut client_app, relay_client) = tokio::io::duplex(65_536);
        let (relay_tunnel, mut mock_server) = tokio::io::duplex(65_536);
        let scheme = Arc::new(PaddingScheme::default_scheme());
        let mut session = AnyTlsSession::new_for_test(relay_tunnel, 9, scheme, true);

        let relay = tokio::spawn(async move {
            let outcome = relay_tcp_anytls_owned(relay_client, &mut session, |_| {}).await;
            (outcome, session)
        });

        let server = tokio::spawn(async move {
            // Send ServerSettings(v=2), UpdatePaddingScheme, HeartRequest(42), Unknown(77), Unknown(201), Psh("hello"), Fin.
            let custom_scheme = b"stop=4\n0=20-20\n1=50-80\n2=100-120,c,100-120\n3=40-40";
            mock_server
                .write_all(&frame(FrameCommand::ServerSettings, 0, b"v=2\nfoo=bar"))
                .await
                .unwrap();
            mock_server
                .write_all(&frame(FrameCommand::UpdatePaddingScheme, 0, custom_scheme))
                .await
                .unwrap();
            mock_server
                .write_all(&frame(FrameCommand::Unknown(77), 0, b"future-ext-payload"))
                .await
                .unwrap();
            mock_server
                .write_all(&frame(FrameCommand::Unknown(201), 9, &[]))
                .await
                .unwrap();
            mock_server
                .write_all(&frame(FrameCommand::HeartRequest, 42, &[]))
                .await
                .unwrap();
            mock_server
                .write_all(&frame(FrameCommand::Psh, 9, b"hello-wp2"))
                .await
                .unwrap();
            mock_server.flush().await.unwrap();

            // Read 10 uplink messages + verify Waste padding frames decode cleanly at frame boundaries
            // AND HeartResponse(42) arrives!
            let mut got_up = Vec::new();
            let mut waste_frames = 0usize;
            let mut pong_seen = false;
            loop {
                let mut hdr = [0u8; FrameHeader::WIRE_LEN];
                mock_server.read_exact(&mut hdr).await.unwrap();
                let h = FrameHeader::decode_infallible(hdr);
                let mut body = vec![0u8; usize::from(h.length)];
                if !body.is_empty() {
                    mock_server.read_exact(&mut body).await.unwrap();
                }
                match h.command {
                    FrameCommand::Psh if h.stream_id == 9 => got_up.extend_from_slice(&body),
                    FrameCommand::Waste => waste_frames += 1,
                    FrameCommand::HeartResponse if h.stream_id == 42 => pong_seen = true,
                    FrameCommand::Fin if h.stream_id == 9 => break,
                    other => panic!("unexpected uplink command {other:?}"),
                }
            }
            mock_server
                .write_all(&frame(FrameCommand::Fin, 9, &[]))
                .await
                .unwrap();
            mock_server.flush().await.unwrap();
            (got_up, waste_frames, pong_seen)
        });

        let mut expected_up = Vec::new();
        for i in 0..10u8 {
            let msg = [b'a' + i; 32];
            expected_up.extend_from_slice(&msg);
            client_app.write_all(&msg).await.unwrap();
            client_app.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let mut down = [0u8; 9];
        client_app.read_exact(&mut down).await.unwrap();
        assert_eq!(&down, b"hello-wp2");
        client_app.shutdown().await.unwrap();

        let (got_up, waste_frames, pong_seen) = server.await.unwrap();
        let (outcome, session) = relay.await.unwrap();

        assert_eq!(got_up, expected_up);
        assert!(
            waste_frames > 0,
            "expected active padding scheme to emit Waste frames"
        );
        assert!(pong_seen, "expected HeartResponse(42) pong");
        assert_eq!(session.server_settings().version, 2);
        assert!(session.server_settings().supports_heartbeat());
        assert_eq!(session.padding_scheme().stop(), 4);
        assert!(!outcome.upstream_aborted);
        assert_eq!(session.state(), AnyTlsSessionState::WarmIdle);

        // 2. Test explicit WP3 Draining state & DrainingAnyTlsSession handoff!
        let (drain_tunnel, mut drain_srv) = tokio::io::duplex(8192);
        let mut s = AnyTlsSession::new_for_test(
            drain_tunnel,
            21,
            Arc::new(PaddingScheme::default_scheme()),
            false,
        );
        assert_eq!(s.state(), AnyTlsSessionState::Active { stream_id: 21 });
        s.send_fin_owned().await.unwrap();
        assert!(matches!(
            s.state(),
            AnyTlsSessionState::Draining {
                drained_stream_id: 21,
                ..
            }
        ));
        let mut draining = s
            .into_draining_handoff()
            .expect("Draining session must hand off cleanly for WP3");
        assert_eq!(
            draining.classify_frame(FrameHeader {
                command: FrameCommand::Psh,
                stream_id: 21,
                length: 100
            }),
            DrainingFrameAction::DiscardLateStreamFrame
        );
        assert_eq!(
            draining.classify_frame(FrameHeader {
                command: FrameCommand::Fin,
                stream_id: 21,
                length: 0
            }),
            DrainingFrameAction::PeerFinComplete
        );
        assert_eq!(
            draining.classify_frame(FrameHeader {
                command: FrameCommand::HeartRequest,
                stream_id: 55,
                length: 0
            }),
            DrainingFrameAction::SendPong(55)
        );
        assert_eq!(
            draining.classify_frame(FrameHeader {
                command: FrameCommand::Alert,
                stream_id: 0,
                length: 0
            }),
            DrainingFrameAction::AbortDead
        );

        let drain_server = tokio::spawn(async move {
            // Read client Fin(21)
            let mut raw = [0u8; FrameHeader::WIRE_LEN];
            drain_srv.read_exact(&mut raw).await.unwrap();
            assert_eq!(
                FrameHeader::decode_infallible(raw).command,
                FrameCommand::Fin
            );
            // Send late Psh(21) + HeartRequest(55) + ServerSettings(v=2) + Unknown(144) + peer Fin(21)
            drain_srv
                .write_all(&frame(FrameCommand::Psh, 21, b"late-bytes-discarded"))
                .await
                .unwrap();
            drain_srv
                .write_all(&frame(FrameCommand::HeartRequest, 55, &[]))
                .await
                .unwrap();
            drain_srv
                .write_all(&frame(FrameCommand::ServerSettings, 0, b"v=2"))
                .await
                .unwrap();
            drain_srv
                .write_all(&frame(FrameCommand::Unknown(144), 0, b"skip"))
                .await
                .unwrap();
            drain_srv
                .write_all(&frame(FrameCommand::Fin, 21, &[]))
                .await
                .unwrap();
            drain_srv.flush().await.unwrap();
            // Verify HeartResponse(55) arrived!
            drain_srv.read_exact(&mut raw).await.unwrap();
            let pong = FrameHeader::decode_infallible(raw);
            assert_eq!(
                (pong.command, pong.stream_id),
                (FrameCommand::HeartResponse, 55)
            );
        });

        assert!(draining.drain_until_peer_fin(Duration::from_secs(2)).await);
        assert_eq!(draining.server_settings.version, 2);
        drain_server.await.unwrap();
    }

    #[tokio::test]
    async fn parked_monitor_releases_read_ahead_even_when_polled_again() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (tcp, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let (mut peer, _) = server.unwrap();
        let mut tcp = ReadBufferedTcp::new(tcp.unwrap());
        let mut scratch = [0u8; 256];
        tcp.buf = Some(PooledTlsReadBuf::take());
        tcp.buf.as_mut().unwrap()[..7].copy_from_slice(b"carried");
        tcp.filled = 7;
        tcp.set_idle_monitor(true);
        tcp.read_exact(&mut scratch[..7]).await.unwrap();
        assert_eq!(&scratch[..7], b"carried");
        assert!(tcp.buf.is_none());
        for _ in 0..3 {
            tcp.release_idle_buf();
            // Poll once like the monitor's select, without actually sleeping.
            std::future::poll_fn(|cx| {
                let mut dst = ReadBuf::new(&mut scratch);
                assert!(Pin::new(&mut tcp).poll_read(cx, &mut dst).is_pending());
                Poll::Ready(())
            })
            .await;
            assert!(
                tcp.buf.is_none(),
                "idle monitor retained 64 KiB after Pending"
            );
            peer.write_all(b"heartbeat").await.unwrap();
            tcp.read_exact(&mut scratch[..9]).await.unwrap();
            assert_eq!(&scratch[..9], b"heartbeat");
            assert!(tcp.buf.is_none());
        }
        tcp.set_idle_monitor(false);
        peer.write_all(b"active").await.unwrap();
        tcp.read_exact(&mut scratch[..6]).await.unwrap();
        assert_eq!(&scratch[..6], b"active");
        assert!(tcp.buf.is_some());
    }

    #[tokio::test]
    async fn active_tls_wait_releases_empty_scratch_and_preserves_ciphertext() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (raw, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let mut stream = ReadBufferedTcp::new(raw.unwrap());
        let (mut server, _) = accepted.unwrap();
        let mut temp = [0; 3];
        let poll_empty = |stream: &mut ReadBufferedTcp| {
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let mut scratch = [0; 4];
            let mut dest = ReadBuf::new(&mut scratch);
            assert!(
                Pin::new(&mut *stream)
                    .poll_read(&mut cx, &mut dest)
                    .is_pending()
            );
            assert!(stream.buf.is_none());
        };
        poll_empty(&mut stream);
        server.write_all(b"123456").await.unwrap();
        stream.read_exact(&mut temp).await.unwrap();
        assert_eq!(&temp, b"123");
        stream.release_idle_buf();
        stream.read_exact(&mut temp).await.unwrap();
        assert_eq!(&temp, b"456");
        poll_empty(&mut stream);
        server.write_all(b"abc").await.unwrap();
        stream.read_exact(&mut temp).await.unwrap();
        assert_eq!(&temp, b"abc");
    }

    #[tokio::test]
    async fn read_buffered_tcp_coalesces_4k_reads_and_releases_idle_buf() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let payload: Vec<u8> = (0..131_072usize)
            .map(|i| ((i * 73 + 19) & 0xff) as u8)
            .collect();
        let expected = payload.clone();

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(&payload).await.unwrap();
            s.shutdown().await.unwrap();
            let mut reply = [0u8; 12];
            s.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"hello-buffer");
        });

        let raw = TcpStream::connect(addr).await.unwrap();
        let mut buffered = ReadBufferedTcp::new(raw);
        let mut out = Vec::with_capacity(expected.len());
        let mut chunk = [0u8; 4096];
        loop {
            let n = buffered.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(out, expected);
        // After draining to empty, release_idle_buf returns PooledBuf to LOCAL_BUF_POOL.
        buffered.release_idle_buf();
        assert!(buffered.buf.is_none());
        // Pass-through vectored write works cleanly after releasing read buffer.
        let s1 = IoSlice::new(b"hello-");
        let s2 = IoSlice::new(b"buffer");
        let mut written = 0usize;
        while written < 12 {
            let w = if written == 0 {
                buffered.write_vectored(&[s1, s2]).await.unwrap()
            } else {
                buffered.write(&b"hello-buffer"[written..]).await.unwrap()
            };
            assert!(w > 0);
            written += w;
        }
        buffered.flush().await.unwrap();
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn wp3_draining_stream_guard_reuses_under_64k_and_aborts_over_budget() {
        let now = Instant::now();
        let mut guard = DrainingStreamGuard::new(7, now);
        assert!(guard.record_residual(32_768, now));
        assert!(guard.record_residual(32_768, now));
        assert_eq!(guard.discarded_bytes, DRAINING_MAX_RESIDUAL_BYTES);
        // 1 byte past 64 KiB must abort reuse.
        assert!(!guard.record_residual(1, now));
        // Past 2 s duration must also abort reuse.
        let mut guard2 = DrainingStreamGuard::new(8, now);
        assert!(!guard2.record_residual(1, now + DRAINING_MAX_DURATION + Duration::from_millis(1)));

        // Case A: Reused session with draining stream 1 (< 64 KiB residual) discards late frames
        // and delivers stream 2 cleanly.
        let (mut client_app, mut relay_client) = tokio::io::duplex(65_536);
        let (relay_tunnel, mut mock_server) = tokio::io::duplex(65_536);
        let scheme = Arc::new(PaddingScheme::default_scheme());
        let mut session = AnyTlsSession::new_for_test(relay_tunnel, 2, scheme.clone(), true);
        session.draining_prev = Some(DrainingStreamGuard::new(1, Instant::now()));

        let srv = tokio::spawn(async move {
            // Send 8 KiB residual on old stream 1 + FIN(1), then SynAck(2) + Psh(2, "stream2-ok") + Fin(2).
            mock_server
                .write_all(&frame(FrameCommand::Psh, 1, &vec![0xAA; 8192]))
                .await
                .unwrap();
            mock_server
                .write_all(&frame(FrameCommand::Fin, 1, &[]))
                .await
                .unwrap();
            mock_server
                .write_all(&frame(FrameCommand::SynAck, 2, &[]))
                .await
                .unwrap();
            mock_server
                .write_all(&frame(FrameCommand::Psh, 2, b"stream2-ok"))
                .await
                .unwrap();
            mock_server
                .write_all(&frame(FrameCommand::Fin, 2, &[]))
                .await
                .unwrap();
            mock_server.flush().await.unwrap();
        });

        let conf = confirm_pooled_anytls_owned(
            &mut relay_client,
            &mut session,
            b"",
            Duration::from_secs(2),
            16_384,
        )
        .await;
        assert!(matches!(conf, OwnedPooledConfirm::Ready { .. }));
        assert!(session.draining_prev.is_none());

        let relay = tokio::spawn(async move {
            relay_tcp_anytls_owned(relay_client, &mut session, |_| {}).await
        });
        let mut buf = Vec::new();
        client_app.read_to_end(&mut buf).await.unwrap();
        client_app.shutdown().await.unwrap();
        srv.await.unwrap();
        let outcome = relay.await.unwrap();
        assert_eq!(buf, b"stream2-ok");
        assert!(!outcome.upstream_aborted);

        // Case B: Residual on old stream 1 exceeds 64 KiB during confirm -> immediately marks
        // session Dead and requests cold redial (never clogs stream 2!).
        let (_client_app2, mut relay_client2) = tokio::io::duplex(65_536);
        let (relay_tunnel2, mut mock_server2) = tokio::io::duplex(131_072);
        let pool = Arc::new(AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true));
        let mut session2 = AnyTlsSession::new_for_test(relay_tunnel2, 2, scheme, true);
        session2.pool = Some(Arc::clone(&pool));
        session2.draining_prev = Some(DrainingStreamGuard::new(1, Instant::now()));

        let srv2 = tokio::spawn(async move {
            // 5 × 16 KiB = 80 KiB > 64 KiB on old stream 1.
            let chunk = vec![0xBB; 16_384];
            for _ in 0..5 {
                if mock_server2
                    .write_all(&frame(FrameCommand::Psh, 1, &chunk))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let _ = mock_server2.flush().await;
        });

        let conf2 = confirm_pooled_anytls_owned(
            &mut relay_client2,
            &mut session2,
            &[0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00],
            Duration::from_secs(2),
            16_384,
        )
        .await;
        assert!(matches!(
            conf2,
            OwnedPooledConfirm::StaleNeedsRedial {
                can_replay: true,
                ..
            }
        ));
        assert!(session2.draining_budget_exceeded);
        assert_eq!(session2.state, AnyTlsSessionState::Dead);
        assert_eq!(pool.draining_aborted_budget.load(Ordering::Relaxed), 1);
        let _ = srv2.await;
    }

    #[tokio::test]
    async fn wp3_fast_half_close_recycles_without_30s_wait_and_aborts_big_download() {
        // 1. Clean HTTP response: client receives data and closes TCP FIN while server does NOT
        //    echo cmdFIN(1). WP3 fast half-close must finish in ~80 ms (< 500 ms), NOT 30 s!
        let (mut client_app, relay_client) = tokio::io::duplex(65_536);
        let (relay_tunnel, mut mock_server) = tokio::io::duplex(65_536);
        let scheme = Arc::new(PaddingScheme::default_scheme());
        let mut session = AnyTlsSession::new_for_test(relay_tunnel, 1, scheme.clone(), false);
        session.allow_fast_half_close = true;

        let srv = tokio::spawn(async move {
            mock_server
                .write_all(&frame(
                    FrameCommand::Psh,
                    1,
                    b"HTTP/1.1 204 No Content\r\n\r\n",
                ))
                .await
                .unwrap();
            mock_server.flush().await.unwrap();
            // Read client's cmdFIN(1) and intentionally stay silent (just like mihomo/anytls-go).
            let mut hdr = [0u8; FrameHeader::WIRE_LEN];
            mock_server.read_exact(&mut hdr).await.unwrap();
            assert_eq!(
                FrameHeader::decode_infallible(hdr).command,
                FrameCommand::Fin
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        });

        let relay = tokio::spawn(async move {
            let t0 = Instant::now();
            let outcome = relay_tcp_anytls_owned(relay_client, &mut session, |_| {}).await;
            (t0.elapsed(), outcome, session)
        });

        let mut resp = [0u8; 27];
        client_app.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"HTTP/1.1 204 No Content\r\n\r\n");
        client_app.shutdown().await.unwrap();
        drop(client_app);

        let (elapsed, outcome, sess_after) = relay.await.unwrap();
        assert!(
            elapsed < Duration::from_millis(450),
            "expected fast half-close (~80 ms), took {elapsed:?}"
        );
        assert!(!outcome.upstream_aborted);
        assert!(sess_after.local_fin_sent);
        assert!(!sess_after.client_aborted_write());
        assert!(matches!(
            sess_after.state,
            AnyTlsSessionState::Draining { .. }
        ));
        srv.await.unwrap();

        // 2. Client aborts mid-download (drops socket while server is blasting data) -> relay
        //    immediately sends cmdFIN and flags `client_aborted_write == true`.
        let (mut client_app2, relay_client2) = tokio::io::duplex(4096);
        let (relay_tunnel2, mut mock_server2) = tokio::io::duplex(262_144);
        let mut session2 = AnyTlsSession::new_for_test(relay_tunnel2, 5, scheme, false);
        session2.allow_fast_half_close = true;

        let srv2 = tokio::spawn(async move {
            let chunk = vec![0x42; 16_384];
            for _ in 0..8 {
                let _ = mock_server2
                    .write_all(&frame(FrameCommand::Psh, 5, &chunk))
                    .await;
            }
            let _ = mock_server2.flush().await;
            // Expect cmdFIN(5) promptly after client drops.
            let mut hdr = [0u8; FrameHeader::WIRE_LEN];
            let read_fin = timeout(Duration::from_secs(1), mock_server2.read_exact(&mut hdr)).await;
            assert!(read_fin.is_ok());
            assert_eq!(
                FrameHeader::decode_infallible(hdr).command,
                FrameCommand::Fin
            );
        });

        let relay2 = tokio::spawn(async move {
            let outcome = relay_tcp_anytls_owned(relay_client2, &mut session2, |_| {}).await;
            (outcome, session2)
        });

        let mut first_read = [0u8; 1024];
        client_app2.read_exact(&mut first_read).await.unwrap();
        // Abruptly close client socket mid-download!
        drop(client_app2);

        let (_out2, aborted_sess) = timeout(Duration::from_secs(2), relay2)
            .await
            .expect("aborted download must exit immediately")
            .unwrap();
        assert!(aborted_sess.client_aborted_write());
        assert!(aborted_sess.local_fin_sent);
        srv2.await.unwrap();
    }

    #[tokio::test]
    async fn wp3_stale_session_concurrent_cold_hedge_beats_blackhole_and_skips_plaintext() {
        // Check stale_hedge_delay clamping [150, 250] ms.
        assert_eq!(
            stale_hedge_delay(Some(Duration::from_millis(10))),
            Duration::from_millis(150)
        );
        assert_eq!(
            stale_hedge_delay(Some(Duration::from_millis(60))),
            Duration::from_millis(180)
        );
        assert_eq!(
            stale_hedge_delay(Some(Duration::from_millis(120))),
            Duration::from_millis(250)
        );
        assert_eq!(stale_hedge_delay(None), Duration::from_millis(150));

        // 1. Blackholed pooled session with TLS ClientHello (0x16) triggers concurrent cold hedge
        //    and wins cleanly with exact ClientHello replay!
        let (mut client_app, mut relay_client) = tokio::io::duplex(4096);
        let (blackhole_tunnel, _keep_open) = tokio::io::duplex(4096);
        let pool = Arc::new(AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true));
        let scheme = Arc::new(PaddingScheme::default_scheme());
        let mut stale = AnyTlsSession::new_for_test(blackhole_tunnel, 3, scheme.clone(), false);
        stale.from_pool = true;
        stale.pool = Some(Arc::clone(&pool));
        stale.idle_duration = Duration::from_secs(12);
        assert_eq!(
            stale.wp3_stale_hedge_delay(),
            Some(Duration::from_millis(150))
        );

        let client_hello = vec![0x16, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5];
        client_app.write_all(&client_hello).await.unwrap();
        let seen_replay = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_replay);
        let scheme_clone = scheme.clone();

        let t0 = Instant::now();
        let outcome = confirm_pooled_anytls_owned_with_hedge(
            &mut relay_client,
            &mut stale,
            &[],
            16_384,
            Some(Duration::from_millis(40)),
            Duration::from_millis(1000),
            move |replay| async move {
                *seen_clone.lock().unwrap() = replay;
                let (cold_stream, _cold_srv) = tokio::io::duplex(4096);
                let now = Instant::now();
                Ok((
                    AnyTlsSession::new_for_test(cold_stream, 1, scheme_clone, false),
                    AnyTlsDialTimings {
                        session_acquired_at: now,
                        tcp_connected_at: Some(now),
                        tls_done_at: Some(now),
                        stream_open_sent_at: now,
                    },
                ))
            },
        )
        .await;
        let elapsed = t0.elapsed();
        assert!(
            matches!(outcome, OwnedPooledConfirmWithHedge::HedgedCold { .. }),
            "expected HedgedCold winner, got {outcome:?}"
        );
        assert!(
            elapsed < Duration::from_millis(400),
            "hedge took too long: {elapsed:?}"
        );
        assert_eq!(*seen_replay.lock().unwrap(), client_hello);
        assert_eq!(pool.stale_hedges.load(Ordering::Relaxed), 1);
        assert_eq!(pool.stale_hedge_wins.load(Ordering::Relaxed), 1);

        // 2. Non-replayable plaintext POST MUST NEVER call `start_cold_redial` (Iron Rule #2)!
        let (mut client_app2, mut relay_client2) = tokio::io::duplex(4096);
        let (blackhole_tunnel2, _keep_open2) = tokio::io::duplex(4096);
        let mut stale2 = AnyTlsSession::new_for_test(blackhole_tunnel2, 4, scheme.clone(), false);
        stale2.from_pool = true;
        client_app2
            .write_all(b"POST /charge HTTP/1.1\r\nHost: api.example\r\n\r\n")
            .await
            .unwrap();
        let hedge_called = Arc::new(AtomicBool::new(false));
        let hc = Arc::clone(&hedge_called);
        let out2 = confirm_pooled_anytls_owned_with_hedge(
            &mut relay_client2,
            &mut stale2,
            &[],
            16_384,
            Some(Duration::from_millis(30)),
            Duration::from_millis(90),
            move |_replay| async move {
                hc.store(true, Ordering::SeqCst);
                Err(RuntimeError::Protocol(
                    "must not be called for plaintext POST".into(),
                ))
            },
        )
        .await;
        assert!(!hedge_called.load(Ordering::SeqCst));
        assert!(matches!(
            out2,
            OwnedPooledConfirmWithHedge::Confirmed(OwnedPooledConfirm::StaleNeedsRedial {
                can_replay: false,
                ..
            })
        ));
    }

    #[test]
    fn rolling_p90_matches_full_sort_at_boundaries_rollover_and_expiry() {
        let base = Instant::now();
        let mut tracker = PoolActivityTracker {
            started_at: base,
            ..PoolActivityTracker::default()
        };
        assert_eq!(tracker.p90(), None);
        let mut reference = VecDeque::new();
        let mut now = base;
        for bucket in 0_u32..5500 {
            let value = 1 + ((bucket * 31 + bucket / 7) % 129) as u16;
            if bucket < 50 || bucket % 41 == 0 || (4094..=4098).contains(&bucket) {
                assert_eq!(tracker.history_30m, reference);
                for current in [0, 1, 7, 61, 127, u16::MAX] {
                    tracker.cur_bucket_count = current;
                    let mut sorted: Vec<_> = reference.iter().map(|&(_, x)| x).collect();
                    if current != 0 {
                        sorted.push(current);
                    }
                    sorted.sort_unstable();
                    let expected = sorted.len().checked_sub(1).map(|i| sorted[i * 90 / 100]);
                    assert_eq!(tracker.p90(), expected);
                }
            }
            tracker.cur_bucket_start = Some(now);
            tracker.cur_bucket_count = value;
            reference.push_back((now, value));
            if reference.len() > 4096 {
                reference.pop_front();
            }
            now += BURST_BUCKET_WINDOW;
            if bucket == 4500 {
                now += Duration::from_mins(15);
            }
            reference.retain(|(t, _)| now.duration_since(*t) <= BURST_HISTORY_WINDOW);
            tracker.prune(now);
        }
        tracker.record_flow(now);
        tracker.prune(now + BURST_HISTORY_WINDOW + Duration::from_secs(1));
        assert!(tracker.p90().is_none() && tracker.history_30m.is_empty());
    }

    #[test]
    fn wp3_adaptive_w_p90_idle_decay_handshake_budget_and_aimd() {
        let now = Instant::now();
        let ow = PoolPolicy::openwrt();
        let ios = PoolPolicy::ios();
        assert_eq!(
            (
                ow.max_per_node,
                ow.max_total,
                ow.idle_floor,
                ow.max_handshakes_per_sec
            ),
            (16, 48, 2, 8)
        );
        assert_eq!(
            (
                ios.max_per_node,
                ios.max_total,
                ios.idle_floor,
                ios.max_handshakes_per_sec,
                ios.idle_flow_cutoff,
            ),
            (4, 6, 0, 4, Some(Duration::from_secs(60)))
        );

        // Initial W = 4 on OpenWrt; ramps on 300ms burst to 12; decays to floor 2 (OpenWrt) / 0 (iOS) after 60s idle.
        let mut tracker = PoolActivityTracker {
            started_at: now,
            ..PoolActivityTracker::default()
        };
        assert_eq!(tracker.target_w(now, ow, ow.max_per_node), 4);
        for _ in 0..12 {
            tracker.record_flow(now + Duration::from_millis(10));
        }
        assert_eq!(tracker.state(now + Duration::from_millis(20)), "burst");
        assert_eq!(
            tracker.target_w(now + Duration::from_millis(20), ow, ow.max_per_node),
            12
        );
        // After 61 s idle, decays to idle_floor (2 OpenWrt / 0 iOS).
        let after_idle = now + Duration::from_secs(61);
        assert_eq!(tracker.state(after_idle), "idle");
        assert_eq!(tracker.target_w(after_idle, ow, ow.max_per_node), 2);
        assert_eq!(tracker.target_w(after_idle, ios, ios.max_per_node), 0);

        // Handshake rate budget: OpenWrt 8/s, iOS 4/s.
        let pool_ow = AnyTlsSessionPool::with_policy(ow, true);
        assert_eq!(pool_ow.try_acquire_handshake_budget(6), 6);
        assert_eq!(pool_ow.try_acquire_handshake_budget(6), 2);
        assert_eq!(pool_ow.try_acquire_handshake_budget(2), 0);
        assert_eq!(pool_ow.handshakes_throttled.load(Ordering::Relaxed), 6);

        let pool_ios = AnyTlsSessionPool::with_policy(ios, true);
        assert_eq!(pool_ios.try_acquire_handshake_budget(10), 4);
        assert_eq!(pool_ios.try_acquire_handshake_budget(1), 0);

        // Per-node AIMD: >25% errors halves cap (16 -> 8), then 16 consecutive successes -> +1 (9).
        let mut aimd = NodeAimdState::new(16);
        for i in 0..4 {
            aimd.record_event(true, now + Duration::from_millis(i), 2, 16);
        }
        for i in 0..3 {
            aimd.record_event(false, now + Duration::from_millis(10 + i), 2, 16);
        }
        assert_eq!(aimd.cap, 8);
        for i in 0..16 {
            aimd.record_event(true, now + Duration::from_millis(100 + i), 2, 16);
        }
        assert_eq!(aimd.cap, 9);
    }

    #[test]
    fn wp3_multi_ip_winner_memory_and_failure_demotion() {
        let pool = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        let ip1: IpAddr = "203.0.113.1".parse().unwrap();
        let ip2: IpAddr = "203.0.113.2".parse().unwrap();
        let ip3: IpAddr = "203.0.113.3".parse().unwrap();
        let addrs = [ip1, ip2, ip3];

        assert_eq!(
            pool.order_addresses_for_node("HK-1", &addrs),
            vec![ip1, ip2, ip3]
        );

        // Winner memory promotes ip3 to the front.
        pool.record_ip_winner("HK-1", ip3);
        assert_eq!(
            pool.order_addresses_for_node("HK-1", &addrs),
            vec![ip3, ip1, ip2]
        );

        // Failure on ip3 clears winner and demotes ip3 to the tail.
        pool.record_ip_failure("HK-1", ip3);
        assert_eq!(
            pool.order_addresses_for_node("HK-1", &addrs),
            vec![ip1, ip2, ip3]
        );

        // Failure on ip1 demotes ip1 behind ip2, while ip3 also remains demoted.
        pool.record_ip_failure("HK-1", ip1);
        let ordered = pool.order_addresses_for_node("HK-1", &addrs);
        assert_eq!(ordered[0], ip2);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn fix0_half_close_after_synack_before_payload_preserves_30s_window_and_receives_256k() {
        // Reproduces Fix #0: SynAck arrives BEFORE any upstream payload (setting
        // `saw_any_server_event = true`, `saw_payload_rx = false`), client sends its request and
        // immediately calls `shutdown(SHUT_WR)` (`nc -N` / HTTP/1.0 / IoT RPC), then the origin
        // waits 250 ms (> 80 ms) before streaming 256 KiB (with a 120 ms mid-stream pause > 80 ms).
        // Client MUST receive every single byte intact!
        let expected: Vec<u8> = (0..262_144usize).map(|i| (i % 251) as u8).collect();
        let expected_srv = expected.clone();

        let (mut client_app, mut relay_client) = tokio::io::duplex(65_536);
        let (relay_tunnel, mut mock_server) = tokio::io::duplex(65_536);
        let scheme = Arc::new(PaddingScheme::default_scheme());
        let mut session = AnyTlsSession::new_for_test(relay_tunnel, 11, scheme, false);
        session.from_pool = true;
        session.allow_fast_half_close = true;

        let srv = tokio::spawn(async move {
            // 1. Send ServerSettings + SynAck(11) immediately (before origin responds!).
            mock_server
                .write_all(&frame(FrameCommand::ServerSettings, 0, b"v=2"))
                .await
                .unwrap();
            mock_server
                .write_all(&frame(FrameCommand::SynAck, 11, &[]))
                .await
                .unwrap();
            mock_server.flush().await.unwrap();

            // 2. Read client's request Psh(11). Emulate real `mihomo`/`sing-box` AnyTLS
            //    semantics: `cmdFIN` is bidirectional stream close, so receiving `cmdFIN` BEFORE
            //    the server responds MUST panic!
            let expected_req = b"GET /delay256k HTTP/1.0\r\n\r\n";
            let mut req_got = Vec::new();
            let mut hdr = [0u8; FrameHeader::WIRE_LEN];
            while req_got.len() < expected_req.len() {
                mock_server.read_exact(&mut hdr).await.unwrap();
                let h = FrameHeader::decode_infallible(hdr);
                let mut body = vec![0u8; usize::from(h.length)];
                if !body.is_empty() {
                    mock_server.read_exact(&mut body).await.unwrap();
                }
                match h.command {
                    FrameCommand::Psh if h.stream_id == 11 => req_got.extend_from_slice(&body),
                    FrameCommand::Fin if h.stream_id == 11 => {
                        panic!(
                            "client must NOT send AnyTLS cmdFIN before receiving origin payload"
                        );
                    }
                    _ => {}
                }
            }
            assert_eq!(req_got, expected_req);

            // 3. Delay 250 ms (> 80 ms fast half-close window!) while proving no premature `cmdFIN`
            //    arrives, then stream 256 KiB in two bursts separated by 120 ms, send server `Fin(11)`,
            //    and finally read client's deferred `Fin(11)` for clean warm-pool recycle!
            assert!(
                timeout(Duration::from_millis(250), mock_server.read_exact(&mut hdr))
                    .await
                    .is_err(),
                "client sent premature frame before server responded"
            );
            let mid = expected_srv.len() / 2;
            for chunk in expected_srv[..mid].chunks(16_384) {
                mock_server
                    .write_all(&frame(FrameCommand::Psh, 11, chunk))
                    .await
                    .unwrap();
            }
            mock_server.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;
            for chunk in expected_srv[mid..].chunks(16_384) {
                mock_server
                    .write_all(&frame(FrameCommand::Psh, 11, chunk))
                    .await
                    .unwrap();
            }
            mock_server
                .write_all(&frame(FrameCommand::Fin, 11, &[]))
                .await
                .unwrap();
            mock_server.flush().await.unwrap();

            mock_server.read_exact(&mut hdr).await.unwrap();
            let fin_h = FrameHeader::decode_infallible(hdr);
            assert_eq!(fin_h.command, FrameCommand::Fin);
            assert_eq!(fin_h.stream_id, 11);
        });

        // Client sends request and immediately half-closes write side (`shutdown(SHUT_WR)`).
        let client_task = tokio::spawn(async move {
            client_app
                .write_all(b"GET /delay256k HTTP/1.0\r\n\r\n")
                .await
                .unwrap();
            client_app.shutdown().await.unwrap();
            let mut got = Vec::with_capacity(262_144);
            client_app.read_to_end(&mut got).await.unwrap();
            got
        });

        // Confirm pooled session receives SynAck (`saw_any_server_event = true`, `saw_payload_rx = false`).
        let conf = confirm_pooled_anytls_owned(
            &mut relay_client,
            &mut session,
            b"",
            Duration::from_secs(2),
            16_384,
        )
        .await;
        assert!(matches!(
            conf,
            OwnedPooledConfirm::Ready {
                answered: false,
                ..
            }
        ));
        assert!(session.saw_any_server_event);
        assert!(!session.saw_payload_rx);

        let outcome = relay_tcp_anytls_owned(relay_client, &mut session, |_| {}).await;
        assert!(!outcome.upstream_aborted);
        assert!(!session.fin_sent_after_payload_rx);
        assert_eq!(session.state, AnyTlsSessionState::WarmIdle);
        assert_eq!(outcome.down, 262_144);

        let got = client_task.await.unwrap();
        srv.await.unwrap();
        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn fix0_half_close_after_confirm_first_data_keeps_fast_80ms_recycle() {
        // Counter-check: when a tiny HTTP 204 response arrives in `confirm_pooled_anytls_owned`
        // (`FirstData` sets `saw_payload_rx = true`) and the client THEN closes TCP FIN without
        // server echoing cmdFIN, WP3 fast half-close (`80 ms`) MUST still engage so warm-pool
        // recycling is unaffected by Fix #0!
        let (mut client_app, mut relay_client) = tokio::io::duplex(4096);
        let (relay_tunnel, mut mock_server) = tokio::io::duplex(4096);
        let scheme = Arc::new(PaddingScheme::default_scheme());
        let mut session = AnyTlsSession::new_for_test(relay_tunnel, 12, scheme, false);
        session.from_pool = true;
        session.allow_fast_half_close = true;

        let srv = tokio::spawn(async move {
            mock_server
                .write_all(&frame(
                    FrameCommand::Psh,
                    12,
                    b"HTTP/1.1 204 No Content\r\n\r\n",
                ))
                .await
                .unwrap();
            mock_server.flush().await.unwrap();
            let mut hdr = [0u8; FrameHeader::WIRE_LEN];
            mock_server.read_exact(&mut hdr).await.unwrap();
            assert_eq!(
                FrameHeader::decode_infallible(hdr).command,
                FrameCommand::Fin
            );
            // Server intentionally never echoes cmdFIN (just like mihomo / anytls-go).
            tokio::time::sleep(Duration::from_millis(500)).await;
        });

        let conf = confirm_pooled_anytls_owned(
            &mut relay_client,
            &mut session,
            b"",
            Duration::from_secs(2),
            16_384,
        )
        .await;
        assert!(matches!(
            conf,
            OwnedPooledConfirm::Ready {
                answered: true,
                extra_down: 27,
                ..
            }
        ));
        assert!(session.saw_payload_rx);

        let mut resp = [0u8; 27];
        client_app.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"HTTP/1.1 204 No Content\r\n\r\n");
        client_app.shutdown().await.unwrap();
        drop(client_app);

        let t0 = Instant::now();
        let outcome = relay_tcp_anytls_owned(relay_client, &mut session, |_| {}).await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(400),
            "expected fast ~80 ms half-close after FirstData, took {elapsed:?}"
        );
        assert!(!outcome.upstream_aborted);
        assert!(session.fin_sent_after_payload_rx);
        assert!(matches!(session.state, AnyTlsSessionState::Draining { .. }));
        srv.await.unwrap();
    }

    struct TosRecordingStream {
        inner: tokio::io::DuplexStream,
        recorded: Arc<StdMutex<Vec<u8>>>,
    }

    impl AsyncRead for TosRecordingStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for TosRecordingStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl SocketTosControl for TosRecordingStream {
        fn set_socket_tos(&self, tos: u8) -> bool {
            self.recorded
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(tos);
            true
        }
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn wp6_proxy_stream_demotes_to_cs1_after_1mb_and_2s_thresholds() {
        // 1. Interactive small stream (16 KiB, < 2 s): MUST NOT demote to CS1.
        let (mut c_app, c_relay) = tokio::io::duplex(32_768);
        let (t_relay, mut srv_sock) = tokio::io::duplex(32_768);
        let rec_small = Arc::new(StdMutex::new(Vec::<u8>::new()));
        let scheme = Arc::new(PaddingScheme::default_scheme());
        let mut s_small = AnyTlsSession::new_for_test(
            TosRecordingStream {
                inner: t_relay,
                recorded: Arc::clone(&rec_small),
            },
            1,
            Arc::clone(&scheme),
            false,
        );
        let srv1 = tokio::spawn(async move {
            let mut got = 0usize;
            while got < 16_384 {
                let mut hdr = [0u8; FrameHeader::WIRE_LEN];
                srv_sock.read_exact(&mut hdr).await.unwrap();
                let h = FrameHeader::decode_infallible(hdr);
                let mut body = vec![0u8; usize::from(h.length)];
                srv_sock.read_exact(&mut body).await.unwrap();
                if h.command == FrameCommand::Psh {
                    got += body.len();
                }
            }
            srv_sock
                .write_all(&frame(FrameCommand::Psh, 1, b"OK"))
                .await
                .unwrap();
            srv_sock
                .write_all(&frame(FrameCommand::Fin, 1, b""))
                .await
                .unwrap();
        });
        let cli1 = tokio::spawn(async move {
            c_app.write_all(&vec![b'a'; 16_384]).await.unwrap();
            c_app.shutdown().await.unwrap();
            let mut out = Vec::new();
            c_app.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"OK");
        });
        let _ = relay_tcp_anytls_owned(c_relay, &mut s_small, |_| {}).await;
        cli1.await.unwrap();
        srv1.await.unwrap();
        assert!(!s_small.bulk_dscp_demoted());
        assert!(rec_small.lock().unwrap().is_empty());

        // 2. Bulk stream (> 1 MiB): MUST demote to CS1 (0x20) exactly ONCE.
        let (mut c_app2, c_relay2) = tokio::io::duplex(65_536);
        let (t_relay2, mut srv_sock2) = tokio::io::duplex(65_536);
        let rec_bulk = Arc::new(StdMutex::new(Vec::<u8>::new()));
        let mut s_bulk = AnyTlsSession::new_for_test(
            TosRecordingStream {
                inner: t_relay2,
                recorded: Arc::clone(&rec_bulk),
            },
            2,
            Arc::clone(&scheme),
            false,
        );
        let total_bulk = 1_150_000usize;
        let srv2 = tokio::spawn(async move {
            let mut got = 0usize;
            while got < total_bulk {
                let mut hdr = [0u8; FrameHeader::WIRE_LEN];
                srv_sock2.read_exact(&mut hdr).await.unwrap();
                let h = FrameHeader::decode_infallible(hdr);
                let mut body = vec![0u8; usize::from(h.length)];
                srv_sock2.read_exact(&mut body).await.unwrap();
                if h.command == FrameCommand::Psh {
                    got += body.len();
                }
            }
            srv_sock2
                .write_all(&frame(FrameCommand::Fin, 2, b""))
                .await
                .unwrap();
        });
        let cli2 = tokio::spawn(async move {
            let chunk = vec![b'B'; 32_768];
            let mut rem = total_bulk;
            while rem > 0 {
                let n = rem.min(chunk.len());
                c_app2.write_all(&chunk[..n]).await.unwrap();
                rem -= n;
            }
            c_app2.shutdown().await.unwrap();
            let mut out = Vec::new();
            let _ = c_app2.read_to_end(&mut out).await;
        });
        let _ = relay_tcp_anytls_owned(c_relay2, &mut s_bulk, |_| {}).await;
        cli2.await.unwrap();
        srv2.await.unwrap();
        assert!(s_bulk.bulk_dscp_demoted());
        assert_eq!(*rec_bulk.lock().unwrap(), vec![crate::TOS_CS1]);

        // 3. Long-lived stream (>= 2 s): MUST demote to CS1 (0x20) even under 1 MiB.
        let (mut c_app3, c_relay3) = tokio::io::duplex(4096);
        let (t_relay3, mut srv_sock3) = tokio::io::duplex(4096);
        let rec_time = Arc::new(StdMutex::new(Vec::<u8>::new()));
        let mut s_time = AnyTlsSession::new_for_test(
            TosRecordingStream {
                inner: t_relay3,
                recorded: Arc::clone(&rec_time),
            },
            3,
            scheme,
            false,
        );
        s_time.set_flow_started_for_test(
            Instant::now()
                .checked_sub(Duration::from_secs(3))
                .unwrap_or_else(Instant::now),
        );
        let srv3 = tokio::spawn(async move {
            let mut hdr = [0u8; FrameHeader::WIRE_LEN];
            srv_sock3.read_exact(&mut hdr).await.unwrap();
            let h = FrameHeader::decode_infallible(hdr);
            let mut body = vec![0u8; usize::from(h.length)];
            srv_sock3.read_exact(&mut body).await.unwrap();
            srv_sock3
                .write_all(&frame(FrameCommand::Fin, 3, b""))
                .await
                .unwrap();
        });
        let cli3 = tokio::spawn(async move {
            c_app3.write_all(b"slow-drip").await.unwrap();
            c_app3.shutdown().await.unwrap();
            let mut out = Vec::new();
            let _ = c_app3.read_to_end(&mut out).await;
        });
        let _ = relay_tcp_anytls_owned(c_relay3, &mut s_time, |_| {}).await;
        cli3.await.unwrap();
        srv3.await.unwrap();
        assert!(s_time.bulk_dscp_demoted());
        assert_eq!(*rec_time.lock().unwrap(), vec![crate::TOS_CS1]);
    }

    #[tokio::test]
    async fn wp6_interactive_ai_keeps_cs4_past_two_seconds_until_bulk_bytes() {
        let (t_relay, _srv) = tokio::io::duplex(4096);
        let rec = Arc::new(StdMutex::new(Vec::<u8>::new()));
        let mut sess = AnyTlsSession::new_for_test(
            TosRecordingStream {
                inner: t_relay,
                recorded: Arc::clone(&rec),
            },
            1,
            Arc::new(PaddingScheme::default_scheme()),
            false,
        );
        sess.set_interactive_ai(true);
        sess.set_flow_started_for_test(
            Instant::now()
                .checked_sub(Duration::from_secs(10))
                .unwrap_or_else(Instant::now),
        );

        // Slow-drip SSE/WebSocket chunks past 2 s must NOT demote an interactive AI stream.
        sess.maybe_demote_bulk_dscp(8_192);
        assert!(!sess.bulk_dscp_demoted());
        assert!(rec.lock().unwrap().is_empty());

        // Transferring > 1 MiB bulk files still demotes to CS1 even on AI domains.
        sess.maybe_demote_bulk_dscp(WP6_BULK_BYTES_THRESHOLD);
        assert!(sess.bulk_dscp_demoted());
        assert_eq!(*rec.lock().unwrap(), vec![crate::TOS_CS1]);

        // Pooled stream reuse resets interactive_ai back to false so generic flows still demote at >= 2s.
        assert!(sess.reset_for_reused_stream(2, 0, 0));
        assert!(!sess.bulk_dscp_demoted());
        sess.set_flow_started_for_test(
            Instant::now()
                .checked_sub(Duration::from_secs(3))
                .unwrap_or_else(Instant::now),
        );
        sess.maybe_demote_bulk_dscp(64);
        assert!(sess.bulk_dscp_demoted());
        assert_eq!(
            *rec.lock().unwrap(),
            vec![crate::TOS_CS1, crate::TOS_CS4, crate::TOS_CS1]
        );
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn ios_idle_60s_stops_heartbeats_decays_pool_to_zero_and_replenishes_on_flow() {
        // 1. Production `PoolPolicy::ios()` enforces 4/node, 6 global, idle_floor = 0, and a 60 s
        //    flow-idle cutoff so cellular baseband is never woken by idle v2 heartbeats.
        let ios_prod = PoolPolicy::ios();
        assert_eq!(ios_prod.max_per_node, 4);
        assert_eq!(ios_prod.max_total, 6);
        assert_eq!(ios_prod.idle_floor, 0);
        assert_eq!(ios_prod.idle_flow_cutoff, Some(Duration::from_secs(60)));
        assert_eq!(ios_prod.heartbeat_interval, Duration::from_secs(10));

        // 2. Run the real `run_idle_session_monitor` against an in-memory AnyTLS v2 server that
        //    answers `HeartRequest` with `HeartResponse`. Use scaled timings with the exact iOS
        //    idle semantics (`idle_floor = 0`, `idle_flow_cutoff = Some(150 ms)`, `hb = 35 ms`) to
        //    prove heartbeats fire while active and STRICTLY STOP once the idle cutoff elapses.
        let scaled_ios = PoolPolicy {
            idle_flow_cutoff: Some(Duration::from_millis(150)),
            heartbeat_interval: Duration::from_millis(35),
            ..ios_prod
        };
        let pool = Arc::new(AnyTlsSessionPool::with_policy(scaled_ios, true));
        let (w_active, _) = pool.record_proxy_flow_activity("HK-iOS");
        assert!(w_active >= 2);

        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let server_pings = Arc::new(AtomicU64::new(0));
        let srv_pings = Arc::clone(&server_pings);
        let srv = tokio::spawn(async move {
            let mut hdr = [0u8; FrameHeader::WIRE_LEN];
            while server_io.read_exact(&mut hdr).await.is_ok() {
                let h = FrameHeader::decode_infallible(hdr);
                if h.length > 0 {
                    let mut skip = vec![0u8; usize::from(h.length)];
                    if server_io.read_exact(&mut skip).await.is_err() {
                        break;
                    }
                }
                if h.command == FrameCommand::HeartRequest {
                    srv_pings.fetch_add(1, Ordering::Relaxed);
                    let pong = FrameHeader {
                        command: FrameCommand::HeartResponse,
                        stream_id: h.stream_id,
                        length: 0,
                    }
                    .encode();
                    if server_io.write_all(&pong).await.is_err() {
                        break;
                    }
                }
            }
        });

        let id = pool.next_session_id.fetch_add(1, Ordering::Relaxed);
        let alive = Arc::new(AtomicBool::new(true));
        let (checkout_tx, checkout_rx) = oneshot::channel();
        {
            let mut map = pool.wp3_pools.lock().unwrap();
            let q = map.entry("HK-iOS".to_owned()).or_default();
            // Dummy channel slot to mirror parked handle lifecycle in `wp3_pools`.
            let (dummy_tx, _dummy_rx) = oneshot::channel();
            q.push_back(ParkedSessionHandle {
                slot: Arc::default(),
                id,
                checkout_tx: Some(dummy_tx),
                alive: Arc::clone(&alive),
                idle_since: Instant::now(),
                idle_since_wall: SystemTime::now(),
            });
        }
        let _keep_checkout_tx = checkout_tx;
        let idle_sess = IdleAnyTlsSession {
            tls_stream: client_io,
            next_stream_id: 2,
            last_used: Instant::now(),
            last_used_wall: SystemTime::now(),
            server_settings: ServerSettings { version: 2 },
            padding_scheme: Arc::new(PaddingScheme::default_scheme()),
            padding_state: PaddingSessionState::completed(),
            peer_ip: None,
        };
        let mon = tokio::spawn(run_idle_session_monitor(
            Arc::clone(&pool),
            "HK-iOS".to_owned(),
            id,
            Arc::clone(&alive),
            checkout_rx,
            MonitoredSession::new(idle_sess, false),
            None,
            Vec::new(),
        ));

        // While active (< 150 ms), heartbeats must run and succeed.
        tokio::time::sleep(Duration::from_millis(95)).await;
        let hb_while_active = pool.heartbeats_sent();
        assert!(
            hb_while_active >= 2,
            "expected >= 2 heartbeats while active, got {hb_while_active}"
        );
        assert!(pool.heartbeats_ok() >= 1);
        assert_eq!(pool.len_for("HK-iOS"), 1);

        // Wait past the 150 ms idle cutoff: monitor must exit, warm pool decays to 0.
        tokio::time::timeout(Duration::from_secs(1), mon)
            .await
            .expect("idle monitor must exit cleanly after idle cutoff")
            .unwrap();
        assert!(!alive.load(Ordering::Acquire));
        assert_eq!(pool.len_for("HK-iOS"), 0);
        assert_eq!(pool.total_len(), 0);

        // Capture heartbeat count right after cutoff and wait > 4 heartbeat intervals:
        // count MUST NOT grow further!
        let hb_at_cutoff = pool.heartbeats_sent();
        let srv_at_cutoff = server_pings.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(160)).await;
        assert_eq!(
            pool.heartbeats_sent(),
            hb_at_cutoff,
            "heartbeats must strictly stop after idle cutoff"
        );
        assert_eq!(server_pings.load(Ordering::Relaxed), srv_at_cutoff);
        let _ = tokio::time::timeout(Duration::from_secs(1), srv).await;

        // 3. Verify exact 60 s production `PoolPolicy::ios()` behavior: backdating activity by 61 s
        //    marks the pool idle (`target_w == 0`), even if stray DNS queries arrive, and an actual
        //    proxy flow immediately restores `target_w >= 2` for on-demand replenishment.
        let prod_pool = Arc::new(AnyTlsSessionPool::with_policy(ios_prod, true));
        let (w0, _) = prod_pool.record_proxy_flow_activity("HK-iOS");
        assert_eq!(w0, 2);
        prod_pool.backdate_activity_for_test(Duration::from_secs(61));
        assert!(prod_pool.is_flow_idle(Instant::now()));
        assert_eq!(prod_pool.target_w_for_node("HK-iOS"), 0);
        assert_eq!(
            prod_pool.warm_pool_snapshot(Some("HK-iOS")).active_state,
            "idle"
        );
        // Stray DNS activity without proxy flows must NOT keep iOS pool awake past 60 s.
        assert_eq!(prod_pool.record_proxy_dns_activity("HK-iOS"), 0);

        // New real proxy flow arrives -> exits idle and restores on-demand target W.
        let (w_resumed, _) = prod_pool.record_proxy_flow_activity("HK-iOS");
        assert!(!prod_pool.is_flow_idle(Instant::now()));
        assert!(w_resumed >= 2);

        // 4. Confirm sleep/low-memory `clear()` drops ONLY parked idle sessions and never disturbs
        //    active in-use sessions (`ActiveSessionGuard`).
        let active_guard = prod_pool.track_active_session("HK-iOS");
        assert_eq!(prod_pool.active_len_for("HK-iOS"), 1);
        assert!(!prod_pool.is_flow_idle(Instant::now()));
        {
            let mut map = prod_pool.wp3_pools.lock().unwrap();
            let (tx, _rx) = oneshot::channel();
            map.entry("HK-iOS".to_owned())
                .or_default()
                .push_back(ParkedSessionHandle {
                    slot: Arc::default(),
                    id: 99,
                    checkout_tx: Some(tx),
                    alive: Arc::new(AtomicBool::new(true)),
                    idle_since: Instant::now(),
                    idle_since_wall: SystemTime::now(),
                });
        }
        assert_eq!(prod_pool.len_for("HK-iOS"), 1);
        prod_pool.clear();
        assert_eq!(prod_pool.len_for("HK-iOS"), 0);
        assert_eq!(prod_pool.active_len_for("HK-iOS"), 1);
        drop(active_guard);
        assert_eq!(prod_pool.active_len_for("HK-iOS"), 0);
    }

    #[test]
    fn retrans_eviction_thresholds_demote_ip_and_smart_route_feedback() {
        // 1. Threshold boundary matrix for warm-pool eviction.
        assert!(!should_evict_session_for_retrans(0, false));
        assert!(!should_evict_session_for_retrans(2, false));
        assert!(should_evict_session_for_retrans(
            RETRANS_EVICT_INTERACTIVE_THRESHOLD,
            false
        ));
        assert!(!should_evict_session_for_retrans(1, true));
        assert!(should_evict_session_for_retrans(
            RETRANS_EVICT_BULK_THRESHOLD,
            true
        ));
        assert!(should_evict_session_for_retrans(
            RETRANS_EVICT_ANY_THRESHOLD,
            false
        ));
        assert!(should_evict_session_for_retrans(
            RETRANS_EVICT_ANY_THRESHOLD,
            true
        ));

        // 2. Closed-loop: severe retransmission evicts session, demotes entry IP, and penalizes SmartRoute.
        let pool = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        let smart = Arc::new(crate::smart_route::SmartRouteEngine::new_with_seed(99));
        pool.attach_smart_route(Some(Arc::clone(&smart)));

        let ip_bad: IpAddr = "114.114.114.1".parse().unwrap();
        let ip_good: IpAddr = "114.114.114.2".parse().unwrap();
        pool.record_ip_winner("HK-Lossy", ip_bad);
        assert_eq!(
            pool.order_addresses_for_node("HK-Lossy", &[ip_good, ip_bad]),
            vec![ip_bad, ip_good]
        );

        let cands = vec!["HK-Lossy".to_owned(), "HK-Clean".to_owned()];
        for _ in 0..4 {
            smart.observe_flow("HK-Lossy", Some(25.0), 64_000, 0.1, true);
            smart.observe_flow("HK-Clean", Some(38.0), 64_000, 0.1, true);
        }
        let before = smart
            .select_node("Auto", &cands, &HashMap::new(), None, "alpha.org", true)
            .unwrap();
        assert_eq!(before.node, "HK-Lossy");

        // Severe single-flow delta_retrans >= 6 evicts + demotes ip_bad + penalizes SmartRoute.
        assert!(pool.record_stream_retrans("HK-Lossy", Some(ip_bad), 6, false, 32_768));
        assert_eq!(pool.snapshot().retrans_evicted, 1);
        assert_eq!(
            pool.warm_pool_snapshot(Some("HK-Lossy")).retrans_ip_demoted,
            1
        );
        assert_eq!(
            pool.order_addresses_for_node("HK-Lossy", &[ip_bad, ip_good]),
            vec![ip_good, ip_bad],
            "demote_ip must move degraded entry IP behind healthy candidates"
        );

        // Second severe flow completes SmartRoute dethroning of HK-Lossy for fresh destinations.
        assert!(pool.record_stream_retrans("HK-Lossy", Some(ip_bad), 6, false, 32_768));
        let after = smart
            .select_node("Auto", &cands, &HashMap::new(), None, "beta.net", true)
            .unwrap();
        assert_eq!(
            after.node, "HK-Clean",
            "SmartRoute must steer url-test away from high-retrans node"
        );

        // 3. Repeated burst retransmissions (3 flows x delta=2 within 60s) also trigger demote_ip.
        let ip_flaky: IpAddr = "223.5.5.1".parse().unwrap();
        let ip_backup: IpAddr = "223.5.5.2".parse().unwrap();
        pool.record_ip_winner("JP-Burst", ip_flaky);
        assert!(!pool.record_stream_retrans("JP-Burst", Some(ip_flaky), 2, false, 32_768));
        assert_eq!(
            pool.order_addresses_for_node("JP-Burst", &[ip_backup, ip_flaky])[0],
            ip_flaky
        );
        assert!(!pool.record_stream_retrans("JP-Burst", Some(ip_flaky), 2, false, 32_768));
        assert_eq!(
            pool.order_addresses_for_node("JP-Burst", &[ip_backup, ip_flaky])[0],
            ip_flaky
        );
        // 3rd consecutive high-retrans flow demotes ip_flaky!
        assert!(!pool.record_stream_retrans("JP-Burst", Some(ip_flaky), 2, false, 32_768));
        assert_eq!(
            pool.order_addresses_for_node("JP-Burst", &[ip_flaky, ip_backup]),
            vec![ip_backup, ip_flaky],
            "3 consecutive delta>=2 flows within 60s must demote flaky entry IP"
        );
    }

    #[test]
    fn late_aaaa_respects_winner_demotion_and_country_priority() {
        let pool = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        let a = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let b = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert!(!pool.wait_for_entry_preference("n", &[a]));
        pool.record_ip_winner("n", v6);
        assert!(pool.wait_for_entry_preference("n", &[a]));
        pool.demote_ip("n", v6);
        assert!(!pool.wait_for_entry_preference("n", &[a]));
        pool.set_cn_ip_predicate(Some(Arc::new(move |ip| ip == b)));
        assert!(pool.wait_for_entry_preference("n", &[a]));
        assert!(!pool.wait_for_entry_preference("n", &[a, b]));
        pool.demote_ip("n", b);
        assert!(pool.wait_for_entry_preference("n", &[a, b]));
        pool.record_ip_winner("n", a);
        assert!(!pool.wait_for_entry_preference("n", &[a, b]));
        pool.demote_ip("n", a);
        assert!(pool.wait_for_entry_preference("n", &[a, b]));
    }

    #[test]
    fn ingress_guard_prioritizes_cn_ips_with_happy_eyeballs_fallback_and_demotion() {
        let pool = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        let cn1: IpAddr = "114.114.114.114".parse().unwrap();
        let cn2: IpAddr = "223.5.5.5".parse().unwrap();
        let foreign1: IpAddr = "45.33.32.156".parse().unwrap();
        let foreign2: IpAddr = "1.1.1.1".parse().unwrap();

        pool.set_cn_ip_predicate(Some(Arc::new(move |ip| ip == cn1 || ip == cn2)));

        // DNS returns overseas direct IPs ahead of domestic CN IEPL IPs: Ingress Guard puts CN first
        // while keeping overseas IPs in the tail for Happy-Eyeballs failover!
        let ordered = pool.order_addresses_for_node("IEPL-HK", &[foreign1, cn1, foreign2, cn2]);
        assert_eq!(ordered, vec![cn1, cn2, foreign1, foreign2]);

        // Demoting cn1 promotes cn2 to front and moves cn1 behind overseas fallback IPs.
        pool.demote_ip("IEPL-HK", cn1);
        assert_eq!(
            pool.order_addresses_for_node("IEPL-HK", &[foreign1, cn1, foreign2, cn2]),
            vec![cn2, foreign1, foreign2, cn1]
        );

        // If ALL CN entries fail/demote, overseas IPs automatically surface first (no deadlock).
        pool.demote_ip("IEPL-HK", cn2);
        let fallback = pool.order_addresses_for_node("IEPL-HK", &[foreign1, cn1, foreign2, cn2]);
        assert_eq!(&fallback[..2], &[foreign1, foreign2]);

        // Active healthy IP_WINNER still takes top slot when set, and yields on demote_ip.
        let pool2 = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        pool2.set_cn_ip_predicate(Some(Arc::new(move |ip| ip == cn1 || ip == cn2)));
        pool2.record_ip_winner("IEPL-SG", cn2);
        assert_eq!(
            pool2.order_addresses_for_node("IEPL-SG", &[foreign1, cn1, cn2]),
            vec![cn2, cn1, foreign1]
        );
        pool2.demote_ip("IEPL-SG", cn2);
        assert_eq!(
            pool2.order_addresses_for_node("IEPL-SG", &[foreign1, cn1, cn2]),
            vec![cn1, foreign1, cn2]
        );
    }

    #[tokio::test]
    async fn wp6_bulk_demotion_resets_to_cs4_on_reuse_and_coexists_with_wanfuse_pre_connect_dscp() {
        // 1. Mock stream check: Bulk stream demotes to CS1, then warm-pool reuse resets to CS4!
        let (t_relay, _srv) = tokio::io::duplex(4096);
        let rec = Arc::new(StdMutex::new(Vec::<u8>::new()));
        let mut sess = AnyTlsSession::new_for_test(
            TosRecordingStream {
                inner: t_relay,
                recorded: Arc::clone(&rec),
            },
            1,
            Arc::new(PaddingScheme::default_scheme()),
            false,
        );
        sess.maybe_demote_bulk_dscp(WP6_BULK_BYTES_THRESHOLD + 1);
        assert!(sess.demoted_to_bulk());
        assert_eq!(*rec.lock().unwrap(), vec![crate::TOS_CS1]);

        assert!(sess.reset_for_reused_stream(2, 0, 5));
        assert!(!sess.demoted_to_bulk());
        assert_eq!(sess.stream_id(), 2);
        assert_eq!(sess.retrans_start(), 5);
        assert_eq!(*rec.lock().unwrap(), vec![crate::TOS_CS1, crate::TOS_CS4]);

        // 2. Real TCP loopback socket check: WanFuse pre-connect AF31 (26) COEXISTS with post-connect
        //    CAKE CS4 -> CS1 -> warm-reuse CS4 transitions!
        let prev_wf = crate::wanfuse_tunnel_tos();
        let prev_cake = crate::tide_cake_dscp_enabled();
        crate::set_wanfuse_tunnel_dscp(26); // AF31
        crate::set_tide_cake_dscp_enabled(true);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let tcp = crate::connect_tunnel_tcp(addr).await.unwrap();
        let pre_tos = socket2::SockRef::from(&tcp).tos_v4().unwrap();
        assert_eq!(
            pre_tos,
            u32::from(crate::TOS_WANFUSE_PRIMARY),
            "pre-connect tunnel socket must carry WanFuse AF31 intent DSCP for SYN"
        );

        // Immediately after TCP handshake, configure_tunnel_tcp switches established socket to CS4!
        crate::configure_tunnel_tcp(&tcp);
        let post_tos = socket2::SockRef::from(&tcp).tos_v4().unwrap();
        assert_eq!(
            post_tos,
            u32::from(crate::TOS_CS4),
            "post-connect tunnel socket must switch to CAKE CS4 while wanfuse_dscp_bridge is active"
        );

        // Bulk threshold demotes established socket to CS1.
        assert!(crate::apply_tunnel_socket_tos(&tcp, crate::TOS_CS1));
        assert_eq!(
            socket2::SockRef::from(&tcp).tos_v4().unwrap(),
            u32::from(crate::TOS_CS1)
        );

        // Warm-pool checkout resets socket back to CS4 so prior bulk stream never pollutes next flow.
        assert!(crate::apply_tunnel_socket_tos(&tcp, crate::TOS_CS4));
        assert_eq!(
            socket2::SockRef::from(&tcp).tos_v4().unwrap(),
            u32::from(crate::TOS_CS4)
        );

        crate::set_wanfuse_tunnel_dscp(prev_wf >> 2);
        crate::set_tide_cake_dscp_enabled(prev_cake);
        drop(tcp);
        let _ = accept_task.await;
    }

    /// Cold legacy `(reader, writer)` pair against a pinned-TLS loopback peer run by `serve`.
    async fn legacy_pair_with_peer<F, Fut>(
        serve: F,
    ) -> (AnyTlsReader, AnyTlsWriter, tokio::task::JoinHandle<()>)
    where
        F: FnOnce(tokio_rustls::server::TlsStream<tokio::net::TcpStream>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        use sha2::Digest as _;
        let ck = rcgen::generate_simple_self_signed(vec!["anytls.test".to_owned()]).unwrap();
        let cert = rustls::pki_types::CertificateDer::from(ck.cert.der().to_vec());
        let fp = sha2::Sha256::digest(cert.as_ref())
            .iter()
            .fold(String::new(), |mut hex, b| {
                use std::fmt::Write as _;
                let _ = write!(hex, "{b:02x}");
                hex
            });
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()),
        );
        let mut cfg = rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            serve(acceptor.accept(tcp).await.unwrap()).await;
        });
        let node = AnyTlsNodeConfig::new_direct(
            "T".to_owned(),
            "127.0.0.1".to_owned(),
            port,
            "anytls.test".to_owned(),
            "pw".to_owned(),
            vec!["h2".to_owned()],
            &fp,
            false,
        )
        .unwrap();
        let target = SocksTarget::from_host_port("example.com", 443).unwrap();
        let (reader, writer, _) = open_anytls_stream_cold_traced(
            &node,
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            &target,
            &[],
            None,
        )
        .await
        .unwrap();
        (reader, writer, peer)
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ChainCase {
        Tcp,
        Udp,
        Legacy,
        Stale,
        RemoteFin,
        SynError,
        MethodRejected,
        AuthRejected,
        ConnectRejected,
    }

    async fn serve_chain(
        listener: TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
        case: ChainCase,
        expected_target: Vec<u8>,
        expected_request: Vec<u8>,
    ) {
        use ChainCase::*;
        let (tcp, _) = listener.accept().await.unwrap();
        let mut peer = BufReader::new(acceptor.accept(tcp).await.unwrap());
        let mut prefix = [0; 34];
        peer.read_exact(&mut prefix).await.unwrap();
        let pad = u16::from_be_bytes([prefix[32], prefix[33]]);
        peer.read_exact(&mut vec![0; usize::from(pad)])
            .await
            .unwrap();
        assert_eq!(
            read_frame(&mut peer).await.unwrap().0.command,
            FrameCommand::Settings
        );
        assert_eq!(
            read_frame(&mut peer).await.unwrap().0.command,
            FrameCommand::Syn
        );
        assert_eq!(read_frame(&mut peer).await.unwrap().1, expected_target);
        let mut reply = Vec::new();
        if case == Legacy {
            encode_frame(FrameCommand::SynAck, 1, &[], &mut reply);
            peer.write_all(&reply).await.unwrap();
            peer.flush().await.unwrap();
            reply.clear();
        }
        // No acknowledgement has been sent on either production path yet.
        let (hdr, offer) = read_frame(&mut peer).await.unwrap();
        assert_eq!((hdr.command, hdr.stream_id), (FrameCommand::Psh, 1));
        assert_eq!(offer, [5, 1, 2]);
        if case == Stale {
            return;
        } else if case == RemoteFin {
            encode_frame(FrameCommand::Fin, 1, &[], &mut reply);
        } else if case == SynError {
            encode_frame(FrameCommand::SynAck, 1, b"failed", &mut reply);
        } else {
            if !matches!(case, Udp | Legacy) {
                encode_frame(FrameCommand::SynAck, 1, &[], &mut reply);
            }
            // UDP skips SynAck entirely, and the method spans two frames.
            encode_frame(FrameCommand::Psh, 1, &[5], &mut reply);
            encode_frame(
                FrameCommand::Psh,
                1,
                if case == MethodRejected { &[255] } else { &[2] },
                &mut reply,
            );
        }
        peer.write_all(&reply).await.unwrap();
        peer.flush().await.unwrap();
        if !matches!(case, RemoteFin | SynError | MethodRejected) {
            assert_eq!(
                read_frame(&mut peer).await.unwrap().1,
                [1, 1, b'a', 1, b'b']
            );
            reply.clear();
            encode_frame(
                FrameCommand::Psh,
                1,
                &[1, u8::from(case == AuthRejected)],
                &mut reply,
            );
            peer.write_all(&reply).await.unwrap();
            peer.flush().await.unwrap();
            if case != AuthRejected {
                assert_eq!(read_frame(&mut peer).await.unwrap().1, expected_request);
                reply.clear();
                encode_frame(
                    FrameCommand::Psh,
                    1,
                    &[
                        5,
                        u8::from(case == ConnectRejected),
                        0,
                        1,
                        0,
                        0,
                        0,
                        0,
                        4,
                        56,
                    ],
                    &mut reply,
                );
                peer.write_all(&reply).await.unwrap();
                peer.flush().await.unwrap();
            }
        }
        // In particular no credentials after rejection, no CONNECT after
        // auth failure, and no application bytes on unsuccessful CONNECT.
        let mut byte = [0; 1];
        assert!(!matches!(peer.read(&mut byte).await, Ok(1)));
    }

    async fn chain_exchange(case: ChainCase, warm: bool) {
        use ChainCase::*;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (node, acceptor) = loop_node(listener.local_addr().unwrap().port());
        let hop = Socks5HopConfig {
            host: "hop.example".into(),
            port: 1080,
            username: "a".into(),
            password: "b".into(),
        };
        let hop_target = hop.target().unwrap();
        let dest = SocksTarget::from_host_port("target.example", 443).unwrap();
        let mut expected_target = Vec::new();
        hop_target.encode_wire(&mut expected_target);
        let mut expected_request = Vec::new();
        if case == Udp {
            encode_client_request(
                Command::UdpAssociate,
                &UDP_ASSOCIATE_TARGET,
                &mut expected_request,
            );
        } else {
            encode_client_request(Command::Connect, &dest, &mut expected_request);
        }
        let server = tokio::spawn(serve_chain(
            listener,
            acceptor,
            case,
            expected_target,
            expected_request,
        ));
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let result = async {
            if case == Legacy {
                let (mut r, w, _) = open_anytls_stream(&node, &ips, &hop_target).await?;
                return negotiate_chained_socks5_connect(&mut r, &w, &hop, &dest).await;
            }
            let offered = if warm {
                let pool = Arc::new(AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true));
                prewarm_anytls_session(&node, &ips, &pool).await?;
                // A client cannot opt into the internal offer path by supplying
                // the same three bytes as application data.
                assert!(
                    open_pooled_session(
                        &node.name,
                        &hop_target,
                        PooledOpening::Client(SOCKS5_OFFER),
                        &pool,
                        ALIGNED_UPLINK_CHUNK
                    )
                    .await
                    .is_none()
                );
                let entry = try_pooled_socks5_entry(&node.name, &hop_target, &pool).await?;
                if case == Stale {
                    assert!(entry.is_none());
                    assert_eq!(pool.len_for(&node.name), 0);
                    return Ok(());
                }
                entry.expect("freshly prepared entry")
            } else {
                open_anytls_socks5_entry(&node, ips.as_slice().into(), &hop_target, None).await?
            };
            if case == Udp {
                let (_, _, selected, bound) = offered.udp_associate(&hop).await?;
                assert_eq!(selected, ips[0]);
                assert_eq!(bound, hop_target);
            } else {
                let (reader, _) = offered.connect(&hop, &dest).await?;
                assert_eq!(reader.is_from_pool(), warm);
                assert!(reader.saw_server_response());
                assert!(!reader.needs_pool_confirmation());
            }
            Ok(())
        }
        .await;
        if matches!(case, Tcp | Udp | Legacy | Stale) {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(RuntimeError::Protocol(_))));
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn chained_offer_preserves_ack_order_and_auth_boundaries() {
        use ChainCase::*;
        for case in [
            Tcp,
            Udp,
            Legacy,
            RemoteFin,
            Stale,
            SynError,
            MethodRejected,
            AuthRejected,
            ConnectRejected,
        ] {
            for warm in [false, true] {
                if (warm && matches!(case, Udp | Legacy)) || (!warm && case == Stale) {
                    continue;
                }
                timeout(Duration::from_secs(3), chain_exchange(case, warm))
                    .await
                    .unwrap();
            }
        }
    }

    async fn monitored_split_roundtrip(over_limit: bool) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (node, acceptor) = loop_node(listener.local_addr().unwrap().port());
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let (client, server) = tokio::join!(connect_anytls_tls(&node, &ips), async {
            acceptor
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap()
        });
        let (tls_stream, ip) = client.unwrap();
        let mut peer = BufReader::new(server);
        let pool = Arc::new(AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true));
        let mut old = DrainingStreamGuard::new(2, Instant::now());
        if over_limit {
            old.discarded_bytes = DRAINING_MAX_RESIDUAL_BYTES;
        }
        let mut response = Vec::new();
        encode_frame(FrameCommand::Psh, 2, b"previous", &mut response);
        encode_frame(FrameCommand::Fin, 2, &[], &mut response);
        encode_frame(FrameCommand::Psh, 3, b"current", &mut response);
        encode_frame(FrameCommand::Fin, 3, &[], &mut response);
        // Force a monitor handoff part way through the previous stream's PSH header.
        pool.put_wp3(
            "N",
            IdleAnyTlsSession {
                tls_stream,
                next_stream_id: 3,
                last_used: Instant::now(),
                last_used_wall: SystemTime::now(),
                server_settings: ServerSettings { version: 2 },
                padding_scheme: pool.padding_scheme_for("N"),
                padding_state: PaddingSessionState::completed(),
                peer_ip: Some(ip),
            },
            Some(old),
            response[..4].to_vec(),
            true,
        );
        let target = SocksTarget::from_host_port("example.test", 443).unwrap();
        // A non-replayable payload leaves the warm socket untouched.
        assert!(
            try_open_anytls_pooled("N", &target, b"POST /", &pool)
                .await
                .is_none()
        );
        assert_eq!(pool.len_for("N"), 1);
        let (mut reader, writer, timings) = try_open_anytls_pooled_traced("N", &target, &[], &pool)
            .await
            .expect("prewarmed session available");
        assert!(reader.is_from_pool());
        assert!(timings.tls_done_at.is_none());
        assert_eq!(pool.active_len_for("N"), 1);
        assert_eq!(reader.frame.carry.get_ref(), &response[..4]);
        assert_eq!(read_frame(&mut peer).await.unwrap().0.stream_id, 3);
        let mut destination = vec![];
        target.encode_wire(&mut destination);
        assert_eq!(read_frame(&mut peer).await.unwrap().1, destination);
        peer.write_all(&response[4..]).await.unwrap();
        peer.flush().await.unwrap();
        if over_limit {
            assert!(matches!(
                reader.read_chunk().await,
                Err(RuntimeError::Protocol(_))
            ));
            assert_eq!(pool.draining_aborted_budget.load(Ordering::Relaxed), 1);
        } else {
            assert_eq!(reader.read_chunk().await.unwrap().unwrap(), b"current");
            assert!(reader.read_chunk().await.unwrap().is_none());
            writer.send_fin().await.unwrap();
            assert_eq!(
                read_frame(&mut peer).await.unwrap().0.command,
                FrameCommand::Fin
            );
        }
        drop(writer);
        reader.try_recycle();
        assert_eq!(pool.active_len_for("N"), 0);
        if over_limit {
            assert_eq!(pool.total_len(), 0);
        } else {
            let recycled = pool
                .take_wp3("N")
                .await
                .expect("returned to monitored pool");
            assert_eq!(recycled.next_stream_id, 4);
            assert_eq!(recycled.server_settings.version, 2);
            assert!(recycled.draining.is_none() && recycled.rx_carry.is_empty());
        }
    }

    #[tokio::test]
    async fn split_pool_handoff_preserves_partial_headers_and_previous_stream_limits() {
        for over_limit in [false, true] {
            timeout(
                Duration::from_secs(3),
                monitored_split_roundtrip(over_limit),
            )
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn prewarm_cannot_repopulate_anytls_after_clear_and_live_streams_can_finish() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (node, acceptor) = loop_node(listener.local_addr().unwrap().port());
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        for monitored in [true, false] {
            let pool = Arc::new(AnyTlsSessionPool::with_policy(
                PoolPolicy::openwrt(),
                monitored,
            ));
            let (opened, _) = tokio::join!(prewarm_anytls_session(&node, &ips, &pool), async {
                let (tcp, _) = listener.accept().await.unwrap();
                pool.clear();
                acceptor.accept(tcp).await
            });
            opened.unwrap();
            assert_eq!(pool.snapshot().prewarmed, 0);
            assert_eq!(pool.total_len(), 0);
            let dest = SocksTarget::from_host_port("target.test", 443).unwrap();
            let (opened, mut peer) = tokio::join!(
                open_anytls_stream_cold(&node, &ips, &dest, &[], Some(&pool)),
                async {
                    acceptor
                        .accept(listener.accept().await.unwrap().0)
                        .await
                        .unwrap()
                }
            );
            let (mut reader, writer) = opened.unwrap();
            pool.clear();
            let mut response = Vec::new();
            encode_frame(FrameCommand::Psh, 1, b"live", &mut response);
            encode_frame(FrameCommand::Fin, 1, &[], &mut response);
            peer.write_all(&response).await.unwrap();
            peer.flush().await.unwrap();
            assert_eq!(reader.read_chunk().await.unwrap().unwrap(), b"live");
            assert!(reader.read_chunk().await.unwrap().is_none());
            writer.send_fin().await.unwrap();
            drop(writer);
            reader.try_recycle();
            assert_eq!(pool.active_len_for("N"), 0);
            assert_eq!(pool.total_len(), 0);
            assert_eq!(pool.snapshot().recycled, 0);
        }
    }

    fn loop_node(port: u16) -> (AnyTlsNodeConfig, tokio_rustls::TlsAcceptor) {
        let (connector, acceptor) = crate::tls::test_tls_endpoints();
        let node = AnyTlsNodeConfig {
            name: "N".into(),
            host: "loop.test".into(),
            sni: "loop.test".into(),
            port,
            password: "test".into(),
            alpn: vec![],
            cert_mode: NodeCertMode::SystemCa,
            udp: false,
            tls_connector: connector,
        };
        (node, acceptor)
    }

    #[tokio::test]
    async fn latency_anytls_srtt_excludes_waiting_for_the_other_address() {
        let Some((_slow, fast, port)) = crate::tls::test_dual_listeners().await else {
            return;
        };
        let (node, acceptor) = loop_node(port);
        let pool = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        let server = tokio::spawn(async move {
            acceptor
                .accept(fast.accept().await.unwrap().0)
                .await
                .unwrap()
        });
        let start = Instant::now();
        let (_, ip, tcp_at, _) = connect_anytls_tls_with_pool_traced(
            &node,
            &[Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()],
            Duration::from_secs(1),
            Duration::from_millis(100),
            2,
            Some(&pool),
        )
        .await
        .unwrap();
        assert!(ip.is_ipv6());
        let elapsed = tcp_at.duration_since(start);
        let srtt = pool.node_srtt("N").unwrap();
        eprintln!(
            "anytls tcp_us={} srtt_us={}",
            elapsed.as_micros(),
            srtt.as_micros()
        );
        assert!(elapsed.saturating_sub(srtt) >= Duration::from_millis(80));
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn latency_anytls_timeout_counts_as_one_failed_handshake() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (node, _) = loop_node(listener.local_addr().unwrap().port());
        let pool = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        let result = connect_anytls_tls_with_pool_traced(
            &node,
            &[Ipv4Addr::LOCALHOST.into()],
            Duration::from_millis(20),
            Duration::from_millis(100),
            1,
            Some(&pool),
        )
        .await;
        assert!(matches!(result, Err(RuntimeError::Timeout)));
        let state = pool.node_aimd.lock().unwrap();
        let events = &state.get("N").unwrap().events;
        assert_eq!(events.len(), 1);
        assert!(events[0].1);
    }

    #[tokio::test]
    async fn blocked_control_writes_expire_even_before_the_pong_timer() {
        let (mut client, _silent_peer) = tokio::io::duplex(2);
        let mut ping = Vec::new();
        encode_frame(FrameCommand::HeartRequest, 2, &[], &mut ping);
        assert!(!send_idle_control(&mut client, &ping, Duration::from_millis(10)).await);
    }

    #[tokio::test]
    async fn checkout_at_a_frame_boundary_is_ready_in_one_poll_with_one_owner() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (node, acceptor) = loop_node(listener.local_addr().unwrap().port());
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let (client, server) = tokio::join!(connect_anytls_tls(&node, &ips), async {
            acceptor
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap()
        });
        let (mut stream, ip) = client.unwrap();
        let pool = Arc::new(AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true));
        let mut peer = BufReader::new(server);
        let mut heart = Vec::new();
        // Exercise both direct checkout before the monitor runs and checkout
        // after it has processed a control record and returned to idle.
        for sid in 1..=32 {
            pool.put_wp3(
                "N",
                IdleAnyTlsSession {
                    tls_stream: stream,
                    next_stream_id: sid,
                    last_used: Instant::now(),
                    last_used_wall: SystemTime::now(),
                    server_settings: ServerSettings { version: 2 },
                    padding_scheme: pool.padding_scheme_for("N"),
                    padding_state: PaddingSessionState::completed(),
                    peer_ip: Some(ip),
                },
                None,
                Vec::new(),
                true,
            );
            let slot = Arc::clone(&pool.wp3_pools.lock().unwrap()["N"][0].slot);
            if sid % 2 == 0 {
                heart.clear();
                encode_frame(FrameCommand::HeartRequest, sid, &[], &mut heart);
                peer.write_all(&heart).await.unwrap();
                peer.flush().await.unwrap();
                let (header, _) = timeout(Duration::from_secs(2), read_frame(&mut peer))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    (header.command, header.stream_id),
                    (FrameCommand::HeartResponse, sid)
                );
            }
            assert!(slot.lock().unwrap().is_some());
            let mut request = std::pin::pin!(pool.take_wp3("N"));
            let result = std::future::poll_fn(|cx| Poll::Ready(request.as_mut().poll(cx))).await;
            let Poll::Ready(Some(checked)) = result else {
                panic!("a quiet checkout must not wait for the monitor");
            };
            assert_eq!(checked.next_stream_id, sid);
            assert!(!checked.tls_stream.get_ref().0.idle_monitor);
            assert!(slot.lock().unwrap().is_none());
            assert!(pool.take_wp3("N").await.is_none());
            stream = checked.tls_stream;
        }
        tokio::task::yield_now().await;
        assert_eq!(pool.idle_evicted.load(Ordering::Relaxed), 0);
        assert_eq!(pool.total_len(), 0);
    }

    #[tokio::test]
    async fn latency_stalled_monitor_does_not_mask_a_healthy_warm_session() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (node, acceptor) = loop_node(listener.local_addr().unwrap().port());
        let pool = Arc::new(AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true));
        let (warm, server) = tokio::join!(
            prewarm_anytls_session(&node, &[IpAddr::V4(Ipv4Addr::LOCALHOST)], &pool),
            async {
                acceptor
                    .accept(listener.accept().await.unwrap().0)
                    .await
                    .unwrap()
            }
        );
        warm.unwrap();
        let (checkout_tx, _stalled) = oneshot::channel();
        pool.wp3_pools
            .lock()
            .unwrap()
            .get_mut("N")
            .unwrap()
            .push_back(ParkedSessionHandle {
                slot: Arc::default(),
                id: u64::MAX,
                checkout_tx: Some(checkout_tx),
                alive: Arc::new(AtomicBool::new(true)),
                idle_since: Instant::now(),
                idle_since_wall: SystemTime::now(),
            });
        let now = Instant::now();
        let hit = pool.take_wp3("N").await;
        eprintln!(
            "warm hit={} elapsed_us={}",
            hit.is_some(),
            now.elapsed().as_micros()
        );
        let checked = hit.expect("a second warm session was ready");
        assert_eq!(checked.peer_ip, Some(Ipv4Addr::LOCALHOST.into()));
        assert!(pool.take_wp3("N").await.is_none());
        drop(server);
    }

    /// A parked session whose monitor never answers (stuck writing to a stalled peer) must not
    /// hang the dial that tries to check it out.
    #[tokio::test]
    async fn wp3_checkout_gives_up_on_an_unresponsive_monitor() {
        let pool = Arc::new(AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true));
        let (checkout_tx, _stuck_monitor) = oneshot::channel();
        pool.wp3_pools
            .lock()
            .unwrap()
            .entry("N".to_owned())
            .or_default()
            .push_back(ParkedSessionHandle {
                slot: Arc::default(),
                id: 1,
                checkout_tx: Some(checkout_tx),
                alive: Arc::new(AtomicBool::new(true)),
                idle_since: Instant::now(),
                idle_since_wall: SystemTime::now(),
            });
        let got = timeout(Duration::from_secs(2), pool.take_wp3("N")).await;
        assert!(
            matches!(got, Ok(None)),
            "checkout hung on a monitor that never answers"
        );
    }

    /// A peer flooding `HeartRequest`s while never reading the replies must not make the client
    /// spawn one pong task per ping.
    #[tokio::test]
    async fn heartbeat_flood_keeps_at_most_one_pong_in_flight() {
        const PINGS: usize = 100_000;
        let (mut reader, _writer, peer) = legacy_pair_with_peer(|mut tls| async move {
            let mut flood = Vec::with_capacity((PINGS + 1) * 16);
            for _ in 0..PINGS {
                flood.extend_from_slice(&frame(FrameCommand::HeartRequest, 0, &[]));
            }
            flood.extend_from_slice(&frame(FrameCommand::Psh, 1, b"done"));
            tls.write_all(&flood).await.unwrap();
            tls.flush().await.unwrap();
            std::future::pending::<()>().await;
        })
        .await;
        let data = timeout(Duration::from_secs(20), async {
            loop {
                if let AnyTlsFrameEvent::Data(d) = reader.next_event().await.unwrap() {
                    break d;
                }
            }
        })
        .await
        .expect("ping flood not drained");
        let alive = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();
        peer.abort();
        assert_eq!(data, b"done");
        assert!(alive < 16, "{alive} tasks alive after {PINGS} pings");
    }

    /// A frame write cut off half-way poisons the connection, and a FIN that never made it onto
    /// the wire is not reported as sent, so neither can be recycled into the warm pool.
    #[tokio::test]
    async fn interrupted_frame_write_poisons_and_unwritten_fin_is_not_sent() {
        let (_reader, writer, peer) = legacy_pair_with_peer(|tls| async move {
            let _tls = tls;
            std::future::pending::<()>().await;
        })
        .await;
        assert!(!writer.flags.poisoned.load(Ordering::Acquire));
        let big = vec![0u8; 16 * 1024 * 1024];
        assert!(
            timeout(Duration::from_millis(300), writer.write_payload(&big))
                .await
                .is_err(),
            "16 MiB write to a peer that never reads should stall"
        );
        assert!(writer.flags.poisoned.load(Ordering::Acquire));
        assert!(
            timeout(Duration::from_millis(100), writer.send_fin())
                .await
                .is_err()
        );
        assert!(!writer.local_fin_sent.load(Ordering::Acquire));
        peer.abort();
    }
}
