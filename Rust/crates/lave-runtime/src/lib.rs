//! Tokio + Rustls (`aws-lc-rs` + platform verifier + leaf-cert SHA-256 pinning) async runtime
//! for Lave.
//!
//! Zero `unsafe` code, full `AnyTLS` v2 & `UoT` v2, chained `SOCKS5`, `RuntimeDns` (DoH/UDP/TCP),
//! demand-triggered health probing, lock-free policy snapshots via `ArcSwap`, and configurable
//! low-memory single-thread mode for iOS Network Extensions.

pub mod anytls_client;
pub mod anytls_server;
mod dial;
pub mod direct_promotion;
pub mod dns_runtime;
pub mod flow;
pub mod geoip_accel;
pub mod local_guard;
pub mod plugin_engine;
pub mod profile_proxy;
mod relay_buffer;
mod relay_drain;
pub mod server;
pub mod shadowsocks_client;
pub mod smart_route;
pub mod tls;
pub mod trojan_client;
pub mod tunnel_router;
pub mod udp;
pub mod wanfuse;
pub mod waterfall;

pub use anytls_client::{
    AnyTlsDataPlaneSnapshot, AnyTlsDialTimings, AnyTlsFrameEvent, AnyTlsNodeConfig,
    AnyTlsPoolSnapshot, AnyTlsSession, AnyTlsSessionPool, AnyTlsSessionState, CnIpPredicate,
    DRAINING_MAX_DURATION, DRAINING_MAX_RESIDUAL_BYTES, DrainingAnyTlsSession, DrainingFrameAction,
    DrainingStreamGuard, OwnedPooledConfirmWithHedge, PoolPolicy, RETRANS_DEMOTE_BURST_COUNT,
    RETRANS_DEMOTE_BURST_MIN_DELTA, RETRANS_DEMOTE_SINGLE_FLOW_THRESHOLD, RETRANS_DEMOTE_WINDOW,
    RETRANS_EVICT_ANY_THRESHOLD, RETRANS_EVICT_BULK_THRESHOLD, RETRANS_EVICT_INTERACTIVE_THRESHOLD,
    RelayOutcome, Socks5HopConfig, WP6_BULK_BYTES_THRESHOLD, WP6_BULK_DURATION_THRESHOLD,
    WarmPoolSnapshot, anytls_data_plane_snapshot, confirm_pooled_anytls_owned_with_hedge,
    local_buf_pool_cap, measure_anytls_https_health, probe_anytls_node_fast,
    relay_tcp_anytls_owned, reset_anytls_data_plane_counters, set_local_buf_pool_cap,
    set_tls_read_buf_pool_cap, should_evict_session_for_retrans, stale_hedge_delay,
    tls_read_buf_pool_cap, warm_local_buf_pool,
};
pub use anytls_server::{
    AnyTlsHomeGateServer, DEFAULT_HOME_GATE_HANDSHAKE_TIMEOUT, DEFAULT_HOME_GATE_IDLE_TIMEOUT,
    DEFAULT_HOME_GATE_MAX_SESSIONS, DEFAULT_HOME_GATE_NODE_NAME, HOME_GATE_PASSWORD_PLACEHOLDER,
    HomeGateClientSnippet, HomeGateConfig, HomeGateStatsHandle, HomeGateStatsSnapshot, IpCidr,
    default_home_gate_allowed_cidrs, generate_home_gate_client_snippet,
};
pub use direct_promotion::DirectPromotionCache;
pub use dns_runtime::{
    DnsConfigSnapshot, DnsPurpose, DnsReplySource, RuntimeDns, query_plain_udp_tcp, query_tcp_once,
    query_udp_once,
};
pub use geoip_accel::{
    BoundedGeoWaitOutcome, DomainGeoClass, GeoAccelPolicy, GeoAccelSnapshot, GeoClassRecord,
    GeoIpClassifier, MAX_CN_REAL_IP_TTL_SECS, classify_ipv4s, is_public_routable_v4,
};
pub use plugin_engine::{
    HttpRequestEnvelope, HttpResponseEnvelope, MitmCaAuthority, MitmCaBundle, MitmCaPublicInfo,
    PluginEngine, PluginEngineStats, PluginLogEntry, PluginNotification, PluginRequestAction,
    PluginRequestEvalResult, PluginResponseEvalResult, PluginRuntimeError,
};
pub use profile_proxy::ProfileProxyServer;
pub use relay_buffer::{RelayBurst, RelayChunk};
pub use relay_drain::DownlinkDrain;
pub use server::{ProxyEvent, ProxyMetrics, ProxyMetricsSnapshot, ProxyServer, RuntimeConfig};
pub use smart_route::{
    DestClass, NodeHeatmapRow, RegionClass, SMART_ROUTE_MAX_MEMORY_BYTES, STICKY_TTL,
    SmartDecision, SmartGroupSnapshot, SmartRouteEngine, SmartRouteSnapshot, THROUGHPUT_MIN_BYTES,
};
pub use trojan_client::{
    ChainedSocks5Pool, TrojanTlsPool, TrojanWarmConfirm, confirm_trojan_warm_stream,
};
pub use tunnel_router::{
    EgressTcpStream, MemoryCheckFn, NodeProbeResult, ProbeProgressSnapshot,
    RESIDENT_RESOURCES_PREFIX, RecentFlowRecord, RouteExplanation, TrafficStage, TrojanColdRedial,
    TunnelCounters, TunnelRouter, TunnelRouterOptions, probe_profile_nodes,
    resident_resources_marker,
};
pub use udp::{UdpBudget, UdpEgress, UdpSessionSender, spawn_udp_session};
pub use wanfuse::{
    DEFAULT_WANFUSE_STATE_PATH, ResolvedEgress, SocketEgressTag, WanFuseBridge, WanFuseIntentMarks,
    WanFuseMode, WanFuseSnapshot, WanFuseWanStatus, bind_udp_with_tag, connect_tcp_with_tag,
};
pub use waterfall::{
    DEFAULT_IOS_WATERFALL_CAPACITY, DEFAULT_OPENWRT_WATERFALL_CAPACITY, FlowWaterfallTrace,
    NodeWaterfallSummary, SessionSource, StagePercentiles, TcpInfoSnapshot, WaterfallRecord,
    WaterfallRing, WaterfallSummary,
};

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::Duration;
use thiserror::Error;

/// Optional Linux `SO_MARK` applied to every outbound TCP/UDP socket created by `lave-runtime`
/// and `lave-packet-plane` so `OpenWrt` `nftables` / `ip rule` bypasses the proxy daemon's
/// own traffic and never creates a transparent-proxy routing loop.
static OUTBOUND_SOCKET_MARK: AtomicU32 = AtomicU32::new(0);
static OUTBOUND_BIND_DEVICE: RwLock<Option<String>> = RwLock::new(None);
// A preconnected socket must never outlive a change of its routing constraints.
static OUTBOUND_ROUTE_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Configures the Linux `SO_MARK` (`fwmark`) applied to all outbound sockets (`0` disables marking).
pub fn set_outbound_socket_mark(mark: u32) {
    if OUTBOUND_SOCKET_MARK.swap(mark, Ordering::AcqRel) != mark {
        OUTBOUND_ROUTE_EPOCH.fetch_add(1, Ordering::AcqRel);
    }
}

/// Returns the currently configured outbound `SO_MARK` (`0` when disabled).
pub fn outbound_socket_mark() -> u32 {
    OUTBOUND_SOCKET_MARK.load(Ordering::Acquire)
}

/// Configures an optional Linux outbound interface name (`SO_BINDTODEVICE`, e.g. `"wan"` / `"pppoe-wan"`).
pub fn set_outbound_bind_device(device: Option<String>) {
    let cleaned = device.and_then(|d| {
        let t = d.trim().to_owned();
        (!t.is_empty()).then_some(t)
    });
    if let Ok(mut guard) = OUTBOUND_BIND_DEVICE.write()
        && *guard != cleaned
    {
        *guard = cleaned;
        OUTBOUND_ROUTE_EPOCH.fetch_add(1, Ordering::AcqRel);
    }
}

/// Applies Linux `SO_MARK` and optional `SO_BINDTODEVICE` to a `socket2::SockRef` (no-op on non-Linux).
#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
fn apply_outbound_routing_mark(sock_ref: &socket2::SockRef<'_>) -> std::io::Result<()> {
    let mark = OUTBOUND_SOCKET_MARK.load(Ordering::Acquire);
    if mark != 0 {
        sock_ref.set_mark(mark)?;
    }
    if let Ok(guard) = OUTBOUND_BIND_DEVICE.read()
        && let Some(ref dev) = *guard
    {
        sock_ref.bind_device(Some(dev.as_bytes()))?;
    }
    Ok(())
}

#[cfg(not(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))]
#[allow(clippy::unnecessary_wraps)]
fn apply_outbound_routing_mark(_sock_ref: &socket2::SockRef<'_>) -> std::io::Result<()> {
    Ok(())
}

/// Applies IPv4 `IP_TOS` or IPv6 `IPV6_TCLASS` to a `socket2::SockRef` when `tos != 0`.
fn apply_socket_tos(sock_ref: &socket2::SockRef<'_>, addr: SocketAddr, tos: u8) {
    if tos == 0 {
        return;
    }
    match addr {
        SocketAddr::V4(_) => {
            let _ = sock_ref.set_tos_v4(u32::from(tos));
        }
        SocketAddr::V6(_) => {
            #[cfg(any(
                target_os = "android",
                target_os = "dragonfly",
                target_os = "freebsd",
                target_os = "fuchsia",
                target_os = "linux",
                target_os = "macos",
                target_os = "netbsd",
                target_os = "openbsd"
            ))]
            let _ = sock_ref.set_tclass_v6(u32::from(tos));
        }
    }
}

/// Connects an outbound TCP stream with Linux `SO_MARK` / `SO_BINDTODEVICE` loop protection
/// applied BEFORE `connect(2)` so SYN packets bypass transparent proxy interception.
pub async fn connect_outbound_tcp(addr: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
    connect_outbound_tcp_with_tos(addr, 0).await
}

/// Connects an outbound TCP stream with Linux `SO_MARK` / `SO_BINDTODEVICE` loop protection
/// and an optional pre-connect `IP_TOS`/`IPV6_TCLASS` DSCP value (e.g. `WanFuse` Schema v1 intent).
pub async fn connect_outbound_tcp_with_tos(
    addr: SocketAddr,
    tos: u8,
) -> std::io::Result<tokio::net::TcpStream> {
    let needs_custom = tos != 0
        || OUTBOUND_SOCKET_MARK.load(Ordering::Acquire) != 0
        || OUTBOUND_BIND_DEVICE.read().is_ok_and(|g| g.is_some());
    if !needs_custom {
        return tokio::net::TcpStream::connect(addr).await;
    }
    let socket = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    let sock_ref = socket2::SockRef::from(&socket);
    apply_outbound_routing_mark(&sock_ref)?;
    apply_socket_tos(&sock_ref, addr, tos);
    socket.connect(addr).await
}

/// Binds a non-blocking `std::net::UdpSocket` with Linux `SO_MARK` / `SO_BINDTODEVICE` applied.
pub fn bind_outbound_std_udp(bind_addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    bind_outbound_std_udp_with_tos(bind_addr, 0)
}

/// Binds a non-blocking `std::net::UdpSocket` with Linux `SO_MARK` / `SO_BINDTODEVICE`
/// and optional `IP_TOS`/`IPV6_TCLASS` DSCP marking applied BEFORE `bind(2)`.
pub fn bind_outbound_std_udp_with_tos(
    bind_addr: SocketAddr,
    tos: u8,
) -> std::io::Result<std::net::UdpSocket> {
    let domain = match bind_addr {
        SocketAddr::V4(_) => socket2::Domain::IPV4,
        SocketAddr::V6(_) => socket2::Domain::IPV6,
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    let sock_ref = socket2::SockRef::from(&socket);
    apply_outbound_routing_mark(&sock_ref)?;
    apply_socket_tos(&sock_ref, bind_addr, tos);
    socket.bind(&bind_addr.into())?;
    Ok(socket.into())
}

/// Binds an async `tokio::net::UdpSocket` with Linux `SO_MARK` / `SO_BINDTODEVICE` applied.
pub fn bind_outbound_udp(bind_addr: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    bind_outbound_udp_with_tos(bind_addr, 0)
}

/// Binds an async `tokio::net::UdpSocket` with Linux `SO_MARK` / `SO_BINDTODEVICE`
/// and optional `IP_TOS`/`IPV6_TCLASS` DSCP marking applied.
pub fn bind_outbound_udp_with_tos(
    bind_addr: SocketAddr,
    tos: u8,
) -> std::io::Result<tokio::net::UdpSocket> {
    let std_sock = bind_outbound_std_udp_with_tos(bind_addr, tos)?;
    tokio::net::UdpSocket::from_std(std_sock)
}

/// Applies `TCP_NODELAY`, platform-tuned `TCP_KEEPALIVE`, and Linux zero-latency / dead-peer
/// tuning (`TCP_QUICKACK` + `TCP_THIN_LINEAR_TIMEOUTS` + `TCP_USER_TIMEOUT`) so thin interactive
/// streams never suffer 40 ms Delayed ACK or 15-minute blackhole stalls on WAN/PPPoE drops, while
/// Apple mobile clients avoid aggressive 15 s baseband wakeups when idle.
pub(crate) fn configure_outbound_tcp(stream: &tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = socket2::SockRef::from(stream);
    #[cfg(any(target_os = "android", target_os = "linux"))]
    {
        let ka = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(15))
            .with_interval(Duration::from_secs(5))
            .with_retries(3);
        let _ = sock_ref.set_tcp_keepalive(&ka);
        let _ = sock_ref.set_tcp_user_timeout(Some(Duration::from_secs(30)));
        let _ = sock_ref.set_tcp_quickack(true);
        let _ = sock_ref.set_tcp_thin_linear_timeouts(true);
    }
    #[cfg(not(any(target_os = "android", target_os = "linux")))]
    {
        let ka = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(45))
            .with_interval(Duration::from_secs(10));
        let _ = sock_ref.set_tcp_keepalive(&ka);
    }
}

/// Callback type installed by the platform crate (`lave-openwrt`) to inspect Linux `TCP_INFO`
/// on an active or closing `TcpStream` while keeping `lave-runtime` `#![forbid(unsafe_code)]`.
pub type TcpInfoReaderFn = fn(&tokio::net::TcpStream) -> Option<TcpInfoSnapshot>;

/// Callback type installed by the platform crate (`lave-openwrt`) to apply optional
/// `TCP_CONGESTION=bbr` to Lave tunnel sockets only (returns `true` if BBR applied, `false`
/// on silent fallback to kernel default). Keeps `lave-runtime` `#![forbid(unsafe_code)]`.
pub type TunnelTcpBbrFn = fn(&tokio::net::TcpStream) -> bool;

/// Callback type installed by the platform crate (`lave-openwrt`) to apply optional
/// `TCP_FASTOPEN_CONNECT` on a Lave tunnel socket BEFORE `connect(2)`.
pub type TunnelTcpTfoFn = fn(&tokio::net::TcpSocket) -> bool;

/// IPv4 `IP_TOS` / IPv6 `IPV6_TCLASS` value for `CS0` (DSCP 0 — Best Effort in CAKE `diffserv4`).
pub const TOS_CS0: u8 = 0x00;
/// IPv4 `IP_TOS` / IPv6 `IPV6_TCLASS` value for `CS1` (DSCP 8 — Bulk tin in CAKE `diffserv4`).
pub const TOS_CS1: u8 = 0x20;
/// IPv4 `IP_TOS` / IPv6 `IPV6_TCLASS` value for `CS4` (DSCP 32 — Video/Interactive tin in CAKE `diffserv4`).
pub const TOS_CS4: u8 = 0x80;
/// `WanFuse` Schema v1 DSCP `AF11` (10) -> `wan(isp_auto)`.
pub const TOS_WANFUSE_ISP_AUTO: u8 = 10 << 2;
/// `WanFuse` Schema v1 DSCP `AF12` (12) -> `wan(balance)`.
pub const TOS_WANFUSE_BALANCE: u8 = 12 << 2;
/// `WanFuse` Schema v1 DSCP `AF21` (18) -> `bond(dwb)` / `bond(default)`.
pub const TOS_WANFUSE_BOND_DWB: u8 = 18 << 2;
/// `WanFuse` Schema v1 DSCP `AF31` (26) -> `wan(primary)`.
pub const TOS_WANFUSE_PRIMARY: u8 = 26 << 2;
/// `WanFuse` Schema v1 DSCP `AF41` (34) -> `wan(lowest_latency)`.
pub const TOS_WANFUSE_LOWEST_LATENCY: u8 = 34 << 2;
/// `WanFuse` Schema v1 DSCP `EF` (46) -> `bond(smoothing)`.
pub const TOS_WANFUSE_BOND_SMOOTHING: u8 = 46 << 2;

/// Encodes a `WRL v1` [`lave_core::WrlEgressIntent`] into the `WanFuse` Schema v1
/// `IP_TOS` / `IPV6_TCLASS` wire byte (`dscp << 2`) for cross-host side-router steering.
#[must_use]
pub fn egress_intent_to_tos(intent: &lave_core::WrlEgressIntent) -> u8 {
    WanFuseIntentMarks::default().side_dscp(intent) << 2
}

/// Callback type installed by the platform crate (`lave-openwrt`) to apply `IP_TOS` /
/// `IPV6_TCLASS` DSCP markings on Lave tunnel sockets (`CS4` interactive → `CS1` bulk after
/// `1 MiB` or `2 s`) while keeping `lave-runtime` `#![forbid(unsafe_code)]`.
pub type TunnelSocketTosFn = fn(&tokio::net::TcpStream, u8) -> bool;

static TCP_INFO_READER: OnceLock<TcpInfoReaderFn> = OnceLock::new();
static TUNNEL_TCP_BBR: OnceLock<TunnelTcpBbrFn> = OnceLock::new();
static TUNNEL_TCP_TFO: OnceLock<TunnelTcpTfoFn> = OnceLock::new();
static TUNNEL_SOCKET_TOS: OnceLock<TunnelSocketTosFn> = OnceLock::new();
static TIDE_BBR_ENABLED: AtomicBool = AtomicBool::new(false);
static TIDE_BBR_APPLIED: AtomicU64 = AtomicU64::new(0);
static TIDE_BBR_FALLBACK: AtomicU64 = AtomicU64::new(0);
static TIDE_TFO_ENABLED: AtomicBool = AtomicBool::new(false);
static TIDE_TFO_APPLIED: AtomicU64 = AtomicU64::new(0);
static TIDE_TFO_FALLBACK: AtomicU64 = AtomicU64::new(0);
static TIDE_CAKE_DSCP_ENABLED: AtomicBool = AtomicBool::new(false);
static TIDE_CAKE_CS4_MARKED: AtomicU64 = AtomicU64::new(0);
static TIDE_CAKE_CS1_DEMOTED: AtomicU64 = AtomicU64::new(0);
static WANFUSE_TUNNEL_TOS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Registers the platform `TCP_INFO` reader once at daemon startup.
pub fn set_tcp_info_reader(reader: TcpInfoReaderFn) {
    let _ = TCP_INFO_READER.set(reader);
}

/// Registers the platform per-socket BBR tuner once at daemon startup.
pub fn set_tunnel_tcp_bbr_tuner(tuner: TunnelTcpBbrFn) {
    let _ = TUNNEL_TCP_BBR.set(tuner);
}

/// Registers the platform per-socket TFO tuner once at daemon startup.
pub fn set_tunnel_tcp_tfo_tuner(tuner: TunnelTcpTfoFn) {
    let _ = TUNNEL_TCP_TFO.set(tuner);
}

/// Registers the platform per-socket DSCP/TOS tuner once at daemon startup.
pub fn set_tunnel_socket_tos_tuner(tuner: TunnelSocketTosFn) {
    let _ = TUNNEL_SOCKET_TOS.set(tuner);
}

/// Enables or disables WP6 tunnel socket DSCP classification (`CS4` interactive -> `CS1` bulk).
pub fn set_tide_cake_dscp_enabled(enabled: bool) {
    TIDE_CAKE_DSCP_ENABLED.store(enabled, Ordering::Release);
}

/// Returns whether WP6 tunnel socket DSCP classification is currently enabled.
#[must_use]
pub fn tide_cake_dscp_enabled() -> bool {
    TIDE_CAKE_DSCP_ENABLED.load(Ordering::Acquire)
}

/// Returns `(cs4_marked, cs1_demoted)` counts for WP6 tunnel socket DSCP classification.
#[must_use]
pub fn tide_cake_dscp_stats() -> (u64, u64) {
    (
        TIDE_CAKE_CS4_MARKED.load(Ordering::Relaxed),
        TIDE_CAKE_CS1_DEMOTED.load(Ordering::Relaxed),
    )
}

/// Configures the Schema v1 DSCP codepoint (0 disables; e.g. `26` = `AF31` = `wan(primary)`)
/// stamped on Lave proxy tunnel sockets BEFORE `connect(2)` for cross-host `WanFuse` steering.
pub fn set_wanfuse_tunnel_dscp(dscp: u8) {
    WANFUSE_TUNNEL_TOS.store((dscp & 0x3f) << 2, Ordering::Release);
}

/// Returns the active pre-connect `IP_TOS` value stamped on Lave proxy tunnels for `WanFuse` (`0` = off).
#[must_use]
pub fn wanfuse_tunnel_tos() -> u8 {
    WANFUSE_TUNNEL_TOS.load(Ordering::Acquire)
}

/// Applies `IP_TOS` / `IPV6_TCLASS` to a connected `TcpStream` via safe `socket2::SockRef`
/// when no platform-specific tuner callback is registered (e.g. macOS or pure-runtime tests).
fn apply_tcp_stream_tos_fallback(stream: &tokio::net::TcpStream, tos: u8) -> bool {
    let sock_ref = socket2::SockRef::from(stream);
    let is_v6 = match stream.peer_addr().or_else(|_| stream.local_addr()) {
        Ok(SocketAddr::V6(v6)) => v6.ip().to_ipv4_mapped().is_none(),
        _ => false,
    };
    if is_v6 {
        #[cfg(any(
            target_os = "android",
            target_os = "dragonfly",
            target_os = "freebsd",
            target_os = "fuchsia",
            target_os = "linux",
            target_os = "macos",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        {
            return sock_ref.set_tclass_v6(u32::from(tos)).is_ok();
        }
        #[cfg(not(any(
            target_os = "android",
            target_os = "dragonfly",
            target_os = "freebsd",
            target_os = "fuchsia",
            target_os = "linux",
            target_os = "macos",
            target_os = "netbsd",
            target_os = "openbsd"
        )))]
        {
            return false;
        }
    }
    sock_ref.set_tos_v4(u32::from(tos)).is_ok()
}

/// Applies `IP_TOS` / `IPV6_TCLASS` to a Lave tunnel socket when WP6 DSCP marking is active.
///
/// Coexists with `WanFuse` Schema v1 DSCP bridging: [`connect_tunnel_tcp`] stamps the pre-connect
/// `WanFuse` intent codepoint (e.g. `AF31 (26)`) BEFORE `connect(2)` so the SYN packet locks the
/// main router's `ct mark`; once TCP is established (and on every warm-pool checkout), this helper
/// transitions the socket to mutually-exclusive CAKE tins (`CS4` interactive -> `CS1` bulk after
/// `1 MiB` / `2 s`).
pub fn apply_tunnel_socket_tos(stream: &tokio::net::TcpStream, tos: u8) -> bool {
    if !TIDE_CAKE_DSCP_ENABLED.load(Ordering::Acquire) {
        return false;
    }
    let applied = if let Some(tuner) = TUNNEL_SOCKET_TOS.get() {
        tuner(stream, tos)
    } else {
        apply_tcp_stream_tos_fallback(stream, tos)
    };
    if applied {
        if tos == TOS_CS4 {
            TIDE_CAKE_CS4_MARKED.fetch_add(1, Ordering::Relaxed);
        } else if tos == TOS_CS1 {
            TIDE_CAKE_CS1_DEMOTED.fetch_add(1, Ordering::Relaxed);
        }
        true
    } else {
        false
    }
}

/// Enables or disables `TCP_CONGESTION=bbr` on newly dialed Lave tunnel sockets.
pub fn set_tide_bbr_enabled(enabled: bool) {
    TIDE_BBR_ENABLED.store(enabled, Ordering::Release);
}

/// Returns whether per-socket `tide_bbr` tuning is currently enabled.
#[must_use]
pub fn tide_bbr_enabled() -> bool {
    TIDE_BBR_ENABLED.load(Ordering::Acquire)
}

/// Returns `(applied, fallback)` counts for per-socket `tide_bbr` attempts.
#[must_use]
pub fn tide_bbr_stats() -> (u64, u64) {
    (
        TIDE_BBR_APPLIED.load(Ordering::Relaxed),
        TIDE_BBR_FALLBACK.load(Ordering::Relaxed),
    )
}

/// Enables or disables `TCP_FASTOPEN_CONNECT` on newly dialed Lave tunnel sockets (default off).
pub fn set_tide_tfo_enabled(enabled: bool) {
    TIDE_TFO_ENABLED.store(enabled, Ordering::Release);
}

/// Returns whether per-socket `tide_tfo` tuning is currently enabled.
#[must_use]
pub fn tide_tfo_enabled() -> bool {
    TIDE_TFO_ENABLED.load(Ordering::Acquire)
}

/// Returns `(applied, fallback)` counts for per-socket `tide_tfo` attempts.
#[must_use]
pub fn tide_tfo_stats() -> (u64, u64) {
    (
        TIDE_TFO_APPLIED.load(Ordering::Relaxed),
        TIDE_TFO_FALLBACK.load(Ordering::Relaxed),
    )
}

/// Connects an outbound Lave tunnel TCP stream with `SO_MARK` / `SO_BINDTODEVICE`, optional
/// `WanFuse` Schema v1 DSCP intent (`IP_TOS`), and optional `TCP_FASTOPEN_CONNECT` applied BEFORE `connect(2)`.
pub(crate) async fn connect_tunnel_tcp(addr: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
    let tfo_on = TIDE_TFO_ENABLED.load(Ordering::Acquire);
    let wf_tos = WANFUSE_TUNNEL_TOS.load(Ordering::Acquire);
    let needs_custom = tfo_on
        || wf_tos != 0
        || OUTBOUND_SOCKET_MARK.load(Ordering::Acquire) != 0
        || OUTBOUND_BIND_DEVICE.read().is_ok_and(|g| g.is_some());
    if !needs_custom {
        return tokio::net::TcpStream::connect(addr).await;
    }
    let socket = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    let sock_ref = socket2::SockRef::from(&socket);
    apply_outbound_routing_mark(&sock_ref)?;
    apply_socket_tos(&sock_ref, addr, wf_tos);
    if tfo_on {
        if let Some(tuner) = TUNNEL_TCP_TFO.get() {
            if tuner(&socket) {
                TIDE_TFO_APPLIED.fetch_add(1, Ordering::Relaxed);
            } else {
                TIDE_TFO_FALLBACK.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            TIDE_TFO_FALLBACK.fetch_add(1, Ordering::Relaxed);
        }
    }
    socket.connect(addr).await
}

/// Applies outbound TCP defaults plus optional per-socket BBR (`tide_bbr`) without altering
/// pre-connect DSCP markings (used by Shadowsocks tunnels whose DSCP class depends on host/rule).
pub(crate) fn configure_tunnel_tcp_bbr(stream: &tokio::net::TcpStream) {
    configure_outbound_tcp(stream);
    if TIDE_BBR_ENABLED.load(Ordering::Acquire) {
        if let Some(tuner) = TUNNEL_TCP_BBR.get() {
            if tuner(stream) {
                TIDE_BBR_APPLIED.fetch_add(1, Ordering::Relaxed);
            } else {
                TIDE_BBR_FALLBACK.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            TIDE_BBR_FALLBACK.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Applies outbound TCP defaults plus optional per-socket BBR and WP6 `CS4` DSCP on Lave
/// tunnel sockets only.
pub(crate) fn configure_tunnel_tcp(stream: &tokio::net::TcpStream) {
    configure_tunnel_tcp_bbr(stream);
    let _ = apply_tunnel_socket_tos(stream, TOS_CS4);
}

/// Reads `TCP_INFO` from `stream` if a platform reader has been registered.
#[must_use]
pub fn read_tcp_info(stream: &tokio::net::TcpStream) -> Option<TcpInfoSnapshot> {
    TCP_INFO_READER.get().and_then(|f| f(stream))
}

/// Runtime lifecycle, protocol, or I/O error.
#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("operation timed out")]
    Timeout,
    #[error("connection rejected by policy")]
    Rejected,
    #[error("connection silently dropped by policy")]
    SilentDrop,
    /// A digest-only external resources marker (see [`RESIDENT_RESOURCES_PREFIX`]) names no
    /// bundle a live router holds; the host must resend the full bundle JSON.
    #[error("external resources marker matches no resident bundle; resend the full JSON")]
    ResourcesNotResident,
}
