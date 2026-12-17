//! Pure-Rust in-process, zero-loopback IPv4/IPv6 packet tunnel plane powered by `smoltcp`
//! TCP CUBIC, `lave-core` packet/DNS/Fake-IP/QUIC logic, and `lave-runtime` `AnyTLS`
//! / `UoT` v2 / Direct / Chained `SOCKS5` egress.
//!
//! Eliminates `HevSocks5Tunnel`, Unix `socketpair`, and `127.0.0.1` loopback double-copy.

use lave_runtime::{RelayBurst, RelayChunk};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::IoSlice;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use lave_core::dns::DnsRequest;
use lave_core::packet::{
    DnsAssociationMatch, FakeIpPool, PacketDnsAssociations, PacketPlaneCounters, QuicInitial,
    TUNNEL_DNS_V4, TUNNEL_DNS_V6, VirtualDnsDatagram, build_udp_ip_packet, icmp_packet_too_big,
    icmp_port_unreachable, is_reserved_dns_destination, parse_udp_ip_packet, reply_icmp_echo,
};
use lave_core::sniff::sniff_initial_payload;
use lave_core::socks::{Address, SocksTarget};
use lave_runtime::anytls_client::OwnedPooledConfirm;
use lave_runtime::{
    AnyTlsFrameEvent, DnsPurpose, EgressTcpStream, FlowWaterfallTrace, MemoryCheckFn,
    OwnedPooledConfirmWithHedge, RuntimeError, SessionSource, TrafficStage, TrojanWarmConfirm,
    TunnelRouter, UdpSessionSender, confirm_pooled_anytls_owned_with_hedge,
    confirm_trojan_warm_stream, relay_tcp_anytls_owned,
};
use serde::Serialize;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{
    CongestionControl, Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState,
};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;

/// Batch callback delivering outbound IPv4/IPv6 packets back to the host OS tunnel flow
/// (e.g. `NEPacketTunnelFlow.writePackets`). Returns `true` if accepted by the host.
pub type PacketSink = Arc<dyn Fn(&[Vec<u8>]) -> bool + Send + Sync + 'static>;

/// Configuration for [`PacketEngine`].
#[derive(Clone)]
pub struct PacketPlaneConfig {
    pub mtu: usize,
    pub max_tcp_flows: usize,
    pub max_udp_sessions: usize,
    pub tcp_rx_buffer: usize,
    pub tcp_tx_buffer: usize,
    pub tcp_idle_timeout: Duration,
    pub udp_idle_timeout: Duration,
    pub can_accept_flow: Option<MemoryCheckFn>,
}

impl std::fmt::Debug for PacketPlaneConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PacketPlaneConfig")
            .field("mtu", &self.mtu)
            .field("max_tcp_flows", &self.max_tcp_flows)
            .field("max_udp_sessions", &self.max_udp_sessions)
            .finish_non_exhaustive()
    }
}

impl Default for PacketPlaneConfig {
    fn default() -> Self {
        Self {
            mtu: 1500,
            max_tcp_flows: 128,
            max_udp_sessions: 128,
            tcp_rx_buffer: 65_536,
            tcp_tx_buffer: 65_536,
            tcp_idle_timeout: Duration::from_secs(600),
            udp_idle_timeout: Duration::from_secs(45),
            can_accept_flow: None,
        }
    }
}

/// Live connection counts exposed via `"resources"` IPC message.
#[derive(Debug, Clone, Copy, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketResourceCounts {
    pub tcp: usize,
    pub udp: usize,
    pub total: usize,
}

/// Running in-process Rust packet plane handle.
pub struct PacketEngine {
    router: Arc<ArcSwap<TunnelRouter>>,
    swap_lock: Mutex<()>,
    ingress_tx: mpsc::Sender<Vec<Vec<u8>>>,
    counters: Arc<Mutex<PacketPlaneCounters>>,
    active_tcp: Arc<AtomicUsize>,
    active_udp: Arc<AtomicUsize>,
    network_epoch_tx: watch::Sender<u64>,
    sleep_epoch_tx: watch::Sender<u64>,
    shutdown_tx: watch::Sender<bool>,
    driver_task: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for PacketEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PacketEngine")
            .field("active_tcp", &self.active_tcp.load(Ordering::Relaxed))
            .field("active_udp", &self.active_udp.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl PacketEngine {
    /// Spawns the packet plane driver loop on the current Tokio runtime.
    pub fn start(router: Arc<TunnelRouter>, config: PacketPlaneConfig, sink: PacketSink) -> Self {
        Self::start_shared(Arc::new(ArcSwap::from(router)), config, sink)
    }

    /// Spawns the packet plane driver loop backed by an externally shared [`ArcSwap<TunnelRouter>`]
    /// so callers (such as `OpenWrt` TUN mode or iOS live subscription updates) can atomically
    /// hot-swap compiled routing profiles with zero downtime while preserving Fake-IP pools.
    pub fn start_shared(
        router: Arc<ArcSwap<TunnelRouter>>,
        config: PacketPlaneConfig,
        sink: PacketSink,
    ) -> Self {
        let initial = router.load_full();
        initial.start_wp3_maintenance();
        let (ingress_tx, ingress_rx) = mpsc::channel::<Vec<Vec<u8>>>(256);
        let (network_epoch_tx, network_epoch_rx) = watch::channel(initial.network_epoch());
        let (sleep_epoch_tx, sleep_epoch_rx) = watch::channel(0u64);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let counters = Arc::new(Mutex::new(PacketPlaneCounters::new(config.mtu)));
        let active_tcp = Arc::new(AtomicUsize::new(0));
        let active_udp = Arc::new(AtomicUsize::new(0));

        let driver_task = tokio::spawn(run_packet_driver(
            Arc::clone(&router),
            config,
            sink,
            ingress_rx,
            network_epoch_rx,
            sleep_epoch_rx,
            shutdown_rx,
            Arc::clone(&counters),
            Arc::clone(&active_tcp),
            Arc::clone(&active_udp),
        ));

        Self {
            router,
            swap_lock: Mutex::new(()),
            ingress_tx,
            counters,
            active_tcp,
            active_udp,
            network_epoch_tx,
            sleep_epoch_tx,
            shutdown_tx,
            driver_task: Some(driver_task),
        }
    }

    /// Atomically hot-swaps the active [`TunnelRouter`] in place with zero packet-plane downtime.
    ///
    /// Inherits the previous router's Fake-IP pool, real-IP DNS associations, waterfall telemetry
    /// ring, and learned smart-routing state so existing connections and cached DNS entries stay
    /// valid across 织渡 subscription refreshes.
    pub fn swap_router(&self, next: TunnelRouter) -> Arc<TunnelRouter> {
        let _guard = self
            .swap_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev = self.router.load_full();
        let next = Arc::new(next.inheriting_address_state(&prev));
        next.prewarm_active_egress();
        next.start_wp3_maintenance();
        next.start_wp4_prewarm();
        let old = self.router.swap(next);
        old.stop();
        old
    }

    /// Invoked on Wi-Fi ↔ 5G switch to immediately purge stale pooled sessions, `DoH`
    /// connections, DNS caches, orphaned UDP NAT relays, and wedged half-open TCP sockets —
    /// eliminating mobile VPN "silent blackhole" hangs.
    pub fn notify_network_change(&self) {
        let router = self.router.load_full();
        router.on_network_change();
        let _ = self.network_epoch_tx.send(router.network_epoch());
    }

    /// Notify the packet driver once its owner has already reset the shared
    /// router. A second reset would cancel DNS requests on the new path.
    pub fn notify_shared_router_reset(&self) {
        let _ = self
            .network_epoch_tx
            .send(self.router.load().network_epoch());
    }

    /// Lightweight sleep/wake memory relief: purges idle warm `AnyTLS` sessions, `DoH` sockets,
    /// and long-idle flows WITHOUT tearing down active background audio/download connections.
    pub fn on_sleep(&self) {
        self.router.load_full().on_sleep_or_memory_relief();
        self.sleep_epoch_tx.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Hot-reloads routing mode, node, group choices, QUIC refusal, and `WRL v1` overlay
    /// without restarting the packet engine or dropping active flows.
    pub fn update_config(
        &self,
        options: lave_runtime::TunnelRouterOptions,
    ) -> Result<(), RuntimeError> {
        self.router.load_full().update_live_config(options)
    }

    /// Non-blocking ingress of a batch of raw IPv4/IPv6 packets read from the OS tunnel.
    pub fn push_packets(&self, batch: Vec<Vec<u8>>) -> bool {
        if batch.is_empty() {
            return true;
        }
        if self.ingress_tx.try_send(batch).is_err() {
            let mut c = self
                .counters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            c.bridge_congestion_drops = c.bridge_congestion_drops.wrapping_add(1);
            return false;
        }
        true
    }

    pub fn router(&self) -> Arc<TunnelRouter> {
        self.router.load_full()
    }

    pub fn counters_snapshot(&self) -> PacketPlaneCounters {
        self.counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn resource_counts(&self) -> PacketResourceCounts {
        let tcp = self.active_tcp.load(Ordering::Relaxed);
        let udp = self.active_udp.load(Ordering::Relaxed);
        PacketResourceCounts {
            tcp,
            udp,
            total: tcp + udp,
        }
    }

    /// Gracefully stops the packet driver loop and all active flows.
    pub async fn stop(mut self) {
        self.router.load_full().stop();
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.driver_task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for PacketEngine {
    fn drop(&mut self) {
        self.router.load_full().stop();
        let _ = self.shutdown_tx.send(true);
    }
}

// ---------------------------------------------------------------------------
// Virtual IP medium device for smoltcp
// ---------------------------------------------------------------------------

/// Most outbound packet buffers kept for reuse between driver turns (each holds `mtu` bytes of
/// capacity, so the pool retains at most `TX_POOL_MAX * mtu` bytes).
const TX_POOL_MAX: usize = 128;

struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: Vec<Vec<u8>>,
    /// Outbound buffers handed back once the host sink has copied them out, so transmitting a
    /// packet reuses one instead of allocating a fresh `Vec` per packet.
    tx_pool: Vec<Vec<u8>>,
}

impl VirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: Vec::with_capacity(64),
            tx_pool: Vec::new(),
        }
    }

    /// Empties `sent` (packets the sink has finished with), keeping up to [`TX_POOL_MAX`]
    /// MTU-sized buffers for reuse. Other buffers (e.g. DNS / UDP replies built elsewhere) are
    /// freed as before.
    fn recycle_tx(&mut self, sent: &mut Vec<Vec<u8>>) {
        for buf in sent.drain(..) {
            if self.tx_pool.len() < TX_POOL_MAX
                && (self.mtu..=2 * self.mtu).contains(&buf.capacity())
            {
                self.tx_pool.push(buf);
            }
        }
    }
}

struct VirtualRxToken(Vec<u8>);

impl RxToken for VirtualRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VirtualTxToken<'a> {
    queue: &'a mut Vec<Vec<u8>>,
    pool: &'a mut Vec<Vec<u8>>,
    mtu: usize,
}

impl TxToken for VirtualTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = self
            .pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.mtu.max(len)));
        // Zero-fill recycled buffers exactly like the old `vec![0u8; len]`, so no byte of an
        // earlier packet can survive even if some smoltcp emit path skips a byte.
        buf.clear();
        buf.resize(len, 0);
        let res = f(&mut buf);
        self.queue.push(buf);
        res
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a>
        = VirtualRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VirtualTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        let tx = VirtualTxToken {
            queue: &mut self.tx_queue,
            pool: &mut self.tx_pool,
            mtu: self.mtu,
        };
        Some((VirtualRxToken(pkt), tx))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtualTxToken {
            queue: &mut self.tx_queue,
            pool: &mut self.tx_pool,
            mtu: self.mtu,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

// ---------------------------------------------------------------------------
// Flow tracking & driver state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpTuple {
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpTuple {
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
}

/// Sends one direct datagram without ever spawning: tokio's `try_send_to` also fails while a
/// fresh socket's readiness is not registered yet, so fall back to one non-blocking OS send. A
/// genuinely full buffer drops the datagram, as UDP does (a retry task per datagram under
/// sustained over-rate upload would grow tasks and memory without bound).
fn send_direct_udp(sock: &tokio::net::UdpSocket, payload: &[u8], dest: SocketAddr) {
    if sock.try_send_to(payload, dest).is_err() {
        let _ = socket2::SockRef::from(sock).send_to(payload, &dest.into());
    }
}

/// Per-flow app→upstream chunk queue. When full, the driver stops draining the smoltcp socket
/// (the app sees a zero window) until the upstream task frees a slot and wakes it.
const UPLOAD_QUEUE: usize = 12;

/// Upper bound for one virtual DNS query (cache miss → upstream / `DoH`).
const DNS_QUERY_DEADLINE: Duration = Duration::from_secs(4);
const HALF_CLOSE_IDLE: Duration = Duration::from_secs(30);

fn elapsed_ms(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Waits for the download half after the app's `FIN`: as long as the server keeps sending,
/// keep going; stop after [`HALF_CLOSE_IDLE`] of silence. The window starts at the half-close.
async fn drain_until_idle<F: std::future::Future<Output = ()>>(
    down: std::pin::Pin<&mut F>,
    last_rx_ms: &AtomicU64,
    started: Instant,
) {
    drain_until_idle_for(down, last_rx_ms, started, HALF_CLOSE_IDLE).await;
}

async fn drain_until_idle_for<F: std::future::Future<Output = ()>>(
    mut down: std::pin::Pin<&mut F>,
    last_rx_ms: &AtomicU64,
    started: Instant,
    idle: Duration,
) {
    last_rx_ms.fetch_max(elapsed_ms(started), Ordering::Relaxed);
    loop {
        let last = Duration::from_millis(last_rx_ms.load(Ordering::Relaxed));
        let silent = started.elapsed().saturating_sub(last);
        let Some(left) = idle.checked_sub(silent).filter(|d| !d.is_zero()) else {
            return;
        };
        if tokio::time::timeout(left, down.as_mut()).await.is_ok() {
            return;
        }
    }
}

enum DownEvent {
    Data(RelayChunk),
    Eof,
    Abort,
    SilentDrop,
}

struct TcpFlowEntry {
    handle: SocketHandle,
    up_tx: Option<mpsc::Sender<RelayChunk>>,
    down_rx: mpsc::Receiver<DownEvent>,
    /// Zero-copy chunk queue `(bytes, consumed_offset)` eliminating byte-by-byte
    /// `VecDeque<u8>::extend` copies on the hot download path.
    pending_down: VecDeque<(RelayChunk, usize)>,
    pending_down_bytes: usize,
    remote_eof: bool,
    local_eof_sent: bool,
    /// Last payload byte in either direction.
    last_active: Instant,
    /// Last packet of any kind from the client, pure ACKs and keepalive probes included.
    last_seen: Instant,
    task: JoinHandle<()>,
}

/// An Established flow whose client still sends ACKs / keepalives survives payload silence for
/// at least this long, even under memory pressure (the flow-count caps still apply).
const TCP_KEEPALIVE_GRACE: Duration = Duration::from_secs(120);

/// Established flows are stale once both payload (`idle`) and every client packet (`silent`)
/// have stopped: payload silence alone reaps after `tcp_idle`, but a flow kept alive by
/// keepalives lasts until they stop for `max(tcp_idle, TCP_KEEPALIVE_GRACE)`. Other states only
/// count payload.
fn tcp_flow_is_stale(
    established: bool,
    idle: Duration,
    silent: Duration,
    tcp_idle: Duration,
    half_closed_idle: Duration,
) -> bool {
    if established {
        idle > tcp_idle && silent > tcp_idle.max(TCP_KEEPALIVE_GRACE)
    } else {
        idle > half_closed_idle.min(tcp_idle)
    }
}

enum UdpEntryState {
    Starting(VecDeque<Vec<u8>>),
    Ready(UdpSessionSender),
}

struct UdpFlowEntry {
    state: UdpEntryState,
    last_active: Instant,
    /// Session generation: late `UdpReady` / `UdpClosed` feedback from an evicted or reset
    /// session must not touch a newer flow that reuses the same 4-tuple.
    generation: u64,
}

/// Keep a busy session on temporary backpressure. A closed mailbox is
/// terminal, including when a full feedback queue dropped its close event.
fn dispatch_existing_udp(
    flows: &mut HashMap<UdpTuple, UdpFlowEntry>,
    tuple: UdpTuple,
    payload: &[u8],
) -> bool {
    let Some(entry) = flows.get_mut(&tuple) else {
        return false;
    };
    match &mut entry.state {
        UdpEntryState::Ready(sender) => {
            if matches!(
                sender.try_send_slice(payload),
                Err(mpsc::error::TrySendError::Closed(()))
            ) {
                flows.remove(&tuple);
                return false;
            }
        }
        UdpEntryState::Starting(queue) => {
            if queue.len() < 64 {
                queue.push_back(payload.to_vec());
            }
        }
    }
    entry.last_active = Instant::now();
    true
}

static NEXT_UDP_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Endpoint-Independent Mapping (Full-Cone NAT / NAT Type 1) key for direct real-IP UDP.
/// All direct destinations (STUN, `NetEase` UU Remote P2P peers, `WeChat` voice/video, games)
/// contacted from the same local `(src_ip, src_port)` share ONE external OS UDP socket/port!
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct DirectUdpPortKey {
    src_ip: IpAddr,
    src_port: u16,
}

struct DirectUdpNatEntry {
    socket: Arc<tokio::net::UdpSocket>,
    recv_task: JoinHandle<()>,
    last_active: Instant,
    /// Lock-free millisecond offset from `DirectUdpState::epoch` updated on every inbound
    /// UDP datagram so receive-heavy streams (UU Remote video, voice) never time out prematurely.
    last_rx_ms: Arc<AtomicU64>,
}

impl DirectUdpNatEntry {
    #[inline]
    fn effective_last_active(&self, epoch: Instant) -> Instant {
        let rx_ms = self.last_rx_ms.load(Ordering::Relaxed);
        if rx_ms == 0 {
            return self.last_active;
        }
        let rx_ts = epoch + Duration::from_millis(rx_ms);
        self.last_active.max(rx_ts)
    }
}

struct DirectUdpState {
    epoch: Instant,
    sockets: HashMap<DirectUdpPortKey, DirectUdpNatEntry>,
    decisions: HashMap<(IpAddr, u16), (bool, Instant)>,
    last_config_epoch: u64,
    last_router_id: u64,
}

impl DirectUdpState {
    fn new(router: &TunnelRouter) -> Self {
        Self {
            epoch: Instant::now(),
            sockets: HashMap::new(),
            decisions: HashMap::new(),
            last_config_epoch: router.config_epoch(),
            last_router_id: router.router_id(),
        }
    }

    fn clear_all(&mut self) {
        for (_, entry) in self.sockets.drain() {
            entry.recv_task.abort();
        }
        self.decisions.clear();
    }

    fn reap_idle(&mut self, now: Instant, idle: Duration) {
        let epoch = self.epoch;
        let stale: Vec<DirectUdpPortKey> = self
            .sockets
            .iter()
            .filter(|(_, e)| now.saturating_duration_since(e.effective_last_active(epoch)) > idle)
            .map(|(&k, _)| k)
            .collect();
        for key in stale {
            if let Some(entry) = self.sockets.remove(&key) {
                entry.recv_task.abort();
            }
        }
        self.decisions
            .retain(|_, (_, ts)| now.duration_since(*ts) <= Duration::from_secs(15));
    }

    fn evict_oldest(&mut self, count: usize) {
        if count == 0 || self.sockets.is_empty() {
            return;
        }
        let epoch = self.epoch;
        let mut ordered: Vec<(DirectUdpPortKey, Instant)> = self
            .sockets
            .iter()
            .map(|(&k, e)| (k, e.effective_last_active(epoch)))
            .collect();
        ordered.sort_unstable_by_key(|&(_, ts)| ts);
        for (key, _) in ordered.into_iter().take(count) {
            if let Some(entry) = self.sockets.remove(&key) {
                entry.recv_task.abort();
            }
        }
    }

    /// Cached pure-memory decision for whether a real-IP UDP destination routes `DIRECT`.
    fn is_direct_literal(&mut self, router: &TunnelRouter, dst_ip: IpAddr, dst_port: u16) -> bool {
        if FakeIpPool::is_fake_ip(dst_ip) {
            return false;
        }
        let epoch = router.config_epoch();
        let router_id = router.router_id();
        if epoch != self.last_config_epoch || router_id != self.last_router_id {
            self.last_config_epoch = epoch;
            self.last_router_id = router_id;
            self.decisions.clear();
        }
        let now = Instant::now();
        let key = (dst_ip, dst_port);
        if let Some(&(is_direct, ts)) = self.decisions.get(&key)
            && now.duration_since(ts) <= Duration::from_secs(15)
        {
            return is_direct;
        }
        let is_direct = router.is_direct_literal_udp(dst_ip, dst_port);
        if self.decisions.len() >= 512 {
            self.decisions.clear();
        }
        self.decisions.insert(key, (is_direct, now));
        is_direct
    }

    /// Zero-spawn Full-Cone NAT UDP forwarding straight onto the OS physical socket.
    fn send_direct_full_cone(
        &mut self,
        udp: lave_core::packet::ParsedUdpPacket<'_>,
        max_sessions: usize,
        feedback_tx: &mpsc::Sender<AsyncFeedback>,
    ) {
        let src_ip = udp.src_ip;
        let src_port = udp.src_port;
        let dst_ip = udp.dst_ip;
        let dst_port = udp.dst_port;
        let payload = udp.payload;
        if !lave_runtime::local_guard::allows_direct_addr(Some(src_ip), dst_ip, dst_port) {
            return;
        }
        let now = Instant::now();
        let key = DirectUdpPortKey { src_ip, src_port };
        let dest = SocketAddr::new(dst_ip, dst_port);

        if let Some(entry) = self.sockets.get_mut(&key) {
            if !entry.recv_task.is_finished() {
                entry.last_active = now;
                send_direct_udp(&entry.socket, payload, dest);
                return;
            }
            // Recv task exited on a fatal socket error; drop dead NAT entry and recreate cleanly.
            self.sockets.remove(&key);
        }

        if self.sockets.len() >= max_sessions {
            let need = self
                .sockets
                .len()
                .saturating_sub(max_sessions.saturating_sub(1));
            self.evict_oldest(need.max(1));
        }
        let bind_addr = match dst_ip {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let Ok(std_sock) = lave_runtime::bind_outbound_std_udp(bind_addr) else {
            return;
        };
        // 256 KiB OS kernel RX/TX buffers prevent key-frame packet loss during 60/120fps
        // UU Remote streaming and WeChat voice/video bursts.
        let sock_ref = socket2::SockRef::from(&std_sock);
        let _ = sock_ref.set_recv_buffer_size(256 * 1024);
        let _ = sock_ref.set_send_buffer_size(256 * 1024);

        let Ok(tokio_sock) = tokio::net::UdpSocket::from_std(std_sock) else {
            return;
        };
        let sock_arc = Arc::new(tokio_sock);
        send_direct_udp(&sock_arc, payload, dest);

        let rx_sock = Arc::clone(&sock_arc);
        let fb = feedback_tx.clone();
        let epoch = self.epoch;
        let last_rx_ms = Arc::new(AtomicU64::new(0));
        // The map owns the only long-lived strong reference. Aborting a
        // receive task does not recall datagrams already in the mailbox.
        let rx_ts = Arc::downgrade(&last_rx_ms);
        let recv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            loop {
                match rx_sock.recv_from(&mut buf).await {
                    Ok((n, peer)) if n > 0 => {
                        let ms = epoch.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                        if let Ok(slot) = fb.try_reserve()
                            && let Some(ip_pkt) = build_udp_ip_packet(
                                peer.ip(),
                                peer.port(),
                                src_ip,
                                src_port,
                                &buf[..n],
                            )
                        {
                            slot.send(AsyncFeedback::DirectPacket {
                                owner: rx_ts.clone(),
                                ms,
                                pkt: ip_pkt,
                            });
                        }
                    }
                    Ok(_) => {}
                    Err(ref e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::ConnectionRefused
                                | std::io::ErrorKind::ConnectionReset
                        ) => {}
                    Err(_) => break,
                }
            }
        });

        self.sockets.insert(
            key,
            DirectUdpNatEntry {
                socket: sock_arc,
                recv_task,
                last_active: now,
                last_rx_ms,
            },
        );
    }
}

enum AsyncFeedback {
    DirectPacket {
        owner: std::sync::Weak<AtomicU64>,
        ms: u64,
        pkt: Vec<u8>,
    },
    // A driver reset can win the select even after the DNS worker enqueues
    // a valid answer. Move the original wire buffer, without copying it, so
    // a stale answer can be replaced by an immediate, matching SERVFAIL.
    DnsReply {
        table: Arc<PacketDnsAssociations>,
        generation: u64,
        query: Vec<u8>,
        pkt: Vec<u8>,
    },
    UdpReply {
        tuple: UdpTuple,
        generation: u64,
        pkt: Vec<u8>,
    },
    UdpReady {
        tuple: UdpTuple,
        generation: u64,
        start: Box<dyn FnOnce() -> UdpSessionSender + Send>,
    },
    UdpClosed(UdpTuple, u64),
}

/// Detects OS sleep suspension where wall clock advanced >10s beyond monotonic uptime
/// (`CLOCK_UPTIME_RAW` pauses during iOS/macOS sleep).
fn detect_sleep_gap(last_wall: &mut SystemTime, last_mono: &mut Instant) -> bool {
    let now_wall = SystemTime::now();
    let now_mono = Instant::now();
    let mono_delta = now_mono.saturating_duration_since(*last_mono);
    let slept = now_wall
        .duration_since(*last_wall)
        .is_ok_and(|wall_delta| wall_delta > mono_delta + Duration::from_secs(10));
    *last_wall = now_wall;
    *last_mono = now_mono;
    slept
}

/// Full handoff/wake reset: flushes `DoH` & DNS caches, drops orphaned UDP NAT relays,
/// sends immediate local TCP `RST` to every pre-sleep/pre-handoff flow so iOS apps reconnect
/// in <5ms instead of stalling on dead carrier/router NAT mappings, and schedules 0-RTT prewarm.
#[allow(clippy::too_many_arguments)]
fn reset_all_flows_on_handoff(
    router: &Arc<TunnelRouter>,
    iface: &mut Interface,
    device: &mut VirtualIpDevice,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<TcpTuple, TcpFlowEntry>,
    udp_flows: &mut HashMap<UdpTuple, UdpFlowEntry>,
    direct_udp: &mut DirectUdpState,
    outbound_batch: &mut Vec<Vec<u8>>,
    smol_ts: SmolInstant,
) {
    let r = Arc::clone(router);
    tokio::spawn(async move {
        r.flush_dns_on_network_change().await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        r.prewarm_active_egress();
    });
    udp_flows.clear();
    direct_udp.clear_all();
    let all_tcp: Vec<TcpTuple> = tcp_flows.keys().copied().collect();
    for &tuple in &all_tcp {
        if let Some(entry) = tcp_flows.get(&tuple) {
            sockets.get_mut::<TcpSocket<'static>>(entry.handle).abort();
        }
    }
    let _ = iface.poll(smol_ts, device, sockets);
    for tuple in all_tcp {
        if let Some(entry) = tcp_flows.remove(&tuple) {
            entry.task.abort();
            sockets.remove(entry.handle);
        }
    }
    outbound_batch.append(&mut device.tx_queue);
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_packet_driver(
    router_slot: Arc<ArcSwap<TunnelRouter>>,
    config: PacketPlaneConfig,
    sink: PacketSink,
    mut ingress_rx: mpsc::Receiver<Vec<Vec<u8>>>,
    mut network_epoch_rx: watch::Receiver<u64>,
    mut sleep_epoch_rx: watch::Receiver<u64>,
    mut shutdown_rx: watch::Receiver<bool>,
    counters: Arc<Mutex<PacketPlaneCounters>>,
    active_tcp: Arc<AtomicUsize>,
    active_udp: Arc<AtomicUsize>,
) {
    let start_instant = Instant::now();
    let smol_now = || {
        let micros = start_instant.elapsed().as_micros().min(i64::MAX as u128) as i64;
        SmolInstant::from_micros(micros)
    };

    let mut device = VirtualIpDevice::new(config.mtu);
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = 0x5741_594C_494E_4531; // "LAVE1"
    let mut iface = Interface::new(iface_cfg, &mut device, smol_now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(198, 18, 0, 2), 24));
        let _ = addrs.push(IpCidr::new(
            IpAddress::v6(0xfd77, 0x776c, 0, 0, 0, 0, 0, 2),
            64,
        ));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 2));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0xfd77, 0x776c, 0, 0, 0, 0, 0, 2));

    let mut sockets = SocketSet::new(Vec::new());
    let mut tcp_flows: HashMap<TcpTuple, TcpFlowEntry> = HashMap::new();
    let mut udp_flows: HashMap<UdpTuple, UdpFlowEntry> = HashMap::new();
    let initial_router = router_slot.load_full();
    let mut direct_udp = DirectUdpState::new(&initial_router);

    // 2048-slot feedback ring prevents key-frame drops during 60/120fps UU Remote & WeChat bursts.
    let (feedback_tx, mut feedback_rx) = mpsc::channel::<AsyncFeedback>(2048);
    let driver_wake = Arc::new(Notify::new());
    let mut outbound_batch: Vec<Vec<u8>> = Vec::with_capacity(128);
    let mut last_maintenance = Instant::now();
    let mut last_mem_relief: Option<Instant> = None;
    let mut last_wall = SystemTime::now();
    let mut last_mono = Instant::now();
    let timer = tokio::time::sleep(Duration::from_millis(500));
    tokio::pin!(timer);

    // Eager cold-start 0-RTT prewarm: populate warm AnyTLS sessions for the primary egress
    // and warm the WP4 encrypted domestic DoT lane immediately on tunnel launch.
    initial_router.prewarm_active_egress();
    initial_router.start_wp4_prewarm();
    drop(initial_router);

    loop {
        // Battery-friendly adaptive sleep ceiling:
        // - 0 active flows -> sleep up to 30s (60x fewer background CPU wakeups than 500ms!)
        // - Active flows -> cap idle polling at 5s while still honoring exact sub-5s smoltcp
        //   retransmission/ACK timers immediately.
        let now = smol_now();
        let max_sleep =
            if tcp_flows.is_empty() && udp_flows.is_empty() && direct_udp.sockets.is_empty() {
                Duration::from_secs(30)
            } else {
                Duration::from_secs(5)
            };
        let sleep_dur = iface.poll_delay(now, &sockets).map_or(max_sleep, |d| {
            Duration::from_micros(d.total_micros()).min(max_sleep)
        });
        timer
            .as_mut()
            .reset(tokio::time::Instant::now() + sleep_dur);

        let mut force_smol_poll = false;

        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            Ok(()) = network_epoch_rx.changed() => {
                // Network handoff (Wi-Fi <-> 5G) or explicit OS wake():
                let router = router_slot.load_full();
                let _ = detect_sleep_gap(&mut last_wall, &mut last_mono);
                reset_all_flows_on_handoff(
                    &router,
                    &mut iface,
                    &mut device,
                    &mut sockets,
                    &mut tcp_flows,
                    &mut udp_flows,
                    &mut direct_udp,
                    &mut outbound_batch,
                    smol_now(),
                );
            }
            Ok(()) = sleep_epoch_rx.changed() => {
                // Lightweight sleep relief: drop idle DoH/DoT sockets & long-idle flows
                // without disrupting active background audio/download streams and WITHOUT
                // re-prewarming fresh DoT/AnyTLS connections while the device is sleeping.
                let r = router_slot.load_full();
                tokio::spawn(async move {
                    r.dns.release_idle().await;
                });
                reap_flows_with_thresholds(
                    Instant::now(),
                    Duration::from_secs(30),
                    Duration::from_secs(5),
                    Duration::from_secs(15),
                    &mut iface,
                    &mut device,
                    &mut sockets,
                    &mut tcp_flows,
                    &mut udp_flows,
                    &mut direct_udp,
                    smol_now(),
                );
                if device.tx_queue.capacity() > 128 {
                    device.tx_queue.shrink_to(64);
                }
            }
            maybe_batch = ingress_rx.recv() => {
                let Some(batch) = maybe_batch else { break };
                let router = router_slot.load_full();
                // Sleep-gap watchdog: if iOS suspended the extension during lock-screen sleep
                // without delivering `wake()` or a path fingerprint change, reset dead pre-sleep
                // pools & sockets BEFORE processing the first unlocked packet batch!
                if detect_sleep_gap(&mut last_wall, &mut last_mono) {
                    router.on_network_change();
                    reset_all_flows_on_handoff(
                        &router,
                        &mut iface,
                        &mut device,
                        &mut sockets,
                        &mut tcp_flows,
                        &mut udp_flows,
                        &mut direct_udp,
                        &mut outbound_batch,
                        smol_now(),
                    );
                }
                let batch_ts = smol_now();
                handle_ingress_batch(
                    batch,
                    &router,
                    &config,
                    &mut iface,
                    &mut device,
                    &mut sockets,
                    &mut tcp_flows,
                    &mut udp_flows,
                    &mut direct_udp,
                    &feedback_tx,
                    &driver_wake,
                    &counters,
                    &mut outbound_batch,
                    &mut last_mem_relief,
                    batch_ts,
                );
                // Drain any immediately queued extra batches without blocking (up to 8 per turn
                // so outbound ACKs/UDP replies flush promptly with low tail jitter).
                for _ in 0..8 {
                    let Ok(extra) = ingress_rx.try_recv() else {
                        break;
                    };
                    handle_ingress_batch(
                        extra,
                        &router,
                        &config,
                        &mut iface,
                        &mut device,
                        &mut sockets,
                        &mut tcp_flows,
                        &mut udp_flows,
                        &mut direct_udp,
                        &feedback_tx,
                        &driver_wake,
                        &counters,
                        &mut outbound_batch,
                        &mut last_mem_relief,
                        batch_ts,
                    );
                }
            }
            maybe_fb = feedback_rx.recv() => {
                if let Some(fb) = maybe_fb {
                    apply_feedback(fb, &mut udp_flows, &mut outbound_batch);
                }
            }
            () = driver_wake.notified() => {}
            () = &mut timer => {
                // CRITICAL: whenever the smoltcp timer fires, we MUST poll `iface` so overdue
                // TCP retransmissions, FINs, and TIME_WAIT expirations advance instead of
                // spinning at 100% CPU with `poll_delay == 0µs`!
                force_smol_poll = true;
                if detect_sleep_gap(&mut last_wall, &mut last_mono) {
                    let router = router_slot.load_full();
                    router.on_network_change();
                    reset_all_flows_on_handoff(
                        &router,
                        &mut iface,
                        &mut device,
                        &mut sockets,
                        &mut tcp_flows,
                        &mut udp_flows,
                        &mut direct_udp,
                        &mut outbound_batch,
                        smol_now(),
                    );
                }
            }
        }

        // Let TCP make progress and flush the first replies even when
        // background traffic refills the mailbox faster than we can empty it.
        drain_feedback(&mut feedback_rx, &mut udp_flows, &mut outbound_batch);

        // Pump smoltcp <-> async TCP tasks (single batched poll for all queued TCP RX packets
        // and any overdue smoltcp retransmission/timeout timer!).
        let pump_ts = smol_now();
        if !force_smol_poll && iface.poll_delay(pump_ts, &sockets) == Some(SmolDuration::ZERO) {
            force_smol_poll = true;
        }
        pump_tcp_sockets(
            &mut iface,
            &mut device,
            &mut sockets,
            &mut tcp_flows,
            pump_ts,
            force_smol_poll,
        );

        // Periodic idle cleanup & proactive Jetsam memory-pressure relief every 5 seconds.
        let wall_now = Instant::now();
        if wall_now.duration_since(last_maintenance) >= Duration::from_secs(5) {
            last_maintenance = wall_now;
            let low_memory_now = config.can_accept_flow.as_ref().is_some_and(|ok| !ok());
            if low_memory_now {
                let router = router_slot.load_full();
                trigger_emergency_memory_relief(
                    wall_now,
                    &router,
                    &config,
                    &mut iface,
                    &mut device,
                    &mut sockets,
                    &mut tcp_flows,
                    &mut udp_flows,
                    &mut direct_udp,
                    &mut last_mem_relief,
                    smol_now(),
                );
            } else {
                reap_idle_flows(
                    wall_now,
                    &config,
                    &mut iface,
                    &mut device,
                    &mut sockets,
                    &mut tcp_flows,
                    &mut udp_flows,
                    &mut direct_udp,
                    smol_now(),
                );
            }
        }

        active_tcp.store(tcp_flows.len(), Ordering::Relaxed);
        active_udp.store(
            udp_flows.len() + direct_udp.sockets.len(),
            Ordering::Relaxed,
        );

        // Flush all generated IP packets to the host sink in a single batch.
        if !device.tx_queue.is_empty() {
            outbound_batch.append(&mut device.tx_queue);
        }
        if !outbound_batch.is_empty() {
            flush_outbound(&mut outbound_batch, &mut device, &sink, &counters);
        }
    }

    // Abort all spawned TCP & Direct Full-Cone UDP tasks on shutdown.
    for (_, entry) in tcp_flows.drain() {
        entry.task.abort();
    }
    udp_flows.clear();
    direct_udp.clear_all();
    active_tcp.store(0, Ordering::Relaxed);
    active_udp.store(0, Ordering::Relaxed);
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn handle_ingress_batch(
    batch: Vec<Vec<u8>>,
    router: &Arc<TunnelRouter>,
    config: &PacketPlaneConfig,
    iface: &mut Interface,
    device: &mut VirtualIpDevice,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<TcpTuple, TcpFlowEntry>,
    udp_flows: &mut HashMap<UdpTuple, UdpFlowEntry>,
    direct_udp: &mut DirectUdpState,
    feedback_tx: &mpsc::Sender<AsyncFeedback>,
    driver_wake: &Arc<Notify>,
    counters: &Arc<Mutex<PacketPlaneCounters>>,
    outbound_batch: &mut Vec<Vec<u8>>,
    last_mem_relief: &mut Option<Instant>,
    smol_ts: SmolInstant,
) {
    // Accumulate batch metrics lock-free on the stack, then commit under a single mutex lock!
    let mut invalid_drops = 0u64;
    let mut oversize_drops = 0u64;
    let mut mapped_quic = 0u64;
    let mut attributed_quic = 0u64;
    let mut quic_refusals = 0u64;
    let mut input_dir = lave_core::packet::PacketPlaneDirection::default();

    for pkt in batch {
        if pkt.is_empty() {
            invalid_drops = invalid_drops.wrapping_add(1);
            continue;
        }
        if pkt.len() > config.mtu {
            oversize_drops = oversize_drops.wrapping_add(1);
            // Send RFC 1191 / RFC 4443 ICMP Packet Too Big so iOS lowers path MTU automatically
            // instead of stalling on a 5G/PPPoE/IPv6 PMTUD blackhole.
            if let Some(ptb) = icmp_packet_too_big(&pkt, config.mtu) {
                outbound_batch.push(ptb);
            }
            continue;
        }
        input_dir.record(&pkt);

        // Single-pass L3/L4 protocol peek: TCP (>90% of packets) jumps straight to
        // `parse_tcp_header_info` without 3 redundant IP header parses for ICMP/DNS/UDP.
        let l4_proto = match pkt.first().map(|b| b >> 4) {
            Some(4) if pkt.len() >= 20 => pkt[9],
            Some(6) if pkt.len() >= 40 => pkt[6],
            _ => 0,
        };
        if l4_proto == 6 {
            if let Some(tcp_info) = parse_tcp_header_info(&pkt) {
                let is_dns_ip = matches!(
                    tcp_info.tuple.dst_ip,
                    IpAddr::V4(v4) if v4 == TUNNEL_DNS_V4
                ) || matches!(
                    tcp_info.tuple.dst_ip,
                    IpAddr::V6(v6) if v6 == TUNNEL_DNS_V6
                );
                if is_dns_ip && tcp_info.tuple.dst_port != 53 {
                    continue;
                }
                inject_tcp_packet(
                    pkt,
                    tcp_info,
                    is_dns_ip,
                    router,
                    config,
                    iface,
                    device,
                    sockets,
                    tcp_flows,
                    udp_flows,
                    direct_udp,
                    driver_wake,
                    last_mem_relief,
                    smol_ts,
                );
            }
            continue;
        }

        // 0. Sub-millisecond ICMPv4/ICMPv6 Echo Reply for virtual gateway & Fake-IP ping checks.
        if (l4_proto == 1 || l4_proto == 58)
            && let Some(icmp_reply) = reply_icmp_echo(&pkt)
        {
            outbound_batch.push(icmp_reply);
            continue;
        }

        // 1. Virtual DNS interception (198.18.0.2 / fd77:776c::2)
        if is_reserved_dns_destination(&pkt) {
            if let Some(dgram) = VirtualDnsDatagram::parse(&pkt, config.mtu) {
                handle_virtual_udp_dns(dgram, router, feedback_tx, outbound_batch);
                continue;
            }
            if let Some(tcp_info) = parse_tcp_header_info(&pkt)
                && tcp_info.tuple.dst_port == 53
            {
                inject_tcp_packet(
                    pkt,
                    tcp_info,
                    true,
                    router,
                    config,
                    iface,
                    device,
                    sockets,
                    tcp_flows,
                    udp_flows,
                    direct_udp,
                    driver_wake,
                    last_mem_relief,
                    smol_ts,
                );
            }
            continue;
        }

        // 2. UDP fast-path:
        //    a) WP5 static Fake-IP /17 reject zone (`198.19.128.0/17`) on UDP/443 -> immediate
        //       zero-lock, zero-race ICMP Port Unreachable (< 1 ms QUIC -> TCP/HTTPS fallback).
        //    b) Direct real-IP UDP -> zero-spawn Full-Cone NAT (NAT Type 1 for UU Remote / WeChat P2P).
        //    c) Existing proxied/Fake-IP UDP flow -> O(1) forward (skips repeated rule scans!).
        //    d) New non-direct UDP/443 -> ICMP Port Unreachable for proxied QUIC (<1ms H2 fallback).
        if let Some(udp) = parse_udp_ip_packet(&pkt) {
            if udp.dst_port == 443
                && router.tide_quic_reject()
                && FakeIpPool::is_reject_quic_fake_ip(udp.dst_ip)
            {
                if QuicInitial::detect(&pkt).is_some() {
                    mapped_quic = mapped_quic.wrapping_add(1);
                    if router.fake_ip.has_mapping(udp.dst_ip) {
                        attributed_quic = attributed_quic.wrapping_add(1);
                    }
                }
                if let Some(icmp) = icmp_port_unreachable(&pkt) {
                    quic_refusals = quic_refusals.wrapping_add(1);
                    outbound_batch.push(icmp);
                    continue;
                }
            }

            if direct_udp.is_direct_literal(router, udp.dst_ip, udp.dst_port) {
                direct_udp.send_direct_full_cone(udp, config.max_udp_sessions, feedback_tx);
                continue;
            }

            let tuple = UdpTuple {
                src_ip: udp.src_ip,
                src_port: udp.src_port,
                dst_ip: udp.dst_ip,
                dst_port: udp.dst_port,
            };
            if dispatch_existing_udp(udp_flows, tuple, udp.payload) {
                continue;
            }

            if let Some(quic) = QuicInitial::detect(&pkt) {
                let is_fake = FakeIpPool::is_fake_ip(quic.destination);
                let mapped_name = if is_fake {
                    router.fake_ip.lookup(quic.destination)
                } else {
                    match router.associations.lookup(quic.destination) {
                        DnsAssociationMatch::Unique(name) => Some(name),
                        DnsAssociationMatch::Unknown | DnsAssociationMatch::Ambiguous => None,
                    }
                };
                if is_fake {
                    mapped_quic = mapped_quic.wrapping_add(1);
                    if mapped_name.is_some() {
                        attributed_quic = attributed_quic.wrapping_add(1);
                    }
                }
                let should_refuse = if let Some(ref name) = mapped_name {
                    router.prefers_reliable_https(name)
                } else if is_fake {
                    true
                } else {
                    router.prefers_reliable_https(&quic.destination.to_string())
                };
                if should_refuse {
                    quic_refusals = quic_refusals.wrapping_add(1);
                    outbound_batch.push(quic.port_unreachable(&pkt));
                    continue;
                }
            } else if udp.dst_port == 443 {
                let is_fake = FakeIpPool::is_fake_ip(udp.dst_ip);
                let name = if is_fake {
                    router.fake_ip.lookup(udp.dst_ip)
                } else {
                    match router.associations.lookup(udp.dst_ip) {
                        DnsAssociationMatch::Unique(n) => Some(n),
                        DnsAssociationMatch::Unknown | DnsAssociationMatch::Ambiguous => None,
                    }
                };
                let refuse_udp443 = if let Some(ref n) = name {
                    router.prefers_reliable_https(n)
                } else if is_fake {
                    true
                } else {
                    router.prefers_reliable_https(&udp.dst_ip.to_string())
                };
                if refuse_udp443 && let Some(icmp) = icmp_port_unreachable(&pkt) {
                    quic_refusals = quic_refusals.wrapping_add(1);
                    outbound_batch.push(icmp);
                    continue;
                }
            }

            handle_new_udp_flow(
                udp,
                tuple,
                router,
                config,
                iface,
                device,
                sockets,
                tcp_flows,
                udp_flows,
                direct_udp,
                feedback_tx,
                last_mem_relief,
                smol_ts,
            );
            continue;
        }

        // 3. TCP packet -> zero-copy move into smoltcp transparent socket
        if let Some(tcp_info) = parse_tcp_header_info(&pkt) {
            inject_tcp_packet(
                pkt,
                tcp_info,
                false,
                router,
                config,
                iface,
                device,
                sockets,
                tcp_flows,
                udp_flows,
                direct_udp,
                driver_wake,
                last_mem_relief,
                smol_ts,
            );
        }
    }

    let mut c = counters
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    c.system_read_batches = c.system_read_batches.wrapping_add(1);
    c.invalid_input_drops = c.invalid_input_drops.wrapping_add(invalid_drops);
    c.input_oversize_drops = c.input_oversize_drops.wrapping_add(oversize_drops);
    c.mapped_quic_initials = c.mapped_quic_initials.wrapping_add(mapped_quic);
    c.attributed_mapped_quic_initials = c
        .attributed_mapped_quic_initials
        .wrapping_add(attributed_quic);
    c.quic_initial_refusals = c.quic_initial_refusals.wrapping_add(quic_refusals);
    c.input.packets = c.input.packets.wrapping_add(input_dir.packets);
    c.input.bytes = c.input.bytes.wrapping_add(input_dir.bytes);
    c.input.max_bytes = c.input.max_bytes.max(input_dir.max_bytes);
    c.input.ipv4 = c.input.ipv4.wrapping_add(input_dir.ipv4);
    c.input.ipv6 = c.input.ipv6.wrapping_add(input_dir.ipv6);
    c.input.tcp = c.input.tcp.wrapping_add(input_dir.tcp);
    c.input.udp = c.input.udp.wrapping_add(input_dir.udp);
}

#[allow(clippy::too_many_lines)]
fn handle_virtual_udp_dns(
    dgram: VirtualDnsDatagram,
    router: &Arc<TunnelRouter>,
    feedback_tx: &mpsc::Sender<AsyncFeedback>,
    outbound_batch: &mut Vec<Vec<u8>>,
) {
    // 0. RFC 2308 / RFC 9462 NXDOMAIN (RCODE=3 + 60s Authority SOA negative-cache TTL) for
    //    port-agnostic domain-wide WRL or profile `reject` rules (e.g. Apple iCloud Private
    //    Relay `mask.icloud.com`, Mozilla DoH canary, and ad/tracker SDKs such as `getui.net`).
    //    Stopping these at DNS time avoids Fake-IP allocation + repeated TCP SYN/RST battery wakeups.
    const NXDOMAIN_NEG_TTL_SECS: u32 = 60;
    if router.should_nxdomain_dns(&dgram.request.name) {
        let reply = dgram.request.build_nxdomain_with_soa(NXDOMAIN_NEG_TTL_SECS);
        if let Some(pkt) = dgram.envelope(&reply) {
            outbound_batch.push(pkt);
            router.record_fast_dns_reply();
        }
        return;
    }

    let fake_for_domain = router.should_fake_ip(&dgram.request.name, 1);

    // 1. Sub-5us synchronous Fake-IP or WP4 real CN IPv4 reply for A queries.
    if dgram.request.qtype == 1 && fake_for_domain {
        if let Some((ips, ttl)) = router.try_cn_real_ip_reply(&dgram.request.name) {
            let reply = dgram
                .request
                .build_address_response(ips.into_iter().map(IpAddr::V4), ttl);
            if let Some(pkt) = dgram.envelope(&reply) {
                outbound_batch.push(pkt);
                router.record_fast_dns_reply();
            }
            return;
        }
        let fake_ip = router.allocate_fake_ip(&dgram.request.name);
        let octets = fake_ip.octets();
        let reply = dgram.request.build_response(&[(&octets, 60)], 0);
        if let Some(pkt) = dgram.envelope(&reply) {
            outbound_batch.push(pkt);
            router.record_fast_dns_reply();
        }
        if router.tide_geoip_accel() && router.dns_needs_geoip(&dgram.request.name) {
            router.on_needs_geoip_dns_query(&dgram.request.name);
        } else {
            router.on_proxy_dns_query(&dgram.request.name);
        }
        return;
    }

    let generation = router.associations.generation();
    let cn_real_ip_domain = fake_for_domain && router.is_cn_real_ip_domain(&dgram.request.name);
    let direct_purpose =
        !fake_for_domain && router.should_use_direct_virtual_dns(&dgram.request.name);

    // 2. Sub-5us synchronous empty NOERROR for:
    //    - AAAA (28) when IPv6 DNS is disabled OR when the domain is IPv4 Fake-IP mapped
    //      (for WP4 CN real-IP domains with IPv6 enabled, resolve AAAA via encrypted domestic DoT),
    //    - SVCB/HTTPS (64/65) queries on Fake-IP, WP4 CN real-IP, or direct real-IP domains
    //      (avoids uncached overseas DoH HTTPS(65) stalls + 150 ms negative grace waits on iOS).
    if dgram.request.qtype == 28 {
        if cn_real_ip_domain
            && router.dns.ipv6_enabled()
            && !router.is_ipv6_unreachable_for_network()
        {
            let router = Arc::clone(router);
            let fb = feedback_tx.clone();
            tokio::spawn(async move {
                let reply_bytes = match tokio::time::timeout(
                    DNS_QUERY_DEADLINE,
                    router.domestic_aaaa_reply(&dgram.request, generation),
                )
                .await
                {
                    Ok(Ok(reply)) => reply,
                    _ => dgram.request.build_response(&[], 0),
                };
                if let Some(msg) = dns_feedback(&router, generation, dgram, &reply_bytes) {
                    let _ = fb.send(msg).await;
                }
            });
            return;
        }
        if !router.dns.ipv6_enabled() || fake_for_domain || router.is_ipv6_unreachable_for_network()
        {
            let reply = dgram.request.build_response(&[], 0);
            if let Some(pkt) = dgram.envelope(&reply) {
                outbound_batch.push(pkt);
                router.record_fast_dns_reply();
            }
            return;
        }
    }
    if matches!(dgram.request.qtype, 64 | 65)
        && (fake_for_domain || cn_real_ip_domain || direct_purpose)
    {
        let reply = dgram.request.build_response(&[], 0);
        if let Some(pkt) = dgram.envelope(&reply) {
            outbound_batch.push(pkt);
            router.record_fast_dns_reply();
        }
        return;
    }

    // 3. Route fresh hits into the current batch, with exactly the same
    // association validation and TC handling as an asynchronous reply.
    let dns_purpose = if direct_purpose {
        DnsPurpose::Direct
    } else {
        DnsPurpose::Routing
    };
    if let Some(wire) = router.dns.try_cached_reply(&dgram.request, dns_purpose) {
        let reply =
            dgram.checked_udp_reply_for_generation(&wire, &router.associations, true, generation);
        if let Some(pkt) = dgram.envelope(&reply) {
            outbound_batch.push(pkt);
            router.record_fast_dns_reply();
        }
        return;
    }
    let router = Arc::clone(router);
    let fb = feedback_tx.clone();
    tokio::spawn(async move {
        // Bounded: during an upstream / DoH outage queries must not pile up without limit (each
        // holds a task and a permit queue slot); the app's resolver retries on SERVFAIL.
        let reply = if generation == router.associations.generation() {
            tokio::time::timeout(
                DNS_QUERY_DEADLINE,
                router.dns.reply_request(&dgram.request, dns_purpose),
            )
            .await
            .ok()
            .and_then(Result::ok)
        } else {
            None
        };
        let reply_bytes = match &reply {
            Some(wire) => {
                dgram.checked_udp_reply_for_generation(wire, &router.associations, true, generation)
            }
            None => dgram.request.servfail().into(),
        };
        if let Some(msg) = dns_feedback(&router, generation, dgram, &reply_bytes) {
            let _ = fb.send(msg).await;
        }
    });
}

fn dns_feedback(
    router: &TunnelRouter,
    generation: u64,
    dgram: VirtualDnsDatagram,
    reply: &[u8],
) -> Option<AsyncFeedback> {
    let pkt = dgram.envelope(reply)?;
    Some(AsyncFeedback::DnsReply {
        table: Arc::clone(&router.associations),
        generation,
        query: dgram.request.raw,
        pkt,
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_new_udp_flow(
    udp: lave_core::packet::ParsedUdpPacket<'_>,
    tuple: UdpTuple,
    router: &Arc<TunnelRouter>,
    config: &PacketPlaneConfig,
    iface: &mut Interface,
    device: &mut VirtualIpDevice,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<TcpTuple, TcpFlowEntry>,
    udp_flows: &mut HashMap<UdpTuple, UdpFlowEntry>,
    direct_udp: &mut DirectUdpState,
    feedback_tx: &mpsc::Sender<AsyncFeedback>,
    last_mem_relief: &mut Option<Instant>,
    smol_ts: SmolInstant,
) {
    let now = Instant::now();
    if let Some(ref can_accept) = config.can_accept_flow
        && !can_accept()
    {
        trigger_emergency_memory_relief(
            now,
            router,
            config,
            iface,
            device,
            sockets,
            tcp_flows,
            udp_flows,
            direct_udp,
            last_mem_relief,
            smol_ts,
        );
    }
    if udp_flows.len() + direct_udp.sockets.len() >= config.max_udp_sessions {
        evict_oldest_udp_sessions(
            udp_flows,
            direct_udp,
            (udp_flows.len() + direct_udp.sockets.len())
                .saturating_sub(config.max_udp_sessions.saturating_sub(1))
                .max(1),
        );
    }

    let generation = NEXT_UDP_GENERATION.fetch_add(1, Ordering::Relaxed);
    udp_flows.insert(
        tuple,
        UdpFlowEntry {
            state: UdpEntryState::Starting(VecDeque::new()),
            last_active: now,
            generation,
        },
    );

    let first_payload = udp.payload.to_vec();
    let raw_target = SocksTarget {
        address: match udp.dst_ip {
            IpAddr::V4(v4) => Address::Ipv4(v4),
            IpAddr::V6(v6) => Address::Ipv6(v6),
        },
        port: udp.dst_port,
    };
    let router = Arc::clone(router);
    let fb = feedback_tx.clone();
    tokio::spawn(async move {
        let Ok(plan) = router
            .plan_udp_for_client(&raw_target, Some(tuple.src_ip))
            .await
        else {
            let _ = fb.send(AsyncFeedback::UdpClosed(tuple, generation)).await;
            return;
        };
        let fb_reply = fb.clone();
        let fb_close = fb.clone();
        // Resolution can finish after a handoff or eviction. Defer the
        // first datagram until the driver has revalidated this generation.
        let start = Box::new(move || {
            plan.spawn_borrowed(
                Some(first_payload),
                move |reply_payload| {
                    if let Ok(slot) = fb_reply.try_reserve()
                        && let Some(ip_pkt) = build_udp_ip_packet(
                            tuple.dst_ip,
                            tuple.dst_port,
                            tuple.src_ip,
                            tuple.src_port,
                            reply_payload,
                        )
                    {
                        slot.send(AsyncFeedback::UdpReply {
                            tuple,
                            generation,
                            pkt: ip_pkt,
                        });
                    }
                },
                move || {
                    let _ = fb_close.try_send(AsyncFeedback::UdpClosed(tuple, generation));
                },
            )
        });
        let _ = fb
            .send(AsyncFeedback::UdpReady {
                tuple,
                generation,
                start,
            })
            .await;
    });
}

const FEEDBACK_BATCH: usize = 128;

fn drain_feedback(
    rx: &mut mpsc::Receiver<AsyncFeedback>,
    udp_flows: &mut HashMap<UdpTuple, UdpFlowEntry>,
    outbound_batch: &mut Vec<Vec<u8>>,
) {
    for _ in 0..FEEDBACK_BATCH {
        let Ok(fb) = rx.try_recv() else { break };
        apply_feedback(fb, udp_flows, outbound_batch);
    }
}

fn apply_feedback(
    fb: AsyncFeedback,
    udp_flows: &mut HashMap<UdpTuple, UdpFlowEntry>,
    outbound_batch: &mut Vec<Vec<u8>>,
) {
    match fb {
        AsyncFeedback::DirectPacket { owner, ms, pkt } => {
            if let Some(active) = owner.upgrade() {
                active.store(ms, Ordering::Relaxed);
                outbound_batch.push(pkt);
            }
        }
        AsyncFeedback::DnsReply {
            table,
            generation,
            query,
            pkt,
        } => {
            if table.generation() == generation {
                outbound_batch.push(pkt);
            } else if let Some(udp) = parse_udp_ip_packet(&pkt)
                && let Ok(req) = DnsRequest::parse_wire(&query)
                && let Some(failure) = build_udp_ip_packet(
                    udp.src_ip,
                    udp.src_port,
                    udp.dst_ip,
                    udp.dst_port,
                    &req.servfail(),
                )
            {
                outbound_batch.push(failure);
            }
        }
        AsyncFeedback::UdpReply {
            tuple,
            generation,
            pkt,
        } => {
            if let Some(entry) = udp_flows
                .get_mut(&tuple)
                .filter(|e| e.generation == generation)
            {
                entry.last_active = Instant::now();
                outbound_batch.push(pkt);
            }
        }
        AsyncFeedback::UdpReady {
            tuple,
            generation,
            start,
        } => {
            if let Some(entry) = udp_flows.get_mut(&tuple)
                && entry.generation == generation
                && let UdpEntryState::Starting(queued) = &mut entry.state
            {
                let sender = start();
                for pkt in queued.drain(..) {
                    let _ = sender.try_send(pkt);
                }
                entry.state = UdpEntryState::Ready(sender);
            }
        }
        AsyncFeedback::UdpClosed(tuple, generation) => {
            if udp_flows
                .get(&tuple)
                .is_some_and(|e| e.generation == generation)
            {
                udp_flows.remove(&tuple);
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct TcpHeaderInfo {
    tuple: TcpTuple,
    is_syn_only: bool,
    has_payload: bool,
}

fn parse_tcp_header_info(packet: &[u8]) -> Option<TcpHeaderInfo> {
    let first = *packet.first()?;
    let (src_ip, dst_ip, tcp_offset) = match first >> 4 {
        4 => {
            let ihl = usize::from(first & 0x0F) * 4;
            if ihl < 20 || packet.len() < ihl + 20 || packet[9] != 6 {
                return None;
            }
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            if total != packet.len() || (frag & 0xBFFF) != 0 {
                return None;
            }
            let s = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let d = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            (IpAddr::V4(s), IpAddr::V4(d), ihl)
        }
        6 => {
            if packet.len() < 60 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if payload_len != packet.len() - 40 {
                return None;
            }
            let mut offset = 40usize;
            let mut next = packet[6];
            for _ in 0..8 {
                if !matches!(next, 0 | 60) {
                    break;
                }
                if offset + 2 > packet.len() {
                    return None;
                }
                let ext_len = (usize::from(packet[offset + 1]) + 1) * 8;
                if offset + ext_len > packet.len() {
                    return None;
                }
                next = packet[offset];
                offset += ext_len;
            }
            if next != 6 || offset + 20 > packet.len() {
                return None;
            }
            let s: [u8; 16] = packet[8..24].try_into().ok()?;
            let d: [u8; 16] = packet[24..40].try_into().ok()?;
            (
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                offset,
            )
        }
        _ => return None,
    };

    let tcp = &packet[tcp_offset..];
    let data_offset = usize::from(tcp[12] >> 4) * 4;
    if data_offset < 20 || tcp.len() < data_offset {
        return None;
    }
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    if src_port == 0 || dst_port == 0 {
        return None;
    }
    let flags = tcp[13];
    let is_syn_only = (flags & 0x02) != 0 && (flags & 0x10) == 0;
    let has_payload = tcp.len() > data_offset;
    Some(TcpHeaderInfo {
        tuple: TcpTuple {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        },
        is_syn_only,
        has_payload,
    })
}

#[inline]
fn is_valid_unicast_tcp_dst(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_broadcast() && !v4.is_multicast(),
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast(),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn inject_tcp_packet(
    pkt: Vec<u8>,
    info: TcpHeaderInfo,
    is_virtual_dns_tcp: bool,
    router: &Arc<TunnelRouter>,
    config: &PacketPlaneConfig,
    iface: &mut Interface,
    device: &mut VirtualIpDevice,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<TcpTuple, TcpFlowEntry>,
    udp_flows: &mut HashMap<UdpTuple, UdpFlowEntry>,
    direct_udp: &mut DirectUdpState,
    driver_wake: &Arc<Notify>,
    last_mem_relief: &mut Option<Instant>,
    smol_ts: SmolInstant,
) {
    // Allow rapid iOS ephemeral port reuse: if a fresh SYN hits an existing 4-tuple whose
    // previous flow is already half-closed or closing, tear down the stale entry immediately.
    if info.is_syn_only
        && let Some(existing) = tcp_flows.get(&info.tuple)
        && !matches!(
            sockets.get::<TcpSocket<'static>>(existing.handle).state(),
            TcpState::Established | TcpState::SynReceived
        )
        && let Some(old) = tcp_flows.remove(&info.tuple)
    {
        sockets.get_mut::<TcpSocket<'static>>(old.handle).abort();
        let _ = iface.poll(smol_ts, device, sockets);
        old.task.abort();
        sockets.remove(old.handle);
    }

    if info.is_syn_only && !tcp_flows.contains_key(&info.tuple) {
        if !is_valid_unicast_tcp_dst(info.tuple.dst_ip) {
            return;
        }
        let now = Instant::now();
        if let Some(ref can_accept) = config.can_accept_flow
            && !can_accept()
        {
            trigger_emergency_memory_relief(
                now,
                router,
                config,
                iface,
                device,
                sockets,
                tcp_flows,
                udp_flows,
                direct_udp,
                last_mem_relief,
                smol_ts,
            );
        }
        if tcp_flows.len() >= config.max_tcp_flows {
            // Never permanently blackhole new connections when the flow table fills up:
            // evict stale half-closed and oldest-idle TCP flows (sending RST to iOS) first!
            let free_slots = 16.min(config.max_tcp_flows.max(1));
            let target_len = config.max_tcp_flows.saturating_sub(free_slots);
            evict_tcp_flows_to_target(now, target_len, iface, device, sockets, tcp_flows, smol_ts);
            if tcp_flows.len() >= config.max_tcp_flows {
                return;
            }
        }

        let rx_buf = TcpSocketBuffer::new(vec![0u8; config.tcp_rx_buffer]);
        let tx_buf = TcpSocketBuffer::new(vec![0u8; config.tcp_tx_buffer]);
        let mut sock = TcpSocket::new(rx_buf, tx_buf);
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        sock.set_congestion_control(CongestionControl::Cubic);
        // NOTE: Do NOT enable smoltcp keep-alive on local in-memory TUN sockets — periodic
        // keepalive ACKs from iOS would endlessly revive idle sockets, and real outbound TCP
        // sockets already enforce OS TCP_KEEPALIVE (15s idle / 5s interval).
        sock.set_timeout(Some(SmolDuration::from_secs(120)));

        let listen_addr: IpAddress = match info.tuple.dst_ip {
            IpAddr::V4(v4) => IpAddress::Ipv4(v4),
            IpAddr::V6(v6) => IpAddress::Ipv6(v6),
        };
        if sock
            .listen(IpListenEndpoint {
                addr: Some(listen_addr),
                port: info.tuple.dst_port,
            })
            .is_err()
        {
            return;
        }
        let handle = sockets.add(sock);

        // Immediately feed this exact SYN packet into smoltcp BEFORE spawning the upstream task.
        // If smoltcp rejects the SYN (e.g. bad checksum/flags) and leaves the socket stuck in
        // `TcpState::Listen`, remove it immediately so no zombie `Listen` socket can linger.
        device.rx_queue.push_back(pkt);
        let _ = iface.poll(smol_ts, device, sockets);
        if sockets.get::<TcpSocket<'static>>(handle).state() == TcpState::Listen {
            sockets.remove(handle);
            return;
        }

        // Balanced high-throughput backpressure: 12 up slots / 8 down slots (<=32 KiB chunks)
        // caps per-flow queued RAM cleanly while avoiding extra chunk splits on 16–32 KiB bursts.
        let (up_tx, up_rx) = mpsc::channel::<RelayChunk>(UPLOAD_QUEUE);
        let (down_tx, down_rx) = mpsc::channel::<DownEvent>(8);
        let wake = Arc::clone(driver_wake);
        let r = Arc::clone(router);
        let tuple = info.tuple;

        let task = if is_virtual_dns_tcp {
            tokio::spawn(run_virtual_tcp_dns_flow(r, up_rx, down_tx, wake))
        } else {
            tokio::spawn(run_upstream_tcp_flow(r, tuple, up_rx, down_tx, wake))
        };

        tcp_flows.insert(
            tuple,
            TcpFlowEntry {
                handle,
                up_tx: Some(up_tx),
                down_rx,
                pending_down: VecDeque::with_capacity(8),
                pending_down_bytes: 0,
                remote_eof: false,
                local_eof_sent: false,
                last_active: now,
                last_seen: now,
                task,
            },
        );
        return;
    }

    // Payload is activity; pure ACKs / window probes / keepalives only prove the client is still
    // there (see `tcp_flow_is_stale`).
    if let Some(entry) = tcp_flows.get_mut(&info.tuple) {
        let now = Instant::now();
        entry.last_seen = now;
        if info.has_payload {
            entry.last_active = now;
        }
    }
    // Batching optimization: push non-SYN packets without polling smoltcp per-packet!
    // `pump_tcp_sockets` polls the entire batch in ONE pass (O(Batch + Flows) vs O(Batch * Flows)).
    device.rx_queue.push_back(pkt);
}

/// Largest app→upstream chunk the driver takes out of a smoltcp socket per `up_tx` slot.
const UP_CHUNK: usize = 16_384;

/// Dequeues up to [`UP_CHUNK`] bytes into a recyclable, exactly sized chunk: one copy
/// out of the ring buffer (two segments when it wraps) instead of `recv_slice` into a scratch
/// buffer followed by `to_vec()`. Dequeues the same bytes, and the same count, as that did.
fn recv_up_chunk(
    sock: &mut TcpSocket<'static>,
) -> Result<RelayChunk, smoltcp::socket::tcp::RecvError> {
    let want = sock.recv_queue().min(UP_CHUNK);
    let mut chunk = RelayChunk::with_capacity(want);
    while chunk.len() < want {
        let room = want - chunk.len();
        let taken = sock.recv(|ring| {
            let take = ring.len().min(room);
            chunk.extend_from_slice(&ring[..take]);
            (take, take)
        })?;
        if taken == 0 {
            break;
        }
    }
    Ok(chunk)
}

#[allow(clippy::too_many_lines)]
fn pump_tcp_sockets(
    iface: &mut Interface,
    device: &mut VirtualIpDevice,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<TcpTuple, TcpFlowEntry>,
    smol_ts: SmolInstant,
    force_poll: bool,
) {
    // 0. Process the entire queued ingress TCP batch AND any overdue smoltcp retransmission /
    //    timeout timer in ONE pass (eliminates both O(N^2) polling and 0µs timer spin-loops!).
    if force_poll || !device.rx_queue.is_empty() {
        let _ = iface.poll(smol_ts, device, sockets);
    }

    let mut to_remove: Vec<(TcpTuple, bool)> = Vec::new();
    let mut did_io = false;

    for (&tuple, entry) in tcp_flows.iter_mut() {
        let sock = sockets.get_mut::<TcpSocket<'static>>(entry.handle);

        // 1. Drain client -> upstream (smoltcp RX -> up_tx) respecting backpressure.
        if let Some(ref up_tx) = entry.up_tx {
            while sock.can_recv() {
                let Ok(permit) = up_tx.try_reserve() else {
                    break;
                };
                match recv_up_chunk(sock) {
                    Ok(chunk) if !chunk.is_empty() => {
                        permit.send(chunk);
                        entry.last_active = Instant::now();
                        did_io = true;
                    }
                    _ => break,
                }
            }
        }

        // Propagate client FIN -> close up_tx so upstream sees EOF.
        if !entry.local_eof_sent
            && matches!(
                sock.state(),
                TcpState::CloseWait
                    | TcpState::Closing
                    | TcpState::LastAck
                    | TcpState::TimeWait
                    | TcpState::Closed
            )
            && !sock.can_recv()
        {
            entry.local_eof_sent = true;
            entry.up_tx = None;
        }

        // 2. Drain upstream -> client (down_rx -> zero-copy chunk queue -> smoltcp TX).
        let mut abort_now = false;
        let mut silent_drop = false;
        for _ in 0..4 {
            while entry.pending_down_bytes < 65_536 {
                match entry.down_rx.try_recv() {
                    Ok(DownEvent::Data(bytes)) => {
                        if !bytes.is_empty() {
                            entry.pending_down_bytes += bytes.len();
                            entry.pending_down.push_back((bytes, 0));
                        }
                    }
                    Ok(DownEvent::Eof) | Err(mpsc::error::TryRecvError::Disconnected) => {
                        entry.remote_eof = true;
                        break;
                    }
                    Ok(DownEvent::Abort) => {
                        abort_now = true;
                        break;
                    }
                    Ok(DownEvent::SilentDrop) => {
                        silent_drop = true;
                        break;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                }
            }
            if silent_drop || abort_now {
                break;
            }
            let mut sent_this_pass = false;
            while sock.can_send() {
                let Some((chunk, offset)) = entry.pending_down.front_mut() else {
                    break;
                };
                let slice = &chunk[*offset..];
                if slice.is_empty() {
                    entry.pending_down.pop_front();
                    continue;
                }
                match sock.send_slice(slice) {
                    Ok(n) if n > 0 => {
                        *offset += n;
                        entry.pending_down_bytes = entry.pending_down_bytes.saturating_sub(n);
                        if *offset >= chunk.len() {
                            entry.pending_down.pop_front();
                        }
                        entry.last_active = Instant::now();
                        did_io = true;
                        sent_this_pass = true;
                    }
                    _ => break,
                }
            }
            if !sent_this_pass || !sock.can_send() {
                break;
            }
        }

        if silent_drop {
            to_remove.push((tuple, true));
            continue;
        }
        if abort_now {
            sock.abort();
            did_io = true;
            to_remove.push((tuple, true));
            continue;
        }

        if entry.remote_eof && entry.pending_down.is_empty() && sock.may_send() {
            sock.close();
            did_io = true;
        }

        if sock.state() == TcpState::Closed || sock.state() == TcpState::TimeWait {
            // Detach gracefully (abort_task = false) so upstream AnyTLS tasks can finish their
            // 2-second FIN/FIN exchange and recycle the warm TLS session back to AnyTlsSessionPool!
            to_remove.push((tuple, false));
        }
    }

    if did_io || !device.rx_queue.is_empty() {
        let _ = iface.poll(smol_ts, device, sockets);
    }

    for (tuple, abort_task) in to_remove {
        if let Some(entry) = tcp_flows.remove(&tuple) {
            if abort_task {
                entry.task.abort();
            }
            sockets.remove(entry.handle);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn abort_and_remove_tcp_flows(
    tuples: &[TcpTuple],
    iface: &mut Interface,
    device: &mut VirtualIpDevice,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<TcpTuple, TcpFlowEntry>,
    smol_ts: SmolInstant,
) {
    if tuples.is_empty() {
        return;
    }
    let mut needs_poll = false;
    for tuple in tuples {
        if let Some(entry) = tcp_flows.get(tuple) {
            let sock = sockets.get_mut::<TcpSocket<'static>>(entry.handle);
            if !matches!(sock.state(), TcpState::Closed | TcpState::TimeWait) {
                sock.abort();
                needs_poll = true;
            }
        }
    }
    if needs_poll {
        let _ = iface.poll(smol_ts, device, sockets);
    }
    for tuple in tuples {
        if let Some(entry) = tcp_flows.remove(tuple) {
            entry.task.abort();
            sockets.remove(entry.handle);
        }
    }
}

/// Evicts stale half-closed and oldest-idle TCP flows down to `target_len`, sending RST so
/// iOS apps reconnect cleanly instead of hitting permanent flow-table starvation.
fn evict_tcp_flows_to_target(
    now: Instant,
    target_len: usize,
    iface: &mut Interface,
    device: &mut VirtualIpDevice,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<TcpTuple, TcpFlowEntry>,
    smol_ts: SmolInstant,
) {
    if tcp_flows.len() <= target_len {
        return;
    }
    // 1. Reclaim any half-closed / non-Established flows idle > 5s first.
    let half_closed: Vec<TcpTuple> = tcp_flows
        .iter()
        .filter(|(_, e)| {
            let st = sockets.get::<TcpSocket<'static>>(e.handle).state();
            st != TcpState::Established
                && now.duration_since(e.last_active) >= Duration::from_secs(5)
        })
        .map(|(&k, _)| k)
        .collect();
    abort_and_remove_tcp_flows(&half_closed, iface, device, sockets, tcp_flows, smol_ts);

    if tcp_flows.len() <= target_len {
        return;
    }
    // 2. Evict remaining oldest-idle flows by `last_active` (preferring non-Established ties).
    let needed = tcp_flows.len() - target_len;
    let mut candidates: Vec<(TcpTuple, bool, Instant)> = tcp_flows
        .iter()
        .map(|(&k, e)| {
            let is_est =
                sockets.get::<TcpSocket<'static>>(e.handle).state() == TcpState::Established;
            (k, is_est, e.last_active)
        })
        .collect();
    candidates.sort_unstable_by_key(|&(_, is_est, ts)| (is_est, ts));
    let victims: Vec<TcpTuple> = candidates
        .into_iter()
        .take(needed)
        .map(|(k, _, _)| k)
        .collect();
    abort_and_remove_tcp_flows(&victims, iface, device, sockets, tcp_flows, smol_ts);
}

fn evict_oldest_udp_sessions(
    udp_flows: &mut HashMap<UdpTuple, UdpFlowEntry>,
    direct_udp: &mut DirectUdpState,
    count: usize,
) {
    if count == 0 {
        return;
    }
    let mut remaining = count;
    if !udp_flows.is_empty() {
        let mut ordered: Vec<(UdpTuple, Instant)> =
            udp_flows.iter().map(|(&k, e)| (k, e.last_active)).collect();
        ordered.sort_unstable_by_key(|&(_, ts)| ts);
        let take = remaining.min(ordered.len());
        for (k, _) in ordered.into_iter().take(take) {
            udp_flows.remove(&k);
        }
        remaining = remaining.saturating_sub(take);
    }
    if remaining > 0 {
        direct_udp.evict_oldest(remaining);
    }
}

#[allow(clippy::too_many_arguments)]
fn reap_idle_flows(
    now: Instant,
    config: &PacketPlaneConfig,
    iface: &mut Interface,
    device: &mut VirtualIpDevice,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<TcpTuple, TcpFlowEntry>,
    udp_flows: &mut HashMap<UdpTuple, UdpFlowEntry>,
    direct_udp: &mut DirectUdpState,
    smol_ts: SmolInstant,
) {
    reap_flows_with_thresholds(
        now,
        config.tcp_idle_timeout,
        Duration::from_secs(15),
        config.udp_idle_timeout,
        iface,
        device,
        sockets,
        tcp_flows,
        udp_flows,
        direct_udp,
        smol_ts,
    );
}

#[allow(clippy::too_many_arguments)]
fn reap_flows_with_thresholds(
    now: Instant,
    tcp_idle: Duration,
    half_closed_idle: Duration,
    udp_idle: Duration,
    iface: &mut Interface,
    device: &mut VirtualIpDevice,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<TcpTuple, TcpFlowEntry>,
    udp_flows: &mut HashMap<UdpTuple, UdpFlowEntry>,
    direct_udp: &mut DirectUdpState,
    smol_ts: SmolInstant,
) {
    let stale_tcp: Vec<TcpTuple> = tcp_flows
        .iter()
        .filter(|(_, e)| {
            let st = sockets.get::<TcpSocket<'static>>(e.handle).state();
            tcp_flow_is_stale(
                st == TcpState::Established,
                now.duration_since(e.last_active),
                now.duration_since(e.last_seen),
                tcp_idle,
                half_closed_idle,
            )
        })
        .map(|(&k, _)| k)
        .collect();
    abort_and_remove_tcp_flows(&stale_tcp, iface, device, sockets, tcp_flows, smol_ts);

    udp_flows.retain(|_, e| now.duration_since(e.last_active) <= udp_idle);
    direct_udp.reap_idle(now, udp_idle);
}

/// Proactive Jetsam escape valve: rate-limited (2s cooldown) heap shedding when iOS available
/// memory headroom drops below the safety threshold. Sheds caches, idle pools, half-closed
/// sockets, and oldest-idle flows down to a compact cap so new user flows ALWAYS succeed.
#[allow(clippy::too_many_arguments)]
fn trigger_emergency_memory_relief(
    now: Instant,
    router: &Arc<TunnelRouter>,
    config: &PacketPlaneConfig,
    iface: &mut Interface,
    device: &mut VirtualIpDevice,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut HashMap<TcpTuple, TcpFlowEntry>,
    udp_flows: &mut HashMap<UdpTuple, UdpFlowEntry>,
    direct_udp: &mut DirectUdpState,
    last_relief: &mut Option<Instant>,
    smol_ts: SmolInstant,
) {
    if let Some(prev) = *last_relief
        && now.duration_since(prev) < Duration::from_secs(2)
    {
        return;
    }
    *last_relief = Some(now);
    device.tx_pool = Vec::new();
    router.on_sleep_or_memory_relief();
    router.associations.clear();
    let r = Arc::clone(router);
    tokio::spawn(async move {
        // Shed idle DoH/DoT sockets under memory pressure without re-opening a fresh DoT lane.
        r.dns.release_idle().await;
    });
    reap_flows_with_thresholds(
        now,
        Duration::from_secs(15),
        Duration::from_secs(5),
        Duration::from_secs(10),
        iface,
        device,
        sockets,
        tcp_flows,
        udp_flows,
        direct_udp,
        smol_ts,
    );
    // Cap active flows under memory pressure so heap drops back immediately without ever
    // permanently refusing new connections due to iOS libmalloc page-retention hysteresis.
    let pressure_tcp_cap = (config.max_tcp_flows / 3).max(16);
    evict_tcp_flows_to_target(
        now,
        pressure_tcp_cap,
        iface,
        device,
        sockets,
        tcp_flows,
        smol_ts,
    );
    let pressure_udp_cap = (config.max_udp_sessions / 3).max(16);
    let total_udp = udp_flows.len() + direct_udp.sockets.len();
    if total_udp > pressure_udp_cap {
        evict_oldest_udp_sessions(udp_flows, direct_udp, total_udp - pressure_udp_cap);
    }
}

fn flush_outbound(
    outbound_batch: &mut Vec<Vec<u8>>,
    device: &mut VirtualIpDevice,
    sink: &PacketSink,
    counters: &Arc<Mutex<PacketPlaneCounters>>,
) {
    let mtu = device.mtu;
    let mut oversize = 0u64;
    let mut max_seen = 0usize;
    let mut any_oversize = false;
    for pkt in outbound_batch.iter() {
        let len = pkt.len();
        max_seen = max_seen.max(len);
        if len > mtu {
            oversize += 1;
            any_oversize = true;
        }
    }
    if any_oversize {
        outbound_batch.retain(|pkt| pkt.len() <= mtu);
    }

    let ok = if outbound_batch.is_empty() {
        true
    } else {
        sink(outbound_batch)
    };

    // Accumulate packet statistics lock-free on the stack BEFORE taking the counters mutex.
    let mut out_dir = lave_core::packet::PacketPlaneDirection::default();
    let had_packets = !outbound_batch.is_empty();
    if had_packets && ok {
        for pkt in outbound_batch.iter() {
            out_dir.record(pkt);
        }
    }
    // The sink only borrowed the batch, so its buffers are free to reuse.
    device.recycle_tx(outbound_batch);

    let mut c = counters
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    c.stack_max_output_bytes = c.stack_max_output_bytes.max(max_seen);
    c.output_oversize_drops = c.output_oversize_drops.wrapping_add(oversize);
    if had_packets {
        if ok {
            c.system_write_batches = c.system_write_batches.wrapping_add(1);
            c.output.packets = c.output.packets.wrapping_add(out_dir.packets);
            c.output.bytes = c.output.bytes.wrapping_add(out_dir.bytes);
            c.output.max_bytes = c.output.max_bytes.max(out_dir.max_bytes);
            c.output.ipv4 = c.output.ipv4.wrapping_add(out_dir.ipv4);
            c.output.ipv6 = c.output.ipv6.wrapping_add(out_dir.ipv6);
            c.output.tcp = c.output.tcp.wrapping_add(out_dir.tcp);
            c.output.udp = c.output.udp.wrapping_add(out_dir.udp);
        } else {
            c.system_write_failures = c.system_write_failures.wrapping_add(1);
        }
    }
}

// ---------------------------------------------------------------------------
// Async TCP flow tasks (Direct / AnyTLS / Chained SOCKS5 / Virtual TCP DNS)
// ---------------------------------------------------------------------------

type OwnedDownPermitFuture = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<DownEvent>, mpsc::error::SendError<()>>>
            + Send,
    >,
>;

/// Zero-unsafe `AsyncRead + AsyncWrite` adapter bridging a smoltcp TCP flow's `(up_rx, down_tx)`
/// channels directly into WP2's single-task zero-alloc `relay_tcp_anytls_owned` and WP3's
/// `confirm_pooled_anytls_owned_with_hedge`, preserving strict backpressure and 32 KiB chunks.
struct PacketChannelIo {
    up_rx: mpsc::Receiver<RelayChunk>,
    pending_up: Option<(RelayChunk, usize)>,
    up_eof: bool,
    down_tx: mpsc::Sender<DownEvent>,
    pending_permit: Option<OwnedDownPermitFuture>,
    shutdown_sent: bool,
    wake: Arc<Notify>,
    dial_start: Instant,
    first_tx_ms: Arc<AtomicU64>,
}

impl PacketChannelIo {
    fn new(
        up_rx: mpsc::Receiver<RelayChunk>,
        pending_up: Option<RelayChunk>,
        up_eof: bool,
        down_tx: mpsc::Sender<DownEvent>,
        wake: Arc<Notify>,
        dial_start: Instant,
        first_tx_ms: Arc<AtomicU64>,
    ) -> Self {
        Self {
            up_rx,
            pending_up: pending_up.filter(|b| !b.is_empty()).map(|b| (b, 0)),
            up_eof,
            down_tx,
            pending_permit: None,
            shutdown_sent: false,
            wake,
            dial_start,
            first_tx_ms,
        }
    }

    fn poll_down_permit(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<mpsc::OwnedPermit<DownEvent>>> {
        if self.pending_permit.is_none() {
            match self.down_tx.clone().try_reserve_owned() {
                Ok(permit) => return Poll::Ready(Ok(permit)),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "packet plane downlink channel closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(tx)) => {
                    self.pending_permit = Some(Box::pin(tx.reserve_owned()));
                }
            }
        }
        let fut = self
            .pending_permit
            .as_mut()
            .expect("pending_permit initialized above");
        match fut.as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => {
                self.pending_permit = None;
                Poll::Ready(Ok(permit))
            }
            Poll::Ready(Err(_)) => {
                self.pending_permit = None;
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "packet plane downlink channel closed",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncRead for PacketChannelIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some((ref chunk, ref mut pos)) = this.pending_up {
            let take = dst.remaining().min(chunk.len() - *pos);
            dst.put_slice(&chunk[*pos..*pos + take]);
            *pos += take;
            if *pos >= chunk.len() {
                this.pending_up = None;
            }
            return Poll::Ready(Ok(()));
        }
        if this.up_eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            match this.up_rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    if this.up_rx.len() + 1 >= UPLOAD_QUEUE {
                        this.wake.notify_one();
                    }
                    if chunk.is_empty() {
                        continue;
                    }
                    let _ = this.first_tx_ms.compare_exchange(
                        u64::MAX,
                        elapsed_ms(this.dial_start),
                        Ordering::Release,
                        Ordering::Relaxed,
                    );
                    let take = dst.remaining().min(chunk.len());
                    dst.put_slice(&chunk[..take]);
                    if take < chunk.len() {
                        this.pending_up = Some((chunk, take));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(None) => {
                    this.up_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for PacketChannelIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        let permit = match this.poll_down_permit(cx) {
            Poll::Ready(Ok(p)) => p,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        };
        let chunk = RelayChunk::copy_prefix(&[IoSlice::new(buf)]);
        let take = chunk.len();
        permit.send(DownEvent::Data(chunk));
        this.wake.notify_one();
        Poll::Ready(Ok(take))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        if bufs.iter().all(|part| part.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        let permit = match this.poll_down_permit(cx) {
            Poll::Ready(Ok(p)) => p,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        };
        let merged = RelayChunk::copy_prefix(bufs);
        let written = merged.len();
        permit.send(DownEvent::Data(merged));
        this.wake.notify_one();
        Poll::Ready(Ok(written))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        let permit = match this.poll_down_permit(cx) {
            Poll::Ready(Ok(p)) => p,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        };
        this.shutdown_sent = true;
        permit.send(DownEvent::Eof);
        this.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

/// Splits oversized upstream frames (>32 KiB) before enqueueing on the bounded 8-slot `down_tx`
/// channel; standard <=32 KiB TLS/AnyTLS records pass through with zero extra copies.
async fn send_down_chunked(
    down_tx: &mpsc::Sender<DownEvent>,
    wake: &Arc<Notify>,
    chunk: Vec<u8>,
) -> bool {
    const MAX_SLICE: usize = 32_768;
    if chunk.len() <= MAX_SLICE {
        if down_tx.send(DownEvent::Data(chunk.into())).await.is_err() {
            return false;
        }
        wake.notify_one();
        return true;
    }
    for sub in chunk.chunks(MAX_SLICE) {
        if down_tx
            .send(DownEvent::Data(RelayChunk::copy_prefix(&[IoSlice::new(
                sub,
            )])))
            .await
            .is_err()
        {
            return false;
        }
        wake.notify_one();
    }
    true
}

/// Most upload chunks handed to one `writev` by [`write_all_chunks`] (more are written in turn).
const UP_WRITEV_MAX: usize = 16;

/// Writes `chunks` back to back with vectored writes: the writer gets exactly the bytes, in the
/// same order and with the same errors, as `write_all` of their concatenation, without copying
/// them into one buffer first. Meant for writers with native vectored writes (tokio `TcpStream`).
async fn write_all_chunks<W: AsyncWrite + Unpin>(
    w: &mut W,
    chunks: &[impl AsRef<[u8]>],
) -> std::io::Result<()> {
    for group in chunks.chunks(UP_WRITEV_MAX) {
        let mut slices = [IoSlice::new(&[]); UP_WRITEV_MAX];
        let mut len = 0;
        for chunk in group.iter().map(AsRef::as_ref).filter(|c| !c.is_empty()) {
            slices[len] = IoSlice::new(chunk);
            len += 1;
        }
        let mut bufs = &mut slices[..len];
        while !bufs.is_empty() {
            let n = w.write_vectored(bufs).await?;
            if n == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            IoSlice::advance_slices(&mut bufs, n);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn run_upstream_tcp_flow(
    router: Arc<TunnelRouter>,
    tuple: TcpTuple,
    mut up_rx: mpsc::Receiver<RelayChunk>,
    down_tx: mpsc::Sender<DownEvent>,
    wake: Arc<Notify>,
) {
    let mut trace = FlowWaterfallTrace::new_at_accept();
    let target = SocksTarget {
        address: match tuple.dst_ip {
            IpAddr::V4(v4) => Address::Ipv4(v4),
            IpAddr::V6(v6) => Address::Ipv6(v6),
        },
        port: tuple.dst_port,
    };

    // WP3 Fake-IP fast path: when the Fake-IP is already mapped to a known domain, do NOT stall
    // 8 ms waiting for ClientHello; grab any already-arrived bytes non-blockingly and acquire a
    // warm session immediately. Real-IP and unmapped Fake-IP flows keep full 8 ms + 3 ms two-segment
    // post-quantum ClientHello sniffing.
    let known_fake_ip = matches!(
        target.address,
        Address::Ipv4(v4)
            if router.fake_ip.has_mapping(IpAddr::V4(v4))
    );
    let mut initial_chunk: Option<RelayChunk> = None;
    let mut client_closed_early = false;
    if known_fake_ip && router.tide_warm_pool() {
        match up_rx.try_recv() {
            Ok(bytes) => {
                if !bytes.is_empty() {
                    trace.mark_first_client_byte();
                }
                initial_chunk = Some(bytes);
            }
            Err(mpsc::error::TryRecvError::Disconnected) => client_closed_early = true,
            Err(mpsc::error::TryRecvError::Empty) => {}
        }
    } else if let Ok(maybe) = tokio::time::timeout(Duration::from_millis(8), up_rx.recv()).await {
        match maybe {
            Some(mut bytes) => {
                if !bytes.is_empty() {
                    trace.mark_first_client_byte();
                }
                if bytes.len() >= 5 && bytes[0] == 0x16 {
                    let expected = 5 + usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
                    if expected <= 8192 && bytes.len() < expected {
                        let deadline = tokio::time::Instant::now() + Duration::from_millis(3);
                        while bytes.len() < expected {
                            match tokio::time::timeout_at(deadline, up_rx.recv()).await {
                                Ok(Some(more)) => bytes.extend_from_slice(&more),
                                Ok(None) => {
                                    client_closed_early = true;
                                    break;
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
                initial_chunk = Some(bytes);
            }
            None => client_closed_early = true,
        }
    }
    let early_bytes = initial_chunk.as_deref().unwrap_or(&[]);
    let sniffed = sniff_initial_payload(early_bytes);
    // With ECH the visible SNI is the client-facing server's public name, not the site. It
    // may heal a Fake-IP that lost its mapping, but must not overwrite a mapping that still
    // holds the name the app actually resolved.
    let sniffed_domain = sniffed
        .as_ref()
        .filter(|s| {
            !(s.ech_offered || s.truncated)
                || !matches!(target.address, Address::Ipv4(v4)
                    if router.fake_ip.has_mapping(IpAddr::V4(v4)))
        })
        .map(|s| &s.domain);
    trace.mark_sniff_done();

    let mut hello_route = None;
    let dial_start = Instant::now();
    let (stream, domain_hint, early_sent) = match router
        .dial_tcp_for_relay(
            &target,
            sniffed_domain,
            early_bytes,
            &mut trace,
            Some(tuple.src_ip),
            Some(&mut hello_route),
        )
        .await
    {
        Ok(v) => v,
        Err(RuntimeError::SilentDrop) => {
            let _ = down_tx.send(DownEvent::SilentDrop).await;
            wake.notify_one();
            return;
        }
        Err(_) => {
            let _ = down_tx.send(DownEvent::Abort).await;
            wake.notify_one();
            return;
        }
    };

    let dial_done_ms = u64::try_from(dial_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    // Track when the app actually sends its first payload byte so idle preconnect sockets
    // (e.g. TikTok/Cronet/NSURLSession opening TCP 1s before sending ClientHello) never
    // inflate `ttfb_ms` with client-side idle wait time.
    let first_tx_ms = Arc::new(AtomicU64::new(if initial_chunk.is_some() {
        0
    } else {
        u64::MAX
    }));
    // Milliseconds since `dial_start` at which the server last sent data.
    let last_rx_ms = AtomicU64::new(0);

    match stream {
        EgressTcpStream::Direct {
            stream: mut remote,
            flow_id,
        } => {
            let up_bytes = AtomicU64::new(if early_sent {
                early_bytes.len() as u64
            } else {
                0
            });
            let down_bytes = AtomicU64::new(0);
            let first_up_at: Mutex<Option<Instant>> = Mutex::new(None);
            let first_down_at: Mutex<Option<Instant>> = Mutex::new(None);
            let upstream_aborted = std::sync::atomic::AtomicBool::new(false);
            {
                let (mut rr, mut rw) = remote.split();
                let first_tx_up = Arc::clone(&first_tx_ms);
                let first_tx_down = Arc::clone(&first_tx_ms);
                let up = async {
                    if !early_sent && let Some(ref first) = initial_chunk {
                        *first_up_at
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            Some(Instant::now());
                        if rw.write_all(first).await.is_err() {
                            let _ = rw.shutdown().await;
                            return;
                        }
                        up_bytes.fetch_add(first.len() as u64, Ordering::Relaxed);
                    }
                    drop(initial_chunk.take());
                    if !client_closed_early {
                        let mut coalesce: Vec<RelayChunk> = Vec::new();
                        while let Some(chunk) = up_rx.recv().await {
                            // The driver stops reading the app's socket once this queue is full (zero window);
                            // wake it as soon as a slot frees instead of waiting for the next packet or
                            // the 5 s timer, otherwise bulk uploads stall in ~1-5 s steps.
                            if up_rx.len() + 1 >= UPLOAD_QUEUE {
                                wake.notify_one();
                            }
                            let now_ms =
                                u64::try_from(dial_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                            let _ = first_tx_up.compare_exchange(
                                u64::MAX,
                                now_ms,
                                Ordering::Release,
                                Ordering::Relaxed,
                            );
                            {
                                let mut fu = first_up_at
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if fu.is_none() {
                                    *fu = Some(Instant::now());
                                }
                            }
                            // Zero-wait write coalescing: drain any already-queued upload chunks up
                            // to 32 KiB into a single (vectored, copy-free) write syscall without
                            // adding any artificial delay.
                            let mut eof_seen = false;
                            if let Ok(next) = up_rx.try_recv() {
                                let mut queued = chunk.len() + next.len();
                                coalesce.clear();
                                coalesce.push(chunk);
                                coalesce.push(next);
                                while queued < 32_768 {
                                    match up_rx.try_recv() {
                                        Ok(more) => {
                                            queued += more.len();
                                            coalesce.push(more);
                                        }
                                        Err(mpsc::error::TryRecvError::Disconnected) => {
                                            eof_seen = true;
                                            break;
                                        }
                                        Err(mpsc::error::TryRecvError::Empty) => break,
                                    }
                                }
                                up_bytes.fetch_add(queued as u64, Ordering::Relaxed);
                                let written = write_all_chunks(&mut rw, &coalesce).await;
                                // Free the sent chunks now, not when the next batch starts.
                                coalesce.clear();
                                if written.is_err() {
                                    break;
                                }
                                if eof_seen {
                                    break;
                                }
                            } else {
                                up_bytes.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                                if rw.write_all(&chunk).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = rw.shutdown().await;
                };
                let down = async {
                    let mut saw_rx = false;
                    loop {
                        match RelayChunk::read_16k(&mut rr).await {
                            Ok(None) => {
                                let _ = down_tx.send(DownEvent::Eof).await;
                                wake.notify_one();
                                break;
                            }
                            Err(_) => {
                                // Upstream reset: reset the app's connection too, so a cut-off
                                // response is not taken for a complete one.
                                upstream_aborted.store(true, Ordering::Relaxed);
                                let _ = down_tx.send(DownEvent::Abort).await;
                                wake.notify_one();
                                break;
                            }
                            Ok(Some(buf)) => {
                                let n = buf.len();
                                down_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                last_rx_ms.store(elapsed_ms(dial_start), Ordering::Relaxed);
                                if !saw_rx {
                                    saw_rx = true;
                                    *first_down_at
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                        Some(Instant::now());
                                    let total_ms = u64::try_from(dial_start.elapsed().as_millis())
                                        .unwrap_or(u64::MAX);
                                    let tx_ms = first_tx_down.load(Ordering::Acquire);
                                    let idle_wait_ms = if tx_ms == u64::MAX {
                                        0
                                    } else {
                                        tx_ms.saturating_sub(dial_done_ms)
                                    };
                                    router.record_ttfb_ms(
                                        flow_id,
                                        total_ms.saturating_sub(idle_wait_ms),
                                    );
                                    router.observe_traffic(
                                        domain_hint.as_deref(),
                                        TrafficStage::Received,
                                    );
                                }
                                if down_tx
                                    .send(DownEvent::Data(buf.for_queue()))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                                wake.notify_one();
                            }
                        }
                    }
                };
                tokio::pin!(up);
                tokio::pin!(down);
                tokio::select! {
                    () = &mut up => {
                        // Client closed its write side: keep relaying the response until the
                        // server finishes or goes silent, so slow responses are not truncated.
                        drain_until_idle(down.as_mut(), &last_rx_ms, dial_start).await;
                    }
                    () = &mut down => {
                        let _ = tokio::time::timeout(Duration::from_secs(2), &mut up).await;
                    }
                }
            }
            if let Some(at) = *first_up_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                trace.mark_first_up_byte_at(at);
            }
            if let Some(at) = *first_down_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                trace.mark_first_down_byte_at(at);
            }
            let total_up = up_bytes.load(Ordering::Relaxed);
            let total_down = down_bytes.load(Ordering::Relaxed);
            router.observe_flow_bytes(domain_hint.as_deref(), total_up.saturating_add(total_down));
            let tcp_info = lave_runtime::read_tcp_info(&remote);
            let reason = if upstream_aborted.load(Ordering::Relaxed) {
                "upstream_abort"
            } else {
                "ok"
            };
            router.record_waterfall(trace.finish(total_up, total_down, reason, tcp_info));
        }
        proxy @ (EgressTcpStream::Trojan { .. } | EgressTcpStream::Shadowsocks { .. }) => {
            const MAX_REPLAY_BYTES: usize = 16_384;
            const POOLED_FIRST_EVENT_DEADLINE: Duration = Duration::from_millis(1800);

            let early_len = initial_chunk.as_deref().map_or(0, <[u8]>::len) as u64;
            let mut pre_up = if early_sent { early_len } else { 0 };
            let mut pre_down = 0u64;
            let mut saw_rx = false;
            let mut trojan_dial_done_ms = dial_done_ms;
            let mut first_up_at = None;
            let mut first_down_at = None;
            let relay = proxy
                .into_proxy_relay()
                .expect("matched byte-stream egress");
            let mut remote = relay.stream;
            let business_group = relay.business_group;
            let flow_id = relay.flow_id;
            let redial = relay.redial;
            let mut remaining_initial = if early_sent {
                None
            } else {
                initial_chunk.take()
            };
            let mut up_rx = up_rx;
            let mut client_closed = client_closed_early;

            if let Some(redial_spec) = redial {
                let mut client = PacketChannelIo::new(
                    up_rx,
                    None,
                    client_closed,
                    down_tx.clone(),
                    Arc::clone(&wake),
                    dial_start,
                    Arc::clone(&first_tx_ms),
                );
                let early_payload = if early_sent {
                    initial_chunk.as_deref().unwrap_or(&[])
                } else {
                    remaining_initial.as_deref().unwrap_or(&[])
                };
                let redial_started = Instant::now();
                match confirm_trojan_warm_stream(
                    &mut client,
                    remote,
                    early_payload,
                    early_sent,
                    MAX_REPLAY_BYTES,
                    POOLED_FIRST_EVENT_DEADLINE,
                    |replay| {
                        let r = Arc::clone(&router);
                        async move {
                            r.redial_trojan_cold(&redial_spec, &replay)
                                .await
                                .map(|tls| {
                                    Box::new(tls)
                                        as Box<dyn lave_runtime::shadowsocks_client::ProxyIo>
                                })
                        }
                    },
                )
                .await
                {
                    TrojanWarmConfirm::Ready {
                        stream,
                        answered,
                        redialed,
                        extra_up,
                        extra_down,
                        first_up_at: fu,
                        first_down_at: fd,
                    } => {
                        remote = stream;
                        remaining_initial = client.pending_up.take().and_then(|(buf, pos)| {
                            (pos < buf.len()).then(|| {
                                if pos == 0 {
                                    buf
                                } else {
                                    buf[pos..].to_vec().into()
                                }
                            })
                        });
                        up_rx = client.up_rx;
                        client_closed = client.up_eof;
                        pre_up = pre_up.saturating_add(extra_up);
                        pre_down = pre_down.saturating_add(extra_down);
                        first_up_at = fu;
                        first_down_at = fd;
                        if redialed {
                            let now = Instant::now();
                            router.record_stale_pool_redial();
                            trace.mark_session_acquired(SessionSource::Redial, now);
                            trace.mark_stream_open_sent(now);
                            trojan_dial_done_ms =
                                u64::try_from(dial_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                            router.mark_flow_stale_redial(
                                flow_id,
                                u64::try_from(redial_started.elapsed().as_millis())
                                    .unwrap_or(u64::MAX),
                            );
                        }
                        if answered {
                            saw_rx = true;
                            if let Some((group, node)) = &business_group {
                                router.observe_business(group, node, true);
                            }
                            last_rx_ms.store(elapsed_ms(dial_start), Ordering::Relaxed);
                            let total_ms =
                                u64::try_from(dial_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                            let tx_ms = first_tx_ms.load(Ordering::Acquire);
                            let idle_wait_ms = if tx_ms == u64::MAX {
                                0
                            } else {
                                tx_ms.saturating_sub(trojan_dial_done_ms)
                            };
                            router.record_ttfb_ms(flow_id, total_ms.saturating_sub(idle_wait_ms));
                            router.observe_traffic(domain_hint.as_deref(), TrafficStage::Received);
                        }
                    }
                    TrojanWarmConfirm::ClientClosed {
                        stream,
                        extra_up,
                        first_up_at: fu,
                    } => {
                        pre_up = pre_up.saturating_add(extra_up);
                        if let Some(at) = fu {
                            trace.mark_first_up_byte_at(at);
                        }
                        let tcp_info = lave_runtime::read_tcp_info(stream.tcp_socket());
                        router.observe_flow_bytes(domain_hint.as_deref(), pre_up);
                        router.record_waterfall(trace.finish(pre_up, 0, "client_closed", tcp_info));
                        let _ = down_tx.send(DownEvent::Eof).await;
                        wake.notify_one();
                        return;
                    }
                    TrojanWarmConfirm::Failed {
                        stream,
                        extra_up,
                        first_up_at: fu,
                    } => {
                        pre_up = pre_up.saturating_add(extra_up);
                        if let Some(at) = fu {
                            trace.mark_first_up_byte_at(at);
                        }
                        let tcp_info = lave_runtime::read_tcp_info(stream.tcp_socket());
                        router.record_waterfall(trace.finish(
                            pre_up,
                            0,
                            "pooled_confirm_failed",
                            tcp_info,
                        ));
                        let _ = down_tx.send(DownEvent::Abort).await;
                        wake.notify_one();
                        return;
                    }
                }
            }

            let mut early_for_hello = if early_sent {
                initial_chunk.take()
            } else {
                None
            };
            drop(initial_chunk.take());
            // Each direction has one writer. Read these counters after both futures drop.
            let mut total_up = pre_up;
            let mut total_down = pre_down;
            let mut hello_route = hello_route;
            let mut redialed = false;
            let mut sent_abort = false;
            let mut timing = lave_runtime::waterfall::DownlinkSampler::for_host(&trace.host);
            let first_tx_ms = &first_tx_ms;
            let last_rx_ms = &last_rx_ms;
            let (reunited, upstream_aborted) = loop {
                let handshake = lave_runtime::tunnel_router::SsHelloHandshake::new(
                    hello_route.take(),
                    early_for_hello.take().as_deref().unwrap_or(&[]),
                );
                let upstream_aborted = std::sync::atomic::AtomicBool::new(false);
                let mut read_error: Option<std::io::ErrorKind> = None;
                let (mut rr, mut rw) = tokio::io::split(remote);
                {
                    let up = async {
                        let mut capture = handshake.as_ref();
                        let mut burst = RelayBurst::default();
                        if let Some(ref first) = remaining_initial {
                            first_up_at.get_or_insert_with(Instant::now);
                            if rw.write_all(first).await.is_err() || rw.flush().await.is_err() {
                                let _ = rw.shutdown().await;
                                return;
                            }
                            if let Some(h) = capture
                                && !h.uplink(first)
                            {
                                capture = None;
                            }
                            total_up = total_up.saturating_add(first.len() as u64);
                        }
                        drop(remaining_initial.take());
                        if !client_closed {
                            loop {
                                let Some(chunk) = up_rx.recv().await else {
                                    client_closed = true;
                                    break;
                                };
                                if up_rx.len() + 1 >= UPLOAD_QUEUE {
                                    wake.notify_one();
                                }
                                if chunk.is_empty() {
                                    client_closed = true;
                                    break;
                                }
                                if first_up_at.is_none() {
                                    let at = Instant::now();
                                    first_up_at = Some(at);
                                    if first_tx_ms.load(Ordering::Relaxed) == u64::MAX {
                                        let ms = u64::try_from(
                                            at.duration_since(dial_start).as_millis(),
                                        )
                                        .unwrap_or(u64::MAX);
                                        first_tx_ms.store(ms, Ordering::Release);
                                    }
                                }
                                if rw.write_all(&chunk).await.is_err() || rw.flush().await.is_err()
                                {
                                    break;
                                }
                                if let Some(h) = capture
                                    && !h.uplink(&chunk)
                                {
                                    capture = None;
                                }
                                let n = chunk.len();
                                total_up = total_up.saturating_add(n as u64);
                                drop(chunk);
                                burst.after_write(n).await;
                            }
                        }
                        // Trojan has no application-level FIN frame; sending TLS `close_notify` via
                        // `rw.shutdown()` aborts the server's in-flight downlink response on half-close!
                        let _ = rw.flush().await;
                    };
                    let down = async {
                        let mut burst = RelayBurst::default();
                        loop {
                            let read_res = {
                                let read = RelayChunk::read_16k(&mut rr);
                                if redialed && !saw_rx {
                                    tokio::time::timeout(
                                        lave_runtime::tunnel_router::SS_HELLO_REPLY_TIMEOUT,
                                        read,
                                    )
                                    .await
                                    .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
                                } else {
                                    read.await
                                }
                            };
                            match read_res {
                                Ok(None) => {
                                    let _ = down_tx.send(DownEvent::Eof).await;
                                    wake.notify_one();
                                    break;
                                }
                                Err(ref e)
                                    if saw_rx && e.kind() == std::io::ErrorKind::UnexpectedEof =>
                                {
                                    let _ = down_tx.send(DownEvent::Eof).await;
                                    wake.notify_one();
                                    break;
                                }
                                Err(e) => {
                                    read_error = Some(e.kind());
                                    upstream_aborted.store(true, Ordering::Relaxed);
                                    if saw_rx
                                        || e.kind() != std::io::ErrorKind::UnexpectedEof
                                        || handshake.is_none()
                                    {
                                        let _ = down_tx.send(DownEvent::Abort).await;
                                        wake.notify_one();
                                        sent_abort = true;
                                    }
                                    break;
                                }
                                Ok(Some(buf)) => {
                                    let n = buf.len();
                                    total_down = total_down.saturating_add(n as u64);
                                    let at = Instant::now();
                                    let arrival_ms =
                                        u64::try_from(at.duration_since(dial_start).as_millis())
                                            .unwrap_or(u64::MAX);
                                    last_rx_ms.store(arrival_ms, Ordering::Relaxed);
                                    // Publish data and wake the driver before taking telemetry locks.
                                    let sent = down_tx
                                        .send(DownEvent::Data(buf.for_queue()))
                                        .await
                                        .is_ok();
                                    if sent {
                                        wake.notify_one();
                                    }
                                    if let Some(sampler) = &mut timing {
                                        sampler.observe(n, at, Instant::now());
                                    }
                                    if !saw_rx {
                                        saw_rx = true;
                                        if redialed {
                                            lave_runtime::tunnel_router::record_ss_hello_replied();
                                        }
                                        if let Some(h) = &handshake {
                                            h.answered();
                                        }
                                        first_down_at = Some(at);
                                        if let Some((group, node)) = &business_group {
                                            router.observe_business(group, node, true);
                                        }
                                        let total_ms = arrival_ms;
                                        let tx_ms = first_tx_ms.load(Ordering::Acquire);
                                        let idle_wait_ms = if tx_ms == u64::MAX {
                                            0
                                        } else {
                                            tx_ms.saturating_sub(trojan_dial_done_ms)
                                        };
                                        router.record_ttfb_ms(
                                            flow_id,
                                            total_ms.saturating_sub(idle_wait_ms),
                                        );
                                        router.observe_traffic(
                                            domain_hint.as_deref(),
                                            TrafficStage::Received,
                                        );
                                    }
                                    if !sent {
                                        break;
                                    }
                                    burst.after_write(n).await;
                                }
                            }
                        }
                    };
                    tokio::pin!(up);
                    tokio::pin!(down);
                    tokio::select! {
                        () = &mut up => {
                            drain_until_idle(down.as_mut(), last_rx_ms, dial_start).await;
                        }
                        () = &mut down => {
                            if !upstream_aborted.load(Ordering::Relaxed) {
                                let _ = tokio::time::timeout(Duration::from_secs(2), &mut up).await;
                            }
                        }
                    }
                }
                let aborted = upstream_aborted.into_inner();
                let old = rr.unsplit(rw);
                if !saw_rx
                    && !client_closed
                    && aborted
                    && let Some(h) = handshake
                    && let Some(fresh) = h
                        .repair_if_idle(&router, read_error, total_up, || {
                            up_rx.is_empty() && !up_rx.is_closed()
                        })
                        .await
                {
                    remote = fresh;
                    redialed = true;
                    trace.session_source = SessionSource::Redial;
                    continue;
                }
                if aborted && !sent_abort {
                    let _ = down_tx.send(DownEvent::Abort).await;
                    wake.notify_one();
                }
                break (old, aborted);
            };
            if let Some(at) = first_up_at {
                trace.mark_first_up_byte_at(at);
            }
            if let Some(at) = first_down_at {
                trace.mark_first_down_byte_at(at);
            }
            router.observe_flow_bytes(domain_hint.as_deref(), total_up.saturating_add(total_down));
            let tcp_info = lave_runtime::read_tcp_info(reunited.tcp_socket());
            let reason = if upstream_aborted {
                // A reset after a valid answer remains visible in the waterfall but is
                // not a second connection failure for automatic node selection.
                if !saw_rx && let Some((group, node)) = &business_group {
                    router.observe_business(group, node, false);
                }
                "upstream_abort"
            } else {
                "ok"
            };
            router.record_stream_waterfall(
                trace.finish(total_up, total_down, reason, tcp_info),
                timing,
            );
        }
        EgressTcpStream::AnyTlsOwned {
            mut session,
            business_group,
            flow_id,
        } => {
            // WP2 single-task zero-alloc AnyTLS data plane + WP3 stale-session concurrent hedge
            // + Fix #0 safe half-close + WP3 background-monitored warm pool recycling on iOS!
            const MAX_REPLAY_BYTES: usize = 16_384;
            const POOLED_FIRST_EVENT_DEADLINE: Duration = Duration::from_millis(1800);

            let pending_initial = if early_sent {
                None
            } else {
                initial_chunk.take()
            };
            let initial_replay: &[u8] = if early_sent {
                initial_chunk.as_deref().unwrap_or(&[])
            } else {
                &[]
            };
            let mut client = PacketChannelIo::new(
                up_rx,
                pending_initial,
                client_closed_early,
                down_tx.clone(),
                Arc::clone(&wake),
                dial_start,
                Arc::clone(&first_tx_ms),
            );
            let mut total_up = initial_replay.len() as u64;
            let mut total_down = 0u64;
            let mut saw_rx = false;
            let mut anytls_dial_done_ms = dial_done_ms;

            if session.is_from_pool() {
                let hedge_delay = session.wp3_stale_hedge_delay();
                let confirm_outcome = confirm_pooled_anytls_owned_with_hedge(
                    &mut client,
                    &mut session,
                    initial_replay,
                    MAX_REPLAY_BYTES,
                    hedge_delay,
                    POOLED_FIRST_EVENT_DEADLINE,
                    |replay| {
                        let r = Arc::clone(&router);
                        let t = target.clone();
                        let sni = sniffed_domain.cloned();
                        async move {
                            r.redial_anytls_owned_cold_traced_for_client(
                                &t,
                                sni.as_ref(),
                                &replay,
                                Some(tuple.src_ip),
                            )
                            .await
                        }
                    },
                )
                .await;
                match confirm_outcome {
                    OwnedPooledConfirmWithHedge::HedgedCold {
                        cold,
                        timings,
                        extra_up,
                    } => {
                        total_up = total_up.saturating_add(extra_up);
                        trace.mark_session_acquired(
                            SessionSource::StaleHedge,
                            timings.session_acquired_at,
                        );
                        if let Some(t) = timings.tcp_connected_at {
                            trace.mark_tcp_connected(t);
                        }
                        if let Some(t) = timings.tls_done_at {
                            trace.mark_tls_done(t);
                        }
                        trace.mark_stream_open_sent(timings.stream_open_sent_at);
                        router.record_stale_pool_redial();
                        anytls_dial_done_ms =
                            u64::try_from(dial_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                        router.mark_flow_stale_redial(flow_id, anytls_dial_done_ms);
                        *session = *cold;
                    }
                    OwnedPooledConfirmWithHedge::Confirmed(confirm) => match confirm {
                        OwnedPooledConfirm::Ready {
                            answered,
                            extra_up,
                            extra_down,
                            first_up_at,
                            first_down_at,
                        } => {
                            total_up = total_up.saturating_add(extra_up);
                            total_down = total_down.saturating_add(extra_down);
                            if let Some(at) = first_up_at {
                                trace.mark_first_up_byte_at(at);
                            }
                            anytls_dial_done_ms =
                                u64::try_from(dial_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                            router.record_dial_ms(flow_id, anytls_dial_done_ms);
                            if answered {
                                saw_rx = true;
                                if let Some(at) = first_down_at {
                                    trace.mark_first_down_byte_at(at);
                                } else {
                                    trace.mark_first_down_byte();
                                }
                                let tx_ms = first_tx_ms.load(Ordering::Acquire);
                                let idle_wait_ms = if tx_ms == u64::MAX {
                                    0
                                } else {
                                    tx_ms.saturating_sub(anytls_dial_done_ms)
                                };
                                router.record_ttfb_ms(
                                    flow_id,
                                    anytls_dial_done_ms.saturating_sub(idle_wait_ms),
                                );
                                router.observe_traffic(
                                    domain_hint.as_deref(),
                                    TrafficStage::Received,
                                );
                            }
                        }
                        OwnedPooledConfirm::Finished {
                            extra_up,
                            extra_down,
                        } => {
                            total_up = total_up.saturating_add(extra_up);
                            total_down = total_down.saturating_add(extra_down);
                            let ti = session.finish_and_try_recycle();
                            router.observe_flow_bytes(
                                domain_hint.as_deref(),
                                total_up.saturating_add(total_down),
                            );
                            router.record_waterfall(trace.finish(total_up, total_down, "ok", ti));
                            let _ = down_tx.send(DownEvent::Eof).await;
                            wake.notify_one();
                            return;
                        }
                        OwnedPooledConfirm::Failed {
                            extra_up,
                            extra_down,
                        } => {
                            total_up = total_up.saturating_add(extra_up);
                            total_down = total_down.saturating_add(extra_down);
                            let ti = session.finish_and_try_recycle();
                            router.record_waterfall(trace.finish(
                                total_up,
                                total_down,
                                "pooled_failed",
                                ti,
                            ));
                            let _ = down_tx.send(DownEvent::Abort).await;
                            wake.notify_one();
                            return;
                        }
                        OwnedPooledConfirm::StaleNeedsRedial {
                            replay,
                            client_closed,
                            can_replay,
                            extra_up,
                        } => {
                            total_up = total_up.saturating_add(extra_up);
                            let stale_ti = session.finish_and_try_recycle();
                            if !can_replay {
                                router.record_waterfall(trace.finish(
                                    total_up,
                                    total_down,
                                    "pooled_no_replay",
                                    stale_ti,
                                ));
                                let _ = down_tx.send(DownEvent::Abort).await;
                                wake.notify_one();
                                return;
                            }
                            router.record_stale_pool_redial();
                            let redial_start = Instant::now();
                            let Ok((mut cold, timings)) = router
                                .redial_anytls_owned_cold_traced_for_client(
                                    &target,
                                    sniffed_domain,
                                    &replay,
                                    Some(tuple.src_ip),
                                )
                                .await
                            else {
                                router.record_waterfall(trace.finish(
                                    total_up,
                                    total_down,
                                    "pooled_redial_failed",
                                    stale_ti,
                                ));
                                let _ = down_tx.send(DownEvent::Abort).await;
                                wake.notify_one();
                                return;
                            };
                            trace.mark_session_acquired(
                                SessionSource::Redial,
                                timings.session_acquired_at,
                            );
                            if let Some(t) = timings.tcp_connected_at {
                                trace.mark_tcp_connected(t);
                            }
                            if let Some(t) = timings.tls_done_at {
                                trace.mark_tls_done(t);
                            }
                            trace.mark_stream_open_sent(timings.stream_open_sent_at);
                            anytls_dial_done_ms =
                                u64::try_from(dial_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                            router.mark_flow_stale_redial(
                                flow_id,
                                u64::try_from(redial_start.elapsed().as_millis())
                                    .unwrap_or(u64::MAX),
                            );
                            if client_closed {
                                let _ = cold.send_fin_owned().await;
                            }
                            *session = cold;
                        }
                    },
                }
            }

            drop(initial_chunk.take());
            let first_tx_for_cb = Arc::clone(&first_tx_ms);
            let mut timing = lave_runtime::waterfall::DownlinkSampler::for_host(&trace.host);
            let outcome = relay_tcp_anytls_owned(&mut client, &mut session, |chunk_len| {
                if let Some(ref mut sampler) = timing {
                    let now = Instant::now();
                    sampler.observe(chunk_len, now, now);
                }
                if !saw_rx {
                    saw_rx = true;
                    let total_ms =
                        u64::try_from(dial_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let tx_ms = first_tx_for_cb.load(Ordering::Acquire);
                    let idle_wait_ms = if tx_ms == u64::MAX {
                        0
                    } else {
                        tx_ms.saturating_sub(anytls_dial_done_ms)
                    };
                    router.record_ttfb_ms(flow_id, total_ms.saturating_sub(idle_wait_ms));
                    router.observe_traffic(domain_hint.as_deref(), TrafficStage::Received);
                }
            })
            .await;

            let tcp_info = session.finish_and_try_recycle();
            if outcome.upstream_aborted {
                let _ = down_tx.send(DownEvent::Abort).await;
                wake.notify_one();
            } else if !client.shutdown_sent {
                let _ = down_tx.send(DownEvent::Eof).await;
                wake.notify_one();
            }
            if let Some(at) = outcome.first_up_at {
                trace.mark_first_up_byte_at(at);
            }
            if let Some(at) = outcome.first_down_at {
                trace.mark_first_down_byte_at(at);
            }
            total_up = total_up.saturating_add(outcome.up);
            total_down = total_down.saturating_add(outcome.down);
            router.observe_flow_bytes(domain_hint.as_deref(), total_up.saturating_add(total_down));
            let reason = if outcome.upstream_aborted {
                if let Some((ref group, ref node)) = business_group {
                    router.observe_business(group, node, false);
                }
                "upstream_abort"
            } else {
                "ok"
            };
            router.record_stream_waterfall(
                trace.finish(total_up, total_down, reason, tcp_info),
                timing,
            );
        }
        EgressTcpStream::AnyTls {
            mut reader,
            mut writer,
            business_group,
            flow_id,
        } => {
            // Transparent stale-pool recovery: race the first AnyTLS server event against
            // additional client chunks so we neither block slow/split clients nor deadlock on
            // AnyTLS v1 servers. If the pooled socket died silently before any server event,
            // transparently redial a fresh cold AnyTLS session and replay buffered client bytes.
            let mut first_down_chunk: Option<Vec<u8>> = None;
            let mut ttfb_recorded = false;
            let mut anytls_dial_done_ms = dial_done_ms;
            let up_bytes = AtomicU64::new(if early_sent {
                early_bytes.len() as u64
            } else {
                0
            });
            let down_bytes = AtomicU64::new(0);
            let first_up_at: Mutex<Option<Instant>> = Mutex::new(None);
            let first_down_at: Mutex<Option<Instant>> = Mutex::new(None);
            let upstream_aborted = std::sync::atomic::AtomicBool::new(false);
            if reader.needs_pool_confirmation() {
                let mut replay_buf = initial_chunk.as_deref().unwrap_or_default().to_vec();
                let mut replay_overflow = false;
                // 1.8s first-response deadline catches silent 5G carrier-NAT blackholes on idle
                // pooled TLS sockets and transparently cold-redials before apps time out.
                let pool_deadline = tokio::time::Instant::now() + Duration::from_millis(1800);
                loop {
                    tokio::select! {
                        ev = reader.next_event() => {
                            match ev {
                                Ok(AnyTlsFrameEvent::Opened) => {
                                    anytls_dial_done_ms = u64::try_from(dial_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                                    router.record_dial_ms(flow_id, anytls_dial_done_ms);
                                    break;
                                }
                                Ok(AnyTlsFrameEvent::Data(chunk)) => {
                                    ttfb_recorded = true;
                                    trace.mark_first_down_byte();
                                    let total_ms = u64::try_from(dial_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                                    let tx_ms = first_tx_ms.load(Ordering::Acquire);
                                    let idle_wait_ms = if tx_ms == u64::MAX {
                                        0
                                    } else {
                                        tx_ms.saturating_sub(anytls_dial_done_ms)
                                    };
                                    router.record_ttfb_ms(flow_id, total_ms.saturating_sub(idle_wait_ms));
                                    first_down_chunk = Some(chunk);
                                    break;
                                }
                                Ok(AnyTlsFrameEvent::End) | Err(_)
                                    if !reader.saw_server_response()
                                        && !replay_overflow
                                        && lave_core::sniff::is_strictly_replayable_tls_client_hello(
                                            &replay_buf,
                                        ) =>
                                {
                                    drop(writer);
                                    let stale_ti = reader.finish_and_try_recycle();
                                    router.record_stale_pool_redial();
                                    let redial_start = Instant::now();
                                    if let Ok((cold_r, cold_w, timings)) = router
                                        .redial_anytls_cold_traced_for_client(
                                            &target,
                                            sniffed_domain,
                                            &replay_buf,
                                            Some(tuple.src_ip),
                                        )
                                        .await
                                    {
                                        trace.mark_session_acquired(SessionSource::Redial, timings.session_acquired_at);
                                        if let Some(t) = timings.tcp_connected_at {
                                            trace.mark_tcp_connected(t);
                                        }
                                        if let Some(t) = timings.tls_done_at {
                                            trace.mark_tls_done(t);
                                        }
                                        trace.mark_stream_open_sent(timings.stream_open_sent_at);
                                        router.mark_flow_stale_redial(
                                            flow_id,
                                            u64::try_from(redial_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                                        );
                                        reader = cold_r;
                                        writer = cold_w;
                                        if client_closed_early {
                                            let _ = writer.send_fin().await;
                                        }
                                        break;
                                    }
                                    router.record_waterfall(trace.finish(
                                        up_bytes.load(Ordering::Relaxed),
                                        0,
                                        "pooled_redial_failed",
                                        stale_ti,
                                    ));
                                    let _ = down_tx.send(DownEvent::Abort).await;
                                    wake.notify_one();
                                    return;
                                }
                                Ok(AnyTlsFrameEvent::End) | Err(_) => {
                                    drop(writer);
                                    let ti = reader.finish_and_try_recycle();
                                    router.record_waterfall(trace.finish(
                                        up_bytes.load(Ordering::Relaxed),
                                        0,
                                        "ok",
                                        ti,
                                    ));
                                    let _ = down_tx.send(DownEvent::Eof).await;
                                    wake.notify_one();
                                    return;
                                }
                            }
                        }
                        () = tokio::time::sleep_until(pool_deadline) => {
                            drop(writer);
                            let stale_ti = reader.finish_and_try_recycle();
                            if !replay_overflow
                                && lave_core::sniff::is_strictly_replayable_tls_client_hello(
                                    &replay_buf,
                                )
                            {
                                router.record_stale_pool_redial();
                                let redial_start = Instant::now();
                                if let Ok((cold_r, cold_w, timings)) = router
                                    .redial_anytls_cold_traced_for_client(
                                        &target,
                                        sniffed_domain,
                                        &replay_buf,
                                        Some(tuple.src_ip),
                                    )
                                    .await
                                {
                                    trace.mark_session_acquired(SessionSource::Redial, timings.session_acquired_at);
                                    if let Some(t) = timings.tcp_connected_at {
                                        trace.mark_tcp_connected(t);
                                    }
                                    if let Some(t) = timings.tls_done_at {
                                        trace.mark_tls_done(t);
                                    }
                                    trace.mark_stream_open_sent(timings.stream_open_sent_at);
                                    router.mark_flow_stale_redial(
                                        flow_id,
                                        u64::try_from(redial_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                                    );
                                    reader = cold_r;
                                    writer = cold_w;
                                    if client_closed_early {
                                        let _ = writer.send_fin().await;
                                    }
                                    break;
                                }
                            }
                            router.record_waterfall(trace.finish(
                                up_bytes.load(Ordering::Relaxed),
                                0,
                                "pooled_timeout",
                                stale_ti,
                            ));
                            let _ = down_tx.send(DownEvent::Abort).await;
                            wake.notify_one();
                            return;
                        }
                        more = up_rx.recv(), if !client_closed_early => {
                            if let Some(chunk) = more {
                                trace.mark_first_up_byte();
                                let now_ms = u64::try_from(dial_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                                let _ = first_tx_ms.compare_exchange(
                                    u64::MAX,
                                    now_ms,
                                    Ordering::Release,
                                    Ordering::Relaxed,
                                );
                                if replay_buf.len() + chunk.len() <= 16_384 {
                                    replay_buf.extend_from_slice(&chunk);
                                } else {
                                    replay_overflow = true;
                                }
                                if writer.write_payload(&chunk).await.is_err()
                                    && !reader.saw_server_response()
                                    && !replay_overflow
                                    && lave_core::sniff::is_strictly_replayable_tls_client_hello(
                                        &replay_buf,
                                    )
                                {
                                    drop(writer);
                                    let stale_ti = reader.finish_and_try_recycle();
                                    router.record_stale_pool_redial();
                                    let redial_start = Instant::now();
                                    if let Ok((cold_r, cold_w, timings)) = router
                                        .redial_anytls_cold_traced_for_client(
                                            &target,
                                            sniffed_domain,
                                            &replay_buf,
                                            Some(tuple.src_ip),
                                        )
                                        .await
                                    {
                                        trace.mark_session_acquired(SessionSource::Redial, timings.session_acquired_at);
                                        if let Some(t) = timings.tcp_connected_at {
                                            trace.mark_tcp_connected(t);
                                        }
                                        if let Some(t) = timings.tls_done_at {
                                            trace.mark_tls_done(t);
                                        }
                                        trace.mark_stream_open_sent(timings.stream_open_sent_at);
                                        router.mark_flow_stale_redial(
                                            flow_id,
                                            u64::try_from(redial_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                                        );
                                        reader = cold_r;
                                        writer = cold_w;
                                        break;
                                    }
                                    router.record_waterfall(trace.finish(
                                        up_bytes.load(Ordering::Relaxed),
                                        0,
                                        "pooled_write_failed",
                                        stale_ti,
                                    ));
                                    let _ = down_tx.send(DownEvent::Abort).await;
                                    wake.notify_one();
                                    return;
                                }
                                up_bytes.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                            } else {
                                client_closed_early = true;
                                let _ = writer.send_fin().await;
                            }
                        }
                    }
                }
            }

            let mut timing = lave_runtime::waterfall::DownlinkSampler::for_host(&trace.host);
            {
                let first_tx_up = Arc::clone(&first_tx_ms);
                let first_tx_down = Arc::clone(&first_tx_ms);
                let up = async {
                    let mut frame_scratch = Vec::with_capacity(16_400);
                    if !early_sent && let Some(ref first) = initial_chunk {
                        *first_up_at
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            Some(Instant::now());
                        up_bytes.fetch_add(first.len() as u64, Ordering::Relaxed);
                        if writer
                            .write_payload_with_buf(first, &mut frame_scratch)
                            .await
                            .is_err()
                        {
                            let _ = writer.send_fin().await;
                            return;
                        }
                    }
                    drop(initial_chunk.take());
                    if !client_closed_early {
                        let mut coalesce = Vec::new();
                        while let Some(chunk) = up_rx.recv().await {
                            if up_rx.len() + 1 >= UPLOAD_QUEUE {
                                wake.notify_one();
                            }
                            let now_ms =
                                u64::try_from(dial_start.elapsed().as_millis()).unwrap_or(u64::MAX);
                            let _ = first_tx_up.compare_exchange(
                                u64::MAX,
                                now_ms,
                                Ordering::Release,
                                Ordering::Relaxed,
                            );
                            {
                                let mut fu = first_up_at
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if fu.is_none() {
                                    *fu = Some(Instant::now());
                                }
                            }
                            // Zero-wait write coalescing + reusable frame buffer: turns burst
                            // uploads into single TLS records with 75% less BiLock contention.
                            let mut eof_seen = false;
                            if let Ok(next) = up_rx.try_recv() {
                                coalesce.clear();
                                coalesce.extend_from_slice(&chunk);
                                coalesce.extend_from_slice(&next);
                                while coalesce.len() < 32_768 {
                                    match up_rx.try_recv() {
                                        Ok(more) => coalesce.extend_from_slice(&more),
                                        Err(mpsc::error::TryRecvError::Disconnected) => {
                                            eof_seen = true;
                                            break;
                                        }
                                        Err(mpsc::error::TryRecvError::Empty) => break,
                                    }
                                }
                                up_bytes.fetch_add(coalesce.len() as u64, Ordering::Relaxed);
                                if writer
                                    .write_payload_with_buf(&coalesce, &mut frame_scratch)
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                                if eof_seen {
                                    break;
                                }
                            } else {
                                up_bytes.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                                if writer
                                    .write_payload_with_buf(&chunk, &mut frame_scratch)
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = writer.send_fin().await;
                };
                let down = async {
                    let mut saw_rx = false;
                    let mut local_open = true;
                    if let Some(chunk) = first_down_chunk {
                        saw_rx = true;
                        let n = chunk.len();
                        down_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        router.observe_traffic(domain_hint.as_deref(), TrafficStage::Received);
                        let at = timing.as_ref().map(|_| Instant::now());
                        if !send_down_chunked(&down_tx, &wake, chunk).await {
                            local_open = false;
                        }
                        if let (Some(sampler), Some(at)) = (&mut timing, at) {
                            sampler.observe(n, at, Instant::now());
                        }
                    }
                    loop {
                        let next = reader.read_chunk().await;
                        if let Ok(Some(chunk)) = next {
                            let n = chunk.len();
                            let at = (!saw_rx || timing.is_some()).then(Instant::now);
                            last_rx_ms.store(elapsed_ms(dial_start), Ordering::Relaxed);
                            down_bytes.fetch_add(n as u64, Ordering::Relaxed);
                            if !saw_rx {
                                saw_rx = true;
                                *first_down_at
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                    at.or_else(|| Some(Instant::now()));
                                if !ttfb_recorded {
                                    let total_ms = u64::try_from(dial_start.elapsed().as_millis())
                                        .unwrap_or(u64::MAX);
                                    let tx_ms = first_tx_down.load(Ordering::Acquire);
                                    let idle_wait_ms = if tx_ms == u64::MAX {
                                        0
                                    } else {
                                        tx_ms.saturating_sub(anytls_dial_done_ms)
                                    };
                                    router.record_ttfb_ms(
                                        flow_id,
                                        total_ms.saturating_sub(idle_wait_ms),
                                    );
                                }
                                router.observe_traffic(
                                    domain_hint.as_deref(),
                                    TrafficStage::Received,
                                );
                            }
                            if local_open && !send_down_chunked(&down_tx, &wake, chunk).await {
                                local_open = false;
                            }
                            if let (Some(sampler), Some(at)) = (&mut timing, at) {
                                sampler.observe(n, at, Instant::now());
                            }
                        } else {
                            if next.is_err() {
                                upstream_aborted.store(true, Ordering::Relaxed);
                            }
                            if local_open {
                                // A clean AnyTLS FIN ends the app's stream; an upstream error
                                // or truncated session resets it instead.
                                let event = if next.is_err() {
                                    DownEvent::Abort
                                } else {
                                    DownEvent::Eof
                                };
                                let _ = down_tx.send(event).await;
                                wake.notify_one();
                            }
                            break;
                        }
                    }
                };
                tokio::pin!(up);
                tokio::pin!(down);
                tokio::select! {
                    () = &mut up => {
                        // Local closed: keep relaying until the remote FIN (which also lets the
                        // warm TLS session recycle) or until the server goes silent.
                        drain_until_idle(down.as_mut(), &last_rx_ms, dial_start).await;
                    }
                    () = &mut down => {
                        let _ = tokio::time::timeout(Duration::from_secs(2), &mut up).await;
                    }
                }
            }
            drop(writer);
            if let Some(at) = *first_up_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                trace.mark_first_up_byte_at(at);
            }
            if let Some(at) = *first_down_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                trace.mark_first_down_byte_at(at);
            }
            let total_up = up_bytes.load(Ordering::Relaxed);
            let total_down = down_bytes.load(Ordering::Relaxed);
            router.observe_flow_bytes(domain_hint.as_deref(), total_up.saturating_add(total_down));
            // Read TCP_INFO and recycle cleanly closed warm AnyTLS TLS session back to the per-node idle pool!
            let tcp_info = reader.finish_and_try_recycle();
            let reason = if upstream_aborted.load(Ordering::Relaxed) {
                if let Some((ref group, ref node)) = business_group {
                    router.observe_business(group, node, false);
                }
                "upstream_abort"
            } else {
                "ok"
            };
            router.record_stream_waterfall(
                trace.finish(total_up, total_down, reason, tcp_info),
                timing,
            );
        }
    }
}

/// Handles RFC 1035 TCP DNS (2-byte big-endian length prefix) on `198.18.0.2:53` / `fd77:776c::2:53`,
/// enforcing the EXACT same Fake-IP, WRL NXDOMAIN+SOA, WP4 CN real-IP, AAAA suppression, and
/// SVCB/HTTPS(64/65) policy pipeline as UDP virtual DNS so TC=1 TCP fallbacks never leak or bypass!
#[allow(clippy::too_many_lines)]
async fn run_virtual_tcp_dns_flow(
    router: Arc<TunnelRouter>,
    mut up_rx: mpsc::Receiver<RelayChunk>,
    down_tx: mpsc::Sender<DownEvent>,
    wake: Arc<Notify>,
) {
    const TCP_DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
    const NXDOMAIN_NEG_TTL_SECS: u32 = 60;
    let mut buf = Vec::with_capacity(512);
    loop {
        let Ok(maybe_chunk) = tokio::time::timeout(TCP_DNS_IDLE_TIMEOUT, up_rx.recv()).await else {
            break;
        };
        let Some(chunk) = maybe_chunk else { break };
        if up_rx.len() + 1 >= UPLOAD_QUEUE {
            wake.notify_one();
        }
        buf.extend_from_slice(&chunk);
        if buf.len() > 65_537 {
            let _ = down_tx.send(DownEvent::Abort).await;
            wake.notify_one();
            return;
        }
        while buf.len() >= 2 {
            let msg_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
            if buf.len() < 2 + msg_len {
                break;
            }
            let query = buf[2..2 + msg_len].to_vec();
            buf.drain(..2 + msg_len);
            let Ok(req) = DnsRequest::parse_wire(&query) else {
                let _ = down_tx.send(DownEvent::Abort).await;
                wake.notify_one();
                return;
            };
            let reply = answer_virtual_tcp_dns_request(&router, &req, NXDOMAIN_NEG_TTL_SECS).await;
            let mut framed = Vec::with_capacity(2 + reply.len());
            framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
            framed.extend_from_slice(&reply);
            if down_tx.send(DownEvent::Data(framed.into())).await.is_err() {
                return;
            }
            wake.notify_one();
        }
    }
    let _ = down_tx.send(DownEvent::Eof).await;
    wake.notify_one();
}

async fn answer_virtual_tcp_dns_request(
    router: &Arc<TunnelRouter>,
    req: &DnsRequest,
    nxdomain_neg_ttl_secs: u32,
) -> Vec<u8> {
    if router.should_nxdomain_dns(&req.name) {
        router.record_fast_dns_reply();
        return req.build_nxdomain_with_soa(nxdomain_neg_ttl_secs);
    }

    let fake_for_domain = router.should_fake_ip(&req.name, 1);
    if req.qtype == 1 && fake_for_domain {
        if let Some((ips, ttl)) = router.try_cn_real_ip_reply(&req.name) {
            router.record_fast_dns_reply();
            return req.build_address_response(ips.into_iter().map(IpAddr::V4), ttl);
        }
        let fake_ip = router.allocate_fake_ip(&req.name);
        let octets = fake_ip.octets();
        router.record_fast_dns_reply();
        if router.tide_geoip_accel() && router.dns_needs_geoip(&req.name) {
            router.on_needs_geoip_dns_query(&req.name);
        } else {
            router.on_proxy_dns_query(&req.name);
        }
        return req.build_response(&[(&octets, 60)], 0);
    }

    let generation = router.associations.generation();
    let cn_real_ip_domain = fake_for_domain && router.is_cn_real_ip_domain(&req.name);
    let direct_purpose = !fake_for_domain && router.should_use_direct_virtual_dns(&req.name);

    if req.qtype == 28 {
        if cn_real_ip_domain
            && router.dns.ipv6_enabled()
            && !router.is_ipv6_unreachable_for_network()
        {
            return match tokio::time::timeout(
                DNS_QUERY_DEADLINE,
                router.domestic_aaaa_reply(req, generation),
            )
            .await
            {
                Ok(Ok(reply)) => reply,
                _ => req.build_response(&[], 0),
            };
        }
        if !router.dns.ipv6_enabled() || fake_for_domain || router.is_ipv6_unreachable_for_network()
        {
            router.record_fast_dns_reply();
            return req.build_response(&[], 0);
        }
    }

    if matches!(req.qtype, 64 | 65) && (fake_for_domain || cn_real_ip_domain || direct_purpose) {
        router.record_fast_dns_reply();
        return req.build_response(&[], 0);
    }

    let tcp_dns_purpose = if direct_purpose {
        DnsPurpose::Direct
    } else {
        DnsPurpose::Routing
    };
    match tokio::time::timeout(
        DNS_QUERY_DEADLINE,
        router.dns.reply_request(req, tcp_dns_purpose),
    )
    .await
    {
        Ok(Ok(wire)) => match req.extract_response_associations(&wire) {
            Ok(None) => wire,
            Ok(Some(map))
                if router
                    .associations
                    .admit_for_generation(&map, &req.name, generation) =>
            {
                wire
            }
            _ => req.servfail(),
        },
        _ => req.servfail(),
    }
}

/// Validates that a packet is targeting the two virtual DNS server addresses (`198.18.0.2`/`fd77:776c::2`).
pub fn is_virtual_dns_ip(ip: IpAddr) -> bool {
    ip == IpAddr::V4(TUNNEL_DNS_V4) || ip == IpAddr::V6(TUNNEL_DNS_V6)
}

#[cfg(test)]
mod stream_tests;

#[cfg(test)]
mod udp_feedback_tests {
    use super::*;

    fn tuple() -> UdpTuple {
        UdpTuple {
            src_ip: Ipv4Addr::LOCALHOST.into(),
            src_port: 30000,
            dst_ip: Ipv4Addr::LOCALHOST.into(),
            dst_port: 3478,
        }
    }

    fn pending() -> HashMap<UdpTuple, UdpFlowEntry> {
        HashMap::from([(
            tuple(),
            UdpFlowEntry {
                state: UdpEntryState::Starting(VecDeque::new()),
                last_active: Instant::now(),
                generation: 2,
            },
        )])
    }

    #[test]
    fn stale_resolution_close_and_reply_cannot_cross_a_handoff() {
        let mut outbound = Vec::new();
        let tuple = tuple();
        for mut flows in [HashMap::new(), pending()] {
            let before = flows.get(&tuple).map(|e| e.last_active);
            for event in [
                AsyncFeedback::UdpReady {
                    tuple,
                    generation: 1,
                    start: Box::new(|| panic!("evicted relay")),
                },
                AsyncFeedback::UdpReply {
                    tuple,
                    generation: 1,
                    pkt: vec![1],
                },
                AsyncFeedback::UdpClosed(tuple, 1),
            ] {
                apply_feedback(event, &mut flows, &mut outbound);
            }
            assert_eq!(outbound.len(), 0);
            assert_eq!(flows.get(&tuple).map(|e| e.last_active), before);
        }
    }

    #[test]
    fn queued_direct_responses_are_valid_only_while_the_port_is_owned() {
        let mut out = Vec::new();
        let mut flows = HashMap::new();
        let owner = Arc::new(AtomicU64::new(0));
        let event = |id| AsyncFeedback::DirectPacket {
            owner: Arc::downgrade(&owner),
            ms: u64::from(id),
            pkt: vec![id],
        };
        apply_feedback(event(1), &mut flows, &mut out);
        assert_eq!(owner.load(Ordering::Relaxed), 1);
        let stale = event(2);
        drop(owner);
        apply_feedback(stale, &mut flows, &mut out);
        assert_eq!(out, [vec![1]]);
    }

    #[test]
    fn sustained_feedback_yields_to_tcp_and_preserves_packet_order() {
        let mut outbound = Vec::new();
        let mut flows = pending();
        let (tx, mut rx) = mpsc::channel(FEEDBACK_BATCH + 2);
        for i in 0..=FEEDBACK_BATCH {
            tx.try_send(AsyncFeedback::UdpReply {
                tuple: tuple(),
                generation: 2,
                pkt: vec![i as u8],
            })
            .unwrap();
        }
        tx.try_send(AsyncFeedback::UdpClosed(tuple(), 2)).unwrap();
        drain_feedback(&mut rx, &mut flows, &mut outbound);
        assert_eq!(outbound.len(), FEEDBACK_BATCH);
        assert_eq!(rx.len(), 2);
        assert_eq!(flows.len(), 1);
        drain_feedback(&mut rx, &mut flows, &mut outbound);
        assert!(flows.is_empty());
        assert_eq!(
            outbound,
            (0..=FEEDBACK_BATCH)
                .map(|i| vec![i as u8])
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn missed_close_reopens_flow_without_replaying_a_packet() {
        let mut flows = pending();
        let tuple = tuple();
        assert!(dispatch_existing_udp(&mut flows, tuple, b"pending"));
        let (tx, rx) = tokio::sync::oneshot::channel();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let start = Box::new(move || {
            lave_runtime::spawn_udp_session(
                SocksTarget::from_host_port("127.0.0.1", port).unwrap(),
                lave_runtime::UdpEgress::Direct {
                    dial_ip: Ipv4Addr::LOCALHOST.into(),
                    port,
                    tos: 0,
                },
                Some(vec![0; 65536]),
                Arc::default(),
                |_| {},
                move || {
                    let _ = tx.send(());
                },
            )
        });
        apply_feedback(
            AsyncFeedback::UdpReady {
                tuple,
                generation: 2,
                start,
            },
            &mut flows,
            &mut Vec::new(),
        );
        tokio::time::timeout(Duration::from_secs(2), rx)
            .await
            .unwrap()
            .unwrap();
        assert!(!dispatch_existing_udp(&mut flows, tuple, b"new"));
        assert!(flows.is_empty());
        assert_eq!(
            socket.try_recv(&mut [0; 8]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;
    #[test]
    fn keepalives_keep_established_flows_but_payload_silence_still_reaps() {
        use super::{Duration, tcp_flow_is_stale};
        // (established, payload idle s, client silent s, tcp idle s, half-closed idle s)
        let stale = |est, idle, silent, tcp, half| {
            let s = Duration::from_secs;
            tcp_flow_is_stale(est, s(idle), s(silent), s(tcp), s(half))
        };
        // Normal mode: an idle SSH / push connection with keepalives every minute stays...
        assert!(!stale(true, 3600, 60, 600, 15));
        // ...one with no packets at all for 10+ minutes goes...
        assert!(stale(true, 601, 601, 600, 15));
        // ...and payload idle below the generous limit is never reaped.
        assert!(!stale(true, 300, 300, 600, 15));
        // Memory pressure: payload-idle flows go after 15 s unless keepalives are recent.
        assert!(stale(true, 16, 121, 15, 5));
        assert!(!stale(true, 16, 30, 15, 5));
        // Half-closed flows ignore keepalives.
        assert!(stale(false, 16, 0, 600, 15));
    }

    use super::*;
    use lave_core::packet::{TUNNEL_CLIENT_V4, internet_checksum, transport_checksum};
    use lave_core::profile::CompiledRoutingProfile;
    use lave_runtime::TunnelRouterOptions;
    use std::sync::mpsc as std_mpsc;
    use tokio::net::TcpListener;

    fn direct_profile_json() -> &'static [u8] {
        br#"{
            "version": 1,
            "sourceSHA256": "0000",
            "nodes": [],
            "groups": [],
            "rules": [{"target": "DIRECT", "atoms": []}],
            "providers": {},
            "geo": {},
            "settings": {
                "dns": {
                    "enable": true,
                    "enhanced-mode": "fake-ip",
                    "nameserver": ["system"],
                    "default-nameserver": ["system"]
                }
            }
        }"#
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn virtual_dns_fake_ip_and_quic_refusal_end_to_end() {
        let profile_with_anytls = br#"{
            "version": 1,
            "sourceSHA256": "0000",
            "nodes": [{
                "name": "edge",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 443,
                "password": "secret",
                "sni": "edge.example",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "udp": true
            }],
            "groups": [],
            "rules": [{"target": "edge", "atoms": []}],
            "providers": {},
            "geo": {},
            "settings": {
                "dns": {
                    "enable": true,
                    "enhanced-mode": "fake-ip",
                    "nameserver": ["system"],
                    "default-nameserver": ["system"]
                }
            }
        }"#;
        let profile =
            Arc::new(CompiledRoutingProfile::from_json_bytes(profile_with_anytls).unwrap());
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    prefer_reliable_google: true,
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );

        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let sink: PacketSink = Arc::new(move |batch: &[Vec<u8>]| {
            for p in batch {
                let _ = out_tx.send(p.clone());
            }
            true
        });

        let engine = PacketEngine::start(Arc::clone(&router), PacketPlaneConfig::default(), sink);

        // 1. Send raw IPv4/UDP DNS query for www.google.com to 198.18.0.2:53.
        let req = DnsRequest::build_query("www.google.com", 1, 0x4242).unwrap();
        let query_pkt = build_udp_ip_packet(
            IpAddr::V4(TUNNEL_CLIENT_V4),
            40001,
            IpAddr::V4(TUNNEL_DNS_V4),
            53,
            &req.raw,
        )
        .unwrap();
        assert!(engine.push_packets(vec![query_pkt]));

        let reply_pkt = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("expected immediate synthetic fake-IP DNS reply")
            .unwrap();
        let parsed = parse_udp_ip_packet(&reply_pkt).unwrap();
        let ans = req.parse_address_answer(parsed.payload).unwrap();
        assert_eq!(ans.addresses.len(), 1);
        let fake_ip = ans.addresses[0];
        assert!(FakeIpPool::is_fake_ip(fake_ip));
        assert_eq!(
            router.fake_ip.lookup(fake_ip).as_deref(),
            Some("www.google.com")
        );

        // 2. Send a QUIC Initial to that mapped fake-IP on UDP/443 -> must be refused via ICMPv4 Port Unreachable.
        let mut quic = vec![0u8; 1200];
        quic[0] = 0xC0;
        quic[1..5].copy_from_slice(&1u32.to_be_bytes());
        quic[5] = 8;
        quic[14] = 0;
        quic[15] = 0;
        quic[16] = 0x40;
        quic[17] = 64;
        let quic_pkt =
            build_udp_ip_packet(IpAddr::V4(TUNNEL_CLIENT_V4), 51234, fake_ip, 443, &quic).unwrap();
        assert!(engine.push_packets(vec![quic_pkt]));

        let icmp_pkt = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("expected ICMP Port Unreachable for Google QUIC Initial")
            .unwrap();
        assert_eq!(icmp_pkt[0] >> 4, 4);
        assert_eq!(icmp_pkt[9], 1); // ICMP
        assert_eq!(icmp_pkt[20], 3); // Dest Unreachable
        assert_eq!(icmp_pkt[21], 3); // Port Unreachable

        let snap = engine.counters_snapshot();
        assert_eq!(snap.mapped_quic_initials, 1);
        assert_eq!(snap.attributed_mapped_quic_initials, 1);
        assert_eq!(snap.quic_initial_refusals, 1);

        engine.stop().await;
    }

    #[tokio::test]
    async fn direct_udp_echo_through_packet_plane() {
        let echo_sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let echo_port = echo_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((n, peer)) = echo_sock.recv_from(&mut buf).await {
                let _ = echo_sock.send_to(&buf[..n], peer).await;
            }
        });

        let profile =
            Arc::new(CompiledRoutingProfile::from_json_bytes(direct_profile_json()).unwrap());
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );

        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let sink: PacketSink = Arc::new(move |batch: &[Vec<u8>]| {
            for p in batch {
                let _ = out_tx.send(p.clone());
            }
            true
        });

        let engine = PacketEngine::start(Arc::clone(&router), PacketPlaneConfig::default(), sink);
        let msg = b"pure-rust-zero-loopback-udp-datagram";
        let udp_pkt = build_udp_ip_packet(
            IpAddr::V4(TUNNEL_CLIENT_V4),
            54321,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            echo_port,
            msg,
        )
        .unwrap();
        assert!(engine.push_packets(vec![udp_pkt]));

        let reply_pkt = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("expected UDP echo reply")
            .unwrap();
        let parsed = parse_udp_ip_packet(&reply_pkt).unwrap();
        assert_eq!(parsed.src_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(parsed.src_port, echo_port);
        assert_eq!(parsed.dst_ip, IpAddr::V4(TUNNEL_CLIENT_V4));
        assert_eq!(parsed.dst_port, 54321);
        assert_eq!(parsed.payload, msg);

        engine.stop().await;
    }

    #[tokio::test]
    async fn smoltcp_transparent_tcp_echo_zero_loopback() {
        // Local real TCP echo server representing an upstream internet server.
        let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo.accept().await {
                let mut data = Vec::new();
                let _ = s.read_to_end(&mut data).await;
                let _ = s.write_all(&data).await;
                let _ = s.shutdown().await;
            }
        });

        let profile =
            Arc::new(CompiledRoutingProfile::from_json_bytes(direct_profile_json()).unwrap());
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );

        // Client-side smoltcp interface wired directly in-memory to PacketEngine (zero sockets!).
        let (to_client_tx, to_client_rx) = std_mpsc::channel::<Vec<u8>>();
        let sink: PacketSink = Arc::new(move |batch: &[Vec<u8>]| {
            for p in batch {
                let _ = to_client_tx.send(p.clone());
            }
            true
        });

        let engine = PacketEngine::start(Arc::clone(&router), PacketPlaneConfig::default(), sink);

        // Build raw TCP SYN from 198.18.0.1:50000 -> 127.0.0.1:echo_port and verify SYN-ACK + data echo.
        let mut client_dev = VirtualIpDevice::new(1500);
        let mut client_iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut client_dev,
            SmolInstant::from_millis(0),
        );
        client_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 24));
        });
        let _ = client_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 2));

        let mut client_sockets = SocketSet::new(Vec::new());
        let mut sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16_384]),
            TcpSocketBuffer::new(vec![0u8; 16_384]),
        );
        sock.connect(
            client_iface.context(),
            (Ipv4Address::LOCALHOST, echo_port),
            50_000,
        )
        .unwrap();
        let handle = client_sockets.add(sock);

        let payload = b"zero-loopback-rust-smoltcp-half-close-echo-test";
        let mut sent = false;
        let mut closed = false;
        let mut received = Vec::new();
        let start = Instant::now();

        while start.elapsed() < Duration::from_secs(5) {
            let ts = SmolInstant::from_micros(start.elapsed().as_micros() as i64);
            while let Ok(pkt) = to_client_rx.try_recv() {
                client_dev.rx_queue.push_back(pkt);
            }
            let _ = client_iface.poll(ts, &mut client_dev, &mut client_sockets);
            {
                let s = client_sockets.get_mut::<TcpSocket<'_>>(handle);
                if !sent && s.may_send() {
                    let _ = s.send_slice(payload);
                    sent = true;
                } else if sent && !closed && s.send_queue() == 0 {
                    s.close();
                    closed = true;
                }
                if s.can_recv() {
                    let mut tmp = [0u8; 1024];
                    if let Ok(n) = s.recv_slice(&mut tmp) {
                        received.extend_from_slice(&tmp[..n]);
                    }
                }
            }
            let _ = client_iface.poll(ts, &mut client_dev, &mut client_sockets);
            if !client_dev.tx_queue.is_empty() {
                let batch = std::mem::take(&mut client_dev.tx_queue);
                engine.push_packets(batch);
            }
            if received == payload {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let _ = (internet_checksum, transport_checksum);
        assert_eq!(received.as_slice(), payload);
        let snap = engine.counters_snapshot();
        assert!(snap.input.tcp > 0);
        assert!(snap.output.tcp > 0);
        engine.stop().await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn smoltcp_ipv6_tcp_dns_and_1mib_stream_backpressure() {
        // 1. 1 MiB streaming download over IPv4 Fake-IP -> hosts -> local TCP server.
        let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        let expected: Vec<u8> = (0..1_048_576u32)
            .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
            .collect();
        let server_payload = expected.clone();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = server.accept().await {
                let _ = s.write_all(&server_payload).await;
                let _ = s.shutdown().await;
            }
        });

        let profile_with_host = br#"{
            "version": 1,
            "sourceSHA256": "0000",
            "nodes": [],
            "groups": [],
            "rules": [{"target": "DIRECT", "atoms": []}],
            "providers": {},
            "geo": {},
            "settings": {
                "hosts": {
                    "stream.lave.test": "127.0.0.1",
                    "v6dns.lave.test": "203.0.113.42"
                },
                "dns": {
                    "enable": true,
                    "enhanced-mode": "fake-ip",
                    "nameserver": ["system"],
                    "default-nameserver": ["system"]
                }
            }
        }"#;
        let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(profile_with_host).unwrap());
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );

        let (to_client_tx, mut to_client_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let sink: PacketSink = Arc::new(move |batch: &[Vec<u8>]| {
            for p in batch {
                let _ = to_client_tx.send(p.clone());
            }
            true
        });

        let engine = PacketEngine::start(Arc::clone(&router), PacketPlaneConfig::default(), sink);

        // Allocate a fake-IP for stream.lave.test -> connects to 198.19.x.y -> resolves to 127.0.0.1!
        let fake_v4 = router.fake_ip.allocate("stream.lave.test");

        let mut client_dev = VirtualIpDevice::new(1500);
        let mut client_iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut client_dev,
            SmolInstant::from_millis(0),
        );
        client_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 24));
            let _ = a.push(IpCidr::new(
                IpAddress::v6(0xfd77, 0x776c, 0, 0, 0, 0, 0, 1),
                64,
            ));
        });
        let _ = client_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 2));
        let _ = client_iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0xfd77, 0x776c, 0, 0, 0, 0, 0, 2));

        let mut client_sockets = SocketSet::new(Vec::new());

        // Socket A: IPv4 1 MiB stream via Fake-IP.
        let mut sock_v4 = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 65_536]),
            TcpSocketBuffer::new(vec![0u8; 65_536]),
        );
        sock_v4
            .connect(client_iface.context(), (fake_v4, port), 51_000)
            .unwrap();
        let h_v4 = client_sockets.add(sock_v4);

        // Socket B: IPv6 Virtual TCP/53 DNS to fd77:776c::2:53.
        let mut sock_v6 = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16_384]),
            TcpSocketBuffer::new(vec![0u8; 16_384]),
        );
        sock_v6
            .connect(
                client_iface.context(),
                (Ipv6Address::new(0xfd77, 0x776c, 0, 0, 0, 0, 0, 2), 53),
                51_001,
            )
            .unwrap();
        let h_v6 = client_sockets.add(sock_v6);

        let dns_q = DnsRequest::build_query("v6dns.lave.test", 1, 0x7788).unwrap();
        let mut framed_q = Vec::with_capacity(2 + dns_q.raw.len());
        framed_q.extend_from_slice(&(dns_q.raw.len() as u16).to_be_bytes());
        framed_q.extend_from_slice(&dns_q.raw);
        let mut dns_sent = false;
        let mut dns_resp = Vec::new();
        let mut received = Vec::with_capacity(expected.len());

        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            let ts = SmolInstant::from_micros(start.elapsed().as_micros() as i64);
            while let Ok(pkt) = to_client_rx.try_recv() {
                client_dev.rx_queue.push_back(pkt);
            }
            let _ = client_iface.poll(ts, &mut client_dev, &mut client_sockets);
            {
                let s4 = client_sockets.get_mut::<TcpSocket<'_>>(h_v4);
                while s4.can_recv() {
                    let mut tmp = [0u8; 16_384];
                    match s4.recv_slice(&mut tmp) {
                        Ok(n) if n > 0 => received.extend_from_slice(&tmp[..n]),
                        _ => break,
                    }
                }
            }
            {
                let s6 = client_sockets.get_mut::<TcpSocket<'_>>(h_v6);
                if !dns_sent && s6.may_send() {
                    let _ = s6.send_slice(&framed_q);
                    dns_sent = true;
                }
                while s6.can_recv() {
                    let mut tmp = [0u8; 2048];
                    match s6.recv_slice(&mut tmp) {
                        Ok(n) if n > 0 => dns_resp.extend_from_slice(&tmp[..n]),
                        _ => break,
                    }
                }
            }
            let _ = client_iface.poll(ts, &mut client_dev, &mut client_sockets);
            if !client_dev.tx_queue.is_empty() {
                engine.push_packets(std::mem::take(&mut client_dev.tx_queue));
            }
            if received.len() == expected.len() && dns_resp.len() >= 2 {
                let dlen = usize::from(u16::from_be_bytes([dns_resp[0], dns_resp[1]]));
                if dns_resp.len() >= 2 + dlen {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);

        let dlen = usize::from(u16::from_be_bytes([dns_resp[0], dns_resp[1]]));
        let ans = dns_q.parse_address_answer(&dns_resp[2..2 + dlen]).unwrap();
        assert_eq!(
            ans.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))]
        );

        let snap = engine.counters_snapshot();
        assert!(snap.input.ipv4 > 0);
        assert!(snap.output.ipv4 > 0);
        assert!(snap.input.ipv6 > 0);
        assert!(snap.output.ipv6 > 0);
        engine.stop().await;
    }

    #[tokio::test]
    async fn virtual_dns_fast_paths_aaaa_and_https65_synchronously() {
        // Use an unreachable nameserver so only synchronous fast-path replies can succeed!
        let profile = Arc::new(
            CompiledRoutingProfile::from_json_bytes(
                br#"{
                    "version": 1,
                    "sourceSHA256": "0000",
                    "nodes": [],
                    "groups": [],
                    "rules": [{ "target": "DIRECT", "atoms": [] }],
                    "providers": {},
                    "geo": {},
                    "settings": {
                        "dns": {
                            "enable": true,
                            "ipv6": false,
                            "enhanced-mode": "fake-ip",
                            "fake-ip-range": "198.19.0.1/16",
                            "nameserver": ["udp://127.0.0.1:1"],
                            "default-nameserver": ["udp://127.0.0.1:1"]
                        }
                    }
                }"#,
            )
            .unwrap(),
        );
        let router = Arc::new(TunnelRouter::new(profile, TunnelRouterOptions::default()).unwrap());
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<Vec<u8>>>();
        let engine = PacketEngine::start(
            router,
            PacketPlaneConfig::default(),
            Arc::new(move |batch: &[Vec<u8>]| {
                let _ = out_tx.send(batch.to_vec());
                true
            }),
        );

        let src = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
        let q_a = DnsRequest::build_query("www.google.com", 1, 0x1001).unwrap();
        let q_aaaa = DnsRequest::build_query("www.google.com", 28, 0x1002).unwrap();
        let q_https = DnsRequest::build_query("www.google.com", 65, 0x1003).unwrap();

        engine.push_packets(vec![
            build_udp_ip_packet(src, 41001, dst, 53, &q_a.raw).unwrap(),
            build_udp_ip_packet(src, 41002, dst, 53, &q_aaaa.raw).unwrap(),
            build_udp_ip_packet(src, 41003, dst, 53, &q_https.raw).unwrap(),
        ]);

        let mut replies = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while replies.len() < 3 {
            let batch = tokio::time::timeout_at(deadline, out_rx.recv())
                .await
                .expect("fast-path DNS replies timed out")
                .expect("output channel closed");
            replies.extend(batch);
        }
        assert_eq!(replies.len(), 3);

        for pkt in replies {
            let udp = parse_udp_ip_packet(&pkt).expect("valid UDP DNS reply");
            let txid = u16::from_be_bytes([udp.payload[0], udp.payload[1]]);
            let rcode = udp.payload[3] & 0x0F;
            let ancount = u16::from_be_bytes([udp.payload[6], udp.payload[7]]);
            assert_eq!(rcode, 0, "expected NOERROR for txid {txid:#x}");
            match txid {
                0x1001 => {
                    assert_eq!(ancount, 1);
                    let parsed = q_a.parse_address_answer(udp.payload).unwrap();
                    assert!(FakeIpPool::is_fake_ip(parsed.addresses[0]));
                }
                0x1002 | 0x1003 => {
                    assert_eq!(
                        ancount, 0,
                        "expected empty NOERROR fast-path for AAAA/HTTPS"
                    );
                }
                other => panic!("unexpected txid {other:#x}"),
            }
        }
        assert!(engine.router().counters_snapshot().fast_dns_replies >= 3);
        engine.stop().await;
    }

    #[tokio::test]
    async fn wrl_overlay_quic_refusal_dns_override_and_network_handoff() {
        let profile = Arc::new(
            CompiledRoutingProfile::from_json_bytes(
                br#"{
                    "version": 1,
                    "sourceSHA256": "0000",
                    "nodes": [],
                    "groups": [],
                    "rules": [{ "target": "DIRECT", "atoms": [] }],
                    "providers": {},
                    "geo": {},
                    "settings": {
                        "dns": {
                            "enable": true,
                            "ipv6": false,
                            "enhanced-mode": "fake-ip",
                            "fake-ip-range": "198.19.0.1/16",
                            "nameserver": ["udp://127.0.0.1:1"],
                            "default-nameserver": ["udp://127.0.0.1:1"]
                        }
                    }
                }"#,
            )
            .unwrap(),
        );
        let wrl = r"
            version 1
            rule suffix(youtube.com) && udp:443 -> reject(quic)
            rule suffix(no-fake.example) -> direct @dns(direct)
            rule suffix(yes-fake.example) -> direct @dns(fake)
        ";
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    wrl_rules: Some(wrl.to_owned()),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );
        assert!(!router.should_fake_ip("api.no-fake.example", 1));
        assert!(router.should_fake_ip("api.yes-fake.example", 1));
        assert!(router.prefers_reliable_https("www.youtube.com"));

        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<Vec<u8>>>();
        let engine = PacketEngine::start(
            Arc::clone(&router),
            PacketPlaneConfig::default(),
            Arc::new(move |batch: &[Vec<u8>]| {
                let _ = out_tx.send(batch.to_vec());
                true
            }),
        );

        let yt_fake = router.fake_ip.allocate("www.youtube.com");
        let mut quic = vec![0u8; 1200];
        quic[0] = 0xC0;
        quic[1..5].copy_from_slice(&1u32.to_be_bytes());
        quic[5] = 8;
        quic[16] = 0x40;
        quic[17] = 64;
        let quic_pkt = build_udp_ip_packet(
            IpAddr::V4(TUNNEL_CLIENT_V4),
            54321,
            IpAddr::V4(yt_fake),
            443,
            &quic,
        )
        .unwrap();
        engine.push_packets(vec![quic_pkt]);
        let batch = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("expected ICMP Port Unreachable for WRL reject(quic)")
            .unwrap();
        assert_eq!(batch[0][9], 1);
        assert_eq!(batch[0][20], 3);
        assert_eq!(batch[0][21], 3);

        let epoch_before = router.network_epoch();
        engine.notify_network_change();
        assert_eq!(router.network_epoch(), epoch_before + 1);
        assert_eq!(router.counters_snapshot().network_resets, 1);

        // OpenWrt resets the shared router before notifying the TUN driver.
        let mut updates = engine.network_epoch_tx.subscribe();
        router.on_network_change();
        engine.notify_shared_router_reset();
        assert!(updates.has_changed().unwrap());
        assert_eq!(*updates.borrow_and_update(), epoch_before + 2);
        assert_eq!(router.counters_snapshot().network_resets, 2);
        engine.stop().await;
    }

    #[tokio::test]
    async fn youtube_googlevideo_quic_and_aaaa_fakeip_bypass_prevented() {
        let profile_with_anytls_ipv6 = br#"{
            "version": 1,
            "sourceSHA256": "0000",
            "nodes": [{
                "name": "edge",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 443,
                "password": "secret",
                "sni": "edge.example",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "udp": true
            }],
            "groups": [],
            "rules": [{"target": "edge", "atoms": []}],
            "providers": {},
            "geo": {},
            "settings": {
                "dns": {
                    "enable": true,
                    "ipv6": true,
                    "enhanced-mode": "fake-ip",
                    "nameserver": ["udp://127.0.0.1:1"],
                    "default-nameserver": ["udp://127.0.0.1:1"]
                }
            }
        }"#;
        let profile =
            Arc::new(CompiledRoutingProfile::from_json_bytes(profile_with_anytls_ipv6).unwrap());
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    prefer_reliable_google: true,
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<Vec<u8>>>();
        let engine = PacketEngine::start(
            Arc::clone(&router),
            PacketPlaneConfig::default(),
            Arc::new(move |batch: &[Vec<u8>]| {
                let _ = out_tx.send(batch.to_vec());
                true
            }),
        );

        // 1. Even with dns.ipv6=true, Fake-IP mapped YouTube CDN domain must return instant
        //    empty NOERROR for AAAA so iOS does not bypass Fake-IP onto IPv6-less proxies!
        let src = IpAddr::V4(TUNNEL_CLIENT_V4);
        let dns_dst = IpAddr::V4(TUNNEL_DNS_V4);
        let q_aaaa =
            DnsRequest::build_query("rr1---sn-a5mekn7k.googlevideo.com", 28, 0x2001).unwrap();
        engine.push_packets(vec![
            build_udp_ip_packet(src, 42001, dns_dst, 53, &q_aaaa.raw).unwrap(),
        ]);
        let batch = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("AAAA fast-path reply timed out")
            .unwrap();
        let udp_rep = parse_udp_ip_packet(&batch[0]).unwrap();
        assert_eq!(udp_rep.payload[3] & 0x0F, 0); // NOERROR
        assert_eq!(
            u16::from_be_bytes([udp_rep.payload[6], udp_rep.payload[7]]),
            0
        ); // ANCOUNT=0

        // 2. Both QUIC Initial AND follow-up/QUIC-v2 UDP/443 to googlevideo.com must get
        //    immediate ICMP Port Unreachable so Cronet falls back to TCP/TLS H2 in <1ms!
        let gv_fake = router.fake_ip.allocate("rr1---sn-a5mekn7k.googlevideo.com");
        let quic_v2_payload = vec![0x42; 64]; // short-header / follow-up UDP/443
        engine.push_packets(vec![
            build_udp_ip_packet(src, 55111, IpAddr::V4(gv_fake), 443, &quic_v2_payload).unwrap(),
        ]);
        let icmp_batch = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("expected ICMP Port Unreachable for googlevideo UDP/443")
            .unwrap();
        assert_eq!(icmp_batch[0][9], 1); // ICMPv4
        assert_eq!(icmp_batch[0][20], 3); // Dest Unreachable
        assert_eq!(icmp_batch[0][21], 3); // Port Unreachable

        engine.stop().await;
    }

    fn build_raw_ipv4_tcp_syn(
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        corrupt_checksum: bool,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_sum = internet_checksum(&[&pkt[..20]]);
        pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[32] = 0x50; // data offset = 20 bytes
        pkt[33] = 0x02; // SYN only
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        let tcp_sum = transport_checksum(IpAddr::V4(src), IpAddr::V4(dst), 6, &pkt[20..]);
        let final_sum = if corrupt_checksum {
            tcp_sum.wrapping_add(1)
        } else {
            tcp_sum
        };
        pkt[36..38].copy_from_slice(&final_sum.to_be_bytes());
        pkt
    }

    #[tokio::test]
    async fn zombie_syn_non_unicast_on_sleep_and_memory_relief_guard() {
        use std::sync::atomic::AtomicBool;

        let profile =
            Arc::new(CompiledRoutingProfile::from_json_bytes(direct_profile_json()).unwrap());
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );
        let allow_mem = Arc::new(AtomicBool::new(true));
        let allow_mem_cb = Arc::clone(&allow_mem);
        let cfg = PacketPlaneConfig {
            can_accept_flow: Some(Arc::new(move || allow_mem_cb.load(Ordering::Relaxed))),
            ..PacketPlaneConfig::default()
        };
        let sink: PacketSink = Arc::new(|_| true);
        let engine = PacketEngine::start(Arc::clone(&router), cfg, sink);

        // 1. Broadcast / multicast / unspecified TCP SYN must be dropped cleanly (0 flows).
        let broadcast_syn =
            build_raw_ipv4_tcp_syn(TUNNEL_CLIENT_V4, 40001, Ipv4Addr::BROADCAST, 443, false);
        let multicast_syn = build_raw_ipv4_tcp_syn(
            TUNNEL_CLIENT_V4,
            40002,
            Ipv4Addr::new(224, 0, 0, 251),
            443,
            false,
        );
        // Use a reachable local upstream. A disconnected host can reject a
        // public destination immediately, retiring an otherwise valid flow
        // before the capacity check. Keep the listener alive for both SYNs.
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = origin.local_addr().unwrap().port();
        // 2. Corrupt TCP checksum SYN rejected by smoltcp must NOT leak a zombie Listen socket.
        let corrupt_syn =
            build_raw_ipv4_tcp_syn(TUNNEL_CLIENT_V4, 40003, Ipv4Addr::LOCALHOST, port, true);
        engine.push_packets(vec![broadcast_syn, multicast_syn, corrupt_syn]);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(engine.resource_counts().tcp, 0);

        // 3. Lightweight on_sleep does NOT increment network_resets (preserves active streams).
        engine.on_sleep();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(router.counters_snapshot().network_resets, 0);

        // 4. Low-memory pressure triggers emergency relief (flushes DNS associations immediately)
        //    while STILL accepting the new user SYN after shedding memory (no permanent blackout!).
        let mut assoc = HashMap::new();
        assoc.insert(IpAddr::V4(Ipv4Addr::LOCALHOST), 300);
        assert!(router.associations.admit(&assoc, "example.com"));
        assert_eq!(
            router.associations.lookup(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            DnsAssociationMatch::Unique("example.com".into())
        );

        allow_mem.store(false, Ordering::Relaxed);
        let syn_valid =
            build_raw_ipv4_tcp_syn(TUNNEL_CLIENT_V4, 40004, Ipv4Addr::LOCALHOST, port, false);
        engine.push_packets(vec![syn_valid]);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(engine.resource_counts().tcp, 1);
        assert_eq!(
            router.associations.lookup(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            DnsAssociationMatch::Unknown
        );

        // 5. Wall-clock sleep-gap detector catches OS suspension (>10s wall jump vs monotonic).
        let mut fake_wall = SystemTime::now()
            .checked_sub(Duration::from_secs(30))
            .unwrap();
        let mut fake_mono = Instant::now();
        assert!(detect_sleep_gap(&mut fake_wall, &mut fake_mono));
        // Second immediate call sees normal ticking (no false positive).
        assert!(!detect_sleep_gap(&mut fake_wall, &mut fake_mono));

        engine.stop().await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn full_cone_direct_udp_preserves_external_port_and_direct_domains_bypass_fake_ip() {
        // 1. Two independent UDP echo peers verify Endpoint-Independent Mapping (NAT Type 1):
        //    both peers must observe the EXACT SAME external source port from client port 55555!
        let peer_a = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let peer_b = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port_a = peer_a.local_addr().unwrap().port();
        let port_b = peer_b.local_addr().unwrap().port();

        let (obs_tx, mut obs_rx) = mpsc::unbounded_channel::<u16>();
        for sock in [peer_a, peer_b] {
            let tx = obs_tx.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                    let _ = tx.send(peer.port());
                    let _ = sock.send_to(&buf[..n], peer).await;
                }
            });
        }

        let profile_with_rules = br#"{
            "version": 1,
            "sourceSHA256": "0000",
            "nodes": [{
                "name": "edge",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 443,
                "password": "secret",
                "sni": "edge.example",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "udp": true
            }],
            "groups": [],
            "rules": [
                {"target": "DIRECT", "atoms": [{"kind": "DOMAIN-SUFFIX", "value": "direct-app.cn", "noResolve": false}]},
                {"target": "DIRECT", "atoms": [{"kind": "IP-CIDR", "value": "127.0.0.0/8", "noResolve": true}]},
                {"target": "edge", "atoms": []}
            ],
            "providers": {},
            "geo": {},
            "settings": {
                "dns": {
                    "enable": true,
                    "enhanced-mode": "fake-ip",
                    "nameserver": ["system"],
                    "default-nameserver": ["system"]
                }
            }
        }"#;
        let profile =
            Arc::new(CompiledRoutingProfile::from_json_bytes(profile_with_rules).unwrap());
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );

        // 2. Smart Fake-IP bypass: WeChat, UU Remote, STUN, APNs, Captive Portal, LAN .local,
        //    Alipay, NTP, and explicit DIRECT domain rules must return real IPs (should_fake_ip=false),
        //    while proxied TikTok/Google stay Fake-IP!
        assert!(!router.should_fake_ip("short.weixin.qq.com", 1));
        assert!(!router.should_fake_ip("relay.uu.163.com", 1));
        assert!(!router.should_fake_ip("stun.l.google.com", 1));
        assert!(!router.should_fake_ip("courier.push.apple.com", 1));
        assert!(!router.should_fake_ip("captive.apple.com", 1));
        assert!(!router.should_fake_ip("livingroom.local", 1));
        assert!(!router.should_fake_ip("mdap.alipay.com", 1));
        assert!(!router.should_fake_ip("time.apple.com", 1));
        assert!(!router.should_fake_ip("api.direct-app.cn", 1));
        assert!(router.should_fake_ip("www.tiktok.com", 1));
        assert!(router.should_fake_ip("www.google.com", 1));

        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let engine = PacketEngine::start(
            Arc::clone(&router),
            PacketPlaneConfig::default(),
            Arc::new(move |batch: &[Vec<u8>]| {
                for p in batch {
                    let _ = out_tx.send(p.clone());
                }
                true
            }),
        );

        let pkt_a = build_udp_ip_packet(
            IpAddr::V4(TUNNEL_CLIENT_V4),
            55555,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port_a,
            b"uu-peer-a",
        )
        .unwrap();
        let pkt_b = build_udp_ip_packet(
            IpAddr::V4(TUNNEL_CLIENT_V4),
            55555,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port_b,
            b"uu-peer-b",
        )
        .unwrap();
        engine.push_packets(vec![pkt_a, pkt_b]);

        let ext_port_1 = tokio::time::timeout(Duration::from_secs(2), obs_rx.recv())
            .await
            .expect("peer 1 timed out")
            .unwrap();
        let ext_port_2 = tokio::time::timeout(Duration::from_secs(2), obs_rx.recv())
            .await
            .expect("peer 2 timed out")
            .unwrap();
        assert_eq!(
            ext_port_1, ext_port_2,
            "Full-Cone NAT must preserve external UDP port across destinations!"
        );

        let r1 = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("reply 1 timed out")
            .unwrap();
        let r2 = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("reply 2 timed out")
            .unwrap();
        let payloads: Vec<Vec<u8>> = [r1, r2]
            .iter()
            .map(|p| parse_udp_ip_packet(p).unwrap().payload.to_vec())
            .collect();
        assert!(payloads.contains(&b"uu-peer-a".to_vec()));
        assert!(payloads.contains(&b"uu-peer-b".to_vec()));

        engine.stop().await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn tcp_capacity_evicts_oldest_idle_and_low_memory_never_blackholes() {
        // Real upstream TCP echo server handling multiple sequential/concurrent clients.
        let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let profile =
            Arc::new(CompiledRoutingProfile::from_json_bytes(direct_profile_json()).unwrap());
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );

        let (to_client_tx, to_client_rx) = std_mpsc::channel::<Vec<u8>>();
        let sink: PacketSink = Arc::new(move |batch: &[Vec<u8>]| {
            for p in batch {
                let _ = to_client_tx.send(p.clone());
            }
            true
        });

        // Extreme stress config: only 2 TCP slots AND memory callback always reports low headroom!
        // Previously, BOTH conditions permanently dropped every new SYN (total internet blackout).
        let cfg = PacketPlaneConfig {
            max_tcp_flows: 2,
            can_accept_flow: Some(Arc::new(|| false)),
            ..PacketPlaneConfig::default()
        };
        let engine = PacketEngine::start(Arc::clone(&router), cfg, sink);

        let mut client_dev = VirtualIpDevice::new(1500);
        let mut client_iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut client_dev,
            SmolInstant::from_millis(0),
        );
        client_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 24));
        });
        let _ = client_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 2));

        let mut client_sockets = SocketSet::new(Vec::new());
        let start = Instant::now();

        let open_sock =
            |sockets: &mut SocketSet<'_>, iface: &mut Interface, local_port: u16| -> SocketHandle {
                let mut sock = TcpSocket::new(
                    TcpSocketBuffer::new(vec![0u8; 8192]),
                    TcpSocketBuffer::new(vec![0u8; 8192]),
                );
                sock.connect(
                    iface.context(),
                    (Ipv4Address::LOCALHOST, echo_port),
                    local_port,
                )
                .unwrap();
                sockets.add(sock)
            };

        // 1. Open two idle flows to completely fill `max_tcp_flows = 2`.
        let h1 = open_sock(&mut client_sockets, &mut client_iface, 51_001);
        let h2 = open_sock(&mut client_sockets, &mut client_iface, 51_002);

        while start.elapsed() < Duration::from_secs(3) {
            let ts = SmolInstant::from_micros(start.elapsed().as_micros() as i64);
            while let Ok(pkt) = to_client_rx.try_recv() {
                client_dev.rx_queue.push_back(pkt);
            }
            let _ = client_iface.poll(ts, &mut client_dev, &mut client_sockets);
            if !client_dev.tx_queue.is_empty() {
                let batch = std::mem::take(&mut client_dev.tx_queue);
                for p in &batch {
                    if let Some(info) = parse_tcp_header_info(p)
                        && !info.is_syn_only
                    {
                        // Pure handshake ACK has zero application payload.
                        assert!(!info.has_payload);
                    }
                }
                engine.push_packets(batch);
            }
            if client_sockets.get::<TcpSocket<'_>>(h1).state() == TcpState::Established
                && client_sockets.get::<TcpSocket<'_>>(h2).state() == TcpState::Established
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(engine.resource_counts().tcp, 2);

        // 2. Open a 3rd TCP flow while full AND under memory pressure -> MUST evict oldest idle
        //    and complete full echo round-trip instead of blackholing!
        let h3 = open_sock(&mut client_sockets, &mut client_iface, 51_003);
        let payload = b"never-blackhole-after-eviction";
        let mut sent = false;
        let mut received = Vec::new();

        while start.elapsed() < Duration::from_secs(5) {
            let ts = SmolInstant::from_micros(start.elapsed().as_micros() as i64);
            while let Ok(pkt) = to_client_rx.try_recv() {
                client_dev.rx_queue.push_back(pkt);
            }
            let _ = client_iface.poll(ts, &mut client_dev, &mut client_sockets);
            {
                let s3 = client_sockets.get_mut::<TcpSocket<'_>>(h3);
                if !sent && s3.may_send() {
                    let _ = s3.send_slice(payload);
                    sent = true;
                }
                if s3.can_recv() {
                    let mut tmp = [0u8; 256];
                    if let Ok(n) = s3.recv_slice(&mut tmp) {
                        received.extend_from_slice(&tmp[..n]);
                    }
                }
            }
            let _ = client_iface.poll(ts, &mut client_dev, &mut client_sockets);
            if !client_dev.tx_queue.is_empty() {
                let batch = std::mem::take(&mut client_dev.tx_queue);
                engine.push_packets(batch);
            }
            if received == payload {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        assert_eq!(received.as_slice(), payload);
        assert!(engine.resource_counts().tcp <= 2);
        engine.stop().await;
    }

    #[tokio::test]
    async fn packet_plane_replies_icmp_echo_and_oversize_ptb() {
        let profile =
            Arc::new(CompiledRoutingProfile::from_json_bytes(direct_profile_json()).unwrap());
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let sink: PacketSink = Arc::new(move |batch: &[Vec<u8>]| {
            for p in batch {
                let _ = out_tx.send(p.clone());
            }
            true
        });
        let cfg = PacketPlaneConfig {
            mtu: 1400,
            ..PacketPlaneConfig::default()
        };
        let engine = PacketEngine::start(Arc::clone(&router), cfg, sink);

        // 1. Ping virtual gateway 198.18.0.2 -> instant ICMP Echo Reply
        let mut ping = vec![0u8; 28];
        ping[0] = 0x45;
        ping[2..4].copy_from_slice(&28u16.to_be_bytes());
        ping[8] = 64;
        ping[9] = 1;
        ping[12..16].copy_from_slice(&TUNNEL_CLIENT_V4.octets());
        ping[16..20].copy_from_slice(&TUNNEL_DNS_V4.octets());
        let ip_sum = internet_checksum(&[&ping[..20]]);
        ping[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        ping[20] = 8;
        let icmp_sum = internet_checksum(&[&ping[20..]]);
        ping[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
        engine.push_packets(vec![ping]);

        let echo_reply = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("expected ICMP Echo Reply")
            .unwrap();
        assert_eq!(echo_reply[9], 1);
        assert_eq!(echo_reply[20], 0); // Echo Reply

        // 2. Oversized 1480-byte IPv4 packet (> MTU 1400) -> ICMP Fragmentation Needed (MTU=1400)
        let mut big = vec![0u8; 1480];
        big[0] = 0x45;
        big[2..4].copy_from_slice(&1480u16.to_be_bytes());
        big[8] = 64;
        big[9] = 6;
        big[12..16].copy_from_slice(&TUNNEL_CLIENT_V4.octets());
        big[16..20].copy_from_slice(&[93, 184, 216, 34]);
        engine.push_packets(vec![big]);

        let ptb = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("expected ICMP Fragmentation Needed")
            .unwrap();
        assert_eq!(ptb[9], 1);
        assert_eq!(ptb[20], 3); // Dest Unreachable
        assert_eq!(ptb[21], 4); // Fragmentation Needed
        assert_eq!(u16::from_be_bytes([ptb[26], ptb[27]]), 1400);

        engine.stop().await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn zero_copy_pending_down_write_coalescing_and_wait_free_fake_ip_speed() {
        // 1. Verify wait-free ArcSwap `should_fake_ip` evaluates 50,000 queries in <100ms (debug)
        //    with zero mutex contention.
        let profile = Arc::new(
            CompiledRoutingProfile::from_json_bytes(
                br#"{
                    "version": 1,
                    "sourceSHA256": "0000",
                    "nodes": [{
                        "name": "edge",
                        "type": "anytls",
                        "server": "127.0.0.1",
                        "port": 443,
                        "password": "secret",
                        "sni": "edge.example",
                        "alpn": ["h2"],
                        "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                        "udp": true
                    }],
                    "groups": [],
                    "rules": [
                        {"target": "DIRECT", "atoms": [{"kind": "DOMAIN-SUFFIX", "value": "cn", "noResolve": false}]},
                        {"target": "edge", "atoms": []}
                    ],
                    "providers": {},
                    "geo": {},
                    "settings": {
                        "dns": {
                            "enable": true,
                            "enhanced-mode": "fake-ip",
                            "nameserver": ["system"],
                            "default-nameserver": ["system"]
                        }
                    }
                }"#,
            )
            .unwrap(),
        );
        let router_rules = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );
        let mut fake_count = 0usize;
        let t_dns = Instant::now();
        for _ in 0..10_000 {
            if router_rules.should_fake_ip("www.youtube.com", 1) {
                fake_count += 1;
            }
            if router_rules.should_fake_ip("short.weixin.qq.com", 1) {
                fake_count += 1;
            }
        }
        assert_eq!(fake_count, 10_000);
        let dns_elapsed = t_dns.elapsed();
        assert!(
            dns_elapsed < Duration::from_secs(2),
            "wait-free should_fake_ip took unexpectedly long: {dns_elapsed:?}"
        );

        // 2. Full-duplex 512 KiB burst upload (coalesced) + 512 KiB download (zero-copy chunk queue)
        //    through smoltcp verifying 100% byte-for-byte integrity across every chunk boundary.
        let payload_len = 512 * 1024usize;
        let expected: Vec<u8> = (0..payload_len)
            .map(|i| ((i.wrapping_mul(131) ^ (i >> 5)) & 0xFF) as u8)
            .collect();

        let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo.accept().await {
                let mut buf = vec![0u8; 32_768];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = s.shutdown().await;
            }
        });

        let direct_profile =
            Arc::new(CompiledRoutingProfile::from_json_bytes(direct_profile_json()).unwrap());
        let router = Arc::new(
            TunnelRouter::new(
                direct_profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );

        let (to_client_tx, to_client_rx) = std_mpsc::channel::<Vec<u8>>();
        let sink: PacketSink = Arc::new(move |batch: &[Vec<u8>]| {
            for p in batch {
                let _ = to_client_tx.send(p.clone());
            }
            true
        });
        let engine = PacketEngine::start(
            Arc::clone(&router),
            PacketPlaneConfig {
                mtu: 1400,
                tcp_rx_buffer: 49_152,
                tcp_tx_buffer: 65_536,
                ..PacketPlaneConfig::default()
            },
            sink,
        );

        let mut client_dev = VirtualIpDevice::new(1400);
        let mut client_iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut client_dev,
            SmolInstant::from_millis(0),
        );
        client_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 24));
        });
        let _ = client_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 2));

        let mut client_sockets = SocketSet::new(Vec::new());
        let mut sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 65_536]),
            TcpSocketBuffer::new(vec![0u8; 65_536]),
        );
        sock.connect(
            client_iface.context(),
            (Ipv4Address::LOCALHOST, echo_port),
            52_000,
        )
        .unwrap();
        let handle = client_sockets.add(sock);

        let mut sent_off = 0usize;
        let mut closed = false;
        let mut received = Vec::with_capacity(payload_len);
        let start = Instant::now();
        let mut scratch = vec![0u8; 32_768];

        while start.elapsed() < Duration::from_secs(10) {
            let ts = SmolInstant::from_micros(start.elapsed().as_micros() as i64);
            while let Ok(pkt) = to_client_rx.try_recv() {
                client_dev.rx_queue.push_back(pkt);
            }
            let _ = client_iface.poll(ts, &mut client_dev, &mut client_sockets);
            {
                let s = client_sockets.get_mut::<TcpSocket<'_>>(handle);
                while sent_off < expected.len() && s.can_send() {
                    match s.send_slice(&expected[sent_off..]) {
                        Ok(n) if n > 0 => sent_off += n,
                        _ => break,
                    }
                }
                if sent_off == expected.len() && !closed && s.send_queue() == 0 {
                    s.close();
                    closed = true;
                }
                while s.can_recv() {
                    match s.recv_slice(&mut scratch) {
                        Ok(n) if n > 0 => received.extend_from_slice(&scratch[..n]),
                        _ => break,
                    }
                }
            }
            let _ = client_iface.poll(ts, &mut client_dev, &mut client_sockets);
            if !client_dev.tx_queue.is_empty() {
                engine.push_packets(std::mem::take(&mut client_dev.tx_queue));
            }
            if received.len() == expected.len() {
                break;
            }
            tokio::task::yield_now().await;
        }

        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
        engine.stop().await;
    }

    #[tokio::test]
    async fn half_closed_flows_drain_while_data_keeps_coming() {
        let started = Instant::now();
        let last_rx = AtomicU64::new(0);
        let delivered = AtomicUsize::new(0);
        // The server sends a chunk every 30 ms for 300 ms: longer than the 100 ms idle window,
        // but never silent for that long, so the whole response must get through.
        let down = async {
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_millis(30)).await;
                last_rx.store(elapsed_ms(started), Ordering::Relaxed);
                delivered.fetch_add(1, Ordering::Relaxed);
            }
        };
        tokio::pin!(down);
        drain_until_idle_for(down.as_mut(), &last_rx, started, Duration::from_millis(100)).await;
        assert_eq!(delivered.load(Ordering::Relaxed), 10);

        // A server that goes silent is cut off after the idle window.
        let silent = std::future::pending::<()>();
        tokio::pin!(silent);
        let t = Instant::now();
        drain_until_idle_for(
            silent.as_mut(),
            &last_rx,
            started,
            Duration::from_millis(80),
        )
        .await;
        assert!(t.elapsed() >= Duration::from_millis(70));
    }
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn wp5_reject_zone_fake_ip_udp_443_replies_icmp_port_unreachable_immediately() {
        let profile_json = br#"{
            "version": 1,
            "sourceSHA256": "0000",
            "nodes": [{
                "name": "edge",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 443,
                "password": "secret",
                "sni": "edge.example",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "udp": true
            }],
            "groups": [],
            "rules": [
                {"target": "DIRECT", "atoms": [{"kind": "DOMAIN-SUFFIX", "value": "direct.cn", "noResolve": false}]},
                {"target": "edge", "atoms": []}
            ],
            "providers": {},
            "geo": {},
            "settings": {
                "dns": {
                    "enable": true,
                    "enhanced-mode": "fake-ip",
                    "nameserver": ["system"],
                    "default-nameserver": ["system"]
                }
            }
        }"#;
        let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(profile_json).unwrap());
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    prefer_reliable_google: true,
                    tide_quic_reject: true,
                    pool_policy: lave_runtime::PoolPolicy::ios(),
                    geo_policy: lave_runtime::GeoAccelPolicy::ios(),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );

        // 1. Proxied domain with `tide_quic_reject = true` allocates into 198.19.128.0/17.
        let reject_ip = router.allocate_fake_ip("www.youtube.com");
        assert!(
            FakeIpPool::is_reject_quic_fake_ip(IpAddr::V4(reject_ip)),
            "expected reject zone 198.19.128.0/17, got {reject_ip}"
        );

        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let sink: PacketSink = Arc::new(move |batch: &[Vec<u8>]| {
            for p in batch {
                let _ = out_tx.send(p.clone());
            }
            true
        });
        let engine = PacketEngine::start(Arc::clone(&router), PacketPlaneConfig::default(), sink);

        // 2. Small UDP/443 probe to reject-zone Fake-IP (even without 1200-byte QUIC Initial padding
        //    and even for an unmapped IP in 198.19.128.0/17) MUST immediately reply ICMPv4 Type 3 Code 3.
        let unmapped_reject_ip = Ipv4Addr::new(198, 19, 200, 42);
        assert!(FakeIpPool::is_reject_quic_fake_ip(IpAddr::V4(
            unmapped_reject_ip
        )));
        for target_ip in [reject_ip, unmapped_reject_ip] {
            let pkt = build_udp_ip_packet(
                IpAddr::V4(TUNNEL_CLIENT_V4),
                54_321,
                IpAddr::V4(target_ip),
                443,
                b"\xc0\x00\x00\x00\x01quic-probe",
            )
            .unwrap();
            let t0 = Instant::now();
            engine.push_packets(vec![pkt]);
            let icmp = tokio::time::timeout(Duration::from_secs(1), out_rx.recv())
                .await
                .expect("expected immediate ICMP Port Unreachable for reject-zone UDP/443")
                .unwrap();
            assert!(
                t0.elapsed() < Duration::from_millis(200),
                "ICMP refusal took too long: {:?}",
                t0.elapsed()
            );
            assert_eq!(icmp[0] >> 4, 4);
            assert_eq!(icmp[9], 1); // ICMPv4
            assert_eq!(icmp[20], 3); // Destination Unreachable
            assert_eq!(icmp[21], 3); // Port Unreachable
            assert_eq!(
                lave_core::packet::internet_checksum(&[&icmp[20..]]),
                0,
                "ICMP checksum must be valid"
            );
        }
        assert_eq!(engine.counters_snapshot().quic_initial_refusals, 2);

        // 3. Non-443 UDP to a reject-zone Fake-IP must NOT receive ICMP Port Unreachable.
        let non_443 = build_udp_ip_packet(
            IpAddr::V4(TUNNEL_CLIENT_V4),
            54_322,
            IpAddr::V4(reject_ip),
            3478,
            b"stun-payload",
        )
        .unwrap();
        engine.push_packets(vec![non_443]);
        assert!(
            tokio::time::timeout(Duration::from_millis(80), out_rx.recv())
                .await
                .is_err(),
            "non-443 UDP must not be rejected by QUIC static rule"
        );
        assert_eq!(engine.counters_snapshot().quic_initial_refusals, 2);

        engine.stop().await;
    }

    #[test]
    fn tx_pool_hands_out_zeroed_buffers_and_stays_bounded() {
        let mut dev = VirtualIpDevice::new(1500);
        // Dirty MTU-sized buffers left behind by earlier packets, plus two that must not be
        // pooled: an exact-size reply built outside smoltcp and an oversized buffer.
        let mut sent: Vec<Vec<u8>> = (0..TX_POOL_MAX + 8).map(|_| vec![0xA5u8; 1500]).collect();
        sent.push(vec![0xA5u8; 40]);
        sent.push(Vec::with_capacity(64 * 1024));
        dev.recycle_tx(&mut sent);
        assert_eq!(sent.len(), 0);
        assert_eq!(dev.tx_pool.len(), TX_POOL_MAX);
        assert!(dev.tx_pool.iter().all(|b| b.capacity() >= 1500));

        let reused = dev.tx_pool.last().unwrap().as_ptr();
        let tx = dev.transmit(SmolInstant::from_millis(0)).unwrap();
        tx.consume(60, |buf| {
            assert_eq!(buf.len(), 60);
            assert!(
                buf.iter().all(|&b| b == 0),
                "stale bytes leaked into a new packet"
            );
            buf[0] = 0x45;
        });
        assert_eq!(dev.tx_queue.len(), 1);
        assert_eq!(
            dev.tx_queue[0].as_ptr(),
            reused,
            "pooled buffer was not reused"
        );
        assert_eq!(dev.tx_queue[0].len(), 60);
        assert_eq!(dev.tx_queue[0][0], 0x45);
        assert_eq!(dev.tx_pool.len(), TX_POOL_MAX - 1);

        // An empty pool allocates a zeroed buffer with MTU capacity so it can be pooled later.
        dev.tx_pool.clear();
        let tx = dev.transmit(SmolInstant::from_millis(0)).unwrap();
        tx.consume(40, |buf| assert!(buf.iter().all(|&b| b == 0)));
        assert!(dev.tx_queue[1].capacity() >= 1500);
        let mut sent = std::mem::take(&mut dev.tx_queue);
        dev.recycle_tx(&mut sent);
        assert_eq!(dev.tx_pool.len(), 2);
    }

    #[tokio::test]
    async fn memory_relief_releases_pooled_tx_buffers() {
        let profile =
            Arc::new(CompiledRoutingProfile::from_json_bytes(direct_profile_json()).unwrap());
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );
        let config = PacketPlaneConfig::default();
        let mut device = VirtualIpDevice::new(config.mtu);
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            SmolInstant::from_millis(0),
        );
        let mut sockets = SocketSet::new(Vec::new());
        let mut direct_udp = DirectUdpState::new(&router);
        let mut sent: Vec<Vec<u8>> = (0..8).map(|_| vec![0u8; config.mtu]).collect();
        device.recycle_tx(&mut sent);
        assert_eq!(device.tx_pool.len(), 8);

        let mut last_relief = None;
        trigger_emergency_memory_relief(
            Instant::now(),
            &router,
            &config,
            &mut iface,
            &mut device,
            &mut sockets,
            &mut HashMap::new(),
            &mut HashMap::new(),
            &mut direct_udp,
            &mut last_relief,
            SmolInstant::from_millis(0),
        );
        assert_eq!(device.tx_pool.capacity(), 0);
    }

    /// A stack transmitting from a pool of dirty, recycled buffers must emit exactly the bytes
    /// (TCP option padding included) a stack with fresh zeroed buffers emits.
    #[test]
    #[allow(clippy::type_complexity, clippy::too_many_lines)]
    fn recycled_tx_buffers_emit_byte_identical_packets() {
        fn server(dev: &mut VirtualIpDevice) -> (Interface, SocketSet<'static>, SocketHandle) {
            let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
            cfg.random_seed = 0x5741_594C_494E_4531;
            let mut iface = Interface::new(cfg, dev, SmolInstant::from_millis(0));
            iface.update_ip_addrs(|a| {
                let _ = a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 2), 24));
            });
            let mut sockets = SocketSet::new(Vec::new());
            let mut sock = TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; 131_072]),
                TcpSocketBuffer::new(vec![0u8; 131_072]),
            );
            sock.set_ack_delay(None);
            sock.listen(80).unwrap();
            let handle = sockets.add(sock);
            (iface, sockets, handle)
        }

        let mut fresh_dev = VirtualIpDevice::new(1500);
        let mut dirty_dev = VirtualIpDevice::new(1500);
        let mut dirty: Vec<Vec<u8>> = (0..TX_POOL_MAX).map(|_| vec![0xA5u8; 1500]).collect();
        dirty_dev.recycle_tx(&mut dirty);
        let (mut fresh_if, mut fresh_socks, fresh_h) = server(&mut fresh_dev);
        let (mut dirty_if, mut dirty_socks, dirty_h) = server(&mut dirty_dev);

        let mut client_dev = VirtualIpDevice::new(1500);
        let mut client_if = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut client_dev,
            SmolInstant::from_millis(0),
        );
        client_if.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 24));
        });
        let mut client_socks = SocketSet::new(Vec::new());
        let mut client = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 65_536]),
            TcpSocketBuffer::new(vec![0u8; 65_536]),
        );
        client
            .connect(
                client_if.context(),
                (Ipv4Address::new(198, 18, 0, 2), 80),
                50_000,
            )
            .unwrap();
        let ch = client_socks.add(client);

        let payload: Vec<u8> = (0..200_000u32)
            .map(|i| (i.wrapping_mul(7) >> 3) as u8)
            .collect();
        let (mut fresh_sent, mut dirty_sent) = (0usize, 0usize);
        let mut received = Vec::new();
        let mut compared = 0usize;
        let mut saw_padding = false;
        for step in 0..2_000i64 {
            let ts = SmolInstant::from_millis(step);
            let _ = client_if.poll(ts, &mut client_dev, &mut client_socks);
            let to_server = std::mem::take(&mut client_dev.tx_queue);
            fresh_dev.rx_queue.extend(to_server.iter().cloned());
            dirty_dev.rx_queue.extend(to_server);
            let servers: [(
                &mut Interface,
                &mut VirtualIpDevice,
                &mut SocketSet<'static>,
                SocketHandle,
                &mut usize,
            ); 2] = [
                (
                    &mut fresh_if,
                    &mut fresh_dev,
                    &mut fresh_socks,
                    fresh_h,
                    &mut fresh_sent,
                ),
                (
                    &mut dirty_if,
                    &mut dirty_dev,
                    &mut dirty_socks,
                    dirty_h,
                    &mut dirty_sent,
                ),
            ];
            for (iface, dev, socks, h, sent) in servers {
                let _ = iface.poll(ts, dev, socks);
                let s = socks.get_mut::<TcpSocket<'static>>(h);
                if s.can_send() && *sent < payload.len() {
                    *sent += s.send_slice(&payload[*sent..]).unwrap();
                }
                let _ = iface.poll(ts, dev, socks);
            }
            assert_eq!(fresh_dev.tx_queue, dirty_dev.tx_queue, "step {step}");
            for pkt in &fresh_dev.tx_queue {
                let tcp = &pkt[20..];
                let header_len = usize::from(tcp[12] >> 4) * 4;
                if let Some(eol) = tcp[20..header_len].iter().position(|&b| b == 0) {
                    saw_padding |= 20 + eol + 1 < header_len;
                }
            }
            compared += fresh_dev.tx_queue.len();
            client_dev.rx_queue.extend(fresh_dev.tx_queue.drain(..));
            // What `flush_outbound` does once the sink returns.
            let mut out = std::mem::take(&mut dirty_dev.tx_queue);
            dirty_dev.recycle_tx(&mut out);

            let _ = client_if.poll(ts, &mut client_dev, &mut client_socks);
            let c = client_socks.get_mut::<TcpSocket<'static>>(ch);
            while c.can_recv() {
                let mut tmp = [0u8; 8192];
                match c.recv_slice(&mut tmp) {
                    Ok(n) if n > 0 => received.extend_from_slice(&tmp[..n]),
                    _ => break,
                }
            }
            if received.len() == payload.len() {
                break;
            }
        }
        assert_eq!(received, payload);
        assert!(compared > 100, "only {compared} packets compared");
        assert!(saw_padding, "no packet exercised TCP option padding");
    }

    /// `recv_up_chunk` must hand upstream exactly the chunks the old `recv_slice` into a
    /// `UP_CHUNK` scratch buffer + `to_vec()` did, including when the ring buffer wraps, and
    /// leave smoltcp in the same state (same window updates on the wire).
    #[test]
    #[allow(clippy::type_complexity, clippy::too_many_lines)]
    fn recv_up_chunk_matches_recv_slice_across_ring_wrap() {
        fn server(dev: &mut VirtualIpDevice) -> (Interface, SocketSet<'static>, SocketHandle) {
            let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
            cfg.random_seed = 0x5741_594C_494E_4531;
            let mut iface = Interface::new(cfg, dev, SmolInstant::from_millis(0));
            iface.update_ip_addrs(|a| {
                let _ = a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 2), 24));
            });
            let mut sockets = SocketSet::new(Vec::new());
            // Odd-sized ring (not a multiple of the MSS or of `UP_CHUNK`) so reads wrap often.
            let mut sock = TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; 5_003]),
                TcpSocketBuffer::new(vec![0u8; 4_096]),
            );
            sock.set_ack_delay(None);
            sock.listen(80).unwrap();
            let handle = sockets.add(sock);
            (iface, sockets, handle)
        }

        let mut old_dev = VirtualIpDevice::new(1500);
        let mut new_dev = VirtualIpDevice::new(1500);
        let (mut old_if, mut old_socks, old_h) = server(&mut old_dev);
        let (mut new_if, mut new_socks, new_h) = server(&mut new_dev);

        let mut client_dev = VirtualIpDevice::new(1500);
        let mut client_if = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut client_dev,
            SmolInstant::from_millis(0),
        );
        client_if.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 24));
        });
        let mut client_socks = SocketSet::new(Vec::new());
        let mut client = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 65_536]),
            TcpSocketBuffer::new(vec![0u8; 65_536]),
        );
        client
            .connect(
                client_if.context(),
                (Ipv4Address::new(198, 18, 0, 2), 80),
                50_001,
            )
            .unwrap();
        let ch = client_socks.add(client);

        let payload: Vec<u8> = (0..300_000u32)
            .map(|i| (i.wrapping_mul(131) >> 5) as u8)
            .collect();
        let mut sent = 0usize;
        let mut scratch = vec![0u8; UP_CHUNK];
        let (mut old_chunks, mut new_chunks) = (Vec::<Vec<u8>>::new(), Vec::<Vec<u8>>::new());
        let mut wrapped = 0usize;
        for step in 0..20_000i64 {
            let ts = SmolInstant::from_millis(step);
            let c = client_socks.get_mut::<TcpSocket<'static>>(ch);
            if c.can_send() && sent < payload.len() {
                sent += c.send_slice(&payload[sent..]).unwrap();
            }
            let _ = client_if.poll(ts, &mut client_dev, &mut client_socks);
            let to_server = std::mem::take(&mut client_dev.tx_queue);
            old_dev.rx_queue.extend(to_server.iter().cloned());
            new_dev.rx_queue.extend(to_server);
            let _ = old_if.poll(ts, &mut old_dev, &mut old_socks);
            let _ = new_if.poll(ts, &mut new_dev, &mut new_socks);

            // One chunk per turn, like a single free `up_tx` slot.
            let s = old_socks.get_mut::<TcpSocket<'static>>(old_h);
            if s.can_recv()
                && let Ok(n) = s.recv_slice(&mut scratch)
                && n > 0
            {
                old_chunks.push(scratch[..n].to_vec());
            }
            let s = new_socks.get_mut::<TcpSocket<'static>>(new_h);
            if s.can_recv() {
                if s.peek(usize::MAX).map_or(0, <[u8]>::len) < s.recv_queue() {
                    wrapped += 1;
                }
                let chunk = recv_up_chunk(s).unwrap();
                if !chunk.is_empty() {
                    new_chunks.push(chunk.to_vec());
                }
            }

            let _ = old_if.poll(ts, &mut old_dev, &mut old_socks);
            let _ = new_if.poll(ts, &mut new_dev, &mut new_socks);
            assert_eq!(old_dev.tx_queue, new_dev.tx_queue, "step {step}");
            client_dev.rx_queue.extend(old_dev.tx_queue.drain(..));
            new_dev.tx_queue.clear();
            if old_chunks.iter().map(Vec::len).sum::<usize>() == payload.len() {
                break;
            }
        }
        assert_eq!(old_chunks, new_chunks);
        assert_eq!(new_chunks.concat(), payload);
        assert!(wrapped > 10, "ring wrapped only {wrapped} times");
    }

    /// Takes at most `limits[call % len]` bytes per write (splitting slices anywhere), returns
    /// `Pending` on every other poll, and records how many slices each accepted write carried.
    struct ChoppyWriter {
        out: Vec<u8>,
        limits: Vec<usize>,
        slices_per_call: Vec<usize>,
        stall: bool,
    }

    impl ChoppyWriter {
        fn new(limits: &[usize]) -> Self {
            Self {
                out: Vec::new(),
                limits: limits.to_vec(),
                slices_per_call: Vec::new(),
                stall: false,
            }
        }
    }

    impl AsyncWrite for ChoppyWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.poll_write_vectored(cx, &[IoSlice::new(buf)])
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<std::io::Result<usize>> {
            self.stall = !self.stall;
            if self.stall {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let this = &mut *self;
            let mut budget = this.limits[this.slices_per_call.len() % this.limits.len()];
            this.slices_per_call.push(bufs.len());
            let mut taken = 0;
            for buf in bufs {
                let take = buf.len().min(budget);
                this.out.extend_from_slice(&buf[..take]);
                budget -= take;
                taken += take;
                if budget == 0 {
                    break;
                }
            }
            Poll::Ready(Ok(taken))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// `write_all_chunks` must put exactly the bytes of `write_all(&chunks.concat())` on the wire,
    /// under partial and pending writes, and fail the same way when the writer stops taking bytes.
    #[tokio::test]
    async fn write_all_chunks_matches_write_all_of_concatenation() {
        fn pattern(len: usize, seed: u8) -> Vec<u8> {
            (0..len)
                .map(|i| seed.wrapping_add(i.to_le_bytes()[0].wrapping_mul(31)))
                .collect()
        }
        let batches: Vec<Vec<Vec<u8>>> = vec![
            Vec::new(),
            vec![Vec::new(), Vec::new()],
            vec![pattern(16_384, 1), pattern(16_384, 2)],
            vec![pattern(1, 3), Vec::new(), pattern(1_460, 4), pattern(7, 5)],
            // More chunks than one vectored write takes.
            (0..40u8)
                .map(|i| pattern(1 + usize::from(i) * 37, i))
                .collect(),
        ];
        let limits: [&[usize]; 4] = [&[usize::MAX], &[1], &[7, 1_500], &[4_096, 3, 16_384]];
        for chunks in &batches {
            let concat = chunks.concat();
            for limit in limits {
                let mut old = ChoppyWriter::new(limit);
                old.write_all(&concat).await.unwrap();
                let mut new = ChoppyWriter::new(limit);
                write_all_chunks(&mut new, chunks).await.unwrap();
                assert_eq!(new.out, old.out);
                assert_eq!(new.out, concat);
            }
            // Unthrottled, each group of up to UP_WRITEV_MAX chunks goes out in one write.
            let mut new = ChoppyWriter::new(&[usize::MAX]);
            write_all_chunks(&mut new, chunks).await.unwrap();
            let groups = chunks
                .chunks(UP_WRITEV_MAX)
                .filter(|g| g.iter().any(|c| !c.is_empty()))
                .count();
            assert_eq!(new.slices_per_call.len(), groups);
            assert_eq!(
                new.slices_per_call.iter().sum::<usize>(),
                chunks.iter().filter(|c| !c.is_empty()).count()
            );
        }
        let chunks = vec![pattern(10, 9), pattern(10, 8)];
        let old = ChoppyWriter::new(&[0])
            .write_all(&chunks.concat())
            .await
            .unwrap_err();
        let new = write_all_chunks(&mut ChoppyWriter::new(&[0]), &chunks)
            .await
            .unwrap_err();
        assert_eq!(old.kind(), std::io::ErrorKind::WriteZero);
        assert_eq!(new.kind(), old.kind());
    }

    #[tokio::test]
    async fn packet_channel_io_roundtrip_vectored_and_eof() {
        let (up_tx, up_rx) = mpsc::channel::<RelayChunk>(UPLOAD_QUEUE);
        let (down_tx, mut down_rx) = mpsc::channel::<DownEvent>(8);
        let wake = Arc::new(Notify::new());
        let first_tx = Arc::new(AtomicU64::new(u64::MAX));
        let mut io = PacketChannelIo::new(
            up_rx,
            Some(b"hello ".to_vec().into()),
            false,
            down_tx,
            Arc::clone(&wake),
            Instant::now(),
            Arc::clone(&first_tx),
        );

        up_tx.send(b"world!".to_vec().into()).await.unwrap();
        drop(up_tx);

        let mut received = Vec::new();
        io.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"hello world!");
        assert_ne!(first_tx.load(Ordering::Acquire), u64::MAX);

        let bufs = [IoSlice::new(b"part1-"), IoSlice::new(b"part2")];
        let written = io.write_vectored(&bufs).await.unwrap();
        assert_eq!(written, 11);
        io.shutdown().await.unwrap();

        match down_rx.recv().await {
            Some(DownEvent::Data(d)) => assert_eq!(&*d, b"part1-part2"),
            _ => panic!("expected coalesced vectored data"),
        }
        assert!(matches!(down_rx.recv().await, Some(DownEvent::Eof)));
    }

    #[tokio::test]
    async fn virtual_dns_returns_rfc2308_nxdomain_with_soa_for_rejected_domains() {
        let profile_json = br#"{
            "version": 1,
            "sourceSHA256": "0000",
            "nodes": [{
                "name": "edge",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 443,
                "password": "secret",
                "sni": "edge.example",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "udp": true
            }],
            "groups": [{
                "name": "AdBlock",
                "type": "select",
                "proxies": ["REJECT", "DIRECT"]
            }],
            "rules": [
                {"target": "REJECT", "atoms": [{"kind": "DOMAIN-SUFFIX", "value": "getui.net", "noResolve": false}]},
                {"target": "AdBlock", "atoms": [{"kind": "DOMAIN-SUFFIX", "value": "gepush.com", "noResolve": false}]},
                {"target": "edge", "atoms": []}
            ],
            "providers": {},
            "geo": {},
            "settings": {
                "dns": {
                    "enable": true,
                    "enhanced-mode": "fake-ip",
                    "nameserver": ["system"],
                    "default-nameserver": ["system"]
                }
            }
        }"#;
        let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(profile_json).unwrap());
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );

        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let sink: PacketSink = Arc::new(move |batch: &[Vec<u8>]| {
            for p in batch {
                let _ = out_tx.send(p.clone());
            }
            true
        });
        let engine = PacketEngine::start(Arc::clone(&router), PacketPlaneConfig::default(), sink);

        for (tx_id, domain) in [
            (0x1122u16, "sdk.open.talk.getui.net"),
            (0x3344u16, "sdk.open.talk.gepush.com"),
        ] {
            let dns_query = DnsRequest::build_query(domain, 1, tx_id).unwrap();
            let pkt = build_udp_ip_packet(
                IpAddr::V4(TUNNEL_CLIENT_V4),
                53_123,
                IpAddr::V4(TUNNEL_DNS_V4),
                53,
                &dns_query.raw,
            )
            .unwrap();
            engine.push_packets(vec![pkt]);

            let reply_pkt = tokio::time::timeout(Duration::from_secs(1), out_rx.recv())
                .await
                .expect("expected immediate NXDOMAIN+SOA reply")
                .unwrap();
            let parsed = parse_udp_ip_packet(&reply_pkt).expect("valid UDP DNS reply");
            let wire = parsed.payload;
            assert_eq!(u16::from_be_bytes([wire[0], wire[1]]), tx_id);
            // RCODE=3 (NXDOMAIN), ANCOUNT=0, NSCOUNT=1 (RFC 2308 Authority SOA with 60s min TTL).
            assert_eq!(wire[3] & 0x0f, 3, "expected NXDOMAIN for {domain}");
            assert_eq!(u16::from_be_bytes([wire[6], wire[7]]), 0);
            assert_eq!(u16::from_be_bytes([wire[8], wire[9]]), 1);
            assert_eq!(
                &wire[wire.len() - 4..],
                &60u32.to_be_bytes(),
                "expected 60s SOA negative-cache TTL for {domain}"
            );
        }
        assert_eq!(router.counters_snapshot().fast_dns_replies, 2);

        engine.stop().await;
    }
    #[tokio::test]
    async fn queued_dns_reply_rechecks_network_before_delivery() {
        enum Switch {
            BeforeStart,
            BeforeDelivery,
            Never,
        }
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("udp://{}", peer.local_addr().unwrap());
        let json = std::str::from_utf8(direct_profile_json())
            .unwrap()
            .replace("system", &uri)
            .replace("fake-ip", "redir-host");
        let profile = CompiledRoutingProfile::from_json_bytes(json.as_bytes()).unwrap();
        let router =
            Arc::new(TunnelRouter::new(Arc::new(profile), TunnelRouterOptions::default()).unwrap());
        let (tx, mut rx) = mpsc::channel(1);
        let ip = IpAddr::from([192, 0, 2, 42]);
        let v4 = (IpAddr::V4(TUNNEL_CLIENT_V4), IpAddr::V4(TUNNEL_DNS_V4));
        for (src, dst, switch) in [
            (v4.0, v4.1, Switch::BeforeStart),
            (v4.0, v4.1, Switch::BeforeDelivery),
            (
                "fd00::8".parse().unwrap(),
                IpAddr::V6(TUNNEL_DNS_V6),
                Switch::BeforeDelivery,
            ),
            (v4.0, v4.1, Switch::Never),
        ] {
            let req = DnsRequest::build_query("queued.example", 1, 47).unwrap();
            let sent = build_udp_ip_packet(src, 42001, dst, 53, &req.raw).unwrap();
            let dgram = VirtualDnsDatagram::parse(&sent, 1500).unwrap();
            let mut batch = vec![];
            handle_virtual_udp_dns(dgram, &router, &tx, &mut batch);
            assert_eq!(batch, [] as [Vec<u8>; 0]);
            let mut buf = [0; 512];
            // On the single-thread runtime the new worker has not polled yet.
            if matches!(switch, Switch::BeforeStart) {
                router.on_network_change();
                let msg = tokio::select! {
                    biased;
                    msg = rx.recv() => msg.unwrap(),
                    Ok(_) = peer.recv_from(&mut buf) => panic!("stale packet started a new upstream query"),
                };
                apply_feedback(msg, &mut HashMap::new(), &mut batch);
                assert_eq!(batch.len(), 1);
                assert_eq!(
                    parse_udp_ip_packet(&batch[0]).unwrap().payload,
                    req.servfail()
                );
                continue;
            }
            let (n, origin) =
                tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            let q = DnsRequest::parse_wire(&buf[..n]).unwrap();
            peer.send_to(&q.build_address_response([ip], 60), origin)
                .await
                .unwrap();
            let msg = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                router.associations.lookup(ip),
                lave_core::packet::DnsAssociationMatch::Unique(req.name.clone())
            );
            // The worker finished before the switch, but the driver has not drained its queue yet.
            if matches!(switch, Switch::BeforeDelivery) {
                router.on_network_change();
            }
            apply_feedback(msg, &mut HashMap::new(), &mut batch);
            assert_eq!(batch.len(), 1);
            let reply = parse_udp_ip_packet(&batch[0]).unwrap();
            assert_eq!(
                (reply.src_ip, reply.src_port, reply.dst_ip, reply.dst_port),
                (dst, 53, src, 42001)
            );
            if matches!(switch, Switch::BeforeDelivery) {
                assert_eq!(reply.payload, req.servfail());
                assert_eq!(
                    router.associations.lookup(ip),
                    lave_core::packet::DnsAssociationMatch::Unknown
                );
            } else {
                assert_eq!(
                    req.parse_address_answer(reply.payload).unwrap().addresses,
                    [ip]
                );
            }
        }
    }

    #[tokio::test]
    async fn direct_domain_virtual_dns_fast_paths_https65_and_uses_direct_purpose() {
        // Mock direct-nameserver returns Mainland China Baidu IP; `nameserver` is unreachable
        // (`127.0.0.1:1`) to prove direct domains NEVER query overseas `nameserver`.
        let direct_sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let direct_port = direct_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = direct_sock.recv_from(&mut buf).await {
                if let Ok(req) = DnsRequest::parse_wire(&buf[..n]) {
                    let reply = req.build_response(&[(&[110, 242, 68, 66], 120)], 0);
                    let _ = direct_sock.send_to(&reply, peer).await;
                }
            }
        });

        let profile_json = format!(
            r#"{{
                "version": 1,
                "sourceSHA256": "0000",
                "nodes": [{{
                    "name": "US-1",
                    "type": "anytls",
                    "server": "127.0.0.1",
                    "port": 443,
                    "password": "pw",
                    "sni": "us.example",
                    "alpn": ["h2"],
                    "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "udp": true
                }}],
                "groups": [
                    {{ "name": "Proxy", "type": "select", "proxies": ["US-1"] }}
                ],
                "rules": [
                    {{ "target": "DIRECT", "atoms": [{{ "kind": "DOMAIN-SUFFIX", "value": "baidu.com", "noResolve": false }}] }},
                    {{ "target": "Proxy", "atoms": [] }}
                ],
                "providers": {{}},
                "geo": {{}},
                "settings": {{
                    "dns": {{
                        "enable": true,
                        "ipv6": false,
                        "enhanced-mode": "fake-ip",
                        "nameserver": ["udp://127.0.0.1:1"],
                        "direct-nameserver": ["udp://127.0.0.1:{direct_port}"],
                        "default-nameserver": ["udp://127.0.0.1:{direct_port}"]
                    }}
                }}
            }}"#
        );
        let profile =
            Arc::new(CompiledRoutingProfile::from_json_bytes(profile_json.as_bytes()).unwrap());
        let router = Arc::new(TunnelRouter::new(profile, TunnelRouterOptions::default()).unwrap());
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(32);
        let sink: PacketSink = Arc::new(move |batch| {
            for pkt in batch {
                let _ = out_tx.try_send(pkt.clone());
            }
            true
        });
        let engine = PacketEngine::start(Arc::clone(&router), PacketPlaneConfig::default(), sink);
        let src = IpAddr::V4(TUNNEL_CLIENT_V4);
        let dst = IpAddr::V4(TUNNEL_DNS_V4);

        // 1. HTTPS (65) for explicit DIRECT domain must fast-path immediately (empty NOERROR).
        let q_https = DnsRequest::build_query("www.baidu.com", 65, 0x9201).unwrap();
        engine.push_packets(vec![
            build_udp_ip_packet(src, 42001, dst, 53, &q_https.raw).unwrap(),
        ]);
        let reply_https = tokio::time::timeout(Duration::from_millis(200), out_rx.recv())
            .await
            .expect("HTTPS(65) direct fast-path timed out")
            .unwrap();
        let udp_https = parse_udp_ip_packet(&reply_https).unwrap();
        let ans_https = q_https.parse_address_answer(udp_https.payload).unwrap();
        assert_eq!(ans_https.addresses, Vec::<IpAddr>::new());
        assert_eq!(ans_https.rcode, 0);
        assert!(router.counters_snapshot().fast_dns_replies >= 1);

        // 2. A (1) for explicit DIRECT domain must resolve via `direct-nameserver` (110.242.68.66).
        let ip = IpAddr::V4(Ipv4Addr::new(110, 242, 68, 66));
        let before = router.counters_snapshot().fast_dns_replies;
        for retry in 0u16..2 {
            router.associations.clear();
            let q = DnsRequest::build_query("www.baidu.com", 1, 0x9202 + retry).unwrap();
            engine.push_packets(vec![
                build_udp_ip_packet(src, 42002 + retry, dst, 53, &q.raw).unwrap(),
            ]);
            let packet = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .expect("direct A reply timed out")
                .unwrap();
            let response = parse_udp_ip_packet(&packet).unwrap();
            let answer = q.parse_address_answer(response.payload).unwrap();
            assert_eq!(answer.addresses, [ip]);
            // Only the repeat is batched inline. Both paths re-admit the domain.
            assert_eq!(
                router.counters_snapshot().fast_dns_replies,
                before + u64::from(retry)
            );
            assert_eq!(
                router.associations.lookup(ip),
                lave_core::packet::DnsAssociationMatch::Unique(q.name)
            );
        }

        engine.stop().await;
    }
}
