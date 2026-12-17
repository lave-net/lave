//! Transparent proxy servers for `OpenWrt` (`nftables` L4 TPROXY TCP/UDP + TCP Redirect).
//!
//! Features:
//! - Zero-copy TPROXY TCP listener (IPv4 + IPv6) with bounded TLS SNI (ECH-aware) & HTTP Host sniffing
//!   coalesced straight into Lave's 0-RTT `AnyTLS` warm session pool!
//! - TPROXY UDP listener (IPv4 + IPv6) with `IP_ORIGDSTADDR` / `IPV6_ORIGDSTADDR`, Full-Cone direct
//!   NAT, proxied `AnyTLS UoT v2` / chained `SOCKS5`, and QUIC-over-TCP refusal for YouTube/4K
//! - TCP Redirect fallback (`SO_ORIGINAL_DST`) for older routers without `kmod-nft-tproxy`

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use lave_core::packet::FakeIpPool;
use lave_core::sniff::{sniff_initial_payload, tls_client_hello_expected_len};
use lave_core::socks::{Address, SocksTarget};
use lave_runtime::{FlowWaterfallTrace, TunnelRouter, UdpSessionSender};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc::error::TrySendError, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::linux_sys::{
    TproxyUdpScratch, create_tproxy_tcp_listener, create_tproxy_udp_reply_socket,
    create_tproxy_udp_socket, get_original_dst_tcp, recv_tproxy_udp_batch, send_tproxy_udp_reply,
    tune_accepted_client_tcp,
};
use crate::mixed_proxy::{DataPlaneStats, relay_established_tcp, reset_on_drop};

pub(crate) mod pending;

const SNIFF_WAIT: Duration = Duration::from_millis(8);
const SNIFF_BUF_CAP: usize = 4096;
const UDP_SESSION_IDLE: Duration = Duration::from_secs(60);

/// Running transparent TCP server (TPROXY or Redirect) across IPv4 and optional IPv6.
pub struct TransparentTcpServer {
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    _self_regs: Vec<lave_runtime::local_guard::ListenRegistration>,
}

impl std::fmt::Debug for TransparentTcpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransparentTcpServer")
            .field("listeners", &self.tasks.len())
            .finish_non_exhaustive()
    }
}

impl TransparentTcpServer {
    pub fn start_tproxy(
        port: u16,
        dual_stack: bool,
        router: &Arc<ArcSwap<TunnelRouter>>,
        stats: &Arc<DataPlaneStats>,
        max_connections: usize,
    ) -> std::io::Result<Self> {
        let mut listeners = Vec::new();
        listeners.push((
            create_tproxy_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))?,
            true,
        ));
        if dual_stack {
            match create_tproxy_tcp_listener(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                port,
            )) {
                Ok(v6) => listeners.push((v6, true)),
                Err(e) => eprintln!("laved: warning: TPROXY IPv6 TCP bind [::]:{port} failed: {e}"),
            }
        }
        Ok(Self::spawn_acceptors(
            listeners,
            router,
            stats,
            max_connections,
        ))
    }

    pub async fn start_redirect(
        port: u16,
        dual_stack: bool,
        router: &Arc<ArcSwap<TunnelRouter>>,
        stats: &Arc<DataPlaneStats>,
        max_connections: usize,
    ) -> std::io::Result<Self> {
        let mut listeners = Vec::new();
        let v4 =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)).await?;
        listeners.push((v4, false));
        if dual_stack {
            // `[::]` without IPV6_V6ONLY collides with the IPv4 listener above (EADDRINUSE).
            match bind_v6only_listener(port) {
                Ok(v6) => listeners.push((v6, false)),
                Err(e) => eprintln!("laved: redirect IPv6 listener on [::]:{port} failed: {e}"),
            }
        }
        Ok(Self::spawn_acceptors(
            listeners,
            router,
            stats,
            max_connections,
        ))
    }

    fn spawn_acceptors(
        listeners: Vec<(TcpListener, bool)>,
        router: &Arc<ArcSwap<TunnelRouter>>,
        stats: &Arc<DataPlaneStats>,
        max_connections: usize,
    ) -> Self {
        let permits = Arc::new(Semaphore::new(max_connections.max(1)));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::with_capacity(listeners.len());
        let self_regs = listeners
            .iter()
            .filter_map(|(l, _)| l.local_addr().ok())
            .map(lave_runtime::local_guard::register_listen_socket)
            .collect();

        for (listener, is_tproxy) in listeners {
            let r = Arc::clone(router);
            let s = Arc::clone(stats);
            let p = Arc::clone(&permits);
            let mut stop = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        biased;
                        _ = stop.changed() => break,
                        res = listener.accept() => res,
                    };
                    let Ok((stream, _peer)) = accepted else {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    };
                    let Ok(permit) = Arc::clone(&p).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let router_ref = Arc::clone(&r);
                    let stats_ref = Arc::clone(&s);
                    let mut conn_stop = stop.clone();
                    stats_ref.active_tcp.fetch_add(1, Ordering::Relaxed);
                    tokio::spawn(async move {
                        let _permit = permit;
                        tokio::select! {
                            biased;
                            _ = conn_stop.changed() => {}
                            () = handle_transparent_tcp(
                                stream,
                                is_tproxy,
                                router_ref,
                                Arc::clone(&stats_ref),
                            ) => {}
                        }
                        stats_ref.active_tcp.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            }));
        }

        Self {
            shutdown_tx,
            tasks,
            _self_regs: self_regs,
        }
    }

    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for TransparentTcpServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_transparent_tcp(
    mut client: TcpStream,
    is_tproxy: bool,
    router_holder: Arc<ArcSwap<TunnelRouter>>,
    stats: Arc<DataPlaneStats>,
) {
    let mut trace = FlowWaterfallTrace::new_at_accept();
    let _ = client.set_nodelay(true);
    tune_accepted_client_tcp(&client);
    let orig_dst = if is_tproxy {
        let Ok(addr) = client.local_addr() else {
            return;
        };
        addr
    } else {
        let Ok(addr) = get_original_dst_tcp(&client) else {
            return;
        };
        addr
    };
    if orig_dst.port() == 0 {
        return;
    }

    let router = router_holder.load_full();
    let canonical_ip = orig_dst.ip().to_canonical();
    let raw_target = SocksTarget {
        address: match canonical_ip {
            IpAddr::V4(v4) => Address::Ipv4(v4),
            IpAddr::V6(v6) => Address::Ipv6(v6),
        },
        port: orig_dst.port(),
    };

    // Short initial peek on stack buffer (zero heap alloc per accept) for 0-RTT ClientHello
    // coalescing + TLS SNI / HTTP Host sniffing.
    let known_fake_ip = router.fake_ip.has_mapping(canonical_ip);

    let mut early_buf = [0u8; SNIFF_BUF_CAP];
    let mut early_len = if router.tide_warm_pool() && known_fake_ip {
        // WP3: Fake-IP flows already know the target domain; skip the 8 ms sniff wait and
        // opportunistically coalesce only bytes already queued in the kernel socket buffer.
        match client.try_read(&mut early_buf) {
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => 0,
            Err(_) => return,
        }
    } else {
        match timeout(SNIFF_WAIT, client.read(&mut early_buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return,
            Err(_) => 0,
        }
    };
    if early_len > 0 {
        trace.mark_first_client_byte();
    }
    // P1-11: Post-quantum Chrome/Firefox ClientHellos (X25519MLKEM768 ~1.8 KiB) span 2 TCP
    // segments. If segment 1 didn't contain SNI yet and the TLS record header indicates more
    // bytes are coming, wait up to 15 ms to coalesce the 2nd segment cleanly!
    let mut sniffed = sniff_initial_payload(&early_buf[..early_len]);
    if !known_fake_ip
        && sniffed.is_none()
        && let Some(expected) = tls_client_hello_expected_len(&early_buf[..early_len])
    {
        let target_len = expected.min(SNIFF_BUF_CAP);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(15);
        while early_len < target_len {
            let Ok(Ok(n)) = tokio::time::timeout_at(
                deadline,
                client.read(&mut early_buf[early_len..target_len]),
            )
            .await
            else {
                break;
            };
            if n == 0 {
                break;
            }
            early_len += n;
            sniffed = sniff_initial_payload(&early_buf[..early_len]);
            if sniffed.is_some() {
                break;
            }
        }
    }
    let early_slice = &early_buf[..early_len];

    // ECH protection (matches Build 32 packet-plane semantics): when a valid Fake-IP mapping
    // already exists and the ClientHello carries an ECH extension or was truncated before all
    // extensions could be scanned, keep the real mapped domain.
    let sniffed_domain = sniffed
        .as_ref()
        .filter(|s| !known_fake_ip || !(s.ech_offered || s.truncated))
        .map(|s| &s.domain);
    trace.mark_sniff_done();

    let client_ip = client.peer_addr().ok().map(|a| a.ip().to_canonical());
    let started = Instant::now();
    let mut hello_route = None;
    match router
        .dial_tcp_for_relay(
            &raw_target,
            sniffed_domain,
            early_slice,
            &mut trace,
            client_ip,
            Some(&mut hello_route),
        )
        .await
    {
        Ok((egress, domain_hint, early_sent)) => {
            relay_established_tcp(
                client,
                egress,
                &router,
                &raw_target,
                domain_hint.as_deref(),
                early_slice,
                early_sent,
                started,
                &stats,
                trace,
                hello_route,
            )
            .await;
        }
        Err(lave_runtime::RuntimeError::SilentDrop) => {}
        Err(_) => reset_on_drop(&client),
    }
}

fn bind_v6only_listener(port: u16) -> std::io::Result<TcpListener> {
    use socket2::{Domain as SockDomain, Protocol, Socket, Type};
    let sock = Socket::new(SockDomain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_only_v6(true)?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port).into())?;
    sock.listen(1024)?;
    TcpListener::from_std(sock.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpFlowKey {
    client: SocketAddr,
    orig_dst: SocketAddr,
}

struct ActiveUdpRelay {
    sender: UdpSessionSender,
    /// A reply holds only a weak reference. Eviction invalidates its return path.
    last_active_ms: Arc<AtomicU64>,
    /// Session generation: a closing relay may only evict the entry it created, never a newer
    /// session that reused the same `(client, orig_dst)` key after an idle sweep.
    generation: u64,
}

static NEXT_UDP_GENERATION: AtomicU64 = AtomicU64::new(1);

enum UdpFlowEntry {
    /// Egress resolution is in-flight; buffer burst packets instead of spawning duplicate sessions.
    Pending {
        queued: pending::Burst<'static>,
        last_active_ms: u64,
        generation: u64,
    },
    Active(ActiveUdpRelay),
}

impl UdpFlowEntry {
    fn last_active_ms(&self) -> u64 {
        match self {
            Self::Pending { last_active_ms, .. } => *last_active_ms,
            Self::Active(a) => a.last_active_ms.load(Ordering::Relaxed),
        }
    }
}

type UdpFlows = HashMap<UdpFlowKey, UdpFlowEntry>;

/// Only return a generation for the packet that should start resolution.
/// A full live relay drops a packet. A dead one must not be kept alive by
/// continuous ingress, even if its close callback is still waiting for the lock.
fn dispatch_udp(
    map: &mut UdpFlows,
    key: UdpFlowKey,
    payload: &[u8],
    now: u64,
    max_sessions: usize,
    stats: &DataPlaneStats,
) -> Option<u64> {
    let replaced = match map.get_mut(&key) {
        Some(UdpFlowEntry::Active(entry)) => match entry.sender.try_send_slice(payload) {
            Err(TrySendError::Closed(())) => true,
            result => {
                if matches!(result, Err(TrySendError::Full(()))) {
                    pending::record(key.orig_dst.port(), pending::Event::QueueFull);
                }
                entry.last_active_ms.fetch_max(now, Ordering::Relaxed);
                return None;
            }
        },
        Some(UdpFlowEntry::Pending {
            queued,
            last_active_ms,
            ..
        }) => {
            *last_active_ms = now;
            queued.push(payload);
            return None;
        }
        None => {
            map.len() >= max_sessions.max(1)
                && map
                    .iter()
                    .min_by_key(|(_, v)| v.last_active_ms())
                    .map(|(k, _)| *k)
                    .is_some_and(|oldest| map.remove(&oldest).is_some())
        }
    };
    let generation = NEXT_UDP_GENERATION.fetch_add(1, Ordering::Relaxed);
    map.insert(
        key,
        UdpFlowEntry::Pending {
            queued: pending::Burst::for_port(key.orig_dst.port()),
            last_active_ms: now,
            generation,
        },
    );
    if !replaced {
        stats.active_udp.fetch_add(1, Ordering::Relaxed);
    }
    Some(generation)
}

/// Validate ownership before spawning. Publish only after the initial burst
/// has been queued in order. An immediately failing task takes this same
/// lock in its close callback, so it cannot miss its own active entry.
fn activate_udp(
    sessions: &Mutex<UdpFlows>,
    key: UdpFlowKey,
    generation: u64,
    last_active_ms: Arc<AtomicU64>,
    spawn: impl FnOnce() -> UdpSessionSender,
) {
    let mut map = sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(entry) = map.get_mut(&key) else {
        return;
    };
    let UdpFlowEntry::Pending {
        queued,
        generation: pending,
        ..
    } = entry
    else {
        return;
    };
    if *pending != generation {
        return;
    }
    let sender = spawn();
    queued.flush(&sender);
    *entry = UdpFlowEntry::Active(ActiveUdpRelay {
        sender,
        last_active_ms,
        generation,
    });
}

fn close_udp(
    sessions: &Mutex<UdpFlows>,
    key: UdpFlowKey,
    generation: u64,
    stats: &DataPlaneStats,
    failure: Option<pending::Failure>,
) {
    let mut map = sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let current = match map.get(&key) {
        Some(UdpFlowEntry::Active(a)) => a.generation,
        Some(UdpFlowEntry::Pending { generation, .. }) => *generation,
        None => return,
    };
    if current == generation {
        let removed = map.remove(&key);
        dec_active_udp(stats, 1);
        drop(map);
        if let (Some(UdpFlowEntry::Pending { mut queued, .. }), Some(why)) = (removed, failure) {
            queued.abort(why);
        }
    }
}

/// Running TPROXY UDP server across IPv4 and optional IPv6.
pub struct TransparentUdpServer {
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    _self_regs: Vec<lave_runtime::local_guard::ListenRegistration>,
}

impl std::fmt::Debug for TransparentUdpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransparentUdpServer")
            .field("listeners", &self.tasks.len())
            .finish_non_exhaustive()
    }
}

impl TransparentUdpServer {
    pub fn start(
        port: u16,
        dual_stack: bool,
        routing_mark: u32,
        router: &Arc<ArcSwap<TunnelRouter>>,
        stats: &Arc<DataPlaneStats>,
        max_udp_sessions: usize,
    ) -> std::io::Result<Self> {
        let mut sockets = Vec::new();
        sockets.push(create_tproxy_udp_socket(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port,
        ))?);
        if dual_stack {
            match create_tproxy_udp_socket(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port))
            {
                Ok(v6) => sockets.push(v6),
                Err(e) => eprintln!("laved: warning: TPROXY IPv6 UDP bind [::]:{port} failed: {e}"),
            }
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::with_capacity(sockets.len());
        let self_regs = sockets
            .iter()
            .filter_map(|s| s.local_addr().ok())
            .map(lave_runtime::local_guard::register_listen_socket)
            .collect();

        for sock in sockets {
            let r = Arc::clone(router);
            let s = Arc::clone(stats);
            let mut stop = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                run_tproxy_udp_loop(sock, routing_mark, r, s, max_udp_sessions, &mut stop).await;
            }));
        }

        Ok(Self {
            shutdown_tx,
            tasks,
            _self_regs: self_regs,
        })
    }

    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for TransparentUdpServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

fn dec_active_udp(stats: &DataPlaneStats, n: usize) {
    let mut cur = stats.active_udp.load(Ordering::Relaxed);
    while cur > 0 {
        let next = cur.saturating_sub(n);
        match stats.active_udp.compare_exchange_weak(
            cur,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn run_tproxy_udp_loop(
    sock: tokio::net::UdpSocket,
    routing_mark: u32,
    router_holder: Arc<ArcSwap<TunnelRouter>>,
    stats: Arc<DataPlaneStats>,
    max_sessions: usize,
    stop: &mut watch::Receiver<bool>,
) {
    let sessions = Arc::new(Mutex::new(UdpFlows::new()));
    let loop_epoch = Instant::now();
    let idle_limit_ms = u64::try_from(UDP_SESSION_IDLE.as_millis()).unwrap_or(60_000);
    // Reusable 32-packet batch arena (8 KiB/slot handles large EDNS0 & fragmented UDP cleanly).
    let mut batch_scratch = TproxyUdpScratch::new();
    let mut batch_bufs: Vec<Vec<u8>> = (0..32).map(|_| vec![0u8; 8192]).collect();
    let mut batch_out: Vec<(usize, usize, SocketAddr, SocketAddr)> = Vec::with_capacity(32);
    let mut sweep = tokio::time::interval(Duration::from_secs(15));

    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            _ = sweep.tick() => {
                let now_ms = u64::try_from(loop_epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
                let mut map = sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let before = map.len();
                map.retain(|_, v| now_ms.saturating_sub(v.last_active_ms()) <= idle_limit_ms);
                let removed = before.saturating_sub(map.len());
                if removed > 0 {
                    dec_active_udp(&stats, removed);
                }
            }
            res = recv_tproxy_udp_batch(&sock, &mut batch_scratch, &mut batch_bufs, &mut batch_out) => {
                if !matches!(res, Ok(n) if n > 0) {
                    continue;
                }
                let batch_now_ms =
                    u64::try_from(loop_epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
                for &(slot, n, client, orig_dst) in &batch_out {
                    if n == 0 || orig_dst.port() == 0 {
                        continue;
                    }
                    let bytes = &batch_bufs[slot][..n];
                    stats.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                    let key = UdpFlowKey { client, orig_dst };
                    let pending = {
                        let mut map = sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        dispatch_udp(&mut map, key, bytes, batch_now_ms, max_sessions, &stats)
                    };
                    let Some(generation) = pending else { continue };

                    // New UDP session: canonicalize IPv4-mapped IPv6 and check QUIC-over-TCP refusal.
                    let router = router_holder.load_full();
                    let canonical_dst_ip = orig_dst.ip().to_canonical();
                    let raw_target = SocksTarget {
                        address: match canonical_dst_ip {
                            IpAddr::V4(v4) => Address::Ipv4(v4),
                            IpAddr::V6(v6) => Address::Ipv6(v6),
                        },
                        port: orig_dst.port(),
                    };
                    if orig_dst.port() == 443
                        && let Some(domain) = router.associated_domain(&raw_target)
                        && router.prefers_reliable_https_with_ip(
                            &domain,
                            (!FakeIpPool::is_fake_ip(canonical_dst_ip)).then_some(canonical_dst_ip),
                        )
                    {
                        if router.tide_quic_reject() && !FakeIpPool::is_fake_ip(canonical_dst_ip) {
                            tokio::task::spawn_blocking(move || {
                                crate::linux_sys::add_quic_reject_ip(canonical_dst_ip);
                            });
                        }
                        close_udp(&sessions, key, generation, &stats, Some(pending::Failure::Denied));
                        continue;
                    }

                    let payload = bytes.to_vec();
                    let sessions_weak = Arc::downgrade(&sessions);
                    let stats_ref = Arc::clone(&stats);
                    let stop_check = stop.clone();
                    tokio::spawn(async move {
                        let plan = match router.plan_udp_for_client(&raw_target, Some(client.ip().to_canonical())).await {
                            Ok(plan) => plan,
                            Err(err) => {
                                if let Some(sessions_ref) = sessions_weak.upgrade() {
                                    close_udp(&sessions_ref, key, generation, &stats_ref, Some(pending::Failure::from(&err)));
                                }
                                return;
                            }
                        };
                        if *stop_check.borrow() {
                            return;
                        }
                        // Bind a single reusable transparent reply socket for this UDP flow (zero per-packet socket churn).
                        let cached_reply_sock =
                            create_tproxy_udp_reply_socket(orig_dst, routing_mark).ok();
                        let reply_stats = Arc::clone(&stats_ref);
                        let now_ms =
                            u64::try_from(loop_epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
                        let last_active_ms = Arc::new(AtomicU64::new(now_ms));
                        let reply_active_ms = Arc::downgrade(&last_active_ms);
                        let Some(sessions_ref) = sessions_weak.upgrade() else { return };
                        activate_udp(&sessions_ref, key, generation, last_active_ms, || plan.spawn_borrowed(
                            Some(payload),
                            move |reply_payload| {
                                let Some(active) = reply_active_ms.upgrade() else {
                                    pending::record(orig_dst.port(), pending::Event::RetiredReply);
                                    return;
                                };
                                let rx_ms = u64::try_from(loop_epoch.elapsed().as_millis())
                                    .unwrap_or(u64::MAX);
                                active.fetch_max(rx_ms, Ordering::Relaxed);
                                let delivered = if let Some(ref sock) = cached_reply_sock {
                                    sock.send_to(reply_payload, client).is_ok()
                                } else {
                                    send_tproxy_udp_reply(orig_dst, client, reply_payload, routing_mark).is_ok()
                                };
                                if delivered {
                                    reply_stats.bytes_down.fetch_add(reply_payload.len() as u64, Ordering::Relaxed);
                                } else {
                                    pending::record(orig_dst.port(), pending::Event::SendError);
                                }
                            },
                            move || {
                                if let Some(sref) = sessions_weak.upgrade() {
                                    close_udp(&sref, key, generation, &stats_ref, None);
                                }
                            },
                        ));
                    });
                }
            }
        }
    }

    // Explicitly drop all active senders on loop shutdown so every spawned UDP relay task & FD
    // exits immediately (no leaked tasks or `Arc` reference cycles).
    let cleared = {
        let mut map = sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let n = map.len();
        map.clear();
        n
    };
    if cleared > 0 {
        dec_active_udp(&stats, cleared);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lave_runtime::{UdpBudget, UdpEgress, spawn_udp_session};

    fn key(port: u16) -> UdpFlowKey {
        UdpFlowKey {
            client: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            orig_dst: SocketAddr::from((Ipv4Addr::LOCALHOST, 3478)),
        }
    }

    fn direct(port: u16, closed: impl FnOnce() + Send + 'static) -> UdpSessionSender {
        spawn_udp_session(
            SocksTarget::from_host_port("127.0.0.1", port).unwrap(),
            UdpEgress::Direct {
                dial_ip: Ipv4Addr::LOCALHOST.into(),
                port,
                tos: 0,
            },
            Some(vec![0]),
            Arc::new(UdpBudget::default()),
            |_| {},
            closed,
        )
    }

    #[test]
    fn stale_resolution_cannot_start_or_end_a_reused_udp_flow() {
        let sessions = Mutex::new(UdpFlows::new());
        let stats = DataPlaneStats::default();
        let a = key(10001);
        let b = key(10002);
        let send =
            |k, t| dispatch_udp(&mut sessions.lock().unwrap(), k, &[0], t, 1, &stats).unwrap();
        let old = send(a, 1);
        let other = send(b, 2);
        let current = send(a, 3);
        for (k, generation) in [(a, old), (b, other)] {
            activate_udp(&sessions, k, generation, Arc::default(), || {
                panic!("stale relay started")
            });
            close_udp(
                &sessions,
                k,
                generation,
                &stats,
                Some(pending::Failure::Plan),
            );
        }
        assert_eq!(stats.active_udp.load(Ordering::Relaxed), 1);
        close_udp(&sessions, a, current, &stats, None);
        close_udp(&sessions, a, current, &stats, None);
        assert_eq!(stats.active_udp.load(Ordering::Relaxed), 0);
        assert!(sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn udp_activation_flushes_bounded_burst_before_live_traffic() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let sessions = Mutex::new(UdpFlows::new());
        let stats = DataPlaneStats::default();
        let k = key(10003);
        let push = |i| {
            dispatch_udp(
                &mut sessions.lock().unwrap(),
                k,
                &[i],
                u64::from(i),
                1,
                &stats,
            )
        };
        let generation = push(0).unwrap();
        for i in 1..=pending::LIMIT + 1 {
            assert!(push(i as u8).is_none());
        }
        activate_udp(&sessions, k, generation, Arc::default(), || {
            assert!(sessions.try_lock().is_err());
            direct(port, || {})
        });
        assert!(push(99).is_none());
        timeout(Duration::from_secs(2), async {
            for expected in (0..=pending::LIMIT as u8).chain([99]) {
                let mut buf = [0; 2];
                assert_eq!(socket.recv(&mut buf).await.unwrap(), 1);
                assert_eq!(buf[0], expected);
            }
        })
        .await
        .unwrap();
        assert_eq!(stats.active_udp.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn closed_udp_mailbox_restarts_on_the_very_next_packet() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sessions = Mutex::new(UdpFlows::new());
        let stats = DataPlaneStats::default();
        let k = key(10004);
        let push = |i| {
            dispatch_udp(
                &mut sessions.lock().unwrap(),
                k,
                &[i],
                u64::from(i),
                1,
                &stats,
            )
        };
        let generation = push(0).unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        activate_udp(&sessions, k, generation, Arc::default(), || {
            // Stop the receiver, but hold back its map removal.
            direct(socket.local_addr().unwrap().port(), move || {
                let _ = tx.send(());
            })
        });
        let old = {
            let mut guard = sessions.lock().unwrap();
            let UdpFlowEntry::Active(a) = guard.get_mut(&k).unwrap() else {
                unreachable!()
            };
            // Force a socket error without relying on platform ICMP behavior.
            let old = a.sender.clone();
            assert!(old.try_send(vec![0; 65536]));
            old
        };
        timeout(Duration::from_secs(2), rx).await.unwrap().unwrap();
        assert!(matches!(
            old.try_send_slice(&[1]),
            Err(TrySendError::Closed(()))
        ));
        let next = push(1).unwrap();
        assert_ne!(generation, next);
        close_udp(
            &sessions,
            k,
            generation,
            &stats,
            Some(pending::Failure::Plan),
        );
        assert!(push(2).is_none());
        assert_eq!(stats.active_udp.load(Ordering::Relaxed), 1);
    }
}
