//! Unified `SOCKS5` (RFC 1928) + `HTTP/1.1` (`CONNECT` & forward) mixed proxy server
//! backed by hot-swappable `ArcSwap<TunnelRouter>`.

pub(crate) mod first_reply;
pub(crate) mod hello;

use lave_runtime::{DownlinkDrain, RelayBurst, RelayChunk};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use lave_core::socks::{
    ReplyCode, SOCKS5_VERSION, SocksTarget, encode_reply, parse_connect_header,
    reply_code_for_direct_error,
};
use lave_runtime::anytls_client::{
    AnyTlsFrameEvent, AnyTlsReader, AnyTlsWriter, relay_tcp_over_anytls,
};
use lave_runtime::{
    EgressTcpStream, FlowWaterfallTrace, RuntimeError, SessionSource, TrafficStage, TunnelRouter,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const POOLED_FIRST_EVENT_DEADLINE: Duration = Duration::from_millis(1800);
const MAX_REPLAY_BYTES: usize = 16_384;
const MAX_HTTP_HEADER_BYTES: usize = 16_384;

/// Default max concurrent kernel `splice(2)` DIRECT relays (each uses 2 pipes / 4 fds).
const SPLICE_MAX_CONCURRENT_NORMAL: usize = 512;
/// Bounded `splice(2)` relay budget for `low_memory` routers (≤ 256 MiB RAM; shrinks pipe capacity).
const SPLICE_MAX_CONCURRENT_LOW_MEMORY: usize = 32;

/// Shared byte & active-flow counters across all data-plane listeners (`Mixed`, `TPROXY`, `Redirect`).
#[derive(Debug)]
pub struct DataPlaneStats {
    pub active_tcp: AtomicUsize,
    pub active_udp: AtomicUsize,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub low_memory: bool,
    pub splice_permits: Arc<Semaphore>,
}

impl Default for DataPlaneStats {
    fn default() -> Self {
        Self::new(false)
    }
}

impl DataPlaneStats {
    #[must_use]
    pub fn new(low_memory: bool) -> Self {
        let cap = if low_memory {
            SPLICE_MAX_CONCURRENT_LOW_MEMORY
        } else {
            SPLICE_MAX_CONCURRENT_NORMAL
        };
        Self {
            active_tcp: AtomicUsize::new(0),
            active_udp: AtomicUsize::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            low_memory,
            splice_permits: Arc::new(Semaphore::new(cap)),
        }
    }
}

/// Running mixed SOCKS5 + HTTP proxy listener.
pub struct MixedProxyServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
    _self_reg: lave_runtime::local_guard::ListenRegistration,
}

impl std::fmt::Debug for MixedProxyServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MixedProxyServer")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl MixedProxyServer {
    pub async fn start(
        listen_addr: SocketAddr,
        router: Arc<ArcSwap<TunnelRouter>>,
        stats: Arc<DataPlaneStats>,
        max_connections: usize,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let permits = Arc::new(Semaphore::new(max_connections.max(1)));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let accept_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let Ok((client, _)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    drop(client);
                    continue;
                };
                let r = Arc::clone(&router);
                let s = Arc::clone(&stats);
                let mut stop = shutdown_rx.clone();
                s.active_tcp.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _permit = permit;
                    tokio::select! {
                        biased;
                        _ = stop.changed() => {}
                        () = handle_mixed_client(client, r, Arc::clone(&s)) => {}
                    }
                    s.active_tcp.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });

        Ok(Self {
            local_addr,
            shutdown_tx,
            accept_task: Some(accept_task),
            _self_reg: lave_runtime::local_guard::register_listen_socket(local_addr),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.accept_task.take() {
            h.abort();
            let _ = h.await;
        }
    }
}

impl Drop for MixedProxyServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

pub(crate) fn reset_on_drop(client: &TcpStream) {
    let _ = socket2::SockRef::from(client).set_linger(Some(Duration::ZERO));
}

async fn handle_mixed_client(
    client: TcpStream,
    router_holder: Arc<ArcSwap<TunnelRouter>>,
    stats: Arc<DataPlaneStats>,
) {
    let mut trace = FlowWaterfallTrace::new_at_accept();
    let _ = client.set_nodelay(true);
    crate::linux_sys::tune_accepted_client_tcp(&client);
    let mut first = [0u8; 1];
    let Ok(Ok(1)) = timeout(HANDSHAKE_TIMEOUT, client.peek(&mut first)).await else {
        return;
    };
    trace.mark_first_client_byte();
    let router = router_holder.load_full();
    if first[0] == SOCKS5_VERSION {
        Box::pin(handle_socks5_client(client, router, stats, trace)).await;
    } else if first[0].is_ascii_alphabetic() {
        Box::pin(handle_http_client(client, router, stats, trace)).await;
    }
}

async fn handle_socks5_client(
    mut client: TcpStream,
    router: Arc<TunnelRouter>,
    stats: Arc<DataPlaneStats>,
    mut trace: FlowWaterfallTrace,
) {
    let Ok(Some(target)) = timeout(HANDSHAKE_TIMEOUT, read_socks5_connect(&mut client)).await
    else {
        return;
    };
    let client_ip = client.peer_addr().ok().map(|a| a.ip().to_canonical());
    trace.mark_sniff_done();
    let started = Instant::now();
    let mut hello_route = None;
    match router
        .dial_tcp_for_relay(
            &target,
            None,
            &[],
            &mut trace,
            client_ip,
            Some(&mut hello_route),
        )
        .await
    {
        Ok((egress, domain_hint, _)) => {
            let reply_addr = match &egress {
                EgressTcpStream::Direct { stream, .. } => stream.local_addr().ok(),
                EgressTcpStream::AnyTls { .. }
                | EgressTcpStream::AnyTlsOwned { .. }
                | EgressTcpStream::Trojan { .. }
                | EgressTcpStream::Shadowsocks { .. } => None,
            };
            if client
                .write_all(encode_reply(ReplyCode::Succeeded, reply_addr).as_bytes())
                .await
                .is_err()
            {
                router.record_waterfall(trace.finish(0, 0, "client_closed", None));
                return;
            }
            relay_established_tcp(
                client,
                egress,
                &router,
                &target,
                domain_hint.as_deref(),
                &[],
                false,
                started,
                &stats,
                trace,
                hello_route,
            )
            .await;
        }
        Err(RuntimeError::Rejected) => {
            let _ = client
                .write_all(encode_reply(ReplyCode::NotAllowedByRuleset, None).as_bytes())
                .await;
        }
        Err(RuntimeError::SilentDrop) => {}
        Err(RuntimeError::Io(ref err)) => {
            let _ = client
                .write_all(encode_reply(reply_code_for_direct_error(err), None).as_bytes())
                .await;
        }
        Err(_) => {
            let _ = client
                .write_all(encode_reply(ReplyCode::GeneralFailure, None).as_bytes())
                .await;
        }
    }
}

async fn handle_http_client(
    mut client: TcpStream,
    router: Arc<TunnelRouter>,
    stats: Arc<DataPlaneStats>,
    mut trace: FlowWaterfallTrace,
) {
    let Ok(Some(req)) = timeout(HANDSHAKE_TIMEOUT, read_http_proxy_request(&mut client)).await
    else {
        return;
    };
    let client_ip = client.peer_addr().ok().map(|a| a.ip().to_canonical());
    trace.mark_sniff_done();
    let started = Instant::now();
    let mut hello_route = None;
    let dial = router.dial_tcp_for_relay(
        &req.target,
        None,
        &req.early_payload,
        &mut trace,
        client_ip,
        req.is_connect.then_some(&mut hello_route),
    );
    // Checked on the router's own resolution, so DNS rebinding cannot slip past it.
    let dialed = if req.public_only {
        let refuse = crate::fetch::is_blocked_private_ip;
        Box::pin(lave_runtime::local_guard::refusing_direct(refuse, dial)).await
    } else {
        dial.await
    };
    match dialed {
        Ok((egress, domain_hint, early_sent)) => {
            if req.is_connect
                && client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
            {
                router.record_waterfall(trace.finish(0, 0, "client_closed", None));
                return;
            }
            relay_established_tcp(
                client,
                egress,
                &router,
                &req.target,
                domain_hint.as_deref(),
                &req.early_payload,
                early_sent,
                started,
                &stats,
                trace,
                hello_route,
            )
            .await;
        }
        Err(RuntimeError::Rejected) => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
        Err(RuntimeError::SilentDrop) => {}
        Err(_) => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    }
}

/// RAII live-flow tracker feeding active bytes & bulk status into WP7 [`TunnelRouter::smart_route`]
/// so cross-device bulk offload reacts immediately while a large download is still in flight.
struct SmartFlowGuard {
    router: Arc<TunnelRouter>,
    node: String,
    bulk_marked: bool,
    pending_bytes: u64,
    total_down: u64,
}

impl SmartFlowGuard {
    fn new(router: &Arc<TunnelRouter>, node: &str) -> Option<Self> {
        if node.is_empty() || matches!(node, "DIRECT" | "REJECT" | "REJECT-DROP") {
            return None;
        }
        router.smart_route.on_flow_start(node);
        Some(Self {
            router: Arc::clone(router),
            node: node.to_owned(),
            bulk_marked: false,
            pending_bytes: 0,
            total_down: 0,
        })
    }

    fn on_down_bytes(&mut self, n: u64) {
        self.total_down = self.total_down.saturating_add(n);
        self.pending_bytes = self.pending_bytes.saturating_add(n);
        let crossed_now = !self.bulk_marked && self.total_down >= 262_144;
        if crossed_now {
            self.bulk_marked = true;
        }
        if crossed_now || self.pending_bytes >= 131_072 {
            let delta = std::mem::take(&mut self.pending_bytes);
            self.router
                .smart_route
                .on_flow_live_bytes(&self.node, delta, crossed_now);
        }
    }
}

impl Drop for SmartFlowGuard {
    fn drop(&mut self) {
        if self.pending_bytes > 0 {
            let delta = std::mem::take(&mut self.pending_bytes);
            self.router
                .smart_route
                .on_flow_live_bytes(&self.node, delta, false);
        }
        self.router
            .smart_route
            .on_flow_end(&self.node, self.bulk_marked);
    }
}

/// Relays a client TCP stream over an established [`EgressTcpStream`] (Direct or `AnyTLS`),
/// including 0-RTT pooled-session liveness confirmation and transparent stale-session cold redial.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn relay_established_tcp(
    mut client: TcpStream,
    egress: EgressTcpStream,
    router: &Arc<TunnelRouter>,
    target: &SocksTarget,
    domain_hint: Option<&str>,
    early_payload: &[u8],
    early_sent: bool,
    started: Instant,
    stats: &DataPlaneStats,
    mut trace: FlowWaterfallTrace,
    hello_route: Option<Box<lave_runtime::tunnel_router::SsHelloRoute>>,
) {
    match egress {
        EgressTcpStream::Direct {
            stream: mut remote,
            flow_id,
        } => {
            if !early_payload.is_empty() && !early_sent {
                trace.mark_first_up_byte();
                if remote.write_all(early_payload).await.is_err() {
                    let tcp_info = crate::linux_sys::read_tcp_info(&remote);
                    router.record_waterfall(trace.finish(0, 0, "early_write_error", tcp_info));
                    reset_on_drop(&client);
                    return;
                }
                stats
                    .bytes_up
                    .fetch_add(early_payload.len() as u64, Ordering::Relaxed);
            }
            // Linux zero-copy kernel `splice(2)` fast path for DIRECT flows (zero userspace copy),
            // bounded by `stats.splice_permits` (capped tighter when `low_memory` is enabled).
            if let Ok(_splice_permit) = stats.splice_permits.try_acquire() {
                let first_up_at = std::sync::Mutex::new(None::<Instant>);
                let first_down_at = std::sync::Mutex::new(None::<Instant>);
                if let Some((up, down, upstream_aborted)) =
                    crate::linux_sys::splice_tcp_bidirectional(
                        &mut client,
                        &mut remote,
                        &stats.bytes_up,
                        &stats.bytes_down,
                        stats.low_memory,
                        || {
                            *first_up_at
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                Some(Instant::now());
                        },
                        || {
                            *first_down_at
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                Some(Instant::now());
                            router.record_ttfb_ms(
                                flow_id,
                                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                            );
                            router.observe_traffic(domain_hint, TrafficStage::Received);
                        },
                    )
                    .await
                {
                    if let Some(at) = first_up_at
                        .into_inner()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                    {
                        trace.mark_first_up_byte_at(at);
                    }
                    if let Some(at) = first_down_at
                        .into_inner()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                    {
                        trace.mark_first_down_byte_at(at);
                    }
                    let total_up = (early_payload.len() as u64).saturating_add(up);
                    let total = total_up.saturating_add(down);
                    router.observe_flow_bytes(domain_hint, total);
                    let tcp_info = crate::linux_sys::read_tcp_info(&remote);
                    let reason = if upstream_aborted {
                        "upstream_abort"
                    } else {
                        "ok"
                    };
                    router.record_waterfall(trace.finish(total_up, down, reason, tcp_info));
                    if upstream_aborted {
                        reset_on_drop(&client);
                    }
                    return;
                }
            }
            let (mut cr, mut cw) = client.split();
            let (mut rr, mut rw) = remote.split();
            let mut saw_rx = false;
            let upstream_aborted;
            let mut client_read_failed = false;
            let mut client_write_failed = false;
            let mut up_bytes = early_payload.len() as u64;
            let mut down_bytes = 0u64;
            let mut first_up_at: Option<Instant> = None;
            let mut first_down_at: Option<Instant> = None;
            {
                let cancel_up = tokio::sync::Notify::new();
                let cancel_down = tokio::sync::Notify::new();
                let drain = DownlinkDrain::default();
                let up = async {
                    loop {
                        let read_res = tokio::select! {
                            biased;
                            () = cancel_up.notified() => break,
                            res = RelayChunk::read_16k(&mut cr) => res,
                        };
                        match read_res {
                            Ok(None) => {
                                let _ = rw.shutdown().await;
                                break;
                            }
                            Err(_) => {
                                client_read_failed = true;
                                cancel_down.notify_one();
                                let _ = rw.shutdown().await;
                                break;
                            }
                            Ok(Some(buf)) => {
                                let n = buf.len();
                                if first_up_at.is_none() {
                                    first_up_at = Some(Instant::now());
                                }
                                up_bytes = up_bytes.saturating_add(n as u64);
                                stats.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                                if rw.write_all(&buf).await.is_err() {
                                    cancel_down.notify_one();
                                    break;
                                }
                            }
                        }
                    }
                };
                let down = async {
                    let mut aborted = false;
                    loop {
                        let read_res = tokio::select! {
                            biased;
                            () = cancel_down.notified() => {
                                aborted = true;
                                break;
                            }
                            res = RelayChunk::read_16k(&mut rr) => res,
                        };
                        match read_res {
                            Ok(None) => {
                                let _ = cw.shutdown().await;
                                if !saw_rx {
                                    cancel_up.notify_one();
                                }
                                break;
                            }
                            Err(_) => {
                                aborted = true;
                                cancel_up.notify_one();
                                break;
                            }
                            Ok(Some(buf)) => {
                                let n = buf.len();
                                down_bytes = down_bytes.saturating_add(n as u64);
                                stats.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                                let arrival = (!saw_rx).then(Instant::now);
                                let delivery = drain.write_all(&mut cw, &buf).await;
                                if let Some(at) = arrival {
                                    saw_rx = true;
                                    first_down_at = Some(at);
                                    router.record_ttfb_ms(
                                        flow_id,
                                        u64::try_from(at.duration_since(started).as_millis())
                                            .unwrap_or(u64::MAX),
                                    );
                                    router.observe_traffic(domain_hint, TrafficStage::Received);
                                }
                                if delivery.is_err() {
                                    client_write_failed = true;
                                    cancel_up.notify_one();
                                    break;
                                }
                            }
                        }
                    }
                    aborted
                };
                tokio::pin!(up);
                tokio::pin!(down);
                tokio::select! {
                    aborted = &mut down => {
                        upstream_aborted = aborted;
                        if !aborted {
                            let _ = tokio::time::timeout(Duration::from_secs(5), &mut up).await;
                        }
                    }
                    () = &mut up => {
                        upstream_aborted = drain.finish(down.as_mut()).await;
                    }
                }
            }
            if let Some(at) = first_up_at {
                trace.mark_first_up_byte_at(at);
            }
            if let Some(at) = first_down_at {
                trace.mark_first_down_byte_at(at);
            }
            router.observe_flow_bytes(domain_hint, up_bytes.saturating_add(down_bytes));
            let tcp_info = crate::linux_sys::read_tcp_info(&remote);
            let reason = if client_read_failed || client_write_failed {
                "client_abort"
            } else if upstream_aborted {
                "upstream_abort"
            } else {
                "ok"
            };
            router.record_waterfall(trace.finish(up_bytes, down_bytes, reason, tcp_info));
            if upstream_aborted && !client_read_failed {
                reset_on_drop(&client);
            }
        }
        proxy @ (EgressTcpStream::Trojan { .. } | EgressTcpStream::Shadowsocks { .. }) => {
            let mut pre_up = if early_sent {
                early_payload.len() as u64
            } else {
                0
            };
            let mut pre_down = 0u64;
            let mut saw_rx = false;
            let mut first_up_at: Option<Instant> = None;
            let mut first_down_at: Option<Instant> = None;
            let relay = proxy
                .into_proxy_relay()
                .expect("matched byte-stream egress");
            let mut remote = relay.stream;
            let business_group = relay.business_group;
            let flow_id = relay.flow_id;
            let redial = relay.redial;

            if let Some(redial_spec) = redial {
                let redial_started = Instant::now();
                match lave_runtime::confirm_trojan_warm_stream(
                    &mut client,
                    remote,
                    early_payload,
                    early_sent,
                    MAX_REPLAY_BYTES,
                    POOLED_FIRST_EVENT_DEADLINE,
                    |replay| {
                        let r = Arc::clone(router);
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
                    lave_runtime::TrojanWarmConfirm::Ready {
                        stream,
                        answered,
                        redialed,
                        extra_up,
                        extra_down,
                        first_up_at: fu,
                        first_down_at: fd,
                    } => {
                        remote = stream;
                        pre_up = pre_up.saturating_add(extra_up);
                        pre_down = pre_down.saturating_add(extra_down);
                        stats.bytes_up.fetch_add(extra_up, Ordering::Relaxed);
                        stats.bytes_down.fetch_add(extra_down, Ordering::Relaxed);
                        if fu.is_some() {
                            first_up_at = fu;
                        }
                        if fd.is_some() {
                            first_down_at = fd;
                        }
                        if redialed {
                            let now = Instant::now();
                            router.record_stale_pool_redial();
                            trace.mark_session_acquired(SessionSource::Redial, now);
                            trace.mark_stream_open_sent(now);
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
                            router.record_ttfb_ms(
                                flow_id,
                                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                            );
                            router.observe_traffic(domain_hint, TrafficStage::Received);
                        }
                    }
                    lave_runtime::TrojanWarmConfirm::ClientClosed {
                        stream,
                        extra_up,
                        first_up_at: fu,
                    } => {
                        pre_up = pre_up.saturating_add(extra_up);
                        stats.bytes_up.fetch_add(extra_up, Ordering::Relaxed);
                        if let Some(at) = fu {
                            trace.mark_first_up_byte_at(at);
                        }
                        let tcp_info = crate::linux_sys::read_tcp_info(stream.tcp_socket());
                        router.record_waterfall(trace.finish(pre_up, 0, "client_closed", tcp_info));
                        return;
                    }
                    lave_runtime::TrojanWarmConfirm::Failed {
                        stream,
                        extra_up,
                        first_up_at: fu,
                    } => {
                        pre_up = pre_up.saturating_add(extra_up);
                        stats.bytes_up.fetch_add(extra_up, Ordering::Relaxed);
                        if let Some(at) = fu {
                            trace.mark_first_up_byte_at(at);
                        }
                        let tcp_info = crate::linux_sys::read_tcp_info(stream.tcp_socket());
                        router.record_waterfall(trace.finish(
                            pre_up,
                            0,
                            "pooled_confirm_failed",
                            tcp_info,
                        ));
                        reset_on_drop(&client);
                        return;
                    }
                }
            } else if !early_payload.is_empty() && !early_sent {
                trace.mark_first_up_byte();
                if remote.write_all(early_payload).await.is_err() || remote.flush().await.is_err() {
                    let tcp_info = crate::linux_sys::read_tcp_info(remote.tcp_socket());
                    router.record_waterfall(trace.finish(0, 0, "early_write_error", tcp_info));
                    reset_on_drop(&client);
                    return;
                }
                pre_up = pre_up.saturating_add(early_payload.len() as u64);
                stats
                    .bytes_up
                    .fetch_add(early_payload.len() as u64, Ordering::Relaxed);
            }
            let mut smart_guard = SmartFlowGuard::new(router, &trace.exit);
            if pre_down > 0
                && let Some(ref mut g) = smart_guard
            {
                g.on_down_bytes(pre_down);
            }

            let mut client_read_failed = false;
            let mut client_write_failed = false;
            let mut up_bytes = pre_up;
            let mut down_bytes = pre_down;
            let mut client_fin = false;
            let mut hello_route = hello_route;
            let mut redialed = false;
            let mut timing = lave_runtime::waterfall::DownlinkSampler::for_host(&trace.host);
            let (reunited, upstream_aborted, read_error) = loop {
                let (mut cr, mut cw) = client.split();
                let (mut rr, mut rw) = tokio::io::split(remote);
                let mut read_error = None;
                let upstream_aborted;
                let handshake = hello::Handshake::new(hello_route.take(), early_payload);
                {
                    let cancel_up = tokio::sync::Notify::new();
                    let cancel_down = tokio::sync::Notify::new();
                    let drain = DownlinkDrain::default();
                    let up = async {
                        let mut capture = handshake.as_ref();
                        let mut burst = RelayBurst::default();
                        loop {
                            let read_res = tokio::select! {
                                biased;
                                () = cancel_up.notified() => break,
                                res = RelayChunk::read_16k(&mut cr) => res,
                            };
                            match read_res {
                                Ok(None) => {
                                    client_fin = true;
                                    // Trojan has no logical FIN frame; calling `rw.shutdown()` sends
                                    // TLS `close_notify` and aborts the server's in-flight response!
                                    let _ = rw.flush().await;
                                    break;
                                }
                                Err(_) => {
                                    client_read_failed = true;
                                    cancel_down.notify_one();
                                    break;
                                }
                                Ok(Some(buf)) => {
                                    let n = buf.len();
                                    if first_up_at.is_none() {
                                        first_up_at = Some(Instant::now());
                                    }
                                    up_bytes = up_bytes.saturating_add(n as u64);
                                    stats.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                                    if let Some(h) = capture
                                        && !h.uplink(&buf)
                                    {
                                        capture = None;
                                    }
                                    if rw.write_all(&buf).await.is_err()
                                        || rw.flush().await.is_err()
                                    {
                                        cancel_down.notify_one();
                                        break;
                                    }
                                    drop(buf);
                                    burst.after_write(n).await;
                                }
                            }
                        }
                    };
                    let down = async {
                        let mut burst = RelayBurst::default();
                        let mut aborted = false;
                        loop {
                            let read_res = tokio::select! {
                                biased;
                                () = cancel_down.notified() => {
                                    aborted = true;
                                    break;
                                }
                                res = async {
                                    let read = RelayChunk::read_16k(&mut rr);
                                    if redialed && !saw_rx {
                                        timeout(hello::REPLY, read).await
                                            .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
                                    } else {
                                        read.await
                                    }
                                } => res,
                            };
                            match read_res {
                                Ok(None) => {
                                    let _ = cw.shutdown().await;
                                    if !saw_rx {
                                        cancel_up.notify_one();
                                    }
                                    break;
                                }
                                Err(ref e)
                                    if saw_rx && e.kind() == std::io::ErrorKind::UnexpectedEof =>
                                {
                                    // Trojan servers (trojan-go/xray/sing-box/mihomo) commonly close
                                    // the outer TLS socket without sending TLS `close_notify` after
                                    // the upstream target closes. Once response bytes were received,
                                    // rustls's UnexpectedEof is a normal EOF, NOT an upstream abort.
                                    let _ = cw.shutdown().await;
                                    break;
                                }
                                Err(e) => {
                                    read_error = Some(e.kind());
                                    aborted = true;
                                    cancel_up.notify_one();
                                    break;
                                }
                                Ok(Some(buf)) => {
                                    let n = buf.len();
                                    down_bytes = down_bytes.saturating_add(n as u64);
                                    stats.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                                    // Forward the first bytes before taking telemetry locks.
                                    // TTFB measures arrival, even if the LAN client is slow.
                                    let arrival = (!saw_rx || timing.is_some()).then(Instant::now);
                                    let delivery = drain.write_all(&mut cw, &buf).await;
                                    if let (Some(sampler), Some(at)) = (&mut timing, arrival) {
                                        sampler.observe(n, at, Instant::now());
                                    }
                                    if let Some(ref mut g) = smart_guard {
                                        g.on_down_bytes(n as u64);
                                    }
                                    if !saw_rx && let Some(at) = arrival {
                                        saw_rx = true;
                                        if redialed {
                                            hello::replied();
                                        }
                                        if let Some(h) = &handshake {
                                            h.answered();
                                        }
                                        if let Some((group, node)) = &business_group {
                                            router.observe_business(group, node, true);
                                        }
                                        first_down_at = Some(at);
                                        router.record_ttfb_ms(
                                            flow_id,
                                            u64::try_from(at.duration_since(started).as_millis())
                                                .unwrap_or(u64::MAX),
                                        );
                                        router.observe_traffic(domain_hint, TrafficStage::Received);
                                    }
                                    if delivery.is_err() {
                                        client_write_failed = true;
                                        cancel_up.notify_one();
                                        break;
                                    }
                                    drop(buf);
                                    burst.after_write(n).await;
                                }
                            }
                        }
                        aborted
                    };
                    tokio::pin!(up);
                    tokio::pin!(down);
                    tokio::select! {
                        aborted = &mut down => {
                            upstream_aborted = aborted;
                            if !aborted {
                                let _ = tokio::time::timeout(Duration::from_secs(5), &mut up).await;
                            }
                        }
                        () = &mut up => {
                            upstream_aborted = drain.finish(down.as_mut()).await;
                        }
                    }
                }
                let old = rr.unsplit(rw);
                // Leave all ordinary reads and writes on the existing path.
                // Only a failed first read, after all writes completed, can
                // consume a route. Neither a timeout nor a reset starts work.
                if !saw_rx
                    && !client_fin
                    && !client_read_failed
                    && upstream_aborted
                    && let Some(h) = handshake
                    && let Some(fresh) = h.repair_tcp(router, &client, read_error, up_bytes).await
                {
                    remote = fresh;
                    redialed = true;
                    trace.session_source = SessionSource::Redial;
                    continue;
                }
                break (old, upstream_aborted, read_error);
            };
            drop(smart_guard);
            if let Some(at) = first_up_at {
                trace.mark_first_up_byte_at(at);
            }
            if let Some(at) = first_down_at {
                trace.mark_first_down_byte_at(at);
            }
            router.observe_flow_bytes(domain_hint, up_bytes.saturating_add(down_bytes));
            let tcp_info = crate::linux_sys::read_tcp_info(reunited.tcp_socket());
            let reason = if client_read_failed || client_write_failed {
                "client_abort"
            } else if upstream_aborted {
                if !saw_rx && timing.is_some() {
                    first_reply::record(read_error, client_fin, up_bytes);
                }
                // Only a failure before the first reply is evidence against this node.
                if !saw_rx && let Some((group, node)) = &business_group {
                    router.observe_business(group, node, false);
                }
                "upstream_abort"
            } else {
                "ok"
            };
            router.record_stream_waterfall(
                trace.finish(up_bytes, down_bytes, reason, tcp_info),
                timing,
            );
            if upstream_aborted && !client_read_failed {
                reset_on_drop(&client);
            }
        }
        EgressTcpStream::AnyTls {
            reader,
            writer,
            flow_id,
            ..
        } => {
            let mut pre_up = if early_sent {
                early_payload.len() as u64
            } else {
                0
            };
            let mut pre_down = 0u64;
            if !early_payload.is_empty() && !early_sent {
                trace.mark_first_up_byte();
                if writer.write_payload(early_payload).await.is_err() {
                    drop(writer);
                    let tcp_info = reader.finish_and_try_recycle();
                    router.record_waterfall(trace.finish(0, 0, "early_write_error", tcp_info));
                    reset_on_drop(&client);
                    return;
                }
                pre_up = pre_up.saturating_add(early_payload.len() as u64);
                stats
                    .bytes_up
                    .fetch_add(early_payload.len() as u64, Ordering::Relaxed);
            }
            let (reader, writer, mut saw_rx) = if reader.needs_pool_confirmation() {
                match confirm_pooled_session(
                    router,
                    target,
                    flow_id,
                    &mut client,
                    reader,
                    writer,
                    early_payload,
                    &mut trace,
                    &mut pre_up,
                    &mut pre_down,
                )
                .await
                {
                    PooledConfirm::Ready {
                        reader,
                        writer,
                        answered,
                    } => {
                        if answered {
                            router.record_ttfb_ms(
                                flow_id,
                                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                            );
                            router.observe_traffic(domain_hint, TrafficStage::Received);
                        }
                        (*reader, writer, answered)
                    }
                    PooledConfirm::Finished(tcp_info) => {
                        router.record_waterfall(trace.finish(pre_up, pre_down, "ok", tcp_info));
                        let _ = client.shutdown().await;
                        return;
                    }
                    PooledConfirm::Failed(tcp_info) => {
                        router.record_waterfall(trace.finish(
                            pre_up,
                            pre_down,
                            "pooled_confirm_failed",
                            tcp_info,
                        ));
                        reset_on_drop(&client);
                        return;
                    }
                }
            } else {
                (reader, writer, false)
            };
            let mut smart_guard = SmartFlowGuard::new(router, &trace.exit);
            let mut timing = lave_runtime::waterfall::DownlinkSampler::for_host(&trace.host);
            let (cr, cw) = client.split();
            let outcome = relay_tcp_over_anytls(cr, cw, reader, writer, |chunk_len| {
                if let Some(ref mut sampler) = timing {
                    let now = Instant::now();
                    sampler.observe(chunk_len, now, now);
                }
                if let Some(ref mut g) = smart_guard {
                    g.on_down_bytes(chunk_len as u64);
                }
                if !saw_rx {
                    saw_rx = true;
                    router.record_ttfb_ms(
                        flow_id,
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    );
                    router.observe_traffic(domain_hint, TrafficStage::Received);
                }
            })
            .await;
            drop(smart_guard);
            if let Some(at) = outcome.first_up_at {
                trace.mark_first_up_byte_at(at);
            }
            if let Some(at) = outcome.first_down_at {
                trace.mark_first_down_byte_at(at);
            }
            stats.bytes_up.fetch_add(outcome.up, Ordering::Relaxed);
            stats.bytes_down.fetch_add(outcome.down, Ordering::Relaxed);
            let total_up = pre_up.saturating_add(outcome.up);
            let total_down = pre_down.saturating_add(outcome.down);
            router.observe_flow_bytes(domain_hint, total_up.saturating_add(total_down));
            let reason = if outcome.upstream_aborted {
                "upstream_abort"
            } else {
                "ok"
            };
            router.record_stream_waterfall(
                trace.finish(total_up, total_down, reason, outcome.tcp_info),
                timing,
            );
            if outcome.upstream_aborted {
                reset_on_drop(&client);
            }
        }
        EgressTcpStream::AnyTlsOwned {
            mut session,
            flow_id,
            ..
        } => {
            let mut pre_up = if early_sent {
                early_payload.len() as u64
            } else {
                0
            };
            let mut pre_down = 0u64;
            if !early_payload.is_empty() && !early_sent {
                trace.mark_first_up_byte();
                if session.write_payload_owned(early_payload).await.is_err() {
                    let tcp_info = session.finish_and_try_recycle();
                    router.record_waterfall(trace.finish(0, 0, "early_write_error", tcp_info));
                    reset_on_drop(&client);
                    return;
                }
                pre_up = pre_up.saturating_add(early_payload.len() as u64);
                stats
                    .bytes_up
                    .fetch_add(early_payload.len() as u64, Ordering::Relaxed);
            }
            let mut saw_rx = false;
            let client_ip = client.peer_addr().ok().map(|a| a.ip());
            if session.is_from_pool() {
                let hedge_delay = session.wp3_stale_hedge_delay();
                let confirm_outcome = lave_runtime::confirm_pooled_anytls_owned_with_hedge(
                    &mut client,
                    &mut session,
                    early_payload,
                    MAX_REPLAY_BYTES,
                    hedge_delay,
                    POOLED_FIRST_EVENT_DEADLINE,
                    |replay| {
                        let r = Arc::clone(router);
                        let t = target.clone();
                        async move {
                            r.redial_anytls_owned_cold_traced_for_client(
                                &t, None, &replay, client_ip,
                            )
                            .await
                        }
                    },
                )
                .await;
                match confirm_outcome {
                    lave_runtime::OwnedPooledConfirmWithHedge::HedgedCold {
                        cold,
                        timings,
                        extra_up,
                    } => {
                        pre_up = pre_up.saturating_add(extra_up);
                        stats.bytes_up.fetch_add(extra_up, Ordering::Relaxed);
                        router.record_stale_pool_redial();
                        trace.mark_session_acquired(
                            SessionSource::StaleHedge,
                            timings.session_acquired_at,
                        );
                        if let Some(tcp_at) = timings.tcp_connected_at {
                            trace.mark_tcp_connected(tcp_at);
                        }
                        if let Some(tls_at) = timings.tls_done_at {
                            trace.mark_tls_done(tls_at);
                        }
                        trace.mark_stream_open_sent(timings.stream_open_sent_at);
                        router.mark_flow_stale_redial(
                            flow_id,
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                        );
                        // Replace stalled pooled session directly (dropping old session without recycling).
                        *session = *cold;
                    }
                    lave_runtime::OwnedPooledConfirmWithHedge::Confirmed(confirm) => {
                        match confirm {
                            lave_runtime::anytls_client::OwnedPooledConfirm::Ready {
                                answered,
                                extra_up,
                                extra_down,
                                first_up_at,
                                first_down_at,
                            } => {
                                if let Some(at) = first_up_at {
                                    trace.mark_first_up_byte_at(at);
                                }
                                if let Some(at) = first_down_at {
                                    trace.mark_first_down_byte_at(at);
                                }
                                pre_up = pre_up.saturating_add(extra_up);
                                pre_down = pre_down.saturating_add(extra_down);
                                stats.bytes_up.fetch_add(extra_up, Ordering::Relaxed);
                                stats.bytes_down.fetch_add(extra_down, Ordering::Relaxed);
                                if answered {
                                    saw_rx = true;
                                    router.record_ttfb_ms(
                                        flow_id,
                                        u64::try_from(started.elapsed().as_millis())
                                            .unwrap_or(u64::MAX),
                                    );
                                    router.observe_traffic(domain_hint, TrafficStage::Received);
                                }
                            }
                            lave_runtime::anytls_client::OwnedPooledConfirm::Finished {
                                extra_up,
                                extra_down,
                            } => {
                                pre_up = pre_up.saturating_add(extra_up);
                                pre_down = pre_down.saturating_add(extra_down);
                                stats.bytes_up.fetch_add(extra_up, Ordering::Relaxed);
                                stats.bytes_down.fetch_add(extra_down, Ordering::Relaxed);
                                let tcp_info = session.finish_and_try_recycle();
                                router.record_waterfall(
                                    trace.finish(pre_up, pre_down, "ok", tcp_info),
                                );
                                let _ = client.shutdown().await;
                                return;
                            }
                            lave_runtime::anytls_client::OwnedPooledConfirm::Failed {
                                extra_up,
                                extra_down,
                            } => {
                                pre_up = pre_up.saturating_add(extra_up);
                                pre_down = pre_down.saturating_add(extra_down);
                                let tcp_info = session.finish_and_try_recycle();
                                router.record_waterfall(trace.finish(
                                    pre_up,
                                    pre_down,
                                    "pooled_confirm_failed",
                                    tcp_info,
                                ));
                                reset_on_drop(&client);
                                return;
                            }
                            lave_runtime::anytls_client::OwnedPooledConfirm::StaleNeedsRedial {
                                replay,
                                client_closed,
                                can_replay,
                                extra_up,
                            } => {
                                pre_up = pre_up.saturating_add(extra_up);
                                let stale_tcp_info = session.finish_and_try_recycle();
                                if !can_replay {
                                    router.record_waterfall(trace.finish(
                                        pre_up,
                                        pre_down,
                                        "pooled_confirm_failed",
                                        stale_tcp_info,
                                    ));
                                    reset_on_drop(&client);
                                    return;
                                }
                                router.record_stale_pool_redial();
                                let redial_started = Instant::now();
                                let Ok((mut cold, timings)) = router
                                    .redial_anytls_owned_cold_traced_for_client(
                                        target, None, &replay, client_ip,
                                    )
                                    .await
                                else {
                                    router.record_waterfall(trace.finish(
                                        pre_up,
                                        pre_down,
                                        "pooled_confirm_failed",
                                        stale_tcp_info,
                                    ));
                                    reset_on_drop(&client);
                                    return;
                                };
                                trace.mark_session_acquired(
                                    SessionSource::Redial,
                                    timings.session_acquired_at,
                                );
                                if let Some(tcp_at) = timings.tcp_connected_at {
                                    trace.mark_tcp_connected(tcp_at);
                                }
                                if let Some(tls_at) = timings.tls_done_at {
                                    trace.mark_tls_done(tls_at);
                                }
                                trace.mark_stream_open_sent(timings.stream_open_sent_at);
                                router.mark_flow_stale_redial(
                                    flow_id,
                                    u64::try_from(redial_started.elapsed().as_millis())
                                        .unwrap_or(u64::MAX),
                                );
                                if client_closed {
                                    let _ = cold.send_fin_owned().await;
                                }
                                *session = cold;
                            }
                        }
                    }
                }
            }

            let mut smart_guard = SmartFlowGuard::new(router, &trace.exit);
            let mut timing = lave_runtime::waterfall::DownlinkSampler::for_host(&trace.host);
            let outcome =
                lave_runtime::relay_tcp_anytls_owned(&mut client, &mut session, |chunk_len| {
                    if let Some(ref mut sampler) = timing {
                        let now = Instant::now();
                        sampler.observe(chunk_len, now, now);
                    }
                    if let Some(ref mut g) = smart_guard {
                        g.on_down_bytes(chunk_len as u64);
                    }
                    if !saw_rx {
                        saw_rx = true;
                        router.record_ttfb_ms(
                            flow_id,
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                        );
                        router.observe_traffic(domain_hint, TrafficStage::Received);
                    }
                })
                .await;
            drop(smart_guard);
            let client_aborted = session.client_aborted_write();
            let tcp_info = session.finish_and_try_recycle();
            if let Some(at) = outcome.first_up_at {
                trace.mark_first_up_byte_at(at);
            }
            if let Some(at) = outcome.first_down_at {
                trace.mark_first_down_byte_at(at);
            }
            stats.bytes_up.fetch_add(outcome.up, Ordering::Relaxed);
            stats.bytes_down.fetch_add(outcome.down, Ordering::Relaxed);
            let total_up = pre_up.saturating_add(outcome.up);
            let total_down = pre_down.saturating_add(outcome.down);
            router.observe_flow_bytes(domain_hint, total_up.saturating_add(total_down));
            let reason = if outcome.upstream_aborted {
                "upstream_abort"
            } else if client_aborted {
                "client_abort"
            } else {
                "ok"
            };
            router.record_stream_waterfall(
                trace.finish(total_up, total_down, reason, tcp_info),
                timing,
            );
            if outcome.upstream_aborted {
                reset_on_drop(&client);
            }
        }
    }
}

enum PooledConfirm {
    Ready {
        reader: Box<AnyTlsReader>,
        writer: AnyTlsWriter,
        answered: bool,
    },
    Finished(Option<lave_runtime::TcpInfoSnapshot>),
    Failed(Option<lave_runtime::TcpInfoSnapshot>),
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn confirm_pooled_session(
    router: &Arc<TunnelRouter>,
    target: &SocksTarget,
    flow_id: u64,
    client: &mut TcpStream,
    mut reader: AnyTlsReader,
    writer: AnyTlsWriter,
    initial_replay: &[u8],
    trace: &mut FlowWaterfallTrace,
    pre_up: &mut u64,
    pre_down: &mut u64,
) -> PooledConfirm {
    let deadline = tokio::time::Instant::now() + POOLED_FIRST_EVENT_DEADLINE;
    let mut replay: Vec<u8> = Vec::with_capacity(initial_replay.len());
    let mut overflow = false;
    if initial_replay.len() <= MAX_REPLAY_BYTES {
        replay.extend_from_slice(initial_replay);
    } else {
        overflow = true;
    }
    let mut client_closed = false;
    let mut buf = [0u8; 4096];
    let first_event = {
        let mut event = std::pin::pin!(reader.next_event());
        loop {
            tokio::select! {
                res = &mut event => break Some(res),
                () = tokio::time::sleep_until(deadline) => break None,
                read = client.read(&mut buf), if !client_closed => match read {
                    Ok(0) | Err(_) => {
                        client_closed = true;
                        let _ = writer.send_fin().await;
                    }
                    Ok(n) => {
                        trace.mark_first_up_byte();
                        if replay.len() + n <= MAX_REPLAY_BYTES {
                            replay.extend_from_slice(&buf[..n]);
                        } else {
                            overflow = true;
                        }
                        if writer.write_payload(&buf[..n]).await.is_err() {
                            break None;
                        }
                        *pre_up = pre_up.saturating_add(n as u64);
                    }
                },
            }
        }
    };
    match first_event {
        Some(Ok(AnyTlsFrameEvent::Opened)) => {
            return PooledConfirm::Ready {
                reader: Box::new(reader),
                writer,
                answered: false,
            };
        }
        Some(Ok(AnyTlsFrameEvent::Data(chunk))) => {
            trace.mark_first_down_byte();
            *pre_down = pre_down.saturating_add(chunk.len() as u64);
            if client.write_all(&chunk).await.is_err() {
                drop(writer);
                return PooledConfirm::Failed(reader.finish_and_try_recycle());
            }
            return PooledConfirm::Ready {
                reader: Box::new(reader),
                writer,
                answered: true,
            };
        }
        Some(Ok(AnyTlsFrameEvent::End) | Err(_)) if reader.saw_server_response() => {
            drop(writer);
            let tcp_info = reader.finish_and_try_recycle();
            return if matches!(first_event, Some(Ok(_))) {
                PooledConfirm::Finished(tcp_info)
            } else {
                PooledConfirm::Failed(tcp_info)
            };
        }
        Some(_) | None => {}
    }
    // P1-3: Only replay empty or TLS ClientHello (0x16) payloads — never replay non-idempotent
    // plaintext HTTP requests (e.g. POST) onto a second origin connection!
    if overflow || (!replay.is_empty() && replay[0] != 0x16) {
        drop(writer);
        return PooledConfirm::Failed(reader.finish_and_try_recycle());
    }
    drop(writer);
    let stale_tcp_info = reader.finish_and_try_recycle();
    router.record_stale_pool_redial();
    let redial_started = Instant::now();
    let client_ip = client.peer_addr().ok().map(|a| a.ip());
    let Ok((cold_reader, cold_writer, timings)) = router
        .redial_anytls_cold_traced_for_client(target, None, &replay, client_ip)
        .await
    else {
        return PooledConfirm::Failed(stale_tcp_info);
    };
    trace.mark_session_acquired(SessionSource::Redial, timings.session_acquired_at);
    if let Some(tcp_at) = timings.tcp_connected_at {
        trace.mark_tcp_connected(tcp_at);
    }
    if let Some(tls_at) = timings.tls_done_at {
        trace.mark_tls_done(tls_at);
    }
    trace.mark_stream_open_sent(timings.stream_open_sent_at);
    router.mark_flow_stale_redial(
        flow_id,
        u64::try_from(redial_started.elapsed().as_millis()).unwrap_or(u64::MAX),
    );
    if client_closed {
        let _ = cold_writer.send_fin().await;
    }
    PooledConfirm::Ready {
        reader: Box::new(cold_reader),
        writer: cold_writer,
        answered: false,
    }
}

async fn read_socks5_connect(client: &mut TcpStream) -> Option<SocksTarget> {
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting).await.ok()?;
    if greeting[0] != SOCKS5_VERSION || greeting[1] == 0 {
        return None;
    }
    let count = usize::from(greeting[1]);
    let mut methods = [0u8; 255];
    client.read_exact(&mut methods[..count]).await.ok()?;
    let ok = methods[..count].contains(&0);
    client
        .write_all(&[SOCKS5_VERSION, if ok { 0 } else { 0xFF }])
        .await
        .ok()?;
    if !ok {
        return None;
    }

    let mut hdr = [0u8; 4];
    client.read_exact(&mut hdr).await.ok()?;
    let Ok(atyp) = parse_connect_header(hdr) else {
        let _ = client
            .write_all(encode_reply(ReplyCode::CommandNotSupported, None).as_bytes())
            .await;
        return None;
    };
    let mut addr_buf = [0u8; 255];
    let addr_len = match atyp {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await.ok()?;
            if len[0] == 0 {
                return None;
            }
            usize::from(len[0])
        }
        _ => return None,
    };
    client.read_exact(&mut addr_buf[..addr_len]).await.ok()?;
    let mut port_buf = [0u8; 2];
    client.read_exact(&mut port_buf).await.ok()?;
    SocksTarget::parse(atyp, &addr_buf[..addr_len], port_buf).ok()
}

struct ParsedHttpProxyReq {
    target: SocksTarget,
    is_connect: bool,
    early_payload: Vec<u8>,
    /// `CONNECT` carried [`crate::fetch::PUBLIC_ONLY_HEADER`]: a DIRECT dial may only reach
    /// public addresses (subscription downloads).
    public_only: bool,
}

async fn read_http_proxy_request(client: &mut TcpStream) -> Option<ParsedHttpProxyReq> {
    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let n = client.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            return None;
        }
    };
    let header_str = std::str::from_utf8(&raw[..header_end]).ok()?;
    let mut lines = header_str.split("\r\n");
    let first_line = lines.next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    let uri = parts.next()?;
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(uri, 443)?;
        let target = SocksTarget::from_host_port(host, port).ok()?;
        let early_payload = raw[header_end..].to_vec();
        let public_only = lines.any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.trim()
                    .eq_ignore_ascii_case(crate::fetch::PUBLIC_ONLY_HEADER)
                    && v.trim() == "1"
            })
        });
        return Some(ParsedHttpProxyReq {
            target,
            is_connect: true,
            early_payload,
            public_only,
        });
    }

    // Plain HTTP proxy request (`GET http://example.com/path HTTP/1.1`)
    let (host, port, path) = if let Some(rest) = uri.strip_prefix("http://") {
        let (authority, path_tail) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (h, p) = parse_host_port(authority, 80)?;
        (h.to_owned(), p, path_tail.to_owned())
    } else {
        let host_hdr = lines.clone().find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim().eq_ignore_ascii_case("host").then(|| v.trim())
        })?;
        let (h, p) = parse_host_port(host_hdr, 80)?;
        (h.to_owned(), p, uri.to_owned())
    };
    let target = SocksTarget::from_host_port(&host, port).ok()?;

    // Rewrite request line to origin-form. Only this first request is re-targeted, so the
    // origin connection is forced to `Connection: close`: a browser reusing the proxy socket
    // for a different host must open a fresh proxy connection instead of having its
    // absolute-form request blindly relayed to the first origin.
    let mut rebuilt = Vec::with_capacity(raw.len() + 19);
    rebuilt.extend_from_slice(format!("{method} {path} {version}\r\n").as_bytes());
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.split_once(':').is_some_and(|(k, _)| {
            let k = k.trim();
            k.eq_ignore_ascii_case("proxy-connection")
                || k.eq_ignore_ascii_case("connection")
                || k.eq_ignore_ascii_case("keep-alive")
        }) {
            continue;
        }
        rebuilt.extend_from_slice(line.as_bytes());
        rebuilt.extend_from_slice(b"\r\n");
    }
    rebuilt.extend_from_slice(b"Connection: close\r\n\r\n");
    rebuilt.extend_from_slice(&raw[header_end..]);

    Some(ParsedHttpProxyReq {
        target,
        is_connect: false,
        early_payload: rebuilt,
        public_only: false,
    })
}

fn parse_host_port(authority: &str, default_port: u16) -> Option<(&str, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().ok()?,
            None if tail.is_empty() => default_port,
            None => return None,
        };
        return (port != 0).then_some((ip, port));
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.contains(':')
    {
        let port = p.parse::<u16>().ok()?;
        return (port != 0 && !h.is_empty()).then_some((h, port));
    }
    Some((trimmed, default_port))
}
