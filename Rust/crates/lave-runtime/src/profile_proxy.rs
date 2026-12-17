//! Loopback `SOCKS5` server backed by [`TunnelRouter`] (used on macOS local proxy mode).

use crate::{DownlinkDrain, RelayBurst, RelayChunk};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use lave_core::socks::{
    ReplyCode, SOCKS5_VERSION, SocksTarget, encode_reply, parse_connect_header,
    reply_code_for_direct_error,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::RuntimeError;
use crate::anytls_client::{
    AnyTlsFrameEvent, AnyTlsReader, AnyTlsWriter, OwnedPooledConfirm, OwnedPooledConfirmWithHedge,
    confirm_pooled_anytls_owned_with_hedge, relay_tcp_anytls_owned, relay_tcp_over_anytls,
};
use crate::tunnel_router::{EgressTcpStream, TrafficStage, TunnelRouter};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a pooled session may stay silent before it is presumed dead and redialled.
const POOLED_FIRST_EVENT_DEADLINE: Duration = Duration::from_millis(1800);
/// Client bytes kept for replay onto a cold session while a pooled one is unconfirmed.
const MAX_REPLAY_BYTES: usize = 16_384;

/// Resets the client connection (TCP RST) when it is dropped, so an upstream failure is not
/// reported to the application as a normal end of stream.
fn reset_on_drop(client: &TcpStream) {
    let _ = socket2::SockRef::from(client).set_linger(Some(Duration::ZERO));
}

/// Result of waiting for a pooled `AnyTLS` session to prove it is alive.
enum PooledSession {
    /// Usable session (possibly a cold replacement); `answered` if the first response bytes
    /// were already forwarded to the client.
    Ready {
        reader: Box<AnyTlsReader>,
        writer: AnyTlsWriter,
        answered: bool,
    },
    /// The server finished the stream cleanly before sending data.
    Finished,
    /// The session failed after the server had spoken, or could not be replaced.
    Failed,
}

/// Pooled sessions can die silently while idle (carrier NAT, sleep). Until the server answers,
/// forward client bytes but keep a copy; if the session turns out dead, redial cold and replay
/// them, the way the packet plane already does. The pending first-event read is kept alive
/// across iterations, so client traffic never cancels it halfway through a frame.
async fn confirm_pooled_session(
    router: &Arc<TunnelRouter>,
    target: &SocksTarget,
    flow_id: u64,
    client: &mut TcpStream,
    mut reader: AnyTlsReader,
    writer: AnyTlsWriter,
) -> PooledSession {
    let deadline = tokio::time::Instant::now() + POOLED_FIRST_EVENT_DEADLINE;
    let mut replay: Vec<u8> = Vec::new();
    let mut overflow = false;
    let mut client_closed = false;
    let mut buf = vec![0u8; MAX_REPLAY_BYTES];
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
                        if replay.len() + n <= MAX_REPLAY_BYTES {
                            replay.extend_from_slice(&buf[..n]);
                        } else {
                            overflow = true;
                        }
                        if writer.write_payload(&buf[..n]).await.is_err() {
                            break None;
                        }
                    }
                },
            }
        }
    };
    match first_event {
        Some(Ok(AnyTlsFrameEvent::Opened)) => {
            return PooledSession::Ready {
                reader: Box::new(reader),
                writer,
                answered: false,
            };
        }
        Some(Ok(AnyTlsFrameEvent::Data(chunk))) => {
            if client.write_all(&chunk).await.is_err() {
                return PooledSession::Failed;
            }
            return PooledSession::Ready {
                reader: Box::new(reader),
                writer,
                answered: true,
            };
        }
        Some(Ok(AnyTlsFrameEvent::End) | Err(_)) if reader.saw_server_response() => {
            return if matches!(first_event, Some(Ok(_))) {
                PooledSession::Finished
            } else {
                PooledSession::Failed
            };
        }
        // Silent pooled session: dead before the server said anything.
        Some(_) | None => {}
    }
    // Strictly allow only empty or pure TLS ClientHello replay — never plaintext HTTP or 0-RTT!
    if overflow || !lave_core::sniff::is_strictly_replayable_tls_client_hello(&replay) {
        return PooledSession::Failed;
    }
    router.record_stale_pool_redial();
    let redial_started = Instant::now();
    let Ok((cold_reader, cold_writer)) = router.redial_anytls_cold(target, None, &replay).await
    else {
        return PooledSession::Failed;
    };
    router.mark_flow_stale_redial(
        flow_id,
        u64::try_from(redial_started.elapsed().as_millis()).unwrap_or(u64::MAX),
    );
    if client_closed {
        let _ = cold_writer.send_fin().await;
    }
    PooledSession::Ready {
        reader: Box::new(cold_reader),
        writer: cold_writer,
        answered: false,
    }
}

/// Local `SOCKS5` server driven by a full [`TunnelRouter`] (rules / node / `AnyTLS` / chained SOCKS5).
pub struct ProfileProxyServer {
    port: u16,
    router: Arc<ArcSwap<TunnelRouter>>,
    swap_lock: std::sync::Mutex<()>,
    active_flows: Arc<AtomicUsize>,
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
    _self_reg: crate::local_guard::ListenRegistration,
}

impl std::fmt::Debug for ProfileProxyServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileProxyServer")
            .field("port", &self.port)
            .field("active_flows", &self.active_flows.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl ProfileProxyServer {
    pub async fn start(
        port: u16,
        router: Arc<TunnelRouter>,
        max_connections: usize,
    ) -> Result<Self, RuntimeError> {
        let listener =
            TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))).await?;
        let bound_addr = listener.local_addr()?;
        let bound_port = bound_addr.port();
        let active_flows = Arc::new(AtomicUsize::new(0));
        let bytes_up = Arc::new(AtomicU64::new(0));
        let bytes_down = Arc::new(AtomicU64::new(0));
        let permits = Arc::new(Semaphore::new(max_connections.max(1)));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        router.prewarm_active_egress();
        router.start_wp3_maintenance();
        router.start_wp4_prewarm();
        let router_slot = Arc::new(ArcSwap::from(router));
        let loop_router = Arc::clone(&router_slot);
        let loop_active = Arc::clone(&active_flows);
        let loop_up = Arc::clone(&bytes_up);
        let loop_down = Arc::clone(&bytes_down);
        let accept_task = tokio::spawn(async move {
            let mut backoff = crate::server::ACCEPT_BACKOFF_START;
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    res = listener.accept() => res,
                };
                // Transient accept errors (`EMFILE`, aborted handshakes) must not end the
                // listener while the port still looks open.
                let Ok((client, _)) = accepted else {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => break,
                        () = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(crate::server::ACCEPT_BACKOFF_MAX);
                    continue;
                };
                backoff = crate::server::ACCEPT_BACKOFF_START;
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    drop(client);
                    continue;
                };
                let r = loop_router.load_full();
                let active = Arc::clone(&loop_active);
                let up = Arc::clone(&loop_up);
                let down = Arc::clone(&loop_down);
                let mut stop = shutdown_rx.clone();
                active.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _permit = permit;
                    tokio::select! {
                        biased;
                        _ = stop.changed() => {}
                        () = handle_profile_socks5(client, r, up, down) => {}
                    }
                    active.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });

        Ok(Self {
            port: bound_port,
            router: router_slot,
            swap_lock: std::sync::Mutex::new(()),
            active_flows,
            bytes_up,
            bytes_down,
            shutdown_tx,
            accept_task: Some(accept_task),
            _self_reg: crate::local_guard::register_listen_socket(bound_addr),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn router(&self) -> Arc<TunnelRouter> {
        self.router.load_full()
    }

    /// Atomically hot-swaps the active [`TunnelRouter`] without dropping the listening SOCKS5 port
    /// or active flows.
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

    pub fn active_flows(&self) -> usize {
        self.active_flows.load(Ordering::Relaxed)
    }

    pub fn bytes_up(&self) -> u64 {
        self.bytes_up.load(Ordering::Relaxed)
    }

    pub fn bytes_down(&self) -> u64 {
        self.bytes_down.load(Ordering::Relaxed)
    }

    pub async fn stop(mut self) {
        self.router.load_full().stop();
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for ProfileProxyServer {
    fn drop(&mut self) {
        self.router.load_full().stop();
        let _ = self.shutdown_tx.send(true);
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_profile_socks5(
    mut client: TcpStream,
    router: Arc<TunnelRouter>,
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<AtomicU64>,
) {
    let _ = client.set_nodelay(true);
    let Ok(Some(target)) = timeout(HANDSHAKE_TIMEOUT, read_socks5_connect(&mut client)).await
    else {
        return;
    };

    let started = Instant::now();
    match router.dial_tcp(&target).await {
        Ok((
            EgressTcpStream::Direct {
                stream: mut remote,
                flow_id,
            },
            domain_hint,
        )) => {
            let local_addr = remote.local_addr().ok();
            let reply = encode_reply(ReplyCode::Succeeded, local_addr);
            if client.write_all(reply.as_bytes()).await.is_err() {
                return;
            }
            let (mut cr, mut cw) = client.split();
            let (mut rr, mut rw) = remote.split();
            let mut saw_rx = false;
            let mut upstream_aborted = false;
            let up = async {
                loop {
                    match RelayChunk::read_32k(&mut cr).await {
                        Ok(None) | Err(_) => {
                            let _ = rw.shutdown().await;
                            break;
                        }
                        Ok(Some(buf)) => {
                            let n = buf.len();
                            bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                            if rw.write_all(&buf).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            };
            let down = async {
                loop {
                    match RelayChunk::read_32k(&mut rr).await {
                        Ok(None) => {
                            let _ = cw.shutdown().await;
                            break;
                        }
                        Err(_) => {
                            // Upstream reset or failed: reset the client too (below).
                            upstream_aborted = true;
                            break;
                        }
                        Ok(Some(buf)) => {
                            let n = buf.len();
                            bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                            let arrival = (!saw_rx).then(Instant::now);
                            let delivery = cw.write_all(&buf).await;
                            if let Some(at) = arrival {
                                saw_rx = true;
                                router.record_ttfb_ms(
                                    flow_id,
                                    u64::try_from(at.duration_since(started).as_millis())
                                        .unwrap_or(u64::MAX),
                                );
                                router.observe_traffic(
                                    domain_hint.as_deref(),
                                    TrafficStage::Received,
                                );
                            }
                            if delivery.is_err() {
                                break;
                            }
                        }
                    }
                }
            };
            let _ = tokio::join!(up, down);
            if upstream_aborted {
                reset_on_drop(&client);
            }
        }
        Ok((
            proxy @ (EgressTcpStream::Trojan { .. } | EgressTcpStream::Shadowsocks { .. }),
            domain_hint,
        )) => {
            let reply = encode_reply(ReplyCode::Succeeded, None);
            if client.write_all(reply.as_bytes()).await.is_err() {
                return;
            }
            let mut saw_rx = false;
            let relay = proxy
                .into_proxy_relay()
                .expect("matched byte-stream egress");
            let mut remote = relay.stream;
            let business_group = relay.business_group;
            let flow_id = relay.flow_id;
            let redial = relay.redial;
            if let Some(redial_spec) = redial {
                let redial_started = Instant::now();
                match crate::confirm_trojan_warm_stream(
                    &mut client,
                    remote,
                    &[],
                    false,
                    16_384,
                    Duration::from_millis(1800),
                    |replay| {
                        let r = Arc::clone(&router);
                        async move {
                            r.redial_trojan_cold(&redial_spec, &replay)
                                .await
                                .map(|tls| {
                                    Box::new(tls) as Box<dyn crate::shadowsocks_client::ProxyIo>
                                })
                        }
                    },
                )
                .await
                {
                    crate::TrojanWarmConfirm::Ready {
                        stream,
                        answered,
                        redialed,
                        extra_up,
                        extra_down,
                        ..
                    } => {
                        remote = stream;
                        bytes_up.fetch_add(extra_up, Ordering::Relaxed);
                        bytes_down.fetch_add(extra_down, Ordering::Relaxed);
                        if redialed {
                            router.record_stale_pool_redial();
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
                            router.observe_traffic(domain_hint.as_deref(), TrafficStage::Received);
                        }
                    }
                    crate::TrojanWarmConfirm::ClientClosed { extra_up, .. } => {
                        bytes_up.fetch_add(extra_up, Ordering::Relaxed);
                        return;
                    }
                    crate::TrojanWarmConfirm::Failed { extra_up, .. } => {
                        bytes_up.fetch_add(extra_up, Ordering::Relaxed);
                        reset_on_drop(&client);
                        return;
                    }
                }
            }
            let (mut cr, mut cw) = client.split();
            let (mut rr, mut rw) = tokio::io::split(remote);
            let upstream_aborted;
            let mut client_read_failed = false;
            {
                let cancel_up = tokio::sync::Notify::new();
                let cancel_down = tokio::sync::Notify::new();
                let drain = DownlinkDrain::default();
                let up = async {
                    let mut burst = RelayBurst::default();
                    loop {
                        let read_res = tokio::select! {
                            biased;
                            () = cancel_up.notified() => break,
                            res = RelayChunk::read_32k(&mut cr) => res,
                        };
                        match read_res {
                            Ok(None) => {
                                // Trojan has no logical FIN frame; calling `rw.shutdown()` sends
                                // TLS `close_notify` and aborts the server's downlink response!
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
                                bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                                if rw.write_all(&buf).await.is_err() || rw.flush().await.is_err() {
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
                            res = RelayChunk::read_32k(&mut rr) => res,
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
                                let _ = cw.shutdown().await;
                                break;
                            }
                            Err(_) => {
                                aborted = true;
                                cancel_up.notify_one();
                                break;
                            }
                            Ok(Some(buf)) => {
                                let n = buf.len();
                                bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                                let arrival = (!saw_rx).then(Instant::now);
                                let delivery = drain.write_all(&mut cw, &buf).await;
                                if let Some(at) = arrival {
                                    saw_rx = true;
                                    if let Some((group, node)) = &business_group {
                                        router.observe_business(group, node, true);
                                    }
                                    router.record_ttfb_ms(
                                        flow_id,
                                        u64::try_from(at.duration_since(started).as_millis())
                                            .unwrap_or(u64::MAX),
                                    );
                                    router.observe_traffic(
                                        domain_hint.as_deref(),
                                        TrafficStage::Received,
                                    );
                                }
                                if delivery.is_err() {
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
            if upstream_aborted && !client_read_failed {
                // Only a failure before the first reply is evidence against this node.
                if !saw_rx && let Some((group, node)) = &business_group {
                    router.observe_business(group, node, false);
                }
                reset_on_drop(&client);
            }
        }
        Ok((
            EgressTcpStream::AnyTls {
                reader,
                writer,
                business_group,
                flow_id,
            },
            domain_hint,
        )) => {
            let reply = encode_reply(ReplyCode::Succeeded, None);
            if client.write_all(reply.as_bytes()).await.is_err() {
                return;
            }
            let (reader, writer, mut saw_rx) = if reader.needs_pool_confirmation() {
                match confirm_pooled_session(&router, &target, flow_id, &mut client, reader, writer)
                    .await
                {
                    PooledSession::Ready {
                        reader,
                        writer,
                        answered,
                    } => {
                        if answered {
                            router.record_ttfb_ms(
                                flow_id,
                                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                            );
                            router.observe_traffic(domain_hint.as_deref(), TrafficStage::Received);
                        }
                        (*reader, writer, answered)
                    }
                    PooledSession::Finished => {
                        let _ = client.shutdown().await;
                        return;
                    }
                    PooledSession::Failed => {
                        reset_on_drop(&client);
                        return;
                    }
                }
            } else {
                (reader, writer, false)
            };
            let (cr, cw) = client.split();
            let outcome = relay_tcp_over_anytls(cr, cw, reader, writer, |_| {
                if !saw_rx {
                    saw_rx = true;
                    router.record_ttfb_ms(
                        flow_id,
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    );
                    router.observe_traffic(domain_hint.as_deref(), TrafficStage::Received);
                }
            })
            .await;
            bytes_up.fetch_add(outcome.up, Ordering::Relaxed);
            bytes_down.fetch_add(outcome.down, Ordering::Relaxed);
            router.observe_flow_bytes(
                domain_hint.as_deref(),
                outcome.up.saturating_add(outcome.down),
            );
            if outcome.upstream_aborted {
                if let Some((ref group, ref node)) = business_group {
                    router.observe_business(group, node, false);
                }
                reset_on_drop(&client);
            }
        }
        Ok((
            EgressTcpStream::AnyTlsOwned {
                mut session,
                business_group,
                flow_id,
            },
            domain_hint,
        )) => {
            let reply = encode_reply(ReplyCode::Succeeded, None);
            if client.write_all(reply.as_bytes()).await.is_err() {
                return;
            }
            let mut saw_rx = false;
            if session.is_from_pool() {
                let hedge_delay = session.wp3_stale_hedge_delay();
                let confirm_outcome = confirm_pooled_anytls_owned_with_hedge(
                    &mut client,
                    &mut session,
                    &[],
                    MAX_REPLAY_BYTES,
                    hedge_delay,
                    POOLED_FIRST_EVENT_DEADLINE,
                    |replay| {
                        let r = Arc::clone(&router);
                        let t = target.clone();
                        async move { r.redial_anytls_owned_cold_traced(&t, None, &replay).await }
                    },
                )
                .await;
                match confirm_outcome {
                    OwnedPooledConfirmWithHedge::HedgedCold { cold, extra_up, .. } => {
                        bytes_up.fetch_add(extra_up, Ordering::Relaxed);
                        router.record_stale_pool_redial();
                        router.mark_flow_stale_redial(
                            flow_id,
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                        );
                        *session = *cold;
                    }
                    OwnedPooledConfirmWithHedge::Confirmed(confirm) => match confirm {
                        OwnedPooledConfirm::Ready {
                            answered,
                            extra_up,
                            extra_down,
                            ..
                        } => {
                            bytes_up.fetch_add(extra_up, Ordering::Relaxed);
                            bytes_down.fetch_add(extra_down, Ordering::Relaxed);
                            if answered {
                                saw_rx = true;
                                router.record_ttfb_ms(
                                    flow_id,
                                    u64::try_from(started.elapsed().as_millis())
                                        .unwrap_or(u64::MAX),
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
                            bytes_up.fetch_add(extra_up, Ordering::Relaxed);
                            bytes_down.fetch_add(extra_down, Ordering::Relaxed);
                            session.try_recycle();
                            let _ = client.shutdown().await;
                            return;
                        }
                        OwnedPooledConfirm::Failed { .. } => {
                            session.try_recycle();
                            reset_on_drop(&client);
                            return;
                        }
                        OwnedPooledConfirm::StaleNeedsRedial {
                            replay,
                            client_closed,
                            can_replay,
                            extra_up,
                        } => {
                            bytes_up.fetch_add(extra_up, Ordering::Relaxed);
                            session.try_recycle();
                            if !can_replay {
                                reset_on_drop(&client);
                                return;
                            }
                            router.record_stale_pool_redial();
                            let redial_started = Instant::now();
                            let Ok((mut cold, _)) = router
                                .redial_anytls_owned_cold_traced(&target, None, &replay)
                                .await
                            else {
                                reset_on_drop(&client);
                                return;
                            };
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
                    },
                }
            }
            let outcome = relay_tcp_anytls_owned(&mut client, &mut session, |_| {
                if !saw_rx {
                    saw_rx = true;
                    router.record_ttfb_ms(
                        flow_id,
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    );
                    router.observe_traffic(domain_hint.as_deref(), TrafficStage::Received);
                }
            })
            .await;
            session.try_recycle();
            bytes_up.fetch_add(outcome.up, Ordering::Relaxed);
            bytes_down.fetch_add(outcome.down, Ordering::Relaxed);
            router.observe_flow_bytes(
                domain_hint.as_deref(),
                outcome.up.saturating_add(outcome.down),
            );
            if outcome.upstream_aborted {
                if let Some((ref group, ref node)) = business_group {
                    router.observe_business(group, node, false);
                }
                reset_on_drop(&client);
            }
        }
        Err(RuntimeError::Rejected) => {
            let _ = client
                .write_all(encode_reply(ReplyCode::NotAllowedByRuleset, None).as_bytes())
                .await;
        }
        // `reject(drop)` means no answer at all: the connection just closes, like the packet
        // plane drops the flow, instead of telling the client it was refused.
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
    let mut port = [0u8; 2];
    client.read_exact(&mut port).await.ok()?;
    let Ok(target) = SocksTarget::parse(atyp, &addr_buf[..addr_len], port) else {
        let _ = client
            .write_all(encode_reply(ReplyCode::GeneralFailure, None).as_bytes())
            .await;
        return None;
    };
    Some(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TunnelRouterOptions;
    use lave_core::profile::CompiledRoutingProfile;
    use shadowsocks::{
        ServerConfig, config::ServerType, context::Context, relay::tcprelay::ProxyServerStream,
    };

    #[derive(Clone, Copy)]
    enum Event {
        Cancel,
        Reset,
        Reply,
    }

    /// Synchronize on the actual request so a client reset can never race the
    /// SOCKS greeting or a server that has not yet received the payload.
    async fn exchange(
        router: Arc<TunnelRouter>,
        peer: &TcpListener,
        server: &ServerConfig,
        event: Event,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (local, _) = listener.accept().await.unwrap();
        let relay = Box::pin(handle_profile_socks5(
            local,
            router,
            Arc::default(),
            Arc::default(),
        ));
        let (request_arrived, received) = tokio::sync::oneshot::channel();
        let send = async {
            client.write_all(&[5, 1, 0]).await.unwrap();
            assert_eq!(client.read_u16().await.unwrap(), 0x0500);
            client
                .write_all(&[5, 1, 0, 1, 192, 0, 2, 1, 1, 187])
                .await
                .unwrap();
            let mut ack = [0; 10];
            client.read_exact(&mut ack).await.unwrap();
            assert_eq!(ack[1], 0);
            client.write_all(b"x").await.unwrap();
            received.await.unwrap();
            match event {
                Event::Cancel => reset_on_drop(&client),
                Event::Reset => {
                    let mut body = vec![];
                    let _ = client.read_to_end(&mut body).await;
                    assert_eq!(body, b"");
                }
                Event::Reply => {
                    assert_eq!(client.read_u8().await.unwrap(), b'y');
                    client.shutdown().await.unwrap();
                }
            }
            drop(client);
        };
        let serve = async {
            let (socket, _) = peer.accept().await.unwrap();
            let mut flow = ProxyServerStream::from_stream(
                Context::new_shared(ServerType::Server),
                socket,
                server.method(),
                server.key(),
            );
            flow.handshake().await.unwrap();
            assert_eq!(flow.read_u8().await.unwrap(), b'x');
            request_arrived.send(()).unwrap();
            match event {
                Event::Cancel => {
                    let mut body = vec![];
                    let _ = flow.read_to_end(&mut body).await;
                    assert_eq!(body, b"");
                }
                Event::Reset => reset_on_drop(flow.get_mut()),
                Event::Reply => {
                    flow.write_all(b"y").await.unwrap();
                    flow.flush().await.unwrap();
                    flow.shutdown().await.unwrap();
                }
            }
        };
        timeout(Duration::from_secs(5), async {
            tokio::join!(relay, send, serve);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn only_consecutive_upstream_failures_switch_the_group() {
        use Event::{Cancel, Reply, Reset};
        let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = peer.local_addr().unwrap();
        let key = format!("local-test-{}", addr.port());
        let server = ServerConfig::new(addr, key.clone(), "aes-128-gcm".parse().unwrap()).unwrap();
        let nodes=["first","second"].map(|name|serde_json::json!({
            "name":name,"type":"ss","server":"127.0.0.1","port":addr.port(),"password":key,"cipher":"aes-128-gcm"
        }));
        let spec = serde_json::json!({
            "version":1,"sourceSHA256":"test","nodes":nodes,
            "groups":[{"name":"auto","type":"url-test","proxies":["first","second"]}],
            "rules":[{"target":"auto","atoms":[]}],"providers":{},"geo":{},"settings":{}
        });
        let profile = CompiledRoutingProfile::from_json_bytes(spec.to_string().as_bytes()).unwrap();
        let router = Arc::new(
            TunnelRouter::new(
                Arc::new(profile),
                TunnelRouterOptions {
                    mode: "rule".into(),
                    tide_geoip_accel: false,
                    tide_cn_real_ip: false,
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        for event in [Cancel, Cancel, Reset, Reply, Reset, Cancel, Reset] {
            exchange(router.clone(), &peer, &server, event).await;
            assert_eq!(router.recent_flows_snapshot()[0].exit, "first");
        }
        exchange(router.clone(), &peer, &server, Reply).await;
        assert_eq!(router.recent_flows_snapshot()[0].exit, "second");
        router.stop();
    }
}
