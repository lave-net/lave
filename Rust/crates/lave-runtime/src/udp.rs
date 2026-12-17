//! Asynchronous UDP relay engine supporting Direct UDP, `AnyTLS` `UoT` v2
//! (`sp.v2.udp-over-tcp.arpa:0` with early first-datagram coalescing), and
//! Chained `SOCKS5` `UDP ASSOCIATE` over `AnyTLS`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use lave_core::anytls::{decode_uot_v2_datagram, encode_uot_v2_datagram, encode_uot_v2_setup};
use lave_core::socks::{Address, SocksTarget, decode_udp_packet, encode_udp_packet};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;

use crate::RuntimeError;
use crate::anytls_client::{
    AnyTlsFrameEvent, AnyTlsNodeConfig, AnyTlsReader, AnyTlsWriter, Socks5HopConfig,
    open_anytls_socks5_entry, open_anytls_uot_v2,
};
use crate::trojan_client::{
    TrojanNodeConfig, borrow_trojan_udp_packet, encode_trojan_udp_packet,
    negotiate_socks5_udp_associate_over_stream, open_trojan_tcp_stream, open_trojan_udp_stream,
};

const MAX_RELAY_PENDING_PACKETS: usize = 256;
const MAX_RELAY_PENDING_BYTES: usize = 256 * 1024;
const MAX_GLOBAL_PENDING_BYTES: usize = 2 * 1024 * 1024;
/// Backstop idle timeout so no UDP relay task or outbound FD can leak forever even if a caller
/// forgets to drop its sender handle. Reset on every sent or received datagram.
const UDP_SAFETY_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_UDP_STREAM_READ_BUF: usize = 256 * 1024;

/// Shared bounded UDP queue budget across all active relays (matching `UDPRelayResources`).
#[derive(Debug, Default)]
pub struct UdpBudget {
    pending_bytes: AtomicUsize,
}

impl UdpBudget {
    pub fn try_reserve(&self, bytes: usize) -> bool {
        let mut cur = self.pending_bytes.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(bytes);
            if next > MAX_GLOBAL_PENDING_BYTES {
                return false;
            }
            match self.pending_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }

    pub fn release(&self, bytes: usize) {
        self.pending_bytes.fetch_sub(bytes, Ordering::AcqRel);
    }
}

/// Outbound UDP egress backend chosen by [`crate::tunnel_router::TunnelRouter`].
#[derive(Debug, Clone)]
pub enum UdpEgress {
    Direct {
        dial_ip: IpAddr,
        port: u16,
        tos: u8,
    },
    AnyTls {
        node: AnyTlsNodeConfig,
        node_addrs: Vec<IpAddr>,
    },
    Trojan {
        node: TrojanNodeConfig,
        node_addrs: Vec<IpAddr>,
    },
    Shadowsocks {
        node: crate::shadowsocks_client::ShadowsocksNode,
        node_addrs: Vec<IpAddr>,
        hop: Option<Socks5HopConfig>,
        tos: u8,
    },
    Chained {
        node: AnyTlsNodeConfig,
        node_addrs: Vec<IpAddr>,
        hop: Socks5HopConfig,
    },
    ChainedTrojan {
        node: TrojanNodeConfig,
        node_addrs: Vec<IpAddr>,
        hop: Socks5HopConfig,
    },
}

/// Sender half for pushing app UDP datagrams into an active relay.
#[derive(Debug, Clone)]
pub struct UdpSessionSender {
    tx: mpsc::Sender<Vec<u8>>,
    // The last owner dropping a planned SS hop must interrupt a pending
    // association, even if many voice datagrams are queued behind it.
    _owner: Option<Arc<tokio::sync::oneshot::Sender<()>>>,
    relay_bytes: Arc<AtomicUsize>,
    global_budget: Arc<UdpBudget>,
}

impl UdpSessionSender {
    /// Non-blocking enqueue with both per-session and shared byte limits.
    pub fn try_send(&self, payload: Vec<u8>) -> bool {
        self.enqueue(payload.len(), || payload).is_ok()
    }

    /// Enqueue directly from an ingress buffer. A full queue is temporary
    /// backpressure. Only a closed queue warrants creating a new session.
    /// Rejected datagrams never allocate, and only the caller owns the slice.
    pub fn try_send_slice(&self, payload: &[u8]) -> Result<(), mpsc::error::TrySendError<()>> {
        self.enqueue(payload.len(), || payload.to_vec())
    }

    fn enqueue(
        &self,
        len: usize,
        copy: impl FnOnce() -> Vec<u8>,
    ) -> Result<(), mpsc::error::TrySendError<()>> {
        use mpsc::error::TrySendError;
        let slot = self.tx.try_reserve()?;
        let prev = self.relay_bytes.fetch_add(len, Ordering::AcqRel);
        if prev.saturating_add(len) > MAX_RELAY_PENDING_BYTES
            || !self.global_budget.try_reserve(len)
        {
            self.relay_bytes.fetch_sub(len, Ordering::AcqRel);
            return Err(TrySendError::Full(()));
        }
        slot.send(copy());
        Ok(())
    }
}

/// One resolved association with an optional, immutable pool lookup.
/// Neither a route preview nor a cancelled resolution consumes a warm hop.
pub struct UdpSessionPlan {
    pub(crate) target: SocksTarget,
    pub(crate) egress: UdpEgress,
    pub(crate) budget: Arc<UdpBudget>,
    pub(crate) chain: Option<crate::tunnel_router::UdpChain>,
}

impl std::fmt::Debug for UdpSessionPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpSessionPlan").finish_non_exhaustive()
    }
}

/// Spawns a bidirectional UDP relay session for a single destination `target`, invoking
/// `on_reply(payload)` whenever a verified datagram returns from the upstream destination.
pub fn spawn_udp_session<F, C>(
    target: SocksTarget,
    egress: UdpEgress,
    first_payload: Option<Vec<u8>>,
    global_budget: Arc<UdpBudget>,
    on_reply: F,
    on_closed: C,
) -> UdpSessionSender
where
    F: Fn(Vec<u8>) + Send + Sync + 'static,
    C: FnOnce() + Send + 'static,
{
    UdpSessionPlan {
        target,
        egress,
        budget: global_budget,
        chain: None,
    }
    .spawn(first_payload, on_reply, on_closed)
}

impl UdpSessionPlan {
    /// Start exactly once after the owner has revalidated its flow slot.
    pub fn spawn<F, C>(
        self,
        first_payload: Option<Vec<u8>>,
        on_reply: F,
        on_closed: C,
    ) -> UdpSessionSender
    where
        F: Fn(Vec<u8>) + Send + Sync + 'static,
        C: FnOnce() + Send + 'static,
    {
        self.spawn_borrowed(
            first_payload,
            move |reply| on_reply(reply.to_vec()),
            on_closed,
        )
    }

    /// Start a relay whose caller consumes each verified reply synchronously.
    /// The slice borrows the relay's receive buffer or a reassembled datagram
    /// for the duration of the callback. Use [`Self::spawn`] to retain replies.
    pub fn spawn_borrowed<F, C>(
        self,
        first_payload: Option<Vec<u8>>,
        on_reply: F,
        on_closed: C,
    ) -> UdpSessionSender
    where
        F: Fn(&[u8]) + Send + Sync + 'static,
        C: FnOnce() + Send + 'static,
    {
        let (tx, rx) = mpsc::channel(MAX_RELAY_PENDING_PACKETS);
        let (owner, retired) = if self.chain.is_some() {
            let (tx, rx) = tokio::sync::oneshot::channel();
            (Some(Arc::new(tx)), Some(rx))
        } else {
            (None, None)
        };
        let sender = UdpSessionSender {
            tx,
            _owner: owner,
            relay_bytes: Arc::default(),
            global_budget: Arc::clone(&self.budget),
        };
        let mut queue = RelayQueue {
            rx,
            relay_bytes: Arc::clone(&sender.relay_bytes),
            global_budget: self.budget,
        };
        tokio::spawn(async move {
            {
                let relay = run_relay(
                    self.target,
                    self.egress,
                    self.chain,
                    first_payload,
                    &mut queue,
                    &on_reply,
                );
                if let Some(closed) = retired {
                    tokio::select! {
                        biased;
                        _ = closed => {}
                        _ = relay => {}
                    }
                } else {
                    let _ = relay.await;
                }
            }
            // A producer may hold a permit when the task exits. Wait for
            // it before returning the remaining bytes to the shared budget.
            queue.close_and_drain().await;
            on_closed();
        });
        sender
    }
}

/// All UDP transports release their byte reservation as soon as a queued
/// datagram is consumed, including on cancellation during setup.
struct RelayQueue {
    rx: mpsc::Receiver<Vec<u8>>,
    relay_bytes: Arc<AtomicUsize>,
    global_budget: Arc<UdpBudget>,
}

impl RelayQueue {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        let data = self.rx.recv().await?;
        self.relay_bytes.fetch_sub(data.len(), Ordering::AcqRel);
        self.global_budget.release(data.len());
        Some(data)
    }

    async fn close_and_drain(&mut self) {
        self.rx.close();
        while self.recv().await.is_some() {}
    }
}

async fn run_relay(
    target: SocksTarget,
    egress: UdpEgress,
    chain: Option<crate::tunnel_router::UdpChain>,
    first_payload: Option<Vec<u8>>,
    rx: &mut RelayQueue,
    on_reply: &(impl Fn(&[u8]) + Send + Sync),
) -> Result<(), RuntimeError> {
    match egress {
        UdpEgress::Direct { dial_ip, port, tos } => {
            run_direct_udp(dial_ip, port, tos, first_payload, rx, on_reply).await
        }
        UdpEgress::AnyTls { node, node_addrs } => {
            run_anytls_uot_udp(&target, &node, &node_addrs, first_payload, rx, on_reply).await
        }
        UdpEgress::Shadowsocks {
            node,
            node_addrs,
            hop,
            tos,
        } => {
            run_shadowsocks_udp(
                &target,
                &node,
                &node_addrs,
                hop.as_ref(),
                chain,
                tos,
                first_payload,
                rx,
                on_reply,
            )
            .await
        }
        UdpEgress::Trojan { node, node_addrs } => {
            run_trojan_udp(&target, &node, &node_addrs, first_payload, rx, on_reply).await
        }
        UdpEgress::Chained {
            node,
            node_addrs,
            hop,
        } => {
            run_chained_udp(
                &target,
                &node,
                &node_addrs,
                &hop,
                first_payload,
                rx,
                on_reply,
            )
            .await
        }
        UdpEgress::ChainedTrojan {
            node,
            node_addrs,
            hop,
        } => {
            run_chained_trojan_udp(
                &target,
                &node,
                &node_addrs,
                &hop,
                first_payload,
                rx,
                on_reply,
            )
            .await
        }
    }
}

async fn run_direct_udp<F>(
    dial_ip: IpAddr,
    port: u16,
    tos: u8,
    first_payload: Option<Vec<u8>>,
    rx: &mut RelayQueue,
    on_reply: &F,
) -> Result<(), RuntimeError>
where
    F: Fn(&[u8]) + Send + Sync,
{
    let bind = match dial_ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let sock = crate::bind_outbound_udp_with_tos(bind, tos)?;
    sock.connect(SocketAddr::new(dial_ip, port)).await?;
    if let Some(first) = first_payload
        && let Err(err) = sock.send(&first).await
        && !is_transient_udp_error(&err)
    {
        return Err(err.into());
    }

    // 8 KiB recv buffer accommodates large DNS/QUIC/STUN datagrams without 64 KiB heap bloat.
    let mut buf = vec![0u8; 8192];
    let idle_sleep = tokio::time::sleep(UDP_SAFETY_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);
    loop {
        tokio::select! {
            () = &mut idle_sleep => break,
            maybe = rx.recv() => {
                let Some(payload) = maybe else { break };
                idle_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + UDP_SAFETY_IDLE_TIMEOUT);
                if let Err(err) = sock.send(&payload).await
                    && !is_transient_udp_error(&err)
                {
                    break;
                }
            }
            res = sock.recv(&mut buf) => {
                match res {
                    Ok(n) if n > 0 => {
                        idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + UDP_SAFETY_IDLE_TIMEOUT);
                        on_reply(&buf[..n]);
                    }
                    Ok(_) => {}
                    Err(ref err) if is_transient_udp_error(err) => {}
                    Err(_) => break,
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_shadowsocks_udp<F>(
    target: &SocksTarget,
    node: &crate::shadowsocks_client::ShadowsocksNode,
    node_addrs: &[IpAddr],
    hop: Option<&Socks5HopConfig>,
    chain: Option<crate::tunnel_router::UdpChain>,
    tos: u8,
    first_payload: Option<Vec<u8>>,
    rx: &mut RelayQueue,
    on_reply: &F,
) -> Result<(), RuntimeError>
where
    F: Fn(&[u8]) + Send + Sync,
{
    use crate::shadowsocks_client::ss_address;
    use shadowsocks::{
        ProxySocket,
        net::UdpSocket,
        relay::udprelay::proxy_socket::{ProxySocketError, UdpSocketType},
    };
    let (destination, mut control, ip) = if let Some(hop) = hop {
        let (bound, stream) =
            crate::tunnel_router::UdpChain::associate(chain, node, node_addrs, hop, tos).await?;
        let ip = stream.tcp_socket().peer_addr()?.ip();
        (bound, Some(stream), ip)
    } else {
        (
            target.clone(),
            None,
            *node_addrs
                .first()
                .ok_or_else(|| RuntimeError::Protocol("no Shadowsocks address".into()))?,
        )
    };
    let bind = SocketAddr::new(
        if ip.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        },
        0,
    );
    let socket = crate::bind_outbound_udp_with_tos(bind, tos)?;
    let sock_ref = socket2::SockRef::from(&socket);
    let _ = sock_ref.set_recv_buffer_size(256 * 1024);
    let _ = sock_ref.set_send_buffer_size(256 * 1024);
    socket.connect(SocketAddr::new(ip, node.port)).await?;
    let proxy = ProxySocket::from_socket(
        UdpSocketType::Client,
        Arc::clone(&node.context),
        &node.config,
        UdpSocket::from(socket),
    );
    let addr = ss_address(&destination);
    let mut socks_packet = Vec::new();
    let mut send = async |data: Vec<u8>| {
        let payload = if hop.is_some() {
            socks_packet.clear();
            encode_udp_packet(target, &data, &mut socks_packet);
            &socks_packet
        } else {
            &data
        };
        proxy
            .send(&addr, payload)
            .await
            .map_err(std::io::Error::from)
    };
    if let Some(data) = first_payload
        && let Err(err) = send(data).await
        && !is_transient_udp_error(&err)
    {
        return Err(err.into());
    }
    let mut buf = vec![0u8; 8192];
    let mut ctrl_buf = [0; 1];
    let ctrl_end = async {
        if let Some(stream) = control.as_mut() {
            let _ = stream.read(&mut ctrl_buf).await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(ctrl_end);
    let idle = tokio::time::sleep(UDP_SAFETY_IDLE_TIMEOUT);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            () = &mut ctrl_end => break,
            () = &mut idle => break,
            maybe = rx.recv() => {
                let Some(data) = maybe else { break; };
                if let Err(err) = send(data).await {
                    if !is_transient_udp_error(&err) {
                        return Err(err.into());
                    }
                    continue;
                }
            }
            res = proxy.recv(&mut buf) => {
                let (size, sender, _) = match res {
                    Ok(v) => v,
                    // A single stray/corrupt datagram or transient ICMP error must never tear
                    // down an active voice/media UDP relay session.
                    Err(ProxySocketError::ProtocolError(_)) => continue,
                    Err(ProxySocketError::IoError(err)) if is_transient_udp_error(&err) => continue,
                    Err(err) => return Err(std::io::Error::from(err).into()),
                };
                let from = match sender {
                    shadowsocks::relay::socks5::Address::SocketAddress(addr) if addr.port() != 0 => {
                        SocksTarget {
                            port: addr.port(),
                            address: match addr.ip() {
                                IpAddr::V4(v4) => Address::Ipv4(v4),
                                IpAddr::V6(v6) => Address::Ipv6(v6),
                            },
                        }
                    }
                    _ => match SocksTarget::from_host_port(&sender.host(), sender.port()) {
                        Ok(target) => target,
                        Err(_) => continue,
                    },
                };
                if !sender_matches_target(&from, &destination) {
                    continue;
                }
                if hop.is_some() {
                    if let Ok((inner, payload)) = decode_udp_packet(&buf[..size])
                        && sender_matches_target(&inner, target)
                    {
                        on_reply(payload);
                    }
                } else {
                    on_reply(&buf[..size]);
                }
            }
        }
        idle.as_mut()
            .reset(tokio::time::Instant::now() + UDP_SAFETY_IDLE_TIMEOUT);
    }
    Ok(())
}

async fn run_anytls_uot_udp<F>(
    target: &SocksTarget,
    node: &AnyTlsNodeConfig,
    node_addrs: &[IpAddr],
    first_payload: Option<Vec<u8>>,
    rx: &mut RelayQueue,
    on_reply: &F,
) -> Result<(), RuntimeError>
where
    F: Fn(&[u8]) + Send + Sync,
{
    let mut initial = Vec::with_capacity(128 + first_payload.as_ref().map_or(0, Vec::len));
    encode_uot_v2_setup(target, &mut initial);
    if let Some(first) = first_payload {
        let _ = encode_uot_v2_datagram(target, &first, &mut initial);
    }

    let (mut reader, writer, _) = open_anytls_uot_v2(node, node_addrs, &initial).await?;
    pump_uot_stream(target, &mut reader, &writer, rx, |sender, payload| {
        if sender_matches_target(sender, target) {
            on_reply(payload);
        }
    })
    .await;
    Ok(())
}

async fn run_chained_udp<F>(
    target: &SocksTarget,
    node: &AnyTlsNodeConfig,
    node_addrs: &[IpAddr],
    hop: &Socks5HopConfig,
    first_payload: Option<Vec<u8>>,
    rx: &mut RelayQueue,
    on_reply: &F,
) -> Result<(), RuntimeError>
where
    F: Fn(&[u8]) + Send + Sync,
{
    let hop_target = hop.target()?;
    let (mut ctrl_reader, ctrl_writer, selected_ip, bound) =
        open_anytls_socks5_entry(node, node_addrs.into(), &hop_target, None)
            .await?
            .udp_associate(hop)
            .await?;

    let mut initial = Vec::with_capacity(128 + first_payload.as_ref().map_or(0, Vec::len));
    let mut scratch = Vec::new();
    encode_uot_v2_setup(&bound, &mut initial);
    if let Some(first) = first_payload {
        encode_udp_packet(target, &first, &mut scratch);
        let _ = encode_uot_v2_datagram(&bound, &scratch, &mut initial);
    }

    let (mut data_reader, data_writer, _) =
        open_anytls_uot_v2(node, &[selected_ip], &initial).await?;

    // Per RFC 1928: closing the TCP control stream terminates the UDP association.
    let mut ctrl_fut = Box::pin(ctrl_reader.next_event());
    let mut records = DatagramReader::new(DatagramFormat::Uot);
    let mut write_pkt: Vec<u8> = Vec::with_capacity(2048);

    let idle_sleep = tokio::time::sleep(UDP_SAFETY_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);

    loop {
        tokio::select! {
            () = &mut idle_sleep => {
                let _ = data_writer.send_fin().await;
                let _ = ctrl_writer.send_fin().await;
                break;
            }
            _ = &mut ctrl_fut => break,
            maybe = rx.recv() => {
                let Some(payload) = maybe else {
                    let _ = data_writer.send_fin().await;
                    let _ = ctrl_writer.send_fin().await;
                    break;
                };
                idle_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + UDP_SAFETY_IDLE_TIMEOUT);
                scratch.clear();
                encode_udp_packet(target, &payload, &mut scratch);
                write_pkt.clear();
                if encode_uot_v2_datagram(&bound, &scratch, &mut write_pkt).is_ok()
                    && data_writer.write_payload_with_buf(&write_pkt, &mut scratch).await.is_err()
                {
                    break;
                }
            }
            ev = data_reader.next_event() => {
                match ev {
                    Ok(AnyTlsFrameEvent::Opened) => {}
                    Ok(AnyTlsFrameEvent::Data(chunk)) => {
                        idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + UDP_SAFETY_IDLE_TIMEOUT);
                        if !records.receive(&chunk, |_, inner| {
                            if let Ok((orig_sender, orig_payload)) = decode_udp_packet(inner)
                                && sender_matches_target(&orig_sender, target)
                            {
                                on_reply(orig_payload);
                            }
                        }) {
                            break;
                        }
                        data_reader.recycle_chunk(chunk);
                    }
                    Ok(AnyTlsFrameEvent::End) | Err(_) => break,
                }
            }
        }
    }
    Ok(())
}

async fn pump_uot_stream(
    target: &SocksTarget,
    reader: &mut AnyTlsReader,
    writer: &AnyTlsWriter,
    rx: &mut RelayQueue,
    mut on_record: impl FnMut(&SocksTarget, &[u8]),
) {
    let mut records = DatagramReader::new(DatagramFormat::Uot);
    let mut scratch = Vec::new();
    let mut write_pkt = Vec::with_capacity(2048);
    let idle_sleep = tokio::time::sleep(UDP_SAFETY_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);
    loop {
        tokio::select! {
            () = &mut idle_sleep => {
                let _ = writer.send_fin().await;
                break;
            }
            maybe = rx.recv() => {
                let Some(payload) = maybe else {
                    let _ = writer.send_fin().await;
                    break;
                };
                idle_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + UDP_SAFETY_IDLE_TIMEOUT);
                write_pkt.clear();
                if encode_uot_v2_datagram(target, &payload, &mut write_pkt).is_ok()
                    && writer.write_payload_with_buf(&write_pkt, &mut scratch).await.is_err()
                {
                    break;
                }
            }
            ev = reader.next_event() => {
                match ev {
                    Ok(AnyTlsFrameEvent::Opened) => {}
                    Ok(AnyTlsFrameEvent::Data(chunk)) => {
                        idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + UDP_SAFETY_IDLE_TIMEOUT);
                        if !records.receive(&chunk, &mut on_record) {
                            break;
                        }
                        reader.recycle_chunk(chunk);
                    }
                    Ok(AnyTlsFrameEvent::End) | Err(_) => break,
                }
            }
        }
    }
}

async fn run_trojan_udp<F>(
    target: &SocksTarget,
    node: &TrojanNodeConfig,
    node_addrs: &[IpAddr],
    first_payload: Option<Vec<u8>>,
    rx: &mut RelayQueue,
    on_reply: &F,
) -> Result<(), RuntimeError>
where
    F: Fn(&[u8]) + Send + Sync,
{
    let (tls, _) =
        open_trojan_udp_stream(node, node_addrs, target, first_payload.as_deref()).await?;
    let (mut rr, mut rw) = tokio::io::split(tls);
    let mut records = DatagramReader::new(DatagramFormat::Trojan);
    let mut chunk = vec![0u8; 4096];
    let mut write_pkt = Vec::with_capacity(2048);
    let idle_sleep = tokio::time::sleep(UDP_SAFETY_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);

    loop {
        tokio::select! {
            () = &mut idle_sleep => {
                let _ = rw.shutdown().await;
                break;
            }
            maybe = rx.recv() => {
                let Some(payload) = maybe else {
                    let _ = rw.shutdown().await;
                    break;
                };
                idle_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + UDP_SAFETY_IDLE_TIMEOUT);
                write_pkt.clear();
                if encode_trojan_udp_packet(target, &payload, &mut write_pkt).is_ok()
                    && (rw.write_all(&write_pkt).await.is_err() || rw.flush().await.is_err())
                {
                    break;
                }
            }
            res = rr.read(&mut chunk) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + UDP_SAFETY_IDLE_TIMEOUT);
                        if !records.receive(&chunk[..n], |sender, payload| {
                            if sender_matches_target(sender, target) {
                                on_reply(payload);
                            }
                        }) {
                            break;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

async fn run_chained_trojan_udp<F>(
    target: &SocksTarget,
    node: &TrojanNodeConfig,
    node_addrs: &[IpAddr],
    hop: &Socks5HopConfig,
    first_payload: Option<Vec<u8>>,
    rx: &mut RelayQueue,
    on_reply: &F,
) -> Result<(), RuntimeError>
where
    F: Fn(&[u8]) + Send + Sync,
{
    let hop_target = hop.target()?;
    let (mut ctrl_tls, selected_ip) =
        open_trojan_tcp_stream(node, node_addrs, &hop_target, &[]).await?;
    let bound = negotiate_socks5_udp_associate_over_stream(&mut ctrl_tls, hop).await?;

    let mut scratch = Vec::new();
    if let Some(first) = first_payload {
        encode_udp_packet(target, &first, &mut scratch);
    }
    let first_socks = (!scratch.is_empty()).then_some(scratch.as_slice());
    let (data_tls, _) = open_trojan_udp_stream(node, &[selected_ip], &bound, first_socks).await?;

    let (mut ctrl_r, mut ctrl_w) = tokio::io::split(ctrl_tls);
    let (mut data_r, mut data_w) = tokio::io::split(data_tls);
    let mut ctrl_buf = [0u8; 64];
    let mut records = DatagramReader::new(DatagramFormat::Trojan);
    let mut chunk = vec![0u8; 4096];
    let mut write_pkt = Vec::with_capacity(2048);
    let idle_sleep = tokio::time::sleep(UDP_SAFETY_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);

    loop {
        tokio::select! {
            () = &mut idle_sleep => {
                let _ = data_w.shutdown().await;
                let _ = ctrl_w.shutdown().await;
                break;
            }
            _ = ctrl_r.read(&mut ctrl_buf) => break,
            maybe = rx.recv() => {
                let Some(payload) = maybe else {
                    let _ = data_w.shutdown().await;
                    let _ = ctrl_w.shutdown().await;
                    break;
                };
                idle_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + UDP_SAFETY_IDLE_TIMEOUT);
                scratch.clear();
                encode_udp_packet(target, &payload, &mut scratch);
                write_pkt.clear();
                if encode_trojan_udp_packet(&bound, &scratch, &mut write_pkt).is_ok()
                    && (data_w.write_all(&write_pkt).await.is_err() || data_w.flush().await.is_err())
                {
                    break;
                }
            }
            res = data_r.read(&mut chunk) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + UDP_SAFETY_IDLE_TIMEOUT);
                        if !records.receive(&chunk[..n], |_, inner| {
                            if let Ok((orig_sender, orig_payload)) = decode_udp_packet(inner)
                                && sender_matches_target(&orig_sender, target)
                            {
                                on_reply(orig_payload);
                            }
                        }) {
                            break;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum DatagramFormat {
    Uot,
    Trojan,
}

/// Complete records are decoded in place. Only a record spanning reads needs
/// an owned buffer. The callback receives a slice valid for this call only.
struct DatagramReader {
    format: DatagramFormat,
    partial: Vec<u8>,
}

impl DatagramReader {
    fn new(format: DatagramFormat) -> Self {
        Self {
            format,
            partial: Vec::new(),
        }
    }

    fn receive(&mut self, chunk: &[u8], mut on_record: impl FnMut(&SocksTarget, &[u8])) -> bool {
        if chunk.len() > MAX_UDP_STREAM_READ_BUF.saturating_sub(self.partial.len()) {
            return false;
        }
        let direct = self.partial.is_empty();
        let mut rest = if direct {
            chunk
        } else {
            self.partial.extend_from_slice(chunk);
            &self.partial
        };
        while !rest.is_empty() {
            let record = match self.format {
                DatagramFormat::Trojan => match borrow_trojan_udp_packet(rest) {
                    Ok(packet) => packet,
                    Err(_) => return false,
                },
                DatagramFormat::Uot => match decode_uot_v2_datagram(rest) {
                    Ok(packet) => packet.map(|p| (p.target, p.payload, p.consumed)),
                    Err(_) => return false,
                },
            };
            let Some((target, payload, consumed)) = record else {
                break;
            };
            on_record(&target, payload);
            rest = &rest[consumed..];
        }
        if direct {
            self.partial
                .extend_from_slice(&chunk[chunk.len() - rest.len()..]);
        } else {
            let consumed = self.partial.len() - rest.len();
            self.partial.drain(..consumed);
            if self.partial.is_empty() && self.partial.capacity() > 16_384 {
                self.partial = Vec::new();
            }
        }
        true
    }
}

/// Validates that a returning UDP datagram matches the routed destination (matching `UDPRelay.swift`):
/// ports must always match; literal IP targets must match exact IP; domain targets may reply from a resolved IP.
fn sender_matches_target(sender: &SocksTarget, target: &SocksTarget) -> bool {
    if sender.port != target.port {
        return false;
    }
    match &target.address {
        Address::Domain(_) => true,
        Address::Ipv4(_) | Address::Ipv6(_) => sender.address == target.address,
    }
}

fn is_transient_udp_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::InvalidData
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use lave_core::profile::ProfileNode;

    fn direct_plan(addr: SocketAddr) -> UdpSessionPlan {
        UdpSessionPlan {
            target: SocksTarget::from_host_port(&addr.ip().to_string(), addr.port()).unwrap(),
            egress: UdpEgress::Direct {
                dial_ip: addr.ip(),
                port: addr.port(),
                tos: 0,
            },
            budget: Arc::default(),
            chain: None,
        }
    }

    #[tokio::test]
    async fn synchronous_replies_borrow_the_same_read_buffer_without_stale_bytes() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let plan = direct_plan(server.local_addr().unwrap());
        let (tx, mut rx) = mpsc::channel(1);
        let (done, closed) = tokio::sync::oneshot::channel();
        let sender = plan.spawn_borrowed(
            Some(vec![1]),
            move |reply| {
                let item = (
                    reply.as_ptr() as usize,
                    reply.len(),
                    reply[0],
                    reply.iter().all(|x| *x == reply[0]),
                );
                tx.try_send(item).unwrap();
            },
            move || {
                let _ = done.send(());
            },
        );
        tokio::time::timeout(Duration::from_secs(3), async move {
            let mut request = [0];
            let (_, peer) = server.recv_from(&mut request).await.unwrap();
            let mut first = None;
            for (value, len) in [(1, 1232), (2, 160), (3, 1), (4, 1920), (5, 17)] {
                server.send_to(&vec![value; len], peer).await.unwrap();
                let (ptr, size, marker, exact) = rx.recv().await.unwrap();
                assert_eq!((size, marker, exact), (len, value, true));
                assert_eq!(*first.get_or_insert(ptr), ptr);
            }
            drop(sender);
            closed.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn owned_replies_remain_valid_after_receive_buffer_reuse() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let plan = direct_plan(server.local_addr().unwrap());
        let (tx, mut rx) = mpsc::channel(2);
        let sender = plan.spawn(Some(vec![9]), move |d| tx.try_send(d).unwrap(), || {});
        tokio::time::timeout(Duration::from_secs(3), async {
            let (_, peer) = server.recv_from(&mut [0]).await.unwrap();
            server.send_to(&[7; 12], peer).await.unwrap();
            let first = rx.recv().await.unwrap();
            server.send_to(&[8; 720], peer).await.unwrap();
            let second = rx.recv().await.unwrap();
            drop(sender);
            assert_eq!(first, [7; 12]);
            assert_eq!(second, [8; 720]);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn draining_waits_for_reserved_udp_slots_and_releases_both_budgets() {
        use mpsc::error::TrySendError::{Closed, Full};
        let (tx, rx) = mpsc::channel(2);
        let sender = UdpSessionSender {
            tx,
            _owner: None,
            relay_bytes: Arc::default(),
            global_budget: Arc::default(),
        };
        let global = &sender.global_budget;
        let local = &sender.relay_bytes;
        assert!(global.try_reserve(MAX_GLOBAL_PENDING_BYTES));
        assert_eq!(
            sender.enqueue(1, || panic!("budget exhausted")),
            Err(Full(()))
        );
        assert_eq!(local.load(Ordering::Relaxed), 0);
        global.release(MAX_GLOBAL_PENDING_BYTES);
        assert_eq!(
            sender.enqueue(MAX_RELAY_PENDING_BYTES + 1, || panic!("relay full")),
            Err(Full(()))
        );
        sender.try_send_slice(b"abc").unwrap();
        let slot = sender.tx.try_reserve().unwrap();
        assert_eq!(
            sender.enqueue(3, || panic!("no queue space")),
            Err(Full(()))
        );
        let publish = async {
            sender.tx.closed().await;
            assert_eq!(sender.try_send_slice(b"late"), Err(Closed(())));
            assert!(global.try_reserve(4));
            local.fetch_add(4, Ordering::AcqRel);
            slot.send(vec![0; 4]);
        };
        let mut queue = RelayQueue {
            rx,
            relay_bytes: Arc::clone(local),
            global_budget: Arc::clone(global),
        };
        let deadline = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(queue.close_and_drain(), publish);
        });
        deadline.await.unwrap();
        assert_eq!(local.load(Ordering::Relaxed), 0);
        assert!(global.try_reserve(MAX_GLOBAL_PENDING_BYTES));
        global.release(MAX_GLOBAL_PENDING_BYTES);
    }

    #[test]
    fn datagrams_borrow_complete_packets_and_reassemble_at_every_split() {
        for format in [DatagramFormat::Trojan, DatagramFormat::Uot] {
            let mut wire = Vec::new();
            let mut expected = Vec::new();
            for (name, len) in [("192.0.2.1", 64), ("2001:db8::1", 0), ("udp.example", 101)] {
                let target = SocksTarget::from_host_port(name, 53).unwrap();
                let payload = vec![len as u8; len];
                match format {
                    DatagramFormat::Trojan => {
                        encode_trojan_udp_packet(&target, &payload, &mut wire).unwrap();
                    }
                    DatagramFormat::Uot => {
                        encode_uot_v2_datagram(&target, &payload, &mut wire).unwrap();
                    }
                }
                expected.push((target, payload));
            }
            let mut reader = DatagramReader::new(format);
            assert!(reader.receive(&wire, |_, payload| {
                assert!(wire.as_ptr_range().contains(&payload.as_ptr()));
            }));
            assert_eq!(reader.partial.capacity(), 0);
            for cut in 0..=wire.len() {
                let mut found = Vec::new();
                for part in [&wire[..cut], &wire[cut..]] {
                    assert!(reader.receive(part, |target, payload| {
                        found.push((target.clone(), payload.to_vec()));
                    }));
                }
                assert_eq!(found, expected);
                assert_eq!(reader.partial, Vec::<u8>::new());
            }
            assert!(!reader.receive(&[255], |_, _| panic!()));
            assert!(!reader.receive(&vec![0; MAX_UDP_STREAM_READ_BUF + 1], |_, _| panic!()));
        }
    }

    /// Verifies bidirectional multi-packet Shadowsocks AEAD UDP relay AND that an injected
    /// corrupt/un-decryptable datagram mid-stream does not tear down the active voice session.
    #[tokio::test]
    async fn shadowsocks_udp_survives_corrupt_packet_and_relays_burst() {
        let server_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        // Echo back valid AEAD datagrams and inject a corrupt raw datagram right before pkt #2.
        let server_task = tokio::spawn(async move {
            let mut raw_buf = vec![0u8; 4096];
            let mut seen = 0usize;
            while seen < 5 {
                let (n, peer) = server_sock.recv_from(&mut raw_buf).await.unwrap();
                seen += 1;
                if seen == 2 {
                    let _ = server_sock.send_to(b"corrupt-stray-udp-packet", peer).await;
                }
                server_sock.send_to(&raw_buf[..n], peer).await.unwrap();
            }
        });

        let profile_node = ProfileNode {
            name: "SS-Test".into(),
            kind: "ss".into(),
            server: "127.0.0.1".into(),
            port: server_addr.port(),
            cipher: Some("aes-128-gcm".into()),
            plugin: None,
            plugin_opts: None,
            password: Some("pw".into()),
            username: None,
            sni: None,
            fingerprint: None,
            skip_cert_verify: None,
            client_fingerprint: None,
            client_metadata: None,
            dialer_proxy: None,
            alpn: None,
            udp: Some(false),
            wanfuse_egress: None,
        };
        let ss_node = crate::shadowsocks_client::ShadowsocksNode::from_profile(&profile_node)
            .expect("valid profile node");
        let target = SocksTarget::from_host_port("104.29.136.159", 19321).unwrap();
        let (reply_tx, mut reply_rx) = mpsc::channel::<Vec<u8>>(16);
        let budget = Arc::new(UdpBudget::default());

        let sender = spawn_udp_session(
            target,
            UdpEgress::Shadowsocks {
                node: ss_node,
                node_addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                hop: None,
                tos: 0,
            },
            Some(b"voice-pkt-1".to_vec()),
            budget,
            move |reply| {
                let _ = reply_tx.try_send(reply);
            },
            || {},
        );

        let r1 = tokio::time::timeout(Duration::from_secs(3), reply_rx.recv())
            .await
            .expect("pkt 1 timeout")
            .expect("pkt 1 reply");
        assert_eq!(r1, b"voice-pkt-1");

        for i in 2..=5 {
            let payload = format!("voice-pkt-{i}").into_bytes();
            assert!(sender.try_send(payload.clone()));
            let reply = tokio::time::timeout(Duration::from_secs(3), reply_rx.recv())
                .await
                .expect("burst pkt timeout")
                .expect("burst pkt reply");
            assert_eq!(reply, payload);
        }

        drop(sender);
        server_task.await.unwrap();
    }
}
