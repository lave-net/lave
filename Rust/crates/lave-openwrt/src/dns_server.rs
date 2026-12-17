//! Built-in dual-transport (UDP + RFC 1035 TCP) zero-leak DNS server for `OpenWrt`.
//!
//! Solves the top DNS pain points of `OpenClash` / `HomeProxy` / `PassWall2`:
//! - Sub-5µs deterministic FNV-1a Fake-IP for proxied domains (survives daemon restarts with zero DB)
//! - Smart direct-domain & real-time app Fake-IP bypass (`WeChat`, Alipay, UU Remote, STUN, APNs, LAN)
//! - Instant empty `NOERROR` for `AAAA` (when IPv6 disabled or domain is Fake-IP) & `SVCB(64)`/`HTTPS(65)`
//!   so browsers/iOS/Android NEVER leak real `ipv4hint` or stall on IPv6 blackholes
//! - Registers real DNS answers into `TunnelRouter::associations` so transparent TPROXY/TUN flows
//!   retain exact domain attribution without reverse DNS!

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use lave_core::dns::DnsRequest;
use lave_runtime::{DnsPurpose, RuntimeError, TunnelRouter};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::config::Ipv6Mode;

mod health;
use health::{Health, Scope};

const FAKE_IP_TTL_SECS: u32 = 1;
const NXDOMAIN_NEG_TTL_SECS: u32 = 60;
const TCP_DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DNS_UDP_BYTES: usize = 4096;
const MAX_CONCURRENT_UPSTREAM_DNS: usize = 256;
const MAX_CONCURRENT_TCP_DNS: usize = 128;
const MAX_TCP_DNS_KEEPALIVE_QUERIES: usize = 32;

fn encode_ipv6_mode(mode: Ipv6Mode) -> u8 {
    match mode {
        Ipv6Mode::FilterAaaa => 0,
        Ipv6Mode::DualStack => 1,
        Ipv6Mode::Off => 2,
    }
}

fn decode_ipv6_mode(raw: u8) -> Ipv6Mode {
    match raw {
        1 => Ipv6Mode::DualStack,
        2 => Ipv6Mode::Off,
        _ => Ipv6Mode::FilterAaaa,
    }
}

/// Live DNS server counters exposed to `LuCI` & `WebUI` telemetry.
#[derive(Debug, Default)]
pub struct DnsCounters {
    pub queries: AtomicU64,
    pub fake_ip_hits: AtomicU64,
    pub real_replies: AtomicU64,
    pub aaaa_filtered: AtomicU64,
    pub https_filtered: AtomicU64,
    pub errors: AtomicU64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsCountersSnapshot {
    pub queries: u64,
    pub fake_ip_hits: u64,
    pub real_replies: u64,
    pub aaaa_filtered: u64,
    pub https_filtered: u64,
    pub errors: u64,
}

impl DnsCounters {
    pub fn snapshot(&self) -> DnsCountersSnapshot {
        DnsCountersSnapshot {
            queries: self.queries.load(Ordering::Relaxed),
            fake_ip_hits: self.fake_ip_hits.load(Ordering::Relaxed),
            real_replies: self.real_replies.load(Ordering::Relaxed),
            aaaa_filtered: self.aaaa_filtered.load(Ordering::Relaxed),
            https_filtered: self.https_filtered.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }
}

/// Per listener, shared by UDP, TCP and both address families. Retain only
/// aggregate counters, never the query or error string. The public counters
/// and the standalone wire-query helper keep their original API.
#[derive(Default)]
pub(crate) struct ListenerCounters {
    totals: Arc<DnsCounters>,
    pub(crate) health: Health,
    invalid_query: AtomicU64,
    timeout: AtomicU64,
    io: AtomicU64,
    tls: AtomicU64,
    protocol: AtomicU64,
    policy: AtomicU64,
    other: AtomicU64,
}

impl ListenerCounters {
    fn overloaded(&self, scope: Scope, qtype: u16) {
        self.totals.errors.fetch_add(1, Ordering::Relaxed);
        self.other.fetch_add(1, Ordering::Relaxed);
        self.health.failure(scope, qtype, true);
    }

    fn upstream_error(&self, error: &RuntimeError) {
        let counter = match error {
            RuntimeError::Timeout => &self.timeout,
            RuntimeError::Io(e) if e.kind() == std::io::ErrorKind::TimedOut => &self.timeout,
            RuntimeError::Io(_) => &self.io,
            RuntimeError::Tls(_) => &self.tls,
            RuntimeError::Protocol(_) => &self.protocol,
            RuntimeError::Rejected | RuntimeError::SilentDrop => &self.policy,
            RuntimeError::ResourcesNotResident => &self.other,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn error_breakdown(&self) -> serde_json::Value {
        serde_json::json!({
            "invalidQuery": self.invalid_query.load(Ordering::Relaxed),
            "upstreamTimeout": self.timeout.load(Ordering::Relaxed),
            "upstreamIo": self.io.load(Ordering::Relaxed),
            "upstreamTls": self.tls.load(Ordering::Relaxed),
            "upstreamProtocol": self.protocol.load(Ordering::Relaxed),
            "upstreamPolicy": self.policy.load(Ordering::Relaxed),
            "other": self.other.load(Ordering::Relaxed),
        })
    }
}

/// Running `OpenWrt` UDP + TCP DNS server backed by hot-swappable `ArcSwap<TunnelRouter>`.
pub struct RouterDnsServer {
    local_addr: SocketAddr,
    pub(crate) counters: Arc<ListenerCounters>,
    ipv6_mode: Arc<AtomicU8>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    _self_reg: lave_runtime::local_guard::ListenRegistration,
}

impl std::fmt::Debug for RouterDnsServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouterDnsServer")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

fn bind_v6only_udp(port: u16) -> std::io::Result<UdpSocket> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    sock.set_only_v6(true)?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    sock.bind(&addr.into())?;
    UdpSocket::from_std(sock.into())
}

fn bind_v6only_tcp(port: u16) -> std::io::Result<TcpListener> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    sock.set_only_v6(true)?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    sock.bind(&addr.into())?;
    sock.listen(128)?;
    TcpListener::from_std(sock.into())
}

fn spawn_dns_udp_loop(
    udp_sock: Arc<UdpSocket>,
    udp_router: Arc<ArcSwap<TunnelRouter>>,
    udp_counters: Arc<ListenerCounters>,
    udp_ipv6: Arc<AtomicU8>,
    udp_permits: Arc<Semaphore>,
    mut udp_stop: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_DNS_UDP_BYTES];
        loop {
            let recv = tokio::select! {
                biased;
                _ = udp_stop.changed() => break,
                res = udp_sock.recv_from(&mut buf) => res,
            };
            let Ok((n, peer)) = recv else {
                continue;
            };
            if n < 12 {
                continue;
            }
            let query_slice = &buf[..n];
            let router_guard = udp_router.load();
            let mode = decode_ipv6_mode(udp_ipv6.load(Ordering::Relaxed));
            match try_handle_dns_fast_path(
                &router_guard,
                query_slice,
                mode,
                &udp_counters.totals,
                Some(&udp_counters),
            ) {
                FastDnsOutcome::Replied(reply) => {
                    if udp_sock.try_send_to(&reply, peer).is_err() {
                        let _ = udp_sock.send_to(&reply, peer).await;
                    }
                }
                FastDnsOutcome::FakeIpReplied {
                    reply,
                    domain,
                    needs_geoip,
                } => {
                    if udp_sock.try_send_to(&reply, peer).is_err() {
                        let _ = udp_sock.send_to(&reply, peer).await;
                    }
                    if needs_geoip {
                        router_guard.on_needs_geoip_dns_query(&domain);
                    } else {
                        router_guard.on_proxy_dns_query(&domain);
                    }
                }
                FastDnsOutcome::Invalid => {}
                FastDnsOutcome::Pending(job) => {
                    let Ok(permit) = Arc::clone(&udp_permits).try_acquire_owned() else {
                        udp_counters.overloaded(job.scope, job.req.qtype);
                        let servfail = build_servfail(query_slice);
                        let _ = udp_sock.try_send_to(&servfail, peer);
                        continue;
                    };
                    let r = Arc::clone(&router_guard);
                    let c = Arc::clone(&udp_counters);
                    let sock = Arc::clone(&udp_sock);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let reply = job.resolve(&r, &c.totals, Some(&c)).await;
                        let _ = sock.send_to(&reply, peer).await;
                    });
                }
            }
        }
    })
}

fn spawn_dns_tcp_loop(
    tcp: TcpListener,
    tcp_router: Arc<ArcSwap<TunnelRouter>>,
    tcp_counters: Arc<ListenerCounters>,
    tcp_ipv6: Arc<AtomicU8>,
    tcp_permits: Arc<Semaphore>,
    mut tcp_stop: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = tcp_stop.changed() => break,
                res = tcp.accept() => res,
            };
            let Ok((stream, _)) = accepted else {
                // EMFILE and friends: back off instead of spinning a core.
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                continue;
            };
            let Ok(permit) = Arc::clone(&tcp_permits).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let r = Arc::clone(&tcp_router);
            let c = Arc::clone(&tcp_counters);
            let v6 = Arc::clone(&tcp_ipv6);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_tcp_dns_client(stream, r, v6, c).await;
            });
        }
    })
}

// The kernel allocates ephemeral ports independently for UDP and TCP. A free
// UDP port can already be in use by a TCP listener or a connection in TIME_WAIT.
async fn bind_dns_pair(addr: SocketAddr) -> std::io::Result<(UdpSocket, TcpListener)> {
    let mut retries = if addr.port() == 0 { 7 } else { 0 };
    loop {
        let udp = UdpSocket::bind(addr).await?;
        match TcpListener::bind(udp.local_addr()?).await {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(err) if retries > 0 && err.kind() == std::io::ErrorKind::AddrInUse => {
                retries -= 1;
            }
            Err(err) => return Err(err),
        }
    }
}

impl RouterDnsServer {
    #[allow(clippy::too_many_lines)]
    pub async fn start(
        listen_addr: SocketAddr,
        router: Arc<ArcSwap<TunnelRouter>>,
        ipv6_mode: Ipv6Mode,
    ) -> std::io::Result<Self> {
        let (udp, tcp) = bind_dns_pair(listen_addr).await?;
        let bound_addr = udp.local_addr()?;
        let udp = Arc::new(udp);
        let counters = Arc::new(ListenerCounters::default());
        let ipv6_atomic = Arc::new(AtomicU8::new(encode_ipv6_mode(ipv6_mode)));
        let upstream_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_UPSTREAM_DNS));
        let tcp_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_DNS));
        let (shutdown_tx, udp_stop) = watch::channel(false);

        let mut tasks = vec![
            spawn_dns_udp_loop(
                udp,
                Arc::clone(&router),
                Arc::clone(&counters),
                Arc::clone(&ipv6_atomic),
                Arc::clone(&upstream_permits),
                udp_stop,
            ),
            spawn_dns_tcp_loop(
                tcp,
                Arc::clone(&router),
                Arc::clone(&counters),
                Arc::clone(&ipv6_atomic),
                Arc::clone(&tcp_permits),
                shutdown_tx.subscribe(),
            ),
        ];

        // P0-4: When bound to wildcard IPv4 `0.0.0.0:<port>`, also bind companion `[::]:<port>`
        // (`IPV6_V6ONLY`) so `DnsMode::NftHijack` IPv6 `:53` redirection works seamlessly!
        if listen_addr.ip() == IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED) {
            if let Ok(udp6) = bind_v6only_udp(bound_addr.port()) {
                tasks.push(spawn_dns_udp_loop(
                    Arc::new(udp6),
                    Arc::clone(&router),
                    Arc::clone(&counters),
                    Arc::clone(&ipv6_atomic),
                    Arc::clone(&upstream_permits),
                    shutdown_tx.subscribe(),
                ));
            }
            if let Ok(tcp6) = bind_v6only_tcp(bound_addr.port()) {
                tasks.push(spawn_dns_tcp_loop(
                    tcp6,
                    Arc::clone(&router),
                    Arc::clone(&counters),
                    Arc::clone(&ipv6_atomic),
                    Arc::clone(&tcp_permits),
                    shutdown_tx.subscribe(),
                ));
            }
        }

        Ok(Self {
            local_addr: bound_addr,
            counters,
            ipv6_mode: ipv6_atomic,
            shutdown_tx,
            tasks,
            _self_reg: lave_runtime::local_guard::register_listen_socket(bound_addr),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn set_ipv6_mode(&self, mode: Ipv6Mode) {
        self.ipv6_mode
            .store(encode_ipv6_mode(mode), Ordering::Relaxed);
    }

    pub fn ipv6_mode_handle(&self) -> Arc<AtomicU8> {
        Arc::clone(&self.ipv6_mode)
    }

    pub fn counters(&self) -> DnsCountersSnapshot {
        self.counters.totals.snapshot()
    }

    pub fn counters_handle(&self) -> Arc<DnsCounters> {
        Arc::clone(&self.counters.totals)
    }

    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        for h in self.tasks.drain(..) {
            h.abort();
            let _ = h.await;
        }
    }
}

impl Drop for RouterDnsServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn handle_tcp_dns_client(
    mut stream: TcpStream,
    router: Arc<ArcSwap<TunnelRouter>>,
    ipv6_mode: Arc<AtomicU8>,
    counters: Arc<ListenerCounters>,
) -> std::io::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut query = Vec::with_capacity(512);
    // RFC 7766 TCP DNS keep-alive loop: reuse a single TCP connection across multiple queries.
    for _ in 0..MAX_TCP_DNS_KEEPALIVE_QUERIES {
        let mut len_buf = [0u8; 2];
        let Ok(Ok(_)) = timeout(TCP_DNS_TIMEOUT, stream.read_exact(&mut len_buf)).await else {
            break;
        };
        let msg_len = usize::from(u16::from_be_bytes(len_buf));
        if !(12..=MAX_DNS_UDP_BYTES).contains(&msg_len) {
            break;
        }
        query.resize(msg_len, 0);
        let Ok(Ok(_)) = timeout(TCP_DNS_TIMEOUT, stream.read_exact(&mut query)).await else {
            break;
        };
        let mode = decode_ipv6_mode(ipv6_mode.load(Ordering::Relaxed));
        if let Some(reply) = handle_query(
            &router.load(),
            &query,
            mode,
            &counters.totals,
            Some(&counters),
        )
        .await
        {
            let reply_len = u16::try_from(reply.len()).unwrap_or(u16::MAX);
            let mut frame = Vec::with_capacity(2 + reply.len());
            frame.extend_from_slice(&reply_len.to_be_bytes());
            frame.extend_from_slice(&reply);
            if !matches!(
                timeout(TCP_DNS_TIMEOUT, stream.write_all(&frame)).await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
    }
    Ok(())
}

enum FastDnsOutcome {
    Replied(Vec<u8>),
    FakeIpReplied {
        reply: Vec<u8>,
        domain: String,
        needs_geoip: bool,
    },
    Invalid,
    Pending(PendingDns),
}

// Route selection, including the encrypted domestic IPv6 exception, belongs
// to the network on which the dispatcher examined the request.
struct PendingDns {
    req: DnsRequest,
    scope: Scope,
    generation: u64,
}

/// Handle local policy and fresh real-IP hits on the recv loop without
/// spawning an upstream worker or taking a DNS concurrency permit.
fn try_handle_dns_fast_path(
    router: &TunnelRouter,
    query: &[u8],
    ipv6_mode: Ipv6Mode,
    counters: &DnsCounters,
    listener: Option<&ListenerCounters>,
) -> FastDnsOutcome {
    counters.queries.fetch_add(1, Ordering::Relaxed);
    let Ok(req) = DnsRequest::parse_wire(query) else {
        counters.errors.fetch_add(1, Ordering::Relaxed);
        if let Some(stats) = listener {
            stats.invalid_query.fetch_add(1, Ordering::Relaxed);
        }
        return FastDnsOutcome::Invalid;
    };

    // 0. RFC 2308 / RFC 9462 NXDOMAIN (RCODE=3 + 60s Authority SOA negative-cache TTL) for
    //    port-agnostic domain-wide WRL or profile `reject` rules (e.g. Apple iCloud Private Relay
    //    canary `mask.icloud.com`, Mozilla `use-application-dns.net`, and ad/tracking SDK domains
    //    such as `getui.net`/`gepush.com`). Applies to all qtypes (A, AAAA, SVCB, HTTPS) so
    //    rejected domains never receive Fake-IPs or trigger tight TCP RST / DNS retry storms.
    if router.should_nxdomain_dns(&req.name) {
        router.record_fast_dns_reply();
        return FastDnsOutcome::Replied(req.build_nxdomain_with_soa(NXDOMAIN_NEG_TTL_SECS));
    }

    let fake_for_domain = router.should_fake_ip(&req.name, 1);

    // 1. Sub-5µs synchronous A fast path:
    //    - WP4 `tide_cn_real_ip`: if verified CN via encrypted domestic DoT AND proven
    //      `GEOIP -> DIRECT` (epoch-scoped DirectPromotionCache), return real CN IPv4s (TTL ≤ 60s)
    //      so OpenWrt's `@cn_ipv4` nftables set bypasses TPROXY directly.
    //    - Otherwise allocate Fake-IP (respecting WP5 static QUIC-reject /17 zone).
    if req.qtype == 1 && fake_for_domain {
        if let Some((ips, ttl)) = router.try_cn_real_ip_reply(&req.name) {
            router.record_fast_dns_reply();
            counters.real_replies.fetch_add(1, Ordering::Relaxed);
            return FastDnsOutcome::Replied(
                req.build_address_response(ips.into_iter().map(IpAddr::V4), ttl),
            );
        }
        let ip = router.allocate_fake_ip(&req.name);
        router.record_fast_dns_reply();
        counters.fake_ip_hits.fetch_add(1, Ordering::Relaxed);
        let octets = ip.octets();
        let reply = req.build_response(&[(&octets[..], FAKE_IP_TTL_SECS)], 0);
        let needs_geoip = router.tide_geoip_accel() && router.dns_needs_geoip(&req.name);
        return FastDnsOutcome::FakeIpReplied {
            reply,
            domain: req.name,
            needs_geoip,
        };
    }

    let generation = router.associations.generation();
    let cn_real_ip_domain = fake_for_domain && router.is_cn_real_ip_domain(&req.name);
    let direct_real_ip = !fake_for_domain && router.should_use_direct_virtual_dns(&req.name);

    // 2. AAAA (28):
    //    - For WP4 CN real-IP domains under DualStack: resolve AAAA via encrypted domestic DoT.
    //    - Otherwise return instant empty NOERROR when IPv6 is disabled/filtered, Fake-IP applies,
    //      or the active WAN epoch has latched IPv6 route-unreachable (`ENETUNREACH`).
    if req.qtype == 28 {
        if cn_real_ip_domain && ipv6_mode == Ipv6Mode::DualStack {
            if router.is_ipv6_unreachable_for_network() {
                router.record_fast_dns_reply();
                counters.aaaa_filtered.fetch_add(1, Ordering::Relaxed);
                return FastDnsOutcome::Replied(req.build_response(&[], 0));
            }
            return FastDnsOutcome::Pending(PendingDns {
                req,
                scope: Scope::DomesticV6,
                generation,
            });
        }
        if ipv6_mode != Ipv6Mode::DualStack
            || fake_for_domain
            || router.is_ipv6_unreachable_for_network()
        {
            router.record_fast_dns_reply();
            counters.aaaa_filtered.fetch_add(1, Ordering::Relaxed);
            return FastDnsOutcome::Replied(req.build_response(&[], 0));
        }
    }

    // 3. Instant empty NOERROR for SVCB(64) / HTTPS(65) on Fake-IP, WP4 CN real-IP, and explicit
    //    DIRECT real-IP domains (browsers/iOS issue HTTPS(65) alongside A; uncached upstream
    //    lookups stall connection setup or return overseas CDN hints).
    if matches!(req.qtype, 64 | 65) && (fake_for_domain || cn_real_ip_domain || direct_real_ip) {
        router.record_fast_dns_reply();
        counters.https_filtered.fetch_add(1, Ordering::Relaxed);
        return FastDnsOutcome::Replied(req.build_response(&[], 0));
    }

    let purpose = if direct_real_ip {
        DnsPurpose::Direct
    } else {
        DnsPurpose::Routing
    };
    if let Some(reply) = router.dns.try_cached_reply(&req, purpose)
        && record_real_reply(router, &req, &reply, counters, generation)
    {
        router.record_fast_dns_reply();
        return FastDnsOutcome::Replied(reply);
    }
    FastDnsOutcome::Pending(PendingDns {
        req,
        scope: Scope::from(purpose),
        generation,
    })
}

fn record_real_reply(
    router: &TunnelRouter,
    req: &DnsRequest,
    reply: &[u8],
    counters: &DnsCounters,
    generation: u64,
) -> bool {
    if generation != router.associations.generation() {
        return false;
    }
    if let Ok(Some(assoc)) = req.extract_response_associations(reply)
        && !router
            .associations
            .admit_for_generation(&assoc, &req.name, generation)
    {
        return false;
    }
    counters.real_replies.fetch_add(1, Ordering::Relaxed);
    true
}

impl PendingDns {
    async fn resolve(
        &self,
        router: &TunnelRouter,
        counters: &DnsCounters,
        listener: Option<&ListenerCounters>,
    ) -> Vec<u8> {
        let current = || router.associations.generation() == self.generation;
        let canceled = || {
            // A handoff is visible to this client but is not a resolver outage.
            counters.errors.fetch_add(1, Ordering::Relaxed);
            if let Some(stats) = listener {
                stats.other.fetch_add(1, Ordering::Relaxed);
            }
            self.req.servfail()
        };
        if !current() {
            return canceled();
        }
        let purpose = match self.scope {
            Scope::DomesticV6 => {
                let reply = router.domestic_aaaa_reply(&self.req, self.generation).await;
                if !current() {
                    return canceled();
                }
                if let Ok(reply) = reply {
                    if let Some(stats) = listener {
                        stats.health.success(Scope::DomesticV6);
                    }
                    counters.real_replies.fetch_add(1, Ordering::Relaxed);
                    return reply;
                }
                // Preserve the optional IPv4 fallback for current-network failures.
                if let Some(stats) = listener {
                    stats.health.filtered_v6();
                }
                counters.aaaa_filtered.fetch_add(1, Ordering::Relaxed);
                return self.req.build_response(&[], 0);
            }
            Scope::Direct => DnsPurpose::Direct,
            Scope::Routing => DnsPurpose::Routing,
        };
        let result = router
            .dns
            .reply_request_with_source(&self.req, purpose)
            .await;
        match result {
            Ok((reply, source)) => {
                if !record_real_reply(router, &self.req, &reply, counters, self.generation) {
                    return canceled();
                }
                if let Some(stats) = listener
                    && source == lave_runtime::DnsReplySource::Upstream
                {
                    stats.health.success(self.scope);
                }
                reply
            }
            Err(_) if !current() => canceled(),
            Err(error) => {
                counters.errors.fetch_add(1, Ordering::Relaxed);
                if let Some(stats) = listener {
                    stats.upstream_error(&error);
                    stats.health.failure(self.scope, self.req.qtype, false);
                }
                build_servfail(&self.req.raw)
            }
        }
    }
}

/// Processes a single RFC 1035 wire DNS query through Lave's Fake-IP fast path and `RuntimeDns`.
pub async fn handle_dns_wire_query(
    router: &Arc<TunnelRouter>,
    query: &[u8],
    ipv6_mode: Ipv6Mode,
    counters: &DnsCounters,
) -> Option<Vec<u8>> {
    handle_query(router, query, ipv6_mode, counters, None).await
}

async fn handle_query(
    router: &Arc<TunnelRouter>,
    query: &[u8],
    ipv6_mode: Ipv6Mode,
    counters: &DnsCounters,
    listener: Option<&ListenerCounters>,
) -> Option<Vec<u8>> {
    match try_handle_dns_fast_path(router, query, ipv6_mode, counters, listener) {
        FastDnsOutcome::Replied(reply) => Some(reply),
        FastDnsOutcome::FakeIpReplied {
            reply,
            domain,
            needs_geoip,
        } => {
            if needs_geoip {
                router.on_needs_geoip_dns_query(&domain);
            } else {
                router.on_proxy_dns_query(&domain);
            }
            Some(reply)
        }
        FastDnsOutcome::Invalid => None,
        FastDnsOutcome::Pending(job) => Some(job.resolve(router, counters, listener).await),
    }
}

fn build_servfail(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let trunc_len = DnsRequest::parse_wire(query).map_or(12, |req| req.question_end);
    let mut out = query[..trunc_len.min(query.len())].to_vec();
    // Set QR=1, keep OPCODE/RD, set RA=1 and RCODE=2 (SERVFAIL)
    out[2] = (query[2] & 0x79) | 0x80;
    out[3] = 0x82;
    if trunc_len == 12 {
        // Unparseable question section: zero QDCOUNT as well so wire format stays valid.
        out[4] = 0;
        out[5] = 0;
    }
    out[6] = 0;
    out[7] = 0;
    out[8] = 0;
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_errors_keep_only_counts_and_stay_local_to_the_listener() {
        let stats = ListenerCounters::default();
        for error in [
            RuntimeError::Timeout,
            RuntimeError::Io(std::io::ErrorKind::TimedOut.into()),
            RuntimeError::Io(std::io::ErrorKind::ConnectionRefused.into()),
            RuntimeError::Tls("fixture.example".into()),
            RuntimeError::Protocol("fixture.example".into()),
            RuntimeError::Rejected,
            RuntimeError::SilentDrop,
            RuntimeError::ResourcesNotResident,
        ] {
            stats.upstream_error(&error);
        }
        assert_eq!(
            stats.error_breakdown(),
            serde_json::json!({
                "invalidQuery":0, "upstreamTimeout":2, "upstreamIo":1, "upstreamTls":1,
                "upstreamProtocol":1, "upstreamPolicy":2, "other":1
            })
        );
        let other = ListenerCounters::default().error_breakdown();
        assert!(other.as_object().unwrap().values().all(|n| n == 0));
    }

    #[tokio::test]
    async fn invalid_dns_question_is_reported_once_in_context_and_legacy_total() {
        let daemon = crate::LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
            .await
            .unwrap();
        let server = daemon.dns_server.as_ref().unwrap();
        let router = daemon.ctx.router.load_full();
        let totals = server.counters_handle();
        let reply = handle_query(
            &router,
            &[0; 12],
            Ipv6Mode::DualStack,
            &totals,
            Some(&server.counters),
        )
        .await;
        assert!(reply.is_none());
        let digest = crate::ai::build_context_digest(&daemon.ctx);
        let dns = &digest["subsystems"]["dns"];
        assert_eq!(dns["errorBreakdown"]["invalidQuery"], 1);
        assert_eq!(dns["errorBreakdown"]["upstreamTimeout"], 0);
        assert_eq!(
            dns["encryptedReplyErrors"],
            serde_json::json!({
                "servfail": 0, "refused": 0, "otherRcode": 0, "invalidReply": 0, "httpStatus": 0
            })
        );
        assert_eq!(dns["errors"], 1);
        assert_eq!(server.counters().errors, 1);
        // A malformed client packet is counted but says nothing about the resolver.
        assert!(!digest["anomalies"].as_array().unwrap().iter().any(|v| {
            v.as_str()
                .is_some_and(|text| text.starts_with("dns_errors:"))
        }));
        daemon.stop().await;
    }

    #[tokio::test]
    async fn queued_dns_work_keeps_the_generation_used_to_classify_it() {
        use lave_core::profile::CompiledRoutingProfile;
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("udp://{}", peer.local_addr().unwrap());
        let profile = serde_json::json!({
            "version":1, "sourceSHA256":"0000", "nodes":[], "groups":[],
            "rules":[{"target":"DIRECT","atoms":[]}], "providers":{}, "geo":{},
            "settings":{"dns":{"enable":true, "ipv6":true, "enhanced-mode":"redir-host",
                "nameserver":[uri], "direct-nameserver":[uri], "default-nameserver":[uri]}}
        });
        let profile =
            CompiledRoutingProfile::from_json_bytes(&serde_json::to_vec(&profile).unwrap())
                .unwrap();
        let router = TunnelRouter::new(
            Arc::new(profile),
            lave_runtime::TunnelRouterOptions::default(),
        )
        .unwrap();
        let counters = ListenerCounters::default();
        let q = DnsRequest::build_query("queued.example", 1, 41).unwrap();
        let job = try_handle_dns_fast_path(
            &router,
            &q.raw,
            Ipv6Mode::DualStack,
            &counters.totals,
            Some(&counters),
        );
        let FastDnsOutcome::Pending(job) = job else {
            panic!("expected a queued lookup")
        };
        router.on_network_change();
        let reply = job.resolve(&router, &counters.totals, Some(&counters));
        let mut buf = [0; 512];
        let result = tokio::select! {
            biased;
            v = reply => v,
            Ok(_) = peer.recv_from(&mut buf) => panic!("stale job started a lookup on the new network"),
        };
        assert_eq!(result, q.servfail());
        assert_eq!(counters.health.snapshot()["active"], false);
        assert_eq!(counters.error_breakdown()["upstreamTimeout"], 0);
        assert_eq!(counters.error_breakdown()["other"], 1);
        assert_eq!(counters.totals.snapshot().real_replies, 0);
        assert_eq!(counters.totals.snapshot().errors, 1);

        // Also cover a worker that was already waiting on the old resolver.
        let FastDnsOutcome::Pending(in_flight) = try_handle_dns_fast_path(
            &router,
            &q.raw,
            Ipv6Mode::DualStack,
            &counters.totals,
            Some(&counters),
        ) else {
            panic!("expected a fresh request")
        };
        let (result, ()) = tokio::join!(
            in_flight.resolve(&router, &counters.totals, Some(&counters)),
            async {
                let (n, addr) = timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                let old = DnsRequest::parse_wire(&buf[..n]).unwrap();
                router.on_network_change();
                peer.send_to(&old.build_response(&[(&[192, 0, 2, 19], 60)], 0), addr)
                    .await
                    .unwrap();
            }
        );
        assert_eq!(result, q.servfail());
        assert_eq!(counters.totals.snapshot().real_replies, 0);
        assert_eq!(counters.totals.snapshot().errors, 2);
        assert_eq!(counters.error_breakdown()["other"], 2);
        assert_eq!(counters.health.snapshot()["active"], false);
        assert_eq!(
            router.associations.lookup([192, 0, 2, 19].into()),
            lave_core::packet::DnsAssociationMatch::Unknown
        );
    }

    #[tokio::test]
    async fn queued_dns_domestic_aaaa_cannot_outlive_its_geoip_promotion() {
        use lave_core::profile::CompiledRoutingProfile;
        use lave_runtime::{DomainGeoClass, GeoClassRecord, TunnelRouterOptions};
        let profile = serde_json::json!({
            "version":1, "sourceSHA256":"0000",
            "nodes":[{"name":"local","type":"socks5","server":"127.0.0.1","port":1}],
            "groups":[], "providers":{}, "geo":{"GEOIP:CN":["114.114.0.0/16"]},
            "rules":[{"target":"DIRECT","atoms":[{"kind":"GEOIP","value":"CN","noResolve":false}]},
                     {"target":"local","atoms":[]}],
            "settings":{"dns":{"enable":true,"ipv6":true,"enhanced-mode":"fake-ip",
                "nameserver":["udp://127.0.0.1:1"], "default-nameserver":["udp://127.0.0.1:1"]}}
        });
        let profile =
            CompiledRoutingProfile::from_json_bytes(&serde_json::to_vec(&profile).unwrap())
                .unwrap();
        let router = TunnelRouter::new(
            Arc::new(profile),
            TunnelRouterOptions {
                mode: "rules".into(),
                tide_geoip_accel: true,
                tide_cn_real_ip: true,
                ..Default::default()
            },
        )
        .unwrap();
        let q = DnsRequest::build_query("promoted.example", 28, 42).unwrap();
        let ip = std::net::Ipv4Addr::new(114, 114, 114, 114);
        router.geo_classifier.store(
            &q.name,
            GeoClassRecord {
                class: DomainGeoClass::Cn,
                ipv4s: vec![ip],
                primary_ip: Some(IpAddr::V4(ip)),
                from_encrypted_upstream: true,
                ttl_secs: 60,
                expires_at: std::time::Instant::now() + Duration::from_secs(60),
                last_used: 0,
            },
            router.geo_classifier.generation(),
        );
        router
            .direct_promotion
            .promote(&q.name, router.config_epoch());
        assert!(router.is_cn_real_ip_domain(&q.name));
        let counters = ListenerCounters::default();
        let classify = || {
            try_handle_dns_fast_path(
                &router,
                &q.raw,
                Ipv6Mode::DualStack,
                &counters.totals,
                Some(&counters),
            )
        };
        let FastDnsOutcome::Pending(job) = classify() else {
            panic!("expected a queued domestic AAAA")
        };
        assert!(matches!(job.scope, Scope::DomesticV6));
        assert_eq!(job.generation, router.associations.generation());
        router.on_network_change();
        assert!(!router.is_cn_real_ip_domain(&q.name));
        assert_ne!(job.generation, router.associations.generation());
        let reply = job
            .resolve(&router, &counters.totals, Some(&counters))
            .await;
        assert_eq!(reply, q.servfail());
        assert_eq!(counters.totals.snapshot().real_replies, 0);
        assert_eq!(counters.totals.snapshot().errors, 1);
        assert_eq!(counters.totals.snapshot().aaaa_filtered, 0);
        assert_eq!(counters.health.snapshot()["domesticAaaaFallbacks"], 0);
        assert_eq!(counters.health.snapshot()["active"], false);
        // A fresh retry must apply current policy, not the previous promotion.
        let FastDnsOutcome::Replied(new_reply) = classify() else {
            panic!("fresh AAAA should be filtered")
        };
        assert_eq!(new_reply, q.build_response(&[], 0));
        assert_eq!(counters.totals.snapshot().aaaa_filtered, 1);
    }

    #[tokio::test]
    async fn cached_real_reply_needs_no_upstream_permit() {
        use lave_core::{packet::DnsAssociationMatch, profile::CompiledRoutingProfile};
        let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("udp://{}", resolver.local_addr().unwrap());
        let profile = serde_json::json!({
            "version":1, "sourceSHA256":"0000", "nodes":[], "groups":[],
            "rules":[{"target":"DIRECT","atoms":[]}], "providers":{}, "geo":{},
            "settings":{"dns":{"enable":true, "ipv6":true, "enhanced-mode":"redir-host",
                "nameserver":[uri], "direct-nameserver":[uri], "default-nameserver":[uri]}}
        });
        let profile =
            CompiledRoutingProfile::from_json_bytes(profile.to_string().as_bytes()).unwrap();
        let router = Arc::new(
            TunnelRouter::new(
                Arc::new(profile),
                lave_runtime::TunnelRouterOptions::default(),
            )
            .unwrap(),
        );
        let req = DnsRequest::build_query("inline.example", 1, 42).unwrap();
        let counters = Arc::new(ListenerCounters::default());
        let mode = Ipv6Mode::DualStack;
        let (warm, ()) = tokio::join!(
            handle_dns_wire_query(&router, &req.raw, mode, &counters.totals),
            async {
                let mut buf = [0; 512];
                let (n, origin) = timeout(Duration::from_secs(2), resolver.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                let q = DnsRequest::parse_wire(&buf[..n]).unwrap();
                let reply = q.build_response(&[(&[192, 0, 2, 1], 120)], 0);
                resolver.send_to(&reply, origin).await.unwrap();
            }
        );
        let ip = req.parse_address_answer(&warm.unwrap()).unwrap().addresses[0];
        router.associations.clear();
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server.local_addr().unwrap()).await.unwrap();
        let (stop, rx) = watch::channel(false);
        let permits = Arc::new(Semaphore::new(0));
        let task = spawn_dns_udp_loop(
            Arc::new(server),
            Arc::new(ArcSwap::from(router.clone())),
            counters.clone(),
            Arc::new(AtomicU8::new(encode_ipv6_mode(mode))),
            Arc::clone(&permits),
            rx,
        );
        let mut buf = [0; 512];
        for (name, cached) in [("miss.example", false), ("inline.example", true)] {
            let retry = DnsRequest::build_query(name, 1, 45).unwrap();
            client.send(&retry.raw).await.unwrap();
            let n = timeout(Duration::from_secs(2), client.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            if cached {
                assert_eq!(
                    retry.parse_address_answer(&buf[..n]).unwrap().addresses,
                    [ip]
                );
            } else {
                assert_eq!(buf[3] & 15, 2);
            }
        }
        assert_eq!(
            router.associations.lookup(ip),
            DnsAssociationMatch::Unique(req.name.clone())
        );
        assert_eq!(counters.totals.snapshot().real_replies, 2);
        // The miss got a real SERVFAIL. The subsequent cache hit must not
        // conceal the exhausted permit or mark that path recovered.
        assert_eq!(counters.totals.snapshot().errors, 1);
        assert_eq!(counters.health.snapshot()["overloaded"], 1);
        assert_eq!(counters.health.snapshot()["active"], true);
        assert_eq!(
            counters.health.snapshot()["routing"]["successesSinceFailure"],
            0
        );
        assert_eq!(
            counters.health.snapshot()["direct"]["successesSinceFailure"],
            0
        );
        assert_eq!(router.counters_snapshot().fast_dns_replies, 1);
        let old = router.associations.generation();
        router.on_network_change();
        let late = req.build_response(&[(&[192, 0, 2, 1], 120)], 0);
        assert!(!record_real_reply(
            &router,
            &req,
            &late,
            &counters.totals,
            old
        ));
        assert_eq!(router.associations.lookup(ip), DnsAssociationMatch::Unknown);
        assert_eq!(counters.totals.snapshot().real_replies, 2);
        permits.add_permits(1);
        verify_recovery(&client, &resolver, &counters).await;
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    async fn verify_recovery(
        client: &UdpSocket,
        resolver: &UdpSocket,
        counters: &ListenerCounters,
    ) {
        let mut buf = [0; 512];
        let miss = DnsRequest::build_query("miss.example", 1, 46).unwrap();
        client.send(&miss.raw).await.unwrap();
        timeout(Duration::from_secs(2), async {
            let (len, origin) = resolver.recv_from(&mut buf).await.unwrap();
            let query = DnsRequest::parse_wire(&buf[..len]).unwrap();
            assert_eq!(query.name, miss.name);
            let reply = query.build_response(&[(&[192, 0, 2, 2], 60)], 0);
            resolver.send_to(&reply, origin).await.unwrap();
            let n = client.recv(&mut buf).await.unwrap();
            assert_eq!(
                miss.parse_address_answer(&buf[..n])
                    .unwrap()
                    .addresses
                    .len(),
                1
            );
        })
        .await
        .unwrap();
        let health = counters.health.snapshot();
        let affected = if health["routing"]["failures"] == 1 {
            "routing"
        } else {
            "direct"
        };
        assert_eq!(health[affected]["successesSinceFailure"], 1);
        assert_eq!(health["active"], true);
        assert_eq!(counters.totals.snapshot().errors, 1);
    }

    #[tokio::test]
    async fn dns_listeners_share_a_port_and_never_move_a_fixed_listener() {
        let any = "127.0.0.1:0".parse().unwrap();
        let (udp, tcp) = bind_dns_pair(any).await.unwrap();
        let fixed = tcp.local_addr().unwrap();
        assert_eq!(udp.local_addr().unwrap(), fixed);
        assert_ne!(fixed.port(), 0);
        drop(udp);
        assert_eq!(
            bind_dns_pair(fixed).await.unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse
        );
        let (udp2, tcp2) = bind_dns_pair(any).await.unwrap();
        assert_eq!(udp2.local_addr().unwrap(), tcp2.local_addr().unwrap());
        assert_ne!(tcp2.local_addr().unwrap(), fixed);
    }
}
