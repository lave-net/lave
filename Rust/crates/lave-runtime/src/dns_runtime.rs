//! Full asynchronous DNS engine matching `RuntimeDNS.swift` & `DNSTransport.swift`:
//! `system`, `udp://` (with 240 ms race / TC fallback to TCP DNS), `https://` (`DoH` over
//! `rustls` + `aws-lc-rs`, POST with 405/415 GET fallback), `nameserver-policy`,
//! `hosts` + `/etc/hosts`, `fake-ip-filter`, singleflight coalescing, and bounded LRU cache.

use lave_core::recency::{Equivalent, RecencyMap};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::future::Future as _;
use std::hash::BuildHasher as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use lave_core::dns::{DnsAnswer, DnsRequest, DnsWireError};
use lave_core::domain::Domain;
use lave_core::profile::ProfileDnsSettings;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot, watch};
use tokio::task::AbortHandle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::RuntimeError;
use crate::anytls_client::parse_https_url;
use crate::tls::{build_dot_tls_connector, build_platform_tls_connector};

const DNS_IO_TIMEOUT: Duration = Duration::from_millis(2500);
// One cold connect and one exchange, shared across retries and permit waits.
const DOH_TOTAL_TIMEOUT: Duration = Duration::from_secs(5);
const RESOLVER_CONNECT_STAGGER: Duration = Duration::from_millis(120);
const DOH_POOLED_IO_TIMEOUT: Duration = Duration::from_millis(1200);
mod direct;
mod dot_repair;
mod peers;
mod proxy_host;
mod recovery;
use recovery::{ExchangeError, ExchangeResult, Recovery, RetryTarget, RetryTiming};
const DNS_RCODE_SERVFAIL: u8 = 2;
const DNS_RCODE_REFUSED: u8 = 5;
// Keep UDP-only on healthy links. On silent UDP start TCP to the same
// resolver before the former 800 ms fallback point.
const PLAIN_TCP_RACE_DELAY: Duration = Duration::from_millis(240);
// Only resolver-host bootstrap may involve the second DHCP/PPPoE server.
// Leave time for both transports on the first WAN before trying the other.
const WAN_BOOTSTRAP_HEDGE_DELAY: Duration = Duration::from_millis(800);
const NEGATIVE_GRACE_A: Duration = Duration::from_millis(150);
const NEGATIVE_GRACE_AAAA: Duration = Duration::from_millis(40);
const NEGATIVE_AAAA_TTL_SECS: u32 = 30;
const RESOLVE_V6_AFTER_V4_DELAY: Duration = Duration::from_millis(25);
const RESOLVE_V4_AFTER_V6_DELAY: Duration = Duration::from_millis(50);
const CACHE_SHARDS: usize = 16;
const MAX_CACHE_ENTRIES: usize = 4096;
const MAX_CACHED_ADDRESSES: usize = 16_384;
const MAX_CACHE_TTL_SECS: u32 = 86_400;
const STALE_GRACE_TTL: Duration = Duration::from_secs(120);
const MAX_DOT_LANE_AGE: Duration = Duration::from_secs(180);
/// Overall deadline across all upstream IPs / lock waits for a single `DoT` query call.
const DOT_TOTAL_TIMEOUT: Duration = Duration::from_millis(3500);
/// Hedged failover delay before querying backup domestic `DoT` (`1.12.12.12`) if primary stalls.
const DOMESTIC_DOT_HEDGE_DELAY: Duration = Duration::from_millis(120);
/// Total deadline for an encrypted domestic `DoT` classification query (detached task may write
/// late cache entries up to this ceiling while connect-time waiters cap at `≤ 80 ms`).
const DOMESTIC_DOT_TOTAL_TIMEOUT: Duration = Duration::from_millis(2500);
/// Consecutive per-query timeouts with zero replies before declaring a multiplexed `DoT` lane dead.
const DOT_MAX_CONSECUTIVE_TIMEOUTS: u32 = 2;
const MAX_DOH_POOL_ENTRIES: usize = 32;
const MAX_DOT_POOL_ENTRIES: usize = 32;
const MAX_CONCURRENT_DOH: usize = 12;
const MAX_CONCURRENT_SYSTEM_FALLBACK: usize = 8;

/// Cache hits, the leader and all singleflight waiters share immutable address
/// storage. Only APIs returning an owned list materialize a Vec. The wire TTL
/// is specific to the time of this lookup, never written into the shared data.
#[derive(Debug)]
struct AddressReply {
    data: Arc<DnsAnswer>,
    ttl: u32,
}

impl AddressReply {
    fn fresh(data: Arc<DnsAnswer>) -> Self {
        Self {
            ttl: data.ttl,
            data,
        }
    }

    fn into_ips(self) -> Vec<IpAddr> {
        Arc::unwrap_or_clone(self.data).addresses
    }

    fn first(&self) -> Option<IpAddr> {
        self.data.addresses.first().copied()
    }

    // A cached pair is shared with the cache and potentially other waiters.
    // Copy directly into the caller's final list, preserving family order.
    fn with_ipv6(&self, v6: &Self) -> Vec<IpAddr> {
        let four = &self.data.addresses;
        let six = &v6.data.addresses;
        let mut ips = Vec::with_capacity(four.len() + six.len());
        ips.extend_from_slice(four);
        ips.extend_from_slice(six);
        ips
    }

    fn wire(&self, req: &DnsRequest) -> Vec<u8> {
        if self.data.addresses.is_empty() {
            // NODATA or NXDOMAIN: no second lookup.
            req.build_response(&[], self.data.rcode)
        } else {
            req.build_address_response(self.data.addresses.iter().copied(), self.ttl.max(1))
        }
    }
}

type AnswerResult = Result<AddressReply, RuntimeError>;
type FamilyAnswers<'a> = (Vec<IpAddr>, Option<PendingIpv6<'a>>);
// Only failed families may enter node recovery. The family set is also
// part of the flight key so an emergency answer cannot fill a NODATA slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum AddressFamilies {
    V4,
    V6,
    Both,
}

type FamilyResult<'a> = Result<FamilyAnswers<'a>, AddressFamilies>;

/// A fresh local hit needs neither a boxed future nor a copy of the lookup
/// key. Only waiters on actual I/O need an async state machine.
enum PendingAnswer<'a> {
    Ready(std::future::Ready<AnswerResult>),
    Waiting(Pin<Box<dyn Future<Output = AnswerResult> + Send + 'a>>),
}

impl PendingAnswer<'_> {
    fn ready(result: AnswerResult) -> Self {
        Self::Ready(std::future::ready(result))
    }
}

impl Future for PendingAnswer<'_> {
    type Output = AnswerResult;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.get_mut() {
            Self::Ready(value) => Pin::new(value).poll(cx),
            Self::Waiting(fut) => fut.as_mut().poll(cx),
        }
    }
}

/// The A answer already permits TCP to start. Only the optional AAAA tail is
/// outstanding, with the same collection budget as a non-streaming lookup.
pub(crate) struct PendingIpv6<'a> {
    answer: PendingAnswer<'a>,
    deadline: tokio::time::Instant,
    generation: &'a AtomicU64,
    started: u64,
}

impl PendingIpv6<'_> {
    pub(crate) async fn collect(self) -> Vec<IpAddr> {
        if self.generation.load(Ordering::Acquire) != self.started {
            return Vec::new();
        }
        match tokio::time::timeout_at(self.deadline, self.answer).await {
            Ok(Ok(ans)) if self.generation.load(Ordering::Acquire) == self.started => {
                ans.into_ips()
            }
            _ => Vec::new(),
        }
    }
}

/// Purpose selector determining which nameserver group resolves a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsPurpose {
    Routing,
    Direct,
    ProxyServer,
}

/// Distinguish a real resolver response from a local answer (including stale
/// cache, hosts and filters). A shared in-flight lookup is still upstream I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsReplySource {
    Local,
    Upstream,
}

/// Non-secret summary of the active DNS resolver configuration for diagnostics.
#[derive(Debug, Clone, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsConfigSnapshot {
    pub ipv6: bool,
    pub map_a_fake_ip: bool,
    pub follow_direct_policy: bool,
    pub normal: Vec<String>,
    pub direct: Vec<String>,
    pub bootstrap: Vec<String>,
    pub domestic_dot: Vec<String>,
    pub policy_count: usize,
    pub fake_ip_filter_count: usize,
    pub fake_ip_range: Option<String>,
}

// Count encrypted responses, not logical client requests. A second resolver
// can still succeed after the first returns an error. Never retain the query.
#[derive(Debug, Default)]
struct EncryptedReplyErrors {
    servfail: AtomicU64,
    refused: AtomicU64,
    other_rcode: AtomicU64,
    invalid: AtomicU64,
    http_status: AtomicU64,
}

impl EncryptedReplyErrors {
    fn validate(&self, req: &DnsRequest, wire: &[u8]) -> Result<(), DnsWireError> {
        req.validate_response(wire).inspect_err(|error| {
            // Upstream is reported only after validating the complete question.
            let counter = if *error == DnsWireError::Upstream {
                match wire[3] & 0x0f {
                    DNS_RCODE_SERVFAIL => &self.servfail,
                    DNS_RCODE_REFUSED => &self.refused,
                    _ => &self.other_rcode,
                }
            } else {
                &self.invalid
            };
            counter.fetch_add(1, Ordering::Relaxed);
        })
    }
}

impl DnsResolver {
    fn summary_label(&self) -> String {
        match self {
            Self::System => "system".to_owned(),
            Self::Udp(ip, port) => format!("udp://{ip}:{port}"),
            Self::Tls {
                connect_ip: Some(ip),
                sni,
                port,
            } => format!("tls://{ip}:{port}#{sni}"),
            Self::Tls {
                connect_ip: None,
                sni,
                port,
            } => format!("tls://{sni}:{port}"),
            Self::Https { host, port, .. } => format!("https://{host}:{port}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DnsResolver {
    System,
    Udp(IpAddr, u16),
    /// DNS-over-TLS (`tls://` / `dot://`), separating optional literal `connect_ip` from TLS `sni`
    /// so IP-pinned domestic `DoT` upstreams (`223.5.5.5` + `dns.alidns.com`, `1.12.12.12` + `dot.pub`)
    /// need ZERO plaintext bootstrap DNS while still passing strict hostname certificate verification.
    Tls {
        connect_ip: Option<IpAddr>,
        sni: String,
        port: u16,
    },
    Https {
        host: String,
        port: u16,
        path: String,
    },
}

fn default_domestic_dot_resolvers() -> Vec<DnsResolver> {
    vec![
        // Primary: AliDNS DoT (WP1 empirical: TLS 1.3, 2.0 ms p50, rock-solid persistent mux lane).
        DnsResolver::Tls {
            connect_ip: Some(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))),
            sni: "dns.alidns.com".to_owned(),
            port: 853,
        },
        // Backup: DNSPod DoT (WP1 empirical: 13.1 ms p50, auto-reconnect on server EOF).
        DnsResolver::Tls {
            connect_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 12, 12, 12))),
            sni: "dot.pub".to_owned(),
            port: 853,
        },
    ]
}

fn parse_host_port_default(rest: &str, default_port: u16) -> Result<(String, u16), RuntimeError> {
    let authority = rest.split('/').next().unwrap_or(rest).trim();
    if authority.is_empty() {
        return Err(RuntimeError::Protocol("empty dns resolver host".into()));
    }
    let (host, port) = if let Some(b) = authority.strip_prefix('[') {
        let (ip_s, tail) = b
            .split_once(']')
            .ok_or_else(|| RuntimeError::Protocol("invalid ipv6 dns host".into()))?;
        let p = tail
            .strip_prefix(':')
            .map_or(Ok(default_port), str::parse::<u16>)
            .map_err(|_| RuntimeError::Protocol("invalid dns port".into()))?;
        (ip_s.to_owned(), p)
    } else if let Some((h, p)) = authority.rsplit_once(':')
        && !h.contains(':')
    {
        let port = p
            .parse::<u16>()
            .map_err(|_| RuntimeError::Protocol("invalid dns port".into()))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };
    if host.is_empty() || port == 0 {
        return Err(RuntimeError::Protocol("invalid dns host or port".into()));
    }
    Ok((host, port))
}

impl DnsResolver {
    fn parse(text: &str) -> Result<Self, RuntimeError> {
        if text == "system" || text == "system://" {
            return Ok(Self::System);
        }
        if let Ok(ip) = text.parse::<IpAddr>() {
            return Ok(Self::Udp(ip, 53));
        }
        if text.starts_with("https://") || text.starts_with("HTTPS://") {
            let (host, port, path) = parse_https_url(text)?;
            return Ok(Self::Https { host, port, path });
        }
        if let Some(rest) = text
            .strip_prefix("tls://")
            .or_else(|| text.strip_prefix("TLS://"))
            .or_else(|| text.strip_prefix("dot://"))
            .or_else(|| text.strip_prefix("DOT://"))
        {
            // Support explicit IP+SNI form: `tls://223.5.5.5#dns.alidns.com` or
            // `tls://223.5.5.5:853#dns.alidns.com`, as well as plain `tls://1.1.1.1` and
            // `tls://dns.alidns.com:853`.
            let (addr_part, explicit_sni) = match rest.split_once('#') {
                Some((left, right)) => {
                    let sni = right.trim();
                    if sni.is_empty() {
                        return Err(RuntimeError::Protocol("empty dot SNI fragment".into()));
                    }
                    (left, Some(sni.to_owned()))
                }
                None => (rest, None),
            };
            let (host, port) = parse_host_port_default(addr_part, 853)?;
            let mut connect_ip = host.parse::<IpAddr>().ok();
            let sni = if let Some(explicit) = explicit_sni {
                explicit
            } else {
                match connect_ip {
                    // DNSPod DoT is served on `1.12.12.12:853` (`dot.pub`); `119.29.29.29:853`
                    // drops TCP SYNs on mainland ISPs and causes multi-second DNS stalls.
                    Some(IpAddr::V4(v4)) if v4 == Ipv4Addr::new(119, 29, 29, 29) && port == 853 => {
                        connect_ip = Some(IpAddr::V4(Ipv4Addr::new(1, 12, 12, 12)));
                        "dot.pub".to_owned()
                    }
                    Some(IpAddr::V4(v4))
                        if v4 == Ipv4Addr::new(1, 12, 12, 12)
                            || v4 == Ipv4Addr::new(120, 53, 53, 53) =>
                    {
                        "dot.pub".to_owned()
                    }
                    Some(IpAddr::V4(v4))
                        if v4 == Ipv4Addr::new(223, 5, 5, 5)
                            || v4 == Ipv4Addr::new(223, 6, 6, 6) =>
                    {
                        "dns.alidns.com".to_owned()
                    }
                    _ => host,
                }
            };
            return Ok(Self::Tls {
                connect_ip,
                sni,
                port,
            });
        }
        if let Some(rest) = text.strip_prefix("udp://") {
            let (host_str, port) = parse_host_port_default(rest, 53)?;
            let ip: IpAddr = host_str
                .parse()
                .map_err(|_| RuntimeError::Protocol("udp dns host must be IP literal".into()))?;
            return Ok(Self::Udp(ip, port));
        }
        Err(RuntimeError::Protocol(format!(
            "unsupported DNS resolver URI: {text}"
        )))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CacheQuery {
    Wire(u16),
    Bootstrap(u16),
    // Node dials defer fallback until the configured families have settled.
    ProxyHost(u16),
    // This is a whole address set, never a DNS query type on the wire.
    ProxyFallback(AddressFamilies),
}

impl CacheQuery {
    fn bootstrap(self) -> bool {
        matches!(self, Self::Bootstrap(_))
    }
    fn fallback(self) -> bool {
        matches!(self, Self::ProxyFallback(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CacheKey<N = String> {
    name: N,
    purpose: DnsPurpose,
    query: CacheQuery,
}

impl Equivalent<CacheKey> for CacheKey<&str> {
    fn equivalent(&self, other: &CacheKey) -> bool {
        self.purpose == other.purpose && self.query == other.query && self.name == other.name
    }
}

#[derive(Debug)]
struct CachedEntry {
    last_used: Instant,
    answer: Arc<DnsAnswer>,
    ttl_secs: u32,
    until: Instant,
}

type LookupResult = Option<Result<Arc<DnsAnswer>, RuntimeError>>;
type AnswerSender = watch::Sender<LookupResult>;
type AnswerReceiver = watch::Receiver<LookupResult>;
type InflightDnsEntry = (u64, AnswerReceiver);

// Each waiter owns its error. Keep the failure category and OS code across
// fan-out without formatting a transport failure as a protocol violation.
fn copy_lookup_error(error: &RuntimeError) -> RuntimeError {
    match error {
        RuntimeError::Io(err) => RuntimeError::Io(err.raw_os_error().map_or_else(
            || std::io::Error::new(err.kind(), err.to_string()),
            std::io::Error::from_raw_os_error,
        )),
        RuntimeError::Tls(detail) => RuntimeError::Tls(detail.clone()),
        RuntimeError::Protocol(detail) => RuntimeError::Protocol(detail.clone()),
        RuntimeError::Timeout => RuntimeError::Timeout,
        RuntimeError::Rejected => RuntimeError::Rejected,
        RuntimeError::SilentDrop => RuntimeError::SilentDrop,
        RuntimeError::ResourcesNotResident => RuntimeError::ResourcesNotResident,
    }
}

/// A/AAAA and the different DNS purposes for one name share a lock but
/// remain distinct entries. Only publishers and invalidation take the usage
/// lock, always before any shard. Hits never contend on a global counter.
#[derive(Default)]
struct AnswerCache {
    hash: std::hash::RandomState,
    shards: [StdMutex<CacheState>; CACHE_SHARDS],
    usage: StdMutex<CacheUsage>,
}

#[derive(Default)]
struct CacheUsage {
    entries: usize,
    addresses: usize,
}

impl CacheUsage {
    fn over_limit(&self) -> bool {
        self.entries > MAX_CACHE_ENTRIES || self.addresses > MAX_CACHED_ADDRESSES
    }
}

impl AnswerCache {
    fn shard(&self, name: &str) -> &StdMutex<CacheState> {
        let index = self.hash.hash_one(name) as usize % CACHE_SHARDS;
        &self.shards[index]
    }

    fn for_name(&self, name: &str) -> std::sync::MutexGuard<'_, CacheState> {
        self.shard(name)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn complete(&self, key: CacheKey, token: u64, answer: Option<Arc<DnsAnswer>>) {
        let mut usage = self
            .usage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut state = self.for_name(&key.name);
        // A detached leader can first be polled *after* a network change.
        // Comparing the generation alone cannot establish ownership.
        if state
            .inflight
            .get(&key)
            .is_none_or(|(tok, _)| *tok != token)
        {
            return;
        }
        state.inflight.remove(&key);
        let Some(answer) = answer else { return };
        usage.addresses += answer.addresses.len();
        if let Some(old) = state.store(key, answer, Instant::now()) {
            usage.addresses -= old.answer.addresses.len();
        } else {
            usage.entries += 1;
        }
        if !usage.over_limit() {
            return;
        }
        drop(state);
        // Only under capacity pressure, compare the 16 LRU heads rather
        // than evicting from a busy shard while others still have space.
        let mut shards = self
            .shards
            .each_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        while usage.over_limit() {
            let oldest = shards
                .iter_mut()
                .filter(|s| !s.entries.is_empty())
                .min_by_key(|s| s.entries.oldest().map(|value| value.last_used))
                .expect("positive usage has a resident entry");
            let (_, entry) = oldest.entries.pop_oldest().expect("non-empty shard");
            usage.entries -= 1;
            usage.addresses -= entry.answer.addresses.len();
        }
    }

    // Lock ordering matches complete(). New lookups must either subscribe
    // to an old leader with the old generation, or see a fresh empty shard.
    // Memory relief removes only stored answers, retaining leader ownership.
    fn drain(&self, invalidate: Option<&AtomicU64>) {
        let mut usage = self
            .usage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut shards = self
            .shards
            .each_ref()
            .map(|s| s.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        if let Some(generation) = invalidate {
            generation.fetch_add(1, Ordering::AcqRel);
        }
        let old = shards.each_mut().map(|state| {
            let mut discarded = std::mem::take(&mut **state);
            if invalidate.is_none() {
                state.inflight = std::mem::take(&mut discarded.inflight);
            }
            discarded
        });
        *usage = CacheUsage::default();
        drop(shards);
        drop(usage);
        drop(old);
    }
}

#[derive(Debug, Default)]
struct CacheState {
    entries: RecencyMap<CacheKey, CachedEntry>,
    inflight: HashMap<CacheKey, InflightDnsEntry>,
}

impl CacheState {
    fn store(
        &mut self,
        key: CacheKey,
        answer: Arc<DnsAnswer>,
        now: Instant,
    ) -> Option<CachedEntry> {
        let ttl_secs = if answer.addresses.is_empty() {
            answer.ttl.clamp(5, NEGATIVE_AAAA_TTL_SECS)
        } else {
            answer.ttl.min(MAX_CACHE_TTL_SECS)
        };
        let entry = CachedEntry {
            last_used: now,
            answer,
            ttl_secs,
            until: now + Duration::from_secs(u64::from(ttl_secs)),
        };
        self.entries.insert(key, entry)
    }

    /// Return a shared snapshot, wire TTL, and whether to refresh. Only
    /// positive entries get the stale grace period or proactive refresh.
    fn cached(
        &mut self,
        key: CacheKey<&str>,
        now: Instant,
        borrow_routing: bool,
    ) -> Option<(Arc<DnsAnswer>, u32, bool)> {
        // A cached emergency answer is only consulted after the configured
        // resolvers failed again. Never refresh it in the background.
        if let Some(hit) = self.entries.get_if(&key, |hit| {
            hit.until > now
                || (!key.query.fallback()
                    && !hit.answer.addresses.is_empty()
                    && now.saturating_duration_since(hit.until) <= STALE_GRACE_TTL)
        }) {
            hit.last_used = now;
            if hit.until <= now {
                return Some((Arc::clone(&hit.answer), 5, true));
            }
            let remaining = (hit.until - now).as_secs();
            let refresh = !key.query.fallback()
                && hit.ttl_secs >= 20
                && remaining * 5 <= u64::from(hit.ttl_secs)
                && !hit.answer.addresses.is_empty();
            return Some((Arc::clone(&hit.answer), remaining.max(1) as u32, refresh));
        }
        // Borrow only fresh positive routing answers. Direct's own fallback
        // must never seed Routing, proxy bootstrap, or another DNS policy.
        if borrow_routing {
            let route_key = CacheKey {
                purpose: DnsPurpose::Routing,
                ..key
            };
            let hit = self.entries.get_if(&route_key, |hit| {
                hit.until > now && hit.answer.rcode == 0 && !hit.answer.addresses.is_empty()
            })?;
            hit.last_used = now;
            return Some((
                Arc::clone(&hit.answer),
                (hit.until - now).as_secs().max(1) as u32,
                false,
            ));
        }
        None
    }
}

enum HostLookup<'a> {
    Name(Cow<'a, str>),
    Literal(DnsAnswer),
}

/// Candidate addresses for one configured TLS name and port. Only connection
/// setup may overlap. A failed handshake or completed exchange removes that
/// IP, but canceled attempts are still eligible if the winning stream fails.
struct ResolverAddresses<'a> {
    ips: [IpAddr; 3],
    len: usize,
    tail: Option<PendingIpv6<'a>>,
    refused: bool,
}

impl<const N: usize> From<&[IpAddr; N]> for ResolverAddresses<'_> {
    fn from(ips: &[IpAddr; N]) -> Self {
        Self::new(ips)
    }
}

impl ResolverAddresses<'_> {
    fn new(addrs: &[IpAddr]) -> Self {
        let mut result = Self {
            ips: [IpAddr::V4(Ipv4Addr::UNSPECIFIED); 3],
            len: 0,
            tail: None,
            refused: false,
        };
        // Retain the first address and reserve the second attempt for the
        // other family, even when the resolver advertises many A records.
        let Some(first) = addrs.first() else {
            return result;
        };
        let other = addrs.iter().find(|ip| ip.is_ipv6() != first.is_ipv6());
        for &addr in std::iter::once(first).chain(other).chain(addrs) {
            if !result.remaining().contains(&addr) {
                result.ips[result.len] = addr;
                result.len += 1;
                if result.len == result.ips.len() {
                    break;
                }
            }
        }
        result
    }

    // Another address for this resolver may still answer. Never turn
    // an authenticated refusal into an outage on a later dial or timeout.
    fn finish(&self, result: ExchangeResult) -> ExchangeResult {
        if self.refused && result.is_err() {
            Err(ExchangeError::Refused)
        } else {
            result
        }
    }

    fn remaining(&self) -> &[IpAddr] {
        &self.ips[..self.len]
    }

    fn refill(&mut self, ips: &[IpAddr]) {
        *self = Self {
            refused: self.refused,
            ..Self::new(ips)
        };
    }

    fn remove(&mut self, addr: IpAddr) {
        if let Some(idx) = self.remaining().iter().position(|&ip| ip == addr) {
            self.ips.copy_within(idx + 1..self.len, idx);
            self.len -= 1;
        }
    }

    // A pooled exchange can finish before the AAAA lookup that a cold
    // connection race would otherwise collect. Preserve that fallback.
    async fn discard_answered(&mut self, addr: IpAddr) {
        self.remove(addr);
        if self.len == 0
            && let Some(late) = self.tail.take()
        {
            self.refill(&late.collect().await);
            self.remove(addr);
        }
    }

    async fn open<T, F>(&mut self, start: impl Fn(IpAddr) -> F) -> Result<(IpAddr, T), RuntimeError>
    where
        F: Future<Output = Result<T, RuntimeError>>,
    {
        if self.len == 1 && self.tail.is_none() {
            self.len = 0;
            let ip = self.ips[0];
            return start(ip).await.map(|stream| (ip, stream));
        }
        let ips = self.ips;
        let candidates = crate::dial::Candidates {
            initial: ips[..self.len].into(),
            tail: self
                .tail
                .take()
                .map(|late| Box::pin(late.collect()) as crate::dial::AddressTail<'_>),
        };
        let race = crate::dial::Race {
            stagger: RESOLVER_CONNECT_STAGGER,
            parallel: 3,
            limit: 3,
        };
        let mut failed = Vec::new();
        let (ip, stream) = race
            .connect(
                candidates,
                |set| {
                    // An arriving AAAA answer may change the order. Keep
                    // untried candidates available for an I/O retry.
                    self.refill(set);
                    self.remaining().to_vec()
                },
                |ip| {
                    let connect = start(ip);
                    async move { connect.await.map(|stream| (ip, stream)) }
                },
                |ip| failed.push(ip),
            )
            .await?;
        for ip in failed {
            self.remove(ip);
        }
        self.remove(ip);
        Ok((ip, stream))
    }
}

type DohPoolKey = (String, u16, IpAddr);
// Keep TLS state attached to its connection. A pooled request moves only a
// pointer and borrows one buffer for the outgoing request and incoming reply.
struct DohConnection {
    tls: tokio_rustls::client::TlsStream<TcpStream>,
    buffer: Vec<u8>,
}
type DohStream = Box<DohConnection>;
type DohPooledStream = (DohStream, Instant, SystemTime);

/// A handoff invalidates sockets synchronously, before any asynchronous
/// housekeeping can run. The first checkout on the new network clears the
/// previous pool under its normal lock. A delayed flush then leaves any new
/// streams alone. No lock is held over a dial, query, or TLS shutdown.
struct TransportPool<T> {
    generation: Arc<AtomicU64>,
    state: Mutex<(u64, HashMap<DohPoolKey, T>)>,
}

impl<T> TransportPool<T> {
    fn new(generation: &Arc<AtomicU64>) -> Self {
        Self {
            generation: Arc::clone(generation),
            state: Mutex::new((generation.load(Ordering::Acquire), HashMap::new())),
        }
    }

    async fn lock(&self) -> tokio::sync::MappedMutexGuard<'_, HashMap<DohPoolKey, T>> {
        let mut state = self.state.lock().await;
        let generation = self.generation.load(Ordering::Acquire);
        if state.0 != generation {
            state.1.clear();
            state.0 = generation;
        }
        tokio::sync::MutexGuard::map(state, |(_, sockets)| sockets)
    }
}

/// Parses `OpenWrt`'s WAN DHCP/PPPoE upstream resolvers from `/tmp/resolv.conf.d/resolv.conf.auto`,
/// ignoring loopback/unspecified addresses so `laved` NEVER recurses into `dnsmasq -> laved`.
///
/// **Privacy note**: strictly limited to bootstrap resolution (resolving DoH/DoT upstream hostnames
/// or emergency proxy-server bootstrap fallback when all configured resolvers fail). Queries sent
/// via this path go in plaintext to the ISP's WAN DNS and MUST NEVER be used for regular LAN queries.
fn parse_openwrt_wan_resolvers() -> Vec<IpAddr> {
    #[cfg(target_os = "linux")]
    {
        let Ok(text) = std::fs::read_to_string("/tmp/resolv.conf.d/resolv.conf.auto") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver")
                && let Some(tok) = rest.split_whitespace().next()
                && let Ok(ip) = tok.parse::<IpAddr>()
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
        out
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// Returns `true` on Linux when `/etc/resolv.conf` points exclusively to loopback addresses
/// (`127.0.0.1` / `::1`), meaning `getaddrinfo` would loop back into local `dnsmasq -> laved`.
fn system_resolv_is_loopback_only() -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
            return false;
        };
        let mut saw_any = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver")
                && let Some(tok) = rest.split_whitespace().next()
                && let Ok(ip) = tok.parse::<IpAddr>()
            {
                saw_any = true;
                if !ip.is_loopback() {
                    return false;
                }
            }
        }
        saw_any
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Trait allowing [`DotMuxLane`] to sample Linux `TCP_INFO` (`tcpi_rtt`, `tcpi_min_rtt`) from the
/// underlying persistent `DoT` TCP socket (for WP6 CAKE adaptive bufferbloat detection) while
/// staying `#![forbid(unsafe_code)]` and supporting mock duplex streams in unit tests.
trait DotTcpInfoSource {
    fn dot_tcp_info(&self) -> Option<crate::TcpInfoSnapshot> {
        None
    }
}

impl DotTcpInfoSource for tokio_rustls::client::TlsStream<TcpStream> {
    #[inline]
    fn dot_tcp_info(&self) -> Option<crate::TcpInfoSnapshot> {
        crate::read_tcp_info(self.get_ref().0)
    }
}

impl DotTcpInfoSource for TcpStream {
    #[inline]
    fn dot_tcp_info(&self) -> Option<crate::TcpInfoSnapshot> {
        crate::read_tcp_info(self)
    }
}

impl DotTcpInfoSource for tokio::io::DuplexStream {}

/// Self-developed RFC 7858 Out-of-Order Multiplexed DNS-over-TLS (`tls://`) Lane.
///
/// Pipelining up to 64 concurrent DNS queries over ONE persistent TLS 1.3 connection with
/// unique wire Transaction-ID rewriting and coalesced batch writes eliminates both TLS handshake
/// latency AND head-of-line blocking across parallel DNS lookups. Uses a single-task `poll_fn`
/// driver owning the TLS stream directly so kernel `TCP_INFO` (`tcpi_rtt`) can be sampled on
/// every reply without `BiLock` contention.
struct DotMuxLane {
    replies: AtomicU64,
    alive: Arc<AtomicBool>,
    consecutive_timeouts: Arc<AtomicU32>,
    next_wire_id: AtomicU16,
    pending: Arc<StdMutex<HashMap<u16, oneshot::Sender<Vec<u8>>>>>,
    latest_tcp_info: Arc<StdMutex<Option<(crate::TcpInfoSnapshot, Instant)>>>,
    tx: mpsc::Sender<Vec<u8>>,
    created_at: Instant,
    created_wall: SystemTime,
    driver_abort: StdMutex<Option<AbortHandle>>,
}

impl Drop for DotMuxLane {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        if let Some(h) = self
            .driver_abort
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            h.abort();
        }
    }
}

struct DotPendingGuard<'a> {
    pending: &'a StdMutex<HashMap<u16, oneshot::Sender<Vec<u8>>>>,
    wire_id: Option<u16>,
}

impl Drop for DotPendingGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.wire_id.take() {
            self.pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&id);
        }
    }
}

impl DotMuxLane {
    #[allow(clippy::too_many_lines)]
    fn spawn<S>(mut stream: S) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + DotTcpInfoSource + 'static,
    {
        let alive = Arc::new(AtomicBool::new(true));
        let consecutive_timeouts = Arc::new(AtomicU32::new(0));
        let pending: Arc<StdMutex<HashMap<u16, oneshot::Sender<Vec<u8>>>>> =
            Arc::new(StdMutex::new(HashMap::with_capacity(16)));
        let initial_info = stream.dot_tcp_info().map(|info| (info, Instant::now()));
        let latest_tcp_info = Arc::new(StdMutex::new(initial_info));
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);

        let alive_t = Arc::clone(&alive);
        let timeouts_t = Arc::clone(&consecutive_timeouts);
        let pend_t = Arc::clone(&pending);
        let info_t = Arc::clone(&latest_tcp_info);
        let driver = tokio::spawn(async move {
            let mut tx_buf = Vec::with_capacity(4096);
            let mut tx_pos = 0usize;
            let mut tx_need_flush = false;
            let mut write_stalled = false;

            let mut rx_len_buf = [0u8; 2];
            let mut rx_len_pos = 0usize;
            let mut rx_body = Vec::new();
            let mut rx_body_len = 0usize;
            let mut rx_body_pos = 0usize;
            let mut rx_reading_body = false;

            let write_sleep = tokio::time::sleep(DNS_IO_TIMEOUT);
            tokio::pin!(write_sleep);
            let max_age_sleep = tokio::time::sleep(MAX_DOT_LANE_AGE);
            tokio::pin!(max_age_sleep);

            std::future::poll_fn(|cx: &mut Context<'_>| {
                if max_age_sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
                let mut rd_pending = false;
                let mut wr_pending = false;
                let mut rx_chan_pending = false;

                for _ in 0..64 {
                    if !alive_t.load(Ordering::Acquire) {
                        return Poll::Ready(());
                    }
                    let mut made_progress = false;

                    // 1. Drain outbound queued queries into coalesced batch buffer.
                    if tx_pos == tx_buf.len() && !tx_need_flush && !rx_chan_pending {
                        tx_buf.clear();
                        tx_pos = 0;
                        match rx.poll_recv(cx) {
                            Poll::Ready(Some(frame)) => {
                                tx_buf.extend_from_slice(&frame);
                                while tx_buf.len() < 16_384 && !rx.is_empty() {
                                    let Ok(more) = rx.try_recv() else {
                                        break;
                                    };
                                    tx_buf.extend_from_slice(&more);
                                }
                                made_progress = true;
                            }
                            Poll::Ready(None) => return Poll::Ready(()),
                            Poll::Pending => {
                                rx_chan_pending = true;
                            }
                        }
                    }

                    // 2. Write & flush pending DNS frames.
                    if tx_pos < tx_buf.len() && !wr_pending {
                        match Pin::new(&mut stream).poll_write(cx, &tx_buf[tx_pos..]) {
                            Poll::Ready(Ok(0) | Err(_)) => return Poll::Ready(()),
                            Poll::Ready(Ok(w)) => {
                                tx_pos += w;
                                if tx_pos == tx_buf.len() {
                                    tx_need_flush = true;
                                }
                                made_progress = true;
                            }
                            Poll::Pending => {
                                wr_pending = true;
                            }
                        }
                    }
                    if tx_need_flush && tx_pos == tx_buf.len() && !wr_pending {
                        match Pin::new(&mut stream).poll_flush(cx) {
                            Poll::Ready(Ok(())) => {
                                tx_need_flush = false;
                                tx_buf.clear();
                                tx_pos = 0;
                                made_progress = true;
                            }
                            Poll::Ready(Err(_)) => return Poll::Ready(()),
                            Poll::Pending => {
                                wr_pending = true;
                            }
                        }
                    }
                    // Register a timer only for an incomplete write or flush.
                    // Partial progress must not keep moving its deadline.
                    if tx_pos < tx_buf.len() || tx_need_flush {
                        if !write_stalled {
                            write_sleep
                                .as_mut()
                                .reset(tokio::time::Instant::now() + DNS_IO_TIMEOUT);
                            write_stalled = true;
                        }
                        if write_sleep.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(());
                        }
                    } else {
                        write_stalled = false;
                    }

                    // 3. Read framed DNS replies and sample fresh kernel TCP_INFO on every reply.
                    if !rd_pending {
                        if rx_reading_body {
                            let mut rb = ReadBuf::new(&mut rx_body[rx_body_pos..rx_body_len]);
                            match Pin::new(&mut stream).poll_read(cx, &mut rb) {
                                Poll::Ready(Ok(())) => {
                                    let n = rb.filled().len();
                                    if n == 0 {
                                        return Poll::Ready(());
                                    }
                                    rx_body_pos += n;
                                    if rx_body_pos == rx_body_len {
                                        timeouts_t.store(0, Ordering::Release);
                                        if let Some(info) = stream.dot_tcp_info() {
                                            *info_t.lock().unwrap_or_else(
                                                std::sync::PoisonError::into_inner,
                                            ) = Some((info, Instant::now()));
                                        }
                                        let msg = std::mem::take(&mut rx_body);
                                        let wire_id = u16::from_be_bytes([msg[0], msg[1]]);
                                        let waiter = pend_t
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                                            .remove(&wire_id);
                                        if let Some(reply_tx) = waiter {
                                            let _ = reply_tx.send(msg);
                                        }
                                        rx_len_pos = 0;
                                        rx_body_len = 0;
                                        rx_body_pos = 0;
                                        rx_reading_body = false;
                                    }
                                    made_progress = true;
                                }
                                Poll::Ready(Err(_)) => return Poll::Ready(()),
                                Poll::Pending => {
                                    rd_pending = true;
                                }
                            }
                        } else {
                            let mut rb = ReadBuf::new(&mut rx_len_buf[rx_len_pos..2]);
                            match Pin::new(&mut stream).poll_read(cx, &mut rb) {
                                Poll::Ready(Ok(())) => {
                                    let n = rb.filled().len();
                                    if n == 0 {
                                        return Poll::Ready(());
                                    }
                                    rx_len_pos += n;
                                    if rx_len_pos == 2 {
                                        let msg_len = usize::from(u16::from_be_bytes(rx_len_buf));
                                        if !(12..=65_535).contains(&msg_len) {
                                            return Poll::Ready(());
                                        }
                                        rx_body.resize(msg_len, 0);
                                        rx_body_len = msg_len;
                                        rx_body_pos = 0;
                                        rx_reading_body = true;
                                    }
                                    made_progress = true;
                                }
                                Poll::Ready(Err(_)) => return Poll::Ready(()),
                                Poll::Pending => {
                                    rd_pending = true;
                                }
                            }
                        }
                    }

                    if !made_progress {
                        return Poll::Pending;
                    }
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            })
            .await;

            alive_t.store(false, Ordering::Release);
            let _ = timeout(Duration::from_secs(1), stream.shutdown()).await;
            pend_t
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        });

        Arc::new(Self {
            alive,
            consecutive_timeouts,
            replies: AtomicU64::new(0),
            next_wire_id: AtomicU16::new(1),
            pending,
            latest_tcp_info,
            tx,
            created_at: Instant::now(),
            created_wall: SystemTime::now(),
            driver_abort: StdMutex::new(Some(driver.abort_handle())),
        })
    }

    fn latest_tcp_info(&self) -> Option<(crate::TcpInfoSnapshot, Instant)> {
        *self
            .latest_tcp_info
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn mark_dead(&self) {
        self.alive.store(false, Ordering::Release);
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    #[inline]
    fn is_usable(&self) -> bool {
        let wall_ok = SystemTime::now()
            .duration_since(self.created_wall)
            .is_ok_and(|d| d < MAX_DOT_LANE_AGE);
        self.alive.load(Ordering::Acquire)
            && !self.tx.is_closed()
            && self.created_at.elapsed() < MAX_DOT_LANE_AGE
            && wall_ok
    }

    async fn query(
        &self,
        req: &DnsRequest,
        query_timeout: Duration,
        errors: &EncryptedReplyErrors,
        addr: IpAddr,
    ) -> ExchangeResult {
        self.query_with_lane_timeout(req, Some(query_timeout), errors, addr)
            .await
    }

    // Recovery has a shorter outer deadline for its entire operation.
    // With no lane timer, dropping that future removes just its wire ID.
    // Only an ordinary I/O timeout can count against the shared connection.
    async fn query_with_lane_timeout(
        &self,
        req: &DnsRequest,
        lane_timeout: Option<Duration>,
        errors: &EncryptedReplyErrors,
        addr: IpAddr,
    ) -> ExchangeResult {
        if req.raw.len() < 12 || req.raw.len() > 65_535 {
            return Err(RuntimeError::Protocol("bad dot query".into()).into());
        }
        if !self.is_usable() {
            return Err(RuntimeError::Io(std::io::ErrorKind::NotConnected.into()).into());
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let wire_id = {
            let mut map = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut chosen = None;
            for _ in 0..64 {
                let id = self.next_wire_id.fetch_add(1, Ordering::Relaxed).max(1);
                if let std::collections::hash_map::Entry::Vacant(slot) = map.entry(id) {
                    slot.insert(reply_tx);
                    chosen = Some(id);
                    break;
                }
            }
            chosen.ok_or_else(|| RuntimeError::Protocol("dot lane txid table full".into()))?
        };
        let mut guard = DotPendingGuard {
            pending: &self.pending,
            wire_id: Some(wire_id),
        };

        let mut framed = Vec::with_capacity(2 + req.raw.len());
        framed.extend_from_slice(&(req.raw.len() as u16).to_be_bytes());
        framed.extend_from_slice(&wire_id.to_be_bytes());
        framed.extend_from_slice(&req.raw[2..]);
        // Avoid setting up a queue deadline when the mux can take the frame immediately.
        let write = match self.tx.try_send(framed) {
            Ok(()) => Ok(Ok(())),
            Err(mpsc::error::TrySendError::Full(frame)) => match lane_timeout {
                Some(limit) => timeout(limit, self.tx.send(frame)).await,
                None => Ok(self.tx.send(frame).await),
            },
            Err(mpsc::error::TrySendError::Closed(frame)) => Ok(Err(mpsc::error::SendError(frame))),
        };
        if !matches!(write, Ok(Ok(()))) {
            self.mark_dead();
            return Err((if write.is_err() {
                RuntimeError::Timeout
            } else {
                RuntimeError::Io(std::io::ErrorKind::BrokenPipe.into())
            })
            .into());
        }

        let reply_res = match lane_timeout {
            Some(limit) => timeout(limit, reply_rx).await,
            None => Ok(reply_rx.await),
        };
        let mut reply = match reply_res {
            Ok(Ok(r)) => {
                self.consecutive_timeouts.store(0, Ordering::Release);
                r
            }
            Ok(Err(_)) => {
                self.mark_dead();
                return Err(RuntimeError::Io(std::io::ErrorKind::UnexpectedEof.into()).into());
            }
            Err(_) => {
                // Single-query timeout (e.g. one slow/unresponsive authoritative domain) must NOT
                // kill concurrent sibling queries sharing this DoT connection. Only retire the lane
                // after consecutive timeouts with zero intervening replies.
                let streak = self.consecutive_timeouts.fetch_add(1, Ordering::AcqRel) + 1;
                if streak >= DOT_MAX_CONSECUTIVE_TIMEOUTS {
                    self.mark_dead();
                }
                return Err(RuntimeError::Timeout.into());
            }
        };
        guard.wire_id = None;
        if reply.len() < 12 {
            return Err(RuntimeError::Protocol("short dot reply".into()).into());
        }
        // Restore caller's original transaction ID before wire validation.
        let orig_id = req.id.to_be_bytes();
        reply[0] = orig_id[0];
        reply[1] = orig_id[1];
        let validation = errors.validate_encrypted(req, &reply, RetryTarget::Dot(addr));
        if !matches!(validation, Err(ExchangeError::Other(_))) {
            self.replies.fetch_add(1, Ordering::Release);
        }
        validation?;
        Ok(reply)
    }
}

/// One `fake-ip-filter` entry, lowercased and split once when the profile loads instead of
/// on every A query (a typical Mihomo list has 100-300 entries).
#[derive(Debug, Clone, PartialEq, Eq)]
enum FakeIpFilter {
    /// `+.example.com`: the name itself and every subdomain.
    Suffix(Box<str>),
    /// Label-by-label pattern where a `*` label matches any single label.
    Labels(Box<[Box<str>]>),
}

impl FakeIpFilter {
    fn compile(pattern: &str) -> Self {
        let p = pattern.to_ascii_lowercase();
        match p.strip_prefix("+.") {
            Some(base) => Self::Suffix(base.into()),
            None => Self::Labels(p.split('.').map(Box::from).collect()),
        }
    }

    /// `name` is compared as given, exactly like the per-query matcher this replaces.
    fn matches(&self, name: &str) -> bool {
        match self {
            Self::Suffix(base) => {
                name == base.as_ref()
                    || name
                        .strip_suffix(base.as_ref())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
            Self::Labels(parts) => {
                let mut labels = name.split('.');
                parts.iter().all(|part| {
                    labels
                        .next()
                        .is_some_and(|l| part.as_ref() == "*" || l == part.as_ref())
                }) && labels.next().is_none()
            }
        }
    }
}

/// Hot-updatable plugin `[Host]` table supporting exact hostnames and wildcard patterns (`*.local.test`).
#[derive(Debug, Default)]
struct PluginHostTable {
    exact: HashMap<String, Vec<String>>,
    wildcards: Vec<(String, Vec<String>)>,
}

impl PluginHostTable {
    fn from_map(map: &std::collections::BTreeMap<String, String>) -> Self {
        let mut exact = HashMap::new();
        let mut wildcards = Vec::new();
        for (raw_pat, raw_target) in map {
            let pat = raw_pat.trim().trim_end_matches('.').to_ascii_lowercase();
            if pat.is_empty() {
                continue;
            }
            let targets: Vec<String> = raw_target
                .split([',', ' ', '\t'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if targets.is_empty() {
                continue;
            }
            if pat.contains(['*', '?']) {
                wildcards.push((pat, targets));
            } else {
                exact.insert(pat, targets);
            }
        }
        Self { exact, wildcards }
    }

    fn lookup(&self, name: &str) -> Option<&[String]> {
        if let Some(v) = self.exact.get(name) {
            return Some(v.as_slice());
        }
        for (pat, vals) in &self.wildcards {
            if lave_core::plugin::host_wildcard_matches(pat, name) {
                return Some(vals.as_slice());
            }
        }
        None
    }

    fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.wildcards.is_empty()
    }
}

pub struct RuntimeDns {
    normal: Vec<DnsResolver>,
    direct: Vec<DnsResolver>,
    proxy: Vec<DnsResolver>,
    bootstrap: Vec<DnsResolver>,
    /// WP4 encrypted domestic `DoT` upstreams (primary `223.5.5.5#dns.alidns.com`, backup
    /// `1.12.12.12#dot.pub`) used exclusively for pure-local `GeoIP` classification,
    /// `tide_cn_real_ip` AAAA resolution, and direct-domain resolution immune to LAN `198.18.x.x` hijack.
    domestic_dot: Vec<DnsResolver>,
    /// When `true` (iOS Tide default), `DnsPurpose::Direct` lookups for non-LAN domains prefer
    /// the pre-warmed encrypted `domestic_dot` lane before falling back to configured `direct`
    /// resolvers, avoiding overseas `nameserver` Geo-DNS detours and upstream `198.18.0.0/15` hijack.
    prefer_domestic_dot_for_direct: AtomicBool,
    policy: Vec<(String, Vec<DnsResolver>)>,
    hosts: HashMap<String, Vec<String>>,
    plugin_hosts: arc_swap::ArcSwap<PluginHostTable>,
    ipv6: AtomicBool,
    follow_direct_policy: bool,
    map_a_fake_ip: bool,
    fake_ip_filters: Vec<FakeIpFilter>,
    fake_ip_range: Option<String>,
    tls: TlsConnector,
    dot_tls: TlsConnector,
    doh_permits: Arc<Semaphore>,
    system_fallback_permits: Arc<Semaphore>,
    doh_pool: TransportPool<Vec<DohPooledStream>>,
    dot_pool: TransportPool<Arc<DotMuxLane>>,
    dot_dial_locks: StdMutex<HashMap<DohPoolKey, Arc<Mutex<()>>>>,
    dot_queries: AtomicU64,
    dot_errors: AtomicU64,
    dot_reconnects: AtomicU64,
    encrypted_reply_errors: EncryptedReplyErrors,
    recovery: Recovery,
    cache: AnswerCache,
    serial: AtomicU64,
    /// Secret keys hashing the serial into unpredictable DNS transaction IDs, so an
    /// off-path attacker cannot guess the next ID of a plaintext UDP query.
    txid_keys: std::hash::RandomState,
    /// Bumped on every network change; answers and `DoH`/`DoT` sockets from an older generation
    /// are discarded instead of being cached or pooled for the new network.
    generation: Arc<AtomicU64>,
}

/// Panic- and cancellation-safe guard ensuring a singleflight key is ALWAYS removed from
/// `RuntimeDns::cache.inflight` ONLY if it still belongs to this leader's unique token.
struct InflightGuard<'a> {
    dns: &'a RuntimeDns,
    key: Option<CacheKey>,
    token: u64,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut state = self.dns.cache.for_name(&key.name);
            if state
                .inflight
                .get(&key)
                .is_some_and(|(tok, _)| *tok == self.token)
            {
                state.inflight.remove(&key);
            }
        }
    }
}

impl std::fmt::Debug for RuntimeDns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeDns")
            .field("ipv6", &self.ipv6.load(Ordering::Relaxed))
            .field("map_a_fake_ip", &self.map_a_fake_ip)
            .field("normal_count", &self.normal.len())
            .finish_non_exhaustive()
    }
}

impl RuntimeDns {
    /// Builds a `RuntimeDns` from a profile's `settings` block (matching `RuntimeDNS.swift`).
    #[allow(clippy::too_many_lines)]
    pub fn from_settings(settings: Option<&ProfileDnsSettings>) -> Result<Self, RuntimeError> {
        let Some(settings) = settings else {
            return Err(RuntimeError::Protocol("missing dns settings".into()));
        };
        let Some(dns) = settings.dns.as_ref().filter(|d| d.enable == Some(true)) else {
            return Err(RuntimeError::Protocol("dns disabled in profile".into()));
        };

        let parse_list = |src: Option<&lave_core::profile::OneOrManyStrings>| -> Result<Vec<DnsResolver>, RuntimeError> {
            let mut out = Vec::new();
            if let Some(v) = src {
                for s in v.values() {
                    let parsed = DnsResolver::parse(&s)?;
                    if !out.contains(&parsed) {
                        out.push(parsed);
                    }
                }
            }
            Ok(out)
        };

        let normal = parse_list(dns.normal.as_ref())?;
        let direct = parse_list(dns.direct.as_ref())?;
        let proxy = parse_list(dns.proxy.as_ref())?;
        let mut bootstrap = parse_list(dns.bootstrap.as_ref())?;
        if bootstrap.is_empty() {
            // Many upstream Clash/Mihomo profiles enable Fake-IP DNS with DoT/DoH `nameserver`
            // entries but omit `default-nameserver`. Synthesize IP-based UDP bootstrap resolvers
            // from the profile's own IP/DoT resolvers (falling back to domestic public IPs) rather
            // than letting `TunnelRouter` silently degrade to `system_default()` (which disables
            // Fake-IP and can loop into OpenWrt's dnsmasq).
            let mut seen = HashSet::new();
            for r in proxy.iter().chain(direct.iter()).chain(normal.iter()) {
                let ip = match r {
                    DnsResolver::Udp(ip, _)
                    | DnsResolver::Tls {
                        connect_ip: Some(ip),
                        ..
                    } => Some(*ip),
                    _ => None,
                };
                if let Some(ip) = ip
                    && seen.insert(ip)
                {
                    bootstrap.push(DnsResolver::Udp(ip, 53));
                }
            }
            if bootstrap.is_empty() {
                bootstrap.push(DnsResolver::Udp(
                    IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
                    53,
                ));
                bootstrap.push(DnsResolver::Udp(
                    IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29)),
                    53,
                ));
            }
        }
        if normal.is_empty()
            || bootstrap.is_empty()
            || bootstrap.iter().any(|r| {
                matches!(r, DnsResolver::Https { .. })
                    || matches!(
                        r,
                        DnsResolver::Tls {
                            connect_ip: None,
                            ..
                        }
                    )
            })
        {
            return Err(RuntimeError::Protocol(
                "invalid dns nameserver/bootstrap list".into(),
            ));
        }

        let mut policy = Vec::new();
        if let Some(raw_policy) = &dns.policy {
            for (pattern, list) in raw_policy {
                let clean = pattern.strip_prefix("+.").unwrap_or(pattern);
                Domain::parse(clean).map_err(|_| {
                    RuntimeError::Protocol("invalid nameserver-policy domain".into())
                })?;
                let resolvers = parse_list(Some(list))?;
                if resolvers.is_empty() {
                    return Err(RuntimeError::Protocol(
                        "empty nameserver-policy group".into(),
                    ));
                }
                policy.push((pattern.to_ascii_lowercase(), resolvers));
            }
        }
        policy.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

        let mut hosts: HashMap<String, Vec<String>> = HashMap::new();
        if dns.use_system_hosts == Some(true)
            && let Ok(content) = std::fs::read_to_string("/etc/hosts")
        {
            for line in content.lines() {
                let active = line.split('#').next().unwrap_or("");
                let mut fields = active.split_whitespace();
                let Some(first) = fields.next() else {
                    continue;
                };
                if first.parse::<IpAddr>().is_err() {
                    continue;
                }
                for name in fields {
                    hosts
                        .entry(name.to_ascii_lowercase())
                        .or_default()
                        .push(first.to_owned());
                }
            }
        }
        if dns.use_hosts != Some(false)
            && let Some(raw_hosts) = &settings.hosts
        {
            for (name, val) in raw_hosts {
                let key = Domain::parse(name)
                    .map_err(|_| RuntimeError::Protocol("invalid hosts entry domain".into()))?
                    .as_str()
                    .to_owned();
                let values = val.values();
                if values.is_empty() {
                    return Err(RuntimeError::Protocol("empty hosts entry".into()));
                }
                hosts.insert(key, values);
            }
        }

        let tls = build_platform_tls_connector()?;
        let dot_tls = build_dot_tls_connector()?;
        let generation = Arc::new(AtomicU64::new(0));

        Ok(Self {
            normal,
            direct,
            proxy,
            bootstrap,
            domestic_dot: default_domestic_dot_resolvers(),
            prefer_domestic_dot_for_direct: AtomicBool::new(false),
            policy,
            hosts,
            plugin_hosts: arc_swap::ArcSwap::from_pointee(PluginHostTable::default()),
            ipv6: AtomicBool::new(dns.ipv6.unwrap_or(false)),
            follow_direct_policy: dns.follow_direct_policy.unwrap_or(false),
            map_a_fake_ip: dns.enhanced_mode.as_deref() == Some("fake-ip"),
            fake_ip_filters: dns
                .fake_ip_filters
                .iter()
                .flatten()
                .map(|p| FakeIpFilter::compile(p))
                .collect(),
            fake_ip_range: dns.fake_ip_range.clone(),
            tls,
            dot_tls,
            doh_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_DOH)),
            system_fallback_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_SYSTEM_FALLBACK)),
            doh_pool: TransportPool::new(&generation),
            dot_pool: TransportPool::new(&generation),
            dot_dial_locks: StdMutex::new(HashMap::new()),
            dot_queries: AtomicU64::new(0),
            dot_errors: AtomicU64::new(0),
            dot_reconnects: AtomicU64::new(0),
            encrypted_reply_errors: EncryptedReplyErrors::default(),
            recovery: Recovery::default(),
            cache: AnswerCache::default(),
            serial: AtomicU64::new(1),
            txid_keys: std::hash::RandomState::new(),
            generation,
        })
    }

    /// Fallback system-only DNS instance for minimal profiles without explicit `settings.dns`.
    pub fn system_default() -> Result<Self, RuntimeError> {
        let tls = build_platform_tls_connector()?;
        let dot_tls = build_dot_tls_connector()?;
        let generation = Arc::new(AtomicU64::new(0));
        Ok(Self {
            normal: vec![DnsResolver::System],
            direct: Vec::new(),
            proxy: Vec::new(),
            bootstrap: vec![DnsResolver::System],
            domestic_dot: default_domestic_dot_resolvers(),
            prefer_domestic_dot_for_direct: AtomicBool::new(false),
            policy: Vec::new(),
            hosts: HashMap::new(),
            plugin_hosts: arc_swap::ArcSwap::from_pointee(PluginHostTable::default()),
            ipv6: AtomicBool::new(false),
            follow_direct_policy: false,
            map_a_fake_ip: false,
            fake_ip_filters: Vec::new(),
            fake_ip_range: None,
            tls,
            dot_tls,
            doh_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_DOH)),
            system_fallback_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_SYSTEM_FALLBACK)),
            doh_pool: TransportPool::new(&generation),
            dot_pool: TransportPool::new(&generation),
            dot_dial_locks: StdMutex::new(HashMap::new()),
            dot_queries: AtomicU64::new(0),
            dot_errors: AtomicU64::new(0),
            dot_reconnects: AtomicU64::new(0),
            encrypted_reply_errors: EncryptedReplyErrors::default(),
            recovery: Recovery::default(),
            cache: AnswerCache::default(),
            serial: AtomicU64::new(1),
            txid_keys: std::hash::RandomState::new(),
            generation,
        })
    }

    /// Atomically installs hot-updatable `[Host]` overrides from enabled plugins and invalidates
    /// cached DNS entries so changes take effect immediately.
    pub fn set_plugin_hosts(&self, hosts: &std::collections::BTreeMap<String, String>) {
        let next = Arc::new(PluginHostTable::from_map(hosts));
        let prev_non_empty = !self.plugin_hosts.load().is_empty();
        let next_non_empty = !next.is_empty();
        self.plugin_hosts.store(next);
        if prev_non_empty || next_non_empty {
            self.clear_cache_sync();
        }
    }

    fn has_host_override(&self, name: &str) -> bool {
        self.hosts.contains_key(name) || self.plugin_hosts.load().lookup(name).is_some()
    }

    /// Enables or disables preferring encrypted domestic `DoT` (`223.5.5.5:853#dns.alidns.com`)
    /// for `DnsPurpose::Direct` lookups of non-LAN domains.
    pub fn set_prefer_domestic_dot_for_direct(&self, enabled: bool) {
        self.prefer_domestic_dot_for_direct
            .store(enabled, Ordering::Release);
    }

    fn resolver_is_loopback(r: &DnsResolver) -> bool {
        match r {
            DnsResolver::Udp(ip, _)
            | DnsResolver::Tls {
                connect_ip: Some(ip),
                ..
            } => ip.is_loopback(),
            DnsResolver::Https { host, .. }
            | DnsResolver::Tls {
                connect_ip: None,
                sni: host,
                ..
            } => {
                host.eq_ignore_ascii_case("localhost")
                    || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            }
            DnsResolver::System => false,
        }
    }

    /// Returns `true` if any configured resolver targets loopback (`127.0.0.1`/`::1`), used to
    /// keep offline unit tests isolated from public `domestic_dot` servers.
    #[must_use]
    pub fn has_loopback_resolver(&self) -> bool {
        self.normal
            .iter()
            .chain(self.direct.iter())
            .chain(self.bootstrap.iter())
            .any(Self::resolver_is_loopback)
    }

    /// Returns `true` if `ip` lies in RFC 2544 `198.18.0.0/15` (used by upstream `OpenClash`/
    /// `Mihomo` Fake-IP pools and Lave's own tunnel interface `198.18.0.1/24`).
    #[inline]
    const fn is_benchmark_fake_ip_v4(ip: Ipv4Addr) -> bool {
        let [a, b, _, _] = ip.octets();
        a == 198 && (b & 0xfe) == 18
    }

    fn answer_is_benchmark_fake_ip_only(qtype: u16, ans: &DnsAnswer) -> bool {
        qtype == 1
            && !ans.addresses.is_empty()
            && ans
                .addresses
                .iter()
                .all(|ip| matches!(ip, IpAddr::V4(v4) if Self::is_benchmark_fake_ip_v4(*v4)))
    }

    // A pool race used to parse A records once for Fake-IP checks and a
    // second time for positivity. Classify both in one pass. Malformed RRs
    // must not win a race or count as a successful recovery.
    fn positive_answer(req: &DnsRequest, wire: &[u8]) -> Result<bool, RuntimeError> {
        if matches!(req.qtype, 1 | 28) {
            let answer = req
                .parse_address_answer(wire)
                .map_err(|_| RuntimeError::Protocol("malformed dns answer".into()))?;
            if Self::answer_is_benchmark_fake_ip_only(req.qtype, &answer) {
                return Err(RuntimeError::Protocol(
                    "upstream dns returned 198.18.0.0/15 fake-ip".into(),
                ));
            }
            return Ok(!answer.addresses.is_empty());
        }
        req.is_positive_reply(wire)
            .map_err(|e| RuntimeError::Protocol(e.to_string()))
    }

    /// Returns a non-secret summary of active DNS resolver groups and options.
    #[must_use]
    pub fn config_snapshot(&self) -> DnsConfigSnapshot {
        DnsConfigSnapshot {
            ipv6: self.ipv6_enabled(),
            map_a_fake_ip: self.map_a_fake_ip,
            follow_direct_policy: self.follow_direct_policy,
            normal: self.normal.iter().map(DnsResolver::summary_label).collect(),
            direct: self.direct.iter().map(DnsResolver::summary_label).collect(),
            bootstrap: self
                .bootstrap
                .iter()
                .map(DnsResolver::summary_label)
                .collect(),
            domestic_dot: self
                .domestic_dot
                .iter()
                .map(DnsResolver::summary_label)
                .collect(),
            policy_count: self.policy.len(),
            fake_ip_filter_count: self.fake_ip_filters.len(),
            fake_ip_range: self.fake_ip_range.clone(),
        }
    }

    /// Failed encrypted resolver responses for this runtime, including losing
    /// attempts. Counts are independent of listener-level client failures.
    #[must_use]
    pub fn encrypted_reply_errors(&self) -> serde_json::Value {
        let stats = &self.encrypted_reply_errors;
        serde_json::json!({
            "servfail": stats.servfail.load(Ordering::Relaxed),
            "refused": stats.refused.load(Ordering::Relaxed),
            "otherRcode": stats.other_rcode.load(Ordering::Relaxed),
            "invalidReply": stats.invalid.load(Ordering::Relaxed),
            "httpStatus": stats.http_status.load(Ordering::Relaxed),
        })
    }

    /// Returns `(dot_queries, dot_errors, dot_reconnects)` telemetry counters.
    #[must_use]
    pub fn dot_stats(&self) -> (u64, u64, u64) {
        (
            self.dot_queries.load(Ordering::Relaxed),
            self.dot_errors.load(Ordering::Relaxed),
            self.dot_reconnects.load(Ordering::Relaxed),
        )
    }

    /// Proactively establishes the primary encrypted domestic `DoT` multiplexed TLS 1.3 lane
    /// (`223.5.5.5:853` SNI `dns.alidns.com`) in the background so the very first cold `GEOIP`
    /// classification incurs zero TCP/TLS handshake delay.
    pub fn prewarm_domestic_dot(self: &Arc<Self>) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let Some(DnsResolver::Tls {
            connect_ip: Some(ip),
            sni,
            port,
        }) = self.domestic_dot.first().cloned()
        else {
            return;
        };
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let Some(dns) = weak.upgrade() else {
                return;
            };
            let _ = dns
                .ensure_dot_lane(&sni, port, ip, tokio::time::Instant::now() + DNS_IO_TIMEOUT)
                .await;
        });
    }

    /// Returns the most recently sampled kernel `TCP_INFO` from the persistent primary domestic
    /// `DoT` connection (`223.5.5.5#dns.alidns.com`), if that lane is currently open.
    pub async fn latest_primary_domestic_dot_tcp_info(
        &self,
    ) -> Option<(crate::TcpInfoSnapshot, Instant)> {
        let Some(DnsResolver::Tls {
            connect_ip: Some(ip),
            sni,
            port,
        }) = self.domestic_dot.first()
        else {
            return None;
        };
        let key = (sni.clone(), *port, *ip);
        let lane = self.dot_pool.lock().await.get(&key).cloned()?;
        lane.is_usable().then(|| lane.latest_tcp_info()).flatten()
    }

    /// Samples a fresh kernel `TCP_INFO` (`tcpi_rtt`) from the persistent primary domestic `DoT`
    /// connection (`223.5.5.5#dns.alidns.com`) for WP6 CAKE adaptive bufferbloat detection.
    ///
    /// - Reuses the exact WP4 persistent TLS 1.3 lane (never creates an extra connection).
    /// - If an organic WP4 query updated `TCP_INFO` within the last `400 ms`, returns immediately
    ///   with zero extra traffic.
    /// - Otherwise sends a tiny `A` query for `dns.alidns.com` over the existing persistent lane
    ///   so the Linux kernel updates `tcpi_rtt` from the live round-trip ACK.
    pub async fn probe_primary_domestic_dot_tcp_info(
        self: &Arc<Self>,
    ) -> Option<crate::TcpInfoSnapshot> {
        let Some(DnsResolver::Tls {
            connect_ip: Some(ip),
            sni,
            port,
        }) = self.domestic_dot.first().cloned()
        else {
            return None;
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
        let lane = self.ensure_dot_lane(&sni, port, ip, deadline).await.ok()?;
        if let Some((info, at)) = lane.latest_tcp_info()
            && at.elapsed() < Duration::from_millis(400)
            && info.tcpi_rtt > 0
        {
            return Some(info);
        }
        let txid = (self
            .txid_keys
            .hash_one(self.serial.fetch_add(1, Ordering::Relaxed))
            & 0xFFFF) as u16;
        let req = DnsRequest::build_query(&sni, 1, txid).ok()?;
        if lane
            .query(
                &req,
                Duration::from_millis(1200),
                &self.encrypted_reply_errors,
                ip,
            )
            .await
            .is_ok()
            || lane.is_usable()
        {
            return lane.latest_tcp_info().map(|(info, _)| info);
        }
        // Reconnect once if the persistent lane hit server EOF.
        let key = (sni.clone(), port, ip);
        {
            let mut pool = self.dot_pool.lock().await;
            if pool.get(&key).is_some_and(|cur| Arc::ptr_eq(cur, &lane)) {
                pool.remove(&key);
            }
        }
        let retry_deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
        let fresh = self
            .ensure_dot_lane(&sni, port, ip, retry_deadline)
            .await
            .ok()?;
        let txid2 = (self
            .txid_keys
            .hash_one(self.serial.fetch_add(1, Ordering::Relaxed))
            & 0xFFFF) as u16;
        let req2 = DnsRequest::build_query(&sni, 1, txid2).ok()?;
        let _ = fresh
            .query(
                &req2,
                Duration::from_millis(1200),
                &self.encrypted_reply_errors,
                ip,
            )
            .await;
        fresh.latest_tcp_info().map(|(info, _)| info)
    }

    /// Pure-local encrypted domestic `DoT` `A` lookup (`223.5.5.5#dns.alidns.com` primary,
    /// `1.12.12.12#dot.pub` hedged failover after 120 ms or error). Strictly encrypted: NEVER
    /// falls back to plaintext UDP or system DNS.
    pub async fn resolve_domestic_encrypted_a(
        self: &Arc<Self>,
        host: &str,
    ) -> Result<(DnsAnswer, Duration), RuntimeError> {
        let t0 = Instant::now();
        let ans = self.query_domestic_dot_typed(host, 1).await?;
        Ok((ans, t0.elapsed()))
    }

    /// Pure-local encrypted domestic `DoT` `AAAA` lookup for WP4 `tide_cn_real_ip` `DualStack` mode.
    pub async fn resolve_domestic_encrypted_aaaa(
        self: &Arc<Self>,
        host: &str,
    ) -> Result<DnsAnswer, RuntimeError> {
        self.query_domestic_dot_typed(host, 28).await
    }

    async fn query_domestic_dot_typed(
        self: &Arc<Self>,
        host: &str,
        qtype: u16,
    ) -> Result<DnsAnswer, RuntimeError> {
        let txid = self
            .txid_keys
            .hash_one(self.serial.fetch_add(1, Ordering::Relaxed)) as u16;
        let req = DnsRequest::build_query(host, qtype, txid)
            .map_err(|_| RuntimeError::Protocol("invalid dns question".into()))?;
        self.query_domestic_request(&req).await
    }

    async fn query_domestic_request(&self, req: &DnsRequest) -> Result<DnsAnswer, RuntimeError> {
        // Standalone domestic classification and AAAA queries have no cache
        // leader. The direct lookup calls the inner method under its own guard.
        let generation = self.generation.load(Ordering::Acquire);
        self.current_lookup(|| self.query_domestic_request_inner(req, true), generation)
            .await
    }

    async fn query_domestic_request_inner(
        &self,
        req: &DnsRequest,
        allow_recovery: bool,
    ) -> Result<DnsAnswer, RuntimeError> {
        if self.domestic_dot.is_empty() {
            return Err(RuntimeError::Protocol("no domestic DoT resolvers".into()));
        }
        let start = tokio::time::Instant::now();
        let generation = self.generation.load(Ordering::Acquire);
        let deadline = start + DOMESTIC_DOT_TOTAL_TIMEOUT;
        let wake_backup = tokio::sync::Notify::new();
        let budget = dot_repair::Budget::new(req, generation, allow_recovery);

        // The second pinned endpoint starts only on primary failure or a stall.
        // Poll both in this task so a selected answer cancels all losing work.
        let query_one = async |index, server: &DnsResolver| {
            if index != 0 {
                let _ = tokio::time::timeout_at(
                    start + DOMESTIC_DOT_HEDGE_DELAY,
                    wake_backup.notified(),
                )
                .await;
                if self.generation.load(Ordering::Acquire) != generation {
                    return Err(RuntimeError::Timeout.into());
                }
            }
            let result = match server {
                DnsResolver::Tls {
                    connect_ip: Some(ip),
                    sni,
                    port,
                } => {
                    self.query_dot_addresses_with_deadline(
                        req,
                        sni,
                        *port,
                        &[*ip],
                        deadline,
                        budget.as_ref(),
                    )
                    .await
                }
                _ => Err(
                    RuntimeError::Protocol("domestic resolver must be IP-pinned DoT".into()).into(),
                ),
            };
            if index == 0 {
                wake_backup.notify_one();
            }
            result
        };
        let peers = self
            .domestic_dot
            .iter()
            .take(2)
            .enumerate()
            .map(|(index, server)| {
                let exchange = query_one(index, server);
                Box::pin(async move { (server, exchange.await) })
            })
            .collect();
        let wire = tokio::time::timeout_at(
            deadline,
            self.race_peers(
                req,
                peers,
                start,
                generation,
                allow_recovery,
                peers::Pool::PinnedDomestic,
            ),
        )
        .await
        .map_err(|_| RuntimeError::Timeout)??;
        req.parse_address_answer(&wire)
            .map_err(|_| RuntimeError::Protocol("malformed dot answer".into()))
    }

    /// Returns a reusable `DoH` connection to the multi-stream pool (up to 6 concurrent warm
    /// TLS connections per upstream) unless the network changed since the query started.
    async fn return_doh_stream(&self, key: DohPoolKey, stream: DohStream, generation: u64) {
        const MAX_STREAMS_PER_UPSTREAM: usize = 6;
        let mut pool = self.doh_pool.lock().await;
        if self.generation.load(Ordering::Acquire) == generation {
            let now = Instant::now();
            if pool.len() >= MAX_DOH_POOL_ENTRIES && !pool.contains_key(&key) {
                pool.retain(|_, list| {
                    list.retain(|(_, ts, _)| now.duration_since(*ts) <= Duration::from_secs(25));
                    !list.is_empty()
                });
                if pool.len() >= MAX_DOH_POOL_ENTRIES
                    && let Some(oldest) = pool
                        .iter()
                        .filter_map(|(k, list)| {
                            list.iter()
                                .map(|(_, ts, _)| *ts)
                                .min()
                                .map(|t| (k.clone(), t))
                        })
                        .min_by_key(|(_, t)| *t)
                        .map(|(k, _)| k)
                {
                    pool.remove(&oldest);
                }
            }
            let list = pool.entry(key).or_default();
            list.retain(|(_, ts, _)| now.duration_since(*ts) <= Duration::from_secs(25));
            if list.len() >= MAX_STREAMS_PER_UPSTREAM {
                list.remove(0);
            }
            list.push((stream, now, SystemTime::now()));
        }
    }

    pub fn ipv6_enabled(&self) -> bool {
        self.ipv6.load(Ordering::Acquire)
    }

    /// Synchronizes IPv6 query/AAAA handling at runtime (e.g., when `OpenWrt` `ipv6_mode=dual_stack`
    /// overrides a converted subscription's default `ipv6: false`).
    pub fn set_ipv6_enabled(&self, enabled: bool) {
        self.ipv6.store(enabled, Ordering::Release);
    }

    pub fn fake_ip_range(&self) -> Option<&str> {
        self.fake_ip_range.as_deref()
    }

    /// Synchronously invalidates the DNS LRU cache and increments generation so the very first
    /// packet after sleep-wake or Wi-Fi ↔ 5G handoff never observes stale pre-sleep answers.
    pub fn clear_cache_sync(&self) {
        self.cache.drain(Some(&self.generation));
        self.recovery.invalidated.notify_waiters();
        self.dot_dial_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Flushes persistent `DoH`/`DoT` keep-alive connections and DNS caches on Wi-Fi ↔ 5G switch
    /// so stale ISP answers or dead carrier sockets never linger across network handoffs.
    pub async fn clear_on_network_change(&self) {
        self.clear_cache_sync();
        self.finish_network_change().await;
    }

    /// Collect old sockets even when the next query has not arrived yet.
    /// A checkout that beat this call has already performed the same work.
    pub(crate) async fn finish_network_change(&self) {
        drop(self.doh_pool.lock().await);
        drop(self.dot_pool.lock().await);
    }

    /// Reclaim stored answers and idle encrypted sockets during sleep or
    /// memory pressure. Do not cancel lookups or rewarm any resolver.
    pub async fn release_idle(&self) {
        self.cache.drain(None);
        self.doh_pool.lock().await.clear();
        // Each active multiplexed query keeps its own Arc. Preserve the
        // shared lane for replies, followers and a possible quiet-lane repair.
        self.dot_pool
            .lock()
            .await
            .retain(|_, lane| Arc::strong_count(lane) > 1);
        self.dot_dial_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, lock| Arc::strong_count(lock) > 1);
    }

    /// Returns `true` when an A query for `name` should be answered synthetically from `FakeIpPool`,
    /// honoring an optional per-domain `WRL v1` `@dns(...)` policy override.
    pub fn should_fake_ip_with_override(
        &self,
        name: &str,
        qtype: u16,
        dns_override: Option<lave_core::wrl::WrlDnsMode>,
    ) -> bool {
        if qtype != 1 || self.has_host_override(name) {
            return false;
        }
        match dns_override {
            Some(lave_core::wrl::WrlDnsMode::Fake) => true,
            Some(
                lave_core::wrl::WrlDnsMode::Direct
                | lave_core::wrl::WrlDnsMode::Real
                | lave_core::wrl::WrlDnsMode::Proxy,
            ) => false,
            Some(lave_core::wrl::WrlDnsMode::Default) | None => self.should_fake_ip(name, qtype),
        }
    }

    /// Returns `true` when an A query for `name` should be answered synthetically from `FakeIpPool`.
    pub fn should_fake_ip(&self, name: &str, qtype: u16) -> bool {
        if qtype != 1 || !self.map_a_fake_ip || self.hosts.contains_key(name) {
            return false;
        }
        !self
            .fake_ip_filters
            .iter()
            .any(|filter| filter.matches(name))
    }

    fn select_resolvers(&self, name: &str, purpose: DnsPurpose) -> &[DnsResolver] {
        if purpose == DnsPurpose::ProxyServer && !self.proxy.is_empty() {
            return &self.proxy;
        }
        if purpose == DnsPurpose::Direct && !self.direct.is_empty() && !self.follow_direct_policy {
            return &self.direct;
        }
        if let Some(group) = self.policy_resolvers(name) {
            return group;
        }
        if purpose == DnsPurpose::Direct && !self.direct.is_empty() {
            &self.direct
        } else {
            &self.normal
        }
    }

    fn policy_resolvers(&self, name: &str) -> Option<&[DnsResolver]> {
        for (pattern, group) in &self.policy {
            if let Some(suffix) = pattern.strip_prefix("+.") {
                if name == suffix
                    || name
                        .strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('.'))
                {
                    return Some(group);
                }
            } else if pattern == name {
                return Some(group);
            }
        }
        None
    }

    /// Resolves only IPv4 (`A`) addresses for `host` (used for IPv6-unreachable direct fallback).
    pub async fn resolve_v4_only(
        self: &Arc<Self>,
        host: &str,
        purpose: DnsPurpose,
    ) -> Result<Vec<IpAddr>, RuntimeError> {
        if let Ok(IpAddr::V4(v4)) = host.parse::<IpAddr>() {
            return Ok(vec![IpAddr::V4(v4)]);
        }
        let name = Domain::normalize_cow(host)
            .map_err(|_| RuntimeError::Protocol("invalid dns host".into()))?;
        let generation = self.generation.load(Ordering::Acquire);
        let ans = self
            .address_in(&name, purpose, CacheQuery::Wire(1), Some(generation))
            .await?;
        if self.generation.load(Ordering::Acquire) != generation {
            return Err(RuntimeError::Timeout);
        }
        if ans.data.addresses.is_empty() {
            return Err(RuntimeError::Protocol("no IPv4 DNS addresses".into()));
        }
        Ok(ans.into_ips())
    }

    /// Poll AAAA before A so even an immediate A cache hit starts the other
    /// family's singleflight. Keep IPv4 preference if AAAA finishes first.
    pub(crate) async fn dual_candidates<'a>(
        self: &'a Arc<Self>,
        name: &str,
        purpose: DnsPurpose,
    ) -> (Vec<IpAddr>, Option<PendingIpv6<'a>>) {
        self.dual_candidates_for(name, purpose, false).await
    }

    async fn dual_candidates_for<'a>(
        self: &'a Arc<Self>,
        name: &str,
        purpose: DnsPurpose,
        bootstrap: bool,
    ) -> FamilyAnswers<'a> {
        // Resolver TLS can use a late address while the first handshake
        // is still in progress, without delaying it.
        let window = if bootstrap {
            RESOLVER_CONNECT_STAGGER * 2
        } else {
            RESOLVE_V6_AFTER_V4_DELAY
        };
        let generation = self.generation.load(Ordering::Acquire);
        let ask = |qtype| {
            let query = if bootstrap {
                CacheQuery::Bootstrap(qtype)
            } else {
                CacheQuery::Wire(qtype)
            };
            self.address_in(name, purpose, query, Some(generation))
        };
        let result = self
            .collect_families(ask(28), ask(1), window, generation)
            .await;
        if self.generation.load(Ordering::Acquire) != generation {
            return (Vec::new(), None);
        }
        result.unwrap_or_default()
    }

    // At most one answer is positive here. NXDOMAIN and a matched refusal
    // stop host recovery. NODATA rules out only the family that answered.
    fn settled_families(
        four: Option<AnswerResult>,
        six: Option<AnswerResult>,
    ) -> FamilyResult<'static> {
        let mut terminal = false;
        let mut failed = None;
        for (family, answer) in [(AddressFamilies::V4, four), (AddressFamilies::V6, six)] {
            match answer {
                Some(Ok(a)) if a.first().is_some() => return Ok((a.into_ips(), None)),
                Some(Ok(a)) => terminal |= a.data.rcode == 3,
                Some(Err(RuntimeError::Rejected | RuntimeError::SilentDrop)) => terminal = true,
                Some(Err(_)) => {
                    failed = Some(if failed.is_some() {
                        AddressFamilies::Both
                    } else {
                        family
                    });
                }
                None => {}
            }
        }
        if let Some(missing) = failed
            && !terminal
        {
            Err(missing)
        } else {
            Ok((Vec::new(), None))
        }
    }

    async fn collect_families<'a>(
        &'a self,
        mut v6: PendingAnswer<'a>,
        mut v4: PendingAnswer<'a>,
        v6_window: Duration,
        generation: u64,
    ) -> FamilyResult<'a> {
        tokio::select! {
            biased;
            res6 = &mut v6 => {
                let six = match res6 {
                    Ok(a) if a.first().is_some() => a,
                    other => return Self::settled_families(Some(v4.await), Some(other)),
                };
                let four = match v4 {
                    PendingAnswer::Ready(answer) => answer.into_inner().ok(),
                    PendingAnswer::Waiting(lookup) => {
                        timeout(RESOLVE_V4_AFTER_V6_DELAY, lookup).await.ok().and_then(Result::ok)
                    }
                };
                let out = match four {
                    Some(ans) if ans.first().is_some() => ans.with_ipv6(&six),
                    _ => six.into_ips(),
                };
                Ok((out, None))
            }
            res4 = &mut v4 => {
                let four = match res4 {
                    Ok(a) if a.first().is_some() => a,
                    other => return Self::settled_families(Some(other), Some(v6.await)),
                };
                Ok((four.into_ips(), Some(PendingIpv6 {
                    answer: v6,
                    deadline: tokio::time::Instant::now() + v6_window,
                    generation: &self.generation,
                    started: generation,
                })))
            }
        }
    }

    /// Resolves all real IPv4 (and optionally IPv6) addresses for `host`, using the bounded LRU
    /// cache, singleflight coalescing, and Stale-While-Revalidate background refresh.
    pub async fn resolve(
        self: &Arc<Self>,
        host: &str,
        purpose: DnsPurpose,
    ) -> Result<Vec<IpAddr>, RuntimeError> {
        let generation = self.generation.load(Ordering::Acquire);
        let (mut ips, tail) = self.resolve_candidates(host, purpose, generation).await?;
        if let Some(v6) = tail {
            ips.extend(v6.collect().await);
        }
        // A may have arrived before the network changed while AAAA was pending.
        if self.generation.load(Ordering::Acquire) != generation {
            return Err(RuntimeError::Timeout);
        }
        Ok(ips)
    }

    /// Single-peer UDP needs only the initial batch. A late AAAA cannot
    /// precede a usable A. Dropping this waiter leaves the shared lookup
    /// running for other callers and the cache.
    pub(crate) async fn proxy_datagram_candidates(
        self: &Arc<Self>,
        host: &str,
    ) -> Result<Vec<IpAddr>, RuntimeError> {
        let generation = self.generation.load(Ordering::Acquire);
        let (initial, _) = self
            .resolve_candidates(host, DnsPurpose::ProxyServer, generation)
            .await?;
        Ok(initial)
    }

    /// TCP entry dials can begin once A is usable and still try a late
    /// AAAA. Callers that need the complete list use `resolve()`.
    pub(crate) async fn proxy_candidates(
        self: &Arc<Self>,
        host: &str,
    ) -> Result<crate::dial::Candidates<'_>, RuntimeError> {
        let generation = self.generation.load(Ordering::Acquire);
        let (initial, tail) = self
            .resolve_candidates(host, DnsPurpose::ProxyServer, generation)
            .await?;
        Ok(crate::dial::Candidates {
            initial: initial.into(),
            tail: tail.map(|v6| Box::pin(v6.collect()) as crate::dial::AddressTail<'_>),
        })
    }

    async fn resolve_candidates(
        self: &Arc<Self>,
        host: &str,
        purpose: DnsPurpose,
        generation: u64,
    ) -> Result<FamilyAnswers<'_>, RuntimeError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok((vec![ip], None));
        }
        let name = Domain::normalize_cow(host)
            .map_err(|_| RuntimeError::Protocol("invalid dns host".into()))?;
        let ipv6 = self.ipv6_enabled();
        let ask = |qtype| {
            let query = if purpose == DnsPurpose::ProxyServer {
                CacheQuery::ProxyHost(qtype)
            } else {
                CacheQuery::Wire(qtype)
            };
            self.address_in(&name, purpose, query, Some(generation))
        };
        let answer = if ipv6 {
            self.collect_families(ask(28), ask(1), RESOLVE_V6_AFTER_V4_DELAY, generation)
                .await
        } else {
            Self::settled_families(Some(ask(1).await), None)
        };
        if self.generation.load(Ordering::Acquire) != generation {
            return Err(RuntimeError::Timeout);
        }
        if let Ok((ips, tail)) = answer {
            if !ips.is_empty() {
                return Ok((ips, tail));
            }
        } else if let Err(families) = answer
            && purpose == DnsPurpose::ProxyServer
        {
            let recovered = self
                .address_in(
                    &name,
                    purpose,
                    CacheQuery::ProxyFallback(families),
                    Some(generation),
                )
                .await;
            if self.generation.load(Ordering::Acquire) != generation {
                return Err(RuntimeError::Timeout);
            }
            if let Ok(ans) = recovered
                && ans.first().is_some()
            {
                return Ok((ans.into_ips(), None));
            }
        }
        Err(RuntimeError::Protocol("no DNS addresses".into()))
    }

    /// Returns a single preferred address (IPv4 first, racing IPv6 after 50ms when enabled).
    pub async fn preferred_address(
        self: &Arc<Self>,
        host: &str,
        purpose: DnsPurpose,
    ) -> Result<IpAddr, RuntimeError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(ip);
        }
        let name = Domain::normalize_cow(host)
            .map_err(|_| RuntimeError::Protocol("invalid dns host".into()))?;
        let generation = self.generation.load(Ordering::Acquire);
        let result = self.preferred_in(&name, purpose, generation).await;
        if self.generation.load(Ordering::Acquire) != generation {
            return Err(RuntimeError::Timeout);
        }
        result
    }

    async fn preferred_in(
        self: &Arc<Self>,
        name: &str,
        purpose: DnsPurpose,
        generation: u64,
    ) -> Result<IpAddr, RuntimeError> {
        let ask = |qtype| self.address_in(name, purpose, CacheQuery::Wire(qtype), Some(generation));
        if !self.ipv6_enabled() {
            let ans = ask(1).await?;
            return ans
                .first()
                .ok_or_else(|| RuntimeError::Protocol("no IPv4 DNS address".into()));
        }
        // Stagger only while A is genuinely outstanding. A negative cache hit
        // or a fast NODATA response must not add 50 ms to an IPv6-only route.
        let first_ip = |answer: AddressReply| {
            answer
                .first()
                .ok_or_else(|| RuntimeError::Protocol("no DNS address".into()))
        };
        let first = match ask(1) {
            PendingAnswer::Ready(answer) => answer.into_inner(),
            PendingAnswer::Waiting(mut v4) => {
                let Ok(result) = timeout(RESOLVE_V4_AFTER_V6_DELAY, &mut v4).await else {
                    let mut v6 = ask(28);
                    return tokio::select! {
                        biased;
                        res = &mut v4 => match res.ok().and_then(|a| a.first()) {
                            Some(ip) => Ok(ip),
                            None => v6.await.and_then(first_ip),
                        },
                        res = &mut v6 => match res.ok().and_then(|a| a.first()) {
                            Some(ip) => Ok(ip),
                            None => v4.await.and_then(first_ip),
                        }
                    };
                };
                result
            }
        };
        if let Some(ip) = first.ok().and_then(|a| a.first()) {
            return Ok(ip);
        }
        ask(28).await.and_then(first_ip)
    }

    /// Forwards a raw DNS query packet for the virtual tunnel.
    /// Returns `Ok(None)` if fake-IP mapping should handle this A query locally.
    pub async fn reply_for_tunnel(
        self: &Arc<Self>,
        query: &[u8],
    ) -> Result<Option<Vec<u8>>, RuntimeError> {
        let req = DnsRequest::parse_wire(query)
            .map_err(|_| RuntimeError::Protocol("malformed dns query".into()))?;
        if self.should_fake_ip(&req.name, req.qtype) {
            return Ok(None);
        }
        Ok(Some(self.reply_request(&req, DnsPurpose::Routing).await?))
    }

    /// Forwards a raw DNS query packet (always returning a real wire reply; never fake-IP).
    pub async fn reply(
        self: &Arc<Self>,
        query: &[u8],
        purpose: DnsPurpose,
    ) -> Result<Vec<u8>, RuntimeError> {
        let req = DnsRequest::parse_wire(query)
            .map_err(|_| RuntimeError::Protocol("malformed dns query".into()))?;
        self.reply_request(&req, purpose).await
    }

    /// Answer a validated real-IP question inline without waiting for a cache
    /// lock, acquiring an upstream permit or launching any work. Busy shards,
    /// large replies, misses and refreshes use the regular async path.
    pub fn try_cached_reply(&self, req: &DnsRequest, purpose: DnsPurpose) -> Option<Vec<u8>> {
        if !matches!(req.qtype, 1 | 28) {
            return None;
        }
        if req.qtype == 28 && !self.ipv6_enabled() {
            return Some(req.build_response(&[], 0));
        }
        let answer = match self.resolve_host_override(&req.name, req.qtype).ok()? {
            HostLookup::Literal(ans) => AddressReply::fresh(Arc::new(ans)),
            HostLookup::Name(name) => {
                let key = CacheKey {
                    name: name.as_ref(),
                    purpose,
                    query: CacheQuery::Wire(req.qtype),
                };
                let mut shard = self.cache.shard(key.name).try_lock().ok()?;
                let (data, ttl, refresh) =
                    shard.cached(key, Instant::now(), self.can_borrow_routing(purpose, false))?;
                if refresh {
                    return None;
                }
                AddressReply { data, ttl }
            }
        };
        (answer.data.addresses.len() <= 64).then(|| answer.wire(req))
    }

    /// Reuse an already validated query from the packet engine or DNS listener.
    /// Callers with raw input should use [`Self::reply`].
    pub async fn reply_request(
        self: &Arc<Self>,
        req: &DnsRequest,
        purpose: DnsPurpose,
    ) -> Result<Vec<u8>, RuntimeError> {
        self.reply_request_with_source(req, purpose)
            .await
            .map(|(wire, _)| wire)
    }

    /// Answer a validated query with provenance for listener health accounting.
    pub async fn reply_request_with_source(
        self: &Arc<Self>,
        req: &DnsRequest,
        purpose: DnsPurpose,
    ) -> Result<(Vec<u8>, DnsReplySource), RuntimeError> {
        if req.qtype == 1 || req.qtype == 28 {
            if req.qtype == 28 && !self.ipv6_enabled() {
                return Ok((req.build_response(&[], 0), DnsReplySource::Local));
            }
            // Only the singleflight leader may run fallbacks. A stale hit that
            // schedules a background refresh is not evidence of recovery.
            let pending = self.address_answer(&req.name, req.qtype, purpose, false);
            let source = match &pending {
                PendingAnswer::Ready(_) => DnsReplySource::Local,
                PendingAnswer::Waiting(_) => DnsReplySource::Upstream,
            };
            return match pending.await {
                Ok(ans) => Ok((ans.wire(req), source)),
                Err(_) if self.has_host_override(&req.name) => {
                    Ok((req.build_response(&[], 0), DnsReplySource::Local))
                }
                Err(err) => Err(err),
            };
        }
        let servers = self.select_resolvers(&req.name, purpose);
        // Do not embed every upstream transport in an A/AAAA cache hit.
        let generation = self.generation.load(Ordering::Acquire);
        let wire = Box::pin(self.current_lookup(|| self.ask_pool(req, servers, false), generation))
            .await?;
        // System synthesizes NODATA for unsupported types. In a mixed pool
        // only attribute a positive answer to the network with certainty.
        let source = if servers.contains(&DnsResolver::System)
            && !req.is_positive_reply(&wire).unwrap_or(false)
        {
            DnsReplySource::Local
        } else {
            DnsReplySource::Upstream
        };
        Ok((wire, source))
    }

    // Only a failure of *every* configured pool permits an OS lookup. A
    // valid negative answer is terminal. Reading OpenWrt WAN DNS directly
    // remains restricted to resolver-host bootstrap.
    async fn system_after_error(
        &self,
        req: &DnsRequest,
        servers: &[DnsResolver],
        allow_wan_bootstrap: bool,
        error: RuntimeError,
    ) -> Result<DnsAnswer, RuntimeError> {
        if !matches!(error, RuntimeError::Rejected | RuntimeError::SilentDrop)
            && matches!(req.qtype, 1 | 28)
            && !servers.contains(&DnsResolver::System)
            && let Ok(_permit) = self.system_fallback_permits.try_acquire()
            && let Ok(wire) = self.query_system(req, allow_wan_bootstrap).await
        {
            return Self::parse_answer(req, &wire);
        }
        Err(error)
    }

    fn parse_answer(req: &DnsRequest, wire: &[u8]) -> Result<DnsAnswer, RuntimeError> {
        req.parse_address_answer(wire)
            .map_err(|_| RuntimeError::Protocol("malformed dns answer".into()))
    }

    async fn fetch_and_store_cache(
        self: &Arc<Self>,
        key: CacheKey,
        token: u64,
        sender: AnswerSender,
        generation: u64,
    ) {
        // Guaranteed cleanup of `state.inflight` on every exit path (normal, error, cancel, panic).
        let mut inflight_guard = InflightGuard {
            dns: self,
            key: Some(key.clone()),
            token,
        };

        let txid = self
            .txid_keys
            .hash_one(self.serial.fetch_add(1, Ordering::Relaxed)) as u16;
        let lookup = || async {
            let qtype = match key.query {
                CacheQuery::ProxyFallback(families) => {
                    return Box::pin(self.resolve_system_fallback(&key.name, families)).await;
                }
                CacheQuery::Bootstrap(q) | CacheQuery::Wire(q) | CacheQuery::ProxyHost(q) => q,
            };
            let req = DnsRequest::build_query(&key.name, qtype, txid)
                .map_err(|_| RuntimeError::Protocol("invalid dns question".into()))?;

            let servers = if key.query.bootstrap() {
                &self.bootstrap
            } else {
                self.select_resolvers(&key.name, key.purpose)
            };
            if key.purpose == DnsPurpose::Direct
                && !key.query.bootstrap()
                && matches!(qtype, 1 | 28)
            {
                return self.direct_answer(&req, servers, generation, &sender).await;
            }
            match self.ask_pool(&req, servers, key.query.bootstrap()).await {
                Ok(wire) => Self::parse_answer(&req, &wire),
                // The node caller can still receive an answer from the other
                // family. It owns the only full-host fallback.
                Err(err) if matches!(key.query, CacheQuery::ProxyHost(_)) => Err(err),
                // Routing determines which rule applies. Never disclose the name to OS DNS.
                Err(err) if key.purpose == DnsPurpose::Routing && !key.query.bootstrap() => {
                    Err(err)
                }
                Err(err) => {
                    self.system_after_error(&req, servers, key.query.bootstrap(), err)
                        .await
                }
            }
        };
        let outcome = self.current_lookup(lookup, generation).await.map(Arc::new);

        if key.query.fallback() {
            self.recovery.node_result(
                outcome.is_ok(),
                self.generation.load(Ordering::Acquire) != generation,
            );
        } else if outcome.is_err() {
            self.recovery
                .address_failure(key.purpose, key.query.bootstrap(), false);
        }
        let cacheable = outcome.as_ref().ok().filter(|answer| {
            self.generation.load(Ordering::Acquire) == generation
                && answer.addresses.len() <= 64
                && ((!answer.addresses.is_empty() && answer.ttl > 0)
                    || (answer.addresses.is_empty() && (answer.rcode == 0 || answer.rcode == 3)))
        });
        self.cache.complete(key, token, cacheable.cloned());
        inflight_guard.key = None;
        let _ = sender.send(Some(outcome));
    }

    fn resolve_host_override<'a>(
        &self,
        name: &'a str,
        qtype: u16,
    ) -> Result<HostLookup<'a>, RuntimeError> {
        let mut resolved_name = Cow::Borrowed(name);
        let plugin_hosts = self.plugin_hosts.load();
        if !self.hosts.is_empty() || !plugin_hosts.is_empty() {
            let mut visited = HashSet::new();
            while let Some(values) = plugin_hosts
                .lookup(resolved_name.as_ref())
                .or_else(|| self.hosts.get(resolved_name.as_ref()).map(Vec::as_slice))
            {
                if !visited.insert(resolved_name.clone()) || visited.len() > 16 {
                    return Err(RuntimeError::Protocol("hosts alias cycle".into()));
                }
                let literals: Vec<IpAddr> = values
                    .iter()
                    .filter_map(|v| v.parse::<IpAddr>().ok())
                    .collect();
                if literals.len() == values.len() {
                    let filtered = literals
                        .into_iter()
                        .filter(|ip| (qtype == 1 && ip.is_ipv4()) || (qtype == 28 && ip.is_ipv6()))
                        .collect();
                    return Ok(HostLookup::Literal(DnsAnswer {
                        addresses: filtered,
                        ttl: 60,
                        rcode: 0,
                    }));
                }
                if values.len() != 1 {
                    return Err(RuntimeError::Protocol("invalid hosts alias".into()));
                }
                resolved_name = Cow::Owned(
                    Domain::normalize_cow(&values[0])
                        .map_err(|_| RuntimeError::Protocol("invalid hosts alias domain".into()))?
                        .into_owned(),
                );
            }
        }

        Ok(HostLookup::Name(resolved_name))
    }

    /// Detached leaders keep a query alive across waiter cancellation. Both
    /// proactive and stale refreshes share this same singleflight table.
    fn join_lookup(
        self: &Arc<Self>,
        state: &mut CacheState,
        key: &CacheKey,
        background: bool,
    ) -> (AnswerReceiver, bool) {
        if let Some((_, rx)) = state.inflight.get(key)
            && rx.has_changed().is_ok()
        {
            if key.query.fallback() {
                self.recovery.node_join();
            }
            return (rx.clone(), true);
        }
        let (tx, rx) = watch::channel(None);
        let tok = self.serial.fetch_add(1, Ordering::Relaxed);
        state.inflight.insert(key.clone(), (tok, rx.clone()));
        let key = key.clone();
        // A detached leader can first be polled on the next network.
        let generation = self.generation.load(Ordering::Acquire);
        let weak = Arc::downgrade(self);
        let keepalive = (!background).then(|| Arc::clone(self));
        tokio::spawn(async move {
            if let Some(dns) = keepalive.or_else(|| weak.upgrade()) {
                dns.fetch_and_store_cache(key, tok, tx, generation).await;
            }
        });
        (rx, false)
    }

    fn can_borrow_routing(&self, purpose: DnsPurpose, bootstrap: bool) -> bool {
        purpose == DnsPurpose::Direct
            && !bootstrap
            && self.direct.is_empty()
            && !self.prefer_domestic_dot_for_direct.load(Ordering::Acquire)
    }

    fn address_answer<'a>(
        self: &'a Arc<Self>,
        name: &str,
        qtype: u16,
        purpose: DnsPurpose,
        bootstrap: bool,
    ) -> PendingAnswer<'a> {
        self.address_in(
            name,
            purpose,
            if bootstrap {
                CacheQuery::Bootstrap(qtype)
            } else {
                CacheQuery::Wire(qtype)
            },
            None,
        )
    }

    fn address_in<'a>(
        self: &'a Arc<Self>,
        name: &str,
        purpose: DnsPurpose,
        query: CacheQuery,
        generation: Option<u64>,
    ) -> PendingAnswer<'a> {
        let qtype = match query {
            CacheQuery::Wire(q) | CacheQuery::Bootstrap(q) | CacheQuery::ProxyHost(q) => q,
            CacheQuery::ProxyFallback(AddressFamilies::V6) => 28,
            CacheQuery::ProxyFallback(_) => 1,
        };
        let resolved = match self.resolve_host_override(name, qtype) {
            Ok(HostLookup::Name(n)) => n,
            Ok(HostLookup::Literal(ans)) => {
                return PendingAnswer::ready(Ok(AddressReply::fresh(Arc::new(ans))));
            }
            Err(e) => return PendingAnswer::ready(Err(e)),
        };
        let borrow_routing = self.can_borrow_routing(purpose, query.bootstrap());
        let key = CacheKey {
            name: resolved.as_ref(),
            purpose,
            query,
        };
        let mut state = self.cache.for_name(key.name);
        // The shard is held across the epoch check and flight registration.
        if generation.is_some_and(|g| self.generation.load(Ordering::Acquire) != g) {
            return PendingAnswer::ready(Err(RuntimeError::Timeout));
        }
        if let Some((answer, ttl, refresh)) = state.cached(key, Instant::now(), borrow_routing) {
            if refresh {
                let key = CacheKey {
                    name: resolved.into_owned(),
                    purpose,
                    query,
                };
                self.join_lookup(&mut state, &key, true);
            }
            drop(state);
            return PendingAnswer::ready(Ok(AddressReply { data: answer, ttl }));
        }
        let key = CacheKey {
            name: resolved.into_owned(),
            purpose,
            query,
        };
        let (mut rx, shared) = self.join_lookup(&mut state, &key, false);
        drop(state);
        PendingAnswer::Waiting(Box::pin(async move {
            while rx.borrow().is_none() {
                if rx.changed().await.is_err() {
                    let mut state = self.cache.for_name(&key.name);
                    if state
                        .inflight
                        .get(&key)
                        .is_some_and(|(_, cur)| cur.has_changed().is_err())
                    {
                        state.inflight.remove(&key);
                    }
                    return Err(RuntimeError::Protocol("dns singleflight canceled".into()));
                }
            }
            match rx.borrow().as_ref() {
                Some(Ok(answer)) => Ok(AddressReply::fresh(Arc::clone(answer))),
                Some(Err(error)) => {
                    if shared && !key.query.fallback() {
                        self.recovery
                            .address_failure(key.purpose, key.query.bootstrap(), true);
                    }
                    Err(copy_lookup_error(error))
                }
                None => Err(RuntimeError::Protocol("dns singleflight empty".into())),
            }
        }))
    }

    async fn ask_pool(
        self: &Arc<Self>,
        req: &DnsRequest,
        servers: &[DnsResolver],
        allow_wan_bootstrap: bool,
    ) -> Result<Vec<u8>, RuntimeError> {
        self.ask_pool_inner(req, servers, allow_wan_bootstrap, peers::Stage::Ordinary)
            .await
    }

    async fn ask_pool_inner(
        self: &Arc<Self>,
        req: &DnsRequest,
        servers: &[DnsResolver],
        allow_wan_bootstrap: bool,
        stage: peers::Stage<'_>,
    ) -> Result<Vec<u8>, RuntimeError> {
        if servers.is_empty() {
            return Err(RuntimeError::Protocol("empty dns resolver pool".into()));
        }
        let allow_recovery = !matches!(stage, peers::Stage::Preferred(_));
        let start = tokio::time::Instant::now();
        let generation = self.generation.load(Ordering::Acquire);
        let transport =
            dot_repair::Budget::new(req, generation, allow_recovery && !allow_wan_bootstrap);
        let transport = transport.as_ref();
        if let [server] = servers {
            let wire = match self
                .exchange(req, server, allow_wan_bootstrap, transport)
                .await
            {
                Ok(wire) => wire,
                Err(ExchangeError::ServFail(target)) if allow_recovery => {
                    return Box::pin(self.recover(
                        req,
                        server,
                        target,
                        start,
                        generation,
                        RetryTiming::Normal,
                    ))
                    .await;
                }
                Err(error) => return Err(error.into()),
            };
            return Self::checked_answer(req, wire);
        }
        let peers = servers
            .iter()
            .map(|r| {
                Box::pin(async move {
                    (
                        r,
                        self.exchange(req, r, allow_wan_bootstrap, transport).await,
                    )
                })
            })
            .collect();
        self.race_peers(
            req,
            peers,
            start,
            generation,
            allow_recovery,
            match stage {
                peers::Stage::Preferred(p) => peers::Pool::Preferred(p),
                peers::Stage::Ordinary => peers::Pool::Standard(transport, servers, None),
                peers::Stage::FinalDirect(sender) => {
                    peers::Pool::Standard(transport, servers, Some(sender))
                }
            },
        )
        .await
    }

    fn checked_answer(req: &DnsRequest, wire: Vec<u8>) -> Result<Vec<u8>, RuntimeError> {
        Self::positive_answer(req, &wire)?;
        Ok(wire)
    }

    async fn exchange(
        self: &Arc<Self>,
        req: &DnsRequest,
        resolver: &DnsResolver,
        allow_wan_bootstrap: bool,
        transport: Option<&dot_repair::Budget>,
    ) -> ExchangeResult {
        match resolver {
            DnsResolver::System => self
                .query_system(req, allow_wan_bootstrap)
                .await
                .map_err(Into::into),
            DnsResolver::Udp(ip, port) => query_plain_udp_tcp(req, *ip, *port)
                .await
                .map_err(Into::into),
            DnsResolver::Tls {
                connect_ip,
                sni,
                port,
            } => {
                let addrs = self.encrypted_targets(sni, *connect_ip).await?;
                self.query_dot_addresses(req, sni, *port, addrs, transport)
                    .await
            }
            DnsResolver::Https { host, port, path } => {
                let addrs = self.encrypted_targets(host, host.parse().ok()).await?;
                self.query_doh_addresses(req, host, *port, path, addrs)
                    .await
            }
        }
    }

    // Only the configured resolver's own name goes to the bootstrap pool.
    // Never expand a literal endpoint or bypass the profile's IPv6 switch.
    async fn encrypted_targets<'a>(
        self: &'a Arc<Self>,
        host: &str,
        literal: Option<IpAddr>,
    ) -> Result<ResolverAddresses<'a>, RuntimeError> {
        if let Some(ip) = literal {
            return Ok(ResolverAddresses::new(&[ip]));
        }
        let addresses = if self.ipv6_enabled() {
            let (ips, tail) = self
                .dual_candidates_for(host, DnsPurpose::Routing, true)
                .await;
            let mut result = ResolverAddresses::new(&ips);
            result.tail = tail;
            result
        } else {
            let answer = self
                .address_answer(host, 1, DnsPurpose::Routing, true)
                .await?;
            ResolverAddresses::new(&answer.data.addresses)
        };
        if addresses.len == 0 {
            return Err(RuntimeError::Protocol(
                "encrypted resolver bootstrap resolved no IP".into(),
            ));
        }
        Ok(addresses)
    }

    async fn query_system(
        &self,
        req: &DnsRequest,
        allow_wan_bootstrap: bool,
    ) -> Result<Vec<u8>, RuntimeError> {
        let wan_servers: Vec<SocketAddr> = if allow_wan_bootstrap {
            parse_openwrt_wan_resolvers()
                .into_iter()
                .map(|ip| SocketAddr::new(ip, 53))
                .collect()
        } else {
            Vec::new()
        };
        self.query_system_with_wan_servers(req, allow_wan_bootstrap, &wan_servers)
            .await
    }

    async fn query_system_with_wan_servers(
        &self,
        req: &DnsRequest,
        allow_wan_bootstrap: bool,
        wan_servers: &[SocketAddr],
    ) -> Result<Vec<u8>, RuntimeError> {
        if req.qtype != 1 && req.qtype != 28 {
            return Ok(req.build_response(&[], 0));
        }
        // P0-6 + WP0: On OpenWrt, direct plaintext WAN DNS reads are strictly restricted to
        // bootstrap resolution (resolving DoH/DoT resolver hostnames) to avoid dnsmasq recursion
        // without leaking regular LAN user queries to the ISP's plaintext DNS.
        if allow_wan_bootstrap && let Some((&primary, more)) = wan_servers.split_first() {
            // The same first two servers as before. Valid negative responses
            // are terminal, and a normal LAN lookup cannot enter this branch.
            let query = |srv: SocketAddr| query_plain_udp_tcp(req, srv.ip(), srv.port());
            let result = match more.first() {
                Some(&other) if other != primary => {
                    // Allocate the second transport only on an actual stall
                    // or failure. Normal bootstraps only need the first one.
                    hedge_dns(
                        || query(primary),
                        WAN_BOOTSTRAP_HEDGE_DELAY,
                        || Box::pin(query(other)),
                    )
                    .await
                }
                _ => query(primary).await,
            };
            return result.map_err(|_| {
                RuntimeError::Protocol("openwrt wan bootstrap dns query failed".into())
            });
        }
        if system_resolv_is_loopback_only() {
            return Err(RuntimeError::Protocol(
                "system resolver points only to loopback (prevented dnsmasq recursion)".into(),
            ));
        }
        let lookup = timeout(
            DNS_IO_TIMEOUT,
            tokio::net::lookup_host((req.name.as_str(), 0)),
        )
        .await
        .map_err(|_| RuntimeError::Timeout)??;
        let mut rdata = Vec::new();
        let mut saw_benchmark_fake_v4 = false;
        for addr in lookup {
            let ip = addr.ip();
            match ip {
                IpAddr::V4(v4) if req.qtype == 1 => {
                    if Self::is_benchmark_fake_ip_v4(v4) {
                        saw_benchmark_fake_v4 = true;
                        continue;
                    }
                }
                IpAddr::V6(_) if req.qtype == 28 => {}
                _ => continue,
            }
            if !rdata.contains(&ip) {
                rdata.push(ip);
            }
        }
        if req.qtype == 1 && rdata.is_empty() && saw_benchmark_fake_v4 {
            return Err(RuntimeError::Protocol(
                "system dns returned 198.18.0.0/15 fake-ip".into(),
            ));
        }
        Ok(req.build_address_response(rdata, 60))
    }

    fn dot_dial_lock_for(&self, key: &DohPoolKey) -> Arc<Mutex<()>> {
        let mut map = self
            .dot_dial_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(lock) = map.get(key) {
            return Arc::clone(lock);
        }
        if map.len() >= 32 {
            map.retain(|_, v| Arc::strong_count(v) > 1);
        }
        let lock = Arc::new(Mutex::new(()));
        map.insert(key.clone(), Arc::clone(&lock));
        lock
    }

    async fn query_dot_addresses<'a>(
        &self,
        req: &DnsRequest,
        host: &str,
        port: u16,
        addrs: impl Into<ResolverAddresses<'a>>,
        transport: Option<&dot_repair::Budget>,
    ) -> ExchangeResult {
        self.query_dot_addresses_with_deadline(
            req,
            host,
            port,
            addrs,
            tokio::time::Instant::now() + DOT_TOTAL_TIMEOUT,
            transport,
        )
        .await
    }

    async fn ensure_dot_lane(
        &self,
        host: &str,
        port: u16,
        addr: IpAddr,
        total_deadline: tokio::time::Instant,
    ) -> Result<Arc<DotMuxLane>, RuntimeError> {
        let pool_key = (host.to_owned(), port, addr);
        let generation = self.generation.load(Ordering::Acquire);
        {
            let mut pool = self.dot_pool.lock().await;
            match pool.get(&pool_key) {
                Some(lane) if lane.is_usable() => return Ok(Arc::clone(lane)),
                Some(_) => {
                    pool.remove(&pool_key);
                }
                None => {}
            }
        }
        // Slow setup is not part of the hot multiplexed request state.
        Box::pin(self.dial_dot_lane(pool_key, generation, total_deadline)).await
    }

    async fn dial_dot_lane(
        &self,
        pool_key: DohPoolKey,
        generation: u64,
        total_deadline: tokio::time::Instant,
    ) -> Result<Arc<DotMuxLane>, RuntimeError> {
        let Some(remaining) = total_deadline
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return Err(RuntimeError::Timeout);
        };
        let dial_lock = self.dot_dial_lock_for(&pool_key);
        let Ok(_dial_guard) = timeout(remaining, dial_lock.lock()).await else {
            return Err(RuntimeError::Timeout);
        };
        if let Some(l) = self
            .dot_pool
            .lock()
            .await
            .get(&pool_key)
            .filter(|l| l.is_usable())
            .cloned()
        {
            return Ok(l);
        }
        let fresh = self.open_dot_lane(&pool_key, total_deadline).await?;
        let mut pool = self.dot_pool.lock().await;
        if self.generation.load(Ordering::Acquire) == generation {
            if pool.len() >= MAX_DOT_POOL_ENTRIES && !pool.contains_key(&pool_key) {
                pool.retain(|_, l| l.is_usable());
                if pool.len() >= MAX_DOT_POOL_ENTRIES
                    && let Some(oldest) = pool
                        .iter()
                        .min_by_key(|(_, l)| l.created_at)
                        .map(|(k, _)| k.clone())
                {
                    pool.remove(&oldest);
                }
            }
            pool.insert(pool_key, Arc::clone(&fresh));
        }
        Ok(fresh)
    }

    async fn open_dot_lane(
        &self,
        key: &DohPoolKey,
        total_deadline: tokio::time::Instant,
    ) -> Result<Arc<DotMuxLane>, RuntimeError> {
        let (ref host, port, addr) = *key;
        let Some(dial_rem) = total_deadline
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return Err(RuntimeError::Timeout);
        };
        let is_domestic_dot = self.domestic_dot.iter().any(|r| {
            matches!(
                r,
                DnsResolver::Tls {
                    connect_ip: Some(ip),
                    ..
                } if *ip == addr
            )
        });
        let dot_tos = if is_domestic_dot {
            0
        } else {
            crate::wanfuse_tunnel_tos()
        };
        let established = timeout(dial_rem.min(DNS_IO_TIMEOUT), async {
            let tcp =
                crate::connect_outbound_tcp_with_tos(SocketAddr::new(addr, port), dot_tos).await?;
            crate::configure_outbound_tcp(&tcp);
            let sni = ServerName::try_from(host.to_owned())
                .map_err(|_| RuntimeError::Tls("invalid dot SNI".into()))?;
            self.dot_tls
                .connect(sni, tcp)
                .await
                .map_err(|e| RuntimeError::Tls(e.to_string()))
        })
        .await;
        let tls_stream = match established {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(RuntimeError::Timeout),
        };
        Ok(DotMuxLane::spawn(tls_stream))
    }

    async fn query_dot_addresses_with_deadline<'a>(
        &self,
        req: &DnsRequest,
        host: &str,
        port: u16,
        addrs: impl Into<ResolverAddresses<'a>>,
        total_deadline: tokio::time::Instant,
        transport: Option<&dot_repair::Budget>,
    ) -> ExchangeResult {
        self.dot_queries.fetch_add(1, Ordering::Relaxed);
        let mut candidates = addrs.into();
        let result = tokio::time::timeout_at(
            total_deadline,
            self.dot_exchange(req, host, port, &mut candidates, total_deadline, transport),
        )
        .await
        .unwrap_or(Err(ExchangeError::Other(RuntimeError::Timeout)));
        if result.is_err() {
            self.dot_errors.fetch_add(1, Ordering::Relaxed);
        }
        candidates.finish(result)
    }

    async fn dot_exchange(
        &self,
        req: &DnsRequest,
        host: &str,
        port: u16,
        candidates: &mut ResolverAddresses<'_>,
        total_deadline: tokio::time::Instant,
        transport: Option<&dot_repair::Budget>,
    ) -> ExchangeResult {
        let mut last_err = ExchangeError::Other(RuntimeError::Protocol("dot failed".into()));
        while candidates.len > 0 {
            // Prefer an already usable lane on any current address. A single
            // address goes straight through ensure_dot_lane's own pool check.
            let warm = if candidates.len > 1 {
                let pool = self.dot_pool.lock().await;
                let mut key = (host.to_owned(), port, candidates.ips[0]);
                candidates.remaining().iter().find_map(|&addr| {
                    key.2 = addr;
                    pool.get(&key)
                        .filter(|l| l.is_usable())
                        .map(|l| (addr, Arc::clone(l)))
                })
            } else {
                None
            };
            let (addr, mut lane) = if let Some((addr, lane)) = warm {
                candidates.remove(addr);
                (addr, lane)
            } else {
                candidates
                    .open(|addr| self.ensure_dot_lane(host, port, addr, total_deadline))
                    .await?
            };
            // Retry a dead lane once, leaving healthy multiplexed siblings alone.
            for attempt in 0..2 {
                let remaining =
                    total_deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(RuntimeError::Timeout.into());
                }
                let original = lane.query(
                    req,
                    remaining.min(DNS_IO_TIMEOUT),
                    &self.encrypted_reply_errors,
                    addr,
                );
                let answer = if let Some(budget) = transport.filter(|_| attempt == 0) {
                    dot_repair::Watch {
                        budget,
                        lane: &lane,
                        host,
                        port,
                        addr,
                        deadline: total_deadline,
                    }
                    .race(self, req, std::pin::pin!(original), &mut candidates.refused)
                    .await
                } else {
                    original.await
                };
                match answer {
                    Ok(wire) => return Ok(wire),
                    Err(error @ (ExchangeError::ServFail(_) | ExchangeError::Refused)) => {
                        // A peer may close immediately after a complete response.
                        // This is not a transport retry, even if EOF won the race.
                        candidates.refused |= matches!(error, ExchangeError::Refused);
                        last_err = error;
                        break;
                    }
                    Err(e) => last_err = e,
                }
                if lane.is_usable() {
                    break;
                }
                let key = (host.to_owned(), port, addr);
                {
                    let mut pool = self.dot_pool.lock().await;
                    if pool.get(&key).is_some_and(|cur| Arc::ptr_eq(cur, &lane)) {
                        pool.remove(&key);
                    }
                }
                if attempt == 0 {
                    self.dot_reconnects.fetch_add(1, Ordering::Relaxed);
                    match self.ensure_dot_lane(host, port, addr, total_deadline).await {
                        Ok(fresh) => lane = fresh,
                        Err(e) => {
                            last_err = e.into();
                            break;
                        }
                    }
                }
            }
        }
        Err(last_err)
    }

    async fn take_doh_stream(
        &self,
        host: &str,
        port: u16,
        candidates: &[IpAddr],
    ) -> Option<(IpAddr, DohStream)> {
        let mut pool = self.doh_pool.lock().await;
        if pool.is_empty() {
            return None;
        }
        let mut key = (host.to_owned(), port, candidates[0]);
        let now_wall = SystemTime::now();
        for &ip in candidates {
            key.2 = ip;
            let Some(list) = pool.get_mut(&key) else {
                continue;
            };
            let mut picked = None;
            while let Some((stream, ts, wall)) = list.pop() {
                if ts.elapsed() <= Duration::from_secs(25)
                    && now_wall
                        .duration_since(wall)
                        .is_ok_and(|d| d <= Duration::from_secs(25))
                {
                    picked = Some(stream);
                    break;
                }
            }
            if list.is_empty() {
                pool.remove(&key);
            }
            if let Some(stream) = picked {
                return Some((ip, stream));
            }
        }
        None
    }

    async fn query_doh_addresses<'a>(
        &self,
        req: &DnsRequest,
        host: &str,
        port: u16,
        path: &str,
        addrs: impl Into<ResolverAddresses<'a>>,
    ) -> ExchangeResult {
        let mut candidates = addrs.into();
        let result = timeout(
            DOH_TOTAL_TIMEOUT,
            self.doh_exchange(req, host, port, path, &mut candidates),
        )
        .await
        .unwrap_or(Err(ExchangeError::Other(RuntimeError::Timeout)));
        candidates.finish(result)
    }

    async fn doh_exchange(
        &self,
        req: &DnsRequest,
        host: &str,
        port: u16,
        path: &str,
        candidates: &mut ResolverAddresses<'_>,
    ) -> ExchangeResult {
        let generation = self.generation.load(Ordering::Acquire);
        let mut last_err = ExchangeError::Other(RuntimeError::Protocol("doh failed".into()));
        let permit = || async {
            self.doh_permits
                .acquire()
                .await
                .map_err(|_| RuntimeError::Protocol("doh semaphore closed".into()))
        };
        let mut try_warm = true;
        while candidates.len > 0 {
            // One checkout for the entire set, before any TCP handshake. Each
            // cold attempt holds a permit; only the TLS winner issues a query.
            let pooled = if try_warm {
                try_warm = false;
                let slot = permit().await?;
                self.take_doh_stream(host, port, candidates.remaining())
                    .await
                    .map(|(ip, stream)| (ip, (slot, stream)))
            } else {
                None
            };
            let (addr, (slot, stream), io_timeout) = if let Some((addr, pair)) = pooled {
                (addr, pair, DOH_POOLED_IO_TIMEOUT)
            } else {
                let (addr, pair) = candidates
                    .open(|ip| async move {
                        let slot = permit().await?;
                        let stream = connect_doh(&self.tls, host, port, ip).await?;
                        Ok((slot, stream))
                    })
                    .await?;
                (addr, pair, DNS_IO_TIMEOUT)
            };
            let mut result =
                exchange_doh_http(stream, req, host, port, path, false, io_timeout).await;
            let get = matches!(result, Err(DohError::UnsupportedMethod));
            if get {
                // POST was explicitly refused on this service. Reconnect for
                // GET directly, even if the refusal came from a pooled stream.
                candidates.remove(addr);
                result = match connect_doh(&self.tls, host, port, addr).await {
                    Ok(stream) => {
                        exchange_doh_http(stream, req, host, port, path, true, DNS_IO_TIMEOUT).await
                    }
                    Err(e) => {
                        last_err = e.into();
                        continue;
                    }
                };
            }
            drop(slot);
            match result {
                Ok((wire, reusable)) => {
                    // Complete, matching DNS failures are not broken HTTP connections.
                    // Only the pool winner selection may authorize a SERVFAIL retry.
                    let target = RetryTarget::Doh { addr, get };
                    let answer = self
                        .encrypted_reply_errors
                        .validate_encrypted(req, &wire, target);
                    candidates.refused |= matches!(answer, Err(ExchangeError::Refused));
                    if let Err(error @ ExchangeError::Other(_)) = answer {
                        last_err = error;
                        continue;
                    }
                    if let Some(s) = reusable {
                        self.return_doh_stream((host.to_owned(), port, addr), s, generation)
                            .await;
                    }
                    match answer {
                        Ok(()) => return Ok(wire),
                        Err(error) => last_err = error,
                    }
                    candidates.discard_answered(addr).await;
                }
                Err(DohError::Io(e)) => last_err = RuntimeError::Io(e).into(),
                Err(DohError::Timeout) => last_err = RuntimeError::Timeout.into(),
                Err(error) => {
                    if matches!(error, DohError::HttpStatus | DohError::UnsupportedMethod) {
                        self.encrypted_reply_errors
                            .http_status
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    last_err = RuntimeError::Protocol(format!("doh exchange: {error:?}")).into();
                }
            }
        }
        Err(last_err)
    }
}

/// Start the backup on an early error or a stall. A failed backup cannot
/// cancel a still viable primary. Dropping the caller cancels both futures.
async fn hedge_dns<T, P, F>(
    first: impl FnOnce() -> P,
    delay: Duration,
    backup: impl FnOnce() -> F,
) -> Result<T, RuntimeError>
where
    P: Future<Output = Result<T, RuntimeError>>,
    F: Future<Output = Result<T, RuntimeError>>,
{
    let first = first();
    tokio::pin!(first);
    match timeout(delay, &mut first).await {
        Ok(Ok(answer)) => return Ok(answer),
        Ok(Err(RuntimeError::Rejected)) => return Err(RuntimeError::Rejected),
        Ok(Err(error)) => return backup().await.or(Err(error)),
        Err(_) => {}
    }
    let next = backup();
    tokio::pin!(next);
    tokio::select! {
        biased;
        result = &mut first => match result {
            Ok(answer) => Ok(answer),
            Err(_) => next.await,
        },
        result = &mut next => match result {
            Ok(answer) => Ok(answer),
            Err(_) => first.await,
        },
    }
}

/// Plain UDP DNS query with a 240 ms race to TCP DNS (and immediate TCP fallback on TC=1).
pub async fn query_plain_udp_tcp(
    req: &DnsRequest,
    server: IpAddr,
    port: u16,
) -> Result<Vec<u8>, RuntimeError> {
    let udp_fut = async {
        let wire = receive_udp(req, server, port)
            .await
            .map_err(|_| RuntimeError::Timeout)?;
        checked_plain_reply(req, wire)
    };
    tokio::pin!(udp_fut);

    tokio::select! {
        biased;
        udp_res = &mut udp_fut => {
            match udp_res {
                Ok(_) | Err(RuntimeError::Rejected) => udp_res,
                Err(_) => query_tcp_once(req, server, port).await,
            }
        }
        () = tokio::time::sleep(PLAIN_TCP_RACE_DELAY) => {
            let tcp_fut = query_tcp_once(req, server, port);
            tokio::pin!(tcp_fut);
            tokio::select! {
                r = &mut udp_fut => match r {
                    Ok(_) | Err(RuntimeError::Rejected) => r,
                    Err(_) => tcp_fut.await,
                },
                r = &mut tcp_fut => match r {
                    Ok(_) | Err(RuntimeError::Rejected) => r,
                    // Prefer TCP's typed failure unless UDP returned a refusal.
                    Err(error) => match udp_fut.await {
                        Err(RuntimeError::Rejected) => Err(RuntimeError::Rejected),
                        other => other.or(Err(error)),
                    },
                }
            }
        }
    }
}

/// Single UDP DNS transaction (fails on TC=1 truncation).
pub async fn query_udp_once(
    req: &DnsRequest,
    server: IpAddr,
    port: u16,
) -> Result<Vec<u8>, DnsWireError> {
    let wire = receive_udp(req, server, port).await?;
    req.validate_response(&wire)?;
    Ok(wire)
}

fn checked_plain_reply(req: &DnsRequest, wire: Vec<u8>) -> Result<Vec<u8>, RuntimeError> {
    match req.validate_response(&wire) {
        Ok(()) => Ok(wire),
        // Upstream is returned only after validating ID, question and TC.
        Err(DnsWireError::Upstream) if wire[3] & 15 == DNS_RCODE_REFUSED => {
            Err(RuntimeError::Rejected)
        }
        Err(error) => Err(RuntimeError::Protocol(error.to_string())),
    }
}

async fn receive_udp(req: &DnsRequest, server: IpAddr, port: u16) -> Result<Vec<u8>, DnsWireError> {
    let bind_addr = match server {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let sock = crate::bind_outbound_udp_with_tos(bind_addr, crate::wanfuse_tunnel_tos())
        .map_err(|_| DnsWireError::Upstream)?;
    sock.connect(SocketAddr::new(server, port))
        .await
        .map_err(|_| DnsWireError::Upstream)?;
    sock.send(&req.raw)
        .await
        .map_err(|_| DnsWireError::Upstream)?;
    let mut buf = vec![0u8; 4096];
    let n = timeout(DNS_IO_TIMEOUT, sock.recv(&mut buf))
        .await
        .map_err(|_| DnsWireError::Upstream)?
        .map_err(|_| DnsWireError::Upstream)?;
    buf.truncate(n);
    Ok(buf)
}

// Emit the length and body in one send even with TCP_NODELAY. Use the
// original question buffer, and complete short writes without replay.
async fn send_tcp_question(
    stream: &mut (impl AsyncWrite + Unpin),
    raw: &[u8],
) -> std::io::Result<()> {
    use std::io::{ErrorKind, IoSlice};
    let len = u16::try_from(raw.len())
        .map_err(|_| ErrorKind::InvalidInput)?
        .to_be_bytes();
    let mut bufs = [IoSlice::new(&len), IoSlice::new(raw)];
    let mut rest = &mut bufs[..];
    while !rest.is_empty() {
        let n = stream.write_vectored(rest).await?;
        if n == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        IoSlice::advance_slices(&mut rest, n);
    }
    stream.flush().await
}

/// Single 2-byte length-framed TCP DNS transaction.
pub async fn query_tcp_once(
    req: &DnsRequest,
    server: IpAddr,
    port: u16,
) -> Result<Vec<u8>, RuntimeError> {
    timeout(DNS_IO_TIMEOUT, async {
        let mut stream = crate::connect_outbound_tcp_with_tos(
            SocketAddr::new(server, port),
            crate::wanfuse_tunnel_tos(),
        )
        .await?;
        crate::configure_outbound_tcp(&stream);
        send_tcp_question(&mut stream, &req.raw).await?;

        let mut resp_len = [0u8; 2];
        stream.read_exact(&mut resp_len).await?;
        let count = usize::from(u16::from_be_bytes(resp_len));
        let mut reply = vec![0u8; count];
        stream.read_exact(&mut reply).await?;
        checked_plain_reply(req, reply)
    })
    .await
    .map_err(|_| RuntimeError::Timeout)?
}

#[derive(Debug)]
enum DohError {
    UnsupportedMethod,
    HttpStatus,
    Io(std::io::Error),
    Timeout,
    Other,
}

async fn connect_doh(
    tls: &TlsConnector,
    host: &str,
    port: u16,
    addr: IpAddr,
) -> Result<DohStream, RuntimeError> {
    timeout(DNS_IO_TIMEOUT, async {
        let tcp = crate::connect_outbound_tcp_with_tos(
            SocketAddr::new(addr, port),
            crate::wanfuse_tunnel_tos(),
        )
        .await?;
        crate::configure_outbound_tcp(&tcp);
        let sni = ServerName::try_from(host.to_owned())
            .map_err(|_| RuntimeError::Tls("invalid doh SNI".into()))?;
        let tls = tls
            .connect(sni, tcp)
            .await
            .map_err(|e| RuntimeError::Tls(e.to_string()))?;
        Ok(Box::new(DohConnection {
            tls,
            buffer: Vec::with_capacity(1024),
        }))
    })
    .await
    .map_err(|_| RuntimeError::Timeout)?
}

// Extract an HTTP body and the stream only at a clean response boundary.
// The caller validates the DNS question before returning the stream to idle.
async fn exchange_doh_http(
    mut stream: DohStream,
    req: &DnsRequest,
    host: &str,
    port: u16,
    path: &str,
    use_get: bool,
    io_timeout: Duration,
) -> Result<(Vec<u8>, Option<DohStream>), DohError> {
    encode_doh_request(&mut stream.buffer, req, host, port, path, use_get)?;
    timeout(io_timeout, async {
        let DohConnection { tls, buffer } = stream.as_mut();
        tls.write_all(buffer).await.map_err(DohError::Io)?;
        tls.flush().await.map_err(DohError::Io)?;
        buffer.clear();
        loop {
            const MAX_RESPONSE: usize = 131_072;
            let n = (&mut *tls)
                .take((MAX_RESPONSE + 1 - buffer.len()) as u64)
                .read_buf(buffer)
                .await
                .map_err(DohError::Io)?;
            if buffer.len() > MAX_RESPONSE {
                return Err(DohError::Other);
            }
            let eof = n == 0;
            if let Some((body, keep_alive)) = decode_doh_http_body(buffer, eof)? {
                buffer.clear();
                if buffer.capacity() > 2048 {
                    *buffer = Vec::new();
                }
                let reusable = (keep_alive && !eof).then_some(stream);
                return Ok((body, reusable));
            }
            if eof {
                return Err(DohError::Io(std::io::ErrorKind::UnexpectedEof.into()));
            }
        }
    })
    .await
    .map_err(|_| DohError::Timeout)?
}

fn encode_doh_request(
    buf: &mut Vec<u8>,
    req: &DnsRequest,
    host: &str,
    port: u16,
    path: &str,
    use_get: bool,
) -> Result<(), DohError> {
    use std::io::Write as _;
    buf.clear();
    if use_get {
        let encoded = base64url_nopad(&req.raw);
        let sep = if path.contains('?') { '&' } else { '?' };
        write!(buf, "GET {path}{sep}dns={encoded}").map_err(|_| DohError::Other)?;
    } else {
        write!(buf, "POST {path}").map_err(|_| DohError::Other)?;
    }
    buf.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    if host.contains(':') && !host.starts_with('[') {
        write!(buf, "[{host}]").map_err(|_| DohError::Other)?;
    } else {
        buf.extend_from_slice(host.as_bytes());
    }
    if port != 443 {
        write!(buf, ":{port}").map_err(|_| DohError::Other)?;
    }
    buf.extend_from_slice(b"\r\nAccept: application/dns-message\r\n");
    if !use_get {
        write!(
            buf,
            "Content-Type: application/dns-message\r\nContent-Length: {}\r\n",
            req.raw.len()
        )
        .map_err(|_| DohError::Other)?;
    }
    buf.extend_from_slice(b"Connection: keep-alive\r\n\r\n");
    if !use_get {
        buf.extend_from_slice(&req.raw);
    }
    Ok(())
}

fn decode_doh_http_body(raw: &[u8], eof: bool) -> Result<Option<(Vec<u8>, bool)>, DohError> {
    let Some(border) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        if raw.len() > 16_384 {
            return Err(DohError::Other);
        }
        return Ok(None);
    };
    let head = std::str::from_utf8(&raw[..border]).map_err(|_| DohError::Other)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(DohError::Other)?;
    let status = status_line.split_ascii_whitespace().nth(1);
    if matches!(status, Some("405" | "415")) {
        return Err(DohError::UnsupportedMethod);
    }
    if status != Some("200") {
        return Err(DohError::HttpStatus);
    }
    let mut content_type_ok = false;
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    let mut connection_close = false;
    for line in lines {
        let (k, v) = line.split_once(':').ok_or(DohError::Other)?;
        let val = v.trim();
        if k.eq_ignore_ascii_case("content-type") {
            content_type_ok = val
                .split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/dns-message"));
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            chunked = val.eq_ignore_ascii_case("chunked");
        } else if k.eq_ignore_ascii_case("content-length") {
            let n = val.parse::<usize>().map_err(|_| DohError::Other)?;
            if n > 65_535 {
                return Err(DohError::Other);
            }
            content_length = Some(n);
        } else if k.eq_ignore_ascii_case("connection")
            && val
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
        {
            connection_close = true;
        }
    }
    if !content_type_ok {
        return Err(DohError::Other);
    }
    let body = &raw[border + 4..];
    if chunked {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while let Some(rel) = body[pos..].windows(2).position(|w| w == b"\r\n") {
            let size_line =
                std::str::from_utf8(&body[pos..pos + rel]).map_err(|_| DohError::Other)?;
            let hex = size_line.split(';').next().unwrap_or("").trim();
            let count = usize::from_str_radix(hex, 16).map_err(|_| DohError::Other)?;
            if count > 65_535 {
                return Err(DohError::Other);
            }
            pos += rel + 2;
            if count == 0 {
                // RFC 9112 §7.1: consume optional trailer-section terminated by an empty CRLF line
                // BEFORE returning, otherwise leftover `\r\n` corrupts the pooled keep-alive stream!
                loop {
                    let Some(trel) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
                        return Ok(None);
                    };
                    pos += trel + 2;
                    if trel == 0 {
                        let clean_boundary = pos == body.len();
                        return Ok(Some((out, !connection_close && clean_boundary)));
                    }
                }
            }
            if body.len() < pos + count + 2 {
                return Ok(None);
            }
            out.extend_from_slice(&body[pos..pos + count]);
            pos += count;
            if &body[pos..pos + 2] != b"\r\n" {
                return Err(DohError::Other);
            }
            pos += 2;
        }
        return Ok(None);
    }
    if let Some(n) = content_length {
        if body.len() >= n {
            let clean_boundary = body.len() == n;
            return Ok(Some((
                body[..n].to_vec(),
                !connection_close && clean_boundary,
            )));
        }
        return Ok(None);
    }
    if eof {
        Ok(Some((body.to_vec(), false)))
    } else {
        Ok(None)
    }
}

/// RFC 4648 URL-safe Base64 without padding (zero external dependency).
fn base64url_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let (chunks, rem) = input.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 63) as usize]));
        out.push(char::from(TABLE[(n & 63) as usize]));
    }
    match rem {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
            out.push(char::from(TABLE[((n >> 6) & 63) as usize]));
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod direct_tests;
#[cfg(test)]
mod encrypted_tests;

#[cfg(test)]
mod fallback_tests;

#[cfg(test)]
mod wan_tests;

#[cfg(test)]
mod doh_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn dns_failover_does_not_drop_a_viable_response_or_race_fast_answers() {
        use std::future::ready;
        let far = Duration::from_secs(30);
        // A fast negative DNS response is still a complete response.
        let code = hedge_dns(
            || ready(Ok(3)),
            far,
            || async { panic!("unnecessary alternate resolver") },
        )
        .await
        .unwrap();
        assert_eq!(code, 3);
        let next = hedge_dns(|| ready(Err(RuntimeError::Timeout)), far, || ready(Ok(8)));
        assert_eq!(
            timeout(Duration::from_secs(1), next)
                .await
                .unwrap()
                .unwrap(),
            8
        );

        // Make the alternate fail while the first resolver still has a
        // pending request. Its eventual response must reach the caller.
        let (tx, rx) = oneshot::channel();
        let primary = async { Ok(rx.await.unwrap()) };
        let answer = hedge_dns(
            || primary,
            Duration::ZERO,
            || async move {
                tx.send(42).unwrap();
                Err(RuntimeError::Timeout)
            },
        )
        .await
        .unwrap();
        assert_eq!(answer, 42);
    }

    #[tokio::test]
    async fn dns_tcp_framing_survives_a_one_byte_writer_and_rejects_overflow() {
        let (mut writer, mut peer) = tokio::io::duplex(1);
        let question = DnsRequest::build_query("tcp.test", 28, 0x1421).unwrap();
        let mut bytes = vec![0; question.raw.len()];
        let (sent, ()) = tokio::join!(send_tcp_question(&mut writer, &question.raw), async {
            assert_eq!(usize::from(peer.read_u16().await.unwrap()), bytes.len());
            peer.read_exact(&mut bytes).await.unwrap();
        });
        sent.unwrap();
        assert_eq!(bytes, question.raw);
        let oversized = vec![0; 65_536];
        assert_eq!(
            send_tcp_question(&mut writer, &oversized)
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[tokio::test]
    async fn configured_encrypted_resolver_uses_late_family_for_tls_and_reuses_winner() {
        use super::encrypted_tests::serve_pair;
        use crate::tls::{test_dual_listeners, test_tls_endpoints};
        for doh in [false, true] {
            let Some((slow, fast, port)) = test_dual_listeners().await else {
                return;
            };
            let host = "loop.test";
            let bootstrap = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let endpoint = if doh {
                format!("https://{host}:{port}/dns-query")
            } else {
                format!("tls://{host}:{port}")
            };
            let settings = serde_json::from_value(serde_json::json!({"dns":{
                "enable": true, "ipv6": true, "nameserver":[endpoint],
                "default-nameserver": [format!("udp://{}", bootstrap.local_addr().unwrap())],
            }}))
            .unwrap();
            let (connector, acceptor) = test_tls_endpoints();
            let mut dns = RuntimeDns::from_settings(Some(&settings)).unwrap();
            dns.tls = connector.clone();
            dns.dot_tls = connector;
            let dns = Arc::new(dns);
            let reqs = [
                DnsRequest::build_query("site1.test", 1, 15).unwrap(),
                DnsRequest::build_query("site2.test", 1, 16).unwrap(),
            ];
            let serve_bootstrap = async {
                let mut buf = [0; 512];
                let mut requests = HashMap::new();
                for _ in 0..2 {
                    let (n, peer) = bootstrap.recv_from(&mut buf).await.unwrap();
                    let query = DnsRequest::parse_wire(&buf[..n]).unwrap();
                    assert_eq!(query.name, host);
                    requests.insert(query.qtype, (query, peer));
                }
                let (a, target) = requests.remove(&1).unwrap();
                bootstrap
                    .send_to(
                        &a.build_response(&[(&Ipv4Addr::LOCALHOST.octets(), 60)], 0),
                        target,
                    )
                    .await
                    .unwrap();
                // Deliberately withhold AAAA until the IPv4 connection has started.
                let stalled = slow.accept().await.unwrap().0;
                let (aaaa, target) = requests.remove(&28).unwrap();
                bootstrap
                    .send_to(
                        &aaaa.build_response(&[(&Ipv6Addr::LOCALHOST.octets(), 60)], 0),
                        target,
                    )
                    .await
                    .unwrap();
                stalled
            };
            let answer = async {
                let (tcp, _) = fast.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                serve_pair(&mut tls, doh, reqs[0].raw.len()).await;
            };
            let client = async {
                for req in &reqs {
                    let response = dns.reply_request(req, DnsPurpose::Routing).await.unwrap();
                    assert_eq!(
                        req.parse_address_answer(&response).unwrap().addresses,
                        [IpAddr::from([192, 0, 2, 13])]
                    );
                }
            };
            let (_stalled, (), ()) = timeout(Duration::from_secs(2), async {
                tokio::join!(serve_bootstrap, answer, client)
            })
            .await
            .expect("TLS backup must not wait for primary timeout");
            assert!(
                timeout(Duration::from_millis(15), slow.accept())
                    .await
                    .is_err()
            );
            assert!(
                timeout(
                    Duration::from_millis(15),
                    bootstrap.recv_from(&mut [0; 512])
                )
                .await
                .is_err()
            );
            assert_eq!(dns.doh_permits.available_permits(), MAX_CONCURRENT_DOH);
        }
    }

    #[tokio::test]
    async fn bootstrap_respects_literal_targets_disabled_ipv6_and_address_limit() {
        let (normal, hits) = counting_resolver().await;
        let dns = test_dns(&normal, &[]);
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let literal = dns
            .encrypted_targets("unresolved.test", Some(v4))
            .await
            .unwrap();
        assert_eq!(literal.remaining(), [v4]);
        assert_eq!(hits.load(Ordering::Relaxed), 0);
        dns.set_ipv6_enabled(false);
        let single = dns.encrypted_targets("v4only.test", None).await.unwrap();
        assert_eq!(single.len, 1);
        assert!(single.tail.is_none() && single.remaining()[0].is_ipv4());
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        let a = IpAddr::from([192, 0, 2, 2]);
        let b = IpAddr::from([192, 0, 2, 3]);
        let mixed = ResolverAddresses::new(&[v4, v4, a, b, v6]);
        assert_eq!(mixed.remaining(), [v4, v6, a]);
    }

    #[tokio::test]
    async fn refused_dns_burst_does_not_fan_out_or_poison_the_next_lookup() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let uri = format!("udp://{}", socket.local_addr().unwrap());
        let dns = test_dns(&uri, &[]);
        let req = DnsRequest::build_query("failure.test", 1, 100).unwrap();
        let total = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&total);
        let healthy = Arc::new(AtomicBool::new(false));
        let restored = Arc::clone(&healthy);
        let mut clients = Vec::new();
        for _ in 0..64 {
            let mut reply = Box::pin(dns.reply_request(&req, DnsPurpose::Routing));
            std::future::poll_fn(|cx| {
                assert!(reply.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            clients.push(reply);
        }
        let upstream = tokio::spawn(async move {
            let mut bytes = [0; 512];
            while let Ok((n, peer)) = socket.recv_from(&mut bytes).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let query = DnsRequest::parse_wire(&bytes[..n]).unwrap();
                let address = if restored.load(Ordering::Acquire) {
                    [192, 0, 2, 42]
                } else {
                    [198, 18, 1, 2]
                };
                let wire = query.build_response(&[(&address, 60)], 0);
                socket.send_to(&wire, peer).await.unwrap();
            }
        });
        for reply in clients {
            assert!(reply.await.is_err());
        }
        assert_eq!(
            total.load(Ordering::Relaxed),
            1,
            "singleflight clients must share failure too"
        );
        healthy.store(true, Ordering::Release);
        let wire = dns.reply_request(&req, DnsPurpose::Routing).await.unwrap();
        assert_eq!(
            req.parse_address_answer(&wire).unwrap().addresses,
            [IpAddr::from([192, 0, 2, 42])]
        );
        assert_eq!(total.load(Ordering::Relaxed), 2);
        upstream.abort();
    }

    #[test]
    fn cached_dns_reply_does_not_embed_transport_futures() {
        let dns = Arc::new(RuntimeDns::system_default().unwrap());
        let req = DnsRequest::build_query("lookup.test", 1, 1).unwrap();
        let answer = dns.reply(&req.raw, DnsPurpose::Routing);
        // Allow layout differences across targets but catch bringing an
        // entire TLS state machine back into each listener request.
        assert!(std::mem::size_of_val(&answer) < 1024);
    }

    async fn counting_resolver() -> (String, Arc<AtomicUsize>) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let uri = format!("udp://{}", socket.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&hits);
        tokio::spawn(async move {
            let mut buf = [0; 512];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                let query = DnsRequest::parse_wire(&buf[..n]).unwrap();
                let id = count.fetch_add(1, Ordering::Relaxed) + 1;
                let answer = match query.qtype {
                    28 => query.build_response(&[(&std::net::Ipv6Addr::LOCALHOST.octets(), 60)], 0),
                    _ if query.name.starts_with("v6.") => query.build_response(&[], 0),
                    _ => query.build_response(&[(&[192, 0, 2, u8::try_from(id).unwrap()], 60)], 0),
                };
                socket.send_to(&answer, peer).await.unwrap();
            }
        });
        (uri, hits)
    }

    fn test_dns(normal: &str, direct: &[&str]) -> Arc<RuntimeDns> {
        let settings = serde_json::from_value(serde_json::json!({
            "dns": {"enable":true, "ipv6":true, "enhanced-mode":"redir-host",
                "nameserver":[normal], "direct-nameserver":direct,
                "default-nameserver":[normal]}
        }))
        .unwrap();
        Arc::new(RuntimeDns::from_settings(Some(&settings)).unwrap())
    }

    #[tokio::test]
    async fn shared_dns_errors_retain_their_type_for_every_waiter() {
        let dns = test_dns("udp://127.0.0.1:5353", &[]);
        let key = synthetic_key(0);
        for error in [
            RuntimeError::Timeout,
            RuntimeError::Io(std::io::Error::from_raw_os_error(5)),
            RuntimeError::Io(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "eof")),
            RuntimeError::Tls("handshake".into()),
            RuntimeError::Protocol("bad packet".into()),
            RuntimeError::Rejected,
            RuntimeError::SilentDrop,
        ] {
            let (tx, rx) = watch::channel(None);
            dns.cache
                .for_name(&key.name)
                .inflight
                .insert(key.clone(), (1, rx));
            let waiters = std::array::from_fn::<_, 3, _>(|_| {
                dns.address_in(&key.name, key.purpose, key.query, None)
            });
            tx.send(Some(Err(copy_lookup_error(&error)))).unwrap();
            for waiter in waiters {
                let Err(actual) = waiter.await else {
                    panic!("expected lookup failure")
                };
                assert_eq!(
                    std::mem::discriminant(&actual),
                    std::mem::discriminant(&error)
                );
                assert_eq!(actual.to_string(), error.to_string());
                if let (RuntimeError::Io(a), RuntimeError::Io(b)) = (&actual, &error) {
                    assert_eq!(a.kind(), b.kind());
                    assert_eq!(a.raw_os_error(), b.raw_os_error());
                }
            }
        }
    }

    #[tokio::test]
    async fn failed_dns_pool_keeps_the_tcp_error_when_udp_also_fails() {
        let (udp, tcp, addr) = super::fallback_tests::endpoint().await;
        let resolver = DnsResolver::Udp(addr.ip(), addr.port());
        let dns = test_dns(&format!("udp://{addr}"), &[]);
        let req = DnsRequest::build_query("unavailable.test", 1, 100).unwrap();
        let servers = [resolver.clone(), resolver];
        let upstream = async {
            let mut bytes = [0; 512];
            for _ in 0..2 {
                let (_, peer) = udp.recv_from(&mut bytes).await.unwrap();
                // Withhold UDP until the TCP fallback starts, then close TCP
                // without an answer and send a deliberately short UDP reply.
                drop(tcp.accept().await.unwrap());
                udp.send_to(&[0], peer).await.unwrap();
            }
        };
        timeout(Duration::from_secs(5), async {
            let (answer, ()) = tokio::join!(dns.ask_pool(&req, &servers, false), upstream);
            assert!(matches!(answer, Err(RuntimeError::Io(_))));
        })
        .await
        .unwrap();
    }

    fn synthetic_key(n: usize) -> CacheKey {
        CacheKey {
            name: format!("k{n}.example"),
            purpose: DnsPurpose::Routing,
            query: CacheQuery::Wire(1),
        }
    }

    fn publish_fixture(cache: &AnswerCache, i: usize, answer: &DnsAnswer) {
        let key = synthetic_key(i);
        cache
            .for_name(&key.name)
            .inflight
            .insert(key.clone(), (42, watch::channel(None).1));
        cache.complete(key, 42, Some(Arc::new(answer.clone())));
    }

    fn resident(cache: &AnswerCache, i: usize) -> bool {
        let key = synthetic_key(i);
        cache.for_name(&key.name).entries.peek(&key).is_some()
    }

    #[test]
    fn full_cache_shares_all_slots_and_evicts_the_global_lru() {
        let cache = AnswerCache::default();
        let answer = DnsAnswer {
            addresses: vec![Ipv4Addr::LOCALHOST.into()],
            ttl: 60,
            rcode: 0,
        };
        for i in 0..MAX_CACHE_ENTRIES {
            publish_fixture(&cache, i, &answer);
        }
        assert!((0..MAX_CACHE_ENTRIES).all(|i| resident(&cache, i)));
        let hot = CacheKey {
            name: "k0.example",
            purpose: DnsPurpose::Routing,
            query: CacheQuery::Wire(1),
        };
        for _ in 0..20_000 {
            assert!(
                cache
                    .for_name(hot.name)
                    .cached(hot, Instant::now(), false)
                    .is_some()
            );
        }
        publish_fixture(&cache, MAX_CACHE_ENTRIES, &answer);
        assert!(resident(&cache, 0) && resident(&cache, MAX_CACHE_ENTRIES));
        assert!(!resident(&cache, 1));
        assert_eq!(cache.usage.lock().unwrap().entries, MAX_CACHE_ENTRIES);

        let large = DnsAnswer {
            addresses: vec![Ipv4Addr::LOCALHOST.into(); 64],
            ..answer.clone()
        };
        let entries = MAX_CACHED_ADDRESSES / 64;
        for i in 0..=entries {
            publish_fixture(&cache, i, &large);
        }
        assert!(!resident(&cache, 0));
        assert_eq!(cache.usage.lock().unwrap().entries, entries);
        assert_eq!(cache.usage.lock().unwrap().addresses, MAX_CACHED_ADDRESSES);
        publish_fixture(&cache, 1, &answer);
        assert_eq!(cache.usage.lock().unwrap().entries, entries);
        assert_eq!(
            cache.usage.lock().unwrap().addresses,
            MAX_CACHED_ADDRESSES - 63
        );
    }

    #[test]
    fn concurrent_cache_pressure_and_clear_preserve_global_counts() {
        let generation = AtomicU64::new(0);
        let cache = AnswerCache::default();
        std::thread::scope(|scope| {
            for worker in 0..4 {
                let cache = &cache;
                let generation = &generation;
                scope.spawn(move || {
                    for i in 0..3000 {
                        let n = worker * 3000 + i;
                        publish_fixture(
                            cache,
                            n,
                            &DnsAnswer {
                                addresses: vec![Ipv4Addr::LOCALHOST.into(); (i % 8) + 1],
                                ttl: 60,
                                rcode: 0,
                            },
                        );
                        if i == 500 {
                            cache.drain(Some(generation));
                        }
                    }
                });
            }
        });
        let usage = cache.usage.lock().unwrap();
        assert!(!usage.over_limit());
        let (mut entries, mut addresses) = (0, 0);
        for shard in &cache.shards {
            let mut state = shard.lock().unwrap();
            assert!(state.inflight.is_empty());
            while let Some((_, entry)) = state.entries.pop_oldest() {
                entries += 1;
                addresses += entry.answer.addresses.len();
            }
        }
        assert_eq!((entries, addresses), (usage.entries, usage.addresses));
        drop(usage);
        cache.drain(None);
        assert_eq!(cache.usage.lock().unwrap().entries, 0);
        assert_eq!(cache.usage.lock().unwrap().addresses, 0);
    }

    #[test]
    fn borrowed_dns_keys_preserve_ttl_scope_and_negative_expiry() {
        let mut state = CacheState::default();
        let now = Instant::now();
        let key = CacheKey {
            name: "k0.example",
            purpose: DnsPurpose::Routing,
            query: CacheQuery::Wire(1),
        };
        let answer = DnsAnswer {
            addresses: vec![Ipv4Addr::LOCALHOST.into()],
            ttl: 100,
            rcode: 0,
        };
        state.store(synthetic_key(0), Arc::new(answer.clone()), now);
        for other in [
            CacheKey {
                purpose: DnsPurpose::ProxyServer,
                ..key
            },
            CacheKey {
                purpose: DnsPurpose::Direct,
                ..key
            },
            CacheKey {
                query: CacheQuery::Wire(28),
                ..key
            },
            CacheKey {
                query: CacheQuery::Bootstrap(1),
                ..key
            },
            CacheKey {
                name: "other.example",
                ..key
            },
        ] {
            assert!(state.cached(other, now, false).is_none());
        }
        for (age, ttl, refresh) in [
            (0, 100, false),
            (79, 21, false),
            (80, 20, true),
            (99, 1, true),
            (100, 5, true),
            (220, 5, true),
        ] {
            let (got, remaining, should_refresh) = state
                .cached(key, now + Duration::from_secs(age), false)
                .unwrap();
            assert_eq!(got.addresses, answer.addresses);
            assert_eq!((remaining, should_refresh), (ttl, refresh));
        }
        assert!(
            state
                .cached(key, now + Duration::from_secs(221), false)
                .is_none()
        );
        state.store(
            synthetic_key(0),
            Arc::new(DnsAnswer {
                addresses: vec![],
                ttl: 300,
                rcode: 3,
            }),
            now,
        );
        let (got, ttl, refresh) = state.cached(key, now, false).unwrap();
        assert_eq!(got.addresses, Vec::<IpAddr>::new());
        assert_eq!((got.rcode, ttl, refresh), (3, 30, false));
        assert!(
            state
                .cached(key, now + Duration::from_secs(30), false)
                .is_none()
        );
    }

    #[tokio::test]
    async fn same_name_burst_shares_one_background_refresh_and_one_cold_query() {
        let (uri, hits) = counting_resolver().await;
        let dns = test_dns(&uri, &[]);
        for wave in 0..2 {
            let mut requests = Vec::new();
            for _ in 0..64 {
                requests.push(dns.address_answer("burst.example", 1, DnsPurpose::Routing, false));
            }
            for answer in requests {
                assert_eq!(
                    answer.await.unwrap().data.addresses,
                    [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]
                );
            }
            timeout(Duration::from_secs(2), async {
                loop {
                    if dns.cache.for_name("burst.example").inflight.is_empty() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(hits.load(Ordering::Relaxed), wave + 1);
            let mut cache = dns.cache.for_name("burst.example");
            let entry = cache
                .entries
                .get(&CacheKey {
                    name: "burst.example",
                    purpose: DnsPurpose::Routing,
                    query: CacheQuery::Wire(1),
                })
                .unwrap();
            assert_eq!(
                entry.answer.addresses,
                [IpAddr::V4(Ipv4Addr::new(192, 0, 2, (wave + 1) as u8))]
            );
            entry.until = Instant::now() + Duration::from_secs(10);
        }
    }

    #[tokio::test]
    async fn cache_hit_and_waiters_share_addresses_but_age_ttl_independently() {
        let (uri, hits) = counting_resolver().await;
        let dns = test_dns(&uri, &[]);
        let host = "one.example";
        let lookup = || dns.address_answer(host, 1, DnsPurpose::Routing, false);
        let (left, right) = tokio::join!(lookup(), lookup());
        let first = left.unwrap();
        assert!(Arc::ptr_eq(&first.data, &right.unwrap().data));
        let key = CacheKey {
            name: host,
            purpose: DnsPurpose::Routing,
            query: CacheQuery::Wire(1),
        };
        dns.cache.for_name(host).entries.get(&key).unwrap().until =
            Instant::now() + Duration::from_secs(30);
        let cached = lookup().await.unwrap();
        assert!(Arc::ptr_eq(&first.data, &cached.data));
        assert!(cached.ttl < first.ttl && cached.ttl <= 30);
        assert_eq!(first.ttl, first.data.ttl);
        assert_eq!(hits.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn inline_dns_respects_purpose_ttl_invalidation_and_host_overrides() {
        let (uri, hits) = counting_resolver().await;
        let dns = test_dns(&uri, &[]);
        let host = "inline.example";
        let q = DnsRequest::build_query(host, 1, 1).unwrap();
        let purpose = DnsPurpose::Routing;
        let key = CacheKey {
            name: host,
            purpose,
            query: CacheQuery::Wire(1),
        };
        assert!(dns.try_cached_reply(&q, purpose).is_none());
        assert!(dns.cache.for_name(host).inflight.is_empty());
        dns.reply_request(&q, purpose).await.unwrap();
        let retry = DnsRequest::build_query(host, 1, 2).unwrap();
        let inline = || dns.try_cached_reply(&retry, purpose);
        let ans = retry.parse_address_answer(&inline().unwrap()).unwrap();
        assert_eq!(ans.addresses, [IpAddr::from([192, 0, 2, 1])]);
        assert!(dns.try_cached_reply(&q, DnsPurpose::ProxyServer).is_none());
        assert!(dns.try_cached_reply(&q, DnsPurpose::Direct).is_some());
        dns.set_prefer_domestic_dot_for_direct(true);
        assert!(dns.try_cached_reply(&q, DnsPurpose::Direct).is_none());
        {
            let mut locked = dns.cache.for_name(host);
            assert!(inline().is_none());
            locked.entries.get(&key).unwrap().until = Instant::now() + Duration::from_secs(6);
        }
        assert!(
            inline().is_none(),
            "proactive refresh belongs on the worker"
        );
        dns.cache.for_name(host).entries.get(&key).unwrap().until = Instant::now();
        assert!(inline().is_none(), "SWR must have a refresh task");
        assert!(dns.cache.for_name(host).inflight.is_empty());
        dns.set_plugin_hosts(&[(host.to_owned(), "192.0.2.20".to_owned())].into());
        assert_eq!(
            retry
                .parse_address_answer(&inline().unwrap())
                .unwrap()
                .addresses,
            [IpAddr::from([192, 0, 2, 20])]
        );
        dns.set_plugin_hosts(&std::collections::BTreeMap::new());
        assert!(inline().is_none());
        assert_eq!(hits.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn cached_ipv6_only_route_does_not_start_a_stagger_timer() {
        let (uri, hits) = counting_resolver().await;
        let dns = test_dns(&uri, &[]);
        let host = "v6.bench.example";
        let ip = dns
            .preferred_address(host, DnsPurpose::Routing)
            .await
            .unwrap();
        assert!(ip.is_ipv6());
        // Both answers are cached. A single poll must suffice regardless of CPU load.
        tokio::select! {
            biased;
            result = dns.preferred_address(host, DnsPurpose::Routing) => assert_eq!(result.unwrap(), ip),
            () = std::future::ready(()) => panic!("cached A NODATA must not delay cached AAAA"),
        }
        assert_eq!(hits.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn cached_dual_answers_preserve_order_without_a_timer_or_io_driver() {
        let dns = test_dns("udp://127.0.0.1:1", &[]);
        let host = "both.example";
        let four = [IpAddr::from([192, 0, 2, 5]), IpAddr::from([192, 0, 2, 7])];
        let six = [
            "2001:db8::2".parse::<IpAddr>().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];
        for (qtype, ips) in [(1, four), (28, six)] {
            let key = CacheKey {
                name: host.to_owned(),
                purpose: DnsPurpose::Routing,
                query: CacheQuery::Wire(qtype),
            };
            let data = DnsAnswer {
                addresses: ips.to_vec(),
                ttl: 120,
                rcode: 0,
            };
            dns.cache
                .for_name(host)
                .inflight
                .insert(key.clone(), (42, watch::channel(None).1));
            dns.cache.complete(key, 42, Some(Arc::new(data)));
        }
        // Even constructing a timeout on a ready cache hit would panic here.
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                assert_eq!(
                    dns.preferred_address(host, DnsPurpose::Routing)
                        .await
                        .unwrap(),
                    four[0]
                );
                assert_eq!(
                    dns.resolve(host, DnsPurpose::Routing).await.unwrap(),
                    [four, six].concat()
                );
            });
    }

    #[tokio::test]
    async fn old_leader_cannot_repopulate_cache_or_displace_new_lookup_after_clear() {
        let (uri, _) = counting_resolver().await;
        let dns = test_dns(&uri, &[]);
        let key = CacheKey {
            name: "handoff.example".to_owned(),
            purpose: DnsPurpose::Routing,
            query: CacheQuery::Wire(1),
        };
        let (old_tx, old_rx) = watch::channel(None);
        dns.cache
            .for_name(&key.name)
            .inflight
            .insert(key.clone(), (10, old_rx.clone()));
        dns.clear_cache_sync();
        // Simulate a completing lookup with the current generation, so
        // this case still exercises the independent inflight token check.
        let old = dns.fetch_and_store_cache(
            key.clone(),
            10,
            old_tx,
            dns.generation.load(Ordering::Acquire),
        );
        let (_tx, rx) = watch::channel(None);
        dns.cache
            .for_name(&key.name)
            .inflight
            .insert(key.clone(), (11, rx));
        old.await;
        assert_eq!(
            old_rx
                .borrow()
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap()
                .addresses,
            [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]
        );
        let state = dns.cache.for_name(&key.name);
        assert!(state.entries.peek(&key).is_none());
        assert_eq!(state.inflight[&key].0, 11);
    }

    #[tokio::test]
    async fn only_fresh_positive_routing_answers_can_feed_direct() {
        use DnsPurpose::{Direct, ProxyServer, Routing};
        let (uri, hits) = counting_resolver().await;
        let dns = test_dns(&uri, &[]);
        let host = "recent.example";
        let first = dns.resolve_v4_only(host, Routing).await.unwrap();
        assert_eq!(dns.resolve_v4_only(host, Direct).await.unwrap(), first);
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        assert_ne!(dns.resolve_v4_only(host, ProxyServer).await.unwrap(), first);
        let key = CacheKey {
            name: host,
            purpose: Routing,
            query: CacheQuery::Wire(1),
        };
        dns.cache.for_name(host).entries.get(&key).unwrap().until = Instant::now();
        assert_ne!(dns.resolve_v4_only(host, Direct).await.unwrap(), first);
        dns.clear_cache_sync();
        let direct = dns.resolve_v4_only(host, Direct).await.unwrap();
        assert_ne!(dns.resolve_v4_only(host, Routing).await.unwrap(), direct);
        assert_eq!(hits.load(Ordering::Relaxed), 5);
        for purpose in [Routing, Direct] {
            assert!(
                dns.resolve_v4_only("v6.bench.example", purpose)
                    .await
                    .is_err()
            );
        }
        assert_eq!(hits.load(Ordering::Relaxed), 7);
    }

    #[tokio::test]
    async fn distinct_direct_or_encrypted_policy_never_borrows_routing() {
        let (a, hits_a) = counting_resolver().await;
        let (b, hits_b) = counting_resolver().await;
        let dns = test_dns(&a, &[&b]);
        dns.resolve_v4_only("split.example", DnsPurpose::Routing)
            .await
            .unwrap();
        dns.resolve_v4_only("split.example", DnsPurpose::Direct)
            .await
            .unwrap();
        assert_eq!(hits_a.load(Ordering::Relaxed), 1);
        assert_eq!(hits_b.load(Ordering::Relaxed), 1);
        let dns = test_dns(&a, &[]);
        // The loopback nameserver keeps both calls on this test server.
        dns.set_prefer_domestic_dot_for_direct(true);
        dns.resolve_v4_only("dot.example", DnsPurpose::Routing)
            .await
            .unwrap();
        dns.resolve_v4_only("dot.example", DnsPurpose::Direct)
            .await
            .unwrap();
        assert_eq!(hits_a.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn virtual_dns_reply_uses_lru_cache_and_stale_while_revalidate() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = server.recv_from(&mut buf).await {
                let count = hits_srv.fetch_add(1, Ordering::Relaxed) + 1;
                if let Ok(req) = DnsRequest::parse_wire(&buf[..n]) {
                    let ip = if count == 1 {
                        [198, 51, 100, 1]
                    } else {
                        [198, 51, 100, 2]
                    };
                    let reply = req.build_response(&[(&ip, 1)], 0);
                    let _ = server.send_to(&reply, peer).await;
                }
            }
        });

        let dns_json = format!(
            r#"{{
                "dns": {{
                    "enable": true,
                    "ipv6": false,
                    "enhanced-mode": "redir-host",
                    "nameserver": ["udp://127.0.0.1:{port}"],
                    "default-nameserver": ["udp://127.0.0.1:{port}"]
                }}
            }}"#
        );
        let settings: ProfileDnsSettings = serde_json::from_str(&dns_json).unwrap();
        let dns = Arc::new(RuntimeDns::from_settings(Some(&settings)).unwrap());

        // 1. First query hits upstream server (returns 198.51.100.1, TTL=1s).
        let q1 = DnsRequest::build_query("cache-swr.example", 1, 0x3001).unwrap();
        let r1 = dns.reply(&q1.raw, DnsPurpose::Routing).await.unwrap();
        let a1 = q1.parse_address_answer(&r1).unwrap();
        assert_eq!(
            a1.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]
        );
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // 2. Immediate second query serves straight from LRU cache (upstream hits stays 1).
        let q2 = DnsRequest::build_query("cache-swr.example", 1, 0x3002).unwrap();
        let r2 = dns.reply(&q2.raw, DnsPurpose::Routing).await.unwrap();
        let a2 = q2.parse_address_answer(&r2).unwrap();
        assert_eq!(
            a2.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]
        );
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // 3. Age entry past TTL (within 120s grace) -> SWR returns cached IP instantly and refreshes
        //    to 198.51.100.2 asynchronously in the background!
        {
            let mut st = dns.cache.for_name("cache-swr.example");
            let key = CacheKey {
                name: "cache-swr.example",
                query: CacheQuery::Wire(1),
                purpose: DnsPurpose::Routing,
            };
            st.entries.get(&key).unwrap().until =
                Instant::now().checked_sub(Duration::from_secs(2)).unwrap();
        }
        let q3 = DnsRequest::build_query("cache-swr.example", 1, 0x3003).unwrap();
        let r3 = dns.reply(&q3.raw, DnsPurpose::Routing).await.unwrap();
        let a3 = q3.parse_address_answer(&r3).unwrap();
        assert_eq!(
            a3.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]
        );

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(hits.load(Ordering::Relaxed), 2);
        let q4 = DnsRequest::build_query("cache-swr.example", 1, 0x3004).unwrap();
        let r4 = dns.reply(&q4.raw, DnsPurpose::Routing).await.unwrap();
        let a4 = q4.parse_address_answer(&r4).unwrap();
        assert_eq!(
            a4.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))]
        );
    }

    #[tokio::test]
    async fn cancelled_singleflight_never_poisons_inflight() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = server.recv_from(&mut buf).await {
                tokio::time::sleep(Duration::from_millis(60)).await;
                if let Ok(req) = DnsRequest::parse_wire(&buf[..n]) {
                    let ip = [198, 51, 100, 77];
                    let reply = req.build_response(&[(&ip, 60)], 0);
                    let _ = server.send_to(&reply, peer).await;
                }
            }
        });

        let dns_json = format!(
            r#"{{
                "dns": {{
                    "enable": true,
                    "ipv6": false,
                    "enhanced-mode": "redir-host",
                    "nameserver": ["udp://127.0.0.1:{port}"],
                    "default-nameserver": ["udp://127.0.0.1:{port}"]
                }}
            }}"#
        );
        let settings: ProfileDnsSettings = serde_json::from_str(&dns_json).unwrap();
        let dns = Arc::new(RuntimeDns::from_settings(Some(&settings)).unwrap());

        // Start a DNS query and cancel/abort the caller mid-flight (just like TCP flow abort or
        // `preferred_address` select!).
        let dns_cancel = Arc::clone(&dns);
        let handle = tokio::spawn(async move {
            let _ = dns_cancel
                .resolve("cancel-safe.example", DnsPurpose::Routing)
                .await;
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        handle.abort();
        let _ = handle.await;

        // Subsequent lookup for the exact same domain MUST succeed (never stuck as canceled!).
        let addrs = dns
            .resolve("cancel-safe.example", DnsPurpose::Routing)
            .await
            .expect("singleflight must recover cleanly after caller cancellation");
        assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);
        assert!(
            dns.cache
                .for_name("cancel-safe.example")
                .inflight
                .is_empty()
        );
    }

    #[tokio::test]
    async fn ipv6_enabled_resolve_never_stalls_on_missing_aaaa() {
        // Resolver 1 answers A immediately and returns empty NOERROR for AAAA.
        // Resolver 2 never answers AAAA (blackhole/slow secondary), simulating 5G dual-resolver
        // IPv4-only domains like `amp-api-edge.apps.apple.com`.
        let fast = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let fast_port = fast.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = fast.recv_from(&mut buf).await {
                if let Ok(req) = DnsRequest::parse_wire(&buf[..n]) {
                    let reply = if req.qtype == 1 {
                        let ip = [17, 253, 84, 10];
                        req.build_response(&[(&ip, 60)], 0)
                    } else {
                        req.build_response(&[], 0)
                    };
                    let _ = fast.send_to(&reply, peer).await;
                }
            }
        });
        let slow = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let slow_port = slow.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = slow.recv_from(&mut buf).await {
                if let Ok(req) = DnsRequest::parse_wire(&buf[..n])
                    && req.qtype == 1
                {
                    let ip = [17, 253, 84, 10];
                    let reply = req.build_response(&[(&ip, 60)], 0);
                    let _ = slow.send_to(&reply, peer).await;
                }
            }
        });

        let dns_json = format!(
            r#"{{
                "dns": {{
                    "enable": true,
                    "ipv6": true,
                    "enhanced-mode": "redir-host",
                    "nameserver": ["udp://127.0.0.1:{fast_port}", "udp://127.0.0.1:{slow_port}"],
                    "default-nameserver": ["udp://127.0.0.1:{fast_port}"]
                }}
            }}"#
        );
        let settings: ProfileDnsSettings = serde_json::from_str(&dns_json).unwrap();
        let dns = Arc::new(RuntimeDns::from_settings(Some(&settings)).unwrap());

        let t0 = Instant::now();
        let addrs = dns
            .resolve("v4only-apple.example", DnsPurpose::Direct)
            .await
            .expect("v4-only resolve should succeed rapidly");
        assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(17, 253, 84, 10))]);
        assert!(
            t0.elapsed() < Duration::from_millis(120),
            "IPv4-only resolve must not stall behind missing AAAA ({:?})",
            t0.elapsed()
        );
    }

    #[tokio::test]
    async fn dot_mux_lane_multiplexes_32_out_of_order_queries_on_one_connection() {
        assert!(matches!(
            DnsResolver::parse("tls://1.1.1.1"),
            Ok(DnsResolver::Tls {
                connect_ip: Some(IpAddr::V4(ip)),
                ref sni,
                port: 853,
            }) if ip == Ipv4Addr::new(1, 1, 1, 1) && sni == "1.1.1.1"
        ));
        assert!(matches!(
            DnsResolver::parse("dot://dns.alidns.com:8853"),
            Ok(DnsResolver::Tls {
                connect_ip: None,
                ref sni,
                port: 8853,
            }) if sni == "dns.alidns.com"
        ));

        let (client_side, mut server_side) = tokio::io::duplex(65_536);
        let lane = DotMuxLane::spawn(client_side);

        // Mock RFC 7858 server: reads all 32 queries first, then intentionally replies in REVERSE
        // order (31 -> 0) to prove true out-of-order pipelined multiplexing on ONE socket!
        let server_task = tokio::spawn(async move {
            let mut received = Vec::with_capacity(32);
            for _ in 0..32 {
                let mut len_buf = [0u8; 2];
                server_side.read_exact(&mut len_buf).await.unwrap();
                let n = usize::from(u16::from_be_bytes(len_buf));
                let mut raw = vec![0u8; n];
                server_side.read_exact(&mut raw).await.unwrap();
                received.push(raw);
            }
            for raw in received.into_iter().rev() {
                let req = DnsRequest::parse_wire(&raw).unwrap();
                let idx: u8 = req
                    .name
                    .strip_prefix("q")
                    .and_then(|s| s.split('.').next())
                    .and_then(|s| s.parse().ok())
                    .unwrap();
                let ip = [198, 51, 100, idx];
                let reply = req.build_response(&[(&ip, 60)], 0);
                server_side
                    .write_all(&(reply.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                server_side.write_all(&reply).await.unwrap();
            }
            server_side.flush().await.unwrap();
        });

        let mut handles = Vec::with_capacity(32);
        for i in 0..32u8 {
            let l = Arc::clone(&lane);
            handles.push(tokio::spawn(async move {
                // Intentionally reuse identical caller txid (0x1234) across all 32 concurrent
                // queries to verify DotMuxLane wire-ID rewriting & restoration!
                let host = format!("q{i}.dot.test");
                let req = DnsRequest::build_query(&host, 1, 0x1234).unwrap();
                let wire = l
                    .query(
                        &req,
                        DNS_IO_TIMEOUT,
                        &EncryptedReplyErrors::default(),
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                    )
                    .await
                    .expect("dot mux query");
                assert_eq!(u16::from_be_bytes([wire[0], wire[1]]), 0x1234);
                let ans = req.parse_address_answer(&wire).unwrap();
                assert_eq!(
                    ans.addresses,
                    vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, i))]
                );
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn nxdomain_caches_negatively_and_queries_upstream_only_once() {
        use std::sync::atomic::AtomicUsize;
        use tokio::net::UdpSocket;

        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = sock.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            for _ in 0..4 {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                hits_bg.fetch_add(1, Ordering::Relaxed);
                if let Ok(req) = DnsRequest::parse_wire(&buf[..n]) {
                    // Verify EDNS0 OPT 1232 is advertised on our outbound queries!
                    assert!(req.used_edns);
                    assert_eq!(req.advertised_udp_size, 1232);
                    let reply = req.build_response(&[], 3); // NXDOMAIN
                    let _ = sock.send_to(&reply, peer).await;
                }
            }
        });

        let dns_json = format!(
            r#"{{
                "dns": {{
                    "enable": true,
                    "ipv6": false,
                    "nameserver": ["udp://127.0.0.1:{port}"],
                    "default-nameserver": ["udp://127.0.0.1:{port}"]
                }}
            }}"#
        );
        let settings: ProfileDnsSettings = serde_json::from_str(&dns_json).unwrap();
        let dns = Arc::new(RuntimeDns::from_settings(Some(&settings)).unwrap());

        let q1 = DnsRequest::build_query("does-not-exist.lave.test", 1, 0x5001).unwrap();
        let r1 = dns.reply(&q1.raw, DnsPurpose::Routing).await.unwrap();
        assert_eq!(r1[3] & 0x0F, 3, "first reply must preserve NXDOMAIN rcode");

        let q2 = DnsRequest::build_query("does-not-exist.lave.test", 1, 0x5002).unwrap();
        let r2 = dns.reply(&q2.raw, DnsPurpose::Routing).await.unwrap();
        assert_eq!(r2[3] & 0x0F, 3, "cached reply must preserve NXDOMAIN rcode");
        assert_eq!(
            hits.load(Ordering::Relaxed),
            1,
            "NXDOMAIN must be answered with ONE single upstream query and cached negatively"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn dot_mux_single_query_timeout_does_not_kill_sibling_queries() {
        let (client_side, mut server_side) = tokio::io::duplex(65_536);
        let lane = DotMuxLane::spawn(client_side);

        // Mock server: ignores "slow.dot.test" (simulating an unresponsive authoritative zone)
        // and answers "fast.dot.test" after 140 ms (after the slow query has timed out at 60 ms),
        // keeping the duplex channel open until signaled so `lane.is_usable()` stays observable.
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let mut fast_raw = None;
            for _ in 0..2 {
                let mut len_buf = [0u8; 2];
                server_side.read_exact(&mut len_buf).await.unwrap();
                let n = usize::from(u16::from_be_bytes(len_buf));
                let mut raw = vec![0u8; n];
                server_side.read_exact(&mut raw).await.unwrap();
                let req = DnsRequest::parse_wire(&raw).unwrap();
                if req.name == "fast.dot.test" {
                    fast_raw = Some(req);
                }
            }
            tokio::time::sleep(Duration::from_millis(140)).await;
            let req = fast_raw.unwrap();
            let ip = [198, 51, 100, 77];
            let reply = req.build_response(&[(&ip, 60)], 0);
            server_side
                .write_all(&(reply.len() as u16).to_be_bytes())
                .await
                .unwrap();
            server_side.write_all(&reply).await.unwrap();
            server_side.flush().await.unwrap();
            let _ = done_rx.await;
        });

        let l1 = Arc::clone(&lane);
        let slow_fut = tokio::spawn(async move {
            let req = DnsRequest::build_query("slow.dot.test", 1, 0x1001).unwrap();
            l1.query(
                &req,
                Duration::from_millis(60),
                &EncryptedReplyErrors::default(),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
            .await
        });
        let l2 = Arc::clone(&lane);
        let fast_fut = tokio::spawn(async move {
            let req = DnsRequest::build_query("fast.dot.test", 1, 0x1002).unwrap();
            l2.query(
                &req,
                Duration::from_millis(500),
                &EncryptedReplyErrors::default(),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
            .await
        });

        assert!(
            matches!(
                slow_fut.await.unwrap(),
                Err(ExchangeError::Other(RuntimeError::Timeout))
            ),
            "unresponsive domain must time out cleanly"
        );
        let fast_wire = fast_fut.await.unwrap().expect(
            "sibling query must succeed despite another query timing out on the same DoT lane",
        );
        let fast_req = DnsRequest::build_query("fast.dot.test", 1, 0x1002).unwrap();
        let ans = fast_req.parse_address_answer(&fast_wire).unwrap();
        assert_eq!(
            ans.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]
        );
        assert!(
            lane.is_usable(),
            "healthy DoT lane must remain usable after a single slow-query timeout"
        );
        let _ = done_tx.send(());
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn dot_query_addresses_enforces_total_deadline() {
        // Bind a local TCP listener that accepts connections and never completes TLS handshake.
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let _accept = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = listener.accept().await {
                held.push(s);
            }
        });
        let dns = Arc::new(RuntimeDns::system_default().unwrap());
        let req = DnsRequest::build_query("deadline.dot.test", 1, 0x2001).unwrap();
        let addrs = [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ];
        let t0 = Instant::now();
        let res = dns
            .query_dot_addresses_with_deadline(
                &req,
                "127.0.0.1",
                port,
                &addrs,
                tokio::time::Instant::now() + Duration::from_millis(180),
                None,
            )
            .await;
        assert!(matches!(
            res,
            Err(ExchangeError::Other(RuntimeError::Timeout))
        ));
        assert!(
            t0.elapsed() < Duration::from_millis(600),
            "DoT multi-address failover must respect total deadline, elapsed={:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn wp4_tls_resolver_parses_separate_connect_ip_and_sni() {
        assert_eq!(
            DnsResolver::parse("tls://223.5.5.5#dns.alidns.com").unwrap(),
            DnsResolver::Tls {
                connect_ip: Some(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))),
                sni: "dns.alidns.com".to_owned(),
                port: 853,
            }
        );
        assert_eq!(
            DnsResolver::parse("tls://1.12.12.12:853#dot.pub").unwrap(),
            DnsResolver::Tls {
                connect_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 12, 12, 12))),
                sni: "dot.pub".to_owned(),
                port: 853,
            }
        );
        assert_eq!(
            DnsResolver::parse("dot://dns.alidns.com").unwrap(),
            DnsResolver::Tls {
                connect_ip: None,
                sni: "dns.alidns.com".to_owned(),
                port: 853,
            }
        );
        // IP-pinned DoT resolver is valid as a bootstrap resolver without circular resolution.
        let dns_json = r#"{
            "dns": {
                "enable": true,
                "nameserver": ["tls://223.5.5.5#dns.alidns.com"],
                "default-nameserver": ["tls://223.5.5.5#dns.alidns.com"]
            }
        }"#;
        let settings: ProfileDnsSettings = serde_json::from_str(dns_json).unwrap();
        let dns = RuntimeDns::from_settings(Some(&settings)).unwrap();
        assert_eq!(dns.domestic_dot.len(), 2);
    }

    #[tokio::test]
    async fn wp4_dot_mux_evicts_and_reconnects_after_server_eof() {
        // Simulate `1.12.12.12` closing the TLS/TCP connection with EOF right after query #1.
        let (client_side, mut server_side) = tokio::io::duplex(4096);
        let lane = DotMuxLane::spawn(client_side);

        let srv = tokio::spawn(async move {
            let mut len_buf = [0u8; 2];
            server_side.read_exact(&mut len_buf).await.unwrap();
            let n = usize::from(u16::from_be_bytes(len_buf));
            let mut raw = vec![0u8; n];
            server_side.read_exact(&mut raw).await.unwrap();
            let req = DnsRequest::parse_wire(&raw).unwrap();
            let ip = [223, 5, 5, 5];
            let reply = req.build_response(&[(&ip, 60)], 0);
            server_side
                .write_all(&(reply.len() as u16).to_be_bytes())
                .await
                .unwrap();
            server_side.write_all(&reply).await.unwrap();
            server_side.flush().await.unwrap();
            // Immediately drop server stream -> client lane observes EOF!
            drop(server_side);
        });

        // Pre-seed the pooled lane into `RuntimeDns::dot_pool` for a closed local port.
        let closed_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let dns = Arc::new(RuntimeDns::system_default().unwrap());
        let pool_key = (
            "dot.pub".to_owned(),
            closed_port,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        dns.dot_pool
            .lock()
            .await
            .insert(pool_key.clone(), Arc::clone(&lane));

        // Query #1 succeeds over the warm multiplexed lane.
        let q1 = DnsRequest::build_query("first.dot.test", 1, 0x7001).unwrap();
        let w1 = dns
            .query_dot_addresses_with_deadline(
                &q1,
                "dot.pub",
                closed_port,
                &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                tokio::time::Instant::now() + Duration::from_secs(1),
                None,
            )
            .await
            .expect("first query over warm lane must succeed");
        let a1 = q1.parse_address_answer(&w1).unwrap();
        assert_eq!(a1.addresses, vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))]);
        srv.await.unwrap();

        // Give reader task a moment to observe EOF (simulating server idle-close before query #2).
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!lane.is_usable(), "lane must become unusable on server EOF");

        // Query #2 must evict the dead lane and attempt reconnect (or on immediate EOF during
        // query, increment `dot_reconnects` and retry). Test BOTH:
        // (a) EOF observed mid-query on a freshly seeded lane that dies after receiving query #2.
        let (client2, mut server2) = tokio::io::duplex(4096);
        let lane2 = DotMuxLane::spawn(client2);
        tokio::spawn(async move {
            let mut len_buf = [0u8; 2];
            if server2.read_exact(&mut len_buf).await.is_ok() {
                drop(server2);
            }
        });
        dns.dot_pool.lock().await.insert(pool_key.clone(), lane2);

        let q2 = DnsRequest::build_query("second.dot.test", 1, 0x7002).unwrap();
        let res2 = dns
            .query_dot_addresses_with_deadline(
                &q2,
                "dot.pub",
                closed_port,
                &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                tokio::time::Instant::now() + Duration::from_millis(400),
                None,
            )
            .await;
        assert!(res2.is_err());
        let (queries, errors, reconnects) = dns.dot_stats();
        assert_eq!(queries, 2);
        assert_eq!(errors, 1);
        assert_eq!(
            reconnects, 1,
            "server EOF mid-query must evict lane and trigger automatic reconnect retry"
        );
        assert!(
            !dns.dot_pool.lock().await.contains_key(&pool_key),
            "dead lane must be evicted from dot_pool"
        );
    }

    #[tokio::test]
    async fn wp8_non_bootstrap_dns_never_falls_back_to_plaintext_wan() {
        let wan_sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let wan_addr = wan_sock.local_addr().unwrap();
        let wan_hits = Arc::new(AtomicU64::new(0));
        let hits_bg = Arc::clone(&wan_hits);
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = wan_sock.recv_from(&mut buf).await {
                hits_bg.fetch_add(1, Ordering::Relaxed);
                if let Ok(req) = DnsRequest::parse_wire(&buf[..n]) {
                    let wire = req.build_response(&[(&[203, 0, 113, 9], 60)], 0);
                    let _ = wan_sock.send_to(&wire, peer).await;
                }
            }
        });

        let dns = Arc::new(RuntimeDns::system_default().unwrap());
        let req = DnsRequest::build_query("non-bootstrap.invalid", 1, 0x7788).unwrap();

        // 1. Non-bootstrap query (`allow_wan_bootstrap = false`) MUST NEVER touch plaintext WAN DNS!
        let _ = dns
            .query_system_with_wan_servers(&req, false, &[wan_addr])
            .await;
        assert_eq!(
            wan_hits.load(Ordering::Relaxed),
            0,
            "non-bootstrap query leaked to plaintext WAN DNS"
        );

        // 2. Bootstrap query (`allow_wan_bootstrap = true`) IS permitted to resolve DoH/DoT host.
        let wire = dns
            .query_system_with_wan_servers(&req, true, &[wan_addr])
            .await
            .expect("bootstrap query must succeed via WAN DNS");
        let parsed = req.parse_address_answer(&wire).unwrap();
        assert_eq!(
            parsed.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]
        );
        assert_eq!(wan_hits.load(Ordering::Relaxed), 1);
        srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn direct_dns_rejects_upstream_198_18_fake_ip_and_prefers_encrypted_domestic_dot() {
        // 1. Spawn two mock UDP resolvers: one mimics an upstream OpenClash LAN router returning
        //    198.18.2.202 (Fake-IP), the other returns a real Mainland China IPv4 (110.242.68.66).
        let fake_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let fake_port = fake_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = fake_sock.recv_from(&mut buf).await {
                if let Ok(req) = DnsRequest::parse_wire(&buf[..n]) {
                    let reply = req.build_response(&[(&[198, 18, 2, 202], 60)], 0);
                    let _ = fake_sock.send_to(&reply, peer).await;
                }
            }
        });

        let real_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let real_port = real_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = real_sock.recv_from(&mut buf).await {
                if let Ok(req) = DnsRequest::parse_wire(&buf[..n]) {
                    // Slight delay so the poisoned 198.18.2.202 responder ALWAYS arrives first.
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    let reply = req.build_response(&[(&[110, 242, 68, 66], 120)], 0);
                    let _ = real_sock.send_to(&reply, peer).await;
                }
            }
        });

        let dns_json = format!(
            r#"{{
                "dns": {{
                    "enable": true,
                    "nameserver": ["udp://127.0.0.1:{real_port}"],
                    "direct-nameserver": ["udp://127.0.0.1:{fake_port}", "udp://127.0.0.1:{real_port}"],
                    "default-nameserver": ["udp://127.0.0.1:{real_port}"]
                }}
            }}"#
        );
        let settings: ProfileDnsSettings = serde_json::from_str(&dns_json).unwrap();
        let dns = Arc::new(RuntimeDns::from_settings(Some(&settings)).unwrap());
        let q = DnsRequest::build_query("www.baidu.com", 1, 0x8101).unwrap();
        let wire = dns.reply(&q.raw, DnsPurpose::Direct).await.unwrap();
        let ans = q.parse_address_answer(&wire).unwrap();
        assert_eq!(
            ans.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(110, 242, 68, 66))],
            "198.18.2.202 OpenClash Fake-IP must be rejected even when it arrives first"
        );

        // 2. When ALL direct-nameserver entries return only 198.18.x.x, Direct falls back to normal.
        let dns_json_fallback = format!(
            r#"{{
                "dns": {{
                    "enable": true,
                    "nameserver": ["udp://127.0.0.1:{real_port}"],
                    "direct-nameserver": ["udp://127.0.0.1:{fake_port}"],
                    "default-nameserver": ["udp://127.0.0.1:{real_port}"]
                }}
            }}"#
        );
        let settings_fb: ProfileDnsSettings = serde_json::from_str(&dns_json_fallback).unwrap();
        let dns_fb = Arc::new(RuntimeDns::from_settings(Some(&settings_fb)).unwrap());
        let q2 = DnsRequest::build_query("www.qq.com", 1, 0x8102).unwrap();
        let wire2 = dns_fb.reply(&q2.raw, DnsPurpose::Direct).await.unwrap();
        let ans2 = q2.parse_address_answer(&wire2).unwrap();
        assert_eq!(
            ans2.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(110, 242, 68, 66))],
            "poisoned-only direct pool must fall back to normal resolver"
        );

        // 3. When `prefer_domestic_dot_for_direct` is ON and resolvers are non-loopback, Direct
        //    serves via the pre-warmed encrypted domestic DoT lane (and caches the result).
        let (client_side, mut server_side) = tokio::io::duplex(4096);
        let lane = DotMuxLane::spawn(client_side);
        let dot_hits = Arc::new(AtomicUsize::new(0));
        let dot_hits_srv = Arc::clone(&dot_hits);
        tokio::spawn(async move {
            let mut len_buf = [0u8; 2];
            while server_side.read_exact(&mut len_buf).await.is_ok() {
                let n = usize::from(u16::from_be_bytes(len_buf));
                let mut raw = vec![0u8; n];
                if server_side.read_exact(&mut raw).await.is_err() {
                    break;
                }
                dot_hits_srv.fetch_add(1, Ordering::Relaxed);
                let req = DnsRequest::parse_wire(&raw).unwrap();
                let ip = [180, 101, 50, 188];
                let reply = req.build_response(&[(&ip, 120)], 0);
                let _ = server_side
                    .write_all(&(reply.len() as u16).to_be_bytes())
                    .await;
                let _ = server_side.write_all(&reply).await;
                let _ = server_side.flush().await;
            }
        });
        let prod_json = r#"{
            "dns": {
                "enable": true,
                "nameserver": ["https://overseas.example:44443/dns-query"],
                "direct-nameserver": ["system"],
                "default-nameserver": ["udp://119.29.29.29:53"]
            }
        }"#;
        let prod_settings: ProfileDnsSettings = serde_json::from_str(prod_json).unwrap();
        let prod_dns = Arc::new(RuntimeDns::from_settings(Some(&prod_settings)).unwrap());
        prod_dns.set_prefer_domestic_dot_for_direct(true);
        assert!(!prod_dns.has_loopback_resolver());
        let primary_key = (
            "dns.alidns.com".to_owned(),
            853,
            IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
        );
        prod_dns.dot_pool.lock().await.insert(primary_key, lane);

        let q3 = DnsRequest::build_query("www.baidu.com", 1, 0x8103).unwrap();
        let w3 = prod_dns.reply(&q3.raw, DnsPurpose::Direct).await.unwrap();
        let a3 = q3.parse_address_answer(&w3).unwrap();
        assert_eq!(
            a3.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(180, 101, 50, 188))]
        );
        assert_eq!(dot_hits.load(Ordering::Relaxed), 1);

        // Second query hits RuntimeDns LRU cache with zero extra DoT round-trips.
        let w4 = prod_dns.reply(&q3.raw, DnsPurpose::Direct).await.unwrap();
        let a4 = q3.parse_address_answer(&w4).unwrap();
        assert_eq!(
            a4.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(180, 101, 50, 188))]
        );
        assert_eq!(dot_hits.load(Ordering::Relaxed), 1);
    }
    #[test]
    fn compiled_fake_ip_filters_match_like_the_per_query_matcher() {
        // The matcher used before patterns were compiled once at load.
        fn reference(pattern: &str, name: &str) -> bool {
            let p = pattern.to_ascii_lowercase();
            if let Some(base) = p.strip_prefix("+.") {
                return name == base
                    || name
                        .strip_suffix(base)
                        .is_some_and(|prefix| prefix.ends_with('.'));
            }
            let labels: Vec<&str> = name.split('.').collect();
            let parts: Vec<&str> = p.split('.').collect();
            labels.len() == parts.len()
                && labels
                    .iter()
                    .zip(parts.iter())
                    .all(|(l, part)| *part == "*" || l == part)
        }
        let patterns = [
            "+.lan",
            "*.lan",
            "*.Local",
            "time.*.com",
            "time.*.*.com",
            "+.Msftncsi.com",
            "+.",
            "*",
            "",
            "a..b",
            "*.*",
            "exact.example",
            "+.qq.com",
            ".",
            "+.a.b.c",
        ];
        let names = [
            "lan",
            "a.lan",
            "a.b.lan",
            "x.local",
            "X.Local",
            "time.apple.com",
            "time.a.b.com",
            "time.com",
            "www.msftncsi.com",
            "msftncsi.com",
            "Msftncsi.com",
            "",
            ".",
            "a.",
            "a..b",
            "exact.example",
            "sub.exact.example",
            "qq.com",
            "wx.qq.com",
            "notqq.com",
            "x.a.b.c",
            "a.b.c",
            "b.c",
        ];
        for p in patterns {
            let compiled = FakeIpFilter::compile(p);
            for n in names {
                assert_eq!(
                    compiled.matches(n),
                    reference(p, n),
                    "pattern {p:?} name {n:?}"
                );
            }
        }
    }

    #[test]
    fn omitted_bootstrap_synthesizes_ip_resolvers_and_preserves_fake_ip() {
        let airport_json = r#"{
            "dns": {
                "enable": true,
                "enhanced-mode": "fake-ip",
                "nameserver": ["tls://119.29.29.29", "tls://223.5.5.5", "https://dns.alidns.com/dns-query"],
                "proxy-server-nameserver": ["tls://119.29.29.29", "tls://223.5.5.5"]
            }
        }"#;
        let settings: ProfileDnsSettings = serde_json::from_str(airport_json).unwrap();
        let dns = RuntimeDns::from_settings(Some(&settings)).unwrap();
        let snap = dns.config_snapshot();
        assert!(
            snap.map_a_fake_ip,
            "Fake-IP must stay active when default-nameserver is omitted"
        );
        assert_eq!(
            snap.bootstrap,
            vec!["udp://1.12.12.12:53", "udp://223.5.5.5:53"]
        );
        assert!(dns.should_fake_ip("www.google.com", 1));

        let doh_only_json = r#"{
            "dns": {
                "enable": true,
                "enhanced-mode": "fake-ip",
                "nameserver": ["https://dns.alidns.com/dns-query"]
            }
        }"#;
        let doh_settings: ProfileDnsSettings = serde_json::from_str(doh_only_json).unwrap();
        let doh_dns = RuntimeDns::from_settings(Some(&doh_settings)).unwrap();
        let doh_snap = doh_dns.config_snapshot();
        assert!(doh_snap.map_a_fake_ip);
        assert_eq!(
            doh_snap.bootstrap,
            vec!["udp://223.5.5.5:53", "udp://119.29.29.29:53"]
        );
    }

    #[test]
    fn dot_parser_normalizes_dnspod_and_alidns_literal_ips() {
        assert_eq!(
            DnsResolver::parse("tls://119.29.29.29").unwrap(),
            DnsResolver::Tls {
                connect_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 12, 12, 12))),
                sni: "dot.pub".to_owned(),
                port: 853,
            }
        );
        assert_eq!(
            DnsResolver::parse("tls://223.5.5.5").unwrap(),
            DnsResolver::Tls {
                connect_ip: Some(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))),
                sni: "dns.alidns.com".to_owned(),
                port: 853,
            }
        );
        // Explicit `#sni` override is always respected verbatim.
        assert_eq!(
            DnsResolver::parse("tls://223.5.5.5:853#custom.example").unwrap(),
            DnsResolver::Tls {
                connect_ip: Some(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))),
                sni: "custom.example".to_owned(),
                port: 853,
            }
        );
    }

    #[test]
    fn doh_chunked_decoder_requires_full_trailer_crlf_before_keep_alive() {
        // Incomplete final terminator (`0\r\n` without trailing `\r\n`): MUST NOT declare complete!
        let incomplete = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n";
        assert!(decode_doh_http_body(incomplete, false).unwrap().is_none());

        // Complete chunked response with exact trailing `\r\n` -> keep_alive = true.
        let complete = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\n";
        let (body, ka) = decode_doh_http_body(complete, false).unwrap().unwrap();
        assert_eq!(body, b"abcd");
        assert!(ka);

        // Complete chunked response with HTTP trailer headers -> trailers consumed, keep_alive = true.
        let with_trailer = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\nX-Check: 1\r\n\r\n";
        let (body2, ka2) = decode_doh_http_body(with_trailer, false).unwrap().unwrap();
        assert_eq!(body2, b"abcd");
        assert!(ka2);

        // Trailing garbage bytes after terminator -> MUST NOT reuse keep-alive socket!
        let extra = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\nEXTRA";
        let (body3, ka3) = decode_doh_http_body(extra, false).unwrap().unwrap();
        assert_eq!(body3, b"abcd");
        assert!(!ka3);
    }

    #[tokio::test]
    async fn plugin_host_overrides_resolve_exact_wildcard_and_bypass_fake_ip() {
        let cfg_json = r#"{
            "dns": {
                "enable": true,
                "ipv6": true,
                "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "nameserver": ["udp://127.0.0.1:1"]
            }
        }"#;
        let settings: ProfileDnsSettings = serde_json::from_str(cfg_json).unwrap();
        let dns = Arc::new(RuntimeDns::from_settings(Some(&settings)).expect("dns"));

        // Before installing plugin hosts, example domains use Fake-IP.
        assert!(dns.should_fake_ip_with_override(
            "nas.corp.test",
            1,
            Some(lave_core::wrl::WrlDnsMode::Fake)
        ));

        let mut hosts = std::collections::BTreeMap::new();
        hosts.insert("nas.corp.test".to_owned(), "10.0.0.50".to_owned());
        hosts.insert("*.lan.test".to_owned(), "10.0.0.88".to_owned());
        hosts.insert("v6.corp.test".to_owned(), "2001:db8::9".to_owned());
        dns.set_plugin_hosts(&hosts);

        // Plugin [Host] entries MUST bypass Fake-IP and answer A / AAAA locally.
        assert!(!dns.should_fake_ip_with_override(
            "nas.corp.test",
            1,
            Some(lave_core::wrl::WrlDnsMode::Fake)
        ));
        assert!(!dns.should_fake_ip_with_override(
            "app.lan.test",
            1,
            Some(lave_core::wrl::WrlDnsMode::Fake)
        ));

        let a_ans = dns
            .address_answer("nas.corp.test", 1, DnsPurpose::Routing, false)
            .await
            .expect("exact host answer");
        assert_eq!(
            a_ans.data.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 50))]
        );

        let wild_ans = dns
            .address_answer("printer.lan.test", 1, DnsPurpose::Routing, false)
            .await
            .expect("wildcard host answer");
        assert_eq!(
            wild_ans.data.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 88))]
        );

        let aaaa_ans = dns
            .address_answer("v6.corp.test", 28, DnsPurpose::Routing, false)
            .await
            .expect("aaaa host answer");
        assert_eq!(
            aaaa_ans.data.addresses,
            vec![IpAddr::V6("2001:db8::9".parse().unwrap())]
        );

        // Clearing plugin hosts restores Fake-IP eligibility.
        dns.set_plugin_hosts(&std::collections::BTreeMap::new());
        assert!(dns.should_fake_ip_with_override(
            "nas.corp.test",
            1,
            Some(lave_core::wrl::WrlDnsMode::Fake)
        ));
    }
}
