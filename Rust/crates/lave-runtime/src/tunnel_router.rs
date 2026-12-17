//! Full Lave routing engine, group health failover, demand-triggered `url-test`
//! health probing, and traffic/diagnostic counters (`TunnelCounters` JSON schema).

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use lave_core::packet::{
    DnsAssociationMatch, FakeIpPool, FakeIpZone, PacketDnsAssociations, TUNNEL_CLIENT_V4,
    TUNNEL_CLIENT_V6, TUNNEL_DNS_V4, TUNNEL_DNS_V6,
};
use lave_core::profile::{
    CompiledRoutingProfile, NetworkKind, ProfileError, ProfileGroup, ProfileRoute,
};
use lave_core::resources::{
    CompiledExternalResources, ExternalDecisionOutcome, ExternalResourceBundleSpec,
};
use lave_core::socks::{Address, SocksTarget};
use lave_core::wrl::{
    WrlAction, WrlDecisionOutcome, WrlDomainDecision, WrlEngine, WrlQuery, WrlTables,
};
use serde::Serialize;
use ss_preconnect::Connection;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::RuntimeError;
use crate::anytls_client::{
    AnyTlsDialTimings, AnyTlsNodeConfig, AnyTlsReader, AnyTlsSession, AnyTlsSessionPool,
    AnyTlsWriter, CnIpPredicate, PoolPolicy, Socks5HopConfig, WarmPoolSnapshot,
    dial_tcp_happy_eyeballs_with_tos, measure_anytls_https_health, open_anytls_owned_candidates,
    open_anytls_socks5_entry, open_anytls_stream_candidates, prewarm_anytls_current,
    probe_anytls_node_fast, try_open_anytls_owned_pooled_traced, try_open_anytls_pooled_traced,
    try_pooled_socks5_entry,
};
use crate::direct_promotion::DirectPromotionCache;
use crate::dns_runtime::{DnsPurpose, RuntimeDns};
use crate::geoip_accel::{
    BoundedGeoWaitOutcome, DomainGeoClass, GeoAccelPolicy, GeoAccelSnapshot, GeoClassRecord,
    GeoIpClassifier, classify_ipv4s, is_public_routable_v4,
};
use crate::shadowsocks_client::{ProxyIo, ShadowsocksNode};
use crate::smart_route::{SmartRouteEngine, SmartRouteSnapshot};
use crate::trojan_client::{
    ChainedSocks5Pool, ProbeTransport, TrojanNodeConfig, TrojanTlsPool, measure_proxy_health,
    measure_trojan_https_health, open_socks5_via_entry, open_trojan_candidates,
    try_open_chain_for_entry, try_open_parked_trojan,
};
use crate::udp::{UdpBudget, UdpEgress, UdpSessionPlan};
use crate::waterfall::{
    DEFAULT_IOS_WATERFALL_CAPACITY, FlowWaterfallTrace, SessionSource, WaterfallRecord,
    WaterfallRing, WaterfallSummary,
};

mod ss_preconnect;
pub(crate) use ss_preconnect::UdpChain;
pub use ss_preconnect::{
    SS_HELLO_REPLY_TIMEOUT, SsHelloHandshake, SsHelloRoute, record_ss_hello_replied,
    ss_hello_recovery_snapshot,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum UdpPlanUse {
    Relay,
    FullAddressList,
}

const DIRECT_DIAL_TIMEOUT: Duration = Duration::from_secs(8);
const SWITCH_COOLDOWN: Duration = Duration::from_secs(15);
const FAILURE_EXCLUSION: Duration = Duration::from_secs(60);
const PROBE_GLOBAL_SPACING: Duration = Duration::from_secs(30);
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const PROBE_DNS_TIMEOUT: Duration = Duration::from_millis(1200);
const PREWARM_TARGET_PER_NODE: usize = 3;
const PREWARM_COOLDOWN: Duration = Duration::from_millis(300);
const RECENT_FLOW_RING_CAP: usize = 64;
const TTFB_SAMPLE_RING_CAP: usize = 60;

/// Full multi-layer route explanation returned to UI/CLI tracers (User WRL → Modules →
/// External Rule-Sets → Compiled Routing Profile → Active Mode).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteExplanation {
    pub host: String,
    pub port: u16,
    pub network: &'static str,
    pub decision: &'static str,
    pub action: String,
    pub exit: String,
    pub group_chain: Vec<String>,
    pub rule_source: &'static str,
    pub rule_line: Option<usize>,
    pub rule_text: Option<String>,
    pub dns_mode: &'static str,
    pub fast_path: &'static str,
    pub elapsed_ns: u64,
    pub needs_resolution: bool,
    pub note: Option<String>,
}

#[inline]
fn empty_latencies() -> &'static HashMap<String, f64> {
    static EMPTY: OnceLock<HashMap<String, f64>> = OnceLock::new();
    EMPTY.get_or_init(HashMap::new)
}

type PrewarmCounts = Arc<Mutex<HashMap<String, usize>>>;

enum PrewarmTarget {
    AnyTls,
    Trojan,
    Chain {
        parent: String,
        hop: Socks5HopConfig,
    },
}

struct PrewarmInflightGuard {
    map: PrewarmCounts,
    node: Arc<str>,
}

impl PrewarmInflightGuard {
    /// Read the deficit and reserve slots in a single critical section.
    /// Concurrent DNS and TCP arrivals must not both fill the same gap.
    fn reserve(map: &PrewarmCounts, name: &str, grant: impl FnOnce(usize) -> usize) -> Vec<Self> {
        let count = {
            let mut locked = map
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let n = grant(locked.get(name).copied().unwrap_or(0));
            if n == 0 {
                return Vec::new();
            }
            *locked.entry(name.to_owned()).or_default() += n;
            n
        };
        let node: Arc<str> = Arc::from(name);
        (0..count)
            .map(|_| Self {
                map: Arc::clone(map),
                node: Arc::clone(&node),
            })
            .collect()
    }
}

impl Drop for PrewarmInflightGuard {
    fn drop(&mut self) {
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = guard.get_mut(self.node.as_ref()) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(self.node.as_ref());
            }
        }
    }
}

/// Single entry in the fixed-size 64-slot live connection trace ring (~14 KiB bounded RAM).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentFlowRecord {
    pub id: u64,
    pub host: String,
    pub port: u16,
    pub network: &'static str,
    pub action: String,
    pub exit: String,
    pub rule_source: &'static str,
    pub rule_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_group: Option<String>,
    pub pool_hit: bool,
    pub stale_redial: bool,
    pub dial_ms: Option<u64>,
    pub ttfb_ms: Option<u64>,
    pub hedged: bool,
    pub sticky: bool,
    pub failed: bool,
    pub timestamp_ms: u64,
}

/// Diagnostic counters serialized directly to JSON for Swift `TunnelHome.swift`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelCounters {
    pub tcp: u64,
    pub udp: u64,
    pub direct: u64,
    pub forwarded: u64,
    pub rejected: u64,
    pub apple_test: u64,
    pub external_test: u64,
    pub established: u64,
    pub received: u64,
    pub failed: u64,
    pub apple_opened: u64,
    pub apple_received: u64,
    pub safari_opened: u64,
    pub safari_received: u64,
    pub healthy_groups: usize,
    pub tested_groups: usize,
    pub health_probe_starts: Option<u64>,
    pub health_probe_low_memory_skips: Option<u64>,
    pub google_opened: u64,
    pub google_received: u64,
    pub google_exit: Option<String>,
    pub last_test_exit: Option<String>,
    pub last_safari_exit: Option<String>,
    pub echo_received: u64,
    pub last_echo_exit: Option<String>,
    pub pool_hits: u64,
    pub pool_misses: u64,
    pub pool_recycled: u64,
    pub pool_prewarmed: u64,
    pub stale_pool_redials: u64,
    pub sni_healed: u64,
    pub network_resets: u64,
    pub fast_dns_replies: u64,
    pub wrl_matches: u64,
    pub ewma_ttfb_ms: u64,
    pub hedged_triggers: u64,
    pub hedged_wins: u64,
    /// Problems found while loading rules (unknown targets, broken modules, skipped or
    /// truncated rule-set entries). The rules still load; these explain surprising routes.
    pub config_warnings: Vec<String>,
}

/// Cold-redial recipe carried by a warm-pooled Trojan stream so the relay layer can transparently
/// recover with ClientHello/request replay if an idle pooled TLS socket was closed by the server.
#[derive(Debug, Clone)]
pub enum TrojanColdRedial {
    Direct {
        exit_name: String,
        target: SocksTarget,
    },
    Chained {
        exit_name: String,
        parent_name: String,
        hop: Socks5HopConfig,
        target: SocksTarget,
    },
}

/// Established outbound TCP stream (Direct or `AnyTLS` / Chained `SOCKS5`).
#[derive(Debug)]
pub enum EgressTcpStream {
    Direct {
        stream: TcpStream,
        flow_id: u64,
    },
    /// Legacy split `(AnyTlsReader, AnyTlsWriter)` egress (used when `tide_zero_alloc = false`
    /// or chained SOCKS5-over-AnyTLS).
    AnyTls {
        reader: AnyTlsReader,
        writer: AnyTlsWriter,
        business_group: Option<(String, String)>,
        flow_id: u64,
    },
    /// WP2 single-task exclusively owned `AnyTLS` session (zero `split` / `BiLock` / `AsyncMutex`).
    AnyTlsOwned {
        session: Box<AnyTlsSession>,
        business_group: Option<(String, String)>,
        flow_id: u64,
    },
    Shadowsocks {
        stream: Box<dyn ProxyIo>,
        business_group: Option<(String, String)>,
        flow_id: u64,
    },
    /// Native Trojan TLS stream (direct Trojan TCP or chained SOCKS5-over-Trojan).
    Trojan {
        stream: Box<tokio_rustls::client::TlsStream<TcpStream>>,
        business_group: Option<(String, String)>,
        flow_id: u64,
        redial: Option<TrojanColdRedial>,
    },
}

#[derive(Debug)]
pub struct ProxyRelay {
    pub stream: Box<dyn ProxyIo>,
    pub business_group: Option<(String, String)>,
    pub flow_id: u64,
    pub redial: Option<TrojanColdRedial>,
}

impl EgressTcpStream {
    pub fn into_proxy_relay(self) -> Option<ProxyRelay> {
        match self {
            Self::Trojan {
                stream,
                business_group,
                flow_id,
                redial,
            } => Some(ProxyRelay {
                stream,
                business_group,
                flow_id,
                redial,
            }),
            Self::Shadowsocks {
                stream,
                business_group,
                flow_id,
            } => Some(ProxyRelay {
                stream,
                business_group,
                flow_id,
                redial: None,
            }),
            _ => None,
        }
    }
}

/// Stage reported back from active streams for counter & health accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficStage {
    Established,
    Received,
    Failed,
}

#[derive(Debug, Clone, Copy)]
struct HealthSample {
    ms: f64,
    at: Instant,
}

#[derive(Debug)]
struct GroupHealthState {
    selections: HashMap<String, String>,
    measured: HashSet<String>,
    healthy: HashSet<String>,
    consecutive_failures: HashMap<String, u32>,
    last_switch: HashMap<String, Instant>,
    samples: HashMap<String, HashMap<String, HealthSample>>,
    excluded: HashMap<String, HashMap<String, Instant>>,
    cursor: HashMap<String, usize>,
    due: HashMap<String, Instant>,
    global_due: Instant,
    probe_running: bool,
    probe_starts: u64,
    probe_low_memory_skips: u64,
}

/// Optional callback invoked before background health probes to check available OS memory.
pub type MemoryCheckFn = Arc<dyn Fn() -> bool + Send + Sync + 'static>;

/// Configuration for launching a [`TunnelRouter`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone)]
pub struct TunnelRouterOptions {
    pub mode: String,
    pub forced_node: Option<String>,
    pub choices: HashMap<String, String>,
    pub prefer_reliable_google: bool,
    pub tide_quic_reject: bool,
    pub tide_zero_alloc: bool,
    pub tide_warm_pool: bool,
    pub tide_geoip_accel: bool,
    pub tide_cn_real_ip: bool,
    pub tide_smart_route: bool,
    pub pool_policy: PoolPolicy,
    pub geo_policy: GeoAccelPolicy,
    pub wrl_rules: Option<String>,
    /// Optional JSON-serialized [`ExternalResourceBundleSpec`] (external rule-sets, GeoIP/ASN,
    /// and built-in/remote optimization modules), or a [`RESIDENT_RESOURCES_PREFIX`] marker
    /// that reuses an identical bundle a live router already compiled.
    pub external_resources_json: Option<String>,
    pub has_probe_memory_headroom: Option<MemoryCheckFn>,
}

impl Default for TunnelRouterOptions {
    fn default() -> Self {
        Self {
            mode: String::new(),
            forced_node: None,
            choices: HashMap::new(),
            prefer_reliable_google: false,
            tide_quic_reject: false,
            tide_zero_alloc: true,
            tide_warm_pool: true,
            tide_geoip_accel: true,
            tide_cn_real_ip: true,
            tide_smart_route: false,
            pool_policy: PoolPolicy::openwrt(),
            geo_policy: GeoAccelPolicy::openwrt(),
            wrl_rules: None,
            external_resources_json: None,
            has_probe_memory_headroom: None,
        }
    }
}

impl std::fmt::Debug for TunnelRouterOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelRouterOptions")
            .field("mode", &self.mode)
            .field("forced_node", &self.forced_node)
            .field("prefer_reliable_google", &self.prefer_reliable_google)
            .field("tide_quic_reject", &self.tide_quic_reject)
            .field("tide_zero_alloc", &self.tide_zero_alloc)
            .field("tide_warm_pool", &self.tide_warm_pool)
            .field("tide_geoip_accel", &self.tide_geoip_accel)
            .field("tide_cn_real_ip", &self.tide_cn_real_ip)
            .field("tide_smart_route", &self.tide_smart_route)
            .field("pool_policy", &self.pool_policy)
            .field("geo_policy", &self.geo_policy)
            .field("has_wrl_rules", &self.wrl_rules.is_some())
            .field(
                "has_external_resources",
                &self.external_resources_json.is_some(),
            )
            .finish_non_exhaustive()
    }
}

/// Result of an end-to-end TLS + `AnyTLS` + HTTP(S) latency probe for a single profile node.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeProbeResult {
    pub name: String,
    pub latency_ms: Option<u32>,
    pub ok: bool,
}

/// Progressive snapshot of an asynchronous all-node latency sweep (polled every ~120ms for live UI).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeProgressSnapshot {
    pub job_id: u64,
    pub total: usize,
    pub completed: usize,
    pub done: bool,
    pub elapsed_ms: u64,
    pub results: Vec<NodeProbeResult>,
}

#[derive(Debug)]
struct ActiveProbeJob {
    job_id: u64,
    started_at: Instant,
    total: usize,
    completed: usize,
    done: bool,
    results: Vec<Option<NodeProbeResult>>,
    cancel: Arc<AtomicBool>,
}

const HEDGE_BUDGET_RATIO: f64 = 0.05;
const HEDGE_MAX_BURST: f64 = 2.0;
const HEDGE_MIN_DELAY_MS: u64 = 150;
const HEDGE_DEFAULT_DELAY_MS: u64 = 240;
const HEDGE_MAX_DELAY_MS: u64 = 1_500;

/// Rolling per-node P80 dial tracker + 5% token bucket for budgeted adaptive hedged dialing.
#[derive(Debug)]
struct HedgeBudgetState {
    rings: HashMap<String, VecDeque<u64>>,
    tokens: f64,
}

impl Default for HedgeBudgetState {
    fn default() -> Self {
        Self {
            rings: HashMap::new(),
            tokens: 1.0,
        }
    }
}

impl HedgeBudgetState {
    fn record_dial(&mut self, node: &str, dial_ms: u64) {
        let ring = self
            .rings
            .entry(node.to_owned())
            .or_insert_with(|| VecDeque::with_capacity(64));
        if ring.len() >= 64 {
            ring.pop_front();
        }
        ring.push_back(dial_ms);
    }

    fn p80_ms(&self, node: &str) -> Option<u64> {
        let ring = self.rings.get(node)?;
        let len = ring.len().min(64);
        if len == 0 {
            return None;
        }
        let mut scratch = [0u64; 64];
        for (slot, &val) in scratch[..len].iter_mut().zip(ring.iter()) {
            *slot = val;
        }
        let idx = ((len * 80).div_ceil(100)).saturating_sub(1);
        let (_, nth, _) = scratch[..len].select_nth_unstable(idx);
        Some(*nth)
    }

    fn prepare_delay(&mut self, node: &str, sticky: bool) -> Option<Duration> {
        self.tokens = (self.tokens + HEDGE_BUDGET_RATIO).min(HEDGE_MAX_BURST);
        if sticky {
            return None;
        }
        let ms = self.p80_ms(node).map_or(HEDGE_DEFAULT_DELAY_MS, |p80| {
            ((p80.saturating_mul(14)) / 10).clamp(HEDGE_MIN_DELAY_MS, HEDGE_MAX_DELAY_MS)
        });
        Some(Duration::from_millis(ms))
    }

    fn consume_on_stall(&mut self) -> bool {
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteMode {
    Rules,
    GlobalProxy,
    Direct,
    ForcedNode,
}

impl RouteMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Rules => "rules",
            Self::GlobalProxy => "proxy",
            Self::Direct => "direct",
            Self::ForcedNode => "node",
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
struct LiveRouteSnapshot {
    mode: RouteMode,
    forced: Option<String>,
    prefer_reliable_google: bool,
    tide_quic_reject: bool,
    tide_zero_alloc: bool,
    tide_warm_pool: bool,
    tide_geoip_accel: bool,
    tide_cn_real_ip: bool,
    wrl_overlay: Option<Arc<WrlEngine>>,
    /// Enabled modules, each compiled on its own so one broken module cannot disable the rest.
    module_overlays: Vec<Arc<WrlEngine>>,
    /// Some overlay rule tests `src_ip`, so decisions depend on the requesting client.
    src_ip_rules: bool,
    external_resources: Option<Arc<CompiledExternalResources>>,
    /// Keeps the bundle that `module_overlays` / `external_resources` came from alive, so an
    /// unchanged bundle is reused by the next config update (see [`OverlayCompileCache`]).
    _resource_bundle: Option<Arc<CompiledResourceBundle>>,
    selections: HashMap<String, String>,
    warnings: Arc<[String]>,
}

/// Which rule layer produced a match, in evaluation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleLayer {
    UserWrl,
    Module,
    Resource,
}

impl RuleLayer {
    fn tag(self) -> &'static str {
        match self {
            Self::UserWrl => "wrl",
            Self::Module => "module",
            Self::Resource => "resource",
        }
    }
}

/// First match found among the overlay layers that sit above `routing.json`.
#[derive(Debug, Clone)]
struct OverlayMatch {
    layer: RuleLayer,
    line: Option<usize>,
    rule_name: Option<Arc<str>>,
    action: WrlAction,
    modifiers: lave_core::wrl::WrlModifiers,
    is_catch_all: bool,
}

/// Outcome of evaluating all overlay layers for one query.
#[derive(Debug, Clone)]
enum OverlayOutcome {
    Matched(OverlayMatch),
    /// A layer needs the destination address before it can decide.
    NeedsAddress,
    /// No overlay layer matched; `routing.json` decides.
    Fallthrough,
}

/// Matches the external lookup followed by the profile's CN fallback in
/// both the data plane and route explanation. Never stored on a shared engine.
fn has_country_table(
    profile: &CompiledRoutingProfile,
    ext: Option<&CompiledExternalResources>,
    code: &str,
) -> bool {
    (code.eq_ignore_ascii_case("CN") && profile.has_cn_geoip())
        || ext.is_some_and(|e| e.has_country(code))
}

impl LiveRouteSnapshot {
    /// Evaluates user WRL, then modules, then external rule-sets, stopping at the first
    /// match. Every runtime check (routing, Fake-IP, QUIC refusal, Full-Cone UDP) goes
    /// through here, so they can no longer disagree about which layer wins.
    fn evaluate_overlays(
        &self,
        query: &WrlQuery<'_>,
        profile: &CompiledRoutingProfile,
    ) -> OverlayOutcome {
        // DNS-time policy (including Fake-IP zones) must stay conservative:
        // the answer may outlive this snapshot and a later table reload.
        self.evaluate_with_tables(query, profile, WrlTables::ALL)
    }

    fn evaluate_routing(
        &self,
        query: &WrlQuery<'_>,
        profile: &CompiledRoutingProfile,
    ) -> OverlayOutcome {
        let ext = self.external_resources.as_deref();
        let tables = WrlTables {
            has_country: &|code| has_country_table(profile, ext, code),
            has_asn: ext.is_some_and(CompiledExternalResources::has_asn_table),
        };
        self.evaluate_with_tables(query, profile, tables)
    }

    fn evaluate_with_tables(
        &self,
        query: &WrlQuery<'_>,
        profile: &CompiledRoutingProfile,
        tables: WrlTables<'_>,
    ) -> OverlayOutcome {
        let mut enriched = query.clone();
        if let Some(ip) = enriched.resolved_ip.or_else(|| enriched.host.parse().ok()) {
            if let Some(ref ext) = self.external_resources {
                enriched.geo = enriched.geo.or_else(|| ext.lookup_country(ip));
                enriched.asn = enriched.asn.or_else(|| ext.lookup_asn(ip));
            }
            if enriched.geo.is_none() && profile.lookup_cn_geoip(ip) == Some(true) {
                enriched.geo = Some("CN");
            }
        }
        let layers = self
            .wrl_overlay
            .iter()
            .map(|e| (RuleLayer::UserWrl, e))
            .chain(self.module_overlays.iter().map(|e| (RuleLayer::Module, e)));
        for (layer, engine) in layers {
            match engine.decide_with_tables(&enriched, tables) {
                WrlDecisionOutcome::Matched(m) => {
                    let is_catch_all = engine.is_rule_catch_all(m.rule_index);
                    return OverlayOutcome::Matched(OverlayMatch {
                        layer,
                        line: Some(m.line),
                        rule_name: Some(m.rule_text),
                        action: m.action,
                        modifiers: m.modifiers,
                        is_catch_all,
                    });
                }
                WrlDecisionOutcome::ResolutionRequired { .. } => {
                    return OverlayOutcome::NeedsAddress;
                }
                WrlDecisionOutcome::NoMatch => {}
            }
        }
        if let Some(ref ext) = self.external_resources {
            match ext.decide(
                enriched.host,
                enriched.sni,
                enriched.port,
                enriched.network,
                enriched.resolved_ip,
                enriched.resolution_failed,
            ) {
                ExternalDecisionOutcome::Matched(m) => {
                    return OverlayOutcome::Matched(OverlayMatch {
                        layer: RuleLayer::Resource,
                        line: None,
                        rule_name: Some(Arc::from(format!("RULE-SET,{}", m.set_name))),
                        action: m.action,
                        modifiers: m.modifiers,
                        is_catch_all: false,
                    });
                }
                ExternalDecisionOutcome::ResolutionRequired => return OverlayOutcome::NeedsAddress,
                ExternalDecisionOutcome::NoMatch => {}
            }
        }
        OverlayOutcome::Fallthrough
    }
}

/// Profile-independent compile output of an external resource bundle: its `extra_wrl`
/// modules and the compiled rule-sets / `GeoIP` tables.
#[derive(Debug)]
struct CompiledResourceBundle {
    modules: Vec<(
        String,
        Result<Arc<WrlEngine>, lave_core::wrl::WrlCompileError>,
    )>,
    resources: Arc<CompiledExternalResources>,
}

/// Live compiles of overlay sources, keyed by SHA-256. Only weak references are kept, so
/// nothing outlives the routers using it, but while any router (the running one during a
/// group switch or a profile hot-swap) still holds a result, an identical source is never
/// parsed and compiled again. A multi-megabyte bundle otherwise costs tens of milliseconds
/// and a transient heap spike comparable to its resident size on every `update_live_config`,
/// which the iOS Network Extension (≈50 MiB limit) cannot afford.
struct OverlayCompileCache {
    wrl: Vec<([u8; 32], std::sync::Weak<WrlEngine>)>,
    bundle: Vec<([u8; 32], std::sync::Weak<CompiledResourceBundle>)>,
}

static OVERLAY_COMPILE_CACHE: Mutex<OverlayCompileCache> = Mutex::new(OverlayCompileCache {
    wrl: Vec::new(),
    bundle: Vec::new(),
});

fn overlay_source_digest(src: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(src.as_bytes()).into()
}

fn lock_overlay_cache() -> std::sync::MutexGuard<'static, OverlayCompileCache> {
    OVERLAY_COMPILE_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn cached_overlay<T>(
    entries: &[([u8; 32], std::sync::Weak<T>)],
    digest: &[u8; 32],
) -> Option<Arc<T>> {
    entries
        .iter()
        .find(|(d, _)| d == digest)
        .and_then(|(_, weak)| weak.upgrade())
}

/// Records a fresh compile, dropping entries no router holds any more.
fn remember_overlay<T>(
    entries: &mut Vec<([u8; 32], std::sync::Weak<T>)>,
    digest: [u8; 32],
    compiled: &Arc<T>,
) {
    entries.retain(|(d, weak)| weak.strong_count() > 0 && *d != digest);
    entries.push((digest, Arc::downgrade(compiled)));
}

/// Compiles the user WRL overlay, reusing a live compile of the identical source.
fn compiled_wrl_overlay(src: &str) -> Result<Arc<WrlEngine>, RuntimeError> {
    let digest = overlay_source_digest(src);
    if let Some(hit) = cached_overlay(&lock_overlay_cache().wrl, &digest) {
        return Ok(hit);
    }
    let compiled = Arc::new(
        WrlEngine::compile(src)
            .map_err(|e| RuntimeError::Protocol(format!("invalid WRL rules: {e}")))?,
    );
    remember_overlay(&mut lock_overlay_cache().wrl, digest, &compiled);
    Ok(compiled)
}

/// Prefix of a digest-only `external_resources_json`: `sha256:` followed by the lowercase hex
/// SHA-256 of the trimmed bundle JSON (see [`resident_resources_marker`]). It stands for the
/// identical bundle a live router already compiled, so a host that knows the bundle is
/// unchanged need not re-send it, and the kernel need not re-parse and re-hash megabytes of
/// JSON, on every config update (each proxy-group switch). If no live router holds that bundle
/// (a fresh handle, a restart, or a different bundle), the update fails with
/// [`RuntimeError::ResourcesNotResident`] and the host must resend the full JSON. No JSON
/// document starts with this prefix, so full payloads behave exactly as before.
pub const RESIDENT_RESOURCES_PREFIX: &str = "sha256:";

/// Builds the [`RESIDENT_RESOURCES_PREFIX`] marker that stands for `bundle_json`.
#[must_use]
pub fn resident_resources_marker(bundle_json: &str) -> String {
    use std::fmt::Write as _;
    let mut marker = String::with_capacity(RESIDENT_RESOURCES_PREFIX.len() + 64);
    marker.push_str(RESIDENT_RESOURCES_PREFIX);
    for byte in overlay_source_digest(bundle_json.trim()) {
        let _ = write!(marker, "{byte:02x}");
    }
    marker
}

/// Decodes the 64 hex digits of a [`RESIDENT_RESOURCES_PREFIX`] marker.
fn parse_resident_digest(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.as_bytes();
    if hex.len() != 64 {
        return None;
    }
    let nibble = |c: u8| char::from(c).to_digit(16);
    let mut digest = [0u8; 32];
    for (byte, &[high, low]) in digest.iter_mut().zip(hex.as_chunks::<2>().0) {
        *byte = u8::try_from((nibble(high)? << 4) | nibble(low)?).ok()?;
    }
    Some(digest)
}

/// Parses and compiles an external resource bundle, reusing a live compile of the identical
/// JSON. A [`RESIDENT_RESOURCES_PREFIX`] marker only looks that live compile up.
fn compiled_resource_bundle(raw: &str) -> Result<Arc<CompiledResourceBundle>, RuntimeError> {
    if let Some(hex) = raw.strip_prefix(RESIDENT_RESOURCES_PREFIX) {
        let cache = lock_overlay_cache();
        return parse_resident_digest(hex)
            .and_then(|digest| cached_overlay(&cache.bundle, &digest))
            .ok_or(RuntimeError::ResourcesNotResident);
    }
    let digest = overlay_source_digest(raw);
    if let Some(hit) = cached_overlay(&lock_overlay_cache().bundle, &digest) {
        return Ok(hit);
    }
    let spec: ExternalResourceBundleSpec = serde_json::from_str(raw)
        .map_err(|e| RuntimeError::Protocol(format!("invalid external resources: {e}")))?;
    let modules = match spec.extra_wrl.as_deref().map(str::trim) {
        Some(extra) if !extra.is_empty() => WrlEngine::compile_modules(extra)
            .into_iter()
            .map(|m| (m.name, m.engine.map(Arc::new)))
            .collect(),
        _ => Vec::new(),
    };
    let compiled = Arc::new(CompiledResourceBundle {
        modules,
        resources: Arc::new(CompiledExternalResources::from_spec(&spec)),
    });
    drop(spec);
    remember_overlay(&mut lock_overlay_cache().bundle, digest, &compiled);
    Ok(compiled)
}

/// Unified production router driving both the in-process Packet Plane and local `SOCKS5` proxy.
#[derive(Debug, Clone)]
struct CachedRouteDecision {
    exit_name: String,
    url_test_group: Option<String>,
    rule_source: &'static str,
    rule_line: Option<usize>,
    rule_name: Option<Arc<str>>,
    rule_group: Option<Arc<str>>,
    egress_tos: u8,
}

static NEXT_ROUTER_ID: AtomicU64 = AtomicU64::new(1);

/// `true` when `host` spells exactly the address `ip` (brackets allowed, as rules accept).
fn host_is_literal(host: &str, ip: IpAddr) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<IpAddr>() == Ok(ip)
}

/// Formats `ip` like `ip.to_string()` into `buf` without allocating.
fn format_ip(ip: IpAddr, buf: &mut [u8; 64]) -> &str {
    use std::io::Write as _;
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    // The longest IPv6 text form is 45 bytes, so this cannot run out of room.
    let _ = write!(cursor, "{ip}");
    let len = usize::try_from(cursor.position()).unwrap_or(0);
    std::str::from_utf8(&buf[..len]).unwrap_or_default()
}

/// `warnings` followed by `extra`.
fn with_extra_warning(warnings: &[String], extra: &str) -> Arc<[String]> {
    warnings
        .iter()
        .cloned()
        .chain(std::iter::once(extra.to_owned()))
        .collect()
}

#[inline]
fn single_ss_peer_eligible(allow_pool: bool, addrs: &crate::dial::Candidates<'_>) -> bool {
    // Single-peer `connect_single_ss` stays pinned to one `(node, peer, tos)` socket
    // and never changes exit IP or replays payload, so `@sticky` flows safely use
    // same-peer overlap and lost-SYN stall recovery.
    allow_pool
        && addrs.tail.is_none()
        && addrs.initial.len() == 1
        && ss_preconnect::eligible_peer(addrs.initial[0])
}

#[inline]
fn post_connect_ss_tos(allow_cake_cs4: bool, is_ai: bool, wanfuse_tos: u8) -> Option<u8> {
    if !allow_cake_cs4 {
        return None;
    }
    if is_ai {
        Some(crate::TOS_CS4)
    } else if wanfuse_tos != 0 {
        Some(0)
    } else {
        None
    }
}

pub struct TunnelRouter {
    router_id: u64,
    pub profile: Arc<CompiledRoutingProfile>,
    pub dns: Arc<RuntimeDns>,
    pub fake_ip: Arc<FakeIpPool>,
    pub associations: Arc<PacketDnsAssociations>,
    pub udp_budget: Arc<UdpBudget>,
    pub anytls_pool: Arc<AnyTlsSessionPool>,
    /// Bounded 0-RTT warm TLS 1.3 pool for Trojan egress nodes.
    pub trojan_pool: Arc<TrojanTlsPool>,
    /// Bounded pre-authenticated `Trojan -> SOCKS5` pool for chained residential exits (`家庭IP`).
    pub chained_socks5_pool: Arc<ChainedSocks5Pool>,
    /// WP4 encrypted domestic `DoT` `GeoIP` classification cache + bounded wait coordinator.
    pub geo_classifier: Arc<GeoIpClassifier>,
    /// WP4 epoch-scoped Direct-Promotion domain cache (merged from WP0 extraction).
    pub direct_promotion: Arc<DirectPromotionCache>,
    /// WP7 silent smart-routing & cross-device bulk offload engine (`< 256 KiB` RAM).
    pub smart_route: Arc<SmartRouteEngine>,
    /// Lock-free runtime switch for WP7 (`tide_smart_route`), toggleable without restarting.
    tide_smart_route: Arc<AtomicBool>,
    /// Epoch-stamped 16-shard O(1) route decision memo cache (`~45 ns` lookup on repeat hosts,
    /// invalidated instantly on any `config_epoch` or `selections_generation` change).
    decision_memo: lave_core::fast_route::RouteMemoCache<CachedRouteDecision>,
    selections_generation: AtomicU64,
    /// Cumulative observed flow byte volume reported across direct & proxied TCP relays.
    observed_flow_bytes: AtomicU64,
    /// Bounded per-flow TCP waterfall telemetry ring buffer (4096 on `OpenWrt`, 256 on iOS).
    waterfall: Arc<WaterfallRing>,
    /// Wait-free atomic snapshot read on every DNS query, TCP flow, and UDP packet without
    /// acquiring any mutex or cloning `selections` maps on the hot path!
    live_snap: ArcSwap<LiveRouteSnapshot>,
    node_configs: HashMap<String, AnyTlsNodeConfig>,
    ss_configs: HashMap<String, ShadowsocksNode>,
    ss_preconnect: Arc<ss_preconnect::Pool>,
    trojan_configs: HashMap<String, TrojanNodeConfig>,
    // Most groups can borrow their profile members unchanged. Only mixed
    // groups need a filtered list of transport-capable nodes.
    smart_mixed_members: HashMap<String, Box<[String]>>,
    smart_probe_hints: arc_swap::ArcSwapOption<HashMap<String, f64>>,
    group_state: Mutex<GroupHealthState>,
    counters: Mutex<TunnelCounters>,
    recent_flows: Mutex<VecDeque<RecentFlowRecord>>,
    ttfb_samples: Mutex<VecDeque<u64>>,
    hedge_state: Mutex<HedgeBudgetState>,
    next_flow_id: AtomicU64,
    network_epoch: AtomicU64,
    /// Bounded per-epoch IPv6 network-unreachable latch `(network_epoch, latched_at)`.
    /// Captures epoch before dial, expires after `IPV6_UNREACHABLE_LATCH_TTL`, and clears on
    /// network change or any successful IPv6 dial.
    ipv6_unreachable_latch: Mutex<Option<(u64, Instant)>>,
    config_epoch: AtomicU64,
    next_probe_job_id: AtomicU64,
    active_probe: Mutex<Option<ActiveProbeJob>>,
    prewarm_reset: tokio::sync::watch::Sender<()>,
    prewarm_cooldown: Mutex<HashMap<String, Instant>>,
    prewarm_inflight: PrewarmCounts,
    trojan_prewarm_inflight: PrewarmCounts,
    chain_prewarm_inflight: PrewarmCounts,
    burst_followup_scheduled: Arc<AtomicBool>,
    memory_check: Option<MemoryCheckFn>,
    /// Set when the profile's DNS settings failed to load and the system resolver is used.
    /// Live config updates keep that resolver, so they keep this warning too.
    dns_fallback_warning: Option<String>,
    stopped: AtomicBool,
}

impl std::fmt::Debug for TunnelRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let live = self.live_snap.load();
        f.debug_struct("TunnelRouter")
            .field("forced", &live.forced)
            .field("prefer_reliable_google", &live.prefer_reliable_google)
            .finish_non_exhaustive()
    }
}

/// Returns `true` for local LAN / mDNS / reverse-DNS / single-label hostnames that must NEVER
/// receive synthetic Fake-IPs in any routing mode (even Global Proxy or Forced Node), so home
/// router dashboards (`openwrt.lan`), NAS devices (`nas`), and Bonjour services keep working.
pub(crate) fn is_local_lan_domain(name: &str) -> bool {
    const LOCAL_SUFFIXES: &[&str] = &[
        "local",
        "lan",
        "home.arpa",
        "arpa",
        "localhost",
        "localdomain",
        "internal",
    ];
    let d = name.trim_end_matches('.');
    if d.is_empty() || !d.contains('.') {
        return true;
    }
    LOCAL_SUFFIXES.iter().any(|suffix| {
        d.eq_ignore_ascii_case(suffix)
            || d.len() > suffix.len()
                && d[d.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
                && d.as_bytes()[d.len() - suffix.len() - 1] == b'.'
    })
}

/// Returns `true` for Fake-IP-sensitive infrastructure, LAN/mDNS, Captive Portal, APNs push,
/// NTP clock sync, payment/carrier-auth, and real-time P2P domains (`WeChat`, `NetEase` UU
/// Remote, STUN/TURN) that break or degrade if handed synthetic Fake-IPs instead of real IPs.
fn is_builtin_real_ip_domain(name: &str) -> bool {
    const REAL_IP_SUFFIXES: &[&str] = &[
        // 1. Local network, Bonjour/mDNS, HomeKit/AirPlay, and common home routers
        "local",
        "lan",
        "home.arpa",
        "localhost",
        "internal",
        "router.asus.com",
        "miwifi.com",
        "tplogin.cn",
        "melogin.cn",
        "falogin.cn",
        "tendawifi.com",
        // 2. Captive Portal probes (campus/hotel/airport Wi-Fi login popups)
        "captive.apple.com",
        "connectivitycheck.gstatic.com",
        "msftconnecttest.com",
        "msftncsi.com",
        "nmcheck.gnome.org",
        "detectportal.firefox.com",
        "wifi.vivo.com.cn",
        "connect.rom.miui.com",
        // 3. Apple Push Notification service (APNs), iMessage/IDS, Location, NTP time sync
        "push.apple.com",
        "push-apple.com.akadns.net",
        "ess.apple.com",
        "ls.apple.com",
        "bag.itunes.apple.com",
        "xp.apple.com",
        "cl2.apple.com",
        "cl4.apple.com",
        "cl5.apple.com",
        "time.apple.com",
        "time.asia.apple.com",
        "pool.ntp.org",
        "ntp.aliyun.com",
        "ntp.tencent.com",
        "gs-loc.apple.com",
        "gs-loc-cn.apple.com",
        // 4. WeChat / QQ / Alipay / UnionPay / carrier one-tap auth / UU Remote P2P
        "weixin.qq.com",
        "wechat.com",
        "servicewechat.com",
        "qpic.cn",
        "qlogo.cn",
        "wx.qq.com",
        "qq.com",
        "alipay.com",
        "alipayobjects.com",
        "alicdn.com",
        "unionpay.com",
        "95516.com",
        "cmpassport.com",
        "id6.me",
        "wostore.cn",
        "uu.163.com",
        "nie.netease.com",
        "netease.com",
    ];
    if is_local_lan_domain(name) {
        return true;
    }
    let d = name.trim_end_matches('.');
    if d.starts_with("stun.")
        || d.starts_with("turn.")
        || d.contains(".stun.")
        || d.starts_with("ntp.")
        || d.starts_with("time.")
    {
        return true;
    }
    REAL_IP_SUFFIXES.iter().any(|suffix| {
        d == *suffix
            || d.strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

/// Detached WP4 pure-local classification worker: queries encrypted domestic `DoT`
/// (`223.5.5.5#dns.alidns.com`, backup `1.12.12.12#dot.pub`), classifies all `A` records,
/// and promotes verified `GEOIP -> DIRECT` CN domains into the epoch-scoped `DirectPromotionCache`.
async fn classify_domain_via_domestic_dot(
    weak: std::sync::Weak<TunnelRouter>,
    expected_epoch: u64,
    domain: String,
) -> Option<(GeoClassRecord, Duration)> {
    let router = weak.upgrade()?;
    let (ans, elapsed) = router
        .dns
        .resolve_domestic_encrypted_a(&domain)
        .await
        .ok()?;
    let ipv4s: Vec<std::net::Ipv4Addr> = ans
        .addresses
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
        .collect();
    let class = classify_ipv4s(&ipv4s, |ip| router.is_cn_ip(ip));
    let primary_ip = match class {
        DomainGeoClass::Cn => ipv4s.first().copied().map(IpAddr::V4),
        DomainGeoClass::Foreign | DomainGeoClass::Mixed => ipv4s
            .iter()
            .copied()
            .find(|&ip| is_public_routable_v4(ip) && !router.is_cn_ip(IpAddr::V4(ip)))
            .map(IpAddr::V4),
        DomainGeoClass::Unknown => None,
    };
    if class == DomainGeoClass::Cn
        && !ipv4s.is_empty()
        && router.config_epoch() == expected_epoch
        && router.rule_confirms_geoip_direct(&domain, &ipv4s)
    {
        router.direct_promotion.promote(&domain, expected_epoch);
    }
    Some((
        GeoClassRecord {
            class,
            ipv4s,
            primary_ip,
            from_encrypted_upstream: true,
            ttl_secs: ans.ttl,
            expires_at: Instant::now(),
            last_used: 0,
        },
        elapsed,
    ))
}

fn apply_anytls_timings(
    trace: &mut FlowWaterfallTrace,
    source: SessionSource,
    exit_name: &str,
    timings: AnyTlsDialTimings,
    sent_early_data: bool,
) {
    exit_name.clone_into(&mut trace.exit);
    trace.mark_session_acquired(source, timings.session_acquired_at);
    if let Some(tcp_at) = timings.tcp_connected_at {
        trace.mark_tcp_connected(tcp_at);
    }
    if let Some(tls_at) = timings.tls_done_at {
        trace.mark_tls_done(tls_at);
    }
    trace.mark_stream_open_sent(timings.stream_open_sent_at);
    if sent_early_data {
        trace.mark_first_up_byte_at(timings.stream_open_sent_at);
    }
}

impl TunnelRouter {
    #[allow(clippy::too_many_lines)]
    fn validate_live_options(
        profile: &CompiledRoutingProfile,
        options: &TunnelRouterOptions,
    ) -> Result<LiveRouteSnapshot, RuntimeError> {
        let mode_str = if options.mode.is_empty() {
            "rules"
        } else {
            options.mode.as_str()
        };
        let route_mode = match mode_str {
            "rules" | "rule" => RouteMode::Rules,
            "node" => RouteMode::ForcedNode,
            "proxy" | "global" => RouteMode::GlobalProxy,
            "direct" => RouteMode::Direct,
            _ => return Err(RuntimeError::Protocol("invalid routing mode".into())),
        };
        let forced = if route_mode == RouteMode::ForcedNode {
            let name = options
                .forced_node
                .as_ref()
                .filter(|n| {
                    profile.nodes.get(*n).is_some_and(|spec| {
                        matches!(spec.kind.as_str(), "anytls" | "trojan" | "ss")
                    })
                })
                .cloned()
                .ok_or_else(|| RuntimeError::Protocol("missing forced proxy node".into()))?;
            Some(name)
        } else {
            None
        };

        for (group_name, chosen) in &options.choices {
            if !profile
                .groups
                .get(group_name)
                .is_some_and(|g| g.proxies.iter().any(|p| p == chosen))
            {
                return Err(RuntimeError::Protocol("invalid group selection".into()));
            }
        }

        // A proxy target is valid when the profile has a group or node with that name.
        let is_known =
            |name: &str| profile.groups.contains_key(name) || profile.nodes.contains_key(name);
        let mut warnings: Vec<String> = Vec::new();

        // Optional compiled WRL v1 rule overlay evaluated before `routing.json` rules. Syntax
        // errors are refused (the previous config stays live); unknown targets are reported
        // and routed through the main proxy group, as before.
        let wrl_overlay = match options.wrl_rules.as_deref().map(str::trim) {
            Some(src) if !src.is_empty() => {
                let compiled = compiled_wrl_overlay(src)?;
                for d in compiled.unknown_targets(is_known) {
                    warnings.push(format!("自定义规则第 {} 行：{}", d.line, d.message));
                }
                Some(compiled)
            }
            _ => None,
        };

        // Optional External Resources bundle (Remote Rule-Sets, GeoIP/ASN tables, and Modules).
        let mut module_overlays = Vec::new();
        let mut module_names = Vec::new();
        let mut external_resources = None;
        let mut resource_bundle = None;
        if let Some(raw_ext) = options.external_resources_json.as_deref().map(str::trim)
            && !raw_ext.is_empty()
        {
            let bundle = compiled_resource_bundle(raw_ext)?;
            for (name, module) in &bundle.modules {
                match module {
                    Ok(engine) => {
                        for d in engine.unknown_targets(is_known) {
                            warnings.push(format!("模块「{name}」第 {} 行：{}", d.line, d.message));
                        }
                        module_overlays.push(Arc::clone(engine));
                        module_names.push(name.clone());
                    }
                    Err(e) => warnings.push(format!(
                        "模块「{name}」第 {} 行无法编译，已停用：{}",
                        e.line, e.message
                    )),
                }
            }
            let compiled = &bundle.resources;
            warnings.extend(compiled.warnings().iter().cloned());
            for (set_name, target) in compiled.proxy_targets() {
                if !is_known(target) && !WrlAction::is_generic_proxy_name(target) {
                    warnings.push(format!(
                        "规则集「{set_name}」指向不存在的策略「{target}」，改走主代理组"
                    ));
                }
            }
            external_resources = (!compiled.is_empty()).then(|| Arc::clone(compiled));
            resource_bundle = Some(bundle);
        }
        // geo()/asn() without a loaded table never match; say so instead of failing quietly.
        let has_country =
            |code: &str| has_country_table(profile, external_resources.as_deref(), code);
        let has_asn = external_resources
            .as_ref()
            .is_some_and(|e| e.has_asn_table());
        let layers = wrl_overlay
            .iter()
            .map(|e| ("自定义规则".to_owned(), e))
            .chain(
                module_names
                    .iter()
                    .zip(&module_overlays)
                    .map(|(name, e)| (format!("模块「{name}」"), e)),
            );
        for (layer, engine) in layers {
            for d in engine.missing_tables(has_country, has_asn) {
                warnings.push(format!("{layer}第 {} 行：{}", d.line, d.message));
            }
        }

        let src_ip_rules = wrl_overlay
            .iter()
            .chain(&module_overlays)
            .any(|e| e.uses_src_ip());
        Ok(LiveRouteSnapshot {
            src_ip_rules,
            mode: route_mode,
            forced,
            prefer_reliable_google: options.prefer_reliable_google,
            tide_quic_reject: options.tide_quic_reject,
            tide_zero_alloc: options.tide_zero_alloc,
            tide_warm_pool: options.tide_warm_pool,
            tide_geoip_accel: options.tide_geoip_accel,
            tide_cn_real_ip: options.tide_cn_real_ip,
            wrl_overlay,
            module_overlays,
            external_resources,
            _resource_bundle: resource_bundle,
            selections: options.choices.clone(),
            warnings: warnings.into(),
        })
    }

    /// Publishes the current `selections` into the wait-free snapshot. Callers hold the
    /// `group_state` lock, so failover, health probes and user hot-reloads publish in the
    /// order they changed state and an older copy can never overwrite a newer choice.
    fn publish_selections(&self, state: &GroupHealthState) {
        self.live_snap.rcu(|cur| {
            let mut next = (**cur).clone();
            next.selections.clone_from(&state.selections);
            Arc::new(next)
        });
        // P2-4: bump selection generation so RouteMemoCache invalidates immediately on failover!
        self.selections_generation.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn route_memo_epoch(&self) -> u64 {
        (self.config_epoch() << 32)
            ^ (self.selections_generation.load(Ordering::Acquire) & 0xffff_ffff)
    }

    #[allow(clippy::too_many_lines)]
    pub fn new(
        profile: Arc<CompiledRoutingProfile>,
        options: TunnelRouterOptions,
    ) -> Result<Self, RuntimeError> {
        let mut live_cfg = Self::validate_live_options(&profile, &options)?;

        let mut dns_fallback_warning = None;
        let dns = match RuntimeDns::from_settings(profile.dns_settings.as_ref()) {
            Ok(d) => Arc::new(d),
            Err(err) => {
                if profile
                    .dns_settings
                    .as_ref()
                    .and_then(|s| s.dns.as_ref())
                    .is_some_and(|d| d.enable == Some(true))
                {
                    let warning =
                        format!("DNS 配置加载失败，已回退系统解析（Fake-IP 已停用）：{err}");
                    live_cfg.warnings = with_extra_warning(&live_cfg.warnings, &warning);
                    dns_fallback_warning = Some(warning);
                }
                Arc::new(RuntimeDns::system_default()?)
            }
        };
        dns.set_prefer_domestic_dot_for_direct(options.tide_geoip_accel);

        // Precompile TLS configs for every AnyTLS and Trojan node once at startup.
        let mut node_configs = HashMap::new();
        let mut ss_configs = HashMap::new();
        let mut trojan_configs = HashMap::new();
        for (name, spec) in &profile.nodes {
            if spec.kind == "anytls"
                && let Ok(cfg) = AnyTlsNodeConfig::from_profile_node(spec)
            {
                node_configs.insert(name.clone(), cfg);
            } else if spec.kind == "trojan"
                && let Ok(cfg) = TrojanNodeConfig::from_profile_node(spec)
            {
                trojan_configs.insert(name.clone(), cfg);
            } else if spec.kind == "ss" {
                ss_configs.insert(name.clone(), ShadowsocksNode::from_profile(spec)?);
            }
        }

        let primary = |name: &String| {
            node_configs.contains_key(name)
                || trojan_configs.contains_key(name)
                || ss_configs.contains_key(name)
        };
        let smart_mixed_members = profile
            .groups
            .iter()
            .filter(|(_, group)| group.kind == "url-test" && !group.proxies.iter().all(primary))
            .map(|(name, group)| {
                let members = group
                    .proxies
                    .iter()
                    .filter(|p| primary(p))
                    .cloned()
                    .collect();
                (name.clone(), members)
            })
            .collect();

        let anytls_pool = Arc::new(AnyTlsSessionPool::with_policy(
            options.pool_policy,
            options.tide_warm_pool,
        ));
        let smart_route = Arc::new(SmartRouteEngine::new());
        anytls_pool.attach_smart_route(Some(Arc::clone(&smart_route)));
        anytls_pool.set_cn_ip_predicate(Self::build_cn_ip_predicate(
            Arc::clone(&profile),
            live_cfg.external_resources.clone(),
        ));

        Ok(Self {
            router_id: NEXT_ROUTER_ID.fetch_add(1, Ordering::Relaxed),
            profile,
            dns,
            fake_ip: Arc::new(FakeIpPool::default()),
            associations: Arc::new(PacketDnsAssociations::new()),
            udp_budget: Arc::new(UdpBudget::default()),
            anytls_pool,
            trojan_pool: Arc::new(TrojanTlsPool::new(
                options.pool_policy.max_per_node.clamp(2, 8),
            )),
            chained_socks5_pool: Arc::new(ChainedSocks5Pool::new(4)),
            geo_classifier: Arc::new(GeoIpClassifier::new(options.geo_policy)),
            direct_promotion: Arc::new(DirectPromotionCache::new()),
            smart_route,
            tide_smart_route: Arc::new(AtomicBool::new(options.tide_smart_route)),
            decision_memo: lave_core::fast_route::RouteMemoCache::new(),
            selections_generation: AtomicU64::new(1),
            observed_flow_bytes: AtomicU64::new(0),
            waterfall: Arc::new(WaterfallRing::new(DEFAULT_IOS_WATERFALL_CAPACITY)),
            live_snap: ArcSwap::from_pointee(live_cfg),
            node_configs,
            trojan_configs,
            ss_configs,
            ss_preconnect: Arc::default(),
            smart_mixed_members,
            smart_probe_hints: arc_swap::ArcSwapOption::empty(),
            group_state: Mutex::new(GroupHealthState {
                selections: options.choices,
                measured: HashSet::new(),
                healthy: HashSet::new(),
                consecutive_failures: HashMap::new(),
                last_switch: HashMap::new(),
                samples: HashMap::new(),
                excluded: HashMap::new(),
                cursor: HashMap::new(),
                due: HashMap::new(),
                global_due: Instant::now() + PROBE_GLOBAL_SPACING,
                probe_running: false,
                probe_starts: 0,
                probe_low_memory_skips: 0,
            }),
            counters: Mutex::new(TunnelCounters::default()),
            recent_flows: Mutex::new(VecDeque::with_capacity(RECENT_FLOW_RING_CAP)),
            ttfb_samples: Mutex::new(VecDeque::with_capacity(TTFB_SAMPLE_RING_CAP)),
            hedge_state: Mutex::new(HedgeBudgetState::default()),
            next_flow_id: AtomicU64::new(1),
            network_epoch: AtomicU64::new(1),
            ipv6_unreachable_latch: Mutex::new(None),
            config_epoch: AtomicU64::new(1),
            next_probe_job_id: AtomicU64::new(1),
            active_probe: Mutex::new(None),
            prewarm_reset: tokio::sync::watch::channel(()).0,
            prewarm_cooldown: Mutex::new(HashMap::new()),
            prewarm_inflight: Arc::new(Mutex::new(HashMap::new())),
            trojan_prewarm_inflight: Arc::new(Mutex::new(HashMap::new())),
            chain_prewarm_inflight: Arc::new(Mutex::new(HashMap::new())),
            burst_followup_scheduled: Arc::new(AtomicBool::new(false)),
            memory_check: options.has_probe_memory_headroom,
            dns_fallback_warning,
            stopped: AtomicBool::new(false),
        })
    }

    /// Configures the TCP waterfall telemetry ring buffer capacity (4096 on `OpenWrt`, 256 on iOS).
    #[must_use]
    pub fn with_waterfall_capacity(mut self, capacity: usize) -> Self {
        self.waterfall = Arc::new(WaterfallRing::new(capacity));
        self
    }

    /// Carries the Fake-IP pool, real-IP DNS associations, waterfall telemetry ring, and WP7
    /// smart-routing model over from the router being replaced, so live profile swaps keep cached
    /// addresses, observability, and 24-hour learned priors.
    #[must_use]
    pub fn inheriting_address_state(mut self, previous: &TunnelRouter) -> Self {
        self.fake_ip = Arc::clone(&previous.fake_ip);
        self.associations = Arc::clone(&previous.associations);
        self.waterfall = Arc::clone(&previous.waterfall);
        self.smart_route = Arc::clone(&previous.smart_route);
        self.anytls_pool
            .attach_smart_route(Some(Arc::clone(&self.smart_route)));
        self.network_epoch.store(
            previous.network_epoch.load(Ordering::Acquire),
            Ordering::Release,
        );
        self.config_epoch.store(
            previous
                .config_epoch
                .load(Ordering::Acquire)
                .saturating_add(1),
            Ordering::Release,
        );
        self
    }

    /// Pushes a completed per-flow TCP waterfall record into the bounded ring buffer and feeds
    /// handshake-free latency (`stream_open_sent -> first_down_byte`) + throughput (`> 1 MiB`)
    /// into the WP7 smart-routing engine.
    pub fn record_waterfall(&self, record: WaterfallRecord) {
        self.record_stream_waterfall(record, None);
    }

    /// Preserve the existing per-flow scoring. Application pacing and local
    /// backpressure must not be interpreted as node health failures.
    pub fn record_stream_waterfall(
        &self,
        record: WaterfallRecord,
        sampler: Option<crate::waterfall::DownlinkSampler>,
    ) {
        // A local cancellation before any reply provides no evidence about the node.
        let canceled = matches!(record.close_reason, "client_abort" | "client_closed")
            && record.first_down_byte_us.is_none();
        if !canceled && record.decision == "proxy" && !record.exit.is_empty() {
            let open_to_first_down_ms =
                match (record.stream_open_sent_us, record.first_down_byte_us) {
                    (Some(open_us), Some(down_us)) if down_us >= open_us =>
                    {
                        #[allow(clippy::cast_precision_loss)]
                        Some((down_us - open_us) as f32 / 1000.0)
                    }
                    _ => None,
                };
            let transfer_us = record
                .closed_us
                .saturating_sub(record.stream_open_sent_us.unwrap_or(0));
            #[allow(clippy::cast_precision_loss)]
            let transfer_secs = (transfer_us as f32 / 1_000_000.0).max(0.001);
            let succeeded = !matches!(
                record.close_reason,
                "dial_error" | "pooled_confirm_failed" | "early_write_error"
            ) && (record.first_down_byte_us.is_some()
                || record.close_reason == "ok");
            self.smart_route.observe_flow(
                &record.exit,
                open_to_first_down_ms,
                record.bytes_down,
                transfer_secs,
                succeeded,
            );
        }
        self.waterfall.push_detailed(
            record,
            sampler.and_then(crate::waterfall::DownlinkSampler::finish),
        );
    }

    /// Returns up to `limit` most recent TCP waterfall records (newest first).
    #[must_use]
    pub fn recent_waterfall(&self, limit: usize) -> Vec<WaterfallRecord> {
        self.waterfall.recent(limit)
    }

    #[must_use]
    pub fn recent_detailed_waterfall(
        &self,
        limit: usize,
    ) -> Vec<crate::waterfall::DetailedWaterfallRecord> {
        self.waterfall.recent_detailed(limit)
    }

    /// Computes overall and per-node stage p50/p90 summary over the waterfall ring buffer.
    #[must_use]
    pub fn waterfall_summary(&self) -> WaterfallSummary {
        self.waterfall.summary()
    }

    /// Returns the configured waterfall ring buffer capacity.
    #[must_use]
    pub fn waterfall_capacity(&self) -> usize {
        self.waterfall.capacity()
    }

    /// Atomically hot-reloads routing mode, forced node, strategy group selections, QUIC
    /// refusal preference, and optional `WRL v1` rule overlay WITHOUT dropping the VPN tunnel
    /// or disrupting active connections. Rejects invalid configs cleanly without mutating state.
    pub fn update_live_config(
        self: &Arc<Self>,
        options: TunnelRouterOptions,
    ) -> Result<(), RuntimeError> {
        let mut next_live = Self::validate_live_options(&self.profile, &options)?;
        if let Some(ref warning) = self.dns_fallback_warning {
            next_live.warnings = with_extra_warning(&next_live.warnings, warning);
        }
        let next_ext = next_live.external_resources.clone();
        {
            let mut st = self
                .group_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (group_name, chosen) in options.choices {
                st.selections.insert(group_name, chosen);
            }
            st.excluded.clear();
            st.consecutive_failures.clear();
            next_live.selections.clone_from(&st.selections);
            // Stored under the same lock as failover publishes (see `publish_selections`).
            self.live_snap.store(Arc::new(next_live));
        }
        self.ss_preconnect.clear();
        self.anytls_pool.set_policy(options.pool_policy);
        self.anytls_pool.set_wp3_enabled(options.tide_warm_pool);
        self.anytls_pool
            .set_cn_ip_predicate(Self::build_cn_ip_predicate(
                Arc::clone(&self.profile),
                next_ext,
            ));
        self.geo_classifier.set_policy(options.geo_policy);
        self.tide_smart_route
            .store(options.tide_smart_route, Ordering::Release);
        self.dns
            .set_prefer_domestic_dot_for_direct(options.tide_geoip_accel);
        let new_epoch = self.config_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        self.geo_classifier.clear();
        self.direct_promotion.clear(new_epoch);
        self.prewarm_active_egress();
        self.start_wp4_prewarm();
        Ok(())
    }

    /// Records cumulative transfer volume of a finished flow (used for accounting and future WP7).
    pub fn observe_flow_bytes(&self, _domain: Option<&str>, total_bytes: u64) {
        self.observed_flow_bytes
            .fetch_add(total_bytes, Ordering::Relaxed);
    }

    /// Returns total observed flow bytes recorded via [`Self::observe_flow_bytes`].
    pub fn observed_flow_bytes(&self) -> u64 {
        self.observed_flow_bytes.load(Ordering::Relaxed)
    }

    /// Monotonic unique identifier for this `TunnelRouter` instance (prevents ABA pointer reuse).
    pub fn router_id(&self) -> u64 {
        self.router_id
    }

    /// Monotonic epoch incremented on every live config/rule hot-reload.
    pub fn config_epoch(&self) -> u64 {
        self.config_epoch.load(Ordering::Acquire)
    }

    /// Resolves the primary active `AnyTLS` egress node under current mode and group choices
    /// for eager cold-start / post-switch / post-handoff 0-RTT prewarming.
    #[inline]
    fn has_primary_node(&self, name: &str) -> bool {
        self.node_configs.contains_key(name)
            || self.trojan_configs.contains_key(name)
            || self.ss_configs.contains_key(name)
    }

    #[inline]
    fn primary_node_host(&self, name: &str) -> Option<&str> {
        self.node_configs
            .get(name)
            .map(|n| n.host.as_str())
            .or_else(|| self.trojan_configs.get(name).map(|n| n.host.as_str()))
            .or_else(|| self.ss_configs.get(name).map(|n| n.host.as_str()))
    }

    /// Resolves the primary active egress leaf node (`AnyTLS`, Trojan, or chained SOCKS5) synced
    /// with the profile's main catch-all (`FINAL`) exit policy group (e.g. `节点选择`), returning
    /// `(resolved_node, group_path)` for UI display and highlighting.
    pub fn active_primary_exit(&self) -> (Option<String>, Vec<String>) {
        let live = self.live_snap.load();
        if let Some(ref forced) = live.forced
            && self.profile.nodes.contains_key(forced)
        {
            return (Some(forced.clone()), Vec::new());
        }
        let latencies: HashMap<String, f64> = self
            .node_latencies_snapshot()
            .into_iter()
            .map(|(k, v)| (k, f64::from(v)))
            .collect();
        let resolve_route = |route: lave_core::profile::ProfileRoute,
                             allow_builtin: bool|
         -> Option<(String, Vec<String>)> {
            if self.tide_smart_route()
                && let Some(gname) = route.groups.last()
                && self
                    .profile
                    .groups
                    .get(gname)
                    .is_some_and(|d| d.kind == "url-test")
                && let Some(inc) = self.smart_route.incumbent_for_group(gname)
                && self.profile.nodes.contains_key(&inc)
            {
                return Some((inc, route.groups));
            }
            if self.profile.nodes.contains_key(&route.name)
                || (allow_builtin && matches!(route.name.as_str(), "DIRECT" | "REJECT"))
            {
                return Some((route.name, route.groups));
            }
            None
        };
        // 1. Follow the FINAL catch-all rule target (e.g. `节点选择` -> `美国 · 自动优选` -> node)
        //    so the Overview "当前主出口" stays 100% synced with the main exit policy group!
        if let Some(final_t) = self.profile.final_target()
            && !matches!(final_t, "DIRECT" | "REJECT" | "REJECT-DROP")
            && let Ok(route) = self
                .profile
                .resolve(final_t, &live.selections, &latencies, None)
            && let Some((node, groups)) = resolve_route(route, true)
        {
            return (Some(node), groups);
        }
        // 2. Fallback to resolving www.google.com through the rule table
        if let Ok(route) = self.profile.decide(
            "www.google.com",
            443,
            NetworkKind::Tcp,
            None,
            None,
            None,
            &live.selections,
            &latencies,
        ) && let Some((node, groups)) = resolve_route(route, false)
        {
            return (Some(node), groups);
        }
        // 3. Fallback to first group in profile order that resolves to a valid proxy node
        for group_name in &self.profile.group_order {
            if let Ok(route) = self
                .profile
                .resolve(group_name, &live.selections, &latencies, None)
                && let Some((node, groups)) = resolve_route(route, false)
            {
                return (Some(node), groups);
            }
        }
        (
            self.profile
                .node_order
                .iter()
                .find(|n| self.profile.nodes.contains_key(*n))
                .cloned(),
            Vec::new(),
        )
    }

    pub fn active_primary_anytls_node(&self) -> Option<String> {
        let live = self.live_snap.load();
        if let Some(ref forced) = live.forced {
            return self
                .node_configs
                .contains_key(forced)
                .then(|| forced.clone());
        }
        let empty_lat = empty_latencies();
        if let Ok(route) = self.profile.decide(
            "www.google.com",
            443,
            NetworkKind::Tcp,
            None,
            None,
            None,
            &live.selections,
            empty_lat,
        ) {
            if self.tide_smart_route()
                && let Some(gname) = route.groups.last()
                && self
                    .profile
                    .groups
                    .get(gname)
                    .is_some_and(|d| d.kind == "url-test")
                && let Some(inc) = self.smart_route.incumbent_for_group(gname)
                && self.node_configs.contains_key(&inc)
            {
                return Some(inc);
            }
            if self.node_configs.contains_key(&route.name) {
                return Some(route.name);
            }
        }
        for group_name in &self.profile.group_order {
            if let Ok(route) = self
                .profile
                .resolve(group_name, &live.selections, empty_lat, None)
                && self.node_configs.contains_key(&route.name)
            {
                return Some(route.name);
            }
        }
        self.profile
            .node_order
            .iter()
            .find(|n| self.node_configs.contains_key(*n))
            .cloned()
    }

    /// Returns the active primary Trojan egress node (if the active exit is Trojan).
    pub fn active_primary_trojan_node(&self) -> Option<String> {
        let live = self.live_snap.load();
        if let Some(ref forced) = live.forced {
            return self
                .trojan_configs
                .contains_key(forced)
                .then(|| forced.clone());
        }
        let empty_lat = empty_latencies();
        if let Ok(route) = self.profile.decide(
            "www.google.com",
            443,
            NetworkKind::Tcp,
            None,
            None,
            None,
            &live.selections,
            empty_lat,
        ) && self.trojan_configs.contains_key(&route.name)
        {
            return Some(route.name);
        }
        for group_name in &self.profile.group_order {
            if let Ok(route) = self
                .profile
                .resolve(group_name, &live.selections, empty_lat, None)
                && self.trojan_configs.contains_key(&route.name)
            {
                return Some(route.name);
            }
        }
        self.profile
            .node_order
            .iter()
            .find(|n| self.trojan_configs.contains_key(*n))
            .cloned()
    }

    /// Returns distinct active chained `SOCKS5`-over-Trojan exit nodes referenced by current
    /// policy group selections (e.g. residential `家庭IP` exits used by `Claude` / `Cloudflare`).
    fn active_chained_socks5_trojan_nodes(&self) -> Vec<String> {
        let live = self.live_snap.load();
        let empty_lat = empty_latencies();
        let mut out = Vec::new();
        for group_name in &self.profile.group_order {
            if let Ok(route) = self
                .profile
                .resolve(group_name, &live.selections, empty_lat, None)
                && let Some(spec) = self.profile.nodes.get(&route.name)
                && spec.kind == "socks5"
                && !out.contains(&route.name)
                && self
                    .resolve_socks5_chain(spec)
                    .is_ok_and(|(parent, _)| self.trojan_configs.contains_key(&parent))
            {
                out.push(route.name);
            }
        }
        out
    }

    fn trojan_warm_target(&self) -> usize {
        let policy = self.anytls_pool.policy();
        if self.anytls_pool.is_flow_idle(Instant::now()) {
            return policy.idle_floor;
        }
        policy.idle_floor.max(4).min(policy.max_per_node.max(2))
    }

    /// Eagerly prewarms authenticated 0-RTT sessions for the active primary egress (`AnyTLS` or
    /// `Trojan`) plus active chained `SOCKS5`-over-Trojan residential exits.
    pub fn prewarm_active_egress(self: &Arc<Self>) {
        if let Some(node_name) = self.active_primary_anytls_node() {
            self.maybe_prewarm_node(&node_name);
        }
        if self.tide_warm_pool() {
            if let Some(trojan_name) = self.active_primary_trojan_node() {
                self.replenish_trojan_warm_pool(&trojan_name, self.trojan_warm_target());
            }
            for chain_exit in self.active_chained_socks5_trojan_nodes() {
                self.replenish_chained_socks5_pool(&chain_exit, 2);
            }
        }
    }

    fn reset_warm_pools(&self) {
        self.ss_preconnect.clear();
        self.reset_session_pools();
    }

    fn reset_session_pools(&self) {
        // Cancel pending DNS waits and handshakes. The per-pool generations
        // also protect publishers racing us on another executor thread.
        self.prewarm_reset.send_replace(());
        self.anytls_pool.clear();
        self.trojan_pool.clear();
        self.chained_socks5_pool.clear();
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.cancel_active_probe();
        self.reset_warm_pools();
    }

    /// Cooperatively cancels any running asynchronous all-node probe immediately.
    pub fn cancel_active_probe(&self) {
        if let Some(job) = self
            .active_probe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            job.cancel.store(true, Ordering::Release);
        }
    }

    /// Returns the monotonic network epoch incremented on every Wi-Fi ↔ 5G / sleep-wake handoff.
    pub fn network_epoch(&self) -> u64 {
        self.network_epoch.load(Ordering::Acquire)
    }

    /// Lightweight sleep/memory-relief flush: clears idle warm `AnyTLS` sessions and prewarm
    /// cooldowns without disturbing active background audio/download streams.
    pub fn on_sleep_or_memory_relief(&self) {
        self.ss_preconnect.release_idle();
        self.reset_session_pools();
        self.prewarm_cooldown
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Flushes stale warm `AnyTLS`/`Trojan`/Chained sessions, real-IP DNS associations, prewarm
    /// cooldowns, WP4 `GeoIP` classification cache, direct promotions, and failure exclusions on
    /// network handoff.
    pub fn on_network_change(&self) {
        self.network_epoch.fetch_add(1, Ordering::AcqRel);
        self.dns.clear_cache_sync();
        self.reset_warm_pools();
        self.geo_classifier.clear();
        self.direct_promotion.clear(self.config_epoch());
        self.associations.on_network_change();
        self.smart_route.on_network_change();
        *self
            .hedge_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = HedgeBudgetState::default();
        self.prewarm_cooldown
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        {
            let mut st = self
                .group_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.excluded.clear();
            st.consecutive_failures.clear();
        }
        {
            let mut c = self
                .counters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            c.network_resets = c.network_resets.wrapping_add(1);
        }
    }

    /// Complete `on_network_change` without invalidating new lookups a second time.
    /// Prewarm the primary domestic encrypted `DoT` lane when WP4 is active.
    pub async fn flush_dns_on_network_change(&self) {
        self.dns.finish_network_change().await;
        self.start_wp4_prewarm();
    }

    /// Returns `true` when `name` matches a port- and protocol-agnostic domain-wide `reject` /
    /// `reject(drop)` rule (e.g. 织渡 v16's `apple.private-relay -> REJECT` for
    /// `mask.icloud.com`, `mask-h2.icloud.com`, `mask-api.icloud.com` or Mozilla
    /// `use-application-dns.net`), signaling DNS to reply with RFC 9462 `NXDOMAIN` (`RCODE=3`).
    /// Layers are consulted in routing order (user WRL, modules, rule-sets, then `profile.json`),
    /// so a non-reject match in any earlier layer overrides a later `REJECT`.
    pub fn should_nxdomain_dns(&self, name: &str) -> bool {
        let live = self.live_snap.load();
        if live.mode != RouteMode::Rules || live.forced.is_some() {
            return false;
        }
        let is_reject = |action: &WrlAction| match action {
            WrlAction::Reject | WrlAction::RejectDrop => true,
            WrlAction::Proxy(target) => {
                let empty = HashMap::new();
                self.profile
                    .resolve(target, &live.selections, &empty, None)
                    .is_ok_and(|r| matches!(r.name.as_str(), "REJECT" | "REJECT-DROP"))
            }
            WrlAction::Direct | WrlAction::RejectQuic => false,
        };
        for engine in live.wrl_overlay.iter().chain(&live.module_overlays) {
            match engine.decide_domain_wide(name) {
                WrlDomainDecision::Matched(action) => return is_reject(&action),
                WrlDomainDecision::Indeterminate => return false,
                WrlDomainDecision::NoMatch => {}
            }
        }
        if let Some(resources) = &live.external_resources {
            // UDP/443 includes every external set. The only scoped action,
            // reject(quic), explicitly cannot justify NXDOMAIN.
            match resources.decide(name, None, 443, NetworkKind::Udp, None, true) {
                ExternalDecisionOutcome::Matched(m) => return is_reject(&m.action),
                ExternalDecisionOutcome::ResolutionRequired => return false,
                ExternalDecisionOutcome::NoMatch => {}
            }
        }
        self.profile
            .explicitly_matches_port_agnostic_reject_domain(name, &live.selections)
    }

    /// Cold-dials a fresh Trojan (or chained SOCKS5-over-Trojan) stream bypassing all warm pools
    /// and replaying `replay_payload` when a previously pooled warm stream died before the first
    /// downlink byte arrived.
    pub async fn redial_trojan_cold(
        &self,
        spec: &TrojanColdRedial,
        replay_payload: &[u8],
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, RuntimeError> {
        match spec {
            TrojanColdRedial::Direct { exit_name, target } => {
                let node = self.trojan_configs.get(exit_name).ok_or_else(|| {
                    RuntimeError::Protocol("missing trojan node for redial".into())
                })?;
                let addrs = self.dns.proxy_candidates(&node.host).await?;
                let (stream, _) =
                    open_trojan_candidates(node, addrs, target, replay_payload).await?;
                Ok(stream)
            }
            TrojanColdRedial::Chained {
                exit_name: _,
                parent_name,
                hop,
                target,
            } => {
                let parent = self.trojan_configs.get(parent_name).ok_or_else(|| {
                    RuntimeError::Protocol("missing chained trojan parent for redial".into())
                })?;
                open_socks5_via_entry(
                    None,
                    parent_name,
                    parent,
                    async || self.dns.proxy_candidates(&parent.host).await,
                    hop,
                    target,
                    replay_payload,
                )
                .await
                .map(|stream| *stream)
            }
        }
    }

    /// Atomically updates active plugin `[Host]` overrides in the router's DNS engine.
    pub fn set_plugin_hosts(&self, hosts: &std::collections::BTreeMap<String, String>) {
        self.dns.set_plugin_hosts(hosts);
    }

    pub fn should_fake_ip(&self, name: &str, qtype: u16) -> bool {
        let live = self.live_snap.load();
        if live.mode == RouteMode::Direct {
            return false;
        }
        // Single-label LAN hostnames (`nas`, `openwrt`) and local suffixes (`.lan`, `.local`,
        // `.home.arpa`) must never be mapped to Fake-IPs in any routing mode, even when a rule
        // carries `@dns(fake)`.
        if is_local_lan_domain(name) {
            return false;
        }
        // The `@dns(...)` of whichever overlay rule would route this name wins; a later
        // layer's override never leaks past an earlier layer's match.
        let overlay = match live.evaluate_overlays(
            &WrlQuery::simple(name, 443, NetworkKind::Tcp),
            &self.profile,
        ) {
            OverlayOutcome::Matched(m) => Some(m),
            _ => None,
        };
        let is_catch_all = overlay.as_ref().is_some_and(|m| m.is_catch_all);
        let dns_override = overlay
            .as_ref()
            .map(|m| m.modifiers.dns)
            .filter(|d| *d != lave_core::wrl::WrlDnsMode::Default);
        // An explicit (non-catch-all) rule with `@dns(fake)` overrides `fake-ip-filter`,
        // whereas `rule default -> Proxy @dns(fake)` acts as the default policy and still
        // honours `fake-ip-filter` and built-in real-IP domains (WeChat, STUN, APNs, etc.).
        if !is_catch_all && matches!(dns_override, Some(lave_core::wrl::WrlDnsMode::Fake)) {
            return self
                .dns
                .should_fake_ip_with_override(name, qtype, dns_override);
        }
        let effective_dns_override =
            if is_catch_all && matches!(dns_override, Some(lave_core::wrl::WrlDnsMode::Fake)) {
                None
            } else {
                dns_override
            };
        if !self
            .dns
            .should_fake_ip_with_override(name, qtype, effective_dns_override)
        {
            return false;
        }
        // In rules mode (not forced-node / global-proxy mode), never hand Fake-IPs to domains
        // explicitly routed DIRECT or known Fake-IP-sensitive real-time apps (WeChat Mars, UU Remote P2P, STUN).
        if live.mode == RouteMode::Rules {
            if is_builtin_real_ip_domain(name) {
                return false;
            }
            // The first matching overlay decides, exactly as routing does: a WRL rule sending
            // the name to a proxy keeps its Fake-IP even if a later rule-set lists it DIRECT
            // (otherwise the app would get a domestic address that the proxy then dials).
            if let Some(m) = overlay {
                return match m.action {
                    WrlAction::Direct => false,
                    WrlAction::Proxy(ref group) => !self
                        .profile
                        .resolve(group, &live.selections, &HashMap::new(), None)
                        .is_ok_and(|route| route.name == "DIRECT"),
                    _ => true,
                };
            }
            if live
                .external_resources
                .as_ref()
                .is_some_and(|ext| ext.explicitly_matches_direct_domain(name))
            {
                return false;
            }
            if self
                .profile
                .explicitly_matches_direct_domain(name, &live.selections)
            {
                return false;
            }
        }
        true
    }

    /// Bounded TTL for the per-epoch IPv6 network-unreachable latch so transient ISP/RA drops
    /// recover automatically even without an OS interface-change event.
    const IPV6_UNREACHABLE_LATCH_TTL: Duration = Duration::from_secs(120);

    /// Returns `true` when the active physical network epoch recently reported a whole-network
    /// kernel IPv6 route-unreachable error (`ENETUNREACH` / `EADDRNOTAVAIL`) within TTL.
    /// Clears automatically on `on_network_change()`, TTL expiry, or any successful IPv6 dial.
    #[must_use]
    pub fn is_ipv6_unreachable_for_network(&self) -> bool {
        let cur_epoch = self.network_epoch.load(Ordering::Acquire);
        let guard = self
            .ipv6_unreachable_latch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.is_some_and(|(ep, at)| {
            ep == cur_epoch && at.elapsed() < Self::IPV6_UNREACHABLE_LATCH_TTL
        })
    }

    /// Latches IPv6 unreachable ONLY if `dial_epoch` still matches the current `network_epoch`,
    /// preventing an in-flight dial started before a Wi-Fi/5G handoff from poisoning the new epoch!
    fn mark_ipv6_unreachable_for_epoch(&self, dial_epoch: u64) {
        if self.network_epoch.load(Ordering::Acquire) != dial_epoch {
            return;
        }
        let mut guard = self
            .ipv6_unreachable_latch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.network_epoch.load(Ordering::Acquire) == dial_epoch {
            *guard = Some((dial_epoch, Instant::now()));
        }
    }

    /// Clears the IPv6 unreachable latch (invoked automatically upon any successful IPv6 dial).
    fn clear_ipv6_unreachable_for_network(&self) {
        let mut guard = self
            .ipv6_unreachable_latch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = None;
    }

    /// Only whole-network IPv6 route-absence errors (`ENETUNREACH`) qualify; per-destination
    /// `EHOSTUNREACH` and local-port/link-local `EADDRNOTAVAIL` must NEVER disable IPv6 router-wide!
    fn is_ipv6_route_unreachable_err(err: &RuntimeError) -> bool {
        let RuntimeError::Io(io_err) = err else {
            return false;
        };
        if matches!(io_err.kind(), std::io::ErrorKind::NetworkUnreachable) {
            return true;
        }
        matches!(io_err.raw_os_error(), Some(51 | 101))
    }

    /// Returns `true` when a non-Fake-IP virtual DNS query for `name` should resolve via
    /// `DnsPurpose::Direct` (preferring encrypted domestic `DoT` on iOS Tide) rather than
    /// `DnsPurpose::Routing` (`nameserver`, which is often an overseas `DoH` server).
    #[must_use]
    pub fn should_use_direct_virtual_dns(&self, name: &str) -> bool {
        let live = self.live_snap.load();
        if let OverlayOutcome::Matched(m) = live.evaluate_overlays(
            &WrlQuery::simple(name, 443, NetworkKind::Tcp),
            &self.profile,
        ) && matches!(
            m.modifiers.dns,
            lave_core::wrl::WrlDnsMode::Proxy | lave_core::wrl::WrlDnsMode::Real
        ) {
            return false;
        }
        true
    }

    /// Pure-memory fast-path check indicating whether a literal (non-Fake-IP) UDP destination
    /// routes `DIRECT` and can bypass per-tuple relay spawning to use the Full-Cone NAT socket.
    pub fn is_direct_literal_udp(&self, dst_ip: IpAddr, dst_port: u16) -> bool {
        if FakeIpPool::is_fake_ip(dst_ip) {
            return false;
        }
        let is_self_loop = match dst_ip {
            IpAddr::V4(v4) => v4 == TUNNEL_CLIENT_V4 || v4 == TUNNEL_DNS_V4,
            IpAddr::V6(v6) => v6 == TUNNEL_CLIENT_V6 || v6 == TUNNEL_DNS_V6,
        };
        if is_self_loop {
            return false;
        }
        let live = self.live_snap.load();
        if live.mode == RouteMode::Direct {
            return true;
        }
        // The answer is shared by every client, so it cannot honour per-client rules.
        if live.mode != RouteMode::Rules || live.src_ip_rules {
            return false;
        }
        let assoc_name = match self.associations.lookup(dst_ip) {
            DnsAssociationMatch::Unique(n) => Some(n),
            DnsAssociationMatch::Unknown | DnsAssociationMatch::Ambiguous => None,
        };
        {
            let host_buf;
            let host_str = if let Some(ref n) = assoc_name {
                n.as_str()
            } else {
                host_buf = dst_ip.to_string();
                host_buf.as_str()
            };
            let mut q = WrlQuery::simple(host_str, dst_port, NetworkKind::Udp);
            q.resolved_ip = Some(dst_ip);
            match live.evaluate_overlays(&q, &self.profile) {
                OverlayOutcome::Matched(m) => return matches!(m.action, WrlAction::Direct),
                OverlayOutcome::NeedsAddress => return false,
                OverlayOutcome::Fallthrough => {}
            }
        }
        let ext_country = live
            .external_resources
            .as_ref()
            .and_then(|e| e.lookup_country(dst_ip));
        let ext_asn = live
            .external_resources
            .as_ref()
            .and_then(|e| e.lookup_asn(dst_ip));
        if let Some(ref domain) = assoc_name {
            return self
                .decide_with_literal(
                    domain,
                    Some(dst_ip),
                    ext_asn,
                    ext_country,
                    dst_port,
                    NetworkKind::Udp,
                    &live.selections,
                    empty_latencies(),
                )
                .is_ok_and(|r| r.name == "DIRECT");
        }
        self.profile
            .decide_literal_ip_with_geo(
                dst_ip,
                dst_port,
                NetworkKind::Udp,
                ext_asn,
                ext_country,
                &live.selections,
            )
            .is_ok_and(|r| r.name == "DIRECT")
    }

    /// Records a sub-5µs synchronous virtual DNS fast-path reply (`A` / `AAAA` / `HTTPS`).
    pub fn record_fast_dns_reply(&self) {
        let mut c = self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        c.fast_dns_replies = c.fast_dns_replies.wrapping_add(1);
    }

    /// Records a transparent cold redial triggered when a pooled warm session died while idle.
    pub fn record_stale_pool_redial(&self) {
        let mut c = self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        c.stale_pool_redials = c.stale_pool_redials.wrapping_add(1);
    }

    /// Updates passive real-traffic proxy TTFB EWMA (`α = 0.25`) and annotates the matching
    /// recent-flow ring record.
    pub fn record_ttfb_ms(&self, flow_id: u64, ttfb_ms: u64) {
        {
            let mut c = self
                .counters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if c.ewma_ttfb_ms == 0 {
                c.ewma_ttfb_ms = ttfb_ms;
            } else {
                c.ewma_ttfb_ms = (c.ewma_ttfb_ms * 3 + ttfb_ms) / 4;
            }
        }
        {
            let mut ring = self
                .ttfb_samples
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if ring.len() >= TTFB_SAMPLE_RING_CAP {
                ring.pop_front();
            }
            ring.push_back(ttfb_ms);
        }
        let mut ring = self
            .recent_flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(rec) = ring.iter_mut().rev().find(|r| r.id == flow_id) {
            rec.ttfb_ms = Some(ttfb_ms);
        }
    }

    /// Annotates the flow's established dial latency (e.g. when a 0-RTT pooled `SynAck` arrives).
    pub fn record_dial_ms(&self, flow_id: u64, dial_ms: u64) {
        let mut ring = self
            .recent_flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(rec) = ring.iter_mut().rev().find(|r| r.id == flow_id)
            && rec.dial_ms.unwrap_or(0) == 0
        {
            rec.dial_ms = Some(dial_ms);
        }
    }

    /// Honestly updates a flow record when a pooled session died silently and triggered a cold
    /// redial (clears `pool_hit` and sets `stale_redial = true` so UI never falsely shows `0-RTT`).
    pub fn mark_flow_stale_redial(&self, flow_id: u64, dial_ms: u64) {
        let mut ring = self
            .recent_flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(rec) = ring.iter_mut().rev().find(|r| r.id == flow_id) {
            rec.pool_hit = false;
            rec.stale_redial = true;
            rec.dial_ms = Some(dial_ms);
        }
    }

    /// Returns a point-in-time snapshot of the most recent flows (newest first, max 64).
    pub fn recent_flows_snapshot(&self) -> Vec<RecentFlowRecord> {
        self.recent_flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .rev()
            .cloned()
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn push_recent_flow(
        &self,
        host: String,
        port: u16,
        network: NetworkKind,
        action: String,
        exit: String,
        rule: &FlowRuleTag,
        pool_hit: bool,
    ) -> u64 {
        self.push_recent_flow_detailed(
            host, port, network, action, exit, rule, pool_hit, None, false, false, false,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
    fn push_recent_flow_detailed(
        &self,
        host: String,
        port: u16,
        network: NetworkKind,
        action: String,
        exit: String,
        rule: &FlowRuleTag,
        pool_hit: bool,
        dial_ms: Option<u64>,
        hedged: bool,
        sticky: bool,
        failed: bool,
    ) -> u64 {
        let id = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let mut ring = self
            .recent_flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if ring.len() >= RECENT_FLOW_RING_CAP {
            ring.pop_front();
        }
        ring.push_back(RecentFlowRecord {
            id,
            host,
            port,
            network: network.as_str(),
            action,
            exit,
            rule_source: rule.source,
            rule_line: rule.line,
            rule_name: rule.name.as_deref().map(str::to_owned),
            rule_group: rule.group.as_deref().map(str::to_owned),
            pool_hit,
            stale_redial: false,
            dial_ms,
            ttfb_ms: None,
            hedged,
            sticky,
            failed,
            timestamp_ms,
        });
        id
    }

    /// Resolves a destination target (reversing fake-IP `198.19.x.y` or real-IP DNS hints).
    pub fn canonical_target(&self, raw: &SocksTarget) -> SocksTarget {
        match &raw.address {
            Address::Ipv4(v4) if FakeIpPool::is_fake_ip(IpAddr::V4(*v4)) => {
                if let Some(name) = self.fake_ip.lookup_shared(IpAddr::V4(*v4))
                    && let Ok(domain) = lave_core::domain::Domain::parse(&name)
                {
                    return SocksTarget {
                        address: Address::Domain(domain),
                        port: raw.port,
                    };
                }
                raw.clone()
            }
            _ => raw.clone(),
        }
    }

    /// Returns the observed domain name for metrics & routing attribution.
    pub fn associated_domain(&self, target: &SocksTarget) -> Option<String> {
        match &target.address {
            Address::Domain(d) => Some(d.as_str().to_owned()),
            Address::Ipv4(v4) => {
                if let Some(name) = self.fake_ip.lookup(IpAddr::V4(*v4)) {
                    return Some(name);
                }
                match self.associations.lookup(IpAddr::V4(*v4)) {
                    DnsAssociationMatch::Unique(name) => Some(name),
                    DnsAssociationMatch::Unknown | DnsAssociationMatch::Ambiguous => None,
                }
            }
            Address::Ipv6(v6) => match self.associations.lookup(IpAddr::V6(*v6)) {
                DnsAssociationMatch::Unique(name) => Some(name),
                DnsAssociationMatch::Unknown | DnsAssociationMatch::Ambiguous => None,
            },
        }
    }

    /// Whether WP5 static Fake-IP `/17` QUIC rejection is enabled.
    pub fn tide_quic_reject(&self) -> bool {
        self.live_snap.load().tide_quic_reject
    }

    pub fn tide_zero_alloc(&self) -> bool {
        self.live_snap.load().tide_zero_alloc
    }

    pub fn tide_warm_pool(&self) -> bool {
        self.live_snap.load().tide_warm_pool
    }

    pub fn tide_geoip_accel(&self) -> bool {
        self.live_snap.load().tide_geoip_accel
    }

    pub fn tide_cn_real_ip(&self) -> bool {
        self.live_snap.load().tide_cn_real_ip
    }

    /// Whether WP7 silent smart routing & cross-device bulk offload is active on `url-test` groups.
    pub fn tide_smart_route(&self) -> bool {
        self.tide_smart_route.load(Ordering::Acquire)
    }

    /// Lock-free runtime toggle for `tide_smart_route` (preserves learned 24h model and active
    /// sockets without restarting the daemon; used by API and 24-hour alternating A/B evaluation).
    pub fn set_tide_smart_route(&self, enabled: bool) {
        self.tide_smart_route.store(enabled, Ordering::Release);
        self.selections_generation.fetch_add(1, Ordering::AcqRel);
    }

    /// Returns WP7 smart-routing telemetry and the 24h × Node heatmap snapshot.
    #[must_use]
    pub fn smart_route_snapshot(&self) -> SmartRouteSnapshot {
        let known: Vec<String> = self
            .profile
            .node_order
            .iter()
            .filter(|n| self.has_primary_node(n))
            .cloned()
            .collect();
        self.smart_route.snapshot(self.tide_smart_route(), &known)
    }

    /// Clears transient and learned WP7 smart-routing statistics (used for controlled A/B resets).
    pub fn reset_smart_route(&self) {
        self.smart_route.reset();
    }

    /// Prewarms the primary encrypted domestic `DoT` multiplexed TLS 1.3 lane
    /// (`223.5.5.5#dns.alidns.com`) when WP4 decision acceleration is enabled.
    pub fn start_wp4_prewarm(&self) {
        if self.tide_geoip_accel() && !self.stopped.load(Ordering::Relaxed) {
            self.dns.prewarm_domestic_dot();
        }
    }

    /// Samples fresh kernel `TCP_INFO` (`tcpi_rtt`) on the persistent primary domestic `DoT`
    /// connection (`223.5.5.5#dns.alidns.com`) for WP6 adaptive CAKE bufferbloat detection.
    pub async fn probe_primary_domestic_dot_tcp_info(&self) -> Option<crate::TcpInfoSnapshot> {
        self.dns.probe_primary_domestic_dot_tcp_info().await
    }

    /// Reads the latest cached `TCP_INFO` sample from the persistent primary domestic `DoT` lane.
    pub async fn latest_primary_domestic_dot_tcp_info(
        &self,
    ) -> Option<(crate::TcpInfoSnapshot, Instant)> {
        self.dns.latest_primary_domestic_dot_tcp_info().await
    }

    /// Returns a WP4 decision-acceleration telemetry snapshot for `/api/v1/telemetry`.
    #[must_use]
    pub fn geo_accel_snapshot(&self) -> GeoAccelSnapshot {
        let (dot_queries, dot_errors, dot_reconnects) = self.dns.dot_stats();
        self.geo_classifier.snapshot(
            self.tide_geoip_accel(),
            self.tide_cn_real_ip(),
            self.direct_promotion.promotions_total(),
            dot_queries,
            dot_errors,
            dot_reconnects,
        )
    }

    /// Builds a lock-free CN `GeoIP` predicate combining external `GeoIP` resources and compiled
    /// profile `GeoIP` ranges for `AnyTlsSessionPool` Ingress Guard address ordering.
    fn build_cn_ip_predicate(
        profile: Arc<CompiledRoutingProfile>,
        external_resources: Option<Arc<CompiledExternalResources>>,
    ) -> Option<CnIpPredicate> {
        if !has_country_table(&profile, external_resources.as_deref(), "CN") {
            return None;
        }
        Some(Arc::new(move |ip: IpAddr| {
            if let Some(country) = external_resources
                .as_ref()
                .and_then(|ext| ext.lookup_country(ip))
            {
                return country.eq_ignore_ascii_case("CN");
            }
            profile.lookup_cn_geoip(ip).unwrap_or(false)
        }))
    }

    /// Pure-memory CN `GeoIP` check consulting external `GeoIP` DB first, then compiled profile `GeoIP`.
    fn is_cn_ip(&self, ip: IpAddr) -> bool {
        let live = self.live_snap.load();
        if let Some(country) = live
            .external_resources
            .as_ref()
            .and_then(|ext| ext.lookup_country(ip))
        {
            return country.eq_ignore_ascii_case("CN");
        }
        self.profile.lookup_cn_geoip(ip).unwrap_or(false)
    }

    /// Returns `true` iff `domain` needs IP resolution (`NeedsAddress` / `GEOIP`) to decide its
    /// route in `Rules` mode (i.e. NOT statically decided by a domain rule or catch-all `MATCH`).
    pub fn dns_needs_geoip(&self, name: &str) -> bool {
        let live = self.live_snap.load();
        if live.mode != RouteMode::Rules
            || is_local_lan_domain(name)
            || is_builtin_real_ip_domain(name)
        {
            return false;
        }
        let query = WrlQuery::simple(name, 443, NetworkKind::Tcp);
        match live.evaluate_routing(&query, &self.profile) {
            OverlayOutcome::NeedsAddress => return true,
            OverlayOutcome::Matched(_) => return false,
            OverlayOutcome::Fallthrough => {}
        }
        let profile_res = if self.tide_geoip_accel() {
            self.profile.decide_for_geoip_accel(
                name,
                443,
                NetworkKind::Tcp,
                None,
                None,
                None,
                &live.selections,
                empty_latencies(),
            )
        } else {
            self.profile.decide(
                name,
                443,
                NetworkKind::Tcp,
                None,
                None,
                None,
                &live.selections,
                empty_latencies(),
            )
        };
        matches!(profile_res, Err(ProfileError::ResolutionRequired))
    }

    /// Verifies ALL rule-provenance guards for WP4 `tide_cn_real_ip` & `DirectPromotionCache`:
    /// 1. `Rules` mode, non-LAN, no explicit `@dns(fake)` override.
    /// 2. Every `A` record is a public routable mainland-China IPv4.
    /// 3. Without IP, rule evaluation requires address resolution (excludes explicit Proxy/Direct
    ///    domain rules and catch-all `MATCH`).
    /// 4. With the CN IP, rule evaluation confirms `GEOIP -> DIRECT`.
    #[allow(clippy::too_many_lines)]
    fn rule_confirms_geoip_direct(&self, domain: &str, cn_ipv4s: &[std::net::Ipv4Addr]) -> bool {
        if cn_ipv4s.is_empty() || is_local_lan_domain(domain) {
            return false;
        }
        let live = self.live_snap.load();
        if live.mode != RouteMode::Rules {
            return false;
        }
        for &ip in cn_ipv4s {
            if !is_public_routable_v4(ip) || !self.is_cn_ip(IpAddr::V4(ip)) {
                return false;
            }
        }
        let q_unresolved = WrlQuery::simple(domain, 443, NetworkKind::Tcp);
        match live.evaluate_overlays(&q_unresolved, &self.profile) {
            OverlayOutcome::Matched(_) => {
                // Explicitly matched by a domain overlay rule (including explicit Proxy or @dns(fake)).
                return false;
            }
            OverlayOutcome::NeedsAddress => {
                // Prove EVERY returned CN IPv4 resolves to non-FakeIP DIRECT across TCP/443,
                // TCP/80, and UDP/443 in the overlay before skipping Fake-IP!
                return cn_ipv4s.iter().all(|&v4| {
                    [
                        (NetworkKind::Tcp, 443u16),
                        (NetworkKind::Tcp, 80u16),
                        (NetworkKind::Udp, 443u16),
                    ]
                    .into_iter()
                    .all(|(net, port)| {
                        let mut q = WrlQuery::simple(domain, port, net);
                        q.resolved_ip = Some(IpAddr::V4(v4));
                        matches!(
                            live.evaluate_overlays(&q, &self.profile),
                            OverlayOutcome::Matched(m)
                                if matches!(m.action, WrlAction::Direct)
                                    && m.modifiers.dns != lave_core::wrl::WrlDnsMode::Fake
                        )
                    })
                });
            }
            OverlayOutcome::Fallthrough => {}
        }
        // Also ensure no port/protocol-specific overlay (e.g. UDP/443 QUIC reject/proxy) matches
        // this domain before bypassing Fake-IP.
        for (net, port) in [(NetworkKind::Tcp, 80u16), (NetworkKind::Udp, 443u16)] {
            if matches!(
                live.evaluate_overlays(&WrlQuery::simple(domain, port, net), &self.profile),
                OverlayOutcome::Matched(_)
            ) {
                return false;
            }
        }
        let empty_lat = empty_latencies();
        let unresolved_check = if self.tide_geoip_accel() {
            self.profile.decide_for_geoip_accel(
                domain,
                443,
                NetworkKind::Tcp,
                None,
                None,
                None,
                &live.selections,
                empty_lat,
            )
        } else {
            self.profile.decide(
                domain,
                443,
                NetworkKind::Tcp,
                None,
                None,
                None,
                &live.selections,
                empty_lat,
            )
        };
        if !matches!(unresolved_check, Err(ProfileError::ResolutionRequired)) {
            return false;
        }
        let ext = live.external_resources.as_ref();
        // Prove EVERY returned CN IPv4 (not just `cn_ipv4s[0]`) routes `GEOIP -> DIRECT` across
        // TCP/443, TCP/80, and UDP/443 before admitting the domain to `DirectPromotionCache`!
        cn_ipv4s.iter().all(|&v4| {
            let ip = IpAddr::V4(v4);
            let asn = ext.and_then(|e| e.lookup_asn(ip));
            let country = ext.and_then(|e| e.lookup_country(ip));
            [
                (NetworkKind::Tcp, 443u16),
                (NetworkKind::Tcp, 80u16),
                (NetworkKind::Udp, 443u16),
            ]
            .into_iter()
            .all(|(net, port)| {
                self.profile
                    .decide(
                        domain,
                        port,
                        net,
                        Some(ip),
                        asn,
                        country,
                        &live.selections,
                        empty_lat,
                    )
                    .is_ok_and(|route| {
                        route.name == "DIRECT"
                            && route
                                .rule_index
                                .is_some_and(|idx| self.profile.rule_uses_geoip(idx))
                    })
            })
        })
    }

    /// DNS-time WP4 trigger for `NeedsAddress` domains: starts pure-local encrypted domestic `DoT`
    /// classification in the background without touching any proxy node.
    pub fn on_needs_geoip_dns_query(self: &Arc<Self>, domain: &str) {
        if !self.tide_geoip_accel() || self.stopped.load(Ordering::Relaxed) {
            return;
        }
        let weak = Arc::downgrade(self);
        let expected_epoch = self.config_epoch();
        self.geo_classifier
            .ensure_background_started(domain, move |d| {
                classify_domain_via_domestic_dot(weak, expected_epoch, d)
            });
    }

    /// Checks all strict WP4 `tide_cn_real_ip` guards (encrypted domestic `DoT` CN classification,
    /// all A records public CN IPv4, `GEOIP -> DIRECT` rule provenance, and epoch-scoped
    /// `DirectPromotionCache`) and, if satisfied, registers the real `IPv4s` into `associations`
    /// and returns `(ipv4s, ttl <= 60)`.
    pub fn try_cn_real_ip_reply(&self, domain: &str) -> Option<(Vec<std::net::Ipv4Addr>, u32)> {
        if !self.tide_geoip_accel() || !self.tide_cn_real_ip() {
            return None;
        }
        let generation = self.associations.generation();
        let rec = self.geo_classifier.get_fresh(domain)?;
        if rec.class != DomainGeoClass::Cn || !rec.from_encrypted_upstream || rec.ipv4s.is_empty() {
            return None;
        }
        let epoch = self.config_epoch();
        if !self.direct_promotion.is_promoted(domain, epoch) {
            return None;
        }
        if !self.rule_confirms_geoip_direct(domain, &rec.ipv4s) {
            return None;
        }
        let ttl = rec.remaining_real_ip_ttl(Instant::now());
        let mut assoc = HashMap::with_capacity(rec.ipv4s.len());
        for &ip in &rec.ipv4s {
            assoc.insert(IpAddr::V4(ip), ttl);
        }
        if !self
            .associations
            .admit_for_generation(&assoc, domain, generation)
        {
            return None;
        }
        self.geo_classifier.record_cn_real_ip_reply();
        Some((rec.ipv4s, ttl))
    }

    /// Build the same encrypted domestic AAAA reply for virtual TCP, UDP
    /// and `OpenWrt` listeners. Capture the association generation before
    /// dispatch so a delayed task cannot publish on a different network.
    pub async fn domestic_aaaa_reply(
        &self,
        req: &lave_core::dns::DnsRequest,
        generation: u64,
    ) -> Result<Vec<u8>, RuntimeError> {
        if req.qtype != 28 {
            return Err(RuntimeError::Protocol(
                "expected a domestic AAAA request".into(),
            ));
        }
        if generation != self.associations.generation() {
            return Err(RuntimeError::Timeout);
        }
        let ans = self.dns.resolve_domestic_encrypted_aaaa(&req.name).await?;
        if ans.addresses.is_empty() {
            if generation != self.associations.generation() {
                return Err(RuntimeError::Timeout);
            }
            return Ok(req.build_response(&[], ans.rcode));
        }
        let ttl = ans.ttl.clamp(1, 60);
        let addresses = ans
            .addresses
            .iter()
            .copied()
            .filter(IpAddr::is_ipv6)
            .map(|ip| (ip, ttl))
            .collect();
        if !self
            .associations
            .admit_for_generation(&addresses, &req.name, generation)
        {
            return Err(RuntimeError::Timeout);
        }
        Ok(req.build_address_response(ans.addresses, ttl))
    }

    /// Read-only guard check indicating whether `domain` is currently served via WP4 CN real-IP
    /// reply (used by `dns_server` & `packet-plane` for `AAAA` and `HTTPS(65)`/`SVCB(64)` handling).
    #[must_use]
    pub fn is_cn_real_ip_domain(&self, domain: &str) -> bool {
        if !self.tide_geoip_accel() || !self.tide_cn_real_ip() {
            return false;
        }
        let Some(rec) = self.geo_classifier.get_fresh(domain) else {
            return false;
        };
        rec.class == DomainGeoClass::Cn
            && rec.from_encrypted_upstream
            && !rec.ipv4s.is_empty()
            && self
                .direct_promotion
                .is_promoted(domain, self.config_epoch())
            && self.rule_confirms_geoip_direct(domain, &rec.ipv4s)
    }

    fn routing_ip_from_geo_record(&self, rec: &GeoClassRecord) -> Option<IpAddr> {
        match rec.class {
            DomainGeoClass::Cn => rec.primary_ip,
            DomainGeoClass::Foreign | DomainGeoClass::Mixed => rec
                .ipv4s
                .iter()
                .copied()
                .find(|&ip| is_public_routable_v4(ip) && !self.is_cn_ip(IpAddr::V4(ip)))
                .map(IpAddr::V4),
            DomainGeoClass::Unknown => None,
        }
    }

    /// Connect-time GEOIP lookup:
    /// - When `tide_geoip_accel` is ON: waits on the DNS-started pure-local encrypted domestic
    ///   `DoT` classification up to the adaptive bounded budget (`[25 ms, 80 ms]`, `0 µs` on cache
    ///   hit). On timeout, returns `None` so caller routes directly to Proxy with ZERO dual-send.
    /// - When `tide_geoip_accel` is OFF: legacy unbounded `preferred_address(Routing)` lookup.
    async fn resolve_geoip_for_routing(
        self: &Arc<Self>,
        routing_host: &str,
    ) -> (Option<IpAddr>, u64) {
        if !self.tide_geoip_accel() {
            let dns_t0 = Instant::now();
            let ip = self
                .dns
                .preferred_address(routing_host, DnsPurpose::Routing)
                .await
                .ok();
            let wait_us = u64::try_from(dns_t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            return (ip, wait_us);
        }
        let weak = Arc::downgrade(self);
        let expected_epoch = self.config_epoch();
        match self
            .geo_classifier
            .wait_bounded(routing_host, move |d| {
                classify_domain_via_domestic_dot(weak, expected_epoch, d)
            })
            .await
        {
            BoundedGeoWaitOutcome::CacheHit(rec) => (self.routing_ip_from_geo_record(&rec), 0),
            BoundedGeoWaitOutcome::Resolved { record, wait_us } => {
                (self.routing_ip_from_geo_record(&record), wait_us)
            }
            BoundedGeoWaitOutcome::TimedOut { wait_us } => (None, wait_us),
        }
    }

    /// Aggregate only. No upstream host, client address or destination is retained here.
    #[must_use]
    pub fn ss_preconnect_snapshot(&self) -> serde_json::Value {
        self.ss_preconnect.snapshot()
    }

    /// Include ready one-use TCP sockets in the shared warm-pool totals.
    #[must_use]
    pub fn warm_pool_snapshot(&self) -> WarmPoolSnapshot {
        let mut snapshot = if let Some(primary) = self.active_primary_anytls_node() {
            self.anytls_pool.warm_pool_snapshot(Some(&primary))
        } else {
            let primary_trojan = self.active_primary_trojan_node();
            self.trojan_pool.warm_pool_snapshot(
                self.tide_warm_pool(),
                primary_trojan.as_deref(),
                self.trojan_warm_target(),
                self.chained_socks5_pool.total_idle(),
            )
        };
        if snapshot.enabled && !self.ss_configs.is_empty() {
            let ready = self.ss_preconnect.idle_count();
            snapshot.total_warm_count += ready;
            if ready > 0 && snapshot.active_state == "idle" {
                snapshot.active_state = "warm";
            }
        }
        snapshot
    }

    /// Starts the WP3 background warm-pool maintenance loop (10 s cadence): decays idle pools
    /// after 60 s down to `idle_floor` and keeps `AnyTLS`, `Trojan`, and active chained
    /// `SOCKS5`-over-Trojan pools warm. Exits cleanly when [`Self::stop`] is called or dropped.
    pub fn start_wp3_maintenance(self: &Arc<Self>) {
        if !self.tide_warm_pool() || tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(10));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                let Some(router) = weak.upgrade() else {
                    break;
                };
                if router.stopped.load(Ordering::Acquire) {
                    break;
                }
                if !router.tide_warm_pool() {
                    continue;
                }
                if let Some(node_name) = router.active_primary_anytls_node() {
                    let target_w = router.anytls_pool.target_w_for_node(&node_name);
                    let current = router.anytls_pool.len_for(&node_name);
                    if current > target_w {
                        router.anytls_pool.trim_idle_excess(&node_name, target_w);
                    } else if current < router.anytls_pool.policy().idle_floor.min(target_w) {
                        router.replenish_warm_pool_wp3(&node_name, target_w, false, true);
                    }
                }
                router.trojan_pool.prune_expired();
                router.chained_socks5_pool.prune_expired();
                // Respect mobile idle cutoff (`is_flow_idle`): never wake cellular baseband or
                // burn residential SOCKS5 slots every 10 s while the device is idle!
                if !router.anytls_pool.is_flow_idle(Instant::now()) {
                    if let Some(trojan_name) = router.active_primary_trojan_node() {
                        let target_w = router.trojan_warm_target();
                        if target_w > 0 && router.trojan_pool.len_for(&trojan_name) < target_w {
                            router.replenish_trojan_warm_pool(&trojan_name, target_w);
                        }
                    }
                    if router.anytls_pool.policy().idle_floor > 0 {
                        for chain_exit in router.active_chained_socks5_trojan_nodes() {
                            router.replenish_chained_socks5_pool(&chain_exit, 2);
                        }
                    }
                }
            }
        });
    }

    fn prefer_dns_smart_incumbent(
        &self,
        route: lave_core::profile::ProfileRoute,
    ) -> (String, Vec<String>) {
        if self.tide_smart_route()
            && let Some(gname) = route.groups.last()
            && self
                .profile
                .groups
                .get(gname)
                .is_some_and(|d| matches!(d.kind.as_str(), "url-test" | "fallback"))
            && let Some(inc) = self.smart_route.incumbent_for_group(gname)
            && self.profile.nodes.contains_key(&inc)
        {
            return (inc, route.groups);
        }
        (route.name, route.groups)
    }

    fn resolve_proxy_exit_for_dns(
        &self,
        live: &LiveRouteSnapshot,
        target: &str,
    ) -> Option<(String, Vec<String>)> {
        let empty_lat = empty_latencies();
        if let Ok(r) = self
            .profile
            .resolve(target, &live.selections, empty_lat, None)
        {
            return Some(self.prefer_dns_smart_incumbent(r));
        }
        if let Some(first_group) = self.profile.group_order.first()
            && let Ok(r) = self
                .profile
                .resolve(first_group, &live.selections, empty_lat, None)
        {
            return Some(self.prefer_dns_smart_incumbent(r));
        }
        None
    }

    fn prewarm_ss_on_dns(self: &Arc<Self>, node_name: &str, rule_tos: u8, warm_tcp_spare: bool) {
        if !self.can_prewarm() {
            return;
        }
        let Some(node) = self.ss_configs.get(node_name).cloned() else {
            return;
        };
        let now = Instant::now();
        {
            let cooldown_key = format!("ss-dns:{node_name}");
            let mut cooldown = self
                .prewarm_cooldown
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cooldown
                .get(&cooldown_key)
                .is_some_and(|last| now.duration_since(*last) < Duration::from_secs(2))
            {
                return;
            }
            cooldown.insert(cooldown_key, now);
        }
        let router = Arc::clone(self);
        tokio::spawn(async move {
            if !router.can_prewarm() {
                return;
            }
            let Ok(addrs) = router.dns.proxy_candidates(&node.host).await else {
                return;
            };
            if warm_tcp_spare
                && router.tide_warm_pool()
                && router.anytls_pool.policy().idle_flow_cutoff.is_none()
                && addrs.tail.is_none()
                && addrs.initial.len() == 1
                && ss_preconnect::eligible_peer(addrs.initial[0])
            {
                let key = ss_preconnect::Key {
                    node: Arc::clone(&node.name),
                    chain: None,
                    peer: std::net::SocketAddr::new(addrs.initial[0], node.port),
                    tos: node.egress_tos(rule_tos, crate::wanfuse_tunnel_tos()),
                    epoch: router.ss_preconnect.epoch(),
                };
                router.ss_preconnect.warm_on_dns(&key, &router.anytls_pool);
            }
        });
    }

    fn resolve_dns_proxy_exit_and_tos(
        &self,
        live: &LiveRouteSnapshot,
        domain: &str,
    ) -> Option<(String, u8)> {
        let query = WrlQuery::simple(domain, 443, NetworkKind::Tcp);
        let mut overlay_target: Option<String> = None;
        let mut rule_tos = 0u8;
        match live.evaluate_routing(&query, &self.profile) {
            OverlayOutcome::Matched(m) => match m.action {
                WrlAction::Direct
                | WrlAction::Reject
                | WrlAction::RejectDrop
                | WrlAction::RejectQuic => return None,
                WrlAction::Proxy(target) => {
                    rule_tos = m
                        .modifiers
                        .egress
                        .as_ref()
                        .map_or(0, crate::egress_intent_to_tos);
                    overlay_target = Some(target);
                }
            },
            OverlayOutcome::Fallthrough | OverlayOutcome::NeedsAddress => {}
        }

        let empty_lat = empty_latencies();
        let exit_name = if let Some(ref forced) = live.forced {
            forced.clone()
        } else if live.mode == RouteMode::GlobalProxy {
            self.resolve_global_proxy_exit(&live.selections)?.0
        } else if let Some(ref target) = overlay_target {
            self.resolve_proxy_exit_for_dns(live, target)?.0
        } else {
            match self.profile.decide(
                domain,
                443,
                NetworkKind::Tcp,
                None,
                None,
                None,
                &live.selections,
                empty_lat,
            ) {
                Ok(route) => {
                    if matches!(route.name.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP") {
                        return None;
                    }
                    self.prefer_dns_smart_incumbent(route).0
                }
                Err(ProfileError::ResolutionRequired) => {
                    match self.profile.decide_unresolved(
                        domain,
                        443,
                        NetworkKind::Tcp,
                        &live.selections,
                        empty_lat,
                    ) {
                        Ok(route)
                            if !matches!(
                                route.name.as_str(),
                                "DIRECT" | "REJECT" | "REJECT-DROP"
                            ) =>
                        {
                            self.prefer_dns_smart_incumbent(route).0
                        }
                        Ok(_) => return None,
                        Err(_) => self
                            .active_primary_anytls_node()
                            .or_else(|| self.active_primary_trojan_node())?,
                    }
                }
                Err(_) => self
                    .active_primary_anytls_node()
                    .or_else(|| self.active_primary_trojan_node())?,
            }
        };
        Some((exit_name, rule_tos))
    }

    /// DNS-triggered route-aware empty warm-session replenishment (WP3 + Iron Rule #2: NEVER opens
    /// any target stream or sends any target hostname to the proxy node; tops up the resolved
    /// exit group's `AnyTLS` / `Trojan` / chained `SOCKS5` pool or bounded router `SS` DNS/spare).
    pub fn on_proxy_dns_query(self: &Arc<Self>, domain: &str) {
        if !self.tide_warm_pool() || self.stopped.load(Ordering::Relaxed) {
            return;
        }
        // On battery-constrained platforms (iOS `idle_flow_cutoff = Some(60s)`), do not wake
        // the cellular baseband to prewarm empty TLS sessions on background DNS queries when no
        // proxy flow has occurred for 60 s; replenish on demand once actual proxy traffic arrives.
        if self.anytls_pool.is_flow_idle(Instant::now()) {
            return;
        }
        let live = self.live_snap.load();
        if live.mode == RouteMode::Direct {
            return;
        }
        let Some((exit_name, rule_tos)) = self.resolve_dns_proxy_exit_and_tos(&live, domain) else {
            return;
        };
        let Some(spec) = self.profile.nodes.get(&exit_name) else {
            return;
        };
        match spec.kind.as_str() {
            "anytls" => {
                let target_w = self.anytls_pool.record_proxy_dns_activity(&exit_name);
                self.replenish_warm_pool_wp3(&exit_name, target_w, false, false);
            }
            "trojan" => {
                let target_w = self.trojan_warm_target();
                self.replenish_trojan_warm_pool(&exit_name, target_w);
            }
            "socks5" => {
                if let Ok((parent, _)) = self.resolve_socks5_chain(spec) {
                    if self.trojan_configs.contains_key(&parent) {
                        self.replenish_chained_socks5_pool(&exit_name, 2);
                    } else if self.node_configs.contains_key(&parent) {
                        let target_w = self.anytls_pool.record_proxy_dns_activity(&parent);
                        self.replenish_warm_pool_wp3(&parent, target_w, false, false);
                    } else if self.ss_configs.contains_key(&parent) {
                        self.prewarm_ss_on_dns(&parent, rule_tos, false);
                    }
                }
            }
            "ss" => {
                self.prewarm_ss_on_dns(&exit_name, rule_tos, true);
            }
            _ => {}
        }
    }

    /// Selects the static `/17` Fake-IP zone (`Normal` vs `RejectQuic`) for `domain` at DNS time.
    /// Domains whose overlay/profile rules require IP resolution (`NeedsAddress` / `GEOIP,CN`)
    /// stay in `FakeIpZone::Normal` so domestic sites never suffer false QUIC rejection.
    pub fn fake_ip_zone_for_domain(&self, domain: &str) -> FakeIpZone {
        if self.tide_quic_reject() && self.prefers_reliable_https_with_ip(domain, None) {
            FakeIpZone::RejectQuic
        } else {
            FakeIpZone::Normal
        }
    }

    /// Allocates a Fake-IPv4 in the domain's active WP5 static `/17` zone. On rule hot-reload
    /// zone migration, retains the previous Fake-IP in DNS associations for 60 seconds so
    /// in-flight flows keep exact domain attribution until expiry.
    pub fn allocate_fake_ip(&self, domain: &str) -> std::net::Ipv4Addr {
        let zone = self.fake_ip_zone_for_domain(domain);
        let (ip, migrated_old) = self.fake_ip.allocate_in_zone_migrating(domain, zone);
        if let Some(old_ip) = migrated_old {
            let mut pin = HashMap::with_capacity(1);
            pin.insert(IpAddr::V4(old_ip), 60);
            let _ = self.associations.admit(&pin, domain);
        }
        ip
    }

    /// Refuses QUIC (`UDP/443`) via instant ICMP Port Unreachable -> `< 1 ms` fallback to
    /// native TCP/TLS HTTP/2 whenever:
    /// 1. An active `WRL v1` rule matches `reject(quic)` for `mapped_name`, OR
    /// 2. `prefer_reliable_google` is enabled AND `mapped_name` routes through a TCP-based
    ///    proxy node (`AnyTLS` / `SOCKS5`), preventing QUIC-over-TCP (`UoT` v2) congestion
    ///    meltdown that stalls `YouTube` (`*.googlevideo.com`, `*.youtube.com`, `*.ytimg.com`,
    ///    `youtubei.googleapis.com`) and other HTTP/3 video/web streams.
    pub fn prefers_reliable_https(&self, mapped_name: &str) -> bool {
        self.prefers_reliable_https_with_ip(mapped_name, None)
    }

    /// Same as [`Self::prefers_reliable_https`], supplying an optional known real IP address so
    /// `IP-CIDR`/`GEOIP` rules can be evaluated cleanly for real-IP UDP/443 fallback traffic.
    pub fn prefers_reliable_https_with_ip(
        &self,
        mapped_name: &str,
        resolved_ip: Option<IpAddr>,
    ) -> bool {
        let live = self.live_snap.load();
        let mut query = WrlQuery::simple(mapped_name, 443, NetworkKind::Udp);
        query.resolved_ip = resolved_ip;
        // Only the overlay rule that would actually route UDP/443 for this name counts: a
        // later layer's `reject(quic)` never overrides an earlier layer's match.
        let empty_lat = empty_latencies();
        match live.evaluate_overlays(&query, &self.profile) {
            OverlayOutcome::Matched(m) => match m.action {
                WrlAction::RejectQuic => return true,
                WrlAction::Direct | WrlAction::Reject | WrlAction::RejectDrop => return false,
                WrlAction::Proxy(group_or_node) => {
                    if live.mode == RouteMode::Direct || !live.prefer_reliable_google {
                        return false;
                    }
                    let exit = self
                        .profile
                        .resolve(&group_or_node, &live.selections, empty_lat, None)
                        .ok()
                        .or_else(|| {
                            self.profile.group_order.first().and_then(|g| {
                                self.profile
                                    .resolve(g, &live.selections, empty_lat, None)
                                    .ok()
                            })
                        })
                        .map(|r| r.name)
                        .unwrap_or_default();
                    return self.profile.nodes.get(&exit).is_some_and(|n| {
                        matches!(n.kind.as_str(), "anytls" | "trojan" | "ss" | "socks5")
                    });
                }
            },
            OverlayOutcome::NeedsAddress => {
                // Unresolved GEOIP/IP-CIDR rule: do not falsely classify domestic sites as QUIC-reject.
                if live.mode == RouteMode::Rules {
                    return false;
                }
            }
            OverlayOutcome::Fallthrough => {}
        }
        if live.mode == RouteMode::Direct {
            return false;
        }
        if !live.prefer_reliable_google {
            return false;
        }
        let exit_name = if let Some(ref forced) = live.forced {
            forced.clone()
        } else if live.mode == RouteMode::GlobalProxy {
            self.resolve_global_proxy_exit(&live.selections)
                .map_or_else(String::new, |(name, _)| name)
        } else {
            let ext_country = resolved_ip.and_then(|ip| {
                live.external_resources
                    .as_ref()
                    .and_then(|ext| ext.lookup_country(ip))
            });
            let ext_asn = resolved_ip.and_then(|ip| {
                live.external_resources
                    .as_ref()
                    .and_then(|ext| ext.lookup_asn(ip))
            });
            let Ok(udp) = self.decide_with_literal(
                mapped_name,
                resolved_ip,
                ext_asn,
                ext_country,
                443,
                NetworkKind::Udp,
                &live.selections,
                empty_lat,
            ) else {
                return false;
            };
            let Ok(tcp) = self.decide_with_literal(
                mapped_name,
                resolved_ip,
                ext_asn,
                ext_country,
                443,
                NetworkKind::Tcp,
                &live.selections,
                empty_lat,
            ) else {
                return false;
            };
            if udp.name != tcp.name {
                return false;
            }
            udp.name
        };
        self.profile
            .nodes
            .get(&exit_name)
            .is_some_and(|n| matches!(n.kind.as_str(), "anytls" | "trojan" | "ss" | "socks5"))
    }

    #[allow(clippy::too_many_arguments)]
    fn decide_with_literal(
        &self,
        host: &str,
        literal_ip: Option<IpAddr>,
        ext_asn: Option<u32>,
        ext_country: Option<&str>,
        port: u16,
        network: NetworkKind,
        selections: &HashMap<String, String>,
        latencies: &HashMap<String, f64>,
    ) -> Result<ProfileRoute, ProfileError> {
        let named = if literal_ip.is_none() && self.tide_geoip_accel() {
            self.profile.decide_for_geoip_accel(
                host,
                port,
                network,
                None,
                ext_asn,
                ext_country,
                selections,
                latencies,
            )?
        } else {
            self.profile.decide(
                host,
                port,
                network,
                literal_ip,
                ext_asn,
                ext_country,
                selections,
                latencies,
            )?
        };
        let Some(ip) = literal_ip else {
            return Ok(named);
        };
        // No name was known for this address, so `host` is the address itself and the
        // literal decision below would repeat `named` input for input.
        if host_is_literal(host, ip) {
            return Ok(named);
        }
        self.merge_literal_decision(
            named,
            ip,
            ext_asn,
            ext_country,
            port,
            network,
            selections,
            latencies,
        )
    }

    /// Decides `ip` on its own and lets an explicit IP rule override the name decision
    /// `named` where profile precedence says it must.
    #[allow(clippy::too_many_arguments)]
    fn merge_literal_decision(
        &self,
        named: ProfileRoute,
        ip: IpAddr,
        ext_asn: Option<u32>,
        ext_country: Option<&str>,
        port: u16,
        network: NetworkKind,
        selections: &HashMap<String, String>,
        latencies: &HashMap<String, f64>,
    ) -> Result<ProfileRoute, ProfileError> {
        let mut ip_buf = [0u8; 64];
        let literal = self.profile.decide(
            format_ip(ip, &mut ip_buf),
            port,
            network,
            None,
            ext_asn,
            ext_country,
            selections,
            latencies,
        )?;
        // Preserve standard top-down rule precedence:
        // - Explicit `IP-CIDR`/`ASN` `REJECT` rules always override a spoofed `DIRECT` SNI.
        // - Non-REJECT explicit IP rules (`IP-CIDR` / `RULE-SET` / `ASN`) only override a
        //   `DIRECT` domain match when the IP rule actually appears *earlier* in the profile
        //   (`lit_idx < named_idx`) or `named` had no explicit rule index.
        //   A lower-priority trailing IP rule (e.g. `ruleweaver-apple-ip` after explicit
        //   `DOMAIN-SUFFIX,itunes.apple.com,DIRECT`) must NEVER hijack an earlier domain match.
        let literal_is_explicit = literal
            .rule_index
            .is_some_and(|idx| !self.profile.rule_is_catch_all(idx));
        let literal_precedes_named = match (literal.rule_index, named.rule_index) {
            (Some(lit_idx), Some(named_idx)) => lit_idx < named_idx,
            (Some(_), None) => true,
            _ => false,
        };
        if literal_is_explicit
            && (literal.name.starts_with("REJECT")
                || (named.name == "DIRECT" && literal.name != "DIRECT" && literal_precedes_named))
        {
            return Ok(literal);
        }
        Ok(named)
    }

    /// Resolves an exit node via WP7 [`SmartRouteEngine`] STRICTLY for `url-test` groups.
    /// `select` and `fallback` groups return `None` and are never altered.
    fn pick_smart_route_exit(
        &self,
        gname: &str,
        client_ip: Option<IpAddr>,
        routing_host: &str,
        sticky: bool,
    ) -> Option<String> {
        let def = self.profile.groups.get(gname)?;
        if def.kind != "url-test" {
            return None;
        }
        let candidates = self
            .smart_mixed_members
            .get(gname)
            .map_or(def.proxies.as_slice(), AsRef::as_ref);
        if candidates.is_empty() {
            return None;
        }
        let hints = self.current_probe_hints();
        self.smart_route
            .select_node(gname, candidates, &hints, client_ip, routing_host, sticky)
            .map(|d| d.node)
    }

    #[cfg(test)]
    async fn route_decision(
        self: &Arc<Self>,
        target: &SocksTarget,
        sniffed_sni: Option<&str>,
        network: NetworkKind,
    ) -> Result<RouteDecisionInfo, RuntimeError> {
        self.route_decision_with_client(target, sniffed_sni, network, None)
            .await
    }

    /// Benchmark hook: runs the exact per-connection decision path and returns
    /// `(exit, rule_source)`. Only compiled with the `perf-probe` feature.
    #[cfg(feature = "perf-probe")]
    #[doc(hidden)]
    pub async fn route_decision_probe(
        self: &Arc<Self>,
        target: &SocksTarget,
        sniffed_sni: Option<&str>,
        network: NetworkKind,
    ) -> Result<(String, &'static str), RuntimeError> {
        self.route_decision_with_client(target, sniffed_sni, network, None)
            .await
            .map(|d| (d.exit_name, d.rule_source))
    }

    #[allow(clippy::too_many_lines)]
    async fn route_decision_with_client(
        self: &Arc<Self>,
        target: &SocksTarget,
        sniffed_sni: Option<&str>,
        network: NetworkKind,
        client_ip: Option<IpAddr>,
    ) -> Result<RouteDecisionInfo, RuntimeError> {
        // Read the memo epoch BEFORE the live snapshot: writers publish the snapshot first and
        // bump the epoch second, so the reverse order could file a decision computed from the
        // old snapshot under the new epoch, where it would stay until the next config change.
        let memo_epoch = self.route_memo_epoch();
        let live = self.live_snap.load();
        let selections = &live.selections;
        let empty_lat = empty_latencies();

        // Rules see the destination's name (from DNS association or sniffed SNI/Host) and its
        // real address together, so name rules match and address rules need no lookup.
        let literal_ip = match &target.address {
            Address::Domain(d) => Err(d.as_str().to_owned()),
            Address::Ipv4(v4) => Ok(IpAddr::V4(*v4)),
            Address::Ipv6(v6) => Ok(IpAddr::V6(*v6)),
        };
        let (routing_host, cached_ip) = match literal_ip {
            Err(name) => (name, None),
            Ok(ip) => match self.associations.lookup(ip) {
                DnsAssociationMatch::Unique(name) => (name, Some(ip)),
                _ => match sniffed_sni.and_then(|s| lave_core::domain::Domain::parse(s).ok()) {
                    Some(name) => (name.as_str().to_owned(), Some(ip)),
                    None => (ip.to_string(), None),
                },
            },
        };

        // A same-name SNI is fully represented by the canonical domain and
        // one presence bit. Keep it separate from "no SNI": sni() rules can
        // give those cases different exits. External names and associated
        // IPs still need the full decision path.
        let same_sni = matches!(target.address, Address::Domain(_))
            && sniffed_sni.is_some_and(|sni| sni == routing_host);
        let memo_proto = u8::from(network == NetworkKind::Udp) | (u8::from(same_sni) << 1);
        let memo_eligible = cached_ip.is_none() && (sniffed_sni.is_none() || same_sni);
        let client_ip = client_ip.map(|ip| ip.to_canonical());
        let memo_client = if live.src_ip_rules { client_ip } else { None };
        if memo_eligible
            && let Some(hit) = self.decision_memo.get_for_client(
                memo_epoch,
                &routing_host,
                target.port,
                memo_proto,
                memo_client,
            )
        {
            if matches!(hit.rule_source, "wrl" | "module") {
                let mut c = self
                    .counters
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                c.wrl_matches = c.wrl_matches.wrapping_add(1);
            }
            let mut exit_name = hit.exit_name;
            if self.tide_smart_route()
                && let Some(ref gname) = hit.url_test_group
                && let Some(smart_exit) =
                    self.pick_smart_route_exit(gname, client_ip, &routing_host, false)
            {
                exit_name = smart_exit;
            }
            if let Some(ref gname) = hit.url_test_group {
                self.trigger_demand_probe(gname, &exit_name);
            }
            return Ok(RouteDecisionInfo {
                exit_name,
                url_test_group: hit.url_test_group,
                routing_host,
                rule_source: hit.rule_source,
                rule_line: hit.rule_line,
                rule_name: hit.rule_name,
                rule_group: hit.rule_group,
                sticky: false,
                egress_tos: hit.egress_tos,
                geoip_dns_wait_us: 0,
            });
        }

        let mut rule_source = "profile";
        let mut rule_line: Option<usize> = None;
        let mut rule_name: Option<Arc<str>> = None;
        let mut rule_group: Option<Arc<str>> = None;
        let mut sticky = false;
        let mut egress_tos = 0u8;
        let mut needed_dns = false;
        let mut geoip_dns_wait_us = 0u64;

        let (mut exit_name, group_path) = if live.mode == RouteMode::Direct {
            rule_source = "direct_mode";
            ("DIRECT".to_owned(), Vec::new())
        } else if let Some(ref forced) = live.forced {
            rule_source = "forced";
            (forced.clone(), Vec::new())
        } else if live.mode == RouteMode::GlobalProxy {
            rule_source = "global_proxy";
            self.resolve_global_proxy_exit(selections)
                .unwrap_or_else(|| ("DIRECT".to_owned(), Vec::new()))
        } else {
            let map_wrl_action =
                |action: WrlAction| -> Result<(String, Vec<String>), RuntimeError> {
                    match action {
                        WrlAction::Direct => Ok(("DIRECT".to_owned(), Vec::new())),
                        WrlAction::Reject | WrlAction::RejectQuic => {
                            Ok(("REJECT".to_owned(), Vec::new()))
                        }
                        WrlAction::RejectDrop => Ok(("REJECT-DROP".to_owned(), Vec::new())),
                        WrlAction::Proxy(group_or_node) => {
                            if let Ok(r) =
                                self.profile
                                    .resolve(&group_or_node, selections, empty_lat, None)
                            {
                                Ok((r.name, r.groups))
                            } else if let Some(first_group) = self.profile.group_order.first()
                                && let Ok(r) =
                                    self.profile
                                        .resolve(first_group, selections, empty_lat, None)
                            {
                                // Graceful fallback if an imported external rule/module targets `"Proxy"`
                                // while the user's profile names its main select group differently.
                                Ok((r.name, r.groups))
                            } else {
                                Err(RuntimeError::Protocol("unknown external target".into()))
                            }
                        }
                    }
                };

            let mut query = WrlQuery::simple(&routing_host, target.port, network);
            query.sni = sniffed_sni;
            query.src_ip = client_ip;
            query.resolved_ip = cached_ip.or_else(|| routing_host.parse::<IpAddr>().ok());

            // 1. User WRL, 2. enabled modules, 3. enabled external rule-sets. DNS happens at
            // most once, and only when a rule's outcome depends on the address. If the
            // lookup fails or WP4 bounded wait expires, address rules count as "no match" and
            // evaluation continues to Proxy (ZERO dual-send, ZERO replay).
            let mut overlay = live.evaluate_routing(&query, &self.profile);
            if matches!(overlay, OverlayOutcome::NeedsAddress) {
                needed_dns = true;
                let (resolved_ip, wait_us) = self.resolve_geoip_for_routing(&routing_host).await;
                geoip_dns_wait_us = geoip_dns_wait_us.saturating_add(wait_us);
                match resolved_ip {
                    Some(ip) => query.resolved_ip = Some(ip),
                    None => query.resolution_failed = true,
                }
                overlay = live.evaluate_routing(&query, &self.profile);
            }

            if let OverlayOutcome::Matched(m) = overlay {
                rule_source = m.layer.tag();
                rule_line = m.line;
                rule_name = m.rule_name;
                if let WrlAction::Proxy(ref target_name) = m.action {
                    rule_group = Some(Arc::from(target_name.as_str()));
                }
                sticky = m.modifiers.sticky;
                egress_tos = m
                    .modifiers
                    .egress
                    .as_ref()
                    .map_or(0, crate::egress_intent_to_tos);
                if m.layer != RuleLayer::Resource {
                    let mut c = self
                        .counters
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    c.wrl_matches = c.wrl_matches.wrapping_add(1);
                }
                map_wrl_action(m.action)?
            } else {
                let lookup = |ip: IpAddr| {
                    let ext = live.external_resources.as_ref();
                    (
                        ext.and_then(|e| e.lookup_asn(ip)),
                        ext.and_then(|e| e.lookup_country(ip)),
                    )
                };
                let route = if query.resolution_failed {
                    self.profile.decide_unresolved(
                        &routing_host,
                        target.port,
                        network,
                        selections,
                        empty_lat,
                    )
                } else {
                    let (asn, country) = query.resolved_ip.map(lookup).unwrap_or_default();
                    match self.decide_with_literal(
                        &routing_host,
                        query.resolved_ip,
                        asn,
                        country,
                        target.port,
                        network,
                        selections,
                        empty_lat,
                    ) {
                        Err(ProfileError::ResolutionRequired) => {
                            needed_dns = true;
                            let (resolved_ip, wait_us) =
                                self.resolve_geoip_for_routing(&routing_host).await;
                            geoip_dns_wait_us = geoip_dns_wait_us.saturating_add(wait_us);
                            match resolved_ip {
                                Some(ip) => {
                                    let (asn, country) = lookup(ip);
                                    self.profile.decide(
                                        &routing_host,
                                        target.port,
                                        network,
                                        Some(ip),
                                        asn,
                                        country,
                                        selections,
                                        empty_lat,
                                    )
                                }
                                None => self.profile.decide_unresolved(
                                    &routing_host,
                                    target.port,
                                    network,
                                    selections,
                                    empty_lat,
                                ),
                            }
                        }
                        other => other,
                    }
                };
                let route = route.map_err(|e| RuntimeError::Protocol(e.to_string()))?;
                if let Some(idx) = route.rule_index {
                    rule_line = Some(idx + 1);
                    rule_name = self.profile.rule_label(idx).map(Arc::from);
                }
                rule_group = route
                    .groups
                    .first()
                    .map(|g| Arc::from(g.as_str()))
                    .or_else(|| {
                        route
                            .rule_index
                            .and_then(|i| self.profile.rule_target(i))
                            .filter(|t| !matches!(*t, "DIRECT" | "REJECT" | "REJECT-DROP"))
                            .map(Arc::from)
                    });
                (route.name, route.groups)
            }
        };

        let url_test_group = group_path.last().and_then(|gname| {
            let def = self.profile.groups.get(gname)?;
            if matches!(def.kind.as_str(), "url-test" | "fallback")
                && self
                    .profile
                    .nodes
                    .get(&exit_name)
                    .is_some_and(|n| matches!(n.kind.as_str(), "anytls" | "trojan" | "ss"))
            {
                Some(def.name.clone())
            } else {
                None
            }
        });

        if self.tide_smart_route()
            && let Some(ref gname) = url_test_group
            && let Some(smart_exit) =
                self.pick_smart_route_exit(gname, client_ip, &routing_host, sticky)
        {
            exit_name = smart_exit;
        }

        if let Some(ref gname) = url_test_group {
            self.trigger_demand_probe(gname, &exit_name);
        }

        if memo_eligible && !needed_dns && !sticky {
            self.decision_memo.insert_for_client(
                memo_epoch,
                &routing_host,
                target.port,
                memo_proto,
                memo_client,
                CachedRouteDecision {
                    exit_name: exit_name.clone(),
                    url_test_group: url_test_group.clone(),
                    rule_source,
                    rule_line,
                    rule_name: rule_name.clone(),
                    rule_group: rule_group.clone(),
                    egress_tos,
                },
            );
        }

        Ok(RouteDecisionInfo {
            exit_name,
            url_test_group,
            routing_host,
            rule_source,
            rule_line,
            rule_name,
            rule_group,
            sticky,
            egress_tos,
            geoip_dns_wait_us,
        })
    }

    /// Resolves Fake-IP / literal-IP targets with **SNI self-healing** and **routing-loop guard**.
    fn resolve_target_with_self_heal(
        &self,
        raw_target: &SocksTarget,
        sniffed_domain: Option<&lave_core::domain::Domain>,
    ) -> Result<(SocksTarget, bool), RuntimeError> {
        // Routing-loop guard: never dial the tunnel's own virtual interface/DNS addresses.
        let is_self_loop = match raw_target.address {
            Address::Ipv4(v4) => v4 == TUNNEL_CLIENT_V4 || v4 == TUNNEL_DNS_V4,
            Address::Ipv6(v6) => v6 == TUNNEL_CLIENT_V6 || v6 == TUNNEL_DNS_V6,
            Address::Domain(_) => false,
        };
        if is_self_loop {
            return Err(RuntimeError::Rejected);
        }

        // Legacy OpenClash/Mihomo stale Fake-IP guard (`198.18.0.0/16`): heal cleanly via SNI
        // when present, otherwise fail-fast RST so clients immediately re-query DNS instead of
        // hanging or leaking into fail-closed egress guards.
        if let Address::Ipv4(v4) = raw_target.address
            && v4.octets()[0] == 198
            && v4.octets()[1] == 18
        {
            if let Some(sniffed) = sniffed_domain {
                let mut c = self
                    .counters
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                c.sni_healed = c.sni_healed.wrapping_add(1);
                return Ok((
                    SocksTarget {
                        address: Address::Domain(sniffed.clone()),
                        port: raw_target.port,
                    },
                    true,
                ));
            }
            return Err(RuntimeError::Rejected);
        }

        let mut healed = false;
        let mut target = self.canonical_target(raw_target);

        // Fake-IP SNI Self-Healing: if an app reuses a cached 198.19.x.y across VPN restarts
        // or LRU eviction, trust the verified TLS SNI / HTTP Host and re-heal the Fake-IP table.
        if let Address::Ipv4(v4) = raw_target.address
            && FakeIpPool::is_fake_ip(IpAddr::V4(v4))
        {
            if let Some(sniffed) = sniffed_domain {
                let needs_heal = match &target.address {
                    Address::Domain(mapped) => mapped.as_str() != sniffed.as_str(),
                    _ => true,
                };
                if needs_heal {
                    self.fake_ip.bind_healed(v4, sniffed.as_str());
                    healed = true;
                    target = SocksTarget {
                        address: Address::Domain(sniffed.clone()),
                        port: raw_target.port,
                    };
                    let mut c = self
                        .counters
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    c.sni_healed = c.sni_healed.wrapping_add(1);
                }
            } else if target.address.domain().is_none() {
                // Fail-fast RST on unmapped stale Fake-IP with no SNI so app re-queries DNS in <1ms!
                return Err(RuntimeError::Rejected);
            }
        }
        // A real literal IP keeps its address for dialing even when SNI/Host was sniffed:
        // `curl --resolve` pins, LAN-only names and CDN edges must reach the address the app
        // chose. The sniffed name is only used for rule matching (see `route_decision`).

        Ok((target, healed))
    }

    /// Evaluates routing rules and dials the outbound TCP stream (Direct, `AnyTLS`, or Chained).
    pub async fn dial_tcp(
        self: &Arc<Self>,
        raw_target: &SocksTarget,
    ) -> Result<(EgressTcpStream, Option<String>), RuntimeError> {
        let (stream, hint, _) = self.dial_tcp_with_early(raw_target, None, &[]).await?;
        Ok((stream, hint))
    }

    /// Low-latency 0-RTT TCP dialer: accepts an optional sniffed TLS SNI / HTTP Host domain
    /// and coalesced `early_data` (e.g. `TLS ClientHello`), performs Fake-IP SNI self-healing,
    /// reuses warm pooled `AnyTLS` sessions, races Direct TCP with Happy-Eyeballs, and returns
    /// `(stream, domain_hint, early_data_already_sent)`.
    pub async fn dial_tcp_with_early(
        self: &Arc<Self>,
        raw_target: &SocksTarget,
        sniffed_domain: Option<&lave_core::domain::Domain>,
        early_data: &[u8],
    ) -> Result<(EgressTcpStream, Option<String>, bool), RuntimeError> {
        let mut trace = FlowWaterfallTrace::new_at_accept();
        self.dial_tcp_with_trace(raw_target, sniffed_domain, early_data, &mut trace)
            .await
    }

    /// Low-latency 0-RTT TCP dialer with full per-flow waterfall tracing.
    ///
    /// Records rejected and failed dials immediately into the waterfall ring buffer; on success
    /// the caller completes and pushes `trace` once the relayed stream closes.
    pub async fn dial_tcp_with_trace(
        self: &Arc<Self>,
        raw_target: &SocksTarget,
        sniffed_domain: Option<&lave_core::domain::Domain>,
        early_data: &[u8],
        trace: &mut FlowWaterfallTrace,
    ) -> Result<(EgressTcpStream, Option<String>, bool), RuntimeError> {
        self.dial_tcp_with_trace_for_client(raw_target, sniffed_domain, early_data, trace, None)
            .await
    }

    /// Client-IP-aware variant of [`Self::dial_tcp_with_trace`] propagating `client_ip` into
    /// WP7 `(client_ip, eTLD+1)` stickiness and cross-device offload.
    pub async fn dial_tcp_with_trace_for_client(
        self: &Arc<Self>,
        raw_target: &SocksTarget,
        sniffed_domain: Option<&lave_core::domain::Domain>,
        early_data: &[u8],
        trace: &mut FlowWaterfallTrace,
        client_ip: Option<IpAddr>,
    ) -> Result<(EgressTcpStream, Option<String>, bool), RuntimeError> {
        self.dial_tcp_for_relay(
            raw_target,
            sniffed_domain,
            early_data,
            trace,
            client_ip,
            None,
        )
        .await
    }

    /// Like [`Self::dial_tcp_with_trace_for_client`]. A relay that can
    /// account for every client byte may request a single-use TLS recovery
    /// route. Other callers keep their existing SS behavior.
    #[allow(clippy::too_many_lines)]
    pub async fn dial_tcp_for_relay(
        self: &Arc<Self>,
        raw_target: &SocksTarget,
        sniffed_domain: Option<&lave_core::domain::Domain>,
        early_data: &[u8],
        trace: &mut FlowWaterfallTrace,
        client_ip: Option<IpAddr>,
        hello: Option<&mut Option<Box<SsHelloRoute>>>,
    ) -> Result<(EgressTcpStream, Option<String>, bool), RuntimeError> {
        let initial = hello.map(|slot| {
            *slot = None;
            (slot, (self.route_memo_epoch(), self.ss_preconnect.epoch()))
        });
        trace.dst_ip = match &raw_target.address {
            Address::Ipv4(v4) => Some(v4.to_string()),
            Address::Ipv6(v6) => Some(v6.to_string()),
            Address::Domain(_) => None,
        };
        let (target, healed) = match self.resolve_target_with_self_heal(raw_target, sniffed_domain)
        {
            Ok(v) => v,
            Err(e) => {
                trace.host = metric_host_fallback(raw_target);
                trace.port = raw_target.port;
                trace.decision = "reject";
                "REJECT".clone_into(&mut trace.exit);
                trace.session_source = SessionSource::None;
                self.record_waterfall(trace.clone().finish(0, 0, "self_heal_reject", None));
                return Err(e);
            }
        };
        let domain_hint = self.associated_domain(&target);
        trace.mark_decision_start();
        let decision = match self
            .route_decision_with_client(
                &target,
                sniffed_domain.map(lave_core::domain::Domain::as_str),
                NetworkKind::Tcp,
                client_ip,
            )
            .await
        {
            Ok(v) => {
                trace.mark_decision_end(v.geoip_dns_wait_us);
                v
            }
            Err(e) => {
                trace.mark_decision_end(0);
                let fallback_host = metric_host_fallback(&target);
                self.record_route_outcome(
                    NetworkKind::Tcp,
                    RouteKind::Reject,
                    &fallback_host,
                    "REJECT",
                );
                trace.host = fallback_host;
                trace.port = target.port;
                trace.decision = "reject";
                "REJECT".clone_into(&mut trace.exit);
                trace.session_source = SessionSource::None;
                self.record_waterfall(trace.clone().finish(0, 0, "route_error", None));
                return Err(e);
            }
        };
        let exit_name = decision.exit_name;
        let group_name = decision.url_test_group;
        let metric_host = decision.routing_host;
        let rule_tag = FlowRuleTag {
            source: if healed {
                "sni_heal"
            } else {
                decision.rule_source
            },
            line: decision.rule_line,
            name: decision.rule_name,
            group: decision.rule_group,
        };
        let sticky = decision.sticky;
        let egress_tos = decision.egress_tos;

        trace.host.clone_from(&metric_host);
        trace.port = target.port;
        trace.rule_source = rule_tag.source;

        if matches!(exit_name.as_str(), "REJECT" | "REJECT-DROP") {
            self.record_route_outcome(
                NetworkKind::Tcp,
                RouteKind::Reject,
                &metric_host,
                &exit_name,
            );
            let flow_id = self.push_recent_flow_detailed(
                metric_host,
                target.port,
                NetworkKind::Tcp,
                exit_name.clone(),
                exit_name.clone(),
                &rule_tag,
                false,
                Some(0),
                false,
                sticky,
                false,
            );
            trace.id = flow_id;
            trace.decision = "reject";
            trace.exit.clone_from(&exit_name);
            trace.session_source = SessionSource::None;
            let close_reason = if exit_name == "REJECT-DROP" {
                "reject_drop"
            } else {
                "reject"
            };
            self.record_waterfall(trace.clone().finish(0, 0, close_reason, None));
            return if exit_name == "REJECT-DROP" {
                Err(RuntimeError::SilentDrop)
            } else {
                Err(RuntimeError::Rejected)
            };
        }

        if exit_name == "DIRECT" {
            self.record_route_outcome(
                NetworkKind::Tcp,
                RouteKind::Direct,
                &metric_host,
                &exit_name,
            );
            trace.decision = "direct";
            "DIRECT".clone_into(&mut trace.exit);
            trace.session_source = SessionSource::Direct;
            let dial_started = Instant::now();
            // Capture network epoch BEFORE dialing so an error from an old network interface
            // can never poison the IPv6 unreachable latch of a newly handoff'd network epoch!
            let dial_network_epoch = self.network_epoch();
            let (addrs, pending) = match self.direct_tcp_candidates(&target, client_ip).await {
                Ok(a) => a,
                Err(e) => {
                    let reason = if matches!(e, RuntimeError::Rejected) {
                        "self_target"
                    } else {
                        "direct_dns_error"
                    };
                    self.record_waterfall(trace.clone().finish(0, 0, reason, None));
                    return Err(e);
                }
            };
            let direct_tos = self.resolve_direct_egress_tos(egress_tos, &addrs);
            let stream = match crate::anytls_client::dial_tcp_with_tail(
                &addrs,
                target.port,
                DIRECT_DIAL_TIMEOUT,
                direct_tos,
                pending,
            )
            .await
            {
                Ok(s) => {
                    if s.peer_addr().is_ok_and(|sa| sa.is_ipv6()) {
                        self.clear_ipv6_unreachable_for_network();
                    }
                    s
                }
                Err(e) => {
                    let v6_only = !addrs.is_empty() && addrs.iter().all(IpAddr::is_ipv6);
                    let mut fallback_stream = None;
                    if v6_only && Self::is_ipv6_route_unreachable_err(&e) {
                        self.mark_ipv6_unreachable_for_epoch(dial_network_epoch);
                        if let Ok(domain) = lave_core::domain::Domain::parse(&metric_host)
                            && let Ok(v4s) = self
                                .dns
                                .resolve_v4_only(domain.as_str(), DnsPurpose::Direct)
                                .await
                            && let Ok(v4s) =
                                crate::local_guard::filter_direct_addrs(client_ip, v4s, target.port)
                            && !v4s.is_empty()
                        {
                            let v4_tos = self.resolve_direct_egress_tos(egress_tos, &v4s);
                            if let Ok(s) = dial_tcp_happy_eyeballs_with_tos(
                                &v4s,
                                target.port,
                                DIRECT_DIAL_TIMEOUT,
                                v4_tos,
                            )
                            .await
                            {
                                fallback_stream = Some(s);
                            }
                        }
                    }
                    if let Some(s) = fallback_stream {
                        s
                    } else {
                        let dial_ms =
                            u64::try_from(dial_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                        let flow_id = self.push_recent_flow_detailed(
                            metric_host,
                            target.port,
                            NetworkKind::Tcp,
                            "FAILED".to_owned(),
                            "DIRECT".to_owned(),
                            &rule_tag,
                            false,
                            Some(dial_ms),
                            false,
                            sticky,
                            true,
                        );
                        trace.id = flow_id;
                        self.record_waterfall(trace.clone().finish(0, 0, "dial_error", None));
                        return Err(e);
                    }
                }
            };
            let connected_at = Instant::now();
            if let Ok(peer) = stream.peer_addr() {
                let peer_ip = peer.ip().to_string();
                trace.dst_ip = match trace.dst_ip.take() {
                    Some(raw) if raw != peer_ip => Some(format!("{raw}->{peer_ip}")),
                    _ => Some(peer_ip),
                };
            }
            trace.mark_tcp_connected(connected_at);
            trace.mark_session_acquired(SessionSource::Direct, connected_at);
            let dial_ms = u64::try_from(dial_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.observe_traffic(domain_hint.as_deref(), TrafficStage::Established);
            let flow_id = self.push_recent_flow_detailed(
                metric_host,
                target.port,
                NetworkKind::Tcp,
                "DIRECT".to_owned(),
                "DIRECT".to_owned(),
                &rule_tag,
                false,
                Some(dial_ms),
                false,
                sticky,
                false,
            );
            trace.id = flow_id;
            return Ok((
                EgressTcpStream::Direct { stream, flow_id },
                domain_hint,
                false,
            ));
        }

        let Some(spec) = self.profile.nodes.get(&exit_name) else {
            self.record_route_outcome(
                NetworkKind::Tcp,
                RouteKind::Reject,
                &metric_host,
                &exit_name,
            );
            trace.decision = "reject";
            trace.exit = exit_name;
            trace.session_source = SessionSource::None;
            self.record_waterfall(trace.clone().finish(0, 0, "unknown_node", None));
            return Err(RuntimeError::Protocol("unknown egress node".into()));
        };

        self.record_route_outcome(
            NetworkKind::Tcp,
            RouteKind::Forward,
            &metric_host,
            &exit_name,
        );
        trace.decision = "proxy";
        trace.exit.clone_from(&exit_name);

        let ss_hop = if spec.kind == "socks5" {
            let (parent, hop) = self.resolve_socks5_chain(spec)?;
            self.ss_configs.get(&parent).map(|node| (node, Some(hop)))
        } else {
            self.ss_configs.get(&exit_name).map(|node| (node, None))
        };
        if let Some((node, hop)) = ss_hop {
            let rule_tos = egress_tos;
            let egress_tos = node.egress_tos(rule_tos, crate::wanfuse_tunnel_tos());
            let allow_cake_cs4 = rule_tos == 0 && !node.has_explicit_tos();
            let start = Instant::now();
            let epoch = self.ss_preconnect.epoch();
            let addrs = self.dns.proxy_candidates(&node.host).await?;
            let allow_pool = self.tide_warm_pool() && !self.stopped.load(Ordering::Acquire);
            let single = single_ss_peer_eligible(allow_pool, &addrs);
            // A plain single-peer dial checks out and registers interest
            // in a pending refill in the same pool critical section.
            let parked = if allow_pool && (!single || hop.is_some()) {
                self.ss_preconnect
                    .acquire(
                        epoch,
                        &node.name,
                        node.port,
                        egress_tos,
                        &addrs.initial,
                        hop.as_ref().map(|_| exit_name.as_str()),
                    )
                    .await?
            } else {
                None
            };
            let connect_start = Instant::now();
            let (connection, acquisition) = match parked {
                Some(ready) => (ready, ss_preconnect::Acquisition::Warm),
                None if single => {
                    self.connect_single_ss(&ss_preconnect::Key {
                        node: Arc::clone(&node.name),
                        chain: hop.as_ref().map(|_| Arc::from(exit_name.as_str())),
                        peer: std::net::SocketAddr::new(addrs.initial[0], node.port),
                        tos: egress_tos,
                        epoch,
                    })
                    .await?
                }
                None => {
                    if allow_pool {
                        self.ss_preconnect.record_miss();
                    }
                    (
                        Connection::Tcp(node.connect_tcp(addrs, egress_tos).await?),
                        ss_preconnect::Acquisition::Cold,
                    )
                }
            };
            let warm = acquisition.warm();
            let connected = Instant::now();
            if warm {
                trace.mark_session_acquired(SessionSource::Warm, connected);
            } else {
                trace.mark_tcp_connected(connected);
                trace.mark_session_acquired(SessionSource::Cold, connected);
            }
            let replenish = |socket: &tokio::net::TcpStream, auth_rtt| {
                if (warm || connected.duration_since(connect_start) >= ss_preconnect::MIN_CONNECT)
                    && self.tide_warm_pool()
                    && let Ok(peer) = socket.peer_addr()
                    && ss_preconnect::eligible_peer(peer.ip())
                    && self.can_prewarm()
                {
                    self.ss_preconnect.replenish(
                        &ss_preconnect::Key {
                            node: Arc::clone(&node.name),
                            chain: hop.as_ref().map(|_| Arc::from(exit_name.as_str())),
                            peer,
                            tos: egress_tos,
                            epoch,
                        },
                        &self.anytls_pool,
                        hop.as_ref().zip(auth_rtt).map(|(h, rtt)| (node, h, rtt)),
                        acquisition,
                    );
                }
            };
            if let Some(post_tos) = post_connect_ss_tos(
                allow_cake_cs4,
                crate::smart_route::is_ai_domain(
                    &metric_host,
                    &crate::smart_route::site_key(&metric_host),
                ),
                crate::wanfuse_tunnel_tos(),
            ) {
                let _ = crate::apply_tunnel_socket_tos(connection.socket(), post_tos);
            }
            let (stream, now) = match (&hop, connection) {
                (Some(hop), io) => {
                    let stream =
                        Box::pin(
                            io.open_chain(node, hop, &target, early_data, |socket, rtt| {
                                replenish(socket, Some(rtt));
                            }),
                        )
                        .await?;
                    (stream, Instant::now())
                }
                (None, Connection::Tcp(tcp)) => {
                    let stream = node.open_on_tcp(tcp, &target, early_data).await?;
                    let now = Instant::now();
                    replenish(stream.tcp_socket(), None);
                    if let Some((slot, revision)) = initial {
                        *slot = SsHelloRoute::capture(
                            self,
                            revision,
                            node,
                            stream.tcp_socket(),
                            egress_tos,
                            allow_cake_cs4,
                            &target,
                        );
                    }
                    (stream, now)
                }
                (None, Connection::Hop(_)) => {
                    return Err(RuntimeError::Protocol("unexpected SS hop".into()));
                }
            };
            trace.mark_stream_open_sent(now);
            if !early_data.is_empty() {
                trace.mark_first_up_byte_at(now);
            }
            self.observe_traffic(domain_hint.as_deref(), TrafficStage::Established);
            let flow_id = self.push_recent_flow_detailed(
                metric_host,
                target.port,
                NetworkKind::Tcp,
                if hop.is_some() { "CHAIN" } else { "SS" }.to_owned(),
                exit_name.clone(),
                &rule_tag,
                warm,
                Some(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)),
                false,
                sticky,
                false,
            );
            trace.id = flow_id;
            return Ok((
                EgressTcpStream::Shadowsocks {
                    stream,
                    business_group: group_name.map(|g| (g, exit_name)),
                    flow_id,
                },
                domain_hint,
                !early_data.is_empty(),
            ));
        }
        if spec.kind == "anytls" {
            enum DialedAnyTls {
                Split(Box<AnyTlsReader>, AnyTlsWriter),
                Owned(Box<AnyTlsSession>),
            }

            let Some(node) = self.node_configs.get(&exit_name) else {
                self.record_waterfall(trace.clone().finish(0, 0, "missing_node_cfg", None));
                return Err(RuntimeError::Protocol(
                    "missing prebuilt anytls node".into(),
                ));
            };
            let dial_started = Instant::now();
            let mut pool_hit = false;
            let mut winning_exit = exit_name.clone();
            let mut hedged_win = false;
            let mut hedge_started = false;
            let use_owned = self.tide_zero_alloc();

            // Borrow request data through both paths. Only a selected transport encodes it.
            let dial_node = async |n: &AnyTlsNodeConfig, addrs: crate::dial::Candidates<'_>| {
                if use_owned {
                    let (s, t) = open_anytls_owned_candidates(
                        n,
                        addrs,
                        &target,
                        early_data,
                        Some(&self.anytls_pool),
                    )
                    .await?;
                    Ok::<_, RuntimeError>((DialedAnyTls::Owned(Box::new(s)), t))
                } else {
                    let (r, w, t) = open_anytls_stream_candidates(
                        n,
                        addrs,
                        &target,
                        early_data,
                        Some(&self.anytls_pool),
                    )
                    .await?;
                    Ok((DialedAnyTls::Split(Box::new(r), w), t))
                }
            };
            let try_pooled_node = async |name: &str| {
                if use_owned {
                    try_open_anytls_owned_pooled_traced(
                        name,
                        &target,
                        early_data,
                        &self.anytls_pool,
                    )
                    .await
                    .map(|(s, t)| (DialedAnyTls::Owned(Box::new(s)), t))
                } else {
                    try_open_anytls_pooled_traced(name, &target, early_data, &self.anytls_pool)
                        .await
                        .map(|(r, w, t)| (DialedAnyTls::Split(Box::new(r), w), t))
                }
            };

            let (wp3_target_w, wp3_is_burst) = if self.tide_warm_pool() {
                self.anytls_pool.record_proxy_flow_activity(&node.name)
            } else {
                (0, false)
            };

            let dial_res: Result<(DialedAnyTls, AnyTlsDialTimings), RuntimeError> =
                if let Some(pair) = try_pooled_node(&node.name).await {
                    pool_hit = true;
                    if self.tide_warm_pool() {
                        // Ingress low-watermark + burst trigger: immediately replenish empty
                        // sessions while this stream runs so Wave B finds W warm sessions ready!
                        self.replenish_warm_pool_wp3(&node.name, wp3_target_w, wp3_is_burst, true);
                    }
                    Ok(pair)
                } else {
                    self.anytls_pool.record_miss();
                    if self.tide_warm_pool() {
                        self.replenish_warm_pool_wp3(&node.name, wp3_target_w, wp3_is_burst, true);
                    }
                    let can_speculatively_hedge =
                        lave_core::sniff::is_strictly_replayable_tls_client_hello(early_data);
                    let hedge_candidate = if !sticky && can_speculatively_hedge {
                        group_name
                            .as_deref()
                            .and_then(|g| self.pick_failover_candidate(g, &exit_name))
                            .and_then(|bname| {
                                self.node_configs.get(&bname).map(|bcfg| (bname, bcfg))
                            })
                    } else {
                        None
                    };
                    let hedge_delay = if hedge_candidate.is_some() {
                        self.hedge_state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .prepare_delay(&exit_name, sticky)
                    } else {
                        None
                    };

                    let primary_fut = || async {
                        let addrs = self.dns.proxy_candidates(&node.host).await?;
                        dial_node(node, addrs).await
                    };

                    if let (Some((backup_name, backup_node)), Some(delay)) =
                        (hedge_candidate, hedge_delay)
                    {
                        use crate::dial::{Winner, hedge_on_stall};
                        let winner = hedge_on_stall(primary_fut, delay, || {
                            if !self
                                .hedge_state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .consume_on_stall()
                            {
                                return None;
                            }
                            hedge_started = true;
                            {
                                let mut c = self
                                    .counters
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                c.hedged_triggers = c.hedged_triggers.wrapping_add(1);
                            }
                            Some(async {
                                if let Some(pair) = try_pooled_node(&backup_node.name).await {
                                    return Ok((pair, true));
                                }
                                self.anytls_pool.record_miss();
                                let addrs = self.dns.proxy_candidates(&backup_node.host).await?;
                                let pair = dial_node(backup_node, addrs).await?;
                                Ok((pair, false))
                            })
                        })
                        .await;
                        winner.map(|value| match value {
                            Winner::Primary(pair) => pair,
                            Winner::Backup((pair, hit)) => {
                                pool_hit = hit;
                                winning_exit = backup_name;
                                hedged_win = true;
                                pair
                            }
                        })
                    } else {
                        primary_fut().await
                    }
                };

            let dial_ms = if pool_hit {
                0
            } else {
                u64::try_from(dial_started.elapsed().as_millis()).unwrap_or(u64::MAX)
            };

            match dial_res {
                Ok((dialed, timings)) => {
                    let src = if hedged_win {
                        SessionSource::StaleHedge
                    } else if pool_hit {
                        SessionSource::Warm
                    } else {
                        SessionSource::Cold
                    };
                    apply_anytls_timings(
                        trace,
                        src,
                        &winning_exit,
                        timings,
                        !early_data.is_empty(),
                    );
                    if !pool_hit {
                        self.hedge_state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .record_dial(&winning_exit, dial_ms);
                    }
                    if hedged_win {
                        let mut c = self
                            .counters
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        c.hedged_wins = c.hedged_wins.wrapping_add(1);
                    }
                    if let Some(ref gname) = group_name {
                        self.observe_business(gname, &winning_exit, true);
                    }
                    self.observe_traffic(domain_hint.as_deref(), TrafficStage::Established);
                    self.maybe_prewarm_node(&winning_exit);
                    let is_ai = crate::smart_route::is_ai_domain(
                        &metric_host,
                        &crate::smart_route::site_key(&metric_host),
                    );
                    let action_label = if hedged_win { "HEDGED" } else { "PROXY" };
                    let flow_id = self.push_recent_flow_detailed(
                        metric_host,
                        target.port,
                        NetworkKind::Tcp,
                        action_label.to_owned(),
                        winning_exit.clone(),
                        &rule_tag,
                        pool_hit,
                        Some(dial_ms),
                        hedged_win,
                        sticky,
                        false,
                    );
                    trace.id = flow_id;
                    let egress = match dialed {
                        DialedAnyTls::Split(reader, writer) => EgressTcpStream::AnyTls {
                            reader: *reader,
                            writer,
                            business_group: group_name.map(|g| (g, winning_exit)),
                            flow_id,
                        },
                        DialedAnyTls::Owned(mut session) => {
                            if is_ai {
                                session.set_interactive_ai(true);
                            }
                            EgressTcpStream::AnyTlsOwned {
                                session,
                                business_group: group_name.map(|g| (g, winning_exit)),
                                flow_id,
                            }
                        }
                    };
                    Ok((egress, domain_hint, !early_data.is_empty()))
                }
                Err(e) => {
                    // Instant single-flow failover (strictly skipped for @sticky rules and
                    // non-replayable early payloads that may already have been written on primary).
                    if !sticky
                        && lave_core::sniff::is_strictly_replayable_tls_client_hello(early_data)
                        && let Some(ref gname) = group_name
                    {
                        self.observe_business(gname, &exit_name, false);
                        // A completed hedge has already tried both exits. Do not
                        // run the same failing backup a second time.
                        if !hedge_started
                            && let Some(backup_name) =
                                self.pick_failover_candidate(gname, &exit_name)
                            && let Some(backup_node) = self.node_configs.get(&backup_name)
                        {
                            let mut backup_pool_hit = false;
                            let backup_res =
                                if let Some(pair) = try_pooled_node(&backup_node.name).await {
                                    backup_pool_hit = true;
                                    Ok(pair)
                                } else {
                                    self.anytls_pool.record_miss();
                                    match self.dns.proxy_candidates(&backup_node.host).await {
                                        Ok(addrs) => dial_node(backup_node, addrs).await,
                                        Err(err) => Err(err),
                                    }
                                };
                            if let Ok((dialed, timings)) = backup_res {
                                apply_anytls_timings(
                                    trace,
                                    SessionSource::StaleHedge,
                                    &backup_name,
                                    timings,
                                    !early_data.is_empty(),
                                );
                                let total_ms = u64::try_from(dial_started.elapsed().as_millis())
                                    .unwrap_or(u64::MAX);
                                self.promote_failover_selection(gname, &exit_name, &backup_name);
                                self.observe_traffic(
                                    domain_hint.as_deref(),
                                    TrafficStage::Established,
                                );
                                self.maybe_prewarm_node(&backup_name);
                                let flow_id = self.push_recent_flow_detailed(
                                    metric_host,
                                    target.port,
                                    NetworkKind::Tcp,
                                    "FAILOVER".to_owned(),
                                    backup_name.clone(),
                                    &rule_tag,
                                    backup_pool_hit,
                                    Some(total_ms),
                                    false,
                                    sticky,
                                    false,
                                );
                                trace.id = flow_id;
                                let egress = match dialed {
                                    DialedAnyTls::Split(reader, writer) => {
                                        EgressTcpStream::AnyTls {
                                            reader: *reader,
                                            writer,
                                            business_group: Some((gname.clone(), backup_name)),
                                            flow_id,
                                        }
                                    }
                                    DialedAnyTls::Owned(session) => EgressTcpStream::AnyTlsOwned {
                                        session,
                                        business_group: Some((gname.clone(), backup_name)),
                                        flow_id,
                                    },
                                };
                                return Ok((egress, domain_hint, !early_data.is_empty()));
                            }
                        }
                    }
                    let flow_id = self.push_recent_flow_detailed(
                        metric_host,
                        target.port,
                        NetworkKind::Tcp,
                        "FAILED".to_owned(),
                        exit_name,
                        &rule_tag,
                        false,
                        Some(dial_ms),
                        false,
                        sticky,
                        true,
                    );
                    trace.id = flow_id;
                    trace.session_source = SessionSource::Cold;
                    self.record_waterfall(trace.clone().finish(0, 0, "dial_error", None));
                    self.observe_traffic(domain_hint.as_deref(), TrafficStage::Failed);
                    Err(e)
                }
            }
        } else if spec.kind == "trojan" {
            let Some(node) = self.trojan_configs.get(&exit_name) else {
                self.record_waterfall(trace.clone().finish(0, 0, "missing_node_cfg", None));
                return Err(RuntimeError::Protocol(
                    "missing prebuilt trojan node".into(),
                ));
            };
            let dial_started = Instant::now();
            let mut winning_exit = exit_name.clone();
            let trojan_pool = self.tide_warm_pool().then_some(self.trojan_pool.as_ref());
            // Both the primary and the failover path can skip proxy DNS on a warm hit.
            let dial_exit =
                async |name: &str, node: &TrojanNodeConfig, first_error: Option<RuntimeError>| {
                    if let Some(p) = trojan_pool
                        && let Some((s, _)) =
                            try_open_parked_trojan(p, name, node, &target, early_data).await
                    {
                        return Ok((s, true));
                    }
                    let addrs = self
                        .dns
                        .proxy_candidates(&node.host)
                        .await
                        .map_err(|e| first_error.unwrap_or(e))?;
                    open_trojan_candidates(node, addrs, &target, early_data)
                        .await
                        .map(|(s, _)| (Box::new(s), false))
                };
            let primary_result = dial_exit(&exit_name, node, None).await;
            let final_res = match primary_result {
                Ok(v) => Ok(v),
                Err(first_err) => {
                    if let Some(ref gname) = group_name {
                        self.observe_business(gname, &exit_name, false);
                        if !sticky
                            && lave_core::sniff::is_strictly_replayable_tls_client_hello(early_data)
                            && let Some(backup_name) =
                                self.pick_failover_candidate(gname, &exit_name)
                            && let Some(backup_node) = self.trojan_configs.get(&backup_name)
                        {
                            let backup =
                                dial_exit(&backup_name, backup_node, Some(first_err)).await;
                            if backup.is_ok() {
                                winning_exit = backup_name;
                            }
                            backup
                        } else {
                            Err(first_err)
                        }
                    } else {
                        Err(first_err)
                    }
                }
            };
            match final_res {
                Ok((tls_stream, was_warm)) => {
                    let now = Instant::now();
                    let dial_ms =
                        u64::try_from(dial_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    if let Some(ref gname) = group_name {
                        if winning_exit != exit_name {
                            self.promote_failover_selection(gname, &exit_name, &winning_exit);
                        }
                        self.observe_business(gname, &winning_exit, true);
                    }
                    if self.tide_warm_pool() {
                        self.replenish_trojan_warm_pool(&winning_exit, self.trojan_warm_target());
                    }
                    trace.exit.clone_from(&winning_exit);
                    trace.mark_session_acquired(
                        if was_warm {
                            SessionSource::Warm
                        } else {
                            SessionSource::Cold
                        },
                        now,
                    );
                    trace.mark_stream_open_sent(now);
                    let early_sent = !early_data.is_empty();
                    if early_sent {
                        trace.mark_first_up_byte_at(now);
                    }
                    self.observe_traffic(domain_hint.as_deref(), TrafficStage::Established);
                    let action_label = if winning_exit == exit_name {
                        "TROJAN"
                    } else {
                        "FAILOVER"
                    };
                    let flow_id = self.push_recent_flow_detailed(
                        metric_host,
                        target.port,
                        NetworkKind::Tcp,
                        action_label.to_owned(),
                        winning_exit.clone(),
                        &rule_tag,
                        was_warm,
                        Some(dial_ms),
                        false,
                        sticky,
                        false,
                    );
                    trace.id = flow_id;
                    let redial = was_warm.then(|| TrojanColdRedial::Direct {
                        exit_name: winning_exit.clone(),
                        target: target.clone(),
                    });
                    Ok((
                        EgressTcpStream::Trojan {
                            stream: tls_stream,
                            business_group: group_name.map(|g| (g, winning_exit)),
                            flow_id,
                            redial,
                        },
                        domain_hint,
                        early_sent,
                    ))
                }
                Err(e) => {
                    let dial_ms =
                        u64::try_from(dial_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let flow_id = self.push_recent_flow_detailed(
                        metric_host,
                        target.port,
                        NetworkKind::Tcp,
                        "FAILED".to_owned(),
                        exit_name,
                        &rule_tag,
                        false,
                        Some(dial_ms),
                        false,
                        sticky,
                        true,
                    );
                    trace.id = flow_id;
                    trace.session_source = SessionSource::Cold;
                    self.record_waterfall(trace.clone().finish(0, 0, "dial_error", None));
                    self.observe_traffic(domain_hint.as_deref(), TrafficStage::Failed);
                    Err(e)
                }
            }
        } else if spec.kind == "socks5" {
            let (parent_name, hop) = match self.resolve_socks5_chain(spec) {
                Ok(v) => v,
                Err(e) => {
                    self.record_waterfall(trace.clone().finish(0, 0, "chain_error", None));
                    return Err(e);
                }
            };
            let hop_target = match hop.target() {
                Ok(t) => t,
                Err(e) => {
                    self.record_waterfall(trace.clone().finish(0, 0, "chain_error", None));
                    return Err(e);
                }
            };
            if let Some(parent) = self.node_configs.get(&parent_name) {
                let dial_started = Instant::now();
                let pool = self.tide_warm_pool().then_some(&self.anytls_pool);
                let warm = if let Some(pool) = pool {
                    let (target_w, burst) = pool.record_proxy_flow_activity(&parent_name);
                    let entry = try_pooled_socks5_entry(&parent_name, &hop_target, pool)
                        .await
                        .inspect_err(|_| {
                            self.record_waterfall(trace.clone().finish(
                                0,
                                0,
                                "chain_dial_error",
                                None,
                            ));
                        })?;
                    if entry.is_none() {
                        pool.record_miss();
                    }
                    self.replenish_warm_pool_wp3(&parent_name, target_w, burst, true);
                    entry
                } else {
                    None
                };
                let (offered, source) = if let Some(offered) = warm {
                    (offered, SessionSource::Warm)
                } else {
                    let addrs =
                        self.dns
                            .proxy_candidates(&parent.host)
                            .await
                            .inspect_err(|_| {
                                self.record_waterfall(trace.clone().finish(
                                    0,
                                    0,
                                    "chain_dns_error",
                                    None,
                                ));
                            })?;
                    let offered = open_anytls_socks5_entry(parent, addrs, &hop_target, pool)
                        .await
                        .inspect_err(|_| {
                            self.record_waterfall(trace.clone().finish(
                                0,
                                0,
                                "chain_dial_error",
                                None,
                            ));
                        })?;
                    (offered, SessionSource::Cold)
                };
                apply_anytls_timings(trace, source, &exit_name, offered.timings, false);
                let (reader, writer) = offered.connect(&hop, &target).await.inspect_err(|_| {
                    self.record_waterfall(trace.clone().finish(0, 0, "chain_socks_error", None));
                })?;
                self.observe_traffic(domain_hint.as_deref(), TrafficStage::Established);
                let flow_id = self.push_recent_flow_detailed(
                    metric_host,
                    target.port,
                    NetworkKind::Tcp,
                    "CHAIN".to_owned(),
                    exit_name,
                    &rule_tag,
                    source == SessionSource::Warm,
                    Some(u64::try_from(dial_started.elapsed().as_millis()).unwrap_or(u64::MAX)),
                    false,
                    sticky,
                    false,
                );
                trace.id = flow_id;
                Ok((
                    EgressTcpStream::AnyTls {
                        reader,
                        writer,
                        business_group: None,
                        flow_id,
                    },
                    domain_hint,
                    false,
                ))
            } else if let Some(parent) = self.trojan_configs.get(&parent_name) {
                let dial_started = Instant::now();
                let use_warm = self.tide_warm_pool();
                let dial_chain_via =
                    async |entry_name: &str, entry: &TrojanNodeConfig, use_chain_pool: bool| {
                        if use_warm
                            && use_chain_pool
                            && let Some(s) = try_open_chain_for_entry(
                                &self.chained_socks5_pool,
                                &exit_name,
                                Some(entry_name),
                                &target,
                                early_data,
                            )
                            .await?
                        {
                            return Ok((s, true));
                        }
                        let stream = open_socks5_via_entry(
                            use_warm.then_some(self.trojan_pool.as_ref()),
                            entry_name,
                            entry,
                            async || self.dns.proxy_candidates(&entry.host).await,
                            &hop,
                            &target,
                            early_data,
                        )
                        .await?;
                        Ok((stream, false))
                    };
                let primary_chain = dial_chain_via(&parent_name, parent, true).await;
                let (tls_stream, was_warm_chain, winning_parent) = match primary_chain {
                    Ok((s, w)) => (s, w, parent_name.clone()),
                    Err(first_err) => {
                        // Single-flow entry-hop failover strictly within `dialer-proxy` group
                        // (only when `early_data` is safely replayable so plaintext POST/0-RTT is
                        // never duplicated across two entry hops).
                        let backup_parent =
                            lave_core::sniff::is_strictly_replayable_tls_client_hello(early_data)
                                .then(|| {
                                    spec.dialer_proxy
                                        .as_deref()
                                        .and_then(|dialer| {
                                            self.pick_failover_candidate(dialer, &parent_name)
                                        })
                                        .and_then(|bname| {
                                            self.trojan_configs.get(&bname).map(|cfg| (bname, cfg))
                                        })
                                })
                                .flatten();
                        if let Some((backup_name, backup_entry)) = backup_parent {
                            if let Ok((s, w)) =
                                dial_chain_via(&backup_name, backup_entry, false).await
                            {
                                (s, w, backup_name)
                            } else {
                                self.record_waterfall(trace.clone().finish(
                                    0,
                                    0,
                                    "chain_dial_error",
                                    None,
                                ));
                                return Err(first_err);
                            }
                        } else {
                            self.record_waterfall(trace.clone().finish(
                                0,
                                0,
                                "chain_dial_error",
                                None,
                            ));
                            return Err(first_err);
                        }
                    }
                };
                let now = Instant::now();
                let dial_ms = u64::try_from(dial_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                if use_warm {
                    self.replenish_chained_socks5_pool(&exit_name, 2);
                }
                trace.mark_session_acquired(
                    if was_warm_chain {
                        SessionSource::Warm
                    } else {
                        SessionSource::Cold
                    },
                    now,
                );
                trace.mark_stream_open_sent(now);
                let early_sent = !early_data.is_empty();
                if early_sent {
                    trace.mark_first_up_byte_at(now);
                }
                self.observe_traffic(domain_hint.as_deref(), TrafficStage::Established);
                let flow_id = self.push_recent_flow_detailed(
                    metric_host,
                    target.port,
                    NetworkKind::Tcp,
                    "CHAIN".to_owned(),
                    exit_name.clone(),
                    &rule_tag,
                    was_warm_chain,
                    Some(dial_ms),
                    false,
                    sticky,
                    false,
                );
                trace.id = flow_id;
                let redial = was_warm_chain.then(|| TrojanColdRedial::Chained {
                    exit_name,
                    parent_name: winning_parent,
                    hop,
                    target: target.clone(),
                });
                Ok((
                    EgressTcpStream::Trojan {
                        stream: tls_stream,
                        business_group: None,
                        flow_id,
                        redial,
                    },
                    domain_hint,
                    early_sent,
                ))
            } else {
                self.record_waterfall(trace.clone().finish(0, 0, "chain_error", None));
                Err(RuntimeError::Protocol(
                    "missing socks5 dialer-proxy node".into(),
                ))
            }
        } else {
            self.record_waterfall(trace.clone().finish(0, 0, "unsupported_node", None));
            Err(RuntimeError::Protocol("unsupported node kind".into()))
        }
    }

    /// WP3 budgeted empty-session replenishment:
    /// - Triggered by proxy DNS query, ingress low-watermark (`< W/2`), burst (`>= 3` in 300 ms),
    ///   or startup/maintenance.
    /// - Strictly capped by `target_w` (AIMD-clamped) and `max_handshakes_per_sec` (8/s `OpenWrt`,
    ///   4/s iOS), scheduling a single deduplicated 100 ms follow-up when a burst needs more
    ///   sessions for Wave B.
    fn replenish_warm_pool_wp3(
        self: &Arc<Self>,
        exit_name: &str,
        target_w: usize,
        is_burst: bool,
        from_ingress: bool,
    ) {
        if target_w == 0 || !self.can_prewarm() || !self.node_configs.contains_key(exit_name) {
            return;
        }
        let generation = self.anytls_pool.generation();
        let mut needed = 0;
        let slots = PrewarmInflightGuard::reserve(&self.prewarm_inflight, exit_name, |inflight| {
            let have = self.anytls_pool.len_for(exit_name).saturating_add(inflight);
            if have >= target_w || (from_ingress && !is_burst && have >= (target_w / 2).max(1)) {
                return 0;
            }
            let total = have.saturating_add(self.anytls_pool.active_len_for(exit_name));
            let cap = self.anytls_pool.aimd_cap_for(exit_name);
            needed = target_w.saturating_sub(have).min(cap.saturating_sub(total));
            self.anytls_pool.try_acquire_handshake_budget(needed)
        });
        if needed == 0 {
            return;
        }
        let grant = slots.len();
        self.launch_prewarm_batch(slots, PrewarmTarget::AnyTls, generation);
        if (is_burst || grant < needed)
            && self
                .burst_followup_scheduled
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let weak = Arc::downgrade(self);
            let flag = Arc::clone(&self.burst_followup_scheduled);
            let name = exit_name.to_owned();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                flag.store(false, Ordering::Release);
                if let Some(router) = weak.upgrade()
                    && router.tide_warm_pool()
                    && generation == router.anytls_pool.generation()
                {
                    let w = router.anytls_pool.target_w_for_node(&name);
                    router.replenish_warm_pool_wp3(&name, w, false, false);
                }
            });
        }
    }

    fn can_prewarm(&self) -> bool {
        !self.stopped.load(Ordering::Acquire)
            && tokio::runtime::Handle::try_current().is_ok()
            && self.memory_check.as_ref().is_none_or(|check| check())
    }

    /// One resolution per batch. Tasks borrow the pre-built node and share
    /// addresses and hop settings, including when the initial burst is large.
    fn launch_prewarm_batch(
        self: &Arc<Self>,
        slots: Vec<PrewarmInflightGuard>,
        target: PrewarmTarget,
        generation: u64,
    ) {
        if slots.is_empty() {
            return;
        }
        let weak = Arc::downgrade(self);
        let mut reset = self.prewarm_reset.subscribe();
        tokio::spawn(async move {
            let Some(router) = weak.upgrade() else {
                return;
            };
            if router.stopped.load(Ordering::Acquire) {
                return;
            }
            tokio::select! {
                biased;
                _ = reset.changed()=>{},
                () = router.run_prewarm_batch(slots,target,generation)=>{}
            }
        });
    }

    async fn run_prewarm_batch(
        self: &Arc<Self>,
        slots: Vec<PrewarmInflightGuard>,
        target: PrewarmTarget,
        generation: u64,
    ) {
        let name = slots[0].node.as_ref();
        let host = match &target {
            PrewarmTarget::AnyTls => &self.node_configs[name].host,
            PrewarmTarget::Trojan => &self.trojan_configs[name].host,
            PrewarmTarget::Chain { parent, .. } => &self.trojan_configs[parent].host,
        };
        let Ok(addrs) = self.dns.resolve(host, DnsPurpose::ProxyServer).await else {
            return;
        };
        let addrs = Arc::new(addrs);
        let target = Arc::new(target);
        let mut tasks = tokio::task::JoinSet::new();
        for guard in slots {
            let router = Arc::clone(self);
            let ips = Arc::clone(&addrs);
            let target = Arc::clone(&target);
            tasks.spawn(async move {
                let name = guard.node.as_ref();
                match target.as_ref() {
                    PrewarmTarget::AnyTls => {
                        let open = prewarm_anytls_current(
                            &router.node_configs[name],
                            &ips,
                            &router.anytls_pool,
                            generation,
                        );
                        let _ = timeout(Duration::from_secs(6), open).await;
                    }
                    PrewarmTarget::Trojan => {
                        let _ = router
                            .trojan_pool
                            .prewarm_current(name, &router.trojan_configs[name], &ips, generation)
                            .await;
                    }
                    PrewarmTarget::Chain { parent, hop } => {
                        let _ = router
                            .chained_socks5_pool
                            .prewarm_current(
                                name,
                                parent,
                                &router.trojan_configs[parent],
                                &ips,
                                hop,
                                Some(&router.trojan_pool),
                                generation,
                            )
                            .await;
                    }
                }
            });
        }
        while tasks.join_next().await.is_some() {}
    }

    /// Computes the `WanFuse` Schema v1 `IP_TOS` byte for a `DIRECT` TCP/UDP flow:
    /// - Explicit WRL `@wan(...)` / `@bond(...)` always wins.
    /// - Otherwise, when the `WanFuse` DSCP bridge is active (`wanfuse_tunnel_tos() != 0`),
    ///   overseas / non-CN public IPv4 `DIRECT` flows (e.g. Apple CDN, direct game servers,
    ///   Tailscale DERP) are pinned to `wan(primary)` (`DSCP AF31`) so they never spill onto a
    ///   lossy/throttled secondary ISP, while domestic CN `DIRECT` flows stay `CS0` (`0`) so
    ///   `WanFuse` retains carrier ISP steering and multi-WAN aggregation.
    fn resolve_direct_egress_tos(&self, explicit_tos: u8, addrs: &[IpAddr]) -> u8 {
        if explicit_tos != 0 {
            return explicit_tos;
        }
        if crate::wanfuse_tunnel_tos() == 0 {
            return 0;
        }
        let has_overseas_v4 = addrs.iter().any(
            |ip| matches!(ip, IpAddr::V4(v4) if is_public_routable_v4(*v4) && !self.is_cn_ip(*ip)),
        );
        if has_overseas_v4 {
            crate::TOS_WANFUSE_PRIMARY
        } else {
            0
        }
    }

    /// Non-blocking bounded warm TLS replenishment for a Trojan egress node.
    fn replenish_trojan_warm_pool(self: &Arc<Self>, exit_name: &str, target_w: usize) {
        if target_w == 0 || !self.can_prewarm() || !self.trojan_configs.contains_key(exit_name) {
            return;
        }
        let generation = self.trojan_pool.generation();
        let slots =
            PrewarmInflightGuard::reserve(&self.trojan_prewarm_inflight, exit_name, |inflight| {
                target_w
                    .saturating_sub(self.trojan_pool.len_for(exit_name).saturating_add(inflight))
                    .min(4)
            });
        self.launch_prewarm_batch(slots, PrewarmTarget::Trojan, generation);
    }

    /// Pre-authenticated chains must match the selected entry, even when
    /// several entries can reach the same exit through a dialer group.
    fn replenish_chained_socks5_pool(self: &Arc<Self>, exit_name: &str, target_w: usize) {
        if target_w == 0 || !self.can_prewarm() {
            return;
        }
        let generation = self.chained_socks5_pool.generation();
        let Some(spec) = self
            .profile
            .nodes
            .get(exit_name)
            .filter(|n| n.kind == "socks5")
        else {
            return;
        };
        let Ok((parent, hop)) = self.resolve_socks5_chain(spec) else {
            return;
        };
        if !self.trojan_configs.contains_key(&parent) {
            return;
        }
        let slots =
            PrewarmInflightGuard::reserve(&self.chain_prewarm_inflight, exit_name, |inflight| {
                let have = self
                    .chained_socks5_pool
                    .len_for_entry(exit_name, Some(&parent));
                target_w
                    .saturating_sub(have.saturating_add(inflight))
                    .min(2)
            });
        self.launch_prewarm_batch(slots, PrewarmTarget::Chain { parent, hop }, generation);
    }

    /// Both policies use the same reservations and lifecycle. The legacy
    /// policy retains its three-slot ceiling and fifteen-second cooldown.
    fn maybe_prewarm_node(self: &Arc<Self>, exit_name: &str) {
        if self.tide_warm_pool() {
            let w = self.anytls_pool.target_w_for_node(exit_name);
            self.replenish_warm_pool_wp3(exit_name, w, false, false);
            return;
        }
        if !self.can_prewarm() || !self.node_configs.contains_key(exit_name) {
            return;
        }
        let generation = self.anytls_pool.generation();
        let slots = PrewarmInflightGuard::reserve(&self.prewarm_inflight, exit_name, |inflight| {
            let have = self.anytls_pool.len_for(exit_name).saturating_add(inflight);
            if have >= PREWARM_TARGET_PER_NODE {
                return 0;
            }
            let now = Instant::now();
            let mut cooldown = self
                .prewarm_cooldown
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cooldown
                .get(exit_name)
                .is_some_and(|last| now.duration_since(*last) < PREWARM_COOLDOWN)
            {
                return 0;
            }
            cooldown.insert(exit_name.to_owned(), now);
            PREWARM_TARGET_PER_NODE - have
        });
        self.launch_prewarm_batch(slots, PrewarmTarget::AnyTls, generation);
    }

    /// Cold-retry helper invoked only if a pooled warm `AnyTLS` session died silently while idle.
    /// Cold-dials a fresh `AnyTLS` session without consulting the idle pool (used when a
    /// recycled pooled session dies before its first server event), preserving `(group, client_ip, site)` affinity.
    pub async fn redial_anytls_cold_traced_for_client(
        self: &Arc<Self>,
        raw_target: &SocksTarget,
        sniffed_domain: Option<&lave_core::domain::Domain>,
        early_data: &[u8],
        client_ip: Option<IpAddr>,
    ) -> Result<(AnyTlsReader, AnyTlsWriter, AnyTlsDialTimings), RuntimeError> {
        let (target, _) = self.resolve_target_with_self_heal(raw_target, sniffed_domain)?;
        let decision = self
            .route_decision_with_client(
                &target,
                sniffed_domain.map(lave_core::domain::Domain::as_str),
                NetworkKind::Tcp,
                client_ip,
            )
            .await?;
        let node = self
            .node_configs
            .get(&decision.exit_name)
            .ok_or_else(|| RuntimeError::Protocol("missing anytls node for cold redial".into()))?;
        let addrs = self.dns.proxy_candidates(&node.host).await?;
        open_anytls_stream_candidates(node, addrs, &target, early_data, Some(&self.anytls_pool))
            .await
    }

    pub async fn redial_anytls_cold_traced(
        self: &Arc<Self>,
        raw_target: &SocksTarget,
        sniffed_domain: Option<&lave_core::domain::Domain>,
        early_data: &[u8],
    ) -> Result<(AnyTlsReader, AnyTlsWriter, AnyTlsDialTimings), RuntimeError> {
        self.redial_anytls_cold_traced_for_client(raw_target, sniffed_domain, early_data, None)
            .await
    }

    pub async fn redial_anytls_cold(
        self: &Arc<Self>,
        raw_target: &SocksTarget,
        sniffed_domain: Option<&lave_core::domain::Domain>,
        early_data: &[u8],
    ) -> Result<(AnyTlsReader, AnyTlsWriter), RuntimeError> {
        let (r, w, _) = self
            .redial_anytls_cold_traced(raw_target, sniffed_domain, early_data)
            .await?;
        Ok((r, w))
    }

    /// Cold-dials a fresh owned `AnyTLS` session without consulting the idle pool (used when a
    /// recycled pooled owned session dies before its first server event), preserving `(group, client_ip, site)` affinity.
    pub async fn redial_anytls_owned_cold_traced_for_client(
        self: &Arc<Self>,
        raw_target: &SocksTarget,
        sniffed_domain: Option<&lave_core::domain::Domain>,
        early_data: &[u8],
        client_ip: Option<IpAddr>,
    ) -> Result<(AnyTlsSession, AnyTlsDialTimings), RuntimeError> {
        let (target, _) = self.resolve_target_with_self_heal(raw_target, sniffed_domain)?;
        let decision = self
            .route_decision_with_client(
                &target,
                sniffed_domain.map(lave_core::domain::Domain::as_str),
                NetworkKind::Tcp,
                client_ip,
            )
            .await?;
        let node = self
            .node_configs
            .get(&decision.exit_name)
            .ok_or_else(|| RuntimeError::Protocol("missing anytls node for cold redial".into()))?;
        let addrs = self.dns.proxy_candidates(&node.host).await?;
        let (mut session, timings) =
            open_anytls_owned_candidates(node, addrs, &target, early_data, Some(&self.anytls_pool))
                .await?;
        if crate::smart_route::is_ai_domain(
            &decision.routing_host,
            &crate::smart_route::site_key(&decision.routing_host),
        ) {
            session.set_interactive_ai(true);
        }
        Ok((session, timings))
    }

    /// Cold-dials a fresh owned `AnyTLS` session without consulting the idle pool (used when a
    /// recycled pooled owned session dies before its first server event), returning stage timings.
    pub async fn redial_anytls_owned_cold_traced(
        self: &Arc<Self>,
        raw_target: &SocksTarget,
        sniffed_domain: Option<&lave_core::domain::Domain>,
        early_data: &[u8],
    ) -> Result<(AnyTlsSession, AnyTlsDialTimings), RuntimeError> {
        self.redial_anytls_owned_cold_traced_for_client(
            raw_target,
            sniffed_domain,
            early_data,
            None,
        )
        .await
    }

    /// Whether this node and its currently selected parent can be used for UDP
    /// by the local planner. Does not probe the network or resolve DNS.
    #[must_use]
    pub fn udp_relay_allowed(&self, name: &str) -> bool {
        let Some(spec) = self.profile.nodes.get(name) else {
            return false;
        };
        if spec.kind != "socks5" {
            return self.primary_allows_udp(name);
        }
        node_allows_udp(spec)
            && spec.username.is_some()
            && spec.password.is_some()
            && spec.dialer_proxy.as_deref().is_some_and(|dialer| {
                self.resolve_socks5_parent(dialer)
                    .is_ok_and(|parent| self.primary_allows_udp(&parent))
            })
    }

    fn primary_allows_udp(&self, name: &str) -> bool {
        self.has_primary_node(name) && self.profile.nodes.get(name).is_some_and(node_allows_udp)
    }

    /// Evaluates routing rules and prepares a [`UdpEgress`] backend for a UDP destination.
    pub async fn resolve_udp_egress(
        self: &Arc<Self>,
        raw_target: &SocksTarget,
    ) -> Result<(SocksTarget, UdpEgress), RuntimeError> {
        self.resolve_udp_egress_for_client(raw_target, None).await
    }

    /// Client-IP-aware variant of [`Self::resolve_udp_egress`] propagating `client_ip` into WP7.
    pub async fn resolve_udp_egress_for_client(
        self: &Arc<Self>,
        raw_target: &SocksTarget,
        client_ip: Option<IpAddr>,
    ) -> Result<(SocksTarget, UdpEgress), RuntimeError> {
        let plan = self
            .udp_plan(raw_target, client_ip, UdpPlanUse::FullAddressList)
            .await?;
        Ok((plan.target, plan.egress))
    }

    /// Plan a single association. The plan cannot be redirected to another
    /// exit by its caller, and checks out no socket until actually spawned.
    pub async fn plan_udp_for_client(
        self: &Arc<Self>,
        raw_target: &SocksTarget,
        client_ip: Option<IpAddr>,
    ) -> Result<UdpSessionPlan, RuntimeError> {
        self.udp_plan(raw_target, client_ip, UdpPlanUse::Relay)
            .await
    }

    #[allow(clippy::too_many_lines)]
    async fn udp_plan(
        self: &Arc<Self>,
        raw_target: &SocksTarget,
        client_ip: Option<IpAddr>,
        usage: UdpPlanUse,
    ) -> Result<UdpSessionPlan, RuntimeError> {
        let epoch = self.ss_preconnect.epoch();
        let plan = |target, egress| UdpSessionPlan {
            target,
            egress,
            budget: Arc::clone(&self.udp_budget),
            chain: None,
        };
        let (target, _) = self.resolve_target_with_self_heal(raw_target, None)?;
        let decision = match self
            .route_decision_with_client(&target, None, NetworkKind::Udp, client_ip)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                self.record_route_outcome(
                    NetworkKind::Udp,
                    RouteKind::Reject,
                    &metric_host_fallback(&target),
                    "REJECT",
                );
                return Err(e);
            }
        };
        let exit_name = decision.exit_name;
        let metric_host = decision.routing_host;
        let udp_rule_tag = FlowRuleTag {
            source: decision.rule_source,
            line: decision.rule_line,
            name: decision.rule_name,
            group: decision.rule_group,
        };

        if matches!(exit_name.as_str(), "REJECT" | "REJECT-DROP") {
            self.record_route_outcome(
                NetworkKind::Udp,
                RouteKind::Reject,
                &metric_host,
                &exit_name,
            );
            self.push_recent_flow(
                metric_host,
                target.port,
                NetworkKind::Udp,
                exit_name.clone(),
                exit_name,
                &udp_rule_tag,
                false,
            );
            return Err(RuntimeError::Rejected);
        }

        if exit_name == "DIRECT" {
            self.record_route_outcome(
                NetworkKind::Udp,
                RouteKind::Direct,
                &metric_host,
                &exit_name,
            );
            let addrs = self.resolve_direct_addrs(&target).await?;
            let addrs = crate::local_guard::filter_direct_addrs(client_ip, addrs, target.port)?;
            let skip_v6 = self.is_ipv6_unreachable_for_network();
            let dial_ip = addrs
                .iter()
                .copied()
                .find(|ip| !skip_v6 || ip.is_ipv4())
                .or_else(|| addrs.first().copied())
                .ok_or_else(|| RuntimeError::Protocol("no direct UDP address".into()))?;
            self.push_recent_flow(
                metric_host,
                target.port,
                NetworkKind::Udp,
                "DIRECT".to_owned(),
                "DIRECT".to_owned(),
                &udp_rule_tag,
                false,
            );
            let port = target.port;
            let tos = self.resolve_direct_egress_tos(decision.egress_tos, &[dial_ip]);
            return Ok(plan(target, UdpEgress::Direct { dial_ip, port, tos }));
        }

        let Some(spec) = self.profile.nodes.get(&exit_name) else {
            self.record_route_outcome(
                NetworkKind::Udp,
                RouteKind::Reject,
                &metric_host,
                &exit_name,
            );
            self.push_recent_flow(
                metric_host,
                target.port,
                NetworkKind::Udp,
                "UDP-NO-NODE".to_owned(),
                exit_name,
                &udp_rule_tag,
                false,
            );
            return Err(RuntimeError::Rejected);
        };
        if !node_allows_udp(spec) {
            self.record_route_outcome(
                NetworkKind::Udp,
                RouteKind::Reject,
                &metric_host,
                &exit_name,
            );
            self.push_recent_flow(
                metric_host,
                target.port,
                NetworkKind::Udp,
                "UDP-NO-SUPPORT".to_owned(),
                exit_name,
                &udp_rule_tag,
                false,
            );
            return Err(RuntimeError::Rejected);
        }

        let chained_parent = if spec.kind == "socks5" {
            let (parent, hop) = self.resolve_socks5_chain(spec)?;
            if !self.primary_allows_udp(&parent) {
                self.record_route_outcome(
                    NetworkKind::Udp,
                    RouteKind::Reject,
                    &metric_host,
                    &exit_name,
                );
                self.push_recent_flow(
                    metric_host,
                    target.port,
                    NetworkKind::Udp,
                    "UDP-NO-SUPPORT".to_owned(),
                    exit_name,
                    &udp_rule_tag,
                    false,
                );
                return Err(RuntimeError::Rejected);
            }
            Some((parent, hop))
        } else {
            None
        };

        self.record_route_outcome(
            NetworkKind::Udp,
            RouteKind::Forward,
            &metric_host,
            &exit_name,
        );
        self.push_recent_flow(
            metric_host,
            target.port,
            NetworkKind::Udp,
            "UDP-PROXY".to_owned(),
            exit_name.clone(),
            &udp_rule_tag,
            false,
        );

        let ss_hop = if let Some((ref parent, ref hop)) = chained_parent {
            self.ss_configs.get(parent).map(|n| (n, Some(hop.clone())))
        } else {
            self.ss_configs.get(&exit_name).map(|n| (n, None))
        };
        if let Some((node, hop)) = ss_hop {
            // A plain relay connects its UDP socket to the first address.
            // A SOCKS control stream can still race the other addresses.
            let mut node_addrs = if hop.is_none() && usage == UdpPlanUse::Relay {
                self.dns.proxy_datagram_candidates(&node.host).await?
            } else {
                self.dns
                    .resolve(&node.host, DnsPurpose::ProxyServer)
                    .await?
            };
            if self.is_ipv6_unreachable_for_network() && node_addrs.iter().any(IpAddr::is_ipv4) {
                node_addrs.retain(IpAddr::is_ipv4);
            }
            let chain = hop.as_ref().map(|_| UdpChain {
                router: Arc::downgrade(self),
                exit: Arc::from(exit_name),
                epoch,
            });
            let mut route = plan(
                target,
                UdpEgress::Shadowsocks {
                    node: node.clone(),
                    node_addrs,
                    hop,
                    tos: node.egress_tos(decision.egress_tos, crate::wanfuse_tunnel_tos()),
                },
            );
            route.chain = chain;
            return Ok(route);
        }
        if spec.kind == "anytls" {
            let node = self
                .node_configs
                .get(&exit_name)
                .ok_or_else(|| RuntimeError::Protocol("missing anytls node".into()))?
                .clone();
            let raw_addrs = self
                .dns
                .resolve(&node.host, DnsPurpose::ProxyServer)
                .await?;
            let node_addrs = self
                .anytls_pool
                .order_addresses_for_node(&node.name, &raw_addrs);
            Ok(plan(target, UdpEgress::AnyTls { node, node_addrs }))
        } else if spec.kind == "trojan" {
            let node = self
                .trojan_configs
                .get(&exit_name)
                .ok_or_else(|| RuntimeError::Protocol("missing trojan node".into()))?
                .clone();
            let node_addrs = self
                .dns
                .resolve(&node.host, DnsPurpose::ProxyServer)
                .await?;
            Ok(plan(target, UdpEgress::Trojan { node, node_addrs }))
        } else if let Some((parent_name, hop)) = chained_parent {
            if let Some(node) = self.node_configs.get(&parent_name).cloned() {
                let node_addrs = self
                    .dns
                    .resolve(&node.host, DnsPurpose::ProxyServer)
                    .await?;
                Ok(plan(
                    target,
                    UdpEgress::Chained {
                        node,
                        node_addrs,
                        hop,
                    },
                ))
            } else if let Some(node) = self.trojan_configs.get(&parent_name).cloned() {
                let node_addrs = self
                    .dns
                    .resolve(&node.host, DnsPurpose::ProxyServer)
                    .await?;
                Ok(plan(
                    target,
                    UdpEgress::ChainedTrojan {
                        node,
                        node_addrs,
                        hop,
                    },
                ))
            } else {
                Err(RuntimeError::Protocol("missing socks5 dialer-proxy".into()))
            }
        } else {
            Err(RuntimeError::Rejected)
        }
    }

    fn resolve_socks5_parent(&self, dialer: &str) -> Result<String, RuntimeError> {
        let live = self.live_snap.load();
        self.profile
            .resolve(dialer, &live.selections, empty_latencies(), None)
            .map(|route| route.name)
            .map_err(|e| RuntimeError::Protocol(e.to_string()))
    }

    fn resolve_socks5_chain(
        &self,
        spec: &lave_core::profile::ProfileNode,
    ) -> Result<(String, Socks5HopConfig), RuntimeError> {
        let dialer = spec
            .dialer_proxy
            .as_deref()
            .ok_or_else(|| RuntimeError::Protocol("missing dialer-proxy".into()))?;
        let username = spec
            .username
            .as_deref()
            .ok_or_else(|| RuntimeError::Protocol("missing socks5 username".into()))?;
        let password = spec
            .password
            .as_deref()
            .ok_or_else(|| RuntimeError::Protocol("missing socks5 password".into()))?;
        let parent = self.resolve_socks5_parent(dialer)?;
        Ok((
            parent,
            Socks5HopConfig {
                host: spec.server.clone(),
                port: spec.port,
                username: username.to_owned(),
                password: String::from(password),
            },
        ))
    }

    async fn direct_tcp_candidates<'a>(
        &'a self,
        target: &'a SocksTarget,
        client: Option<IpAddr>,
    ) -> Result<(Vec<IpAddr>, Option<crate::dial::AddressTail<'a>>), RuntimeError> {
        use crate::local_guard::filter_direct_addrs;
        let port = target.port;
        if let Address::Domain(domain) = &target.address
            && self.dns.ipv6_enabled()
        {
            let (ips, tail) = self
                .dns
                .dual_candidates(domain.as_str(), DnsPurpose::Direct)
                .await;
            if ips.is_empty() {
                return Err(RuntimeError::Protocol("no DNS addresses".into()));
            }
            // Filter both batches in the original task so task-local policy
            // also applies to late answers. A refused A must not mask a usable AAAA.
            let first = filter_direct_addrs(client, ips, port);
            if let Some(tail) = tail {
                let remaining = async move {
                    filter_direct_addrs(client, tail.collect().await, port).unwrap_or_default()
                };
                return match first {
                    Ok(ips) => Ok((ips, Some(Box::pin(remaining)))),
                    Err(e) => {
                        let ips = remaining.await;
                        if ips.is_empty() {
                            Err(e)
                        } else {
                            Ok((ips, None))
                        }
                    }
                };
            }
            return Ok((first?, None));
        }
        let ips = self.resolve_direct_addrs(target).await?;
        Ok((filter_direct_addrs(client, ips, port)?, None))
    }

    async fn resolve_direct_addrs(
        &self,
        target: &SocksTarget,
    ) -> Result<Vec<IpAddr>, RuntimeError> {
        match &target.address {
            Address::Ipv4(v4) => Ok(vec![IpAddr::V4(*v4)]),
            Address::Ipv6(v6) => Ok(vec![IpAddr::V6(*v6)]),
            Address::Domain(d) => {
                // WP4 zero-RTT reuse: if encrypted domestic DoT already classified this CN domain
                // during DNS/connect phase, reuse its validated CN IPv4s directly (avoids a second
                // uncached plaintext DNS round-trip on 1st-visit `cold-cn` flows!).
                if self.tide_geoip_accel()
                    && !self.dns.ipv6_enabled()
                    && let Some(rec) = self.geo_classifier.get_fresh(d.as_str())
                    && rec.class == DomainGeoClass::Cn
                    && !rec.ipv4s.is_empty()
                {
                    return Ok(rec.ipv4s.into_iter().map(IpAddr::V4).collect());
                }
                self.dns.resolve(d.as_str(), DnsPurpose::Direct).await
            }
        }
    }

    /// Updates traffic counters for established / received / failed flow milestones.
    pub fn observe_traffic(&self, domain: Option<&str>, stage: TrafficStage) {
        let mut c = self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match stage {
            TrafficStage::Failed => c.failed += 1,
            TrafficStage::Established => {
                c.established += 1;
                if let Some(d) = domain {
                    if d == "www.google.com" {
                        c.google_opened += 1;
                    } else if d == "www.apple.com" {
                        c.apple_opened += 1;
                    } else if d == "captive.apple.com" {
                        c.safari_opened += 1;
                    }
                }
            }
            TrafficStage::Received => {
                c.received += 1;
                if let Some(d) = domain {
                    if d == "www.google.com" {
                        c.google_received += 1;
                    } else if d == "www.apple.com" {
                        c.apple_received += 1;
                    } else if d == "captive.apple.com" {
                        c.safari_received += 1;
                    } else if d == "httpbingo.org" {
                        c.echo_received += 1;
                    }
                }
            }
        }
    }

    fn record_route_outcome(
        &self,
        network: NetworkKind,
        kind: RouteKind,
        metric_host: &str,
        exit_name: &str,
    ) {
        let mut c = self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match network {
            NetworkKind::Tcp => c.tcp += 1,
            NetworkKind::Udp => c.udp += 1,
        }
        match kind {
            RouteKind::Direct => c.direct += 1,
            RouteKind::Forward => c.forwarded += 1,
            RouteKind::Reject => c.rejected += 1,
        }
        if metric_host == "www.apple.com" {
            c.apple_test += 1;
            c.last_test_exit = Some(exit_name.to_owned());
        } else if metric_host == "www.google.com" {
            c.google_exit = Some(exit_name.to_owned());
        } else if metric_host == "httpbingo.org" {
            c.last_echo_exit = Some(exit_name.to_owned());
        } else if metric_host == "captive.apple.com" {
            c.external_test += 1;
            c.last_safari_exit = Some(exit_name.to_owned());
        }
    }

    pub fn observe_business(&self, group_name: &str, member: &str, success: bool) {
        let Some(group) = self.profile.groups.get(group_name) else {
            return;
        };
        let now = Instant::now();
        let mut state = self
            .group_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = state
            .selections
            .get(group_name)
            .or_else(|| group.proxies.first())
            .map(String::as_str);
        if current != Some(member) {
            return;
        }
        if !state.measured.contains(group_name) {
            state.measured.insert(group_name.to_owned());
        }
        if success {
            if !state.healthy.contains(group_name) {
                state.healthy.insert(group_name.to_owned());
            }
            state.consecutive_failures.remove(group_name);
            if let Some(ex) = state.excluded.get_mut(group_name) {
                ex.remove(member);
            }
            return;
        }
        let fails = state
            .consecutive_failures
            .entry(group_name.to_owned())
            .or_insert(0);
        *fails += 1;
        if *fails < 2 {
            return;
        }
        state.healthy.remove(group_name);
        if state
            .last_switch
            .get(group_name)
            .is_some_and(|&t| t + SWITCH_COOLDOWN > now)
        {
            return;
        }
        state
            .excluded
            .entry(group_name.to_owned())
            .or_default()
            .insert(member.to_owned(), now + FAILURE_EXCLUSION);

        let eligible: Vec<&String> = group
            .proxies
            .iter()
            .filter(|p| {
                self.profile
                    .nodes
                    .get(*p)
                    .is_some_and(|n| matches!(n.kind.as_str(), "anytls" | "trojan" | "ss"))
            })
            .collect();
        let Some(idx) = eligible.iter().position(|p| p.as_str() == member) else {
            return;
        };
        for offset in 1..eligible.len() {
            let next = eligible[(idx + offset) % eligible.len()];
            let is_excluded = state
                .excluded
                .get(group_name)
                .and_then(|m| m.get(next))
                .is_some_and(|&until| until > now);
            if !is_excluded {
                state.selections.insert(group_name.to_owned(), next.clone());
                state.last_switch.insert(group_name.to_owned(), now);
                state.consecutive_failures.insert(group_name.to_owned(), 0);
                self.publish_selections(&state);
                break;
            }
        }
    }

    fn pick_failover_candidate(&self, group_name: &str, failed_member: &str) -> Option<String> {
        let group = self.profile.groups.get(group_name)?;
        let now = Instant::now();
        let mut state = self
            .group_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let all_others: Vec<String> = group
            .proxies
            .iter()
            .filter(|p| p.as_str() != failed_member && self.has_primary_node(p))
            .cloned()
            .collect();
        if all_others.is_empty() {
            return None;
        }
        let mut eligible: Vec<&String> = all_others
            .iter()
            .filter(|p| {
                state
                    .excluded
                    .get(group_name)
                    .and_then(|m| m.get(*p))
                    .is_none_or(|&until| until <= now)
            })
            .collect();
        // Anti-deadlock: if every backup node was temporarily excluded during a brief wake/radio
        // glitch, clear the exclusion table so recovery succeeds immediately instead of waiting 60s.
        if eligible.is_empty() {
            if let Some(ex) = state.excluded.get_mut(group_name) {
                ex.clear();
            }
            eligible = all_others.iter().collect();
        }
        // Prefer the lowest measured latency candidate if available; otherwise the next member.
        if let Some(samples) = state.samples.get(group_name)
            && let Some(fastest) = eligible
                .iter()
                .filter_map(|p| samples.get(*p).map(|s| (*p, s.ms)))
                .min_by(|a, b| a.1.total_cmp(&b.1))
                .map(|(p, _)| p.clone())
        {
            return Some(fastest);
        }
        eligible.first().map(|p| (*p).clone())
    }

    fn promote_failover_selection(&self, group_name: &str, failed: &str, replacement: &str) {
        let now = Instant::now();
        let mut state = self
            .group_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .excluded
            .entry(group_name.to_owned())
            .or_default()
            .insert(failed.to_owned(), now + FAILURE_EXCLUSION);
        state
            .selections
            .insert(group_name.to_owned(), replacement.to_owned());
        state.last_switch.insert(group_name.to_owned(), now);
        state.consecutive_failures.insert(group_name.to_owned(), 0);
        state.healthy.insert(group_name.to_owned());
        self.publish_selections(&state);
    }

    /// Concurrently pre-resolves all unique proxy server hostnames in one deduplicated batch
    /// so shared proxy domains are resolved once (~15-40ms total) instead of queueing behind probes.
    async fn pre_resolve_proxy_hosts(&self, names: &[String]) -> HashMap<String, Vec<IpAddr>> {
        let mut unique_hosts: HashSet<String> = HashSet::new();
        let mut resolved: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for name in names {
            if let Some(host) = self.primary_node_host(name) {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    resolved.insert(host.to_owned(), vec![ip]);
                } else {
                    unique_hosts.insert(host.to_owned());
                }
            }
        }
        if unique_hosts.is_empty() {
            return resolved;
        }
        let sem = Arc::new(Semaphore::new(16));
        let mut tasks = tokio::task::JoinSet::new();
        for host in unique_hosts {
            let dns = Arc::clone(&self.dns);
            let permit_sem = Arc::clone(&sem);
            tasks.spawn(async move {
                let Ok(_permit) = permit_sem.acquire_owned().await else {
                    return (host, None);
                };
                let addrs = timeout(
                    PROBE_DNS_TIMEOUT,
                    dns.resolve(&host, DnsPurpose::ProxyServer),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .filter(|v| !v.is_empty());
                (host, addrs)
            });
        }
        while let Some(joined) = tasks.join_next().await {
            if let Ok((host, Some(addrs))) = joined {
                resolved.insert(host, addrs);
            }
        }
        resolved
    }

    fn commit_probe_samples(&self, results: &[NodeProbeResult]) {
        let now = Instant::now();
        let mut state = self
            .group_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for group in self.profile.groups.values() {
            let g_samples = state.samples.entry(group.name.clone()).or_default();
            for item in results {
                if group.proxies.iter().any(|p| p == &item.name) {
                    if let Some(ms) = item.latency_ms {
                        g_samples.insert(
                            item.name.clone(),
                            HealthSample {
                                ms: f64::from(ms),
                                at: now,
                            },
                        );
                    } else {
                        g_samples.remove(&item.name);
                    }
                }
            }
        }
        self.smart_probe_hints.store(None);
    }

    /// Launches a non-blocking, high-concurrency, cooperatively-cancellable streaming all-node
    /// latency sweep on the Tokio runtime and returns its `job_id` in `< 0.1 ms`.
    /// Call [`TunnelRouter::poll_probe_state`] every ~120ms to stream live node tiles!
    #[allow(clippy::too_many_lines)]
    pub fn start_probe_all_nodes(
        self: &Arc<Self>,
        url: &str,
        timeout_dur: Duration,
        max_concurrency: usize,
        unified_delay: bool,
    ) -> u64 {
        let names: Vec<String> = self
            .profile
            .node_order
            .iter()
            .filter(|n| self.has_primary_node(n))
            .cloned()
            .collect();
        let job_id = self.next_probe_job_id.fetch_add(1, Ordering::AcqRel);
        let cancel = Arc::new(AtomicBool::new(false));
        let total = names.len();

        {
            let mut slot = self
                .active_probe
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(prev) = slot.as_ref() {
                prev.cancel.store(true, Ordering::Release);
            }
            *slot = Some(ActiveProbeJob {
                job_id,
                started_at: Instant::now(),
                total,
                completed: 0,
                done: total == 0,
                results: vec![None; total],
                cancel: Arc::clone(&cancel),
            });
        }
        if total == 0 {
            return job_id;
        }

        let router = Arc::clone(self);
        let url_arc: Arc<str> = Arc::from(url);
        let concurrency = max_concurrency.clamp(1, 64);

        tokio::spawn(async move {
            let host_map = Arc::new(router.pre_resolve_proxy_hosts(&names).await);
            if cancel.load(Ordering::Acquire) || router.stopped.load(Ordering::Acquire) {
                // Mark the job finished so a polling UI stops showing it as running.
                let mut slot = router
                    .active_probe
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(job) = slot.as_mut()
                    && job.job_id == job_id
                {
                    job.done = true;
                }
                return;
            }
            let sem = Arc::new(Semaphore::new(concurrency));
            let mut tasks = tokio::task::JoinSet::new();

            for (idx, name) in names.into_iter().enumerate() {
                let Some(host) = router.primary_node_host(&name).map(str::to_owned) else {
                    continue;
                };
                let addrs = host_map.get(&host).cloned();
                let dns = Arc::clone(&router.dns);

                let permit_sem = Arc::clone(&sem);
                let probe_url = Arc::clone(&url_arc);
                let job_cancel = Arc::clone(&cancel);
                let job_router = Arc::clone(&router);

                tasks.spawn(async move {
                    if job_cancel.load(Ordering::Acquire)
                        || job_router.stopped.load(Ordering::Acquire)
                    {
                        return;
                    }
                    let Ok(_permit) = permit_sem.acquire_owned().await else {
                        return;
                    };
                    if job_cancel.load(Ordering::Acquire)
                        || job_router.stopped.load(Ordering::Acquire)
                    {
                        return;
                    }
                    let resolved_addrs = match addrs {
                        Some(v) => Some(v),
                        None => timeout(
                            PROBE_DNS_TIMEOUT,
                            dns.resolve(&host, DnsPurpose::ProxyServer),
                        )
                        .await
                        .ok()
                        .and_then(Result::ok),
                    };
                    #[allow(clippy::cast_sign_loss)]
                    let latency_ms = match resolved_addrs {
                        Some(ref list) if !list.is_empty() => {
                            let raw_ms = job_router
                                .probe_node(&name, list, &probe_url, timeout_dur, unified_delay)
                                .await;
                            raw_ms
                                .filter(|ms| ms.is_finite() && *ms >= 0.0)
                                .map(|ms| ms.round().clamp(1.0, 60_000.0) as u32)
                        }
                        _ => None,
                    };
                    if job_cancel.load(Ordering::Acquire) {
                        return;
                    }
                    let item = NodeProbeResult {
                        name,
                        latency_ms,
                        ok: latency_ms.is_some(),
                    };
                    let mut slot = job_router
                        .active_probe
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(job) = slot.as_mut()
                        && job.job_id == job_id
                        && idx < job.results.len()
                    {
                        if job.results[idx].is_none() {
                            job.completed += 1;
                        }
                        job.results[idx] = Some(item);
                    }
                });
            }

            while tasks.join_next().await.is_some() {
                if cancel.load(Ordering::Acquire) || router.stopped.load(Ordering::Acquire) {
                    tasks.abort_all();
                    break;
                }
            }

            let finished_results = {
                let mut slot = router
                    .active_probe
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(job) = slot.as_mut()
                    && job.job_id == job_id
                {
                    job.done = true;
                    Some(job.results.iter().flatten().cloned().collect::<Vec<_>>())
                } else {
                    None
                }
            };
            if let Some(results) = finished_results {
                router.commit_probe_samples(&results);
            }
        });

        job_id
    }

    /// Non-blocking snapshot of the active or completed streaming node probe job (`< 0.1 ms`).
    pub fn poll_probe_state(&self, job_id: u64) -> Option<ProbeProgressSnapshot> {
        let slot = self
            .active_probe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let job = slot.as_ref()?;
        if job_id != 0 && job.job_id != job_id {
            return None;
        }
        let elapsed_ms = u64::try_from(job.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        Some(ProbeProgressSnapshot {
            job_id: job.job_id,
            total: job.total,
            completed: job.completed,
            done: job.done,
            elapsed_ms,
            results: job.results.iter().flatten().cloned().collect(),
        })
    }

    async fn probe_node(
        &self,
        name: &str,
        addrs: &[IpAddr],
        url: &str,
        timeout: Duration,
        unified: bool,
    ) -> Option<f64> {
        if let Some(node) = self.node_configs.get(name) {
            return probe_anytls_node_fast(
                node,
                addrs,
                url,
                timeout,
                unified,
                Some(&self.anytls_pool),
            )
            .await
            .ok();
        }
        let transport = self
            .ss_configs
            .get(name)
            .map(ProbeTransport::Shadowsocks)
            .or_else(|| self.trojan_configs.get(name).map(ProbeTransport::Trojan))?;
        measure_proxy_health(transport, addrs, url, timeout, unified)
            .await
            .ok()
    }

    /// Concurrently measures real end-to-end TLS + `AnyTLS` v2 + HTTP(S) 204 latency for every
    /// `AnyTLS` node in the active profile using high concurrency, DNS pre-resolution, and
    /// unified 1-RTT delay timing. Also feeds fresh samples back into `group_state`.
    pub async fn probe_all_nodes(
        self: &Arc<Self>,
        url: &str,
        timeout_dur: Duration,
        max_concurrency: usize,
    ) -> Vec<NodeProbeResult> {
        let names: Vec<String> = self
            .profile
            .node_order
            .iter()
            .filter(|n| self.has_primary_node(n))
            .cloned()
            .collect();
        if names.is_empty() {
            return Vec::new();
        }
        let host_map = Arc::new(self.pre_resolve_proxy_hosts(&names).await);
        let sem = Arc::new(Semaphore::new(max_concurrency.clamp(1, 64)));
        let url_arc: Arc<str> = Arc::from(url);
        let mut tasks = tokio::task::JoinSet::new();

        for (idx, name) in names.into_iter().enumerate() {
            let Some(host) = self.primary_node_host(&name).map(str::to_owned) else {
                continue;
            };
            let addrs = host_map.get(&host).cloned();
            let dns = Arc::clone(&self.dns);
            let probe_router = Arc::clone(self);
            let permit_sem = Arc::clone(&sem);
            let probe_url = Arc::clone(&url_arc);
            tasks.spawn(async move {
                let Ok(_permit) = permit_sem.acquire_owned().await else {
                    return (
                        idx,
                        NodeProbeResult {
                            name,
                            latency_ms: None,
                            ok: false,
                        },
                    );
                };
                let resolved_addrs = match addrs {
                    Some(v) => Some(v),
                    None => timeout(
                        PROBE_DNS_TIMEOUT,
                        dns.resolve(&host, DnsPurpose::ProxyServer),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok),
                };
                #[allow(clippy::cast_sign_loss)]
                let latency_ms = match resolved_addrs {
                    Some(ref list) if !list.is_empty() => {
                        let raw_ms = probe_router
                            .probe_node(&name, list, &probe_url, timeout_dur, true)
                            .await;
                        raw_ms
                            .filter(|ms| ms.is_finite() && *ms >= 0.0)
                            .map(|ms| ms.round().clamp(1.0, 60_000.0) as u32)
                    }
                    _ => None,
                };
                (
                    idx,
                    NodeProbeResult {
                        name,
                        latency_ms,
                        ok: latency_ms.is_some(),
                    },
                )
            });
        }

        let mut indexed = Vec::new();
        while let Some(joined) = tasks.join_next().await {
            if let Ok(pair) = joined {
                indexed.push(pair);
            }
        }
        indexed.sort_by_key(|(idx, _)| *idx);
        let results: Vec<NodeProbeResult> = indexed.into_iter().map(|(_, r)| r).collect();
        self.commit_probe_samples(&results);
        results
    }

    /// Demand-triggered single-worker `url-test` health sampler (matching `DemandGroupHealth.swift`).
    #[allow(clippy::too_many_lines)]
    fn trigger_demand_probe(self: &Arc<Self>, group_name: &str, current_member: &str) {
        if self.live_snap.load().forced.is_some() || self.stopped.load(Ordering::Acquire) {
            return;
        }
        let Some(group) = self.profile.groups.get(group_name) else {
            return;
        };
        let Some(ref url) = group.url else {
            return;
        };

        let maybe_job = {
            let mut state = self
                .group_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = Instant::now();
            // This runs for every connection routed to a url-test group and nearly always
            // stops here, so decide that before copying the member names.
            if state
                .due
                .get(group_name)
                .is_some_and(|&due| due > now || state.global_due > now || state.probe_running)
            {
                return;
            }
            let members: Vec<String> = group
                .proxies
                .iter()
                .filter(|p| self.has_primary_node(p))
                .cloned()
                .collect();
            if members.is_empty() {
                return;
            }
            if !state.due.contains_key(group_name) {
                state
                    .due
                    .insert(group_name.to_owned(), now + PROBE_GLOBAL_SPACING);
                let pos = members
                    .iter()
                    .position(|m| m == current_member)
                    .unwrap_or(0);
                state.cursor.insert(group_name.to_owned(), pos);
                return;
            }
            state.global_due = now + PROBE_GLOBAL_SPACING;
            if let Some(ref check) = self.memory_check
                && !check()
            {
                state.probe_low_memory_skips += 1;
                return;
            }
            let idx = *state.cursor.get(group_name).unwrap_or(&0) % members.len();
            let member = members[idx].clone();
            state
                .cursor
                .insert(group_name.to_owned(), (idx + 1) % members.len());
            let interval_secs = group.interval.unwrap_or(300).max(30).cast_unsigned();
            let spacing = Duration::from_secs((interval_secs / (members.len() as u64)).max(30));
            state.due.insert(group_name.to_owned(), now + spacing);
            state.probe_starts += 1;
            state.probe_running = true;
            Some((group.clone(), member, url.clone(), members.len()))
        };

        if let Some((group_def, member, url_str, member_count)) = maybe_job {
            struct ProbeRunningGuard(Arc<TunnelRouter>);
            impl Drop for ProbeRunningGuard {
                fn drop(&mut self) {
                    let mut st = self
                        .0
                        .group_state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    st.probe_running = false;
                }
            }
            let router = Arc::clone(self);
            tokio::spawn(async move {
                let _guard = ProbeRunningGuard(Arc::clone(&router));
                let sample = if let Some(node) = router.node_configs.get(&member) {
                    match router
                        .dns
                        .resolve(&node.host, DnsPurpose::ProxyServer)
                        .await
                    {
                        Ok(addrs) => {
                            measure_anytls_https_health(node, &addrs, &url_str, PROBE_TIMEOUT)
                                .await
                                .ok()
                                .filter(|&ms| ms.is_finite() && (0.0..=5000.0).contains(&ms))
                        }
                        Err(_) => None,
                    }
                } else if let Some(node) = router.ss_configs.get(&member) {
                    match router
                        .dns
                        .resolve(&node.host, DnsPurpose::ProxyServer)
                        .await
                    {
                        Ok(addrs) => measure_proxy_health(
                            ProbeTransport::Shadowsocks(node),
                            &addrs,
                            &url_str,
                            PROBE_TIMEOUT,
                            true,
                        )
                        .await
                        .ok()
                        .filter(|ms| (0.0..=5000.0).contains(ms)),
                        Err(_) => None,
                    }
                } else if let Some(node) = router.trojan_configs.get(&member) {
                    match router
                        .dns
                        .resolve(&node.host, DnsPurpose::ProxyServer)
                        .await
                    {
                        Ok(addrs) => {
                            measure_trojan_https_health(node, &addrs, &url_str, PROBE_TIMEOUT, true)
                                .await
                                .ok()
                                .filter(|&ms| ms.is_finite() && (0.0..=5000.0).contains(&ms))
                        }
                        Err(_) => None,
                    }
                } else {
                    None
                };
                router.finish_probe(&group_def, &member, member_count, sample);
            });
        }
    }

    fn finish_probe(
        &self,
        group: &ProfileGroup,
        member: &str,
        member_count: usize,
        sample: Option<f64>,
    ) {
        let now = Instant::now();
        let interval_secs = group.interval.unwrap_or(300).max(30).cast_unsigned();
        let freshness = Duration::from_secs((interval_secs * 2).max(60 * member_count as u64));

        let mut state = self
            .group_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.probe_running = false;
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        let gname = &group.name;
        state.measured.insert(gname.clone());
        let samples = state.samples.entry(gname.clone()).or_default();
        samples.retain(|_, v| v.at + freshness >= now);
        if let Some(ms) = sample {
            samples.insert(member.to_owned(), HealthSample { ms, at: now });
        } else {
            samples.remove(member);
        }

        self.smart_probe_hints.store(None);
        let current = state
            .selections
            .get(gname)
            .or_else(|| group.proxies.first())
            .cloned();
        let Some(current) = current else {
            return;
        };
        let Some(incumbent) = state
            .samples
            .get(gname)
            .and_then(|s| s.get(&current))
            .copied()
        else {
            return;
        };
        state.healthy.insert(gname.clone());
        if state
            .last_switch
            .get(gname)
            .is_some_and(|&t| t + SWITCH_COOLDOWN > now)
        {
            return;
        }
        let best = state.samples.get(gname).and_then(|samples| {
            samples
                .iter()
                .filter(|(m, _)| {
                    state
                        .excluded
                        .get(gname)
                        .and_then(|ex| ex.get(*m))
                        .is_none_or(|&until| until <= now)
                })
                .min_by(|a, b| a.1.ms.total_cmp(&b.1.ms))
                .map(|(m, s)| (m.clone(), s.ms))
        });
        if let Some((best_member, best_ms)) = best
            && incumbent.ms - best_ms > group.tolerance.unwrap_or(0.0)
        {
            state.selections.insert(gname.clone(), best_member);
            state.last_switch.insert(gname.clone(), now);
            state.consecutive_failures.insert(gname.clone(), 0);
            self.publish_selections(&state);
        }
    }

    /// Returns a point-in-time [`TunnelCounters`] snapshot matching Swift JSON schema.
    /// `W013` diagnostics for `geo(...)` / `asn(...)` predicates in `engine` whose table this
    /// router has not loaded (for the rule editor's check, before anything is applied).
    pub fn missing_geo_tables(&self, engine: &WrlEngine) -> Vec<lave_core::wrl::WrlDiagnostic> {
        let snap = self.live_snap.load();
        let ext = snap.external_resources.as_deref();
        engine.missing_tables(
            |code| has_country_table(&self.profile, ext, code),
            ext.is_some_and(CompiledExternalResources::has_asn_table),
        )
    }

    pub fn counters_snapshot(&self) -> TunnelCounters {
        let mut out = self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let state = self
            .group_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        out.healthy_groups = state.healthy.len();
        out.tested_groups = state.measured.len();
        out.health_probe_starts = Some(state.probe_starts);
        out.health_probe_low_memory_skips = Some(state.probe_low_memory_skips);
        let pool = self.anytls_pool.snapshot();
        let (t_hits, t_misses, t_prewarmed) = self.trojan_pool.counters();
        let (c_hits, c_misses, c_prewarmed) = self.chained_socks5_pool.counters();
        let (s_hits, s_misses, s_prewarmed) = self.ss_preconnect.counters();
        out.pool_hits = pool
            .hits
            .saturating_add(t_hits)
            .saturating_add(c_hits)
            .saturating_add(s_hits);
        out.pool_misses = pool
            .misses
            .saturating_add(t_misses)
            .saturating_add(c_misses)
            .saturating_add(s_misses);
        out.pool_recycled = pool.recycled;
        out.pool_prewarmed = pool
            .prewarmed
            .saturating_add(t_prewarmed)
            .saturating_add(c_prewarmed)
            .saturating_add(s_prewarmed);
        out.config_warnings = self.live_snap.load().warnings.to_vec();
        out
    }

    fn resolve_global_proxy_exit(
        &self,
        selections: &HashMap<String, String>,
    ) -> Option<(String, Vec<String>)> {
        let empty_lat = empty_latencies();
        for group_name in &self.profile.group_order {
            if let Ok(route) = self
                .profile
                .resolve(group_name, selections, empty_lat, None)
                && route.name != "DIRECT"
                && !route.name.starts_with("REJECT")
            {
                return Some((route.name, route.groups));
            }
        }
        self.profile
            .node_order
            .iter()
            .find(|n| self.has_primary_node(n))
            .map(|n| (n.clone(), Vec::new()))
    }

    /// Current routing mode (`"rules"`, `"proxy"`, `"direct"`, or `"node"`).
    pub fn current_mode(&self) -> &'static str {
        self.live_snap.load().mode.as_str()
    }

    /// Currently pinned `AnyTLS` node when mode is `"node"`.
    pub fn current_forced_node(&self) -> Option<String> {
        self.live_snap.load().forced.clone()
    }

    /// Current strategy group selections snapshot.
    pub fn current_choices(&self) -> HashMap<String, String> {
        self.live_snap.load().selections.clone()
    }

    /// Whether QUIC refusal on proxied UDP/443 is enabled.
    pub fn prefer_reliable_google(&self) -> bool {
        self.live_snap.load().prefer_reliable_google
    }

    /// Returns up to the 60 most recent passive TTFB samples (oldest → newest) for latency strips.
    pub fn ttfb_samples_snapshot(&self) -> Vec<u64> {
        self.ttfb_samples
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .copied()
            .collect()
    }

    /// All groups share the same immutable view. Compute it at most once
    /// after a sweep or a demand probe, with invalidation under the same lock.
    fn current_probe_hints(&self) -> Arc<HashMap<String, f64>> {
        if let Some(hints) = self.smart_probe_hints.load_full() {
            return hints;
        }
        let state = self
            .group_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(hints) = self.smart_probe_hints.load_full() {
            return hints;
        }
        let hints = Arc::new(
            Self::rounded_latencies(&state)
                .into_iter()
                .filter(|(_, ms)| *ms > 0 && *ms < 99_999)
                .map(|(k, ms)| (k, f64::from(ms)))
                .collect(),
        );
        self.smart_probe_hints.store(Some(Arc::clone(&hints)));
        hints
    }

    /// Returns the best measured latency (ms) per node across health groups.
    pub fn node_latencies_snapshot(&self) -> HashMap<String, u32> {
        let state = self
            .group_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::rounded_latencies(&state)
    }

    fn rounded_latencies(state: &GroupHealthState) -> HashMap<String, u32> {
        let mut out = HashMap::new();
        for group_samples in state.samples.values() {
            for (node, sample) in group_samples {
                if sample.ms.is_finite() && sample.ms >= 0.0 {
                    #[allow(clippy::cast_sign_loss)]
                    let ms = sample.ms.round() as u32;
                    out.entry(node.clone())
                        .and_modify(|prev: &mut u32| *prev = (*prev).min(ms))
                        .or_insert(ms);
                }
            }
        }
        out
    }

    /// Synchronously explains how the live multi-layer engine (Mode → User WRL → Modules →
    /// External Rule-Sets → `CompiledRoutingProfile`) routes a given `(host, port, network)`.
    #[allow(clippy::too_many_lines)]
    pub fn explain_route(
        &self,
        host: &str,
        port: u16,
        network: NetworkKind,
        resolved_ip: Option<IpAddr>,
    ) -> RouteExplanation {
        let started = Instant::now();
        let live = self.live_snap.load();
        let selections = &live.selections;
        let empty_lat = empty_latencies();

        let classify_decision = |exit: &str| -> &'static str {
            if exit == "DIRECT" {
                "direct"
            } else if exit.starts_with("REJECT") {
                "reject"
            } else {
                "proxy"
            }
        };
        let elapsed_ns =
            |t: Instant| -> u64 { u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX) };
        let dns_label = |m: lave_core::wrl::WrlDnsMode, h: &str| -> &'static str {
            match m {
                lave_core::wrl::WrlDnsMode::Fake => "fake",
                lave_core::wrl::WrlDnsMode::Direct => "direct",
                lave_core::wrl::WrlDnsMode::Proxy => "proxy",
                lave_core::wrl::WrlDnsMode::Real => "real",
                lave_core::wrl::WrlDnsMode::Default => {
                    if self.should_fake_ip(h, 1) {
                        "fake"
                    } else {
                        "real"
                    }
                }
            }
        };

        if live.mode == RouteMode::Direct {
            return RouteExplanation {
                host: host.to_owned(),
                port,
                network: network.as_str(),
                decision: "direct",
                action: "DIRECT".to_owned(),
                exit: "DIRECT".to_owned(),
                group_chain: Vec::new(),
                rule_source: "direct_mode",
                rule_line: None,
                rule_text: Some("全局直连模式".to_owned()),
                dns_mode: "real",
                fast_path: "mode-override",
                elapsed_ns: elapsed_ns(started),
                needs_resolution: false,
                note: Some("当前处于全局直连模式，所有规则暂不参与判定".to_owned()),
            };
        }
        if let Some(ref forced) = live.forced {
            return RouteExplanation {
                host: host.to_owned(),
                port,
                network: network.as_str(),
                decision: "proxy",
                action: forced.clone(),
                exit: forced.clone(),
                group_chain: Vec::new(),
                rule_source: "forced",
                rule_line: None,
                rule_text: Some(format!("指定节点 · {forced}")),
                dns_mode: dns_label(lave_core::wrl::WrlDnsMode::Default, host),
                fast_path: "mode-override",
                elapsed_ns: elapsed_ns(started),
                needs_resolution: false,
                note: Some("当前已锁定指定出口节点".to_owned()),
            };
        }
        if live.mode == RouteMode::GlobalProxy {
            let (exit, chain) = self
                .resolve_global_proxy_exit(selections)
                .unwrap_or_else(|| ("DIRECT".to_owned(), Vec::new()));
            return RouteExplanation {
                host: host.to_owned(),
                port,
                network: network.as_str(),
                decision: classify_decision(&exit),
                action: chain.first().cloned().unwrap_or_else(|| exit.clone()),
                exit,
                group_chain: chain,
                rule_source: "global_proxy",
                rule_line: None,
                rule_text: Some("全局代理模式".to_owned()),
                dns_mode: dns_label(lave_core::wrl::WrlDnsMode::Default, host),
                fast_path: "mode-override",
                elapsed_ns: elapsed_ns(started),
                needs_resolution: false,
                note: Some("当前处于全局代理模式，经主策略组出口离开".to_owned()),
            };
        }

        let mut query = WrlQuery::simple(host, port, network);
        query.resolved_ip = resolved_ip.or_else(|| host.parse::<IpAddr>().ok());
        if let Some(ip) = query.resolved_ip {
            if let Some(ref ext) = live.external_resources {
                query.geo = ext.lookup_country(ip);
                query.asn = ext.lookup_asn(ip);
            }
            if query.geo.is_none() && self.profile.lookup_cn_geoip(ip) == Some(true) {
                query.geo = Some("CN");
            }
        }

        let resources = live.external_resources.as_deref();
        let tables = WrlTables {
            has_country: &|code| has_country_table(&self.profile, resources, code),
            has_asn: resources.is_some_and(CompiledExternalResources::has_asn_table),
        };
        let resolve_action = |action: &WrlAction| -> (String, String, Vec<String>) {
            match action {
                WrlAction::Direct => ("direct".to_owned(), "DIRECT".to_owned(), Vec::new()),
                WrlAction::Reject => ("reject".to_owned(), "REJECT".to_owned(), Vec::new()),
                WrlAction::RejectDrop => (
                    "reject(drop)".to_owned(),
                    "REJECT-DROP".to_owned(),
                    Vec::new(),
                ),
                WrlAction::RejectQuic => {
                    ("reject(quic)".to_owned(), "REJECT".to_owned(), Vec::new())
                }
                WrlAction::Proxy(target) => {
                    if let Ok(r) = self.profile.resolve(target, selections, empty_lat, None) {
                        (target.clone(), r.name, r.groups)
                    } else if let Some(first) = self.profile.group_order.first()
                        && let Ok(r) = self.profile.resolve(first, selections, empty_lat, None)
                    {
                        (target.clone(), r.name, r.groups)
                    } else {
                        (target.clone(), target.clone(), Vec::new())
                    }
                }
            }
        };

        let pending_dns_explanation =
            |rule_source: &'static str, rule_line: Option<usize>, note: &str| RouteExplanation {
                host: host.to_owned(),
                port,
                network: network.as_str(),
                decision: "proxy",
                action: "PENDING-DNS".to_owned(),
                exit: "需要解析 IP".to_owned(),
                group_chain: Vec::new(),
                rule_source,
                rule_line,
                rule_text: None,
                dns_mode: dns_label(lave_core::wrl::WrlDnsMode::Default, host),
                fast_path: "needs-dns",
                elapsed_ns: elapsed_ns(started),
                needs_resolution: true,
                note: Some(note.to_owned()),
            };

        // 1. User WRL overlay (single explain() pass with rich rule text & fast-path trace)
        if let Some(ref wrl) = live.wrl_overlay {
            let exp = wrl.explain_with_tables(&query, tables);
            match exp.outcome {
                WrlDecisionOutcome::Matched(m) => {
                    let (act, exit, chain) = resolve_action(&m.action);
                    return RouteExplanation {
                        host: host.to_owned(),
                        port,
                        network: network.as_str(),
                        decision: classify_decision(&exit),
                        action: act,
                        exit,
                        group_chain: chain,
                        rule_source: "wrl",
                        rule_line: Some(m.line),
                        rule_text: Some(m.rule_text.to_string()),
                        dns_mode: dns_label(m.modifiers.dns, host),
                        fast_path: exp.fast_path,
                        elapsed_ns: elapsed_ns(started),
                        needs_resolution: false,
                        note: None,
                    };
                }
                WrlDecisionOutcome::ResolutionRequired { line, .. } => {
                    return pending_dns_explanation(
                        "wrl",
                        Some(line),
                        "WRL 规则包含需解析 IP 的条件，请在真实流量或附带解析 IP 时判定",
                    );
                }
                WrlDecisionOutcome::NoMatch => {}
            }
        }

        // 2. Enabled optimization modules
        for module in &live.module_overlays {
            let exp = module.explain_with_tables(&query, tables);
            match exp.outcome {
                WrlDecisionOutcome::Matched(m) => {
                    let (act, exit, chain) = resolve_action(&m.action);
                    return RouteExplanation {
                        host: host.to_owned(),
                        port,
                        network: network.as_str(),
                        decision: classify_decision(&exit),
                        action: act,
                        exit,
                        group_chain: chain,
                        rule_source: "module",
                        rule_line: Some(m.line),
                        rule_text: Some(m.rule_text.to_string()),
                        dns_mode: dns_label(m.modifiers.dns, host),
                        fast_path: exp.fast_path,
                        elapsed_ns: elapsed_ns(started),
                        needs_resolution: false,
                        note: None,
                    };
                }
                WrlDecisionOutcome::ResolutionRequired { line, .. } => {
                    return pending_dns_explanation(
                        "module",
                        Some(line),
                        "模块规则包含需解析 IP 的条件，请在真实流量或附带解析 IP 时判定",
                    );
                }
                WrlDecisionOutcome::NoMatch => {}
            }
        }

        // 3. External rule-sets
        if let Some(ref ext) = live.external_resources {
            match ext.decide(
                query.host,
                query.sni,
                query.port,
                query.network,
                query.resolved_ip,
                false,
            ) {
                ExternalDecisionOutcome::Matched(m) => {
                    let (act, exit, chain) = resolve_action(&m.action);
                    return RouteExplanation {
                        host: host.to_owned(),
                        port,
                        network: network.as_str(),
                        decision: classify_decision(&exit),
                        action: act,
                        exit,
                        group_chain: chain,
                        rule_source: "resource",
                        rule_line: None,
                        rule_text: Some(format!("外部规则集 · {}", m.set_name)),
                        dns_mode: dns_label(m.modifiers.dns, host),
                        fast_path: "external-ruleset",
                        elapsed_ns: elapsed_ns(started),
                        needs_resolution: false,
                        note: None,
                    };
                }
                ExternalDecisionOutcome::ResolutionRequired => {
                    return pending_dns_explanation(
                        "resource",
                        None,
                        "外部规则集包含需解析 IP 的条件，请在真实流量或附带解析 IP 时判定",
                    );
                }
                ExternalDecisionOutcome::NoMatch => {}
            }
        }

        // 4. Compiled routing profile (`routing.json`)
        let (asn, country) = query
            .resolved_ip
            .and_then(|ip| {
                live.external_resources
                    .as_ref()
                    .map(|e| (e.lookup_asn(ip), e.lookup_country(ip)))
            })
            .unwrap_or_default();
        let (route_res, needed_dns) = match self.decide_with_literal(
            host,
            query.resolved_ip,
            asn,
            country,
            port,
            network,
            selections,
            empty_lat,
        ) {
            Err(ProfileError::ResolutionRequired) => (
                self.profile
                    .decide_unresolved(host, port, network, selections, empty_lat),
                true,
            ),
            other => (other, false),
        };

        match route_res {
            Ok(route) => {
                let exit = route.name;
                let action = route
                    .groups
                    .first()
                    .cloned()
                    .unwrap_or_else(|| exit.clone());
                let rule_line = route.rule_index.map(|i| i + 1);
                let rule_text = route
                    .rule_index
                    .and_then(|i| self.profile.rule_label(i))
                    .map(str::to_owned)
                    .or_else(|| rule_line.map(|n| format!("配置规则第 {n} 条")));
                RouteExplanation {
                    host: host.to_owned(),
                    port,
                    network: network.as_str(),
                    decision: classify_decision(&exit),
                    action,
                    exit,
                    group_chain: route.groups,
                    rule_source: "profile",
                    rule_line,
                    rule_text,
                    dns_mode: dns_label(lave_core::wrl::WrlDnsMode::Default, host),
                    fast_path: "profile-index",
                    elapsed_ns: elapsed_ns(started),
                    needs_resolution: needed_dns,
                    note: needed_dns.then(|| {
                        "配置中包含需解析 IP 的规则；未指定 IP 时已跳过它们并按剩余规则回落"
                            .to_owned()
                    }),
                }
            }
            Err(e) => RouteExplanation {
                host: host.to_owned(),
                port,
                network: network.as_str(),
                decision: "direct",
                action: "DIRECT".to_owned(),
                exit: "DIRECT".to_owned(),
                group_chain: Vec::new(),
                rule_source: "profile",
                rule_line: None,
                rule_text: None,
                dns_mode: "real",
                fast_path: "error",
                elapsed_ns: elapsed_ns(started),
                needs_resolution: needed_dns,
                note: Some(e.to_string()),
            },
        }
    }
}

struct FlowRuleTag {
    source: &'static str,
    line: Option<usize>,
    name: Option<Arc<str>>,
    group: Option<Arc<str>>,
}

struct RouteDecisionInfo {
    exit_name: String,
    url_test_group: Option<String>,
    routing_host: String,
    rule_source: &'static str,
    rule_line: Option<usize>,
    rule_name: Option<Arc<str>>,
    rule_group: Option<Arc<str>>,
    sticky: bool,
    egress_tos: u8,
    geoip_dns_wait_us: u64,
}

#[derive(Debug, Clone, Copy)]
enum RouteKind {
    Direct,
    Forward,
    Reject,
}

/// Whether a proxy node may carry UDP datagrams.
///
/// - Explicit `udp: true` always enables UDP.
/// - Shadowsocks AEAD (`type == "ss"`) uses stateless AEAD datagrams on the same `server:port`
///   (independent of TCP `simple-obfs`). Many Clash/Mihomo subscriptions omit `udp:` — which
///   Clash/Mihomo importers materialize as `udp: false` — even when the server relays UDP.
///   Because Lave never falls through to `DIRECT` on UDP failure, attempting SS UDP is always
///   leak-safe.
/// - Native UDP-capable protocols (`anytls`, `trojan`) default to enabled when `udp` is omitted
///   (`None`) while still respecting explicit `udp: false`.
/// - Chained `socks5` exits require explicit `udp: true` so TCP-only residential exits are not
///   probed with failing `UDP ASSOCIATE` handshakes.
fn node_allows_udp(spec: &lave_core::profile::ProfileNode) -> bool {
    if spec.udp == Some(true) {
        return true;
    }
    match spec.kind.as_str() {
        "ss" => true,
        "anytls" | "trojan" => spec.udp != Some(false),
        _ => false,
    }
}

fn metric_host_fallback(target: &SocksTarget) -> String {
    target.address.to_string()
}

/// Standalone concurrent end-to-end latency prober for all `AnyTLS` nodes in a profile
/// (used by the host app before the VPN tunnel is started).
pub async fn probe_profile_nodes(
    profile: Arc<CompiledRoutingProfile>,
    url: &str,
    timeout_dur: Duration,
    max_concurrency: usize,
) -> Result<Vec<NodeProbeResult>, RuntimeError> {
    let router = Arc::new(TunnelRouter::new(profile, TunnelRouterOptions::default())?);
    Ok(router
        .probe_all_nodes(url, timeout_dur, max_concurrency)
        .await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn memo_keeps_same_name_sni_separate_across_rule_updates() {
        let profile = CompiledRoutingProfile::from_json_bytes(
            br#"{
            "version":1, "sourceSHA256":"memo", "nodes":[], "groups":[],
            "rules":[{"target":"DIRECT","atoms":[]}], "geo":{}, "providers":{}
        }"#,
        )
        .unwrap();
        let options = |on_sni: &str, fallback: &str| TunnelRouterOptions {
            mode: "rules".into(),
            wrl_rules: Some(format!(
                "version 1\nrule sni(memo.example) -> {on_sni}\nrule default -> {fallback}"
            )),
            ..TunnelRouterOptions::default()
        };
        let router =
            Arc::new(TunnelRouter::new(Arc::new(profile), options("reject", "direct")).unwrap());
        let host = "memo.example";
        let target = SocksTarget::from_host_port(host, 443).unwrap();
        for (sni_action, fallback) in [("REJECT", "DIRECT"), ("DIRECT", "REJECT")] {
            let before = router.decision_memo.stats();
            for _ in 0..2 {
                for (sni, expected) in [
                    (None, fallback),
                    (Some(host), sni_action),
                    (Some("different.example"), fallback),
                ] {
                    let d = router
                        .route_decision(&target, sni, NetworkKind::Tcp)
                        .await
                        .unwrap();
                    assert_eq!(d.exit_name, expected);
                    assert_eq!(d.rule_source, "wrl");
                }
            }
            let after = router.decision_memo.stats();
            assert_eq!(after.hits - before.hits, 2);
            assert_eq!(after.misses - before.misses, 2);
            router
                .update_live_config(options("direct", "reject"))
                .unwrap();
        }
    }

    #[test]
    fn smart_hints_refresh_on_sweeps_and_demand_probes() {
        let profile = CompiledRoutingProfile::from_json_bytes(br#"{
            "version":1, "sourceSHA256":"smart",
            "nodes":[{"name":"one","type":"trojan","server":"127.0.0.1","port":443,"password":"local","sni":"loop.test"}],
            "groups":[{"name":"mixed","type":"url-test","proxies":["DIRECT","one"]},
                      {"name":"only","type":"url-test","proxies":["one"]}],
            "rules":[{"target":"mixed","atoms":[]}], "geo":{}, "providers":{}
        }"#).unwrap();
        let router = TunnelRouter::new(Arc::new(profile), TunnelRouterOptions::default()).unwrap();
        assert_eq!(router.smart_mixed_members["mixed"].as_ref(), ["one"]);
        assert!(!router.smart_mixed_members.contains_key("only"));
        assert!(router.current_probe_hints().is_empty());
        router.commit_probe_samples(&[NodeProbeResult {
            name: "one".into(),
            latency_ms: Some(43),
            ok: true,
        }]);
        let first = router.current_probe_hints();
        assert_eq!(first.get("one"), Some(&43.0));
        assert!(Arc::ptr_eq(&first, &router.current_probe_hints()));
        let group = &router.profile.groups["only"];
        router.finish_probe(group, "one", 1, Some(8.2));
        assert_eq!(router.current_probe_hints().get("one"), Some(&8.0));
        router.finish_probe(group, "one", 1, None);
        assert_eq!(router.current_probe_hints().get("one"), Some(&43.0));
        router.commit_probe_samples(&[NodeProbeResult {
            name: "one".into(),
            latency_ms: None,
            ok: false,
        }]);
        assert!(router.current_probe_hints().is_empty());
    }

    #[test]
    fn concurrent_prewarm_reservations_do_not_duplicate_a_deficit() {
        let counts = PrewarmCounts::default();
        let barrier = std::sync::Barrier::new(8);
        let granted = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let slots = PrewarmInflightGuard::reserve(&counts, "node", |pending| {
                        4_usize.saturating_sub(pending)
                    });
                    granted.fetch_add(slots.len(), Ordering::Relaxed);
                    barrier.wait();
                    drop(slots);
                });
            }
        });
        assert_eq!(granted.load(Ordering::Relaxed), 4);
        assert!(counts.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn reset_cancels_prewarm_tls_wait_and_releases_reservations() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let spec = serde_json::json!({
            "version":1,"sourceSHA256":"test",
            "nodes":[{"name":"loop","type":"anytls","server":"127.0.0.1",
            "port":listener.local_addr().unwrap().port(), "password":"test",
            "sni":"loop.test","alpn":["h2"],"fingerprint":"ab".repeat(32)}],
            "groups":[],"rules":[{"target":"loop","atoms":[]}],"providers":{},"geo":{},"settings":{}
        });
        let profile = CompiledRoutingProfile::from_json_bytes(spec.to_string().as_bytes()).unwrap();
        let router = Arc::new(
            TunnelRouter::new(
                Arc::new(profile),
                TunnelRouterOptions {
                    mode: "rule".into(),
                    tide_geoip_accel: false,
                    tide_warm_pool: true,
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );
        for sleep in [true, false] {
            router.replenish_warm_pool_wp3("loop", 1, false, false);
            let (mut peer, _) = timeout(Duration::from_secs(2), listener.accept())
                .await
                .unwrap()
                .unwrap();
            // Leave the TLS negotiation outstanding while cancelling the batch.
            assert_eq!(peer.read_u8().await.unwrap(), 22);
            assert_eq!(router.prewarm_inflight.lock().unwrap()["loop"], 1);
            if sleep {
                router.on_sleep_or_memory_relief();
            } else {
                router.on_network_change();
            }
            timeout(Duration::from_secs(2), async {
                while !router.prewarm_inflight.lock().unwrap().is_empty() {
                    tokio::task::yield_now().await;
                }
                let _ = peer.read_to_end(&mut Vec::new()).await;
            })
            .await
            .unwrap();
            assert_eq!(router.anytls_pool.total_len(), 0);
        }
    }

    #[tokio::test]
    async fn sni_self_heal_loop_guard_silent_drop_and_recent_flows() {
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
                    "settings": {}
                }"#,
            )
            .unwrap(),
        );
        let wrl = r"
            version 1
            rule suffix(ads.invalid) -> reject(drop)
            rule suffix(healed.example) -> reject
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

        // 1. Routing-loop guard rejects dialing tunnel virtual DNS IP
        let self_loop = SocksTarget {
            address: Address::Ipv4(TUNNEL_DNS_V4),
            port: 443,
        };
        assert!(matches!(
            router.dial_tcp_with_early(&self_loop, None, &[]).await,
            Err(RuntimeError::Rejected)
        ));

        // 2. Unmapped stale Fake-IP with no SNI fails fast instead of hanging 10s
        let stale_fake = SocksTarget {
            address: Address::Ipv4(Ipv4Addr::new(198, 19, 99, 10)),
            port: 443,
        };
        assert!(matches!(
            router.dial_tcp_with_early(&stale_fake, None, &[]).await,
            Err(RuntimeError::Rejected)
        ));

        // 3. Same unmapped Fake-IP WITH sniffed SNI self-heals Fake-IP table and routes via WRL!
        let sni = lave_core::domain::Domain::parse("api.healed.example").unwrap();
        assert!(matches!(
            router
                .dial_tcp_with_early(&stale_fake, Some(&sni), &[])
                .await,
            Err(RuntimeError::Rejected)
        ));
        assert_eq!(
            router
                .fake_ip
                .lookup(IpAddr::V4(Ipv4Addr::new(198, 19, 99, 10)))
                .as_deref(),
            Some("api.healed.example")
        );
        assert_eq!(router.counters_snapshot().sni_healed, 1);

        // 4. WRL reject(drop) returns SilentDrop (no TCP RST) and records into RecentFlowRing
        let ad_target = SocksTarget {
            address: Address::Domain(lave_core::domain::Domain::parse("t.ads.invalid").unwrap()),
            port: 443,
        };
        assert!(matches!(
            router.dial_tcp_with_early(&ad_target, None, &[]).await,
            Err(RuntimeError::SilentDrop)
        ));
        let flows = router.recent_flows_snapshot();
        assert!(flows.len() >= 2);
        assert_eq!(flows[0].host, "t.ads.invalid");
        assert_eq!(flows[0].action, "REJECT-DROP");
        assert_eq!(flows[0].rule_source, "wrl");
    }

    #[tokio::test]
    async fn live_config_hot_reload_rollback_and_failover_selection() {
        let profile = Arc::new(
            CompiledRoutingProfile::from_json_bytes(
                br#"{
                    "version": 1,
                    "sourceSHA256": "0000",
                    "nodes": [
                        {
                            "name": "hk-1",
                            "type": "anytls",
                            "server": "127.0.0.1",
                            "port": 443,
                            "password": "p",
                            "sni": "hk1.example",
                            "alpn": ["h2"],
                            "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        },
                        {
                            "name": "jp-1",
                            "type": "anytls",
                            "server": "127.0.0.1",
                            "port": 443,
                            "password": "p",
                            "sni": "jp1.example",
                            "alpn": ["h2"],
                            "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        }
                    ],
                    "groups": [
                        { "name": "Auto", "type": "url-test", "proxies": ["hk-1", "jp-1"] },
                        { "name": "Proxy", "type": "select", "proxies": ["Auto", "hk-1", "jp-1"] }
                    ],
                    "rules": [{ "target": "Proxy", "atoms": [] }],
                    "providers": {},
                    "geo": {},
                    "settings": {}
                }"#,
            )
            .unwrap(),
        );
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

        // Initial state: rules mode -> Auto -> hk-1, QUIC refusal enabled.
        assert_eq!(router.active_primary_anytls_node().as_deref(), Some("hk-1"));
        assert!(router.prefers_reliable_https("www.youtube.com"));
        assert_eq!(
            router.pick_failover_candidate("Auto", "hk-1").as_deref(),
            Some("jp-1")
        );

        // Hot-switch to forced node `jp-1` + disable QUIC refusal + add WRL overlay.
        router
            .update_live_config(TunnelRouterOptions {
                mode: "node".into(),
                forced_node: Some("jp-1".into()),
                choices: HashMap::from([("Proxy".into(), "jp-1".into())]),
                prefer_reliable_google: false,
                wrl_rules: Some(
                    "version 1\nrule suffix(quic-block.example) && udp:443 -> reject(quic)\n"
                        .into(),
                ),
                external_resources_json: None,
                has_probe_memory_headroom: None,
                ..TunnelRouterOptions::default()
            })
            .unwrap();
        assert_eq!(router.active_primary_anytls_node().as_deref(), Some("jp-1"));
        assert!(!router.prefers_reliable_https("www.youtube.com"));
        assert!(router.prefers_reliable_https("v.quic-block.example"));

        // Invalid WRL must fail cleanly WITHOUT mutating the active live config!
        assert!(
            router
                .update_live_config(TunnelRouterOptions {
                    mode: "rules".into(),
                    prefer_reliable_google: true,
                    wrl_rules: Some("version 1\nrule invalid syntax ??? ->\n".into()),
                    ..TunnelRouterOptions::default()
                })
                .is_err()
        );
        assert_eq!(router.active_primary_anytls_node().as_deref(), Some("jp-1"));
        assert!(!router.prefers_reliable_https("www.youtube.com"));
        assert!(router.prefers_reliable_https("v.quic-block.example"));
    }

    #[test]
    fn hedge_budget_tracks_p80_enforces_5pct_cap_and_respects_sticky() {
        let mut h = HedgeBudgetState::default();
        for ms in [100, 110, 120, 140, 200] {
            h.record_dial("hk-1", ms);
        }
        assert_eq!(h.p80_ms("hk-1"), Some(140));
        // 140 * 1.4 = 196ms (> 150ms floor)
        assert_eq!(
            h.prepare_delay("hk-1", false),
            Some(Duration::from_millis(196))
        );
        // Sticky AI rules never receive speculative hedge delay.
        assert_eq!(h.prepare_delay("hk-1", true), None);
        // Initial 1.0 token allows 1 hedge, second consecutive stall is rate-limited.
        assert!(h.consume_on_stall());
        assert!(!h.consume_on_stall());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn external_resources_priority_geo_asn_and_streaming_probe() {
        let profile = Arc::new(
            CompiledRoutingProfile::from_json_bytes(
                br#"{
                  "version": 1,
                  "sourceSHA256": "ext-test",
                  "nodes": [
                    {
                      "name": "hk-1",
                      "type": "anytls",
                      "server": "127.0.0.1",
                      "port": 1,
                      "password": "pw",
                      "sni": "hk1.example",
                      "alpn": ["h2"],
                      "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    },
                    {
                      "name": "jp-1",
                      "type": "anytls",
                      "server": "127.0.0.1",
                      "port": 1,
                      "password": "pw",
                      "sni": "jp1.example",
                      "alpn": ["h2"],
                      "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    }
                  ],
                  "groups": [
                    { "name": "Proxy", "type": "select", "proxies": ["hk-1", "jp-1"] }
                  ],
                  "rules": [
                    { "target": "Proxy", "atoms": [] }
                  ],
                  "providers": {},
                  "geo": {},
                  "settings": {}
                }"#,
            )
            .unwrap(),
        );
        let bundle = r#"{
            "ruleSets": [
                {
                    "id": "ads",
                    "name": "Ads",
                    "action": "reject(drop)",
                    "content": "DOMAIN-SUFFIX,appsflyersdk.com\nDOMAIN-SUFFIX,doubleclick.net\n"
                },
                {
                    "id": "apple",
                    "name": "Apple",
                    "action": "direct",
                    "content": "DOMAIN-SUFFIX,ess.apple.com\n"
                }
            ],
            "geoCountries": { "CN": ["223.5.5.0/24"] },
            "geoAsns": { "13335": ["1.1.1.0/24"] },
            "extraWrl": "version 1\nrule geo(CN) -> direct\nrule asn(13335) -> jp-1\n"
        }"#;
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    wrl_rules: Some(
                        "version 1\nrule domain(override.appsflyersdk.com) -> direct\n".into(),
                    ),
                    external_resources_json: Some(bundle.into()),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );

        // 1. User WRL overrides external rule-set (wrl > module > resource > profile)
        let d_wrl = router
            .route_decision(
                &SocksTarget {
                    address: Address::Domain(
                        lave_core::domain::Domain::parse("override.appsflyersdk.com").unwrap(),
                    ),
                    port: 443,
                },
                None,
                NetworkKind::Tcp,
            )
            .await
            .unwrap();
        assert_eq!(d_wrl.exit_name, "DIRECT");
        assert_eq!(d_wrl.rule_source, "wrl");

        // 2. External rule-set blocks appsflyersdk.com with REJECT-DROP
        let d_ext = router
            .route_decision(
                &SocksTarget {
                    address: Address::Domain(
                        lave_core::domain::Domain::parse("roovza.inapps.appsflyersdk.com").unwrap(),
                    ),
                    port: 443,
                },
                None,
                NetworkKind::Tcp,
            )
            .await
            .unwrap();
        assert_eq!(d_ext.exit_name, "REJECT-DROP");
        assert_eq!(d_ext.rule_source, "resource");

        // 3. External module WRL evaluates external GeoIP (CN) & ASN (13335)
        let d_geo = router
            .route_decision(
                &SocksTarget {
                    address: Address::Ipv4(Ipv4Addr::new(223, 5, 5, 5)),
                    port: 443,
                },
                None,
                NetworkKind::Tcp,
            )
            .await
            .unwrap();
        assert_eq!(d_geo.exit_name, "DIRECT");
        assert_eq!(d_geo.rule_source, "module");

        let d_asn = router
            .route_decision(
                &SocksTarget {
                    address: Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
                    port: 443,
                },
                None,
                NetworkKind::Tcp,
            )
            .await
            .unwrap();
        assert_eq!(d_asn.exit_name, "jp-1");
        assert_eq!(d_asn.rule_source, "module");

        // 4. Non-blocking streaming probe completes quickly on refused loopback ports
        let job_id = router.start_probe_all_nodes(
            "http://www.gstatic.com/generate_204",
            Duration::from_millis(500),
            16,
            true,
        );
        let mut final_snap = None;
        for _ in 0..40 {
            let snap = router.poll_probe_state(job_id).expect("job exists");
            if snap.done {
                final_snap = Some(snap);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let snap = final_snap.expect("streaming probe should finish promptly");
        assert_eq!(snap.total, 2);
        assert_eq!(snap.completed, 2);
        assert_eq!(snap.results.len(), 2);
        assert!(snap.results.iter().all(|r| !r.ok && r.latency_ms.is_none()));
    }

    fn overlay_test_profile(rules: &str) -> Arc<CompiledRoutingProfile> {
        let json = format!(
            r#"{{
              "version": 1,
              "sourceSHA256": "overlay-test",
              "nodes": [{{
                "name": "hk-1", "type": "anytls", "server": "127.0.0.1", "port": 1,
                "password": "pw", "sni": "hk1.example", "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
              }}],
              "groups": [{{ "name": "Main", "type": "select", "proxies": ["hk-1"] }}],
              "rules": {rules},
              "providers": {{}},
              "geo": {{}},
              "settings": {{}}
            }}"#
        );
        Arc::new(CompiledRoutingProfile::from_json_bytes(json.as_bytes()).unwrap())
    }

    fn domain_target(name: &str, port: u16) -> SocksTarget {
        SocksTarget {
            address: Address::Domain(lave_core::domain::Domain::parse(name).unwrap()),
            port,
        }
    }

    #[tokio::test]
    async fn overlay_layers_agree_and_problems_surface_as_warnings() {
        let bundle = r#"{
            "ruleSets": [
                { "id": "s", "name": "Streaming", "action": "Netflix", "content": "DOMAIN-SUFFIX,nflx.example\n" },
                { "id": "e", "name": "Empty", "action": "direct", "content": "PROCESS-NAME,curl\n" }
            ],
            "extraWrl": "version 1\n# module: Quic\nrule suffix(video.example) -> reject(quic)\n# module: Broken\nrule suffix( -> direct\n# module: Asn\nrule asn(13335) -> direct\n"
        }"#;
        let router = TunnelRouter::new(
            overlay_test_profile(r#"[{ "target": "Main", "atoms": [] }]"#),
            TunnelRouterOptions {
                mode: "rules".into(),
                wrl_rules: Some(
                    "version 1\nrule suffix(video.example) && udp -> direct\nrule suffix(typo.example) -> Mian\nrule geo(JP) -> direct\n".into(),
                ),
                external_resources_json: Some(bundle.into()),
                ..TunnelRouterOptions::default()
            },
        )
        .unwrap();

        // The user rule routes UDP for video.example first, so the module's later
        // `reject(quic)` must not refuse it, for routing and the QUIC check alike.
        assert!(!router.prefers_reliable_https("www.video.example"));

        let warnings = router.counters_snapshot().config_warnings;
        let has = |needle: &str| warnings.iter().any(|w| w.contains(needle));
        assert!(has("自定义规则第 3 行"), "{warnings:?}");
        assert!(has("模块「Broken」第 5 行"), "{warnings:?}");
        assert!(has("「Netflix」"), "{warnings:?}");
        assert!(has("「Empty」没有可用条目"), "{warnings:?}");
        // M4: geo()/asn() without a loaded table are reported instead of failing quietly.
        assert!(
            has("自定义规则第 4 行：geo(JP) has no table"),
            "{warnings:?}"
        );
        assert!(
            has("模块「Asn」第 7 行：asn(13335) has no table"),
            "{warnings:?}"
        );
    }

    #[tokio::test]
    async fn unchanged_overlays_are_reused_across_config_updates() {
        // Unique sources so parallel tests cannot share this cache entry.
        let bundle = r#"{
            "ruleSets": [
                { "id": "r", "name": "ReuseSet", "action": "Nope", "content": "DOMAIN-SUFFIX,reuse-cache.example\n" }
            ],
            "extraWrl": "version 1\n# module: M\nrule suffix(mod-reuse.example) -> Missing\n"
        }"#;
        let wrl = "version 1\nrule suffix(wrl-reuse.example) -> Mian\n";
        let opts = |choice: Option<&str>| TunnelRouterOptions {
            mode: "rules".into(),
            choices: choice
                .map(|c| HashMap::from([("Main".to_owned(), c.to_owned())]))
                .unwrap_or_default(),
            wrl_rules: Some(wrl.into()),
            external_resources_json: Some(bundle.into()),
            ..TunnelRouterOptions::default()
        };
        let router = Arc::new(
            TunnelRouter::new(
                overlay_test_profile(r#"[{ "target": "Main", "atoms": [] }]"#),
                opts(None),
            )
            .unwrap(),
        );
        let before = router.live_snap.load_full();
        router.update_live_config(opts(Some("hk-1"))).unwrap();
        let after = router.live_snap.load_full();
        assert!(Arc::ptr_eq(
            before.wrl_overlay.as_ref().unwrap(),
            after.wrl_overlay.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(
            &before.module_overlays[0],
            &after.module_overlays[0]
        ));
        assert!(Arc::ptr_eq(
            before.external_resources.as_ref().unwrap(),
            after.external_resources.as_ref().unwrap()
        ));
        // Warnings are recomputed against the profile, so they are identical, not lost.
        assert_eq!(before.warnings, after.warnings);
        assert_eq!(before.warnings.len(), 3, "{:?}", before.warnings);

        // A changed source is compiled again.
        let mut changed = opts(None);
        changed.wrl_rules = Some(format!("{wrl}rule suffix(other-reuse.example) -> direct\n"));
        router.update_live_config(changed).unwrap();
        let recompiled = router.live_snap.load_full();
        assert!(!Arc::ptr_eq(
            after.wrl_overlay.as_ref().unwrap(),
            recompiled.wrl_overlay.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(
            after.external_resources.as_ref().unwrap(),
            recompiled.external_resources.as_ref().unwrap()
        ));
    }

    fn marker_test_profile() -> Arc<CompiledRoutingProfile> {
        let node = |name: &str| {
            format!(
                r#"{{ "name": "{name}", "type": "anytls", "server": "127.0.0.1", "port": 1,
                    "password": "pw", "sni": "{name}.example", "alpn": ["h2"],
                    "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" }}"#
            )
        };
        let json = format!(
            r#"{{
              "version": 1,
              "sourceSHA256": "marker-test",
              "nodes": [{}, {}],
              "groups": [{{ "name": "Main", "type": "select", "proxies": ["hk-1", "jp-1"] }}],
              "rules": [{{ "target": "Main", "atoms": [] }}],
              "providers": {{}},
              "geo": {{}},
              "settings": {{}}
            }}"#,
            node("hk-1"),
            node("jp-1")
        );
        Arc::new(CompiledRoutingProfile::from_json_bytes(json.as_bytes()).unwrap())
    }

    /// A unique bundle per test so parallel tests never share an overlay cache entry.
    fn marker_test_bundle(tag: &str) -> String {
        format!(
            r#"
            {{
                "ruleSets": [
                    {{ "id": "s", "name": "Stream-{tag}", "action": "Main", "content": "DOMAIN-SUFFIX,stream-{tag}.example\n" }},
                    {{ "id": "d", "name": "Direct-{tag}", "action": "direct", "content": "DOMAIN,cdn-{tag}.example\n" }},
                    {{ "id": "x", "name": "Typo-{tag}", "action": "Nope", "content": "DOMAIN-SUFFIX,typo-{tag}.example\n" }}
                ],
                "geoCountries": {{ "CN": ["223.5.5.0/24"] }},
                "extraWrl": "version 1\n# module: Geo-{tag}\nrule geo(CN) @no-resolve -> direct\nrule suffix(mod-{tag}.example) -> reject\n"
            }}
            "#
        )
    }

    fn marker_test_opts(ext: &str, choice: &str) -> TunnelRouterOptions {
        TunnelRouterOptions {
            mode: "rules".into(),
            choices: HashMap::from([("Main".to_owned(), choice.to_owned())]),
            external_resources_json: Some(ext.to_owned()),
            ..TunnelRouterOptions::default()
        }
    }

    #[test]
    fn resident_resources_marker_names_the_trimmed_bundle() {
        let bundle = marker_test_bundle("format");
        let marker = resident_resources_marker(&bundle);
        assert_eq!(marker, resident_resources_marker(bundle.trim()));
        let hex = marker.strip_prefix(RESIDENT_RESOURCES_PREFIX).unwrap();
        assert_eq!(hex.len(), 64);
        assert!(
            hex.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(
            parse_resident_digest(hex),
            Some(overlay_source_digest(bundle.trim()))
        );
        assert_eq!(parse_resident_digest(&hex[..63]), None);
        assert_eq!(parse_resident_digest(&format!("{}g", &hex[..63])), None);
        assert_eq!(parse_resident_digest(&format!("+{}", &hex[..63])), None);
    }

    #[tokio::test]
    async fn resource_marker_reuses_the_bundle_a_live_router_holds() {
        let profile = marker_test_profile();
        let bundle = marker_test_bundle("hit");
        let marker = resident_resources_marker(&bundle);
        let router = Arc::new(
            TunnelRouter::new(Arc::clone(&profile), marker_test_opts(&bundle, "hk-1")).unwrap(),
        );
        let before = router.live_snap.load_full();

        // A group switch that sends only the marker keeps the very same compiled bundle.
        router
            .update_live_config(marker_test_opts(&marker, "jp-1"))
            .unwrap();
        let after = router.live_snap.load_full();
        assert!(Arc::ptr_eq(
            before.external_resources.as_ref().unwrap(),
            after.external_resources.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(
            &before.module_overlays[0],
            &after.module_overlays[0]
        ));
        assert_eq!(before.warnings, after.warnings);
        assert_eq!(
            after.selections.get("Main").map(String::as_str),
            Some("jp-1")
        );

        // A profile hot-swap builds a new router from the marker while the old one runs.
        let swapped = TunnelRouter::new(profile, marker_test_opts(&marker, "hk-1")).unwrap();
        assert!(Arc::ptr_eq(
            before.external_resources.as_ref().unwrap(),
            swapped
                .live_snap
                .load()
                .external_resources
                .as_ref()
                .unwrap()
        ));
    }

    #[tokio::test]
    async fn resource_marker_without_resident_bundle_is_rejected_cleanly() {
        let profile = marker_test_profile();
        let bundle = marker_test_bundle("miss");
        let marker = resident_resources_marker(&bundle);

        // Fresh handle: nothing has compiled this bundle yet.
        assert!(matches!(
            TunnelRouter::new(Arc::clone(&profile), marker_test_opts(&marker, "hk-1")),
            Err(RuntimeError::ResourcesNotResident)
        ));

        let other = marker_test_bundle("miss-other");
        let router = Arc::new(
            TunnelRouter::new(Arc::clone(&profile), marker_test_opts(&other, "hk-1")).unwrap(),
        );
        let live = router.live_snap.load_full();
        let epoch = router.config_epoch();
        // Mismatch (a different bundle is resident) and malformed markers are refused, and
        // the live config stays exactly as it was.
        for bad in [
            marker.clone(),
            format!("{RESIDENT_RESOURCES_PREFIX}xyz"),
            RESIDENT_RESOURCES_PREFIX.to_owned(),
        ] {
            assert!(matches!(
                router.update_live_config(marker_test_opts(&bad, "jp-1")),
                Err(RuntimeError::ResourcesNotResident)
            ));
        }
        assert!(Arc::ptr_eq(&live, &router.live_snap.load_full()));
        assert_eq!(router.config_epoch(), epoch);

        // The full payload still works, after which the marker is accepted.
        router
            .update_live_config(marker_test_opts(&bundle, "jp-1"))
            .unwrap();
        router
            .update_live_config(marker_test_opts(&marker, "hk-1"))
            .unwrap();

        // Once no router holds the bundle any more (restart), the marker misses again.
        drop(router);
        assert!(matches!(
            TunnelRouter::new(profile, marker_test_opts(&marker, "hk-1")),
            Err(RuntimeError::ResourcesNotResident)
        ));
    }

    #[tokio::test]
    async fn marker_update_routes_exactly_like_a_full_update() {
        let profile = marker_test_profile();
        let bundle = marker_test_bundle("same");
        let marker = resident_resources_marker(&bundle);
        let via_full = Arc::new(
            TunnelRouter::new(Arc::clone(&profile), marker_test_opts(&bundle, "hk-1")).unwrap(),
        );
        let via_marker = Arc::new(
            TunnelRouter::new(Arc::clone(&profile), marker_test_opts(&bundle, "hk-1")).unwrap(),
        );
        via_full
            .update_live_config(marker_test_opts(&bundle, "jp-1"))
            .unwrap();
        via_marker
            .update_live_config(marker_test_opts(&marker, "jp-1"))
            .unwrap();

        let cases: [(&str, u16, NetworkKind, Option<IpAddr>); 7] = [
            ("www.stream-same.example", 443, NetworkKind::Tcp, None),
            ("cdn-same.example", 443, NetworkKind::Tcp, None),
            ("a.typo-same.example", 443, NetworkKind::Tcp, None),
            ("x.mod-same.example", 443, NetworkKind::Udp, None),
            (
                "cn.example",
                443,
                NetworkKind::Tcp,
                Some("223.5.5.5".parse().unwrap()),
            ),
            ("elsewhere.example", 80, NetworkKind::Tcp, None),
            ("223.5.5.5", 53, NetworkKind::Udp, None),
        ];
        let view =
            |r: &TunnelRouter, (host, port, net, ip): (&str, u16, NetworkKind, Option<IpAddr>)| {
                let e = r.explain_route(host, port, net, ip);
                (
                    e.decision,
                    e.action,
                    e.exit,
                    e.group_chain,
                    e.rule_source,
                    e.rule_line,
                    e.rule_text,
                    e.dns_mode,
                    e.needs_resolution,
                )
            };
        for case in cases {
            assert_eq!(view(&via_full, case), view(&via_marker, case), "{case:?}");
        }
        // The cases exercise every layer the bundle feeds.
        assert_eq!(view(&via_marker, cases[0]).2, "jp-1");
        assert_eq!(view(&via_marker, cases[1]).2, "DIRECT");
        assert_eq!(view(&via_marker, cases[4]).2, "DIRECT");
        assert_eq!(
            via_full.counters_snapshot().config_warnings,
            via_marker.counters_snapshot().config_warnings
        );
    }

    #[tokio::test]
    async fn failed_routing_lookup_falls_through_instead_of_failing_the_flow() {
        let router = Arc::new(
            TunnelRouter::new(
                overlay_test_profile(
                    r#"[
                        { "target": "DIRECT", "atoms": [{ "kind": "IP-CIDR", "value": "10.0.0.0/8", "noResolve": false }] },
                        { "target": "Main", "atoms": [] }
                    ]"#,
                ),
                TunnelRouterOptions {
                    mode: "rules".into(),
                    wrl_rules: Some(
                        "version 1\nrule ip(192.168.0.0/16) -> direct\nrule suffix(after-dns.invalid) -> Main\n".into(),
                    ),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );
        // `.invalid` never resolves. The user layer's later suffix rule still matches.
        let d = router
            .route_decision(
                &domain_target("x.after-dns.invalid", 443),
                None,
                NetworkKind::Tcp,
            )
            .await
            .unwrap();
        assert_eq!((d.exit_name.as_str(), d.rule_source), ("hk-1", "wrl"));
        // Nothing in the overlays matches: the profile's MATCH decides.
        let d = router
            .route_decision(
                &domain_target("nothing.invalid", 443),
                None,
                NetworkKind::Tcp,
            )
            .await
            .unwrap();
        assert_eq!((d.exit_name.as_str(), d.rule_source), ("hk-1", "profile"));
    }

    #[tokio::test]
    async fn sniffed_name_routes_but_a_real_ip_is_still_dialled() {
        let router = Arc::new(
            TunnelRouter::new(
                overlay_test_profile(r#"[{ "target": "Main", "atoms": [] }]"#),
                TunnelRouterOptions {
                    mode: "rules".into(),
                    wrl_rules: Some(
                        "version 1\nrule suffix(pinned.example) && ip(203.0.113.0/24) -> direct\n"
                            .into(),
                    ),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );
        let raw = SocksTarget {
            address: Address::Ipv4(std::net::Ipv4Addr::new(203, 0, 113, 7)),
            port: 443,
        };
        let sniffed = lave_core::domain::Domain::parse("www.pinned.example").unwrap();
        let (target, healed) = router
            .resolve_target_with_self_heal(&raw, Some(&sniffed))
            .unwrap();
        assert_eq!(
            target.address, raw.address,
            "dial the address the app chose"
        );
        assert!(!healed);
        // The rule needs both the name (from SNI) and the address, with no DNS lookup.
        let d = router
            .route_decision(&target, Some(sniffed.as_str()), NetworkKind::Tcp)
            .await
            .unwrap();
        assert_eq!((d.exit_name.as_str(), d.rule_source), ("DIRECT", "wrl"));
        assert_eq!(d.routing_host, "www.pinned.example");
    }

    #[test]
    fn observe_flow_bytes_accumulates_volume() {
        let profile = CompiledRoutingProfile::from_json_bytes(
            br#"{
                "version": 1,
                "sourceSHA256": "test-bytes",
                "nodes": [],
                "groups": [{"name": "Proxy", "type": "select", "proxies": ["DIRECT"]}],
                "rules": [{"target": "DIRECT", "atoms": []}],
                "providers": {},
                "geo": {},
                "settings": {"mode": "rule"}
            }"#,
        )
        .unwrap();
        let router = TunnelRouter::new(Arc::new(profile), TunnelRouterOptions::default()).unwrap();
        assert_eq!(router.observed_flow_bytes(), 0);
        router.observe_flow_bytes(Some("example.com"), 12_345);
        router.observe_flow_bytes(None, 655);
        assert_eq!(router.observed_flow_bytes(), 13_000);
    }

    #[tokio::test]
    async fn late_aaaa_is_filtered_in_the_original_flow() {
        use lave_core::dns::DnsRequest;
        use tokio::net::UdpSocket;
        let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("udp://{}", resolver.local_addr().unwrap());
        let settings = serde_json::from_value(serde_json::json!({
            "dns": {"enable":true, "ipv6":true, "nameserver":[uri], "default-nameserver":[uri]}
        }))
        .unwrap();
        let mut router =
            TunnelRouter::new(marker_test_profile(), TunnelRouterOptions::default()).unwrap();
        router.dns = Arc::new(RuntimeDns::from_settings(Some(&settings)).unwrap());
        let target = SocksTarget {
            address: Address::Domain(lave_core::domain::Domain::parse("late.example").unwrap()),
            port: 443,
        };
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let mut pending = None;
            for _ in 0..2 {
                let (n, peer) = resolver.recv_from(&mut buf).await.unwrap();
                let req = DnsRequest::parse_wire(&buf[..n]).unwrap();
                match req.qtype {
                    1 => {
                        let response = req.build_response(&[(&[192, 0, 2, 7], 60)], 0);
                        resolver.send_to(&response, peer).await.unwrap();
                    }
                    28 => pending = Some((req, peer)),
                    _ => panic!("unexpected DNS question"),
                }
            }
            release_rx.await.unwrap();
            let (req, peer) = pending.unwrap();
            let allowed = "2001:db8::7"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets();
            let blocked = std::net::Ipv6Addr::LOCALHOST.octets();
            let response = req.build_response(&[(&blocked, 60), (&allowed, 60)], 0);
            resolver.send_to(&response, peer).await.unwrap();
        });
        crate::local_guard::refusing_direct(|ip| ip.is_loopback(), async {
            let (first, pending) = router.direct_tcp_candidates(&target, None).await.unwrap();
            assert_eq!(first, ["192.0.2.7".parse::<IpAddr>().unwrap()]);
            release_tx.send(()).unwrap();
            let tail = pending.unwrap().await;
            assert_eq!(tail, ["2001:db8::7".parse::<IpAddr>().unwrap()]);
        })
        .await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn route_explanation_and_dns_agree_with_profile_cn_fallback() {
        let source =
            "version 1\nrule geo(CN) -> direct\nrule asn(64512) -> reject\nrule default -> reject";
        let engine = WrlEngine::compile(source).unwrap();
        for with_cn in [false, true] {
            let mut spec = serde_json::json!({
                "version":1, "sourceSHA256":"cn-table", "nodes":[], "groups":[],
                "providers":{}, "settings":{}, "geo":{},
                "rules":[{"target":"DIRECT","atoms":[]}]
            });
            if with_cn {
                spec["geo"] = serde_json::json!({"GEOIP:CN":["223.5.5.0/24"]});
                spec["rules"] = serde_json::json!([
                    {"target":"DIRECT","atoms":[{"kind":"GEOIP","value":"CN","noResolve":false}]},
                    {"target":"REJECT","atoms":[]}
                ]);
            }
            let profile =
                CompiledRoutingProfile::from_json_bytes(spec.to_string().as_bytes()).unwrap();
            let router = TunnelRouter::new(
                Arc::new(profile),
                TunnelRouterOptions {
                    mode: "rules".into(),
                    wrl_rules: Some(source.into()),
                    ..Default::default()
                },
            )
            .unwrap();
            let name = "a.table.example";
            assert_eq!(
                router.missing_geo_tables(&engine).len(),
                if with_cn { 1 } else { 2 }
            );
            assert_eq!(router.dns_needs_geoip(name), with_cn);
            assert_eq!(
                router
                    .explain_route(name, 443, NetworkKind::Tcp, None)
                    .needs_resolution,
                with_cn
            );
            let resolved = router.explain_route(
                name,
                443,
                NetworkKind::Tcp,
                Some("223.5.5.1".parse().unwrap()),
            );
            assert_eq!(resolved.exit, if with_cn { "DIRECT" } else { "REJECT" });
        }
    }

    #[tokio::test]
    async fn wp5_static_fake_ip_partition_and_hot_reload_zone_migration() {
        let profile = CompiledRoutingProfile::from_json_bytes(
            br#"{
                "version": 1,
                "sourceSHA256": "test-wp5-zone",
                "nodes": [{
                    "name": "HK-1",
                    "type": "anytls",
                    "server": "198.51.100.1",
                    "port": 443,
                    "sni": "hk.example.com",
                    "password": "secret",
                    "alpn": ["h2"],
                    "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "udp": true
                }],
                "groups": [{"name": "Proxy", "type": "select", "proxies": ["HK-1", "DIRECT"]}],
                "rules": [{"target": "Proxy", "atoms": []}],
                "providers": {},
                "geo": {},
                "settings": {"mode": "rule"}
            }"#,
        )
        .unwrap();

        let wrl_v1 = "\
            version 1\n\
            rule suffix(youtube.com) -> Proxy\n\
            rule suffix(direct-site.example) -> direct\n\
            rule geo(CN) -> direct\n";
        let router = Arc::new(
            TunnelRouter::new(
                Arc::new(profile),
                TunnelRouterOptions {
                    mode: "rules".to_owned(),
                    prefer_reliable_google: true,
                    tide_quic_reject: true,
                    wrl_rules: Some(wrl_v1.to_owned()),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );

        // 1. Explicit Proxy domain allocates in RejectQuic /17 half (`198.19.128.0/17`)
        let yt_ip_v1 = router.allocate_fake_ip("www.youtube.com");
        assert!(FakeIpPool::is_reject_quic_fake_ip(IpAddr::V4(yt_ip_v1)));

        // 2. Domain needing GEOIP resolution (`NeedsAddress`) stays in Normal /17 half (`198.19.0.0/17`)
        //    so domestic CN `.com` domains never get falsely QUIC-rejected!
        let cn_unknown_ip = router.allocate_fake_ip("www.zhihu.com");
        assert_eq!(
            FakeIpPool::zone_of(IpAddr::V4(cn_unknown_ip)),
            Some(FakeIpZone::Normal)
        );
        // Explicit DIRECT rule also stays out of RejectQuic
        assert_eq!(
            router.fake_ip_zone_for_domain("www.direct-site.example"),
            FakeIpZone::Normal
        );

        // 3. Hot-reload rules: disable prefer_reliable_google and add explicit `reject(quic)` only
        //    for `quic-only.example`. `www.youtube.com` must migrate RejectQuic -> Normal while
        //    its old IP remains resolvable in associations & FakeIpPool!
        let wrl_v2 = "\
            version 1\n\
            rule suffix(quic-only.example) && udp:443 -> reject(quic)\n\
            rule suffix(youtube.com) -> Proxy\n";
        router
            .update_live_config(TunnelRouterOptions {
                mode: "rules".to_owned(),
                prefer_reliable_google: false,
                tide_quic_reject: true,
                wrl_rules: Some(wrl_v2.to_owned()),
                ..TunnelRouterOptions::default()
            })
            .unwrap();

        let yt_ip_v2 = router.allocate_fake_ip("www.youtube.com");
        assert_eq!(
            FakeIpPool::zone_of(IpAddr::V4(yt_ip_v2)),
            Some(FakeIpZone::Normal),
            "youtube.com should migrate into Normal half after hot-reload"
        );
        assert_ne!(yt_ip_v1, yt_ip_v2);
        // Old Fake-IP stays attributed via both FakeIpPool and associations until expiry!
        assert_eq!(
            router.fake_ip.lookup(IpAddr::V4(yt_ip_v1)).as_deref(),
            Some("www.youtube.com")
        );
        assert_eq!(
            router.associations.lookup(IpAddr::V4(yt_ip_v1)),
            DnsAssociationMatch::Unique("www.youtube.com".to_owned())
        );

        // Explicit `reject(quic)` domain allocates into RejectQuic half even when prefer_reliable_google=false
        let q_ip = router.allocate_fake_ip("media.quic-only.example");
        assert!(FakeIpPool::is_reject_quic_fake_ip(IpAddr::V4(q_ip)));

        // 4. When `tide_quic_reject` switch is OFF, everything stays in Normal half.
        router
            .update_live_config(TunnelRouterOptions {
                mode: "rules".to_owned(),
                prefer_reliable_google: true,
                tide_quic_reject: false,
                wrl_rules: Some(wrl_v1.to_owned()),
                ..TunnelRouterOptions::default()
            })
            .unwrap();
        assert_eq!(
            router.fake_ip_zone_for_domain("www.youtube.com"),
            FakeIpZone::Normal
        );
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn wp4_route_decision_uses_geo_cache_with_zero_wait_and_blocks_mixed_or_bogon_direct() {
        let profile_json = r#"{
            "version": 1,
            "sourceSHA256": "0000000000000000000000000000000000000000000000000000000000000000",
            "nodes": [{
                "name": "HK-1",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 443,
                "password": "secret",
                "sni": "example.com",
                "alpn": ["http/1.1"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            }],
            "groups": [{"name": "Proxy", "type": "select", "proxies": ["HK-1"]}],
            "providers": {},
            "geo": {"GEOIP:CN": ["114.114.0.0/16", "223.5.5.0/24"]},
            "rules": [
                {"atoms": [{"kind": "DOMAIN-SUFFIX", "value": "google.com", "noResolve": false}], "target": "Proxy"},
                {"atoms": [{"kind": "GEOIP", "value": "CN", "noResolve": false}], "target": "DIRECT"},
                {"atoms": [], "target": "Proxy"}
            ]
        }"#;
        let profile =
            Arc::new(CompiledRoutingProfile::from_json_bytes(profile_json.as_bytes()).unwrap());
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".to_owned(),
                    tide_geoip_accel: true,
                    tide_cn_real_ip: true,
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );

        assert!(!router.dns_needs_geoip("www.google.com"));
        assert!(router.dns_needs_geoip("www.zhihu.com"));
        assert!(router.dns_needs_geoip("www.instagram.com"));

        let epoch_gen = router.geo_classifier.generation();
        let cn_ip = std::net::Ipv4Addr::new(114, 114, 114, 114);
        let foreign_ip = std::net::Ipv4Addr::new(1, 1, 1, 1);

        // 1. Cached CN -> DIRECT with 0 µs wait!
        router.geo_classifier.store(
            "www.zhihu.com",
            GeoClassRecord {
                class: DomainGeoClass::Cn,
                ipv4s: vec![cn_ip],
                primary_ip: Some(IpAddr::V4(cn_ip)),
                from_encrypted_upstream: true,
                ttl_secs: 60,
                expires_at: Instant::now() + Duration::from_secs(60),
                last_used: 0,
            },
            epoch_gen,
        );
        let target_cn = SocksTarget {
            address: Address::Domain(lave_core::domain::Domain::parse("www.zhihu.com").unwrap()),
            port: 443,
        };
        let dec_cn = router
            .route_decision(&target_cn, None, NetworkKind::Tcp)
            .await
            .unwrap();
        assert_eq!(dec_cn.exit_name, "DIRECT");
        assert_eq!(dec_cn.geoip_dns_wait_us, 0);

        // 2. Cached Mixed (CN IP first + Foreign IP second) -> MUST route to Proxy (never DIRECT)!
        router.geo_classifier.store(
            "mixed.example.com",
            GeoClassRecord {
                class: DomainGeoClass::Mixed,
                ipv4s: vec![cn_ip, foreign_ip],
                primary_ip: Some(IpAddr::V4(cn_ip)),
                from_encrypted_upstream: true,
                ttl_secs: 60,
                expires_at: Instant::now() + Duration::from_secs(60),
                last_used: 0,
            },
            epoch_gen,
        );
        let target_mixed = SocksTarget {
            address: Address::Domain(
                lave_core::domain::Domain::parse("mixed.example.com").unwrap(),
            ),
            port: 443,
        };
        let dec_mixed = router
            .route_decision(&target_mixed, None, NetworkKind::Tcp)
            .await
            .unwrap();
        assert_eq!(dec_mixed.exit_name, "HK-1");
        assert_eq!(dec_mixed.geoip_dns_wait_us, 0);

        // 3. Cached poisoned/bogon Foreign -> MUST route to Proxy with 0 µs wait!
        router.geo_classifier.store(
            "www.instagram.com",
            GeoClassRecord {
                class: DomainGeoClass::Foreign,
                ipv4s: vec![std::net::Ipv4Addr::UNSPECIFIED],
                primary_ip: None,
                from_encrypted_upstream: true,
                ttl_secs: 60,
                expires_at: Instant::now() + Duration::from_secs(60),
                last_used: 0,
            },
            epoch_gen,
        );
        let target_ig = SocksTarget {
            address: Address::Domain(
                lave_core::domain::Domain::parse("www.instagram.com").unwrap(),
            ),
            port: 443,
        };
        let dec_ig = router
            .route_decision(&target_ig, None, NetworkKind::Tcp)
            .await
            .unwrap();
        assert_eq!(dec_ig.exit_name, "HK-1");
        assert_eq!(dec_ig.geoip_dns_wait_us, 0);
    }

    #[tokio::test]
    async fn wp7_smart_route_intercepts_only_url_test_never_select() {
        let json = r#"{
            "version": 1,
            "sourceSHA256": "test-wp7",
            "nodes": [
                {"name": "Node-A", "type": "anytls", "server": "127.0.0.1", "port": 29443, "password": "p", "sni": "a.example", "alpn": ["h2"], "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "udp": true},
                {"name": "Node-B", "type": "anytls", "server": "127.0.0.1", "port": 29444, "password": "p", "sni": "b.example", "alpn": ["h2"], "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "udp": true}
            ],
            "groups": [
                {"name": "Auto", "type": "url-test", "proxies": ["Node-A", "Node-B"], "url": "http://www.gstatic.com/generate_204", "interval": 300},
                {"name": "Manual", "type": "select", "proxies": ["Node-A", "Node-B"]},
                {"name": "Proxy", "type": "select", "proxies": ["Auto", "Node-A", "Node-B"]}
            ],
            "rules": [
                {"target": "Manual", "atoms": [{"kind": "DOMAIN-SUFFIX", "value": "manual.example", "noResolve": false}]},
                {"target": "Proxy", "atoms": []}
            ],
            "providers": {},
            "geo": {},
            "settings": {"mode": "rule"}
        }"#;
        let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(json.as_bytes()).unwrap());
        let mut choices = HashMap::new();
        choices.insert("Proxy".to_owned(), "Auto".to_owned());
        choices.insert("Manual".to_owned(), "Node-A".to_owned());
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".to_owned(),
                    choices,
                    tide_smart_route: true,
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );

        // Train Node-B as dramatically faster than Node-A.
        for _ in 0..8 {
            router
                .smart_route
                .observe_flow("Node-A", Some(160.0), 2_000_000, 1.5, true);
            router
                .smart_route
                .observe_flow("Node-B", Some(20.0), 2_000_000, 0.2, true);
        }

        let client = Some(IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 20)));
        // 1. url-test group ("Auto" reached via "Proxy" -> "Auto") MUST pick Node-B!
        let t_auto = SocksTarget {
            address: Address::Domain(lave_core::domain::Domain::parse("api.openai.com").unwrap()),
            port: 443,
        };
        let d_auto = router
            .route_decision_with_client(&t_auto, None, NetworkKind::Tcp, client)
            .await
            .unwrap();
        assert_eq!(d_auto.exit_name, "Node-B");

        // 2. select group ("Manual" pinned to Node-A) MUST NEVER be intercepted by WP7!
        let t_manual = SocksTarget {
            address: Address::Domain(
                lave_core::domain::Domain::parse("app.manual.example").unwrap(),
            ),
            port: 443,
        };
        let d_manual = router
            .route_decision_with_client(&t_manual, None, NetworkKind::Tcp, client)
            .await
            .unwrap();
        assert_eq!(d_manual.exit_name, "Node-A");

        // 3. Disabling tide_smart_route at runtime restores standard url-test selection cleanly.
        router.set_tide_smart_route(false);
        assert!(!router.tide_smart_route());
        let d_off = router
            .route_decision_with_client(&t_auto, None, NetworkKind::Tcp, client)
            .await
            .unwrap();
        assert_eq!(d_off.exit_name, "Node-A");
    }

    #[tokio::test]
    async fn decide_with_literal_never_lets_catch_all_match_override_explicit_direct_domain() {
        let profile_json = br#"{
            "version": 1,
            "sourceSHA256": "0000",
            "nodes": [{
                "name": "US-1",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 443,
                "password": "pw",
                "sni": "us.example",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "udp": true
            }],
            "groups": [
                { "name": "Proxy", "type": "select", "proxies": ["US-1"] }
            ],
            "rules": [
                { "target": "DIRECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "qq.com", "noResolve": false }] },
                { "target": "DIRECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "baidu.com", "noResolve": false }] },
                { "target": "REJECT", "atoms": [{ "kind": "IP-CIDR", "value": "203.0.113.5/32", "noResolve": true }] },
                { "target": "DIRECT", "atoms": [{ "kind": "GEOIP", "value": "CN", "noResolve": false }] },
                { "target": "Proxy", "atoms": [] }
            ],
            "providers": {},
            "geo": { "GEOIP:CN": ["110.242.0.0/16"] },
            "settings": {
                "dns": {
                    "enable": true,
                    "enhanced-mode": "fake-ip",
                    "nameserver": ["udp://127.0.0.1:1"],
                    "default-nameserver": ["udp://127.0.0.1:1"]
                }
            }
        }"#;
        let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(profile_json).unwrap());
        let router = Arc::new(TunnelRouter::new(profile, TunnelRouterOptions::default()).unwrap());

        // Real-IP association for www.qq.com pointing to a non-CN Tencent edge IP (43.169.33.67).
        let overseas_qq_ip = IpAddr::V4(std::net::Ipv4Addr::new(43, 169, 33, 67));
        let mut assoc = HashMap::new();
        assoc.insert(overseas_qq_ip, 60);
        assert!(router.associations.admit(&assoc, "www.qq.com"));

        let target_qq = SocksTarget {
            address: Address::Ipv4(std::net::Ipv4Addr::new(43, 169, 33, 67)),
            port: 443,
        };
        let dec_qq = router
            .route_decision(&target_qq, Some("www.qq.com"), NetworkKind::Tcp)
            .await
            .unwrap();
        assert_eq!(
            dec_qq.exit_name, "DIRECT",
            "catch-all MATCH must never override explicit DOMAIN-SUFFIX,qq.com,DIRECT"
        );

        // Explicit IP-CIDR REJECT rule must still override even if SNI claims qq.com.
        let target_rej = SocksTarget {
            address: Address::Ipv4(std::net::Ipv4Addr::new(203, 0, 113, 5)),
            port: 443,
        };
        let dec_rej = router
            .route_decision(&target_rej, Some("www.qq.com"), NetworkKind::Tcp)
            .await
            .unwrap();
        assert_eq!(
            dec_rej.exit_name, "REJECT",
            "explicit IP-CIDR REJECT must still guard against spoofed SNI"
        );

        // Verify IPv6 route-unreachable latch activates on ENETUNREACH (NOT HostUnreachable),
        // rejects stale pre-handoff epoch writes, clears on handoff, and clears on IPv6 success!
        assert!(!router.is_ipv6_unreachable_for_network());
        assert!(TunnelRouter::is_ipv6_route_unreachable_err(
            &RuntimeError::Io(std::io::Error::from(std::io::ErrorKind::NetworkUnreachable))
        ));
        assert!(
            !TunnelRouter::is_ipv6_route_unreachable_err(&RuntimeError::Io(std::io::Error::from(
                std::io::ErrorKind::HostUnreachable
            ))),
            "per-host EHOSTUNREACH must never disable whole-router IPv6"
        );
        let ep_before = router.network_epoch();
        router.mark_ipv6_unreachable_for_epoch(ep_before);
        assert!(router.is_ipv6_unreachable_for_network());
        router.clear_ipv6_unreachable_for_network();
        assert!(!router.is_ipv6_unreachable_for_network());
        router.mark_ipv6_unreachable_for_epoch(ep_before);
        assert!(router.is_ipv6_unreachable_for_network());
        router.on_network_change();
        router.flush_dns_on_network_change().await;
        assert!(
            !router.is_ipv6_unreachable_for_network(),
            "network change must clear the IPv6 unreachable latch"
        );
        // Late stale-epoch failure from before handoff MUST NOT poison the new epoch!
        router.mark_ipv6_unreachable_for_epoch(ep_before);
        assert!(
            !router.is_ipv6_unreachable_for_network(),
            "stale pre-handoff epoch must not poison new network epoch"
        );
    }

    #[tokio::test]
    async fn decide_with_literal_respects_earlier_direct_domain_over_later_ip_rule() {
        let profile_json = br#"{
            "version": 1,
            "sourceSHA256": "apple-music-precedence-test",
            "nodes": [{
                "name": "US-1",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 443,
                "password": "pw",
                "sni": "us.example",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "udp": true
            }],
            "groups": [
                { "name": "AppleProxy", "type": "select", "proxies": ["US-1"] }
            ],
            "rules": [
                { "target": "DIRECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "itunes.apple.com", "noResolve": false }] },
                { "target": "DIRECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "music.apple.com", "noResolve": false }] },
                { "target": "AppleProxy", "atoms": [{ "kind": "IP-CIDR", "value": "17.0.0.0/8", "noResolve": true }] },
                { "target": "REJECT", "atoms": [{ "kind": "IP-CIDR", "value": "203.0.113.9/32", "noResolve": true }] },
                { "target": "DIRECT", "atoms": [] }
            ],
            "providers": {},
            "geo": {},
            "settings": {
                "dns": {
                    "enable": true,
                    "enhanced-mode": "fake-ip",
                    "fake-ip-range": "198.19.0.0/16",
                    "nameserver": ["udp://127.0.0.1:1"],
                    "default-nameserver": ["udp://127.0.0.1:1"]
                }
            }
        }"#;
        let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(profile_json).unwrap());
        let router = Arc::new(TunnelRouter::new(profile, TunnelRouterOptions::default()).unwrap());

        // Earlier explicit DOMAIN-SUFFIX DIRECT (rule #0/#1) MUST beat later 17.0.0.0/8 IP-CIDR (rule #2).
        let target_buy = SocksTarget {
            address: Address::Ipv4(std::net::Ipv4Addr::new(17, 8, 132, 36)),
            port: 443,
        };
        let dec_buy = router
            .route_decision(&target_buy, Some("buy.itunes.apple.com"), NetworkKind::Tcp)
            .await
            .unwrap();
        assert_eq!(dec_buy.exit_name, "DIRECT");

        let target_music = SocksTarget {
            address: Address::Ipv4(std::net::Ipv4Addr::new(17, 253, 5, 153)),
            port: 443,
        };
        let dec_music = router
            .route_decision(
                &target_music,
                Some("amp-api.music.apple.com"),
                NetworkKind::Tcp,
            )
            .await
            .unwrap();
        assert_eq!(dec_music.exit_name, "DIRECT");

        // Unmatched domain hitting trailing MATCH (#4, DIRECT) STILL yields to earlier 17.0.0.0/8 (#2, AppleProxy).
        let dec_apple_ip = router
            .route_decision(&target_buy, Some("unlisted.example.net"), NetworkKind::Tcp)
            .await
            .unwrap();
        assert_eq!(dec_apple_ip.exit_name, "US-1");

        // Explicit IP-CIDR REJECT (#3) still blocks spoofed SNI even after earlier DIRECT (#0).
        let target_rej = SocksTarget {
            address: Address::Ipv4(std::net::Ipv4Addr::new(203, 0, 113, 9)),
            port: 443,
        };
        let dec_rej = router
            .route_decision(&target_rej, Some("buy.itunes.apple.com"), NetworkKind::Tcp)
            .await
            .unwrap();
        assert_eq!(dec_rej.exit_name, "REJECT");

        // Legacy OpenClash 198.18.0.0/16 stale Fake-IP self-heal + fail-fast reject guard.
        let legacy_target = SocksTarget {
            address: Address::Ipv4(std::net::Ipv4Addr::new(198, 18, 0, 135)),
            port: 443,
        };
        let sni = lave_core::domain::Domain::parse("api.x.com").unwrap();
        let (healed, was_healed) = router
            .resolve_target_with_self_heal(&legacy_target, Some(&sni))
            .unwrap();
        assert!(was_healed);
        assert_eq!(
            healed.address,
            Address::Domain(lave_core::domain::Domain::parse("api.x.com").unwrap())
        );
        assert!(matches!(
            router.resolve_target_with_self_heal(&legacy_target, None),
            Err(RuntimeError::Rejected)
        ));
    }

    #[test]
    fn should_nxdomain_dns_matches_only_port_agnostic_wrl_reject() {
        let profile_json = br#"{
            "version": 1,
            "sourceSHA256": "nxdomain-wrl-test",
            "nodes": [{
                "name": "US-1",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 443,
                "password": "pw",
                "sni": "us.example",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "udp": true
            }],
            "groups": [{ "name": "Proxy", "type": "select", "proxies": ["US-1"] }],
            "rules": [{ "target": "Proxy", "atoms": [] }],
            "providers": {},
            "geo": {},
            "settings": { "dns": { "enable": true, "enhanced-mode": "fake-ip" } }
        }"#;
        let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(profile_json).unwrap());
        let opts = TunnelRouterOptions {
            wrl_rules: Some(
                "version 1\n\
                 rule domain(mask.icloud.com) || domain(mask-h2.icloud.com) || domain(use-application-dns.net) -> reject\n\
                 rule suffix(quic-only.example) && udp:443 -> reject(drop)\n\
                 rule domain(tcp443-only.example) && tcp:443 -> reject\n\
                 rule domain(range.example) && port(80-443) -> reject\n\
                 rule domain(ssh.example) && tcp:22 -> direct\n\
                 rule domain(ssh.example) -> reject\n\
                 rule domain(allowed.example) -> direct\n"
                    .to_owned(),
            ),
            ..TunnelRouterOptions::default()
        };
        let router = Arc::new(TunnelRouter::new(profile, opts).unwrap());

        assert!(router.should_nxdomain_dns("mask.icloud.com"));
        assert!(router.should_nxdomain_dns("mask-h2.icloud.com"));
        assert!(router.should_nxdomain_dns("use-application-dns.net"));
        assert!(!router.should_nxdomain_dns("a.quic-only.example"));
        assert!(!router.should_nxdomain_dns("tcp443-only.example"));
        assert!(!router.should_nxdomain_dns("allowed.example"));
        assert!(!router.should_nxdomain_dns("range.example"));
        assert!(!router.should_nxdomain_dns("ssh.example"));
        assert!(!router.should_nxdomain_dns("x.com"));
    }

    #[test]
    fn should_nxdomain_dns_also_matches_profile_port_agnostic_reject_and_respects_wrl_override() {
        let profile_json = br#"{
            "version": 1,
            "sourceSHA256": "nxdomain-profile-test",
            "nodes": [{
                "name": "US-1",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 443,
                "password": "pw",
                "sni": "us.example",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "udp": true
            }],
            "groups": [
                { "name": "Proxy", "type": "select", "proxies": ["US-1"] },
                { "name": "AdBlock", "type": "select", "proxies": ["REJECT", "DIRECT"] }
            ],
            "rules": [
                { "target": "REJECT", "atoms": [{ "kind": "DOMAIN", "value": "mask.icloud.com", "noResolve": false }] },
                { "target": "AdBlock", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "getui.net", "noResolve": false }] },
                { "target": "REJECT", "atoms": [{ "kind": "DOMAIN", "value": "unblocked-by-wrl.example", "noResolve": false }] },
                { "target": "REJECT", "atoms": [
                    { "kind": "DOMAIN", "value": "port443-only.example", "noResolve": false },
                    { "kind": "DST-PORT", "value": "443", "noResolve": false }
                ] },
                { "target": "Proxy", "atoms": [] }
            ],
            "providers": {},
            "geo": {},
            "settings": { "dns": { "enable": true, "enhanced-mode": "fake-ip" } }
        }"#;
        let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(profile_json).unwrap());
        let wrl = "version 1\nrule domain(unblocked-by-wrl.example) -> direct\nrule suffix(gepush.com) -> AdBlock\n";
        let opts = TunnelRouterOptions {
            wrl_rules: Some(wrl.to_owned()),
            ..TunnelRouterOptions::default()
        };
        let router = Arc::new(TunnelRouter::new(profile, opts).unwrap());

        // 织渡 v16 profile.json `mask.icloud.com -> REJECT` triggers RFC 9462 NXDOMAIN without manual WRL!
        assert!(router.should_nxdomain_dns("mask.icloud.com"));
        // Both profile select-group `AdBlock -> REJECT` and WRL targeting `AdBlock -> REJECT` trigger NXDOMAIN!
        assert!(router.should_nxdomain_dns("sdk.open.talk.getui.net"));
        assert!(router.should_nxdomain_dns("sdk.open.talk.gepush.com"));
        // Switching `AdBlock` to DIRECT immediately stops NXDOMAIN for both profile & WRL rules!
        router
            .update_live_config(TunnelRouterOptions {
                choices: HashMap::from([("AdBlock".to_owned(), "DIRECT".to_owned())]),
                wrl_rules: Some(wrl.to_owned()),
                ..TunnelRouterOptions::default()
            })
            .unwrap();
        assert!(!router.should_nxdomain_dns("sdk.open.talk.getui.net"));
        assert!(!router.should_nxdomain_dns("sdk.open.talk.gepush.com"));
        // Explicit WRL non-reject rule overrides profile.json REJECT
        assert!(!router.should_nxdomain_dns("unblocked-by-wrl.example"));
        // Port-specific profile REJECT does NOT trigger DNS NXDOMAIN
        assert!(!router.should_nxdomain_dns("port443-only.example"));
        // Catch-all Proxy does NOT trigger DNS NXDOMAIN
        assert!(!router.should_nxdomain_dns("example.com"));
    }

    #[test]
    fn wp4_cn_real_ip_promotion_requires_all_returned_cn_ips_to_route_direct() {
        let profile_json = br#"{
            "version": 1,
            "sourceSHA256": "wp4-all-ips-test",
            "nodes": [{
                "name": "US-1",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 443,
                "password": "pw",
                "sni": "us.example",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "udp": true
            }],
            "groups": [{ "name": "Proxy", "type": "select", "proxies": ["US-1"] }],
            "rules": [
                { "target": "Proxy", "atoms": [{ "kind": "IP-CIDR", "value": "223.6.6.6/32", "noResolve": false }] },
                { "target": "DIRECT", "atoms": [{ "kind": "GEOIP", "value": "CN", "noResolve": false }] },
                { "target": "Proxy", "atoms": [] }
            ],
            "providers": {},
            "geo": { "GEOIP:CN": ["223.5.5.0/24", "223.6.6.0/24"] },
            "settings": { "dns": { "enable": true, "enhanced-mode": "fake-ip" } }
        }"#;
        let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(profile_json).unwrap());
        let router = TunnelRouter::new(profile, TunnelRouterOptions::default()).unwrap();

        let ip_direct = std::net::Ipv4Addr::new(223, 5, 5, 5);
        let ip_proxied_cn = std::net::Ipv4Addr::new(223, 6, 6, 6);
        assert!(router.rule_confirms_geoip_direct("cn-pure.example", &[ip_direct]));
        // Even though `ips[0]` routes GEOIP->DIRECT, `ips[1]` hits an earlier Proxy IP-CIDR rule -> MUST NOT promote!
        assert!(
            !router
                .rule_confirms_geoip_direct("cn-mixed-rule.example", &[ip_direct, ip_proxied_cn])
        );
    }

    #[tokio::test]
    async fn recent_flows_include_matched_rule_name_group_and_line_across_memo_hits() {
        let profile_json = br#"{
            "version": 1,
            "sourceSHA256": "rule-name-test",
            "nodes": [{
                "name": "US-1",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 443,
                "password": "pw",
                "sni": "us.example",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "udp": true
            }],
            "groups": [
                { "name": "AdBlock", "type": "select", "proxies": ["REJECT", "DIRECT"] },
                { "name": "AI", "type": "select", "proxies": ["US-1"] }
            ],
            "rules": [
                { "target": "AdBlock", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "getui.net", "noResolve": false }] },
                { "target": "AdBlock", "atoms": [{ "kind": "RULE-SET", "value": "bm-Trackers~4", "noResolve": false }] },
                { "target": "AI", "atoms": [] }
            ],
            "providers": {
                "bm-Trackers~4": { "kind": "domain", "values": ["+.track.example"] }
            },
            "geo": {},
            "settings": { "dns": { "enable": true, "enhanced-mode": "fake-ip" } }
        }"#;
        let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(profile_json).unwrap());
        assert_eq!(profile.rule_label(0), Some("DOMAIN-SUFFIX,getui.net"));
        assert_eq!(profile.rule_label(1), Some("RULE-SET,bm-Trackers~4"));
        assert_eq!(profile.rule_label(2), Some("MATCH"));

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

        let target1 = SocksTarget {
            address: Address::Domain(
                lave_core::domain::Domain::parse("sdk.open.talk.getui.net").unwrap(),
            ),
            port: 5224,
        };
        // Hit twice to test both cold path and O(1) decision_memo fast path.
        assert!(router.dial_tcp(&target1).await.is_err());
        assert!(router.dial_tcp(&target1).await.is_err());

        let target2 = SocksTarget {
            address: Address::Domain(
                lave_core::domain::Domain::parse("pixel.track.example").unwrap(),
            ),
            port: 443,
        };
        assert!(router.dial_tcp(&target2).await.is_err());

        let flows = router.recent_flows_snapshot();
        assert_eq!(flows.len(), 3);
        // `recent_flows_snapshot` returns newest-first order.
        assert_eq!(flows[0].rule_line, Some(2));
        assert_eq!(
            flows[0].rule_name.as_deref(),
            Some("RULE-SET,bm-Trackers~4")
        );
        assert_eq!(flows[0].rule_group.as_deref(), Some("AdBlock"));
        for f in &flows[1..] {
            assert_eq!(f.rule_source, "profile");
            assert_eq!(f.rule_line, Some(1));
            assert_eq!(f.rule_name.as_deref(), Some("DOMAIN-SUFFIX,getui.net"));
            assert_eq!(f.rule_group.as_deref(), Some("AdBlock"));
        }

        let exp = router.explain_route("openai.com", 443, NetworkKind::Tcp, None);
        assert_eq!(exp.rule_line, Some(3));
        assert_eq!(exp.rule_text.as_deref(), Some("MATCH"));
    }

    #[tokio::test]
    async fn demand_probe_schedules_and_skips_like_before() {
        let json = r#"{
            "version": 1,
            "sourceSHA256": "test-demand-probe",
            "nodes": [
                {"name": "Node-A", "type": "anytls", "server": "127.0.0.1", "port": 29443, "password": "p", "sni": "a.example", "alpn": ["h2"], "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "udp": true},
                {"name": "Node-B", "type": "anytls", "server": "127.0.0.1", "port": 29444, "password": "p", "sni": "b.example", "alpn": ["h2"], "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "udp": true}
            ],
            "groups": [
                {"name": "Auto", "type": "url-test", "proxies": ["DIRECT", "Node-A", "Node-B"], "url": "http://www.gstatic.com/generate_204", "interval": 300},
                {"name": "Ghosts", "type": "url-test", "proxies": ["DIRECT"], "url": "http://www.gstatic.com/generate_204", "interval": 300}
            ],
            "rules": [{"target": "Auto", "atoms": []}],
            "providers": {},
            "geo": {},
            "settings": {"mode": "rule"}
        }"#;
        let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(json.as_bytes()).unwrap());
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".to_owned(),
                    has_probe_memory_headroom: Some(Arc::new(|| false)),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );
        let snapshot = |r: &TunnelRouter| {
            let st = r.group_state.lock().unwrap();
            (
                st.due.contains_key("Auto"),
                st.cursor.get("Auto").copied(),
                st.probe_starts,
                st.probe_low_memory_skips,
            )
        };

        // A group without a primary member is never scheduled.
        router.trigger_demand_probe("Ghosts", "DIRECT");
        let ghosts_scheduled = router
            .group_state
            .lock()
            .unwrap()
            .due
            .contains_key("Ghosts");
        assert!(!ghosts_scheduled);

        // First sighting only schedules, with the cursor on the current member among the
        // primary members (`DIRECT` is not one).
        router.trigger_demand_probe("Auto", "Node-B");
        assert_eq!(snapshot(&router), (true, Some(1), 0, 0));

        // Not due yet: nothing changes.
        router.trigger_demand_probe("Auto", "Node-A");
        assert_eq!(snapshot(&router), (true, Some(1), 0, 0));

        // Due, but the memory check refuses: counted as a low-memory skip, cursor kept.
        {
            let mut st = router.group_state.lock().unwrap();
            let past = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
            st.due.insert("Auto".to_owned(), past);
            st.global_due = past;
        }
        router.trigger_demand_probe("Auto", "Node-A");
        assert_eq!(snapshot(&router), (true, Some(1), 0, 1));
        assert!(router.group_state.lock().unwrap().global_due > Instant::now());
    }

    #[tokio::test]
    async fn dns_fallback_warning_survives_live_config_updates() {
        let json = br#"{
            "version": 1,
            "sourceSHA256": "test-dns-fallback",
            "nodes": [],
            "groups": [],
            "rules": [{"target": "DIRECT", "atoms": []}],
            "providers": {},
            "geo": {},
            "settings": {
                "dns": {
                    "enable": true,
                    "enhanced-mode": "fake-ip",
                    "nameserver": ["bogus-scheme://not-a-resolver"]
                }
            }
        }"#;
        let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(json).unwrap());
        let options = || TunnelRouterOptions {
            mode: "rules".to_owned(),
            ..TunnelRouterOptions::default()
        };
        let router = Arc::new(TunnelRouter::new(profile, options()).unwrap());
        let dns_warnings = |r: &TunnelRouter| {
            r.live_snap
                .load()
                .warnings
                .iter()
                .filter(|w| w.starts_with("DNS 配置加载失败"))
                .count()
        };
        assert_eq!(dns_warnings(&router), 1);

        router.update_live_config(options()).unwrap();
        assert_eq!(dns_warnings(&router), 1, "kept after an update");
        router.update_live_config(options()).unwrap();
        assert_eq!(dns_warnings(&router), 1, "and never duplicated");
    }

    #[test]
    fn literal_host_shortcut_matches_the_full_literal_merge() {
        let profile_json = br#"{
            "version": 1,
            "sourceSHA256": "literal-shortcut-test",
            "nodes": [{
                "name": "US-1",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 443,
                "password": "pw",
                "sni": "us.example",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "udp": true
            }],
            "groups": [{ "name": "Proxy", "type": "select", "proxies": ["US-1"] }],
            "rules": [
                { "target": "DIRECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "example.com", "noResolve": false }] },
                { "target": "REJECT", "atoms": [{ "kind": "IP-CIDR", "value": "10.0.0.0/8", "noResolve": true }] },
                { "target": "Proxy", "atoms": [{ "kind": "IP-CIDR", "value": "17.0.0.0/8", "noResolve": true }] },
                { "target": "DIRECT", "atoms": [{ "kind": "IP-CIDR6", "value": "2001:db8::/32", "noResolve": true }] },
                { "target": "REJECT", "atoms": [{ "kind": "IP-CIDR6", "value": "fd00::/8", "noResolve": true }] },
                { "target": "Proxy", "atoms": [{ "kind": "DST-PORT", "value": "8443", "noResolve": false }] },
                { "target": "DIRECT", "atoms": [] }
            ],
            "providers": {},
            "geo": {},
            "settings": {}
        }"#;
        let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(profile_json).unwrap());
        let router = TunnelRouter::new(profile, TunnelRouterOptions::default()).unwrap();
        let (sel, lat) = (HashMap::new(), HashMap::new());

        let mut seed = 0x517c_c1b7_2722_0a95_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut ips: Vec<IpAddr> = vec![
            "0.0.0.0".parse().unwrap(),
            "::".parse().unwrap(),
            "::ffff:10.1.2.3".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "fd00::1".parse().unwrap(),
        ];
        for _ in 0..400 {
            let r = next();
            ips.push(match r % 4 {
                0 => IpAddr::V4(std::net::Ipv4Addr::from(
                    0x0a00_0000 | (r >> 40) as u32 & 0xff_ffff,
                )),
                1 => IpAddr::V4(std::net::Ipv4Addr::from(
                    0x1100_0000 | (r >> 40) as u32 & 0xff_ffff,
                )),
                2 => IpAddr::V4(std::net::Ipv4Addr::from((r >> 32) as u32)),
                _ => IpAddr::V6(std::net::Ipv6Addr::from(
                    (u128::from(r) << 64) | u128::from(next()) | (u128::from(r % 3) << 120),
                )),
            });
        }
        for ip in ips {
            let mut buf = [0u8; 64];
            assert_eq!(format_ip(ip, &mut buf), ip.to_string());
            let text = ip.to_string();
            let bracketed = format!("[{text}]");
            for host in [text.as_str(), bracketed.as_str()] {
                assert!(host_is_literal(host, ip));
                for (port, network) in [
                    (443, NetworkKind::Tcp),
                    (8443, NetworkKind::Tcp),
                    (443, NetworkKind::Udp),
                ] {
                    let named = router
                        .profile
                        .decide(host, port, network, Some(ip), None, None, &sel, &lat)
                        .unwrap();
                    let full = router
                        .merge_literal_decision(named, ip, None, None, port, network, &sel, &lat)
                        .unwrap();
                    let fast = router
                        .decide_with_literal(host, Some(ip), None, None, port, network, &sel, &lat)
                        .unwrap();
                    assert_eq!(fast, full, "{host}:{port}/{network:?}");
                }
            }
        }
        assert!(!host_is_literal("example.com", "10.0.0.1".parse().unwrap()));
        assert!(!host_is_literal("10.0.0.2", "10.0.0.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn on_proxy_dns_query_warms_wrl_target_group_node_instead_of_unrelated_primary() {
        let hk_srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let openai_srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hk_port = hk_srv.local_addr().unwrap().port();
        let openai_port = openai_srv.local_addr().unwrap().port();
        let profile_json = serde_json::json!({
            "version": 1,
            "sourceSHA256": "dns-wrl-warm-test",
            "nodes": [
                {
                    "name": "hk-primary",
                    "type": "anytls",
                    "server": "127.0.0.1",
                    "port": hk_port,
                    "password": "pw",
                    "sni": "hk.example",
                    "alpn": ["h2"],
                    "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                },
                {
                    "name": "us-openai",
                    "type": "anytls",
                    "server": "127.0.0.1",
                    "port": openai_port,
                    "password": "pw",
                    "sni": "us.example",
                    "alpn": ["h2"],
                    "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                }
            ],
            "groups": [
                { "name": "Proxy", "type": "select", "proxies": ["hk-primary"] },
                { "name": "OpenAI", "type": "select", "proxies": ["us-openai"] }
            ],
            "rules": [{ "target": "Proxy", "atoms": [] }],
            "providers": {},
            "geo": {},
            "settings": {}
        });
        let profile = Arc::new(
            CompiledRoutingProfile::from_json_bytes(profile_json.to_string().as_bytes()).unwrap(),
        );
        let router = Arc::new(
            TunnelRouter::new(
                profile,
                TunnelRouterOptions {
                    mode: "rules".into(),
                    tide_warm_pool: true,
                    tide_geoip_accel: false,
                    tide_cn_real_ip: false,
                    pool_policy: PoolPolicy::openwrt(),
                    wrl_rules: Some(
                        "version 1\nrule suffix(chatgpt.com) -> OpenAI @dns(fake) @sticky\n".into(),
                    ),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );

        router.on_proxy_dns_query("chatgpt.com");
        let accept_openai = timeout(Duration::from_secs(2), openai_srv.accept())
            .await
            .expect("OpenAI AnyTLS node should receive warm-up TCP connection");
        assert!(accept_openai.is_ok());
        assert!(
            timeout(Duration::from_millis(40), hk_srv.accept())
                .await
                .is_err(),
            "unrelated primary node must not be warmed for an OpenAI WRL DNS query"
        );
        router.stop();
    }

    #[test]
    fn single_ss_peer_eligibility_and_post_connect_tos_preserve_invariants() {
        let lan = [IpAddr::from([192, 168, 1, 10])];
        let loopback = [IpAddr::from([127, 0, 0, 1])];
        let dual = [IpAddr::from([192, 0, 2, 1]), IpAddr::from([192, 0, 2, 2])];
        let with_tail = crate::dial::Candidates {
            initial: lan.as_slice().into(),
            tail: Some(Box::pin(async { Vec::new() })),
        };
        assert!(single_ss_peer_eligible(true, &lan.as_slice().into()));
        assert!(!single_ss_peer_eligible(false, &lan.as_slice().into()));
        assert!(!single_ss_peer_eligible(true, &loopback.as_slice().into()));
        assert!(!single_ss_peer_eligible(true, &dual.as_slice().into()));
        assert!(!single_ss_peer_eligible(true, &with_tail));

        // Explicit per-rule/per-node WanFuse intent (`allow_cake_cs4 == false`) is never overwritten.
        assert_eq!(post_connect_ss_tos(false, true, 0), None);
        assert_eq!(
            post_connect_ss_tos(false, true, crate::TOS_WANFUSE_PRIMARY),
            None
        );
        // Interactive AI without explicit TOS always transitions to CAKE CS4.
        assert_eq!(post_connect_ss_tos(true, true, 0), Some(crate::TOS_CS4));
        assert_eq!(
            post_connect_ss_tos(true, true, crate::TOS_WANFUSE_PRIMARY),
            Some(crate::TOS_CS4)
        );
        // Non-AI leaves default TOS untouched unless global WanFuse AF31 bridge needs clearing to 0
        // so nftables `ct bytes` rules still apply.
        assert_eq!(post_connect_ss_tos(true, false, 0), None);
        assert_eq!(
            post_connect_ss_tos(true, false, crate::TOS_WANFUSE_PRIMARY),
            Some(0)
        );
    }
}
