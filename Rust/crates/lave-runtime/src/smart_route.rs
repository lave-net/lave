//! WP7 Silent Smart Routing & Cross-Device Bulk Offload (`tide_smart_route`).
//!
//! Architecture (strictly `#![forbid(unsafe_code)]`, bounded `< 256 KiB` RAM):
//! - **Scope**: Intercepts **ONLY** `url-test` policy groups; `select` and `fallback` groups are
//!   never modified.
//! - **Handshake-free metrics**:
//!   - Latency signal: `stream_open_sent -> first_down_byte` (excludes TCP/TLS/AnyTLS handshake).
//!   - Throughput signal: strictly flows with `bytes_down > 1 MiB` (`1_048_576` bytes).
//! - **Factorized 3-part latency model**:
//!   1. Per-node global fast EWMA (`alpha = 0.25`) + fast variance for Thompson Sampling.
//!   2. 24-hour slot slow EWMA residual bias (`[f32; 24]`, `alpha = 0.08`) powering the 24h × Node
//!      heatmap.
//!   3. Region-class × Destination-class compact static prior bias (`6 × 6` table).
//! - **Decision & stickiness**:
//!   - `(group, client_ip, site)` stickiness pinned for `10 minutes` (`600 s`) while healthy.
//!     The dedicated `ChatGPT` voice relay shares a site with `chatgpt.com`.
//!   - `@sticky` rules and AI-class domains NEVER explore (always deterministic incumbent / pin).
//!   - Non-sticky new flows use Thompson Sampling with an explicit `3–5%` exploration budget cap
//!     and hysteresis (`>= max(12 ms, 10%)`) before switching the group incumbent.
//! - **Cross-device / cross-eTLD+1 offload + shared-bottleneck guard**:
//!   - When the incumbent node's live throughput approaches its observed ceiling (or carries an
//!     active bulk flow), a new flow from a **different `client_ip` or different `eTLD+1`** is
//!     steered to a healthy runner-up node with spare capacity.
//!   - If multiple nodes simultaneously experience correlated RTT inflation above their own
//!     baselines (e.g. shared home WAN ISP bottleneck), offload is suppressed.

use lave_core::matcher::domain_matches_suffix;
use lave_core::recency::{Equivalent, RecencyMap};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// Hard memory ceiling guaranteed by WP7 (`256 KiB`).
pub const SMART_ROUTE_MAX_MEMORY_BYTES: usize = 256 * 1024;
const MAX_TRACKED_NODES: usize = 192;
const MAX_STICKY_ENTRIES: usize = 768;
/// Per-group `(client_ip, site)` stickiness duration (`10 minutes`).
pub const STICKY_TTL: Duration = Duration::from_secs(600);
/// Minimum downloaded bytes (`1 MiB`) before a flow contributes to node throughput statistics.
pub const THROUGHPUT_MIN_BYTES: u64 = 1_048_576;

const FAST_RTT_ALPHA: f32 = 0.25;
const FAST_VAR_ALPHA: f32 = 0.20;
const HOUR_BIAS_ALPHA: f32 = 0.08;
const THROUGHPUT_ALPHA: f32 = 0.25;
const ERROR_ALPHA: f32 = 0.20;

/// Target exploration ceiling (`4.5%`, inside the `3–5%` budget).
const EXPLORE_MAX_RATE: f64 = 0.045;
/// Hysteresis relative margin (`10%`) required for a challenger to dethrone the incumbent.
const HYSTERESIS_RATIO: f32 = 0.10;
/// Hysteresis absolute floor (`12 ms`) required for a challenger to dethrone the incumbent.
const HYSTERESIS_MIN_MS: f32 = 12.0;
/// Active utilization threshold (`72%` of observed node ceiling) triggering cross-device offload.
const OFFLOAD_UTIL_RATIO: f32 = 0.72;
/// Minimum active throughput (`500 kbps`) before live utilization can trigger offload.
const OFFLOAD_MIN_ACTIVE_KBPS: f32 = 500.0;
/// Shared-bottleneck recency window (`12 s`).
const SHARED_BOTTLENECK_WINDOW_SECS: u64 = 12;

/// Compact node geographical region class for the static prior matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionClass {
    HkTw = 0,
    Sg = 1,
    JpKr = 2,
    Us = 3,
    Eu = 4,
    Other = 5,
}

impl RegionClass {
    #[must_use]
    pub fn from_node_name(name: &str) -> Self {
        let low = name.to_ascii_lowercase();
        if name.contains("香港")
            || name.contains("台湾")
            || name.contains("台灣")
            || name.contains("🇭🇰")
            || name.contains("🇹🇼")
            || contains_word(&low, &["hk", "hong kong", "hongkong", "tw", "taiwan"])
        {
            Self::HkTw
        } else if name.contains("新加坡")
            || name.contains("狮城")
            || name.contains("🇸🇬")
            || contains_word(&low, &["sg", "singapore"])
        {
            Self::Sg
        } else if name.contains("日本")
            || name.contains("东京")
            || name.contains("大阪")
            || name.contains("韩国")
            || name.contains("首尔")
            || name.contains("🇯🇵")
            || name.contains("🇰🇷")
            || contains_word(
                &low,
                &["jp", "japan", "tokyo", "osaka", "kr", "korea", "seoul"],
            )
        {
            Self::JpKr
        } else if name.contains("美国")
            || name.contains("美國")
            || name.contains("洛杉矶")
            || name.contains("硅谷")
            || name.contains("🇺🇸")
            || contains_word(
                &low,
                &[
                    "us",
                    "usa",
                    "united states",
                    "america",
                    "seattle",
                    "sanjose",
                    "los angeles",
                ],
            )
        {
            Self::Us
        } else if name.contains("德国")
            || name.contains("英国")
            || name.contains("法国")
            || name.contains("荷兰")
            || name.contains("瑞士")
            || name.contains("欧洲")
            || name.contains("🇩🇪")
            || name.contains("🇬🇧")
            || name.contains("🇫🇷")
            || name.contains("🇳🇱")
            || name.contains("🇨🇭")
            || contains_word(
                &low,
                &[
                    "eu",
                    "de",
                    "germany",
                    "uk",
                    "gb",
                    "united kingdom",
                    "london",
                    "fr",
                    "france",
                    "nl",
                    "netherlands",
                    "ch",
                    "switzerland",
                ],
            )
        {
            Self::Eu
        } else {
            Self::Other
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::HkTw => "HK/TW",
            Self::Sg => "SG",
            Self::JpKr => "JP/KR",
            Self::Us => "US",
            Self::Eu => "EU",
            Self::Other => "Other",
        }
    }
}

/// Compact destination category for the Region × Destination static prior matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DestClass {
    Ai = 0,
    UsDev = 1,
    AsiaEdge = 2,
    GlobalCdn = 3,
    Streaming = 4,
    General = 5,
}

/// Static prior bias matrix (`RegionClass × DestClass`) in milliseconds (`[-10, +16] ms`).
/// Small bounded priors break cold-start ties without overriding real measured RTTs.
const STATIC_PRIOR_MS: [[f32; 6]; 6] = [
    // Dest:       Ai    UsDev  Asia   Cdn   Stream General
    /* HkTw  */
    [12.0, -2.0, -10.0, -8.0, -6.0, -5.0],
    /* Sg    */ [-4.0, 0.0, -6.0, -6.0, -4.0, -2.0],
    /* JpKr  */ [-8.0, -6.0, -4.0, -5.0, -6.0, -3.0],
    /* Us    */ [-10.0, -8.0, 10.0, 4.0, 2.0, 6.0],
    /* Eu    */ [2.0, 4.0, 14.0, 8.0, 8.0, 10.0],
    /* Other */ [6.0, 6.0, 6.0, 4.0, 4.0, 4.0],
];

fn contains_word(haystack: &str, needles: &[&str]) -> bool {
    for needle in needles {
        if needle.contains(' ') {
            if haystack.contains(needle) {
                return true;
            }
            continue;
        }
        let bytes = haystack.as_bytes();
        let nb = needle.as_bytes();
        let mut start = 0usize;
        while let Some(pos) = haystack[start..].find(needle) {
            let abs = start + pos;
            let left_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphabetic();
            let right_idx = abs + nb.len();
            let right_ok = right_idx >= bytes.len() || !bytes[right_idx].is_ascii_alphabetic();
            if left_ok && right_ok {
                return true;
            }
            start = abs + 1;
        }
    }
    false
}

/// Extracts `eTLD+1` from a hostname (returns IP literals as-is, lowercased).
#[must_use]
pub fn extract_etld_plus_1(host: &str) -> String {
    site_key(host).into_owned()
}

pub(crate) fn site_key(host: &str) -> Cow<'_, str> {
    let host = host.trim().trim_end_matches('.');
    // Keep the old empty-label and ASCII folding semantics for raw probe
    // input. Normalized routing domains borrow the suffix without allocation.
    if host.starts_with('.') || host.contains("..") {
        let labels = host
            .split('.')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>();
        let last = labels[labels.len().saturating_sub(2)..]
            .join(".")
            .to_ascii_lowercase();
        return Cow::Owned(if labels.len() > 2 && is_two_level_tld(&last) {
            format!("{}.{last}", labels[labels.len() - 3].to_ascii_lowercase())
        } else {
            last
        });
    }
    let suffix = if host.parse::<IpAddr>().is_ok() {
        host
    } else {
        let mut dots = host.rmatch_indices('.');
        let _ = dots.next();
        if let Some((second, _)) = dots.next() {
            let last = &host[second + 1..];
            if is_two_level_tld(&lowercase_ascii(last)) {
                &host[dots.next().map_or(0, |(i, _)| i + 1)..]
            } else {
                last
            }
        } else {
            host
        }
    };
    lowercase_ascii(suffix)
}

fn lowercase_ascii(input: &str) -> Cow<'_, str> {
    if input.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(input.to_ascii_lowercase())
    } else {
        Cow::Borrowed(input)
    }
}

fn is_two_level_tld(last2: &str) -> bool {
    matches!(
        last2,
        "co.uk"
            | "org.uk"
            | "ac.uk"
            | "gov.uk"
            | "com.cn"
            | "net.cn"
            | "org.cn"
            | "gov.cn"
            | "edu.cn"
            | "com.hk"
            | "org.hk"
            | "com.tw"
            | "org.tw"
            | "co.jp"
            | "ne.jp"
            | "or.jp"
            | "ac.jp"
            | "com.sg"
            | "com.au"
            | "org.au"
            | "co.kr"
            | "or.kr"
            | "com.br"
            | "co.nz"
            | "co.in"
    )
}

// Keep the public suffix and DNS/rule matching independent of routing affinity.
// Shared LiveKit hosts belong to other services and must never inherit this pin.
fn is_chatgpt_relay(host: &str) -> bool {
    lave_core::domain::Domain::normalize_cow(host.trim())
        .is_ok_and(|name| domain_matches_suffix(&name, "chatgpt.livekit.cloud"))
}

#[inline]
fn sticky_domain_key(etld1: &str, dest: DestClass) -> &str {
    // ChatGPT App / Web / Voice span `chatgpt.com`, `openai.com` (`ios.chat.openai.com`,
    // `api.openai.com`, `auth.openai.com`, `sentinel.openai.com`), `oaistatic.com`,
    // `oaiusercontent.com`, and dedicated `chatgpt.livekit.cloud` endpoints; share one pin per
    // `(group, client_ip)` so an incumbent shift never splits one conversation across two exits.
    if matches!(
        etld1,
        "chatgpt.com" | "openai.com" | "oaistatic.com" | "oaiusercontent.com"
    ) || (etld1 == "livekit.cloud" && dest == DestClass::Ai)
    {
        "chatgpt.com"
    } else {
        etld1
    }
}

/// Returns `true` for AI services whose sessions are IP-sensitive and must never undergo random
/// Thompson exploration.
#[must_use]
pub fn is_ai_domain(host: &str, etld1: &str) -> bool {
    if matches!(
        etld1,
        "openai.com"
            | "chatgpt.com"
            | "oaistatic.com"
            | "oaiusercontent.com"
            | "anthropic.com"
            | "claude.ai"
            | "perplexity.ai"
            | "x.ai"
            | "grok.com"
            | "cursor.com"
            | "cursor.sh"
            | "poe.com"
            | "deepseek.com"
            | "mistral.ai"
            | "groq.com"
            | "together.ai"
            | "huggingface.co"
            | "character.ai"
            | "midjourney.com"
            | "cohere.com"
    ) {
        return true;
    }
    if etld1 == "livekit.cloud" {
        return is_chatgpt_relay(host);
    }
    let h = lowercase_ascii(host.trim().trim_end_matches('.'));
    h == "gemini.google.com"
        || h.ends_with(".gemini.google.com")
        || h == "generativelanguage.googleapis.com"
        || h == "aistudio.google.com"
        || h == "copilot.microsoft.com"
        || h == "api.githubcopilot.com"
}

/// Classifies destination host into a compact [`DestClass`].
#[must_use]
pub fn classify_dest(host: &str, etld1: &str) -> DestClass {
    if is_ai_domain(host, etld1) {
        return DestClass::Ai;
    }
    if matches!(
        etld1,
        "github.com"
            | "githubusercontent.com"
            | "gitlab.com"
            | "npmjs.org"
            | "crates.io"
            | "pypi.org"
            | "docker.io"
            | "amazonaws.com"
            | "googleapis.com"
            | "google.com"
            | "microsoft.com"
            | "apple.com"
            | "vercel.com"
            | "stripe.com"
            | "reddit.com"
            | "x.com"
            | "twitter.com"
    ) {
        return DestClass::UsDev;
    }
    if matches!(
        etld1,
        "cloudflare.com"
            | "cloudflare-dns.com"
            | "fastly.net"
            | "akamaized.net"
            | "cloudfront.net"
            | "jsdelivr.net"
            | "gstatic.com"
    ) {
        return DestClass::GlobalCdn;
    }
    if matches!(
        etld1,
        "youtube.com"
            | "googlevideo.com"
            | "netflix.com"
            | "nflxvideo.net"
            | "twitch.tv"
            | "spotify.com"
            | "disneyplus.com"
            | "bilibili.tv"
    ) {
        return DestClass::Streaming;
    }
    if matches!(
        etld1.rsplit_once('.').map(|(_, tld)| tld),
        Some("jp" | "hk" | "tw" | "sg" | "kr" | "cn")
    ) {
        return DestClass::AsiaEdge;
    }
    DestClass::General
}

/// Per-node compact factorized model (`~320 bytes` fixed memory).
#[derive(Debug, Clone)]
struct NodeModel {
    region: RegionClass,
    fast_rtt_ms: f32,
    fast_var_ms2: f32,
    rtt_samples: u32,
    hour_bias_ms: [f32; 24],
    hour_counts: [u16; 24],
    throughput_kbps_ewma: f32,
    throughput_peak_kbps: f32,
    throughput_samples: u32,
    error_ewma: f32,
    active_flows: u32,
    active_bulk_flows: u32,
    /// 4 × 1-second buckets `(epoch_sec, bytes)` tracking live active throughput.
    live_bytes_buckets: [(u64, u64); 4],
    /// Rolling low-water baseline RTT for shared-bottleneck surge detection.
    baseline_rtt_ms: f32,
    /// Most recent `(epoch_sec, observed_rtt_ms)` for cross-node co-movement detection.
    last_rtt_sample: (u64, f32),
    last_updated_sec: u64,
}

impl NodeModel {
    fn new(name: &str, probe_hint_ms: Option<f32>, now_sec: u64) -> Self {
        // Blend probe hints lightly toward neutral prior so stale probes from prior periods
        // never lock out a freshly recovered node before its first real flow observation.
        let init_rtt = probe_hint_ms.map_or(110.0, |h| (h * 0.5 + 55.0).clamp(15.0, 200.0));
        Self {
            region: RegionClass::from_node_name(name),
            fast_rtt_ms: init_rtt,
            fast_var_ms2: 2500.0,
            rtt_samples: 0,
            hour_bias_ms: [0.0; 24],
            hour_counts: [0; 24],
            throughput_kbps_ewma: 0.0,
            throughput_peak_kbps: 0.0,
            throughput_samples: 0,
            error_ewma: 0.0,
            active_flows: 0,
            active_bulk_flows: 0,
            live_bytes_buckets: [(0, 0); 4],
            baseline_rtt_ms: init_rtt,
            last_rtt_sample: (0, 0.0),
            last_updated_sec: now_sec,
        }
    }

    fn predicted_score_ms(&self, hour: usize, dest: DestClass) -> f32 {
        let prior = STATIC_PRIOR_MS[self.region as usize][dest as usize];
        let hour_bias = self.hour_bias_ms[hour.min(23)];
        let error_penalty = self.error_ewma * 650.0;
        // Favor higher throughput nodes modestly when throughput > 1 MiB has been observed
        // (e.g., lossy TCP paths with 1–3% packet loss collapse throughput severely).
        let thr_penalty = if self.throughput_samples > 0 && self.throughput_kbps_ewma < 8_000.0 {
            ((8_000.0 - self.throughput_kbps_ewma) / 8_000.0) * 60.0
        } else {
            0.0
        };
        (self.fast_rtt_ms + hour_bias + prior + error_penalty + thr_penalty).max(1.0)
    }

    fn posterior_std_ms(&self, now_sec: u64) -> f32 {
        let base_std = self.fast_var_ms2.max(16.0).sqrt();
        #[allow(clippy::cast_precision_loss)]
        let n_scale = ((self.rtt_samples as f32) + 1.0).sqrt();
        let mut std = (base_std / n_scale).clamp(4.0, 65.0);
        // Gently widen uncertainty for nodes not sampled recently so recovered nodes can be
        // re-discovered within the 3–5% exploration budget.
        let stale_secs = now_sec.saturating_sub(self.last_updated_sec);
        if stale_secs > 45 {
            #[allow(clippy::cast_precision_loss)]
            let boost = ((stale_secs - 45) as f32 * 0.35).min(40.0);
            std = (std + boost).min(75.0);
        }
        std
    }

    fn record_live_bytes(&mut self, now_sec: u64, bytes: u64) {
        let slot = usize::try_from(now_sec % 4).unwrap_or(0);
        if self.live_bytes_buckets[slot].0 == now_sec {
            self.live_bytes_buckets[slot].1 = self.live_bytes_buckets[slot].1.saturating_add(bytes);
        } else {
            self.live_bytes_buckets[slot] = (now_sec, bytes);
        }
    }

    fn live_kbps(&self, now_sec: u64) -> f32 {
        let mut total_bytes = 0u64;
        let mut active_secs = 0u64;
        for &(sec, bytes) in &self.live_bytes_buckets {
            if sec > 0 && now_sec.saturating_sub(sec) <= 3 {
                total_bytes = total_bytes.saturating_add(bytes);
                active_secs += 1;
            }
        }
        if active_secs == 0 {
            return 0.0;
        }
        #[allow(clippy::cast_precision_loss)]
        let kbps = (total_bytes as f32 * 8.0) / (active_secs.max(1) as f32 * 1000.0);
        kbps
    }

    fn is_approaching_ceiling(&self, now_sec: u64) -> bool {
        // NEVER offload when no flow is actively transferring on this node (prevents recently
        // completed downloads lingering in the 3s byte window from misrouting idle traffic).
        if self.active_flows == 0 {
            return false;
        }
        let live = self.live_kbps(now_sec);
        if self.throughput_peak_kbps > 0.0
            && live >= (self.throughput_peak_kbps * OFFLOAD_UTIL_RATIO).max(OFFLOAD_MIN_ACTIVE_KBPS)
        {
            return true;
        }
        self.active_bulk_flows > 0 && live >= OFFLOAD_MIN_ACTIVE_KBPS
    }

    fn is_rtt_surging(&self, now_sec: u64) -> bool {
        let (sec, rtt) = self.last_rtt_sample;
        if sec == 0 || now_sec.saturating_sub(sec) > SHARED_BOTTLENECK_WINDOW_SECS {
            return false;
        }
        let base = self.baseline_rtt_ms.max(1.0);
        rtt >= base * 1.25 && (rtt - base) >= 15.0
    }
}

#[derive(Debug, Clone)]
struct StickyEntry {
    node: String,
    expires_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct StickyKey<H> {
    group: H,
    client_ip: Option<IpAddr>,
    domain: H,
}

impl Equivalent<StickyKey<String>> for StickyKey<&str> {
    fn equivalent(&self, other: &StickyKey<String>) -> bool {
        self.client_ip == other.client_ip
            && self.domain == other.domain
            && self.group == other.group
    }
}

#[derive(Debug, Default)]
struct StickyTable {
    entries: RecencyMap<StickyKey<String>, StickyEntry>,
    // A lower bound: replacing or evicting the earliest entry can only
    // trigger an early sweep, never defer the removal of an expired entry.
    earliest: Option<Instant>,
}

impl StickyTable {
    fn pin(&mut self, key: StickyKey<&str>, node: &str, now: Instant) {
        let expires_at = now + STICKY_TTL;
        if let Some(entry) = self.entries.get(&key) {
            node.clone_into(&mut entry.node);
            entry.expires_at = expires_at;
        } else {
            if self.entries.len() >= MAX_STICKY_ENTRIES {
                if self.earliest.is_some_and(|first| first <= now) {
                    self.earliest = None;
                    self.entries.retain(|_, entry| {
                        if entry.expires_at <= now {
                            return false;
                        }
                        self.earliest = Some(
                            self.earliest
                                .map_or(entry.expires_at, |v| v.min(entry.expires_at)),
                        );
                        true
                    });
                }
                if self.entries.len() >= MAX_STICKY_ENTRIES {
                    self.entries.pop_oldest();
                }
            }
            self.entries.insert(
                StickyKey {
                    group: key.group.to_owned(),
                    client_ip: key.client_ip,
                    domain: key.domain.to_owned(),
                },
                StickyEntry {
                    node: node.to_owned(),
                    expires_at,
                },
            );
        }
        self.earliest = Some(self.earliest.map_or(expires_at, |v| v.min(expires_at)));
    }
}

#[derive(Debug)]
struct GroupSmartState {
    incumbent: Option<String>,
    decisions: u64,
    eligible_for_explore: u64,
    explorations: u64,
    explore_tokens: f64,
    sticky_hits: u64,
    offloads: u64,
    shared_bottleneck_suppressed: u64,
}

impl Default for GroupSmartState {
    fn default() -> Self {
        Self {
            incumbent: None,
            decisions: 0,
            eligible_for_explore: 0,
            explorations: 0,
            // Start with 2 cold-start probe tokens (capped at 2.0, refilled +0.04/decision)
            // so top unmeasured candidates are verified quickly while keeping long-run
            // exploration strictly inside the 3–5% budget.
            explore_tokens: 2.0,
            sticky_hits: 0,
            offloads: 0,
            shared_bottleneck_suppressed: 0,
        }
    }
}

/// Deterministic fast PRNG (`SplitMix64`) for Thompson Sampling (zero external dependencies).
#[derive(Debug)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[allow(clippy::cast_precision_loss)]
    fn next_unit_f64(&mut self) -> f64 {
        // Uniform in (0, 1] for Box-Muller log safety.
        let v = (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64);
        v.max(1e-12)
    }

    fn next_normal_f32(&mut self) -> f32 {
        let u1 = self.next_unit_f64();
        let u2 = self.next_unit_f64();
        let z = (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos();
        #[allow(clippy::cast_possible_truncation)]
        {
            (z as f32).clamp(-3.0, 3.0)
        }
    }
}

/// Outcome of a smart-route decision for a single `url-test` group flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmartDecision {
    pub node: String,
    pub reason: &'static str,
    pub explored: bool,
    pub offloaded: bool,
    pub sticky_pin: bool,
}

/// Public telemetry snapshot for `/api/v1/telemetry`, `/api/v1/smart-route/heatmap`, `WebUI` & `LuCI`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartRouteSnapshot {
    pub enabled: bool,
    pub memory_bytes: usize,
    pub memory_budget_bytes: usize,
    pub tracked_nodes: usize,
    pub sticky_entries: usize,
    pub decisions_total: u64,
    pub eligible_explore_total: u64,
    pub explorations_total: u64,
    pub explore_rate_pct: f64,
    pub sticky_hits_total: u64,
    pub offloads_total: u64,
    pub shared_bottleneck_suppressed: u64,
    pub current_hour: u8,
    pub groups: Vec<SmartGroupSnapshot>,
    pub heatmap: Vec<NodeHeatmapRow>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartGroupSnapshot {
    pub name: String,
    pub incumbent: Option<String>,
    pub decisions: u64,
    pub explorations: u64,
    pub explore_rate_pct: f64,
    pub sticky_hits: u64,
    pub offloads: u64,
    pub shared_bottleneck_suppressed: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeHeatmapRow {
    pub name: String,
    pub region: &'static str,
    pub fast_rtt_ms: Option<f32>,
    pub throughput_mbps: Option<f32>,
    pub peak_mbps: Option<f32>,
    pub error_rate_pct: f32,
    pub samples: u32,
    pub active_flows: u32,
    pub active_bulk_flows: u32,
    /// Predicted effective latency (`fast_rtt_ms + hour_bias_ms[h]`) for each of the 24 hours
    /// where samples exist (`None` if hour slot has 0 observations yet).
    pub hours_ms: [Option<f32>; 24],
    /// Raw slow EWMA hourly residual bias (`ms`) for each of the 24 hours.
    pub hour_bias_ms: [f32; 24],
    /// Sample counts per hour slot.
    pub hour_counts: [u16; 24],
}

#[derive(Debug)]
struct Inner {
    nodes: HashMap<String, NodeModel>,
    sticky: StickyTable,
    groups: HashMap<String, GroupSmartState>,
    rng: SplitMix64,
    decisions_total: u64,
    eligible_explore_total: u64,
    explorations_total: u64,
    sticky_hits_total: u64,
    offloads_total: u64,
    shared_bottleneck_suppressed: u64,
}

/// Thread-safe WP7 smart-routing engine owned by [`crate::TunnelRouter`].
#[derive(Debug)]
pub struct SmartRouteEngine {
    inner: Mutex<Inner>,
}

impl Default for SmartRouteEngine {
    fn default() -> Self {
        Self::new_with_seed(default_seed())
    }
}

fn default_seed() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0x5eed_cafe_u64, |d| {
            u64::try_from(d.as_nanos() & u128::from(u64::MAX)).unwrap_or(0x5eed_cafe_u64)
        })
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn current_hour_slot() -> usize {
    // Use local-ish UTC+8 slot on routers without TZ database, or UTC hour modulo 24 cleanly;
    // since OpenWrt sets UTC+8 CST or UTC, `(epoch / 3600) % 24` is monotonic across all 24 slots.
    usize::try_from((now_epoch_secs() / 3600) % 24).unwrap_or(0)
}

impl SmartRouteEngine {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn new_with_seed(seed: u64) -> Self {
        Self {
            inner: Mutex::new(Inner {
                nodes: HashMap::new(),
                sticky: StickyTable::default(),
                groups: HashMap::new(),
                rng: SplitMix64::new(seed),
                decisions_total: 0,
                eligible_explore_total: 0,
                explorations_total: 0,
                sticky_hits_total: 0,
                offloads_total: 0,
                shared_bottleneck_suppressed: 0,
            }),
        }
    }

    /// Returns `true` if any candidate is missing or still has zero real latency samples.
    #[must_use]
    pub fn needs_probe_hints(&self, candidates: &[String]) -> bool {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        candidates
            .iter()
            .any(|name| g.nodes.get(name).is_none_or(|m| m.rtt_samples == 0))
    }

    /// Returns the current learned incumbent node for a `url-test` group, if any.
    #[must_use]
    pub fn incumbent_for_group(&self, group: &str) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .groups
            .get(group)
            .and_then(|gs| gs.incumbent.clone())
    }

    /// Resets all learned statistics, sticky pins, and counters (used by controlled A/B tests).
    pub fn reset(&self) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.nodes.clear();
        g.sticky = StickyTable::default();
        g.groups.clear();
        g.decisions_total = 0;
        g.eligible_explore_total = 0;
        g.explorations_total = 0;
        g.sticky_hits_total = 0;
        g.offloads_total = 0;
        g.shared_bottleneck_suppressed = 0;
    }

    /// Selects a node from `candidates` for a `url-test` group flow.
    ///
    /// Callers MUST invoke this ONLY for `url-test` groups (`select` groups never enter here).
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn select_node(
        &self,
        group: &str,
        candidates: &[String],
        probe_hints: &HashMap<String, f64>,
        client_ip: Option<IpAddr>,
        host: &str,
        rule_sticky: bool,
    ) -> Option<SmartDecision> {
        self.select_node_at(
            group,
            candidates,
            probe_hints,
            client_ip,
            host,
            rule_sticky,
            Instant::now(),
            now_epoch_secs(),
            current_hour_slot(),
        )
    }

    /// Deterministic clock-injected variant of [`Self::select_node`] for unit testing.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    #[must_use]
    pub fn select_node_at(
        &self,
        group: &str,
        candidates: &[String],
        probe_hints: &HashMap<String, f64>,
        client_ip: Option<IpAddr>,
        host: &str,
        rule_sticky: bool,
        now: Instant,
        now_sec: u64,
        hour: usize,
    ) -> Option<SmartDecision> {
        if candidates.is_empty() {
            return None;
        }
        let hour = hour % 24;
        let etld1 = site_key(host);
        let dest = classify_dest(host, &etld1);
        let no_explore = rule_sticky || dest == DestClass::Ai;
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let g = &mut *g;
        if !g.groups.contains_key(group) {
            g.groups
                .insert(group.to_owned(), GroupSmartState::default());
        }
        let gs = g.groups.get_mut(group).expect("group initialized");

        // Ensure candidate models exist (bounded by MAX_TRACKED_NODES).
        for name in candidates {
            if let Some(m) = g.nodes.get_mut(name) {
                if m.rtt_samples == 0
                    && let Some(&hint) = probe_hints.get(name)
                {
                    #[allow(clippy::cast_possible_truncation)]
                    let h = ((hint as f32) * 0.5 + 55.0).clamp(15.0, 200.0);
                    m.fast_rtt_ms = h;
                    m.baseline_rtt_ms = m.baseline_rtt_ms.min(h);
                }
            } else {
                if g.nodes.len() >= MAX_TRACKED_NODES
                    && let Some(evict) = g
                        .nodes
                        .iter()
                        .min_by_key(|(_, m)| m.last_updated_sec)
                        .map(|(k, _)| k.clone())
                {
                    g.nodes.remove(&evict);
                }
                #[allow(clippy::cast_possible_truncation)]
                let hint = probe_hints.get(name).map(|&v| v as f32);
                g.nodes
                    .insert(name.clone(), NodeModel::new(name, hint, now_sec));
            }
        }

        // 1. A separate group can select different nodes for the same client.
        let sticky_key = StickyKey {
            group,
            client_ip,
            domain: sticky_domain_key(etld1.as_ref(), dest),
        };
        let sticky_candidate = g.sticky.entries.peek(&sticky_key).and_then(|entry| {
            (entry.expires_at > now && candidates.iter().any(|c| c == &entry.node))
                .then(|| entry.node.clone())
        });
        if let Some(pinned) = sticky_candidate {
            let pinned_healthy = g.nodes.get(&pinned).is_none_or(|m| m.error_ewma < 0.55);
            if pinned_healthy {
                g.sticky.entries.get(&sticky_key);
                g.decisions_total = g.decisions_total.saturating_add(1);
                g.sticky_hits_total = g.sticky_hits_total.saturating_add(1);
                gs.decisions = gs.decisions.saturating_add(1);
                gs.sticky_hits = gs.sticky_hits.saturating_add(1);
                return Some(SmartDecision {
                    node: pinned,
                    reason: if no_explore {
                        "sticky_no_explore"
                    } else {
                        "sticky_pin"
                    },
                    explored: false,
                    offloaded: false,
                    sticky_pin: true,
                });
            }
        }

        // A stable minimum and the old incumbent's score suffice for most
        // decisions. Keep the full stable ranking lazy: only an offload or
        // a random draw needs its exact order (including ties).
        let score = |name: &String| {
            g.nodes
                .get(name)
                .map_or(150.0, |m| m.predicted_score_ms(hour, dest))
        };
        let previous = gs.incumbent.as_ref();
        let mut prev_candidate = None;
        let (best_name, best_score) = candidates
            .iter()
            .map(|name| {
                let value = score(name);
                if Some(name) == previous {
                    prev_candidate = Some((name, value));
                }
                (name, value)
            })
            .min_by(|a, b| a.1.total_cmp(&b.1))?;
        let margin = (best_score * HYSTERESIS_RATIO).max(HYSTERESIS_MIN_MS);
        let (incumbent, inc_score) = prev_candidate
            .filter(|(_, value)| *value <= best_score + margin)
            .unwrap_or((best_name, best_score));
        let incumbent_changed = previous.is_some_and(|prev| prev != incumbent);
        if previous != Some(incumbent) {
            gs.incumbent = Some(incumbent.clone());
            // On a genuine regime shift (old incumbent degraded and was dethroned), ready one
            // probe token so stale alternate candidates can be re-evaluated quickly within the
            // strict <= 5% exploration ceiling.
            if incumbent_changed {
                gs.explore_tokens = gs.explore_tokens.max(1.0);
            }
        }

        // 3. `@sticky` and AI-class domains NEVER explore: pin deterministically to incumbent.
        if no_explore {
            g.decisions_total = g.decisions_total.saturating_add(1);
            gs.decisions = gs.decisions.saturating_add(1);
            g.sticky.pin(sticky_key, incumbent, now);
            return Some(SmartDecision {
                node: incumbent.clone(),
                reason: "no_explore_incumbent",
                explored: false,
                offloaded: false,
                sticky_pin: true,
            });
        }

        // 4. Cross-device / cross-eTLD+1 bulk offload (only for a fresh unpinned `(client_ip, eTLD+1)`
        //    when the incumbent is approaching its observed throughput ceiling or carrying a heavy
        //    bulk flow, AND nodes do NOT share an upstream bottleneck).
        let inc_loaded = g
            .nodes
            .get(incumbent)
            .is_some_and(|m| m.is_approaching_ceiling(now_sec));
        let ranked = std::cell::OnceCell::new();
        let ranking = || {
            ranked.get_or_init(|| {
                let mut scored: Vec<_> =
                    candidates.iter().map(|name| (name, score(name))).collect();
                scored.sort_by(|a, b| a.1.total_cmp(&b.1));
                scored
            })
        };
        if inc_loaded && candidates.len() >= 2 {
            let inc_surging = g
                .nodes
                .get(incumbent)
                .is_some_and(|m| m.is_rtt_surging(now_sec));

            let mut shared_blocked = false;
            let mut offload_target: Option<String> = None;
            for &(cand, cand_score) in ranking() {
                if cand == incumbent {
                    continue;
                }
                let Some(cm) = g.nodes.get(cand) else {
                    continue;
                };
                if cm.error_ewma >= 0.25 || cm.is_approaching_ceiling(now_sec) {
                    continue;
                }
                if cand_score > inc_score * 2.5 + 90.0 {
                    continue;
                }
                if inc_surging && cm.is_rtt_surging(now_sec) {
                    shared_blocked = true;
                    continue;
                }
                offload_target = Some(cand.clone());
                break;
            }
            if let Some(target_node) = offload_target {
                g.decisions_total = g.decisions_total.saturating_add(1);
                g.offloads_total = g.offloads_total.saturating_add(1);
                gs.decisions = gs.decisions.saturating_add(1);
                gs.offloads = gs.offloads.saturating_add(1);
                g.sticky.pin(sticky_key, &target_node, now);
                return Some(SmartDecision {
                    node: target_node,
                    reason: "cross_device_offload",
                    explored: false,
                    offloaded: true,
                    sticky_pin: true,
                });
            }
            if shared_blocked {
                g.shared_bottleneck_suppressed = g.shared_bottleneck_suppressed.saturating_add(1);
                gs.shared_bottleneck_suppressed = gs.shared_bottleneck_suppressed.saturating_add(1);
            }
        }

        // 5. Thompson Sampling with explicit 3–5% exploration budget (token bucket + rate ceiling).
        let (eligible, explorations, tokens_avail) = {
            gs.explore_tokens = (gs.explore_tokens + 0.04).min(2.0);
            (gs.eligible_for_explore, gs.explorations, gs.explore_tokens)
        };
        #[allow(clippy::cast_precision_loss)]
        let projected_rate = (explorations + 1) as f64 / (eligible + 1) as f64;
        // Allow up to 2 cold-start probes via initial tokens before steady-state rate check;
        // once `eligible >= 25`, enforce the strict <= 4.5% steady-state rate ceiling.
        let budget_allows = candidates.len() >= 2
            && tokens_avail >= 1.0
            && (eligible < 25 || projected_rate <= EXPLORE_MAX_RATE);

        let mut chosen = incumbent;
        let mut explored = false;
        if budget_allows {
            // Cold-start priority: if an alternate candidate still has zero real observations
            // and we have cold-start tokens, sample it directly once so stale probe hints cannot
            // trap the incumbent on a slow node.
            if let Some(unmeasured) = candidates
                .iter()
                .find(|c| *c != incumbent && g.nodes.get(*c).is_none_or(|m| m.rtt_samples == 0))
            {
                chosen = unmeasured;
                explored = true;
            } else {
                // Draw Gaussian posterior samples for every candidate.
                let mut best_draw = f32::MAX;
                let mut draw_winner = incumbent;
                for &(cand, mean) in ranking() {
                    let std = g
                        .nodes
                        .get(cand)
                        .map_or(45.0, |m| m.posterior_std_ms(now_sec));
                    let z = g.rng.next_normal_f32();
                    let draw = (mean + z * std).max(1.0);
                    if draw < best_draw {
                        best_draw = draw;
                        draw_winner = cand;
                    }
                }
                if draw_winner == incumbent {
                    // Keep exploration rate healthy (~3–4%) when a stale candidate exists
                    // and rate has fallen below 3.2%.
                    #[allow(clippy::cast_precision_loss)]
                    let cur_rate = if eligible > 0 {
                        explorations as f64 / eligible as f64
                    } else {
                        0.0
                    };
                    if (incumbent_changed || (eligible >= 20 && cur_rate < 0.032))
                        && let Some(probe_cand) = candidates
                            .iter()
                            .filter(|c| *c != incumbent)
                            .min_by_key(|c| g.nodes.get(*c).map_or(0, |m| m.last_updated_sec))
                    {
                        chosen = probe_cand;
                        explored = true;
                    }
                } else {
                    chosen = draw_winner;
                    explored = true;
                }
            }
        }

        g.decisions_total = g.decisions_total.saturating_add(1);
        g.eligible_explore_total = g.eligible_explore_total.saturating_add(1);
        if explored {
            g.explorations_total = g.explorations_total.saturating_add(1);
        }
        {
            gs.decisions = gs.decisions.saturating_add(1);
            gs.eligible_for_explore = gs.eligible_for_explore.saturating_add(1);
            if explored {
                gs.explorations = gs.explorations.saturating_add(1);
                gs.explore_tokens = (gs.explore_tokens - 1.0).max(0.0);
            }
        }
        // Only pin sticky on non-exploratory decisions so a single exploration probe never traps
        // subsequent requests for that domain on a worse node for 10 minutes!
        if !explored {
            g.sticky.pin(sticky_key, chosen, now);
        }

        Some(SmartDecision {
            node: chosen.clone(),
            reason: if explored {
                "thompson_explore"
            } else {
                "incumbent"
            },
            explored,
            offloaded: false,
            sticky_pin: !explored,
        })
    }

    /// Marks the start of an active proxied flow on `node`.
    pub fn on_flow_start(&self, node: &str) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now_sec = now_epoch_secs();
        let m = g
            .nodes
            .entry(node.to_owned())
            .or_insert_with(|| NodeModel::new(node, None, now_sec));
        m.active_flows = m.active_flows.saturating_add(1);
    }

    /// Feeds incremental live bytes transferred on an active flow (for real-time cross-device
    /// saturation detection while a large download is still in flight).
    pub fn on_flow_live_bytes(&self, node: &str, delta_bytes: u64, crossed_bulk_now: bool) {
        self.on_flow_live_bytes_at(node, delta_bytes, crossed_bulk_now, now_epoch_secs());
    }

    pub fn on_flow_live_bytes_at(
        &self,
        node: &str,
        delta_bytes: u64,
        crossed_bulk_now: bool,
        now_sec: u64,
    ) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(m) = g.nodes.get_mut(node) {
            m.record_live_bytes(now_sec, delta_bytes);
            if crossed_bulk_now {
                m.active_bulk_flows = m.active_bulk_flows.saturating_add(1);
            }
        }
    }

    /// Marks the end of an active proxied flow on `node`.
    pub fn on_flow_end(&self, node: &str, was_bulk: bool) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(m) = g.nodes.get_mut(node) {
            m.active_flows = m.active_flows.saturating_sub(1);
            if was_bulk {
                m.active_bulk_flows = m.active_bulk_flows.saturating_sub(1);
            }
        }
    }

    /// Records a completed proxied flow observation:
    /// - `open_to_first_down_ms`: handshake-free `stream_open_sent -> first_down_byte` (ms).
    /// - `bytes_down` + `transfer_secs`: contributes to throughput ONLY when `bytes_down > 1 MiB`.
    /// - `succeeded`: feeds node reliability EWMA.
    pub fn observe_flow(
        &self,
        node: &str,
        open_to_first_down_ms: Option<f32>,
        bytes_down: u64,
        transfer_secs: f32,
        succeeded: bool,
    ) {
        self.observe_flow_at(
            node,
            open_to_first_down_ms,
            bytes_down,
            transfer_secs,
            succeeded,
            now_epoch_secs(),
            current_hour_slot(),
        );
    }

    /// Deterministic clock-injected variant of [`Self::observe_flow`] for unit testing.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_flow_at(
        &self,
        node: &str,
        open_to_first_down_ms: Option<f32>,
        bytes_down: u64,
        transfer_secs: f32,
        succeeded: bool,
        now_sec: u64,
        hour: usize,
    ) {
        if node.is_empty() || matches!(node, "DIRECT" | "REJECT" | "REJECT-DROP") {
            return;
        }
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !g.nodes.contains_key(node)
            && g.nodes.len() >= MAX_TRACKED_NODES
            && let Some(evict) = g
                .nodes
                .iter()
                .min_by_key(|(_, m)| m.last_updated_sec)
                .map(|(k, _)| k.clone())
        {
            g.nodes.remove(&evict);
        }
        let hour = hour % 24;
        let m = g
            .nodes
            .entry(node.to_owned())
            .or_insert_with(|| NodeModel::new(node, open_to_first_down_ms, now_sec));

        let prev_updated = m.last_updated_sec;
        m.last_updated_sec = now_sec;
        let err_val = if succeeded { 0.0 } else { 1.0 };
        m.error_ewma = m.error_ewma * (1.0 - ERROR_ALPHA) + err_val * ERROR_ALPHA;

        if let Some(raw_ms) = open_to_first_down_ms
            && raw_ms.is_finite()
            && raw_ms > 0.0
        {
            let ms = raw_ms.clamp(0.5, 5000.0);
            if m.rtt_samples == 0 {
                m.fast_rtt_ms = ms;
                m.baseline_rtt_ms = ms;
                m.fast_var_ms2 = (ms * 0.25).powi(2).clamp(25.0, 1600.0);
            } else {
                let diff = ms - m.fast_rtt_ms;
                // When a candidate was idle/stale (e.g. only sampled by 3–5% exploration probes),
                // boost EWMA responsiveness so genuine node recoveries are detected within 1–2
                // probes rather than lagging behind stale history.
                let stale_secs = now_sec.saturating_sub(prev_updated);
                let alpha = if stale_secs >= 15 {
                    0.55
                } else {
                    FAST_RTT_ALPHA
                };
                m.fast_rtt_ms += alpha * diff;
                m.fast_var_ms2 = (m.fast_var_ms2 * (1.0 - FAST_VAR_ALPHA)
                    + diff * diff * FAST_VAR_ALPHA)
                    .clamp(16.0, 250_000.0);
                // Baseline drifts downward fast on clean links, upward very slowly on permanent shifts.
                if ms < m.baseline_rtt_ms {
                    m.baseline_rtt_ms = m.baseline_rtt_ms * 0.7 + ms * 0.3;
                } else {
                    m.baseline_rtt_ms = m.baseline_rtt_ms * 0.995 + ms * 0.005;
                }
            }
            m.rtt_samples = m.rtt_samples.saturating_add(1);
            m.last_rtt_sample = (now_sec, ms);

            // Update 24-hour slot slow EWMA residual bias.
            let residual = (ms - m.fast_rtt_ms).clamp(-150.0, 300.0);
            if m.hour_counts[hour] == 0 {
                m.hour_bias_ms[hour] = residual;
            } else {
                m.hour_bias_ms[hour] =
                    m.hour_bias_ms[hour] * (1.0 - HOUR_BIAS_ALPHA) + residual * HOUR_BIAS_ALPHA;
            }
            m.hour_counts[hour] = m.hour_counts[hour].saturating_add(1);
        }

        // Throughput is recorded STRICTLY for flows > 1 MiB.
        if succeeded && bytes_down > THROUGHPUT_MIN_BYTES && transfer_secs >= 0.02 {
            #[allow(clippy::cast_precision_loss)]
            let kbps =
                ((bytes_down as f32 * 8.0) / (transfer_secs * 1000.0)).clamp(10.0, 2_000_000.0);
            if m.throughput_samples == 0 {
                m.throughput_kbps_ewma = kbps;
                m.throughput_peak_kbps = kbps;
            } else {
                m.throughput_kbps_ewma =
                    m.throughput_kbps_ewma * (1.0 - THROUGHPUT_ALPHA) + kbps * THROUGHPUT_ALPHA;
                if kbps > m.throughput_peak_kbps {
                    m.throughput_peak_kbps = kbps;
                } else {
                    // Gently decay historical peak so permanent ISP downgrades still trigger offload.
                    m.throughput_peak_kbps = m.throughput_peak_kbps * 0.995 + kbps * 0.005;
                }
            }
            m.throughput_samples = m.throughput_samples.saturating_add(1);
        }
    }

    /// Feeds TCP transport-layer retransmission degradation (`delta_retrans` observed during a
    /// single proxied flow of `bytes` total payload) into the WP7 model so `url-test` groups
    /// steer away from silently lossy ("zombie-alive") nodes during peak congestion.
    ///
    /// Strictly bounded within `MAX_TRACKED_NODES` (`< 256 KiB` RAM) and only consulted by
    /// `url-test` groups (`select` / `fallback` groups are unaffected).
    pub fn observe_transport_retrans(&self, node: &str, delta_retrans: u32, bytes: u64) {
        self.observe_transport_retrans_at(node, delta_retrans, bytes, now_epoch_secs());
    }

    /// Deterministic clock-injected variant of [`Self::observe_transport_retrans`] for unit tests.
    pub fn observe_transport_retrans_at(
        &self,
        node: &str,
        delta_retrans: u32,
        bytes: u64,
        now_sec: u64,
    ) {
        if delta_retrans == 0
            || node.is_empty()
            || matches!(node, "DIRECT" | "REJECT" | "REJECT-DROP")
        {
            return;
        }
        #[allow(clippy::cast_precision_loss)]
        let est_packets = ((bytes / 1400).max(4)) as f32;
        #[allow(clippy::cast_precision_loss)]
        let retrans_ratio = (delta_retrans as f32) / est_packets;
        // Ignore negligible single-packet retransmits on multi-megabyte transfers; penalize
        // genuine interactive loss (`>= 3` retrans or `>= 2` retrans at `>= 2%` packet loss).
        if delta_retrans < 3 && !(delta_retrans >= 2 && retrans_ratio >= 0.02) {
            return;
        }
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !g.nodes.contains_key(node)
            && g.nodes.len() >= MAX_TRACKED_NODES
            && let Some(evict) = g
                .nodes
                .iter()
                .min_by_key(|(_, m)| m.last_updated_sec)
                .map(|(k, _)| k.clone())
        {
            g.nodes.remove(&evict);
        }
        let m = g
            .nodes
            .entry(node.to_owned())
            .or_insert_with(|| NodeModel::new(node, None, now_sec));
        #[allow(clippy::cast_precision_loss)]
        let abs_sev = ((delta_retrans as f32) / 10.0).clamp(0.10, 1.0);
        let rate_sev = (retrans_ratio * 8.0).clamp(0.0, 1.0);
        let severity = abs_sev.max(rate_sev).clamp(0.10, 1.0);
        m.error_ewma = (m.error_ewma + severity * 0.22).min(0.95);
        #[allow(clippy::cast_precision_loss)]
        let rtt_bump = ((delta_retrans as f32) * 8.0).min(120.0);
        m.fast_rtt_ms = (m.fast_rtt_ms + rtt_bump).min(5000.0);
        m.last_updated_sec = now_sec;
    }

    /// Clears transient sticky pins and failure markers on network handoff while preserving
    /// long-term 24-hour learned priors.
    pub fn on_network_change(&self) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.sticky = StickyTable::default();
        for m in g.nodes.values_mut() {
            m.error_ewma *= 0.25;
            m.active_flows = 0;
            m.active_bulk_flows = 0;
            m.live_bytes_buckets = [(0, 0); 4];
        }
    }

    /// Estimates heap + struct memory footprint in bytes (guaranteed `< 256 KiB`).
    #[must_use]
    pub fn estimated_memory_bytes(&self) -> usize {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::estimate_mem_inner(&g)
    }

    fn estimate_mem_inner(g: &Inner) -> usize {
        let node_fixed = std::mem::size_of::<NodeModel>() + 32;
        let nodes_bytes: usize = g.nodes.keys().map(|k| node_fixed + k.capacity()).sum();
        // In addition to the value, account for both links in the LRU ring.
        let sticky_fixed = std::mem::size_of::<StickyEntry>()
            + std::mem::size_of::<StickyKey<String>>()
            + 2 * std::mem::size_of::<usize>();
        let sticky_bytes: usize = g
            .sticky
            .entries
            .iter()
            .map(|(key, v)| {
                sticky_fixed + key.domain.capacity() + key.group.capacity() + v.node.capacity()
            })
            .sum();
        let group_fixed = std::mem::size_of::<GroupSmartState>() + 32;
        let groups_bytes: usize = g
            .groups
            .iter()
            .map(|(k, v)| {
                group_fixed + k.capacity() + v.incumbent.as_ref().map_or(0, String::capacity)
            })
            .sum();
        nodes_bytes + sticky_bytes + groups_bytes
    }

    /// Builds a serializable telemetry & 24h × Node heatmap snapshot.
    #[allow(clippy::too_many_lines)]
    #[must_use]
    pub fn snapshot(&self, enabled: bool, known_nodes: &[String]) -> SmartRouteSnapshot {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mem = Self::estimate_mem_inner(&g);
        let hour = u8::try_from(current_hour_slot()).unwrap_or(0);

        let mut group_names: Vec<&String> = g.groups.keys().collect();
        group_names.sort();
        let groups = group_names
            .into_iter()
            .map(|name| {
                let gs = &g.groups[name];
                #[allow(clippy::cast_precision_loss)]
                let rate = if gs.eligible_for_explore > 0 {
                    ((gs.explorations as f64 * 100.0) / gs.eligible_for_explore as f64 * 100.0)
                        .round()
                        / 100.0
                } else {
                    0.0
                };
                SmartGroupSnapshot {
                    name: name.clone(),
                    incumbent: gs.incumbent.clone(),
                    decisions: gs.decisions,
                    explorations: gs.explorations,
                    explore_rate_pct: rate,
                    sticky_hits: gs.sticky_hits,
                    offloads: gs.offloads,
                    shared_bottleneck_suppressed: gs.shared_bottleneck_suppressed,
                }
            })
            .collect();

        let mut seen = HashSet::new();
        let mut order: Vec<String> = Vec::new();
        for n in known_nodes {
            if seen.insert(n.clone()) {
                order.push(n.clone());
            }
        }
        let mut extra: Vec<String> = g
            .nodes
            .keys()
            .filter(|n| !seen.contains(*n))
            .cloned()
            .collect();
        extra.sort();
        order.extend(extra);

        let heatmap = order
            .into_iter()
            .filter_map(|name| {
                let m = g.nodes.get(&name)?;
                let mut hours_ms = [None; 24];
                for h in 0..24 {
                    if m.hour_counts[h] > 0 {
                        let v = (m.fast_rtt_ms + m.hour_bias_ms[h]).max(0.5);
                        hours_ms[h] = Some((v * 10.0).round() / 10.0);
                    }
                }
                let mut bias_rounded = [0.0f32; 24];
                for h in 0..24 {
                    bias_rounded[h] = (m.hour_bias_ms[h] * 10.0).round() / 10.0;
                }
                Some(NodeHeatmapRow {
                    name,
                    region: m.region.label(),
                    fast_rtt_ms: (m.rtt_samples > 0).then(|| (m.fast_rtt_ms * 10.0).round() / 10.0),
                    throughput_mbps: (m.throughput_samples > 0)
                        .then(|| ((m.throughput_kbps_ewma / 1000.0) * 100.0).round() / 100.0),
                    peak_mbps: (m.throughput_samples > 0)
                        .then(|| ((m.throughput_peak_kbps / 1000.0) * 100.0).round() / 100.0),
                    error_rate_pct: (m.error_ewma * 1000.0).round() / 10.0,
                    samples: m.rtt_samples,
                    active_flows: m.active_flows,
                    active_bulk_flows: m.active_bulk_flows,
                    hours_ms,
                    hour_bias_ms: bias_rounded,
                    hour_counts: m.hour_counts,
                })
            })
            .collect();

        #[allow(clippy::cast_precision_loss)]
        let explore_rate_pct = if g.eligible_explore_total > 0 {
            ((g.explorations_total as f64 * 100.0) / g.eligible_explore_total as f64 * 100.0)
                .round()
                / 100.0
        } else {
            0.0
        };

        SmartRouteSnapshot {
            enabled,
            memory_bytes: mem,
            memory_budget_bytes: SMART_ROUTE_MAX_MEMORY_BYTES,
            tracked_nodes: g.nodes.len(),
            sticky_entries: g.sticky.entries.len(),
            decisions_total: g.decisions_total,
            eligible_explore_total: g.eligible_explore_total,
            explorations_total: g.explorations_total,
            explore_rate_pct,
            sticky_hits_total: g.sticky_hits_total,
            offloads_total: g.offloads_total,
            shared_bottleneck_suppressed: g.shared_bottleneck_suppressed,
            current_hour: hour,
            groups,
            heatmap,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn site_key_matches_original_suffix_rules_and_borrows_normalized_names() {
        for (host, expected) in [
            ("WWW.BBC.Co.UK.", "bbc.co.uk"),
            ("sub.api.site.com.cn", "site.com.cn"),
            ("  ..a..b.C..  ", "b.c"),
            ("", ""),
            ("local", "local"),
            ("host.example", "host.example"),
            ("2001:DB8::1", "2001:db8::1"),
            ("::ffff:192.0.2.1", "::ffff:192.0.2.1"),
            ("192.0.2.1", "192.0.2.1"),
            ("..192.0.2.1", "2.1"),
        ] {
            assert_eq!(site_key(host), expected);
        }
        assert!(matches!(site_key("api.a.co.uk"), Cow::Borrowed("a.co.uk")));
    }

    #[test]
    fn sticky_table_evicts_expired_before_unused_and_keeps_absolute_pin_lifetime() {
        let mut table = StickyTable::default();
        let key = |i: u32| StickyKey {
            group: "auto",
            client_ip: Some(IpAddr::V4(i.into())),
            domain: "one.example",
        };
        let now = Instant::now();
        table.pin(key(0), "first", now);
        for i in 1..MAX_STICKY_ENTRIES as u32 {
            table.pin(key(i), "other", now + Duration::from_secs(1));
        }
        assert_eq!(
            table.entries.get(&key(0)).unwrap().expires_at,
            now + STICKY_TTL
        );
        table.pin(key(999), "new", now + STICKY_TTL);
        assert!(table.entries.peek(&key(0)).is_none());
        assert!(table.entries.get(&key(1)).is_some());
        table.pin(key(1000), "next", now + STICKY_TTL);
        assert!(table.entries.peek(&key(1)).is_some());
        assert!(table.entries.peek(&key(2)).is_none());
        assert_eq!(table.entries.len(), MAX_STICKY_ENTRIES);
    }

    #[test]
    fn wp7_etld_ai_sticky_and_zero_exploration_for_ai_and_at_sticky() {
        assert_eq!(extract_etld_plus_1("api.sub.openai.com"), "openai.com");
        assert_eq!(extract_etld_plus_1("shop.bbc.co.uk."), "bbc.co.uk");
        assert_eq!(extract_etld_plus_1("1.1.1.1"), "1.1.1.1");
        assert!(is_ai_domain("chatgpt.com", "chatgpt.com"));
        assert!(is_ai_domain("gemini.google.com", "google.com"));
        assert!(!is_ai_domain("www.google.com", "google.com"));

        let eng = SmartRouteEngine::new_with_seed(42);
        let cands = vec!["hk-1".to_owned(), "jp-1".to_owned(), "us-1".to_owned()];
        let hints = HashMap::new();
        let t0 = Instant::now();
        // Train hk-1 as best node.
        for _ in 0..8 {
            eng.observe_flow_at("hk-1", Some(22.0), 64_000, 0.1, true, 1000, 20);
            eng.observe_flow_at("jp-1", Some(85.0), 64_000, 0.2, true, 1000, 20);
            eng.observe_flow_at("us-1", Some(160.0), 64_000, 0.3, true, 1000, 20);
        }

        // 200 AI + @sticky decisions across many clients/domains: ZERO explorations allowed!
        for i in 0..100u8 {
            let ip = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10 + i)));
            let d_ai = eng
                .select_node_at(
                    "Auto",
                    &cands,
                    &hints,
                    ip,
                    "api.openai.com",
                    false,
                    t0,
                    1000,
                    20,
                )
                .unwrap();
            assert!(!d_ai.explored, "AI domain must never explore");
            let d_st = eng
                .select_node_at(
                    "Auto",
                    &cands,
                    &hints,
                    ip,
                    &format!("bank{i}.example.com"),
                    true,
                    t0,
                    1000,
                    20,
                )
                .unwrap();
            assert!(!d_st.explored, "@sticky rule must never explore");
        }
        let snap = eng.snapshot(true, &cands);
        assert_eq!(snap.explorations_total, 0);

        // Same (client_ip, eTLD+1) stays pinned to identical exit across subdomains for 10 minutes!
        let dev = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 55)));
        let first = eng
            .select_node_at(
                "Auto",
                &cands,
                &hints,
                dev,
                "www.github.com",
                false,
                t0,
                1000,
                20,
            )
            .unwrap();
        for sec in [10u64, 120, 300, 599] {
            let next = eng
                .select_node_at(
                    "Auto",
                    &cands,
                    &hints,
                    dev,
                    "api.github.com",
                    false,
                    t0 + Duration::from_secs(sec),
                    1000 + sec,
                    20,
                )
                .unwrap();
            assert_eq!(next.node, first.node, "sticky pin changed at t={sec}s");
            assert!(next.sticky_pin);
        }
    }

    #[test]
    fn wp7_thompson_explore_budget_within_3_to_5_pct_and_hysteresis() {
        let eng = SmartRouteEngine::new_with_seed(777);
        let cands = vec![
            "node-a".to_owned(),
            "node-b".to_owned(),
            "node-c".to_owned(),
        ];
        let hints = HashMap::new();
        let t0 = Instant::now();
        for _ in 0..10 {
            eng.observe_flow_at("node-a", Some(25.0), 2_000_000, 0.2, true, 1000, 14);
            eng.observe_flow_at("node-b", Some(85.0), 2_000_000, 0.8, true, 1000, 14);
            eng.observe_flow_at("node-c", Some(150.0), 2_000_000, 1.5, true, 1000, 14);
        }
        // 400 unique (client, domain) decisions -> exploration rate strictly in [3%, 5%]!
        for i in 0..400u32 {
            let host = format!("site{i}.example.org");
            let ip = Some(IpAddr::V4(Ipv4Addr::new(
                10,
                0,
                (i / 250) as u8,
                (i % 250) as u8,
            )));
            let _ = eng.select_node_at(
                "Auto",
                &cands,
                &hints,
                ip,
                &host,
                false,
                t0,
                1000 + u64::from(i),
                14,
            );
        }
        let snap = eng.snapshot(true, &cands);
        assert!(
            (3.0..=5.0).contains(&snap.explore_rate_pct),
            "expected explore rate in 3..5%, got {}%",
            snap.explore_rate_pct
        );

        // Throughput ignores flows <= 1 MiB and records flows > 1 MiB.
        let eng2 = SmartRouteEngine::new_with_seed(1);
        eng2.observe_flow_at("node-a", Some(20.0), 500_000, 0.1, true, 100, 10);
        let s1 = eng2.snapshot(true, &["node-a".to_owned()]);
        assert_eq!(s1.heatmap[0].throughput_mbps, None);
        eng2.observe_flow_at("node-a", Some(20.0), 2_000_000, 0.5, true, 101, 10);
        let s2 = eng2.snapshot(true, &["node-a".to_owned()]);
        assert!(s2.heatmap[0].throughput_mbps.unwrap() > 30.0);
    }

    #[test]
    fn wp7_cross_device_offload_and_shared_bottleneck_suppression() {
        let eng = SmartRouteEngine::new_with_seed(99);
        let cands = vec!["node-a".to_owned(), "node-b".to_owned()];
        let hints = HashMap::new();
        let t0 = Instant::now();
        // Both nodes healthy with 50 Mbps peak; node-a slightly faster (20 ms vs 30 ms).
        for _ in 0..6 {
            eng.observe_flow_at("node-a", Some(20.0), 5_000_000, 0.8, true, 1000, 12);
            eng.observe_flow_at("node-b", Some(30.0), 5_000_000, 0.8, true, 1000, 12);
        }
        // Establish incumbent on node-a.
        let dev1 = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 11)));
        let d1 = eng
            .select_node_at(
                "Auto",
                &cands,
                &hints,
                dev1,
                "dl1.example.com",
                false,
                t0,
                1005,
                12,
            )
            .unwrap();
        assert_eq!(d1.node, "node-a");

        // Saturate node-a with an active bulk flow (~45 Mbps > 72% of 50 Mbps ceiling).
        eng.on_flow_start("node-a");
        eng.on_flow_live_bytes_at("node-a", 5_600_000, true, 1006);

        // Device 2 opens a new flow -> MUST offload to spare runner-up node-b!
        let dev2 = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 12)));
        let d2 = eng
            .select_node_at(
                "Auto",
                &cands,
                &hints,
                dev2,
                "dl2.example.org",
                false,
                t0,
                1006,
                12,
            )
            .unwrap();
        assert_eq!(d2.node, "node-b");
        assert!(d2.offloaded);

        // Now simulate shared home-WAN bottleneck: BOTH node-a and node-b surge in RTT together!
        eng.observe_flow_at("node-a", Some(65.0), 100_000, 0.2, true, 1008, 12);
        eng.observe_flow_at("node-b", Some(85.0), 100_000, 0.2, true, 1008, 12);
        let dev3 = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 13)));
        let d3 = eng
            .select_node_at(
                "Auto",
                &cands,
                &hints,
                dev3,
                "dl3.example.net",
                false,
                t0,
                1008,
                12,
            )
            .unwrap();
        assert!(
            !d3.offloaded,
            "shared bottleneck must suppress cross-node offload"
        );
        let snap = eng.snapshot(true, &cands);
        assert!(snap.shared_bottleneck_suppressed >= 1);
    }

    #[test]
    fn wp7_memory_budget_strictly_below_256_kib_at_full_capacity() {
        let eng = SmartRouteEngine::new_with_seed(123);
        let t0 = Instant::now();
        let mut cands = Vec::new();
        for i in 0..300 {
            let name = format!("🇭🇰 Hong Kong {i:03} · TestNode");
            eng.observe_flow_at(
                &name,
                Some(25.0),
                2_000_000,
                0.3,
                true,
                2000 + i as u64,
                i % 24,
            );
            if i < MAX_TRACKED_NODES {
                cands.push(name);
            }
        }
        let hints = HashMap::new();
        for i in 0..1200u32 {
            let ip = Some(IpAddr::V4(Ipv4Addr::new(
                192,
                168,
                (i / 250) as u8,
                (i % 250) as u8,
            )));
            let host = format!("service{i}.example.com");
            let _ = eng.select_node_at("Auto", &cands[..4], &hints, ip, &host, false, t0, 3000, 15);
        }
        let mem = eng.estimated_memory_bytes();
        assert!(
            mem < SMART_ROUTE_MAX_MEMORY_BYTES,
            "WP7 memory footprint {mem} exceeded 256 KiB budget"
        );
        let snap = eng.snapshot(true, &cands);
        assert!(snap.tracked_nodes <= MAX_TRACKED_NODES);
        assert!(snap.sticky_entries <= MAX_STICKY_ENTRIES);
    }

    #[test]
    fn transport_retrans_penalizes_lossy_zombie_node_and_steers_url_test_away() {
        let eng = SmartRouteEngine::new_with_seed(77);
        let cands = vec!["hk-lossy".to_owned(), "hk-clean".to_owned()];
        let hints = HashMap::new();
        let t0 = Instant::now();

        // Both nodes start with healthy RTTs; hk-lossy is slightly faster and becomes incumbent.
        for i in 0..4u64 {
            eng.observe_flow_at("hk-lossy", Some(28.0), 64_000, 0.1, true, 1000 + i, 20);
            eng.observe_flow_at("hk-clean", Some(38.0), 64_000, 0.1, true, 1000 + i, 20);
        }
        let d0 = eng
            .select_node_at(
                "Auto",
                &cands,
                &hints,
                None,
                "api.github.com",
                true,
                t0,
                1010,
                20,
            )
            .unwrap();
        assert_eq!(d0.node, "hk-lossy");

        // Benign 1-packet retransmit on a 20 MiB bulk download MUST NOT penalize hk-lossy.
        eng.observe_transport_retrans_at("hk-lossy", 1, 20 * 1024 * 1024, 1011);
        let d1 = eng
            .select_node_at(
                "Auto",
                &cands,
                &hints,
                None,
                "clean-check.org",
                true,
                t0,
                1012,
                20,
            )
            .unwrap();
        assert_eq!(d1.node, "hk-lossy");

        // Peak-hour silent packet loss on hk-lossy (high delta_retrans on small interactive flows)
        // penalizes error_ewma and RTT so SmartRoute dethrones hk-lossy in favor of hk-clean!
        eng.observe_transport_retrans_at("hk-lossy", 6, 32_768, 1015);
        eng.observe_transport_retrans_at("hk-lossy", 6, 32_768, 1016);
        let d2 = eng
            .select_node_at(
                "Auto",
                &cands,
                &hints,
                None,
                "fresh-site.net",
                true,
                t0,
                1017,
                20,
            )
            .unwrap();
        assert_eq!(
            d2.node, "hk-clean",
            "severe transport retransmissions must steer url-test away from lossy incumbent"
        );

        // Sustained severe loss (>= 3 flows -> error_ewma >= 0.55) even breaks sticky pins!
        eng.observe_transport_retrans_at("hk-lossy", 6, 32_768, 1018);
        let d3 = eng
            .select_node_at(
                "Auto",
                &cands,
                &hints,
                None,
                "api.github.com",
                true,
                t0,
                1019,
                20,
            )
            .unwrap();
        assert_eq!(
            d3.node, "hk-clean",
            "sustained transport retransmissions must also invalidate unhealthy sticky pins"
        );
        assert!(eng.estimated_memory_bytes() < SMART_ROUTE_MAX_MEMORY_BYTES);
    }
}

#[cfg(test)]
mod voice_tests;
