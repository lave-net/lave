//! WP4 Decision Acceleration: encrypted domestic `DoT` classification cache, adaptive bounded
//! connect-time wait (`p95` capped at `60–80 ms`, zero dual-send), and late-result cache write.
//!
//! Pure local classification — NEVER contacts any proxy node and NEVER replays or dual-sends
//! user traffic.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::{Semaphore, watch};

/// Hard ceiling on concurrent background `GeoIP` `DoT` classification tasks so random-subdomain
/// storms (BT/ad probes) can never flood the `DotMuxLane` channel or Tokio executor.
const MAX_CONCURRENT_GEOIP_BG: usize = 16;

/// Minimum adaptive connect-time GEOIP wait budget (`30 ms`, comfortably covers mainland CN `DoT`).
pub const MIN_GEOIP_WAIT_BUDGET: Duration = Duration::from_millis(30);
/// Default cold-start connect-time GEOIP wait budget before 8 domestic `DoT` samples exist (`40 ms`).
pub const DEFAULT_GEOIP_WAIT_BUDGET: Duration = Duration::from_millis(40);
/// Hard upper ceiling on connect-time GEOIP wait budget (`80 ms`, per Tide WP4 spec).
pub const MAX_GEOIP_WAIT_BUDGET: Duration = Duration::from_millis(80);
/// Maximum TTL returned to LAN clients for `tide_cn_real_ip` real CN IPv4 replies (`60 s`).
pub const MAX_CN_REAL_IP_TTL_SECS: u32 = 60;
/// Classification cache TTL bounds (`15 s ..= 600 s` for `Cn`/`Unknown`; `120 s` floor for
/// `Foreign`/`Mixed` geographic country classification across short 15 s CDN A-record TTLs).
const MIN_CLASS_CACHE_TTL_SECS: u32 = 15;
const MIN_FOREIGN_CLASS_TTL_SECS: u32 = 120;
const MAX_CLASS_CACHE_TTL_SECS: u32 = 600;
/// Sliding sample window for adaptive domestic `DoT` p95 estimation.
const LATENCY_SAMPLE_WINDOW: usize = 64;

/// Platform-tuned LRU capacity for the WP4 `GeoIP` classification cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeoAccelPolicy {
    pub max_entries: usize,
}

impl GeoAccelPolicy {
    /// `OpenWrt` soft-router capacity (`8192` classified domains).
    #[must_use]
    pub const fn openwrt() -> Self {
        Self { max_entries: 8192 }
    }

    /// iOS Network Extension memory-bounded capacity (`1024` classified domains).
    #[must_use]
    pub const fn ios() -> Self {
        Self { max_entries: 1024 }
    }
}

impl Default for GeoAccelPolicy {
    fn default() -> Self {
        Self::openwrt()
    }
}

/// Pure-local geographic classification of a domain resolved via encrypted domestic `DoT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DomainGeoClass {
    /// All resolved `A` records are public, routable mainland-China IPv4 addresses.
    Cn,
    /// Resolved `A` records contain no CN addresses (or contain non-routable/poisoned bogon IPs).
    Foreign,
    /// Resolved `A` records contain both CN and non-CN public IPv4 addresses (routes to Proxy).
    Mixed,
    /// Lookup returned NXDOMAIN/NODATA or errored.
    Unknown,
}

/// Cached WP4 geographic classification record for a normalized domain name.
#[derive(Debug, Clone)]
pub struct GeoClassRecord {
    pub class: DomainGeoClass,
    /// Validated IPv4 `A` answers returned by encrypted domestic `DoT`.
    pub ipv4s: Vec<Ipv4Addr>,
    /// Primary IP passed to rule evaluation when classified.
    pub primary_ip: Option<IpAddr>,
    /// Strictly `true` only when resolved via encrypted domestic `DoT` (`tls://`).
    pub from_encrypted_upstream: bool,
    pub ttl_secs: u32,
    pub expires_at: Instant,
    pub last_used: u64,
}

impl GeoClassRecord {
    /// Remaining TTL clamped to `1..=60` seconds for `tide_cn_real_ip` client responses.
    #[must_use]
    pub fn remaining_real_ip_ttl(&self, now: Instant) -> u32 {
        let rem = self
            .expires_at
            .saturating_duration_since(now)
            .as_secs()
            .clamp(1, u64::from(MAX_CN_REAL_IP_TTL_SECS));
        rem as u32
    }
}

/// Outcome of connect-time bounded wait on a `NeedsAddress` domain.
#[derive(Debug, Clone)]
pub enum BoundedGeoWaitOutcome {
    /// Immediate cache hit (`0 µs` wait).
    CacheHit(GeoClassRecord),
    /// In-flight DNS/connect classification finished within the bounded budget.
    Resolved {
        record: GeoClassRecord,
        wait_us: u64,
    },
    /// Bounded wait expired (`≤ 80 ms`); caller MUST route to Proxy with zero dual-send.
    /// The detached background lookup continues and writes its late result into the cache only.
    TimedOut { wait_us: u64 },
}

/// Telemetry snapshot for WP4 decision acceleration (`/api/v1/telemetry`).
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoAccelSnapshot {
    pub enabled: bool,
    pub cn_real_ip_enabled: bool,
    pub cache_entries: usize,
    pub cache_capacity: usize,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub bg_started: u64,
    pub wait_hit: u64,
    pub wait_timeout: u64,
    pub late_cache_writes: u64,
    pub cn_real_ip_replies: u64,
    pub direct_promotions: u64,
    pub dot_queries: u64,
    pub dot_errors: u64,
    pub dot_reconnects: u64,
    pub dot_p95_ms: Option<f64>,
    pub adaptive_budget_ms: u64,
    pub class_cn: u64,
    pub class_foreign: u64,
    pub class_mixed: u64,
    pub class_unknown: u64,
}

/// Returns `true` iff `ip` is a public globally routable IPv4 address (rejecting loopback,
/// RFC 1918 private, CGNAT `100.64.0.0/10`, link-local, Fake-IP/benchmark `198.18.0.0/15`,
/// documentation, multicast, broadcast, and `0.0.0.0/8` bogon poison answers).
#[must_use]
pub const fn is_public_routable_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return false;
    }
    if a == 100 && (b & 0xC0) == 64 {
        return false; // 100.64.0.0/10 CGNAT
    }
    if a == 169 && b == 254 {
        return false; // link-local
    }
    if a == 172 && (b & 0xF0) == 16 {
        return false; // 172.16.0.0/12
    }
    if a == 192 && b == 168 {
        return false; // 192.168.0.0/16
    }
    if a == 192 && b == 0 && (c == 0 || c == 2) {
        return false; // IETF protocol / TEST-NET-1
    }
    if a == 198 && (b == 18 || b == 19) {
        return false; // 198.18.0.0/15 benchmark / Fake-IP
    }
    if a == 198 && b == 51 && c == 100 {
        return false; // TEST-NET-2
    }
    if a == 203 && b == 0 && c == 113 {
        return false; // TEST-NET-3
    }
    true
}

/// Classifies a set of IPv4 `A` records using a caller-supplied CN `GeoIP` predicate.
///
/// Safety rule: any non-public / bogon IPv4 immediately forces [`DomainGeoClass::Foreign`] so
/// DNS poisoning (`0.0.0.0`, `127.0.0.1`, RFC1918, etc.) can NEVER be misclassified as `CN`.
#[must_use]
pub fn classify_ipv4s<F>(ips: &[Ipv4Addr], is_cn: F) -> DomainGeoClass
where
    F: Fn(IpAddr) -> bool,
{
    if ips.is_empty() {
        return DomainGeoClass::Unknown;
    }
    let mut cn_count = 0usize;
    let mut non_cn_count = 0usize;
    for &ip in ips {
        if !is_public_routable_v4(ip) {
            return DomainGeoClass::Foreign;
        }
        if is_cn(IpAddr::V4(ip)) {
            cn_count += 1;
        } else {
            non_cn_count += 1;
        }
    }
    match (cn_count, non_cn_count) {
        (c, 0) if c > 0 => DomainGeoClass::Cn,
        (0, f) if f > 0 => DomainGeoClass::Foreign,
        (c, f) if c > 0 && f > 0 => DomainGeoClass::Mixed,
        _ => DomainGeoClass::Unknown,
    }
}

struct InflightEntry {
    token: u64,
    started_at: Instant,
    rx: watch::Receiver<Option<GeoClassRecord>>,
    timed_out_waiters: Arc<AtomicU64>,
}

struct CacheInner {
    entries: HashMap<String, GeoClassRecord>,
    inflight: HashMap<String, InflightEntry>,
    latencies_us: VecDeque<u64>,
}

impl CacheInner {
    fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(256),
            inflight: HashMap::with_capacity(64),
            latencies_us: VecDeque::with_capacity(LATENCY_SAMPLE_WINDOW),
        }
    }

    fn record_latency_us(&mut self, us: u64) {
        if us == 0 || us > 5_000_000 {
            return;
        }
        if self.latencies_us.len() >= LATENCY_SAMPLE_WINDOW {
            self.latencies_us.pop_front();
        }
        self.latencies_us.push_back(us);
    }

    fn p95_us(&self) -> Option<u64> {
        if self.latencies_us.is_empty() {
            return None;
        }
        let mut sorted: Vec<u64> = self.latencies_us.iter().copied().collect();
        sorted.sort_unstable();
        let idx = ((sorted.len() - 1) * 95) / 100;
        Some(sorted[idx])
    }

    fn adaptive_budget(&self) -> Duration {
        if self.latencies_us.len() < 8 {
            return DEFAULT_GEOIP_WAIT_BUDGET;
        }
        let Some(p95) = self.p95_us() else {
            return DEFAULT_GEOIP_WAIT_BUDGET;
        };
        // Give p95 + 10 ms headroom, strictly clamped within [25 ms, 80 ms].
        let budget = Duration::from_micros(p95).saturating_add(Duration::from_millis(10));
        budget.clamp(MIN_GEOIP_WAIT_BUDGET, MAX_GEOIP_WAIT_BUDGET)
    }
}

/// Panic- and cancellation-safe guard removing `inflight[key]` ONLY if it still matches this
/// leader's unique token (never deletes a newer generation's singleflight entry after `clear()`).
struct GeoInflightGuard {
    classifier: Arc<GeoIpClassifier>,
    key: Option<String>,
    token: u64,
}

impl Drop for GeoInflightGuard {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut inner = self
                .classifier
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner
                .inflight
                .get(&key)
                .is_some_and(|e| e.token == self.token)
            {
                inner.inflight.remove(&key);
            }
        }
    }
}

/// WP4 thread-safe LRU classification cache + singleflight coordinator + adaptive wait tracker.
pub struct GeoIpClassifier {
    policy: StdMutex<GeoAccelPolicy>,
    inner: StdMutex<CacheInner>,
    bg_permits: Arc<Semaphore>,
    serial: AtomicU64,
    generation: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    bg_started: AtomicU64,
    wait_hit: AtomicU64,
    wait_timeout: AtomicU64,
    late_cache_writes: AtomicU64,
    cn_real_ip_replies: AtomicU64,
    class_cn: AtomicU64,
    class_foreign: AtomicU64,
    class_mixed: AtomicU64,
    class_unknown: AtomicU64,
}

impl std::fmt::Debug for GeoIpClassifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeoIpClassifier")
            .field("policy", &self.policy())
            .finish_non_exhaustive()
    }
}

impl GeoIpClassifier {
    #[must_use]
    pub fn new(policy: GeoAccelPolicy) -> Self {
        Self {
            policy: StdMutex::new(policy),
            inner: StdMutex::new(CacheInner::new()),
            bg_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_GEOIP_BG)),
            serial: AtomicU64::new(1),
            generation: AtomicU64::new(1),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            bg_started: AtomicU64::new(0),
            wait_hit: AtomicU64::new(0),
            wait_timeout: AtomicU64::new(0),
            late_cache_writes: AtomicU64::new(0),
            cn_real_ip_replies: AtomicU64::new(0),
            class_cn: AtomicU64::new(0),
            class_foreign: AtomicU64::new(0),
            class_mixed: AtomicU64::new(0),
            class_unknown: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn policy(&self) -> GeoAccelPolicy {
        *self
            .policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn set_policy(&self, policy: GeoAccelPolicy) {
        *self
            .policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = policy;
    }

    /// Invalidates all cached classifications (called on network handoff or rule/GeoIP hot-reload).
    pub fn clear(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.entries.clear();
        inner.inflight.clear();
    }

    /// Current cache invalidation generation (bumped on every [`Self::clear`]).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Records a domestic `DoT` query latency observation into the adaptive p95 window.
    pub fn record_dot_latency(&self, elapsed: Duration) {
        let us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record_latency_us(us);
    }

    /// Current adaptive connect-time wait budget (`[25 ms, 80 ms]`, default `60 ms`).
    #[must_use]
    pub fn adaptive_wait_budget(&self) -> Duration {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .adaptive_budget()
    }

    pub fn record_cn_real_ip_reply(&self) {
        self.cn_real_ip_replies.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn normalize_domain(domain: &str) -> String {
        domain.trim().trim_end_matches('.').to_ascii_lowercase()
    }

    /// Returns a fresh cached classification without blocking (updating LRU recency).
    #[must_use]
    pub fn get_fresh(&self, domain: &str) -> Option<GeoClassRecord> {
        let key = Self::normalize_domain(domain);
        if key.is_empty() {
            return None;
        }
        let now = Instant::now();
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(rec) = inner.entries.get_mut(&key) {
            if rec.expires_at > now {
                rec.last_used = self.serial.fetch_add(1, Ordering::Relaxed);
                return Some(rec.clone());
            }
            inner.entries.remove(&key);
        }
        None
    }

    /// Inserts a completed classification into the bounded LRU cache.
    pub fn store(&self, domain: &str, mut record: GeoClassRecord, expected_generation: u64) {
        if self.generation.load(Ordering::Acquire) != expected_generation {
            return;
        }
        let key = Self::normalize_domain(domain);
        if key.is_empty() {
            return;
        }
        let cap = self.policy().max_entries.max(16);
        let min_ttl = match record.class {
            DomainGeoClass::Foreign | DomainGeoClass::Mixed => MIN_FOREIGN_CLASS_TTL_SECS,
            DomainGeoClass::Cn | DomainGeoClass::Unknown => MIN_CLASS_CACHE_TTL_SECS,
        };
        let ttl = record.ttl_secs.clamp(min_ttl, MAX_CLASS_CACHE_TTL_SECS);
        record.ttl_secs = ttl;
        record.expires_at = Instant::now() + Duration::from_secs(u64::from(ttl));
        record.last_used = self.serial.fetch_add(1, Ordering::Relaxed);

        match record.class {
            DomainGeoClass::Cn => self.class_cn.fetch_add(1, Ordering::Relaxed),
            DomainGeoClass::Foreign => self.class_foreign.fetch_add(1, Ordering::Relaxed),
            DomainGeoClass::Mixed => self.class_mixed.fetch_add(1, Ordering::Relaxed),
            DomainGeoClass::Unknown => self.class_unknown.fetch_add(1, Ordering::Relaxed),
        };

        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !inner.entries.contains_key(&key) {
            while inner.entries.len() >= cap {
                // O(1) 16-sample approximated LRU eviction.
                let Some(evict_key) = inner
                    .entries
                    .iter()
                    .take(16)
                    .min_by_key(|(_, v)| v.last_used)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                inner.entries.remove(&evict_key);
            }
        }
        inner.entries.insert(key, record);
    }

    /// Starts a detached singleflight background classification task if `domain` is neither
    /// freshly cached nor already in-flight. Safe to call on DNS fast path (non-blocking).
    pub fn ensure_background_started<F, Fut>(self: &Arc<Self>, domain: &str, classify_fn: F)
    where
        F: FnOnce(String) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Option<(GeoClassRecord, Duration)>> + Send + 'static,
    {
        let key = Self::normalize_domain(domain);
        if key.is_empty() || tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let Ok(permit) = Arc::clone(&self.bg_permits).try_acquire_owned() else {
            return;
        };
        let now = Instant::now();
        let (tx, timed_out_waiters, generation, token) = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.entries.get(&key).is_some_and(|r| r.expires_at > now) {
                return;
            }
            if inner
                .inflight
                .get(&key)
                .is_some_and(|e| e.rx.has_changed().is_ok())
            {
                return;
            }
            let (tx, rx) = watch::channel(None);
            let timed_out_waiters = Arc::new(AtomicU64::new(0));
            let token = self.serial.fetch_add(1, Ordering::Relaxed);
            inner.inflight.insert(
                key.clone(),
                InflightEntry {
                    token,
                    started_at: now,
                    rx,
                    timed_out_waiters: Arc::clone(&timed_out_waiters),
                },
            );
            (
                tx,
                timed_out_waiters,
                self.generation.load(Ordering::Acquire),
                token,
            )
        };

        self.bg_started.fetch_add(1, Ordering::Relaxed);
        self.spawn_leader(
            key,
            tx,
            timed_out_waiters,
            generation,
            token,
            Some(permit),
            classify_fn,
        );
    }

    /// Connect-time bounded wait:
    /// - Fresh cache hit -> returns [`BoundedGeoWaitOutcome::CacheHit`] in `0 µs`.
    /// - In-flight from DNS phase -> waits at most `adaptive_budget - elapsed_since_dns_start`.
    /// - Not yet started -> launches detached background task and waits at most `adaptive_budget`.
    /// - On timeout -> returns [`BoundedGeoWaitOutcome::TimedOut`] WITHOUT cancelling the detached
    ///   task so late conclusions still populate the cache for subsequent connections.
    pub async fn wait_bounded<F, Fut>(
        self: &Arc<Self>,
        domain: &str,
        classify_fn: F,
    ) -> BoundedGeoWaitOutcome
    where
        F: FnOnce(String) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Option<(GeoClassRecord, Duration)>> + Send + 'static,
    {
        let key = Self::normalize_domain(domain);
        if key.is_empty() {
            return BoundedGeoWaitOutcome::TimedOut { wait_us: 0 };
        }
        let wait_t0 = Instant::now();
        let now = Instant::now();

        let (mut rx, started_at, timed_out_waiters, spawn_args) = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(rec) = inner.entries.get_mut(&key) {
                if rec.expires_at > now {
                    rec.last_used = self.serial.fetch_add(1, Ordering::Relaxed);
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    return BoundedGeoWaitOutcome::CacheHit(rec.clone());
                }
                inner.entries.remove(&key);
            }
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
            if let Some(existing) = inner.inflight.get(&key)
                && existing.rx.has_changed().is_ok()
            {
                (
                    existing.rx.clone(),
                    existing.started_at,
                    Arc::clone(&existing.timed_out_waiters),
                    None,
                )
            } else {
                let Ok(permit) = Arc::clone(&self.bg_permits).try_acquire_owned() else {
                    self.wait_timeout.fetch_add(1, Ordering::Relaxed);
                    return BoundedGeoWaitOutcome::TimedOut {
                        wait_us: u64::try_from(wait_t0.elapsed().as_micros()).unwrap_or(u64::MAX),
                    };
                };
                let (tx, rx) = watch::channel(None);
                let tw = Arc::new(AtomicU64::new(0));
                let token = self.serial.fetch_add(1, Ordering::Relaxed);
                inner.inflight.insert(
                    key.clone(),
                    InflightEntry {
                        token,
                        started_at: now,
                        rx: rx.clone(),
                        timed_out_waiters: Arc::clone(&tw),
                    },
                );
                let generation = self.generation.load(Ordering::Acquire);
                (rx, now, tw, Some((tx, generation, token, permit)))
            }
        };

        if let Some((tx, generation, token, permit)) = spawn_args {
            self.bg_started.fetch_add(1, Ordering::Relaxed);
            self.spawn_leader(
                key,
                tx,
                Arc::clone(&timed_out_waiters),
                generation,
                token,
                Some(permit),
                classify_fn,
            );
        }

        // Remaining budget accounts for work already elapsed since DNS triggered the lookup!
        let budget = self.adaptive_wait_budget();
        let remaining = budget.saturating_sub(started_at.elapsed());

        if let Some(rec) = rx.borrow().clone() {
            self.wait_hit.fetch_add(1, Ordering::Relaxed);
            return BoundedGeoWaitOutcome::Resolved {
                record: rec,
                wait_us: u64::try_from(wait_t0.elapsed().as_micros()).unwrap_or(u64::MAX),
            };
        }

        if remaining.is_zero() {
            timed_out_waiters.fetch_add(1, Ordering::Relaxed);
            self.wait_timeout.fetch_add(1, Ordering::Relaxed);
            return BoundedGeoWaitOutcome::TimedOut {
                wait_us: u64::try_from(wait_t0.elapsed().as_micros()).unwrap_or(u64::MAX),
            };
        }

        let awaited = tokio::time::timeout(remaining, async {
            while rx.borrow().is_none() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
            rx.borrow().clone()
        })
        .await;

        let wait_us = u64::try_from(wait_t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        if let Ok(Some(record)) = awaited {
            self.wait_hit.fetch_add(1, Ordering::Relaxed);
            BoundedGeoWaitOutcome::Resolved { record, wait_us }
        } else {
            timed_out_waiters.fetch_add(1, Ordering::Relaxed);
            self.wait_timeout.fetch_add(1, Ordering::Relaxed);
            BoundedGeoWaitOutcome::TimedOut { wait_us }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_leader<F, Fut>(
        self: &Arc<Self>,
        key: String,
        tx: watch::Sender<Option<GeoClassRecord>>,
        timed_out_waiters: Arc<AtomicU64>,
        generation: u64,
        token: u64,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
        classify_fn: F,
    ) where
        F: FnOnce(String) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Option<(GeoClassRecord, Duration)>> + Send + 'static,
    {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let _permit = permit;
            let mut guard = GeoInflightGuard {
                classifier: Arc::clone(&this),
                key: Some(key.clone()),
                token,
            };
            let result = classify_fn(key.clone()).await;
            let published = if let Some((record, elapsed)) = result {
                // Only feed domestic (`Cn`) resolutions into the adaptive domestic DoT p95 window
                // so slow trans-Pacific uncached foreign queries never inflate the wait budget.
                if record.class == DomainGeoClass::Cn {
                    this.record_dot_latency(elapsed);
                }
                this.store(&key, record.clone(), generation);
                if timed_out_waiters.load(Ordering::Relaxed) > 0 {
                    this.late_cache_writes.fetch_add(1, Ordering::Relaxed);
                }
                Some(record)
            } else {
                None
            };
            {
                let mut inner = this
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if inner.inflight.get(&key).is_some_and(|e| e.token == token) {
                    inner.inflight.remove(&key);
                }
                guard.key = None;
            }
            let _ = tx.send(published);
        });
    }

    #[must_use]
    pub fn snapshot(
        &self,
        enabled: bool,
        cn_real_ip_enabled: bool,
        direct_promotions: u64,
        dot_queries: u64,
        dot_errors: u64,
        dot_reconnects: u64,
    ) -> GeoAccelSnapshot {
        let policy = self.policy();
        let (cache_entries, dot_p95_ms, adaptive_budget_ms) = {
            let inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            #[allow(clippy::cast_precision_loss)]
            let p95 = inner
                .p95_us()
                .map(|us| ((us as f64 / 1000.0) * 100.0).round() / 100.0);
            let budget = u64::try_from(inner.adaptive_budget().as_millis()).unwrap_or(80);
            (inner.entries.len(), p95, budget)
        };
        GeoAccelSnapshot {
            enabled,
            cn_real_ip_enabled,
            cache_entries,
            cache_capacity: policy.max_entries,
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            bg_started: self.bg_started.load(Ordering::Relaxed),
            wait_hit: self.wait_hit.load(Ordering::Relaxed),
            wait_timeout: self.wait_timeout.load(Ordering::Relaxed),
            late_cache_writes: self.late_cache_writes.load(Ordering::Relaxed),
            cn_real_ip_replies: self.cn_real_ip_replies.load(Ordering::Relaxed),
            direct_promotions,
            dot_queries,
            dot_errors,
            dot_reconnects,
            dot_p95_ms,
            adaptive_budget_ms,
            class_cn: self.class_cn.load(Ordering::Relaxed),
            class_foreign: self.class_foreign.load(Ordering::Relaxed),
            class_mixed: self.class_mixed.load(Ordering::Relaxed),
            class_unknown: self.class_unknown.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cn_pred(ip: IpAddr) -> bool {
        // Mock CN CIDR: 110.242.0.0/16 & 223.5.0.0/16
        matches!(ip, IpAddr::V4(v4) if matches!(v4.octets()[0], 110 | 223))
    }

    #[test]
    fn wp4_classify_ipv4s_handles_cn_foreign_mixed_unknown_and_rejects_bogons() {
        assert_eq!(classify_ipv4s(&[], cn_pred), DomainGeoClass::Unknown);
        assert_eq!(
            classify_ipv4s(
                &[Ipv4Addr::new(110, 242, 68, 3), Ipv4Addr::new(223, 5, 5, 5)],
                cn_pred
            ),
            DomainGeoClass::Cn
        );
        assert_eq!(
            classify_ipv4s(&[Ipv4Addr::new(142, 250, 190, 4)], cn_pred),
            DomainGeoClass::Foreign
        );
        // Mixed CN + Foreign must classify Mixed (routes to Proxy, never real CN IP).
        assert_eq!(
            classify_ipv4s(
                &[
                    Ipv4Addr::new(110, 242, 68, 3),
                    Ipv4Addr::new(142, 250, 190, 4)
                ],
                cn_pred
            ),
            DomainGeoClass::Mixed
        );
        // Poisoned bogon IPs (0.0.0.0, 127.0.0.1, RFC1918, Fake-IP) must NEVER classify as CN!
        for bogon in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(198, 19, 0, 5),
        ] {
            assert!(!is_public_routable_v4(bogon));
            assert_eq!(
                classify_ipv4s(&[Ipv4Addr::new(110, 242, 68, 3), bogon], cn_pred),
                DomainGeoClass::Foreign
            );
        }
    }

    #[test]
    fn wp4_adaptive_budget_clamps_between_25ms_and_80ms_and_lru_caps_entries() {
        let cls = GeoIpClassifier::new(GeoAccelPolicy { max_entries: 24 });
        assert_eq!(cls.adaptive_wait_budget(), DEFAULT_GEOIP_WAIT_BUDGET);

        // 10 fast 3 ms domestic DoT samples -> p95 + 10ms = 13ms -> clamped to MIN 25 ms.
        for _ in 0..10 {
            cls.record_dot_latency(Duration::from_millis(3));
        }
        assert_eq!(cls.adaptive_wait_budget(), MIN_GEOIP_WAIT_BUDGET);

        // Slow 200 ms samples -> clamped strictly to MAX 80 ms!
        for _ in 0..64 {
            cls.record_dot_latency(Duration::from_millis(200));
        }
        assert_eq!(cls.adaptive_wait_budget(), MAX_GEOIP_WAIT_BUDGET);

        // LRU capacity cap enforced.
        let now = Instant::now();
        let epoch_gen = cls.generation.load(Ordering::Acquire);
        for i in 1u8..=60 {
            cls.store(
                &format!("host-{i}.example.com"),
                GeoClassRecord {
                    class: DomainGeoClass::Cn,
                    ipv4s: vec![Ipv4Addr::new(110, 242, 1, i)],
                    primary_ip: Some(IpAddr::V4(Ipv4Addr::new(110, 242, 1, i))),
                    from_encrypted_upstream: true,
                    ttl_secs: 60,
                    expires_at: now + Duration::from_secs(60),
                    last_used: 0,
                },
                epoch_gen,
            );
        }
        assert!(cls.inner.lock().unwrap().entries.len() <= 24);
    }

    #[tokio::test]
    async fn wp4_bounded_wait_times_out_for_slow_domain_and_late_result_populates_cache() {
        let cls = Arc::new(GeoIpClassifier::new(GeoAccelPolicy::openwrt()));
        // Seed 8 fast 4 ms samples so adaptive budget = MIN_GEOIP_WAIT_BUDGET (30 ms).
        for _ in 0..8 {
            cls.record_dot_latency(Duration::from_millis(4));
        }
        assert_eq!(cls.adaptive_wait_budget(), MIN_GEOIP_WAIT_BUDGET);

        // 1. Slow foreign domain (120 ms) times out at ~30 ms (<= 80 ms) without canceling task.
        let t0 = Instant::now();
        let out = cls
            .wait_bounded("slow-foreign.example", |_| async {
                tokio::time::sleep(Duration::from_millis(120)).await;
                Some((
                    GeoClassRecord {
                        class: DomainGeoClass::Foreign,
                        ipv4s: vec![Ipv4Addr::new(157, 240, 22, 174)],
                        primary_ip: Some(IpAddr::V4(Ipv4Addr::new(157, 240, 22, 174))),
                        from_encrypted_upstream: true,
                        ttl_secs: 120,
                        expires_at: Instant::now() + Duration::from_secs(120),
                        last_used: 0,
                    },
                    Duration::from_millis(120),
                ))
            })
            .await;
        assert!(matches!(out, BoundedGeoWaitOutcome::TimedOut { .. }));
        assert!(t0.elapsed() < Duration::from_millis(75));

        // 2. Wait for detached background task to finish; late result MUST populate cache!
        tokio::time::sleep(Duration::from_millis(140)).await;
        let snap = cls.snapshot(true, true, 0, 0, 0, 0);
        assert_eq!(snap.wait_timeout, 1);
        assert_eq!(snap.late_cache_writes, 1);

        // 3. Second visit hits cache in 0 ms without invoking lookup callback!
        let out2 = cls
            .wait_bounded("slow-foreign.example", |_| async {
                panic!("cached domain must not trigger upstream lookup");
            })
            .await;
        assert!(matches!(
            out2,
            BoundedGeoWaitOutcome::CacheHit(ref r) if r.class == DomainGeoClass::Foreign
        ));
    }
}
