//! Zero-coupling `WanFuse` Schema v1 runtime bridge (`SO_MARK` + `DSCP` + `/var/run/wanfuse/state.json`).
//!
//! Enables **Lave** (L7 domain / SNI / Fake-IP / `AnyTLS` engine) to steer direct and
//! proxy underlay sockets across **`WanFuse`**'s L3/L4 multi-ISP routing tables and dual-path
//! packet bonding (`wf-bond0`) with zero `unsafe` code:
//! - **Same-host (`OpenWrt` / Linux router)**: reads `/var/run/wanfuse/state.json` (lock-free
//!   `ArcSwap` cache with `mtime` check & staleness guard) and applies `SO_MARK` strictly
//!   **before `connect()`** via safe `tokio::net::TcpSocket` + `socket2::SockRef`, plus
//!   DSCP `EF (46)` / `AF21 (18)` on bonding lanes for zero-copy per-packet `QoS` classification.
//! - **Side-router / separate host (macOS / Linux)**: stamps standard Schema v1 IP DSCP
//!   codepoints (`IP_TOS` / `IPV6_TCLASS`) before `connect()`, which `WanFuse`'s LAN-ingress
//!   `dscp_intent_bridge` converts into policy marks and scrubs back to `0` on WAN egress.
//! - **Defense-in-depth failover**: if a targeted physical WAN or ISP tag is offline, or if
//!   bonding is disabled in `WanFuse`, degrades safely to healthy semantic fallbacks (`primary`,
//!   `lowest_latency`, or `balance`) instead of blackholing traffic.

use std::fs::{self, File};
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use lave_core::wrl::WrlEgressIntent;
use serde::{Deserialize, Serialize};
use socket2::{Domain as SockDomain, Protocol, SockAddr, SockRef, Socket, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

/// Default runtime status file written atomically by `wanfused`.
pub const DEFAULT_WANFUSE_STATE_PATH: &str = "/var/run/wanfuse/state.json";

/// Default mark mask and bit-shift matching `WanFuse` `GlobalConfig::default()`.
pub const DEFAULT_WANFUSE_MARK_MASK: u32 = 0x00ff_0000;
pub const DEFAULT_WANFUSE_MARK_SHIFT: u8 = 16;

/// Default Schema v1 DSCP codepoints shared with `WanFuse`.
pub const DSCP_BOND_SMOOTHING: u8 = 46; // EF
pub const DSCP_BOND_DWB: u8 = 18; // AF21
pub const DSCP_INTENT_ISP_AUTO: u8 = 10; // AF11
pub const DSCP_INTENT_LOWEST_LATENCY: u8 = 34; // AF41
pub const DSCP_INTENT_PRIMARY: u8 = 26; // AF31
pub const DSCP_INTENT_BALANCE: u8 = 12; // AF12

const DEFAULT_REFRESH_INTERVAL_MS: u64 = 2_000;
const DEFAULT_MAX_STALE_SECS: u64 = 60;

/// Deployment mode controlling how [`WanFuseBridge`] encodes egress intents onto outbound sockets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WanFuseMode {
    /// Automatically applies `SO_MARK` when fresh local `state.json` is present, and adds DSCP
    /// when `dscp_bridge_enabled` is true (or on bonding lanes for `wf-bond0` `QoS`).
    #[default]
    Auto,
    /// Co-located router mode: always stamps `SO_MARK` (plus DSCP EF/AF21 for bonding lanes).
    SameHostMark,
    /// Separate-host / side-router mode: stamps IP DSCP codepoints without local `SO_MARK`.
    SideRouterDscp,
}

impl WanFuseMode {
    /// Parses CLI / JSON mode strings (`"auto"`, `"mark"`, `"same-host"`, `"dscp"`, `"side-router"`).
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "mark" | "so_mark" | "same-host" | "same_host" | "samehostmark" => {
                Some(Self::SameHostMark)
            }
            "dscp" | "side-router" | "side_router" | "siderouterdscp" => Some(Self::SideRouterDscp),
            _ => None,
        }
    }
}

/// Machine-readable Schema v1 mark & DSCP table exported in `/var/run/wanfuse/state.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WanFuseIntentMarks {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_mark_mask")]
    pub mark_mask: u32,
    #[serde(default = "default_mark_shift")]
    pub mark_shift: u8,
    #[serde(default = "default_isp_auto_mark")]
    pub isp_auto: u32,
    #[serde(default = "default_lowest_latency_mark")]
    pub lowest_latency: u32,
    #[serde(default = "default_primary_mark")]
    pub primary: u32,
    #[serde(default = "default_balance_mark")]
    pub balance: u32,
    #[serde(default = "default_bond_dwb_mark")]
    pub bond_dwb: u32,
    #[serde(default = "default_bond_smoothing_mark")]
    pub bond_smoothing: u32,
    #[serde(default = "default_bond_default_mark")]
    pub bond_default: u32,
    #[serde(default)]
    pub dscp_bridge_enabled: bool,
    #[serde(default)]
    pub cake_qos_bridge_enabled: bool,
    #[serde(default = "default_dscp_bond_smoothing")]
    pub dscp_bond_smoothing: u8,
    #[serde(default = "default_dscp_bond_dwb")]
    pub dscp_bond_dwb: u8,
    #[serde(default = "default_dscp_isp_auto")]
    pub dscp_isp_auto: u8,
    #[serde(default = "default_dscp_lowest_latency")]
    pub dscp_lowest_latency: u8,
    #[serde(default = "default_dscp_primary")]
    pub dscp_primary: u8,
    #[serde(default = "default_dscp_balance")]
    pub dscp_balance: u8,
}

impl Default for WanFuseIntentMarks {
    fn default() -> Self {
        Self {
            schema_version: default_schema_version(),
            mark_mask: default_mark_mask(),
            mark_shift: default_mark_shift(),
            isp_auto: default_isp_auto_mark(),
            lowest_latency: default_lowest_latency_mark(),
            primary: default_primary_mark(),
            balance: default_balance_mark(),
            bond_dwb: default_bond_dwb_mark(),
            bond_smoothing: default_bond_smoothing_mark(),
            bond_default: default_bond_default_mark(),
            dscp_bridge_enabled: false,
            cake_qos_bridge_enabled: false,
            dscp_bond_smoothing: default_dscp_bond_smoothing(),
            dscp_bond_dwb: default_dscp_bond_dwb(),
            dscp_isp_auto: default_dscp_isp_auto(),
            dscp_lowest_latency: default_dscp_lowest_latency(),
            dscp_primary: default_dscp_primary(),
            dscp_balance: default_dscp_balance(),
        }
    }
}

fn default_schema_version() -> u32 {
    1
}
fn default_mark_mask() -> u32 {
    DEFAULT_WANFUSE_MARK_MASK
}
fn default_mark_shift() -> u8 {
    DEFAULT_WANFUSE_MARK_SHIFT
}
fn default_isp_auto_mark() -> u32 {
    0x00f0_0000
}
fn default_lowest_latency_mark() -> u32 {
    0x00f1_0000
}
fn default_primary_mark() -> u32 {
    0x00f2_0000
}
fn default_balance_mark() -> u32 {
    0x00f3_0000
}
fn default_bond_dwb_mark() -> u32 {
    0x00fc_0000
}
fn default_bond_smoothing_mark() -> u32 {
    0x00fd_0000
}
fn default_bond_default_mark() -> u32 {
    0x00fe_0000
}
fn default_dscp_bond_smoothing() -> u8 {
    DSCP_BOND_SMOOTHING
}
fn default_dscp_bond_dwb() -> u8 {
    DSCP_BOND_DWB
}
fn default_dscp_isp_auto() -> u8 {
    DSCP_INTENT_ISP_AUTO
}
fn default_dscp_lowest_latency() -> u8 {
    DSCP_INTENT_LOWEST_LATENCY
}
fn default_dscp_primary() -> u8 {
    DSCP_INTENT_PRIMARY
}
fn default_dscp_balance() -> u8 {
    DSCP_INTENT_BALANCE
}

/// Per-WAN health and mark record deserialized from `WanFuse` `state.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WanFuseWanStatus {
    pub name: String,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub isp: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub mark_value: u32,
    #[serde(default)]
    pub rtt_ms: f64,
    #[serde(default)]
    pub jitter_ms: f64,
    #[serde(default)]
    pub loss_pct: f64,
    #[serde(default)]
    pub quality_score: f64,
    #[serde(default)]
    pub dns_servers: Vec<String>,
}

impl WanFuseWanStatus {
    /// Returns `true` when this WAN is enabled and currently usable (`up` or `degraded`).
    pub fn is_usable(&self) -> bool {
        self.enabled && matches!(self.state.as_str(), "up" | "degraded")
    }
}

/// Bonding status subset deserialized from `WanFuse` `state.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WanFuseBondingStatus {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub tun_name: String,
    #[serde(default)]
    pub relay_addr: String,
}

/// Schema v1 runtime state snapshot written by `wanfused` to `/var/run/wanfuse/state.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WanFuseSnapshot {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub timestamp_unix: u64,
    #[serde(default)]
    pub active_wans: usize,
    #[serde(default)]
    pub total_wans: usize,
    #[serde(default)]
    pub primary_wan: Option<String>,
    #[serde(default)]
    pub lowest_latency_wan: Option<String>,
    #[serde(default)]
    pub intent_marks: Option<WanFuseIntentMarks>,
    #[serde(default)]
    pub wans: Vec<WanFuseWanStatus>,
    #[serde(default)]
    pub bonding: WanFuseBondingStatus,
}

/// Upper bound on `/var/run/wanfuse/state.json` size to guard against memory exhaustion.
const MAX_STATE_FILE_BYTES: u64 = 1024 * 1024;

impl WanFuseSnapshot {
    /// Loads and parses a `WanFuse` `state.json` snapshot from disk (bounded to 1 MiB).
    pub fn from_file(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let meta = file.metadata()?;
        if meta.len() > MAX_STATE_FILE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "wanfuse state.json exceeds 1 MiB limit",
            ));
        }
        Self::from_reader(file)
    }

    fn from_reader(file: File) -> io::Result<Self> {
        let mut raw = String::new();
        file.take(MAX_STATE_FILE_BYTES + 1)
            .read_to_string(&mut raw)?;
        if raw.len() as u64 > MAX_STATE_FILE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "wanfuse state.json exceeds 1 MiB limit",
            ));
        }
        serde_json::from_str(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Returns `true` when `timestamp_unix` is present and within `max_stale_secs` of `now_unix`
    /// (rejects both stale past timestamps and skewed/millisecond future timestamps).
    pub fn is_fresh_at(&self, now_unix: u64, max_stale_secs: u64) -> bool {
        if self.timestamp_unix == 0 {
            return false;
        }
        now_unix.abs_diff(self.timestamp_unix) <= max_stale_secs
    }

    /// Returns the exported [`WanFuseIntentMarks`] table or Schema v1 defaults.
    pub fn marks(&self) -> WanFuseIntentMarks {
        self.intent_marks.unwrap_or_default()
    }
}

/// Low-level socket egress tag applied to outbound TCP/UDP sockets **before `connect()`**.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SocketEgressTag {
    /// Linux `SO_MARK` value (`0x00ff_0000` masked by default in `WanFuse`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub so_mark: Option<u32>,
    /// 6-bit IP DSCP codepoint (`0..=63`), written to `IP_TOS` / `IPV6_TCLASS` as `dscp << 2`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dscp: Option<u8>,
}

impl SocketEgressTag {
    /// Returns `true` when neither `SO_MARK` nor `DSCP` needs to be applied.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.so_mark.is_none() && self.dscp.is_none()
    }

    /// Formats a concise diagnostic label such as `"mark=0x00fd0000,dscp=46"`.
    pub fn display_compact(self) -> Option<String> {
        match (self.so_mark, self.dscp) {
            (Some(m), Some(d)) => Some(format!("mark=0x{m:08x},dscp={d}")),
            (Some(m), None) => Some(format!("mark=0x{m:08x}")),
            (None, Some(d)) => Some(format!("dscp={d}")),
            (None, None) => None,
        }
    }
}

/// Detailed resolution result explaining how a [`WrlEgressIntent`] mapped onto `WanFuse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedEgress {
    pub intent: String,
    pub tag: SocketEgressTag,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mark_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_wan: Option<String>,
    pub fallback_applied: bool,
    pub reason: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub preferred_dns_servers: Vec<String>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    mtime: Option<SystemTime>,
    len: u64,
    ino: u64,
}

impl FileStamp {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        let ino = std::os::unix::fs::MetadataExt::ino(meta);
        #[cfg(not(unix))]
        let ino = 0;
        Self {
            mtime: meta.modified().ok(),
            len: meta.len(),
            ino,
        }
    }
}

#[derive(Debug, Default)]
struct CachedSnapshot {
    snapshot: Option<WanFuseSnapshot>,
    stamp: Option<FileStamp>,
    /// Static snapshots (constructed via `from_snapshot`) never expire or touch the filesystem.
    pinned: bool,
}

/// Lock-free hot-reloading bridge between **Lave** and a local or upstream **`WanFuse`** engine.
pub struct WanFuseBridge {
    state_path: PathBuf,
    mode: WanFuseMode,
    /// Optional base Linux `SO_MARK` bits (e.g. `0x0162` on `OpenWrt` TPROXY/TUN) bitwise-OR'd
    /// into every resolved mark so transparent-proxy loop-bypass bits are ALWAYS preserved.
    base_mark: u32,
    refresh_interval_ms: u64,
    max_stale_secs: u64,
    /// Monotonic time origin so NTP wall-clock jumps backwards never freeze cache refreshes.
    started_at: Instant,
    last_checked_ms: AtomicU64,
    cached: ArcSwap<CachedSnapshot>,
}

impl std::fmt::Debug for WanFuseBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WanFuseBridge")
            .field("state_path", &self.state_path)
            .field("mode", &self.mode)
            .field("base_mark", &format_args!("{:#x}", self.base_mark))
            .field("max_stale_secs", &self.max_stale_secs)
            .finish_non_exhaustive()
    }
}

impl WanFuseBridge {
    /// Creates a live bridge reading `state_path` on demand (cached lock-free via `ArcSwap`).
    pub fn new(state_path: impl Into<PathBuf>, mode: WanFuseMode) -> Self {
        let bridge = Self {
            state_path: state_path.into(),
            mode,
            base_mark: 0,
            refresh_interval_ms: DEFAULT_REFRESH_INTERVAL_MS,
            max_stale_secs: DEFAULT_MAX_STALE_SECS,
            started_at: Instant::now(),
            last_checked_ms: AtomicU64::new(u64::MAX),
            cached: ArcSwap::from_pointee(CachedSnapshot::default()),
        };
        bridge.refresh_now();
        bridge
    }

    /// Creates a deterministic in-memory bridge pinned to `snapshot` (ideal for CLI & tests).
    pub fn from_snapshot(snapshot: WanFuseSnapshot, mode: WanFuseMode) -> Self {
        Self {
            state_path: PathBuf::new(),
            mode,
            base_mark: 0,
            refresh_interval_ms: u64::MAX,
            max_stale_secs: u64::MAX,
            started_at: Instant::now(),
            last_checked_ms: AtomicU64::new(u64::MAX),
            cached: ArcSwap::from_pointee(CachedSnapshot {
                snapshot: Some(snapshot),
                stamp: None,
                pinned: true,
            }),
        }
    }

    /// Configures a base `SO_MARK` (e.g. `0x0162` on `OpenWrt` TPROXY) that is bitwise-OR'd
    /// with every resolved `WanFuse` high-byte mark and also applied to untagged sockets.
    #[must_use]
    pub const fn with_base_mark(mut self, base_mark: u32) -> Self {
        self.base_mark = base_mark;
        self
    }

    /// Returns the configured base `SO_MARK` (`0` when unset).
    pub const fn base_mark(&self) -> u32 {
        self.base_mark
    }

    /// Returns the [`SocketEgressTag`] carrying only `base_mark` for flows without an explicit
    /// `@wan(...)` / `@bond(...)` intent.
    pub const fn base_tag(&self) -> SocketEgressTag {
        SocketEgressTag {
            so_mark: if self.base_mark != 0 {
                Some(self.base_mark)
            } else {
                None
            },
            dscp: None,
        }
    }

    /// Returns the configured deployment mode.
    pub const fn mode(&self) -> WanFuseMode {
        self.mode
    }

    /// Returns the configured `state.json` path.
    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    #[inline]
    fn monotonic_elapsed_ms(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX - 1)
    }

    /// Forces an immediate filesystem reload if not pinned (single fd open to avoid TOCTOU).
    pub fn refresh_now(&self) {
        let cur = self.cached.load();
        if cur.pinned || self.state_path.as_os_str().is_empty() {
            return;
        }
        let now_ms = self.monotonic_elapsed_ms();
        self.last_checked_ms.store(now_ms, Ordering::Release);

        let Ok(file) = File::open(&self.state_path) else {
            if cur.snapshot.is_some() {
                self.cached.store(std::sync::Arc::new(CachedSnapshot {
                    snapshot: None,
                    stamp: None,
                    pinned: false,
                }));
            }
            return;
        };
        let Ok(meta) = file.metadata() else {
            return;
        };
        if meta.len() > MAX_STATE_FILE_BYTES {
            return;
        }
        let stamp = Some(FileStamp::from_metadata(&meta));
        if cur.snapshot.is_some() && cur.stamp == stamp {
            return;
        }
        if let Ok(snap) = WanFuseSnapshot::from_reader(file) {
            self.cached.store(std::sync::Arc::new(CachedSnapshot {
                snapshot: Some(snap),
                stamp,
                pinned: false,
            }));
        }
    }

    /// Returns the latest fresh [`WanFuseSnapshot`], refreshing lazily when `refresh_interval_ms`
    /// has elapsed. Returns `None` if `state.json` is absent or stale beyond `max_stale_secs`.
    pub fn fresh_snapshot(&self) -> Option<WanFuseSnapshot> {
        self.with_fresh(|snap| Some(snap?.clone()))
    }

    fn maybe_refresh(&self) {
        if self.state_path.as_os_str().is_empty() {
            return;
        }
        let now_ms = self.monotonic_elapsed_ms();
        let prev = self.last_checked_ms.load(Ordering::Acquire);
        if prev != u64::MAX && now_ms.saturating_sub(prev) < self.refresh_interval_ms {
            return;
        }
        if self
            .last_checked_ms
            .compare_exchange(prev, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            self.refresh_now();
        }
    }

    /// Resolve against a single generation, borrowing the cached status and WAN strings.
    fn with_fresh<R>(&self, f: impl FnOnce(Option<&WanFuseSnapshot>) -> R) -> R {
        self.maybe_refresh();
        let cur = self.cached.load();
        f(cur
            .snapshot
            .as_ref()
            .filter(|snap| cur.pinned || snap.is_fresh_at(unix_now_secs(), self.max_stale_secs)))
    }

    /// Resolves an intent and formats diagnostic data only for callers that need it.
    pub fn resolve(&self, intent: &WrlEgressIntent) -> ResolvedEgress {
        self.with_fresh(|snap| {
            let plan = self.plan(intent, snap);
            let wan = plan
                .wan
                .and_then(|name| snap?.wans.iter().find(|w| w.name == name && w.is_usable()));
            ResolvedEgress {
                intent: intent.display_wrl(),
                tag: plan.tag,
                mark_hex: plan.tag.so_mark.map(|mark| format!("0x{mark:08x}")),
                resolved_wan: plan.wan.map(str::to_owned),
                fallback_applied: plan.fallback,
                reason: plan.reason.to_owned(),
                preferred_dns_servers: wan.map(|w| w.dns_servers.clone()).unwrap_or_default(),
            }
        })
    }

    /// Dialing does not copy the WAN list, DNS servers or diagnostic strings.
    pub fn resolve_tag(&self, intent: &WrlEgressIntent) -> SocketEgressTag {
        self.with_fresh(|snap| self.plan(intent, snap).tag)
    }

    fn plan<'a>(
        &self,
        intent: &WrlEgressIntent,
        snap: Option<&'a WanFuseSnapshot>,
    ) -> EgressPlan<'a> {
        use WrlEgressIntent as Intent;
        let marks = snap.and_then(|s| s.intent_marks).unwrap_or_default();
        let mut plan = EgressPlan {
            tag: self.base_tag(),
            wan: None,
            fallback: true,
            reason: "WanFuse state.json unavailable or stale; using OS default route",
        };
        if self.mode == WanFuseMode::SideRouterDscp {
            let dscp = marks.side_dscp(intent);
            if dscp > 63 {
                plan.reason = "Invalid WanFuse DSCP codepoint";
                return plan;
            }
            plan.tag.dscp = Some(dscp);
            plan.reason = match intent {
                Intent::WanTarget(_) => {
                    "Schema v1 DSCP cannot pin a physical WAN; using semantic steering"
                }
                Intent::BondFusion | Intent::BondDefault => {
                    "Schema v1 DSCP shares AF21 with bond(dwb)"
                }
                _ => {
                    plan.fallback = false;
                    "WanFuse side-router DSCP intent"
                }
            };
            return plan;
        }
        let Some(snap) = snap else {
            return plan;
        };
        // Lave owns the low 16 bits on OpenWrt. Never let a stale or malformed
        // physical mark turn its outbound bypass into a different routing mark.
        let mask = marks.mark_mask
            & !self.base_mark
            & if self.base_mark & 0xffff != 0 {
                0xffff_0000
            } else {
                u32::MAX
            };
        let emit = self.mode == WanFuseMode::Auto && marks.dscp_bridge_enabled;
        let (selected, dscp, wan, fallback, reason) = marks.local_lane(intent, snap, mask, emit);
        if selected & mask == 0 || dscp.is_some_and(|v| v > 63) {
            plan.reason = "Invalid WanFuse mark or DSCP; using OS default route";
            return plan;
        }
        EgressPlan {
            tag: SocketEgressTag {
                so_mark: Some(self.base_mark | (selected & mask)),
                dscp,
            },
            wan,
            fallback,
            reason,
        }
    }
}

struct EgressPlan<'a> {
    tag: SocketEgressTag,
    wan: Option<&'a str>,
    fallback: bool,
    reason: &'static str,
}

impl WanFuseIntentMarks {
    // Mark, DSCP, WAN label, fallback flag and the static diagnostic share one decision.
    fn local_lane<'a>(
        &self,
        intent: &WrlEgressIntent,
        snap: &'a WanFuseSnapshot,
        mask: u32,
        emit: bool,
    ) -> (u32, Option<u8>, Option<&'a str>, bool, &'static str) {
        use WrlEgressIntent as Intent;
        let primary = snap.primary_wan.as_deref();
        let fastest = snap.lowest_latency_wan.as_deref();
        let tunnel = Some(if snap.bonding.tun_name.is_empty() {
            "wf-bond0"
        } else {
            &snap.bonding.tun_name
        });
        match intent {
            Intent::WanIspAuto => (
                self.isp_auto,
                emit.then_some(self.dscp_isp_auto),
                None,
                false,
                "WanFuse semantic intent: isp_auto",
            ),
            Intent::WanLowestLatency => (
                self.lowest_latency,
                emit.then_some(self.dscp_lowest_latency),
                fastest,
                false,
                "WanFuse semantic intent: lowest_latency",
            ),
            Intent::WanPrimary => (
                self.primary,
                emit.then_some(self.dscp_primary),
                primary,
                false,
                "WanFuse semantic intent: primary",
            ),
            Intent::WanBalance => (
                self.balance,
                emit.then_some(self.dscp_balance),
                None,
                false,
                "WanFuse semantic intent: balance",
            ),
            Intent::WanTarget(target) => match find_usable_wan(snap, target, mask) {
                Some(wan) => (
                    wan.mark_value,
                    None,
                    Some(wan.name.as_str()),
                    false,
                    "Pinned to usable WAN",
                ),
                None => (
                    self.primary,
                    emit.then_some(self.dscp_primary),
                    primary,
                    true,
                    "WAN/ISP offline or unknown; degraded to primary WAN intent",
                ),
            },
            Intent::BondSmoothing if snap.bonding.enabled => (
                self.bond_smoothing,
                Some(self.dscp_bond_smoothing),
                tunnel,
                false,
                "WanFuse Engine B: WAN Smoothing",
            ),
            Intent::BondDwb if snap.bonding.enabled => (
                self.bond_dwb,
                Some(self.dscp_bond_dwb),
                tunnel,
                false,
                "WanFuse Engine B: Dynamic Weighted Bonding (DWB)",
            ),
            Intent::BondDefault if snap.bonding.enabled => (
                self.bond_default,
                Some(self.dscp_bond_dwb),
                tunnel,
                false,
                "WanFuse Engine B: default bonding lane",
            ),
            Intent::BondFusion if snap.bonding.enabled => (
                self.bond_default,
                None,
                tunnel,
                false,
                "WanFuse Engine B: AdaptiveFusion",
            ),
            Intent::BondSmoothing => (
                self.lowest_latency,
                emit.then_some(self.dscp_lowest_latency),
                fastest,
                true,
                "WanFuse bonding disabled; degraded bond(smoothing) to lowest_latency WAN",
            ),
            Intent::BondDwb | Intent::BondFusion | Intent::BondDefault => (
                self.balance,
                emit.then_some(self.dscp_balance),
                None,
                true,
                "WanFuse bonding disabled; degraded to multi-WAN balance",
            ),
        }
    }

    /// One Schema v1 mapping for the runtime and the diagnostic CLI.
    pub(crate) fn side_dscp(&self, intent: &WrlEgressIntent) -> u8 {
        use WrlEgressIntent as Intent;
        match intent {
            Intent::WanIspAuto => self.dscp_isp_auto,
            Intent::WanLowestLatency => self.dscp_lowest_latency,
            Intent::WanPrimary => self.dscp_primary,
            Intent::WanBalance => self.dscp_balance,
            Intent::BondDwb | Intent::BondFusion | Intent::BondDefault => self.dscp_bond_dwb,
            Intent::BondSmoothing => self.dscp_bond_smoothing,
            Intent::WanTarget(name) => match name.as_str() {
                "ctcc" | "telecom" | "telecom1" | "primary" => self.dscp_primary,
                _ => self.dscp_isp_auto,
            },
        }
    }
}

fn find_usable_wan<'a>(
    snap: &'a WanFuseSnapshot,
    target: &str,
    effective_mask: u32,
) -> Option<&'a WanFuseWanStatus> {
    let has_valid_mark = |w: &WanFuseWanStatus| (w.mark_value & effective_mask) != 0;
    // 1. Exact physical WAN name match (e.g. `wan_ctcc`, `wan1`)
    if let Some(exact) = snap
        .wans
        .iter()
        .find(|w| w.is_usable() && has_valid_mark(w) && w.name.eq_ignore_ascii_case(target))
    {
        return Some(exact);
    }
    // 2. Carrier ISP tag match (e.g. `ctcc`, `cucc`, `cmcc`, `cernet`, `cbn`): pick highest finite score.
    snap.wans
        .iter()
        .filter(|w| w.is_usable() && has_valid_mark(w) && w.isp.eq_ignore_ascii_case(target))
        .max_by(|a, b| {
            let sa = if a.quality_score.is_finite() {
                a.quality_score
            } else {
                f64::NEG_INFINITY
            };
            let sb = if b.quality_score.is_finite() {
                b.quality_score
            } else {
                f64::NEG_INFINITY
            };
            sa.total_cmp(&sb)
        })
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Applies `SO_MARK` (Linux) and/or 6-bit IP DSCP (`IP_TOS` / `IPV6_TCLASS`) onto a socket
/// **strictly before `connect()`** using safe `socket2::SockRef` (zero `unsafe`).
pub fn apply_sockref_egress_tag(sock: &SockRef<'_>, is_v6: bool, tag: SocketEgressTag) {
    #[cfg(target_os = "linux")]
    if let Some(mark) = tag.so_mark {
        let _ = sock.set_mark(mark);
    }

    if let Some(dscp) = tag.dscp {
        let tos = u32::from(dscp & 0x3f) << 2;
        if is_v6 {
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd"
            ))]
            {
                let _ = sock.set_tclass_v6(tos);
            }
            #[cfg(not(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd"
            )))]
            let _ = tos;
        } else {
            let _ = sock.set_tos_v4(tos);
        }
    }
}

/// Opens a TCP connection while stamping `SO_MARK` and/or DSCP **before the TCP `SYN` is sent**,
/// ensuring Linux `ip rule fwmark` selects the right WAN interface and source IP on packet 1.
pub async fn connect_tcp_with_tag(addr: SocketAddr, tag: SocketEgressTag) -> io::Result<TcpStream> {
    let stream = if tag.is_empty() {
        TcpStream::connect(addr).await?
    } else {
        let sock = match addr {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        let sock_ref = SockRef::from(&sock);
        apply_sockref_egress_tag(&sock_ref, addr.is_ipv6(), tag);
        sock.connect(addr).await?
    };
    crate::configure_outbound_tcp(&stream);
    Ok(stream)
}

/// Binds a non-blocking Tokio [`UdpSocket`] with `SO_MARK` and/or DSCP applied **before `bind()`
/// and `connect()`** (zero `unsafe` code).
pub fn bind_udp_with_tag(bind_addr: SocketAddr, tag: SocketEgressTag) -> io::Result<UdpSocket> {
    let domain = match bind_addr {
        SocketAddr::V4(_) => SockDomain::IPV4,
        SocketAddr::V6(_) => SockDomain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    if !tag.is_empty() {
        let sock_ref = SockRef::from(&sock);
        apply_sockref_egress_tag(&sock_ref, bind_addr.is_ipv6(), tag);
    }
    sock.bind(&SockAddr::from(bind_addr))?;
    let std_udp: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_udp)
}

/// Convenience helper for testing or diagnostics: sets a custom refresh interval on a bridge.
impl WanFuseBridge {
    #[must_use]
    pub const fn with_staleness_window(mut self, max_stale: Duration) -> Self {
        self.max_stale_secs = max_stale.as_secs();
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::net::TcpListener;

    fn sample_snapshot(bonding_enabled: bool) -> WanFuseSnapshot {
        let json = serde_json::json!({
            "version": "0.1.0",
            "pid": 1234,
            "timestamp_unix": unix_now_secs(),
            "active_wans": 1,
            "total_wans": 2,
            "primary_wan": "wan_ctcc",
            "lowest_latency_wan": "wan_ctcc",
            "intent_marks": {
                "schema_version": 1,
                "mark_mask": 0x00ff_0000_u32,
                "mark_shift": 16,
                "isp_auto": 0x00f0_0000_u32,
                "lowest_latency": 0x00f1_0000_u32,
                "primary": 0x00f2_0000_u32,
                "balance": 0x00f3_0000_u32,
                "bond_dwb": 0x00fc_0000_u32,
                "bond_smoothing": 0x00fd_0000_u32,
                "bond_default": 0x00fe_0000_u32,
                "dscp_bridge_enabled": false,
                "dscp_bond_smoothing": 46,
                "dscp_bond_dwb": 18,
                "dscp_isp_auto": 10,
                "dscp_lowest_latency": 34,
                "dscp_primary": 26,
                "dscp_balance": 12
            },
            "wans": [
                {
                    "name": "wan_ctcc",
                    "device": "pppoe-wan",
                    "isp": "ctcc",
                    "enabled": true,
                    "state": "up",
                    "mark_value": 0x0001_0000_u32,
                    "rtt_ms": 11.4,
                    "jitter_ms": 1.2,
                    "loss_pct": 0.0,
                    "quality_score": 96.5,
                    "dns_servers": ["202.96.209.5", "114.114.114.114"]
                },
                {
                    "name": "wan_cucc",
                    "device": "pppoe-wan2",
                    "isp": "cucc",
                    "enabled": true,
                    "state": "down",
                    "mark_value": 0x0002_0000_u32,
                    "rtt_ms": 0.0,
                    "jitter_ms": 0.0,
                    "loss_pct": 100.0,
                    "quality_score": 0.0,
                    "dns_servers": ["210.22.70.3"]
                }
            ],
            "bonding": {
                "enabled": bonding_enabled,
                "tun_name": "wf-bond0",
                "relay_addr": "203.0.113.10:51880"
            }
        });
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn resolves_semantic_explicit_and_bonding_intents_with_dead_wan_failover() {
        let bridge = WanFuseBridge::from_snapshot(sample_snapshot(true), WanFuseMode::Auto);

        // 1. Semantic intents
        let isp = bridge.resolve(&WrlEgressIntent::WanIspAuto);
        assert_eq!(isp.tag.so_mark, Some(0x00f0_0000));
        assert_eq!(isp.tag.dscp, None);
        assert!(!isp.fallback_applied);

        // 2. Explicit healthy carrier match -> physical mark + carrier DNS
        let telecom = bridge.resolve(&WrlEgressIntent::WanTarget("ctcc".into()));
        assert_eq!(telecom.tag.so_mark, Some(0x0001_0000));
        assert_eq!(telecom.resolved_wan.as_deref(), Some("wan_ctcc"));
        assert_eq!(
            telecom.preferred_dns_servers,
            vec!["202.96.209.5".to_owned(), "114.114.114.114".to_owned()]
        );
        assert!(!telecom.fallback_applied);

        // 3. Offline carrier match -> defense-in-depth fallback to primary WAN
        let unicom = bridge.resolve(&WrlEgressIntent::WanTarget("cucc".into()));
        assert_eq!(unicom.tag.so_mark, Some(0x00f2_0000));
        assert!(unicom.fallback_applied);
        assert_eq!(unicom.resolved_wan.as_deref(), Some("wan_ctcc"));

        // 4. Bonding DWB & WAN Smoothing include both SO_MARK and DSCP QoS lane
        let dwb = bridge.resolve(&WrlEgressIntent::BondDwb);
        assert_eq!(dwb.tag.so_mark, Some(0x00fc_0000));
        assert_eq!(dwb.tag.dscp, Some(DSCP_BOND_DWB));
        assert_eq!(dwb.resolved_wan.as_deref(), Some("wf-bond0"));

        let smooth = bridge.resolve(&WrlEgressIntent::BondSmoothing);
        assert_eq!(smooth.tag.so_mark, Some(0x00fd_0000));
        assert_eq!(smooth.tag.dscp, Some(DSCP_BOND_SMOOTHING));
    }

    #[test]
    fn degrades_bonding_cleanly_when_disabled_and_supports_side_router_dscp() {
        let disabled = WanFuseBridge::from_snapshot(sample_snapshot(false), WanFuseMode::Auto);
        let smooth = disabled.resolve(&WrlEgressIntent::BondSmoothing);
        assert_eq!(smooth.tag.so_mark, Some(0x00f1_0000)); // lowest_latency
        assert!(smooth.fallback_applied);

        let dwb = disabled.resolve(&WrlEgressIntent::BondDwb);
        assert_eq!(dwb.tag.so_mark, Some(0x00f3_0000)); // balance
        assert!(dwb.fallback_applied);

        // Side-router DSCP mode works without any local state.json!
        let side = WanFuseBridge::new(
            "/nonexistent/wanfuse/state.json",
            WanFuseMode::SideRouterDscp,
        );
        let res = side.resolve(&WrlEgressIntent::BondSmoothing);
        assert_eq!(res.tag.so_mark, None);
        assert_eq!(res.tag.dscp, Some(DSCP_BOND_SMOOTHING));
        assert!(!res.fallback_applied);
    }

    #[test]
    fn rejects_stale_snapshot_timestamps() {
        let mut snap = sample_snapshot(true);
        snap.timestamp_unix = unix_now_secs().saturating_sub(300);
        assert!(!snap.is_fresh_at(unix_now_secs(), DEFAULT_MAX_STALE_SECS));
    }

    #[tokio::test]
    async fn pre_connect_tcp_and_udp_sockets_apply_dscp_safely() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let tag = SocketEgressTag {
            so_mark: Some(0x00fd_0000),
            dscp: Some(DSCP_BOND_SMOOTHING), // 46 -> TOS 0xb8
        };
        let stream =
            connect_tcp_with_tag(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port), tag)
                .await
                .expect("tagged TCP loopback dial should succeed");
        let observed_tos = SockRef::from(&stream).tos_v4().unwrap();
        assert_eq!(
            observed_tos >> 2,
            u32::from(DSCP_BOND_SMOOTHING),
            "IPv4 DSCP EF (46) must be stamped before TCP connect"
        );
        drop(stream);
        let _ = accept.await;

        let udp = bind_udp_with_tag(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            SocketEgressTag {
                so_mark: None,
                dscp: Some(DSCP_BOND_DWB),
            },
        )
        .expect("tagged UDP bind should succeed");
        let udp_tos = SockRef::from(&udp).tos_v4().unwrap();
        assert_eq!(udp_tos >> 2, u32::from(DSCP_BOND_DWB));
    }

    #[test]
    fn preserves_openwrt_tproxy_base_mark_across_intents_and_fallbacks() {
        let bridge = WanFuseBridge::from_snapshot(sample_snapshot(true), WanFuseMode::SameHostMark)
            .with_base_mark(0x0162);

        // Untagged flows still carry OpenWrt TPROXY outbound loop-bypass mark 0x0162
        assert_eq!(bridge.base_tag().so_mark, Some(0x0162));

        // Explicit WAN mark combines non-destructively via bitwise OR: 0x0001_0000 | 0x0162
        let ctcc = bridge.resolve(&WrlEgressIntent::WanTarget("ctcc".into()));
        assert_eq!(ctcc.tag.so_mark, Some(0x0001_0162));
        assert_eq!(ctcc.mark_hex.as_deref(), Some("0x00010162"));

        // Bonding smoothing preserves both high-byte intent & lower 0x0162 bypass + DSCP 46
        let smooth = bridge.resolve(&WrlEgressIntent::BondSmoothing);
        assert_eq!(smooth.tag.so_mark, Some(0x00fd_0162));
        assert_eq!(smooth.tag.dscp, Some(DSCP_BOND_SMOOTHING));

        // AdaptiveFusion routes to wf-bond0 (0x00fe_0162) without forcing DSCP override
        let fusion = bridge.resolve(&WrlEgressIntent::BondFusion);
        assert_eq!(fusion.tag.so_mark, Some(0x00fe_0162));
        assert_eq!(fusion.tag.dscp, None);
        assert_eq!(fusion.resolved_wan.as_deref(), Some("wf-bond0"));

        // Even when state.json is missing/stale, OpenWrt loop-bypass 0x0162 is NEVER lost!
        let offline =
            WanFuseBridge::new("/nonexistent/state.json", WanFuseMode::Auto).with_base_mark(0x0162);
        let fallback = offline.resolve(&WrlEgressIntent::WanPrimary);
        assert!(fallback.fallback_applied);
        assert_eq!(fallback.tag.so_mark, Some(0x0162));
    }

    #[test]
    fn intent_marks_parses_optional_cake_qos_bridge_enabled_compatibly() {
        let legacy: WanFuseIntentMarks =
            serde_json::from_str(r#"{"dscp_bridge_enabled":true}"#).unwrap();
        assert!(legacy.dscp_bridge_enabled);
        assert!(!legacy.cake_qos_bridge_enabled);

        let modern: WanFuseIntentMarks =
            serde_json::from_str(r#"{"dscp_bridge_enabled":true,"cake_qos_bridge_enabled":true}"#)
                .unwrap();
        assert!(modern.dscp_bridge_enabled);
        assert!(modern.cake_qos_bridge_enabled);
    }

    #[test]
    fn side_router_tags_match_runtime_and_report_lossy_mappings() {
        let bridge =
            WanFuseBridge::from_snapshot(sample_snapshot(true), WanFuseMode::SideRouterDscp);
        for intent in [
            WrlEgressIntent::WanTarget("ctcc".into()),
            WrlEgressIntent::WanTarget("cucc".into()),
            WrlEgressIntent::BondFusion,
            WrlEgressIntent::BondDefault,
        ] {
            let resolved = bridge.resolve(&intent);
            assert!(resolved.fallback_applied);
            assert_eq!(
                resolved.tag.dscp,
                Some(crate::egress_intent_to_tos(&intent) >> 2)
            );
        }
    }

    #[test]
    fn live_snapshot_survives_bad_updates_and_tracks_replacements() {
        let tmp = std::env::temp_dir().join(format!(
            "lave-wanfuse-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&tmp).unwrap();
        let path = tmp.join("state.json");
        let publish = |bytes: &[u8]| {
            let staged = tmp.join("staged");
            fs::write(&staged, bytes).unwrap();
            fs::rename(staged, &path).unwrap();
        };
        publish(&serde_json::to_vec(&sample_snapshot(true)).unwrap());
        let bridge = WanFuseBridge::new(&path, WanFuseMode::Auto).with_base_mark(0x162);
        let tag = || bridge.resolve_tag(&WrlEgressIntent::BondSmoothing).so_mark;
        assert_eq!(tag(), Some(0x00fd_0162));
        publish(b"{");
        bridge.refresh_now();
        assert_eq!(tag(), Some(0x00fd_0162));
        publish(&vec![b' '; MAX_STATE_FILE_BYTES as usize + 1]);
        assert_eq!(
            WanFuseSnapshot::from_file(&path).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        bridge.refresh_now();
        assert_eq!(tag(), Some(0x00fd_0162));
        publish(&serde_json::to_vec(&sample_snapshot(false)).unwrap());
        bridge.refresh_now();
        assert_eq!(tag(), Some(0x00f1_0162));
        fs::remove_file(path).unwrap();
        bridge.refresh_now();
        assert_eq!(tag(), Some(0x162));
        fs::remove_dir(tmp).unwrap();
    }

    #[test]
    fn zero_alloc_resolve_tag_matches_full_resolve_across_all_modes_and_intents() {
        let intents = [
            WrlEgressIntent::WanIspAuto,
            WrlEgressIntent::WanLowestLatency,
            WrlEgressIntent::WanPrimary,
            WrlEgressIntent::WanBalance,
            WrlEgressIntent::WanTarget("ctcc".into()),
            WrlEgressIntent::WanTarget("cucc".into()),
            WrlEgressIntent::BondDwb,
            WrlEgressIntent::BondSmoothing,
            WrlEgressIntent::BondFusion,
            WrlEgressIntent::BondDefault,
        ];
        for bonding in [false, true] {
            for mode in [
                WanFuseMode::Auto,
                WanFuseMode::SameHostMark,
                WanFuseMode::SideRouterDscp,
            ] {
                let bridge = WanFuseBridge::from_snapshot(sample_snapshot(bonding), mode)
                    .with_base_mark(0x0162);
                for intent in &intents {
                    assert_eq!(
                        bridge.resolve_tag(intent),
                        bridge.resolve(intent).tag,
                        "mismatch for bonding={bonding} mode={mode:?} intent={intent:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn masks_dirty_low_bits_protects_base_mark_rejects_future_timestamps_and_nan_scores() {
        let mut snap = sample_snapshot(false);
        // Corrupt WAN mark using low 16 bits (`0x0001`): must NEVER clobber `0x0162` into `0x0163`.
        snap.wans[0].mark_value = 0x0000_0001;
        // Bring `wan_cucc` up with a finite score, and add a second `cucc` WAN with `NaN` score.
        snap.wans[1].state = "up".to_owned();
        snap.wans[1].quality_score = 80.0;
        let mut nan_wan = snap.wans[1].clone();
        nan_wan.name = "wan_nan".to_owned();
        nan_wan.quality_score = f64::NAN;
        nan_wan.mark_value = 0x0009_0000;
        snap.wans.push(nan_wan);

        let bridge =
            WanFuseBridge::from_snapshot(snap.clone(), WanFuseMode::Auto).with_base_mark(0x0162);

        // Targeting corrupted `wan_ctcc` falls back safely to `primary` while preserving `0x0162`.
        let r_bad = bridge.resolve(&WrlEgressIntent::WanTarget("wan_ctcc".into()));
        assert!(r_bad.fallback_applied);
        assert_eq!(r_bad.tag.so_mark, Some(snap.marks().primary | 0x0162));
        assert_eq!(
            bridge.resolve_tag(&WrlEgressIntent::WanTarget("wan_ctcc".into())),
            r_bad.tag
        );

        // Targeting ISP `cucc` picks the finite-score WAN (`0x0002_0162`), not the `NaN` WAN.
        let r_isp = bridge.resolve(&WrlEgressIntent::WanTarget("cucc".into()));
        assert!(!r_isp.fallback_applied);
        assert_eq!(r_isp.tag.so_mark, Some(0x0002_0162));

        // Future / millisecond timestamps are rejected by `is_fresh_at`.
        let now = 1_770_000_000u64;
        snap.timestamp_unix = now + 3600;
        assert!(!snap.is_fresh_at(now, 30));
        snap.timestamp_unix = now * 1000;
        assert!(!snap.is_fresh_at(now, 30));
        snap.timestamp_unix = now + 5;
        assert!(snap.is_fresh_at(now, 30));
    }
}
