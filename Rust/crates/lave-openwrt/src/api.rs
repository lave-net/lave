//! Zero-dependency Tokio HTTP/1.1 Control API and embedded Lave Switchyard ("道岔") `WebUI`.
//!
//! Serves both:
//! - `GET /` — standalone responsive Switchyard `WebUI` (works even on minimal routers without `LuCI`)
//! - `/api/v1/*` — JSON REST API consumed by both the standalone `WebUI` and `luci-app-lave`

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use lave_core::import_subscription;
use lave_core::profile::{CompiledRoutingProfile, NetworkKind, ProfileSummary};
use lave_core::resources::inspect_external_resource;
use lave_core::wrl::{WrlEngine, import_foreign_rules};
use lave_runtime::{TunnelRouter, TunnelRouterOptions};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::cake::CakeStatusSnapshot;
use crate::config::{
    AclMode, DnsMode, Ipv6Mode, ProxyMode, RouterConfig, RouterTopology, save_persisted_choices,
};
use crate::demo::{DemoSimulator, demo_cn_ip_sets};
use crate::dns_server::DnsCountersSnapshot;
use crate::linux_sys::{read_process_fd_count, read_process_rss_bytes};
use crate::mixed_proxy::DataPlaneStats;
use crate::nftables::{CnIpSets, generate_nftables_ruleset, render_ip_route_commands};
use crate::subscription::{
    LAYER_ENTRY_BUDGET, LAYER_ENTRY_BUDGET_LOW_MEMORY, LayerList, MAX_LIST_BYTES, MAX_MAIN_BYTES,
    RULE_LIST_CACHE_DIR, SubKind, SubMeta, SubscriptionHub, build_rules_layer,
    extract_remote_lists, parse_userinfo, settle_list_cache,
};

const MAX_API_BODY_BYTES: usize = 8 * 1024 * 1024;
/// Total in-flight HTTP request body bytes allowed concurrently across all API connections
/// (prevents 64 × 8 MiB = 512 MiB OOM spikes on constrained routers).
const MAX_TOTAL_INFLIGHT_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_TOTAL_INFLIGHT_BODY_BYTES_LOW_MEM: usize = 4 * 1024 * 1024;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(15);
/// Connection budget shared by LAN peers.
const MAX_CONCURRENT_API_CONNS: usize = 64;
/// Connections a single LAN address may hold at once, so one host cannot fill the LAN budget.
const MAX_API_CONNS_PER_REMOTE_IP: usize = 8;
/// Budget reserved for router-local peers (watchdog `laved health`, `LuCI` rpcd, CLI). LAN peers
/// never draw from it, so they cannot starve the watchdog's health probe into releasing the LAN
/// takeover.
const MAX_LOCAL_API_CONNS: usize = 16;
/// Pause after a failed `accept()` (e.g. EMFILE) so the loop does not spin a core.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const MAX_KEEPALIVE_REQUESTS: usize = 100;
/// Control API schema version surfaced in `/api/v1/health` so `LuCI` can warn when out of sync.
pub const CONTROL_API_VERSION: u32 = 2;

/// Shared daemon control handle exposed to the HTTP API and signal handlers.
pub struct ApiContext {
    pub config: Mutex<RouterConfig>,
    pub router: Arc<ArcSwap<TunnelRouter>>,
    pub cached_summary: ArcSwap<ProfileSummary>,
    pub stats: Arc<DataPlaneStats>,
    pub dns_counters: Arc<dyn Fn() -> DnsCountersSnapshot + Send + Sync>,
    pub cake_status: Arc<dyn Fn() -> CakeStatusSnapshot + Send + Sync>,
    pub home_gate_status: Arc<dyn Fn() -> lave_runtime::HomeGateStatsSnapshot + Send + Sync>,
    pub startup_warning: Mutex<Option<String>>,
    pub wrl_source: Mutex<String>,
    pub external_resources_json: Mutex<Option<String>>,
    pub started_at: Instant,
    pub on_network_reset: Option<Arc<dyn Fn() + Send + Sync>>,
    pub on_tun_counts:
        Option<Arc<dyn Fn() -> lave_packet_plane::PacketResourceCounts + Send + Sync>>,
    pub on_ipv6_mode_change: Option<Arc<dyn Fn(Ipv6Mode) + Send + Sync>>,
    pub demo: Option<Arc<DemoSimulator>>,
    /// WRL layer generated from the rule subscription, appended after `wrl_source`.
    pub wrl_layer: Mutex<String>,
    /// Master switch (LAN takeover); mirrors UCI `intercept` on `OpenWrt`.
    pub intercept: Arc<AtomicBool>,
    pub subs: SubscriptionHub,
    /// 织渡 account binding (airport catalog, rule-scheme overlay); see `zhidu_account`.
    pub zhidu: crate::zhidu_account::ZhiduAccountHub,
    /// Cross-platform unified plugin engine, MITM CA authority, and Apple/OpenWrt sync hub.
    pub plugins: crate::plugins::PluginHub,
    /// Serializes every read → compile → swap → persist of rules and profiles, so concurrent
    /// saves and subscription refreshes can't build on stale inputs and silently undo each other.
    pub apply_lock: tokio::sync::Mutex<()>,
    /// Native AI & MCP control plane runtime (snapshots, dead-man's-switch rollback, audit log).
    pub ai: Arc<crate::ai::AiRuntime>,
    /// Test-only opt-in to allow outbound fetches to loopback/private addresses (defaults `false`).
    pub allow_private_fetch: AtomicBool,
}

/// Locks a mutex, recovering the data if a panicking thread poisoned it.
pub fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl ApiContext {
    /// The one place that builds the WRL the router runs: `user`, then the active plugins'
    /// `[Rule]` modules, then the subscription `layer`. Every rules path (startup, rule saves,
    /// profile swaps, subscription refresh, SIGHUP, AI tools) goes through here so plugin rules
    /// can never silently drop out of one of them.
    #[must_use]
    pub fn effective_wrl(&self, user: &str, layer: &str) -> Option<String> {
        crate::subscription::compose_effective_wrl(user, &self.plugins.wrl_overlay(), layer).0
    }

    /// Line offsets of the plugin block and the subscription layer inside the effective WRL.
    /// Mirrors [`Self::effective_wrl`] without building the (possibly multi-MiB) joined source.
    pub fn wrl_offsets(&self) -> crate::subscription::WrlOffsets {
        let user_lines = locked(&self.wrl_source).trim_end().lines().count();
        let overlay = self.plugins.wrl_overlay();
        let plugin_lines = if overlay.trim().is_empty() {
            0
        } else {
            overlay.trim_end().lines().count()
        };
        let has_layer = !locked(&self.wrl_layer).trim().is_empty();
        crate::subscription::wrl_offsets_for(user_lines, plugin_lines, has_layer)
    }

    /// Line offset of the subscription layer inside the effective WRL (0 when there is none).
    pub fn wrl_layer_offset(&self) -> usize {
        self.wrl_offsets().layer
    }

    /// Hot-applies `opts` (WRL compilation runs off the async runtime). The running rules stay
    /// untouched on error.
    async fn apply_router_options(
        &self,
        opts: TunnelRouterOptions,
    ) -> Result<Arc<TunnelRouter>, String> {
        let router = self.router.load_full();
        let r = Arc::clone(&router);
        tokio::task::spawn_blocking(move || r.update_live_config(opts))
            .await
            .map_err(|e| format!("编译任务异常: {e}"))?
            .map_err(|e| e.to_string())?;
        let warnings = router.counters_snapshot().config_warnings;
        for w in warnings.iter().take(5) {
            eprintln!("laved: 规则告警：{w}");
        }
        if warnings.len() > 5 {
            eprintln!("laved: 另有 {} 条规则告警，见规则页", warnings.len() - 5);
        }
        router.set_plugin_hosts(&self.plugins.host_overrides());
        Ok(router)
    }

    /// Re-applies the rules with a new user WRL and/or subscription layer, then persists both.
    pub async fn apply_rules(
        &self,
        user: Option<String>,
        layer: Option<String>,
    ) -> Result<u64, String> {
        let _serial = self.apply_lock.lock().await;
        self.apply_rules_locked(user, layer).await
    }

    /// `apply_rules` for callers that already hold `apply_lock`.
    async fn apply_rules_locked(
        &self,
        user: Option<String>,
        layer: Option<String>,
    ) -> Result<u64, String> {
        let user = user.unwrap_or_else(|| locked(&self.wrl_source).clone());
        let layer = layer.unwrap_or_else(|| locked(&self.wrl_layer).clone());
        let current = self.router.load_full();
        let opts = TunnelRouterOptions {
            mode: current.current_mode().to_owned(),
            forced_node: current.current_forced_node(),
            choices: current.current_choices(),
            prefer_reliable_google: current.prefer_reliable_google(),
            tide_quic_reject: current.tide_quic_reject(),
            tide_zero_alloc: current.tide_zero_alloc(),
            tide_warm_pool: current.tide_warm_pool(),
            tide_geoip_accel: current.tide_geoip_accel(),
            tide_cn_real_ip: current.tide_cn_real_ip(),
            tide_smart_route: current.tide_smart_route(),
            pool_policy: current.anytls_pool.policy(),
            geo_policy: current.geo_classifier.policy(),
            wrl_rules: self.effective_wrl(&user, &layer),
            external_resources_json: locked(&self.external_resources_json).clone(),
            has_probe_memory_headroom: None,
        };
        let router = self.apply_router_options(opts).await?;
        self.store_rules(&user, &layer)?;
        Ok(router.config_epoch())
    }

    fn store_rules(&self, user: &str, layer: &str) -> Result<(), String> {
        let (wrl_path, layer_path) = {
            let cfg = locked(&self.config);
            (
                cfg.wrl_path.clone(),
                cfg.state_dir().map(|d| d.join("subscription.wrl")),
            )
        };
        if *locked(&self.wrl_source) != user {
            if let Some(p) = wrl_path {
                write_atomic(&p, user.as_bytes())
                    .map_err(|e| format!("持久化 WRL 规则 {} 失败: {e}", p.display()))?;
            }
            user.clone_into(&mut locked(&self.wrl_source));
        }
        if *locked(&self.wrl_layer) != layer {
            if let Some(p) = layer_path {
                if layer.is_empty() {
                    if let Err(e) = std::fs::remove_file(&p)
                        && e.kind() != std::io::ErrorKind::NotFound
                    {
                        return Err(format!("清理订阅规则层 {} 失败: {e}", p.display()));
                    }
                    // The saved list copies belonged to the layer.
                    if let Some(dir) = p.parent().map(|d| d.join(RULE_LIST_CACHE_DIR)) {
                        settle_list_cache(&dir, &mut [], 0);
                        let _ = std::fs::remove_dir(&dir);
                    }
                } else {
                    write_atomic(&p, layer.as_bytes())
                        .map_err(|e| format!("持久化订阅规则层 {} 失败: {e}", p.display()))?;
                }
            }
            layer.clone_into(&mut locked(&self.wrl_layer));
        }
        Ok(())
    }
}

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Durable replace: write a unique sibling temp file created directly with mode `0600`, fsync it,
/// rename over the target, and fsync the parent directory. A power cut on UBIFS/JFFS2 then leaves
/// either the old or the new file, never an empty or world-readable one, and every I/O failure is
/// propagated to the caller.
pub fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let Some(parent) = path.parent() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "atomic write target has no parent directory",
        ));
    };
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("lave");
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let written = opts.open(&tmp).and_then(|mut f| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(bytes)?;
        f.sync_all()
    });
    if let Err(err) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    let sync_dir = if parent.as_os_str().is_empty() {
        std::path::Path::new(".")
    } else {
        parent
    };
    if let Ok(dir) = std::fs::File::open(sync_dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

impl std::fmt::Debug for ApiContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiContext")
            .field("uptime_secs", &self.started_at.elapsed().as_secs())
            .finish_non_exhaustive()
    }
}

/// Running HTTP Control API & embedded Switchyard `WebUI` server.
pub struct ApiServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
    extra_accept_task: Option<JoinHandle<()>>,
    _self_regs: Vec<lave_runtime::local_guard::ListenRegistration>,
}

impl std::fmt::Debug for ApiServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiServer")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct ApiConnState {
    local: usize,
    remote: usize,
    per_ip: HashMap<IpAddr, usize>,
}

/// Admission control for control-API connections, split by peer class (router-local vs LAN)
/// with a per-address cap inside the LAN budget.
#[derive(Default)]
struct ApiConnSlots(Mutex<ApiConnState>);

struct ApiConnSlot {
    slots: Arc<ApiConnSlots>,
    remote_ip: Option<IpAddr>,
}

impl ApiConnSlots {
    fn try_acquire(self: &Arc<Self>, peer: IpAddr) -> Option<ApiConnSlot> {
        let peer = peer.to_canonical();
        let mut st = locked(&self.0);
        let remote_ip = if lave_runtime::local_guard::is_local_ip(peer) {
            if st.local >= MAX_LOCAL_API_CONNS {
                return None;
            }
            st.local += 1;
            None
        } else {
            let held = st.per_ip.get(&peer).copied().unwrap_or(0);
            if st.remote >= MAX_CONCURRENT_API_CONNS || held >= MAX_API_CONNS_PER_REMOTE_IP {
                return None;
            }
            st.remote += 1;
            *st.per_ip.entry(peer).or_insert(0) += 1;
            Some(peer)
        };
        Some(ApiConnSlot {
            slots: Arc::clone(self),
            remote_ip,
        })
    }
}

impl Drop for ApiConnSlot {
    fn drop(&mut self) {
        let mut st = locked(&self.slots.0);
        let Some(ip) = self.remote_ip else {
            st.local = st.local.saturating_sub(1);
            return;
        };
        st.remote = st.remote.saturating_sub(1);
        if let Some(n) = st.per_ip.get_mut(&ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                st.per_ip.remove(&ip);
            }
        }
    }
}

fn spawn_api_accept_loop(
    listener: TcpListener,
    ctx: Arc<ApiContext>,
    slots: Arc<ApiConnSlots>,
    inflight_body_bytes: Arc<AtomicUsize>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                res = listener.accept() => res,
            };
            let Ok((stream, peer)) = accepted else {
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            };
            let Some(slot) = slots.try_acquire(peer.ip()) else {
                drop(stream);
                continue;
            };
            let c = Arc::clone(&ctx);
            let budget = Arc::clone(&inflight_body_bytes);
            tokio::spawn(async move {
                let _slot = slot;
                let _ = handle_http_conn(stream, c, budget).await;
            });
        }
    })
}

impl ApiServer {
    pub async fn start(listen_addr: SocketAddr, ctx: Arc<ApiContext>) -> std::io::Result<Self> {
        if !listen_addr.ip().is_loopback() && locked(&ctx.config).api_secret.trim().is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to bind control API to a non-loopback address without a non-empty api_secret",
            ));
        }
        let listener = TcpListener::bind(listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let slots = Arc::new(ApiConnSlots::default());
        let inflight_body_bytes = Arc::new(AtomicUsize::new(0));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // Dual-listener safeguard: when bound to a specific LAN IP (e.g. 192.168.1.1:9090),
        // also keep 127.0.0.1:<port> open so OpenWrt healthcheck, watchdog, LuCI rpcd, and CLI
        // continue working without forcing wildcard 0.0.0.0 on WAN interfaces.
        let extra_accept_task = if !local_addr.ip().is_loopback()
            && !local_addr.ip().is_unspecified()
        {
            let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local_addr.port());
            match TcpListener::bind(loopback).await {
                Ok(lo_listener) => Some(spawn_api_accept_loop(
                    lo_listener,
                    Arc::clone(&ctx),
                    Arc::clone(&slots),
                    Arc::clone(&inflight_body_bytes),
                    shutdown_rx.clone(),
                )),
                Err(e) => {
                    eprintln!("laved: warning: failed to bind companion loopback {loopback}: {e}");
                    None
                }
            }
        } else {
            None
        };

        let accept_task =
            spawn_api_accept_loop(listener, ctx, slots, inflight_body_bytes, shutdown_rx);

        Ok(Self {
            local_addr,
            shutdown_tx,
            accept_task: Some(accept_task),
            extra_accept_task,
            _self_regs: vec![lave_runtime::local_guard::register_listen_socket(
                local_addr,
            )],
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
        if let Some(h) = self.extra_accept_task.take() {
            h.abort();
            let _ = h.await;
        }
    }
}

impl Drop for ApiServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

pub(crate) struct HttpRequest {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) query: String,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body: Vec<u8>,
    pub(crate) keep_alive: bool,
}

const WEBUI_CSP: &str = "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'";

pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) reason: &'static str,
    pub(crate) content_type: &'static str,
    pub(crate) etag: Option<String>,
    pub(crate) cache_control: &'static str,
    pub(crate) csp: Option<&'static str>,
    pub(crate) body: Cow<'static, [u8]>,
}

impl HttpResponse {
    pub(crate) fn json<T: Serialize>(status: u16, value: &T) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            reason: status_reason(status),
            content_type: "application/json; charset=utf-8",
            etag: None,
            cache_control: "no-store",
            csp: None,
            body: Cow::Owned(body),
        }
    }

    pub(crate) fn markdown(status: u16, content: String) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "text/markdown; charset=utf-8",
            etag: None,
            cache_control: "no-store",
            csp: None,
            body: Cow::Owned(content.into_bytes()),
        }
    }

    pub(crate) fn error(status: u16, msg: impl Into<String>) -> Self {
        #[derive(Serialize)]
        struct ErrBody {
            ok: bool,
            error: String,
        }
        Self::json(
            status,
            &ErrBody {
                ok: false,
                error: msg.into(),
            },
        )
    }

    fn html_static(content: &'static str, req_etag: Option<&str>) -> Self {
        let tag = format!(
            "\"wl-{}-{:016x}\"",
            env!("CARGO_PKG_VERSION"),
            crate::webui::INDEX_HTML_HASH
        );
        if req_etag.is_some_and(|v| v.trim() == tag) {
            return Self {
                status: 304,
                reason: "Not Modified",
                content_type: "text/html; charset=utf-8",
                etag: Some(tag),
                cache_control: "no-cache",
                csp: Some(WEBUI_CSP),
                body: Cow::Borrowed(&[]),
            };
        }
        Self {
            status: 200,
            reason: "OK",
            content_type: "text/html; charset=utf-8",
            etag: Some(tag),
            cache_control: "no-cache",
            csp: Some(WEBUI_CSP),
            body: Cow::Borrowed(content.as_bytes()),
        }
    }
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        403 => "Forbidden",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

struct BodyBudgetGuard {
    counter: Arc<AtomicUsize>,
    reserved: usize,
}

impl Drop for BodyBudgetGuard {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.counter.fetch_sub(self.reserved, Ordering::AcqRel);
        }
    }
}

fn try_reserve_body_budget(
    counter: &Arc<AtomicUsize>,
    bytes: usize,
    limit: usize,
) -> Option<BodyBudgetGuard> {
    if bytes == 0 {
        return Some(BodyBudgetGuard {
            counter: Arc::clone(counter),
            reserved: 0,
        });
    }
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let next = cur.checked_add(bytes)?;
        if next > limit {
            return None;
        }
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                return Some(BodyBudgetGuard {
                    counter: Arc::clone(counter),
                    reserved: bytes,
                });
            }
            Err(actual) => cur = actual,
        }
    }
}

enum ReadReqOutcome {
    Eof,
    Request(HttpRequest, BodyBudgetGuard),
    Reject(HttpResponse),
}

async fn handle_http_conn(
    mut stream: TcpStream,
    ctx: Arc<ApiContext>,
    inflight_body_bytes: Arc<AtomicUsize>,
) -> std::io::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut carry = Vec::with_capacity(2048);
    // HTTP/1.1 Keep-Alive loop eliminates TCP handshake & TIME_WAIT churn on 2s telemetry polls.
    for idx in 0..MAX_KEEPALIVE_REQUESTS {
        let Ok(read_res) = timeout(
            HTTP_IO_TIMEOUT,
            read_http_request(&mut stream, &mut carry, &ctx, &inflight_body_bytes),
        )
        .await
        else {
            break;
        };
        let (resp, keep_alive) = match read_res? {
            ReadReqOutcome::Eof => break,
            ReadReqOutcome::Reject(resp) => (resp, false),
            ReadReqOutcome::Request(req, _body_guard) => {
                let keep_alive = req.keep_alive && idx + 1 < MAX_KEEPALIVE_REQUESTS;
                (dispatch_request(&req, &ctx).await, keep_alive)
            }
        };
        let Ok(written) = timeout(
            HTTP_IO_TIMEOUT,
            write_http_response(&mut stream, &resp, keep_alive),
        )
        .await
        else {
            return Ok(());
        };
        written?;
        if !keep_alive {
            break;
        }
    }
    // Only drain at connection teardown, after dropping the body and its budget guard.
    // A successful write can leave most of a large response in TCP's send queue.
    #[cfg(target_os = "linux")]
    crate::linux_sys::finish_pending_tcp_send(&mut stream, Duration::from_secs(1)).await;
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn read_http_request(
    stream: &mut TcpStream,
    carry: &mut Vec<u8>,
    ctx: &ApiContext,
    inflight_body_bytes: &Arc<AtomicUsize>,
) -> std::io::Result<ReadReqOutcome> {
    let mut buf = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = carry.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if carry.len() > 64 * 1024 {
            return Ok(ReadReqOutcome::Eof);
        }
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(ReadReqOutcome::Eof);
        }
        carry.extend_from_slice(&buf[..n]);
    };

    let Ok(hdr_text) = std::str::from_utf8(&carry[..header_end]) else {
        return Ok(ReadReqOutcome::Eof);
    };
    let mut lines = hdr_text.split("\r\n");
    let Some(req_line) = lines.next() else {
        return Ok(ReadReqOutcome::Eof);
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return Ok(ReadReqOutcome::Eof);
    };
    let version = parts.next().unwrap_or("HTTP/1.1");
    let (path, query) = target.split_once('?').map_or((target, ""), |(p, q)| (p, q));

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if matches!(key.as_str(), "host" | "origin" | "authorization")
                && headers.contains_key(&key)
            {
                return Ok(ReadReqOutcome::Reject(HttpResponse::error(
                    400,
                    format!("duplicate {key} header"),
                )));
            }
            if key == "content-length"
                && let Some(prev) = headers.get(&key)
                && prev != &val
            {
                return Ok(ReadReqOutcome::Reject(HttpResponse::error(
                    400,
                    "conflicting Content-Length headers",
                )));
            }
            headers.insert(key, val);
        }
    }
    let method_upper = method.to_ascii_uppercase();
    let path_owned = path.to_owned();
    let query_owned = query.to_owned();
    let conn_hdr = headers.get("connection").map(String::as_str);
    let mut keep_alive = if version.eq_ignore_ascii_case("HTTP/1.0") {
        conn_hdr.is_some_and(|v| v.eq_ignore_ascii_case("keep-alive"))
    } else {
        !conn_hdr.is_some_and(|v| v.eq_ignore_ascii_case("close"))
    };

    if headers.contains_key("transfer-encoding") {
        return Ok(ReadReqOutcome::Reject(HttpResponse::error(
            501,
            "Transfer-Encoding is not supported; send Content-Length",
        )));
    }
    let mut content_len: usize = match headers.get("content-length") {
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) => n,
            Err(_) => {
                return Ok(ReadReqOutcome::Reject(HttpResponse::error(
                    400,
                    "invalid Content-Length header",
                )));
            }
        },
        None => 0,
    };
    if content_len > MAX_API_BODY_BYTES {
        return Ok(ReadReqOutcome::Reject(HttpResponse::error(
            413,
            "payload too large: request exceeds 8 MiB limit",
        )));
    }
    let (open_access, low_memory, authorized) = {
        let cfg = locked(&ctx.config);
        (
            cfg.api_secret.is_empty(),
            cfg.low_memory,
            check_auth_headers(&headers, &cfg.api_secret),
        )
    };
    // Only authenticated requests to protected endpoints (the only routes that consume a body)
    // get their body read. Anything the cross-site guard or auth will refuse is answered without
    // buffering it: otherwise any web page or LAN host could make the router hold dozens of
    // multi-MiB bodies before being turned away.
    if content_len > 0
        && (!is_protected_api_path(&path_owned)
            || !authorized
            || guard_cross_site(&method_upper, &headers, open_access).is_some())
    {
        content_len = 0;
        keep_alive = false;
    }
    let budget_limit = if low_memory {
        MAX_TOTAL_INFLIGHT_BODY_BYTES_LOW_MEM
    } else {
        MAX_TOTAL_INFLIGHT_BODY_BYTES
    };
    let Some(body_guard) = try_reserve_body_budget(inflight_body_bytes, content_len, budget_limit)
    else {
        return Ok(ReadReqOutcome::Reject(HttpResponse::error(
            503,
            "server busy: concurrent request body memory budget exceeded",
        )));
    };
    if headers
        .get("expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
    {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
    }

    let mut body = carry.split_off(header_end);
    carry.clear();
    while body.len() < content_len {
        let need = (content_len - body.len()).min(buf.len());
        let n = stream.read(&mut buf[..need]).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    if body.len() > content_len {
        *carry = body.split_off(content_len);
    }

    Ok(ReadReqOutcome::Request(
        HttpRequest {
            method: method_upper,
            path: path_owned,
            query: query_owned,
            headers,
            body,
            keep_alive,
        },
        body_guard,
    ))
}

async fn write_http_response(
    stream: &mut TcpStream,
    resp: &HttpResponse,
    keep_alive: bool,
) -> std::io::Result<()> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let etag_line = resp
        .etag
        .as_deref()
        .map(|t| format!("ETag: {t}\r\n"))
        .unwrap_or_default();
    let csp_line = resp
        .csp
        .map(|c| format!("Content-Security-Policy: {c}\r\n"))
        .unwrap_or_default();
    let hdr = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}{}X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCache-Control: {}\r\nConnection: {}\r\n\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len(),
        etag_line,
        csp_line,
        resp.cache_control,
        conn,
    );
    // On the final response only, keep the last partial segment available
    // for FIN. finish_pending_tcp_send immediately shuts down the write half,
    // flushing TCP_CORK. Never delay a reusable connection waiting for EOF.
    #[cfg(target_os = "linux")]
    if !keep_alive {
        let _ = socket2::SockRef::from(&*stream).set_tcp_cork(true);
    }
    // Coalesce the header and body of typical API payloads into one write.
    if resp.body.len() <= 32 * 1024 {
        let mut combined = Vec::with_capacity(hdr.len() + resp.body.len());
        combined.extend_from_slice(hdr.as_bytes());
        combined.extend_from_slice(&resp.body);
        stream.write_all(&combined).await?;
    } else {
        stream.write_all(hdr.as_bytes()).await?;
        stream.write_all(&resp.body).await?;
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    let mut diff = 0u8;
    for (&x, &y) in da.iter().zip(db.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Validates Bearer-token authentication strictly via the `Authorization: Bearer <secret>` header
/// (never via URL query strings, which leak secrets into browser history and proxy/access logs).
fn check_auth(req: &HttpRequest, secret: &str) -> bool {
    check_auth_headers(&req.headers, secret)
}

fn check_auth_headers(headers: &HashMap<String, String>, secret: &str) -> bool {
    if secret.is_empty() {
        return true;
    }
    headers
        .get("authorization")
        .and_then(|auth| auth.trim().split_once(' '))
        .is_some_and(|(scheme, token)| {
            scheme.eq_ignore_ascii_case("bearer")
                && constant_time_eq(token.trim().as_bytes(), secret.as_bytes())
        })
}

fn is_private_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
    v4.is_loopback() || v4.is_private() || v4.is_link_local() || is_cgnat
}

fn is_private_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() {
        return true;
    }
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_private_ipv4(v4);
    }
    let seg0 = v6.segments()[0];
    // Unique local (fc00::/7) or unicast link-local (fe80::/10)
    (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
}

/// Host names a browser on the LAN legitimately uses to reach the router (loopback/RFC1918/ULA/
/// link-local IP literals, `localhost`, single-label LAN names, and private suffixes). Public IP
/// literals, empty hosts, and public domains under open access are rejected as DNS-rebinding risks.
fn is_private_host(host_header: &str) -> bool {
    let host = host_header.trim();
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'/' | b'@'))
    {
        return false;
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                return false;
            };
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
        return ip_part.parse::<Ipv6Addr>().is_ok_and(is_private_ipv6);
    }
    let name = match host.rsplit_once(':') {
        Some((h, port))
            if !h.contains(':') && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            h
        }
        _ => host,
    };
    if name.is_empty() {
        return false;
    }
    if let Ok(ip) = name.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => is_private_ipv4(v4),
            IpAddr::V6(v6) => is_private_ipv6(v6),
        };
    }
    if !name.contains('.') {
        return name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    }
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost"
        || [
            ".lan",
            ".local",
            ".localdomain",
            ".home.arpa",
            ".internal",
            ".localhost",
        ]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

fn parse_origin_authority(origin: &str) -> Option<&str> {
    let trimmed = origin.trim();
    let authority = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))?;
    if authority.is_empty()
        || authority.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(b, b'/' | b'?' | b'#' | b'@')
        })
    {
        return None;
    }
    Some(authority)
}

/// CSRF + DNS-rebinding guard. The daemon ships without an API secret, so any web page the
/// LAN user visits could otherwise drive the control API (e.g. swap exits via
/// `subscription/convert`). Mutations must be same-origin JSON; with no secret configured the
/// Host header must also be a private LAN name or private/loopback IP literal.
fn guard_cross_site(
    method: &str,
    headers: &HashMap<String, String>,
    open_access: bool,
) -> Option<HttpResponse> {
    let host = headers.get("host").map_or("", String::as_str).trim();
    if open_access && !is_private_host(host) {
        return Some(HttpResponse::error(
            403,
            "forbidden: set api_secret to allow access via a public host name",
        ));
    }
    if matches!(method, "POST" | "PUT") {
        if let Some(origin) = headers.get("origin") {
            let Some(authority) = parse_origin_authority(origin) else {
                return Some(HttpResponse::error(403, "forbidden: malformed origin"));
            };
            if host.is_empty() || !authority.eq_ignore_ascii_case(host) {
                return Some(HttpResponse::error(403, "forbidden: cross-origin request"));
            }
        }
        let ct = headers.get("content-type").map_or("", String::as_str);
        if !ct
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("application/json")
        {
            return Some(HttpResponse::error(
                415,
                "unsupported media type: send application/json",
            ));
        }
    }
    None
}

fn is_protected_api_path(path: &str) -> bool {
    path.starts_with("/api/") || path.starts_with("/ai/") || path == "/.well-known/agent.json"
}

#[allow(clippy::too_many_lines)]
async fn dispatch_request(req: &HttpRequest, ctx: &Arc<ApiContext>) -> HttpResponse {
    if req.method == "OPTIONS" {
        return HttpResponse {
            status: 204,
            reason: "No Content",
            content_type: "text/plain",
            etag: None,
            cache_control: "no-store",
            csp: None,
            body: Cow::Borrowed(&[]),
        };
    }

    // Embedded Switchyard WebUI SPA (zero-copy static bytes + ETag 304)
    if req.method == "GET" && (req.path == "/" || req.path == "/index.html") {
        let inm = req.headers.get("if-none-match").map(String::as_str);
        return HttpResponse::html_static(crate::webui::INDEX_HTML, inm);
    }

    // Immutable public artwork. No profile or connection data is passed to these resources.
    if req.method == "GET" && matches!(req.path.as_str(), "/atlas.json" | "/atlas.webp") {
        let (content_type, bytes): (&str, &[u8]) = if req.path == "/atlas.webp" {
            ("image/webp", include_bytes!("atlas.webp"))
        } else {
            ("application/json", include_bytes!("atlas.json"))
        };
        return HttpResponse {
            status: 200,
            reason: "OK",
            content_type,
            etag: None,
            cache_control: "public, max-age=86400",
            csp: None,
            body: Cow::Borrowed(bytes),
        };
    }

    if req.method == "GET" && req.path == "/api/v1/health" {
        return HttpResponse::json(
            200,
            &serde_json::json!({
                "ok": true,
                "service": "laved",
                "version": env!("CARGO_PKG_VERSION"),
                "apiVersion": CONTROL_API_VERSION,
                "aiProtocolVersion": crate::ai::AI_PROTOCOL_VERSION,
                "uptimeSecs": ctx.started_at.elapsed().as_secs()
            }),
        );
    }

    let secret = ctx
        .config
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .api_secret
        .clone();
    if is_protected_api_path(&req.path) {
        if let Some(denied) = guard_cross_site(&req.method, &req.headers, secret.is_empty()) {
            return denied;
        }
        if !check_auth(req, &secret) {
            return HttpResponse::error(401, "unauthorized: invalid or missing API token");
        }
    }

    if req.path.starts_with("/ai/v1/") || req.path == "/.well-known/agent.json" {
        return crate::ai::dispatch_ai_request(req, ctx).await;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/telemetry") => handle_telemetry(ctx),
        ("GET", "/api/v1/waterfall") => handle_waterfall(req, ctx),
        ("GET", "/api/v1/waterfall/summary") => handle_waterfall_summary(ctx),
        ("GET", "/api/v1/smart-route/heatmap") => handle_smart_route_heatmap(ctx),
        ("POST", "/api/v1/smart-route/mode") => handle_smart_route_mode(req, ctx),
        ("GET", "/api/v1/config") => handle_get_config(ctx),
        ("PUT" | "POST", "/api/v1/config") => handle_update_config(req, ctx).await,
        ("PUT" | "POST", "/api/v1/router-config") => handle_update_router_config(req, ctx).await,
        ("POST", "/api/v1/demo/toggle") => handle_demo_toggle(req, ctx),
        ("POST", "/api/v1/probe/start") => handle_probe_start(ctx),
        ("GET", p) if p.starts_with("/api/v1/probe/") => handle_probe_poll(p, ctx),
        ("POST", "/api/v1/wrl/check") => handle_wrl_check(req, ctx),
        ("POST", "/api/v1/wrl/import") => handle_wrl_import(req),
        ("POST", "/api/v1/trace") => handle_trace(req, ctx),
        ("POST", "/api/v1/subscription/convert") => handle_subscription_convert(req, ctx).await,
        ("POST", "/api/v1/switch") => handle_switch(req, ctx).await,
        ("GET", "/api/v1/subscriptions") => handle_subscriptions_get(ctx),
        ("PUT" | "POST", p) if p.starts_with("/api/v1/subscriptions/") => {
            handle_subscription_route(req, ctx, &p["/api/v1/subscriptions/".len()..]).await
        }
        ("GET", "/api/v1/zhidu/account") => crate::zhidu_account::handle(req, ctx, "").await,
        ("POST", p) if p.starts_with("/api/v1/zhidu/account/") => {
            crate::zhidu_account::handle(req, ctx, &p["/api/v1/zhidu/account/".len()..]).await
        }
        ("GET" | "POST", "/api/v1/plugins") => {
            crate::plugins::handle_plugins_route(req, ctx, "").await
        }
        ("GET" | "POST", p) if p.starts_with("/api/v1/plugins/") => {
            crate::plugins::handle_plugins_route(req, ctx, &p["/api/v1/plugins/".len()..]).await
        }
        ("POST", "/api/v1/resources/inspect") => handle_resource_inspect(req),
        ("POST", "/api/v1/network/reset") => handle_network_reset(ctx).await,
        ("GET", "/api/v1/nftables/preview") => handle_nftables_preview(ctx),
        ("POST", "/api/v1/doctor") => handle_doctor(ctx),
        ("GET", "/api/v1/tune") => handle_tune_check(ctx).await,
        ("GET", "/api/v1/tune/status") => handle_tune_status(ctx),
        ("POST", "/api/v1/tune/apply") => handle_tune_start(req, ctx, "apply").await,
        ("POST", "/api/v1/tune/undo") => handle_tune_start(req, ctx, "undo").await,
        ("GET", "/api/v1/pair-info") => handle_pair_info(req, ctx),
        ("POST", "/api/v1/pair/enable-lan") => handle_pair_enable_lan(req, ctx).await,
        ("GET", "/api/v1/home-gate/snippet") => handle_home_gate_snippet(req, ctx),
        _ => HttpResponse::error(
            404,
            format!("unknown endpoint: {} {}", req.method, req.path),
        ),
    }
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key && !v.is_empty()).then_some(v)
    })
}

fn handle_home_gate_snippet(req: &HttpRequest, ctx: &ApiContext) -> HttpResponse {
    let snap = (ctx.home_gate_status)();
    let cfg = locked(&ctx.config).clone();
    let host = query_param(&req.query, "host").unwrap_or("home.example.com");
    let sni = query_param(&req.query, "sni").unwrap_or(host);
    let port = query_param(&req.query, "port")
        .and_then(|v| v.parse::<u16>().ok())
        .or_else(|| {
            snap.listen
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u16>().ok())
        })
        .or_else(|| {
            cfg.home_gate_listen
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u16>().ok())
        })
        .unwrap_or(18443);
    let domains_raw: Vec<String> = query_param(&req.query, "domains").map_or_else(
        || vec!["lan".to_owned(), sni.to_owned()],
        |raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        },
    );
    let cidr_refs: Vec<&str> = cfg
        .home_gate_allowed_cidrs
        .iter()
        .map(String::as_str)
        .collect();
    let domain_refs: Vec<&str> = domains_raw.iter().map(String::as_str).collect();
    let fp = if snap.cert_fingerprint.is_empty() {
        "<CERT_SHA256_FINGERPRINT>"
    } else {
        snap.cert_fingerprint.as_str()
    };
    let snippet = lave_runtime::generate_home_gate_client_snippet(
        host,
        port,
        sni,
        fp,
        &cidr_refs,
        &domain_refs,
    );
    HttpResponse::json(
        200,
        &serde_json::json!({
            "ok": true,
            "running": snap.running,
            "homeGate": snap,
            "snippet": snippet,
        }),
    )
}

fn handle_waterfall(req: &HttpRequest, ctx: &ApiContext) -> HttpResponse {
    let router = ctx.router.load_full();
    let limit = req
        .query
        .split('&')
        .find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            (k == "limit").then(|| v.parse::<usize>().ok()).flatten()
        })
        .unwrap_or(100)
        .clamp(1, router.waterfall_capacity());
    let records = router.recent_detailed_waterfall(limit);
    HttpResponse::json(
        200,
        &serde_json::json!({
            "ok": true,
            "capacity": router.waterfall_capacity(),
            "count": records.len(),
            "records": records,
        }),
    )
}

fn handle_waterfall_summary(ctx: &ApiContext) -> HttpResponse {
    let router = ctx.router.load_full();
    let summary = router.waterfall_summary();
    HttpResponse::json(
        200,
        &serde_json::json!({
            "ok": true,
            "summary": summary,
        }),
    )
}

fn handle_smart_route_heatmap(ctx: &ApiContext) -> HttpResponse {
    let router = ctx.router.load_full();
    HttpResponse::json(
        200,
        &serde_json::json!({
            "ok": true,
            "smartRoute": router.smart_route_snapshot(),
        }),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmartRouteModeReq {
    enabled: Option<bool>,
    reset: Option<bool>,
}

fn handle_smart_route_mode(req: &HttpRequest, ctx: &ApiContext) -> HttpResponse {
    let Ok(payload) = serde_json::from_slice::<SmartRouteModeReq>(&req.body) else {
        return HttpResponse::error(400, "invalid JSON payload");
    };
    let router = ctx.router.load_full();
    if payload.reset.unwrap_or(false) {
        router.reset_smart_route();
    }
    if let Some(enabled) = payload.enabled {
        router.set_tide_smart_route(enabled);
        locked(&ctx.config).tide_smart_route = enabled;
    }
    HttpResponse::json(
        200,
        &serde_json::json!({
            "ok": true,
            "enabled": router.tide_smart_route(),
            "smartRoute": router.smart_route_snapshot(),
        }),
    )
}

fn handle_telemetry(ctx: &ApiContext) -> HttpResponse {
    HttpResponse::json(200, &build_telemetry_json(ctx))
}

#[allow(clippy::too_many_lines)]
pub(crate) fn build_telemetry_json(ctx: &ApiContext) -> serde_json::Value {
    let router = ctx.router.load_full();
    // Extract scalar metadata under a sub-microsecond lock (zero RouterConfig::clone()).
    let (proxy_mode, topology, ipv6_mode, dns_mode) = {
        let cfg = ctx
            .config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            cfg.proxy_mode.as_str(),
            cfg.topology.as_str(),
            cfg.ipv6_mode.as_str(),
            cfg.dns_mode.as_str(),
        )
    };
    let startup_warning = ctx
        .startup_warning
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let mut counters = router.counters_snapshot();
    let mut dns = (ctx.dns_counters)();
    let summary = ctx.cached_summary.load();
    let choices = router.current_choices();
    let mut latencies = router.node_latencies_snapshot();
    let mut ttfb_samples = router.ttfb_samples_snapshot();
    let mut recent_flows = router.recent_flows_snapshot();
    let mut active_tcp = ctx.stats.active_tcp.load(Ordering::Relaxed);
    let mut active_udp = ctx.stats.active_udp.load(Ordering::Relaxed);
    if let Some(ref tun_counts_fn) = ctx.on_tun_counts {
        let tun = tun_counts_fn();
        active_tcp = active_tcp.saturating_add(tun.tcp);
        active_udp = active_udp.saturating_add(tun.udp);
    }

    if let Some(ref sim) = ctx.demo {
        counters.forwarded += sim.forwarded.load(Ordering::Relaxed);
        counters.direct += sim.direct.load(Ordering::Relaxed);
        counters.rejected += sim.rejected.load(Ordering::Relaxed);
        counters.pool_hits += sim.pool_hits.load(Ordering::Relaxed);
        counters.pool_misses += sim.pool_misses.load(Ordering::Relaxed);
        counters.pool_prewarmed += sim.pool_prewarmed.load(Ordering::Relaxed);
        counters.pool_recycled += sim.pool_recycled.load(Ordering::Relaxed);
        counters.sni_healed += sim.sni_healed.load(Ordering::Relaxed);
        counters.hedged_wins += sim.hedged_wins.load(Ordering::Relaxed);
        if counters.ewma_ttfb_ms == 0 {
            counters.ewma_ttfb_ms = sim.ewma_ttfb_ms.load(Ordering::Relaxed);
        }
        dns = sim.dns_snapshot(&dns);
        if ttfb_samples.is_empty() {
            ttfb_samples = sim
                .ttfb_samples
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .copied()
                .collect();
        }
        let mut combined = sim
            .flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .rev()
            .cloned()
            .collect::<Vec<_>>();
        combined.extend(recent_flows);
        combined.sort_by_key(|f| std::cmp::Reverse(f.timestamp_ms));
        combined.truncate(64);
        recent_flows = combined;
        for (k, v) in sim
            .latencies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
        {
            latencies.entry(k.clone()).or_insert(*v);
        }
        if sim.active.load(Ordering::Relaxed) {
            active_tcp = active_tcp.max(12);
            active_udp = active_udp.max(4);
        }
    }

    let (active_exit, active_exit_path) = if router.current_mode() == "direct" {
        ("DIRECT".to_owned(), Vec::new())
    } else if let Some(forced) = router.current_forced_node() {
        (forced, Vec::new())
    } else {
        let (exit, path) = router.active_primary_exit();
        (exit.unwrap_or_else(|| "DIRECT".to_owned()), path)
    };

    let zhidu_workbench_origin = summary
        .zhidu
        .as_ref()
        .map_or(lave_core::DEFAULT_ZHIDU_WORKBENCH_ORIGIN, |z| {
            z.safe_workbench_origin()
        });

    let intercept_desired = ctx.intercept.load(Ordering::Relaxed);
    let dataplane_active = if ctx.demo.is_some() {
        intercept_desired
    } else {
        read_dataplane_active_state().unwrap_or(intercept_desired)
    };
    let effective_intercept = dataplane_active;

    let mut payload = serde_json::json!({
        "ok": true,
        "running": true,
        "demoMode": ctx.demo.is_some(),
        "demoActive": ctx.demo.as_ref().is_some_and(|d| d.active.load(Ordering::Relaxed)),
        "version": env!("CARGO_PKG_VERSION"),
        "uptimeSecs": ctx.started_at.elapsed().as_secs(),
        "proxyMode": proxy_mode,
        "topology": topology,
        "routingMode": router.current_mode(),
        "forcedNode": router.current_forced_node(),
        "activeExit": active_exit,
        "activeExitPath": active_exit_path,
        "ipv6Mode": ipv6_mode,
        "dnsMode": dns_mode,
        "preferReliableGoogle": router.prefer_reliable_google(),
        "activeTcp": active_tcp,
        "activeUdp": active_udp,
        "bytesUp": ctx.stats.bytes_up.load(Ordering::Relaxed),
        "bytesDown": ctx.stats.bytes_down.load(Ordering::Relaxed),
        "rssBytes": read_process_rss_bytes(),
        "fdCount": read_process_fd_count(),
        "dataPlane": lave_runtime::anytls_data_plane_snapshot(),
        "warmPool": router.warm_pool_snapshot(),
        "geoAccel": router.geo_accel_snapshot(),
        "cake": (ctx.cake_status)(),
        "homeGate": (ctx.home_gate_status)(),
        "smartRoute": router.smart_route_snapshot(),
        "counters": counters,
        "dns": dns,
        "ttfbSamples": ttfb_samples,
        "recentFlows": recent_flows,
        "summary": &**summary,
        "zhiduWorkbenchOrigin": zhidu_workbench_origin,
        "geoCnStatus": geo_cn_status_json(ctx, &summary),
        "choices": choices,
        "latencies": latencies,
        "configEpoch": router.config_epoch(),
        "networkEpoch": router.network_epoch(),
        "startupWarning": startup_warning,
        "wrlLayerOffset": ctx.wrl_layer_offset(),
        "wrlPluginOffset": ctx.wrl_offsets().plugins,
    });
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("ssPreconnect".to_owned(), router.ss_preconnect_snapshot());
        obj.insert(
            "ssHelloRecovery".to_owned(),
            crate::mixed_proxy::hello::snapshot(),
        );
        obj.insert(
            "aiFirstReplyAborts".to_owned(),
            crate::mixed_proxy::first_reply::snapshot(),
        );
        obj.insert(
            "tproxyUdpSetup".to_owned(),
            crate::tproxy::pending::snapshot(),
        );
        obj.insert(
            "tproxyUdpDelivery".to_owned(),
            crate::tproxy::pending::delivery_snapshot(),
        );
        if let Some(health) = ctx.ai.dns_health() {
            obj.insert("dnsHealth".to_owned(), health);
            obj.insert("dnsRecovery".to_owned(), router.dns.upstream_recovery());
        }
        obj.insert(
            "intercept".to_owned(),
            serde_json::json!(effective_intercept),
        );
        obj.insert(
            "interceptDesired".to_owned(),
            serde_json::json!(intercept_desired),
        );
        obj.insert(
            "dataplaneActive".to_owned(),
            serde_json::json!(dataplane_active),
        );
    }

    payload
}

/// Reads the live dataplane marker maintained by `lave-firewall.sh`
/// (`/var/run/lave/dataplane.state`: `"1"` when `table inet lave` & policy routes are
/// active, `"0"` when torn down). Returns `None` off-`OpenWrt` or in tests so callers fall back
/// cleanly to `ctx.intercept`.
pub(crate) fn read_dataplane_active_state() -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string("/var/run/lave/dataplane.state").ok()?;
        match raw.trim() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[allow(clippy::too_many_lines)]
fn handle_get_config(ctx: &ApiContext) -> HttpResponse {
    let router = ctx.router.load_full();
    let cfg = ctx
        .config
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let wrl = ctx
        .wrl_source
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let mut router_cfg = serde_json::json!({
        "proxyMode": cfg.proxy_mode.as_str(),
        "topology": cfg.topology.as_str(),
        "ipv6Mode": cfg.ipv6_mode.as_str(),
        "dnsMode": cfg.dns_mode.as_str(),
        "mixedListen": cfg.mixed_listen,
        "tproxyPort": cfg.tproxy_port,
        "redirPort": cfg.redir_port,
        "dnsListen": cfg.dns_listen,
        "tunName": cfg.tun_name,
        "tunMtu": cfg.tun_mtu,
        "routingMark": cfg.routing_mark,
        "tproxyMark": cfg.tproxy_mark,
        "routeTable": cfg.route_table,
        "lanInterfaces": cfg.lan_interfaces,
        "proxyRouterSelf": cfg.proxy_router_self,
        "blockDot853": cfg.block_dot_853,
        "blockQuicUdp443": cfg.block_quic_udp_443,
        "tideQuicReject": cfg.tide_quic_reject,
        "tideZeroAlloc": cfg.tide_zero_alloc,
        "tideBbr": cfg.tide_bbr,
        "tideWarmPool": cfg.tide_warm_pool,
        "tideTfo": cfg.tide_tfo,
        "tideGeoipAccel": cfg.tide_geoip_accel,
        "tideCnRealIp": cfg.tide_cn_real_ip,
        "tideCake": cfg.tide_cake,
        "tideCakeIngress": cfg.tide_cake_ingress,
        "tideCakeUpMbps": cfg.tide_cake_up_mbps,
        "tideCakeDownMbps": cfg.tide_cake_down_mbps,
        "wanfuseDscpBridge": cfg.wanfuse_dscp_bridge,
        "tideSmartRoute": cfg.tide_smart_route,
        "bypassPrivateLan": cfg.bypass_private_lan,
        "bypassDockerTailscale": cfg.bypass_docker_tailscale,
        "bypassCnIp": cfg.bypass_cn_ip,
        "commonPortsOnly": cfg.common_ports_only,
        "aclMode": cfg.acl_mode.as_str(),
        "aclIps": cfg.acl_ips,
        "aclMacs": cfg.acl_macs,
        "lowMemory": cfg.low_memory,
    });
    if let Some(obj) = router_cfg.as_object_mut() {
        obj.insert(
            "homeGateEnabled".to_owned(),
            serde_json::json!(cfg.home_gate_enabled),
        );
        obj.insert(
            "homeGateListen".to_owned(),
            serde_json::json!(cfg.home_gate_listen),
        );
        obj.insert(
            "homeGateCertPath".to_owned(),
            serde_json::json!(cfg.home_gate_cert_path),
        );
        obj.insert(
            "homeGateKeyPath".to_owned(),
            serde_json::json!(cfg.home_gate_key_path),
        );
        obj.insert(
            "homeGatePasswordConfigured".to_owned(),
            serde_json::json!(cfg.has_home_gate_password()),
        );
        obj.insert(
            "homeGatePasswordFile".to_owned(),
            serde_json::json!(cfg.home_gate_password_file),
        );
        obj.insert(
            "homeGateAllowedCidrs".to_owned(),
            serde_json::json!(cfg.home_gate_allowed_cidrs),
        );
        obj.insert(
            "homeGateAllowAllTargets".to_owned(),
            serde_json::json!(cfg.home_gate_allow_all_targets),
        );
        obj.insert(
            "homeGateAllowUdp".to_owned(),
            serde_json::json!(cfg.home_gate_allow_udp),
        );
    }
    HttpResponse::json(
        200,
        &serde_json::json!({
            "ok": true,
            "routingMode": router.current_mode(),
            "forcedNode": router.current_forced_node(),
            "choices": router.current_choices(),
            "preferReliableGoogle": router.prefer_reliable_google(),
            "wrlRules": wrl,
            "routerConfig": router_cfg,
        }),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateConfigReq {
    routing_mode: Option<String>,
    #[allow(clippy::option_option)]
    forced_node: Option<Option<String>>,
    choices: Option<HashMap<String, String>>,
    prefer_reliable_google: Option<bool>,
    wrl_rules: Option<String>,
}

async fn handle_update_config(req: &HttpRequest, ctx: &ApiContext) -> HttpResponse {
    let Ok(payload) = serde_json::from_slice::<UpdateConfigReq>(&req.body) else {
        return HttpResponse::error(400, "invalid JSON payload");
    };
    let _serial = ctx.apply_lock.lock().await;
    let router = ctx.router.load_full();
    let mode = payload
        .routing_mode
        .unwrap_or_else(|| router.current_mode().to_owned());
    let forced_node = match payload.forced_node {
        Some(v) => v,
        None => router.current_forced_node(),
    };
    let mut choices = router.current_choices();
    if let Some(updates) = payload.choices {
        for (k, v) in updates {
            choices.insert(k, v);
        }
    }
    let prefer_reliable_google = payload
        .prefer_reliable_google
        .unwrap_or_else(|| router.prefer_reliable_google());
    let wrl_source = payload
        .wrl_rules
        .unwrap_or_else(|| locked(&ctx.wrl_source).clone());
    let ext_json = locked(&ctx.external_resources_json).clone();
    let layer = locked(&ctx.wrl_layer).clone();
    let opts = TunnelRouterOptions {
        mode: mode.clone(),
        forced_node: forced_node.clone(),
        choices: choices.clone(),
        prefer_reliable_google,
        tide_quic_reject: router.tide_quic_reject(),
        tide_zero_alloc: router.tide_zero_alloc(),
        tide_warm_pool: router.tide_warm_pool(),
        tide_geoip_accel: router.tide_geoip_accel(),
        tide_cn_real_ip: router.tide_cn_real_ip(),
        tide_smart_route: router.tide_smart_route(),
        pool_policy: router.anytls_pool.policy(),
        geo_policy: router.geo_classifier.policy(),
        wrl_rules: ctx.effective_wrl(&wrl_source, &layer),
        external_resources_json: ext_json,
        has_probe_memory_headroom: None,
    };

    let applied = match ctx.apply_router_options(opts).await {
        Ok(r) => r,
        Err(e) => {
            let line_hint = extract_wrl_line(&e);
            return HttpResponse::json(
                400,
                &serde_json::json!({
                    "ok": false,
                    "error": format!("热更新被拒绝（旧配置已保留）: {e}"),
                    "line": line_hint,
                }),
            );
        }
    };
    if let Err(e) = ctx.store_rules(&wrl_source, &layer) {
        return HttpResponse::error(500, e);
    }

    let (choices_path, mode_uci, forced_uci) = {
        let mut cfg = locked(&ctx.config);
        cfg.routing_mode.clone_from(&mode);
        cfg.forced_node.clone_from(&forced_node);
        cfg.block_quic_udp_443 = prefer_reliable_google;
        cfg.choices.clone_from(&choices);
        (
            cfg.choices_path.clone(),
            cfg.routing_mode.clone(),
            cfg.forced_node.clone().unwrap_or_default(),
        )
    };
    if let Err(e) = save_persisted_choices(choices_path.as_deref(), &choices) {
        return HttpResponse::error(500, format!("持久化策略组选择失败: {e}"));
    }
    if ctx.demo.is_none() {
        let quic_uci = if prefer_reliable_google { "1" } else { "0" }.to_owned();
        let _ = tokio::task::spawn_blocking(move || {
            let pairs = [
                ("routing_mode", mode_uci),
                ("forced_node", forced_uci),
                ("block_quic_udp_443", quic_uci),
            ];
            let _ = crate::linux_sys::persist_uci_options(&pairs);
            // Flush dnsmasq cache so mode/WRL changes take effect immediately without waiting
            // for stale Fake-IP / real-IP TTLs to expire on LAN clients.
            crate::linux_sys::flush_dnsmasq_cache();
        })
        .await;
    }

    HttpResponse::json(
        200,
        &serde_json::json!({
            "ok": true,
            "configEpoch": applied.config_epoch(),
            "warnings": applied.counters_snapshot().config_warnings,
        }),
    )
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpdateRouterCfgReq {
    pub(crate) proxy_mode: Option<ProxyMode>,
    pub(crate) topology: Option<RouterTopology>,
    pub(crate) ipv6_mode: Option<Ipv6Mode>,
    pub(crate) dns_mode: Option<DnsMode>,
    pub(crate) proxy_router_self: Option<bool>,
    pub(crate) block_dot_853: Option<bool>,
    pub(crate) block_quic_udp_443: Option<bool>,
    pub(crate) tide_quic_reject: Option<bool>,
    pub(crate) tide_zero_alloc: Option<bool>,
    pub(crate) tide_bbr: Option<bool>,
    pub(crate) tide_warm_pool: Option<bool>,
    pub(crate) tide_tfo: Option<bool>,
    pub(crate) tide_geoip_accel: Option<bool>,
    pub(crate) tide_cn_real_ip: Option<bool>,
    pub(crate) tide_cake: Option<bool>,
    pub(crate) tide_cake_ingress: Option<bool>,
    #[allow(clippy::option_option)]
    pub(crate) tide_cake_up_mbps: Option<Option<f64>>,
    #[allow(clippy::option_option)]
    pub(crate) tide_cake_down_mbps: Option<Option<f64>>,
    pub(crate) wanfuse_dscp_bridge: Option<bool>,
    pub(crate) home_gate_enabled: Option<bool>,
    pub(crate) home_gate_listen: Option<String>,
    pub(crate) home_gate_allowed_cidrs: Option<Vec<String>>,
    pub(crate) home_gate_allow_all_targets: Option<bool>,
    pub(crate) home_gate_allow_udp: Option<bool>,
    pub(crate) tide_smart_route: Option<bool>,
    pub(crate) bypass_private_lan: Option<bool>,
    pub(crate) bypass_docker_tailscale: Option<bool>,
    pub(crate) bypass_cn_ip: Option<bool>,
    pub(crate) common_ports_only: Option<bool>,
    pub(crate) low_memory: Option<bool>,
    pub(crate) acl_mode: Option<AclMode>,
    pub(crate) acl_ips: Option<Vec<String>>,
    pub(crate) acl_macs: Option<Vec<String>>,
    pub(crate) lan_interfaces: Option<Vec<String>>,
}

async fn handle_update_router_config(req: &HttpRequest, ctx: &ApiContext) -> HttpResponse {
    let Ok(payload) = serde_json::from_slice::<UpdateRouterCfgReq>(&req.body) else {
        return HttpResponse::error(400, "invalid router config JSON");
    };
    let snapshot = apply_router_cfg_patch(payload, ctx);

    // On OpenWrt the source of truth is UCI: persist and let procd respawn with the new
    // firewall/DNS/listener setup. Demo/dev hosts keep the change in memory only.
    let persisted = if ctx.demo.is_some() {
        false
    } else {
        let cfg_for_uci = snapshot.clone();
        tokio::task::spawn_blocking(move || {
            crate::linux_sys::persist_router_config_uci(&cfg_for_uci)
        })
        .await
        .unwrap_or(false)
    };

    let cn = load_cn_sets_for_preview(&snapshot, ctx.demo.is_some());
    let ruleset = generate_nftables_ruleset(&snapshot, &cn);
    let ip_cmds = render_ip_route_commands(&snapshot);
    HttpResponse::json(
        200,
        &serde_json::json!({
            "ok": true,
            "persisted": persisted,
            "restarting": persisted,
            "ruleset": ruleset,
            "ipRouteCommands": ip_cmds,
            "cnIpv4Count": cn.ipv4.len(),
            "cnIpv6Count": cn.ipv6.len(),
        }),
    )
}

/// Applies a partial router-config patch under the config lock and returns the new snapshot.
#[allow(clippy::too_many_lines)]
pub(crate) fn apply_router_cfg_patch(
    payload: UpdateRouterCfgReq,
    ctx: &ApiContext,
) -> RouterConfig {
    let mut cfg = ctx
        .config
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(v) = payload.proxy_mode {
        cfg.proxy_mode = v;
    }
    if let Some(v) = payload.topology {
        cfg.topology = v;
    }
    if let Some(v) = payload.ipv6_mode {
        cfg.ipv6_mode = v;
        if let Some(ref hook) = ctx.on_ipv6_mode_change {
            hook(v);
        }
    }
    if let Some(v) = payload.dns_mode {
        cfg.dns_mode = v;
    }
    if let Some(v) = payload.proxy_router_self {
        cfg.proxy_router_self = v;
    }
    if let Some(v) = payload.block_dot_853 {
        cfg.block_dot_853 = v;
    }
    if let Some(v) = payload.block_quic_udp_443 {
        cfg.block_quic_udp_443 = v;
    }
    if let Some(v) = payload.tide_quic_reject {
        cfg.tide_quic_reject = v;
    }
    if let Some(v) = payload.tide_zero_alloc {
        cfg.tide_zero_alloc = v;
    }
    if let Some(v) = payload.tide_bbr {
        cfg.tide_bbr = v;
        lave_runtime::set_tide_bbr_enabled(v);
    }
    if let Some(v) = payload.tide_warm_pool {
        cfg.tide_warm_pool = v;
    }
    if let Some(v) = payload.tide_tfo {
        cfg.tide_tfo = v;
        lave_runtime::set_tide_tfo_enabled(v);
    }
    if let Some(v) = payload.tide_geoip_accel {
        cfg.tide_geoip_accel = v;
    }
    if let Some(v) = payload.tide_cn_real_ip {
        cfg.tide_cn_real_ip = v;
    }
    if let Some(v) = payload.tide_cake {
        cfg.tide_cake = v;
        lave_runtime::set_tide_cake_dscp_enabled(cfg.tide_cake || cfg.tide_cake_ingress);
    }
    if let Some(v) = payload.tide_cake_ingress {
        cfg.tide_cake_ingress = v;
        lave_runtime::set_tide_cake_dscp_enabled(cfg.tide_cake || cfg.tide_cake_ingress);
    }
    if let Some(v) = payload.tide_cake_up_mbps {
        cfg.tide_cake_up_mbps = v.filter(|x| x.is_finite() && *x > 0.0);
    }
    if let Some(v) = payload.tide_cake_down_mbps {
        cfg.tide_cake_down_mbps = v.filter(|x| x.is_finite() && *x > 0.0);
    }
    if let Some(v) = payload.wanfuse_dscp_bridge {
        cfg.wanfuse_dscp_bridge = v;
        lave_runtime::set_wanfuse_tunnel_dscp(if v { 26 } else { 0 });
        lave_runtime::set_tide_cake_dscp_enabled(cfg.tide_cake || cfg.tide_cake_ingress);
    }
    if let Some(v) = payload.home_gate_enabled {
        cfg.home_gate_enabled = v;
    }
    if let Some(v) = payload.home_gate_listen {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            trimmed.clone_into(&mut cfg.home_gate_listen);
        }
    }
    if let Some(v) = payload.home_gate_allowed_cidrs {
        cfg.home_gate_allowed_cidrs = v;
    }
    if let Some(v) = payload.home_gate_allow_all_targets {
        cfg.home_gate_allow_all_targets = v;
    }
    if let Some(v) = payload.home_gate_allow_udp {
        cfg.home_gate_allow_udp = v;
    }
    if let Some(v) = payload.tide_smart_route {
        cfg.tide_smart_route = v;
        ctx.router.load().set_tide_smart_route(v);
    }
    if let Some(v) = payload.bypass_private_lan {
        cfg.bypass_private_lan = v;
    }
    if let Some(v) = payload.bypass_docker_tailscale {
        cfg.bypass_docker_tailscale = v;
    }
    if let Some(v) = payload.bypass_cn_ip {
        cfg.bypass_cn_ip = v;
    }
    if let Some(v) = payload.common_ports_only {
        cfg.common_ports_only = v;
    }
    if let Some(v) = payload.low_memory {
        cfg.low_memory = v;
    }
    if let Some(v) = payload.acl_mode {
        cfg.acl_mode = v;
    }
    if let Some(v) = payload.acl_ips {
        cfg.acl_ips = v;
    }
    if let Some(v) = payload.acl_macs {
        cfg.acl_macs = v;
    }
    if let Some(v) = payload.lan_interfaces
        && !v.is_empty()
    {
        cfg.lan_interfaces = v;
    }
    cfg.clone()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DemoToggleReq {
    active: Option<bool>,
}

fn handle_demo_toggle(req: &HttpRequest, ctx: &ApiContext) -> HttpResponse {
    let Some(ref sim) = ctx.demo else {
        return HttpResponse::error(400, "not running in demo mode");
    };
    let next = serde_json::from_slice::<DemoToggleReq>(&req.body)
        .ok()
        .and_then(|p| p.active)
        .unwrap_or_else(|| !sim.active.load(Ordering::Relaxed));
    sim.active.store(next, Ordering::Relaxed);
    HttpResponse::json(200, &serde_json::json!({ "ok": true, "demoActive": next }))
}

fn handle_probe_start(ctx: &ApiContext) -> HttpResponse {
    let router = ctx.router.load_full();
    if let Some(ref sim) = ctx.demo {
        let names = router.profile.summary().anytls_nodes;
        let job_id = sim.start_demo_probe(&names);
        return HttpResponse::json(200, &serde_json::json!({ "ok": true, "jobId": job_id }));
    }
    let job_id = router.start_probe_all_nodes(
        "http://www.gstatic.com/generate_204",
        Duration::from_millis(3500),
        12,
        true,
    );
    HttpResponse::json(200, &serde_json::json!({ "ok": true, "jobId": job_id }))
}

fn handle_probe_poll(path: &str, ctx: &ApiContext) -> HttpResponse {
    let Some(raw_id) = path.strip_prefix("/api/v1/probe/") else {
        return HttpResponse::error(400, "missing probe job id");
    };
    let Ok(job_id) = raw_id.parse::<u64>() else {
        return HttpResponse::error(400, "invalid probe job id");
    };
    if let Some(ref sim) = ctx.demo
        && let Some(snap) = sim.poll_demo_probe(job_id)
    {
        return HttpResponse::json(200, &snap);
    }
    let router = ctx.router.load_full();
    match router.poll_probe_state(job_id) {
        Some(snap) => HttpResponse::json(200, &snap),
        None => HttpResponse::error(404, "probe job not found"),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WrlCheckReq {
    source: String,
}

fn handle_wrl_check(req: &HttpRequest, ctx: &ApiContext) -> HttpResponse {
    let Ok(payload) = serde_json::from_slice::<WrlCheckReq>(&req.body) else {
        return HttpResponse::error(400, "invalid JSON payload");
    };
    let router = ctx.router.load_full();
    let is_known = |name: &str| {
        router.profile.groups.contains_key(name) || router.profile.nodes.contains_key(name)
    };
    match WrlEngine::compile_with_targets(&payload.source, is_known) {
        Ok(mut engine) => {
            let missing = router.missing_geo_tables(&engine);
            engine.push_diagnostics(missing);
            HttpResponse::json(
                200,
                &serde_json::json!({
                    "ok": true,
                    "report": engine.report(),
                }),
            )
        }
        Err(err) => HttpResponse::json(
            200,
            &serde_json::json!({
                "ok": false,
                "line": err.line,
                "error": err.message,
            }),
        ),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WrlImportReq {
    content: String,
    default_action: Option<String>,
}

fn handle_wrl_import(req: &HttpRequest) -> HttpResponse {
    let Ok(payload) = serde_json::from_slice::<WrlImportReq>(&req.body) else {
        return HttpResponse::error(400, "invalid JSON payload");
    };
    let def = payload.default_action.as_deref().unwrap_or("Proxy");
    let res = import_foreign_rules(&payload.content, def);
    HttpResponse::json(200, &serde_json::json!({ "ok": true, "result": res }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TraceReq {
    target: String,
    resolved_ip: Option<String>,
}

fn handle_trace(req: &HttpRequest, ctx: &ApiContext) -> HttpResponse {
    let Ok(payload) = serde_json::from_slice::<TraceReq>(&req.body) else {
        return HttpResponse::error(400, "invalid JSON payload");
    };
    let (host, port, network) = parse_trace_spec(&payload.target);
    if host.is_empty() {
        return HttpResponse::error(400, "empty target host");
    }
    let resolved_ip = payload
        .resolved_ip
        .as_deref()
        .and_then(|s| s.trim().parse::<IpAddr>().ok());
    let router = ctx.router.load_full();
    let explanation = router.explain_route(&host, port, network, resolved_ip);
    HttpResponse::json(
        200,
        &serde_json::json!({
            "ok": true,
            "explanation": explanation,
        }),
    )
}

/// Parses `"host[:port][/tcp|udp]"` for Trace UI & CLI.
pub fn parse_trace_spec(spec: &str) -> (String, u16, NetworkKind) {
    let s = spec.trim();
    let (host_port, net) = match s.rsplit_once('/') {
        Some((hp, proto)) if proto.eq_ignore_ascii_case("udp") => (hp, NetworkKind::Udp),
        Some((hp, proto)) if proto.eq_ignore_ascii_case("tcp") => (hp, NetworkKind::Tcp),
        _ => (s, NetworkKind::Tcp),
    };
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        if let Some((ip, tail)) = rest.split_once(']') {
            let p = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(443);
            (ip.to_owned(), p)
        } else {
            (host_port.to_owned(), 443)
        }
    } else if let Some((h, p)) = host_port.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port_num) = p.parse::<u16>()
    {
        (h.to_owned(), port_num)
    } else {
        (host_port.to_owned(), 443)
    };
    (host, port, net)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SubConvertReq {
    content: String,
    #[serde(default = "default_true")]
    apply_live: bool,
    #[serde(default)]
    pause_nodes_auto_update: bool,
}

fn default_true() -> bool {
    true
}

async fn handle_subscription_convert(req: &HttpRequest, ctx: &Arc<ApiContext>) -> HttpResponse {
    let Ok(payload) = serde_json::from_slice::<SubConvertReq>(&req.body) else {
        return HttpResponse::error(400, "invalid JSON payload");
    };
    let content = payload.content.into_bytes();
    let (converted, report) =
        match tokio::task::spawn_blocking(move || import_subscription(&content, None)).await {
            Ok(Ok(import)) => (import.profile, import.report),
            Ok(Err(e)) => return HttpResponse::error(400, e),
            Err(e) => return HttpResponse::error(500, e.to_string()),
        };
    if !payload.apply_live {
        return match CompiledRoutingProfile::from_json_bytes(&converted) {
            Ok(p) => HttpResponse::json(
                200,
                &serde_json::json!({
                    "ok": true,
                    "applied": false,
                    "restarting": false,
                    "summary": p.summary(),
                    "report": report,
                }),
            ),
            Err(_) => HttpResponse::error(400, "转换后的配置未通过严格结构校验"),
        };
    }
    let applied = {
        let _serial = ctx.apply_lock.lock().await;
        apply_profile(ctx, converted).await
    };
    match applied {
        Ok((summary, restarting)) => {
            if payload.pause_nodes_auto_update {
                ctx.subs.update_slot(SubKind::Nodes, |s| {
                    s.auto_update = false;
                });
                ctx.subs.persist();
                let cfg_snap = {
                    let mut cfg = locked(&ctx.config);
                    cfg.auto_update = false;
                    cfg.clone()
                };
                if ctx.demo.is_none() {
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = crate::linux_sys::persist_uci_options(&[(
                            "auto_update",
                            "0".to_owned(),
                        )]);
                        sync_runtime_json_subscriptions(&cfg_snap);
                    })
                    .await;
                }
            }
            if summary.needs_cn_geo && !restarting {
                let mut tmp_meta = SubMeta::default();
                let budget = fetch_budget(ctx);
                sync_cn_geo_if_needed(ctx, &summary, &budget, "", &mut tmp_meta).await;
            }
            HttpResponse::json(
                200,
                &serde_json::json!({
                    "ok": true,
                    "applied": !restarting,
                    "restarting": restarting,
                    "summary": summary,
                    "report": report,
                }),
            )
        }
        Err(e) => HttpResponse::error(400, e),
    }
}

/// Atomically hot-swaps a freshly converted routing profile across ALL modes (TPROXY, Redirect,
/// Mixed, and TUN) with zero downtime, keeping user rules, the rule-subscription layer,
/// still-valid group choices, and the Fake-IP pool intact.
#[allow(clippy::too_many_lines)]
async fn apply_profile(
    ctx: &ApiContext,
    converted: Vec<u8>,
) -> Result<(ProfileSummary, bool), String> {
    let profile = CompiledRoutingProfile::from_json_bytes(&converted)
        .map_err(|_| "转换后的配置未通过严格结构校验".to_owned())?;
    let summary = profile.summary();
    let cfg_snap = locked(&ctx.config).clone();
    let persist = || -> Result<(), String> {
        if let Some(p) = cfg_snap.profile_path.as_ref() {
            write_atomic(p, &converted)
                .map_err(|e| format!("持久化路由配置 {} 失败: {e}", p.display()))?;
        }
        Ok(())
    };

    let user = locked(&ctx.wrl_source).clone();
    let layer = locked(&ctx.wrl_layer).clone();
    let ext = locked(&ctx.external_resources_json).clone();
    let current = ctx.router.load_full();
    let choices: HashMap<String, String> = current
        .current_choices()
        .into_iter()
        .filter(|(g, choice)| {
            profile
                .groups
                .get(g)
                .is_some_and(|def| def.proxies.iter().any(|p| p == choice))
        })
        .collect();
    let forced_node = current
        .current_forced_node()
        .filter(|n| profile.nodes.contains_key(n));
    let mode = if current.current_mode() == "node" && forced_node.is_none() {
        "rules".to_owned()
    } else {
        current.current_mode().to_owned()
    };
    let base = TunnelRouterOptions {
        mode: mode.clone(),
        forced_node: forced_node.clone(),
        choices: choices.clone(),
        prefer_reliable_google: current.prefer_reliable_google(),
        tide_quic_reject: current.tide_quic_reject(),
        tide_zero_alloc: current.tide_zero_alloc(),
        tide_warm_pool: current.tide_warm_pool(),
        tide_geoip_accel: current.tide_geoip_accel(),
        tide_cn_real_ip: current.tide_cn_real_ip(),
        tide_smart_route: current.tide_smart_route(),
        pool_policy: current.anytls_pool.policy(),
        geo_policy: current.geo_classifier.policy(),
        wrl_rules: ctx.effective_wrl(&user, &layer),
        external_resources_json: ext,
        has_probe_memory_headroom: None,
    };
    let profile = Arc::new(profile);
    // The new router keeps the old Fake-IP pool so addresses apps already cached stay valid.
    let make_router = {
        let previous = Arc::clone(&current);
        move |p: Arc<CompiledRoutingProfile>, o: TunnelRouterOptions| {
            TunnelRouter::new(p, o).map(|r| r.inheriting_address_state(&previous))
        }
    };
    let (p1, o1, b1) = (Arc::clone(&profile), base.clone(), make_router.clone());
    let built = tokio::task::spawn_blocking(move || b1(p1, o1))
        .await
        .map_err(|e| e.to_string())?;
    let (new_router, layer_dropped) = match built {
        Ok(r) => (r, false),
        // New group names can orphan the rule layer's policies: keep the user's rules, drop the
        // layer and let the rule subscription re-resolve against the new profile.
        Err(_) if !layer.is_empty() => {
            let mut o2 = base;
            o2.wrl_rules = ctx.effective_wrl(&user, "");
            let p2 = Arc::clone(&profile);
            let r = tokio::task::spawn_blocking(move || make_router(p2, o2))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| format!("启动新路由引擎失败: {e}"))?;
            (r, true)
        }
        Err(e) => return Err(format!("启动新路由引擎失败: {e}")),
    };
    persist()?;
    let new_router = Arc::new(new_router);
    new_router
        .dns
        .set_ipv6_enabled(locked(&ctx.config).ipv6_mode == Ipv6Mode::DualStack);
    new_router.prewarm_active_egress();
    new_router.start_wp3_maintenance();
    new_router.start_wp4_prewarm();
    ctx.cached_summary.store(Arc::new(summary.clone()));
    let old_router = ctx.router.swap(new_router);
    old_router.stop();
    let choices_path = {
        let mut cfg = locked(&ctx.config);
        cfg.routing_mode = mode;
        cfg.forced_node = forced_node;
        cfg.choices.clone_from(&choices);
        cfg.choices_path.clone()
    };
    if let Err(e) = save_persisted_choices(choices_path.as_deref(), &choices) {
        eprintln!("laved: warning: failed to persist sanitized choices: {e}");
    }
    if layer_dropped {
        if let Err(e) = ctx.store_rules(&user, "") {
            eprintln!("laved: warning: {e}");
        }
        ctx.subs.update_slot(SubKind::Rules, |s| {
            s.meta.last_error =
                Some("节点订阅更新后策略组发生变化，规则订阅需要重新更新".to_owned());
            s.meta.last_attempt_ms = 0;
        });
        ctx.subs.persist();
    }
    *locked(&ctx.startup_warning) = None;
    Ok((summary, false))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InspectResourceReq {
    kind: String,
    content: String,
}

fn handle_resource_inspect(req: &HttpRequest) -> HttpResponse {
    let Ok(payload) = serde_json::from_slice::<InspectResourceReq>(&req.body) else {
        return HttpResponse::error(400, "invalid JSON payload");
    };
    if payload.kind == "subscription" {
        let (report, import_report) =
            lave_core::sub_import::inspect_subscription_with_report(payload.content.as_bytes());
        return HttpResponse::json(
            200,
            &serde_json::json!({ "ok": true, "report": report, "importReport": import_report }),
        );
    }
    let report = inspect_external_resource(&payload.kind, payload.content.as_bytes());
    HttpResponse::json(200, &serde_json::json!({ "ok": true, "report": report }))
}

pub(crate) async fn handle_network_reset_inner(ctx: &ApiContext) -> u64 {
    let router = ctx.router.load_full();
    router.on_network_change();
    router.flush_dns_on_network_change().await;
    router.prewarm_active_egress();
    if let Some(ref hook) = ctx.on_network_reset {
        hook();
    }
    router.network_epoch()
}

async fn handle_network_reset(ctx: &ApiContext) -> HttpResponse {
    let epoch = handle_network_reset_inner(ctx).await;
    HttpResponse::json(
        200,
        &serde_json::json!({
            "ok": true,
            "networkEpoch": epoch,
        }),
    )
}

pub(crate) fn load_cn_sets_for_preview(cfg: &RouterConfig, is_demo: bool) -> CnIpSets {
    let loaded = CnIpSets::load(cfg.cn_ipv4_path.as_deref(), cfg.cn_ipv6_path.as_deref());
    if is_demo && loaded.ipv4.is_empty() && loaded.ipv6.is_empty() {
        demo_cn_ip_sets()
    } else {
        loaded
    }
}

fn handle_nftables_preview(ctx: &ApiContext) -> HttpResponse {
    let cfg = ctx
        .config
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let cn = load_cn_sets_for_preview(&cfg, ctx.demo.is_some());
    let ruleset = generate_nftables_ruleset(&cfg, &cn);
    let ip_cmds = render_ip_route_commands(&cfg);
    HttpResponse::json(
        200,
        &serde_json::json!({
            "ok": true,
            "cnIpv4Count": cn.ipv4.len(),
            "cnIpv6Count": cn.ipv6.len(),
            "ruleset": ruleset,
            "ipRouteCommands": ip_cmds,
        }),
    )
}

fn handle_doctor(ctx: &ApiContext) -> HttpResponse {
    HttpResponse::json(200, &build_doctor_json(ctx))
}

#[allow(clippy::too_many_lines)]
pub(crate) fn build_doctor_json(ctx: &ApiContext) -> serde_json::Value {
    let router = ctx.router.load_full();
    let cfg = ctx
        .config
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let counters = router.counters_snapshot();
    let summary = router.profile.summary();
    let fake_sample = router.fake_ip.allocate("www.google.com");
    let fake_roundtrip = router
        .fake_ip
        .lookup(IpAddr::V4(fake_sample))
        .is_some_and(|d| d == "www.google.com");
    let dns_snap = router.dns.config_snapshot();
    let fake_ip_live = fake_roundtrip && dns_snap.map_a_fake_ip;
    let direct_bypass_wechat = !router.should_fake_ip("weixin.qq.com", 1);
    // GEOIP rules and the kernel CN bypass both depend on the downloaded GeoIP data.
    let geo_cn = locked(&ctx.external_resources_json)
        .as_deref()
        .and_then(|j| lave_core::resources::CompiledExternalResources::from_json_str(j).ok())
        .is_some_and(|ext| ext.lookup_country(IpAddr::from([223, 5, 5, 5])) == Some("CN"));
    let cn_v4 = load_cn_sets_for_preview(&cfg, ctx.demo.is_some())
        .ipv4
        .len();
    let geo_ok = ctx.demo.is_some() || (geo_cn && (cn_v4 > 0 || !cfg.bypass_cn_ip));

    let mark_errors = cfg.routing_mark_errors();
    let mark_detail = if !mark_errors.is_empty() {
        mark_errors.join(" · ")
    } else if cfg.routing_mark == 0 {
        "仅显式代理，未启用流量接管和内置 DNS。出站未设置 SO_MARK，请核对外部策略路由。".to_owned()
    } else {
        format!(
            "出站标记 0x{:x} · 拦截标记 0x{:x} · 路由表 {}",
            cfg.routing_mark, cfg.tproxy_mark, cfg.route_table
        )
    };
    let checks = vec![
        serde_json::json!({
            "id": "profile",
            "title": "路由配置与出口节点",
            "ok": summary.node_count > 0 || summary.rule_count > 0,
            "detail": format!("{} 个节点 · {} 个策略组 · {} 条规则", summary.node_count, summary.groups.len(), summary.rule_count),
        }),
        serde_json::json!({
            "id": "fake_ip",
            "title": "确定性 FNV-1a Fake-IP 池",
            "ok": fake_ip_live,
            "detail": if fake_ip_live {
                format!("www.google.com -> {fake_sample}（零磁盘重启一致）")
            } else if !dns_snap.map_a_fake_ip {
                "DNS 未启用 Fake-IP（检查订阅 dns 配置与 default-nameserver）".to_owned()
            } else {
                "Fake-IP 池校验失败".to_owned()
            },
        }),
        serde_json::json!({
            "id": "smart_bypass",
            "title": "微信/支付宝/UU/内网智能免 Fake-IP",
            "ok": direct_bypass_wechat || router.current_mode() != "rules",
            "detail": if direct_bypass_wechat { "已自动返回真实 IP" } else { "当前非规则模式" },
        }),
        serde_json::json!({
            "id": "geoip",
            "title": "大陆 IP 库",
            "ok": geo_ok,
            "detail": if geo_ok {
                format!("{cn_v4} 段大陆 IPv4 · GEOIP 规则可用")
            } else {
                "未加载：GEOIP,CN 规则与大陆 IP 绕过不生效（检查 GeoIP 地址）".to_owned()
            },
        }),
        serde_json::json!({
            "id": "loop_guard",
            "title": "Linux SO_MARK 防路由自环",
            "ok": mark_errors.is_empty(),
            "detail": mark_detail,
        }),
        serde_json::json!({
            "id": "warnings",
            "title": "规则加载告警",
            "ok": counters.config_warnings.is_empty(),
            "detail": if counters.config_warnings.is_empty() {
                "0 条告警".to_owned()
            } else {
                format!("{} 条告警，请检查规则页", counters.config_warnings.len())
            },
        }),
        {
            let cake = (ctx.cake_status)();
            let cake_ok = !cake.flow_offloading_conflict
                && (!(cake.enabled || cake.ingress_enabled) || cake.deps_ok);
            let detail = if let Some(ref w) = cake.warning {
                w.clone()
            } else if cake.egress_active || cake.ingress_active {
                let up = cake.egress_rate_kbps.map_or_else(
                    || "未整形".to_owned(),
                    |k| format!("{:.1} Mbps", f64::from(k) / 1000.0),
                );
                let down = cake.ingress_rate_kbps.map_or_else(
                    || "未整形".to_owned(),
                    |k| format!("{:.1} Mbps", f64::from(k) / 1000.0),
                );
                format!("已生效 · 上行 {up} · 下行 {down}")
            } else if cake.enabled || cake.ingress_enabled {
                "已开启 · 容量未知（暂不整形，待持续 5 秒测得峰值或手填带宽）".to_owned()
            } else {
                "未启用".to_owned()
            };
            serde_json::json!({
                "id": "cake_qos",
                "title": "负载延迟守护 (CAKE)",
                "ok": cake_ok,
                "detail": detail,
            })
        },
    ];

    serde_json::json!({
        "ok": true,
        "checks": checks,
        "rssBytes": read_process_rss_bytes(),
    })
}

// ───────────────────────── System check & one-click tuning ─────────────────────────

/// `GET /api/v1/tune` — same report the `LuCI` page gets from `laved tune check` (the demo daemon uses a
/// simulated fresh `OpenWrt`).
async fn handle_tune_check(ctx: &ApiContext) -> HttpResponse {
    let demo = ctx.demo.is_some();
    let res = tokio::task::spawn_blocking(move || {
        if demo {
            crate::tune::check(crate::tune::demo_host())
        } else {
            crate::tune::check(&crate::tune::SystemHost)
        }
    })
    .await;
    match res {
        Ok(Ok(report)) => HttpResponse::json(200, &report),
        Ok(Err(e)) => HttpResponse::error(400, e),
        Err(e) => HttpResponse::error(500, e.to_string()),
    }
}

fn handle_tune_status(ctx: &ApiContext) -> HttpResponse {
    let job = if ctx.demo.is_some() {
        crate::tune::live_job(crate::tune::demo_host())
    } else {
        crate::tune::live_job(&crate::tune::SystemHost)
    };
    match job {
        Some(j) => HttpResponse::json(200, &j),
        None => HttpResponse::json(200, &serde_json::json!({ "state": "idle" })),
    }
}

#[derive(Deserialize, Default)]
struct TuneReq {
    #[serde(default)]
    ids: Vec<String>,
}

/// `POST /api/v1/tune/{apply|undo}` — starts the detached worker (`laved tune … --detach`), which
/// keeps running while it restarts this very daemon. Progress: `GET /api/v1/tune/status`.
async fn handle_tune_start(req: &HttpRequest, ctx: &ApiContext, sub: &'static str) -> HttpResponse {
    let ids = if req.body.is_empty() {
        Vec::new()
    } else {
        match serde_json::from_slice::<TuneReq>(&req.body) {
            Ok(r) => r.ids,
            Err(_) => return HttpResponse::error(400, "expected {\"ids\": [..]}"),
        }
    };
    if let Some(bad) = ids
        .iter()
        .find(|i| !crate::tune::ITEM_IDS.contains(&i.as_str()))
    {
        return HttpResponse::error(400, format!("未知的优化项：{bad}"));
    }
    let demo = ctx.demo.is_some();
    let res = tokio::task::spawn_blocking(move || {
        if demo {
            let host = crate::tune::demo_host();
            let mut noop = |_: &crate::tune::Job| {};
            let job = if sub == "apply" {
                crate::tune::apply(host, &ids, &mut noop)
            } else {
                crate::tune::undo(host, &mut noop)
            };
            crate::tune::write_job(host, &job);
            return Ok(());
        }
        let host = crate::tune::SystemHost;
        if crate::tune::live_job(&host).is_some_and(|j| j.state == "running") {
            return Err("已有优化任务在进行，请稍候".to_owned());
        }
        crate::tune::spawn_detached(&host, sub, &ids)
    })
    .await;
    match res {
        Ok(Ok(())) => HttpResponse::json(200, &serde_json::json!({ "ok": true, "started": true })),
        Ok(Err(e)) => HttpResponse::error(409, e),
        Err(e) => HttpResponse::error(500, e.to_string()),
    }
}

/// Pulls the 1-based line out of a `WRL line N: …` compile error.
fn extract_wrl_line(err: &str) -> Option<usize> {
    let rest = &err[err.find("WRL line ")? + 9..];
    rest.split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

// ───────────────────────── Master switch ─────────────────────────

#[derive(Deserialize)]
struct SwitchReq {
    on: bool,
}

/// Master switch: takes over / releases LAN traffic (isolated nftables table + dnsmasq) while
/// `laved` and its `WebUI` keep running.
async fn handle_switch(req: &HttpRequest, ctx: &ApiContext) -> HttpResponse {
    let Ok(SwitchReq { on }) = serde_json::from_slice::<SwitchReq>(&req.body) else {
        return HttpResponse::error(400, "expected {\"on\": true|false}");
    };
    if let Some(ref sim) = ctx.demo {
        sim.active.store(on, Ordering::Relaxed);
    } else {
        let action = if on { "on" } else { "off" };
        let result = tokio::task::spawn_blocking(move || {
            crate::linux_sys::run_service_action("intercept", action)
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        if let Err(e) = result {
            return HttpResponse::error(500, format!("切换失败（保持原状态）: {e}"));
        }
    }
    ctx.intercept.store(on, Ordering::Relaxed);
    locked(&ctx.config).intercept = on;
    HttpResponse::json(200, &serde_json::json!({ "ok": true, "intercept": on }))
}

// ───────────────────────── Subscriptions ─────────────────────────

fn handle_subscriptions_get(ctx: &ApiContext) -> HttpResponse {
    HttpResponse::json(
        200,
        &serde_json::json!({
            "ok": true,
            "nodes": ctx.subs.status_json(SubKind::Nodes),
            "rules": ctx.subs.status_json(SubKind::Rules),
        }),
    )
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SubSettings {
    pub(crate) url: Option<String>,
    pub(crate) auto_update: Option<bool>,
    pub(crate) interval_hours: Option<u32>,
    /// When linking a full 织渡 `lave.json` profile on `nodes`, optionally unlink any legacy
    /// `rules` subscription in the same call so rules are not duplicated.
    #[serde(default)]
    pub(crate) clear_rules_sub: bool,
    /// When `true`, immediately trigger a refresh even if the saved URL did not change (e.g.
    /// pushing a newly published 织渡 revision from iPhone to `OpenWrt` under the same token URL).
    #[serde(default)]
    pub(crate) apply_now: bool,
    /// Combined with `apply_now`, bypass `If-None-Match` (`304`) to force a full re-download.
    #[serde(default)]
    pub(crate) force: bool,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SubUpdateReq {
    #[serde(default)]
    force: bool,
}

/// `PUT /api/v1/subscriptions/{nodes|rules}` (settings) and `POST …/{kind}/update` (refresh now).
async fn handle_subscription_route(
    req: &HttpRequest,
    ctx: &Arc<ApiContext>,
    tail: &str,
) -> HttpResponse {
    let (kind_str, action) = tail.split_once('/').unwrap_or((tail, ""));
    let Some(kind) = SubKind::parse(kind_str) else {
        return HttpResponse::error(404, "unknown subscription kind");
    };
    match action {
        "update" => {
            if ctx.subs.slot(kind).url.is_empty() {
                return HttpResponse::error(400, "尚未填写订阅链接");
            }
            let opts = if req.body.is_empty() {
                SubUpdateReq::default()
            } else {
                serde_json::from_slice::<SubUpdateReq>(&req.body).unwrap_or_default()
            };
            trigger_subscription_opts(ctx, kind, opts.force);
            HttpResponse::json(
                200,
                &serde_json::json!({ "ok": true, "status": ctx.subs.status_json(kind) }),
            )
        }
        "" => update_subscription_settings(req, ctx, kind).await,
        _ => HttpResponse::error(404, "unknown subscription action"),
    }
}

/// Syncs `/var/run/lave/runtime.json` (when present on `OpenWrt`) with subscription UCI changes
/// so the next daily `GeoIP` `/etc/init.d/lave reload` keeps sending `SIGHUP` instead of
/// triggering a full daemon restart due to a spurious `md5sum` diff.
fn sync_runtime_json_subscriptions(cfg: &RouterConfig) {
    let runtime_path = std::path::Path::new("/var/run/lave/runtime.json");
    if !runtime_path.exists() {
        return;
    }
    let Ok(raw) = std::fs::read(runtime_path) else {
        return;
    };
    let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return;
    };
    let Some(obj) = val.as_object_mut() else {
        return;
    };
    obj.insert(
        "subscriptionUrl".to_owned(),
        serde_json::Value::String(cfg.subscription_url.clone()),
    );
    obj.insert(
        "autoUpdate".to_owned(),
        serde_json::Value::Bool(cfg.auto_update),
    );
    obj.insert(
        "updateIntervalHours".to_owned(),
        serde_json::Value::from(cfg.update_interval_hours),
    );
    obj.insert(
        "rulesUrl".to_owned(),
        serde_json::Value::String(cfg.rules_url.clone()),
    );
    obj.insert(
        "rulesAutoUpdate".to_owned(),
        serde_json::Value::Bool(cfg.rules_auto_update),
    );
    obj.insert(
        "rulesUpdateIntervalHours".to_owned(),
        serde_json::Value::from(cfg.rules_update_interval_hours),
    );
    if let Ok(bytes) = serde_json::to_vec_pretty(&val) {
        let _ = write_atomic(runtime_path, &bytes);
    }
}

async fn update_subscription_settings(
    req: &HttpRequest,
    ctx: &Arc<ApiContext>,
    kind: SubKind,
) -> HttpResponse {
    let Ok(p) = serde_json::from_slice::<SubSettings>(&req.body) else {
        return HttpResponse::error(400, "invalid JSON payload");
    };
    match apply_subscription_settings(ctx, kind, p).await {
        Ok(body) => HttpResponse::json(200, &body),
        Err(resp) => resp,
    }
}

/// Validates, stores (memory + UCI) and optionally refreshes a subscription source. Shared by
/// the REST settings route and the 织渡 account airport switcher.
#[allow(clippy::too_many_lines)]
pub(crate) async fn apply_subscription_settings(
    ctx: &Arc<ApiContext>,
    kind: SubKind,
    p: SubSettings,
) -> Result<serde_json::Value, HttpResponse> {
    let mut url = p.url.map(|u| u.trim().to_owned());
    let mut auto_upgraded_from: Option<String> = None;
    if let Some(ref u) = url
        && !u.is_empty()
    {
        if let Err(e) = crate::fetch::parse_url(u) {
            return Err(HttpResponse::error(400, e));
        }
        if u.contains(['\'', '\\']) {
            return Err(HttpResponse::error(400, "链接中不能包含引号或反斜杠"));
        }
        if kind == SubKind::Nodes {
            match lave_core::inspect_zhidu_delivery_url(u) {
                lave_core::ZhiduUrlResolution::UpgradedToLave {
                    url: upgraded,
                    original_artifact,
                    ..
                } => {
                    auto_upgraded_from = Some(original_artifact);
                    url = Some(upgraded);
                }
                lave_core::ZhiduUrlResolution::DifferentTokenArtifact { artifact, .. } => {
                    return Err(HttpResponse::error(
                        400,
                        format!(
                            "检测到织渡 {artifact} 链接，它使用独立令牌。请在织渡「订阅交付」中复制 Lave 专属链接（lave.json）或 Mihomo 链接。"
                        ),
                    ));
                }
                lave_core::ZhiduUrlResolution::LaveNative { .. }
                | lave_core::ZhiduUrlResolution::NonZhidu => {}
            }
        }
    }
    let before = ctx.subs.slot(kind);
    let slot = ctx.subs.update_slot(kind, |s| {
        if let Some(ref u) = url
            && *u != s.url
        {
            u.clone_into(&mut s.url);
            // A new source starts with a clean slate (no stale stats/usage from the old link).
            s.meta = SubMeta {
                auto_upgraded_from: auto_upgraded_from.clone(),
                ..SubMeta::default()
            };
            if s.updating && !s.url.is_empty() {
                s.pending_resync = true;
            }
        } else if auto_upgraded_from.is_some() {
            s.meta.auto_upgraded_from.clone_from(&auto_upgraded_from);
        }
        if let Some(a) = p.auto_update {
            s.auto_update = a;
        }
        if let Some(h) = p.interval_hours {
            s.interval_hours = h.clamp(1, 168);
        }
    });
    let cleared_rules = if kind == SubKind::Nodes && p.clear_rules_sub {
        let had_rules_url = !ctx.subs.slot(SubKind::Rules).url.is_empty();
        let had_rules_layer = !locked(&ctx.wrl_layer).trim().is_empty();
        if had_rules_url {
            ctx.subs.update_slot(SubKind::Rules, |s| {
                s.url.clear();
                s.meta = SubMeta::default();
            });
            locked(&ctx.config).rules_url.clear();
        }
        had_rules_url || had_rules_layer
    } else {
        false
    };
    ctx.subs.persist();

    let cfg_snap = {
        let mut cfg = locked(&ctx.config);
        match kind {
            SubKind::Nodes => {
                cfg.subscription_url.clone_from(&slot.url);
                cfg.auto_update = slot.auto_update;
                cfg.update_interval_hours = slot.interval_hours;
            }
            SubKind::Rules => {
                cfg.rules_url.clone_from(&slot.url);
                cfg.rules_auto_update = slot.auto_update;
                cfg.rules_update_interval_hours = slot.interval_hours;
            }
        }
        cfg.clone()
    };
    if ctx.demo.is_none() {
        let (u, a, h) = match kind {
            SubKind::Nodes => ("subscription_url", "auto_update", "update_interval_hours"),
            SubKind::Rules => (
                "rules_url",
                "rules_auto_update",
                "rules_update_interval_hours",
            ),
        };
        let mut pairs = vec![
            (u, slot.url.clone()),
            (a, if slot.auto_update { "1" } else { "0" }.to_owned()),
            (h, slot.interval_hours.to_string()),
        ];
        if cleared_rules {
            pairs.push(("rules_url", String::new()));
        }
        let uci_ok = tokio::task::spawn_blocking(move || {
            let ok = crate::linux_sys::persist_uci_options(&pairs);
            sync_runtime_json_subscriptions(&cfg_snap);
            ok
        })
        .await
        .unwrap_or(false);
        if !uci_ok {
            eprintln!("laved: warning: failed to persist subscription UCI options");
        }
    }

    if cleared_rules && let Err(e) = ctx.apply_rules(None, Some(String::new())).await {
        eprintln!("laved: warning: failed to clear legacy rule layer: {e}");
    }
    let url_changed = slot.url != before.url;
    if url_changed && slot.url.is_empty() && kind == SubKind::Rules {
        // Unlinking the rule subscription removes its layer; the user's own rules stay.
        if let Err(e) = ctx.apply_rules(None, Some(String::new())).await {
            return Err(HttpResponse::error(400, format!("移除订阅规则失败: {e}")));
        }
    }
    let triggered = if (url_changed || p.apply_now) && !slot.url.is_empty() {
        trigger_subscription_opts(ctx, kind, p.force)
    } else {
        false
    };
    Ok(serde_json::json!({
        "ok": true,
        "autoUpgradedFrom": auto_upgraded_from,
        "clearedRulesSub": cleared_rules,
        "triggered": triggered,
        "status": ctx.subs.status_json(kind),
    }))
}

/// Starts a background refresh of `kind` unless one is already running.
pub fn trigger_subscription(ctx: &Arc<ApiContext>, kind: SubKind) -> bool {
    trigger_subscription_opts(ctx, kind, false)
}

/// Starts a background refresh of `kind`, optionally bypassing `If-None-Match` (`force = true`).
pub fn trigger_subscription_opts(ctx: &Arc<ApiContext>, kind: SubKind, force: bool) -> bool {
    let Some(url) = ctx.subs.begin(kind) else {
        return false;
    };
    ctx.subs.persist();
    let ctx = Arc::clone(ctx);
    tokio::spawn(async move {
        // The refresh runs in its own task so even a panic still clears `updating`; otherwise
        // the card would stay "updating" and refuse every later refresh until a restart.
        let job = {
            let (ctx, url) = (Arc::clone(&ctx), url.clone());
            tokio::spawn(async move { refresh_subscription(&ctx, kind, &url, force).await })
        };
        let outcome = job
            .await
            .unwrap_or_else(|e| Err(format!("内部错误，已中止本次更新: {e}")));
        if let Err(ref e) = outcome {
            eprintln!("laved: {} subscription refresh failed: {e}", kind.as_str());
        }
        let should_resync = ctx.subs.finish(kind, &url, outcome);
        if should_resync {
            trigger_subscription_opts(&ctx, kind, false);
        }
    });
    true
}

/// Download caps scaled for `low_memory` routers (≤ 256 MiB RAM).
struct FetchBudget {
    main: usize,
    list: usize,
    /// Downloaded remote lists held at once; a list arriving past it is reported, not loaded.
    lists_total: usize,
    parallel: usize,
    /// Entries the rule layer holds, shared fairly between lists.
    entries: usize,
}

fn fetch_budget(ctx: &ApiContext) -> FetchBudget {
    if locked(&ctx.config).low_memory {
        FetchBudget {
            main: MAX_MAIN_BYTES / 2,
            list: 6 << 20,
            lists_total: 16 << 20,
            parallel: 1,
            entries: LAYER_ENTRY_BUDGET_LOW_MEMORY,
        }
    } else {
        FetchBudget {
            main: MAX_MAIN_BYTES,
            list: MAX_LIST_BYTES,
            lists_total: 64 << 20,
            parallel: 4,
            entries: LAYER_ENTRY_BUDGET,
        }
    }
}

/// Subscription downloads go through the local mixed proxy (the routing engine picks direct or
/// proxy and resolves real addresses), falling back to a direct dial resolved by the router's
/// own real-IP DNS. Demo mode uses the host resolver directly.
pub(crate) fn fetch_route(ctx: &ApiContext) -> crate::fetch::Route {
    let allow_private_addrs = ctx.allow_private_fetch.load(Ordering::Relaxed);
    let user_agent = {
        let ua = locked(&ctx.config).subscription_ua.trim().to_owned();
        (!ua.is_empty()).then_some(ua)
    };
    if ctx.demo.is_some() {
        return crate::fetch::Route {
            user_agent,
            allow_private_addrs,
            send_lave_capabilities: false,
            ..crate::fetch::Route::default()
        };
    }
    let proxy = locked(&ctx.config)
        .mixed_listen
        .parse::<SocketAddr>()
        .ok()
        .filter(|l| l.port() != 0)
        .map(|l| {
            let ip = match l.ip() {
                IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::from([127, 0, 0, 1]),
                IpAddr::V6(v6) if v6.is_unspecified() => {
                    IpAddr::from(std::net::Ipv6Addr::LOCALHOST)
                }
                ip => ip,
            };
            SocketAddr::new(ip, l.port())
        });
    crate::fetch::Route {
        proxy,
        dns: Some(Arc::clone(&ctx.router.load().dns)),
        user_agent,
        if_none_match: None,
        bearer: None,
        allow_private_addrs,
        send_lave_capabilities: false,
    }
}

/// A refresh must not apply a result for a link the user changed or removed meanwhile (the
/// unlinked layer would come back and could no longer be removed from the UI).
fn ensure_still_linked(ctx: &ApiContext, kind: SubKind, url: &str) -> Result<(), String> {
    if ctx.subs.slot(kind).url == url {
        Ok(())
    } else {
        Err("订阅链接已更改，本次结果已丢弃".to_owned())
    }
}

fn count_nonempty_lines(path: Option<&std::path::Path>) -> usize {
    let Some(p) = path else {
        return 0;
    };
    std::fs::read_to_string(p).map_or(0, |s| {
        s.lines()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#')
            })
            .count()
    })
}

fn geo_cn_status_json(ctx: &ApiContext, summary: &ProfileSummary) -> serde_json::Value {
    let userland_count = locked(&ctx.external_resources_json)
        .as_deref()
        .and_then(|j| serde_json::from_str::<serde_json::Value>(j).ok())
        .and_then(|v| {
            v.get("geo")
                .and_then(|g| g.get("countries"))
                .or_else(|| v.get("countries"))
                .and_then(|c| c.get("CN"))
                .and_then(serde_json::Value::as_array)
                .map(Vec::len)
        })
        .unwrap_or(0);
    let userland_ready = locked(&ctx.external_resources_json)
        .as_deref()
        .and_then(|j| lave_core::resources::CompiledExternalResources::from_json_str(j).ok())
        .is_some_and(|ext| ext.lookup_country(IpAddr::from([223, 5, 5, 5])) == Some("CN"));
    let (v4_path, v6_path, bypass_cn) = {
        let cfg = locked(&ctx.config);
        (
            cfg.cn_ipv4_path.clone(),
            cfg.cn_ipv6_path.clone(),
            cfg.bypass_cn_ip,
        )
    };
    let kernel_v4 = count_nonempty_lines(v4_path.as_deref());
    let kernel_v6 = count_nonempty_lines(v6_path.as_deref());
    serde_json::json!({
        "needsCnGeo": summary.needs_cn_geo,
        "userlandReady": userland_ready,
        "userlandCount": userland_count,
        "kernelBypassEnabled": bypass_cn,
        "kernelV4Count": kernel_v4,
        "kernelV6Count": kernel_v6,
    })
}

/// Merges newly compiled `CN` CIDRs into any existing `external_resources_json` without erasing
/// other countries, ASNs, or external rule sets.
fn merge_geo_cn_into_external_json(
    existing_json: Option<&str>,
    compiled: &lave_core::CompiledGeoIndexJson,
) -> Result<String, String> {
    let cn_val = serde_json::to_value(compiled.countries.get("CN").cloned().unwrap_or_default())
        .map_err(|e| e.to_string())?;
    if let Some(raw) = existing_json
        && let Ok(mut doc) = serde_json::from_str::<serde_json::Value>(raw)
        && let Some(root) = doc.as_object_mut()
    {
        if let Some(geo_obj) = root
            .get_mut("geo")
            .and_then(serde_json::Value::as_object_mut)
        {
            let countries = geo_obj
                .entry("countries")
                .or_insert_with(|| serde_json::json!({}));
            if let Some(map) = countries.as_object_mut() {
                map.insert("CN".to_owned(), cn_val);
                return serde_json::to_string(&doc).map_err(|e| e.to_string());
            }
        } else if let Some(countries) = root
            .get_mut("countries")
            .and_then(serde_json::Value::as_object_mut)
        {
            countries.insert("CN".to_owned(), cn_val);
            if let Some(count) = root
                .get("countries")
                .and_then(serde_json::Value::as_object)
                .map(|m| {
                    m.values()
                        .filter_map(serde_json::Value::as_array)
                        .map(Vec::len)
                        .sum::<usize>()
                })
            {
                root.insert("entryCount".to_owned(), serde_json::Value::from(count));
            }
            return serde_json::to_string(&doc).map_err(|e| e.to_string());
        }
    }
    serde_json::to_string(compiled).map_err(|e| e.to_string())
}

/// Opportunistically syncs CN `GeoIP` from 织渡's public CN CIDR list when `summary.needs_cn_geo`
/// is true and either userland `geo-index.json` or kernel `cn_ipv4.txt` (when `bypass_cn_ip` is
/// enabled) is missing. Safe to invoke on both `200` and `304` refreshes.
#[allow(clippy::too_many_lines)]
async fn sync_cn_geo_if_needed(
    ctx: &Arc<ApiContext>,
    summary: &ProfileSummary,
    budget: &FetchBudget,
    url: &str,
    meta: &mut SubMeta,
) {
    if !summary.needs_cn_geo {
        return;
    }
    let userland_ready = locked(&ctx.external_resources_json)
        .as_deref()
        .and_then(|j| lave_core::resources::CompiledExternalResources::from_json_str(j).ok())
        .is_some_and(|ext| ext.lookup_country(IpAddr::from([223, 5, 5, 5])) == Some("CN"));
    let (ext_path, cn_v4_path, cn_v6_path, bypass_cn) = {
        let cfg = locked(&ctx.config);
        (
            cfg.external_resources_path.clone(),
            cfg.cn_ipv4_path.clone(),
            cfg.cn_ipv6_path.clone(),
            cfg.bypass_cn_ip,
        )
    };
    let kernel_ready =
        !bypass_cn || cn_v4_path.is_none() || count_nonempty_lines(cn_v4_path.as_deref()) > 0;
    if userland_ready && kernel_ready {
        return;
    }

    let cn_url = summary
        .zhidu
        .as_ref()
        .map_or(lave_core::DEFAULT_ZHIDU_CN_CIDR_URL, |z| z.cn_cidr_url())
        .to_owned();
    let mut geo_route = fetch_route(ctx);
    geo_route.if_none_match = None;
    geo_route.user_agent = None;
    geo_route.send_lave_capabilities = false;
    let geo_resp = match crate::fetch::fetch(&cn_url, &geo_route, budget.list).await {
        Ok(r) if r.status == 200 => r,
        Ok(r) => {
            eprintln!("laved: CN GeoIP auto-sync HTTP {}", r.status);
            meta.stats.insert(
                "geoCnSyncError".to_owned(),
                format!("HTTP {}", r.status).into(),
            );
            return;
        }
        Err(e) => {
            eprintln!("laved: CN GeoIP auto-sync failed: {e}");
            meta.stats.insert("geoCnSyncError".to_owned(), e.into());
            return;
        }
    };
    let compiled = match tokio::task::spawn_blocking(move || {
        lave_core::compile_geo_index("geoip", &geo_resp.body, &[], &[])
    })
    .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            eprintln!("laved: CN GeoIP compile failed: {e}");
            meta.stats.insert("geoCnSyncError".to_owned(), e.into());
            return;
        }
        Err(e) => {
            eprintln!("laved: CN GeoIP compile task panicked: {e}");
            return;
        }
    };

    // Split CN CIDRs into IPv4 and IPv6 lists for OpenWrt kernel nftables `@cn_ipv4`/`@cn_ipv6`.
    let cn_cidrs = compiled.countries.get("CN").cloned().unwrap_or_default();
    let mut v4_lines = String::new();
    let mut v6_lines = String::new();
    let mut v4_count = 0usize;
    let mut v6_count = 0usize;
    for cidr in &cn_cidrs {
        if cidr.contains(':') {
            v6_lines.push_str(cidr);
            v6_lines.push('\n');
            v6_count += 1;
        } else {
            v4_lines.push_str(cidr);
            v4_lines.push('\n');
            v4_count += 1;
        }
    }

    let _serial = ctx.apply_lock.lock().await;
    if !url.is_empty() && ensure_still_linked(ctx, SubKind::Nodes, url).is_err() {
        return;
    }
    let existing = locked(&ctx.external_resources_json).clone();
    let merged_json = match merge_geo_cn_into_external_json(existing.as_deref(), &compiled) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("laved: CN GeoIP merge failed: {e}");
            return;
        }
    };
    if let Some(p) = ext_path.as_ref()
        && let Err(e) = write_atomic(p, merged_json.as_bytes())
    {
        eprintln!("laved: warning: write geo-index failed: {e}");
    }
    if v4_count > 0
        && let Some(p) = cn_v4_path.as_ref()
        && let Err(e) = write_atomic(p, v4_lines.as_bytes())
    {
        eprintln!("laved: warning: write cn_ipv4 failed: {e}");
    }
    if v6_count > 0
        && let Some(p) = cn_v6_path.as_ref()
        && let Err(e) = write_atomic(p, v6_lines.as_bytes())
    {
        eprintln!("laved: warning: write cn_ipv6 failed: {e}");
    }
    *locked(&ctx.external_resources_json) = Some(merged_json.clone());
    let router = ctx.router.load_full();
    let user = locked(&ctx.wrl_source).clone();
    let layer = locked(&ctx.wrl_layer).clone();
    let opts = TunnelRouterOptions {
        mode: router.current_mode().to_owned(),
        forced_node: router.current_forced_node(),
        choices: router.current_choices(),
        prefer_reliable_google: router.prefer_reliable_google(),
        tide_quic_reject: router.tide_quic_reject(),
        tide_zero_alloc: router.tide_zero_alloc(),
        tide_warm_pool: router.tide_warm_pool(),
        tide_geoip_accel: router.tide_geoip_accel(),
        tide_cn_real_ip: router.tide_cn_real_ip(),
        tide_smart_route: router.tide_smart_route(),
        pool_policy: router.anytls_pool.policy(),
        geo_policy: router.geo_classifier.policy(),
        wrl_rules: ctx.effective_wrl(&user, &layer),
        external_resources_json: Some(merged_json),
        has_probe_memory_headroom: None,
    };
    if let Err(e) = ctx.apply_router_options(opts).await {
        eprintln!("laved: warning: failed to hot-apply CN GeoIP: {e}");
        meta.stats.insert("geoCnSyncError".to_owned(), e.into());
        return;
    }
    meta.stats.remove("geoCnSyncError");
    meta.stats.insert("geoCnAutoSynced".to_owned(), true.into());
    meta.stats
        .insert("geoCnCount".to_owned(), compiled.entry_count.into());
    meta.stats
        .insert("geoCnV4Count".to_owned(), v4_count.into());
    meta.stats
        .insert("geoCnV6Count".to_owned(), v6_count.into());
    // Reload OpenWrt nftables CN-IP bypass sets in the background (zero disconnect).
    #[cfg(target_os = "linux")]
    if ctx.demo.is_none()
        && bypass_cn
        && (v4_count > 0 || v6_count > 0)
        && std::path::Path::new("/usr/share/lave/lave-firewall.sh").exists()
    {
        let _ = tokio::task::spawn_blocking(|| {
            let _ = std::process::Command::new("/usr/share/lave/lave-firewall.sh")
                .arg("reload")
                .status();
        })
        .await;
    }
}

fn parse_update_interval_hours(header: Option<&str>) -> Option<u32> {
    let raw = header?.trim();
    let parsed = raw.parse::<u32>().ok()?;
    (parsed > 0).then(|| parsed.clamp(1, 168))
}

fn detect_lan_ipv4s(req_host: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |ip: String| {
        if !ip.is_empty() && !out.contains(&ip) {
            out.push(ip);
        }
    };
    if let Some(host_hdr) = req_host {
        let host = host_hdr.trim();
        let bare = if let Some(rest) = host.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            host.rsplit_once(':').map_or(host, |(h, _)| h)
        };
        if let Ok(IpAddr::V4(v4)) = bare.parse::<IpAddr>()
            && v4.is_private()
        {
            push_unique(v4.to_string());
        }
    }
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0")
        && sock.connect("192.0.2.1:80").is_ok()
        && let Ok(local) = sock.local_addr()
        && let IpAddr::V4(v4) = local.ip()
        && v4.is_private()
    {
        push_unique(v4.to_string());
    }
    #[cfg(target_os = "linux")]
    if let Ok(output) = std::process::Command::new("ip")
        .args(["-4", "-o", "addr", "show", "scope", "global"])
        .output()
        && output.status.success()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            for pair in tokens.windows(2) {
                if pair[0] == "inet" {
                    let ip_str = pair[1].split('/').next().unwrap_or("");
                    if let Ok(v4) = ip_str.parse::<Ipv4Addr>()
                        && v4.is_private()
                    {
                        push_unique(v4.to_string());
                    }
                }
            }
        }
    }
    out
}

pub(crate) fn router_hostname() -> String {
    if let Ok(name) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    std::env::var("HOSTNAME")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "OpenWrt".to_owned())
}

/// 256-bit OS-CSPRNG secret as 64 lowercase hex chars (LAN pairing and `laved gen-secret`).
pub fn generate_pair_secret() -> Result<String, String> {
    use std::fmt::Write as _;
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf)
        .map_err(|e| format!("failed to gather CSPRNG entropy for pair secret: {e}"))?;
    let mut hex = String::with_capacity(64);
    for b in buf {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn encode_uri_component(input: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

fn build_pair_uri(host: &str, port: u16, name: &str, secret: &str) -> String {
    let mut uri = format!(
        "lave://router?host={}&port={port}&name={}",
        encode_uri_component(host),
        encode_uri_component(name)
    );
    if !secret.is_empty() {
        uri.push_str("&secret=");
        uri.push_str(&encode_uri_component(secret));
    }
    uri
}

fn handle_pair_info(req: &HttpRequest, ctx: &ApiContext) -> HttpResponse {
    let (api_listen, secret) = {
        let cfg = locked(&ctx.config);
        (cfg.api_listen.clone(), cfg.api_secret.clone())
    };
    let parsed_addr = api_listen.parse::<SocketAddr>().ok();
    let port = parsed_addr.map_or(9090, |a| a.port());
    let lan_reachable = parsed_addr.is_some_and(|a| !a.ip().is_loopback());
    let lan_ips = detect_lan_ipv4s(req.headers.get("host").map(String::as_str));
    let hostname = router_hostname();
    let preferred_host = lan_ips
        .first()
        .cloned()
        .unwrap_or_else(|| "192.168.1.1".to_owned());
    let pair_uri = build_pair_uri(&preferred_host, port, &hostname, &secret);
    HttpResponse::json(
        200,
        &serde_json::json!({
            "ok": true,
            "hostname": hostname,
            "apiListen": api_listen,
            "port": port,
            "lanReachable": lan_reachable,
            "hasSecret": !secret.is_empty(),
            "lanIps": lan_ips,
            "preferredHost": preferred_host,
            "pairUri": pair_uri,
        }),
    )
}

async fn handle_pair_enable_lan(req: &HttpRequest, ctx: &Arc<ApiContext>) -> HttpResponse {
    let lan_ips = detect_lan_ipv4s(req.headers.get("host").map(String::as_str));
    let detected_lan_host = lan_ips.first().cloned();
    let (new_listen, new_secret, port, changed) = {
        let cfg = locked(&ctx.config);
        let parsed = cfg.api_listen.parse::<SocketAddr>().ok();
        let port = parsed.map_or(9090, |a| a.port());
        let mut next_listen = cfg.api_listen.clone();
        let mut next_secret = cfg.api_secret.clone();
        let mut changed = false;
        if parsed.is_none_or(|a| a.ip().is_loopback()) {
            // Bind to the specific detected LAN IP (relying on ApiServer's companion 127.0.0.1
            // listener) so the control API never exposes itself on WAN interfaces.
            next_listen = match detected_lan_host.as_deref() {
                Some(lan_ip) => format!("{lan_ip}:{port}"),
                None => format!("0.0.0.0:{port}"),
            };
            changed = true;
        }
        if next_secret.trim().is_empty() {
            match generate_pair_secret() {
                Ok(secret) => {
                    next_secret = secret;
                    changed = true;
                }
                Err(e) => return HttpResponse::error(500, e),
            }
        }
        (next_listen, next_secret, port, changed)
    };
    let mut restarting = false;
    if changed {
        if ctx.demo.is_none() {
            let pairs = vec![
                ("api_listen", new_listen.clone()),
                ("api_secret", new_secret.clone()),
            ];
            let on_openwrt = std::path::Path::new("/etc/config/lave").exists();
            let uci_ok =
                tokio::task::spawn_blocking(move || crate::linux_sys::persist_uci_options(&pairs))
                    .await
                    .unwrap_or(false);
            if on_openwrt && !uci_ok {
                return HttpResponse::error(
                    500,
                    "写入路由器 UCI 局域网协同配置失败，未启用新密钥（请检查闪存空间或权限）",
                );
            }
            {
                let mut cfg = locked(&ctx.config);
                cfg.api_listen.clone_from(&new_listen);
                cfg.api_secret.clone_from(&new_secret);
            }
            if uci_ok {
                let _ = tokio::task::spawn_blocking(|| {
                    crate::linux_sys::schedule_service_action("reload");
                })
                .await;
                restarting = true;
            }
        } else {
            let mut cfg = locked(&ctx.config);
            cfg.api_listen.clone_from(&new_listen);
            cfg.api_secret.clone_from(&new_secret);
        }
    }
    let hostname = router_hostname();
    let preferred_host = detected_lan_host.unwrap_or_else(|| "192.168.1.1".to_owned());
    let pair_uri = build_pair_uri(&preferred_host, port, &hostname, &new_secret);
    HttpResponse::json(
        200,
        &serde_json::json!({
            "ok": true,
            "hostname": hostname,
            "apiListen": new_listen,
            "port": port,
            "lanReachable": true,
            "hasSecret": !new_secret.is_empty(),
            "lanIps": lan_ips,
            "preferredHost": preferred_host,
            "pairUri": pair_uri,
            "restarting": restarting,
        }),
    )
}

#[allow(clippy::too_many_lines)]
async fn refresh_subscription(
    ctx: &Arc<ApiContext>,
    kind: SubKind,
    url: &str,
    force: bool,
) -> Result<SubMeta, String> {
    let mut route = fetch_route(ctx);
    // 织渡 airports without a public delivery link are read through the account API.
    route.bearer = ctx.zhidu.bearer_for(url);
    route.send_lave_capabilities = route.bearer.is_some()
        || !matches!(
            lave_core::inspect_zhidu_delivery_url(url),
            lave_core::ZhiduUrlResolution::NonZhidu
        );
    let budget = fetch_budget(ctx);
    let prev_slot = ctx.subs.slot(kind);
    // A rule overlay is re-mixed on every refresh (its scheme may have changed even when the
    // airport answers 304), so it always downloads the full base profile.
    let overlay = match kind {
        SubKind::Nodes => ctx.zhidu.overlay(),
        SubKind::Rules => None,
    };
    let can_use_etag = !force
        && overlay.is_none()
        && match kind {
            SubKind::Nodes => {
                prev_slot.meta.etag.is_some()
                    && prev_slot.meta.profile_digest.as_deref()
                        == Some(ctx.cached_summary.load().digest.as_str())
            }
            // Lists that failed or fell back to a stale copy last time are retried even when
            // the subscription itself is unchanged.
            SubKind::Rules => {
                prev_slot.meta.etag.is_some()
                    && !locked(&ctx.wrl_layer).is_empty()
                    && !["failedLists", "staleLists"].iter().any(|k| {
                        prev_slot
                            .meta
                            .stats
                            .get(*k)
                            .and_then(serde_json::Value::as_array)
                            .is_some_and(|a| !a.is_empty())
                    })
            }
        };
    if can_use_etag {
        route.if_none_match.clone_from(&prev_slot.meta.etag);
    }
    let main = match crate::fetch::fetch(url, &route, budget.main).await {
        Ok(m) => m,
        Err(e) if route.bearer.is_some() && (e.contains("HTTP 401") || e.contains("HTTP 403")) => {
            ctx.zhidu.update(|s| s.auth_expired = true);
            return Err("织渡账号授权已失效，请在「织渡账号」中重新连接".to_owned());
        }
        Err(e) => return Err(e),
    };
    let response_etag = main.header("etag").map(str::to_owned);
    let response_usage = main
        .header("subscription-userinfo")
        .and_then(parse_userinfo);
    let header_interval = parse_update_interval_hours(main.header("profile-update-interval"));
    if main.status == 304 {
        let mut meta = SubMeta {
            not_modified: true,
            etag: response_etag.or(prev_slot.meta.etag),
            usage: response_usage,
            suggested_interval_hours: header_interval,
            ..SubMeta::default()
        };
        if kind == SubKind::Nodes {
            let current_summary = ctx.cached_summary.load_full();
            sync_cn_geo_if_needed(ctx, &current_summary, &budget, url, &mut meta).await;
        }
        return Ok(meta);
    }
    let mut meta = SubMeta {
        usage: response_usage,
        etag: response_etag,
        not_modified: false,
        suggested_interval_hours: header_interval,
        ..SubMeta::default()
    };
    let mut stat = |k: &str, v: serde_json::Value| {
        meta.stats.insert(k.to_owned(), v);
    };
    match kind {
        SubKind::Nodes => {
            let base = locked(&ctx.config)
                .profile_path
                .as_ref()
                .and_then(|p| std::fs::read(p).ok());
            let body = main.body;
            let import =
                tokio::task::spawn_blocking(move || import_subscription(&body, base.as_deref()))
                    .await
                    .map_err(|e| e.to_string())??;
            let report = import.report;
            let converted = import.profile;
            let converted = if let Some(spec) = overlay.as_ref() {
                let overlay_bytes = crate::zhidu_account::fetch_overlay(ctx, &route, spec).await?;
                let info = spec.info.clone();
                let mixed = tokio::task::spawn_blocking(move || {
                    lave_core::mix_rule_overlay(&converted, &overlay_bytes, &info)
                })
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| format!("规则混搭失败，仍在使用上次的配置：{e}"))?;
                stat("overlayRuleCount", mixed.rule_count.into());
                stat(
                    "overlaySynthesizedGroups",
                    mixed.synthesized_groups.len().into(),
                );
                // Same airport release + same scheme → byte-identical mix: keep the live engine.
                if CompiledRoutingProfile::digest_of(&mixed.data)
                    == ctx.cached_summary.load().digest
                {
                    meta.not_modified = true;
                    meta.profile_digest = Some(ctx.cached_summary.load().digest.clone());
                    return Ok(meta);
                }
                mixed.data
            } else {
                converted
            };
            let (summary, restarting) = {
                let _serial = ctx.apply_lock.lock().await;
                ensure_still_linked(ctx, kind, url)?;
                apply_profile(ctx, converted).await?
            };
            meta.profile_digest = Some(summary.digest.clone());
            meta.format = Some(if summary.zhidu.is_some() {
                "zhidu-lave".to_owned()
            } else if report.mode == "passthrough" {
                "lave-json".to_owned()
            } else {
                report.format.clone()
            });
            stat("nodeCount", summary.node_count.into());
            stat("groupCount", summary.group_order.len().into());
            stat("ruleCount", summary.rule_count.into());
            stat("restarting", restarting.into());
            stat("needsCnGeo", summary.needs_cn_geo.into());
            if let Some(ref z) = summary.zhidu {
                if let Some(ref name) = z.collection_name {
                    stat("collectionName", name.clone().into());
                }
                if let Some(ref rel) = z.release_id {
                    stat("releaseId", rel.clone().into());
                }
                if !z.omitted_nodes.is_empty() {
                    stat("omittedNodeCount", z.omitted_nodes.len().into());
                }
                if z.dropped_rules > 0 {
                    stat("droppedRules", z.dropped_rules.into());
                }
                if meta.suggested_interval_hours.is_none()
                    && let Some(h) = z.refresh_interval_hours
                    && h > 0
                {
                    meta.suggested_interval_hours = Some(h.clamp(1, 168));
                }
            }
            stat("importMode", report.mode.clone().into());
            stat("importSummary", report.summary.clone().into());
            let zhidu_lists_omissions = summary
                .zhidu
                .as_ref()
                .is_some_and(|z| !z.omitted_nodes.is_empty());
            if report.omitted_node_count > 0 && !zhidu_lists_omissions {
                stat("omittedNodeCount", report.omitted_node_count.into());
            }
            if report.dropped_rules > 0 {
                stat("importDroppedRules", report.dropped_rules.into());
            }
            if !report.warnings.is_empty() {
                stat("importWarnings", report.warnings.clone().into());
            }
            meta.zhidu.clone_from(&summary.zhidu);
            sync_cn_geo_if_needed(ctx, &summary, &budget, url, &mut meta).await;
        }
        SubKind::Rules => {
            let mut list_route = route.clone();
            list_route.if_none_match = None;
            let text =
                String::from_utf8(main.body).map_err(|_| "订阅内容不是 UTF-8 文本".to_owned())?;
            let layer = download_rule_layer(ctx, text, &list_route, &budget).await?;
            if layer.rule_count == 0 {
                return Err("订阅中没有可识别的规则（支持 Clash/Mihomo、Surge、Loon、Quantumult X、sing-box）".to_owned());
            }
            {
                let _serial = ctx.apply_lock.lock().await;
                ensure_still_linked(ctx, kind, url)?;
                ctx.apply_rules_locked(None, Some(layer.text))
                    .await
                    .map_err(|e| format!("规则编译失败，仍在使用上次的规则: {e}"))?;
            }
            stat("ruleCount", layer.rule_count.into());
            stat(
                "mainRuleCount",
                (layer.rule_count - layer.list_rule_count).into(),
            );
            stat("listRuleCount", layer.list_rule_count.into());
            let names = |pick: fn(&crate::subscription::ListStatus) -> bool| {
                serde_json::Value::from(
                    layer
                        .lists
                        .iter()
                        .filter(|l| pick(l))
                        .map(|l| l.name.clone())
                        .collect::<Vec<_>>(),
                )
            };
            stat(
                "listCount",
                layer.lists.iter().filter(|l| l.loaded).count().into(),
            );
            stat("failedLists", names(|l| !l.loaded && l.error.is_some()));
            stat("staleLists", names(|l| l.loaded && l.stale));
            stat("truncatedLists", names(|l| l.truncated));
            stat(
                "droppedEntries",
                layer.lists.iter().map(|l| l.dropped).sum::<usize>().into(),
            );
            stat("entryBudget", budget.entries.into());
            stat(
                "lists",
                serde_json::to_value(&layer.lists).unwrap_or_default(),
            );
            stat("remapped", layer.remapped_targets.into());
            // A catch-all in the user's rules matches first and leaves the layer unreachable.
            let shadowed = locked(&ctx.wrl_source)
                .lines()
                .any(|l| l.trim_start().starts_with("rule default"));
            stat("shadowedByDefault", shadowed.into());
            stat("skipped", layer.skipped.into());
            meta.format = Some(layer.format);
        }
    }
    Ok(meta)
}

type ListFetch = Result<crate::fetch::Fetched, String>;

/// Downloads the remote lists a rule subscription references and compiles the WRL layer against
/// the running profile's groups, within the memory and entry budgets. A list whose download
/// fails falls back to its last good copy (reported stale); every list's outcome is in
/// `RulesLayer::lists`.
async fn download_rule_layer(
    ctx: &ApiContext,
    text: String,
    route: &crate::fetch::Route,
    budget: &FetchBudget,
) -> Result<crate::subscription::RulesLayer, String> {
    let mut lists: Vec<LayerList> = extract_remote_lists(&text)
        .into_iter()
        .map(|list| LayerList {
            list,
            body: None,
            stale_since_ms: None,
            error: None,
        })
        .collect();
    let mut total = 0usize;
    let mut jobs = tokio::task::JoinSet::new();
    // Every list is downloaded; one that arrives past the memory budget is reported instead of
    // keeping the lists after it from being tried at all.
    let mut store = |lists: &mut [LayerList], res: Result<(usize, ListFetch), _>| {
        let Ok((i, res)) = res else {
            return;
        };
        match res {
            Ok(f) if total + f.body.len() > budget.lists_total => {
                lists[i].error = Some(format!(
                    "外部列表合计超过 {} MiB 下载上限",
                    budget.lists_total >> 20
                ));
            }
            Ok(f) => {
                let n = f.body.len();
                match String::from_utf8(f.body) {
                    Ok(body) => {
                        total += n;
                        lists[i].body = Some(body);
                    }
                    Err(_) => lists[i].error = Some("内容不是 UTF-8 文本".to_owned()),
                }
            }
            Err(e) => lists[i].error = Some(e),
        }
    };
    let mut list_route = route.clone();
    list_route.user_agent = None;
    list_route.if_none_match = None;
    list_route.bearer = None;
    list_route.send_lave_capabilities = false;
    for i in 0..lists.len() {
        let (url, route, cap) = (lists[i].list.url.clone(), list_route.clone(), budget.list);
        jobs.spawn(async move { (i, crate::fetch::fetch(&url, &route, cap).await) });
        if jobs.len() >= budget.parallel
            && let Some(res) = jobs.join_next().await
        {
            store(&mut lists, res);
        }
    }
    while let Some(res) = jobs.join_next().await {
        store(&mut lists, res);
    }
    for l in &mut lists {
        if l.body.is_none() && l.error.is_none() {
            l.error = Some("下载失败".to_owned());
        }
    }
    let spare = budget.lists_total.saturating_sub(total);
    let cache_dir = locked(&ctx.config)
        .state_dir()
        .map(|d| d.join(RULE_LIST_CACHE_DIR));
    let router = ctx.router.load_full();
    let known: std::collections::HashSet<String> = router
        .profile
        .groups
        .keys()
        .chain(router.profile.nodes.keys())
        .cloned()
        .collect();
    let entries = budget.entries;
    tokio::task::spawn_blocking(move || {
        if let Some(dir) = cache_dir.as_deref() {
            settle_list_cache(dir, &mut lists, spare);
        }
        build_rules_layer(&text, lists, &known, entries)
    })
    .await
    .map_err(|e| e.to_string())
}

/// Auto-update loop: checks every minute which linked subscriptions are due.
pub fn spawn_subscription_scheduler(ctx: Arc<ApiContext>) -> JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(15)).await;
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            for kind in ctx.subs.due() {
                trigger_subscription(&ctx, kind);
            }
        }
    })
}

#[cfg(all(test, target_os = "linux"))]
mod response_tests {
    use super::*;
    use socket2::SockRef;

    #[tokio::test]
    async fn only_the_final_http_response_corks_its_tail_until_shutdown() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut peer, (mut stream, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        )
        .unwrap();
        stream.set_nodelay(true).unwrap();
        let response = HttpResponse::json(200, &true);
        for reuse in [true, false] {
            write_http_response(&mut stream, &response, reuse)
                .await
                .unwrap();
            assert_eq!(SockRef::from(&stream).tcp_cork().unwrap(), !reuse);
            if !reuse {
                crate::linux_sys::finish_pending_tcp_send(&mut stream, Duration::from_secs(1))
                    .await;
            }
            let mut wire = Vec::new();
            timeout(Duration::from_secs(2), async {
                while !wire.ends_with(b"\r\n\r\ntrue") {
                    assert!(peer.read_buf(&mut wire).await.unwrap() > 0);
                }
            })
            .await
            .unwrap();
            assert!(wire.starts_with(b"HTTP/1.1 200 OK\r\n"));
        }
        assert_eq!(
            timeout(Duration::from_secs(1), peer.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;

    fn mk_req(headers: &[(&str, &str)], query: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_owned(),
            path: "/api/v1/config".to_owned(),
            query: query.to_owned(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_ascii_lowercase(), (*v).to_owned()))
                .collect(),
            body: Vec::new(),
            keep_alive: false,
        }
    }

    #[test]
    fn api_conn_slots_reserve_local_budget_and_cap_each_lan_address() {
        let slots = Arc::new(ApiConnSlots::default());
        let lan = |i: u8| IpAddr::V4(Ipv4Addr::new(192, 168, 1, i));
        let mut held = Vec::new();
        for _ in 0..MAX_API_CONNS_PER_REMOTE_IP {
            held.push(slots.try_acquire(lan(10)).expect("per-ip budget"));
        }
        assert!(
            slots.try_acquire(lan(10)).is_none(),
            "one LAN host exceeded its per-address cap"
        );
        // Many LAN hosts fill the shared LAN budget...
        let mut host = 11;
        while held.len() < MAX_CONCURRENT_API_CONNS {
            match slots.try_acquire(lan(host)) {
                Some(slot) => held.push(slot),
                None => host += 1,
            }
        }
        assert!(
            slots.try_acquire(lan(200)).is_none(),
            "LAN budget overflowed"
        );
        // ...but router-local peers (watchdog, LuCI) still get in, including v4-mapped v6.
        let local = slots
            .try_acquire(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .expect("loopback starved by LAN peers");
        let mapped = slots
            .try_acquire(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()))
            .expect("v4-mapped loopback classified as LAN");
        drop((local, mapped));
        // Releasing a slot frees both the shared and the per-address counter.
        held.truncate(MAX_CONCURRENT_API_CONNS - 1);
        assert!(slots.try_acquire(lan(200)).is_some());
        drop(held);
        let st = locked(&slots.0);
        assert_eq!((st.local, st.remote, st.per_ip.len()), (0, 0, 0));
    }

    #[test]
    fn check_auth_requires_bearer_header_and_rejects_query_token() {
        let bearer_ok = mk_req(&[("authorization", "Bearer topsecret123")], "");
        assert!(check_auth(&bearer_ok, "topsecret123"));

        let query_only = mk_req(&[], "token=topsecret123");
        assert!(
            !check_auth(&query_only, "topsecret123"),
            "query ?token= must be rejected to prevent secret leakage"
        );

        let wrong_bearer = mk_req(&[("authorization", "Bearer wrong")], "token=topsecret123");
        assert!(!check_auth(&wrong_bearer, "topsecret123"));
    }

    #[test]
    fn private_host_strictly_rejects_empty_and_public_ipv4_ipv6() {
        for ok in [
            "127.0.0.1:9090",
            "192.168.1.1:9090",
            "10.0.0.2:9090",
            "100.64.0.1:9090",
            "[::1]:9090",
            "[fd77:776c::1]:9090",
            "[fe80::1]:9090",
            "localhost:9090",
            "openwrt.lan:9090",
            "router:9090",
        ] {
            assert!(is_private_host(ok), "expected private host: {ok}");
        }
        for bad in [
            "",
            "8.8.8.8:9090",
            "1.1.1.1",
            "[2001:db8::1]:9090",
            "[::1]:badport",
            "evil.example.com:9090",
            "evil.com@192.168.1.1:9090",
        ] {
            assert!(
                !is_private_host(bad),
                "expected public/invalid host rejection: {bad}"
            );
        }
    }

    #[test]
    fn cross_site_guard_rejects_malformed_origin_tricks() {
        let mut h = HashMap::new();
        h.insert("host".to_owned(), "192.168.1.1:9090".to_owned());
        h.insert("content-type".to_owned(), "application/json".to_owned());
        h.insert(
            "origin".to_owned(),
            "http://evil.com@192.168.1.1:9090".to_owned(),
        );
        assert!(guard_cross_site("POST", &h, true).is_some());

        h.insert(
            "origin".to_owned(),
            "http://192.168.1.1:9090/extra".to_owned(),
        );
        assert!(guard_cross_site("POST", &h, true).is_some());

        h.insert("origin".to_owned(), "http://192.168.1.1:9090".to_owned());
        assert!(guard_cross_site("POST", &h, true).is_none());
    }

    #[test]
    fn inflight_body_budget_enforces_cap_and_releases_on_drop() {
        let counter = Arc::new(AtomicUsize::new(0));
        let g1 = try_reserve_body_budget(&counter, 3 * 1024 * 1024, 4 * 1024 * 1024).unwrap();
        assert!(try_reserve_body_budget(&counter, 2 * 1024 * 1024, 4 * 1024 * 1024).is_none());
        let g2 = try_reserve_body_budget(&counter, 1024 * 1024, 4 * 1024 * 1024).unwrap();
        assert_eq!(counter.load(Ordering::Acquire), 4 * 1024 * 1024);
        drop(g1);
        drop(g2);
        assert_eq!(counter.load(Ordering::Acquire), 0);
        assert!(try_reserve_body_budget(&counter, 4 * 1024 * 1024, 4 * 1024 * 1024).is_some());
    }

    #[test]
    fn constant_time_eq_and_csprng_pair_secret_and_webui_csp() {
        assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!constant_time_eq(b"short", b"much-longer-token"));
        assert!(constant_time_eq(b"", b""));

        let s1 = generate_pair_secret().expect("CSPRNG pair secret");
        let s2 = generate_pair_secret().expect("CSPRNG pair secret 2");
        assert_eq!(s1.len(), 64);
        assert!(s1.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(s1, s2);

        let html = HttpResponse::html_static("<html></html>", None);
        assert_eq!(html.csp, Some(WEBUI_CSP));
        assert!(html.csp.unwrap().contains("frame-ancestors 'none'"));
    }

    #[tokio::test]
    async fn non_loopback_bind_requires_secret_and_pair_enable_lan_uses_lan_ip() {
        let daemon = crate::LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
            .await
            .expect("start demo");

        // Refuses non-loopback bind when api_secret is empty.
        let non_lo: SocketAddr = "0.0.0.0:0".parse().unwrap();
        let err = ApiServer::start(non_lo, Arc::clone(&daemon.ctx))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        // handle_pair_enable_lan binds to detected LAN IP instead of 0.0.0.0 and generates 64-hex secret.
        {
            let mut cfg = locked(&daemon.ctx.config);
            cfg.api_listen = "127.0.0.1:9090".to_owned();
            cfg.api_secret.clear();
        }
        let req = mk_req(&[("host", "192.168.50.1:9090")], "");
        let resp = handle_pair_enable_lan(&req, &daemon.ctx).await;
        assert_eq!(resp.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["apiListen"], "192.168.50.1:9090");
        assert_eq!(body["hasSecret"], true);
        let secret = locked(&daemon.ctx.config).api_secret.clone();
        assert_eq!(secret.len(), 64);

        // Duplicate Host / Authorization headers are rejected with 400 Bad Request.
        let api_addr = daemon.api_server.local_addr();
        let mut s = TcpStream::connect(api_addr).await.unwrap();
        s.write_all(
            b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: evil.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 400"),
            "expected 400 on dup Host, got: {text}"
        );

        let mut s2 = TcpStream::connect(api_addr).await.unwrap();
        s2.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw2 = Vec::new();
        s2.read_to_end(&mut raw2).await.unwrap();
        let text2 = String::from_utf8_lossy(&raw2);
        assert!(
            text2.contains("Content-Security-Policy: default-src 'self'"),
            "expected CSP header on webui.html response"
        );

        daemon.stop().await;
    }
}
