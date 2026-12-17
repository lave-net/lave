//! Lean, zero-bloat C ABI surface for embedding the original Rust Lave core,
//! `AnyTLS`/`UoT` v2 runtime, External Resources engine, and zero-loopback `smoltcp`
//! packet plane into Swift (iOS/macOS) or other native hosts.

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::IpAddr;
use std::ptr;
use std::slice;
use std::sync::Arc;
use std::time::Duration;

use lave_core::profile::{CompiledRoutingProfile, NetworkKind};
use lave_core::resources::{
    compile_geo_index, convert_subscription_to_profile_json, inspect_external_resource,
};
use lave_core::wrl::{WrlEngine, WrlQuery, import_foreign_rules};
use lave_packet_plane::{PacketEngine, PacketPlaneConfig, PacketSink};
use lave_runtime::{
    MemoryCheckFn, ProfileProxyServer, RuntimeDns, RuntimeError, TunnelRouter, TunnelRouterOptions,
};
use serde::{Deserialize, Serialize};
use tokio::runtime::{Builder, Runtime};

const DEFAULT_PROBE_URL: &str = "http://www.gstatic.com/generate_204";

/// Returned by the update / swap calls when `externalResourcesJson` is a `sha256:` marker that
/// matches no bundle the kernel still holds (fresh handle, restart, changed bundle). Nothing
/// was changed; resend the call with the full bundle JSON.
const RC_RESOURCES_NOT_RESIDENT: i32 = -5;

/// Status code for a rejected live-config update.
fn update_status(result: &Result<(), RuntimeError>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(RuntimeError::ResourcesNotResident) => RC_RESOURCES_NOT_RESIDENT,
        Err(_) => -1,
    }
}

pub type LavePacketSinkFn =
    extern "C" fn(*mut c_void, *const *const u8, *const usize, usize) -> bool;
pub type LaveMemoryCheckFn = extern "C" fn(*mut c_void) -> bool;

pub struct LaveTunnel {
    runtime: Runtime,
    engine: Option<PacketEngine>,
    mem_check: Option<MemoryCheckFn>,
}

impl std::fmt::Debug for LaveTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaveTunnel")
            .field("has_engine", &self.engine.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct LaveProfileProxy {
    runtime: Runtime,
    proxy: Option<ProfileProxyServer>,
}

#[derive(Debug)]
pub struct LaveProbeSession {
    runtime: Runtime,
    router: Arc<TunnelRouter>,
    job_id: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)]
struct TunnelLaunchConfig {
    #[serde(default = "default_mode")]
    mode: String,
    #[serde(default)]
    node: Option<String>,
    #[serde(default)]
    choices: HashMap<String, String>,
    #[serde(default = "default_true")]
    prefer_reliable_google: bool,
    /// WP2 zero-alloc single-task `AnyTLS` data plane (iOS default: ON).
    #[serde(default = "default_true")]
    tide_zero_alloc: bool,
    /// WP3 adaptive warm session pool with 60 s idle cutoff on iOS (iOS default: ON).
    #[serde(default = "default_true")]
    tide_warm_pool: bool,
    /// WP4 encrypted domestic `DoT` `GeoIP` classification & bounded wait (iOS default: ON).
    #[serde(default = "default_true")]
    tide_geoip_accel: bool,
    /// WP4 real CN IPv4 reply for verified `GEOIP -> DIRECT` mainland domains (iOS default: ON).
    #[serde(default = "default_true")]
    tide_cn_real_ip: bool,
    /// WP5 static `/17` Fake-IP partition & immediate ICMP QUIC refusal (iOS default: ON).
    #[serde(default = "default_true")]
    tide_quic_reject: bool,
    #[serde(default)]
    wrl_rules: Option<String>,
    #[serde(default)]
    external_resources_json: Option<String>,
    #[serde(default = "default_mtu")]
    mtu: usize,
}

/// A missing config must mean the same as `{}`, so the serde defaults (MTU 1400, reliable
/// Google on, and all iOS-applicable Tide features on) apply instead of zero values.
impl Default for TunnelLaunchConfig {
    fn default() -> Self {
        Self {
            mode: default_mode(),
            node: None,
            choices: HashMap::new(),
            prefer_reliable_google: default_true(),
            tide_zero_alloc: default_true(),
            tide_warm_pool: default_true(),
            tide_geoip_accel: default_true(),
            tide_cn_real_ip: default_true(),
            tide_quic_reject: default_true(),
            wrl_rules: None,
            external_resources_json: None,
            mtu: default_mtu(),
        }
    }
}

fn default_mode() -> String {
    "rules".to_owned()
}
fn default_true() -> bool {
    true
}
fn default_mtu() -> usize {
    1400
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CombinedTunnelTelemetry {
    counters: lave_runtime::TunnelCounters,
    packets: lave_core::PacketPlaneCounters,
    resources: lave_packet_plane::PacketResourceCounts,
    flows: Vec<lave_runtime::RecentFlowRecord>,
    warm_pool: lave_runtime::WarmPoolSnapshot,
    geo_accel: lave_runtime::GeoAccelSnapshot,
    data_plane: lave_runtime::AnyTlsDataPlaneSnapshot,
    dns_config: lave_runtime::DnsConfigSnapshot,
    waterfall: Vec<lave_runtime::WaterfallRecord>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CombinedProxyTelemetry {
    counters: lave_runtime::TunnelCounters,
    active_tcp: usize,
    bytes_up: u64,
    bytes_down: u64,
    flows: Vec<lave_runtime::RecentFlowRecord>,
    warm_pool: lave_runtime::WarmPoolSnapshot,
    geo_accel: lave_runtime::GeoAccelSnapshot,
    data_plane: lave_runtime::AnyTlsDataPlaneSnapshot,
}

/// Wrapper allowing raw C opaque callback context pointers to cross threads safely under the
/// C ABI lifetime invariant (host frees context strictly after `lave_tunnel_stop_and_free`).
#[derive(Clone, Copy)]
struct SendCtx(*mut c_void);
unsafe impl Send for SendCtx {}
unsafe impl Sync for SendCtx {}

/// Soft `RLIMIT_NOFILE` the data plane wants; iOS starts extensions at 256, which TCP flows,
/// the warm pool and DNS sockets exhaust under load.
const WANTED_NOFILE: libc::rlim_t = 4096;

/// Raises the soft open-file limit to `min(hard, WANTED_NOFILE)`; returns the resulting soft
/// limit, or `None` if it could not be read or changed.
fn raise_nofile_limit() -> Option<libc::rlim_t> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut lim) } != 0 {
        return None;
    }
    let want = WANTED_NOFILE.min(lim.rlim_max);
    if lim.rlim_cur >= want {
        return Some(lim.rlim_cur);
    }
    lim.rlim_cur = want;
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const lim) } != 0 {
        return None;
    }
    Some(want)
}

/// Catches any unexpected Rust panic before it can unwind across the `extern "C"` FFI boundary.
fn ffi_guard<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(fallback)
}

fn write_owned_bytes(bytes: Vec<u8>, out_ptr: *mut *mut u8, out_len: *mut usize) -> i32 {
    if out_ptr.is_null() || out_len.is_null() {
        return -1;
    }
    let boxed: Box<[u8]> = bytes.into_boxed_slice();
    let len = boxed.len();
    let raw = Box::into_raw(boxed).cast::<u8>();
    unsafe {
        *out_ptr = raw;
        *out_len = len;
    }
    0
}

fn parse_probe_url_arg<'a>(url_ptr: *const u8, url_len: usize) -> &'a str {
    if url_ptr.is_null() || url_len == 0 {
        DEFAULT_PROBE_URL
    } else {
        let url_bytes = unsafe { slice::from_raw_parts(url_ptr, url_len) };
        std::str::from_utf8(url_bytes)
            .ok()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_PROBE_URL)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_bytes_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        let slice_ptr = ptr::slice_from_raw_parts_mut(ptr, len);
        drop(unsafe { Box::from_raw(slice_ptr) });
    }
}

// ---------------------------------------------------------------------------
// Compiled Routing Profile Validation & Standalone Streaming Node Prober
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_profile_validate_summary(
    json_ptr: *const u8,
    json_len: usize,
    strict_egress: bool,
    out_json_ptr: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        if json_ptr.is_null() {
            return -1;
        }
        let bytes = unsafe { slice::from_raw_parts(json_ptr, json_len) };
        let Ok(profile) = CompiledRoutingProfile::from_json_bytes(bytes) else {
            return -1;
        };
        if strict_egress {
            if RuntimeDns::from_settings(profile.dns_settings.as_ref()).is_err() {
                return -2;
            }
            if profile.validate_egress_nodes().is_err() {
                return -3;
            }
        }
        let Ok(summary_bytes) = serde_json::to_vec(&profile.summary()) else {
            return -4;
        };
        write_owned_bytes(summary_bytes, out_json_ptr, out_json_len)
    })
}

/// Starts a non-blocking, high-concurrency (48-way) streaming node latency sweep outside VPN.
/// Uses lightweight nodes+DNS-only parsing (`~2 ms`) instead of recompiling thousands of rules.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_profile_probe_start(
    profile_json_ptr: *const u8,
    profile_json_len: usize,
    url_ptr: *const u8,
    url_len: usize,
    timeout_ms: u32,
    unified_delay: bool,
) -> *mut LaveProbeSession {
    ffi_guard(ptr::null_mut(), || {
        if profile_json_ptr.is_null() || profile_json_len == 0 {
            return ptr::null_mut();
        }
        let bytes = unsafe { slice::from_raw_parts(profile_json_ptr, profile_json_len) };
        let Ok(profile) = CompiledRoutingProfile::from_json_nodes_and_dns(bytes) else {
            return ptr::null_mut();
        };
        let url = parse_probe_url_arg(url_ptr, url_len).to_owned();
        let timeout_dur = Duration::from_millis(u64::from(timeout_ms.clamp(500, 10_000)));
        let Ok(router) = TunnelRouter::new(Arc::new(profile), TunnelRouterOptions::default())
        else {
            return ptr::null_mut();
        };
        let router = Arc::new(router);
        let Ok(runtime) = Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("lave-probe")
            .enable_all()
            .build()
        else {
            return ptr::null_mut();
        };
        let _guard = runtime.enter();
        let job_id = router.start_probe_all_nodes(&url, timeout_dur, 48, unified_delay);
        Box::into_raw(Box::new(LaveProbeSession {
            runtime,
            router,
            job_id,
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_profile_probe_poll_json(
    session: *const LaveProbeSession,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        let Some(handle) = (unsafe { session.as_ref() }) else {
            return -1;
        };
        let Some(snap) = handle.router.poll_probe_state(handle.job_id) else {
            return -1;
        };
        let Ok(json) = serde_json::to_vec(&snap) else {
            return -1;
        };
        write_owned_bytes(json, out_ptr, out_len)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_profile_probe_stop_and_free(session: *mut LaveProbeSession) {
    ffi_guard((), || {
        if session.is_null() {
            return;
        }
        let boxed = unsafe { Box::from_raw(session) };
        boxed.router.stop();
        boxed.runtime.shutdown_timeout(Duration::from_millis(150));
    });
}

// ---------------------------------------------------------------------------
// Pure-Rust In-Process Zero-Loopback Packet Tunnel Engine
// ---------------------------------------------------------------------------

fn build_sanitized_router_options(
    profile: &CompiledRoutingProfile,
    cfg: TunnelLaunchConfig,
    mem_check: Option<MemoryCheckFn>,
) -> TunnelRouterOptions {
    let forced_node = cfg
        .node
        .filter(|s| !s.is_empty() && profile.nodes.contains_key(s));
    let mode = if cfg.mode == "node" && forced_node.is_none() {
        "rules".to_owned()
    } else {
        cfg.mode
    };
    let choices = cfg
        .choices
        .into_iter()
        .filter(|(group, selected)| {
            profile
                .groups
                .get(group)
                .is_some_and(|g| g.proxies.iter().any(|p| p == selected))
        })
        .collect();
    TunnelRouterOptions {
        mode,
        forced_node,
        choices,
        prefer_reliable_google: cfg.prefer_reliable_google,
        tide_quic_reject: cfg.tide_quic_reject,
        tide_zero_alloc: cfg.tide_zero_alloc,
        tide_warm_pool: cfg.tide_warm_pool,
        tide_geoip_accel: cfg.tide_geoip_accel,
        tide_cn_real_ip: cfg.tide_cn_real_ip,
        tide_smart_route: false,
        pool_policy: lave_runtime::PoolPolicy::ios(),
        geo_policy: lave_runtime::GeoAccelPolicy::ios(),
        wrl_rules: cfg.wrl_rules.filter(|s| !s.trim().is_empty()),
        external_resources_json: cfg.external_resources_json.filter(|s| !s.trim().is_empty()),
        has_probe_memory_headroom: mem_check,
    }
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn lave_tunnel_create(
    profile_json_ptr: *const u8,
    profile_json_len: usize,
    config_json_ptr: *const u8,
    config_json_len: usize,
    low_memory: bool,
    sink_ctx: *mut c_void,
    sink_cb: Option<LavePacketSinkFn>,
    mem_ctx: *mut c_void,
    mem_cb: Option<LaveMemoryCheckFn>,
) -> *mut LaveTunnel {
    ffi_guard(ptr::null_mut(), || {
        let _ = raise_nofile_limit();
        let Some(sink_fn) = sink_cb else {
            return ptr::null_mut();
        };
        if profile_json_ptr.is_null() {
            return ptr::null_mut();
        }
        let profile_bytes = unsafe { slice::from_raw_parts(profile_json_ptr, profile_json_len) };
        let Ok(profile) = CompiledRoutingProfile::from_json_bytes(profile_bytes) else {
            return ptr::null_mut();
        };

        let cfg: TunnelLaunchConfig = if config_json_ptr.is_null() || config_json_len == 0 {
            TunnelLaunchConfig::default()
        } else {
            let cfg_bytes = unsafe { slice::from_raw_parts(config_json_ptr, config_json_len) };
            let Ok(parsed) = serde_json::from_slice(cfg_bytes) else {
                return ptr::null_mut();
            };
            parsed
        };

        let mem_check: Option<MemoryCheckFn> = mem_cb.map(|cb| {
            let ctx = SendCtx(mem_ctx);
            Arc::new(move || {
                let c = ctx;
                cb(c.0)
            }) as MemoryCheckFn
        });

        // Tighten WP2 thread-local buffer pools under iOS Network Extension low-memory budget:
        // 2 worker threads × (4 × 32 KiB + 2 × 64 KiB) <= 512 KiB max pooled data-plane RAM.
        if low_memory {
            lave_runtime::set_local_buf_pool_cap(4);
            lave_runtime::set_tls_read_buf_pool_cap(2);
        }

        let mtu = cfg.mtu.clamp(576, 9000);
        let router_opts = build_sanitized_router_options(&profile, cfg, mem_check.clone());
        let Ok(router) = TunnelRouter::new(Arc::new(profile), router_opts) else {
            return ptr::null_mut();
        };

        let worker_threads = if low_memory { 2 } else { 3 };
        let Ok(runtime) = Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .thread_stack_size(512 * 1024)
            .thread_name("lave-tun")
            .enable_all()
            .build()
        else {
            return ptr::null_mut();
        };

        let sink_ctx_send = SendCtx(sink_ctx);
        let sink: PacketSink = Arc::new(move |batch: &[Vec<u8>]| {
            let count = batch.len();
            if count == 0 {
                return true;
            }
            let c = sink_ctx_send;
            if count <= 64 {
                let mut ptrs = [ptr::null::<u8>(); 64];
                let mut lens = [0usize; 64];
                for (i, pkt) in batch.iter().enumerate() {
                    ptrs[i] = pkt.as_ptr();
                    lens[i] = pkt.len();
                }
                return sink_fn(c.0, ptrs.as_ptr(), lens.as_ptr(), count);
            }
            let ptrs: Vec<*const u8> = batch.iter().map(Vec::as_ptr).collect();
            let lens: Vec<usize> = batch.iter().map(Vec::len).collect();
            sink_fn(c.0, ptrs.as_ptr(), lens.as_ptr(), count)
        });

        let plane_cfg = PacketPlaneConfig {
            mtu,
            max_tcp_flows: if low_memory { 120 } else { 256 },
            max_udp_sessions: if low_memory { 192 } else { 256 },
            tcp_rx_buffer: if low_memory { 49_152 } else { 65_536 },
            tcp_tx_buffer: if low_memory { 65_536 } else { 131_072 },
            tcp_idle_timeout: Duration::from_secs(600),
            can_accept_flow: mem_check.clone(),
            ..PacketPlaneConfig::default()
        };

        let engine =
            runtime.block_on(async move { PacketEngine::start(Arc::new(router), plane_cfg, sink) });

        Box::into_raw(Box::new(LaveTunnel {
            runtime,
            engine: Some(engine),
            mem_check,
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_tunnel_push_packets(
    tunnel: *const LaveTunnel,
    packet_ptrs: *const *const u8,
    packet_lens: *const usize,
    count: usize,
) -> bool {
    ffi_guard(false, || {
        if count == 0 {
            return true;
        }
        let Some(handle) = (unsafe { tunnel.as_ref() }) else {
            return false;
        };
        let Some(engine) = handle.engine.as_ref() else {
            return false;
        };
        if packet_ptrs.is_null() || packet_lens.is_null() {
            return false;
        }
        let ptrs = unsafe { slice::from_raw_parts(packet_ptrs, count) };
        let lens = unsafe { slice::from_raw_parts(packet_lens, count) };
        let mut batch = Vec::with_capacity(count);
        for (&p, &len) in ptrs.iter().zip(lens.iter()) {
            if p.is_null() || len == 0 {
                continue;
            }
            let bytes = unsafe { slice::from_raw_parts(p, len) };
            batch.push(bytes.to_vec());
        }
        engine.push_packets(batch)
    })
}

/// Returns counters, packet stats, active resource counts, and recent flows in ONE single call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_tunnel_telemetry_json(
    tunnel: *const LaveTunnel,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        let Some(handle) = (unsafe { tunnel.as_ref() }) else {
            return -1;
        };
        let Some(engine) = handle.engine.as_ref() else {
            return -1;
        };
        let router = engine.router();
        let payload = CombinedTunnelTelemetry {
            counters: router.counters_snapshot(),
            packets: engine.counters_snapshot(),
            resources: engine.resource_counts(),
            flows: router.recent_flows_snapshot(),
            warm_pool: router.warm_pool_snapshot(),
            geo_accel: router.geo_accel_snapshot(),
            data_plane: lave_runtime::anytls_data_plane_snapshot(),
            dns_config: router.dns.config_snapshot(),
            waterfall: router.recent_waterfall(32),
        };
        let Ok(bytes) = serde_json::to_vec(&payload) else {
            return -1;
        };
        write_owned_bytes(bytes, out_ptr, out_len)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_tunnel_notify_network_change(tunnel: *const LaveTunnel) {
    ffi_guard((), || {
        let Some(handle) = (unsafe { tunnel.as_ref() }) else {
            return;
        };
        if let Some(engine) = handle.engine.as_ref() {
            engine.notify_network_change();
        }
    });
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_tunnel_on_sleep(tunnel: *const LaveTunnel) {
    ffi_guard((), || {
        let Some(handle) = (unsafe { tunnel.as_ref() }) else {
            return;
        };
        if let Some(engine) = handle.engine.as_ref() {
            engine.on_sleep();
        }
    });
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_tunnel_update_config(
    tunnel: *const LaveTunnel,
    config_json_ptr: *const u8,
    config_json_len: usize,
) -> i32 {
    ffi_guard(-1, || {
        let Some(handle) = (unsafe { tunnel.as_ref() }) else {
            return -1;
        };
        let Some(engine) = handle.engine.as_ref() else {
            return -1;
        };
        if config_json_ptr.is_null() || config_json_len == 0 {
            return -1;
        }
        let cfg_bytes = unsafe { slice::from_raw_parts(config_json_ptr, config_json_len) };
        let Ok(cfg) = serde_json::from_slice::<TunnelLaunchConfig>(cfg_bytes) else {
            return -1;
        };
        let opts =
            build_sanitized_router_options(&engine.router().profile, cfg, handle.mem_check.clone());
        let _guard = handle.runtime.enter();
        update_status(&engine.update_config(opts))
    })
}

/// Atomically hot-swaps the compiled routing profile (`routing.json`) and live config inside a
/// running [`LaveTunnel`] with zero VPN disconnect while preserving Fake-IP and DNS associations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_tunnel_swap_profile(
    tunnel: *const LaveTunnel,
    profile_json_ptr: *const u8,
    profile_json_len: usize,
    config_json_ptr: *const u8,
    config_json_len: usize,
) -> i32 {
    ffi_guard(-1, || {
        let Some(handle) = (unsafe { tunnel.as_ref() }) else {
            return -1;
        };
        let Some(engine) = handle.engine.as_ref() else {
            return -1;
        };
        if profile_json_ptr.is_null() || profile_json_len == 0 {
            return -1;
        }
        let profile_bytes = unsafe { slice::from_raw_parts(profile_json_ptr, profile_json_len) };
        let Ok(profile) = CompiledRoutingProfile::from_json_bytes(profile_bytes) else {
            return -2;
        };
        let cfg: TunnelLaunchConfig = if config_json_ptr.is_null() || config_json_len == 0 {
            TunnelLaunchConfig::default()
        } else {
            let cfg_bytes = unsafe { slice::from_raw_parts(config_json_ptr, config_json_len) };
            let Ok(parsed) = serde_json::from_slice(cfg_bytes) else {
                return -3;
            };
            parsed
        };
        let opts = build_sanitized_router_options(&profile, cfg, handle.mem_check.clone());
        let next_router = match TunnelRouter::new(Arc::new(profile), opts) {
            Ok(router) => router,
            Err(RuntimeError::ResourcesNotResident) => return RC_RESOURCES_NOT_RESIDENT,
            Err(_) => return -4,
        };
        let _guard = handle.runtime.enter();
        let _ = engine.swap_router(next_router);
        0
    })
}

/// Launches a non-blocking 24-way streaming all-node probe inside the iOS `NetworkExtension`
/// (`~670 KiB` peak RAM) and returns immediately (`< 0.1 ms`) so `stop()` is never blocked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_tunnel_probe_start(
    tunnel: *const LaveTunnel,
    url_ptr: *const u8,
    url_len: usize,
    timeout_ms: u32,
    unified_delay: bool,
) -> u64 {
    ffi_guard(0, || {
        let Some(handle) = (unsafe { tunnel.as_ref() }) else {
            return 0;
        };
        let Some(engine) = handle.engine.as_ref() else {
            return 0;
        };
        let url = parse_probe_url_arg(url_ptr, url_len);
        let timeout_dur = Duration::from_millis(u64::from(timeout_ms.clamp(500, 10_000)));
        let _guard = handle.runtime.enter();
        engine
            .router()
            .start_probe_all_nodes(url, timeout_dur, 24, unified_delay)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_tunnel_probe_poll_json(
    tunnel: *const LaveTunnel,
    job_id: u64,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        let Some(handle) = (unsafe { tunnel.as_ref() }) else {
            return -1;
        };
        let Some(engine) = handle.engine.as_ref() else {
            return -1;
        };
        let Some(snap) = engine.router().poll_probe_state(job_id) else {
            return -1;
        };
        let Ok(json) = serde_json::to_vec(&snap) else {
            return -1;
        };
        write_owned_bytes(json, out_ptr, out_len)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_tunnel_stop_and_free(tunnel: *mut LaveTunnel) {
    ffi_guard((), || {
        if tunnel.is_null() {
            return;
        }
        let LaveTunnel {
            runtime,
            engine,
            mem_check: _,
        } = *unsafe { Box::from_raw(tunnel) };
        if let Some(engine) = engine {
            runtime.block_on(engine.stop());
        }
        // A blocking `getaddrinfo` on a dead network must not hold the host's stop call.
        runtime.shutdown_timeout(Duration::from_millis(500));
    });
}

// ---------------------------------------------------------------------------
// Profile-Backed Local SOCKS5 Proxy (macOS App Mode)
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_profile_proxy_start(
    port: u16,
    profile_json_ptr: *const u8,
    profile_json_len: usize,
    config_json_ptr: *const u8,
    config_json_len: usize,
) -> *mut LaveProfileProxy {
    ffi_guard(ptr::null_mut(), || {
        let _ = raise_nofile_limit();
        if profile_json_ptr.is_null() {
            return ptr::null_mut();
        }
        let profile_bytes = unsafe { slice::from_raw_parts(profile_json_ptr, profile_json_len) };
        let Ok(profile) = CompiledRoutingProfile::from_json_bytes(profile_bytes) else {
            return ptr::null_mut();
        };
        let cfg: TunnelLaunchConfig = if config_json_ptr.is_null() || config_json_len == 0 {
            TunnelLaunchConfig::default()
        } else {
            let cfg_bytes = unsafe { slice::from_raw_parts(config_json_ptr, config_json_len) };
            let Ok(parsed) = serde_json::from_slice(cfg_bytes) else {
                return ptr::null_mut();
            };
            parsed
        };
        let router_opts = build_sanitized_router_options(&profile, cfg, None);
        let Ok(router) = TunnelRouter::new(Arc::new(profile), router_opts) else {
            return ptr::null_mut();
        };
        let Ok(runtime) = Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("lave-mac")
            .enable_all()
            .build()
        else {
            return ptr::null_mut();
        };
        let Ok(proxy) = runtime.block_on(ProfileProxyServer::start(port, Arc::new(router), 256))
        else {
            return ptr::null_mut();
        };
        Box::into_raw(Box::new(LaveProfileProxy {
            runtime,
            proxy: Some(proxy),
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_profile_proxy_port(proxy: *const LaveProfileProxy) -> u16 {
    let Some(handle) = (unsafe { proxy.as_ref() }) else {
        return 0;
    };
    handle.proxy.as_ref().map_or(0, ProfileProxyServer::port)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_profile_proxy_telemetry_json(
    proxy: *const LaveProfileProxy,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        let Some(handle) = (unsafe { proxy.as_ref() }) else {
            return -1;
        };
        let Some(srv) = handle.proxy.as_ref() else {
            return -1;
        };
        let router = srv.router();
        let payload = CombinedProxyTelemetry {
            counters: router.counters_snapshot(),
            active_tcp: srv.active_flows(),
            bytes_up: srv.bytes_up(),
            bytes_down: srv.bytes_down(),
            flows: router.recent_flows_snapshot(),
            warm_pool: router.warm_pool_snapshot(),
            geo_accel: router.geo_accel_snapshot(),
            data_plane: lave_runtime::anytls_data_plane_snapshot(),
        };
        let Ok(bytes) = serde_json::to_vec(&payload) else {
            return -1;
        };
        write_owned_bytes(bytes, out_ptr, out_len)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_profile_proxy_update_config(
    proxy: *const LaveProfileProxy,
    config_json_ptr: *const u8,
    config_json_len: usize,
) -> i32 {
    ffi_guard(-1, || {
        let Some(handle) = (unsafe { proxy.as_ref() }) else {
            return -1;
        };
        let Some(srv) = handle.proxy.as_ref() else {
            return -1;
        };
        if config_json_ptr.is_null() || config_json_len == 0 {
            return -1;
        }
        let cfg_bytes = unsafe { slice::from_raw_parts(config_json_ptr, config_json_len) };
        let Ok(cfg) = serde_json::from_slice::<TunnelLaunchConfig>(cfg_bytes) else {
            return -1;
        };
        let router = srv.router();
        let opts = build_sanitized_router_options(&router.profile, cfg, None);
        let _guard = handle.runtime.enter();
        update_status(&router.update_live_config(opts))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_profile_proxy_swap_profile(
    proxy: *const LaveProfileProxy,
    profile_json_ptr: *const u8,
    profile_json_len: usize,
    config_json_ptr: *const u8,
    config_json_len: usize,
) -> i32 {
    ffi_guard(-1, || {
        let Some(handle) = (unsafe { proxy.as_ref() }) else {
            return -1;
        };
        let Some(srv) = handle.proxy.as_ref() else {
            return -1;
        };
        if profile_json_ptr.is_null() || profile_json_len == 0 {
            return -1;
        }
        let profile_bytes = unsafe { slice::from_raw_parts(profile_json_ptr, profile_json_len) };
        let Ok(profile) = CompiledRoutingProfile::from_json_bytes(profile_bytes) else {
            return -2;
        };
        let cfg: TunnelLaunchConfig = if config_json_ptr.is_null() || config_json_len == 0 {
            TunnelLaunchConfig::default()
        } else {
            let cfg_bytes = unsafe { slice::from_raw_parts(config_json_ptr, config_json_len) };
            let Ok(parsed) = serde_json::from_slice(cfg_bytes) else {
                return -3;
            };
            parsed
        };
        let opts = build_sanitized_router_options(&profile, cfg, None);
        let next_router = match TunnelRouter::new(Arc::new(profile), opts) {
            Ok(router) => router,
            Err(RuntimeError::ResourcesNotResident) => return RC_RESOURCES_NOT_RESIDENT,
            Err(_) => return -4,
        };
        let _guard = handle.runtime.enter();
        let _ = srv.swap_router(next_router);
        0
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_profile_proxy_stop_and_free(proxy: *mut LaveProfileProxy) {
    ffi_guard((), || {
        if proxy.is_null() {
            return;
        }
        let LaveProfileProxy { runtime, proxy } = *unsafe { Box::from_raw(proxy) };
        if let Some(srv) = proxy {
            runtime.block_on(srv.stop());
        }
        runtime.shutdown_timeout(Duration::from_millis(500));
    });
}

// ---------------------------------------------------------------------------
// Lave Rule Language (WRL v1) C ABI
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WrlExplainQueryJson {
    host: String,
    #[serde(default = "default_wrl_port")]
    port: u16,
    #[serde(default = "default_wrl_network")]
    network: String,
    resolved_ip: Option<IpAddr>,
    src_ip: Option<IpAddr>,
    src_port: Option<u16>,
    sni: Option<String>,
    geo: Option<String>,
    asn: Option<u32>,
    process: Option<String>,
    #[serde(default)]
    resolution_failed: bool,
}

fn default_wrl_port() -> u16 {
    443
}

fn default_wrl_network() -> String {
    "tcp".to_owned()
}

/// Clears the out-parameters so the host can tell "no buffer" from "buffer to free" by the
/// pointer alone, whatever the return code.
fn clear_out(out_ptr: *mut *mut u8, out_len: *mut usize) {
    if !out_ptr.is_null() && !out_len.is_null() {
        unsafe {
            *out_ptr = ptr::null_mut();
            *out_len = 0;
        }
    }
}

/// Writes the compile report (0) or the compile error (-1) as JSON. On -1 the error buffer
/// is present when `*out_ptr` is non-null and must be freed with `lave_bytes_free`.
fn write_wrl_compile_result(
    result: Result<WrlEngine, lave_core::WrlCompileError>,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    match result {
        Ok(engine) => {
            let Ok(json) = serde_json::to_vec(&engine.report()) else {
                return -1;
            };
            write_owned_bytes(json, out_ptr, out_len)
        }
        Err(err) => {
            if let Ok(json) = serde_json::to_vec(&err) {
                let _ = write_owned_bytes(json, out_ptr, out_len);
            }
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_wrl_compile_and_lint(
    wrl_ptr: *const u8,
    wrl_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        clear_out(out_ptr, out_len);
        if wrl_ptr.is_null() {
            return -1;
        }
        let bytes = unsafe { slice::from_raw_parts(wrl_ptr, wrl_len) };
        let Ok(src) = std::str::from_utf8(bytes) else {
            return -1;
        };
        write_wrl_compile_result(WrlEngine::compile(src), out_ptr, out_len)
    })
}

/// Like `lave_wrl_compile_and_lint`, and also reports `W007` for every proxy target that
/// is not in `targets_json` (a JSON array of the profile's group and node names).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_wrl_compile_and_lint_with_targets(
    wrl_ptr: *const u8,
    wrl_len: usize,
    targets_json_ptr: *const u8,
    targets_json_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        clear_out(out_ptr, out_len);
        if wrl_ptr.is_null() || targets_json_ptr.is_null() {
            return -1;
        }
        let bytes = unsafe { slice::from_raw_parts(wrl_ptr, wrl_len) };
        let target_bytes = unsafe { slice::from_raw_parts(targets_json_ptr, targets_json_len) };
        let (Ok(src), Ok(targets)) = (
            std::str::from_utf8(bytes),
            serde_json::from_slice::<std::collections::HashSet<String>>(target_bytes),
        ) else {
            return -1;
        };
        let result = WrlEngine::compile_with_targets(src, |name| targets.contains(name));
        write_wrl_compile_result(result, out_ptr, out_len)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_wrl_explain(
    wrl_ptr: *const u8,
    wrl_len: usize,
    query_json_ptr: *const u8,
    query_json_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        clear_out(out_ptr, out_len);
        if wrl_ptr.is_null() || query_json_ptr.is_null() {
            return -1;
        }
        let wrl_bytes = unsafe { slice::from_raw_parts(wrl_ptr, wrl_len) };
        let query_bytes = unsafe { slice::from_raw_parts(query_json_ptr, query_json_len) };
        let Ok(src) = std::str::from_utf8(wrl_bytes) else {
            return -1;
        };
        let Ok(q_in) = serde_json::from_slice::<WrlExplainQueryJson>(query_bytes) else {
            return -1;
        };
        let Ok(engine) = WrlEngine::compile(src) else {
            return -1;
        };
        let network = if q_in.network.eq_ignore_ascii_case("udp") {
            NetworkKind::Udp
        } else {
            NetworkKind::Tcp
        };
        let q = WrlQuery {
            host: &q_in.host,
            port: q_in.port,
            network,
            resolved_ip: q_in.resolved_ip,
            src_ip: q_in.src_ip,
            src_port: q_in.src_port,
            sni: q_in.sni.as_deref(),
            geo: q_in.geo.as_deref(),
            asn: q_in.asn,
            process: q_in.process.as_deref(),
            resolution_failed: q_in.resolution_failed,
        };
        let explanation = engine.explain(&q);
        let Ok(json) = serde_json::to_vec(&explanation) else {
            return -1;
        };
        write_owned_bytes(json, out_ptr, out_len)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_wrl_import_foreign(
    src_ptr: *const u8,
    src_len: usize,
    default_action_ptr: *const u8,
    default_action_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        clear_out(out_ptr, out_len);
        if src_ptr.is_null() {
            return -1;
        }
        let src_bytes = unsafe { slice::from_raw_parts(src_ptr, src_len) };
        let Ok(src) = std::str::from_utf8(src_bytes) else {
            return -1;
        };
        let default_action = if default_action_ptr.is_null() || default_action_len == 0 {
            "Proxy"
        } else {
            let def_bytes =
                unsafe { slice::from_raw_parts(default_action_ptr, default_action_len) };
            std::str::from_utf8(def_bytes).unwrap_or("Proxy")
        };
        let result = import_foreign_rules(src, default_action);
        let Ok(json) = serde_json::to_vec(&result) else {
            return -1;
        };
        write_owned_bytes(json, out_ptr, out_len)
    })
}

// ---------------------------------------------------------------------------
// External Resources Engine C ABI (Rule-Sets, GeoIP/ASN MMDB, Subscriptions)
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_resource_inspect_json(
    kind_ptr: *const u8,
    kind_len: usize,
    bytes_ptr: *const u8,
    bytes_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        if kind_ptr.is_null() || bytes_ptr.is_null() {
            return -1;
        }
        let kind_bytes = unsafe { slice::from_raw_parts(kind_ptr, kind_len) };
        let Ok(kind) = std::str::from_utf8(kind_bytes) else {
            return -1;
        };
        let data = unsafe { slice::from_raw_parts(bytes_ptr, bytes_len) };
        let report = inspect_external_resource(kind, data);
        let Ok(json) = serde_json::to_vec(&report) else {
            return -1;
        };
        write_owned_bytes(json, out_ptr, out_len)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_resource_compile_geo_json(
    kind_ptr: *const u8,
    kind_len: usize,
    bytes_ptr: *const u8,
    bytes_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        if kind_ptr.is_null() || bytes_ptr.is_null() {
            return -1;
        }
        let kind_bytes = unsafe { slice::from_raw_parts(kind_ptr, kind_len) };
        let Ok(kind) = std::str::from_utf8(kind_bytes) else {
            return -1;
        };
        let data = unsafe { slice::from_raw_parts(bytes_ptr, bytes_len) };
        let Ok(compiled) = compile_geo_index(kind, data, &[], &[]) else {
            return -1;
        };
        let Ok(json) = serde_json::to_vec(&compiled) else {
            return -1;
        };
        write_owned_bytes(json, out_ptr, out_len)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_subscription_convert_json(
    sub_ptr: *const u8,
    sub_len: usize,
    existing_profile_ptr: *const u8,
    existing_profile_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        if sub_ptr.is_null() || sub_len == 0 {
            return -1;
        }
        let sub_bytes = unsafe { slice::from_raw_parts(sub_ptr, sub_len) };
        let existing = if existing_profile_ptr.is_null() || existing_profile_len == 0 {
            None
        } else {
            Some(unsafe { slice::from_raw_parts(existing_profile_ptr, existing_profile_len) })
        };
        let Ok(profile_json) = convert_subscription_to_profile_json(sub_bytes, existing) else {
            return -1;
        };
        write_owned_bytes(profile_json, out_ptr, out_len)
    })
}

/// Same conversion as [`lave_subscription_convert_json`], plus what it kept and left out.
/// Returns 0 with `{"profile": "<routing.json text>", "report": {...}}`, or -1 with
/// `{"error": "<reason>"}` (the caller keeps its current profile). Free any non-null buffer
/// with `lave_bytes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_subscription_import_json(
    sub_ptr: *const u8,
    sub_len: usize,
    existing_profile_ptr: *const u8,
    existing_profile_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        clear_out(out_ptr, out_len);
        let write_error = |message: &str| {
            let json = serde_json::json!({ "error": message });
            if let Ok(bytes) = serde_json::to_vec(&json) {
                let _ = write_owned_bytes(bytes, out_ptr, out_len);
            }
            -1
        };
        if sub_ptr.is_null() || sub_len == 0 {
            return write_error("订阅内容为空：服务器没有返回任何节点");
        }
        let sub_bytes = unsafe { slice::from_raw_parts(sub_ptr, sub_len) };
        let existing = if existing_profile_ptr.is_null() || existing_profile_len == 0 {
            None
        } else {
            Some(unsafe { slice::from_raw_parts(existing_profile_ptr, existing_profile_len) })
        };
        match lave_core::import_subscription(sub_bytes, existing) {
            Ok(import) => {
                let Ok(profile) = String::from_utf8(import.profile) else {
                    return write_error("转换结果不是 UTF-8 文本");
                };
                let json = serde_json::json!({ "profile": profile, "report": import.report });
                match serde_json::to_vec(&json) {
                    Ok(bytes) => write_owned_bytes(bytes, out_ptr, out_len),
                    Err(e) => write_error(&e.to_string()),
                }
            }
            Err(message) => write_error(&message),
        }
    })
}

fn parse_device_role(ptr: *const u8, len: usize) -> lave_core::DeviceRole {
    if ptr.is_null() || len == 0 {
        return lave_core::DeviceRole::Ios;
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    match std::str::from_utf8(bytes)
        .unwrap_or("ios")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "macos" | "mac" => lave_core::DeviceRole::MacOs,
        "openwrt" | "router" => lave_core::DeviceRole::OpenWrt,
        _ => lave_core::DeviceRole::Ios,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_plugin_parse_json(
    src_ptr: *const u8,
    src_len: usize,
    url_ptr: *const u8,
    url_len: usize,
    format_ptr: *const u8,
    format_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        if src_ptr.is_null() || src_len == 0 {
            return -1;
        }
        let Ok(src) = std::str::from_utf8(unsafe { slice::from_raw_parts(src_ptr, src_len) })
        else {
            return -1;
        };
        let source_url = if url_ptr.is_null() || url_len == 0 {
            None
        } else {
            std::str::from_utf8(unsafe { slice::from_raw_parts(url_ptr, url_len) }).ok()
        };
        let format_hint = if format_ptr.is_null() || format_len == 0 {
            None
        } else {
            std::str::from_utf8(unsafe { slice::from_raw_parts(format_ptr, format_len) })
                .ok()
                .and_then(lave_core::PluginFormat::from_str_loose)
        };
        match lave_core::parse_plugin(src, source_url, format_hint) {
            Ok(manifest) => {
                let Ok(json) = serde_json::to_vec(&manifest) else {
                    return -1;
                };
                write_owned_bytes(json, out_ptr, out_len)
            }
            // No buffer on failure: callers only free what a `0` return handed them.
            Err(_) => -1,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_plugin_bundle_compile_json(
    bundle_ptr: *const u8,
    bundle_len: usize,
    role_ptr: *const u8,
    role_len: usize,
    router_mitm_peer_active: bool,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        if bundle_ptr.is_null() || bundle_len == 0 {
            return -1;
        }
        let bytes = unsafe { slice::from_raw_parts(bundle_ptr, bundle_len) };
        let Ok(bundle) = serde_json::from_slice::<lave_core::PluginSyncBundle>(bytes) else {
            return -1;
        };
        let role = parse_device_role(role_ptr, role_len);
        let compiled =
            lave_core::compile_plugin_set(&bundle.plugins, role, router_mitm_peer_active);
        let summary = serde_json::json!({
            "activePluginIds": compiled.active_plugin_ids,
            "skippedDoubleMitmIds": compiled.skipped_double_mitm_ids,
            "ruleCount": compiled.rules.len(),
            "hostCount": compiled.hosts.len(),
            "rewriteCount": compiled.rewrites.len(),
            "scriptCount": compiled.scripts.len(),
            "mitmInclude": compiled.mitm_include,
            "mitmExclude": compiled.mitm_exclude,
            "wrlOverlay": compiled.render_wrl_overlay(),
            // Per active plugin: how many `[Rule]` lines became tunnel rules and which were dropped.
            "ruleModules": compiled
                .rule_modules
                .iter()
                .map(|m| serde_json::json!({
                    "pluginId": m.plugin_id,
                    "converted": m.converted,
                    "skipped": m.skipped,
                }))
                .collect::<Vec<_>>(),
            "hosts": compiled.hosts,
            "warnings": compiled.compile_warnings,
        });
        let Ok(json) = serde_json::to_vec(&summary) else {
            return -1;
        };
        write_owned_bytes(json, out_ptr, out_len)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_plugin_bundle_merge_json(
    local_ptr: *const u8,
    local_len: usize,
    remote_ptr: *const u8,
    remote_len: usize,
    strategy_ptr: *const u8,
    strategy_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        if local_ptr.is_null() || local_len == 0 || remote_ptr.is_null() || remote_len == 0 {
            return -1;
        }
        let Ok(local) = serde_json::from_slice::<lave_core::PluginSyncBundle>(unsafe {
            slice::from_raw_parts(local_ptr, local_len)
        }) else {
            return -1;
        };
        let Ok(remote) = serde_json::from_slice::<lave_core::PluginSyncBundle>(unsafe {
            slice::from_raw_parts(remote_ptr, remote_len)
        }) else {
            return -1;
        };
        let strategy = if strategy_ptr.is_null() || strategy_len == 0 {
            lave_core::PluginSyncStrategy::MergeLatest
        } else {
            match std::str::from_utf8(unsafe { slice::from_raw_parts(strategy_ptr, strategy_len) })
                .unwrap_or("merge-latest")
                .trim()
                .to_ascii_lowercase()
                .as_str()
            {
                "replace" => lave_core::PluginSyncStrategy::Replace,
                _ => lave_core::PluginSyncStrategy::MergeLatest,
            }
        };
        let now_ms = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis()),
        )
        .unwrap_or(u64::MAX);
        match lave_core::merge_sync_bundles(&local, &remote, strategy, now_ms) {
            Ok((bundle, diff)) => {
                let payload = serde_json::json!({ "bundle": bundle, "diff": diff });
                let Ok(json) = serde_json::to_vec(&payload) else {
                    return -1;
                };
                write_owned_bytes(json, out_ptr, out_len)
            }
            // No buffer on failure: callers only free what a `0` return handed them.
            Err(_) => -1,
        }
    })
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiPluginEvalInput {
    request: lave_runtime::HttpRequestEnvelope,
    #[serde(default)]
    response: Option<lave_runtime::HttpResponseEnvelope>,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_plugin_eval_http_json(
    bundle_ptr: *const u8,
    bundle_len: usize,
    role_ptr: *const u8,
    role_len: usize,
    router_mitm_peer_active: bool,
    eval_req_ptr: *const u8,
    eval_req_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        if bundle_ptr.is_null() || bundle_len == 0 || eval_req_ptr.is_null() || eval_req_len == 0 {
            return -1;
        }
        let Ok(bundle) = serde_json::from_slice::<lave_core::PluginSyncBundle>(unsafe {
            slice::from_raw_parts(bundle_ptr, bundle_len)
        }) else {
            return -1;
        };
        let Ok(input) = serde_json::from_slice::<FfiPluginEvalInput>(unsafe {
            slice::from_raw_parts(eval_req_ptr, eval_req_len)
        }) else {
            return -1;
        };
        let role = parse_device_role(role_ptr, role_len);
        let engine = lave_runtime::PluginEngine::new(role);
        engine.apply_bundle(&bundle, router_mitm_peer_active);
        let req_eval = engine.eval_http_request(input.request);
        let resp_eval = match (&req_eval.action, input.response) {
            (lave_runtime::PluginRequestAction::Continue { request }, Some(resp)) => {
                Some(engine.eval_http_response(request, resp))
            }
            _ => None,
        };
        let payload = serde_json::json!({
            "requestResult": req_eval,
            "responseResult": resp_eval,
            "stats": engine.stats(),
        });
        let Ok(json) = serde_json::to_vec(&payload) else {
            return -1;
        };
        write_owned_bytes(json, out_ptr, out_len)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn lave_mitm_generate_ca_json(
    cn_ptr: *const u8,
    cn_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(-1, || {
        let cn = if cn_ptr.is_null() || cn_len == 0 {
            "Lave Unified MITM CA"
        } else {
            std::str::from_utf8(unsafe { slice::from_raw_parts(cn_ptr, cn_len) })
                .unwrap_or("Lave Unified MITM CA")
        };
        let now_ms = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis()),
        )
        .unwrap_or(u64::MAX);
        match lave_runtime::MitmCaAuthority::generate(cn, now_ms) {
            Ok(ca) => {
                // Public parts only: the private key never crosses the FFI boundary.
                let payload = serde_json::json!({
                    "public": ca.bundle().public_info(),
                    "mobileconfig": ca.bundle().mobileconfig_profile(),
                });
                let Ok(json) = serde_json::to_vec(&payload) else {
                    return -1;
                };
                write_owned_bytes(json, out_ptr, out_len)
            }
            // No buffer on failure: callers only free what a `0` return handed them.
            Err(_) => -1,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn start_raises_a_low_soft_nofile_limit() {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut lim) },
            0
        );
        let original = lim;
        // Mimic the iOS extension default.
        lim.rlim_cur = 256.min(lim.rlim_max);
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const lim) },
            0
        );
        let raised = raise_nofile_limit();
        let mut now = lim;
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut now) };
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const original) };
        let want = WANTED_NOFILE.min(original.rlim_max);
        assert_eq!(raised, Some(want));
        assert_eq!(now.rlim_cur, want);
    }

    #[test]
    fn failed_plugin_parse_hands_out_no_buffer() {
        let src = b"   \n";
        let mut out: *mut u8 = ptr::null_mut();
        let mut len = 0usize;
        let rc = unsafe {
            lave_plugin_parse_json(
                src.as_ptr(),
                src.len(),
                ptr::null(),
                0,
                b"loon".as_ptr(),
                4,
                &raw mut out,
                &raw mut len,
            )
        };
        assert_eq!(rc, -1, "input unexpectedly parsed");
        assert!(out.is_null(), "error path leaked a {len}-byte buffer");
    }

    extern "C" fn count_sink(
        ctx: *mut c_void,
        _ptrs: *const *const u8,
        _lens: *const usize,
        count: usize,
    ) -> bool {
        let counter = unsafe { &*(ctx.cast::<AtomicUsize>()) };
        counter.fetch_add(count, Ordering::Relaxed);
        true
    }

    fn take_json(out_ptr: *mut u8, out_len: usize) -> serde_json::Value {
        assert!(!out_ptr.is_null());
        let value =
            serde_json::from_slice(unsafe { slice::from_raw_parts(out_ptr, out_len) }).unwrap();
        unsafe { lave_bytes_free(out_ptr, out_len) };
        value
    }

    #[test]
    fn c_abi_subscription_import_returns_profile_and_report_or_error() {
        let sub = b"trojan://fixture-only@us.example.com:443?sni=us.example.com#US\n\
                    vmess://e30=#Old\n";
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        let rc = unsafe {
            lave_subscription_import_json(
                sub.as_ptr(),
                sub.len(),
                ptr::null(),
                0,
                &raw mut out_ptr,
                &raw mut out_len,
            )
        };
        assert_eq!(rc, 0);
        let json = take_json(out_ptr, out_len);
        let profile = json["profile"].as_str().unwrap();
        let compiled = CompiledRoutingProfile::from_json_bytes(profile.as_bytes()).unwrap();
        assert_eq!(compiled.node_order, vec!["US"]);
        assert_eq!(json["report"]["omittedNodeCount"], 1);
        assert_eq!(json["report"]["omittedNodes"][0]["type"], "vmess");

        // The legacy entry point keeps working on the same input.
        let mut legacy_ptr: *mut u8 = ptr::null_mut();
        let mut legacy_len: usize = 0;
        let rc = unsafe {
            lave_subscription_convert_json(
                sub.as_ptr(),
                sub.len(),
                ptr::null(),
                0,
                &raw mut legacy_ptr,
                &raw mut legacy_len,
            )
        };
        assert_eq!(rc, 0);
        let legacy = unsafe { slice::from_raw_parts(legacy_ptr, legacy_len) }.to_vec();
        unsafe { lave_bytes_free(legacy_ptr, legacy_len) };
        assert_eq!(legacy, profile.as_bytes());

        let html = b"<html><head><title>Login</title></head><body></body></html>";
        let rc = unsafe {
            lave_subscription_import_json(
                html.as_ptr(),
                html.len(),
                ptr::null(),
                0,
                &raw mut out_ptr,
                &raw mut out_len,
            )
        };
        assert_eq!(rc, -1);
        let json = take_json(out_ptr, out_len);
        assert!(json["error"].as_str().unwrap().contains("网页"));
    }

    #[test]
    fn c_abi_tunnel_telemetry_streaming_probe_and_resources_roundtrip() {
        let profile_json =
            include_bytes!("../../../../Packages/LaveKernel/Tools/Fixtures/public-routing.json");
        unsafe {
            let mut out_ptr: *mut u8 = ptr::null_mut();
            let mut out_len: usize = 0;
            assert_eq!(
                lave_profile_validate_summary(
                    profile_json.as_ptr(),
                    profile_json.len(),
                    false,
                    &raw mut out_ptr,
                    &raw mut out_len,
                ),
                0
            );
            assert!(!out_ptr.is_null());
            let summary = std::str::from_utf8(slice::from_raw_parts(out_ptr, out_len)).unwrap();
            assert!(summary.contains("\"ruleCount\":9"));
            lave_bytes_free(out_ptr, out_len);

            let received = Box::new(AtomicUsize::new(0));
            let ctx_ptr = (&raw const *received).cast_mut().cast::<c_void>();
            let cfg = br#"{"mode":"rules","preferReliableGoogle":true,"mtu":1400}"#;
            let tun = lave_tunnel_create(
                profile_json.as_ptr(),
                profile_json.len(),
                cfg.as_ptr(),
                cfg.len(),
                true,
                ctx_ptr,
                Some(count_sink),
                ptr::null_mut(),
                None,
            );
            assert!(!tun.is_null());

            // Single combined telemetry call
            let mut t_ptr: *mut u8 = ptr::null_mut();
            let mut t_len: usize = 0;
            assert_eq!(
                lave_tunnel_telemetry_json(tun, &raw mut t_ptr, &raw mut t_len),
                0
            );
            let telemetry = std::str::from_utf8(slice::from_raw_parts(t_ptr, t_len)).unwrap();
            assert!(telemetry.contains("\"counters\":"));
            assert!(telemetry.contains("\"packets\":"));
            assert!(telemetry.contains("\"resources\":"));
            assert!(telemetry.contains("\"flows\":[]"));
            lave_bytes_free(t_ptr, t_len);

            // Non-blocking streaming probe start + poll
            let job_id = lave_tunnel_probe_start(tun, ptr::null(), 0, 1500, true);
            assert!(job_id > 0);
            let mut p_ptr: *mut u8 = ptr::null_mut();
            let mut p_len: usize = 0;
            assert_eq!(
                lave_tunnel_probe_poll_json(tun, job_id, &raw mut p_ptr, &raw mut p_len),
                0
            );
            let poll = std::str::from_utf8(slice::from_raw_parts(p_ptr, p_len)).unwrap();
            assert!(poll.contains("\"jobId\":"));
            lave_bytes_free(p_ptr, p_len);

            // External resource inspection
            let kind = b"ruleset";
            let rules_src = b"||appsflyersdk.com^\nDOMAIN-SUFFIX,doubleclick.net\n";
            let mut r_ptr: *mut u8 = ptr::null_mut();
            let mut r_len: usize = 0;
            assert_eq!(
                lave_resource_inspect_json(
                    kind.as_ptr(),
                    kind.len(),
                    rules_src.as_ptr(),
                    rules_src.len(),
                    &raw mut r_ptr,
                    &raw mut r_len,
                ),
                0
            );
            let insp = std::str::from_utf8(slice::from_raw_parts(r_ptr, r_len)).unwrap();
            assert!(insp.contains("\"valid\":true"));
            assert!(insp.contains("\"entryCount\":2"));
            lave_bytes_free(r_ptr, r_len);

            lave_tunnel_stop_and_free(tun);
            drop(received);
        }
    }

    #[test]
    fn c_abi_resource_marker_reuses_resident_bundle_or_asks_for_the_full_json() {
        let profile_json =
            include_bytes!("../../../../Packages/LaveKernel/Tools/Fixtures/public-routing.json");
        let bundle = r#"{"ruleSets":[{"id":"f","name":"FfiMarker","action":"direct","content":"DOMAIN-SUFFIX,ffi-marker.example\n"}]}"#;
        let cfg = |ext: &str| {
            serde_json::to_vec(
                &serde_json::json!({ "mode": "rules", "externalResourcesJson": ext }),
            )
            .unwrap()
        };
        let full = cfg(bundle);
        let marker = cfg(&lave_runtime::resident_resources_marker(bundle));
        let unknown = cfg(&lave_runtime::resident_resources_marker(
            r#"{"ruleSets":[]}"#,
        ));
        let received = Box::new(AtomicUsize::new(0));
        let ctx_ptr = (&raw const *received).cast_mut().cast::<c_void>();
        unsafe {
            let tun = lave_tunnel_create(
                profile_json.as_ptr(),
                profile_json.len(),
                full.as_ptr(),
                full.len(),
                true,
                ctx_ptr,
                Some(count_sink),
                ptr::null_mut(),
                None,
            );
            assert!(!tun.is_null());
            let update = |c: &[u8]| lave_tunnel_update_config(tun, c.as_ptr(), c.len());
            let swap = |c: &[u8]| {
                lave_tunnel_swap_profile(
                    tun,
                    profile_json.as_ptr(),
                    profile_json.len(),
                    c.as_ptr(),
                    c.len(),
                )
            };
            assert_eq!(update(&marker), 0);
            assert_eq!(swap(&marker), 0);
            assert_eq!(update(&unknown), RC_RESOURCES_NOT_RESIDENT);
            assert_eq!(swap(&unknown), RC_RESOURCES_NOT_RESIDENT);
            assert_eq!(update(&full), 0);
            assert_eq!(update(&marker), 0);
            lave_tunnel_stop_and_free(tun);
        }
        drop(received);
    }

    #[test]
    fn c_abi_wrl_import_compile_and_explain_roundtrip() {
        let foreign = b"DOMAIN-SUFFIX,google.com,Proxy\nAND,((DOMAIN-SUFFIX,youtube.com),(DST-PORT,443),(NETWORK,UDP)),REJECT\nMATCH,Proxy\n";
        let default_act = b"Proxy";
        unsafe {
            let mut imp_ptr: *mut u8 = ptr::null_mut();
            let mut imp_len: usize = 0;
            assert_eq!(
                lave_wrl_import_foreign(
                    foreign.as_ptr(),
                    foreign.len(),
                    default_act.as_ptr(),
                    default_act.len(),
                    &raw mut imp_ptr,
                    &raw mut imp_len,
                ),
                0
            );
            let imp_json: serde_json::Value =
                serde_json::from_slice(slice::from_raw_parts(imp_ptr, imp_len)).unwrap();
            lave_bytes_free(imp_ptr, imp_len);
            assert_eq!(imp_json["importedRules"], 3);
            let wrl_src = imp_json["wrl"].as_str().unwrap();

            let mut rep_ptr: *mut u8 = ptr::null_mut();
            let mut rep_len: usize = 0;
            assert_eq!(
                lave_wrl_compile_and_lint(
                    wrl_src.as_ptr(),
                    wrl_src.len(),
                    &raw mut rep_ptr,
                    &raw mut rep_len,
                ),
                0
            );
            let report_text = std::str::from_utf8(slice::from_raw_parts(rep_ptr, rep_len)).unwrap();
            assert!(report_text.contains("\"ruleCount\":3"));
            lave_bytes_free(rep_ptr, rep_len);

            let q_json = br#"{"host":"www.youtube.com","port":443,"network":"udp"}"#;
            let mut exp_ptr: *mut u8 = ptr::null_mut();
            let mut exp_len: usize = 0;
            assert_eq!(
                lave_wrl_explain(
                    wrl_src.as_ptr(),
                    wrl_src.len(),
                    q_json.as_ptr(),
                    q_json.len(),
                    &raw mut exp_ptr,
                    &raw mut exp_len,
                ),
                0
            );
            let explain_text =
                std::str::from_utf8(slice::from_raw_parts(exp_ptr, exp_len)).unwrap();
            assert!(explain_text.contains("\"reject\""));
            lave_bytes_free(exp_ptr, exp_len);
        }
    }

    #[test]
    fn ios_ffi_tide_defaults_memory_caps_and_overrides() {
        let profile_json =
            include_bytes!("../../../../Packages/LaveKernel/Tools/Fixtures/public-routing.json");
        unsafe {
            let received = Box::new(AtomicUsize::new(0));
            let ctx_ptr = (&raw const *received).cast_mut().cast::<c_void>();
            // Empty JSON object `{}` must activate all iOS-applicable Tide features by default.
            let default_cfg = b"{}";
            let tun = lave_tunnel_create(
                profile_json.as_ptr(),
                profile_json.len(),
                default_cfg.as_ptr(),
                default_cfg.len(),
                true,
                ctx_ptr,
                Some(count_sink),
                ptr::null_mut(),
                None,
            );
            assert!(!tun.is_null());

            // Verify WP2 thread-local buffer pools were tightened under low_memory = true.
            assert_eq!(lave_runtime::local_buf_pool_cap(), 4);
            assert_eq!(lave_runtime::tls_read_buf_pool_cap(), 2);

            // Inspect router directly to verify Tide switches and iOS memory/battery limits.
            {
                let handle = &*tun;
                let router = handle.engine.as_ref().unwrap().router();
                assert!(router.tide_zero_alloc());
                assert!(router.tide_warm_pool());
                assert!(router.tide_geoip_accel());
                assert!(router.tide_cn_real_ip());
                assert!(router.tide_quic_reject());
                assert_eq!(
                    router.waterfall_capacity(),
                    lave_runtime::DEFAULT_IOS_WATERFALL_CAPACITY
                );
                assert_eq!(router.waterfall_capacity(), 256);

                let ios_pool = lave_runtime::PoolPolicy::ios();
                assert_eq!(ios_pool.max_per_node, 4);
                assert_eq!(ios_pool.max_total, 6);
                assert_eq!(ios_pool.idle_floor, 0);
                assert_eq!(ios_pool.idle_flow_cutoff, Some(Duration::from_secs(60)));
            }

            // Telemetry JSON must expose camelCase Tide snapshots with iOS bounds.
            let mut t_ptr: *mut u8 = ptr::null_mut();
            let mut t_len: usize = 0;
            assert_eq!(
                lave_tunnel_telemetry_json(tun, &raw mut t_ptr, &raw mut t_len),
                0
            );
            let telemetry: serde_json::Value =
                serde_json::from_slice(slice::from_raw_parts(t_ptr, t_len)).unwrap();
            lave_bytes_free(t_ptr, t_len);
            assert_eq!(telemetry["warmPool"]["enabled"], true);
            assert_eq!(telemetry["warmPool"]["aimdCap"], 4);
            assert_eq!(telemetry["geoAccel"]["enabled"], true);
            assert_eq!(telemetry["geoAccel"]["cnRealIpEnabled"], true);
            assert_eq!(telemetry["geoAccel"]["cacheCapacity"], 1024);
            assert!(telemetry["dataPlane"]["ownedRelays"].is_u64());

            // Live config update can explicitly override Tide switches to false while keeping
            // iOS policies intact.
            let override_cfg = br#"{"mode":"rules","tideZeroAlloc":false,"tideWarmPool":false,"tideGeoipAccel":false,"tideCnRealIp":false,"tideQuicReject":false}"#;
            assert_eq!(
                lave_tunnel_update_config(tun, override_cfg.as_ptr(), override_cfg.len()),
                0
            );
            {
                let handle = &*tun;
                let router = handle.engine.as_ref().unwrap().router();
                assert!(!router.tide_zero_alloc());
                assert!(!router.tide_warm_pool());
                assert!(!router.tide_geoip_accel());
                assert!(!router.tide_cn_real_ip());
                assert!(!router.tide_quic_reject());
            }

            lave_tunnel_stop_and_free(tun);
            drop(received);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn c_abi_zhidu_metadata_needs_cn_geo_and_zero_downtime_profile_swap() {
        let base_json =
            include_str!("../../../../Packages/LaveKernel/Tools/Fixtures/public-routing.json");
        let mut doc: serde_json::Value = serde_json::from_str(base_json).unwrap();
        doc["geo"] = serde_json::json!({ "GEOIP:CN": [] });
        doc["rules"].as_array_mut().unwrap().insert(
            0,
            serde_json::json!({
                "target": "DIRECT",
                "atoms": [{ "kind": "GEOIP", "value": "CN", "noResolve": false }]
            }),
        );
        doc["zhidu"] = serde_json::json!({
            "schemaVersion": 1,
            "provider": "zhidu",
            "workbenchOrigin": "https://app.zhidu.app",
            "collectionName": "主力机场合集",
            "releaseId": "rel_20261130_01",
            "publishedAt": "2026-11-30T12:00:00Z",
            "refreshIntervalHours": 6,
            "omittedNodes": [{ "name": "旧协议节点", "type": "ss" }],
            "droppedRules": 2,
            "geoResources": {
                "cnCidrUrl": "https://app.zhidu.app/rules/github/loyal-cncidr.list"
            }
        });
        let zhidu_profile = serde_json::to_vec(&doc).unwrap();

        unsafe {
            let mut out_ptr: *mut u8 = ptr::null_mut();
            let mut out_len: usize = 0;
            assert_eq!(
                lave_profile_validate_summary(
                    zhidu_profile.as_ptr(),
                    zhidu_profile.len(),
                    false,
                    &raw mut out_ptr,
                    &raw mut out_len,
                ),
                0
            );
            let summary: serde_json::Value =
                serde_json::from_slice(slice::from_raw_parts(out_ptr, out_len)).unwrap();
            lave_bytes_free(out_ptr, out_len);
            assert_eq!(summary["needsCnGeo"], true);
            assert_eq!(summary["zhidu"]["provider"], "zhidu");
            assert_eq!(summary["zhidu"]["collectionName"], "主力机场合集");
            assert_eq!(summary["zhidu"]["releaseId"], "rel_20261130_01");
            assert_eq!(summary["zhidu"]["omittedNodes"][0]["type"], "ss");

            let received = Box::new(AtomicUsize::new(0));
            let ctx_ptr = (&raw const *received).cast_mut().cast::<c_void>();
            let cfg = br#"{"mode":"rules","mtu":1400}"#;
            let tun = lave_tunnel_create(
                base_json.as_ptr(),
                base_json.len(),
                cfg.as_ptr(),
                cfg.len(),
                true,
                ctx_ptr,
                Some(count_sink),
                ptr::null_mut(),
                None,
            );
            assert!(!tun.is_null());

            // Allocate a Fake-IP mapping on the initial router and verify it survives hot-swap.
            let fake_ip = {
                let handle = &*tun;
                let r1 = handle.engine.as_ref().unwrap().router();
                let ip = r1.allocate_fake_ip("openai.com");
                assert!(r1.profile.zhidu.is_none());
                ip
            };

            // Pass a stale group choice to prove swap sanitizes removed nodes/groups cleanly.
            let swap_cfg =
                r#"{"mode":"rules","choices":{"节点选择":"已下线节点"},"mtu":1400}"#.as_bytes();
            assert_eq!(
                lave_tunnel_swap_profile(
                    tun,
                    zhidu_profile.as_ptr(),
                    zhidu_profile.len(),
                    swap_cfg.as_ptr(),
                    swap_cfg.len(),
                ),
                0
            );

            {
                let handle = &*tun;
                let r2 = handle.engine.as_ref().unwrap().router();
                assert_eq!(
                    r2.fake_ip.lookup(std::net::IpAddr::V4(fake_ip)).as_deref(),
                    Some("openai.com")
                );
                assert_eq!(
                    r2.profile
                        .zhidu
                        .as_ref()
                        .and_then(|z| z.collection_name.as_deref()),
                    Some("主力机场合集")
                );
                assert!(r2.profile.needs_cn_geo);
            }

            lave_tunnel_stop_and_free(tun);
            drop(received);
        }
    }
}
