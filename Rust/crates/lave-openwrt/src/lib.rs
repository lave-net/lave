//! `lave-openwrt`: Production `OpenWrt` soft-router daemon built directly on Lave's
//! Rust 2024 core (`lave-core`, `lave-runtime`, `lave-packet-plane`).

pub mod ai;
pub mod ai_cli;
pub mod api;
pub mod cake;
pub mod config;
pub mod demo;
pub mod dns_server;
pub mod fetch;
pub mod linux_sys;
pub mod mixed_proxy;
pub mod nftables;
pub mod plugins;
pub mod subscription;
pub mod tproxy;
pub mod tun_bridge;
pub mod tune;
pub mod webui;
pub mod zhidu_account;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use arc_swap::ArcSwap;
use lave_core::profile::CompiledRoutingProfile;
use lave_runtime::{
    AnyTlsHomeGateServer, GeoAccelPolicy, HomeGateConfig, HomeGateStatsSnapshot, IpCidr,
    PoolPolicy, TunnelRouter, TunnelRouterOptions,
};

use crate::api::{ApiContext, ApiServer};
use crate::cake::{CakeController, CakeStatusSnapshot};
use crate::config::{
    DnsMode, Ipv6Mode, ProxyMode, RouterConfig, load_or_default_profile, load_persisted_choices,
};
use crate::demo::{DEMO_WRL_RULES, DemoSimulator, demo_profile_json};
use crate::dns_server::{DnsCountersSnapshot, RouterDnsServer};
use crate::mixed_proxy::{DataPlaneStats, MixedProxyServer};
use crate::tproxy::{TransparentTcpServer, TransparentUdpServer};
use crate::tun_bridge::TunBridge;

/// Live running `laved` daemon owning all listeners and the hot-swappable router.
/// Keeps `lave_runtime::local_guard`'s view of this router's interface addresses current so
/// LAN clients can never make a DIRECT dial land on the router itself (one task per process).
fn spawn_local_addr_refresher() {
    static STARTED: AtomicBool = AtomicBool::new(false);
    lave_runtime::local_guard::set_local_interface_addrs(linux_sys::local_interface_addrs());
    if STARTED.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return;
    }
    tokio::spawn(async {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(20));
        loop {
            tick.tick().await;
            let addrs = tokio::task::spawn_blocking(linux_sys::local_interface_addrs)
                .await
                .unwrap_or_default();
            lave_runtime::local_guard::set_local_interface_addrs(addrs);
        }
    });
}

pub struct LaveDaemon {
    pub ctx: Arc<ApiContext>,
    pub api_server: ApiServer,
    pub mixed_server: Option<MixedProxyServer>,
    pub dns_server: Option<RouterDnsServer>,
    pub tproxy_tcp: Option<TransparentTcpServer>,
    pub tproxy_udp: Option<TransparentUdpServer>,
    pub tun_bridge: Option<Arc<TunBridge>>,
    pub demo_task: Option<tokio::task::JoinHandle<()>>,
    /// Subscription auto-update scheduler.
    pub sub_task: Option<tokio::task::JoinHandle<()>>,
    /// WP6 adaptive CAKE egress/ingress controller.
    pub cake: Option<CakeController>,
    /// Optional built-in `AnyTLS` v2 Home Gate inbound server.
    pub home_gate: Option<AnyTlsHomeGateServer>,
}

impl std::fmt::Debug for LaveDaemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaveDaemon")
            .field("api", &self.api_server.local_addr())
            .finish_non_exhaustive()
    }
}

impl LaveDaemon {
    /// WAN hotplug, the control API and local management share one reset.
    pub async fn reset_network(&self) -> u64 {
        api::handle_network_reset_inner(&self.ctx).await
    }

    /// Starts all configured `OpenWrt` listeners (API/WebUI, Mixed SOCKS5+HTTP, DNS, TPROXY/Redirect/TUN).
    #[allow(clippy::too_many_lines)]
    pub async fn start(mut cfg: RouterConfig) -> Result<Self, String> {
        // Configure Linux SO_MARK / SO_BINDTODEVICE, TCP_INFO reader, and optional per-socket BBR/TFO
        // BEFORE spawning any outbound connections!
        lave_runtime::set_outbound_socket_mark(cfg.routing_mark);
        lave_runtime::set_outbound_bind_device(cfg.outbound_interface.clone());
        lave_runtime::set_tcp_info_reader(crate::linux_sys::read_tcp_info);
        lave_runtime::set_tunnel_tcp_bbr_tuner(crate::linux_sys::apply_tunnel_tcp_bbr);
        lave_runtime::set_tide_bbr_enabled(cfg.tide_bbr);
        spawn_local_addr_refresher();
        lave_runtime::set_tunnel_tcp_tfo_tuner(crate::linux_sys::apply_tunnel_tcp_tfo);
        lave_runtime::set_tide_tfo_enabled(cfg.tide_tfo);
        lave_runtime::set_tunnel_socket_tos_tuner(crate::linux_sys::apply_tunnel_socket_tos);
        // WP6 CAKE DSCP (`CS4`/`CS1`) coexists with `wanfuse_dscp_bridge`: pre-connect SYN carries
        // WanFuse's Schema v1 intent (`AF31 = 26`), and established sockets transition to `CS4`/`CS1`.
        lave_runtime::set_tide_cake_dscp_enabled(cfg.tide_cake || cfg.tide_cake_ingress);
        lave_runtime::set_wanfuse_tunnel_dscp(if cfg.wanfuse_dscp_bridge { 26 } else { 0 });

        let ipv6_enabled = cfg.ipv6_mode == Ipv6Mode::DualStack;
        let (profile, startup_warning) =
            load_or_default_profile(cfg.profile_path.as_deref(), ipv6_enabled);

        let mut merged_choices = load_persisted_choices(cfg.choices_path.as_deref());
        for (k, v) in &cfg.choices {
            merged_choices.insert(k.clone(), v.clone());
        }
        let valid_choices: HashMap<String, String> = merged_choices
            .into_iter()
            .filter(|(g, c)| {
                profile
                    .groups
                    .get(g)
                    .is_some_and(|def| def.proxies.iter().any(|p| p == c))
            })
            .collect();
        cfg.choices.clone_from(&valid_choices);

        let wrl_source = cfg
            .wrl_path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .unwrap_or_default();
        let ext_json = cfg
            .external_resources_path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .filter(|s| !s.trim().is_empty());
        let mut wrl_layer = cfg
            .state_dir()
            .and_then(|d| std::fs::read_to_string(d.join("subscription.wrl")).ok())
            .unwrap_or_default();
        // Built before the router: its active plugins' `[Rule]` modules are part of the startup WRL.
        let plugins = plugins::PluginHub::new(&cfg);
        let plugin_wrl = plugins.wrl_overlay();

        let mut router_opts = TunnelRouterOptions {
            mode: cfg.routing_mode.clone(),
            forced_node: cfg.forced_node.clone(),
            choices: valid_choices,
            prefer_reliable_google: cfg.block_quic_udp_443,
            tide_quic_reject: cfg.tide_quic_reject,
            tide_zero_alloc: cfg.tide_zero_alloc,
            tide_warm_pool: cfg.tide_warm_pool,
            tide_geoip_accel: cfg.tide_geoip_accel,
            tide_cn_real_ip: cfg.tide_cn_real_ip,
            tide_smart_route: cfg.tide_smart_route,
            pool_policy: PoolPolicy::openwrt(),
            geo_policy: GeoAccelPolicy::openwrt(),
            wrl_rules: subscription::compose_effective_wrl(&wrl_source, &plugin_wrl, &wrl_layer).0,
            external_resources_json: ext_json.clone(),
            has_probe_memory_headroom: None,
        };
        if router_opts.mode == "node"
            && !router_opts
                .forced_node
                .as_deref()
                .is_some_and(|n| profile.nodes.contains_key(n))
        {
            "rules".clone_into(&mut router_opts.mode);
            router_opts.forced_node = None;
        }

        let mut first = TunnelRouter::new(Arc::clone(&profile), router_opts.clone());
        if first.is_err() && !wrl_layer.is_empty() {
            // A stale subscription layer must never cost the user their own rules.
            eprintln!("laved: warning: rule-subscription layer skipped on startup");
            wrl_layer.clear();
            let mut without_layer = router_opts.clone();
            without_layer.wrl_rules =
                subscription::compose_effective_wrl(&wrl_source, &plugin_wrl, "").0;
            first = TunnelRouter::new(Arc::clone(&profile), without_layer);
        }
        if first.is_err() && !plugin_wrl.trim().is_empty() {
            // Nor may a plugin's rules.
            eprintln!("laved: warning: plugin rules skipped on startup");
            let mut user_only = router_opts.clone();
            user_only.wrl_rules = subscription::compose_wrl(&wrl_source, "").0;
            first = TunnelRouter::new(Arc::clone(&profile), user_only);
        }
        let router = match first {
            Ok(r) => Arc::new(
                r.with_waterfall_capacity(lave_runtime::DEFAULT_OPENWRT_WATERFALL_CAPACITY),
            ),
            Err(err) => {
                // Never refuse to boot the router because of a typo in custom WRL!
                let safe_opts = TunnelRouterOptions {
                    mode: "rules".to_owned(),
                    forced_node: None,
                    choices: router_opts.choices,
                    prefer_reliable_google: cfg.block_quic_udp_443,
                    tide_quic_reject: cfg.tide_quic_reject,
                    tide_zero_alloc: cfg.tide_zero_alloc,
                    tide_warm_pool: cfg.tide_warm_pool,
                    tide_geoip_accel: cfg.tide_geoip_accel,
                    tide_cn_real_ip: cfg.tide_cn_real_ip,
                    tide_smart_route: cfg.tide_smart_route,
                    pool_policy: PoolPolicy::openwrt(),
                    geo_policy: GeoAccelPolicy::openwrt(),
                    wrl_rules: None,
                    external_resources_json: None,
                    has_probe_memory_headroom: None,
                };
                let r = TunnelRouter::new(profile, safe_opts)
                    .map_err(|e| format!("failed to initialize router: {e}"))?
                    .with_waterfall_capacity(lave_runtime::DEFAULT_OPENWRT_WATERFALL_CAPACITY);
                eprintln!("laved: warning: custom WRL/resources skipped on startup: {err}");
                Arc::new(r)
            }
        };
        router.dns.set_ipv6_enabled(ipv6_enabled);
        router.set_plugin_hosts(&plugins.host_overrides());
        router.prewarm_active_egress();
        router.start_wp3_maintenance();
        router.start_wp4_prewarm();

        let router_holder = Arc::new(ArcSwap::new(Arc::clone(&router)));
        let stats = Arc::new(DataPlaneStats::new(cfg.low_memory));

        // 1. Built-in DNS server (UDP + TCP)
        let dns_server = if cfg.dns_mode != DnsMode::Disabled && !cfg.dns_listen.trim().is_empty() {
            let addr: SocketAddr = cfg
                .dns_listen
                .parse()
                .map_err(|e| format!("invalid dnsListen '{}': {e}", cfg.dns_listen))?;
            Some(
                RouterDnsServer::start(addr, Arc::clone(&router_holder), cfg.ipv6_mode)
                    .await
                    .map_err(|e| format!("failed to bind DNS server on {addr}: {e}"))?,
            )
        } else {
            None
        };

        // 2. Unified Mixed SOCKS5 + HTTP proxy listener
        let mixed_server = if cfg.mixed_listen.trim().is_empty() {
            None
        } else {
            let addr: SocketAddr = cfg
                .mixed_listen
                .parse()
                .map_err(|e| format!("invalid mixedListen '{}': {e}", cfg.mixed_listen))?;
            Some(
                MixedProxyServer::start(
                    addr,
                    Arc::clone(&router_holder),
                    Arc::clone(&stats),
                    cfg.max_connections,
                )
                .await
                .map_err(|e| format!("failed to bind mixed proxy on {addr}: {e}"))?,
            )
        };

        // 3. Transparent data plane (Linux OpenWrt only; gracefully skipped in Mixed mode)
        let mut tproxy_tcp = None;
        let mut tproxy_udp = None;
        let mut tun_bridge = None;

        match cfg.proxy_mode {
            ProxyMode::Tproxy => {
                tproxy_tcp = Some(
                    TransparentTcpServer::start_tproxy(
                        cfg.tproxy_port,
                        ipv6_enabled,
                        &router_holder,
                        &stats,
                        cfg.max_connections,
                    )
                    .map_err(|e| format!("failed to start TPROXY TCP listener: {e}"))?,
                );
                tproxy_udp = Some(
                    TransparentUdpServer::start(
                        cfg.tproxy_port,
                        ipv6_enabled,
                        cfg.routing_mark,
                        &router_holder,
                        &stats,
                        cfg.max_udp_sessions,
                    )
                    .map_err(|e| format!("failed to start TPROXY UDP listener: {e}"))?,
                );
            }
            ProxyMode::Redirect => {
                tproxy_tcp = Some(
                    TransparentTcpServer::start_redirect(
                        cfg.redir_port,
                        ipv6_enabled,
                        &router_holder,
                        &stats,
                        cfg.max_connections,
                    )
                    .await
                    .map_err(|e| format!("failed to start Redirect TCP listener: {e}"))?,
                );
            }
            ProxyMode::Tun => {
                let bridge = TunBridge::start(
                    &cfg.tun_name,
                    cfg.tun_mtu,
                    cfg.max_connections,
                    cfg.max_udp_sessions,
                    cfg.low_memory,
                    Arc::clone(&router_holder),
                    Arc::clone(&stats),
                )
                .map_err(|e| format!("failed to start TUN bridge '{}': {e}", cfg.tun_name))?;
                // P0-2: Self-bootstrap TUN interface & policy route table so any `procd` respawn
                // heals immediately instead of staying DOWN until manual restart.
                crate::linux_sys::bootstrap_tun_interface(&cfg);
                tun_bridge = Some(Arc::new(bridge));
            }
            ProxyMode::Mixed => {}
        }

        // 3b. Optional built-in AnyTLS v2 Home Gate inbound server
        let home_gate = if cfg.home_gate_enabled {
            let listen_addr: SocketAddr = cfg
                .home_gate_listen
                .parse()
                .map_err(|e| format!("invalid homeGateListen '{}': {e}", cfg.home_gate_listen))?;
            let cert_path = cfg
                .home_gate_cert_path
                .clone()
                .ok_or_else(|| "homeGateEnabled requires homeGateCertPath".to_owned())?;
            let key_path = cfg
                .home_gate_key_path
                .clone()
                .ok_or_else(|| "homeGateEnabled requires homeGateKeyPath".to_owned())?;
            let resolved_auth = cfg.resolve_home_gate_password()?;
            let mut allowed_cidrs = Vec::with_capacity(cfg.home_gate_allowed_cidrs.len());
            for raw in &cfg.home_gate_allowed_cidrs {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let cidr = IpCidr::parse(trimmed)
                    .map_err(|e| format!("invalid homeGateAllowedCidrs entry '{trimmed}': {e}"))?;
                allowed_cidrs.push(cidr);
            }
            let mut hg_cfg =
                HomeGateConfig::from_pem_files(listen_addr, cert_path, key_path, resolved_auth);
            if !allowed_cidrs.is_empty() {
                hg_cfg.allowed_cidrs = allowed_cidrs;
            }
            hg_cfg.allow_all_targets = cfg.home_gate_allow_all_targets;
            hg_cfg.allow_udp = cfg.home_gate_allow_udp;
            Some(
                AnyTlsHomeGateServer::start(hg_cfg)
                    .await
                    .map_err(|e| format!("failed to start Home Gate on {listen_addr}: {e}"))?,
            )
        } else {
            None
        };
        let home_gate_status_fn: Arc<dyn Fn() -> HomeGateStatsSnapshot + Send + Sync> =
            if let Some(ref hg) = home_gate {
                let handle = hg.stats_handle();
                Arc::new(move || handle.snapshot())
            } else {
                Arc::new(HomeGateStatsSnapshot::default)
            };

        // 4. Control REST API + Embedded Switchyard WebUI
        let dns_counters_fn: Arc<dyn Fn() -> DnsCountersSnapshot + Send + Sync> =
            if let Some(ref ds) = dns_server {
                let handle = ds.counters_handle();
                Arc::new(move || handle.snapshot())
            } else {
                Arc::new(DnsCountersSnapshot::default)
            };

        let on_network_reset: Option<Arc<dyn Fn() + Send + Sync>> = tun_bridge.as_ref().map(|tb| {
            let tb_ref = Arc::clone(tb);
            Arc::new(move || tb_ref.notify_shared_router_reset()) as Arc<dyn Fn() + Send + Sync>
        });
        let on_tun_counts: Option<
            Arc<dyn Fn() -> lave_packet_plane::PacketResourceCounts + Send + Sync>,
        > = tun_bridge.as_ref().map(|tb| {
            let tb_ref = Arc::clone(tb);
            Arc::new(move || tb_ref.resource_counts())
                as Arc<dyn Fn() -> lave_packet_plane::PacketResourceCounts + Send + Sync>
        });
        let on_ipv6_mode_change: Option<Arc<dyn Fn(Ipv6Mode) + Send + Sync>> =
            dns_server.as_ref().map(|ds| {
                let handle = ds.ipv6_mode_handle();
                let rh = Arc::clone(&router_holder);
                Arc::new(move |mode: Ipv6Mode| {
                    let raw = match mode {
                        Ipv6Mode::FilterAaaa => 0,
                        Ipv6Mode::DualStack => 1,
                        Ipv6Mode::Off => 2,
                    };
                    handle.store(raw, std::sync::atomic::Ordering::Relaxed);
                    rh.load().dns.set_ipv6_enabled(mode == Ipv6Mode::DualStack);
                }) as Arc<dyn Fn(Ipv6Mode) + Send + Sync>
            });

        let api_addr: SocketAddr = cfg
            .api_listen
            .parse()
            .map_err(|e| format!("invalid apiListen '{}': {e}", cfg.api_listen))?;

        let initial_summary = router.profile.summary();
        let subs = subscription::SubscriptionHub::new(&cfg);
        let zhidu = zhidu_account::ZhiduAccountHub::new(&cfg);
        let intercept = Arc::new(AtomicBool::new(cfg.intercept));
        let cake = CakeController::start(&cfg, Arc::clone(&router_holder), Arc::clone(&intercept));
        let cake_snap_fn: Arc<dyn Fn() -> CakeStatusSnapshot + Send + Sync> =
            Arc::new(cake.snapshot_handle());
        let ctx = Arc::new(ApiContext {
            config: Mutex::new(cfg),
            router: router_holder,
            cached_summary: ArcSwap::from_pointee(initial_summary),
            stats,
            dns_counters: dns_counters_fn,
            cake_status: cake_snap_fn,
            home_gate_status: home_gate_status_fn,
            startup_warning: Mutex::new(startup_warning),
            wrl_source: Mutex::new(wrl_source),
            external_resources_json: Mutex::new(ext_json),
            started_at: Instant::now(),
            on_network_reset,
            on_tun_counts,
            on_ipv6_mode_change,
            demo: None,
            wrl_layer: Mutex::new(wrl_layer),
            intercept,
            subs,
            zhidu,
            plugins,
            apply_lock: tokio::sync::Mutex::new(()),
            ai: Arc::new(crate::ai::AiRuntime::with_dns(dns_server.as_ref())),
            allow_private_fetch: AtomicBool::new(false),
        });

        let api_server = ApiServer::start(api_addr, Arc::clone(&ctx))
            .await
            .map_err(|e| format!("failed to bind API/WebUI on {api_addr}: {e}"))?;
        let sub_task = Some(api::spawn_subscription_scheduler(Arc::clone(&ctx)));

        Ok(Self {
            ctx,
            api_server,
            mixed_server,
            dns_server,
            tproxy_tcp,
            tproxy_udp,
            tun_bridge,
            demo_task: None,
            sub_task,
            cake: Some(cake),
            home_gate,
        })
    }

    /// Starts an interactive local Demo backed by the REAL Rust 2024 `TunnelRouter`, `WRL v1`,
    /// Fake-IP DNS server, Mixed SOCKS5+HTTP proxy, live `nftables` generator, and simulated LAN traffic.
    #[allow(clippy::too_many_lines)]
    pub async fn start_demo(
        api_listen: &str,
        mixed_listen: &str,
        dns_listen: &str,
    ) -> Result<Self, String> {
        lave_runtime::set_tcp_info_reader(crate::linux_sys::read_tcp_info);
        let profile = Arc::new(
            CompiledRoutingProfile::from_json_bytes(&demo_profile_json())
                .map_err(|e| format!("demo profile error: {e}"))?,
        );
        let cfg = RouterConfig {
            proxy_mode: ProxyMode::Tproxy,
            topology: crate::config::RouterTopology::MainRouter,
            routing_mode: "rules".to_owned(),
            mixed_listen: mixed_listen.to_owned(),
            dns_listen: dns_listen.to_owned(),
            api_listen: api_listen.to_owned(),
            ipv6_mode: Ipv6Mode::FilterAaaa,
            dns_mode: DnsMode::Dnsmasq,
            bypass_cn_ip: true,
            ..RouterConfig::default()
        };
        let opts = TunnelRouterOptions {
            mode: "rules".to_owned(),
            forced_node: None,
            choices: HashMap::new(),
            prefer_reliable_google: true,
            tide_quic_reject: cfg.tide_quic_reject,
            tide_zero_alloc: cfg.tide_zero_alloc,
            tide_warm_pool: cfg.tide_warm_pool,
            tide_geoip_accel: cfg.tide_geoip_accel,
            tide_cn_real_ip: cfg.tide_cn_real_ip,
            tide_smart_route: cfg.tide_smart_route,
            pool_policy: PoolPolicy::openwrt(),
            geo_policy: GeoAccelPolicy::openwrt(),
            wrl_rules: Some(DEMO_WRL_RULES.to_owned()),
            external_resources_json: None,
            has_probe_memory_headroom: None,
        };
        let router = Arc::new(
            TunnelRouter::new(profile, opts)
                .map_err(|e| format!("failed to initialize demo router: {e}"))?
                .with_waterfall_capacity(lave_runtime::DEFAULT_OPENWRT_WATERFALL_CAPACITY),
        );
        let router_holder = Arc::new(ArcSwap::new(Arc::clone(&router)));
        let stats = Arc::new(DataPlaneStats::new(cfg.low_memory));

        let dns_addr: SocketAddr = dns_listen
            .parse()
            .map_err(|e| format!("invalid demo dns_listen: {e}"))?;
        let dns_server =
            RouterDnsServer::start(dns_addr, Arc::clone(&router_holder), cfg.ipv6_mode)
                .await
                .map_err(|e| format!("failed to bind demo DNS on {dns_addr}: {e}"))?;
        let dns_handle = dns_server.counters_handle();
        let dns_counters_fn: Arc<dyn Fn() -> DnsCountersSnapshot + Send + Sync> =
            Arc::new(move || dns_handle.snapshot());

        let mixed_addr: SocketAddr = mixed_listen
            .parse()
            .map_err(|e| format!("invalid demo mixed_listen: {e}"))?;
        let mixed_server = MixedProxyServer::start(
            mixed_addr,
            Arc::clone(&router_holder),
            Arc::clone(&stats),
            256,
        )
        .await
        .map_err(|e| format!("failed to bind demo mixed proxy on {mixed_addr}: {e}"))?;

        let sim = Arc::new(DemoSimulator::new());
        let demo_task = sim.spawn_driver(Arc::clone(&router_holder), Arc::clone(&stats));

        let api_addr: SocketAddr = api_listen
            .parse()
            .map_err(|e| format!("invalid demo api_listen: {e}"))?;
        let initial_summary = router.profile.summary();
        let ipv6_handle = dns_server.ipv6_mode_handle();
        let on_ipv6_mode_change: Option<Arc<dyn Fn(Ipv6Mode) + Send + Sync>> =
            Some(Arc::new(move |mode: Ipv6Mode| {
                let raw = match mode {
                    Ipv6Mode::FilterAaaa => 0,
                    Ipv6Mode::DualStack => 1,
                    Ipv6Mode::Off => 2,
                };
                ipv6_handle.store(raw, std::sync::atomic::Ordering::Relaxed);
            }));

        let subs = subscription::SubscriptionHub::new(&cfg);
        let zhidu = zhidu_account::ZhiduAccountHub::new(&cfg);
        let plugins = plugins::PluginHub::new(&cfg);
        let ctx = Arc::new(ApiContext {
            config: Mutex::new(cfg),
            router: router_holder,
            cached_summary: ArcSwap::from_pointee(initial_summary),
            stats,
            dns_counters: dns_counters_fn,
            cake_status: Arc::new(CakeStatusSnapshot::default),
            home_gate_status: Arc::new(HomeGateStatsSnapshot::default),
            startup_warning: Mutex::new(None),
            wrl_source: Mutex::new(DEMO_WRL_RULES.to_owned()),
            external_resources_json: Mutex::new(None),
            started_at: Instant::now(),
            on_network_reset: None,
            on_tun_counts: None,
            on_ipv6_mode_change,
            demo: Some(sim),
            wrl_layer: Mutex::new(String::new()),
            intercept: Arc::new(AtomicBool::new(true)),
            subs,
            zhidu,
            plugins,
            apply_lock: tokio::sync::Mutex::new(()),
            ai: Arc::new(crate::ai::AiRuntime::with_dns(Some(&dns_server))),
            allow_private_fetch: AtomicBool::new(false),
        });
        let api_server = ApiServer::start(api_addr, Arc::clone(&ctx))
            .await
            .map_err(|e| format!("failed to bind demo WebUI on {api_addr}: {e}"))?;
        let sub_task = Some(api::spawn_subscription_scheduler(Arc::clone(&ctx)));

        Ok(Self {
            ctx,
            api_server,
            mixed_server: Some(mixed_server),
            dns_server: Some(dns_server),
            tproxy_tcp: None,
            tproxy_udp: None,
            tun_bridge: None,
            demo_task: Some(demo_task),
            sub_task,
            cake: None,
            home_gate: None,
        })
    }

    #[must_use]
    pub fn router(&self) -> Arc<TunnelRouter> {
        self.ctx.router.load_full()
    }

    pub async fn stop(mut self) {
        if let Some(hg) = self.home_gate.take() {
            hg.stop().await;
        }
        if let Some(c) = self.cake.take() {
            c.stop().await;
        }
        if let Some(h) = self.sub_task.take() {
            h.abort();
        }
        if let Some(h) = self.demo_task.take() {
            h.abort();
            let _ = h.await;
        }
        self.api_server.stop().await;
        if let Some(s) = self.mixed_server {
            s.stop().await;
        }
        if let Some(s) = self.dns_server {
            s.stop().await;
        }
        if let Some(s) = self.tproxy_tcp {
            s.stop().await;
        }
        if let Some(s) = self.tproxy_udp {
            s.stop().await;
        }
        if let Some(t) = self.tun_bridge
            && let Ok(bridge) = Arc::try_unwrap(t)
        {
            bridge.stop().await;
        }
        self.ctx.router.load().stop();
    }
}
