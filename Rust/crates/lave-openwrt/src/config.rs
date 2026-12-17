//! Typed runtime configuration for `laved` on `OpenWrt` (generated from UCI `/etc/config/lave`
//! or loaded directly from JSON). Includes safe defaults so the router daemon boots cleanly even
//! before a user imports their first subscription.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lave_core::profile::CompiledRoutingProfile;
use serde::{Deserialize, Serialize};

/// Transparent proxy interception mode on `OpenWrt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    /// Linux `nftables` L4 TPROXY for TCP + UDP (recommended: zero copy, highest throughput).
    #[default]
    Tproxy,
    /// Linux `/dev/net/tun` L3 virtual interface powered by `lave-packet-plane` (`smoltcp`).
    Tun,
    /// Linux `nftables` TCP Redirect (`SO_ORIGINAL_DST`) + optional TPROXY UDP fallback.
    Redirect,
    /// Explicit SOCKS5 + HTTP proxy only (no transparent `nftables` interception).
    Mixed,
}

impl ProxyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tproxy => "tproxy",
            Self::Tun => "tun",
            Self::Redirect => "redirect",
            Self::Mixed => "mixed",
        }
    }
}

/// Router deployment topology preset solving main-router vs side-router (旁路由) pitfalls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouterTopology {
    /// Main gateway running NAT/DHCP directly between LAN and WAN.
    #[default]
    MainRouter,
    /// Bypass / side gateway (旁路由) on the LAN segment: enables LAN masquerade so reply packets
    /// stay symmetric and never trigger asymmetric-routing drops.
    SideRouter,
}

impl RouterTopology {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MainRouter => "main_router",
            Self::SideRouter => "side_router",
        }
    }
}

/// IPv6 handling strategy preventing Android/ISP IPv6 DNS & traffic leaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6Mode {
    /// Drop/ignore IPv6 proxy rules and return empty AAAA responses.
    Off,
    /// Return empty AAAA for Fake-IP / proxied domains while keeping IPv4 transparent proxy.
    #[default]
    FilterAaaa,
    /// Full IPv4 + IPv6 dual-stack transparent proxy and DNS resolution.
    DualStack,
}

impl Ipv6Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::FilterAaaa => "filter_aaaa",
            Self::DualStack => "dual_stack",
        }
    }
}

/// DNS integration mode with `OpenWrt` `dnsmasq` / `nftables` / `MosDNS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    /// Configure `dnsmasq` upstream (`noresolv` + `server=127.0.0.1#<dns_port>`) with automatic rollback.
    #[default]
    Dnsmasq,
    /// Intercept LAN UDP/TCP port 53 directly in `table inet lave` without touching `dnsmasq`.
    NftHijack,
    /// Coexist with `MosDNS`: bind `dns_port` only, do NOT touch `dnsmasq` or hijack port 53!
    MosdnsCoop,
    /// Disable the built-in DNS server.
    Disabled,
}

impl DnsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dnsmasq => "dnsmasq",
            Self::NftHijack => "nft_hijack",
            Self::MosdnsCoop => "mosdns_coop",
            Self::Disabled => "disabled",
        }
    }
}

/// Per-device LAN access control mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclMode {
    /// Proxy all LAN devices (excluding `acl_bypass_*` lists).
    #[default]
    All,
    /// Proxy ONLY devices listed in `acl_ips` / `acl_macs`.
    Allowlist,
    /// Proxy all devices EXCEPT those listed in `acl_ips` / `acl_macs` (e.g. NAS / BT / console).
    Blocklist,
}

impl AclMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Allowlist => "allowlist",
            Self::Blocklist => "blocklist",
        }
    }
}

/// Complete `laved` runtime configuration.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RouterConfig {
    pub proxy_mode: ProxyMode,
    pub topology: RouterTopology,
    /// Routing mode: `"rules"`, `"proxy"`, `"direct"`, or `"node"`.
    pub routing_mode: String,
    pub forced_node: Option<String>,
    /// Listen address for unified SOCKS5 + HTTP proxy (`"0.0.0.0:7890"` or `"127.0.0.1:7890"`).
    pub mixed_listen: String,
    /// TPROXY TCP/UDP port (default `7895`).
    pub tproxy_port: u16,
    /// Redirect TCP port (default `7896`).
    pub redir_port: u16,
    /// Built-in DNS server listen address (`"127.0.0.1:7853"` or `"0.0.0.0:7853"`).
    pub dns_listen: String,
    /// Control REST API + embedded Switchyard `WebUI` listen address (`"127.0.0.1:9090"`).
    pub api_listen: String,
    /// Optional Bearer token for mutating/reading the HTTP Control API.
    pub api_secret: String,
    /// Drop packets to Lave's own service ports (mixed, DNS, API, TPROXY, redirect) unless they
    /// enter via loopback or a `lan_interfaces` device. New installs ship UCI
    /// `lan_only_ports '1'`; an absent option (configs from earlier releases) means off.
    pub lan_only_ports: bool,
    /// TUN device name & MTU when `proxy_mode == ProxyMode::Tun`.
    pub tun_name: String,
    pub tun_mtu: usize,
    pub tun_ipv4: String,
    pub tun_ipv6: String,
    /// Linux `SO_MARK` applied to all `laved` outbound sockets (`0x162` = 354) to prevent loops.
    pub routing_mark: u32,
    /// Linux `fwmark` applied by `nftables` to intercepted packets (`0x161` = 353).
    pub tproxy_mark: u32,
    /// Linux policy routing table ID (`161`).
    pub route_table: u32,
    /// Optional WAN interface for `SO_BINDTODEVICE`.
    pub outbound_interface: Option<String>,
    /// LAN bridge / interface names (default `["br-lan"]`).
    pub lan_interfaces: Vec<String>,
    /// Proxy traffic originating from the router itself (`output` hook).
    pub proxy_router_self: bool,
    pub ipv6_mode: Ipv6Mode,
    pub dns_mode: DnsMode,
    /// Block outbound DNS-over-TLS (`tcp/853`) so Android Private DNS cannot leak around router DNS.
    pub block_dot_853: bool,
    /// Refuse QUIC Initial (`udp/443`) on proxied domains for <1ms H2 fallback (fixes YouTube/4K).
    pub block_quic_udp_443: bool,
    /// WP5 static Fake-IP `/17` partition + kernel `icmpx port-unreachable` for `<1ms` QUIC refusal.
    pub tide_quic_reject: bool,
    /// WP2 single-task owned zero-allocation `AnyTLS` data plane (32761+7 aligned records, `writev`).
    pub tide_zero_alloc: bool,
    /// WP2 per-socket `TCP_CONGESTION=bbr` on Lave tunnel sockets (silent fallback if unavailable).
    pub tide_bbr: bool,
    /// WP3 connection preparation: background-monitored warm pool, draining reuse, adaptive W,
    /// 150-250 ms stale hedge, multi-IP winner memory, AIMD cap, and Fake-IP zero-sniff wait.
    pub tide_warm_pool: bool,
    /// WP3 experimental per-socket `TCP_FASTOPEN_CONNECT` on Lave tunnel sockets (default off).
    pub tide_tfo: bool,
    /// WP4 bounded connect-time GEOIP wait + encrypted domestic `DoT` background classification.
    pub tide_geoip_accel: bool,
    /// WP4 guarded real CN IPv4 DNS reply (`TTL <= 60s`, kernel `@cn_ipv4` bypass + Direct-Promotion).
    pub tide_cn_real_ip: bool,
    /// WP6 Phase A: adaptive WAN egress CAKE (`diffserv4 nat ack-filter`) + DSCP classification.
    pub tide_cake: bool,
    /// WP6 Phase B: WAN ingress CAKE via `ifb4lave` + `act_ctinfo` DSCP restoration from `ct mark`.
    pub tide_cake_ingress: bool,
    /// WP6 optional manual uplink capacity in Mbps (`None` or `<= 0` = auto from 7-day 5s sustained max;
    /// when unknown, shaping stays inactive and NEVER guesses).
    pub tide_cake_up_mbps: Option<f64>,
    /// WP6 optional manual downlink capacity in Mbps (`None` or `<= 0` = auto from 7-day 5s sustained max;
    /// when unknown, ingress shaping stays inactive and NEVER guesses).
    pub tide_cake_down_mbps: Option<f64>,
    /// WP7 silent smart routing & cross-device bulk offload on `url-test` groups (`< 256 KiB` RAM).
    pub tide_smart_route: bool,
    /// Cross-host `WanFuse` Schema v1 DSCP intent bridge (side-router mode): stamps `DSCP 26 (AF31)`
    /// (`wan(primary)`) onto proxy tunnel sockets BEFORE `connect(2)` so the main router locks its
    /// `ct mark`, while established flows coexist cleanly with WP6 `CS4/CS1` CAKE DSCP tins.
    pub wanfuse_dscp_bridge: bool,
    /// Built-in `AnyTLS` v2 Home Gate inbound server (default disabled).
    /// Lets mobile/desktop Lave clients connect home inside the same single VPN tunnel.
    pub home_gate_enabled: bool,
    /// Listen address for the built-in `AnyTLS` v2 Home Gate (default `0.0.0.0:18443`).
    pub home_gate_listen: String,
    /// PEM certificate chain path for Home Gate TLS 1.3 listener.
    pub home_gate_cert_path: Option<PathBuf>,
    /// PEM private key path for Home Gate TLS 1.3 listener.
    pub home_gate_key_path: Option<PathBuf>,
    /// Pre-shared Home Gate password (never exposed by APIs; prefer `home_gate_password_file`).
    pub home_gate_password: String,
    /// Optional mode-0600 file containing the Home Gate password (overrides `home_gate_password`).
    pub home_gate_password_file: Option<PathBuf>,
    /// Destination CIDR allowlist enforced by Home Gate ACL (default `["192.168.1.0/24"]`).
    pub home_gate_allowed_cidrs: Vec<String>,
    /// Allow non-whitelisted public destinations through Home Gate (default `false` — never open proxy).
    pub home_gate_allow_all_targets: bool,
    /// Allow `UoT` v2 UDP-over-TCP forwarding under Home Gate ACL (default `true`).
    pub home_gate_allow_udp: bool,
    /// Fake-IP IPv4 CIDR (must match `lave_core::packet::FakeIpPool` range `198.19.0.0/16`).
    pub fake_ip_cidr: String,
    /// Kernel-level `nftables` bypass toggles (keeps gigabit domestic/NAS/Docker traffic out of userspace!).
    pub bypass_private_lan: bool,
    pub bypass_docker_tailscale: bool,
    pub bypass_cn_ip: bool,
    /// Restrict transparent proxy to common web/app ports (prevents BT/PT high-port flood).
    pub common_ports_only: bool,
    pub common_ports: Vec<u16>,
    /// Per-device LAN access control (IPv4/IPv6 CIDR and MAC address).
    pub acl_mode: AclMode,
    pub acl_ips: Vec<String>,
    pub acl_macs: Vec<String>,
    /// Resource limits tuned for soft routers (set `low_memory = true` for <=256 MiB RAM routers).
    pub low_memory: bool,
    pub max_connections: usize,
    pub max_udp_sessions: usize,
    /// Persistent data paths.
    pub profile_path: Option<PathBuf>,
    pub wrl_path: Option<PathBuf>,
    pub external_resources_path: Option<PathBuf>,
    pub cn_ipv4_path: Option<PathBuf>,
    pub cn_ipv6_path: Option<PathBuf>,
    pub choices_path: Option<PathBuf>,
    pub choices: HashMap<String, String>,
    /// Master switch: `false` releases LAN takeover (firewall + DNS) while the daemon keeps running.
    pub intercept: bool,
    /// Node (airport) subscription link refreshed by the built-in scheduler.
    pub subscription_url: String,
    /// User-Agent sent when fetching subscription links (`lave.main.subscription_ua`).
    pub subscription_ua: String,
    pub auto_update: bool,
    pub update_interval_hours: u32,
    /// Rule subscription link (Clash/Mihomo, Surge, Loon, sing-box…) layered after custom WRL.
    pub rules_url: String,
    pub rules_auto_update: bool,
    pub rules_update_interval_hours: u32,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            proxy_mode: ProxyMode::Tproxy,
            topology: RouterTopology::MainRouter,
            routing_mode: "rules".to_owned(),
            forced_node: None,
            mixed_listen: "0.0.0.0:7890".to_owned(),
            tproxy_port: 7895,
            redir_port: 7896,
            dns_listen: "0.0.0.0:7853".to_owned(),
            api_listen: "127.0.0.1:9090".to_owned(),
            api_secret: String::new(),
            lan_only_ports: false,
            tun_name: "lave0".to_owned(),
            tun_mtu: 1400,
            tun_ipv4: "198.18.0.1/16".to_owned(),
            tun_ipv6: "fd77:776c::1/64".to_owned(),
            routing_mark: 0x162,
            tproxy_mark: 0x161,
            route_table: 161,
            outbound_interface: None,
            lan_interfaces: vec!["br-lan".to_owned()],
            proxy_router_self: true,
            ipv6_mode: Ipv6Mode::FilterAaaa,
            dns_mode: DnsMode::Dnsmasq,
            block_dot_853: true,
            block_quic_udp_443: true,
            tide_quic_reject: true,
            tide_zero_alloc: true,
            tide_bbr: false,
            tide_warm_pool: true,
            tide_tfo: false,
            tide_geoip_accel: true,
            tide_cn_real_ip: true,
            tide_cake: false,
            tide_cake_ingress: false,
            tide_cake_up_mbps: None,
            tide_cake_down_mbps: None,
            tide_smart_route: false,
            wanfuse_dscp_bridge: false,
            home_gate_enabled: false,
            home_gate_listen: "0.0.0.0:18443".to_owned(),
            home_gate_cert_path: None,
            home_gate_key_path: None,
            home_gate_password: String::new(),
            home_gate_password_file: None,
            home_gate_allowed_cidrs: vec!["192.168.1.0/24".to_owned()],
            home_gate_allow_all_targets: false,
            home_gate_allow_udp: true,
            fake_ip_cidr: "198.19.0.0/16".to_owned(),
            bypass_private_lan: true,
            bypass_docker_tailscale: true,
            bypass_cn_ip: true,
            common_ports_only: false,
            common_ports: vec![
                21, 22, 53, 80, 123, 143, 194, 443, 465, 587, 853, 993, 995, 5222, 5228, 8080, 8443,
            ],
            acl_mode: AclMode::All,
            acl_ips: Vec::new(),
            acl_macs: Vec::new(),
            low_memory: false,
            max_connections: 2048,
            max_udp_sessions: 1024,
            profile_path: None,
            wrl_path: None,
            external_resources_path: None,
            cn_ipv4_path: None,
            cn_ipv6_path: None,
            choices_path: None,
            choices: HashMap::new(),
            intercept: true,
            subscription_url: String::new(),
            subscription_ua: crate::fetch::SUBSCRIPTION_UA.to_owned(),
            auto_update: true,
            update_interval_hours: 24,
            rules_url: String::new(),
            rules_auto_update: true,
            rules_update_interval_hours: 24,
        }
    }
}

impl RouterConfig {
    /// Validate the mark layout shared by `check-config` and the live doctor.
    /// A dedicated SOCKS/HTTP listener can opt out of outbound marking. A
    /// paused transparent proxy can resume without restarting. It still
    /// needs a distinct mark, as do CAKE rules that classify marked traffic.
    #[must_use]
    pub fn routing_mark_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let explicit_only = self.proxy_mode == ProxyMode::Mixed
            && self.dns_mode == DnsMode::Disabled
            && !self.intercept
            && !self.proxy_router_self
            && !self.tide_cake
            && !self.tide_cake_ingress;
        for (name, mark, optional) in [
            ("routing_mark", self.routing_mark, explicit_only),
            ("tproxy_mark", self.tproxy_mark, false),
        ] {
            if (mark == 0 && !optional) || mark > u32::from(u16::MAX) {
                errors.push(format!(
                    "{name} ({mark:#x}) must be non-zero and fit within the lower 16 bits (0x0001..=0xffff)"
                ));
            }
        }
        if self.routing_mark == self.tproxy_mark {
            errors.push(format!(
                "routing_mark and tproxy_mark must be distinct (both are {:#x})",
                self.routing_mark
            ));
        }
        if self.route_table == 0 {
            errors.push("route_table must be > 0".to_owned());
        }
        errors
    }

    /// Directory holding persistent Lave state (`/etc/lave` on `OpenWrt`), derived from the
    /// configured rule/profile paths; `None` for in-memory (demo) setups.
    pub fn state_dir(&self) -> Option<PathBuf> {
        self.wrl_path
            .as_deref()
            .or(self.profile_path.as_deref())
            .and_then(Path::parent)
            .map(Path::to_path_buf)
    }

    /// Loads a JSON configuration file, applying defaults for omitted fields.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(path)
            .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid JSON config {}: {e}", path.display()))
    }

    /// Extracts the UDP/TCP port from `dns_listen` (defaults to `7853`).
    pub fn dns_port(&self) -> u16 {
        self.dns_listen
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse().ok())
            .unwrap_or(7853)
    }

    /// Resolves the effective Home Gate password (`home_gate_password_file` takes precedence over
    /// inline `home_gate_password`).
    pub fn resolve_home_gate_password(&self) -> Result<String, String> {
        if let Some(ref path) = self.home_gate_password_file
            && !path.as_os_str().is_empty()
        {
            let raw = std::fs::read_to_string(path).map_err(|e| {
                format!(
                    "failed to read home_gate_password_file {}: {e}",
                    path.display()
                )
            })?;
            let trimmed = raw.trim().to_owned();
            if !trimmed.is_empty() {
                return Ok(trimmed);
            }
        }
        let inline = self.home_gate_password.trim().to_owned();
        if inline.is_empty() {
            return Err(
                "home_gate_enabled requires home_gate_password or home_gate_password_file"
                    .to_owned(),
            );
        }
        Ok(inline)
    }

    /// Returns whether a Home Gate password or password file is configured (without exposing secrets).
    #[must_use]
    pub fn has_home_gate_password(&self) -> bool {
        !self.home_gate_password.trim().is_empty()
            || self
                .home_gate_password_file
                .as_ref()
                .is_some_and(|p| !p.as_os_str().is_empty())
    }
}

/// Runtime config rendered from UCI by `/etc/init.d/lave` (mode `0600`, readable by root only).
pub const RUNTIME_CONFIG_PATH: &str = "/var/run/lave/runtime.json";

/// API secret of the daemon running on this router, for on-router CLI calls (`laved ctl`,
/// `laved ai`) made without `LAVE_API_TOKEN`. `None` when the file is missing or unreadable
/// (e.g. not root) or no secret is set. Callers must only send it to a loopback address.
pub fn local_api_secret(runtime_config: &Path) -> Option<String> {
    let bytes = std::fs::read(runtime_config).ok()?;
    let doc: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let secret = doc.get("apiSecret")?.as_str()?.trim();
    (!secret.is_empty()).then(|| secret.to_owned())
}

/// Minimal valid `routing.json` v1 fallback so `laved` boots cleanly out-of-the-box on a
/// freshly flashed `OpenWrt` router before any subscription is configured.
pub fn default_empty_profile_json(ipv6: bool) -> Vec<u8> {
    let doc = serde_json::json!({
        "version": 1,
        "sourceSHA256": "lave-openwrt-default-v1",
        "nodes": [],
        "groups": [
            {
                "name": "Proxy",
                "type": "select",
                "proxies": ["DIRECT"]
            }
        ],
        "rules": [
            { "target": "DIRECT", "atoms": [{ "kind": "IP-CIDR", "value": "10.0.0.0/8", "noResolve": true }] },
            { "target": "DIRECT", "atoms": [{ "kind": "IP-CIDR", "value": "172.16.0.0/12", "noResolve": true }] },
            { "target": "DIRECT", "atoms": [{ "kind": "IP-CIDR", "value": "192.168.0.0/16", "noResolve": true }] },
            { "target": "DIRECT", "atoms": [{ "kind": "IP-CIDR", "value": "127.0.0.0/8", "noResolve": true }] },
            { "target": "DIRECT", "atoms": [{ "kind": "IP-CIDR", "value": "100.64.0.0/10", "noResolve": true }] },
            { "target": "DIRECT", "atoms": [] }
        ],
        "providers": {},
        "geo": {},
        "settings": {
            "mode": "rule",
            "unified-delay": true,
            "dns": {
                "enable": true,
                "ipv6": ipv6,
                "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.19.0.0/16",
                "default-nameserver": ["223.5.5.5", "119.29.29.29"],
                "nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
                "direct-nameserver": ["223.5.5.5", "119.29.29.29"],
                "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29"]
            }
        }
    });
    serde_json::to_vec(&doc).unwrap_or_default()
}

/// Loads `profile_path` (either precompiled `routing.json` or raw subscription converted natively
/// by `lave-core`), falling back gracefully to `default_empty_profile_json` if absent.
pub fn load_or_default_profile(
    profile_path: Option<&Path>,
    ipv6: bool,
) -> (Arc<CompiledRoutingProfile>, Option<String>) {
    if let Some(path) = profile_path
        && path.exists()
    {
        match std::fs::read(path) {
            Ok(bytes) if !bytes.is_empty() => {
                if let Ok(profile) = CompiledRoutingProfile::from_json_bytes(&bytes) {
                    return (Arc::new(profile), None);
                }
                if let Ok(converted) =
                    lave_core::resources::convert_subscription_to_profile_json(&bytes, None)
                    && let Ok(profile) = CompiledRoutingProfile::from_json_bytes(&converted)
                {
                    return (Arc::new(profile), None);
                }
                let warn = format!(
                    "配置文件 {} 校验失败，已自动降级为内置直连安全模式",
                    path.display()
                );
                let fallback =
                    CompiledRoutingProfile::from_json_bytes(&default_empty_profile_json(ipv6))
                        .expect("default profile must compile");
                return (Arc::new(fallback), Some(warn));
            }
            Ok(_) => {}
            Err(e) => {
                let warn = format!(
                    "读取配置 {} 失败（{e}），已降级为内置直连模式",
                    path.display()
                );
                let fallback =
                    CompiledRoutingProfile::from_json_bytes(&default_empty_profile_json(ipv6))
                        .expect("default profile must compile");
                return (Arc::new(fallback), Some(warn));
            }
        }
    }
    let fallback = CompiledRoutingProfile::from_json_bytes(&default_empty_profile_json(ipv6))
        .expect("default profile must compile");
    (Arc::new(fallback), None)
}

/// Loads persisted policy-group choices from disk if present.
pub fn load_persisted_choices(path: Option<&Path>) -> HashMap<String, String> {
    let Some(path) = path else {
        return HashMap::new();
    };
    let Ok(bytes) = std::fs::read(path) else {
        return HashMap::new();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

/// Atomically persists policy-group selections across daemon/router restarts.
pub fn save_persisted_choices<S: std::hash::BuildHasher>(
    path: Option<&Path>,
    choices: &HashMap<String, String, S>,
) -> std::io::Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    let data = serde_json::to_vec_pretty(choices)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    crate::api::write_atomic(path, &data)
}
