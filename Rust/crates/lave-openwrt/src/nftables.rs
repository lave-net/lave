//! Pure-Rust deterministic `nftables` (`fw4`-native) ruleset generator for `OpenWrt` 24.10+.
//!
//! Architectural safeguards against classic `OpenWrt` proxy firewall nightmares:
//! 1. Isolated dedicated table `table inet lave` — NEVER mutates `table inet fw4` chains.
//! 2. Atomic reload header (`table inet lave` + `flush table inet lave`) so `nft -c -f`
//!    validates syntax BEFORE applying and teardown is a single `nft delete table inet lave`.
//! 3. Strict 16-bit masked `SO_MARK` bypass (`meta mark & 0x0000ffff == 0x162 return`) eliminating
//!    daemon routing loops while preserving upper-16-bit `WanFuse` / CAKE marks.
//! 4. Uses `tproxy ip to :PORT` / `tproxy ip6 to :PORT` (NOT `127.0.0.1`) to avoid `route_localnet`
//!    packet drops on `OpenWrt` kernels.
//! 5. Handles router-self `iifname "lo" meta mark & 0x0000ffff == 0x161` BEFORE `fib daddr type local` and LAN ACL
//!    so router-originated traffic is never dropped by `fib` mark lookup or LAN allowlists.
//! 6. Fake-IP (`198.18.0.0/15`) intercepted BEFORE private/CN-IP bypasses so Fake-IP always hits
//!    the proxy even when `bypass_cn_ip` is active.
//! 7. Native bypass for RFC1918, `100.64.0.0/10` (Tailscale/CGNAT), Docker/WireGuard/ZeroTier
//!    interfaces (`docker*`, `veth*`, `wg*`, `tailscale*`, `zt*`), and optional China CIDRs.
//! 8. Built-in **Side Router (旁路由)** LAN masquerade preventing asymmetric-routing blackholes.
//! 9. Per-device ACL (`allowlist` / `blocklist`) via terminal `goto` dispatch chains supporting
//!    IPv4, IPv6 CIDRs AND MAC addresses cleanly across TPROXY, TUN, and Redirect modes.
//! 10. Explicit **`MosDNS` coexistence mode** (emits zero DNS hijack rules, preventing DNS loops).

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use lave_core::packet::FAKE_IP_REJECT_QUIC_CIDR;

use crate::config::{AclMode, DnsMode, Ipv6Mode, ProxyMode, RouterConfig, RouterTopology};

/// Lower 16-bit mark domain owned by Lave (`0x161` tproxy/tun, `0x162` daemon `SO_MARK`,
/// `0x163` fail-closed active guard). Upper 16 bits are preserved for `WanFuse` (`0x00ff0000`) and
/// WP6 CAKE `act_ctinfo` (`0xfe000000`) so co-located services never clobber each other's marks.
pub const LAVE_MARK_MASK: u32 = 0x0000_ffff;
/// Bitmask preserving the upper 16 bits whenever Lave stamps its lower-16-bit mark.
pub const LAVE_MARK_PRESERVE_MASK: u32 = 0xffff_0000;

fn mark_eq(mark: u32) -> String {
    format!("meta mark & 0x0000ffff == 0x{:x}", mark & LAVE_MARK_MASK)
}

fn mark_set(mark: u32) -> String {
    format!(
        "meta mark set meta mark & 0xffff0000 | 0x{:x}",
        mark & LAVE_MARK_MASK
    )
}

/// Validated kernel-bypass China IPv4/IPv6 CIDR lists loaded from optional files.
#[derive(Debug, Clone, Default)]
pub struct CnIpSets {
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

impl CnIpSets {
    pub fn load(v4_path: Option<&Path>, v6_path: Option<&Path>) -> Self {
        Self {
            ipv4: v4_path.map(load_valid_cidrs_v4).unwrap_or_default(),
            ipv6: v6_path.map(load_valid_cidrs_v6).unwrap_or_default(),
        }
    }
}

fn load_valid_cidrs_v4(path: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| sanitize_cidr_v4(line.split('#').next().unwrap_or("")))
        .collect()
}

fn load_valid_cidrs_v6(path: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| sanitize_cidr_v6(line.split('#').next().unwrap_or("")))
        .collect()
}

fn sanitize_cidr_v4(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some((ip_s, pfx_s)) = s.split_once('/') {
        let ip: Ipv4Addr = ip_s.parse().ok()?;
        let pfx: u8 = pfx_s.parse().ok()?;
        (pfx <= 32).then(|| format!("{ip}/{pfx}"))
    } else {
        let ip: Ipv4Addr = s.parse().ok()?;
        Some(format!("{ip}/32"))
    }
}

fn sanitize_cidr_v6(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some((ip_s, pfx_s)) = s.split_once('/') {
        let ip: Ipv6Addr = ip_s.parse().ok()?;
        let pfx: u8 = pfx_s.parse().ok()?;
        (pfx <= 128).then(|| format!("{ip}/{pfx}"))
    } else {
        let ip: Ipv6Addr = s.parse().ok()?;
        Some(format!("{ip}/128"))
    }
}

fn sanitize_mac(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    if parts
        .iter()
        .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        Some(s)
    } else {
        None
    }
}

fn sanitize_iface(raw: &str) -> Option<&str> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 15 {
        return None;
    }
    if s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*' | b'+'))
    {
        Some(s)
    } else {
        None
    }
}

fn split_acl_cidrs(items: &[String]) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for item in items {
        let s = item.trim();
        if let Some(c) = sanitize_cidr_v4(s) {
            v4.push(c);
        } else if let Some(c) = sanitize_cidr_v6(s) {
            v6.push(c);
        } else if let Ok(ip) = s.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(a) => v4.push(format!("{a}/32")),
                IpAddr::V6(a) => v6.push(format!("{a}/128")),
            }
        }
    }
    (v4, v6)
}

fn extract_port(listen: &str, fallback: u16) -> u16 {
    listen
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse().ok())
        .filter(|&p| p != 0)
        .unwrap_or(fallback)
}

/// Generates the complete, atomic `nftables` (`table inet lave`) script for `OpenWrt` `fw4`.
#[allow(clippy::too_many_lines)]
pub fn generate_nftables_ruleset(cfg: &RouterConfig, cn_ips: &CnIpSets) -> String {
    let mut out = String::with_capacity(4096);
    let dual_stack = cfg.ipv6_mode == Ipv6Mode::DualStack;
    let fake_ip = sanitize_cidr_v4(&cfg.fake_ip_cidr).unwrap_or_else(|| "198.19.0.0/16".to_owned());
    let dns_port = cfg.dns_port();
    let api_port = extract_port(&cfg.api_listen, 9090);
    let mixed_port = extract_port(&cfg.mixed_listen, 7890);
    let lan_ifaces: Vec<&str> = cfg
        .lan_interfaces
        .iter()
        .filter_map(|s| sanitize_iface(s))
        .collect();
    let (acl_v4, acl_v6) = split_acl_cidrs(&cfg.acl_ips);
    let acl_macs: Vec<String> = cfg
        .acl_macs
        .iter()
        .filter_map(|m| sanitize_mac(m))
        .collect();

    let _ = writeln!(out, "#!/usr/sbin/nft -f");
    let _ = writeln!(out, "# Generated automatically by Lave OpenWrt (`laved`)");
    let _ = writeln!(
        out,
        "# Mode: {} | Topology: {} | IPv6: {} | DNS: {} | ACL: {}",
        cfg.proxy_mode.as_str(),
        cfg.topology.as_str(),
        cfg.ipv6_mode.as_str(),
        cfg.dns_mode.as_str(),
        cfg.acl_mode.as_str()
    );
    let _ = writeln!(out, "table inet lave");
    let _ = writeln!(out, "flush table inet lave");
    let _ = writeln!(out);
    let _ = writeln!(out, "table inet lave {{");

    // 1. Named sets (clean comma-separated formatting)
    let mut r4 = vec![
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
    ];
    if cfg.bypass_private_lan {
        r4.extend_from_slice(&["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]);
    }
    if cfg.bypass_docker_tailscale {
        r4.push("100.64.0.0/10");
    }
    write_set(&mut out, "reserved_ipv4", "ipv4_addr", true, &r4);

    let mut r6 = vec!["::/128", "::1/128", "fe80::/10", "ff00::/8"];
    if cfg.bypass_private_lan {
        r6.push("fc00::/7");
    }
    write_set(&mut out, "reserved_ipv6", "ipv6_addr", true, &r6);

    // Local service ports excluded from router-self `output` interception
    let mut local_ports = vec![
        api_port,
        mixed_port,
        dns_port,
        cfg.tproxy_port,
        cfg.redir_port,
    ];
    local_ports.sort_unstable();
    local_ports.dedup();
    let local_ports_str: Vec<String> = local_ports.iter().map(u16::to_string).collect();
    write_set(
        &mut out,
        "local_service_ports",
        "inet_service",
        false,
        &local_ports_str,
    );

    let has_cn_v4 = cfg.bypass_cn_ip && !cn_ips.ipv4.is_empty();
    let has_cn_v6 = cfg.bypass_cn_ip && dual_stack && !cn_ips.ipv6.is_empty();
    if has_cn_v4 {
        write_set_with_policy(
            &mut out,
            "cn_ipv4",
            "ipv4_addr",
            true,
            cfg.low_memory,
            &cn_ips.ipv4,
        );
    }
    if has_cn_v6 {
        write_set_with_policy(
            &mut out,
            "cn_ipv6",
            "ipv6_addr",
            true,
            cfg.low_memory,
            &cn_ips.ipv6,
        );
    }
    if !acl_v4.is_empty() {
        write_set(&mut out, "acl_ipv4", "ipv4_addr", true, &acl_v4);
    }
    if !acl_v6.is_empty() {
        write_set(&mut out, "acl_ipv6", "ipv6_addr", true, &acl_v6);
    }
    if !acl_macs.is_empty() {
        write_set(&mut out, "acl_mac", "ether_addr", false, &acl_macs);
    }
    if cfg.common_ports_only && !cfg.common_ports.is_empty() {
        let ports: Vec<String> = cfg.common_ports.iter().map(u16::to_string).collect();
        write_set(&mut out, "proxy_ports", "inet_service", false, &ports);
    }
    let has_quic_reject = cfg.tide_quic_reject && cfg.proxy_mode != ProxyMode::Mixed;
    if has_quic_reject {
        write_dynamic_timeout_set(&mut out, "quic_reject_v4", "ipv4_addr", "10m", 4096);
        write_dynamic_timeout_set(&mut out, "quic_reject_v6", "ipv6_addr", "10m", 4096);
    }

    // 1b. LAN-only service ports (`lan_only_ports`, on for new installs). The mixed proxy, DNS,
    //     TPROXY and redirect listeners bind wildcard addresses, so drop packets for them (and
    //     for the API) unless they enter via loopback or a LAN interface: WAN, VPN and unlisted
    //     bridges never reach them. Transparently intercepted traffic keeps its original port,
    //     and this chain never accepts, so `fw4` zone policy still judges everything else.
    let guard_ifaces: Vec<&str> = lan_ifaces.iter().copied().filter(|i| *i != "lo").collect();
    if cfg.lan_only_ports && !guard_ifaces.is_empty() {
        let _ = writeln!(out, "    chain lan_only_ports {{");
        let _ = writeln!(
            out,
            "        type filter hook input priority filter - 5; policy accept;"
        );
        let _ = writeln!(
            out,
            "        iifname {{ \"lo\", {} }} return",
            quote_list(&guard_ifaces)
        );
        let _ = writeln!(
            out,
            "        meta l4proto {{ tcp, udp }} th dport @local_service_ports drop"
        );
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out);
    }

    // 2. DNS Hijack chain (ONLY when `DnsMode::NftHijack` or `DnsMode::Dnsmasq`; zero rules under
    //    `MosdnsCoop`!). Restrict IPv6 `:53` redirection when IPv6 dual-stack is off, and apply
    //    the exact same device ACL (`Blocklist` AND `Allowlist`) as the transparent proxy chain.
    let dns_proto_guard = if dual_stack { "" } else { "meta nfproto ipv4 " };
    let acl_matchers: [(&str, bool); 3] = [
        ("ip saddr @acl_ipv4", !acl_v4.is_empty()),
        ("ip6 saddr @acl_ipv6", !acl_v6.is_empty()),
        ("ether saddr @acl_mac", !acl_macs.is_empty()),
    ];
    let emit_acl_gate_or_goto = |out: &mut String, allow_target: &str| match cfg.acl_mode {
        AclMode::All => false,
        AclMode::Blocklist => {
            for (expr, on) in acl_matchers {
                if on {
                    let _ = writeln!(out, "        {expr} return");
                }
            }
            false
        }
        AclMode::Allowlist => {
            let mut any = false;
            for (expr, on) in acl_matchers {
                if on {
                    let _ = writeln!(out, "        {expr} goto {allow_target}");
                    any = true;
                }
            }
            if !any {
                let _ = writeln!(out, "        # Empty allowlist: bypass all LAN clients");
            }
            let _ = writeln!(out, "        return");
            true
        }
    };
    if cfg.dns_mode == DnsMode::NftHijack {
        if cfg.acl_mode == AclMode::Allowlist {
            let _ = writeln!(out, "    chain dns_hijack_action {{");
            let _ = writeln!(
                out,
                "        {dns_proto_guard}meta l4proto {{ tcp, udp }} th dport 53 redirect to :{dns_port}"
            );
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out);
        }
        let _ = writeln!(out, "    chain dns_hijack {{");
        let _ = writeln!(
            out,
            "        type nat hook prerouting priority dstnat - 5; policy accept;"
        );
        if !lan_ifaces.is_empty() {
            let _ = writeln!(
                out,
                "        iifname != {{ {} }} return",
                quote_list(&lan_ifaces)
            );
        }
        let _ = writeln!(out, "        {} return", mark_eq(cfg.routing_mark));
        if !emit_acl_gate_or_goto(&mut out, "dns_hijack_action") {
            let _ = writeln!(
                out,
                "        {dns_proto_guard}meta l4proto {{ tcp, udp }} th dport 53 redirect to :{dns_port}"
            );
        }
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out);
    } else if cfg.dns_mode == DnsMode::Dnsmasq && cfg.proxy_mode != ProxyMode::Mixed {
        // Clients with a hard-coded public resolver (Chromecast → 8.8.8.8, some apps) would
        // otherwise get poisoned answers straight from the GFW. Send them to the router's
        // dnsmasq (→ laved) instead; resolvers inside the LAN (AdGuard Home, Pi-hole) stay.
        if cfg.acl_mode == AclMode::Allowlist {
            let _ = writeln!(out, "    chain dns_hijack_action {{");
            let _ = writeln!(
                out,
                "        {dns_proto_guard}meta l4proto {{ tcp, udp }} th dport 53 redirect to :53"
            );
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out);
        }
        let _ = writeln!(out, "    chain dns_hijack {{");
        let _ = writeln!(
            out,
            "        type nat hook prerouting priority dstnat - 5; policy accept;"
        );
        if !lan_ifaces.is_empty() {
            let _ = writeln!(
                out,
                "        iifname != {{ {} }} return",
                quote_list(&lan_ifaces)
            );
        }
        let _ = writeln!(out, "        fib daddr type local return");
        let _ = writeln!(
            out,
            "        ip daddr {{ 10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, 192.168.0.0/16 }} return"
        );
        let _ = writeln!(out, "        ip6 daddr {{ fc00::/7, fe80::/10 }} return");
        if !emit_acl_gate_or_goto(&mut out, "dns_hijack_action") {
            // nft only accepts a port mapping in the same rule as the transport match.
            let _ = writeln!(
                out,
                "        {dns_proto_guard}meta l4proto {{ tcp, udp }} th dport 53 redirect to :53"
            );
        }
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out);
    }

    // 3. Optional DoT (853) / QUIC (UDP 443) leak guard in forward (and router-self output) chains.
    //    Enabled across Tproxy, Tun, and Redirect so real overseas IP UDP/443 (e.g. from DoH/HTTPDNS/
    //    Apple Private Relay) gets an instant <1ms ICMP Port Unreachable instead of timing out inside
    //    upstream proxy nodes that drop UDP/443. Private/LAN (`@reserved_*`), China (`@cn_*`),
    //    already-steered Fake-IP (`tproxy_mark`), daemon egress (`routing_mark`), and non-ACL LAN
    //    devices (`Blocklist` excluded or outside `Allowlist`) are preserved untouched.
    if (cfg.block_dot_853 || cfg.block_quic_udp_443) && cfg.proxy_mode != ProxyMode::Mixed {
        let write_leak_guard_rules = |out: &mut String| {
            let _ = writeln!(out, "        ip daddr @reserved_ipv4 return");
            let _ = writeln!(out, "        ip6 daddr @reserved_ipv6 return");
            if has_cn_v4 {
                let _ = writeln!(out, "        ip daddr @cn_ipv4 return");
            }
            if has_cn_v6 {
                let _ = writeln!(out, "        ip6 daddr @cn_ipv6 return");
            }
            if cfg.block_dot_853 {
                let _ = writeln!(out, "        tcp dport 853 reject with tcp reset");
            }
            if cfg.block_quic_udp_443 {
                let _ = writeln!(
                    out,
                    "        udp dport 443 reject with icmpx port-unreachable"
                );
            }
        };
        if cfg.acl_mode == AclMode::Allowlist {
            let _ = writeln!(out, "    chain leak_guard_action {{");
            write_leak_guard_rules(&mut out);
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out);
        }
        let _ = writeln!(out, "    chain leak_guard {{");
        let _ = writeln!(
            out,
            "        type filter hook forward priority filter - 5; policy accept;"
        );
        if !lan_ifaces.is_empty() {
            let _ = writeln!(
                out,
                "        iifname != {{ {} }} return",
                quote_list(&lan_ifaces)
            );
        }
        let _ = writeln!(out, "        {} return", mark_eq(cfg.routing_mark));
        if matches!(cfg.proxy_mode, ProxyMode::Tproxy | ProxyMode::Tun) {
            let _ = writeln!(out, "        {} return", mark_eq(cfg.tproxy_mark));
        }
        if !emit_acl_gate_or_goto(&mut out, "leak_guard_action") {
            write_leak_guard_rules(&mut out);
        }
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out);
    }

    if cfg.block_quic_udp_443 && cfg.proxy_router_self && cfg.proxy_mode != ProxyMode::Mixed {
        let _ = writeln!(out, "    chain leak_guard_output {{");
        let _ = writeln!(
            out,
            "        type filter hook output priority filter - 5; policy accept;"
        );
        let _ = writeln!(out, "        {} return", mark_eq(cfg.routing_mark));
        if matches!(cfg.proxy_mode, ProxyMode::Tproxy | ProxyMode::Tun) {
            let _ = writeln!(out, "        {} return", mark_eq(cfg.tproxy_mark));
        }
        let _ = writeln!(out, "        oifname \"lo\" return");
        let _ = writeln!(out, "        ip daddr @reserved_ipv4 return");
        let _ = writeln!(out, "        ip6 daddr @reserved_ipv6 return");
        if has_cn_v4 {
            let _ = writeln!(out, "        ip daddr @cn_ipv4 return");
        }
        if has_cn_v6 {
            let _ = writeln!(out, "        ip6 daddr @cn_ipv6 return");
        }
        let _ = writeln!(
            out,
            "        udp dport 443 reject with icmpx port-unreachable"
        );
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out);
    }

    // 3b. WP5 zero-race QUIC refusal: static Fake-IP reject half (`198.19.128.0/17`) plus
    //     runtime-populated real-IP fallback sets (`quic_reject_v4/v6`, timeout 10m).
    //     `198.19.128.0/17` is a non-routable Fake-IP and is always rejected on forward so it
    //     never leaks to WAN; real-IP `@quic_reject_v4/v6` strictly respects LAN interface +
    //     device ACL (`Blocklist` excluded hosts and non-`Allowlist` hosts bypass cleanly).
    if has_quic_reject {
        if cfg.acl_mode == AclMode::Allowlist {
            let _ = writeln!(out, "    chain quic_reject_real_action {{");
            let _ = writeln!(
                out,
                "        ip daddr @quic_reject_v4 udp dport 443 reject with icmpx port-unreachable"
            );
            let _ = writeln!(
                out,
                "        ip6 daddr @quic_reject_v6 udp dport 443 reject with icmpx port-unreachable"
            );
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out);
        }
        let _ = writeln!(out, "    chain quic_reject_forward {{");
        let _ = writeln!(
            out,
            "        type filter hook forward priority filter - 5; policy accept;"
        );
        let _ = writeln!(out, "        {} return", mark_eq(cfg.routing_mark));
        let _ = writeln!(
            out,
            "        ip daddr {FAKE_IP_REJECT_QUIC_CIDR} udp dport 443 reject with icmpx port-unreachable"
        );
        if !lan_ifaces.is_empty() {
            let _ = writeln!(
                out,
                "        iifname != {{ {} }} return",
                quote_list(&lan_ifaces)
            );
        }
        if !emit_acl_gate_or_goto(&mut out, "quic_reject_real_action") {
            let _ = writeln!(
                out,
                "        ip daddr @quic_reject_v4 udp dport 443 reject with icmpx port-unreachable"
            );
            let _ = writeln!(
                out,
                "        ip6 daddr @quic_reject_v6 udp dport 443 reject with icmpx port-unreachable"
            );
        }
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out);

        let _ = writeln!(out, "    chain quic_reject_output {{");
        let _ = writeln!(
            out,
            "        type filter hook output priority filter - 5; policy accept;"
        );
        let _ = writeln!(out, "        {} return", mark_eq(cfg.routing_mark));
        let _ = writeln!(
            out,
            "        ip daddr {FAKE_IP_REJECT_QUIC_CIDR} udp dport 443 reject with icmpx port-unreachable"
        );
        let _ = writeln!(
            out,
            "        ip daddr @quic_reject_v4 udp dport 443 reject with icmpx port-unreachable"
        );
        let _ = writeln!(
            out,
            "        ip6 daddr @quic_reject_v6 udp dport 443 reject with icmpx port-unreachable"
        );
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out);
    }

    // 4. Transparent Proxy Chains by ProxyMode
    let ctx = ChainCtx {
        cfg,
        fake_ip: &fake_ip,
        dual_stack,
        has_cn_v4,
        has_cn_v6,
        acl_v4: &acl_v4,
        acl_v6: &acl_v6,
        acl_macs: &acl_macs,
        lan_ifaces: &lan_ifaces,
    };
    match cfg.proxy_mode {
        ProxyMode::Tproxy => write_tproxy_chains(&mut out, &ctx),
        ProxyMode::Tun => write_tun_chains(&mut out, &ctx),
        ProxyMode::Redirect => write_redirect_chains(&mut out, &ctx),
        ProxyMode::Mixed => {
            let _ = writeln!(
                out,
                "    # ProxyMode::Mixed — explicit SOCKS5/HTTP proxy only (no transparent interception)"
            );
        }
    }

    // 5. Side-Router (旁路由) LAN Masquerade preventing asymmetric-routing drops.
    //    Strictly scoped to IPv4 forwarded traffic (never triggers IPv6 NAT66 and never SNATs
    //    locally originated / expired TPROXY UDP replies!).
    if cfg.topology == RouterTopology::SideRouter && !lan_ifaces.is_empty() {
        let quoted = quote_list(&lan_ifaces);
        let _ = writeln!(out, "    chain side_router_nat {{");
        let _ = writeln!(
            out,
            "        type nat hook postrouting priority srcnat + 5; policy accept;"
        );
        let _ = writeln!(
            out,
            "        meta nfproto ipv4 oifname {{ {quoted} }} ct status dnat accept"
        );
        let _ = writeln!(
            out,
            "        meta nfproto ipv4 iifname {{ {quoted} }} oifname {{ {quoted} }} masquerade"
        );
        if cfg.proxy_mode == ProxyMode::Tun {
            let tun_name = sanitize_iface(&cfg.tun_name).unwrap_or("lave0");
            let _ = writeln!(
                out,
                "        meta nfproto ipv4 iifname \"{tun_name}\" oifname {{ {quoted} }} masquerade"
            );
        }
        let _ = writeln!(out, "    }}");
    }

    // 6. WP6 Load Latency Guard: WAN egress DSCP marking (`CS4` interactive <= 1 MiB,
    //    `CS1` bulk > 1 MiB) + optional `ct mark` top-7-bit save (`0xfc000000`/`0x02000000`,
    //    disjoint from `0x161`/`0x162`) for `act_ctinfo` ingress DSCP restoration.
    //    When `wanfuse_dscp_bridge` is active, `cake_dscp` coexists safely: `ct state new`
    //    packets and WanFuse Schema v1 intent DSCPs (`10/12/18/26/34/46`) are preserved for
    //    main-router WanFuse selection, while `ct state established` packets receive `CS4/CS0/CS1`
    //    for main-router CAKE `diffserv4 wash` queuing.
    if cfg.tide_cake || cfg.tide_cake_ingress {
        write_cake_dscp_chain(&mut out, &ctx);
    }

    let _ = writeln!(out, "}}");
    out
}

/// Writes `chain cake_dscp` in `table inet lave` for pure-kernel direct-flow DSCP marking
/// and `ct mark` persistence (preserving Lave tunnel socket `CS4`/`CS1` markings and leaving
/// domestic `DoT` RTT probes at `CS0`).
fn write_cake_dscp_chain(out: &mut String, x: &ChainCtx<'_>) {
    let cfg = x.cfg;
    let routing_mark = cfg.routing_mark;
    let save_ctmark = cfg.tide_cake_ingress;

    let _ = writeln!(out);
    let _ = writeln!(out, "    chain cake_dscp {{");
    let _ = writeln!(
        out,
        "        type filter hook postrouting priority mangle + 5; policy accept;"
    );
    let _ = writeln!(out, "        oifname \"lo\" return");
    if let Some(wan) = cfg.outbound_interface.as_deref().and_then(sanitize_iface) {
        let _ = writeln!(out, "        oifname != \"{wan}\" return");
    } else if cfg.topology == RouterTopology::MainRouter && !x.lan_ifaces.is_empty() {
        let _ = writeln!(
            out,
            "        oifname {{ {} }} return",
            quote_list(x.lan_ifaces)
        );
    }
    if cfg.proxy_mode == ProxyMode::Tun {
        let tun_name = sanitize_iface(&cfg.tun_name).unwrap_or("lave0");
        let _ = writeln!(out, "        oifname \"{tun_name}\" return");
    }
    // Keep WP4/WP6 domestic DoT RTT probe at default CS0 (Best Effort) so bufferbloat reflects
    // genuine ISP queuing without altering DSCP.
    let routing_mark_eq = mark_eq(routing_mark);
    let _ = writeln!(
        out,
        "        {routing_mark_eq} ip daddr {{ 223.5.5.5, 1.12.12.12 }} tcp dport 853 return"
    );
    // Preserve Lave proxy tunnel socket DSCP (`CS4` interactive -> `CS1` bulk after 1 MiB / 2 s).
    // Direct flows use pure-kernel 3-tier `ct bytes` classification:
    // - `<= 128 KiB` -> `CS4` (Voice tin, <2 ms latency for interactive HTTP/TLS/API/SSH)
    // - `128 KiB .. 1 MiB` -> `CS0` (Best Effort, 100% tin threshold, zero slow-start drops)
    // - `> 1 MiB` -> `CS1` (Bulk tin, yields completely to interactive & Best Effort flows)
    // When Phase B ingress is enabled, mirror DSCP into `ct mark` top 7 bits so `act_ctinfo`
    // restores the per-stream class across WAN ingress.
    // Always mark both IPv4 & IPv6 so native IPv6 direct downloads under `filter_aaaa` also get
    // classified into `Bulk` (CS1) and never starve interactive flows.
    let families: &[&str] = &["ip", "ip6"];
    let suffix = |mark_bits: &str| {
        if save_ctmark {
            format!("ct mark set ct mark & 0x01ffffff | {mark_bits} return")
        } else {
            "return".to_owned()
        }
    };
    let s_cs4 = suffix("0x82000000");
    let s_cs0 = suffix("0x02000000");
    let s_cs1 = suffix("0x22000000");
    // Preserve per-flow WanFuse Schema v1 DSCP intents (`af11, af12, af21, af31, af41, ef`)
    // stamped by individual WRL `@wan(...)` / `@bond(...)` rules even when global bridge is off.
    for fam in families {
        let _ = writeln!(
            out,
            "        {fam} dscp {{ af11, af12, af21, af31, af41, ef }} return"
        );
        let _ = writeln!(out, "        {routing_mark_eq} {fam} dscp cs4 {s_cs4}");
        let _ = writeln!(out, "        {routing_mark_eq} {fam} dscp cs1 {s_cs1}");
    }
    let direct_state_guard = if cfg.wanfuse_dscp_bridge {
        "ct state established "
    } else {
        ""
    };
    for fam in families {
        let _ = writeln!(
            out,
            "        {direct_state_guard}ct bytes > 1048576 {fam} dscp set cs1 {s_cs1}"
        );
        let _ = writeln!(
            out,
            "        {direct_state_guard}ct bytes > 131072 {fam} dscp set cs0 {s_cs0}"
        );
        let _ = writeln!(
            out,
            "        {direct_state_guard}ct bytes <= 131072 {fam} dscp set cs4 {s_cs4}"
        );
    }
    let _ = writeln!(out, "    }}");
}

/// Shared inputs for the per-mode interception chain writers.
struct ChainCtx<'a> {
    cfg: &'a RouterConfig,
    fake_ip: &'a str,
    dual_stack: bool,
    has_cn_v4: bool,
    has_cn_v6: bool,
    acl_v4: &'a [String],
    acl_v6: &'a [String],
    acl_macs: &'a [String],
    lan_ifaces: &'a [&'a str],
}

impl ChainCtx<'_> {
    fn bypasses(&self, out: &mut String) {
        let _ = writeln!(out, "        ip daddr @reserved_ipv4 return");
        let _ = writeln!(out, "        ip6 daddr @reserved_ipv6 return");
        if !self.dual_stack {
            let _ = writeln!(out, "        meta nfproto ipv6 return");
        }
        if self.has_cn_v4 {
            let _ = writeln!(out, "        ip daddr @cn_ipv4 return");
        }
        if self.has_cn_v6 {
            let _ = writeln!(out, "        ip6 daddr @cn_ipv6 return");
        }
        if self.cfg.common_ports_only && !self.cfg.common_ports.is_empty() {
            let _ = writeln!(out, "        th dport != @proxy_ports return");
        }
    }

    /// Container / overlay interfaces plus a strict LAN ingress gate: only traffic entering
    /// from configured LAN interfaces is intercepted, so WAN-inbound connections (e.g. routed
    /// IPv6 GUA under `dual_stack`) can never slip past `fw4` forward policy via the proxy.
    fn ingress_gate(&self, out: &mut String) {
        if self.cfg.bypass_docker_tailscale {
            let _ = writeln!(
                out,
                "        iifname {{ \"docker*\", \"veth*\", \"wg*\", \"tailscale*\", \"zt*\" }} return"
            );
        }
        if !self.lan_ifaces.is_empty() {
            let _ = writeln!(
                out,
                "        iifname != {{ {} }} return",
                quote_list(self.lan_ifaces)
            );
        }
    }

    /// Emits ACL gating, using terminal `goto <dispatch>` for `AclMode::Allowlist` so matched
    /// clients enter `<dispatch>` and unmatched clients return cleanly.
    fn acl_dispatch(&self, out: &mut String, dispatch_chain: &str) {
        let matchers = [
            (!self.acl_v4.is_empty(), "ip saddr @acl_ipv4"),
            (!self.acl_v6.is_empty(), "ip6 saddr @acl_ipv6"),
            (!self.acl_macs.is_empty(), "ether saddr @acl_mac"),
        ];
        let active = matchers.iter().filter(|(on, _)| *on).map(|(_, m)| *m);
        match self.cfg.acl_mode {
            AclMode::All => {}
            AclMode::Blocklist => active.for_each(|m| {
                let _ = writeln!(out, "        {m} return");
            }),
            AclMode::Allowlist => {
                let mut any = false;
                for m in active {
                    let _ = writeln!(out, "        {m} goto {dispatch_chain}");
                    any = true;
                }
                if !any {
                    let _ = writeln!(out, "        # Empty allowlist: bypass all LAN clients");
                }
                let _ = writeln!(out, "        return");
                return;
            }
        }
        let _ = writeln!(out, "        goto {dispatch_chain}");
    }

    fn quic_reject_bypass(&self, out: &mut String) {
        if !(self.cfg.tide_quic_reject && self.cfg.proxy_mode != ProxyMode::Mixed) {
            return;
        }
        let _ = writeln!(
            out,
            "        ip daddr {FAKE_IP_REJECT_QUIC_CIDR} udp dport 443 return"
        );
        let _ = writeln!(out, "        ip daddr @quic_reject_v4 udp dport 443 return");
        let _ = writeln!(
            out,
            "        ip6 daddr @quic_reject_v6 udp dport 443 return"
        );
    }

    /// Router-originated traffic hook body. Fake-IP destinations are ALWAYS steered (the
    /// router's own resolver may hand them out even when `proxy_router_self` is off, and an
    /// unsteered Fake-IP is a blackhole); everything else only when `proxy_router_self` is on.
    fn output_body(&self, out: &mut String, l4: &str, steer: &str) {
        let cfg = self.cfg;
        let _ = writeln!(out, "        {} return", mark_eq(cfg.routing_mark));
        let _ = writeln!(out, "        meta l4proto != {l4} return");
        let _ = writeln!(out, "        ct direction reply return");
        let _ = writeln!(out, "        oifname \"lo\" return");
        let _ = writeln!(
            out,
            "        fib daddr type {{ local, broadcast, multicast }} return"
        );
        if l4 != "tcp" {
            self.quic_reject_bypass(out);
        }
        let _ = writeln!(out, "        ip daddr {} {steer}", self.fake_ip);
        if cfg.proxy_router_self {
            let _ = writeln!(out, "        th sport @local_service_ports return");
            let _ = writeln!(out, "        th dport 53 return");
            self.bypasses(out);
            if l4 != "tcp" && cfg.block_quic_udp_443 {
                let _ = writeln!(out, "        udp dport 443 return");
            }
            let _ = writeln!(out, "        {steer}");
        }
    }
}

fn quote_list(items: &[&str]) -> String {
    items
        .iter()
        .map(|i| format!("\"{i}\""))
        .collect::<Vec<_>>()
        .join(", ")
}

fn write_set(out: &mut String, name: &str, ty: &str, interval: bool, elements: &[impl AsRef<str>]) {
    write_set_with_policy(out, name, ty, interval, false, elements);
}

fn write_set_with_policy(
    out: &mut String,
    name: &str,
    ty: &str,
    interval: bool,
    low_memory: bool,
    elements: &[impl AsRef<str>],
) {
    let _ = writeln!(out, "    set {name} {{");
    let _ = writeln!(out, "        type {ty}");
    if interval {
        // `auto-merge` keeps overlapping user CIDRs (a /24 plus one of its hosts) loadable.
        let _ = writeln!(out, "        flags interval");
        let _ = writeln!(out, "        auto-merge");
    }
    if low_memory && elements.len() > 256 {
        let _ = writeln!(out, "        policy memory");
    }
    let joined = elements
        .iter()
        .map(AsRef::as_ref)
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(out, "        elements = {{ {joined} }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
}

fn write_dynamic_timeout_set(
    out: &mut String,
    name: &str,
    ty: &str,
    timeout: &str,
    max_elements: usize,
) {
    let _ = writeln!(out, "    set {name} {{");
    let _ = writeln!(out, "        type {ty}");
    let _ = writeln!(out, "        flags timeout");
    let _ = writeln!(out, "        timeout {timeout}");
    let _ = writeln!(out, "        size {max_elements}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
}

fn write_tproxy_chains(out: &mut String, x: &ChainCtx<'_>) {
    let cfg = x.cfg;
    let tproxy_mark = cfg.tproxy_mark;
    let tproxy_mark_eq = mark_eq(tproxy_mark);
    let tproxy_mark_set = mark_set(tproxy_mark);
    let routing_mark_eq = mark_eq(cfg.routing_mark);
    let port = cfg.tproxy_port;
    let fake_ip = x.fake_ip;

    // Dispatch chain executed after ACL gating
    let _ = writeln!(out, "    chain tproxy_dispatch {{");
    // WP5 QUIC-reject packets bypass TPROXY so `quic_reject_forward` sends <1ms ICMP Port Unreachable.
    x.quic_reject_bypass(out);
    // Fake-IP MUST be intercepted before reserved/CN bypasses!
    // Use `tproxy ip to :PORT` (without 127.0.0.1) so OpenWrt `route_localnet=0` never drops packets.
    let _ = writeln!(
        out,
        "        ip daddr {fake_ip} meta l4proto {{ tcp, udp }} tproxy ip to :{port} {tproxy_mark_set} accept"
    );
    x.bypasses(out);
    if cfg.block_dot_853 {
        let _ = writeln!(out, "        tcp dport 853 reject with tcp reset");
    }
    if cfg.block_quic_udp_443 {
        // Real overseas IP UDP/443 exits TPROXY and hits `leak_guard` for <1ms ICMP
        // Port Unreachable instead of timing out inside upstream proxy nodes.
        let _ = writeln!(out, "        udp dport 443 return");
    }
    let _ = writeln!(
        out,
        "        meta nfproto ipv4 meta l4proto {{ tcp, udp }} tproxy ip to :{port} {tproxy_mark_set} accept"
    );
    if x.dual_stack {
        let _ = writeln!(
            out,
            "        meta nfproto ipv6 meta l4proto {{ tcp, udp }} tproxy ip6 to :{port} {tproxy_mark_set} accept"
        );
    }
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);

    let _ = writeln!(out, "    chain prerouting_tproxy {{");
    let _ = writeln!(
        out,
        "        type filter hook prerouting priority mangle; policy accept;"
    );
    let _ = writeln!(out, "        {routing_mark_eq} return");
    let _ = writeln!(out, "        meta l4proto != {{ tcp, udp }} return");
    // Router-self re-routed packets arrive on `lo` carrying `tproxy_mark`: intercept BEFORE `fib` & LAN ACL!
    let _ = writeln!(
        out,
        "        iifname \"lo\" {tproxy_mark_eq} meta nfproto ipv4 meta l4proto {{ tcp, udp }} tproxy ip to :{port} accept"
    );
    if x.dual_stack {
        let _ = writeln!(
            out,
            "        iifname \"lo\" {tproxy_mark_eq} meta nfproto ipv6 meta l4proto {{ tcp, udp }} tproxy ip6 to :{port} accept"
        );
    }
    let _ = writeln!(out, "        iifname \"lo\" return");
    // Replies of already-tracked flows (WAN services on the router, NAT replies) never re-enter the proxy.
    let _ = writeln!(out, "        ct direction reply return");
    let _ = writeln!(
        out,
        "        fib daddr type {{ local, broadcast, multicast }} return"
    );
    x.ingress_gate(out);
    // Do not hijack DNS port 53 into TPROXY when DNS is handled by dnsmasq/nft_hijack/MosDNS.
    let _ = writeln!(out, "        th dport 53 return");
    // Already-accepted transparent TCP sockets jump straight to local delivery. TCP only: for
    // UDP the socket lookup also matches the per-flow (unconnected) transparent reply sockets,
    // which would swallow every datagram after the first; UDP always goes through tproxy.
    let _ = writeln!(
        out,
        "        meta l4proto tcp socket transparent 1 {tproxy_mark_set} accept"
    );
    // P0-1: Always intercept Fake-IP BEFORE `acl_dispatch` when ACL is active so excluded LAN
    // devices that received a Fake-IP from shared `dnsmasq` NEVER leak 198.19.x.y to WAN!
    if cfg.acl_mode != AclMode::All {
        x.quic_reject_bypass(out);
        let _ = writeln!(
            out,
            "        ip daddr {fake_ip} meta l4proto {{ tcp, udp }} tproxy ip to :{port} {tproxy_mark_set} accept"
        );
    }
    x.acl_dispatch(out, "tproxy_dispatch");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);

    let _ = writeln!(out, "    chain output_tproxy {{");
    let _ = writeln!(
        out,
        "        type route hook output priority mangle; policy accept;"
    );
    x.output_body(out, "{ tcp, udp }", &format!("{tproxy_mark_set} accept"));
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);

    // The transparent listener also accepts plain connections to the router itself; such a
    // connection's "original destination" is the router's own address, so laved would dial
    // itself recursively until `max_connections` is exhausted. Only intercepted (marked)
    // packets may reach the port.
    let _ = writeln!(out, "    chain input_guard {{");
    let _ = writeln!(
        out,
        "        type filter hook input priority filter - 5; policy accept;"
    );
    let _ = writeln!(out, "        {tproxy_mark_eq} return");
    let _ = writeln!(
        out,
        "        meta l4proto {{ tcp, udp }} th dport {port} drop"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
}

fn write_tun_chains(out: &mut String, x: &ChainCtx<'_>) {
    let cfg = x.cfg;
    let tproxy_mark_set = mark_set(cfg.tproxy_mark);
    let routing_mark_eq = mark_eq(cfg.routing_mark);
    let tun_name = sanitize_iface(&cfg.tun_name).unwrap_or("lave0");

    let _ = writeln!(out, "    chain tun_dispatch {{");
    x.quic_reject_bypass(out);
    let _ = writeln!(
        out,
        "        ip daddr {} {tproxy_mark_set} accept",
        x.fake_ip
    );
    x.bypasses(out);
    if cfg.block_quic_udp_443 {
        let _ = writeln!(out, "        udp dport 443 return");
    }
    let _ = writeln!(out, "        {tproxy_mark_set} accept");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);

    let _ = writeln!(out, "    chain prerouting_tun {{");
    let _ = writeln!(
        out,
        "        type filter hook prerouting priority mangle; policy accept;"
    );
    let _ = writeln!(out, "        iifname \"{tun_name}\" return");
    let _ = writeln!(out, "        {routing_mark_eq} return");
    let _ = writeln!(out, "        ct direction reply return");
    let _ = writeln!(
        out,
        "        fib daddr type {{ local, broadcast, multicast }} return"
    );
    x.ingress_gate(out);
    let _ = writeln!(out, "        th dport 53 return");
    if cfg.acl_mode != AclMode::All {
        x.quic_reject_bypass(out);
        let _ = writeln!(
            out,
            "        ip daddr {} {tproxy_mark_set} accept",
            x.fake_ip
        );
    }
    x.acl_dispatch(out, "tun_dispatch");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);

    let _ = writeln!(out, "    chain output_tun {{");
    let _ = writeln!(
        out,
        "        type route hook output priority mangle; policy accept;"
    );
    let _ = writeln!(out, "        oifname \"{tun_name}\" return");
    x.output_body(out, "{ tcp, udp }", &format!("{tproxy_mark_set} accept"));
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
}

fn write_redirect_chains(out: &mut String, x: &ChainCtx<'_>) {
    let cfg = x.cfg;
    // nft only accepts a port mapping in the same rule as the transport match.
    let redir_port = cfg.redir_port;
    let steer = format!("meta l4proto tcp redirect to :{redir_port}");

    let _ = writeln!(out, "    chain redirect_dispatch {{");
    let _ = writeln!(out, "        ip daddr {} {steer}", x.fake_ip);
    x.bypasses(out);
    let _ = writeln!(out, "        {steer}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);

    let _ = writeln!(out, "    chain prerouting_redirect {{");
    let _ = writeln!(
        out,
        "        type nat hook prerouting priority dstnat - 2; policy accept;"
    );
    let _ = writeln!(out, "        {} return", mark_eq(cfg.routing_mark));
    let _ = writeln!(out, "        meta l4proto != tcp return");
    let _ = writeln!(
        out,
        "        fib daddr type {{ local, broadcast, multicast }} return"
    );
    x.ingress_gate(out);
    let _ = writeln!(out, "        tcp dport 53 return");
    if cfg.acl_mode != AclMode::All {
        let _ = writeln!(out, "        ip daddr {} {steer}", x.fake_ip);
    }
    x.acl_dispatch(out, "redirect_dispatch");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);

    let _ = writeln!(out, "    chain output_redirect {{");
    let _ = writeln!(
        out,
        "        type nat hook output priority -100; policy accept;"
    );
    x.output_body(out, "tcp", &steer);
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);

    // Only redirected connections may reach the listener (a direct one would make laved
    // dial itself: `SO_ORIGINAL_DST` of an un-NATed socket is the router's own address).
    let _ = writeln!(out, "    chain input_guard {{");
    let _ = writeln!(
        out,
        "        type filter hook input priority filter - 5; policy accept;"
    );
    let _ = writeln!(out, "        tcp dport {redir_port} ct status dnat return");
    let _ = writeln!(out, "        tcp dport {redir_port} drop");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
}

/// Generates the matching Linux policy-routing (`ip rule` / `ip route`) commands for `lave-firewall.sh`.
pub fn render_ip_route_commands(cfg: &RouterConfig) -> Vec<String> {
    let mut cmds = Vec::new();
    let table = cfg.route_table;
    let mark = cfg.tproxy_mark & LAVE_MARK_MASK;
    let dual = cfg.ipv6_mode == Ipv6Mode::DualStack;

    match cfg.proxy_mode {
        ProxyMode::Tproxy => {
            cmds.push(format!(
                "ip -4 rule add fwmark 0x{mark:x}/0xffff table {table} pref 161"
            ));
            cmds.push(format!(
                "ip -4 route replace local 0.0.0.0/0 dev lo table {table}"
            ));
            if dual {
                cmds.push(format!(
                    "ip -6 rule add fwmark 0x{mark:x}/0xffff table {table} pref 161"
                ));
                cmds.push(format!(
                    "ip -6 route replace local ::/0 dev lo table {table}"
                ));
            }
        }
        ProxyMode::Tun => {
            let tun = sanitize_iface(&cfg.tun_name).unwrap_or("lave0");
            cmds.push(format!("ip link set dev {tun} mtu {} up", cfg.tun_mtu));
            cmds.push(format!("ip -4 addr replace {} dev {tun}", cfg.tun_ipv4));
            cmds.push(format!(
                "ip -4 rule add fwmark 0x{mark:x}/0xffff table {table} pref 161"
            ));
            cmds.push(format!(
                "ip -4 route replace default dev {tun} table {table}"
            ));
            if dual {
                cmds.push(format!("ip -6 addr replace {} dev {tun}", cfg.tun_ipv6));
                cmds.push(format!(
                    "ip -6 rule add fwmark 0x{mark:x}/0xffff table {table} pref 161"
                ));
                cmds.push(format!(
                    "ip -6 route replace default dev {tun} table {table}"
                ));
            }
        }
        ProxyMode::Redirect | ProxyMode::Mixed => {}
    }
    cmds
}
