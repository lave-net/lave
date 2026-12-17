//! AUDIT: routing-core correctness regressions. Each test fails on the audited code.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use lave_core::profile::CompiledRoutingProfile;
use lave_core::socks::SocksTarget;
use lave_runtime::{TunnelRouter, TunnelRouterOptions, UdpEgress};

const PROFILE: &[u8] = br#"{
    "version": 1,
    "sourceSHA256": "audit-routing",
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
        { "target": "REJECT", "atoms": [{ "kind": "DOMAIN", "value": "mask.icloud.com", "noResolve": false }] },
        { "target": "Proxy", "atoms": [] }
    ],
    "providers": {},
    "geo": {},
    "settings": { "dns": { "enable": true, "enhanced-mode": "fake-ip" } }
}"#;

fn router(opts: TunnelRouterOptions) -> Arc<TunnelRouter> {
    let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(PROFILE).unwrap());
    Arc::new(TunnelRouter::new(profile, opts).unwrap())
}

/// `src_ip(...)` / `SRC-IP-CIDR` rules compile but the router never fills
/// `WrlQuery::src_ip`, so per-device rules are silently ignored.
#[tokio::test]
async fn audit_src_ip_rules_must_apply_to_the_requesting_client() {
    let r = router(TunnelRouterOptions {
        mode: "rules".into(),
        wrl_rules: Some("version 1\nrule src_ip(192.168.1.50/32) -> direct\n".to_owned()),
        ..TunnelRouterOptions::default()
    });
    let target = SocksTarget::from_host_port("203.0.113.9", 3478).unwrap();
    let client = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
    let (_, egress) = r
        .resolve_udp_egress_for_client(&target, Some(client))
        .await
        .expect("route decision");
    r.stop();
    assert!(
        matches!(egress, UdpEgress::Direct { .. }),
        "client 192.168.1.50 matched `src_ip(192.168.1.50/32) -> direct` but was routed to {egress:?}"
    );
}

/// The route cache must not hand one client's decision to another when `src_ip` rules exist:
/// a module rule that does not match the first client falls through to the (cached) profile
/// decision, which must not be reused for the client the rule does match.
#[tokio::test]
async fn src_ip_decisions_are_cached_per_client() {
    let r = router(TunnelRouterOptions {
        mode: "rules".into(),
        external_resources_json: Some(
            serde_json::json!({
                "extraWrl": "version 1\n# module: lan-direct\nrule src_ip(192.168.1.50/32) -> direct\n"
            })
            .to_string(),
        ),
        ..TunnelRouterOptions::default()
    });
    let target = SocksTarget::from_host_port("203.0.113.9", 3478).unwrap();
    let other = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 51));
    let client = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
    let mut seen = Vec::new();
    for ip in [other, client, other, client] {
        let (_, egress) = r
            .resolve_udp_egress_for_client(&target, Some(ip))
            .await
            .expect("route decision");
        seen.push(matches!(egress, UdpEgress::Direct { .. }));
    }
    r.stop();
    assert_eq!(
        seen,
        [false, true, false, true],
        "per-client decisions leaked through the cache"
    );
}

/// The DNS NXDOMAIN shortcut consults only the user WRL and the profile, skipping
/// enabled rule-sets/modules that the real routing path evaluates first.
#[test]
fn audit_nxdomain_shortcut_must_respect_rule_set_overrides() {
    let bundle = serde_json::json!({
        "ruleSets": [{
            "id": "allow-relay",
            "name": "Allow iCloud Private Relay",
            "action": "direct",
            "content": "DOMAIN,mask.icloud.com\n"
        }]
    })
    .to_string();
    let r = router(TunnelRouterOptions {
        mode: "rules".into(),
        external_resources_json: Some(bundle),
        ..TunnelRouterOptions::default()
    });
    let nx = r.should_nxdomain_dns("mask.icloud.com");
    r.stop();
    assert!(
        !nx,
        "an enabled rule-set routes mask.icloud.com DIRECT, yet DNS answers NXDOMAIN"
    );
}

/// Reject rules in every layer still produce NXDOMAIN, and an address rule ahead of them (which
/// cannot be evaluated before the name is answered) does not hide them.
#[test]
fn nxdomain_shortcut_sees_reject_in_every_layer() {
    let bundle = serde_json::json!({
        "extraWrl": "version 1\n# module: block\nrule domain(module-blocked.example) -> reject\n",
        "ruleSets": [{
            "id": "block",
            "name": "Block",
            "action": "reject",
            "content": "DOMAIN,set-blocked.example\n"
        }]
    })
    .to_string();
    let r = router(TunnelRouterOptions {
        mode: "rules".into(),
        wrl_rules: Some("version 1\nrule ip(203.0.113.0/24) -> direct\n".to_owned()),
        external_resources_json: Some(bundle),
        ..TunnelRouterOptions::default()
    });
    let verdicts = [
        r.should_nxdomain_dns("module-blocked.example"),
        r.should_nxdomain_dns("set-blocked.example"),
        r.should_nxdomain_dns("mask.icloud.com"),
        r.should_nxdomain_dns("allowed.example"),
    ];
    r.stop();
    assert_eq!(verdicts, [true, true, true, false]);
}

/// Shadowsocks AEAD nodes with `udp: false` or omitted `udp` (common in Clash/Mihomo airport
/// exports with `plugin: obfs`) must still relay Discord Voice / UDP datagrams cleanly, and
/// chained `socks5` (`udp: true`) over such a Shadowsocks node must also succeed; meanwhile
/// explicit `udp: false` on AnyTLS/Trojan/SOCKS5 must reject and record a visible `UDP-NO-SUPPORT`
/// entry in telemetry `recent_flows`.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn shadowsocks_udp_and_no_support_observability() {
    let profile_json = serde_json::json!({
        "version": 1,
        "sourceSHA256": "audit-ss-udp",
        "nodes": [
            {
                "name": "SS-False",
                "type": "ss",
                "server": "127.0.0.1",
                "port": 8388,
                "cipher": "aes-128-gcm",
                "password": "pw",
                "plugin": "obfs",
                "plugin-opts": { "mode": "http", "host": "cdn.example.invalid" },
                "udp": false
            },
            {
                "name": "SS-Omitted",
                "type": "ss",
                "server": "127.0.0.1",
                "port": 8389,
                "cipher": "aes-128-gcm",
                "password": "pw"
            },
            {
                "name": "Chained-Home",
                "type": "socks5",
                "server": "127.0.0.1",
                "port": 1080,
                "username": "u",
                "password": "p",
                "dialer-proxy": "SS-False",
                "udp": true
            },
            {
                "name": "Conditional",
                "type": "socks5",
                "server": "127.0.0.1",
                "port": 1083,
                "username": "u",
                "password": "p",
                "dialer-proxy": "Discord",
                "udp": true
            },
            {
                "name": "Chained-Omitted",
                "type": "socks5",
                "server": "127.0.0.1",
                "port": 1082,
                "username": "u",
                "password": "p",
                "dialer-proxy": "SS-False"
            },
            {
                "name": "Chained-TcpOnly",
                "type": "socks5",
                "server": "127.0.0.1",
                "port": 1081,
                "username": "u",
                "password": "p",
                "dialer-proxy": "SS-False",
                "udp": false
            },
            {
                "name": "AnyTls-Omitted",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 443,
                "password": "pw",
                "sni": "anytls.example",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            },
            {
                "name": "AnyTls-Disabled",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 444,
                "password": "pw",
                "sni": "anytls2.example",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "udp": false
            }
        ],
        "groups": [
            {
                "name": "Discord",
                "type": "select",
                "proxies": [
                    "SS-False",
                    "SS-Omitted",
                    "Chained-Home",
                    "Chained-TcpOnly",
                    "AnyTls-Omitted",
                    "AnyTls-Disabled"
                ]
            }
        ],
        "rules": [
            {
                "target": "Discord",
                "atoms": [
                    { "kind": "NETWORK", "value": "udp", "noResolve": false },
                    { "kind": "IP-CIDR", "value": "104.29.0.0/16", "noResolve": true },
                    { "kind": "DST-PORT", "value": "19300-19399", "noResolve": false }
                ]
            },
            { "target": "DIRECT", "atoms": [] }
        ],
        "providers": {},
        "geo": {},
        "settings": { "dns": { "enable": true, "enhanced-mode": "fake-ip" } }
    });
    let profile = Arc::new(
        CompiledRoutingProfile::from_json_bytes(profile_json.to_string().as_bytes()).unwrap(),
    );
    let r = Arc::new(
        TunnelRouter::new(
            profile,
            TunnelRouterOptions {
                mode: "rules".into(),
                ..TunnelRouterOptions::default()
            },
        )
        .unwrap(),
    );
    let select = |choice: &str| {
        let mut choices = std::collections::HashMap::new();
        choices.insert("Discord".to_owned(), choice.to_owned());
        r.update_live_config(TunnelRouterOptions {
            mode: "rules".into(),
            choices,
            ..TunnelRouterOptions::default()
        })
        .unwrap();
    };
    let voice_target = SocksTarget::from_host_port("104.29.136.159", 19321).unwrap();

    // Diagnostics must reflect local eligibility, including the current
    // parent, without issuing test connections or creating flow records.
    for (name, allowed) in [
        ("SS-False", true),
        ("SS-Omitted", true),
        ("Chained-Home", true),
        ("Chained-TcpOnly", false),
        ("Chained-Omitted", false),
        ("AnyTls-Omitted", true),
        ("AnyTls-Disabled", false),
        ("Conditional", true),
        ("unknown", false),
    ] {
        assert_eq!(r.udp_relay_allowed(name), allowed, "{name}");
    }

    // 1. SS with udp: false -> still allowed
    let (_, egress) = r
        .resolve_udp_egress(&voice_target)
        .await
        .expect("SS with udp:false should allow UDP relay");
    assert!(matches!(egress, UdpEgress::Shadowsocks { hop: None, .. }));

    // 2. SS with omitted udp -> allowed
    select("SS-Omitted");
    let (_, egress) = r
        .resolve_udp_egress(&voice_target)
        .await
        .expect("SS with omitted udp should allow UDP relay");
    assert!(matches!(egress, UdpEgress::Shadowsocks { hop: None, .. }));

    // 3. Chained SOCKS5 (udp: true) over SS (udp: false) -> allowed
    select("Chained-Home");
    assert!(!r.udp_relay_allowed("Conditional"));
    let (_, egress) = r
        .resolve_udp_egress(&voice_target)
        .await
        .expect("Chained SOCKS5 with udp:true over SS should allow UDP relay");
    assert!(matches!(
        egress,
        UdpEgress::Shadowsocks { hop: Some(_), .. }
    ));

    // 4. Chained SOCKS5 (udp: false) -> rejected with visible UDP-NO-SUPPORT telemetry
    select("Chained-TcpOnly");
    assert!(r.resolve_udp_egress(&voice_target).await.is_err());

    // 5. AnyTLS with omitted udp -> allowed
    select("AnyTls-Omitted");
    assert!(r.udp_relay_allowed("Conditional"));
    let (_, egress) = r
        .resolve_udp_egress(&voice_target)
        .await
        .expect("AnyTLS with omitted udp should default to enabled");
    assert!(matches!(egress, UdpEgress::AnyTls { .. }));

    // 6. AnyTLS with explicit udp: false -> rejected with visible UDP-NO-SUPPORT telemetry
    select("AnyTls-Disabled");
    assert!(!r.udp_relay_allowed("Conditional"));
    assert!(r.resolve_udp_egress(&voice_target).await.is_err());

    let flows = r.recent_flows_snapshot();
    assert!(
        flows
            .iter()
            .any(|f| f.action == "UDP-NO-SUPPORT" && f.exit == "AnyTls-Disabled"),
        "expected UDP-NO-SUPPORT flow entry for AnyTls-Disabled, got: {flows:?}"
    );
    r.stop();
}
