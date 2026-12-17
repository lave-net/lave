//! Synthetic fixtures only (`fixture-only` secrets, example.com / 203.0.113.0/24 /
//! 198.51.100.0/24 / `2001:db8::/32`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::*;
use crate::profile::{CompiledRoutingProfile, NetworkKind};

const PIN: &str = "abababababababababababababababababababababababababababababababab";

fn import(sub: &str) -> SubscriptionImport {
    import_subscription(sub.as_bytes(), None).unwrap_or_else(|e| panic!("import failed: {e}"))
}

fn import_err(sub: &[u8]) -> String {
    import_subscription(sub, None).expect_err("import should fail")
}

fn compiled(i: &SubscriptionImport) -> CompiledRoutingProfile {
    let p = CompiledRoutingProfile::from_json_bytes(&i.profile).unwrap();
    p.validate_egress_nodes().unwrap();
    p
}

fn doc(i: &SubscriptionImport) -> Value {
    serde_json::from_slice(&i.profile).unwrap()
}

fn group_members(i: &SubscriptionImport, name: &str) -> Vec<String> {
    compiled(i).groups[name].proxies.clone()
}

fn route(
    p: &CompiledRoutingProfile,
    host: &str,
    ip: Option<&str>,
    country: Option<&str>,
) -> String {
    let ip: Option<IpAddr> = ip.map(|s| s.parse().unwrap());
    p.decide(
        host,
        443,
        NetworkKind::Tcp,
        ip,
        None,
        country,
        &HashMap::new(),
        &HashMap::new(),
    )
    .map_or_else(|e| format!("ERR {e}"), |r| r.name)
}

fn rule_labels(p: &CompiledRoutingProfile) -> Vec<String> {
    (0..p.rule_count())
        .map(|i| {
            format!(
                "{} -> {}",
                p.rule_label(i).unwrap(),
                p.rule_target(i).unwrap()
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// C1: every protocol the kernel dials is imported
// ---------------------------------------------------------------------------------------------

#[test]
fn c1_trojan_only_and_ss_only_lists_import() {
    let trojan = import(
        "trojan://fixture-only@us1.example.com:443?security=tls&sni=us1.example.com&type=tcp#US-1\n\
         trojan://fixture-only@us2.example.com?sni=us2.example.com#US-2\n",
    );
    let p = compiled(&trojan);
    assert_eq!(p.node_order, vec!["US-1", "US-2"]);
    assert_eq!(p.nodes["US-2"].port, 443);
    assert_eq!(p.nodes["US-1"].kind, "trojan");
    assert_eq!(trojan.report.nodes_by_type["trojan"], 2);

    // SIP002 base64 userinfo, obfs-local http plugin, legacy whole-link base64.
    let ss_list = "ss://YWVzLTI1Ni1nY206Zml4dHVyZS1vbmx5@198.51.100.21:8388#SG-AEAD\n\
        ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpmaXh0dXJlLW9ubHk@198.51.100.22:8389/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Ddl.example.com#SG-OBFS\n\
        ss://YWVzLTI1Ni1nY206Zml4dHVyZS1vbmx5QDE5OC41MS4xMDAuMjU6ODM4OA==#SG-LEGACY\n\
        ss://2022-blake3-aes-128-gcm:Zml4dHVyZS1vbmx5LWtleQ%3D%3D@example.com:8390#SG-2022\n";
    let b64 = base64_encode(ss_list.as_bytes());
    let ss = import(&b64);
    assert_eq!(ss.report.format, "uri-list-base64");
    let p = compiled(&ss);
    assert_eq!(p.node_order, vec!["SG-AEAD", "SG-OBFS", "SG-LEGACY"]);
    let obfs = &p.nodes["SG-OBFS"];
    assert_eq!(obfs.cipher.as_deref(), Some("chacha20-ietf-poly1305"));
    assert_eq!(obfs.plugin.as_deref(), Some("obfs"));
    assert_eq!(obfs.plugin_opts.as_ref().unwrap().host, "dl.example.com");
    assert_eq!(p.nodes["SG-LEGACY"].server, "198.51.100.25");
    assert_eq!(ss.report.omitted_node_count, 1);
    assert_eq!(ss.report.omitted_nodes[0].name, "SG-2022");
    assert!(ss.report.omitted_nodes[0].reason.contains("加密方式"));
}

#[test]
fn c1_socks5_landing_exit_is_kept_behind_its_dialer() {
    let yaml = format!(
        "proxies:\n\
         \x20 - {{name: HK, type: anytls, server: hk.example.com, port: 443, password: fixture-only, fingerprint: \"{PIN}\"}}\n\
         \x20 - {{name: Home, type: socks5, server: 203.0.113.50, port: 1080, username: fixture, password: fixture-only, dialer-proxy: HK}}\n\
         \x20 - {{name: Orphan, type: socks5, server: 203.0.113.51, port: 1080, username: fixture, password: fixture-only, dialer-proxy: Missing}}\n\
         \x20 - {{name: NoAuth, type: socks5, server: 203.0.113.52, port: 1080, dialer-proxy: HK}}\n"
    );
    let i = import(&yaml);
    let p = compiled(&i);
    assert_eq!(p.node_order, vec!["HK", "Home"]);
    assert_eq!(p.nodes["Home"].dialer_proxy.as_deref(), Some("HK"));
    let omitted: Vec<&str> = i
        .report
        .omitted_nodes
        .iter()
        .map(|o| o.name.as_str())
        .collect();
    assert_eq!(omitted, vec!["NoAuth", "Orphan"]);
    // A share link cannot declare a dialer, so plain SOCKS5 links are reported.
    let err = import_err(b"socks5://fixture:fixture-only@example.com:1080#S\n");
    assert!(err.contains("前置代理"), "{err}");
}

// ---------------------------------------------------------------------------------------------
// C2: a full Mihomo config keeps its groups, rules and providers (port of 织渡's converter)
// ---------------------------------------------------------------------------------------------

const FULL_CONFIG: &str = r#"mixed-port: 7890
ipv6: false
hosts:
  router.lan: 192.168.1.1
  "bad host": 1.2.3.4
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: [https://dns.alidns.com/dns-query, "quic://bad.example.com"]
  proxy-server-nameserver: [223.5.5.5]
proxies:
  - {name: "🇭🇰 HK 01", type: anytls, server: hk1.example.com, port: 443, password: fixture-only, fingerprint: "AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB"}
  - {name: "🇭🇰 HK 02", type: anytls, server: hk2.example.com, port: 443, password: fixture-only}
  - {name: "🇺🇸 US Trojan", type: trojan, server: us.example.com, port: 443, password: fixture-only}
  - {name: "🇺🇸 US WS", type: trojan, server: us2.example.com, port: 443, password: fixture-only, network: ws}
  - {name: "🇸🇬 SG SS", type: ss, server: 198.51.100.9, port: 8388, cipher: aes-256-gcm, password: fixture-only, udp: true, tfo: false}
  - {name: "🇰🇷 KR VMess", type: vmess, server: kr.example.com, port: 443, uuid: 00000000-0000-4000-8000-000000000001, alterId: 0, cipher: auto}
proxy-groups:
  - name: Proxy
    type: select
    proxies: [Auto, HK, "🇰🇷 KR VMess", DIRECT]
    icon: https://cdn.example.com/proxy.png
  - name: Auto
    type: url-test
    include-all: true
    exclude-filter: "(?i)trojan"
    url: https://www.gstatic.com/generate_204
    interval: 120
    tolerance: 80
  - {name: HK, type: fallback, include-all-proxies: true, filter: "(?i)hk"}
  - {name: KR, type: select, proxies: ["🇰🇷 KR VMess"]}
  - {name: Empty, type: select, proxies: [], empty-fallback: Proxy}
  - {name: LoopA, type: select, proxies: [LoopB, DIRECT]}
  - {name: LoopB, type: select, proxies: [LoopA, DIRECT]}
  - {name: Ads, type: select, proxies: [REJECT, DIRECT]}
rule-providers:
  ai:
    type: inline
    behavior: domain
    payload: ['+.openai.com', '*.claude.ai', 'exact.example.com', 'bad*.example.com']
  lan:
    type: inline
    behavior: ipcidr
    payload: ['203.0.113.0/24', 'not-a-cidr']
  apps:
    type: inline
    behavior: classical
    payload: ['DOMAIN-SUFFIX,app.example.com', 'IP-CIDR,198.51.100.0/24', 'PROCESS-NAME,curl']
  remote:
    type: http
    behavior: domain
    url: https://rules.example.com/remote.yaml
    path: ./remote.yaml
rules:
  - DOMAIN,ads.example.com,Ads
  - RULE-SET,ai,Auto
  - RULE-SET,apps,DIRECT,no-resolve
  - RULE-SET,remote,Ads
  - GEOSITE,category-ads-all,Ads
  - PROCESS-NAME,Telegram,Proxy
  - OR,((DOMAIN,a.example.com),(DOMAIN,b.example.com)),HK
  - AND,((NETWORK,UDP),(OR,((DST-PORT,443),(DST-PORT,8443)))),REJECT
  - NOT,((DOMAIN-SUFFIX,cn)),Proxy
  - DST-PORT,22/2222,DIRECT
  - DOMAIN-SUFFIX,kr.example.org,KR
  - DOMAIN-SUFFIX,vmess.example.org,🇰🇷 KR VMess
  - DOMAIN-SUFFIX,pass.example.org,PASS
  - RULE-SET,lan,DIRECT
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - MATCH,Proxy
  - DOMAIN,after-match.example.com,DIRECT
"#;

#[test]
#[allow(clippy::too_many_lines)]
fn c2_full_mihomo_config_keeps_groups_rules_and_providers() {
    let i = import(FULL_CONFIG);
    let p = compiled(&i);
    let r = &i.report;
    assert_eq!(r.format, "mihomo-yaml");
    assert_eq!(r.mode, "converted");
    assert_eq!(
        p.node_order,
        vec!["🇭🇰 HK 01", "🇭🇰 HK 02", "🇺🇸 US Trojan", "🇸🇬 SG SS"]
    );
    // Colon fingerprint normalized; pin-less AnyTLS uses system CA.
    assert_eq!(p.nodes["🇭🇰 HK 01"].fingerprint.as_deref(), Some(PIN));
    assert!(p.nodes["🇭🇰 HK 02"].fingerprint.is_none());
    assert_eq!(r.omitted_node_count, 2);
    assert!(r.omitted_nodes.iter().any(|o| o.kind == "trojan-ws"));
    assert!(r.omitted_nodes.iter().any(|o| o.kind == "vmess"));

    assert_eq!(
        p.group_order,
        vec![
            "Proxy", "Auto", "HK", "KR", "Empty", "LoopA", "LoopB", "Ads"
        ]
    );
    assert_eq!(group_members(&i, "Proxy"), vec!["Auto", "HK", "DIRECT"]);
    assert_eq!(
        group_members(&i, "Auto"),
        vec!["🇭🇰 HK 01", "🇭🇰 HK 02", "🇸🇬 SG SS"]
    );
    assert_eq!(p.groups["Auto"].kind, "url-test");
    assert_eq!(p.groups["Auto"].tolerance, Some(80.0));
    assert_eq!(p.groups["HK"].kind, "select", "fallback → ordered select");
    assert_eq!(group_members(&i, "HK"), vec!["🇭🇰 HK 01", "🇭🇰 HK 02"]);
    assert_eq!(group_members(&i, "KR"), vec!["REJECT"]);
    assert_eq!(group_members(&i, "Empty"), Vec::<String>::new());
    assert_eq!(p.groups["Empty"].empty_fallback.as_deref(), Some("Proxy"));
    // The member that closes the cycle is dropped from the first group (织渡 does the same).
    assert_eq!(group_members(&i, "LoopA"), vec!["DIRECT"], "cycle broken");
    assert_eq!(group_members(&i, "LoopB"), vec!["LoopA", "DIRECT"]);
    assert_eq!(
        p.groups["Proxy"].icon.as_deref(),
        Some("https://cdn.example.com/proxy.png")
    );

    let labels = rule_labels(&p);
    assert_eq!(
        labels,
        vec![
            "DOMAIN,ads.example.com -> Ads",
            "RULE-SET,ai -> Auto",
            "DOMAIN-SUFFIX,app.example.com -> DIRECT",
            "IP-CIDR,198.51.100.0/24 -> DIRECT",
            "DOMAIN,a.example.com -> HK",
            "DOMAIN,b.example.com -> HK",
            "NETWORK,udp & DST-PORT,443 -> REJECT",
            "NETWORK,udp & DST-PORT,8443 -> REJECT",
            "DST-PORT,22 -> DIRECT",
            "DST-PORT,2222 -> DIRECT",
            "DOMAIN-SUFFIX,kr.example.org -> KR",
            "DOMAIN-SUFFIX,vmess.example.org -> REJECT",
            "RULE-SET,lan -> DIRECT",
            "GEOIP,LAN -> DIRECT",
            "GEOIP,CN -> DIRECT",
            "MATCH -> Proxy",
        ]
    );
    // Inherited no-resolve on classical IP entries; GEOIP,CN ships empty for the host to fill.
    let d = doc(&i);
    assert_eq!(d["rules"][3]["atoms"][0]["noResolve"], json!(true));
    assert_eq!(d["geo"]["GEOIP:CN"], json!([]));
    assert_eq!(
        d["geo"]["GEOIP:LAN"].as_array().unwrap().len(),
        PRIVATE_CIDRS.len()
    );
    assert!(p.needs_cn_geo);
    assert!(
        d.get("zhidu").is_none(),
        "a local conversion is not a 织渡 release"
    );
    assert_eq!(
        d["providers"]["ai"]["values"],
        json!([
            "+.openai.com",
            "*.claude.ai",
            "exact.example.com",
            "bad*.example.com"
        ])
    );
    assert_eq!(d["providers"]["lan"]["values"], json!(["203.0.113.0/24"]));

    // Domestic traffic stays direct; the rest goes through the groups.
    assert_eq!(
        route(&p, "www.baidu.example", Some("223.5.5.5"), Some("CN")),
        "DIRECT"
    );
    assert_eq!(route(&p, "api.openai.com", None, None), "🇭🇰 HK 01");
    assert_eq!(
        route(&p, "x.example.net", Some("8.8.8.8"), Some("US")),
        "🇭🇰 HK 01"
    );
    assert_eq!(route(&p, "ads.example.com", None, None), "REJECT");

    assert_eq!(r.skipped_providers.len(), 1);
    assert_eq!(r.skipped_providers[0].name, "remote");
    assert_eq!(r.dropped_rules_by_type["GEOSITE"], 1);
    assert_eq!(r.dropped_rules_by_type["PROCESS-NAME"], 1);
    assert_eq!(r.dropped_rules_by_type["NOT"], 1);
    assert_eq!(r.dropped_rules_by_type["PASS"], 1);
    assert_eq!(r.dropped_rules_by_type["RULE-SET（未内联的规则集）"], 1);
    assert_eq!(r.dropped_rules_by_type["RULE-SET 条目 PROCESS-NAME"], 1);
    assert_eq!(r.groups_in, 8);
    assert_eq!(r.rules_in, 18);

    let settings = &d["settings"];
    assert_eq!(settings["hosts"], json!({ "router.lan": "192.168.1.1" }));
    assert_eq!(
        settings["dns"]["nameserver"],
        json!(["https://dns.alidns.com/dns-query"])
    );
    assert_eq!(settings["dns"]["default-nameserver"], json!(["223.5.5.5"]));
    assert_eq!(settings["ipv6"], json!(false));
}

#[test]
fn c2_missing_match_follows_mihomo_default_direct() {
    let yaml = "proxies:\n  - {name: A, type: trojan, server: a.example.com, port: 443, password: fixture-only}\n\
                proxy-groups:\n  - {name: P, type: select, proxies: [A]}\n\
                rules:\n  - DOMAIN-SUFFIX,a.example.org,P\n";
    let i = import(yaml);
    let p = compiled(&i);
    assert_eq!(p.final_target(), Some("DIRECT"));
    assert!(i.report.warnings.iter().any(|w| w.contains("MATCH")));
}

// ---------------------------------------------------------------------------------------------
// H1 / H2 / lows: merging into the current profile
// ---------------------------------------------------------------------------------------------

fn anytls_link(host: &str, name: &str) -> String {
    format!("anytls://fixture-only@{host}:443?sni={host}#{name}\n")
}

fn base_profile() -> Value {
    let node = |name: &str, host: &str| {
        json!({ "name": name, "type": "anytls", "server": host, "port": 443,
                "password": "fixture-pw", "sni": host, "alpn": ["h2"], "udp": true })
    };
    json!({
        "version": 1,
        "sourceSHA256": "0",
        "nodes": [
            node("HK-1", "hk1.example.com"),
            node("HK-2", "hk2.example.com"),
            node("US-1", "us1.example.com"),
            { "name": "Home", "type": "socks5", "server": "203.0.113.50", "port": 1080,
              "username": "fixture", "password": "fixture-pw", "dialer-proxy": "Auto" },
            { "name": "Gone-Landing", "type": "socks5", "server": "203.0.113.51", "port": 1080,
              "username": "fixture", "password": "fixture-pw", "dialer-proxy": "US-1" }
        ],
        "groups": [
            { "name": "Proxy", "type": "select", "proxies": ["Auto", "HK-1", "HK-2", "US-1", "Home", "DIRECT"] },
            { "name": "Auto", "type": "url-test", "proxies": ["HK-1", "HK-2", "US-1"], "tolerance": 50 },
            { "name": "香港", "type": "select", "proxies": ["HK-1", "HK-2"] },
            { "name": "US", "type": "select", "proxies": ["US-1"] },
            { "name": "Ads", "type": "select", "proxies": ["REJECT", "DIRECT"] },
            { "name": "Spare", "type": "select", "proxies": [], "empty-fallback": "Proxy" }
        ],
        "rules": [
            { "target": "US-1", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "direct-node.example", "noResolve": false }] },
            { "target": "Ads", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "ads.example.com", "noResolve": false }] },
            { "target": "DIRECT", "atoms": [{ "kind": "GEOIP", "value": "CN", "noResolve": false }] },
            { "target": "Proxy", "atoms": [] }
        ],
        "providers": {},
        "geo": { "GEOIP:CN": [] },
        "zhidu": {
            "schemaVersion": 1,
            "provider": "zhidu",
            "collectionName": "Fixture",
            "geoResources": { "cnCidrUrl": "https://rules.example.com/cn.list" }
        }
    })
}

#[test]
fn h1_merge_replaces_in_place_and_only_extends_all_node_groups() {
    let base = serde_json::to_vec(&base_profile()).unwrap();
    // HK-1 stays, HK-2 and US-1 vanish, JP-1 is new.
    let sub = format!(
        "{}{}",
        anytls_link("hk1-new.example.com", "HK-1"),
        anytls_link("jp1.example.com", "JP-1")
    );
    let i = import_subscription(sub.as_bytes(), Some(&base)).unwrap();
    assert_eq!(i.report.mode, "merged");
    let p = compiled(&i);
    // In place by name, landing exit behind a group kept, orphaned landing exit reported.
    assert_eq!(p.node_order, vec!["HK-1", "Home", "JP-1"]);
    assert_eq!(p.nodes["HK-1"].server, "hk1-new.example.com");
    assert!(
        i.report
            .omitted_nodes
            .iter()
            .any(|o| o.name == "Gone-Landing" && o.reason.contains("US-1"))
    );
    // Groups that held every node get the new one after their last node; DIRECT stays last.
    assert_eq!(
        group_members(&i, "Proxy"),
        vec!["Auto", "HK-1", "Home", "JP-1", "DIRECT"]
    );
    assert_eq!(group_members(&i, "Auto"), vec!["HK-1", "JP-1"]);
    // Region / reject / empty-fallback groups are not handed every node.
    assert_eq!(group_members(&i, "香港"), vec!["HK-1"]);
    assert_eq!(group_members(&i, "Ads"), vec!["REJECT", "DIRECT"]);
    assert_eq!(group_members(&i, "Spare"), Vec::<String>::new());
    assert_eq!(p.groups["Spare"].empty_fallback.as_deref(), Some("Proxy"));
    // US lost its only node and there is no new US node: REJECT, reported.
    assert_eq!(group_members(&i, "US"), vec!["REJECT"]);
    assert!(i.report.warnings.iter().any(|w| w.contains("REJECT")));
    // H2: the rule aimed at the vanished node is removed instead of the whole profile
    // falling back to a default one.
    assert_eq!(p.rule_count(), 3);
    assert_eq!(i.report.dropped_rules_by_type["目标节点已下线"], 1);
    assert_eq!(route(&p, "ads.example.com", None, None), "REJECT");
    // 织渡 metadata (and its CN list URL) survive the refresh.
    let z = p.zhidu.as_ref().expect("zhidu kept");
    assert_eq!(z.collection_name.as_deref(), Some("Fixture"));
    assert_eq!(z.cn_cidr_url(), "https://rules.example.com/cn.list");
    assert_eq!(
        z.omitted_nodes.len(),
        1,
        "omissions now describe this subscription"
    );
}

#[test]
fn h1_region_group_whose_nodes_were_all_renamed_is_refilled_by_region() {
    let base = serde_json::to_vec(&base_profile()).unwrap();
    let sub = format!(
        "{}{}{}",
        anytls_link("hk1.example.com", "🇭🇰 香港 01 ✨"),
        anytls_link("us1.example.com", "US-1"),
        anytls_link("jp1.example.com", "🇯🇵 日本 01")
    );
    let i = import_subscription(sub.as_bytes(), Some(&base)).unwrap();
    assert_eq!(group_members(&i, "香港"), vec!["🇭🇰 香港 01 ✨"]);
    assert_eq!(group_members(&i, "US"), vec!["US-1"]);
}

#[test]
fn h1_refresh_is_stable_and_merging_into_default_profile_keeps_direct_last() {
    let first = import(&format!(
        "{}{}",
        anytls_link("a.example.com", "A"),
        anytls_link("b.example.com", "B")
    ));
    let sub = format!(
        "{}{}",
        anytls_link("b.example.com", "B"),
        anytls_link("c.example.com", "C")
    );
    let second = import_subscription(sub.as_bytes(), Some(&first.profile)).unwrap();
    assert_eq!(
        group_members(&second, "Proxy"),
        vec!["Auto", "B", "C", "DIRECT"]
    );
    assert_eq!(group_members(&second, "Auto"), vec!["B", "C"]);
    // The same subscription again changes nothing but the source hash.
    let third = import_subscription(sub.as_bytes(), Some(&second.profile)).unwrap();
    assert_eq!(third.profile, second.profile);
}

#[test]
fn h2_invalid_result_is_an_error_not_a_default_profile() {
    let mut notes = Notes::default();
    notes.warn("x");
    let bad = br#"{"version":1,"sourceSHA256":"0","nodes":[],"groups":[],"rules":[{"target":"Missing","atoms":[]}],"providers":{},"geo":{}}"#;
    let err = finish(bad, ImportReport::default(), notes).unwrap_err();
    assert!(
        err.contains("已保留原配置") && err.contains("Missing"),
        "{err}"
    );

    // A base that cannot be parsed is reported, and the subscription gets a default profile.
    let i =
        import_subscription(anytls_link("a.example.com", "A").as_bytes(), Some(b"{oops")).unwrap();
    assert_eq!(i.report.mode, "default-profile");
    assert!(
        i.report
            .warnings
            .iter()
            .any(|w| w.contains("当前配置无法解析"))
    );
}

#[test]
fn m5_merge_is_linear_for_5000_nodes_and_300_groups() {
    let mut nodes = Vec::new();
    let mut sub = String::new();
    for n in 0..5000 {
        let name = format!("N{n:04}");
        nodes.push(json!({ "name": name, "type": "anytls", "server": format!("n{n}.example.com"),
                           "port": 443, "password": "fixture-pw", "sni": "n.example.com", "alpn": ["h2"] }));
        sub.push_str(&anytls_link(&format!("n{n}.example.com"), &name));
    }
    let all: Vec<String> = (0..5000).map(|n| format!("N{n:04}")).collect();
    let mut groups = vec![json!({ "name": "G000", "type": "select", "proxies": all })];
    for g in 1..300 {
        let members: Vec<String> = (0..40)
            .map(|k| format!("N{:04}", (g * 17 + k) % 5000))
            .collect();
        groups.push(json!({ "name": format!("G{g:03}"), "type": "url-test", "proxies": members }));
    }
    let base = json!({ "version": 1, "sourceSHA256": "0", "nodes": nodes, "groups": groups,
                       "rules": [{ "target": "G000", "atoms": [] }], "providers": {}, "geo": {} });
    let base = serde_json::to_vec(&base).unwrap();
    let started = Instant::now();
    let i = import_subscription(sub.as_bytes(), Some(&base)).unwrap();
    let elapsed = started.elapsed();
    let p = compiled(&i);
    assert_eq!(p.nodes.len(), 5000);
    assert_eq!(p.groups.len(), 300);
    assert_eq!(p.groups["G001"].proxies.len(), 40);
    // The quadratic merge took ~7 s in release for this size; the linear one is milliseconds
    // (generous bound for unoptimized test builds on a busy machine).
    assert!(elapsed < Duration::from_secs(20), "merge took {elapsed:?}");
}

// ---------------------------------------------------------------------------------------------
// H3: AnyTLS link variants and encodings
// ---------------------------------------------------------------------------------------------

#[test]
fn h3_anytls_link_variants() {
    let sub = "\u{feff}ANYTLS://fixture-only@hk.example.com/?sni=real.example.com#Slash\n\
               anytls://fixture-only@[2001:db8::615]:8964/?insecure=1#V6\n\
               anytls://fixture-only@jp.example.com:443?sni=jp.example.com&fp=chrome#uTLS\n\
               anytls://user:fxpw1@us.example.com:443?hpkp=AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB#Pinned\n\
               anytls://fixture-only@sg.example.com:443?hpkp=c3BraS1waW4tbm90LWEtY2VydA%3D%3D#SPKI\n\
               anytls://fixture-only@kr.example.com:443?fp=nothex#Bad\n";
    let i = import(sub);
    let p = compiled(&i);
    assert_eq!(p.node_order, vec!["Slash", "V6", "uTLS", "Pinned"]);
    let slash = &p.nodes["Slash"];
    assert_eq!(slash.port, 443, "port defaults to 443");
    assert_eq!(slash.sni.as_deref(), Some("real.example.com"));
    assert_eq!(p.nodes["V6"].server, "2001:db8::615");
    assert_eq!(p.nodes["V6"].port, 8964);
    assert_eq!(p.nodes["V6"].skip_cert_verify, Some(true));
    let utls = &p.nodes["uTLS"];
    assert!(
        utls.fingerprint.is_none(),
        "fp=chrome is not a certificate pin"
    );
    assert_eq!(utls.client_fingerprint.as_deref(), Some("chrome"));
    let pinned = &p.nodes["Pinned"];
    assert_eq!(
        pinned.password.as_deref(),
        Some("fxpw1"),
        "user:pass@ → pass"
    );
    assert_eq!(pinned.fingerprint.as_deref(), Some(PIN));
    let reasons: Vec<(&str, &str)> = i
        .report
        .omitted_nodes
        .iter()
        .map(|o| (o.name.as_str(), o.reason.as_str()))
        .collect();
    assert_eq!(reasons.len(), 2);
    assert!(reasons[0].0 == "SPKI" && reasons[0].1.contains("hpkp"));
    assert!(reasons[1].0 == "Bad" && reasons[1].1.contains("fp"));
}

#[test]
fn h3_base64_bodies_with_bom_wrapping_and_concatenated_chunks() {
    let a = anytls_link("a.example.com", "A");
    let b = anytls_link("b.example.com", "B");
    // Two separately padded chunks back to back on one line, CRLF, BOM in front.
    let mut first = a.clone();
    while first.len().is_multiple_of(3) {
        first.push('\n');
    }
    let body = format!(
        "\u{feff}{}{}\r\n",
        base64_encode(first.as_bytes()),
        base64_encode(b.as_bytes())
    );
    assert!(base64_encode(first.as_bytes()).ends_with('='));
    assert_eq!(compiled(&import(&body)).node_order, vec!["A", "B"]);

    // A comment header above a Base64 body (with the word `proxies` in it).
    let with_header = format!(
        "# proxies: generated by panel\n{}",
        base64_encode(a.as_bytes())
    );
    assert_eq!(compiled(&import(&with_header)).node_order, vec!["A"]);

    // URL-safe alphabet without padding, wrapped at 76 columns.
    let long: String = (0..20)
        .map(|n| anytls_link(&format!("h{n}.example.com"), &format!("H{n}")))
        .collect();
    let encoded = base64_encode(long.as_bytes())
        .replace('+', "-")
        .replace('/', "_")
        .replace('=', "");
    let mut wrapped = String::new();
    for line in encoded.as_bytes().chunks(76) {
        wrapped.push_str(std::str::from_utf8(line).unwrap());
        wrapped.push('\n');
    }
    assert_eq!(compiled(&import(&wrapped)).nodes.len(), 20);
}

#[test]
fn h3_block_style_yaml_proxies_only() {
    let yaml = format!(
        "proxies:\n  - name: \"HK block\"\n    type: anytls\n    server: hk.example.com\n    port: 443\n    password: fixture-only\n    alpn:\n      - h2\n    fingerprint: \"{PIN}\"\n  - name: TR\n    type: trojan\n    server: tr.example.com\n    port: \"8443\"\n    password: fixture-only\n    udp: true\n"
    );
    let i = import(&yaml);
    assert_eq!(i.report.format, "mihomo-proxies");
    assert_eq!(i.report.mode, "default-profile");
    let p = compiled(&i);
    assert_eq!(p.node_order, vec!["HK block", "TR"]);
    assert_eq!(p.nodes["TR"].port, 8443);
    assert_eq!(
        p.nodes["HK block"].alpn.as_deref(),
        Some(&["h2".to_owned()][..])
    );
}

// ---------------------------------------------------------------------------------------------
// H4: reasons instead of a generic "no AnyTLS nodes"
// ---------------------------------------------------------------------------------------------

#[test]
fn h4_error_pages_and_api_errors_are_named() {
    let html = import_err(
        b"<!DOCTYPE html><html><head><title>403 Forbidden</title></head><body>no</body></html>",
    );
    assert!(
        html.contains("网页") && html.contains("403 Forbidden"),
        "{html}"
    );
    let json_err = import_err(br#"{"status":"fail","message":"subscription expired"}"#);
    assert!(json_err.contains("subscription expired"), "{json_err}");
    let singbox = import_err(br#"{"outbounds":[{"type":"anytls"}]}"#);
    assert!(singbox.contains("sing-box"), "{singbox}");
    let surge = import_err(b"[General]\nloglevel = notify\n\n[Proxy]\nA = trojan, a.example.com, 443, password=fixture-only\n");
    assert!(surge.contains("Surge"), "{surge}");
    let quanx = import_err(b"[general]\nnetwork_check_url = http://example.com\n\n[server_local]\ntrojan = a.example.com:443, password=fixture-only, tag=A\n");
    assert!(quanx.contains("Quantumult X"), "{quanx}");
    assert!(import_err(b"  \n\t").contains("为空"));
    let unsupported = import_err(b"vmess://e30=\nhysteria2://fixture-only@h.example.com:443#H2\n");
    assert!(
        unsupported.contains("Hysteria2") || unsupported.contains("hysteria2"),
        "{unsupported}"
    );
    assert!(
        unsupported.contains("AnyTLS"),
        "names the supported protocols: {unsupported}"
    );
}

#[test]
fn h4_inspect_reports_kept_and_skipped_nodes() {
    let report = crate::resources::inspect_external_resource(
        "subscription",
        b"trojan://fixture-only@a.example.com:443#A\nvless://00000000-0000-4000-8000-000000000002@b.example.com:443#B\n",
    );
    assert!(report.valid);
    assert_eq!(report.node_count, 1);
    assert_eq!(report.skipped_count, 1);
    assert!(
        report.summary.contains("略过 1 个节点"),
        "{}",
        report.summary
    );
    assert!(report.summary.contains("VLESS"), "{}", report.summary);

    let invalid =
        crate::resources::inspect_external_resource("subscription", b"<html><body>x</body></html>");
    assert!(!invalid.valid);
    assert!(invalid.summary.contains("网页"));
}

#[test]
fn h4_profile_errors_carry_reasons() {
    let missing = br#"{"version":1,"sourceSHA256":"0","nodes":[],"groups":[{"name":"G","type":"select","proxies":["Nope"]}],"rules":[{"target":"G","atoms":[]}],"providers":{},"geo":{}}"#;
    let reason = CompiledRoutingProfile::from_json_bytes_explained(missing).unwrap_err();
    assert!(reason.contains("Nope"), "{reason}");
    let kind = br#"{"version":1,"sourceSHA256":"0","nodes":[{"name":"V","type":"vmess","server":"v.example.com","port":443}],"groups":[],"rules":[{"target":"DIRECT","atoms":[]}],"providers":{},"geo":{}}"#;
    let reason = CompiledRoutingProfile::from_json_bytes_explained(kind).unwrap_err();
    assert!(reason.contains("vmess"), "{reason}");
}

// ---------------------------------------------------------------------------------------------
// M1–M4
// ---------------------------------------------------------------------------------------------

#[test]
fn m1_inline_yaml_quoting_comments_and_escapes() {
    let yaml = r#"proxies:
  - {name: "JP 03, IEPL", type: anytls, server: jp3.example.com, port: 443, password: "fx,only"}
  - {name: "JP 05", type: anytls, server: jp5.example.com, port: 443, password: fixture-only}  # comment
  - {name: "\U0001F1FA\U0001F1F8 US escaped", type: anytls, server: us.example.com, port: 443, password: fixture-only}
  - {name: 'SG it''s', type: anytls, server: sg.example.com, port: 443, password: fixture-only}
  - {name: "US {VIP}", type: anytls, server: us7.example.com, port: 443, password: fixture-only}
"#;
    let p = compiled(&import(yaml));
    assert_eq!(
        p.node_order,
        vec![
            "JP 03, IEPL",
            "JP 05",
            "🇺🇸 US escaped",
            "SG it's",
            "US {VIP}"
        ]
    );
    assert_eq!(p.nodes["JP 03, IEPL"].password.as_deref(), Some("fx,only"));
    assert_eq!(p.nodes["JP 05"].password.as_deref(), Some("fixture-only"));
}

#[test]
fn m2_colon_fingerprints_are_accepted_by_the_kernel_parser() {
    let colon = "AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB";
    assert_eq!(
        crate::anytls::parse_cert_fingerprint_hex(colon).unwrap(),
        crate::anytls::parse_cert_fingerprint_hex(PIN).unwrap()
    );
    assert!(crate::anytls::parse_cert_fingerprint_hex("AB:AB").is_err());
    assert!(crate::anytls::parse_cert_fingerprint_hex(&colon.replace(':', "-")).is_err());
}

#[test]
fn m3_reserved_and_mass_duplicate_names_are_renamed_not_fatal() {
    let mut sub = String::new();
    for name in ["DIRECT", "REJECT", "Proxy", "Auto", "Proxy"] {
        sub.push_str(&anytls_link("r.example.com", name));
    }
    for _ in 0..1200 {
        sub.push_str(&anytls_link("d.example.com", "HK"));
    }
    let i = import(&sub);
    let p = compiled(&i);
    assert_eq!(p.nodes.len(), 1205);
    assert_eq!(
        &p.node_order[..6],
        &[
            "DIRECT #2",
            "REJECT #2",
            "Proxy #2",
            "Auto #2",
            "Proxy #3",
            "HK"
        ]
    );
    assert!(p.nodes.contains_key("HK #1200"));
    assert!(i.report.warnings.iter().any(|w| w.contains("自动编号")));
}

#[test]
fn m4_lave_json_passthrough_is_egress_validated() {
    let good = serde_json::to_vec(&base_profile()).unwrap();
    let i = import_subscription(&good, None).unwrap();
    assert_eq!(i.profile, good, "valid profiles pass through byte-for-byte");
    assert_eq!(i.report.format, "zhidu-lave-json");
    assert_eq!(i.report.mode, "passthrough");

    let mut bad = base_profile();
    bad["nodes"][0] =
        json!({ "name": "HK-1", "type": "trojan", "server": "t.example.com", "port": 443 });
    let err = import_subscription(&serde_json::to_vec(&bad).unwrap(), None).unwrap_err();
    assert!(err.contains("HK-1") && err.contains("缺少密码"), "{err}");

    let mut fallback = base_profile();
    fallback["groups"][1]["type"] = json!("fallback");
    let err = import_subscription(&serde_json::to_vec(&fallback).unwrap(), None).unwrap_err();
    assert!(err.contains("fallback"), "{err}");
}

// ---------------------------------------------------------------------------------------------
// Lows
// ---------------------------------------------------------------------------------------------

#[test]
fn low_one_invalid_byte_no_longer_rejects_the_subscription() {
    let mut sub = anytls_link("a.example.com", "A").into_bytes();
    sub.extend_from_slice(b"anytls://fixture-only@b.example.com:443?sni=b.example.com#B\xff\n");
    let i = import_subscription(&sub, None).unwrap();
    assert_eq!(compiled(&i).nodes.len(), 2);
    assert!(i.report.warnings.iter().any(|w| w.contains("UTF-8")));

    // A credential that lost bytes is refused instead of being used garbled.
    let mut bad = anytls_link("a.example.com", "A").into_bytes();
    bad.extend_from_slice(b"anytls://fixture\xffonly@b.example.com:443#B\n");
    let i = import_subscription(&bad, None).unwrap();
    assert_eq!(compiled(&i).node_order, vec!["A"]);
    assert_eq!(i.report.omitted_nodes[0].name, "B");
}

#[test]
fn low_nfc_and_nfd_twins_are_one_name() {
    let sub = "anytls://fixture-only@n1.example.com:443#Caf%C3%A9\n\
               anytls://fixture-only@n2.example.com:443#Cafe%CC%81\n";
    let p = compiled(&import(sub));
    assert_eq!(p.node_order, vec!["Café", "Café #2"]);
}

#[test]
#[allow(clippy::too_many_lines)]
fn complex_airport_mihomo_features_and_edge_cases() {
    let yaml = r#"
proxies:
  - name: "官网: example.com"
    type: anytls
    server: info.example.com
    port: 443
    password: fixture-only
    sni: info.example.com
  - name: "剩余流量 99GB"
    type: anytls
    server: info2.example.com
    port: 443
    password: fixture-only
    sni: info2.example.com
  - name: "HK(IEPL) 01"
    type: anytls
    server: hk1.example.com
    port: 8443
    password: fixture-only
    sni: hk1.example.com
    fingerprint: chrome
    udp: "true"
  - name: "JP SS 01"
    type: ss
    server: jp1.example.com
    port: 10001
    cipher: aes-256-gcm
    password: fixture-only
    plugin: simple-obfs
    plugin-opts:
      mode: http
      host: bing.com
    ip-version: dual
    udp-over-tcp-version: 2
    udp: "true"
  - name: "LocalS5"
    type: socks5
    server: 198.51.100.10
    port: 1080
    username: user1
    password: fixture-only
    dialer-proxy: "HK(IEPL) 01"
  - name: "LocalS5"
    type: anytls
    server: dup.example.com
    port: 443
    password: fixture-only
    sni: dup.example.com
  - name: "BadTlsS5"
    type: socks5
    server: 198.51.100.12
    port: 1080
    username: user2
    password: fixture-only
    dialer-proxy: "HK(IEPL) 01"
    tls: true

proxy-groups:
  - name: "🚀 节点选择"
    type: select
    include-all: true
    filter: "^(?!.*(官网|流量|到期)).*$"
    exclude-type: "ss"
  - name: "🛑 广告拦截"
    type: select
    proxies:
      - REJECT-DROP
      - DIRECT

dns:
  nameserver:
    - "https://dns.alidns.com/dns-query#DIRECT"
    - "https://1.1.1.1/dns-query#🚀 节点选择"

rules:
  - "DOMAIN-SUFFIX,ads.example.com,🛑 广告拦截"
  - "IP-CIDR,198.51.100.0/24,DIRECT,src"
  - "MATCH,🚀 节点选择"
"#;

    let imported = import(yaml);
    let profile = compiled(&imported);

    // BadTlsS5 rejected, duplicate LocalS5 omitted without crashing, SS with simple-obfs accepted.
    assert!(profile.nodes.contains_key("HK(IEPL) 01"));
    assert!(profile.nodes.contains_key("JP SS 01"));
    assert!(profile.nodes.contains_key("LocalS5"));
    assert_eq!(profile.nodes["LocalS5"].kind, "socks5");
    assert!(!profile.nodes.contains_key("BadTlsS5"));
    assert!(
        imported
            .report
            .omitted_nodes
            .iter()
            .any(|o| o.name == "BadTlsS5" && o.reason.contains("TLS"))
    );

    // Negative lookahead filter strips info nodes; exclude-type: ss strips JP SS 01.
    let main = &profile.groups["🚀 节点选择"];
    assert!(main.proxies.iter().any(|m| m == "HK(IEPL) 01"));
    assert!(!main.proxies.iter().any(|m| m.contains("官网")));
    assert!(!main.proxies.iter().any(|m| m.contains("流量")));
    assert!(!main.proxies.iter().any(|m| m == "JP SS 01"));

    // REJECT-DROP is preserved rather than degrading to [DIRECT].
    let ads = &profile.groups["🛑 广告拦截"];
    assert_eq!(ads.proxies.first().map(String::as_str), Some("REJECT"));

    // DoH `#group` tag stripped cleanly.
    let dns = profile
        .dns_settings
        .as_ref()
        .and_then(|s| s.dns.as_ref())
        .expect("dns settings");
    let ns = dns
        .normal
        .as_ref()
        .map(crate::profile::OneOrManyStrings::values)
        .unwrap_or_default();
    assert!(ns.iter().any(|s| s == "https://dns.alidns.com/dns-query"));
    assert!(!ns.iter().any(|s| s.contains('#')));
}

#[test]
fn sip008_json_and_legacy_ss_password_special_chars() {
    let sip008 = r#"{
        "version": 1,
        "servers": [
            {
                "id": "1",
                "remarks": "Tokyo SIP008",
                "server": "jp.example.com",
                "server_port": 8388,
                "password": "fixture-pw",
                "method": "chacha20-ietf-poly1305"
            }
        ]
    }"#;
    let p1 = compiled(&import(sip008));
    assert_eq!(p1.node_order, vec!["Tokyo SIP008"]);

    let p2 = compiled(&import(&base64_encode(sip008.as_bytes())));
    assert_eq!(p2.node_order, vec!["Tokyo SIP008"]);

    // Legacy ss://<base64(method:password@host:port)> where password contains `#`, `?`, `/`.
    let raw_userinfo = "aes-256-gcm:p#a?s/s@ss.example.com:8388";
    let link = format!(
        "ss://{}#SpecialPass\n",
        base64_encode(raw_userinfo.as_bytes())
    );
    let p3 = compiled(&import(&link));
    assert_eq!(p3.node_order, vec!["SpecialPass"]);
    let node = &p3.nodes["SpecialPass"];
    assert_eq!(node.server, "ss.example.com");
    assert_eq!(node.port, 8388);
    assert_eq!(node.password.as_deref(), Some("p#a?s/s"));
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn parity_mihomo_and_zhidu_native_routing_v1() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/lave-routing-v1.json")).unwrap();
    let mut source = fixture["source"].clone();
    source["proxies"] = json!([base_profile()["nodes"][0]]);
    let result = import(&serde_yaml_ng::to_string(&source).unwrap());
    assert!(
        result.report.dropped_rules_by_type.is_empty(),
        "{:?}",
        result.report.dropped_rules_by_type
    );
    let local = compiled(&result);
    let wire = json!({"version":1,"sourceSHA256":"fixture","nodes":[],"groups":[],
        "providers":{},"geo":{},"rules":fixture["compiledRules"]});
    let delivered =
        CompiledRoutingProfile::from_json_bytes(&serde_json::to_vec(&wire).unwrap()).unwrap();
    for profile in [&local, &delivered] {
        let empty = HashMap::new();
        let latencies = HashMap::new();
        for case in fixture["cases"].as_array().unwrap() {
            let host = case[0].as_str().unwrap();
            let port = u16::try_from(case[1].as_u64().unwrap()).unwrap();
            let network = NetworkKind::parse(case[2].as_str().unwrap()).unwrap();
            let route = profile
                .decide(host, port, network, None, None, None, &empty, &latencies)
                .unwrap_or_else(|e| panic!("{case} should not resolve DNS: {e}"));
            assert_eq!(route.name, case[3], "{case}");
        }
    }
}

#[test]
fn exact_group_name_wins_over_builtin_alias() {
    let source = json!({
        "proxies": [base_profile()["nodes"][0]],
        "proxy-groups": [
            {"name":"direct","type":"select","proxies":["REJECT"]},
            {"name":"Parent","type":"select","proxies":["direct", "reject"]}
        ],
        "rules": ["MATCH,direct"]
    });
    let sub = import(&serde_yaml_ng::to_string(&source).unwrap());
    assert_eq!(group_members(&sub, "Parent"), ["direct", "REJECT"]);
    assert_eq!(doc(&sub)["rules"][0]["target"], "direct");
}
