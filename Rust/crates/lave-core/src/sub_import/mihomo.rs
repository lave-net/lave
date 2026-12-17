//! Clash / Mihomo YAML → Lave profile, ported from 织渡's `laveProfileFromMihomo`
//! (`lib/delivery/lave-profile.ts`) so a local import routes like the same release delivered by
//! 织渡: per-protocol node checks, `select`/`url-test` groups (`fallback`/`load-balance` become
//! ordered `select`, empty groups `empty-fallback` or `REJECT`), cycle removal, rules compiled in
//! declaration order with inline classical providers expanded in place, `no-resolve`, geo keys,
//! `GEOIP,CN` shipped empty for the host to fill, and DNS/hosts sanitized for `RuntimeDns`.
//!
//! Additions over the TypeScript original, all of which only keep more of a working config:
//! `include-all*` / `filter` / `exclude-*` group members, `OR` (and `AND` over `OR`) expanded into
//! consecutive rules, `DST-PORT,a/b` alternatives, `PASS` rules skipped instead of rejected, a
//! missing `MATCH` becoming Mihomo's implicit `MATCH,DIRECT`, numeric YAML scalars accepted where
//! Mihomo accepts them, and every omission reported.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::{Map, Value, json};

use super::{
    ImportReport, NameAllocator, Notes, PRIVATE_CIDRS, SkippedProvider, canon_name, truthy,
};
use crate::profile::safe_icon_url;

const DEFAULT_ANYTLS_ALPN: [&str; 2] = ["h2", "http/1.1"];
const SS_CIPHERS: [&str; 3] = ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"];
const SS_FIELDS: [&str; 15] = [
    "name",
    "type",
    "server",
    "port",
    "password",
    "cipher",
    "plugin",
    "plugin-opts",
    "udp",
    "ip-version",
    "udp-over-tcp-version",
    "fast-open",
    "client-fingerprint",
    "interface-name",
    "routing-mark",
];
/// Shadowsocks keys 织渡 rejects but that change nothing while switched off (`tfo: false`, …).
const SS_FIELDS_IF_DISABLED: [&str; 6] = [
    "tfo",
    "udp-over-tcp",
    "mptcp",
    "smux",
    "tls",
    "skip-cert-verify",
];
const MAX_PREDICATE_DEPTH: usize = 64;
const ALLOWED_ATOM_KINDS: [&str; 10] = [
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
    "GEOIP",
    "NETWORK",
    "DST-PORT",
    "RULE-SET",
];
/// Largest number of rules one logical (`OR` / `AND` over `OR`) rule may expand into.
const MAX_DNF_CLAUSES: usize = 32;
const DEFAULT_BOOTSTRAP_DNS: [&str; 2] = ["223.5.5.5", "119.29.29.29"];
const DEFAULT_NAMESERVERS: [&str; 2] = [
    "https://dns.alidns.com/dns-query",
    "https://doh.pub/dns-query",
];

// ---------------------------------------------------------------------------------------------
// Document parsing
// ---------------------------------------------------------------------------------------------

fn has_top_level_key(text: &str, key: &str) -> bool {
    text.lines().any(|l| {
        l.strip_prefix(key)
            .is_some_and(|rest| rest.trim_start().starts_with(':'))
    })
}

/// Parses a Clash/Mihomo document (YAML, or its JSON form). `Ok(None)` when the text is not one.
pub(super) fn parse_document(
    text: &str,
    notes: &mut Notes,
) -> Result<Option<Map<String, Value>>, String> {
    let json_like = text.starts_with('{');
    if !json_like
        && !has_top_level_key(text, "proxies")
        && !has_top_level_key(text, "proxy-providers")
    {
        return Ok(None);
    }
    match serde_yaml_ng::from_str::<serde_yaml_ng::Value>(text) {
        Ok(mut yaml) => {
            if yaml.apply_merge().is_err() {
                notes.warn("YAML 中有无法展开的 `<<` 合并键，已按原样读取");
            }
            let Value::Object(doc) = yaml_to_json(yaml) else {
                return Ok(None);
            };
            if json_like && !doc.contains_key("proxies") {
                return Ok(None);
            }
            let no_proxies = doc
                .get("proxies")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty);
            if no_proxies && doc.get("proxy-providers").is_some_and(Value::is_object) {
                return Err("这份配置只通过 proxy-providers 引用远程节点，Lave 无法离线展开；请使用机场提供的完整 Clash/Mihomo 或通用（Base64/URI）订阅链接".to_owned());
            }
            Ok(Some(doc))
        }
        Err(e) => {
            let salvaged = salvage_inline_proxies(text);
            if salvaged.is_empty() {
                return Err(format!("Clash/Mihomo 配置解析失败：{e}"));
            }
            notes.warn(format!(
                "YAML 整体解析失败（{e}），已逐行提取 {} 个节点，策略组与规则未导入",
                salvaged.len()
            ));
            let mut doc = Map::new();
            doc.insert(
                "proxies".to_owned(),
                Value::Array(salvaged.into_iter().map(Value::Object).collect()),
            );
            Ok(Some(doc))
        }
    }
}

/// Last resort for documents a YAML parser rejects: each `- {name: …, type: …}` line on its own.
fn salvage_inline_proxies(text: &str) -> Vec<Map<String, Value>> {
    text.lines()
        .filter_map(|line| {
            let item = line.trim().strip_prefix('-')?.trim();
            if !item.starts_with('{') {
                return None;
            }
            let yaml = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(item).ok()?;
            match yaml_to_json(yaml) {
                Value::Object(map) if map.contains_key("type") => Some(map),
                _ => None,
            }
        })
        .collect()
}

fn yaml_to_json(value: serde_yaml_ng::Value) -> Value {
    use serde_yaml_ng::Value as Y;
    match value {
        Y::Null => Value::Null,
        Y::Bool(b) => Value::Bool(b),
        Y::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::from(i)
            } else if let Some(u) = n.as_u64() {
                Value::from(u)
            } else {
                n.as_f64()
                    .and_then(serde_json::Number::from_f64)
                    .map_or(Value::Null, Value::Number)
            }
        }
        Y::String(s) => Value::String(s),
        Y::Sequence(seq) => Value::Array(seq.into_iter().map(yaml_to_json).collect()),
        Y::Mapping(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let key = match k {
                    Y::String(s) => s,
                    Y::Number(n) => n.to_string(),
                    Y::Bool(b) => b.to_string(),
                    _ => continue,
                };
                out.insert(key, yaml_to_json(v));
            }
            Value::Object(out)
        }
        Y::Tagged(tagged) => yaml_to_json(tagged.value),
    }
}

/// `proxies` + `proxy-groups` + non-empty `rules`: converted as a whole profile.
pub(super) fn is_full_config(doc: &Map<String, Value>) -> bool {
    doc.get("proxy-groups").is_some_and(Value::is_array)
        && doc
            .get("rules")
            .and_then(Value::as_array)
            .is_some_and(|r| !r.is_empty())
}

pub(super) fn proxy_maps(doc: &Map<String, Value>) -> Vec<Map<String, Value>> {
    doc.get("proxies")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_object).cloned().collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// Field helpers
// ---------------------------------------------------------------------------------------------

/// A non-empty string field; numbers are accepted as text the way Mihomo's decoder does.
fn text(p: &Map<String, Value>, key: &str) -> Option<String> {
    match p.get(key)? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn port(p: &Map<String, Value>) -> Option<u16> {
    match p.get("port")? {
        Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
    .filter(|p| *p != 0)
}

fn string_list(p: &Map<String, Value>, key: &str) -> Option<Vec<String>> {
    match p.get(key)? {
        Value::Array(items) => {
            let out: Vec<String> = items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            (!out.is_empty() && out.len() == items.len() && out.iter().all(|s| !s.is_empty()))
                .then_some(out)
        }
        Value::String(s) => {
            let out: Vec<String> = s
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            (!out.is_empty()).then_some(out)
        }
        _ => None,
    }
}

/// Mihomo accepts `AB:CD:…` and plain hex; Lave stores the plain lowercase form.
pub(super) fn normalize_cert_fingerprint(raw: &str) -> Option<String> {
    let compact: String = raw
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    (compact.len() == 64 && compact.bytes().all(|b| b.is_ascii_hexdigit())).then_some(compact)
}

fn is_disabled(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Object(m) => m.get("enabled").and_then(truthy) != Some(true),
        _ => truthy(value) == Some(false),
    }
}

fn has_bad_chars(values: &[&str]) -> bool {
    values.iter().any(|v| v.contains('\u{fffd}'))
}

/// Lave-ready node (without `name`) for one Mihomo proxy, or `(type, reason)` why it cannot be
/// used. SOCKS5 nodes come back as candidates; their `dialer-proxy` is resolved by the caller.
#[allow(clippy::too_many_lines)]
pub(super) fn convert_proxy(
    p: &Map<String, Value>,
) -> Result<Map<String, Value>, (String, String)> {
    let kind = p
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_ascii_lowercase();
    let fail = |k: &str, reason: &str| Err((k.to_owned(), reason.to_owned()));
    let server = text(p, "server");
    let port = port(p);
    let password = text(p, "password");
    let mut node = Map::new();
    match kind.as_str() {
        "ss" => {
            let cipher = p
                .get("cipher")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase)
                .map(|c| {
                    if c == "chacha20-poly1305" {
                        "chacha20-ietf-poly1305".to_owned()
                    } else {
                        c
                    }
                });
            let Some(cipher) = cipher.filter(|c| SS_CIPHERS.contains(&c.as_str())) else {
                return fail(
                    "ss",
                    "Lave 暂不支持此 Shadowsocks 加密方式（仅 AEAD：aes-128-gcm / aes-256-gcm / chacha20-ietf-poly1305）",
                );
            };
            let (Some(server), Some(port), Some(password)) = (server, port, password) else {
                return fail("ss", "Shadowsocks 节点缺少地址、端口或密码");
            };
            let opts = p.get("plugin-opts");
            let plugin_name = p.get("plugin").and_then(Value::as_str);
            let http_obfs = matches!(plugin_name, Some("obfs" | "simple-obfs" | "obfs-local"))
                && opts.and_then(Value::as_object).is_some_and(|o| {
                    o.get("mode").and_then(Value::as_str) == Some("http")
                        && o.get("host")
                            .and_then(Value::as_str)
                            .is_some_and(|h| h.len() <= 253 && is_valid_lave_domain(h))
                        && o.keys().all(|k| k == "mode" || k == "host")
                });
            if (p.contains_key("plugin") || opts.is_some()) && !http_obfs {
                return fail("ss", "Lave 暂不支持此 Shadowsocks 插件配置（仅 obfs http）");
            }
            if p.iter().any(|(k, v)| {
                let allowed = SS_FIELDS.contains(&k.as_str())
                    || (SS_FIELDS_IF_DISABLED.contains(&k.as_str()) && is_disabled(v));
                !allowed
            }) {
                return fail("ss", "Lave 暂不支持此 Shadowsocks 传输配置");
            }
            if has_bad_chars(&[&server, &password]) {
                return fail("ss", "节点地址或密码含无效字符（订阅编码不是 UTF-8）");
            }
            node.insert("type".into(), "ss".into());
            node.insert("server".into(), server.into());
            node.insert("port".into(), port.into());
            node.insert("password".into(), password.into());
            node.insert("cipher".into(), cipher.into());
            if http_obfs {
                let host = opts
                    .and_then(|o| o.get("host"))
                    .cloned()
                    .unwrap_or_default();
                node.insert("plugin".into(), "obfs".into());
                node.insert(
                    "plugin-opts".into(),
                    json!({ "mode": "http", "host": host }),
                );
            }
            if let Some(udp) = p.get("udp").and_then(truthy) {
                node.insert("udp".into(), udp.into());
            }
        }
        "anytls" => {
            let raw_fp = p.get("fingerprint").and_then(Value::as_str);
            let fingerprint = raw_fp.and_then(normalize_cert_fingerprint);
            let migrated_client_fp = raw_fp
                .filter(|f| fingerprint.is_none() && is_utls_client_fingerprint(f))
                .map(|f| f.trim().to_ascii_lowercase());
            let sni = text(p, "sni")
                .or_else(|| text(p, "servername"))
                .or_else(|| server.clone());
            let alpn = string_list(p, "alpn").unwrap_or_else(|| {
                DEFAULT_ANYTLS_ALPN
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect()
            });
            let (Some(server), Some(port), Some(password), Some(sni)) =
                (server, port, password, sni)
            else {
                return fail("anytls", "AnyTLS 节点缺少 Lave 必需的地址、端口或密码字段");
            };
            if has_bad_chars(&[&server, &password, &sni]) {
                return fail(
                    "anytls",
                    "节点地址、SNI 或密码含无效字符（订阅编码不是 UTF-8）",
                );
            }
            node.insert("type".into(), "anytls".into());
            node.insert("server".into(), server.into());
            node.insert("port".into(), port.into());
            node.insert("password".into(), password.into());
            node.insert("sni".into(), sni.into());
            node.insert("alpn".into(), alpn.into());
            if let Some(fp) = fingerprint {
                node.insert("fingerprint".into(), fp.into());
            } else if p.get("skip-cert-verify").and_then(truthy) == Some(true) {
                node.insert("skip-cert-verify".into(), true.into());
            }
            if let Some(v) = text(p, "client-fingerprint").or(migrated_client_fp) {
                node.insert("client-fingerprint".into(), v.into());
            }
            if let Some(v) = text(p, "client-metadata") {
                node.insert("client-metadata".into(), v.into());
            }
            if let Some(udp) = p.get("udp").and_then(truthy) {
                node.insert("udp".into(), udp.into());
            }
        }
        "trojan" => {
            let network =
                text(p, "network").map_or_else(|| "tcp".to_owned(), |n| n.to_ascii_lowercase());
            if network != "tcp" {
                return Err((
                    format!("trojan-{network}"),
                    format!("Lave 暂不支持 Trojan {network} 传输"),
                ));
            }
            if p.get("reality-opts").is_some_and(Value::is_object) {
                return fail("trojan", "Lave 暂不支持 Trojan Reality");
            }
            if p.get("ss-opts").is_some_and(|v| !is_disabled(v)) {
                return fail("trojan", "Lave 暂不支持 Trojan-Go 的 Shadowsocks 加密层");
            }
            let sni = text(p, "sni")
                .or_else(|| text(p, "servername"))
                .or_else(|| server.clone());
            let raw_fp = p.get("fingerprint").and_then(Value::as_str);
            let fingerprint = raw_fp.and_then(normalize_cert_fingerprint);
            let migrated_client_fp = raw_fp
                .filter(|f| fingerprint.is_none() && is_utls_client_fingerprint(f))
                .map(|f| f.trim().to_ascii_lowercase());
            let (Some(server), Some(port), Some(password), Some(sni)) =
                (server, port, password, sni)
            else {
                return fail("trojan", "Trojan 节点缺少 Lave 必需的地址、端口或密码字段");
            };
            if has_bad_chars(&[&server, &password, &sni]) {
                return fail(
                    "trojan",
                    "节点地址、SNI 或密码含无效字符（订阅编码不是 UTF-8）",
                );
            }
            node.insert("type".into(), "trojan".into());
            node.insert("server".into(), server.into());
            node.insert("port".into(), port.into());
            node.insert("password".into(), password.into());
            node.insert("sni".into(), sni.into());
            if let Some(alpn) = string_list(p, "alpn") {
                node.insert("alpn".into(), alpn.into());
            }
            if let Some(fp) = fingerprint {
                node.insert("fingerprint".into(), fp.into());
            }
            if let Some(skip) = p.get("skip-cert-verify").and_then(truthy) {
                node.insert("skip-cert-verify".into(), skip.into());
            }
            if let Some(v) = text(p, "client-fingerprint").or(migrated_client_fp) {
                node.insert("client-fingerprint".into(), v.into());
            }
            if let Some(udp) = p.get("udp").and_then(truthy) {
                node.insert("udp".into(), udp.into());
            }
        }
        "socks5" => {
            if p.get("tls").and_then(truthy) == Some(true) {
                return fail("socks5", "Lave 暂不支持 SOCKS5 over TLS");
            }
            let user = text(p, "username");
            let dialer = text(p, "dialer-proxy");
            let (Some(server), Some(port), Some(user), Some(password), Some(dialer)) =
                (server, port, user, password, dialer)
            else {
                return fail("socks5", "SOCKS5 出口缺少 Lave 必需的认证或前置拨号代理");
            };
            if user.len() > 255 || password.len() > 255 {
                return fail("socks5", "SOCKS5 出口缺少 Lave 必需的认证或前置拨号代理");
            }
            if has_bad_chars(&[&server, &user, &password]) {
                return fail("socks5", "SOCKS5 节点地址或凭据含无效字符");
            }
            node.insert("type".into(), "socks5".into());
            node.insert("server".into(), server.into());
            node.insert("port".into(), port.into());
            node.insert("username".into(), user.into());
            node.insert("password".into(), password.into());
            node.insert(
                "dialer-proxy".into(),
                canon_name(&dialer).into_owned().into(),
            );
            if let Some(udp) = p.get("udp").and_then(truthy) {
                node.insert("udp".into(), udp.into());
            }
        }
        other => {
            let shown = if other.is_empty() { "unknown" } else { other };
            let label = super::uri::protocol_label(shown);
            return Err((shown.to_owned(), format!("Lave 暂不支持 {label} 协议")));
        }
    }
    Ok(node)
}

fn node_kind(node: &Map<String, Value>) -> &str {
    node.get("type").and_then(Value::as_str).unwrap_or_default()
}

fn is_utls_client_fingerprint(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "chrome"
            | "firefox"
            | "safari"
            | "ios"
            | "android"
            | "edge"
            | "360"
            | "qq"
            | "random"
            | "randomized"
    )
}

fn has_invalid_fingerprint(p: &Map<String, Value>) -> bool {
    p.get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("anytls") || t.eq_ignore_ascii_case("trojan"))
        && p.get("fingerprint")
            .and_then(Value::as_str)
            .is_some_and(|f| {
                let t = f.trim();
                !t.is_empty()
                    && normalize_cert_fingerprint(t).is_none()
                    && !is_utls_client_fingerprint(t)
            })
}

/// Normalizes Mihomo/Clash built-in policy aliases into Lave's `DIRECT`/`REJECT` targets.
fn normalize_builtin_policy(name: &str, targets: &HashSet<String>) -> Option<&'static str> {
    if targets.contains(name) {
        return None;
    }
    match name.trim().to_ascii_uppercase().as_str() {
        "DIRECT" | "COMPATIBLE" => Some("DIRECT"),
        "REJECT" | "REJECT-DROP" | "REJECT-NO-DROP" | "REJECT-TINYGIF" => Some("REJECT"),
        _ => None,
    }
}

/// Keeps SOCKS5 chained exits whose `dialer-proxy` resolves to a kept node, a group or another
/// kept SOCKS5 exit (in any order), reporting the rest. Returns the names that were kept.
fn resolve_socks5(
    candidates: Vec<(String, Map<String, Value>)>,
    valid_targets: &mut HashSet<String>,
    notes: &mut Notes,
) -> HashMap<String, Map<String, Value>> {
    let mut kept = HashMap::new();
    let mut remaining = candidates;
    loop {
        let before = remaining.len();
        remaining.retain(|(name, node)| {
            let dialer = node
                .get("dialer-proxy")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if valid_targets.contains(dialer) && !kept.contains_key(name) {
                valid_targets.insert(name.clone());
                kept.insert(name.clone(), node.clone());
                false
            } else {
                true
            }
        });
        if remaining.len() == before {
            break;
        }
    }
    for (name, _) in remaining {
        notes.omit(&name, "socks5", "SOCKS5 出口引用的前置代理未写入 Lave");
    }
    kept
}

/// Nodes of a node-only subscription (proxies-only YAML or URI list) in source order. Unlike a
/// full config, nothing references these names yet, so duplicates and names taken by built-in
/// policies or the target profile's groups are renamed (`HK #2`) instead of dropped.
pub(super) fn nodes_for_list(
    proxies: Vec<Map<String, Value>>,
    reserved_groups: &HashSet<String>,
    notes: &mut Notes,
) -> Vec<Map<String, Value>> {
    let mut names = NameAllocator::with_reserved(reserved_groups.iter().cloned());
    let mut first_final: HashMap<String, String> = HashMap::new();
    let mut ordered: Vec<(String, Map<String, Value>)> = Vec::with_capacity(proxies.len());
    let mut renamed: Vec<(String, String)> = Vec::new();
    let mut downgraded_pins = 0usize;
    for proxy in proxies {
        let raw_name = text(&proxy, "name")
            .map(|n| canon_name(&n).into_owned())
            .unwrap_or_default();
        let display = if raw_name.is_empty() {
            match (text(&proxy, "server"), port(&proxy)) {
                (Some(s), Some(p)) => format!("{s}:{p}"),
                (Some(s), None) => s,
                _ => "未命名节点".to_owned(),
            }
        } else {
            raw_name.clone()
        };
        match convert_proxy(&proxy) {
            Err((kind, reason)) => notes.omit(&display, &kind, reason),
            Ok(mut node) => {
                if has_invalid_fingerprint(&proxy) {
                    downgraded_pins += 1;
                }
                let name = names.allocate(&display);
                if name != display {
                    renamed.push((display.clone(), name.clone()));
                }
                first_final.entry(display).or_insert_with(|| name.clone());
                node.insert("name".into(), name.clone().into());
                ordered.push((name, node));
            }
        }
    }
    report_renames(&renamed, notes);
    report_downgraded_pins(downgraded_pins, notes);

    let mut valid: HashSet<String> = reserved_groups.clone();
    let mut socks = Vec::new();
    for (name, node) in &mut ordered {
        if node_kind(node) == "socks5" {
            if let Some(Value::String(dialer)) = node.get_mut("dialer-proxy")
                && let Some(mapped) = first_final.get(dialer.as_str())
            {
                dialer.clone_from(mapped);
            }
            socks.push((name.clone(), node.clone()));
        } else {
            valid.insert(name.clone());
        }
    }
    let kept_socks = resolve_socks5(socks, &mut valid, notes);
    ordered
        .into_iter()
        .filter(|(name, node)| node_kind(node) != "socks5" || kept_socks.contains_key(name))
        .map(|(_, node)| node)
        .collect()
}

fn report_renames(renamed: &[(String, String)], notes: &mut Notes) {
    if let Some((from, to)) = renamed.first() {
        notes.warn(format!(
            "{} 个节点重名或与策略组/内置策略同名，已自动编号（如「{}」→「{}」）",
            renamed.len(),
            super::truncate_chars(from, 30),
            super::truncate_chars(to, 34)
        ));
    }
}

fn report_downgraded_pins(count: usize, notes: &mut Notes) {
    if count > 0 {
        notes.warn(format!(
            "{count} 个节点的 fingerprint 不是 SHA-256 证书指纹，已改用系统证书校验（与织渡一致）"
        ));
    }
}

// ---------------------------------------------------------------------------------------------
// Full config conversion
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
struct Group {
    name: String,
    url_test: bool,
    proxies: Vec<String>,
    empty_fallback: Option<String>,
    url: Option<String>,
    interval: Option<i64>,
    tolerance: Option<f64>,
    icon: Option<String>,
}

/// Converts a full Mihomo config (`proxies` + `proxy-groups` + `rules`).
#[allow(clippy::too_many_lines, clippy::similar_names)] // `nodes` / `notes`
pub(super) fn convert_full(
    doc: &Map<String, Value>,
    sha: &str,
    notes: &mut Notes,
) -> Result<(Vec<u8>, ImportReport), String> {
    let raw_proxies = proxy_maps(doc);
    let raw_groups: Vec<&Map<String, Value>> = doc
        .get("proxy-groups")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_object).collect())
        .unwrap_or_default();
    let group_name = |g: &Map<String, Value>| text(g, "name").map(|n| canon_name(&n).into_owned());
    let group_names: HashSet<String> = raw_groups
        .iter()
        .filter_map(|g| group_name(g))
        .filter(|n| n != "DIRECT" && n != "REJECT")
        .collect();

    // Nodes, in declaration order; SOCKS5 exits once their dialer is known.
    let mut seen: HashSet<String> = ["DIRECT", "REJECT"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let mut transport: HashMap<String, Map<String, Value>> = HashMap::new();
    let mut socks_candidates = Vec::new();
    let mut declared: Vec<String> = Vec::with_capacity(raw_proxies.len());
    let mut downgraded_pins = 0usize;
    for proxy in &raw_proxies {
        let Some(name) = text(proxy, "name").map(|n| canon_name(&n).into_owned()) else {
            let kind = proxy
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            notes.omit("未命名节点", kind, "节点缺少名称");
            continue;
        };
        if seen.contains(&name) || group_names.contains(&name) {
            let kind = proxy
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            notes.omit(&name, kind, "节点名称重复或与策略组冲突");
            continue;
        }
        match convert_proxy(proxy) {
            Err((kind, reason)) => notes.omit(&name, &kind, reason),
            Ok(mut node) => {
                node.insert("name".into(), name.clone().into());
                seen.insert(name.clone());
                declared.push(name.clone());
                if node_kind(&node) == "socks5" {
                    socks_candidates.push((name, node));
                } else {
                    if has_invalid_fingerprint(proxy) {
                        downgraded_pins += 1;
                    }
                    transport.insert(name, node);
                }
            }
        }
    }
    report_downgraded_pins(downgraded_pins, notes);
    let mut dialer_targets: HashSet<String> = transport.keys().cloned().collect();
    dialer_targets.extend(group_names.iter().cloned());
    // A SOCKS5 candidate whose name duplicates an earlier one is dropped like any duplicate.
    let mut socks_seen = HashSet::new();
    let socks_candidates: Vec<_> = socks_candidates
        .into_iter()
        .filter(|(name, _)| {
            if socks_seen.insert(name.clone()) {
                true
            } else {
                notes.omit(name, "socks5", "节点名称重复或与策略组冲突");
                false
            }
        })
        .collect();
    let mut kept_socks = resolve_socks5(socks_candidates, &mut dialer_targets, notes);
    let mut nodes: Vec<Map<String, Value>> = Vec::with_capacity(declared.len());
    for name in &declared {
        if let Some(node) = transport.remove(name).or_else(|| kept_socks.remove(name)) {
            nodes.push(node);
        }
    }

    // Groups.
    let mut valid_targets: HashSet<String> = ["DIRECT", "REJECT"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    valid_targets.extend(
        nodes
            .iter()
            .filter_map(|n| n.get("name").and_then(Value::as_str).map(str::to_owned)),
    );
    let mut unique_groups: Vec<(String, &Map<String, Value>)> = Vec::new();
    for g in &raw_groups {
        let Some(name) = group_name(g) else {
            notes.warn("有策略组缺少名称，已忽略");
            continue;
        };
        if !valid_targets.insert(name.clone()) {
            notes.warn(format!("策略组「{name}」与节点或其他策略组重名，已忽略"));
            continue;
        }
        unique_groups.push((name, g));
    }
    let node_names_in_order: Vec<String> = nodes
        .iter()
        .filter_map(|n| n.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect();
    let node_types: HashMap<&str, &str> = nodes
        .iter()
        .filter_map(|n| Some((n.get("name")?.as_str()?, node_kind(n))))
        .collect();
    let mut groups: Vec<Group> = Vec::with_capacity(unique_groups.len());
    let mut rejected_groups: Vec<String> = Vec::new();
    for (name, g) in &unique_groups {
        let kind = g.get("type").and_then(Value::as_str).unwrap_or("select");
        if kind == "relay" {
            notes.warn(format!(
                "策略组「{name}」是 relay 链式代理，Lave 按普通 select 处理（只经过所选的一跳）"
            ));
        }
        if g.get("use").is_some() || g.get("include-all-providers").and_then(truthy) == Some(true) {
            notes.warn(format!(
                "策略组「{name}」引用了 proxy-providers，远程节点无法离线展开，已忽略"
            ));
        }
        let mut raw_members: Vec<String> = g
            .get("proxies")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| match v {
                        Value::String(s) if !s.is_empty() => Some(canon_name(s).into_owned()),
                        Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        raw_members.extend(include_all_members(
            name,
            g,
            &node_names_in_order,
            &node_types,
            notes,
        ));
        let mut members = Vec::with_capacity(raw_members.len());
        let mut member_set = HashSet::with_capacity(raw_members.len());
        for m in raw_members {
            let resolved = normalize_builtin_policy(&m, &valid_targets)
                .map(str::to_owned)
                .unwrap_or(m);
            if &resolved != name
                && valid_targets.contains(&resolved)
                && member_set.insert(resolved.clone())
            {
                members.push(resolved);
            }
        }
        let empty_fallback = text(g, "empty-fallback")
            .map(|f| {
                let c = canon_name(&f).into_owned();
                normalize_builtin_policy(&c, &valid_targets)
                    .map(str::to_owned)
                    .unwrap_or(c)
            })
            .filter(|f| valid_targets.contains(f) && f != name);
        let url_test = kind == "url-test";
        let icon = g
            .get("icon")
            .and_then(Value::as_str)
            .filter(|i| safe_icon_url(i).is_some())
            .map(str::to_owned);
        if members.is_empty() && empty_fallback.is_none() {
            rejected_groups.push(name.clone());
            groups.push(Group {
                name: name.clone(),
                url_test: false,
                proxies: vec!["REJECT".to_owned()],
                empty_fallback: None,
                url: None,
                interval: None,
                tolerance: None,
                icon,
            });
            continue;
        }
        let (url, interval, tolerance) = if url_test && !members.is_empty() {
            (
                text(g, "url"),
                g.get("interval").and_then(Value::as_i64).filter(|v| *v > 0),
                g.get("tolerance")
                    .and_then(Value::as_f64)
                    .filter(|v| v.is_finite() && *v >= 0.0),
            )
        } else {
            (None, None, None)
        };
        groups.push(Group {
            name: name.clone(),
            url_test,
            proxies: members,
            empty_fallback,
            url,
            interval,
            tolerance,
            icon,
        });
    }
    break_group_cycles(&mut groups, &nodes, &mut rejected_groups);
    if !rejected_groups.is_empty() {
        notes.warn(format!(
            "{} 个策略组没有可用成员，已改为 REJECT（如「{}」）",
            rejected_groups.len(),
            rejected_groups[0]
        ));
    }

    // Rule providers.
    let mut providers: HashMap<String, Provider> = HashMap::new();
    let mut classical: HashMap<String, Vec<String>> = HashMap::new();
    let mut skipped: HashSet<String> = HashSet::new();
    if let Some(Value::Object(rp)) = doc.get("rule-providers") {
        for (name, entry) in rp {
            collect_provider(
                name,
                entry,
                &mut providers,
                &mut classical,
                &mut skipped,
                notes,
            );
        }
    }

    // Rules, in declaration order up to the first MATCH.
    let raw_rules = doc
        .get("rules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut rules: Vec<Value> = Vec::new();
    let mut used_geo: HashSet<String> = HashSet::new();
    let mut used_providers: HashSet<String> = HashSet::new();
    let mut saw_match = false;
    let mut retargeted = 0usize;
    for raw in &raw_rules {
        let Some(line) = raw.as_str() else {
            notes.drop_rule("非文本规则");
            continue;
        };
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(parts) = split_rule_fields(line).filter(|p| p.len() >= 2) else {
            notes.drop_rule("格式错误");
            continue;
        };
        let no_resolve =
            parts.len() >= 3 && parts[parts.len() - 1].eq_ignore_ascii_case("no-resolve");
        let target_idx = if no_resolve {
            parts.len() - 2
        } else {
            parts.len() - 1
        };
        let raw_target = canon_name(parts[target_idx]).into_owned();
        let predicate: Vec<&str> = parts
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != target_idx)
            .map(|(_, p)| *p)
            .collect();
        let kind = predicate[0].to_ascii_uppercase();
        let is_final = matches!(kind.as_str(), "MATCH" | "FINAL");
        let target = if valid_targets.contains(&raw_target) {
            raw_target
        } else if let Some(builtin) = normalize_builtin_policy(&raw_target, &valid_targets) {
            builtin.to_owned()
        } else if raw_target.eq_ignore_ascii_case("PASS") {
            if is_final {
                "DIRECT".to_owned()
            } else {
                notes.drop_rule("PASS");
                continue;
            }
        } else {
            // 织渡: a rule whose policy did not make it into the profile rejects its traffic.
            retargeted += 1;
            "REJECT".to_owned()
        };
        if is_final && predicate.len() == 1 {
            rules.push(json!({ "target": target, "atoms": [] }));
            saw_match = true;
            break;
        }
        if kind == "RULE-SET" && predicate.len() == 2 + usize::from(no_resolve) {
            if let Some(entries) = classical.get(predicate[1]) {
                for entry in entries {
                    let entry = entry.trim();
                    if entry.is_empty() || entry.starts_with('#') {
                        continue;
                    }
                    match classical_atoms(entry, no_resolve, &providers, &mut used_geo) {
                        Ok(clauses) => {
                            push_clauses(&mut rules, &target, clauses, &mut used_providers);
                        }
                        Err(k) => notes.drop_rule(&format!("RULE-SET 条目 {k}")),
                    }
                }
                continue;
            }
            if skipped.contains(predicate[1]) {
                notes.drop_rule("RULE-SET（未内联的规则集）");
                continue;
            }
        }
        match parse_predicates(&predicate, &providers, &mut used_geo, false) {
            Ok(clauses) => push_clauses(&mut rules, &target, clauses, &mut used_providers),
            Err(k) => notes.drop_rule(k),
        }
    }
    if !saw_match {
        notes.warn("规则缺少 MATCH 兜底，已按 Mihomo 默认行为补上 MATCH,DIRECT");
        rules.push(json!({ "target": "DIRECT", "atoms": [] }));
    }
    if retargeted > 0 {
        notes.warn(format!(
            "{retargeted} 条规则指向未导入的节点或策略组，已按织渡规则改为 REJECT"
        ));
    }

    let mut geo = Map::new();
    let mut geo_keys: Vec<&String> = used_geo.iter().collect();
    geo_keys.sort();
    for key in geo_keys {
        let cidrs: Vec<Value> = if key == "GEOIP:PRIVATE" || key == "GEOIP:LAN" {
            PRIVATE_CIDRS.iter().map(|c| Value::from(*c)).collect()
        } else {
            Vec::new()
        };
        geo.insert(key.clone(), Value::Array(cidrs));
    }
    let mut providers_out = Map::new();
    let mut provider_keys: Vec<&String> = used_providers.iter().collect();
    provider_keys.sort();
    for key in provider_keys {
        if let Some(p) = providers.get(key) {
            providers_out.insert(key.clone(), json!({ "kind": p.kind, "values": p.values }));
        }
    }

    let mut settings = Map::new();
    settings.insert("mode".into(), "rule".into());
    for key in ["ipv6", "unified-delay", "tcp-concurrent"] {
        if let Some(Value::Bool(b)) = doc.get(key) {
            settings.insert(key.into(), (*b).into());
        }
    }
    if let Some(hosts) = doc.get("hosts").and_then(sanitize_hosts) {
        settings.insert("hosts".into(), hosts);
    }
    if let Some(dns) = doc.get("dns").and_then(sanitize_dns) {
        settings.insert("dns".into(), dns);
    }

    let groups_json: Vec<Value> = groups.iter().map(group_json).collect();
    let profile = json!({
        "version": 1,
        "sourceSHA256": sha,
        "nodes": nodes,
        "groups": groups_json,
        "rules": rules,
        "providers": providers_out,
        "geo": geo,
        "settings": settings,
    });
    let bytes = serde_json::to_vec(&profile).map_err(|e| e.to_string())?;
    let report = ImportReport {
        groups_in: raw_groups.len(),
        rules_in: raw_rules.len(),
        ..ImportReport::default()
    };
    Ok((bytes, report))
}

fn group_json(g: &Group) -> Value {
    let mut out = Map::new();
    out.insert("name".into(), g.name.clone().into());
    out.insert(
        "type".into(),
        if g.url_test { "url-test" } else { "select" }.into(),
    );
    out.insert("proxies".into(), g.proxies.clone().into());
    if let Some(ref fb) = g.empty_fallback {
        out.insert("empty-fallback".into(), fb.clone().into());
    }
    if let Some(ref url) = g.url {
        out.insert("url".into(), url.clone().into());
    }
    if let Some(interval) = g.interval {
        out.insert("interval".into(), interval.into());
    }
    if let Some(tolerance) = g.tolerance {
        out.insert("tolerance".into(), tolerance.into());
    }
    if let Some(ref icon) = g.icon {
        out.insert("icon".into(), icon.clone().into());
    }
    Value::Object(out)
}

/// Mihomo `include-all` / `include-all-proxies` with `filter` / `exclude-filter` /
/// `exclude-type`: every kept node (declaration order) that passes the filters.
fn include_all_members(
    group: &str,
    g: &Map<String, Value>,
    node_names: &[String],
    node_types: &HashMap<&str, &str>,
    notes: &mut Notes,
) -> Vec<String> {
    let all = g.get("include-all").and_then(truthy) == Some(true)
        || g.get("include-all-proxies").and_then(truthy) == Some(true);
    if !all {
        return Vec::new();
    }
    // Support common airport negative-lookahead filters like `^(?!.*(官网|流量|到期)).*$` or
    // `(?i)^(?!.*(剩余|到期))` which Rust's `regex` rejects; split them into an exclude regex so
    // the group keeps its real nodes instead of falling back to `REJECT`.
    let mut filters: Vec<regex::Regex> = Vec::new();
    let mut excludes: Vec<regex::Regex> = Vec::new();
    let mut compile_list = |key: &str, is_filter: bool, notes: &mut Notes| -> bool {
        let Some(raw) = g.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()) else {
            return true;
        };
        for pattern in raw.split('`').filter(|s| !s.is_empty()) {
            if let Ok(re) = regex::Regex::new(pattern) {
                if is_filter {
                    filters.push(re);
                } else {
                    excludes.push(re);
                }
            } else if is_filter
                && let Some(neg) = rewrite_simple_negative_lookahead(pattern)
                && let Ok(re) = regex::Regex::new(&neg)
            {
                excludes.push(re);
            } else {
                notes.warn(format!(
                    "策略组「{group}」的 {key} 正则无法识别（Lave 不支持回溯等写法），该组不自动加入节点"
                ));
                return false;
            }
        }
        true
    };
    if !compile_list("filter", true, notes) || !compile_list("exclude-filter", false, notes) {
        return Vec::new();
    }
    let excluded_types: Vec<String> = g
        .get("exclude-type")
        .and_then(Value::as_str)
        .map(|s| {
            s.split('|')
                .map(|t| t.trim().to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    node_names
        .iter()
        .filter(|name| {
            (filters.is_empty() || filters.iter().any(|r| r.is_match(name)))
                && !excludes.iter().any(|r| r.is_match(name))
                && !node_types
                    .get(name.as_str())
                    .is_some_and(|k| excluded_types.iter().any(|t| t == k || t == mihomo_type(k)))
        })
        .cloned()
        .collect()
}

/// Rewrites common airport negative-lookahead filters (`(?i)^(?!.*(foo|bar)).*$`) into a plain
/// Rust-regex exclude pattern (`(?i)(foo|bar)`). Returns `None` for complex PCRE patterns.
fn rewrite_simple_negative_lookahead(pattern: &str) -> Option<String> {
    let mut s = pattern.trim();
    let mut flags = "";
    if let Some(rest) = s.strip_prefix("(?i)") {
        flags = "(?i)";
        s = rest;
    }
    s = s.strip_prefix('^').unwrap_or(s);
    let inner = s.strip_prefix("(?!")?;
    let mut depth = 1usize;
    let mut close = None;
    for (i, ch) in inner.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close?;
    let tail = inner[close + 1..].trim();
    if !matches!(tail, "" | ".*" | ".+" | ".*$" | ".+$" | "$") {
        return None;
    }
    let body = inner[..close].trim();
    let body = body.strip_prefix(".*").unwrap_or(body);
    if body.is_empty() || body.contains("(?") {
        return None;
    }
    Some(format!("{flags}{body}"))
}

/// Mihomo's adapter type name for a Lave node kind (as used by `exclude-type`).
fn mihomo_type(kind: &str) -> &str {
    if kind == "ss" { "shadowsocks" } else { kind }
}

/// Drops group members (and `empty-fallback`s) that would close a reference cycle through the
/// group, in declaration order; a group left without members becomes `REJECT`.
fn break_group_cycles(
    groups: &mut [Group],
    nodes: &[Map<String, Value>],
    rejected: &mut Vec<String>,
) {
    let mut links: HashMap<String, Vec<String>> = HashMap::with_capacity(groups.len());
    for g in groups.iter() {
        let mut edges = g.proxies.clone();
        edges.extend(g.empty_fallback.iter().cloned());
        links.insert(g.name.clone(), edges);
    }
    for n in nodes {
        if let (Some(name), Some(dialer)) = (
            n.get("name").and_then(Value::as_str),
            n.get("dialer-proxy").and_then(Value::as_str),
        ) {
            links.insert(name.to_owned(), vec![dialer.to_owned()]);
        }
    }
    for g in groups.iter_mut() {
        let name = g.name.clone();
        let members = std::mem::take(&mut g.proxies);
        g.proxies = members
            .into_iter()
            .filter(|m| !links.contains_key(m) || !reaches(m, &name, &links))
            .collect();
        if g.empty_fallback
            .as_ref()
            .is_some_and(|fb| links.contains_key(fb) && reaches(fb, &name, &links))
        {
            g.empty_fallback = None;
        }
        if g.proxies.is_empty() && g.empty_fallback.is_none() {
            if !rejected.contains(&name) {
                rejected.push(name.clone());
            }
            g.url_test = false;
            g.url = None;
            g.interval = None;
            g.tolerance = None;
            g.proxies = vec!["REJECT".to_owned()];
        }
        let mut edges = g.proxies.clone();
        edges.extend(g.empty_fallback.iter().cloned());
        links.insert(name, edges);
    }
}

/// Whether `target` is reachable from `from` over group / dialer links.
fn reaches(from: &str, target: &str, links: &HashMap<String, Vec<String>>) -> bool {
    let mut stack = vec![from];
    let mut seen: HashSet<&str> = HashSet::new();
    while let Some(cur) = stack.pop() {
        if cur == target {
            return true;
        }
        if !seen.insert(cur) {
            continue;
        }
        if let Some(next) = links.get(cur) {
            stack.extend(next.iter().map(String::as_str));
        }
    }
    false
}

// ---------------------------------------------------------------------------------------------
// Rule providers and rules
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
struct Provider {
    kind: &'static str,
    values: Vec<String>,
}

fn collect_provider(
    name: &str,
    entry: &Value,
    providers: &mut HashMap<String, Provider>,
    classical: &mut HashMap<String, Vec<String>>,
    skipped: &mut HashSet<String>,
    notes: &mut Notes,
) {
    let mut skip = |reason: String| {
        skipped.insert(name.to_owned());
        notes.skipped_providers.push(SkippedProvider {
            name: name.to_owned(),
            reason,
        });
    };
    let Some(entry) = entry.as_object() else {
        skip("规则集定义无效".to_owned());
        return;
    };
    let kind = entry.get("type").and_then(Value::as_str).unwrap_or("http");
    let payload = entry.get("payload").and_then(Value::as_array);
    let Some(payload) = payload.filter(|_| kind == "inline") else {
        skip(format!(
            "{kind} 规则集需联网下载，本地转换无法展开，引用它的规则已跳过"
        ));
        return;
    };
    let items = payload.iter().filter_map(Value::as_str);
    match entry.get("behavior").and_then(Value::as_str) {
        Some("domain") => {
            let mut values = Vec::new();
            for item in items {
                let t = item.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if let Some(norm) = normalize_domain_pattern(t) {
                    values.push(norm);
                } else {
                    notes.drop_rule("RULE-SET 无效域名条目");
                }
            }
            providers.insert(
                name.to_owned(),
                Provider {
                    kind: "domain",
                    values,
                },
            );
        }
        Some("ipcidr") => {
            let values: Vec<String> = items
                .map(str::trim)
                .filter(|c| valid_cidr(c, None))
                .map(str::to_owned)
                .collect();
            providers.insert(
                name.to_owned(),
                Provider {
                    kind: "ipcidr",
                    values,
                },
            );
        }
        Some("classical") => {
            classical.insert(name.to_owned(), items.map(str::to_owned).collect());
        }
        other => skip(format!(
            "规则集类型 {} 不受支持",
            other.unwrap_or("（缺少 behavior）")
        )),
    }
}

/// One rule per conjunction: an `OR` becomes consecutive rules with the same target, which is
/// exactly equivalent under first-match evaluation.
fn push_clauses(
    rules: &mut Vec<Value>,
    target: &str,
    clauses: Vec<Vec<Value>>,
    used_providers: &mut HashSet<String>,
) {
    for atoms in clauses {
        for a in &atoms {
            if a.get("kind").and_then(Value::as_str) == Some("RULE-SET")
                && let Some(v) = a.get("value").and_then(Value::as_str)
            {
                used_providers.insert(v.to_owned());
            }
        }
        rules.push(json!({ "target": target, "atoms": atoms }));
    }
}

/// Splits on commas at parenthesis depth 0 (nested `AND` / `OR`).
fn split_rule_fields(text: &str) -> Option<Vec<&str>> {
    let mut depth = 0i32;
    let mut start = 0usize;
    let mut out = Vec::new();
    for (i, ch) in text.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(text[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        if depth < 0 {
            return None;
        }
    }
    if depth != 0 {
        return None;
    }
    out.push(text[start..].trim());
    Some(out)
}

fn ungroup(value: &str) -> Option<&str> {
    value
        .strip_prefix('(')
        .and_then(|v| v.strip_suffix(')'))
        .map(str::trim)
}

fn atom(kind: &str, value: &str, no_resolve: bool) -> Value {
    json!({ "kind": kind, "value": value, "noResolve": no_resolve })
}

type Clauses = Vec<Vec<Value>>;

/// Disjunctive normal form of a rule predicate: each inner list is one rule's atoms (all must
/// hold). `Err(kind)` names the construct Lave cannot evaluate.
fn parse_predicates(
    parts: &[&str],
    providers: &HashMap<String, Provider>,
    used_geo: &mut HashSet<String>,
    inherited_no_resolve: bool,
) -> Result<Clauses, &'static str> {
    // A rejected logical rule must not leave unused Geo tables in the profile.
    let clauses = parse_predicates_depth(parts, providers, inherited_no_resolve, 0)?;
    for atom in clauses.iter().flatten() {
        if let Some(kind @ ("GEOIP" | "IP-ASN")) = atom["kind"].as_str()
            && let Some(value) = atom["value"].as_str()
        {
            used_geo.insert(format!("{kind}:{value}"));
        }
    }
    Ok(clauses)
}

#[allow(clippy::too_many_lines)]
fn parse_predicates_depth(
    parts: &[&str],
    providers: &HashMap<String, Provider>,
    inherited_no_resolve: bool,
    depth: usize,
) -> Result<Clauses, &'static str> {
    if depth >= MAX_PREDICATE_DEPTH {
        return Err("逻辑嵌套过深");
    }
    let Some(first) = parts.first() else {
        return Err("格式错误");
    };
    let raw = first.to_ascii_uppercase();
    let kind = match raw.as_str() {
        "HOST" => "DOMAIN",
        "HOST-SUFFIX" => "DOMAIN-SUFFIX",
        "HOST-KEYWORD" => "DOMAIN-KEYWORD",
        "PORT" | "DEST-PORT" => "DST-PORT",
        "PROTOCOL" => "NETWORK",
        "IP6-CIDR" => "IP-CIDR6",
        k => k,
    };
    let local = parts.len() > 2 && parts[parts.len() - 1].eq_ignore_ascii_case("no-resolve");
    let no_resolve = inherited_no_resolve || local;
    let args = &parts[1..parts.len() - usize::from(local)];
    let unsupported = static_kind(kind);
    if kind == "MATCH" || args.len() != 1 || args[0].is_empty() {
        return Err(unsupported);
    }
    let value = args[0];
    match kind {
        "AND" | "OR" => {
            let children =
                split_rule_fields(ungroup(value).ok_or(unsupported)?).ok_or(unsupported)?;
            if children.is_empty() {
                return Err(unsupported);
            }
            let mut acc: Clauses = if kind == "AND" {
                vec![Vec::new()]
            } else {
                Vec::new()
            };
            for child in children {
                let child_parts =
                    split_rule_fields(ungroup(child).ok_or(unsupported)?).ok_or(unsupported)?;
                let mut sub =
                    parse_predicates_depth(&child_parts, providers, no_resolve, depth + 1)
                        .map_err(|_| unsupported)?;
                if sub.iter().any(Vec::is_empty) {
                    return Err(unsupported);
                }
                if kind == "AND" {
                    if acc.len() * sub.len() > MAX_DNF_CLAUSES {
                        return Err(unsupported);
                    }
                    if sub.len() == 1 && acc.len() == 1 {
                        acc[0].append(&mut sub[0]);
                        continue;
                    }
                    let mut next = Vec::with_capacity(acc.len() * sub.len());
                    for left in &acc {
                        for right in &sub {
                            let mut merged = left.clone();
                            merged.extend(right.iter().cloned());
                            next.push(merged);
                        }
                    }
                    acc = next;
                } else {
                    if acc.len() + sub.len() > MAX_DNF_CLAUSES {
                        return Err(unsupported);
                    }
                    acc.extend(sub);
                }
            }
            Ok(acc)
        }
        "NETWORK" => {
            let lower = value.to_ascii_lowercase();
            if lower != "tcp" && lower != "udp" {
                return Err(unsupported);
            }
            Ok(vec![vec![atom("NETWORK", &lower, false)]])
        }
        "DST-PORT" => {
            let mut clauses = Vec::new();
            for port in value.split('/') {
                let range = port.trim().replace("..", "-").replace(':', "-");
                if clauses.len() >= MAX_DNF_CLAUSES || !valid_port_range(&range) {
                    return Err(unsupported);
                }
                clauses.push(vec![atom("DST-PORT", &range, false)]);
            }
            Ok(clauses)
        }
        "IP-CIDR" | "IP-CIDR6" => {
            let family = if kind == "IP-CIDR" { 4 } else { 6 };
            if !valid_cidr(value, Some(family)) {
                return Err(unsupported);
            }
            Ok(vec![vec![atom(kind, value, no_resolve)]])
        }
        "RULE-SET" => {
            if !providers.contains_key(value) {
                return Err("RULE-SET（未定义的规则集）");
            }
            Ok(vec![vec![atom("RULE-SET", value, no_resolve)]])
        }
        "GEOIP" => {
            let upper = value.to_ascii_uppercase();
            Ok(vec![vec![atom("GEOIP", &upper, no_resolve)]])
        }
        "IP-ASN" => {
            let digits = value
                .get(..2)
                .filter(|p| p.eq_ignore_ascii_case("AS"))
                .map_or(value, |_| &value[2..]);
            if !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(unsupported);
            }
            let number = digits.parse::<u32>().map_err(|_| unsupported)?;
            Ok(vec![vec![atom("IP-ASN", &number.to_string(), no_resolve)]])
        }
        k if ALLOWED_ATOM_KINDS.contains(&k) => Ok(vec![vec![atom(k, value, false)]]),
        _ => Err(unsupported),
    }
}

/// One classical rule-provider entry, inheriting `no-resolve` from the referencing rule.
fn classical_atoms(
    entry: &str,
    inherited_no_resolve: bool,
    providers: &HashMap<String, Provider>,
    used_geo: &mut HashSet<String>,
) -> Result<Clauses, &'static str> {
    let parts = split_rule_fields(entry).ok_or("格式错误")?;
    parse_predicates(&parts, providers, used_geo, inherited_no_resolve)
}

/// A `'static` label for the drop counters (known rule kinds keep their name).
fn static_kind(kind: &str) -> &'static str {
    const KNOWN: &[&str] = &[
        "AND",
        "OR",
        "NOT",
        "MATCH",
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "DOMAIN-REGEX",
        "DOMAIN-WILDCARD",
        "GEOSITE",
        "GEOIP",
        "SRC-GEOIP",
        "IP-ASN",
        "SRC-IP-ASN",
        "IP-CIDR",
        "IP-CIDR6",
        "IP-SUFFIX",
        "SRC-IP-CIDR",
        "SRC-IP-SUFFIX",
        "SRC-PORT",
        "DST-PORT",
        "IN-PORT",
        "IN-TYPE",
        "IN-USER",
        "IN-NAME",
        "NETWORK",
        "PROCESS-NAME",
        "PROCESS-PATH",
        "PROCESS-NAME-REGEX",
        "PROCESS-PATH-REGEX",
        "UID",
        "DSCP",
        "RULE-SET",
        "SUB-RULE",
        "USER-AGENT",
        "URL-REGEX",
    ];
    KNOWN
        .iter()
        .find(|k| **k == kind)
        .copied()
        .unwrap_or("其他")
}

/// Preserves Mihomo `+.domain` (suffix), `.domain` (subdomain-only), `*.domain` (one-label),
/// globs (`*`/`?`), and exact domains for `DomainSet::from_patterns`.
fn normalize_domain_pattern(entry: &str) -> Option<String> {
    let t = entry.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    if let Some(rest) = t.strip_prefix("+.") {
        return (!rest.is_empty() && !rest.contains('*') && !rest.starts_with('.'))
            .then(|| format!("+.{rest}"));
    }
    if let Some(rest) = t.strip_prefix('.') {
        return (!rest.is_empty() && !rest.contains('*') && !rest.starts_with('.'))
            .then(|| format!(".{rest}"));
    }
    if let Some(rest) = t.strip_prefix("*.") {
        return (!rest.is_empty() && !rest.starts_with('.')).then(|| format!("*.{rest}"));
    }
    if t.contains(['*', '?']) {
        return t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*' | b'?'))
            .then(|| t.to_owned());
    }
    Some(t.to_owned())
}

fn valid_cidr(value: &str, family: Option<u8>) -> bool {
    let Some((addr, prefix)) = value.split_once('/') else {
        return false;
    };
    if prefix.is_empty() || prefix.len() > 3 || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match addr.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => family.is_none_or(|f| f == 4) && prefix <= 32,
        Ok(IpAddr::V6(_)) => family.is_none_or(|f| f == 6) && prefix <= 128,
        Err(_) => false,
    }
}

fn valid_port_range(value: &str) -> bool {
    let num = |s: &str| {
        (!s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u32>().ok())
            .flatten()
            .filter(|p| *p <= 65_535)
    };
    match value.split_once('-') {
        None => num(value).is_some(),
        Some((a, b)) => matches!((num(a), num(b)), (Some(lo), Some(hi)) if lo <= hi),
    }
}

// ---------------------------------------------------------------------------------------------
// DNS and hosts (match `lave-runtime::dns_runtime` parsing)
// ---------------------------------------------------------------------------------------------

pub(super) fn is_valid_lave_domain(input: &str) -> bool {
    let effective = input.strip_suffix('.').unwrap_or(input);
    if effective.is_empty() || effective.len() > 253 {
        return false;
    }
    effective.split('.').all(|label| {
        let b = label.as_bytes();
        !b.is_empty()
            && b.len() <= 63
            && b.iter()
                .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
            && b[0] != b'-'
            && b[b.len() - 1] != b'-'
    })
}

fn is_ipv4(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok()
}

fn is_ipv6(s: &str) -> bool {
    s.parse::<Ipv6Addr>().is_ok()
}

fn is_ip(s: &str) -> bool {
    is_ipv4(s) || is_ipv6(s)
}

/// `(host, port)` where port 0 means "not given".
fn parse_host_port_spec(text: &str) -> Option<(&str, u16)> {
    if text.is_empty() || text.contains('/') || text.contains('@') || text.contains(' ') {
        return None;
    }
    let port_of = |p: &str| {
        (!p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse::<u16>().ok())
            .flatten()
            .filter(|v| *v >= 1)
    };
    if let Some(rest) = text.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        if close == 0 || !is_ipv6(host) {
            return None;
        }
        let tail = &rest[close + 1..];
        if tail.is_empty() {
            return Some((host, 0));
        }
        return Some((host, port_of(tail.strip_prefix(':')?)?));
    }
    let first = text.find(':');
    let last = text.rfind(':');
    if first.is_some() && first != last {
        return is_ipv6(text).then_some((text, 0));
    }
    if let Some(colon) = first.filter(|c| *c > 0) {
        let host = &text[..colon];
        let port = port_of(&text[colon + 1..])?;
        return (is_ipv4(host) || is_valid_lave_domain(host)).then_some((host, port));
    }
    (is_ipv4(text) || is_valid_lave_domain(text)).then_some((text, 0))
}

fn is_valid_dns_resolver(raw: &str) -> bool {
    let text = raw.trim();
    if text.is_empty() {
        return false;
    }
    if text == "system" || text == "system://" || is_ip(text) {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("https://") {
        let rest = &text[8..];
        if rest.is_empty() || rest.contains('#') || rest.contains('@') {
            return false;
        }
        let authority = rest.split('/').next().unwrap_or_default();
        return parse_host_port_spec(authority).is_some();
    }
    if lower.starts_with("tls://") || lower.starts_with("dot://") {
        let rest = &text[6..];
        let (addr, sni) = match rest.split_once('#') {
            Some((a, s)) => (a, Some(s.trim())),
            None => (rest, None),
        };
        if let Some(sni) = sni
            && (sni.is_empty() || !is_valid_lave_domain(sni))
        {
            return false;
        }
        return parse_host_port_spec(addr).is_some();
    }
    if lower.starts_with("udp://") {
        return parse_host_port_spec(&text[6..]).is_some_and(|(h, _)| is_ip(h));
    }
    false
}

fn is_valid_bootstrap_resolver(raw: &str) -> bool {
    let text = raw.trim();
    if !is_valid_dns_resolver(text) {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return false;
    }
    if lower.starts_with("tls://") || lower.starts_with("dot://") {
        let rest = &text[6..];
        let addr = rest.split('#').next().unwrap_or_default();
        return parse_host_port_spec(addr).is_some_and(|(h, _)| is_ip(h));
    }
    true
}

fn extract_bootstrap_ip(raw: &str) -> Option<String> {
    let text = raw.trim();
    if is_ip(text) {
        return Some(text.to_owned());
    }
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("udp://") || lower.starts_with("tls://") || lower.starts_with("dot://") {
        let addr = text[6..].split('#').next().unwrap_or_default();
        if let Some((host, _)) = parse_host_port_spec(addr).filter(|(h, _)| is_ip(h)) {
            return Some(host.to_owned());
        }
    }
    None
}

fn resolver_strings(value: &Value) -> Vec<String> {
    match value {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// Strips Mihomo's trailing `#ProxyGroup` tag from `https://` `DoH` URLs (while preserving
/// `tls://ip:853#sni` SNI tags).
fn normalize_resolver_entry(raw: &str) -> &str {
    let t = raw.trim();
    if t.len() >= 8 && t[..8].eq_ignore_ascii_case("https://") {
        t.split_once('#').map_or(t, |(u, _)| u.trim())
    } else {
        t
    }
}

fn filter_resolver_list(value: &Value, keep: fn(&str) -> bool) -> Option<Value> {
    match value {
        Value::String(s) => {
            let t = normalize_resolver_entry(s);
            keep(t).then(|| Value::from(t))
        }
        Value::Array(items) if items.iter().all(Value::is_string) => {
            let kept: Vec<Value> = items
                .iter()
                .filter_map(Value::as_str)
                .map(normalize_resolver_entry)
                .filter(|s| keep(s))
                .map(Value::from)
                .collect();
            (!kept.is_empty()).then_some(Value::Array(kept))
        }
        _ => None,
    }
}

fn sanitize_hosts(value: &Value) -> Option<Value> {
    let map = value.as_object()?;
    let mut out = Map::new();
    for (host, mapped) in map {
        if !is_valid_lave_domain(host) {
            continue;
        }
        match mapped {
            Value::String(s) if !s.is_empty() => {
                out.insert(host.clone(), s.clone().into());
            }
            Value::Array(items) if items.iter().all(Value::is_string) => {
                let list: Vec<Value> = items
                    .iter()
                    .filter(|v| v.as_str().is_some_and(|s| !s.is_empty()))
                    .cloned()
                    .collect();
                if !list.is_empty() {
                    out.insert(host.clone(), Value::Array(list));
                }
            }
            _ => {}
        }
    }
    (!out.is_empty()).then_some(Value::Object(out))
}

fn sanitize_dns(value: &Value) -> Option<Value> {
    let dns = value.as_object()?;
    let mut out = Map::new();
    for key in [
        "enable",
        "ipv6",
        "direct-nameserver-follow-policy",
        "use-system-hosts",
        "use-hosts",
    ] {
        if let Some(Value::Bool(b)) = dns.get(key) {
            out.insert(key.into(), (*b).into());
        }
    }
    for key in ["enhanced-mode", "fake-ip-range"] {
        if let Some(Value::String(s)) = dns.get(key) {
            out.insert(key.into(), s.clone().into());
        }
    }
    if let Some(Value::Array(filters)) = dns.get("fake-ip-filter")
        && filters.iter().all(Value::is_string)
    {
        out.insert("fake-ip-filter".into(), Value::Array(filters.clone()));
    }
    for key in ["nameserver", "direct-nameserver", "proxy-server-nameserver"] {
        if let Some(clean) = dns
            .get(key)
            .and_then(|v| filter_resolver_list(v, is_valid_dns_resolver))
        {
            out.insert(key.into(), clean);
        }
    }
    if let Some(clean) = dns
        .get("default-nameserver")
        .and_then(|v| filter_resolver_list(v, is_valid_bootstrap_resolver))
    {
        out.insert("default-nameserver".into(), clean);
    }
    if let Some(Value::Object(policy)) = dns.get("nameserver-policy") {
        let mut clean_policy = Map::new();
        for (domain, resolvers) in policy {
            let bare = domain.strip_prefix("+.").unwrap_or(domain);
            if !is_valid_lave_domain(bare) {
                continue;
            }
            if let Some(clean) = filter_resolver_list(resolvers, is_valid_dns_resolver) {
                clean_policy.insert(domain.clone(), clean);
            }
        }
        if !clean_policy.is_empty() {
            out.insert("nameserver-policy".into(), Value::Object(clean_policy));
        }
    }
    // `RuntimeDns::from_settings` needs a nameserver and an IP bootstrap whenever DNS is
    // enabled, otherwise the tunnel silently falls back to system DNS (and loses Fake-IP).
    if out.get("enable") == Some(&Value::Bool(true)) {
        if !out.contains_key("nameserver") {
            out.insert("nameserver".into(), json!(DEFAULT_NAMESERVERS));
        }
        if !out.contains_key("default-nameserver") {
            let mut seen = HashSet::new();
            let derived: Vec<Value> =
                ["proxy-server-nameserver", "direct-nameserver", "nameserver"]
                    .iter()
                    .flat_map(|k| dns.get(*k).map(resolver_strings).unwrap_or_default())
                    .filter_map(|s| extract_bootstrap_ip(&s))
                    .filter(|ip| seen.insert(ip.clone()))
                    .map(Value::from)
                    .collect();
            out.insert(
                "default-nameserver".into(),
                if derived.is_empty() {
                    json!(DEFAULT_BOOTSTRAP_DNS)
                } else {
                    Value::Array(derived)
                },
            );
        }
    }
    (!out.is_empty()).then_some(Value::Object(out))
}
