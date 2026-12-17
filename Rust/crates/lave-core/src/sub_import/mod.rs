//! Airport subscription importer: turns whatever an airport serves into a validated Lave
//! `routing.json` plus an [`ImportReport`] of everything that was kept, renamed or left out.
//!
//! Inputs, detected in this order:
//! 1. Lave `routing.json` / 织渡 `lave.json` — passed through byte-for-byte after strict profile
//!    *and* egress validation (the same checks the iPhone runs before installing).
//! 2. Full Clash/Mihomo YAML (`proxies` + `proxy-groups` + `rules`) — groups, rules, inline
//!    `rule-providers`, hosts and DNS are converted with the semantics of 织渡's
//!    `laveProfileFromMihomo`, so a local import routes like the same release delivered by 织渡.
//! 3. Proxies-only YAML and Base64 / plain URI lists (`anytls://`, `trojan://`, `ss://`,
//!    `socks5://`) — merged into the caller's current profile (nodes replaced by name, groups and
//!    rules kept) or turned into a default profile (private ranges and `GEOIP,CN` direct, the rest
//!    proxied).
//!
//! Nothing is dropped silently: omitted nodes, dropped rules, skipped rule-providers and renamed
//! nodes are all listed in the report. A result that fails validation is an error (the caller
//! keeps its previous profile), never a quiet fallback to a default profile.

mod merge;
mod mihomo;
mod uri;

#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

use icu_normalizer::ComposingNormalizerBorrowed;
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::profile::CompiledRoutingProfile;

/// Largest subscription body accepted (the compiled profile itself is capped at 32 MiB).
pub const MAX_SUBSCRIPTION_BYTES: usize = 32 * 1024 * 1024;
/// At most this many omitted nodes are listed by name; the total is always reported.
const MAX_LISTED_OMISSIONS: usize = 200;
/// Protocols the kernel dials, as shown in user-facing messages.
pub const SUPPORTED_PROTOCOLS_TEXT: &str =
    "AnyTLS、Trojan（TCP）、Shadowsocks（AEAD，可带 obfs http）、SOCKS5（需前置代理）";

/// A converted profile together with what the conversion did.
#[derive(Debug, Clone)]
pub struct SubscriptionImport {
    /// Validated `routing.json` bytes (strict profile + egress checks passed).
    pub profile: Vec<u8>,
    pub report: ImportReport,
}

/// A node that is not in the converted profile, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OmittedNode {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub reason: String,
}

/// A rule-provider whose entries could not be used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedProvider {
    pub name: String,
    pub reason: String,
}

/// Credential-free account of a subscription import.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    /// `lave-json`, `zhidu-lave-json`, `mihomo-yaml`, `mihomo-proxies`, `uri-list` or
    /// `uri-list-base64`.
    pub format: String,
    /// `passthrough`, `converted` (full Mihomo config), `default-profile` or `merged`.
    pub mode: String,
    pub node_count: usize,
    pub nodes_by_type: BTreeMap<String, usize>,
    /// Total omitted nodes (the list below is capped at 200 entries).
    pub omitted_node_count: usize,
    pub omitted_nodes: Vec<OmittedNode>,
    /// Groups / rules found in the source (Mihomo YAML) or the merge base.
    pub groups_in: usize,
    pub groups_out: usize,
    pub rules_in: usize,
    pub rules_out: usize,
    /// Source rules (or rule-provider entries) that have no Lave equivalent.
    pub dropped_rules: usize,
    pub dropped_rules_by_type: BTreeMap<String, usize>,
    pub skipped_providers: Vec<SkippedProvider>,
    pub warnings: Vec<String>,
    /// One-line Chinese summary for toasts and logs.
    pub summary: String,
}

/// Accumulates report details while converting.
#[derive(Debug, Default)]
pub(crate) struct Notes {
    omitted: Vec<OmittedNode>,
    warnings: Vec<String>,
    dropped_by_type: BTreeMap<String, usize>,
    skipped_providers: Vec<SkippedProvider>,
}

impl Notes {
    fn omit(&mut self, name: &str, kind: &str, reason: impl Into<String>) {
        self.omitted.push(OmittedNode {
            name: name.to_owned(),
            kind: kind.to_owned(),
            reason: reason.into(),
        });
    }

    fn warn(&mut self, text: impl Into<String>) {
        let text = text.into();
        if !self.warnings.contains(&text) {
            self.warnings.push(text);
        }
    }

    fn drop_rule(&mut self, kind: &str) {
        *self.dropped_by_type.entry(kind.to_owned()).or_default() += 1;
    }
}

/// Converts a subscription into a validated Lave profile. With `base` (the profile currently in
/// use), node-only subscriptions are merged into it; full configs and Lave profiles replace it.
pub fn import_subscription(sub: &[u8], base: Option<&[u8]>) -> Result<SubscriptionImport, String> {
    if sub.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(format!(
            "订阅内容约 {} MiB，超过 32 MiB 上限",
            sub.len().div_ceil(1024 * 1024)
        ));
    }
    let body = sub.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(sub);
    if let Some(result) = try_lave_profile(body)? {
        return Ok(result);
    }

    let mut notes = Notes::default();
    let text = decode_text(body, &mut notes);
    let text: Cow<str> = if text.contains('\u{feff}') {
        Cow::Owned(text.replace('\u{feff}', ""))
    } else {
        text
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("订阅内容为空：服务器没有返回任何节点".to_owned());
    }
    if let Some(err) = describe_non_subscription(trimmed) {
        return Err(err);
    }

    let source = detect_source(trimmed, &mut notes)?;
    let sha = sha256_hex(sub);
    match source {
        Source::Mihomo { doc, format } if mihomo::is_full_config(&doc) => {
            let (profile, mut report) = mihomo::convert_full(&doc, &sha, &mut notes)?;
            format.clone_into(&mut report.format);
            "converted".clone_into(&mut report.mode);
            finish(&profile, report, notes)
        }
        Source::Mihomo { doc, format } => {
            if doc.get("proxy-groups").is_some() || doc.get("rules").is_some() {
                notes.warn("配置缺少 proxy-groups 或 rules，只导入了其中的节点");
            }
            let proxies = mihomo::proxy_maps(&doc);
            let format = if format == "mihomo-yaml" {
                "mihomo-proxies"
            } else {
                "mihomo-proxies-base64"
            };
            nodes_only(proxies, format, base, &sha, notes)
        }
        Source::Uris { proxies, format } => nodes_only(proxies, format, base, &sha, notes),
    }
}

/// Inputs that are not subscriptions at all (web pages, API errors, other clients' formats).
fn describe_non_subscription(trimmed: &str) -> Option<String> {
    if looks_like_html(trimmed) {
        let title = html_title(trimmed)
            .map(|t| format!("（页面标题：{t}）"))
            .unwrap_or_default();
        return Some(format!(
            "订阅地址返回的是网页而不是订阅内容{title}：可能是登录页、错误页或被拦截，请检查链接与令牌是否有效"
        ));
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(value) = serde_json::from_str::<Value>(trimmed)
    {
        let obj = value.as_object()?;
        if obj.contains_key("proxies") || obj.get("servers").is_some_and(Value::is_array) {
            return None;
        }
        if obj.contains_key("outbounds") {
            return Some(
                "这是 sing-box 配置，Lave 暂不支持直接导入；请在机场后台改用 Clash/Mihomo 或通用（Base64/URI）订阅链接"
                    .to_owned(),
            );
        }
        let message = [
            "msg",
            "message",
            "error",
            "error_description",
            "detail",
            "reason",
        ]
        .iter()
        .find_map(|k| match obj.get(*k) {
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_owned()),
            Some(Value::Object(inner)) => inner
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_owned),
            _ => None,
        });
        return Some(match message {
            Some(m) => format!(
                "订阅服务返回了错误信息而不是订阅内容：{}",
                truncate_chars(&m, 120)
            ),
            None => {
                "订阅服务返回了无法识别的 JSON 内容（不是 Lave 配置，也不是 Clash/Mihomo 配置）"
                    .to_owned()
            }
        });
    }
    // `[general]` exists in both families, so a Quantumult X-only section decides.
    let (mut surge, mut quanx) = (false, false);
    for l in trimmed.lines().take(400) {
        match l.trim().to_ascii_lowercase().as_str() {
            "[proxy]" | "[proxy group]" | "[general]" | "[rule]" => surge = true,
            "[server_local]" | "[policy]" | "[filter_local]" | "[server_remote]" => quanx = true,
            _ => {}
        }
    }
    let foreign = if quanx {
        Some("Quantumult X")
    } else if surge {
        Some("Surge / Loon")
    } else {
        None
    };
    foreign.map(|client| {
        format!(
            "这是 {client} 配置文件，Lave 暂不支持直接导入；请改用 Clash/Mihomo 或通用（Base64/URI）订阅链接"
        )
    })
}

fn looks_like_html(trimmed: &str) -> bool {
    let head: String = trimmed
        .chars()
        .take(512)
        .collect::<String>()
        .to_ascii_lowercase();
    head.starts_with("<!doctype html")
        || head.starts_with("<html")
        || (head.starts_with('<')
            && (head.contains("<head") || head.contains("<body") || head.contains("<title")))
}

fn html_title(trimmed: &str) -> Option<String> {
    let head: String = trimmed.chars().take(4096).collect();
    let lower = head.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = start + lower[start..].find('>')? + 1;
    let close = open_end + lower[open_end..].find("</title")?;
    let title = head.get(open_end..close)?.trim();
    (!title.is_empty()).then(|| truncate_chars(title, 60))
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

/// Lave `routing.json` / 织渡 `lave.json`: returned unchanged once it passes the same strict
/// profile and egress checks the apps run before installing. `Ok(None)` means "not a Lave
/// profile"; a document that is clearly meant to be one but fails is an error with the reason.
fn try_lave_profile(body: &[u8]) -> Result<Option<SubscriptionImport>, String> {
    let first = body.iter().find(|b| !b.is_ascii_whitespace());
    if first != Some(&b'{') {
        return Ok(None);
    }
    let profile = match CompiledRoutingProfile::from_json_bytes_explained(body) {
        Ok(profile) => profile,
        Err(reason) => {
            let lave_like = serde_json::from_slice::<Value>(body).is_ok_and(|v| {
                v.get("version").is_some()
                    && ["nodes", "groups", "rules", "sourceSHA256"]
                        .iter()
                        .any(|k| v.get(*k).is_some())
            });
            return if lave_like {
                Err(format!("Lave 配置未通过校验：{reason}"))
            } else {
                Ok(None)
            };
        }
    };
    profile
        .validate_egress_nodes_explained()
        .map_err(|reason| format!("Lave 配置中的节点无法使用：{reason}"))?;
    let summary = profile.summary();
    let zhidu = summary.zhidu.as_ref();
    let omitted: Vec<OmittedNode> = zhidu
        .map(|z| {
            z.omitted_nodes
                .iter()
                .map(|o| OmittedNode {
                    name: o.name.clone(),
                    kind: o.kind.clone(),
                    reason: o.reason.clone().unwrap_or_default(),
                })
                .collect()
        })
        .unwrap_or_default();
    let dropped = zhidu.map_or(0, |z| z.dropped_rules);
    let mut report = ImportReport {
        format: if zhidu.is_some() {
            "zhidu-lave-json"
        } else {
            "lave-json"
        }
        .to_owned(),
        mode: "passthrough".to_owned(),
        omitted_node_count: omitted.len(),
        omitted_nodes: omitted,
        groups_in: summary.group_order.len(),
        rules_in: summary.rule_count,
        dropped_rules: dropped,
        ..ImportReport::default()
    };
    fill_counts(&mut report, &profile);
    report.summary = summary_line(&report);
    Ok(Some(SubscriptionImport {
        profile: body.to_vec(),
        report,
    }))
}

/// UTF-8 text of the body. Invalid bytes become U+FFFD (with a warning) so one stray byte no
/// longer rejects the whole subscription; credentials containing U+FFFD are refused later.
fn decode_text<'a>(body: &'a [u8], notes: &mut Notes) -> Cow<'a, str> {
    let text = String::from_utf8_lossy(body);
    if let Cow::Owned(ref s) = text {
        let bad = s.matches('\u{fffd}').count();
        notes.warn(format!(
            "订阅含 {bad} 处无效 UTF-8 字节（可能是 GBK 等编码），已替换为 �；含有它的节点密码或地址无法使用"
        ));
    }
    text
}

enum Source {
    Mihomo {
        doc: Map<String, Value>,
        format: &'static str,
    },
    Uris {
        proxies: Vec<Map<String, Value>>,
        format: &'static str,
    },
}

fn detect_source(text: &str, notes: &mut Notes) -> Result<Source, String> {
    if let Some(proxies) = parse_sip008_json(text) {
        return Ok(Source::Uris {
            proxies,
            format: "sip008-json",
        });
    }
    if let Some(doc) = mihomo::parse_document(text, notes)? {
        return Ok(Source::Mihomo {
            doc,
            format: "mihomo-yaml",
        });
    }
    if let Some(proxies) = uri::parse_lines(text, notes) {
        return Ok(Source::Uris {
            proxies,
            format: "uri-list",
        });
    }
    if let Some(decoded) = decode_base64_text(text) {
        let mut decoded = decoded;
        if decoded.contains('\u{fffd}') {
            notes.warn("Base64 解码后含无效 UTF-8 字节，已替换为 �");
        }
        if decoded.contains('\u{feff}') {
            decoded = decoded.replace('\u{feff}', "");
        }
        let dtrim = decoded.trim();
        if let Some(proxies) = parse_sip008_json(dtrim) {
            return Ok(Source::Uris {
                proxies,
                format: "sip008-json-base64",
            });
        }
        if let Some(doc) = mihomo::parse_document(dtrim, notes)? {
            return Ok(Source::Mihomo {
                doc,
                format: "mihomo-yaml-base64",
            });
        }
        if let Some(proxies) = uri::parse_lines(&decoded, notes) {
            return Ok(Source::Uris {
                proxies,
                format: "uri-list-base64",
            });
        }
    }
    Err(format!(
        "无法识别的订阅格式：不是 Lave/织渡配置、Clash/Mihomo YAML、SIP008 JSON，也不是 Base64 或明文节点链接列表。Lave 支持的协议：{SUPPORTED_PROTOCOLS_TEXT}"
    ))
}

/// Parses a Shadowsocks SIP008 JSON delivery document (`{"version": 1, "servers": [...]}`).
fn parse_sip008_json(text: &str) -> Option<Vec<Map<String, Value>>> {
    if !text.starts_with('{') {
        return None;
    }
    let val: Value = serde_json::from_str(text).ok()?;
    let servers = val.get("servers")?.as_array()?;
    let mut out = Vec::with_capacity(servers.len());
    for (idx, item) in servers.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let mut proxy = Map::new();
        let name = obj
            .get("remarks")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("SS #{}", idx + 1), str::to_owned);
        proxy.insert("name".into(), name.into());
        proxy.insert("type".into(), "ss".into());
        if let Some(s) = obj.get("server") {
            proxy.insert("server".into(), s.clone());
        }
        if let Some(p) = obj.get("server_port").or_else(|| obj.get("port")) {
            proxy.insert("port".into(), p.clone());
        }
        if let Some(pw) = obj.get("password") {
            proxy.insert("password".into(), pw.clone());
        }
        if let Some(m) = obj.get("method").or_else(|| obj.get("cipher")) {
            proxy.insert("cipher".into(), m.clone());
        }
        if let Some(plugin) = obj
            .get("plugin")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if matches!(plugin, "obfs-local" | "simple-obfs" | "obfs") {
                let raw_opts = obj
                    .get("plugin_opts")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let mut mode = "http";
                let mut host = "bing.com";
                for kv in raw_opts.split(';') {
                    if let Some((k, v)) = kv.split_once('=') {
                        match k.trim() {
                            "obfs" => mode = v.trim(),
                            "obfs-host" => host = v.trim(),
                            _ => {}
                        }
                    }
                }
                proxy.insert("plugin".into(), "obfs".into());
                proxy.insert(
                    "plugin-opts".into(),
                    serde_json::json!({ "mode": mode, "host": host }),
                );
            } else {
                proxy.insert("plugin".into(), plugin.into());
                proxy.insert("plugin-opts".into(), serde_json::json!({}));
            }
        }
        out.push(proxy);
    }
    (!out.is_empty()).then_some(out)
}

/// Decodes Base64 (standard or URL-safe alphabet, with or without padding, wrapped lines, and
/// several padded chunks back to back). `None` on any other character.
pub(crate) fn decode_base64_bytes(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u8;
    let mut saw_data = false;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            // Padding ends a chunk; another chunk may follow directly.
            b'=' => {
                acc = 0;
                bits = 0;
                continue;
            }
            b if b.is_ascii_whitespace() => continue,
            _ => return None,
        };
        saw_data = true;
        acc = (acc << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    saw_data.then_some(out)
}

/// A Base64 subscription body (comment lines ignored), returned only when the decoded text
/// looks like a subscription.
fn decode_base64_text(text: &str) -> Option<String> {
    let body: String = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("//"))
        .collect();
    let decoded = String::from_utf8_lossy(&decode_base64_bytes(&body)?).into_owned();
    (decoded.contains("://")
        || decoded.contains("proxies:")
        || decoded.contains("proxy-providers:")
        || decoded.contains("\"servers\""))
    .then_some(decoded)
}

/// Kept nodes plus the target structure for a node-only subscription.
#[allow(clippy::similar_names)] // `nodes` / `notes`
fn nodes_only(
    proxies: Vec<Map<String, Value>>,
    format: &str,
    base: Option<&[u8]>,
    sha: &str,
    mut notes: Notes,
) -> Result<SubscriptionImport, String> {
    let total = proxies.len();
    let base_doc = base.and_then(|b| merge::BaseProfile::parse(b, &mut notes));
    let reserved: HashSet<String> = match &base_doc {
        Some(b) => b.group_names(),
        None => DEFAULT_GROUP_NAMES
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
    };
    let nodes = mihomo::nodes_for_list(proxies, &reserved, &mut notes);
    if nodes.is_empty() {
        return Err(no_usable_nodes_message(total, &notes));
    }
    let (profile, mut report) = match base_doc {
        Some(base) => merge::merge_into_base(base, nodes, sha, &mut notes)?,
        None => default_profile(&nodes, sha),
    };
    format.clone_into(&mut report.format);
    finish(&profile, report, notes)
}

const DEFAULT_GROUP_NAMES: &[&str] = &["Proxy", "Auto"];

/// Private and link-local ranges routed `DIRECT` before anything else.
pub(crate) const PRIVATE_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
    "fe80::/10",
    "::1/128",
];

/// Standalone profile for a node list: `Proxy` (select: `Auto`, every node, `DIRECT`) and `Auto`
/// (url-test), private ranges and `GEOIP,CN` direct (the CN table is fetched by the host from
/// [`crate::DEFAULT_ZHIDU_CN_CIDR_URL`] because `GEOIP:CN` ships empty), everything else proxied.
fn default_profile(nodes: &[Map<String, Value>], sha: &str) -> (Vec<u8>, ImportReport) {
    let names: Vec<Value> = nodes
        .iter()
        .filter_map(|n| n.get("name").cloned())
        .collect();
    let mut select = Vec::with_capacity(names.len() + 2);
    select.push(Value::from("Auto"));
    select.extend(names.iter().cloned());
    select.push(Value::from("DIRECT"));
    let mut rules: Vec<Value> = PRIVATE_CIDRS
        .iter()
        .map(|cidr| {
            let kind = if cidr.contains(':') {
                "IP-CIDR6"
            } else {
                "IP-CIDR"
            };
            json!({ "target": "DIRECT", "atoms": [{ "kind": kind, "value": cidr, "noResolve": true }] })
        })
        .collect();
    rules.push(json!({ "target": "DIRECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "local", "noResolve": false }] }));
    rules.push(json!({ "target": "DIRECT", "atoms": [{ "kind": "GEOIP", "value": "CN", "noResolve": false }] }));
    rules.push(json!({ "target": "Proxy", "atoms": [] }));
    let rule_count = rules.len();
    let profile = json!({
        "version": 1,
        "sourceSHA256": sha,
        "nodes": nodes,
        "groups": [
            { "name": "Proxy", "type": "select", "proxies": select },
            {
                "name": "Auto",
                "type": "url-test",
                "proxies": names,
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
                "tolerance": 50
            }
        ],
        "rules": rules,
        "providers": {},
        "geo": { "GEOIP:CN": [] },
        "settings": {
            "mode": "rule",
            "unified-delay": true,
            "dns": {
                "enable": true,
                "ipv6": false,
                "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.19.0.0/16",
                "default-nameserver": ["223.5.5.5", "119.29.29.29"],
                "nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
                "direct-nameserver": ["223.5.5.5", "119.29.29.29"],
                "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29"]
            }
        }
    });
    let report = ImportReport {
        mode: "default-profile".to_owned(),
        groups_out: 2,
        rules_out: rule_count,
        ..ImportReport::default()
    };
    (serde_json::to_vec(&profile).unwrap_or_default(), report)
}

/// Final strict validation (profile + egress) and report assembly.
fn finish(
    profile: &[u8],
    mut report: ImportReport,
    notes: Notes,
) -> Result<SubscriptionImport, String> {
    let compiled = CompiledRoutingProfile::from_json_bytes_explained(profile)
        .map_err(|reason| format!("转换结果未通过校验，已保留原配置：{reason}"))?;
    compiled
        .validate_egress_nodes_explained()
        .map_err(|reason| format!("转换结果中的节点无法使用，已保留原配置：{reason}"))?;
    fill_counts(&mut report, &compiled);
    report.rules_out = compiled.rule_count();
    report.groups_out = compiled.group_order.len();
    report.omitted_node_count = notes.omitted.len();
    report.omitted_nodes = notes.omitted;
    report.omitted_nodes.truncate(MAX_LISTED_OMISSIONS);
    report.dropped_rules = notes.dropped_by_type.values().sum();
    report.dropped_rules_by_type = notes.dropped_by_type;
    report.skipped_providers = notes.skipped_providers;
    report.warnings = notes.warnings;
    report.summary = summary_line(&report);
    Ok(SubscriptionImport {
        profile: profile.to_vec(),
        report,
    })
}

fn fill_counts(report: &mut ImportReport, profile: &CompiledRoutingProfile) {
    report.node_count = profile.nodes.len();
    report.nodes_by_type.clear();
    for node in profile.nodes.values() {
        *report.nodes_by_type.entry(node.kind.clone()).or_default() += 1;
    }
    report.groups_out = profile.group_order.len();
    report.rules_out = profile.rule_count();
}

fn summary_line(report: &ImportReport) -> String {
    let mut out = format!(
        "{} 个节点 · {} 个策略组 · {} 条规则",
        report.node_count, report.groups_out, report.rules_out
    );
    if report.omitted_node_count > 0 {
        let _ = write!(out, " · 略过 {} 个节点", report.omitted_node_count);
    }
    if report.dropped_rules > 0 {
        let _ = write!(out, " · 丢弃 {} 条规则", report.dropped_rules);
    }
    if !report.skipped_providers.is_empty() {
        let _ = write!(out, " · 跳过 {} 个规则集", report.skipped_providers.len());
    }
    out
}

/// Error text when nothing usable is left, naming the protocols that were found instead.
fn no_usable_nodes_message(total: usize, notes: &Notes) -> String {
    if total == 0 && notes.omitted.is_empty() {
        return format!("订阅中没有节点。Lave 支持的协议：{SUPPORTED_PROTOCOLS_TEXT}");
    }
    let mut by_kind: BTreeMap<&str, usize> = BTreeMap::new();
    for o in &notes.omitted {
        *by_kind.entry(o.kind.as_str()).or_default() += 1;
    }
    let kinds: Vec<String> = by_kind.iter().map(|(k, n)| format!("{k}×{n}")).collect();
    let first_reason = notes
        .omitted
        .first()
        .map(|o| format!("；例如「{}」：{}", truncate_chars(&o.name, 40), o.reason))
        .unwrap_or_default();
    format!(
        "订阅中的 {} 个节点都无法在 Lave 使用（{}）{first_reason}。Lave 支持的协议：{SUPPORTED_PROTOCOLS_TEXT}",
        notes.omitted.len().max(total),
        kinds.join("、")
    )
}

/// Canonical (NFC) form of a node or group name, so names that only differ in Unicode
/// composition (`é` vs `e` + U+0301) are one name.
pub(crate) fn canon_name(name: &str) -> Cow<'_, str> {
    if name.is_ascii() {
        return Cow::Borrowed(name);
    }
    ComposingNormalizerBorrowed::new_nfc().normalize(name)
}

/// Assigns unique names (`HK`, `HK #2`, `HK #3`, …) without any upper bound, skipping
/// `reserved` names (built-in policies and the target profile's groups).
#[derive(Debug, Default)]
pub(crate) struct NameAllocator {
    taken: HashSet<String>,
    next_suffix: HashMap<String, usize>,
}

impl NameAllocator {
    pub(crate) fn with_reserved(reserved: impl IntoIterator<Item = String>) -> Self {
        let mut taken: HashSet<String> = reserved.into_iter().collect();
        taken.insert("DIRECT".to_owned());
        taken.insert("REJECT".to_owned());
        Self {
            taken,
            next_suffix: HashMap::new(),
        }
    }

    pub(crate) fn allocate(&mut self, base: &str) -> String {
        if self.taken.insert(base.to_owned()) {
            return base.to_owned();
        }
        let mut n = self.next_suffix.get(base).copied().unwrap_or(2);
        loop {
            let candidate = format!("{base} #{n}");
            n += 1;
            if self.taken.insert(candidate.clone()) {
                self.next_suffix.insert(base.to_owned(), n);
                return candidate;
            }
        }
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// `true`/`1`/`yes`/`on` (YAML 1.1 booleans arrive as strings from a YAML 1.2 parser).
pub(crate) fn truthy(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_i64().map(|v| v != 0),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Inspect-report view of an import (used by `inspect_external_resource("subscription", …)`).
pub fn inspect_subscription(bytes: &[u8]) -> crate::resources::ResourceInspectReport {
    inspect_subscription_with_report(bytes).0
}

/// [`inspect_subscription`] plus the full [`ImportReport`] (absent when the import failed).
pub fn inspect_subscription_with_report(
    bytes: &[u8],
) -> (
    crate::resources::ResourceInspectReport,
    Option<ImportReport>,
) {
    match import_subscription(bytes, None) {
        Ok(import) => {
            let r = &import.report;
            let mut summary = format!("{} · {}", format_label(&r.format), r.summary);
            if let Some(first) = r.omitted_nodes.first() {
                let _ = write!(
                    summary,
                    "（如「{}」：{}）",
                    truncate_chars(&first.name, 40),
                    first.reason
                );
            }
            let inspect = crate::resources::ResourceInspectReport {
                valid: r.node_count > 0,
                skipped_count: r.omitted_node_count + r.dropped_rules,
                truncated: false,
                format: r.format.clone(),
                entry_count: r.rules_out,
                domain_count: 0,
                suffix_count: 0,
                keyword_count: 0,
                cidr_count: 0,
                node_count: r.node_count,
                database_type: None,
                build_epoch: None,
                summary,
            };
            (inspect, Some(import.report))
        }
        Err(e) => (
            crate::resources::ResourceInspectReport {
                valid: false,
                skipped_count: 0,
                truncated: false,
                format: "invalid".to_owned(),
                entry_count: 0,
                domain_count: 0,
                suffix_count: 0,
                keyword_count: 0,
                cidr_count: 0,
                node_count: 0,
                database_type: None,
                build_epoch: None,
                summary: e,
            },
            None,
        ),
    }
}

fn format_label(format: &str) -> &'static str {
    match format {
        "zhidu-lave-json" => "织渡 Lave 配置",
        "lave-json" => "Lave 配置",
        "mihomo-yaml" | "mihomo-yaml-base64" => "Clash/Mihomo 配置",
        "uri-list-base64" => "Base64 节点订阅",
        _ => "节点链接订阅",
    }
}
