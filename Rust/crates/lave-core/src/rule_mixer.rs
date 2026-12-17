//! 织渡 rule overlay ("规则混搭"): keeps one airport's nodes / groups / DNS / hosts and applies the
//! rules, providers and `GeoIP` tables of another 织渡 airport (`lave.json`) or a Rule Library
//! scheme (`lave-rule-pack`). Port of the Apple app's `ProfileRuleMixer` so the iPhone, Mac and
//! `OpenWrt` produce the same mixed profile from the same inputs.
//!
//! Pure and deterministic: rule targets the base airport lacks become synthesized `select` groups
//! (region- and AI-aware member ordering), unreachable base groups are pruned, the primary proxy
//! group is listed first, and `sourceSHA256` is recomputed over the sorted-key JSON.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::zhidu::DEFAULT_ZHIDU_WORKBENCH_ORIGIN;

/// Where a rule overlay came from (serialized into `zhidu.ruleOverlay`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleOverlayInfo {
    /// `"collection"` (another airport's rules) or `"ruleScheme"` (Rule Library scheme).
    pub source_type: String,
    pub source_id: String,
    pub source_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleMixError {
    InvalidBaseProfile,
    InvalidOverlayProfile,
    MissingBaseNodes,
    SerializationFailed,
}

impl RuleMixError {
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidBaseProfile => "当前节点配置无法解析，请先重新同步机场。",
            Self::InvalidOverlayProfile => "所选规则来源格式无效或不包含任何规则。",
            Self::MissingBaseNodes => "当前机场没有可用的转发节点，无法混搭规则。",
            Self::SerializationFailed => "合成混搭配置时编码失败。",
        }
    }
}

impl std::fmt::Display for RuleMixError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for RuleMixError {}

#[derive(Debug, Clone)]
pub struct MixedProfile {
    pub data: Vec<u8>,
    pub synthesized_groups: Vec<String>,
    pub rule_count: usize,
    pub needs_cn_geo: bool,
    pub cn_cidr_url: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupKind {
    DirectOnly,
    RejectOnly,
    Proxy,
}

struct Region {
    tag: &'static str,
    substrings: &'static [&'static str],
    word_tokens: &'static [&'static str],
}

/// `substrings` are unambiguous multi-char / CJK / flag strings; `word_tokens` are short ASCII ISO
/// codes matched only on whole-token boundaries (so "Claude" never matches German `"de"`).
const REGIONS: &[Region] = &[
    Region {
        tag: "hk",
        substrings: &["香港", "🇭🇰", "hong kong", "hongkong"],
        word_tokens: &["hk"],
    },
    Region {
        tag: "tw",
        substrings: &["台湾", "台灣", "🇹🇼", "taiwan"],
        word_tokens: &["tw"],
    },
    Region {
        tag: "jp",
        substrings: &["日本", "🇯🇵", "japan", "tokyo", "osaka"],
        word_tokens: &["jp"],
    },
    Region {
        tag: "sg",
        substrings: &["新加坡", "狮城", "🇸🇬", "singapore"],
        word_tokens: &["sg"],
    },
    Region {
        tag: "us",
        substrings: &[
            "美国",
            "美國",
            "🇺🇸",
            "united states",
            "america",
            "los angeles",
            "silicon valley",
            "san jose",
            "seattle",
            "new york",
        ],
        word_tokens: &["us", "usa"],
    },
    Region {
        tag: "kr",
        substrings: &["韩国", "韓國", "🇰🇷", "korea", "seoul"],
        word_tokens: &["kr"],
    },
    Region {
        tag: "uk",
        substrings: &["英国", "英國", "🇬🇧", "united kingdom", "london"],
        word_tokens: &["uk", "gb"],
    },
    Region {
        tag: "de",
        substrings: &["德国", "德國", "🇩🇪", "germany", "frankfurt"],
        word_tokens: &["de"],
    },
];

const AI_TOKENS: &[&str] = &[
    "ai",
    "openai",
    "chatgpt",
    "claude",
    "gemini",
    "copilot",
    "perplexity",
    "anthropic",
    "人工智能",
];

const SUPPORTED_ATOMS: &[&str] = &[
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

const PRIVATE_GEO_CIDRS: &[&str] = &[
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

fn str_field<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

fn string_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn is_builtin(name: &str) -> bool {
    matches!(name.to_uppercase().as_str(), "DIRECT" | "REJECT")
}

fn normalize_group_name(name: &str) -> String {
    name.chars()
        .filter(|c| {
            c.is_alphanumeric() || ('\u{4E00}'..='\u{9FFF}').contains(c) || *c == '-' || *c == '_'
        })
        .flat_map(char::to_lowercase)
        .collect()
}

fn ascii_word_tokens(lower: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let push = |cur: &str, out: &mut HashSet<String>| {
        out.insert(cur.to_owned());
        // Also peel trailing digits ("hk01" -> "hk", "us2" -> "us").
        let letters: String = cur.chars().take_while(char::is_ascii_alphabetic).collect();
        if letters.len() >= 2 && letters != cur {
            out.insert(letters);
        }
    };
    let mut current = String::new();
    for c in lower.chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            current.push(c);
        } else if !current.is_empty() {
            push(&current, &mut out);
            current.clear();
        }
    }
    if !current.is_empty() {
        push(&current, &mut out);
    }
    out
}

fn matches_region(name: &str, region: &Region) -> bool {
    let lower = name.to_lowercase();
    if region.substrings.iter().any(|s| lower.contains(s)) {
        return true;
    }
    let tokens = ascii_word_tokens(&lower);
    region.word_tokens.iter().any(|t| tokens.contains(*t))
}

fn matched_region(name: &str) -> Option<&'static Region> {
    REGIONS.iter().find(|r| matches_region(name, r))
}

/// Region tag (`hk`, `jp`, `us`, …) a node name refers to, if any.
pub(crate) fn region_tag(name: &str) -> Option<&'static str> {
    matched_region(name).map(|r| r.tag)
}

fn matches_ai_token(name: &str) -> bool {
    let lower = name.to_lowercase();
    if lower.contains("人工智能") {
        return true;
    }
    let tokens = ascii_word_tokens(&lower);
    AI_TOKENS.iter().any(|t| {
        if t.chars().count() <= 2 {
            tokens.contains(*t)
        } else {
            lower.contains(t)
        }
    })
}

fn dedup(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = HashSet::new();
    items
        .into_iter()
        .filter(|s| !s.is_empty() && seen.insert(s.clone()))
        .collect()
}

fn infer_kind_from_name(name: &str) -> GroupKind {
    let lower = normalize_group_name(name);
    if lower.contains("直连") || lower.contains("direct") || lower.contains("国内") {
        GroupKind::DirectOnly
    } else if lower.contains("广告")
        || lower.contains("拦截")
        || lower.contains("reject")
        || lower.contains("block")
    {
        GroupKind::RejectOnly
    } else {
        GroupKind::Proxy
    }
}

fn classify_overlay_group(
    name: &str,
    map: &HashMap<String, Vec<String>>,
    visited: &mut HashSet<String>,
) -> GroupKind {
    let upper = name.to_uppercase();
    if upper == "DIRECT" || upper == "PASS" {
        return GroupKind::DirectOnly;
    }
    if upper == "REJECT" || upper == "REJECT-DROP" {
        return GroupKind::RejectOnly;
    }
    let Some(proxies) = map
        .get(name)
        .filter(|p| !p.is_empty() && !visited.contains(name))
    else {
        return infer_kind_from_name(name);
    };
    visited.insert(name.to_owned());
    let kinds: Vec<GroupKind> = proxies
        .iter()
        .map(|p| classify_overlay_group(p, map, &mut visited.clone()))
        .collect();
    if kinds.iter().all(|k| *k == GroupKind::DirectOnly) {
        GroupKind::DirectOnly
    } else if kinds.iter().all(|k| *k == GroupKind::RejectOnly) {
        GroupKind::RejectOnly
    } else {
        GroupKind::Proxy
    }
}

fn select_primary_proxy_group(
    base_groups: &[Value],
    non_trivial: &[String],
    fallback_node: &str,
) -> String {
    for token in [
        "节点选择",
        "proxy",
        "代理",
        "手动选择",
        "默认代理",
        "select",
        "出口",
    ] {
        if let Some(m) = non_trivial
            .iter()
            .find(|g| normalize_group_name(g).contains(token))
        {
            return m.clone();
        }
    }
    let first_select = base_groups
        .iter()
        .filter_map(Value::as_object)
        .find_map(|g| {
            let name = str_field(g, "name")?;
            (str_field(g, "type") == Some("select") && non_trivial.iter().any(|n| n == name))
                .then(|| name.to_owned())
        });
    first_select
        .or_else(|| non_trivial.first().cloned())
        .unwrap_or_else(|| fallback_node.to_owned())
}

fn build_proxy_group_members(
    name: &str,
    primary: &str,
    non_trivial: &[String],
    node_names: &[String],
) -> Vec<String> {
    let mut prioritized: Vec<String> = Vec::new();
    if let Some(region) = matched_region(name) {
        prioritized.extend(
            non_trivial
                .iter()
                .filter(|g| matches_region(g, region))
                .cloned(),
        );
        prioritized.extend(
            node_names
                .iter()
                .filter(|n| matches_region(n, region))
                .take(8)
                .cloned(),
        );
    }
    if prioritized.is_empty() && matches_ai_token(name) {
        let preferred = ["us", "sg", "jp", "tw"];
        for tag in preferred {
            if let Some(region) = REGIONS.iter().find(|r| r.tag == tag) {
                prioritized.extend(
                    non_trivial
                        .iter()
                        .filter(|g| matches_region(g, region))
                        .cloned(),
                );
            }
        }
        if prioritized.is_empty() {
            for tag in preferred {
                if let Some(region) = REGIONS.iter().find(|r| r.tag == tag) {
                    prioritized.extend(
                        node_names
                            .iter()
                            .filter(|n| matches_region(n, region))
                            .take(4)
                            .cloned(),
                    );
                }
            }
        }
    }
    let utility: Vec<String> = non_trivial
        .iter()
        .filter(|g| {
            if g.as_str() == primary {
                return false;
            }
            if matched_region(g).is_some() {
                return true;
            }
            let lower = normalize_group_name(g);
            [
                "自动", "auto", "urltest", "故障", "fallback", "均衡", "手动",
            ]
            .iter()
            .any(|t| lower.contains(t))
        })
        .cloned()
        .collect();
    prioritized.push(primary.to_owned());
    prioritized.extend(utility.iter().take(12).cloned());
    if utility.is_empty() {
        prioritized.extend(node_names.iter().take(12).cloned());
    }
    prioritized.push("DIRECT".to_owned());
    dedup(prioritized)
}

fn string_array_map(raw: Option<&Value>) -> HashMap<String, Vec<String>> {
    let mut out = HashMap::new();
    if let Some(obj) = raw.and_then(Value::as_object) {
        for (k, v) in obj {
            let list = string_list(Some(v));
            if !list.is_empty() {
                out.insert(k.clone(), list);
            }
        }
    }
    out
}

fn prune_and_order_groups(
    all_groups: &[Value],
    rules: &[Value],
    base_nodes: &[Value],
    primary: &str,
) -> Vec<Value> {
    let mut by_name: HashMap<String, Value> = HashMap::new();
    let mut ordered: Vec<String> = Vec::new();
    for g in all_groups {
        let Some(name) = g
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
        else {
            continue;
        };
        if !by_name.contains_key(name) {
            by_name.insert(name.to_owned(), g.clone());
            ordered.push(name.to_owned());
        }
    }
    let mut queue: Vec<String> = vec![primary.to_owned()];
    queue.extend(
        rules
            .iter()
            .filter_map(|r| r.get("target").and_then(Value::as_str))
            .filter(|t| !t.is_empty())
            .map(str::to_owned),
    );
    for node in base_nodes {
        let dialer = node
            .get("dialer-proxy")
            .or_else(|| node.get("dialerProxy"))
            .and_then(Value::as_str)
            .filter(|d| !d.is_empty());
        if let Some(d) = dialer {
            queue.push(d.to_owned());
        }
    }
    let mut reachable: HashSet<String> = HashSet::new();
    while let Some(cur) = queue.pop() {
        let Some(group) = by_name.get(&cur) else {
            continue;
        };
        if !reachable.insert(cur.clone()) {
            continue;
        }
        for member in string_list(group.get("proxies")) {
            if by_name.contains_key(&member) && !reachable.contains(&member) {
                queue.push(member);
            }
        }
        if let Some(fb) = group
            .get("empty-fallback")
            .or_else(|| group.get("emptyFallback"))
            .and_then(Value::as_str)
            && by_name.contains_key(fb)
            && !reachable.contains(fb)
        {
            queue.push(fb.to_owned());
        }
    }
    let mut out = Vec::new();
    if reachable.contains(primary)
        && let Some(g) = by_name.get(primary)
    {
        out.push(g.clone());
    }
    for name in ordered {
        if name != primary
            && reachable.contains(&name)
            && let Some(g) = by_name.get(&name)
        {
            out.push(g.clone());
        }
    }
    out
}

fn sanitize_origin(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return DEFAULT_ZHIDU_WORKBENCH_ORIGIN.to_owned();
    };
    let trimmed = raw.trim().trim_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    let (https, rest) = if let Some(r) = lower.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = lower.strip_prefix("http://") {
        (false, r)
    } else {
        return DEFAULT_ZHIDU_WORKBENCH_ORIGIN.to_owned();
    };
    let host = rest.split(':').next().unwrap_or("").to_ascii_lowercase();
    let bad = rest.is_empty()
        || rest.contains(['/', '?', '#', '@', ' ', '"', '\'', '<', '>', '\\'])
        || host.is_empty()
        || matches!(host.rsplit('.').next(), Some("internal" | "local"));
    if bad || (!https && host != "localhost" && host != "127.0.0.1") {
        return DEFAULT_ZHIDU_WORKBENCH_ORIGIN.to_owned();
    }
    trimmed.to_owned()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Mixes `overlay` rules onto the `base` airport profile. Both inputs are JSON bytes.
#[allow(clippy::too_many_lines)]
pub fn mix_rule_overlay(
    base_profile: &[u8],
    overlay: &[u8],
    info: &RuleOverlayInfo,
) -> Result<MixedProfile, RuleMixError> {
    let mut base: Map<String, Value> = match serde_json::from_slice(base_profile) {
        Ok(Value::Object(m)) => m,
        _ => return Err(RuleMixError::InvalidBaseProfile),
    };
    let base_nodes: Vec<Value> = base
        .get("nodes")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .cloned()
        .ok_or(RuleMixError::InvalidBaseProfile)?;
    let overlay: Map<String, Value> = match serde_json::from_slice(overlay) {
        Ok(Value::Object(m)) => m,
        _ => return Err(RuleMixError::InvalidOverlayProfile),
    };
    let overlay_rules: Vec<Value> = overlay
        .get("rules")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .cloned()
        .ok_or(RuleMixError::InvalidOverlayProfile)?;

    let node_names: Vec<String> = base_nodes
        .iter()
        .filter_map(|n| n.get("name").and_then(Value::as_str))
        .filter(|n| !n.is_empty())
        .map(str::to_owned)
        .collect();
    if node_names.is_empty() {
        return Err(RuleMixError::MissingBaseNodes);
    }
    let node_set: HashSet<&str> = node_names.iter().map(String::as_str).collect();

    let mut base_groups: Vec<Value> = base
        .get("groups")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let base_group_names: HashSet<String> = base_groups
        .iter()
        .filter_map(|g| g.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect();
    let mut normalized_base: HashMap<String, String> = HashMap::new();
    let mut non_trivial: Vec<String> = Vec::new();
    for g in &base_groups {
        let Some(name) = g
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
        else {
            continue;
        };
        let norm = normalize_group_name(name);
        if !norm.is_empty() {
            normalized_base
                .entry(norm)
                .or_insert_with(|| name.to_owned());
        }
        let proxies = string_list(g.get("proxies"));
        if !proxies.is_empty() && !proxies.iter().all(|p| is_builtin(p)) {
            non_trivial.push(name.to_owned());
        }
    }
    let primary = select_primary_proxy_group(&base_groups, &non_trivial, &node_names[0]);

    let overlay_group_map: HashMap<String, Vec<String>> = overlay
        .get("groups")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_object)
                .filter_map(|g| {
                    let name = str_field(g, "name").filter(|n| !n.is_empty())?;
                    g.get("proxies")?.as_array()?;
                    Some((name.to_owned(), string_list(g.get("proxies"))))
                })
                .collect()
        })
        .unwrap_or_default();
    let overlay_providers: Map<String, Value> = overlay
        .get("providers")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let mut synthesized: Vec<String> = Vec::new();
    let mut synthesized_set: HashSet<String> = HashSet::new();
    let mut remapped: Vec<Value> = Vec::new();
    let mut used_providers: HashSet<String> = HashSet::new();
    let mut used_geo: HashSet<String> = HashSet::new();
    let mut saw_final = false;

    let mut resolve_target = |raw: &str, base_groups: &mut Vec<Value>| -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return primary.clone();
        }
        match trimmed.to_uppercase().as_str() {
            "DIRECT" | "PASS" => return "DIRECT".to_owned(),
            "REJECT" | "REJECT-DROP" => return "REJECT".to_owned(),
            "PROXY" => return primary.clone(),
            _ => {}
        }
        if base_group_names.contains(trimmed) || node_set.contains(trimmed) {
            return trimmed.to_owned();
        }
        let norm = normalize_group_name(trimmed);
        if !norm.is_empty()
            && let Some(m) = normalized_base.get(&norm)
        {
            return m.clone();
        }
        if synthesized_set.contains(trimmed) {
            return trimmed.to_owned();
        }
        let members = match classify_overlay_group(trimmed, &overlay_group_map, &mut HashSet::new())
        {
            GroupKind::DirectOnly => dedup(["DIRECT".to_owned(), primary.clone()]),
            GroupKind::RejectOnly => dedup(["REJECT".to_owned(), "DIRECT".to_owned()]),
            GroupKind::Proxy => {
                build_proxy_group_members(trimmed, &primary, &non_trivial, &node_names)
            }
        };
        base_groups.push(serde_json::json!({
            "name": trimmed,
            "type": "select",
            "proxies": members,
        }));
        synthesized_set.insert(trimmed.to_owned());
        synthesized.push(trimmed.to_owned());
        trimmed.to_owned()
    };

    for rule in &overlay_rules {
        let (Some(raw_target), Some(atoms)) = (
            rule.get("target").and_then(Value::as_str),
            rule.get("atoms").and_then(Value::as_array),
        ) else {
            continue;
        };
        if atoms.is_empty() {
            let target = resolve_target(raw_target, &mut base_groups);
            remapped.push(serde_json::json!({ "target": target, "atoms": [] }));
            saw_final = true;
            break;
        }
        let mut clean: Vec<Value> = Vec::with_capacity(atoms.len());
        let mut rule_providers: Vec<String> = Vec::new();
        let mut rule_geo: Vec<String> = Vec::new();
        let mut unsupported = false;
        for atom in atoms {
            let (Some(kind), Some(value)) = (
                atom.get("kind").and_then(Value::as_str),
                atom.get("value").and_then(Value::as_str),
            ) else {
                unsupported = true;
                break;
            };
            let kind = kind.to_uppercase();
            if !SUPPORTED_ATOMS.contains(&kind.as_str()) {
                unsupported = true;
                break;
            }
            match kind.as_str() {
                "RULE-SET" => {
                    if !overlay_providers.contains_key(value) {
                        unsupported = true;
                        break;
                    }
                    rule_providers.push(value.to_owned());
                }
                "GEOIP" => {
                    rule_geo.push(format!("GEOIP:{}", value.to_uppercase()));
                }
                "IP-ASN" => {
                    rule_geo.push(format!("IP-ASN:{value}"));
                }
                _ => {}
            }
            clean.push(serde_json::json!({
                "kind": kind,
                "value": value,
                "noResolve": atom.get("noResolve").and_then(Value::as_bool).unwrap_or(false),
            }));
        }
        // Targets resolve only for rules that survive, so dropped rules never synthesize groups.
        if !unsupported && !clean.is_empty() {
            used_providers.extend(rule_providers);
            used_geo.extend(rule_geo);
            let target = resolve_target(raw_target, &mut base_groups);
            remapped.push(serde_json::json!({ "target": target, "atoms": clean }));
        }
    }
    if !saw_final {
        remapped.push(serde_json::json!({ "target": primary, "atoms": [] }));
    }

    let mut providers = Map::new();
    let mut used_sorted: Vec<&String> = used_providers.iter().collect();
    used_sorted.sort();
    for key in used_sorted {
        if let Some(v) = overlay_providers.get(key) {
            providers.insert(key.clone(), v.clone());
        }
    }

    let overlay_geo = string_array_map(overlay.get("geo"));
    let base_geo = string_array_map(base.get("geo"));
    let mut merged_geo: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for key in used_geo {
        let list = overlay_geo
            .get(&key)
            .filter(|l| !l.is_empty())
            .or_else(|| base_geo.get(&key).filter(|l| !l.is_empty()))
            .cloned()
            .unwrap_or_else(|| {
                if key == "GEOIP:PRIVATE" || key == "GEOIP:LAN" {
                    PRIVATE_GEO_CIDRS.iter().map(|s| (*s).to_owned()).collect()
                } else {
                    Vec::new()
                }
            });
        merged_geo.insert(key, list);
    }

    let pruned = prune_and_order_groups(&base_groups, &remapped, &base_nodes, &primary);

    let needs_cn_geo = merged_geo.contains_key("GEOIP:CN");
    let overlay_zhidu = overlay.get("zhidu").and_then(Value::as_object);
    let base_zhidu: Map<String, Value> = base
        .get("zhidu")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let workbench_origin = sanitize_origin(
        str_field(&base_zhidu, "workbenchOrigin")
            .or_else(|| str_field(&overlay, "workbenchOrigin"))
            .or_else(|| overlay_zhidu.and_then(|z| str_field(z, "workbenchOrigin"))),
    );
    let geo_res_url = |z: Option<&Map<String, Value>>| -> Option<String> {
        z?.get("geoResources")?
            .get("cnCidrUrl")?
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let cn_cidr_url = needs_cn_geo.then(|| {
        str_field(&overlay, "cnCidrUrl")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| geo_res_url(overlay_zhidu))
            .or_else(|| geo_res_url(Some(&base_zhidu)))
            .unwrap_or_else(|| format!("{workbench_origin}/rules/github/loyal-cncidr.list"))
    });

    let mut zhidu = base_zhidu;
    zhidu.entry("schemaVersion").or_insert_with(|| 1.into());
    zhidu.entry("provider").or_insert_with(|| "zhidu".into());
    zhidu.insert("workbenchOrigin".to_owned(), workbench_origin.into());
    match &cn_cidr_url {
        Some(url) => {
            zhidu.insert(
                "geoResources".to_owned(),
                serde_json::json!({ "cnCidrUrl": url }),
            );
        }
        None => {
            zhidu.remove("geoResources");
        }
    }
    zhidu.insert(
        "ruleOverlay".to_owned(),
        serde_json::to_value(info).map_err(|_| RuleMixError::SerializationFailed)?,
    );

    base.insert("groups".to_owned(), Value::Array(pruned));
    base.insert("rules".to_owned(), Value::Array(remapped.clone()));
    base.insert("providers".to_owned(), Value::Object(providers.clone()));
    base.insert(
        "geo".to_owned(),
        serde_json::to_value(&merged_geo).map_err(|_| RuleMixError::SerializationFailed)?,
    );
    base.insert("zhidu".to_owned(), Value::Object(zhidu));
    base.remove("sourceSHA256");

    // `serde_json::Map` is key-sorted (no `preserve_order`), matching the app's `.sortedKeys`.
    let without_hash = serde_json::to_vec(&Value::Object(base.clone()))
        .map_err(|_| RuleMixError::SerializationFailed)?;
    base.insert("sourceSHA256".to_owned(), sha256_hex(&without_hash).into());
    let data =
        serde_json::to_vec(&Value::Object(base)).map_err(|_| RuleMixError::SerializationFailed)?;

    let provider_entries: usize = providers
        .values()
        .filter_map(|v| v.get("values").and_then(Value::as_array))
        .map(Vec::len)
        .sum();
    Ok(MixedProfile {
        data,
        synthesized_groups: synthesized,
        rule_count: remapped.len() + provider_entries,
        needs_cn_geo,
        cn_cidr_url,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CompiledRoutingProfile;

    fn base_profile() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "sourceSHA256": "base",
            "nodes": [
                {"name": "🇭🇰 HK 01", "type": "anytls", "server": "hk.example.com", "port": 443,
                 "password": "p", "sni": "hk.example.com", "alpn": ["h2"]},
                {"name": "🇺🇸 US 01", "type": "anytls", "server": "us.example.com", "port": 443,
                 "password": "p", "sni": "us.example.com", "alpn": ["h2"], "skip-cert-verify": true}
            ],
            "groups": [
                {"name": "🚀 节点选择", "type": "select", "proxies": ["♻️ 自动选择", "🇭🇰 香港节点", "🇺🇸 US 01", "DIRECT"]},
                {"name": "♻️ 自动选择", "type": "url-test", "proxies": ["🇭🇰 HK 01", "🇺🇸 US 01"], "url": "http://www.gstatic.com/generate_204", "interval": 300},
                {"name": "🇭🇰 香港节点", "type": "select", "proxies": ["🇭🇰 HK 01"]},
                {"name": "🇺🇸 美国节点", "type": "select", "proxies": ["🇺🇸 US 01"]},
                {"name": "🐟 漏网之鱼", "type": "select", "proxies": ["🚀 节点选择", "DIRECT"]},
                {"name": "Unused Dead", "type": "select", "proxies": ["DIRECT"]}
            ],
            "rules": [{"target": "🐟 漏网之鱼", "atoms": []}],
            "providers": {},
            "geo": {"GEOIP:CN": ["1.0.1.0/24"]},
            "settings": {"mode": "rule"},
            "zhidu": {"schemaVersion": 1, "provider": "zhidu", "workbenchOrigin": "https://app.zhidu.app", "collectionName": "example-airport"}
        }))
        .unwrap()
    }

    fn scheme_pack() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 1,
            "kind": "lave-rule-pack",
            "groups": [
                {"name": "🤖 AI 服务", "type": "select", "proxies": ["🇺🇸 美国节点", "节点选择"]},
                {"name": "🎯 全球直连", "type": "select", "proxies": ["DIRECT"]},
                {"name": "🛑 广告拦截", "type": "select", "proxies": ["REJECT"]}
            ],
            "rules": [
                {"target": "🤖 AI 服务", "atoms": [{"kind": "DOMAIN-SUFFIX", "value": "openai.com", "noResolve": false}]},
                {"target": "🛑 广告拦截", "atoms": [{"kind": "RULE-SET", "value": "ads", "noResolve": false}]},
                {"target": "🎯 全球直连", "atoms": [{"kind": "GEOIP", "value": "cn", "noResolve": true}]},
                {"target": "Proxy", "atoms": [{"kind": "PROCESS-NAME", "value": "curl"}]},
                {"target": "Missing", "atoms": [{"kind": "RULE-SET", "value": "nope"}]},
                {"target": "节点选择", "atoms": []},
                {"target": "DIRECT", "atoms": [{"kind": "DOMAIN", "value": "after-final.example"}]}
            ],
            "providers": {"ads": {"kind": "domain", "values": ["ads.example", "track.example"]}},
            "geo": {},
            "workbenchOrigin": "https://app.zhidu.app"
        }))
        .unwrap()
    }

    fn info() -> RuleOverlayInfo {
        RuleOverlayInfo {
            source_type: "ruleScheme".into(),
            source_id: "0f0f0f0f-0000-4000-8000-000000000001".into(),
            source_name: "家庭规则".into(),
            version: Some(3),
            sha256: Some("abc".into()),
        }
    }

    #[test]
    fn mixes_scheme_rules_onto_base_nodes_and_compiles() {
        let mixed = mix_rule_overlay(&base_profile(), &scheme_pack(), &info()).unwrap();
        let doc: Value = serde_json::from_slice(&mixed.data).unwrap();
        // Rules: unsupported/missing-provider rules dropped, stops at the final rule.
        let rules = doc["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[3]["target"], "🚀 节点选择");
        assert_eq!(rules[3]["atoms"].as_array().unwrap().len(), 0);
        // Synthesized semantic groups: AI prefers the US regional group first.
        assert_eq!(
            mixed.synthesized_groups,
            vec!["🤖 AI 服务", "🛑 广告拦截", "🎯 全球直连"]
        );
        let groups = doc["groups"].as_array().unwrap();
        assert_eq!(
            groups[0]["name"], "🚀 节点选择",
            "primary proxy group leads"
        );
        let ai = groups.iter().find(|g| g["name"] == "🤖 AI 服务").unwrap();
        assert_eq!(ai["proxies"][0], "🇺🇸 美国节点");
        let ads = groups.iter().find(|g| g["name"] == "🛑 广告拦截").unwrap();
        assert_eq!(ads["proxies"], serde_json::json!(["REJECT", "DIRECT"]));
        let direct = groups.iter().find(|g| g["name"] == "🎯 全球直连").unwrap();
        assert_eq!(direct["proxies"][0], "DIRECT");
        // Unreachable base groups are pruned.
        assert!(groups.iter().all(|g| g["name"] != "Unused Dead"));
        assert!(groups.iter().all(|g| g["name"] != "🐟 漏网之鱼"));
        // Providers filtered, geo falls back to base CN list, overlay metadata recorded.
        assert_eq!(doc["providers"].as_object().unwrap().len(), 1);
        assert_eq!(doc["geo"]["GEOIP:CN"], serde_json::json!(["1.0.1.0/24"]));
        assert!(mixed.needs_cn_geo);
        assert_eq!(
            mixed.cn_cidr_url.as_deref(),
            Some("https://app.zhidu.app/rules/github/loyal-cncidr.list")
        );
        assert_eq!(doc["zhidu"]["ruleOverlay"]["sourceName"], "家庭规则");
        assert_eq!(doc["zhidu"]["ruleOverlay"]["version"], 3);
        assert_eq!(doc["zhidu"]["collectionName"], "example-airport");
        assert_eq!(doc["nodes"].as_array().unwrap().len(), 2);
        assert_eq!(mixed.rule_count, 4 + 2);
        // The mixed profile is a valid Lave profile (fingerprint-less nodes included).
        let compiled = CompiledRoutingProfile::from_json_bytes(&mixed.data).unwrap();
        compiled.validate_egress_nodes().unwrap();
        assert_eq!(
            compiled
                .zhidu
                .as_ref()
                .and_then(|z| z.rule_overlay.as_ref())
                .map(|o| o.source_id.as_str()),
            Some("0f0f0f0f-0000-4000-8000-000000000001")
        );
    }

    #[test]
    fn mixing_is_deterministic_and_hash_covers_content() {
        let a = mix_rule_overlay(&base_profile(), &scheme_pack(), &info()).unwrap();
        let b = mix_rule_overlay(&base_profile(), &scheme_pack(), &info()).unwrap();
        assert_eq!(a.data, b.data);
        let doc: Value = serde_json::from_slice(&a.data).unwrap();
        let mut stripped = doc.as_object().unwrap().clone();
        let hash = stripped.remove("sourceSHA256").unwrap();
        assert_eq!(
            hash,
            sha256_hex(&serde_json::to_vec(&Value::Object(stripped)).unwrap())
        );
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert_eq!(
            mix_rule_overlay(b"{}", &scheme_pack(), &info()).unwrap_err(),
            RuleMixError::InvalidBaseProfile
        );
        assert_eq!(
            mix_rule_overlay(&base_profile(), br#"{"rules":[]}"#, &info()).unwrap_err(),
            RuleMixError::InvalidOverlayProfile
        );
    }

    #[test]
    fn region_tokens_respect_word_boundaries() {
        assert!(matches_region(
            "JP01 Tokyo",
            REGIONS.iter().find(|r| r.tag == "jp").unwrap()
        ));
        assert!(matches_region(
            "us2",
            REGIONS.iter().find(|r| r.tag == "us").unwrap()
        ));
        assert!(!matches_region(
            "Claude",
            REGIONS.iter().find(|r| r.tag == "de").unwrap()
        ));
        assert!(matches_ai_token("🤖 AI 服务"));
        assert!(!matches_ai_token("Main Proxy"));
        assert_eq!(
            sanitize_origin(Some("https://evil.internal")),
            DEFAULT_ZHIDU_WORKBENCH_ORIGIN
        );
        assert_eq!(
            sanitize_origin(Some("http://localhost:3000/")),
            "http://localhost:3000"
        );
    }
}
