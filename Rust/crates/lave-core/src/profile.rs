//! Full compiled routing profile (`routing.json` v1, up to 32 MiB) compatible with
//! Lave Apple profiles: `AnyTLS`/`SOCKS5` nodes, `select`/`url-test` groups with DAG
//! validation, IPv4/IPv6 merged `PrefixSet`, `SuffixIndex`-accelerated `RULE-SET` domain
//! sets, `GEOIP`/`IP-ASN`, `noResolve`, and `ProfileDnsSettings`.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::anytls::parse_cert_fingerprint_hex;
use crate::domain::Domain;
use crate::fast_route::FirstMatchIpMap;
use crate::matcher::{DomainMatcher, DomainMatcherBuilder, domain_matches_suffix};
use crate::policy::SuffixIndex;
use crate::zhidu::ZhiduProfileMeta;

const MAX_PROFILE_BYTES: usize = 32 * 1024 * 1024;

/// Errors raised during profile compilation or routing evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    #[error("invalid routing profile")]
    InvalidProfile,
    #[error("invalid destination")]
    InvalidDestination,
    #[error("DNS resolution required for IP/GeoIP/ASN rule")]
    ResolutionRequired,
    #[error("unknown group selection")]
    UnknownSelection,
}

/// JSON helper accepting either a single string or an array of strings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum OneOrManyStrings {
    One(String),
    Many(Vec<String>),
}

impl OneOrManyStrings {
    pub fn values(&self) -> Vec<String> {
        match self {
            Self::One(s) => vec![s.clone()],
            Self::Many(v) => v.clone(),
        }
    }
}

/// DNS section inside `settings.dns` of a compiled routing profile.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProfileDnsConfig {
    pub enable: Option<bool>,
    pub ipv6: Option<bool>,
    #[serde(rename = "direct-nameserver-follow-policy")]
    pub follow_direct_policy: Option<bool>,
    #[serde(rename = "use-system-hosts")]
    pub use_system_hosts: Option<bool>,
    #[serde(rename = "use-hosts")]
    pub use_hosts: Option<bool>,
    #[serde(rename = "enhanced-mode")]
    pub enhanced_mode: Option<String>,
    #[serde(rename = "fake-ip-range")]
    pub fake_ip_range: Option<String>,
    #[serde(rename = "fake-ip-filter")]
    pub fake_ip_filters: Option<Vec<String>>,
    #[serde(rename = "nameserver")]
    pub normal: Option<OneOrManyStrings>,
    #[serde(rename = "direct-nameserver")]
    pub direct: Option<OneOrManyStrings>,
    #[serde(rename = "proxy-server-nameserver")]
    pub proxy: Option<OneOrManyStrings>,
    #[serde(rename = "default-nameserver")]
    pub bootstrap: Option<OneOrManyStrings>,
    #[serde(rename = "nameserver-policy")]
    pub policy: Option<HashMap<String, OneOrManyStrings>>,
}

/// Top-level `settings` subset consumed by `RuntimeDns`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProfileDnsSettings {
    pub hosts: Option<HashMap<String, OneOrManyStrings>>,
    pub dns: Option<ProfileDnsConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObfsOptions {
    pub mode: String,
    pub host: String,
}

/// Proxy node specification (`anytls`, `trojan`, `ss`, or `socks5`).
#[derive(Debug, Clone, Deserialize)]
pub struct ProfileNode {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub server: String,
    pub port: u16,
    pub cipher: Option<String>,
    pub plugin: Option<String>,
    #[serde(rename = "plugin-opts")]
    pub plugin_opts: Option<ObfsOptions>,
    pub password: Option<String>,
    pub username: Option<String>,
    pub sni: Option<String>,
    pub fingerprint: Option<String>,
    #[serde(rename = "skip-cert-verify")]
    pub skip_cert_verify: Option<bool>,
    #[serde(rename = "client-fingerprint")]
    pub client_fingerprint: Option<String>,
    #[serde(rename = "client-metadata")]
    pub client_metadata: Option<String>,
    #[serde(rename = "dialer-proxy")]
    pub dialer_proxy: Option<String>,
    pub alpn: Option<Vec<String>>,
    pub udp: Option<bool>,
    /// Optional `WanFuse` egress intent pinning this proxy node's underlay carrier or bond lane
    /// (e.g. `"wan(ctcc)"`, `"wan(lowest_latency)"`, `"bond(smoothing)"`).
    #[serde(rename = "wanfuse-egress", default)]
    pub wanfuse_egress: Option<String>,
}

impl ProfileNode {
    pub fn validate_shadowsocks(&self) -> Result<(), ProfileError> {
        let supported_plugin = match (&self.plugin, &self.plugin_opts) {
            (None, None) => true,
            (Some(plugin), Some(opts)) => {
                plugin == "obfs"
                    && opts.mode == "http"
                    && crate::domain::Domain::parse(&opts.host).is_ok()
            }
            _ => false,
        };
        if self.kind != "ss"
            || !matches!(
                self.cipher.as_deref(),
                Some("aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305")
            )
            || !supported_plugin
            || self.password.as_ref().is_none_or(String::is_empty)
            || self.server.trim().is_empty()
            || self.port == 0
            || self.dialer_proxy.is_some()
        {
            return Err(ProfileError::InvalidProfile);
        }
        Ok(())
    }
}

/// Proxy policy group specification (`select` or `url-test`).
#[derive(Debug, Clone, Deserialize)]
pub struct ProfileGroup {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub proxies: Vec<String>,
    pub url: Option<String>,
    #[serde(rename = "empty-fallback")]
    pub empty_fallback: Option<String>,
    pub interval: Option<i64>,
    pub tolerance: Option<f64>,
    /// Presentation only: the image a client may show beside the group (Mihomo `icon`). Never
    /// read by routing; the summary passes it on only when [`safe_icon_url`] accepts it.
    #[serde(default)]
    pub icon: Option<String>,
}

/// Longest group icon URL passed to clients.
const MAX_ICON_URL_BYTES: usize = 2048;

/// Accepts a group icon only as a plain `https://host/...` URL without whitespace or control
/// characters, so clients never fetch a local file, a non-TLS URL or a crafted string.
#[must_use]
pub fn safe_icon_url(raw: &str) -> Option<&str> {
    let rest = raw.strip_prefix("https://")?;
    let host_ok = rest
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '[');
    let clean = raw.len() <= MAX_ICON_URL_BYTES
        && !raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\');
    (host_ok && clean).then_some(raw)
}

/// Resolved route result matching `CompiledRoutingProfile.swift`'s `ProfileRoute`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileRoute {
    pub name: String,
    pub groups: Vec<String>,
    pub rule_index: Option<usize>,
}

/// Compact sorted, merged IPv4 + IPv6 interval set with `O(log N)` membership testing.
/// IPv4 intervals occupy just 8 bytes each; IPv6 intervals occupy 32 bytes each.
#[derive(Debug, Clone)]
pub struct PrefixSet {
    v4: Box<[(u32, u32)]>,
    v6: Box<[(u128, u128)]>,
}

impl PrefixSet {
    pub fn empty() -> Self {
        Self {
            v4: Box::new([]),
            v6: Box::new([]),
        }
    }

    pub fn from_cidrs<'a>(cidrs: impl IntoIterator<Item = &'a str>) -> Result<Self, ProfileError> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for cidr in cidrs {
            let (addr_str, prefix_str) =
                cidr.split_once('/').ok_or(ProfileError::InvalidProfile)?;
            let prefix: u32 = prefix_str
                .parse()
                .map_err(|_| ProfileError::InvalidProfile)?;
            if let Ok(ip) = addr_str.parse::<Ipv4Addr>() {
                if prefix > 32 {
                    return Err(ProfileError::InvalidProfile);
                }
                let raw = u32::from(ip);
                let host_bits = 32 - prefix;
                let mask = if host_bits == 32 {
                    u32::MAX
                } else {
                    (1u32 << host_bits) - 1
                };
                v4.push((raw & !mask, raw | mask));
            } else if let Ok(ip) = addr_str.parse::<Ipv6Addr>() {
                if prefix > 128 {
                    return Err(ProfileError::InvalidProfile);
                }
                let raw = u128::from(ip);
                let host_bits = 128 - prefix;
                let mask = if host_bits == 128 {
                    u128::MAX
                } else {
                    (1u128 << host_bits) - 1
                };
                v6.push((raw & !mask, raw | mask));
            } else {
                return Err(ProfileError::InvalidProfile);
            }
        }
        Ok(Self {
            v4: merge_intervals(v4).into_boxed_slice(),
            v6: merge_intervals(v6).into_boxed_slice(),
        })
    }

    #[inline]
    pub(crate) fn v4_intervals(&self) -> &[(u32, u32)] {
        &self.v4
    }

    #[inline]
    pub(crate) fn v6_intervals(&self) -> &[(u128, u128)] {
        &self.v6
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(addr) => interval_contains(&self.v4, u32::from(addr)),
            IpAddr::V6(addr) => interval_contains(&self.v6, u128::from(addr)),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// The single aligned CIDR block this set holds, as `(is_v6, network, prefix length)`,
    /// with IPv4 networks widened to `u128`. `None` for empty or multi-range sets.
    pub(crate) fn single_block(&self) -> Option<(bool, u128, u8)> {
        match (&*self.v4, &*self.v6) {
            ([(lo, hi)], []) => cidr_prefix_len(u128::from(*lo), u128::from(*hi), 32)
                .map(|p| (false, u128::from(*lo), p)),
            ([], [(lo, hi)]) => cidr_prefix_len(*lo, *hi, 128).map(|p| (true, *lo, p)),
            _ => None,
        }
    }

    /// Returns `true` when every address in `other` is also in `self`.
    pub fn covers(&self, other: &Self) -> bool {
        other
            .v4
            .iter()
            .all(|&(lo, hi)| interval_covers(&self.v4, lo, hi))
            && other
                .v6
                .iter()
                .all(|&(lo, hi)| interval_covers(&self.v6, lo, hi))
    }
}

/// Prefix length of `[lo, hi]` when it is exactly one aligned CIDR block of a `bits`-wide
/// address family.
fn cidr_prefix_len(lo: u128, hi: u128, bits: u32) -> Option<u8> {
    let span = hi.checked_sub(lo)?;
    if span & span.wrapping_add(1) != 0 {
        return None;
    }
    let host_bits = 128 - span.leading_zeros();
    if host_bits > bits || (host_bits < 128 && lo & ((1u128 << host_bits) - 1) != 0) {
        return None;
    }
    u8::try_from(bits - host_bits).ok()
}

#[inline]
fn interval_contains<T: Ord + Copy>(ranges: &[(T, T)], key: T) -> bool {
    let idx = ranges.partition_point(|&(_, hi)| hi < key);
    idx < ranges.len() && ranges[idx].0 <= key
}

/// Merged intervals never touch, so `[lo, hi]` is covered only by a single stored interval.
#[inline]
fn interval_covers<T: Ord + Copy>(ranges: &[(T, T)], lo: T, hi: T) -> bool {
    let idx = ranges.partition_point(|&(_, end)| end < lo);
    idx < ranges.len() && ranges[idx].0 <= lo && hi <= ranges[idx].1
}

trait IntervalBound: Ord + Copy {
    fn succ_saturating(self) -> Self;
}

impl IntervalBound for u32 {
    fn succ_saturating(self) -> Self {
        self.saturating_add(1)
    }
}

impl IntervalBound for u128 {
    fn succ_saturating(self) -> Self {
        self.saturating_add(1)
    }
}

/// Sorts and coalesces overlapping or adjacent closed intervals in place.
fn merge_intervals<T: IntervalBound>(mut ranges: Vec<(T, T)>) -> Vec<(T, T)> {
    ranges.sort_unstable_by_key(|&(lo, _)| lo);
    let mut written = 0usize;
    for i in 0..ranges.len() {
        let cur = ranges[i];
        if written > 0 && ranges[written - 1].1.succ_saturating() >= cur.0 {
            ranges[written - 1].1 = ranges[written - 1].1.max(cur.1);
        } else {
            ranges[written] = cur;
            written += 1;
        }
    }
    ranges.truncate(written);
    ranges
}

/// Domain provider: supports `+.example.com` (suffix), `.example.com` (subdomain-only),
/// `*.example.com` (one-label wildcard), `*`/`?` globs, and exact names.
#[derive(Debug, Clone)]
struct DomainSet(DomainMatcher);

impl DomainSet {
    fn from_patterns(patterns: &[String]) -> Result<Self, ProfileError> {
        let mut builder = DomainMatcherBuilder::default();
        for pattern in patterns {
            let trimmed = pattern.trim();
            if trimmed.is_empty() {
                return Err(ProfileError::InvalidProfile);
            }
            if let Some(rest) = trimmed.strip_prefix("+.") {
                if rest.is_empty() || rest.contains('*') || rest.starts_with('.') {
                    return Err(ProfileError::InvalidProfile);
                }
                builder.suffix(rest);
            } else if let Some(rest) = trimmed.strip_prefix('.') {
                if rest.is_empty() || rest.contains('*') || rest.starts_with('.') {
                    return Err(ProfileError::InvalidProfile);
                }
                builder.subdomain(rest);
            } else if let Some(rest) = trimmed.strip_prefix("*.")
                && !rest.contains(['*', '?'])
            {
                if rest.is_empty() || rest.starts_with('.') {
                    return Err(ProfileError::InvalidProfile);
                }
                builder.one_label(rest);
            } else if trimmed.contains(['*', '?']) {
                if !builder.glob(trimmed) {
                    return Err(ProfileError::InvalidProfile);
                }
            } else {
                builder.exact(trimmed);
            }
        }
        Ok(Self(builder.build()))
    }

    #[inline]
    fn matches(&self, domain: &str) -> bool {
        self.0.matches(domain)
    }
}

#[derive(Debug, Clone)]
enum Condition {
    Exact(Box<str>),
    Suffix(Box<str>),
    Keyword(Box<str>),
    /// Shared by every rule naming the same provider instead of copied into each.
    Provider(Arc<DomainSet>),
    Network(NetworkKind),
    Port(u16, u16),
    Subnet {
        /// Shared with every other rule naming the same provider or geo table.
        set: Arc<PrefixSet>,
        no_resolve: bool,
        asn: Option<u32>,
        country: Option<Box<str>>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkKind {
    Tcp,
    Udp,
}

impl NetworkKind {
    pub fn parse(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("tcp") {
            Some(Self::Tcp)
        } else if s.eq_ignore_ascii_case("udp") {
            Some(Self::Udp)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawSpec {
    version: u64,
    #[serde(rename = "sourceSHA256")]
    source_sha256: String,
    nodes: Vec<ProfileNode>,
    groups: Vec<ProfileGroup>,
    rules: Vec<RawRule>,
    providers: HashMap<String, RawProvider>,
    geo: HashMap<String, Vec<String>>,
    settings: Option<ProfileDnsSettings>,
    #[serde(default)]
    zhidu: Option<ZhiduProfileMeta>,
}

#[derive(Debug, Deserialize)]
struct RawRule {
    target: String,
    atoms: Vec<RawAtom>,
}

#[derive(Debug, Deserialize)]
struct RawAtom {
    kind: String,
    value: String,
    #[serde(rename = "noResolve")]
    no_resolve: bool,
}

#[derive(Debug, Deserialize)]
struct RawProvider {
    kind: String,
    values: Vec<String>,
}

/// Safe metadata summary exposed over FFI for Swift/Kotlin/Web UI without leaking credentials.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSummary {
    pub digest: String,
    #[serde(rename = "sourceSHA256")]
    pub source_sha256: String,
    pub rule_count: usize,
    pub group_order: Vec<String>,
    pub groups: HashMap<String, ProfileGroupSummary>,
    pub node_order: Vec<String>,
    pub anytls_nodes: Vec<String>,
    pub node_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zhidu: Option<ZhiduProfileMeta>,
    pub needs_cn_geo: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileGroupSummary {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub proxies: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

/// Compiled, immutable full Lave routing profile.
#[derive(Debug, Clone)]
pub struct CompiledRoutingProfile {
    pub nodes: HashMap<String, ProfileNode>,
    pub groups: HashMap<String, ProfileGroup>,
    pub group_order: Vec<String>,
    pub node_order: Vec<String>,
    pub source_sha256: String,
    pub digest_sha256: String,
    pub dns_settings: Option<ProfileDnsSettings>,
    pub zhidu: Option<ZhiduProfileMeta>,
    pub needs_cn_geo: bool,
    rules: Vec<(Box<str>, Vec<Condition>)>,
    rule_descriptors: Vec<Box<str>>,
    exact_rules: HashMap<Box<str>, usize>,
    suffix_rules: SuffixIndex,
    keyword_rules: KeywordIndex,
    ip_rules: FirstMatchIpMap,
    first_resolving_ip: Option<usize>,
    general_rules: Vec<usize>,
    cn_geoip_sets: Vec<Arc<PrefixSet>>,
}

/// Single-atom `DOMAIN-KEYWORD` rules searched in one Aho-Corasick pass over the name.
///
/// Real profiles carry 100-300 keyword rules; checking them one `str::contains` at a time
/// was the largest cost of deciding a name that matches no exact or suffix rule.
#[derive(Debug, Clone, Default)]
pub(crate) struct KeywordIndex {
    automaton: Option<aho_corasick::AhoCorasick>,
    /// Lowest rule index per automaton pattern id.
    rules: Box<[usize]>,
}

impl KeywordIndex {
    /// `entries` are `(non-empty lowercase keyword, rule index)`; the lowest index wins per
    /// keyword.
    pub(crate) fn build(entries: &[(Box<str>, usize)]) -> Self {
        let mut lowest: HashMap<&str, usize> = HashMap::with_capacity(entries.len());
        for (keyword, idx) in entries {
            let slot = lowest.entry(keyword.as_ref()).or_insert(*idx);
            *slot = (*slot).min(*idx);
        }
        if lowest.is_empty() {
            return Self::default();
        }
        let (patterns, rules): (Vec<&str>, Vec<usize>) = lowest.into_iter().unzip();
        // Standard semantics so overlapping search can report every keyword in the name.
        match aho_corasick::AhoCorasick::builder()
            .match_kind(aho_corasick::MatchKind::Standard)
            .build(&patterns)
        {
            Ok(automaton) => Self {
                automaton: Some(automaton),
                rules: rules.into_boxed_slice(),
            },
            // Only reachable past the automaton's size limits, far beyond any profile.
            Err(_) => Self::default(),
        }
    }

    /// `false` when there were no keywords, or the automaton could not be built.
    pub(crate) fn is_built(&self) -> bool {
        self.automaton.is_some()
    }

    /// Lowest index of a keyword rule matching `domain`, or `usize::MAX`.
    #[inline]
    pub(crate) fn lowest_match(&self, domain: &str) -> usize {
        match &self.automaton {
            Some(ac) if !domain.is_empty() => ac
                .find_overlapping_iter(domain)
                .map(|m| self.rules[m.pattern().as_usize()])
                .min()
                .unwrap_or(usize::MAX),
            _ => usize::MAX,
        }
    }
}

fn format_rule_descriptor(atoms: &[RawAtom]) -> Box<str> {
    if atoms.is_empty() {
        return "MATCH".into();
    }
    if atoms.len() == 1 {
        let atom = &atoms[0];
        if atom.value.is_empty() {
            return atom.kind.as_str().into();
        }
        return format!("{},{}", atom.kind, atom.value).into_boxed_str();
    }
    let mut out = String::new();
    for (i, atom) in atoms.iter().enumerate() {
        if i > 0 {
            out.push_str(" & ");
        }
        if atom.value.is_empty() {
            out.push_str(&atom.kind);
        } else {
            out.push_str(&atom.kind);
            out.push(',');
            out.push_str(&atom.value);
        }
        if out.len() >= 96 {
            let mut cut = 93.min(out.len());
            while cut > 0 && !out.is_char_boundary(cut) {
                cut -= 1;
            }
            out.truncate(cut);
            out.push_str("...");
            break;
        }
    }
    out.into_boxed_str()
}

impl CompiledRoutingProfile {
    /// Returns the target of the final catch-all (`MATCH`) rule (typically the primary exit group,
    /// e.g. `节点选择` / `Proxy`), if present.
    #[must_use]
    pub fn final_target(&self) -> Option<&str> {
        self.rules
            .last()
            .filter(|(_, conds)| conds.is_empty())
            .map(|(target, _)| target.as_ref())
    }

    /// Parses, validates, and compiles a `routing.json` v1 document (up to 32 MiB).
    pub fn from_json_bytes(json: &[u8]) -> Result<Self, ProfileError> {
        Self::from_json_bytes_explained(json).map_err(|_| ProfileError::InvalidProfile)
    }

    /// Same as [`from_json_bytes`](Self::from_json_bytes), but says why a document is rejected.
    /// The reason names nodes, groups and rules but never credentials.
    #[allow(clippy::too_many_lines)]
    pub fn from_json_bytes_explained(json: &[u8]) -> Result<Self, String> {
        if json.len() > MAX_PROFILE_BYTES {
            return Err(format!(
                "配置大小约 {} MiB，超过 32 MiB 上限",
                json.len().div_ceil(1024 * 1024)
            ));
        }
        let spec: RawSpec =
            serde_json::from_slice(json).map_err(|e| format!("配置 JSON 结构无效：{e}"))?;
        if spec.version != 1 {
            return Err(format!("不支持的配置版本 {}", spec.version));
        }
        if !spec.rules.last().is_some_and(|r| r.atoms.is_empty()) {
            return Err("规则列表必须以兜底规则（MATCH）结尾".to_owned());
        }

        let mut targets: HashSet<&str> =
            HashSet::with_capacity(spec.nodes.len() + spec.groups.len() + 2);
        targets.insert("DIRECT");
        targets.insert("REJECT");

        for node in &spec.nodes {
            if !matches!(node.kind.as_str(), "anytls" | "trojan" | "ss" | "socks5") {
                return Err(format!(
                    "节点「{}」的类型 {} 不受支持",
                    node.name, node.kind
                ));
            }
            if node.port == 0 {
                return Err(format!("节点「{}」端口为 0", node.name));
            }
            if !targets.insert(node.name.as_str()) {
                return Err(format!("名称「{}」重复或与内置策略冲突", node.name));
            }
        }
        for group in &spec.groups {
            if !matches!(group.kind.as_str(), "select" | "url-test") {
                return Err(format!(
                    "策略组「{}」的类型 {} 不受支持",
                    group.name, group.kind
                ));
            }
            if group.proxies.is_empty() && group.empty_fallback.is_none() {
                return Err(format!("策略组「{}」没有成员", group.name));
            }
            if !targets.insert(group.name.as_str()) {
                return Err(format!("名称「{}」重复或与节点/内置策略冲突", group.name));
            }
        }

        // Validate DAG (no missing targets, no cycles).
        let mut links: HashMap<&str, Vec<&str>> = HashMap::new();
        for group in &spec.groups {
            let mut edges: Vec<&str> = group.proxies.iter().map(String::as_str).collect();
            if let Some(ref fb) = group.empty_fallback {
                edges.push(fb.as_str());
            }
            links.insert(group.name.as_str(), edges);
        }
        for node in &spec.nodes {
            if let Some(ref dialer) = node.dialer_proxy {
                links.insert(node.name.as_str(), vec![dialer.as_str()]);
            }
        }

        let mut visited: HashSet<&str> = HashSet::new();
        let mut visiting: HashSet<&str> = HashSet::new();
        for name in spec
            .nodes
            .iter()
            .map(|n| n.name.as_str())
            .chain(spec.groups.iter().map(|g| g.name.as_str()))
        {
            validate_dag(name, &targets, &links, &mut visited, &mut visiting)?;
        }

        // Compile providers & geo tables.
        let mut domain_providers: HashMap<String, Arc<DomainSet>> = HashMap::new();
        let mut subnet_providers: HashMap<String, Arc<PrefixSet>> = HashMap::new();
        for (key, provider) in &spec.providers {
            let bad = || format!("规则集「{key}」含无效条目");
            match provider.kind.as_str() {
                "domain" => {
                    domain_providers.insert(
                        key.clone(),
                        Arc::new(DomainSet::from_patterns(&provider.values).map_err(|_| bad())?),
                    );
                }
                "ipcidr" => {
                    subnet_providers.insert(
                        key.clone(),
                        Arc::new(
                            PrefixSet::from_cidrs(provider.values.iter().map(String::as_str))
                                .map_err(|_| bad())?,
                        ),
                    );
                }
                other => return Err(format!("规则集「{key}」的类型 {other} 不受支持")),
            }
        }
        let mut geo_sets: HashMap<String, Arc<PrefixSet>> = HashMap::with_capacity(spec.geo.len());
        for (key, cidrs) in &spec.geo {
            geo_sets.insert(
                key.clone(),
                Arc::new(
                    PrefixSet::from_cidrs(cidrs.iter().map(String::as_str))
                        .map_err(|_| format!("Geo 表「{key}」含无效网段"))?,
                ),
            );
        }

        let mut exact_rules: HashMap<Box<str>, usize> = HashMap::new();
        let mut suffix_entries: Vec<(String, u32)> = Vec::new();
        let mut keyword_entries: Vec<(Box<str>, usize)> = Vec::new();
        let mut ip_v4 = Vec::new();
        let mut ip_v6 = Vec::new();
        let mut first_resolving_ip = None;
        let mut general_rules: Vec<usize> = Vec::new();
        let mut rules: Vec<(Box<str>, Vec<Condition>)> = Vec::with_capacity(spec.rules.len());
        let mut rule_descriptors: Vec<Box<str>> = Vec::with_capacity(spec.rules.len());

        let mut needs_cn_geo = false;
        let cn_geo_empty = geo_sets.get("GEOIP:CN").is_none_or(|set| set.is_empty());

        for (idx, rule) in spec.rules.iter().enumerate() {
            if !targets.contains(rule.target.as_str()) {
                return Err(format!(
                    "第 {} 条规则（{}）指向不存在的策略「{}」",
                    idx + 1,
                    format_rule_descriptor(&rule.atoms),
                    rule.target
                ));
            }
            if cn_geo_empty
                && !needs_cn_geo
                && rule
                    .atoms
                    .iter()
                    .any(|a| a.kind == "GEOIP" && a.value.eq_ignore_ascii_case("CN"))
            {
                needs_cn_geo = true;
            }
            rule_descriptors.push(format_rule_descriptor(&rule.atoms));
            let mut conditions = Vec::with_capacity(rule.atoms.len());
            for atom in &rule.atoms {
                conditions.push(
                    compile_atom(atom, &domain_providers, &subnet_providers, &geo_sets).map_err(
                        |_| {
                            format!(
                                "第 {} 条规则的条件 {},{} 无效或引用了不存在的规则集/Geo 表",
                                idx + 1,
                                atom.kind,
                                atom.value
                            )
                        },
                    )?,
                );
            }
            // All atoms of a rule must hold. Checking name, port and network first means a
            // rule like `AND(IP-CIDR, NETWORK=udp)` never triggers DNS for a TCP request.
            conditions.sort_by_key(|c| matches!(c, Condition::Subnet { .. }));
            let target: Box<str> = rule.target.clone().into_boxed_str();
            if conditions.len() == 1 {
                match &conditions[0] {
                    Condition::Exact(val) => {
                        exact_rules.entry(val.clone()).or_insert(idx);
                        rules.push((target, Vec::new()));
                        continue;
                    }
                    Condition::Suffix(val) => {
                        suffix_entries.push((val.to_string(), idx as u32));
                        rules.push((target, Vec::new()));
                        continue;
                    }
                    // A standalone CIDR contributes exactly one range. Keep shared
                    // provider sets indexed once in their PrefixSet and do not
                    // expand them per reference. GeoIP / ASN can have live overrides.
                    Condition::Subnet {
                        set, no_resolve, ..
                    } if matches!(rule.atoms[0].kind.as_str(), "IP-CIDR" | "IP-CIDR6") => {
                        if !no_resolve {
                            first_resolving_ip.get_or_insert(idx);
                        }
                        ip_v4.extend(
                            set.v4_intervals()
                                .iter()
                                .map(|&(lo, hi)| (lo, hi, idx as u32)),
                        );
                        ip_v6.extend(
                            set.v6_intervals()
                                .iter()
                                .map(|&(lo, hi)| (lo, hi, idx as u32)),
                        );
                        rules.push((target, Vec::new()));
                        continue;
                    }
                    // An empty keyword matches every name and stays a general rule.
                    Condition::Keyword(val) if !val.is_empty() => {
                        keyword_entries.push((val.clone(), idx));
                        rules.push((target, Vec::new()));
                        continue;
                    }
                    _ => {}
                }
            }
            rules.push((target, conditions));
            general_rules.push(idx);
        }

        let suffix_rules =
            SuffixIndex::build(suffix_entries.iter().map(|(s, idx)| (s.as_str(), *idx)));
        let keyword_rules = KeywordIndex::build(&keyword_entries);
        let mut cn_geoip_sets: Vec<Arc<PrefixSet>> = Vec::new();
        for &idx in &general_rules {
            for cond in &rules[idx].1 {
                if let Condition::Subnet {
                    set,
                    country: Some(code),
                    ..
                } = cond
                    && code.eq_ignore_ascii_case("cn")
                    && !cn_geoip_sets
                        .iter()
                        .any(|existing| Arc::ptr_eq(existing, set))
                {
                    cn_geoip_sets.push(Arc::clone(set));
                }
            }
        }

        let group_order: Vec<String> = spec.groups.iter().map(|g| g.name.clone()).collect();
        let node_order: Vec<String> = spec.nodes.iter().map(|n| n.name.clone()).collect();
        let nodes = spec
            .nodes
            .into_iter()
            .map(|n| (n.name.clone(), n))
            .collect();
        let groups = spec
            .groups
            .into_iter()
            .map(|g| (g.name.clone(), g))
            .collect();

        let digest_sha256 = Self::digest_of(json);

        Ok(Self {
            nodes,
            groups,
            group_order,
            node_order,
            source_sha256: spec.source_sha256,
            digest_sha256,
            dns_settings: spec.settings,
            zhidu: spec.zhidu,
            needs_cn_geo,
            rules,
            rule_descriptors,
            exact_rules,
            suffix_rules,
            keyword_rules,
            ip_rules: FirstMatchIpMap::build(ip_v4, ip_v6),
            first_resolving_ip,
            general_rules,
            cn_geoip_sets,
        })
    }

    /// Ultra-fast lightweight parser extracting ONLY `nodes` and `settings.dns` for standalone
    /// latency probing (skips compiling thousands of rules, rule-set domains, and `GeoIP` tables).
    pub fn from_json_nodes_and_dns(json: &[u8]) -> Result<Self, ProfileError> {
        #[derive(Deserialize)]
        struct FastProbeSpec {
            version: u64,
            #[serde(default)]
            nodes: Vec<ProfileNode>,
            #[serde(default)]
            settings: Option<ProfileDnsSettings>,
            #[serde(default)]
            zhidu: Option<ZhiduProfileMeta>,
        }
        if json.len() > MAX_PROFILE_BYTES {
            return Err(ProfileError::InvalidProfile);
        }
        let spec: FastProbeSpec =
            serde_json::from_slice(json).map_err(|_| ProfileError::InvalidProfile)?;
        if spec.version != 1 {
            return Err(ProfileError::InvalidProfile);
        }
        let node_order: Vec<String> = spec.nodes.iter().map(|n| n.name.clone()).collect();
        let nodes = spec
            .nodes
            .into_iter()
            .map(|n| (n.name.clone(), n))
            .collect();
        Ok(Self {
            nodes,
            groups: HashMap::new(),
            group_order: Vec::new(),
            node_order,
            source_sha256: String::new(),
            digest_sha256: String::new(),
            dns_settings: spec.settings,
            zhidu: spec.zhidu,
            needs_cn_geo: false,
            rules: Vec::new(),
            rule_descriptors: Vec::new(),
            exact_rules: HashMap::new(),
            suffix_rules: SuffixIndex::build(std::iter::empty::<(&str, u32)>()),
            keyword_rules: KeywordIndex::default(),
            ip_rules: FirstMatchIpMap::default(),
            first_resolving_ip: None,
            general_rules: Vec::new(),
            cn_geoip_sets: Vec::new(),
        })
    }

    /// The [`ProfileSummary::digest`] a profile parsed from `json` will report (SHA-256 of the
    /// exact bytes), so callers can detect "nothing changed" without compiling the rules.
    #[must_use]
    pub fn digest_of(json: &[u8]) -> String {
        let mut out = String::with_capacity(64);
        for b in Sha256::digest(json) {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    /// Strict node & credential validation (matching `TunnelProfileStore.install`).
    pub fn validate_egress_nodes(&self) -> Result<(), ProfileError> {
        self.validate_egress_nodes_explained()
            .map_err(|_| ProfileError::InvalidProfile)
    }

    /// Same as [`validate_egress_nodes`](Self::validate_egress_nodes), checking nodes in
    /// declaration order and naming the first one that fails and why (never its credentials).
    pub fn validate_egress_nodes_explained(&self) -> Result<(), String> {
        for name in &self.node_order {
            let Some(node) = self.nodes.get(name) else {
                continue;
            };
            egress_node_problem(node).map_or(Ok(()), |why| Err(format!("节点「{name}」{why}")))?;
        }
        Ok(())
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Whether the profile can supply the CN fallback for WRL lookups.
    #[must_use]
    pub fn has_cn_geoip(&self) -> bool {
        !self.cn_geoip_sets.is_empty()
    }

    /// Checks whether `ip` matches any compiled `GEOIP,CN` rule set inside this profile.
    /// Returns `None` when the profile contains no `GEOIP,CN` rule.
    #[must_use]
    pub fn lookup_cn_geoip(&self, ip: IpAddr) -> Option<bool> {
        if self.cn_geoip_sets.is_empty() {
            return None;
        }
        Some(self.cn_geoip_sets.iter().any(|set| set.contains(ip)))
    }

    /// Returns `true` iff the rule at `rule_index` contains a `GEOIP` condition.
    #[must_use]
    pub fn rule_uses_geoip(&self, rule_index: usize) -> bool {
        self.rules.get(rule_index).is_some_and(|(_, conds)| {
            conds.iter().any(|c| {
                matches!(
                    c,
                    Condition::Subnet {
                        country: Some(_),
                        ..
                    }
                )
            })
        })
    }

    /// Returns the compact human-readable match expression for `rule_index` (e.g.
    /// `"DOMAIN-SUFFIX,getui.net"`, `"RULE-SET,bm-OpenAI~4"`, `"GEOIP,CN"`, or `"MATCH"`).
    #[must_use]
    pub fn rule_label(&self, rule_index: usize) -> Option<&str> {
        self.rule_descriptors.get(rule_index).map(Box::as_ref)
    }

    /// Returns the raw policy target named by `rule_index` (e.g. `"广告拦截"`, `"DIRECT"`).
    #[must_use]
    pub fn rule_target(&self, rule_index: usize) -> Option<&str> {
        self.rules
            .get(rule_index)
            .map(|(target, _)| target.as_ref())
    }

    /// Builds a credential-free UI summary suitable for serialization over FFI.
    pub fn summary(&self) -> ProfileSummary {
        let groups = self
            .groups
            .iter()
            .map(|(k, g)| {
                (
                    k.clone(),
                    ProfileGroupSummary {
                        name: g.name.clone(),
                        kind: g.kind.clone(),
                        proxies: g.proxies.clone(),
                        icon: g.icon.as_deref().and_then(safe_icon_url).map(str::to_owned),
                    },
                )
            })
            .collect();
        let anytls_nodes = self
            .node_order
            .iter()
            .filter(|name| {
                self.nodes
                    .get(*name)
                    .is_some_and(|node| matches!(node.kind.as_str(), "anytls" | "trojan" | "ss"))
            })
            .cloned()
            .collect();
        ProfileSummary {
            digest: self.digest_sha256.clone(),
            source_sha256: self.source_sha256.clone(),
            rule_count: self.rules.len(),
            group_order: self.group_order.clone(),
            groups,
            node_order: self.node_order.clone(),
            anytls_nodes,
            node_count: self.nodes.len(),
            zhidu: self.zhidu.clone(),
            needs_cn_geo: self.needs_cn_geo,
        }
    }

    /// Evaluates routing rules in strict declaration order.
    #[allow(clippy::too_many_arguments)]
    pub fn decide(
        &self,
        host: &str,
        port: u16,
        network: NetworkKind,
        resolved_ip: Option<IpAddr>,
        asn: Option<u32>,
        country: Option<&str>,
        selections: &HashMap<String, String>,
        latencies: &HashMap<String, f64>,
    ) -> Result<ProfileRoute, ProfileError> {
        self.decide_inner(
            host,
            port,
            network,
            resolved_ip,
            asn,
            country,
            selections,
            latencies,
            false,
            false,
        )
    }

    /// Evaluates routing rules for WP4 `geoAccel`: identical to [`decide`](Self::decide), except
    /// `GEOIP` rules still request IP resolution (`Err(ProfileError::ResolutionRequired)`) when
    /// `resolved_ip` is `None` even if the profile wrote `GEOIP,CN,DIRECT,no-resolve`.
    ///
    /// Explicit domain/suffix/keyword/rule-set rules appearing before `GEOIP` still short-circuit
    /// with zero DNS lookup, while unlisted domestic domains reach pure-local encrypted domestic
    /// `DoT` classification instead of falling straight through to the catch-all proxy rule.
    #[allow(clippy::too_many_arguments)]
    pub fn decide_for_geoip_accel(
        &self,
        host: &str,
        port: u16,
        network: NetworkKind,
        resolved_ip: Option<IpAddr>,
        asn: Option<u32>,
        country: Option<&str>,
        selections: &HashMap<String, String>,
        latencies: &HashMap<String, f64>,
    ) -> Result<ProfileRoute, ProfileError> {
        self.decide_inner(
            host,
            port,
            network,
            resolved_ip,
            asn,
            country,
            selections,
            latencies,
            false,
            true,
        )
    }

    /// Same as [`decide`](Self::decide) after the lookup that `ResolutionRequired` asked
    /// for has failed: IP, `GeoIP` and ASN atoms are false for an unresolved domain, so the
    /// remaining rules (typically the final `MATCH`) still decide instead of the whole
    /// connection failing.
    #[allow(clippy::too_many_arguments)]
    pub fn decide_unresolved(
        &self,
        host: &str,
        port: u16,
        network: NetworkKind,
        selections: &HashMap<String, String>,
        latencies: &HashMap<String, f64>,
    ) -> Result<ProfileRoute, ProfileError> {
        self.decide_inner(
            host, port, network, None, None, None, selections, latencies, true, false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn decide_inner(
        &self,
        host: &str,
        port: u16,
        network: NetworkKind,
        resolved_ip: Option<IpAddr>,
        asn: Option<u32>,
        country: Option<&str>,
        selections: &HashMap<String, String>,
        latencies: &HashMap<String, f64>,
        skip_dns: bool,
        resolve_geoip_no_resolve: bool,
    ) -> Result<ProfileRoute, ProfileError> {
        if port == 0 {
            return Err(ProfileError::InvalidDestination);
        }
        let key = crate::matcher::HostKeyRef::parse(host);
        if key.ip.is_none() && key.domain.is_none() {
            return Err(ProfileError::InvalidDestination);
        }
        let domain = key.domain_str();
        let ip = key.ip.or(resolved_ip);

        let exact_best = self.exact_rules.get(domain).copied().unwrap_or(usize::MAX);
        let suffix_best = self
            .suffix_rules
            .lookup_str(domain)
            .map_or(usize::MAX, |i| i as usize);
        let mut best = exact_best
            .min(suffix_best)
            .min(self.keyword_rules.lowest_match(domain));

        // DNS is a pending decision at the original rule position. An earlier
        // domain, compound or unconditional match can still win before it.
        let pending = if let Some(addr) = ip {
            if let Some(idx) = self.ip_rules.lookup(addr) {
                best = best.min(idx);
            }
            usize::MAX
        } else if skip_dns {
            usize::MAX
        } else {
            self.first_resolving_ip.unwrap_or(usize::MAX)
        };

        for &idx in &self.general_rules {
            if idx >= best.min(pending) {
                break;
            }
            let (_, ref conditions) = self.rules[idx];
            let mut matched = true;
            for cond in conditions {
                if !matches_condition(
                    cond,
                    domain,
                    port,
                    network,
                    ip,
                    asn,
                    country,
                    skip_dns,
                    resolve_geoip_no_resolve,
                )? {
                    matched = false;
                    break;
                }
            }
            if matched {
                best = idx;
                break;
            }
        }

        if pending < best {
            return Err(ProfileError::ResolutionRequired);
        }
        if best >= self.rules.len() {
            return Err(ProfileError::InvalidProfile);
        }
        self.resolve(&self.rules[best].0, selections, latencies, Some(best))
    }

    /// Fast pure-memory check returning `true` when `host` explicitly matches a non-catch-all
    /// domain/rule-set rule that resolves to `DIRECT` (without requiring IP resolution).
    /// Used to bypass Fake-IP automatically for domestic/direct apps (e.g. `WeChat`, UU Remote)
    /// while preserving Fake-IP for proxied domains and `GeoIP`-dependent lookups.
    pub fn explicitly_matches_direct_domain(
        &self,
        host: &str,
        selections: &HashMap<String, String>,
    ) -> bool {
        self.explicit_domain_route(host, selections, false)
            .is_some_and(|route| route.name == "DIRECT")
    }

    fn explicit_domain_route(
        &self,
        host: &str,
        selections: &HashMap<String, String>,
        all_transports: bool,
    ) -> Option<ProfileRoute> {
        let Ok(parsed) = Domain::normalize_cow(host) else {
            return None;
        };
        let domain = parsed.as_ref();
        let exact_best = self.exact_rules.get(domain).copied().unwrap_or(usize::MAX);
        let suffix_best = self
            .suffix_rules
            .lookup_str(domain)
            .map_or(usize::MAX, |i| i as usize);
        let mut best = exact_best
            .min(suffix_best)
            .min(self.keyword_rules.lowest_match(domain));

        let pending = self.first_resolving_ip.unwrap_or(usize::MAX);
        for &idx in &self.general_rules {
            if idx >= best.min(pending) {
                break;
            }
            let (_, ref conditions) = self.rules[idx];
            if conditions.is_empty() {
                // Reached catch-all MATCH without hitting an explicit domain rule.
                return None;
            }
            let mut matched = true;
            let mut conditional = false;
            for cond in conditions {
                if all_transports && matches!(cond, Condition::Port(..) | Condition::Network(_)) {
                    conditional = true;
                    continue;
                }
                match matches_condition(
                    cond,
                    domain,
                    443,
                    NetworkKind::Tcp,
                    None,
                    None,
                    None,
                    false,
                    false,
                ) {
                    Ok(true) => {}
                    Ok(false) => {
                        matched = false;
                        break;
                    }
                    Err(_) => return None, // Preceded by IP/GeoIP rule -> keep Fake-IP.
                }
            }
            if matched {
                // An earlier exception for any port can change a DNS-wide decision.
                if conditional {
                    return None;
                }
                best = idx;
                break;
            }
        }

        if pending < best || best >= self.rules.len() {
            return None;
        }
        self.resolve(&self.rules[best].0, selections, &HashMap::new(), Some(best))
            .ok()
    }

    /// Only a proven domain-wide rejection can answer DNS before the
    /// destination port, transport and address are known.
    #[must_use]
    pub fn explicitly_matches_port_agnostic_reject_domain(
        &self,
        host: &str,
        selections: &HashMap<String, String>,
    ) -> bool {
        self.explicit_domain_route(host, selections, true)
            .is_some_and(|route| matches!(route.name.as_str(), "REJECT" | "REJECT-DROP"))
    }

    /// Returns `true` when `rule_index` is a catch-all `MATCH` rule (in `general_rules` with no
    /// match conditions; indexed single-atom rules also have empty
    /// `rules[idx].1` but do not occur in `general_rules`).
    #[must_use]
    pub fn rule_is_catch_all(&self, rule_index: usize) -> bool {
        self.general_rules.binary_search(&rule_index).is_ok()
            && self
                .rules
                .get(rule_index)
                .is_some_and(|(_, conds)| conds.is_empty())
    }

    /// Zero-allocation fast decision for literal IP destinations (e.g. direct UDP P2P / Full-Cone NAT).
    pub fn decide_literal_ip(
        &self,
        ip: IpAddr,
        port: u16,
        network: NetworkKind,
        selections: &HashMap<String, String>,
    ) -> Result<ProfileRoute, ProfileError> {
        self.decide_literal_ip_with_geo(ip, port, network, None, None, selections)
    }

    /// Literal IP decision carrying optional external `GeoIP` / ASN lookups so unassociated UDP
    /// flows honour `GEOIP` and `IP-ASN` rules from external MMDB databases.
    pub fn decide_literal_ip_with_geo(
        &self,
        ip: IpAddr,
        port: u16,
        network: NetworkKind,
        asn: Option<u32>,
        country: Option<&str>,
        selections: &HashMap<String, String>,
    ) -> Result<ProfileRoute, ProfileError> {
        if port == 0 {
            return Err(ProfileError::InvalidDestination);
        }
        let mut best = self.ip_rules.lookup(ip).unwrap_or(usize::MAX);
        for &idx in &self.general_rules {
            if idx >= best {
                break;
            }
            let (_, ref conditions) = self.rules[idx];
            let mut matched = true;
            for cond in conditions {
                if !matches_condition(
                    cond,
                    "",
                    port,
                    network,
                    Some(ip),
                    asn,
                    country,
                    false,
                    false,
                )? {
                    matched = false;
                    break;
                }
            }
            if matched {
                best = idx;
                break;
            }
        }
        let rule = self.rules.get(best).ok_or(ProfileError::InvalidProfile)?;
        self.resolve(&rule.0, selections, &HashMap::new(), Some(best))
    }

    /// Resolves a target group chain down to a concrete built-in action (`DIRECT`/`REJECT`) or node.
    pub fn resolve(
        &self,
        target: &str,
        selections: &HashMap<String, String>,
        latencies: &HashMap<String, f64>,
        rule_index: Option<usize>,
    ) -> Result<ProfileRoute, ProfileError> {
        let mut name = target;
        let mut path = Vec::new();
        while let Some(group) = self.groups.get(name) {
            path.push(name.to_owned());
            let Some(first) = group.proxies.first() else {
                let fallback = group
                    .empty_fallback
                    .as_deref()
                    .ok_or(ProfileError::InvalidProfile)?;
                name = fallback;
                continue;
            };
            let selected = selections.get(name).map_or(first.as_str(), String::as_str);
            if !group.proxies.iter().any(|p| p == selected) {
                return Err(ProfileError::UnknownSelection);
            }
            name = selected;
            if group.kind == "url-test" {
                let mut fastest: Option<(&str, f64)> = None;
                let mut current_ms: Option<f64> = None;
                for member in &group.proxies {
                    if let Some(&ms) = latencies.get(member)
                        && ms.is_finite()
                        && ms > 0.0
                    {
                        if member == selected {
                            current_ms = Some(ms);
                        }
                        if fastest.is_none_or(|(_, best_ms)| ms < best_ms) {
                            fastest = Some((member.as_str(), ms));
                        }
                    }
                }
                if let Some((best_member, best_ms)) = fastest {
                    let incumbent = current_ms.unwrap_or(f64::INFINITY);
                    if incumbent - best_ms > group.tolerance.unwrap_or(0.0) {
                        name = best_member;
                    }
                }
            }
        }
        if !matches!(name, "DIRECT" | "REJECT") && !self.nodes.contains_key(name) {
            return Err(ProfileError::InvalidProfile);
        }
        Ok(ProfileRoute {
            name: name.to_owned(),
            groups: path,
            rule_index,
        })
    }
}

/// Why `node` cannot be dialed by the kernel, or `None` when it passes strict egress checks.
fn egress_node_problem(node: &ProfileNode) -> Option<&'static str> {
    let Some(secret) = node.password.as_deref().filter(|s| !s.is_empty()) else {
        return Some("缺少密码");
    };
    let bad_pin = || {
        node.fingerprint
            .as_deref()
            .filter(|p| !p.trim().is_empty())
            .is_some_and(|pin| parse_cert_fingerprint_hex(pin).is_err())
    };
    match node.kind.as_str() {
        "anytls" => {
            if node.server.trim().is_empty() {
                return Some("缺少服务器地址");
            }
            if node.sni.as_deref().is_none_or(str::is_empty) {
                return Some("缺少 SNI");
            }
            if node.alpn.as_ref().is_none_or(Vec::is_empty) {
                return Some("缺少 ALPN");
            }
            // `fingerprint` is optional: without it the node is verified against the
            // system CA store (or not at all under `skip-cert-verify: true`).
            bad_pin().then_some("的证书指纹不是 SHA-256 十六进制")
        }
        "ss" => node
            .validate_shadowsocks()
            .is_err()
            .then_some("的 Shadowsocks 参数不受支持（仅 AEAD 加密与 obfs http）"),
        "trojan" => {
            if node.server.trim().is_empty() {
                return Some("缺少服务器地址");
            }
            bad_pin().then_some("的证书指纹不是 SHA-256 十六进制")
        }
        "socks5" => {
            let Some(user) = node.username.as_deref().filter(|u| !u.is_empty()) else {
                return Some("缺少用户名");
            };
            if node.dialer_proxy.is_none() {
                return Some("缺少前置代理（dialer-proxy）");
            }
            (user.len() > 255 || secret.len() > 255).then_some("的用户名或密码超过 255 字节")
        }
        _ => Some("的类型不受支持"),
    }
}

fn validate_dag<'a>(
    name: &'a str,
    targets: &HashSet<&'a str>,
    links: &HashMap<&'a str, Vec<&'a str>>,
    visited: &mut HashSet<&'a str>,
    visiting: &mut HashSet<&'a str>,
) -> Result<(), String> {
    if !targets.contains(name) {
        return Err(format!("策略组或前置代理引用了不存在的「{name}」"));
    }
    if visited.contains(name) {
        return Ok(());
    }
    if !visiting.insert(name) {
        return Err(format!("「{name}」处存在循环引用"));
    }
    if let Some(children) = links.get(name) {
        for &child in children {
            validate_dag(child, targets, links, visited, visiting)?;
        }
    }
    visiting.remove(name);
    visited.insert(name);
    Ok(())
}

/// Normalized form of a rule's domain value (trailing dot removed); values `Domain::parse`
/// refuses are kept verbatim so a profile that loaded before still loads.
fn normalized_name(value: &str) -> Box<str> {
    Domain::parse(value).map_or_else(|_| value.into(), |d| d.as_str().into())
}

fn compile_atom(
    atom: &RawAtom,
    domain_providers: &HashMap<String, Arc<DomainSet>>,
    subnet_providers: &HashMap<String, Arc<PrefixSet>>,
    geo_sets: &HashMap<String, Arc<PrefixSet>>,
) -> Result<Condition, ProfileError> {
    let value_lower = atom.value.to_ascii_lowercase();
    match atom.kind.as_str() {
        "DOMAIN" => Ok(Condition::Exact(normalized_name(&value_lower))),
        "DOMAIN-SUFFIX" => {
            let clean = value_lower
                .strip_prefix("+.")
                .unwrap_or(&value_lower)
                .trim_start_matches('.');
            Ok(Condition::Suffix(normalized_name(clean)))
        }
        "DOMAIN-KEYWORD" => Ok(Condition::Keyword(value_lower.into_boxed_str())),
        "NETWORK" => {
            let kind = NetworkKind::parse(&value_lower).ok_or(ProfileError::InvalidProfile)?;
            Ok(Condition::Network(kind))
        }
        "DST-PORT" => {
            let (lo, hi) = if let Some((a, b)) = value_lower.split_once('-') {
                (
                    a.parse::<u16>().map_err(|_| ProfileError::InvalidProfile)?,
                    b.parse::<u16>().map_err(|_| ProfileError::InvalidProfile)?,
                )
            } else {
                let p = value_lower
                    .parse::<u16>()
                    .map_err(|_| ProfileError::InvalidProfile)?;
                (p, p)
            };
            if lo > hi {
                return Err(ProfileError::InvalidProfile);
            }
            Ok(Condition::Port(lo, hi))
        }
        "IP-CIDR" | "IP-CIDR6" => Ok(Condition::Subnet {
            set: Arc::new(PrefixSet::from_cidrs([value_lower.as_str()])?),
            no_resolve: atom.no_resolve,
            asn: None,
            country: None,
        }),
        "RULE-SET" => {
            if let Some(set) = domain_providers.get(&atom.value) {
                Ok(Condition::Provider(Arc::clone(set)))
            } else if let Some(set) = subnet_providers.get(&atom.value) {
                Ok(Condition::Subnet {
                    set: Arc::clone(set),
                    no_resolve: atom.no_resolve,
                    asn: None,
                    country: None,
                })
            } else {
                Err(ProfileError::InvalidProfile)
            }
        }
        "GEOIP" | "IP-ASN" => {
            let key = format!("{}:{}", atom.kind, atom.value.to_ascii_uppercase());
            let set = Arc::clone(geo_sets.get(&key).ok_or(ProfileError::InvalidProfile)?);
            let asn = value_lower.parse::<u32>().ok();
            let country = (atom.kind == "GEOIP").then(|| value_lower.into_boxed_str());
            Ok(Condition::Subnet {
                set,
                no_resolve: atom.no_resolve,
                asn,
                country,
            })
        }
        _ => Err(ProfileError::InvalidProfile),
    }
}

#[allow(clippy::too_many_arguments)]
fn matches_condition(
    cond: &Condition,
    domain: &str,
    port: u16,
    network: NetworkKind,
    ip: Option<IpAddr>,
    asn: Option<u32>,
    country: Option<&str>,
    skip_dns: bool,
    resolve_geoip_no_resolve: bool,
) -> Result<bool, ProfileError> {
    match cond {
        Condition::Exact(expected) => Ok(domain == expected.as_ref()),
        Condition::Suffix(expected) => Ok(domain_matches_suffix(domain, expected)),
        Condition::Keyword(key) => Ok(!domain.is_empty() && domain.contains(key.as_ref())),
        Condition::Provider(set) => Ok(set.matches(domain)),
        Condition::Network(expected) => Ok(network == *expected),
        Condition::Port(lo, hi) => Ok(port >= *lo && port <= *hi),
        Condition::Subnet {
            set,
            no_resolve,
            asn: expected_asn,
            country: expected_country,
        } => {
            let Some(addr) = ip else {
                if skip_dns
                    || (*no_resolve && !(resolve_geoip_no_resolve && expected_country.is_some()))
                {
                    return Ok(false);
                }
                return Err(ProfileError::ResolutionRequired);
            };
            if let (Some(a), Some(exp)) = (asn, *expected_asn) {
                return Ok(a == exp);
            }
            if let (Some(c), Some(exp)) = (country, expected_country.as_deref()) {
                return Ok(c.eq_ignore_ascii_case(exp));
            }
            Ok(set.contains(addr))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLIC_FIXTURE: &str =
        include_str!("../../../../Packages/LaveKernel/Tools/Fixtures/public-routing.json");

    fn synthetic_profile(rules: &serde_json::Value) -> CompiledRoutingProfile {
        let raw = serde_json::json!({"version":1,"sourceSHA256":"test","nodes":[],"groups":[],
            "providers":{},"geo":{},"rules":rules});
        CompiledRoutingProfile::from_json_bytes(&serde_json::to_vec(&raw).unwrap()).unwrap()
    }

    #[test]
    fn indexed_ip_rules_keep_first_match_dns_and_literal_order() {
        let p = synthetic_profile(&serde_json::json!([
            {"target":"DIRECT","atoms":[{"kind":"DOMAIN","value":"before.test","noResolve":false}]},
            {"target":"REJECT","atoms":[{"kind":"IP-CIDR","value":"10.0.0.0/8","noResolve":true}]},
            {"target":"DIRECT","atoms":[{"kind":"DST-PORT","value":"22","noResolve":false}]},
            {"target":"DIRECT","atoms":[{"kind":"IP-CIDR","value":"10.2.0.0/16","noResolve":false}]},
            {"target":"REJECT","atoms":[{"kind":"IP-CIDR6","value":"2001:db8::/32","noResolve":true}]},
            {"target":"DIRECT","atoms":[{"kind":"DOMAIN","value":"after.test","noResolve":false}]},
            {"target":"REJECT","atoms":[]}
        ]));
        let sel = HashMap::new();
        let lat = HashMap::new();
        let decide =
            |host, port, ip| p.decide(host, port, NetworkKind::Tcp, ip, None, None, &sel, &lat);
        assert_eq!(
            decide("before.test", 443, None).unwrap().rule_index,
            Some(0)
        );
        assert_eq!(decide("after.test", 22, None).unwrap().rule_index, Some(2));
        assert!(matches!(
            decide("after.test", 443, None),
            Err(ProfileError::ResolutionRequired)
        ));
        assert_eq!(
            p.decide_unresolved("after.test", 443, NetworkKind::Tcp, &sel, &lat)
                .unwrap()
                .rule_index,
            Some(5)
        );
        assert!(p.explicitly_matches_direct_domain("before.test", &sel));
        assert!(!p.explicitly_matches_direct_domain("after.test", &sel));
        assert!(!p.rule_is_catch_all(1));
        assert!(p.rule_is_catch_all(6));
        for (host, port, idx) in [
            ("10.2.0.3", 22, 1),
            ("10.2.0.3", 443, 1),
            ("2001:db8::1", 22, 2),
            ("2001:db8::1", 443, 4),
            ("192.0.2.1", 443, 6),
        ] {
            let addr = host.parse().unwrap();
            assert_eq!(decide(host, port, None).unwrap().rule_index, Some(idx));
            assert_eq!(
                p.decide_literal_ip(addr, port, NetworkKind::Tcp, &sel)
                    .unwrap()
                    .rule_index,
                Some(idx)
            );
            if idx < 5 {
                assert_eq!(
                    decide("after.test", port, Some(addr)).unwrap().rule_index,
                    Some(idx)
                );
            }
        }
    }

    #[test]
    fn port_ranges_and_early_exceptions_cannot_reject_dns_for_every_port() {
        let p = synthetic_profile(&serde_json::json!([
            {"target":"DIRECT","atoms":[{"kind":"DOMAIN","value":"ssh.test","noResolve":false},{"kind":"DST-PORT","value":"22","noResolve":false}]},
            {"target":"REJECT","atoms":[{"kind":"DOMAIN","value":"ssh.test","noResolve":false}]},
            {"target":"REJECT","atoms":[{"kind":"DOMAIN","value":"range.test","noResolve":false},{"kind":"DST-PORT","value":"80-443","noResolve":false}]},
            {"target":"REJECT","atoms":[{"kind":"DOMAIN","value":"blocked.test","noResolve":false}]},
            {"target":"DIRECT","atoms":[]}
        ]));
        for (host, rejected) in [
            ("ssh.test", false),
            ("range.test", false),
            ("blocked.test", true),
            ("unknown.test", false),
        ] {
            assert_eq!(
                p.explicitly_matches_port_agnostic_reject_domain(host, &HashMap::new()),
                rejected,
                "{host}"
            );
        }
    }

    #[test]
    fn public_fixture_order_and_provider_semantics() {
        let p = CompiledRoutingProfile::from_json_bytes(PUBLIC_FIXTURE.as_bytes()).unwrap();
        let empty = HashMap::new();
        let no_lat = HashMap::new();

        assert_eq!(
            p.decide(
                "early.first.example",
                443,
                NetworkKind::Tcp,
                None,
                None,
                None,
                &empty,
                &no_lat
            )
            .unwrap()
            .name,
            "REJECT"
        );
        let route = p
            .decide(
                "API.FIRST.EXAMPLE.",
                443,
                NetworkKind::Tcp,
                None,
                None,
                None,
                &empty,
                &no_lat,
            )
            .unwrap();
        assert_eq!(route.rule_index, Some(1));
        assert_eq!(route.groups, vec!["choose", "speed"]);
        assert_eq!(route.name, "primary");

        for name in ["exact.example", "x.suffix.example", "suffix.example"] {
            assert_eq!(
                p.decide(
                    name,
                    80,
                    NetworkKind::Tcp,
                    None,
                    None,
                    None,
                    &empty,
                    &no_lat
                )
                .unwrap()
                .rule_index,
                Some(3)
            );
        }

        assert_eq!(
            p.decide(
                "x.exact.example",
                80,
                NetworkKind::Tcp,
                None,
                None,
                None,
                &empty,
                &no_lat
            ),
            Err(ProfileError::ResolutionRequired)
        );
        assert_eq!(
            p.decide(
                "x.exact.example",
                80,
                NetworkKind::Tcp,
                Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 23))),
                None,
                None,
                &empty,
                &no_lat
            )
            .unwrap()
            .rule_index,
            Some(7)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn public_fixture_cidr_and_group_tolerance() {
        let p = CompiledRoutingProfile::from_json_bytes(PUBLIC_FIXTURE.as_bytes()).unwrap();
        let empty = HashMap::new();
        let no_lat = HashMap::new();

        for address in ["203.0.113.0", "203.0.113.255", "2001:db8::123"] {
            assert_eq!(
                p.decide(
                    address,
                    443,
                    NetworkKind::Tcp,
                    None,
                    None,
                    None,
                    &empty,
                    &no_lat
                )
                .unwrap()
                .rule_index,
                Some(5)
            );
        }
        assert_eq!(
            p.decide(
                "192.0.2.1",
                505,
                NetworkKind::Udp,
                None,
                None,
                None,
                &empty,
                &no_lat
            )
            .unwrap()
            .rule_index,
            Some(4)
        );
        assert_eq!(
            p.decide(
                "192.0.2.1",
                511,
                NetworkKind::Udp,
                None,
                None,
                None,
                &empty,
                &no_lat
            )
            .unwrap()
            .rule_index,
            Some(6)
        );
        assert_eq!(
            p.decide(
                "unmatched.example",
                505,
                NetworkKind::Udp,
                None,
                None,
                None,
                &empty,
                &no_lat
            )
            .unwrap()
            .rule_index,
            Some(6)
        );
        assert_eq!(
            p.decide(
                "unmatched.example",
                443,
                NetworkKind::Tcp,
                Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
                None,
                None,
                &empty,
                &no_lat
            )
            .unwrap()
            .rule_index,
            Some(8)
        );

        let sel = HashMap::from([("choose".to_owned(), "DIRECT".to_owned())]);
        assert_eq!(
            p.resolve("choose", &sel, &no_lat, None).unwrap().name,
            "DIRECT"
        );
        assert_eq!(
            p.resolve("vacant", &empty, &no_lat, None).unwrap().name,
            "REJECT"
        );

        let lat_keep = HashMap::from([("primary".to_owned(), 60.0), ("backup".to_owned(), 50.0)]);
        assert_eq!(
            p.resolve("speed", &empty, &lat_keep, None).unwrap().name,
            "primary"
        );
        let lat_switch = HashMap::from([("primary".to_owned(), 81.0), ("backup".to_owned(), 50.0)]);
        assert_eq!(
            p.resolve("speed", &empty, &lat_switch, None).unwrap().name,
            "backup"
        );
        let bad_sel = HashMap::from([("choose".to_owned(), "missing".to_owned())]);
        assert_eq!(
            p.resolve("choose", &bad_sel, &no_lat, None),
            Err(ProfileError::UnknownSelection)
        );
    }

    #[test]
    fn failed_lookup_falls_through_to_match_and_ip_atoms_are_checked_last() {
        let p = CompiledRoutingProfile::from_json_bytes(PUBLIC_FIXTURE.as_bytes()).unwrap();
        let empty = HashMap::new();
        let no_lat = HashMap::new();
        // Rule 7 (`IP-CIDR` without no-resolve) needs DNS for an unknown domain.
        assert_eq!(
            p.decide(
                "unlisted.example",
                443,
                NetworkKind::Tcp,
                None,
                None,
                None,
                &empty,
                &no_lat
            ),
            Err(ProfileError::ResolutionRequired)
        );
        // If that lookup fails, the final MATCH still routes the connection.
        let route = p
            .decide_unresolved("unlisted.example", 443, NetworkKind::Tcp, &empty, &no_lat)
            .unwrap();
        assert_eq!(route.rule_index, Some(8));

        let json = r#"{"version":1,"nodes":[],"groups":[],"rules":[
            {"target":"REJECT","atoms":[{"kind":"IP-CIDR","value":"10.0.0.0/8","noResolve":false},{"kind":"NETWORK","value":"UDP","noResolve":false}]},
            {"target":"DIRECT","atoms":[{"kind":"DOMAIN-SUFFIX","value":".Trailing.Example.","noResolve":false}]},
            {"target":"DIRECT","atoms":[]}],
            "providers":{},"geo":{},"sourceSHA256":"x"}"#;
        let q = CompiledRoutingProfile::from_json_bytes(json.as_bytes()).unwrap();
        // A TCP request never needs the address to know `NETWORK=UDP` is false.
        assert_eq!(
            q.decide(
                "a.example",
                443,
                NetworkKind::Tcp,
                None,
                None,
                None,
                &empty,
                &no_lat
            )
            .unwrap()
            .rule_index,
            Some(2)
        );
        assert_eq!(
            q.decide(
                "x.trailing.example",
                443,
                NetworkKind::Tcp,
                None,
                None,
                None,
                &empty,
                &no_lat
            )
            .unwrap()
            .rule_index,
            Some(1)
        );
        assert!(
            q.decide(
                "under_score.example",
                443,
                NetworkKind::Tcp,
                None,
                None,
                None,
                &empty,
                &no_lat
            )
            .is_ok()
        );
    }

    #[test]
    fn decide_for_geoip_accel_requests_resolution_for_no_resolve_geoip_rules() {
        let json = br#"{
            "version": 1,
            "sourceSHA256": "0000",
            "nodes": [],
            "groups": [],
            "rules": [
                { "target": "REJECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "explicit-blocked.example", "noResolve": false }] },
                { "target": "DIRECT", "atoms": [{ "kind": "GEOIP", "value": "CN", "noResolve": true }] },
                { "target": "DIRECT", "atoms": [] }
            ],
            "providers": {},
            "geo": {
                "GEOIP:CN": ["110.242.0.0/16"]
            },
            "settings": {}
        }"#;
        let p = CompiledRoutingProfile::from_json_bytes(json).unwrap();
        let empty = HashMap::new();
        let no_lat = HashMap::new();

        // Legacy decide skips GEOIP,CN,no-resolve and lands on final MATCH (rule 2).
        let legacy = p
            .decide(
                "unlisted.cn-app.example",
                443,
                NetworkKind::Tcp,
                None,
                None,
                None,
                &empty,
                &no_lat,
            )
            .unwrap();
        assert_eq!(legacy.rule_index, Some(2));

        // WP4 decide_for_geoip_accel requests resolution at GEOIP,CN (rule 1) for unlisted domains,
        // while explicit rules before GEOIP still short-circuit with zero DNS lookup.
        assert_eq!(
            p.decide_for_geoip_accel(
                "unlisted.cn-app.example",
                443,
                NetworkKind::Tcp,
                None,
                None,
                None,
                &empty,
                &no_lat,
            ),
            Err(ProfileError::ResolutionRequired)
        );
        let explicit = p
            .decide_for_geoip_accel(
                "ads.explicit-blocked.example",
                443,
                NetworkKind::Tcp,
                None,
                None,
                None,
                &empty,
                &no_lat,
            )
            .unwrap();
        assert_eq!(explicit.rule_index, Some(0));
        assert_eq!(explicit.name, "REJECT");

        // With resolved CN IP, GEOIP,CN (rule 1) matches DIRECT cleanly.
        let cn = p
            .decide_for_geoip_accel(
                "unlisted.cn-app.example",
                443,
                NetworkKind::Tcp,
                Some(IpAddr::V4(Ipv4Addr::new(110, 242, 68, 3))),
                None,
                None,
                &empty,
                &no_lat,
            )
            .unwrap();
        assert_eq!(cn.rule_index, Some(1));
        assert_eq!(cn.name, "DIRECT");
    }

    #[test]
    fn indexed_rules_keep_first_match_order_of_a_linear_scan() {
        // (kind, value) atoms per rule; every rule targets DIRECT or REJECT by parity.
        let specs: &[&[(&str, &str)]] = &[
            &[("DOMAIN-KEYWORD", "adserv")],
            &[("DOMAIN-SUFFIX", "example.com")],
            &[("DOMAIN-KEYWORD", "ad")],
            &[("NETWORK", "udp"), ("DOMAIN-KEYWORD", "video")],
            &[("DOMAIN", "ads.example.org")],
            &[("DOMAIN-KEYWORD", "serv")],
            &[("DOMAIN-KEYWORD", "ad")],
            &[("DOMAIN-SUFFIX", "cdn.net")],
            &[("DOMAIN-KEYWORD", "track")],
            &[("DST-PORT", "8080"), ("DOMAIN-KEYWORD", "api")],
            &[("DOMAIN-KEYWORD", "")],
            &[("DOMAIN-KEYWORD", "zzz")],
            &[],
        ];
        let rules: Vec<String> = specs
            .iter()
            .enumerate()
            .map(|(i, atoms)| {
                let atoms: Vec<String> = atoms
                    .iter()
                    .map(|(k, v)| format!(r#"{{"kind":"{k}","value":"{v}","noResolve":false}}"#))
                    .collect();
                let target = if i % 2 == 0 { "DIRECT" } else { "REJECT" };
                format!(r#"{{"target":"{target}","atoms":[{}]}}"#, atoms.join(","))
            })
            .collect();
        let json = format!(
            r#"{{"version":1,"sourceSHA256":"x","nodes":[],"groups":[],"rules":[{}],"providers":{{}},"geo":{{}}}}"#,
            rules.join(",")
        );
        let p = CompiledRoutingProfile::from_json_bytes(json.as_bytes()).unwrap();
        let reference = |domain: &str, port: u16, network: NetworkKind| {
            specs.iter().position(|atoms| {
                atoms.iter().all(|(k, v)| match *k {
                    "DOMAIN" => domain == *v,
                    "DOMAIN-SUFFIX" => domain_matches_suffix(domain, v),
                    "DOMAIN-KEYWORD" => !domain.is_empty() && domain.contains(v),
                    "NETWORK" => NetworkKind::parse(v) == Some(network),
                    "DST-PORT" => v.parse::<u16>() == Ok(port),
                    _ => unreachable!(),
                })
            })
        };
        let empty = HashMap::new();
        let no_lat = HashMap::new();
        for host in [
            "adserv.example.com",
            "x.example.com",
            "bad.net",
            "myvideo.tv",
            "ads.example.org",
            "service.io",
            "tracker.cdn.net",
            "a.cdn.net",
            "api.zzz.dev",
            "plain.org",
            "zzz.io",
            "ad",
            "serv.track.ad.io",
            "1.2.3.4",
        ] {
            for (port, network) in [
                (443, NetworkKind::Tcp),
                (443, NetworkKind::Udp),
                (8080, NetworkKind::Tcp),
            ] {
                let domain = crate::matcher::HostKey::parse(host);
                let expected = reference(domain.domain_str(), port, network);
                let got = p
                    .decide(host, port, network, None, None, None, &empty, &no_lat)
                    .unwrap()
                    .rule_index;
                assert_eq!(got, expected, "{host} {port} {network:?}");
            }
        }
        assert!(p.explicitly_matches_direct_domain("adserv.example.com", &empty));
        assert!(!p.explicitly_matches_direct_domain("service.io", &empty));
    }

    #[test]
    fn summary_passes_only_safe_group_icons() {
        let mut spec: serde_json::Value = serde_json::from_str(PUBLIC_FIXTURE).unwrap();
        let groups = spec["groups"].as_array_mut().unwrap();
        groups[0]["icon"] =
            "https://icons.example/service-icons/clear-policy-category-ai.png".into();
        groups[1]["icon"] = "http://icons.example/plain.png".into();
        groups[2]["icon"] = "https://icons.example/a b.png".into();
        let json = serde_json::to_vec(&spec).unwrap();
        let p = CompiledRoutingProfile::from_json_bytes(&json).unwrap();
        let summary = p.summary();
        assert_eq!(
            summary.groups["choose"].icon.as_deref(),
            Some("https://icons.example/service-icons/clear-policy-category-ai.png")
        );
        assert_eq!(summary.groups["speed"].icon, None);
        assert_eq!(summary.groups["vacant"].icon, None);
        // The icon never changes routing, and an absent icon stays out of the JSON.
        let encoded = serde_json::to_string(&summary).unwrap();
        assert!(encoded.contains("\"icon\":\"https://icons.example/"));
        assert_eq!(encoded.matches("\"icon\"").count(), 1);
    }

    #[test]
    fn safe_icon_url_rejects_non_https_and_crafted_values() {
        assert!(safe_icon_url("https://cdn.example/x.png").is_some());
        assert!(safe_icon_url("https://[2001:db8::1]/x.png").is_some());
        for bad in [
            "http://cdn.example/x.png",
            "file:///etc/passwd",
            "https:///x.png",
            "https://cdn.example/x.png\n",
            "https://cdn.example\\x.png",
            "javascript:alert(1)",
            "",
        ] {
            assert!(safe_icon_url(bad).is_none(), "{bad:?}");
        }
        assert!(safe_icon_url(&format!("https://cdn.example/{}", "a".repeat(2048))).is_none());
    }
}
