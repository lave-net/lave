//! External Resources compiler & runtime matcher for Lave:
//! - Remote Rule-Sets (Clash/Mihomo YAML, Surge/Loon/Shadowrocket `.list`, Quantumult X,
//!   sing-box JSON, `AdGuard` `||domain^`, Hosts, plain domain/CIDR lists, Surge `.sgmodule` / Loon `.plugin`)
//! - `GeoIP` & ASN compiled prefix tables (from `MaxMind` `.mmdb` / `MetaCubeX` `.metadb` / CIDR lists)
//! - Remote subscription conversion (thin wrapper over [`crate::sub_import`])
//!
//! Designed for sub-50ns lookups and strict iOS 50 MiB `NetworkExtension` memory budgets.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::domain::Domain;
use crate::matcher::{DomainMatcher, DomainMatcherBuilder, HostKey};
use crate::mmdb::MmdbReader;
use crate::profile::{NetworkKind, PrefixSet};
use crate::rulelist::{EntryKind, ListDialect, ParsedRuleList, parse_rule_list};
use crate::wrl::{WrlAction, WrlDnsMode, WrlModifiers};

const MAX_EXTERNAL_ENTRIES_PER_SET: usize = 120_000;
const DEFAULT_GEO_COUNTRIES: &[&str] = &[
    "CN",
    "HK",
    "TW",
    "JP",
    "SG",
    "US",
    "GB",
    "DE",
    "KR",
    "PRIVATE",
    "TELEGRAM",
    "GOOGLE",
    "CLOUDFLARE",
    "APPLE",
    "NETFLIX",
    "FACEBOOK",
    "TWITTER",
];
const DEFAULT_GEO_ASNS: &[u32] = &[
    13_335, // Cloudflare
    15_169, // Google
    32_934, // Meta / Facebook
    62_041, // Telegram
    62_014, // Telegram
    59_930, // Telegram
    44_907, // Telegram
    714,    // Apple
    2906,   // Netflix
    4134,   // ChinaNet
    4837,   // China Unicom
    9808,   // China Mobile
];

/// Serializable external resource bundle passed from the host app into `TunnelRouter`
/// (stored in App Group `resources/bundle.json` and hot-reloaded without dropping the VPN).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalResourceBundleSpec {
    #[serde(default)]
    pub rule_sets: Vec<ExternalRuleSetSpec>,
    /// Also accepts a bare `CompiledGeoIndexJson` (`countries` / `asns`), which is what the
    /// `OpenWrt` `laved compile-geo` writes to `geo-index.json`.
    #[serde(default, alias = "countries")]
    pub geo_countries: HashMap<String, Vec<String>>,
    #[serde(default, alias = "asns")]
    pub geo_asns: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub extra_wrl: Option<String>,
}

/// Single enabled external rule-set or module rule pack.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalRuleSetSpec {
    pub id: String,
    pub name: String,
    pub action: String,
    #[serde(default)]
    pub no_resolve: bool,
    #[serde(default)]
    pub sticky: bool,
    #[serde(default)]
    pub keepalive: bool,
    #[serde(default)]
    pub dns_mode: Option<String>,
    /// Clash provider `behavior` (`domain` / `ipcidr` / `classical`) or `domain-set` for a
    /// Surge `DOMAIN-SET`; decides what `.example.com` means. Guessed from the content when
    /// absent.
    #[serde(default)]
    pub behavior: Option<String>,
    /// Raw text/JSON content of the downloaded rule-set (parsed directly in Rust).
    #[serde(default)]
    pub content: String,
}

/// Metadata summary returned to Swift UI after inspecting any downloaded external resource.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceInspectReport {
    pub valid: bool,
    /// Entries that were recognized but cannot be evaluated (e.g. `PROCESS-NAME`).
    pub skipped_count: usize,
    /// The rule-set exceeded the per-set entry cap and was cut short.
    pub truncated: bool,
    pub format: String,
    pub entry_count: usize,
    pub domain_count: usize,
    pub suffix_count: usize,
    pub keyword_count: usize,
    pub cidr_count: usize,
    pub node_count: usize,
    pub database_type: Option<String>,
    pub build_epoch: Option<u64>,
    pub summary: String,
}

/// Compact compiled GeoIP/ASN table produced in the host app from `.mmdb` / `.metadb` / `.list`
/// so iOS `NetworkExtension` loads only compact merged prefixes (< 300 KiB RAM).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompiledGeoIndexJson {
    pub format: String,
    pub database_type: Option<String>,
    pub build_epoch: Option<u64>,
    pub entry_count: usize,
    #[serde(default)]
    pub countries: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub asns: HashMap<String, Vec<String>>,
}

/// Result of matching a connection against compiled external rule-sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalRuleMatch {
    pub set_name: String,
    pub action: WrlAction,
    pub modifiers: WrlModifiers,
}

/// Outcome of evaluating [`CompiledExternalResources`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalDecisionOutcome {
    Matched(ExternalRuleMatch),
    ResolutionRequired,
    NoMatch,
}

#[derive(Debug, Clone)]
struct CompiledRuleSet {
    name: Box<str>,
    action: WrlAction,
    modifiers: WrlModifiers,
    domains: DomainMatcher,
    prefixes: PrefixSet,
    has_ip_entries: bool,
    /// Holds address blocks a domain may need DNS for (not only literal addresses).
    resolve_ips: bool,
}

fn parse_dns_mode(raw: Option<&str>) -> WrlDnsMode {
    match raw.map(str::to_ascii_lowercase).as_deref() {
        Some("fake") => WrlDnsMode::Fake,
        Some("direct") => WrlDnsMode::Direct,
        Some("proxy") => WrlDnsMode::Proxy,
        Some("real") => WrlDnsMode::Real,
        _ => WrlDnsMode::Default,
    }
}

impl CompiledRuleSet {
    /// Compiles one rule-set. Returns the set (if it holds anything usable) and the
    /// warnings worth showing to the user: skipped entry types and truncation.
    fn compile(spec: &ExternalRuleSetSpec) -> (Option<Self>, Vec<String>) {
        let dialect = spec
            .behavior
            .as_deref()
            .map_or(ListDialect::Auto, ListDialect::from_behavior);
        let parsed = parse_rule_list(&spec.content, dialect, MAX_EXTERNAL_ENTRIES_PER_SET);
        let mut warnings = list_warnings(&parsed, &spec.name);
        if parsed.entries.is_empty() {
            warnings.push(format!("规则集「{}」没有可用条目，已忽略", spec.name));
            return (None, warnings);
        }
        let mut domains = DomainMatcherBuilder::default();
        let mut cidrs: Vec<&str> = Vec::new();
        let mut resolve_ips = false;
        for e in &parsed.entries {
            if e.is_ip() {
                cidrs.push(&e.value);
                // Bare addresses inside a domain list only match literal destinations.
                resolve_ips |= e.kind == EntryKind::Cidr;
            } else {
                domains.entry(e);
            }
        }
        if !parsed.exceptions.is_empty() {
            let exceptions = domains.exceptions();
            for e in &parsed.exceptions {
                exceptions.entry(e);
            }
            let important = exceptions.exceptions();
            for e in &parsed.important {
                important.entry(e);
            }
        }
        // Every CIDR was validated by `normalize_cidr`, so this cannot fail.
        let prefixes = PrefixSet::from_cidrs(cidrs).unwrap_or_else(|_| PrefixSet::empty());
        let set = Self {
            name: spec.name.clone().into_boxed_str(),
            action: WrlAction::parse(&spec.action),
            modifiers: WrlModifiers {
                no_resolve: spec.no_resolve,
                sniff: false,
                sticky: spec.sticky,
                keepalive: spec.keepalive,
                dns: parse_dns_mode(spec.dns_mode.as_deref()),
                egress: None,
            },
            domains: domains.build(),
            has_ip_entries: !prefixes.is_empty(),
            resolve_ips,
            prefixes,
        };
        (Some(set), warnings)
    }

    /// `reject(quic)` sets only ever apply to UDP/443, mirroring WRL.
    #[inline]
    fn applies_to(&self, network: NetworkKind, port: u16) -> bool {
        self.action != WrlAction::RejectQuic || (network == NetworkKind::Udp && port == 443)
    }
}

/// High-speed compiled External Resources (Rule-Sets + `GeoIP` + ASN) held wait-free inside `TunnelRouter`.
///
/// `GeoIP` countries and ASNs are compiled into flattened sorted disjoint CIDR interval tables
/// ([`crate::fast_route::IpIntervalMap`]) with interned `u16` country indices (~12 ns lookup,
/// ~0.2 MiB RAM for 10,000+ CIDRs, zero per-CIDR heap strings).
#[derive(Debug, Clone, Default)]
pub struct CompiledExternalResources {
    rule_sets: Vec<CompiledRuleSet>,
    geo_country_tags: Vec<Box<str>>,
    geo_countries: crate::fast_route::IpIntervalMap<u16>,
    geo_asns: crate::fast_route::IpIntervalMap<u32>,
    warnings: Vec<String>,
}

impl CompiledExternalResources {
    pub fn from_json_str(json: &str) -> Result<Self, serde_json::Error> {
        let spec: ExternalResourceBundleSpec = serde_json::from_str(json)?;
        Ok(Self::from_spec(&spec))
    }

    pub fn from_spec(spec: &ExternalResourceBundleSpec) -> Self {
        let mut rule_sets = Vec::with_capacity(spec.rule_sets.len());
        let mut warnings = Vec::new();
        for rs in &spec.rule_sets {
            let (compiled, notes) = CompiledRuleSet::compile(rs);
            warnings.extend(notes);
            rule_sets.extend(compiled);
        }
        // Insert non-CN countries first and CN last so any identical prefix overlap prefers CN.
        let mut ordered_countries: Vec<(&String, &Vec<String>)> =
            spec.geo_countries.iter().collect();
        ordered_countries.sort_by(|a, b| {
            (a.0.eq_ignore_ascii_case("CN"))
                .cmp(&b.0.eq_ignore_ascii_case("CN"))
                .then_with(|| a.0.cmp(b.0))
        });
        let mut geo_country_tags: Vec<Box<str>> = Vec::with_capacity(ordered_countries.len());
        let mut country_builder = crate::fast_route::IpIntervalBuilder::<u16>::new();
        for (code, cidrs) in ordered_countries {
            let Ok(tag_id) = u16::try_from(geo_country_tags.len()) else {
                break;
            };
            geo_country_tags.push(code.to_ascii_uppercase().into_boxed_str());
            for cidr in cidrs {
                let _ = country_builder.insert_cidr(cidr, tag_id);
            }
        }
        geo_country_tags.shrink_to_fit();
        let geo_countries = country_builder.build();

        let mut asn_builder = crate::fast_route::IpIntervalBuilder::<u32>::new();
        for (asn_str, cidrs) in &spec.geo_asns {
            if let Ok(asn) = asn_str.parse::<u32>() {
                for cidr in cidrs {
                    let _ = asn_builder.insert_cidr(cidr, asn);
                }
            }
        }
        let geo_asns = asn_builder.build();
        Self {
            rule_sets,
            geo_country_tags,
            geo_countries,
            geo_asns,
            warnings,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rule_sets.is_empty() && self.geo_countries.is_empty() && self.geo_asns.is_empty()
    }

    /// Problems found while compiling: skipped entries, truncated or empty rule-sets.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// `(set name, proxy target)` for every enabled set that routes to a named group or node.
    pub fn proxy_targets(&self) -> impl Iterator<Item = (&str, &str)> {
        self.rule_sets.iter().filter_map(|rs| match &rs.action {
            WrlAction::Proxy(target) => Some((rs.name.as_ref(), target.as_str())),
            _ => None,
        })
    }

    /// `true` when a `GeoIP` table for `code` (any case) is loaded.
    pub fn has_country(&self, code: &str) -> bool {
        self.geo_country_tags
            .iter()
            .any(|t| t.eq_ignore_ascii_case(code))
    }

    /// `true` when an ASN table is loaded.
    pub fn has_asn_table(&self) -> bool {
        !self.geo_asns.is_empty()
    }

    /// Looks up the `GeoIP` country/tag code for `ip` via ~12 ns flattened interval binary search.
    #[inline]
    pub fn lookup_country(&self, ip: IpAddr) -> Option<&str> {
        let idx = usize::from(self.geo_countries.lookup(ip)?);
        self.geo_country_tags.get(idx).map(Box::as_ref)
    }

    /// Looks up the ASN for `ip` via ~12 ns flattened interval binary search.
    #[inline]
    pub fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        self.geo_asns.lookup(ip)
    }

    /// First set whose domain entries match `host`, honouring the same `reject(quic)` scope
    /// as [`decide`](Self::decide), so every helper agrees on which set wins.
    fn first_domain_match(
        &self,
        host: &str,
        network: NetworkKind,
        port: u16,
    ) -> Option<&CompiledRuleSet> {
        let parsed = Domain::parse(host).ok()?;
        let domain = parsed.as_str();
        self.rule_sets
            .iter()
            .filter(|rs| rs.applies_to(network, port))
            .find(|rs| rs.domains.matches(domain))
    }

    /// Returns `true` when `domain` is explicitly routed `direct` by an enabled external rule-set.
    pub fn explicitly_matches_direct_domain(&self, host: &str) -> bool {
        self.first_domain_match(host, NetworkKind::Tcp, 443)
            .is_some_and(|rs| rs.action == WrlAction::Direct)
    }

    /// Returns `true` when `domain` matches an external `reject(quic)` rule-set.
    pub fn rejects_quic(&self, host: &str) -> bool {
        self.first_domain_match(host, NetworkKind::Udp, 443)
            .is_some_and(|rs| rs.action == WrlAction::RejectQuic)
    }

    /// Returns any explicit `@dns(...)` override from enabled external rule-sets.
    pub fn dns_override_for_domain(&self, host: &str) -> Option<WrlDnsMode> {
        self.first_domain_match(host, NetworkKind::Tcp, 443)
            .map(|rs| rs.modifiers.dns)
            .filter(|dns| *dns != WrlDnsMode::Default)
    }

    /// Evaluates enabled external rule-sets in declaration order. When `resolution_failed`
    /// is set, a set's IP entries cannot match an unresolved domain, and evaluation moves on
    /// to the next set instead of asking for DNS again.
    pub fn decide(
        &self,
        host: &str,
        sni: Option<&str>,
        port: u16,
        network: NetworkKind,
        resolved_ip: Option<IpAddr>,
        resolution_failed: bool,
    ) -> ExternalDecisionOutcome {
        if self.rule_sets.is_empty() {
            return ExternalDecisionOutcome::NoMatch;
        }
        let key = HostKey::parse(host);
        let sni_lower = sni.map(str::to_ascii_lowercase);
        let effective_domain = match key.domain_str() {
            "" => sni_lower.as_deref().unwrap_or(""),
            d => d,
        };
        let ip = key.ip.or(resolved_ip);
        let matched = |rs: &CompiledRuleSet| {
            ExternalDecisionOutcome::Matched(ExternalRuleMatch {
                set_name: rs.name.to_string(),
                action: rs.action.clone(),
                modifiers: rs.modifiers.clone(),
            })
        };

        for rs in self
            .rule_sets
            .iter()
            .filter(|rs| rs.applies_to(network, port))
        {
            if rs.domains.matches(effective_domain) {
                return matched(rs);
            }
            if rs.has_ip_entries {
                match ip {
                    Some(addr) if rs.prefixes.contains(addr) => return matched(rs),
                    None if rs.resolve_ips && !rs.modifiers.no_resolve && !resolution_failed => {
                        return ExternalDecisionOutcome::ResolutionRequired;
                    }
                    Some(_) | None => {}
                }
            }
        }
        ExternalDecisionOutcome::NoMatch
    }
}

/// User-facing warnings for a loaded list: truncation and skipped entry types.
fn list_warnings(parsed: &ParsedRuleList, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    if parsed.truncated() {
        out.push(format!(
            "规则集「{name}」超过 {MAX_EXTERNAL_ENTRIES_PER_SET} 条，之后的 {} 条没有加载",
            parsed.dropped
        ));
    }
    if !parsed.skipped.is_empty() {
        let kinds = parsed
            .skipped
            .iter()
            .map(|(k, n)| format!("{k}×{n}"))
            .collect::<Vec<_>>()
            .join("、");
        out.push(format!(
            "规则集「{name}」有 {} 条无法使用的条目：{kinds}",
            parsed.skipped_count()
        ));
    }
    out
}

/// Validates and inspects any downloaded external resource (`ruleset`, `geoip`, `geosite`, `asn`,
/// `module`, `subscription`) and returns a structured UI summary.
#[allow(clippy::too_many_lines)]
pub fn inspect_external_resource(kind: &str, bytes: &[u8]) -> ResourceInspectReport {
    match kind {
        "geoip" | "asn" => {
            if let Ok(reader) = MmdbReader::from_bytes(bytes.to_vec()) {
                let meta = reader.metadata().clone();
                let (prefixes, unique) = reader.inspect_summary();
                return ResourceInspectReport {
                    valid: prefixes > 0,
                    format: "mmdb".to_owned(),
                    entry_count: prefixes,
                    domain_count: 0,
                    suffix_count: 0,
                    keyword_count: 0,
                    cidr_count: prefixes,
                    node_count: 0,
                    skipped_count: 0,
                    truncated: false,
                    database_type: Some(meta.database_type.clone()),
                    build_epoch: (meta.build_epoch > 0).then_some(meta.build_epoch),
                    summary: format!(
                        "{} · {} 前缀 · {} 条记录 (IPv{})",
                        meta.database_type, prefixes, unique, meta.ip_version
                    ),
                };
            }
            if let Ok(text) = std::str::from_utf8(bytes) {
                let parsed = parse_rule_list(text, ListDialect::IpCidr, usize::MAX);
                let count = parsed.count(&[EntryKind::Cidr, EntryKind::LiteralIp]);
                return ResourceInspectReport {
                    valid: count > 0,
                    format: parsed.format,
                    entry_count: count,
                    domain_count: 0,
                    suffix_count: 0,
                    keyword_count: 0,
                    cidr_count: count,
                    node_count: 0,
                    skipped_count: 0,
                    truncated: false,
                    database_type: Some("CIDR-List".to_owned()),
                    build_epoch: None,
                    summary: format!("CIDR 表 · {count} 条网段"),
                };
            }
            ResourceInspectReport {
                valid: false,
                format: "unknown".to_owned(),
                entry_count: 0,
                domain_count: 0,
                suffix_count: 0,
                keyword_count: 0,
                cidr_count: 0,
                node_count: 0,
                skipped_count: 0,
                truncated: false,
                database_type: None,
                build_epoch: None,
                summary: "无法识别的 Geo 数据库格式".to_owned(),
            }
        }
        "subscription" => crate::sub_import::inspect_subscription(bytes),
        _ => {
            let Ok(text) = std::str::from_utf8(bytes) else {
                return ResourceInspectReport {
                    valid: false,
                    format: "binary".to_owned(),
                    entry_count: 0,
                    domain_count: 0,
                    suffix_count: 0,
                    keyword_count: 0,
                    cidr_count: 0,
                    node_count: 0,
                    skipped_count: 0,
                    truncated: false,
                    database_type: None,
                    build_epoch: None,
                    summary: "规则集文件不是有效 UTF-8 文本".to_owned(),
                };
            };
            let parsed = parse_rule_list(text, ListDialect::Auto, MAX_EXTERNAL_ENTRIES_PER_SET);
            let total = parsed.entries.len();
            let domain_count =
                parsed.count(&[EntryKind::Exact, EntryKind::OneLabel, EntryKind::Glob]);
            let suffix_count = parsed.count(&[EntryKind::Suffix, EntryKind::Subdomain]);
            let keyword_count = parsed.count(&[EntryKind::Keyword]);
            let cidr_count = parsed.count(&[EntryKind::Cidr, EntryKind::LiteralIp]);
            let mut summary = format!(
                "{} · {} 条（域名 {} / 后缀 {} / 关键词 {} / CIDR {}）",
                parsed.format, total, domain_count, suffix_count, keyword_count, cidr_count
            );
            if !parsed.exceptions.is_empty() {
                let _ = write!(summary, " · 例外 {} 条", parsed.exceptions.len());
            }
            if parsed.skipped_count() > 0 {
                let _ = write!(summary, " · 跳过 {} 条", parsed.skipped_count());
            }
            if parsed.truncated() {
                let _ = write!(summary, " · 已截断（{} 条未加载）", parsed.dropped);
            }
            ResourceInspectReport {
                valid: total > 0,
                skipped_count: parsed.skipped_count(),
                truncated: parsed.truncated(),
                format: parsed.format.clone(),
                entry_count: total,
                domain_count,
                suffix_count,
                keyword_count,
                cidr_count,
                node_count: 0,
                database_type: None,
                build_epoch: None,
                summary,
            }
        }
    }
}

/// Compiles a downloaded `GeoIP`/ASN database (`.mmdb` / `.metadb` / CIDR `.list`) into a compact
/// `CompiledGeoIndexJson` suitable for iOS's 50 MiB `NetworkExtension` memory limit.
pub fn compile_geo_index(
    kind: &str,
    bytes: &[u8],
    extra_countries: &[String],
    extra_asns: &[u32],
) -> Result<CompiledGeoIndexJson, String> {
    if let Ok(reader) = MmdbReader::from_bytes(bytes.to_vec()) {
        let meta = reader.metadata().clone();
        if kind == "asn" {
            let mut wanted: HashSet<u32> = DEFAULT_GEO_ASNS.iter().copied().collect();
            wanted.extend(extra_asns.iter().copied());
            let extracted = reader.extract_asn_cidrs(&wanted);
            let mut asns = HashMap::new();
            let mut total = 0usize;
            for (num, cidrs) in extracted {
                total += cidrs.len();
                asns.insert(num.to_string(), cidrs);
            }
            return Ok(CompiledGeoIndexJson {
                format: "mmdb".to_owned(),
                database_type: Some(meta.database_type),
                build_epoch: (meta.build_epoch > 0).then_some(meta.build_epoch),
                entry_count: total,
                countries: HashMap::new(),
                asns,
            });
        }
        let mut wanted: HashSet<String> = DEFAULT_GEO_COUNTRIES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        for c in extra_countries {
            wanted.insert(c.to_ascii_uppercase());
        }
        let countries = reader.extract_country_cidrs(&wanted);
        let total: usize = countries.values().map(Vec::len).sum();
        return Ok(CompiledGeoIndexJson {
            format: "mmdb".to_owned(),
            database_type: Some(meta.database_type),
            build_epoch: (meta.build_epoch > 0).then_some(meta.build_epoch),
            entry_count: total,
            countries,
            asns: HashMap::new(),
        });
    }

    // Fallback: plain CIDR list (e.g. MetaCubeX `geoip/cn.list`)
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "Geo 文件不是有效的 MMDB 或 UTF-8 CIDR 列表".to_owned())?;
    let parsed = parse_rule_list(text, ListDialect::IpCidr, usize::MAX);
    let cidrs: Vec<String> = parsed
        .entries
        .iter()
        .filter(|e| e.is_ip())
        .map(|e| e.value.to_string())
        .collect();
    if cidrs.is_empty() {
        return Err("未在 Geo 文件中解析到有效 IP 网段".to_owned());
    }
    let tag = extra_countries
        .first()
        .map_or_else(|| "CN".to_owned(), |s| s.to_ascii_uppercase());
    let count = cidrs.len();
    let mut countries = HashMap::new();
    countries.insert(tag, cidrs);
    Ok(CompiledGeoIndexJson {
        format: parsed.format,
        database_type: Some("CIDR-List".to_owned()),
        build_epoch: None,
        entry_count: count,
        countries,
        asns: HashMap::new(),
    })
}

/// Converts a remote subscription into a validated Lave `routing.json` document, merging
/// node-only subscriptions into `existing_profile_json` when given. See
/// [`crate::sub_import::import_subscription`] for the formats and the detailed report.
pub fn convert_subscription_to_profile_json(
    sub_bytes: &[u8],
    existing_profile_json: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    crate::sub_import::import_subscription(sub_bytes, existing_profile_json).map(|i| i.profile)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::CompiledRoutingProfile;
    use std::net::Ipv4Addr;

    #[test]
    fn geo_index_json_loads_as_external_bundle() {
        // `laved compile-geo` output (geo-index.json) is fed to TunnelRouter as-is on OpenWrt.
        let index = CompiledGeoIndexJson {
            format: "mmdb".into(),
            database_type: Some("GeoLite2-Country".into()),
            build_epoch: None,
            entry_count: 2,
            countries: HashMap::from([("CN".to_owned(), vec!["111.13.0.0/16".to_owned()])]),
            asns: HashMap::from([("9808".to_owned(), vec!["111.13.0.0/16".to_owned()])]),
        };
        let json = serde_json::to_string(&index).unwrap();
        let ext = CompiledExternalResources::from_json_str(&json).unwrap();
        let ip: IpAddr = "111.13.149.108".parse().unwrap();
        assert_eq!(ext.lookup_country(ip), Some("CN"));
        assert_eq!(ext.lookup_asn(ip), Some(9808));
        assert_eq!(ext.lookup_country("8.8.8.8".parse().unwrap()), None);
    }

    #[test]
    fn compiles_and_evaluates_multi_format_external_rulesets_and_geo() {
        let bundle = ExternalResourceBundleSpec {
            rule_sets: vec![
                ExternalRuleSetSpec {
                    id: "ads".into(),
                    name: "AdBlock".into(),
                    action: "reject(drop)".into(),
                    no_resolve: true,
                    sticky: false,
                    keepalive: false,
                    dns_mode: None,
                    behavior: None,
                    content: "||appsflyersdk.com^\n0.0.0.0 metrics.bad.test\nDOMAIN-SUFFIX,doubleclick.net\n".into(),
                },
                ExternalRuleSetSpec {
                    id: "ai".into(),
                    name: "AI Sticky".into(),
                    action: "Proxy".into(),
                    no_resolve: true,
                    sticky: true,
                    keepalive: true,
                    dns_mode: Some("fake".into()),
                    behavior: None,
                    content: "payload:\n  - '+.openai.com'\n  - 'claude.ai'\n".into(),
                },
                ExternalRuleSetSpec {
                    id: "cn-ip".into(),
                    name: "CN IP".into(),
                    action: "direct".into(),
                    no_resolve: true,
                    sticky: false,
                    keepalive: false,
                    dns_mode: Some("direct".into()),
                    behavior: None,
                    content: "1.0.1.0/24\n223.5.5.0/24\n".into(),
                },
            ],
            geo_countries: HashMap::from([("CN".into(), vec!["223.5.5.0/24".into()])]),
            geo_asns: HashMap::from([("13335".into(), vec!["1.1.1.0/24".into()])]),
            extra_wrl: None,
        };

        let compiled = CompiledExternalResources::from_spec(&bundle);
        assert_eq!(
            compiled.lookup_country(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))),
            Some("CN")
        );
        assert_eq!(
            compiled.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Some(13_335)
        );
        assert!(matches!(
            compiled.decide("roovza.inapps.appsflyersdk.com", None, 443, NetworkKind::Tcp, None, false),
            ExternalDecisionOutcome::Matched(m) if m.action == WrlAction::RejectDrop && m.set_name == "AdBlock"
        ));
        assert!(matches!(
            compiled.decide("api.openai.com", None, 443, NetworkKind::Tcp, None, false),
            ExternalDecisionOutcome::Matched(m) if m.action == WrlAction::Proxy("Proxy".into()) && m.modifiers.sticky && m.modifiers.keepalive
        ));
        assert!(matches!(
            compiled.decide("223.5.5.5", None, 443, NetworkKind::Tcp, None, false),
            ExternalDecisionOutcome::Matched(m) if m.action == WrlAction::Direct
        ));
    }

    #[test]
    fn converts_anytls_uri_and_clash_inline_subscriptions_to_valid_profile() {
        let fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let uri_sub = format!(
            "anytls://secret@hk.example.com:443?sni=hk.example.com&fp={fp}#HK-01\n\
             anytls://secret@jp.example.com:443?sni=jp.example.com&fp={fp}#JP-01\n"
        );
        let profile_bytes = convert_subscription_to_profile_json(uri_sub.as_bytes(), None).unwrap();
        let profile = CompiledRoutingProfile::from_json_bytes(&profile_bytes).unwrap();
        assert_eq!(profile.summary().anytls_nodes, vec!["HK-01", "JP-01"]);

        let clash_sub = format!(
            "proxies:\n  - {{name: \"SG-01\", type: anytls, server: sg.example.com, port: 443, password: p, sni: sg.example.com, fingerprint: \"{fp}\", udp: true}}\n"
        );
        let clash_bytes =
            convert_subscription_to_profile_json(clash_sub.as_bytes(), Some(&profile_bytes))
                .unwrap();
        let merged = CompiledRoutingProfile::from_json_bytes(&clash_bytes).unwrap();
        assert_eq!(merged.summary().anytls_nodes, vec!["SG-01"]);
    }

    #[test]
    fn converts_fingerprintless_anytls_nodes_for_system_ca_and_insecure_modes() {
        let uri_sub = "anytls://secret@hk.example.com:443?sni=hk.example.com#HK-CA\n\
                       anytls://secret@jp.example.com:443?insecure=1#JP-Insecure\n\
                       anytls://secret@bad.example.com:443?fp=nothex#Bad-Pin\n";
        let bytes = convert_subscription_to_profile_json(uri_sub.as_bytes(), None).unwrap();
        let profile = CompiledRoutingProfile::from_json_bytes(&bytes).unwrap();
        assert_eq!(profile.summary().anytls_nodes, vec!["HK-CA", "JP-Insecure"]);
        profile.validate_egress_nodes().unwrap();
        let hk = &profile.nodes["HK-CA"];
        assert!(hk.fingerprint.is_none());
        assert_eq!(hk.skip_cert_verify, None);
        assert_eq!(profile.nodes["JP-Insecure"].skip_cert_verify, Some(true));
        assert_eq!(
            profile.nodes["JP-Insecure"].sni.as_deref(),
            Some("jp.example.com")
        );

        let clash_sub = "proxies:\n  - {name: \"US-01\", type: anytls, server: us.example.com, port: 443, password: p, skip-cert-verify: true, client-fingerprint: chrome}\n";
        let clash = convert_subscription_to_profile_json(clash_sub.as_bytes(), None).unwrap();
        let clash = CompiledRoutingProfile::from_json_bytes(&clash).unwrap();
        clash.validate_egress_nodes().unwrap();
        let us = &clash.nodes["US-01"];
        assert_eq!(us.skip_cert_verify, Some(true));
        assert_eq!(us.sni.as_deref(), Some("us.example.com"));
    }

    fn set(name: &str, action: &str, no_resolve: bool, content: &str) -> ExternalRuleSetSpec {
        ExternalRuleSetSpec {
            id: name.into(),
            name: name.into(),
            action: action.into(),
            no_resolve,
            sticky: false,
            keepalive: false,
            dns_mode: None,
            behavior: None,
            content: content.into(),
        }
    }

    #[test]
    fn rule_sets_keep_dialects_apart_and_report_what_they_skip() {
        let mihomo = ExternalResourceBundleSpec {
            rule_sets: vec![set(
                "mihomo",
                "direct",
                true,
                "payload:\n  - '+.a.example'\n  - '.b.example'\n  - '*.c.example'\n",
            )],
            ..Default::default()
        };
        let m = CompiledExternalResources::from_spec(&mihomo);
        let hit = |c: &CompiledExternalResources, host: &str| {
            matches!(
                c.decide(host, None, 443, NetworkKind::Tcp, None, false),
                ExternalDecisionOutcome::Matched(_)
            )
        };
        assert!(hit(&m, "a.example") && hit(&m, "x.a.example"));
        assert!(!hit(&m, "b.example") && hit(&m, "x.b.example"));
        assert!(hit(&m, "x.c.example") && !hit(&m, "c.example") && !hit(&m, "y.x.c.example"));

        // Without `+.` entries the list is a Surge DOMAIN-SET: `.b.example` includes the apex.
        let surge = ExternalResourceBundleSpec {
            rule_sets: vec![set("surge", "direct", true, ".b.example\nplain.example\n")],
            ..Default::default()
        };
        assert!(hit(
            &CompiledExternalResources::from_spec(&surge),
            "b.example"
        ));

        let report = inspect_external_resource(
            "ruleset",
            b"DOMAIN-SUFFIX,ok.example\nPROCESS-NAME,curl\nDOMAIN-REGEX,^ad\nGEOIP,CN\nnot a domain\n",
        );
        assert_eq!(report.entry_count, 1);
        assert_eq!(report.skipped_count, 4);
        assert!(report.summary.contains("跳过 4"), "{}", report.summary);

        let empty = ExternalResourceBundleSpec {
            rule_sets: vec![set("empty", "direct", true, "PROCESS-NAME,curl\n")],
            ..Default::default()
        };
        let compiled = CompiledExternalResources::from_spec(&empty);
        assert!(compiled.is_empty());
        assert_eq!(compiled.warnings().len(), 2, "{:?}", compiled.warnings());
    }

    #[test]
    fn failed_lookup_moves_on_and_helpers_agree_on_reject_quic() {
        let bundle = ExternalResourceBundleSpec {
            rule_sets: vec![
                set("quic", "reject(quic)", true, "DOMAIN-SUFFIX,youtube.com\n"),
                set("cn-ip", "direct", false, "1.0.1.0/24\n"),
                set(
                    "tube",
                    "DIRECT",
                    true,
                    "DOMAIN-SUFFIX,youtube.com\nDOMAIN-SUFFIX,blocked.example\n",
                ),
            ],
            ..Default::default()
        };
        let c = CompiledExternalResources::from_spec(&bundle);
        // TCP never meets the `reject(quic)` set, so YouTube's TCP route is the direct set.
        assert!(c.explicitly_matches_direct_domain("www.youtube.com"));
        assert!(c.rejects_quic("www.youtube.com"));
        assert!(matches!(
            c.decide("www.youtube.com", None, 443, NetworkKind::Udp, None, false),
            ExternalDecisionOutcome::Matched(m) if m.action == WrlAction::RejectQuic
        ));
        assert_eq!(
            c.decide(
                "www.blocked.example",
                None,
                443,
                NetworkKind::Tcp,
                None,
                false
            ),
            ExternalDecisionOutcome::ResolutionRequired
        );
        assert!(matches!(
            c.decide("www.blocked.example", None, 443, NetworkKind::Tcp, None, true),
            ExternalDecisionOutcome::Matched(m) if m.set_name == "tube"
        ));
        assert_eq!(c.proxy_targets().count(), 0);
    }

    #[test]
    fn adblock_lists_load_with_exceptions_and_literal_ips_never_wait_for_dns() {
        let bundle = ExternalResourceBundleSpec {
            rule_sets: vec![
                set(
                    "ads",
                    "reject(drop)",
                    false,
                    "[Adblock Plus 2.0]\n||ads.example^\n@@||ok.ads.example^\n||cdn.example^$third-party\n",
                ),
                // A domain list carrying a few bare addresses (H5).
                set(
                    "blocklist",
                    "reject",
                    false,
                    "tracker.example\n203.0.113.7\n",
                ),
                set("cn", "direct", false, "1.0.1.0/24\n"),
            ],
            ..Default::default()
        };
        let c = CompiledExternalResources::from_spec(&bundle);
        let decide = |host: &str, ip: Option<&str>| {
            c.decide(
                host,
                None,
                443,
                NetworkKind::Tcp,
                ip.map(|i| i.parse().unwrap()),
                false,
            )
        };
        assert!(matches!(decide("x.ads.example", None),
            ExternalDecisionOutcome::Matched(m) if m.set_name == "ads"));
        // The exception unblocks the name; the `$third-party` rule was not widened into a block.
        assert_eq!(
            decide("ok.ads.example", None),
            ExternalDecisionOutcome::ResolutionRequired
        );
        assert!(matches!(decide("203.0.113.7", None),
            ExternalDecisionOutcome::Matched(m) if m.set_name == "blocklist"));
        // Only the real CIDR set asks for DNS; the literal-only address never does.
        assert!(matches!(decide("cn.example", Some("1.0.1.9")),
            ExternalDecisionOutcome::Matched(m) if m.set_name == "cn"));
        let only_literal = ExternalResourceBundleSpec {
            rule_sets: vec![set(
                "blocklist",
                "reject",
                false,
                "tracker.example\n203.0.113.7\n",
            )],
            ..Default::default()
        };
        assert_eq!(
            CompiledExternalResources::from_spec(&only_literal).decide(
                "unlisted.example",
                None,
                443,
                NetworkKind::Tcp,
                None,
                false
            ),
            ExternalDecisionOutcome::NoMatch
        );
        assert!(c.warnings().iter().any(|w| w.contains("$third-party")));
    }
}
