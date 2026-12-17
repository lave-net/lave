//! **Lave Rule Language (`WRL v1`)** — declarative routing rules for the Lave kernel.
//!
//! Designed around the recurring failures of Clash/Mihomo, sing-box, Surge, Quantumult X and
//! Xray rule systems:
//! - One rule per line (`rule <expr> -> <action> [@modifiers]`) with infix `!`, `&&`, `||`
//! - Route, DNS and sniffing semantics on the same rule (`@dns(...)`, `@no-resolve`, `@sniff`)
//! - Typed rejections; `reject(quic)` only ever refuses UDP so TCP fallback keeps working
//! - Built-in actions are case-insensitive keywords and can never be mistaken for a group
//! - Hybrid evaluation (exact hash + `SuffixIndex` + `PrefixSet` + AST) with first-match order
//! - Lazy, three-valued DNS: a lookup happens only when the outcome really depends on it, and
//!   a failed lookup makes IP predicates false instead of skipping the remaining rules
//! - Static linter: dead, duplicate and shadowed rules, overly broad keywords, rules that force
//!   a DNS lookup on every domain request, unknown targets and unused sets
//! - Inline regression assertions (`expect <host>:<port>/<proto> [@ip(addr)] -> <action>`)
//! - `explain()` reporting the matched line, fast path and evaluated rules
//! - Importer for Clash/Mihomo, Surge/Shadowrocket/Loon, Quantumult X, sing-box JSON and
//!   `AdGuard`/Hosts lists that reports every rule type it could not translate

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use crate::domain::Domain;
use crate::fast_route::FirstMatchIpMap;
pub use crate::matcher::glob_matches;
use crate::matcher::{DomainMatcher, DomainMatcherBuilder, HostKeyRef, domain_matches_suffix};
use crate::policy::SuffixIndex;
use crate::profile::{KeywordIndex as KeywordAutomaton, NetworkKind, PrefixSet};
use crate::rulelist::{
    BLOCK_POLICY, EntryKind, ListDialect, ListEntry, ListLine, ListReader, PRIVATE_CIDRS,
    is_rule_option, normalize_cidr, plain_token,
};

/// Fast non-cryptographic `FxHash` for immutable compile-time rule lookup tables (3-4x faster
/// than `SipHash` on short ASCII domain keys; never exposed to untrusted dynamic inserts).
#[derive(Debug, Clone, Default)]
struct FxBuildHasher;

struct FxHasher(u64);

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = self.0;
        let (chunks, rem) = bytes.as_chunks::<8>();
        for c in chunks {
            let word = u64::from_ne_bytes(*c);
            h = (h.rotate_left(5) ^ word).wrapping_mul(K);
        }
        for &b in rem {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(K);
        }
        self.0 = h;
    }
}

impl BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FxHasher(0)
    }
}

type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;

/// Keywords shorter than this match unrelated hosts too easily (`cn` also hits `cnn.com`).
const SHORT_KEYWORD_LEN: usize = 4;

// ---------------------------------------------------------------------------
// Public Types
// ---------------------------------------------------------------------------

/// Typed routing action produced by a `WRL v1` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "target", rename_all = "camelCase")]
pub enum WrlAction {
    Direct,
    Reject,
    RejectDrop,
    RejectQuic,
    Proxy(String),
}

impl WrlAction {
    /// Renders the action as WRL source. Group names that would not survive tokenizing
    /// (spaces, `#`, `(`, `)`, `"`, a leading `@`) are written in double quotes.
    pub fn display_wrl(&self) -> String {
        match self {
            Self::Direct => "direct".to_owned(),
            Self::Reject => "reject".to_owned(),
            Self::RejectDrop => "reject(drop)".to_owned(),
            Self::RejectQuic => "reject(quic)".to_owned(),
            Self::Proxy(name) => {
                if name.is_empty()
                    || name == "bond"
                    || name.starts_with('@')
                    || name
                        .chars()
                        .any(|c| c.is_whitespace() || matches!(c, '#' | '(' | ')' | '"'))
                {
                    let escaped = name.replace('"', "\"\"");
                    format!("\"{escaped}\"")
                } else {
                    name.clone()
                }
            }
        }
    }

    /// Recognizes built-in actions case-insensitively, including the spellings Clash, Surge,
    /// Loon, Quantumult X and sing-box use, so `DIRECT`, `Direct` or `REJECT-DROP` can never
    /// be taken for the name of a proxy group.
    pub fn parse_builtin(token: &str) -> Option<Self> {
        let lower = token.trim().to_ascii_lowercase();
        Some(match lower.as_str() {
            "direct" => Self::Direct,
            "reject" | "block" | "reject-tinygif" | "reject-img" | "reject-dict"
            | "reject-array" | "reject-200" | "reject-no-drop" => Self::Reject,
            "reject(drop)" | "reject-drop" | "reject_drop" | "drop" => Self::RejectDrop,
            "reject(quic)" | "reject-quic" | "reject_quic" => Self::RejectQuic,
            _ => return None,
        })
    }

    /// Built-in action, or otherwise the named proxy group or node.
    pub fn parse(token: &str) -> Self {
        Self::parse_builtin(token).unwrap_or_else(|| Self::Proxy(token.trim().to_owned()))
    }

    /// `Proxy` (any case) is the conventional stand-in for "the profile's main proxy group"
    /// in shared modules and imported lists.
    pub fn is_generic_proxy_name(name: &str) -> bool {
        name.eq_ignore_ascii_case("proxy")
    }

    /// The built-in action(s) a group name made only of built-in words, or a near miss of
    /// one, was probably meant to be: `direkt` → `direct`, `Reject-Quic` → `reject(quic)`,
    /// `DIRECT-DROP` → `direct or reject(drop)`. Such a name would otherwise silently become
    /// a proxy group.
    pub fn builtin_lookalike(name: &str) -> Option<&'static str> {
        const VOCAB: [&str; 5] = ["direct", "reject", "drop", "quic", "block"];
        if Self::parse_builtin(name).is_some() {
            return None;
        }
        let mut words = Vec::new();
        for raw in name
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty())
        {
            let w = raw.to_ascii_lowercase();
            // Near misses only for the long words; `drop`/`quic` are too short to guess at.
            let word = VOCAB
                .into_iter()
                .find(|v| *v == w || (v.len() >= 5 && w.len() >= 4 && within_one_edit(v, &w)))?;
            words.push(word);
        }
        let has = |w: &str| words.contains(&w);
        let blocks = has("reject") || has("block") || has("drop");
        Some(match (has("direct"), blocks) {
            (true, true) => "direct or reject(drop)",
            (true, false) => "direct",
            (false, true) if has("quic") => "reject(quic)",
            (false, true) if has("drop") => "reject(drop)",
            (false, true) => "reject",
            (false, false) => return None,
        })
    }
}

/// `true` when `a` and `b` differ by at most one insertion, deletion, substitution or swap of
/// two neighbouring letters.
fn within_one_edit(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (ra, rb) = (&a[prefix..], &b[prefix..]);
    let suffix = ra
        .iter()
        .rev()
        .zip(rb.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (ma, mb) = (&ra[..ra.len() - suffix], &rb[..rb.len() - suffix]);
    match (ma.len(), mb.len()) {
        (0..=1, 0..=1) => true,
        (2, 2) => ma[0] == mb[1] && ma[1] == mb[0],
        _ => false,
    }
}

/// DNS strategy attached directly to a rule so Route & DNS never drift out of sync.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum WrlDnsMode {
    #[default]
    Default,
    Fake,
    Direct,
    Proxy,
    Real,
}

impl WrlDnsMode {
    pub fn display_wrl(self) -> Option<&'static str> {
        match self {
            Self::Default => None,
            Self::Fake => Some("@dns(fake)"),
            Self::Direct => Some("@dns(direct)"),
            Self::Proxy => Some("@dns(proxy)"),
            Self::Real => Some("@dns(real)"),
        }
    }
}

/// Optional L3/L4 egress routing intent handed off to an external multi-WAN / bonding engine
/// (such as **`WanFuse`** via the Schema v1 `SO_MARK` / DSCP contract).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", content = "target", rename_all = "camelCase")]
pub enum WrlEgressIntent {
    /// Multi-ISP automatic carrier matching (`@wan(isp_auto)` / `wan(isp_auto)`).
    WanIspAuto,
    /// Lowest RTT + jitter single healthy WAN (`@wan(lowest_latency)` / `wan(lowest_latency)`).
    WanLowestLatency,
    /// Primary healthy WAN for banking / gaming / session-sticky flows (`@wan(primary)` / `wan(primary)`).
    WanPrimary,
    /// Dynamic weighted load-balancing across healthy WANs (`@wan(balance)` / `wan(balance)`).
    WanBalance,
    /// Explicit physical WAN name or carrier ISP tag (`@wan(ctcc)`, `@wan(cucc)`, `@wan(telecom1)`).
    WanTarget(String),
    /// Dynamic Weighted Bonding bandwidth aggregation (`@bond(dwb)` / `bond(dwb)`).
    BondDwb,
    /// Dual-path zero-loss WAN Smoothing (`@bond(smoothing)` / `bond(smoothing)`).
    BondSmoothing,
    /// `AdaptiveFusion` hybrid Express + EDPF bonding lane (`@bond(fusion)` / `bond(fusion)`).
    BondFusion,
    /// Default bonding lane configured in `WanFuse` (`@bond(default)` / `bond(default)`).
    BondDefault,
}

impl WrlEgressIntent {
    /// Parses a `wan(...)` / `@wan(...)` argument into a validated [`WrlEgressIntent`].
    pub fn parse_wan(raw: &str, line: usize) -> Result<Self, WrlCompileError> {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "isp_auto" | "isp-auto" | "auto" => Ok(Self::WanIspAuto),
            "lowest_latency" | "lowest-latency" | "fastest" => Ok(Self::WanLowestLatency),
            "primary" => Ok(Self::WanPrimary),
            "balance" => Ok(Self::WanBalance),
            "" => Err(WrlCompileError {
                line,
                message: "empty @wan(...) target".to_owned(),
            }),
            other => {
                if other.len() > 32
                    || !other
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    return Err(WrlCompileError {
                        line,
                        message: format!("invalid @wan target '{other}'"),
                    });
                }
                Ok(Self::WanTarget(other.to_owned()))
            }
        }
    }

    /// Parses a `bond(...)` / `@bond(...)` argument into a validated [`WrlEgressIntent`].
    pub fn parse_bond(raw: &str, line: usize) -> Result<Self, WrlCompileError> {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "" | "default" => Ok(Self::BondDefault),
            "dwb" | "aggregate" => Ok(Self::BondDwb),
            "smoothing" | "smooth" | "redundant" => Ok(Self::BondSmoothing),
            "fusion" | "hyperfuse" | "adaptive_fusion" => Ok(Self::BondFusion),
            other => Err(WrlCompileError {
                line,
                message: format!(
                    "unknown @bond mode '{other}', expected 'fusion', 'dwb', 'smoothing', or 'default'"
                ),
            }),
        }
    }

    /// Formats the intent in canonical `WRL v1` modifier syntax.
    pub fn display_wrl(&self) -> String {
        match self {
            Self::WanIspAuto => "@wan(isp_auto)".to_owned(),
            Self::WanLowestLatency => "@wan(lowest_latency)".to_owned(),
            Self::WanPrimary => "@wan(primary)".to_owned(),
            Self::WanBalance => "@wan(balance)".to_owned(),
            Self::WanTarget(name) => format!("@wan({name})"),
            Self::BondDwb => "@bond(dwb)".to_owned(),
            Self::BondSmoothing => "@bond(smoothing)".to_owned(),
            Self::BondFusion => "@bond(fusion)".to_owned(),
            Self::BondDefault => "@bond(default)".to_owned(),
        }
    }
}

/// Atomic modifiers attached to a single rule.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WrlModifiers {
    pub no_resolve: bool,
    pub sniff: bool,
    /// Pins exit IP stability (suppresses speculative hedging & opportunistic failover).
    pub sticky: bool,
    /// Marks long-thinking AI / streaming connections for keepalive protection.
    pub keepalive: bool,
    pub dns: WrlDnsMode,
    /// Optional multi-WAN / bonding egress intent forwarded to `WanFuse` (`@wan(...)` / `@bond(...)`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress: Option<WrlEgressIntent>,
}

/// Schema version for [`WrlDiagnostic`] codes (`W001`–`W014`, collision-free) and semantic keys.
pub const WRL_DIAGNOSTIC_SCHEMA_VERSION: u32 = 3;

/// Compile-time diagnostic emitted by the `WRL v1` static linter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WrlDiagnostic {
    pub severity: DiagnosticSeverity,
    pub line: usize,
    pub code: &'static str,
    /// Stable machine-readable diagnostic semantic key (decoupled from numeric code display).
    pub key: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DiagnosticSeverity {
    Warning,
    Error,
}

/// Compile error returned when a `WRL v1` document has syntax, type, or `expect` assertion errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[error("WRL line {line}: {message}")]
pub struct WrlCompileError {
    pub line: usize,
    pub message: String,
}

fn compile_error(line: usize, message: impl Into<String>) -> WrlCompileError {
    WrlCompileError {
        line,
        message: message.into(),
    }
}

/// Evaluation input context for `WrlEngine::decide` and `WrlEngine::explain`.
#[derive(Debug, Clone)]
pub struct WrlQuery<'a> {
    pub host: &'a str,
    pub port: u16,
    pub network: NetworkKind,
    pub resolved_ip: Option<IpAddr>,
    pub src_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub sni: Option<&'a str>,
    pub geo: Option<&'a str>,
    pub asn: Option<u32>,
    pub process: Option<&'a str>,
    /// Set after the lookup requested by [`WrlDecisionOutcome::ResolutionRequired`] failed.
    /// IP, `GeoIP` and ASN predicates then evaluate to false, so the remaining rules of the
    /// same layer still get their turn instead of the whole layer being skipped.
    pub resolution_failed: bool,
}

impl<'a> WrlQuery<'a> {
    pub fn simple(host: &'a str, port: u16, network: NetworkKind) -> Self {
        Self {
            host,
            port,
            network,
            resolved_ip: None,
            src_ip: None,
            src_port: None,
            sni: None,
            geo: None,
            asn: None,
            process: None,
            resolution_failed: false,
        }
    }
}

/// Result of `WrlEngine::decide`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum WrlDecisionOutcome {
    Matched(WrlMatch),
    ResolutionRequired { rule_index: usize, line: usize },
    NoMatch,
}

/// A DNS-wide decision must not infer a transport from a sample port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WrlDomainDecision {
    Matched(WrlAction),
    Indeterminate,
    NoMatch,
}

fn serialize_arc_str<S: serde::Serializer>(
    s: &std::sync::Arc<str>,
    ser: S,
) -> Result<S::Ok, S::Error> {
    ser.serialize_str(s)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WrlMatch {
    pub rule_index: usize,
    pub line: usize,
    pub action: WrlAction,
    pub modifiers: WrlModifiers,
    #[serde(serialize_with = "serialize_arc_str")]
    pub rule_text: std::sync::Arc<str>,
}

/// Detailed diagnostic explanation returned by `WrlEngine::explain`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WrlExplanation {
    pub host: String,
    pub port: u16,
    pub network: String,
    pub sni: Option<String>,
    pub resolved_ip: Option<String>,
    pub outcome: WrlDecisionOutcome,
    pub evaluated_rules: usize,
    pub fast_path: &'static str,
}

/// Summary returned by compilation (`WrlEngine::compile`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WrlCompileReport {
    pub diagnostic_schema_version: u32,
    pub rule_count: usize,
    pub set_count: usize,
    pub indexed_exact_rules: usize,
    pub indexed_suffix_rules: usize,
    pub general_rules: usize,
    pub passed_expectations: usize,
    pub diagnostics: Vec<WrlDiagnostic>,
}

/// One module of a multi-module WRL bundle, compiled on its own so a broken module or a
/// clashing set name cannot take the others down with it.
#[derive(Debug)]
pub struct WrlModule {
    pub name: String,
    pub engine: Result<WrlEngine, WrlCompileError>,
}

// ---------------------------------------------------------------------------
// Internal Compiled Representation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CompiledSet {
    domains: DomainMatcher,
    prefixes: PrefixSet,
    has_ip_entries: bool,
    short_keyword: Option<Box<str>>,
}

impl CompiledSet {
    /// Compiles `set` items; a `!item` is an exception that takes names back out.
    fn from_tokens(tokens: &[&str], line: usize) -> Result<Self, WrlCompileError> {
        let mut domains = DomainMatcherBuilder::default();
        let mut cidrs: Vec<Cow<'_, str>> = Vec::new();
        let mut exceptions: Vec<SetItem<'_>> = Vec::new();
        let mut short_keyword = None;
        for &token in tokens {
            if let Some(rest) = token.strip_prefix('!') {
                exceptions.push(parse_set_item(rest.trim()));
                continue;
            }
            let item = parse_set_item(token);
            if let SetItem::Keyword(k) = item
                && k.len() < SHORT_KEYWORD_LEN
                && short_keyword.is_none()
            {
                short_keyword = Some(k.to_ascii_lowercase().into_boxed_str());
            }
            let ok = match item {
                SetItem::Cidr(ref c) => PrefixSet::from_cidrs([c.as_ref()]).is_ok(),
                _ => item.add_to(&mut domains),
            };
            if !ok {
                return Err(compile_error(
                    line,
                    format!("invalid {} '{}' in set", item.kind(), item.value()),
                ));
            }
            if let SetItem::Cidr(c) = item {
                cidrs.push(c);
            }
        }
        for item in &exceptions {
            if matches!(item, SetItem::Cidr(_)) || !item.add_to(domains.exceptions()) {
                return Err(compile_error(
                    line,
                    format!(
                        "invalid exception '!{}' in set: exceptions take domain items only",
                        item.value()
                    ),
                ));
            }
        }
        let prefixes = PrefixSet::from_cidrs(cidrs.iter().map(AsRef::as_ref))
            .map_err(|_| compile_error(line, "invalid CIDR in rule set"))?;
        Ok(Self {
            domains: domains.build(),
            has_ip_entries: !prefixes.is_empty(),
            prefixes,
            short_keyword,
        })
    }
}

/// Adds the comma-separated items of one `set` line to `tokens`. Returns `true` once the
/// closing `]` has been seen.
fn push_set_tokens<'a>(
    segment: &'a str,
    tokens: &mut Vec<&'a str>,
    line: usize,
) -> Result<bool, WrlCompileError> {
    let (items, closed) = match segment.split_once(']') {
        Some((before, after)) => {
            if !after.trim().is_empty() {
                return Err(compile_error(
                    line,
                    format!(
                        "unexpected '{}' after the closing ']' of a set",
                        after.trim()
                    ),
                ));
            }
            (before, true)
        }
        None => (segment, false),
    };
    tokens.extend(items.split(',').map(str::trim).filter(|t| !t.is_empty()));
    Ok(closed)
}

#[derive(Debug, Clone)]
enum SetItem<'a> {
    Domain(&'a str),
    Suffix(&'a str),
    Subdomain(&'a str),
    Keyword(&'a str),
    Glob(&'a str),
    Wildcard(&'a str),
    Cidr(Cow<'a, str>),
}

impl SetItem<'_> {
    fn kind(&self) -> &'static str {
        match self {
            Self::Domain(_) => "domain",
            Self::Suffix(_) => "suffix",
            Self::Subdomain(_) => "subdomain",
            Self::Keyword(_) => "keyword",
            Self::Glob(_) | Self::Wildcard(_) => "wildcard",
            Self::Cidr(_) => "CIDR",
        }
    }

    fn value(&self) -> &str {
        match self {
            Self::Domain(v)
            | Self::Suffix(v)
            | Self::Subdomain(v)
            | Self::Keyword(v)
            | Self::Glob(v)
            | Self::Wildcard(v) => v,
            Self::Cidr(v) => v,
        }
    }

    /// Adds a domain-shaped item to `b`; CIDRs are not domain patterns and return `false`.
    fn add_to(&self, b: &mut DomainMatcherBuilder) -> bool {
        match self {
            Self::Domain(d) => b.exact(d),
            Self::Suffix(s) => b.suffix(s),
            Self::Subdomain(s) => b.subdomain(s),
            Self::Keyword(k) => b.keyword(k),
            Self::Glob(g) => b.glob(g),
            Self::Wildcard(w) => b.wildcard(w),
            Self::Cidr(_) => false,
        }
    }
}

#[derive(Debug, Clone)]
enum Expr {
    Always,
    Domain(Box<str>),
    Suffix(Box<str>),
    Keyword(Box<str>),
    Glob(Box<str>),
    Sni(Box<str>),
    Proto(NetworkKind),
    Port(u16, u16),
    SrcPort(u16, u16),
    Ip(PrefixSet),
    SrcIp(PrefixSet),
    Geo(Box<str>),
    Asn(u32),
    Process(Box<str>),
    SetRef(usize),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
}

impl Expr {
    fn mentions_port(&self) -> bool {
        match self {
            Self::Port(..) => true,
            Self::Not(inner) => inner.mentions_port(),
            Self::And(a, b) | Self::Or(a, b) => a.mentions_port() || b.mentions_port(),
            _ => false,
        }
    }

    fn uses_src_ip(&self) -> bool {
        match self {
            Self::SrcIp(_) => true,
            Self::Not(inner) => inner.uses_src_ip(),
            Self::And(a, b) | Self::Or(a, b) => a.uses_src_ip() || b.uses_src_ip(),
            _ => false,
        }
    }

    fn requires_ip(&self, sets: &[CompiledSet]) -> bool {
        match self {
            Self::Ip(_) | Self::Geo(_) | Self::Asn(_) => true,
            Self::SetRef(id) => sets.get(*id).is_some_and(|s| s.has_ip_entries),
            Self::Not(inner) => inner.requires_ip(sets),
            Self::And(a, b) | Self::Or(a, b) => a.requires_ip(sets) || b.requires_ip(sets),
            _ => false,
        }
    }

    /// Names the domain must equal (`false`) or end in (`true`, as `suffix(...)` matches) for
    /// this expression to be anything but `False`. Kleene `&&` is `False` once either side is
    /// and `||` once both are, whatever the other side would need, so a `NeedsResolution`
    /// operand cannot escape either. `None` when there is no short list.
    fn domain_guard(&self) -> Option<Vec<(bool, &str)>> {
        match self {
            Self::Domain(d) => Some(vec![(false, &**d)]),
            Self::Suffix(s) => Some(vec![(true, &**s)]),
            Self::And(a, b) => match (a.domain_guard(), b.domain_guard()) {
                (Some(x), Some(y)) => Some(if y.len() < x.len() { y } else { x }),
                (x, y) => x.or(y),
            },
            Self::Or(a, b) => {
                let mut names = a.domain_guard()?;
                names.extend(b.domain_guard()?);
                (names.len() <= MAX_GUARD_NAMES).then_some(names)
            }
            _ => None,
        }
    }

    /// `true` for predicates that only need the host name, never an address.
    fn is_domain_only(&self, sets: &[CompiledSet]) -> bool {
        match self {
            Self::Domain(_) | Self::Suffix(_) | Self::Keyword(_) | Self::Glob(_) => true,
            Self::SetRef(id) => sets.get(*id).is_some_and(|s| !s.has_ip_entries),
            _ => false,
        }
    }

    /// Puts the cheaper operand of every `&&` and `||` first and returns a rough relative
    /// evaluation cost. Kleene AND and OR give the same result for either operand order and
    /// every predicate is pure, so this only lets evaluation short-circuit sooner (`udp:443`
    /// before `suffix(...)`, a port check before a glob), never changes an outcome.
    fn order_operands_by_cost(&mut self) -> u32 {
        match self {
            Self::Always | Self::Proto(_) | Self::Port(..) | Self::SrcPort(..) | Self::Asn(_) => 1,
            Self::Domain(_) | Self::Process(_) | Self::Geo(_) => 2,
            Self::Suffix(_) | Self::Sni(_) => 3,
            Self::Ip(_) | Self::SrcIp(_) => 4,
            Self::Keyword(_) => 6,
            Self::Glob(_) => 8,
            Self::SetRef(_) => 12,
            Self::Not(inner) => inner.order_operands_by_cost(),
            Self::And(a, b) | Self::Or(a, b) => {
                let (cost_a, cost_b) = (a.order_operands_by_cost(), b.order_operands_by_cost());
                if cost_b < cost_a {
                    std::mem::swap(a, b);
                }
                cost_a.saturating_add(cost_b)
            }
        }
    }

    fn short_keyword<'s>(&'s self, sets: &'s [CompiledSet]) -> Option<&'s str> {
        match self {
            Self::Keyword(k) if k.len() < SHORT_KEYWORD_LEN => Some(k),
            Self::SetRef(id) => sets.get(*id).and_then(|s| s.short_keyword.as_deref()),
            Self::Not(inner) => inner.short_keyword(sets),
            Self::And(a, b) | Self::Or(a, b) => {
                a.short_keyword(sets).or_else(|| b.short_keyword(sets))
            }
            _ => None,
        }
    }
}

/// Most names one rule's domain guard may list.
const MAX_GUARD_NAMES: usize = 16;
/// Fewer guarded rules than this are cheaper to evaluate in order than to look up.
const MIN_GUARDED_RULES: usize = 8;
/// Guarded rules one query collects before it falls back to scanning all of them.
const GUARD_HITS: usize = 32;

/// Guarded rules (ascending) for one name: those it must equal, and those it must end in.
#[derive(Debug, Clone, Default)]
struct GuardedRules {
    exact: Vec<usize>,
    suffix: Vec<usize>,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    line: usize,
    expr: Expr,
    action: WrlAction,
    modifiers: WrlModifiers,
    source_text: std::sync::Arc<str>,
}

#[derive(Debug, Clone)]
struct ExpectStmt {
    line: usize,
    host: String,
    port: u16,
    network: NetworkKind,
    resolved_ip: Option<IpAddr>,
    sni: Option<String>,
    geo: Option<String>,
    asn: Option<u32>,
    src_ip: Option<IpAddr>,
    src_port: Option<u16>,
    process: Option<String>,
    /// `None` asserts `NoMatch` (`-> fallthrough` / `-> none`).
    expected_action: Option<WrlAction>,
    expected_egress: Option<WrlEgressIntent>,
    expected_dns: Option<WrlDnsMode>,
    expected_sticky: bool,
}

/// Statements of one document before indexing and linting.
#[derive(Debug, Default)]
struct ParsedDocument {
    version_seen: bool,
    set_names: HashMap<String, usize>,
    set_used: Vec<bool>,
    set_lines: Vec<usize>,
    sets: Vec<CompiledSet>,
    rules: Vec<CompiledRule>,
    expectations: Vec<ExpectStmt>,
}

/// Live GeoIP/ASN capabilities. Only an address-dependent predicate with
/// an available table can require DNS. Explicit query metadata still wins.
#[derive(Clone, Copy)]
pub struct WrlTables<'a> {
    pub has_country: &'a dyn Fn(&str) -> bool,
    pub has_asn: bool,
}

impl std::fmt::Debug for WrlTables<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WrlTables")
            .field("has_asn", &self.has_asn)
            .finish_non_exhaustive()
    }
}

impl WrlTables<'_> {
    /// Standalone callers may supply metadata on the next pass.
    pub const ALL: Self = Self {
        has_country: &|_| true,
        has_asn: true,
    };
}

/// High-performance compiled `WRL v1` rule engine with hybrid O(1) / O(log N) indexing.
#[derive(Debug, Clone)]
pub struct WrlEngine {
    sets: Vec<CompiledSet>,
    rules: Vec<CompiledRule>,
    exact_index: FxHashMap<Box<str>, usize>,
    suffix_index: SuffixIndex,
    /// First-match IPv4/IPv6 interval index for single `ip(...)` rules (~8 ns vs ~116 µs scan).
    ip_index: FirstMatchIpMap,
    ip_indices: Box<[usize]>,
    first_resolving_ip_rule: Option<usize>,
    general_indices: Vec<usize>,
    /// Rules that are a single non-empty `keyword(...)`, matched in one automaton pass
    /// instead of a `contains` per rule; `keyword_indices` lists them in order.
    keyword_index: KeywordAutomaton,
    keyword_indices: Box<[usize]>,
    /// General rules that can only match a few domain names (see [`Expr::domain_guard`]),
    /// looked up by the query's name and its label suffixes so that a query evaluates only
    /// the ones it can match; `guarded_indices` lists them in order.
    guards: FxHashMap<Box<str>, GuardedRules>,
    guarded_indices: Box<[usize]>,
    diagnostics: Vec<WrlDiagnostic>,
    passed_expectations: usize,
}

impl WrlEngine {
    /// Parses, compiles, lints, and verifies all inline `expect` assertions in a `WRL v1` script.
    pub fn compile(source: &str) -> Result<Self, WrlCompileError> {
        let mut doc = parse_document(source)?;
        let expectations = std::mem::take(&mut doc.expectations);
        let mut engine = Self::link(doc);
        engine.verify(&expectations)?;
        Ok(engine)
    }

    /// Like [`compile`](Self::compile), and additionally reports `W007` for every proxy target
    /// that `is_known` does not recognize.
    pub fn compile_with_targets(
        source: &str,
        is_known: impl Fn(&str) -> bool,
    ) -> Result<Self, WrlCompileError> {
        let mut engine = Self::compile(source)?;
        let unknown = engine.unknown_targets(is_known);
        engine.diagnostics.extend(unknown);
        engine.diagnostics.sort_by_key(|d| (d.line, d.code));
        Ok(engine)
    }

    /// Compiles a bundle in which modules are introduced by `# module: <name>` lines. Lines
    /// before the first marker (such as `version 1`) are shared by every module, and line
    /// numbers in errors refer to the whole bundle. Without markers the bundle is one module.
    pub fn compile_modules(source: &str) -> Vec<WrlModule> {
        let lines: Vec<&str> = source.trim_start_matches('\u{feff}').lines().collect();
        let markers: Vec<(usize, String)> = lines
            .iter()
            .enumerate()
            .filter_map(|(i, l)| {
                l.trim()
                    .strip_prefix("# module:")
                    .map(|name| (i, name.trim().to_owned()))
            })
            .collect();
        if markers.is_empty() {
            return vec![WrlModule {
                name: "modules".to_owned(),
                engine: Self::compile(source),
            }];
        }
        let preamble_end = markers[0].0;
        markers
            .iter()
            .enumerate()
            .map(|(k, (start, name))| {
                let end = markers.get(k + 1).map_or(lines.len(), |m| m.0);
                let text = lines
                    .iter()
                    .enumerate()
                    .map(|(i, l)| {
                        if i < preamble_end || (*start..end).contains(&i) {
                            *l
                        } else {
                            ""
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                WrlModule {
                    name: if name.is_empty() {
                        format!("module {}", k + 1)
                    } else {
                        name.clone()
                    },
                    engine: Self::compile(&text),
                }
            })
            .collect()
    }

    /// `W007` (`unknown_target`) diagnostics for proxy targets `is_known` rejects. The generic
    /// `Proxy` placeholder is always accepted.
    pub fn unknown_targets(&self, is_known: impl Fn(&str) -> bool) -> Vec<WrlDiagnostic> {
        self.rules
            .iter()
            .filter_map(|r| match &r.action {
                WrlAction::Proxy(name)
                    if !is_known(name) && !WrlAction::is_generic_proxy_name(name) =>
                {
                    Some(WrlDiagnostic {
                        severity: DiagnosticSeverity::Error,
                        line: r.line,
                        code: "W007",
                        key: "unknown_target",
                        message: match WrlAction::builtin_lookalike(name) {
                            Some(meant) => format!(
                                "unknown target '{name}': no proxy group or node has this \
                                 name; did you mean the built-in '{meant}'?"
                            ),
                            None => format!(
                                "unknown target '{name}': no proxy group or node has this name \
                                 (built-in actions: direct, reject, reject(drop), reject(quic))"
                            ),
                        },
                    })
                }
                _ => None,
            })
            .collect()
    }

    /// `W013` (`missing_geo_table`) warnings for `geo(...)` and `asn(...)` predicates whose
    /// table is not loaded. Live routers can skip these lookups via `WrlTables`.
    pub fn missing_tables(
        &self,
        has_country: impl Fn(&str) -> bool,
        has_asn: bool,
    ) -> Vec<WrlDiagnostic> {
        fn first_missing(
            e: &Expr,
            has_country: &dyn Fn(&str) -> bool,
            has_asn: bool,
        ) -> Option<String> {
            match e {
                Expr::Geo(code) if !has_country(code) => Some(format!("geo({code})")),
                Expr::Asn(n) if !has_asn => Some(format!("asn({n})")),
                Expr::Not(inner) => first_missing(inner, has_country, has_asn),
                Expr::And(a, b) | Expr::Or(a, b) => first_missing(a, has_country, has_asn)
                    .or_else(|| first_missing(b, has_country, has_asn)),
                _ => None,
            }
        }
        self.rules
            .iter()
            .filter_map(|r| {
                let pred = first_missing(&r.expr, &has_country, has_asn)?;
                Some(WrlDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    line: r.line,
                    code: "W013",
                    key: "missing_geo_table",
                    message: format!(
                        "{pred} has no table loaded, so it never matches. Load a GeoIP/ASN table or remove the rule"
                    ),
                })
            })
            .collect()
    }

    /// Adds diagnostics found outside the compiler (such as [`missing_tables`](Self::missing_tables)
    /// against a live router) so [`report`](Self::report) carries them in line order.
    pub fn push_diagnostics(&mut self, extra: Vec<WrlDiagnostic>) {
        self.diagnostics.extend(extra);
        self.diagnostics.sort_by_key(|d| (d.line, d.code));
    }

    /// Builds the fast-path indices and runs the static linter.
    #[allow(clippy::too_many_lines)]
    fn link(doc: ParsedDocument) -> Self {
        let ParsedDocument {
            version_seen,
            set_names,
            set_used,
            set_lines,
            sets,
            rules,
            ..
        } = doc;
        let mut diagnostics: Vec<WrlDiagnostic> = Vec::new();
        let mut warn = |line: usize, code: &'static str, key: &'static str, message: String| {
            diagnostics.push(WrlDiagnostic {
                severity: DiagnosticSeverity::Warning,
                line,
                code,
                key,
                message,
            });
        };
        if !version_seen {
            warn(
                1,
                "W001",
                "missing_version",
                "missing explicit 'version 1' header".to_owned(),
            );
        }

        let mut exact_index: FxHashMap<Box<str>, usize> = FxHashMap::default();
        let mut suffix_entries: Vec<(&str, u32)> = Vec::new();
        let mut ip_v4_entries: Vec<(u32, u32, u32)> = Vec::new();
        let mut ip_v6_entries: Vec<(u128, u128, u32)> = Vec::new();
        let mut ip_indices_vec: Vec<usize> = Vec::new();
        let mut first_resolving_ip_rule: Option<usize> = None;
        let mut seen_suffixes: HashMap<&str, usize> = HashMap::new();
        let mut seen_keywords = KeywordIndex::default();
        // Earlier `ip(...)` blocks by (family, network, prefix length): CIDR blocks either nest
        // or are disjoint, so a block's coverers are its own shorter prefixes, found in at most
        // 33 (IPv4) or 129 (IPv6) lookups instead of a scan over every earlier rule.
        let mut seen_blocks: HashMap<(bool, u128, u8), usize> = HashMap::new();
        let mut seen_ranges: Vec<(&PrefixSet, usize)> = Vec::new();
        let mut seen_geos: HashMap<&str, usize> = HashMap::new();
        let mut seen_asns: HashMap<u32, usize> = HashMap::new();
        let mut seen_protos: HashMap<NetworkKind, usize> = HashMap::new();
        let mut seen_ports: HashMap<(u16, u16), usize> = HashMap::new();
        let mut seen_snis: HashMap<&str, usize> = HashMap::new();
        let mut seen_processes: HashMap<&str, usize> = HashMap::new();
        let mut seen_sets: Vec<(usize, usize)> = Vec::new();
        let mut general_indices: Vec<usize> = Vec::new();
        let mut keyword_entries: Vec<(Box<str>, usize)> = Vec::new();
        let mut saw_default = false;
        let mut first_dns_rule: Option<usize> = None;
        let mut domain_rules_after_dns: Vec<usize> = Vec::new();
        // `@sniff` / `@keepalive`: (first line, rule count).
        let mut inert: [(usize, usize); 2] = [(0, 0); 2];

        for (i, rule) in rules.iter().enumerate() {
            for (slot, on) in inert
                .iter_mut()
                .zip([rule.modifiers.sniff, rule.modifiers.keepalive])
            {
                if on {
                    if slot.1 == 0 {
                        slot.0 = rule.line;
                    }
                    slot.1 += 1;
                }
            }
            if let WrlAction::Proxy(name) = &rule.action
                && let Some(meant) = WrlAction::builtin_lookalike(name)
            {
                warn(
                    rule.line,
                    "W012",
                    "target_looks_builtin",
                    format!(
                        "target '{name}' is not a built-in action, so it names a proxy group; \
                         did you mean '{meant}'?"
                    ),
                );
            }
            if saw_default {
                warn(
                    rule.line,
                    "W002",
                    "dead_rule_after_default",
                    "unreachable dead rule placed after 'rule default'".to_owned(),
                );
            }
            if matches!(rule.expr, Expr::Always) {
                saw_default = true;
            }
            let resolves = rule.expr.requires_ip(&sets) && !rule.modifiers.no_resolve;
            if resolves && rule.modifiers.dns == WrlDnsMode::Fake {
                warn(
                    rule.line,
                    "W005",
                    "fake_dns_ip_lookup",
                    "IP/Geo/ASN rule combined with @dns(fake) without @no-resolve triggers real DNS lookup".to_owned(),
                );
            }
            if !saw_default {
                if resolves && first_dns_rule.is_none() {
                    first_dns_rule = Some(i);
                } else if first_dns_rule.is_some() && rule.expr.is_domain_only(&sets) {
                    domain_rules_after_dns.push(i);
                }
            }
            if let Some(k) = rule.expr.short_keyword(&sets) {
                warn(
                    rule.line,
                    "W008",
                    "short_keyword",
                    format!(
                        "keyword({k}) is shorter than {SHORT_KEYWORD_LEN} characters and also matches unrelated hosts; prefer suffix(...) or domain(...)"
                    ),
                );
            }
            if let Some(ref egress) = rule.modifiers.egress {
                if matches!(
                    rule.action,
                    WrlAction::Reject | WrlAction::RejectDrop | WrlAction::RejectQuic
                ) {
                    warn(
                        rule.line,
                        "W010",
                        "egress_on_reject",
                        format!(
                            "egress intent {} has no effect on reject action '{}'",
                            egress.display_wrl(),
                            rule.action.display_wrl()
                        ),
                    );
                } else if *egress == WrlEgressIntent::WanBalance && rule.modifiers.sticky {
                    warn(
                        rule.line,
                        "W011",
                        "balance_sticky_conflict",
                        "@wan(balance) conflicts with @sticky: per-flow multi-WAN balancing rotates public exit IP; use @wan(primary) or @bond(dwb)".to_owned(),
                    );
                }
            }

            let line_of = |idx: usize| rules[idx].line;
            let keyword_shadow = |text: &str| {
                seen_keywords
                    .first_within(text)
                    .map(|(k, idx)| (format!("keyword({k})"), line_of(idx)))
            };
            let set_domain_shadow = |host: &str| {
                seen_sets.iter().find_map(|&(sid, idx)| {
                    sets.get(sid)
                        .is_some_and(|s| s.domains.matches(host))
                        .then(|| ("set(...)".to_owned(), line_of(idx)))
                })
            };
            match &rule.expr {
                Expr::Domain(d) => {
                    if let Some(&prev) = exact_index.get(d) {
                        warn(
                            rule.line,
                            "W003",
                            "shadowed_rule",
                            format!(
                                "shadowed domain({d}): already matched by rule on line {}",
                                line_of(prev)
                            ),
                        );
                    } else {
                        let by = find_shadowing_suffix(d, &seen_suffixes)
                            .map(|(s, idx)| (format!("suffix({s})"), line_of(idx)))
                            .or_else(|| keyword_shadow(d))
                            .or_else(|| set_domain_shadow(d));
                        if let Some((what, prev_line)) = by {
                            warn(
                                rule.line,
                                "W003",
                                "shadowed_rule",
                                format!(
                                    "shadowed domain({d}): earlier {what} on line {prev_line} already matches it"
                                ),
                            );
                        }
                        exact_index.insert(d.clone(), i);
                    }
                }
                Expr::Suffix(s) => {
                    if let Some((by, idx)) = find_shadowing_suffix(s, &seen_suffixes) {
                        warn(
                            rule.line,
                            "W003",
                            "shadowed_rule",
                            format!(
                                "shadowed suffix({s}): earlier suffix({by}) on line {} already covers it",
                                line_of(idx)
                            ),
                        );
                    } else {
                        if let Some((what, prev_line)) = keyword_shadow(s) {
                            warn(
                                rule.line,
                                "W003",
                                "shadowed_rule",
                                format!(
                                    "shadowed suffix({s}): earlier {what} on line {prev_line} already matches every host it covers"
                                ),
                            );
                        }
                        seen_suffixes.insert(s, i);
                        suffix_entries.push((s, i as u32));
                    }
                }
                Expr::Keyword(k) => {
                    if let Some((what, prev_line)) = keyword_shadow(k) {
                        warn(
                            rule.line,
                            "W003",
                            "shadowed_rule",
                            format!(
                                "shadowed keyword({k}): earlier {what} on line {prev_line} already matches every host it covers"
                            ),
                        );
                    }
                    seen_keywords.insert(k, i);
                    if k.is_empty() {
                        general_indices.push(i);
                    } else {
                        keyword_entries.push((k.clone(), i));
                    }
                }
                Expr::Ip(set) => {
                    let block = set.single_block();
                    let by_block = block.and_then(|(v6, net, len)| {
                        let bits = if v6 { 128u32 } else { 32 };
                        (0..=len).find_map(|l| {
                            let host = bits - u32::from(l);
                            let masked = if host >= 128 { 0 } else { net >> host << host };
                            seen_blocks.get(&(v6, masked, l)).copied()
                        })
                    });
                    let covering = by_block.or_else(|| {
                        seen_ranges
                            .iter()
                            .find(|(prev, _)| prev.covers(set))
                            .map(|&(_, idx)| idx)
                    });
                    if let Some(idx) = covering {
                        warn(
                            rule.line,
                            "W003",
                            "shadowed_rule",
                            format!(
                                "shadowed ip(...): the earlier ip rule on line {} already contains every address it lists",
                                line_of(idx)
                            ),
                        );
                    }
                    match block {
                        Some(key) => {
                            seen_blocks.entry(key).or_insert(i);
                        }
                        None => seen_ranges.push((set, i)),
                    }
                    if !rule.modifiers.no_resolve && first_resolving_ip_rule.is_none() {
                        first_resolving_ip_rule = Some(i);
                    }
                    let idx_u32 = i as u32;
                    for &(s, e) in set.v4_intervals() {
                        ip_v4_entries.push((s, e, idx_u32));
                    }
                    for &(s, e) in set.v6_intervals() {
                        ip_v6_entries.push((s, e, idx_u32));
                    }
                    ip_indices_vec.push(i);
                }
                Expr::Geo(code) => {
                    if let Some(&prev) = seen_geos.get(code.as_ref()) {
                        warn(
                            rule.line,
                            "W003",
                            "shadowed_rule",
                            format!(
                                "shadowed geo({code}): already matched by rule on line {}",
                                line_of(prev)
                            ),
                        );
                    } else {
                        seen_geos.insert(code.as_ref(), i);
                    }
                    general_indices.push(i);
                }
                Expr::Asn(asn) => {
                    if let Some(&prev) = seen_asns.get(asn) {
                        warn(
                            rule.line,
                            "W003",
                            "shadowed_rule",
                            format!(
                                "shadowed asn({asn}): already matched by rule on line {}",
                                line_of(prev)
                            ),
                        );
                    } else {
                        seen_asns.insert(*asn, i);
                    }
                    general_indices.push(i);
                }
                Expr::Proto(proto) => {
                    if let Some(&prev) = seen_protos.get(proto) {
                        warn(
                            rule.line,
                            "W003",
                            "shadowed_rule",
                            format!(
                                "shadowed proto({}): already matched by rule on line {}",
                                proto.as_str(),
                                line_of(prev)
                            ),
                        );
                    } else {
                        seen_protos.insert(*proto, i);
                    }
                    general_indices.push(i);
                }
                Expr::Port(lo, hi) => {
                    if let Some(&prev) = seen_ports.get(&(*lo, *hi)) {
                        warn(
                            rule.line,
                            "W003",
                            "shadowed_rule",
                            format!(
                                "shadowed port({lo}-{hi}): already matched by rule on line {}",
                                line_of(prev)
                            ),
                        );
                    } else {
                        seen_ports.insert((*lo, *hi), i);
                    }
                    general_indices.push(i);
                }
                Expr::Sni(s) => {
                    if let Some((by, idx)) = find_shadowing_suffix(s, &seen_snis) {
                        warn(
                            rule.line,
                            "W003",
                            "shadowed_rule",
                            format!(
                                "shadowed sni({s}): earlier sni({by}) on line {} already covers it",
                                line_of(idx)
                            ),
                        );
                    } else {
                        seen_snis.insert(s.as_ref(), i);
                    }
                    general_indices.push(i);
                }
                Expr::Process(p) => {
                    if let Some(&prev) = seen_processes.get(p.as_ref()) {
                        warn(
                            rule.line,
                            "W003",
                            "shadowed_rule",
                            format!(
                                "shadowed process({p}): already matched by rule on line {}",
                                line_of(prev)
                            ),
                        );
                    } else {
                        seen_processes.insert(p.as_ref(), i);
                    }
                    general_indices.push(i);
                }
                Expr::SetRef(sid) => {
                    if let Some(&(_, prev)) = seen_sets.iter().find(|&&(s, _)| s == *sid) {
                        warn(
                            rule.line,
                            "W003",
                            "shadowed_rule",
                            format!(
                                "shadowed set(...): already matched by rule on line {}",
                                line_of(prev)
                            ),
                        );
                    } else {
                        seen_sets.push((*sid, i));
                    }
                    // IP-only sets (`set lan = [ 10.0.0.0/8, ... ]`) fold directly into
                    // `FirstMatchIpMap`, giving O(log N) lookup and zero overhead on domain queries.
                    if let Some(set) = sets.get(*sid)
                        && set.has_ip_entries
                        && set.domains.is_empty()
                    {
                        if !rule.modifiers.no_resolve && first_resolving_ip_rule.is_none() {
                            first_resolving_ip_rule = Some(i);
                        }
                        let idx_u32 = i as u32;
                        for &(s, e) in set.prefixes.v4_intervals() {
                            ip_v4_entries.push((s, e, idx_u32));
                        }
                        for &(s, e) in set.prefixes.v6_intervals() {
                            ip_v6_entries.push((s, e, idx_u32));
                        }
                        ip_indices_vec.push(i);
                    } else {
                        general_indices.push(i);
                    }
                }
                Expr::And(lhs, rhs) => {
                    // An `And` refinement (including `reject(quic)` which wraps its predicate in
                    // `&& udp:443`) is shadowed whenever either conjunct is already unconditionally
                    // matched by an earlier single-predicate rule.
                    let branch_shadow = |e: &Expr| -> Option<(String, usize)> {
                        match e {
                            Expr::Domain(d) => exact_index
                                .get(d)
                                .map(|&idx| (format!("domain({d})"), line_of(idx)))
                                .or_else(|| {
                                    find_shadowing_suffix(d, &seen_suffixes)
                                        .map(|(s, idx)| (format!("suffix({s})"), line_of(idx)))
                                })
                                .or_else(|| keyword_shadow(d))
                                .or_else(|| set_domain_shadow(d)),
                            Expr::Suffix(s) => find_shadowing_suffix(s, &seen_suffixes)
                                .map(|(by, idx)| (format!("suffix({by})"), line_of(idx)))
                                .or_else(|| keyword_shadow(s)),
                            Expr::Keyword(k) => keyword_shadow(k),
                            Expr::Proto(p) => seen_protos
                                .get(p)
                                .map(|&idx| (format!("proto({})", p.as_str()), line_of(idx))),
                            Expr::Geo(g) => seen_geos
                                .get(g.as_ref())
                                .map(|&idx| (format!("geo({g})"), line_of(idx))),
                            Expr::Asn(a) => seen_asns
                                .get(a)
                                .map(|&idx| (format!("asn({a})"), line_of(idx))),
                            _ => None,
                        }
                    };
                    if let Some((what, prev_line)) =
                        branch_shadow(lhs).or_else(|| branch_shadow(rhs))
                    {
                        warn(
                            rule.line,
                            "W003",
                            "shadowed_rule",
                            format!(
                                "shadowed compound rule: earlier {what} on line {prev_line} already matches every request this rule could hit"
                            ),
                        );
                    }
                    general_indices.push(i);
                }
                _ => general_indices.push(i),
            }
        }

        if let (Some(dns_idx), Some(&first_domain)) =
            (first_dns_rule, domain_rules_after_dns.first())
        {
            warn(
                rules[dns_idx].line,
                "W009",
                "dns_cost_before_domain",
                format!(
                    "this rule needs the destination IP, so every domain request reaching it waits for a DNS lookup, including {} later domain-only rule(s) starting on line {}; move those above it or add @no-resolve",
                    domain_rules_after_dns.len(),
                    rules[first_domain].line
                ),
            );
        }
        for ((line, count), modifier) in inert.into_iter().zip(["@sniff", "@keepalive"]) {
            if count > 0 {
                warn(
                    line,
                    "W014",
                    "modifier_not_effective",
                    format!(
                        "{modifier} is accepted but not acted on yet ({count} rule(s), first \
                         here); routing behaves as if it were absent"
                    ),
                );
            }
        }
        if !saw_default {
            warn(
                rules.last().map_or(1, |r| r.line),
                "W004",
                "missing_default_rule",
                "no 'rule default -> ...': traffic no rule matches falls through to the next \
                 layer (modules, rule sets, then the profile's own rules). That is usually \
                 right when this file sits above a profile; add a default only if this file \
                 must decide everything, since it makes every lower layer unreachable"
                    .to_owned(),
            );
        }
        for (name, &id) in &set_names {
            if !set_used[id] {
                warn(
                    set_lines[id],
                    "W006",
                    "unused_set",
                    format!("unused rule set '{name}'"),
                );
            }
        }
        diagnostics.sort_by_key(|d| (d.line, d.code));

        let suffix_index = SuffixIndex::build(suffix_entries);
        let ip_index = FirstMatchIpMap::build(ip_v4_entries, ip_v6_entries);
        let ip_indices = ip_indices_vec.into_boxed_slice();
        let keyword_index = KeywordAutomaton::build(&keyword_entries);
        let keyword_indices: Box<[usize]> = if keyword_index.is_built() {
            keyword_entries.iter().map(|&(_, i)| i).collect()
        } else {
            // No automaton: evaluate the keyword rules in order like any other rule.
            general_indices.extend(keyword_entries.iter().map(|&(_, i)| i));
            general_indices.sort_unstable();
            Box::default()
        };
        let (guards, guarded_indices) = index_guarded_rules(&rules, &mut general_indices);
        // Only after linting, which reports operands in source order.
        let mut rules = rules;
        for rule in &mut rules {
            rule.expr.order_operands_by_cost();
        }
        Self {
            sets,
            rules,
            exact_index,
            suffix_index,
            ip_index,
            ip_indices,
            first_resolving_ip_rule,
            general_indices,
            keyword_index,
            keyword_indices,
            guards,
            guarded_indices,
            diagnostics,
            passed_expectations: 0,
        }
    }

    /// Runs the inline `expect` assertions. They never query DNS: an assertion that needs an
    /// address supplies it with `@ip(...)`, otherwise IP predicates evaluate to false.
    fn verify(&mut self, expectations: &[ExpectStmt]) -> Result<(), WrlCompileError> {
        for exp in expectations {
            let mut query = WrlQuery::simple(&exp.host, exp.port, exp.network);
            query.resolved_ip = exp.resolved_ip;
            query.sni = exp.sni.as_deref();
            query.geo = exp.geo.as_deref();
            query.asn = exp.asn;
            query.src_ip = exp.src_ip;
            query.src_port = exp.src_port;
            query.process = exp.process.as_deref();
            query.resolution_failed = exp.resolved_ip.is_none();
            let outcome = self.decide(&query);
            let passed = match (&exp.expected_action, &outcome) {
                (None, WrlDecisionOutcome::NoMatch) => true,
                (Some(expected), WrlDecisionOutcome::Matched(m)) => {
                    m.action == *expected
                        && (exp.expected_egress.is_none()
                            || m.modifiers.egress == exp.expected_egress)
                        && (exp.expected_dns.is_none() || Some(m.modifiers.dns) == exp.expected_dns)
                        && (!exp.expected_sticky || m.modifiers.sticky)
                }
                _ => false,
            };
            if passed {
                self.passed_expectations += 1;
                continue;
            }
            let got = match outcome {
                WrlDecisionOutcome::Matched(m) => {
                    let mut desc = m.action.display_wrl();
                    if let Some(intent) = &m.modifiers.egress {
                        desc.push(' ');
                        desc.push_str(&intent.display_wrl());
                    }
                    if let Some(dns) = m.modifiers.dns.display_wrl() {
                        desc.push(' ');
                        desc.push_str(dns);
                    }
                    if m.modifiers.sticky {
                        desc.push_str(" @sticky");
                    }
                    format!("{desc} from line {}: {}", m.line, m.rule_text)
                }
                WrlDecisionOutcome::NoMatch => "no matching rule".to_owned(),
                WrlDecisionOutcome::ResolutionRequired { line, .. } => {
                    format!("a DNS lookup for the rule on line {line}")
                }
            };
            let hint = if exp.resolved_ip.is_none()
                && self.rules.iter().any(|r| r.expr.requires_ip(&self.sets))
            {
                "; expects never query DNS, add @ip(<address>) to exercise IP rules"
            } else {
                ""
            };
            let mut expected_label = exp
                .expected_action
                .as_ref()
                .map_or_else(|| "fallthrough".to_owned(), WrlAction::display_wrl);
            if let Some(intent) = &exp.expected_egress {
                expected_label.push(' ');
                expected_label.push_str(&intent.display_wrl());
            }
            if let Some(dns) = exp.expected_dns.and_then(WrlDnsMode::display_wrl) {
                expected_label.push(' ');
                expected_label.push_str(dns);
            }
            if exp.expected_sticky {
                expected_label.push_str(" @sticky");
            }
            return Err(compile_error(
                exp.line,
                format!(
                    "expectation failed for {}:{}/{}: expected {expected_label}, got {got}{hint}",
                    exp.host,
                    exp.port,
                    exp.network.as_str(),
                ),
            ));
        }
        Ok(())
    }

    pub fn report(&self) -> WrlCompileReport {
        WrlCompileReport {
            diagnostic_schema_version: WRL_DIAGNOSTIC_SCHEMA_VERSION,
            rule_count: self.rules.len(),
            set_count: self.sets.len(),
            indexed_exact_rules: self.exact_index.len(),
            indexed_suffix_rules: self
                .rules
                .iter()
                .filter(|r| matches!(r.expr, Expr::Suffix(_)))
                .count(),
            general_rules: self.general_indices.len()
                + self.ip_indices.len()
                + self.keyword_indices.len()
                + self.guarded_indices.len(),
            passed_expectations: self.passed_expectations,
            diagnostics: self.diagnostics.clone(),
        }
    }

    pub fn diagnostics(&self) -> &[WrlDiagnostic] {
        &self.diagnostics
    }

    /// Whether any rule tests the flow's source address, so a decision made for one client
    /// must not be reused for another.
    #[must_use]
    pub fn uses_src_ip(&self) -> bool {
        self.rules.iter().any(|r| r.expr.uses_src_ip())
    }

    /// Returns the `@dns(...)` mode of the rule a TCP/443 request for `domain` would match
    /// without a DNS lookup, when that rule sets one explicitly.
    pub fn dns_override_for_domain(&self, domain: &str) -> Option<WrlDnsMode> {
        match self.decide(&WrlQuery::simple(domain, 443, NetworkKind::Tcp)) {
            WrlDecisionOutcome::Matched(m) if m.modifiers.dns != WrlDnsMode::Default => {
                Some(m.modifiers.dns)
            }
            _ => None,
        }
    }

    /// Returns `true` when `domain` matches a `reject(quic)` rule for UDP/443.
    pub fn rejects_quic(&self, domain: &str) -> bool {
        let q = WrlQuery::simple(domain, 443, NetworkKind::Udp);
        matches!(
            self.decide(&q),
            WrlDecisionOutcome::Matched(m) if m.action == WrlAction::RejectQuic
        )
    }

    /// `true` when rule `rule_index` is an unconditional `rule default -> ...` catch-all.
    #[must_use]
    pub fn is_rule_catch_all(&self, rule_index: usize) -> bool {
        self.rules
            .get(rule_index)
            .is_some_and(|r| matches!(r.expr, Expr::Always))
    }

    /// Evaluates the query with hybrid O(1)/O(log N) indexing and strict declaration order.
    pub fn decide(&self, query: &WrlQuery<'_>) -> WrlDecisionOutcome {
        self.decide_with_tables(query, WrlTables::ALL)
    }

    /// Evaluate with the tables available to this router snapshot.
    pub fn decide_with_tables(
        &self,
        query: &WrlQuery<'_>,
        tables: WrlTables<'_>,
    ) -> WrlDecisionOutcome {
        let (outcome, _, _) = self.eval_internal(query, false, tables, false);
        outcome
    }

    /// Evaluates the query and returns a human- & UI-readable diagnostic explanation.
    pub fn explain(&self, query: &WrlQuery<'_>) -> WrlExplanation {
        self.explain_with_tables(query, WrlTables::ALL)
    }

    /// Use exactly the same table availability as the data plane.
    pub fn explain_with_tables(
        &self,
        query: &WrlQuery<'_>,
        tables: WrlTables<'_>,
    ) -> WrlExplanation {
        let (outcome, evaluated_rules, fast_path) = self.eval_internal(query, true, tables, false);
        WrlExplanation {
            host: query.host.to_owned(),
            port: query.port,
            network: query.network.as_str().to_owned(),
            sni: query.sni.map(str::to_owned),
            resolved_ip: query.resolved_ip.map(|ip| ip.to_string()),
            outcome,
            evaluated_rules,
            fast_path,
        }
    }

    /// Evaluate with connection-specific facts unknown. The normal three-valued
    /// AND, OR and NOT operators can still prove an unconditional domain match.
    pub fn decide_domain_wide(&self, host: &str) -> WrlDomainDecision {
        // Match the overlay DNS contract: address predicates have no answer
        // yet. Ports, protocol and other connection facts remain unknown.
        let mut query = WrlQuery::simple(host, 0, NetworkKind::Tcp);
        query.resolution_failed = true;
        match self.eval_internal(&query, false, WrlTables::ALL, true).0 {
            WrlDecisionOutcome::Matched(m) => WrlDomainDecision::Matched(m.action),
            WrlDecisionOutcome::ResolutionRequired { .. } => WrlDomainDecision::Indeterminate,
            WrlDecisionOutcome::NoMatch => WrlDomainDecision::NoMatch,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn eval_internal(
        &self,
        query: &WrlQuery<'_>,
        with_stats: bool,
        tables: WrlTables<'_>,
        domain_only: bool,
    ) -> (WrlDecisionOutcome, usize, &'static str) {
        let key = HostKeyRef::parse(query.host);
        let domain = key.domain_str();
        let ip = key.ip.or(query.resolved_ip);
        let sni_trimmed = query.sni.map(|s| s.trim_end_matches('.'));
        let sni_lower: Option<Cow<'_, str>> = sni_trimmed.map(|s| {
            if s.bytes().any(|b| b.is_ascii_uppercase()) {
                Cow::Owned(s.to_ascii_lowercase())
            } else {
                Cow::Borrowed(s)
            }
        });
        let effective_domain = if domain.is_empty() {
            sni_lower.as_deref().unwrap_or("")
        } else {
            domain
        };

        let (mut best, mut fast_path) = if effective_domain.is_empty() {
            (usize::MAX, "general_ast")
        } else {
            let exact_best = if self.exact_index.is_empty() {
                usize::MAX
            } else {
                self.exact_index
                    .get(effective_domain)
                    .copied()
                    .unwrap_or(usize::MAX)
            };
            let suffix_best = self
                .suffix_index
                .lookup_str(effective_domain)
                .map_or(usize::MAX, |i| i as usize);
            let mut b = exact_best.min(suffix_best);
            let mut fp = if b < usize::MAX {
                if exact_best <= suffix_best {
                    "exact_hash"
                } else {
                    "suffix_trie"
                }
            } else {
                "general_ast"
            };
            // Keyword rules are general rules found through the automaton.
            let keyword_best = self.keyword_index.lowest_match(effective_domain);
            if keyword_best < b {
                b = keyword_best;
                fp = "general_ast";
            }
            (b, fp)
        };
        // Single `ip(...)` and IP-only `set(...)` rules are resolved in O(log N) via `FirstMatchIpMap`.
        let mut pending_dns_idx = usize::MAX;
        if let Some(addr) = ip {
            if !self.ip_index.is_empty()
                && let Some(ip_best) = self.ip_index.lookup(addr)
                && ip_best < best
            {
                best = ip_best;
                fast_path = "ip_interval";
            }
        } else if !query.resolution_failed
            && let Some(req_idx) = self.first_resolving_ip_rule
        {
            pending_dns_idx = req_idx;
        }

        let ctx = EvalCtx {
            domain_only,
            domain: effective_domain,
            sni: sni_lower.as_deref(),
            query,
            ip,
            tables,
        };
        // General rules (IP, keyword and guarded ones included) up to `stop`, as an in-order scan
        // counts them. Skip binary searches on the hot `decide()` path.
        let evaluated_through = |stop: usize| {
            if !with_stats {
                return 0;
            }
            self.general_indices.partition_point(|&i| i <= stop)
                + self.ip_indices.partition_point(|&i| i <= stop)
                + self.keyword_indices.partition_point(|&i| i <= stop)
                + self.guarded_indices.partition_point(|&i| i <= stop)
        };
        let stop_before = best.min(pending_dns_idx);
        let mut hits = [0usize; GUARD_HITS];
        let guarded = match self.guarded_candidates(effective_domain, stop_before, &mut hits) {
            Some(n) => &hits[..n],
            None => &self.guarded_indices[..],
        };
        for idx in merge_ascending(&self.general_indices, guarded) {
            if idx >= stop_before {
                break;
            }
            let rule = &self.rules[idx];
            let skip_dns = rule.modifiers.no_resolve || query.resolution_failed;
            match self.eval_expr(&rule.expr, &ctx, skip_dns) {
                EvalResult::True => {
                    best = idx;
                    fast_path = "general_ast";
                    break;
                }
                EvalResult::False => {}
                EvalResult::NeedsResolution => {
                    pending_dns_idx = idx;
                    break;
                }
            }
        }

        if pending_dns_idx < best {
            let rule = &self.rules[pending_dns_idx];
            return (
                WrlDecisionOutcome::ResolutionRequired {
                    rule_index: pending_dns_idx,
                    line: rule.line,
                },
                evaluated_through(pending_dns_idx),
                "needs_dns_resolution",
            );
        }

        if best < self.rules.len() {
            let r = &self.rules[best];
            (
                WrlDecisionOutcome::Matched(WrlMatch {
                    rule_index: best,
                    line: r.line,
                    action: r.action.clone(),
                    modifiers: r.modifiers.clone(),
                    rule_text: std::sync::Arc::clone(&r.source_text),
                }),
                evaluated_through(best),
                fast_path,
            )
        } else {
            (
                WrlDecisionOutcome::NoMatch,
                evaluated_through(usize::MAX),
                "none",
            )
        }
    }

    /// The guarded rules below `best` that `domain` can match, ascending, in `hits[..n]`;
    /// `None` when they do not fit and every guarded rule has to be scanned instead.
    fn guarded_candidates(
        &self,
        domain: &str,
        best: usize,
        hits: &mut [usize; GUARD_HITS],
    ) -> Option<usize> {
        if self.guards.is_empty() {
            return Some(0);
        }
        let mut n = 0;
        let mut add = |list: &[usize], n: &mut usize| {
            for &i in list.iter().take_while(|&&i| i < best) {
                *hits.get_mut(*n)? = i;
                *n += 1;
            }
            Some(())
        };
        // `domain_matches_suffix(domain, s)` holds exactly for `s` = `domain` itself or the
        // part after any of its dots.
        let mut rest = domain;
        if let Some(lists) = self.guards.get(rest) {
            add(&lists.exact, &mut n)?;
            add(&lists.suffix, &mut n)?;
        }
        while let Some(dot) = rest.find('.') {
            rest = &rest[dot + 1..];
            if let Some(lists) = self.guards.get(rest) {
                add(&lists.suffix, &mut n)?;
            }
        }
        // A rule listed under two of the names shows up twice and is evaluated twice; the
        // result is the same, and the count reported comes from the rule lists, not this one.
        hits[..n].sort_unstable();
        Some(n)
    }

    /// Three-valued (Kleene) evaluation: `NeedsResolution` only escapes when the answer truly
    /// depends on the address, so `ip(lan) || suffix(local)` matches `nas.local` without DNS.
    fn eval_expr(&self, expr: &Expr, ctx: &EvalCtx<'_, '_>, skip_dns: bool) -> EvalResult {
        let unknown_ip = || {
            if skip_dns {
                EvalResult::False
            } else {
                EvalResult::NeedsResolution
            }
        };
        let q = ctx.query;
        match expr {
            Expr::Proto(_)
            | Expr::Port(..)
            | Expr::SrcPort(..)
            | Expr::SrcIp(_)
            | Expr::Process(_)
            | Expr::Sni(_)
                if ctx.domain_only =>
            {
                EvalResult::NeedsResolution
            }
            Expr::Always => EvalResult::True,
            Expr::Domain(d) => EvalResult::from_bool(ctx.domain == d.as_ref()),
            Expr::Suffix(s) => EvalResult::from_bool(domain_matches_suffix(ctx.domain, s)),
            Expr::Keyword(k) => {
                EvalResult::from_bool(!ctx.domain.is_empty() && ctx.domain.contains(k.as_ref()))
            }
            Expr::Glob(g) => {
                EvalResult::from_bool(!ctx.domain.is_empty() && glob_matches(g, ctx.domain))
            }
            Expr::Sni(s) => {
                EvalResult::from_bool(ctx.sni.is_some_and(|sn| domain_matches_suffix(sn, s)))
            }
            Expr::Proto(p) => EvalResult::from_bool(q.network == *p),
            Expr::Port(lo, hi) => EvalResult::from_bool((*lo..=*hi).contains(&q.port)),
            Expr::SrcPort(lo, hi) => {
                EvalResult::from_bool(q.src_port.is_some_and(|p| (*lo..=*hi).contains(&p)))
            }
            Expr::Ip(set) => match ctx.ip {
                Some(addr) => EvalResult::from_bool(set.contains(addr)),
                None => unknown_ip(),
            },
            Expr::SrcIp(set) => {
                EvalResult::from_bool(q.src_ip.is_some_and(|addr| set.contains(addr)))
            }
            Expr::Geo(code) => match q.geo {
                Some(c) => EvalResult::from_bool(c.eq_ignore_ascii_case(code)),
                None if ctx.ip.is_none() && !skip_dns && (ctx.tables.has_country)(code) => {
                    EvalResult::NeedsResolution
                }
                None => EvalResult::False,
            },
            Expr::Asn(expected) => match q.asn {
                Some(a) => EvalResult::from_bool(a == *expected),
                None if ctx.ip.is_none() && !skip_dns && ctx.tables.has_asn => {
                    EvalResult::NeedsResolution
                }
                None => EvalResult::False,
            },
            Expr::Process(name) => {
                EvalResult::from_bool(q.process.is_some_and(|p| p.eq_ignore_ascii_case(name)))
            }
            Expr::SetRef(id) => {
                let set = &self.sets[*id];
                if set.domains.matches(ctx.domain) {
                    EvalResult::True
                } else if !set.has_ip_entries {
                    EvalResult::False
                } else {
                    match ctx.ip {
                        Some(addr) => EvalResult::from_bool(set.prefixes.contains(addr)),
                        None => unknown_ip(),
                    }
                }
            }
            Expr::Not(inner) => match self.eval_expr(inner, ctx, skip_dns) {
                EvalResult::True => EvalResult::False,
                EvalResult::False => EvalResult::True,
                EvalResult::NeedsResolution => EvalResult::NeedsResolution,
            },
            Expr::And(lhs, rhs) => match self.eval_expr(lhs, ctx, skip_dns) {
                EvalResult::False => EvalResult::False,
                EvalResult::True => self.eval_expr(rhs, ctx, skip_dns),
                EvalResult::NeedsResolution => match self.eval_expr(rhs, ctx, skip_dns) {
                    EvalResult::False => EvalResult::False,
                    _ => EvalResult::NeedsResolution,
                },
            },
            Expr::Or(lhs, rhs) => match self.eval_expr(lhs, ctx, skip_dns) {
                EvalResult::True => EvalResult::True,
                EvalResult::False => self.eval_expr(rhs, ctx, skip_dns),
                EvalResult::NeedsResolution => match self.eval_expr(rhs, ctx, skip_dns) {
                    EvalResult::True => EvalResult::True,
                    _ => EvalResult::NeedsResolution,
                },
            },
        }
    }
}

/// Moves the general rules that can only match a few domain names (see
/// [`Expr::domain_guard`]) out of `general_indices` into a lookup by name, when there are
/// enough of them to be worth a lookup per query.
fn index_guarded_rules(
    rules: &[CompiledRule],
    general_indices: &mut Vec<usize>,
) -> (FxHashMap<Box<str>, GuardedRules>, Box<[usize]>) {
    let mut guards: FxHashMap<Box<str>, GuardedRules> = FxHashMap::default();
    let guarded: Vec<(usize, Vec<(bool, &str)>)> = general_indices
        .iter()
        .filter_map(|&i| rules[i].expr.domain_guard().map(|names| (i, names)))
        .collect();
    if guarded.len() < MIN_GUARDED_RULES {
        return (guards, Box::default());
    }
    let mut guarded_indices = Vec::with_capacity(guarded.len());
    for (i, names) in guarded {
        for (is_suffix, name) in names {
            let lists = guards.entry(name.into()).or_default();
            let list = if is_suffix {
                &mut lists.suffix
            } else {
                &mut lists.exact
            };
            if list.last() != Some(&i) {
                list.push(i);
            }
        }
        guarded_indices.push(i);
    }
    general_indices.retain(|i| guarded_indices.binary_search(i).is_err());
    (guards, guarded_indices.into_boxed_slice())
}

/// The union of two disjoint ascending lists, in order.
fn merge_ascending<'l>(a: &'l [usize], b: &'l [usize]) -> impl Iterator<Item = usize> + 'l {
    let (mut a, mut b) = (a.iter().peekable(), b.iter().peekable());
    std::iter::from_fn(move || match (a.peek(), b.peek()) {
        (Some(&&x), Some(&&y)) if y < x => b.next().copied(),
        (Some(_), _) => a.next().copied(),
        (None, _) => b.next().copied(),
    })
}

struct EvalCtx<'q, 'a> {
    domain_only: bool,
    tables: WrlTables<'q>,
    domain: &'q str,
    sni: Option<&'q str>,
    query: &'q WrlQuery<'a>,
    ip: Option<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EvalResult {
    True,
    False,
    NeedsResolution,
}

impl EvalResult {
    fn from_bool(b: bool) -> Self {
        if b { Self::True } else { Self::False }
    }
}

/// Keywords of earlier unconditional `keyword(...)` rules, for the `W003` shadow check.
/// Small sets are scanned; large ones are probed with every substring of a length some
/// keyword has, which keeps the check linear in the number of rules.
#[derive(Default)]
struct KeywordIndex<'a> {
    in_order: Vec<(&'a str, usize)>,
    by_text: HashMap<&'a str, usize>,
    lengths: Vec<usize>,
}

impl<'a> KeywordIndex<'a> {
    const SCAN_LIMIT: usize = 64;

    fn insert(&mut self, keyword: &'a str, rule: usize) {
        if self.by_text.contains_key(keyword) {
            return;
        }
        self.in_order.push((keyword, rule));
        self.by_text.insert(keyword, rule);
        if let Err(pos) = self.lengths.binary_search(&keyword.len()) {
            self.lengths.insert(pos, keyword.len());
        }
    }

    /// The earliest keyword rule whose keyword occurs in `text`.
    fn first_within(&self, text: &str) -> Option<(&'a str, usize)> {
        if self.in_order.len() <= Self::SCAN_LIMIT {
            return self
                .in_order
                .iter()
                .find(|(k, _)| text.contains(*k))
                .copied();
        }
        let mut best: Option<(&'a str, usize)> = None;
        for &len in self.lengths.iter().take_while(|&&l| l <= text.len()) {
            for start in 0..=text.len() - len {
                if let Some(sub) = text.get(start..start + len)
                    && let Some((&k, &idx)) = self.by_text.get_key_value(sub)
                    && best.is_none_or(|(_, b)| idx < b)
                {
                    best = Some((k, idx));
                }
            }
        }
        best
    }
}

/// Earliest unconditional suffix rule that already covers `candidate`.
fn find_shadowing_suffix<'a>(
    candidate: &str,
    seen_suffixes: &HashMap<&'a str, usize>,
) -> Option<(&'a str, usize)> {
    let mut tail = candidate;
    loop {
        if let Some((&s, &idx)) = seen_suffixes.get_key_value(tail) {
            return Some((s, idx));
        }
        let (_, rest) = tail.split_once('.')?;
        tail = rest;
    }
}

// ---------------------------------------------------------------------------
// Lexer & Recursive-Descent Parser for WRL v1
// ---------------------------------------------------------------------------

/// Strips a `#` comment that is not inside a double-quoted target name.
fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '#' if !quoted => return &line[..i],
            _ => {}
        }
    }
    line
}

/// Parses every statement of a document. A `set` whose `[` is not closed on its own line
/// continues until the line holding `]`; items may be separated by commas or newlines.
fn parse_document(source: &str) -> Result<ParsedDocument, WrlCompileError> {
    let mut doc = ParsedDocument::default();
    let lines: Vec<&str> = source.trim_start_matches('\u{feff}').lines().collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let line_no = idx + 1;
        let stripped = strip_comment(lines[idx]).trim();
        idx += 1;
        if stripped.is_empty() {
            continue;
        }
        let statement = |keyword: &str| {
            stripped
                .strip_prefix(keyword)
                .and_then(|rest| rest.strip_prefix(char::is_whitespace))
        };
        if let Some(rest) = statement("version") {
            let v = rest.trim();
            if v != "1" {
                return Err(compile_error(
                    line_no,
                    format!("unsupported WRL version '{v}', expected '1'"),
                ));
            }
            doc.version_seen = true;
        } else if let Some(rest) = statement("set") {
            let (name, rhs) = rest
                .split_once('=')
                .ok_or_else(|| compile_error(line_no, "expected 'set <name> = [ ... ]'"))?;
            let name = name.trim();
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(compile_error(line_no, format!("invalid set name '{name}'")));
            }
            if doc.set_names.contains_key(name) {
                return Err(compile_error(
                    line_no,
                    format!("duplicate set definition '{name}'"),
                ));
            }
            // Items are borrowed straight from the source: a 300k-entry imported set must not
            // be copied into a joined body and a second owned item list before compiling.
            let open = rhs.trim().strip_prefix('[').ok_or_else(|| {
                compile_error(line_no, "expected '[ ... ]' list for set definition")
            })?;
            let mut tokens: Vec<&str> = Vec::new();
            let mut closed = push_set_tokens(open, &mut tokens, line_no)?;
            while !closed {
                let Some(next) = lines.get(idx) else {
                    return Err(compile_error(
                        line_no,
                        format!("set '{name}' is missing its closing ']'"),
                    ));
                };
                idx += 1;
                closed = push_set_tokens(strip_comment(next).trim(), &mut tokens, line_no)?;
            }
            let compiled = CompiledSet::from_tokens(&tokens, line_no)?;
            let id = doc.sets.len();
            doc.set_names.insert(name.to_owned(), id);
            doc.set_used.push(false);
            doc.set_lines.push(line_no);
            doc.sets.push(compiled);
        } else if let Some(rest) = statement("rule") {
            let rule = parse_rule(rest, stripped, line_no, &mut doc)?;
            doc.rules.push(rule);
        } else if let Some(rest) = statement("expect") {
            doc.expectations.push(parse_expect(rest.trim(), line_no)?);
        } else {
            return Err(compile_error(
                line_no,
                format!("unexpected statement '{stripped}'"),
            ));
        }
    }
    Ok(doc)
}

fn parse_rule(
    rest: &str,
    source_text: &str,
    line: usize,
    doc: &mut ParsedDocument,
) -> Result<CompiledRule, WrlCompileError> {
    let (lhs_raw, rhs_raw) = rest
        .split_once("->")
        .ok_or_else(|| compile_error(line, "expected 'rule <expr> -> <action>'"))?;
    let (lhs_expr, mut modifiers) = extract_inline_modifiers(lhs_raw.trim(), line)?;
    let (action, rhs_mods) = parse_action_and_modifiers(rhs_raw, line)?;
    modifiers.merge(rhs_mods, line)?;
    let mut expr = if lhs_expr == "default" {
        Expr::Always
    } else {
        parse_expr(&lhs_expr, &doc.set_names, &mut doc.set_used, line)?
    };
    // `reject(quic)` exists to push clients from HTTP/3 back to TCP. Applying it to TCP
    // would refuse the very fallback it is meant to trigger, and applying it to non-443 UDP
    // would break DNS/STUN/WebRTC. Scope to UDP/443 unless the rule already named a port.
    if action == WrlAction::RejectQuic {
        let quic_guard = if expr.mentions_port() {
            Expr::Proto(NetworkKind::Udp)
        } else {
            Expr::And(
                Box::new(Expr::Proto(NetworkKind::Udp)),
                Box::new(Expr::Port(443, 443)),
            )
        };
        expr = Expr::And(Box::new(expr), Box::new(quic_guard));
    }
    Ok(CompiledRule {
        line,
        expr,
        action,
        modifiers,
        source_text: std::sync::Arc::from(source_text),
    })
}

fn parse_set_item(t: &str) -> SetItem<'_> {
    if let Some(arg) = strip_call(t, "suffix") {
        SetItem::Suffix(arg)
    } else if let Some(arg) = strip_call(t, "subdomain") {
        SetItem::Subdomain(arg)
    } else if let Some(arg) = strip_call(t, "domain") {
        SetItem::Domain(arg)
    } else if let Some(arg) = strip_call(t, "keyword") {
        SetItem::Keyword(arg)
    } else if let Some(arg) = strip_call(t, "glob") {
        SetItem::Glob(arg)
    } else if t.contains('/') {
        SetItem::Cidr(Cow::Borrowed(t))
    } else if let Some(rest) = t.strip_prefix("+.") {
        SetItem::Suffix(rest)
    } else if t.contains(['*', '?']) {
        SetItem::Wildcard(t)
    } else if t.parse::<Ipv4Addr>().is_ok() {
        SetItem::Cidr(Cow::Owned(format!("{t}/32")))
    } else if t.parse::<Ipv6Addr>().is_ok() {
        SetItem::Cidr(Cow::Owned(format!("{t}/128")))
    } else {
        SetItem::Domain(t)
    }
}

fn strip_call<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(name)?.trim_start();
    let arg = rest.strip_prefix('(')?.strip_suffix(')')?;
    Some(arg.trim().trim_matches('"'))
}

impl WrlModifiers {
    fn set_egress(&mut self, egress: WrlEgressIntent, line: usize) -> Result<(), WrlCompileError> {
        if let Some(ref existing) = self.egress {
            return Err(compile_error(
                line,
                format!(
                    "conflicting egress intent modifiers: {} vs {}",
                    existing.display_wrl(),
                    egress.display_wrl()
                ),
            ));
        }
        self.egress = Some(egress);
        Ok(())
    }

    fn set_dns(&mut self, mode: WrlDnsMode, line: usize) -> Result<(), WrlCompileError> {
        if self.dns != WrlDnsMode::Default && self.dns != mode {
            return Err(compile_error(
                line,
                "conflicting @dns modes on the same rule",
            ));
        }
        self.dns = mode;
        Ok(())
    }

    fn merge(&mut self, other: Self, line: usize) -> Result<(), WrlCompileError> {
        self.no_resolve |= other.no_resolve;
        self.sniff |= other.sniff;
        self.sticky |= other.sticky;
        self.keepalive |= other.keepalive;
        if other.dns != WrlDnsMode::Default {
            self.set_dns(other.dns, line)?;
        }
        if let Some(egress) = other.egress {
            self.set_egress(egress, line)?;
        }
        Ok(())
    }
}

fn extract_inline_modifiers(
    input: &str,
    line: usize,
) -> Result<(String, WrlModifiers), WrlCompileError> {
    let mut kept = Vec::new();
    let mut mods = WrlModifiers::default();
    for tok in input.split_whitespace() {
        if tok.starts_with('@') {
            apply_modifier_token(tok, &mut mods, line)?;
        } else {
            kept.push(tok);
        }
    }
    Ok((kept.join(" "), mods))
}

fn apply_modifier_token(
    tok: &str,
    mods: &mut WrlModifiers,
    line: usize,
) -> Result<(), WrlCompileError> {
    match tok {
        "@no-resolve" => mods.no_resolve = true,
        "@sniff" => mods.sniff = true,
        "@sticky" => mods.sticky = true,
        "@keepalive" => mods.keepalive = true,
        "@bond" => mods.set_egress(WrlEgressIntent::BondDefault, line)?,
        _ => {
            if let Some(target) = strip_call(tok, "@wan") {
                mods.set_egress(WrlEgressIntent::parse_wan(target, line)?, line)?;
            } else if let Some(mode) = strip_call(tok, "@bond") {
                mods.set_egress(WrlEgressIntent::parse_bond(mode, line)?, line)?;
            } else if let Some(dns_mode) = strip_call(tok, "@dns") {
                let dns = match dns_mode {
                    "fake" => WrlDnsMode::Fake,
                    "direct" => WrlDnsMode::Direct,
                    "proxy" => WrlDnsMode::Proxy,
                    "real" => WrlDnsMode::Real,
                    other => {
                        return Err(compile_error(line, format!("unknown @dns mode '{other}'")));
                    }
                };
                mods.set_dns(dns, line)?;
            } else {
                return Err(compile_error(
                    line,
                    format!("unknown rule modifier '{tok}'"),
                ));
            }
        }
    }
    Ok(())
}

/// Splits the action from what follows it. Proxy group names containing spaces, `#`, or
/// parentheses are written in double quotes: `-> "🚀 节点选择 (IEPL)" @sticky`.
/// A pair of double quotes inside a quoted name represents a literal quote.
pub fn split_action_token(rhs: &str, line: usize) -> Result<(String, bool, &str), WrlCompileError> {
    let rhs = rhs.trim_start();
    if let Some(mut after) = rhs.strip_prefix('"') {
        let mut name = String::new();
        while let Some((head, tail)) = after.split_once('"') {
            name.push_str(head);
            if let Some(rest) = tail.strip_prefix('"') {
                name.push('"');
                after = rest;
            } else {
                return Ok((name.trim().to_owned(), true, tail));
            }
        }
        return Err(compile_error(line, "unterminated quoted target name"));
    }
    let end = rhs.find(char::is_whitespace).unwrap_or(rhs.len());
    Ok((rhs[..end].to_owned(), false, &rhs[end..]))
}

fn parse_action_and_modifiers(
    rhs: &str,
    line: usize,
) -> Result<(WrlAction, WrlModifiers), WrlCompileError> {
    let (action_tok, quoted, rest) = split_action_token(rhs, line)?;
    let mut mods = WrlModifiers::default();
    let action = if !quoted && action_tok == "bond" {
        mods.set_egress(WrlEgressIntent::BondDefault, line)?;
        WrlAction::Direct
    } else if !quoted && let Some(target) = strip_call(&action_tok, "wan") {
        mods.set_egress(WrlEgressIntent::parse_wan(target, line)?, line)?;
        WrlAction::Direct
    } else if !quoted && let Some(mode) = strip_call(&action_tok, "bond") {
        mods.set_egress(WrlEgressIntent::parse_bond(mode, line)?, line)?;
        WrlAction::Direct
    } else {
        parse_action_token(&action_tok, quoted, line)?
    };
    for tok in rest.split_whitespace() {
        apply_modifier_token(tok, &mut mods, line)?;
    }
    Ok((action, mods))
}

fn parse_action_token(tok: &str, quoted: bool, line: usize) -> Result<WrlAction, WrlCompileError> {
    if tok.is_empty() {
        return Err(compile_error(line, "missing rule action after '->'"));
    }
    if !quoted && tok.starts_with('@') {
        return Err(compile_error(
            line,
            format!("expected action before modifier '{tok}'"),
        ));
    }
    if let Some(action) = WrlAction::parse_builtin(tok) {
        return Ok(action);
    }
    let lower = tok.to_ascii_lowercase();
    if !quoted && (lower.starts_with("reject(") || lower.starts_with("direct(")) {
        return Err(compile_error(
            line,
            format!(
                "unknown action '{tok}' (built-in actions: direct, reject, reject(drop), reject(quic))"
            ),
        ));
    }
    if !quoted && tok.contains(['(', ')', '"']) {
        return Err(compile_error(line, format!("invalid target name '{tok}'")));
    }
    Ok(WrlAction::Proxy(tok.to_owned()))
}

fn split_host_port(target: &str, line: usize) -> Result<(String, u16), WrlCompileError> {
    let bad_port = || compile_error(line, format!("invalid port in expect target '{target}'"));
    let parse_port = |p: &str| match p.parse::<u16>() {
        Ok(0) | Err(_) => Err(bad_port()),
        Ok(port) => Ok(port),
    };
    if let Some(rest) = target.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| compile_error(line, "unclosed '[' in expect target"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => parse_port(p)?,
            None if after.is_empty() => 443,
            None => return Err(bad_port()),
        };
        return Ok((host.to_owned(), port));
    }
    if target.parse::<Ipv6Addr>().is_ok() {
        return Ok((target.to_owned(), 443));
    }
    match target.rsplit_once(':') {
        Some((host, p)) => Ok((host.to_owned(), parse_port(p)?)),
        None => Ok((target.to_owned(), 443)),
    }
}

// Older WanFuse LuCI exports quoted the entire host:port/protocol token.
fn expect_target(target: &str, line: usize) -> Result<&str, WrlCompileError> {
    if !target.contains('"') {
        return Ok(target);
    }
    target
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .filter(|s| !s.is_empty() && !s.contains('"'))
        .ok_or_else(|| compile_error(line, "invalid quoted expect target"))
}

fn parse_expect(raw: &str, line: usize) -> Result<ExpectStmt, WrlCompileError> {
    let (lhs, rhs) = raw.split_once("->").ok_or_else(|| {
        compile_error(
            line,
            "expected 'expect <host>:<port>/<proto> [@ip(address)] -> <action>'",
        )
    })?;
    let mut tokens = lhs.split_whitespace();
    let target = tokens
        .next()
        .ok_or_else(|| compile_error(line, "missing expect target"))?;
    let target = expect_target(target, line)?;
    let mut resolved_ip = None;
    let mut sni = None;
    let mut geo = None;
    let mut asn = None;
    let mut src_ip = None;
    let mut src_port = None;
    let mut process = None;
    for tok in tokens {
        if let Some(arg) = strip_call(tok, "@ip") {
            resolved_ip = Some(arg.parse::<IpAddr>().map_err(|_| {
                compile_error(line, format!("invalid address '{arg}' in @ip(...)"))
            })?);
        } else if let Some(arg) = strip_call(tok, "@sni") {
            if arg.is_empty() {
                return Err(compile_error(line, "empty @sni(...) in expect"));
            }
            sni = Some(arg.to_owned());
        } else if let Some(arg) = strip_call(tok, "@geo") {
            if arg.is_empty() {
                return Err(compile_error(line, "empty @geo(...) in expect"));
            }
            geo = Some(arg.to_ascii_uppercase());
        } else if let Some(arg) = strip_call(tok, "@asn") {
            let stripped = arg
                .strip_prefix("AS")
                .or_else(|| arg.strip_prefix("as"))
                .unwrap_or(arg);
            asn =
                Some(stripped.parse::<u32>().map_err(|_| {
                    compile_error(line, format!("invalid ASN '{arg}' in @asn(...)"))
                })?);
        } else if let Some(arg) = strip_call(tok, "@src_ip") {
            src_ip = Some(arg.parse::<IpAddr>().map_err(|_| {
                compile_error(line, format!("invalid address '{arg}' in @src_ip(...)"))
            })?);
        } else if let Some(arg) = strip_call(tok, "@src_port") {
            let port = arg
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| compile_error(line, format!("invalid source port '{arg}'")))?;
            src_port = Some(port);
        } else if let Some(arg) = strip_call(tok, "@process") {
            if arg.is_empty() {
                return Err(compile_error(line, "empty @process(...) in expect"));
            }
            process = Some(arg.to_owned());
        } else {
            return Err(compile_error(line, format!("unexpected '{tok}' in expect")));
        }
    }
    let (host_port, proto_str) = target.rsplit_once('/').unwrap_or((target, "tcp"));
    let network = NetworkKind::parse(proto_str)
        .ok_or_else(|| compile_error(line, format!("invalid protocol '{proto_str}' in expect")))?;
    let (host, port) = split_host_port(host_port, line)?;
    let rhs_trimmed = rhs.trim();
    let (expected_action, expected_mods) = if rhs_trimmed.eq_ignore_ascii_case("fallthrough")
        || rhs_trimmed.eq_ignore_ascii_case("none")
    {
        (None, WrlModifiers::default())
    } else {
        let (action, mods) = parse_action_and_modifiers(rhs, line)?;
        (Some(action), mods)
    };
    Ok(ExpectStmt {
        line,
        host,
        port,
        network,
        resolved_ip,
        sni,
        geo,
        asn,
        src_ip,
        src_port,
        process,
        expected_action,
        expected_egress: expected_mods.egress,
        expected_dns: (expected_mods.dns != WrlDnsMode::Default).then_some(expected_mods.dns),
        expected_sticky: expected_mods.sticky,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    And,
    Or,
    Not,
    LParen,
    RParen,
    Atom(String),
}

fn tokenize_expr(input: &str, line: usize) -> Result<Vec<Token>, WrlCompileError> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'&' && bytes.get(i + 1) == Some(&b'&') {
            out.push(Token::And);
            i += 2;
        } else if b == b'|' && bytes.get(i + 1) == Some(&b'|') {
            out.push(Token::Or);
            i += 2;
        } else if b == b'!' {
            out.push(Token::Not);
            i += 1;
        } else if b == b'(' {
            out.push(Token::LParen);
            i += 1;
        } else if b == b')' {
            out.push(Token::RParen);
            i += 1;
        } else {
            let start = i;
            let mut depth = 0usize;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'(' {
                    depth += 1;
                    i += 1;
                } else if c == b')' {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                    i += 1;
                } else if depth == 0
                    && (c.is_ascii_whitespace()
                        || c == b'!'
                        || (c == b'&' && bytes.get(i + 1) == Some(&b'&'))
                        || (c == b'|' && bytes.get(i + 1) == Some(&b'|')))
                {
                    break;
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return Err(compile_error(line, "unclosed '(' in predicate argument"));
            }
            out.push(Token::Atom(input[start..i].to_owned()));
        }
    }
    Ok(out)
}

/// Maximum `!` / parenthesis nesting in one rule expression.
const MAX_EXPR_DEPTH: usize = 64;
/// Maximum tokens in one rule expression. Bounds the parse tree, whose evaluation and drop are
/// recursive: a pasted or subscribed rule with 100k operators must fail to compile, not overflow
/// a 2 MiB worker stack and take the whole tunnel down. Long alternations belong in a `set`.
const MAX_EXPR_TOKENS: usize = 2048;

struct ExprParser<'a> {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
    line: usize,
    set_names: &'a HashMap<String, usize>,
    set_used: &'a mut [bool],
}

fn parse_expr(
    input: &str,
    set_names: &HashMap<String, usize>,
    set_used: &mut [bool],
    line: usize,
) -> Result<Expr, WrlCompileError> {
    let tokens = tokenize_expr(input, line)?;
    if tokens.is_empty() {
        return Err(compile_error(line, "empty rule expression"));
    }
    if tokens.len() > MAX_EXPR_TOKENS {
        return Err(compile_error(
            line,
            format!(
                "rule expression too long (> {MAX_EXPR_TOKENS} tokens); move the alternatives into a set"
            ),
        ));
    }
    let mut parser = ExprParser {
        tokens,
        pos: 0,
        depth: 0,
        line,
        set_names,
        set_used,
    };
    let expr = parser.parse_or()?;
    if parser.pos != parser.tokens.len() {
        return Err(compile_error(
            line,
            "unexpected trailing tokens in rule expression",
        ));
    }
    Ok(expr)
}

impl ExprParser<'_> {
    fn err(&self, message: impl Into<String>) -> WrlCompileError {
        compile_error(self.line, message)
    }

    fn parse_or(&mut self) -> Result<Expr, WrlCompileError> {
        let mut lhs = self.parse_and()?;
        while self.tokens.get(self.pos) == Some(&Token::Or) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Expr, WrlCompileError> {
        let mut lhs = self.parse_unary()?;
        while self.tokens.get(self.pos) == Some(&Token::And) {
            self.pos += 1;
            let rhs = self.parse_unary()?;
            lhs = Expr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr, WrlCompileError> {
        let nested = matches!(self.tokens.get(self.pos), Some(Token::Not | Token::LParen));
        if nested {
            self.depth += 1;
            if self.depth > MAX_EXPR_DEPTH {
                return Err(self.err(format!(
                    "rule expression nested deeper than {MAX_EXPR_DEPTH} levels"
                )));
            }
        }
        let result = self.parse_unary_inner();
        if nested {
            self.depth -= 1;
        }
        result
    }

    fn parse_unary_inner(&mut self) -> Result<Expr, WrlCompileError> {
        if self.tokens.get(self.pos) == Some(&Token::Not) {
            self.pos += 1;
            let inner = self.parse_unary()?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        if self.tokens.get(self.pos) == Some(&Token::LParen) {
            self.pos += 1;
            let inner = self.parse_or()?;
            if self.tokens.get(self.pos) != Some(&Token::RParen) {
                return Err(self.err("expected closing ')'"));
            }
            self.pos += 1;
            return Ok(inner);
        }
        match self.tokens.get(self.pos).cloned() {
            Some(Token::Atom(atom)) => {
                self.pos += 1;
                self.parse_atom(&atom)
            }
            _ => Err(self.err("expected rule predicate")),
        }
    }

    fn domain_arg(&self, arg: &str, what: &str) -> Result<Box<str>, WrlCompileError> {
        Domain::parse(arg)
            .map(|d| d.as_str().into())
            .map_err(|_| self.err(format!("invalid {what} '{arg}'")))
    }

    fn cidr_arg(&self, arg: &str, what: &str) -> Result<PrefixSet, WrlCompileError> {
        PrefixSet::from_cidrs([normalize_ip_or_cidr(arg).as_str()])
            .map_err(|_| self.err(format!("invalid {what} '{arg}'")))
    }

    #[allow(clippy::too_many_lines)]
    fn parse_atom(&mut self, atom: &str) -> Result<Expr, WrlCompileError> {
        // Shorthands: tcp, udp, tcp:443, udp:53
        match atom {
            "tcp" => return Ok(Expr::Proto(NetworkKind::Tcp)),
            "udp" => return Ok(Expr::Proto(NetworkKind::Udp)),
            _ => {}
        }
        for (prefix, kind) in [("tcp:", NetworkKind::Tcp), ("udp:", NetworkKind::Udp)] {
            if let Some(port_s) = atom.strip_prefix(prefix) {
                let ports = parse_ports(port_s, self.line, Expr::Port)?;
                return Ok(Expr::And(Box::new(Expr::Proto(kind)), Box::new(ports)));
            }
        }

        if let Some(arg) = strip_call(atom, "domain") {
            return Ok(Expr::Domain(self.domain_arg(arg, "domain")?));
        }
        if let Some(arg) = strip_call(atom, "suffix") {
            let clean = arg
                .strip_prefix("+.")
                .unwrap_or(arg)
                .trim_start_matches('.');
            return Ok(Expr::Suffix(self.domain_arg(clean, "suffix domain")?));
        }
        if let Some(arg) = strip_call(atom, "keyword") {
            if arg.is_empty() {
                return Err(self.err("keyword(...) needs a non-empty argument"));
            }
            return Ok(Expr::Keyword(arg.to_ascii_lowercase().into_boxed_str()));
        }
        if let Some(arg) = strip_call(atom, "glob") {
            if arg.is_empty() {
                return Err(self.err("glob(...) needs a non-empty pattern"));
            }
            return Ok(Expr::Glob(arg.to_ascii_lowercase().into_boxed_str()));
        }
        if let Some(arg) = strip_call(atom, "sni") {
            return Ok(Expr::Sni(self.domain_arg(arg, "sni domain")?));
        }
        if let Some(arg) = strip_call(atom, "proto") {
            let kind = NetworkKind::parse(arg)
                .ok_or_else(|| self.err(format!("invalid proto '{arg}'")))?;
            return Ok(Expr::Proto(kind));
        }
        if let Some(arg) = strip_call(atom, "port") {
            return parse_ports(arg, self.line, Expr::Port);
        }
        if let Some(arg) = strip_call(atom, "src_port") {
            return parse_ports(arg, self.line, Expr::SrcPort);
        }
        if let Some(arg) = strip_call(atom, "ip") {
            if let Some(&id) = self.set_names.get(arg) {
                self.set_used[id] = true;
                return Ok(Expr::SetRef(id));
            }
            return Ok(Expr::Ip(self.cidr_arg(arg, "IP/CIDR")?));
        }
        if let Some(arg) = strip_call(atom, "src_ip") {
            return Ok(Expr::SrcIp(self.cidr_arg(arg, "src_ip CIDR")?));
        }
        if let Some(arg) = strip_call(atom, "geo") {
            if arg.is_empty() || !arg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err(self.err(format!("invalid geo code '{arg}'")));
            }
            let code = arg.to_ascii_uppercase();
            // Clash `GEOIP,LAN` and `PRIVATE` need no GeoIP data: they are fixed ranges.
            if matches!(code.as_str(), "LAN" | "PRIVATE") {
                return PrefixSet::from_cidrs(PRIVATE_CIDRS.iter().copied())
                    .map(Expr::Ip)
                    .map_err(|_| self.err("invalid built-in private ranges"));
            }
            return Ok(Expr::Geo(code.into_boxed_str()));
        }
        if let Some(arg) = strip_call(atom, "asn") {
            let stripped = arg
                .strip_prefix("AS")
                .or_else(|| arg.strip_prefix("as"))
                .unwrap_or(arg);
            let n = stripped
                .parse::<u32>()
                .map_err(|_| self.err(format!("invalid ASN '{arg}'")))?;
            return Ok(Expr::Asn(n));
        }
        if let Some(arg) = strip_call(atom, "process") {
            return Ok(Expr::Process(arg.to_owned().into_boxed_str()));
        }
        if let Some(arg) = strip_call(atom, "set") {
            let &id = self
                .set_names
                .get(arg)
                .ok_or_else(|| self.err(format!("unknown rule set '{arg}'")))?;
            self.set_used[id] = true;
            return Ok(Expr::SetRef(id));
        }
        if strip_call(atom, "ruleset").is_some() {
            return Err(self.err(
                "ruleset(...) is not part of WRL v1: enable the list as an external rule-set, or define it with 'set' and reference it with set(...)",
            ));
        }

        Err(self.err(format!("unknown predicate '{atom}'")))
    }
}

fn normalize_ip_or_cidr(raw: &str) -> String {
    if raw.contains('/') {
        raw.to_owned()
    } else if raw.parse::<Ipv4Addr>().is_ok() {
        format!("{raw}/32")
    } else if raw.parse::<Ipv6Addr>().is_ok() {
        format!("{raw}/128")
    } else {
        raw.to_owned()
    }
}

/// The compact surface syntax lowers to existing predicates. Keep the
/// common single-port form allocation-free and bound each list before lowering.
fn parse_ports(
    raw: &str,
    line: usize,
    make: fn(u16, u16) -> Expr,
) -> Result<Expr, WrlCompileError> {
    let mut ranges = raw.split(['/', ',']);
    let (lo, hi) = parse_port_range(ranges.next().unwrap_or_default(), line)?;
    let mut expr = make(lo, hi);
    for (i, range) in ranges.enumerate() {
        if i >= 31 {
            return Err(compile_error(
                line,
                "too many port alternatives (maximum 32)",
            ));
        }
        let (lo, hi) = parse_port_range(range, line)?;
        expr = Expr::Or(Box::new(expr), Box::new(make(lo, hi)));
    }
    Ok(expr)
}

fn parse_port_range(raw: &str, line: usize) -> Result<(u16, u16), WrlCompileError> {
    let sep = if raw.contains("..") {
        ".."
    } else if raw.contains(':') {
        ":"
    } else {
        "-"
    };
    let port = |s: &str| {
        s.trim()
            .parse::<u16>()
            .map_err(|_| compile_error(line, format!("invalid port '{s}'")))
    };
    let (lo, hi) = if let Some((a, b)) = raw.split_once(sep) {
        (port(a)?, port(b)?)
    } else {
        let p = port(raw)?;
        (p, p)
    };
    if lo == 0 || lo > hi {
        return Err(compile_error(line, format!("invalid port range '{raw}'")));
    }
    Ok((lo, hi))
}

// ---------------------------------------------------------------------------
// Universal Foreign Rule Importer (Clash/Mihomo, Surge, QX, sing-box, AdGuard/Hosts)
// ---------------------------------------------------------------------------

/// Runs of at least this many entries that share a target become one `set`. Shorter runs
/// stay one rule per entry, so a small hand-written config still reads like the original.
const SET_RUN_MIN: usize = 8;

/// A sing-box rule with more destination alternatives than this keeps them in a `set`.
const SINGBOX_INLINE_MAX: usize = 4;

/// Result of auto-importing foreign rule formats into clean `WRL v1`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ForeignImportResult {
    pub detected_format: &'static str,
    /// Source rules carried over. Every list entry counts once, also inside a `set`.
    pub imported_rules: usize,
    pub skipped_lines: usize,
    /// Rule types, Adblock options or sing-box fields that could not be translated, with how
    /// often each appeared, so nothing disappears from an import silently.
    pub skipped_types: BTreeMap<String, usize>,
    /// `set`s created for runs of entries that share a target.
    pub set_count: usize,
    pub wrl: String,
}

impl ForeignImportResult {
    /// Gate emission on observed losses and compilation. This does not verify
    /// target names against a live profile or prove source-format equivalence.
    pub fn validate_strict(&self) -> Result<(), String> {
        if self.skipped_lines != 0 || !self.skipped_types.is_empty() {
            return Err("source contains unsupported or invalid rules".to_owned());
        }
        if self.imported_rules == 0 {
            return Err("no source rules imported".to_owned());
        }
        WrlEngine::compile(&self.wrl)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// How [`import_rules`] reads one list.
#[derive(Debug, Clone, Copy)]
pub struct ImportOptions<'a> {
    /// Target for entries that name none (plain domain lists, `MATCH` without a policy).
    pub default_action: &'a str,
    /// What the caller knows about the list (Clash `behavior`, Surge `DOMAIN-SET`).
    pub dialect: ListDialect,
    /// Policy of the `RULE-SET` line that referenced the list; it overrides policies inside.
    pub policy: Option<&'a str>,
    /// `no-resolve` on the referencing `RULE-SET` line.
    pub no_resolve: bool,
    /// Prefix that keeps generated set names unique in the enclosing document.
    pub set_prefix: &'a str,
    /// Entries past this many are counted in `dropped` and left out.
    pub max_entries: usize,
}

impl<'a> ImportOptions<'a> {
    pub fn new(default_action: &'a str) -> Self {
        Self {
            default_action,
            dialect: ListDialect::Auto,
            policy: None,
            no_resolve: false,
            set_prefix: "",
            max_entries: usize::MAX,
        }
    }
}

/// WRL for one imported list: `set` blocks and `rule` lines, without `version` or a fallback.
#[derive(Debug, Clone, Default)]
pub struct ImportedRules {
    pub format: &'static str,
    pub body: String,
    /// List entries carried over (set members and single-entry rules).
    pub entries: usize,
    /// Rules carried over that are not list entries (`GEOIP`, `AND`, `MATCH`, sing-box rules).
    pub other_rules: usize,
    pub sets: usize,
    /// A `MATCH` / `FINAL` line was imported as `rule default`.
    pub has_default: bool,
    pub skipped: usize,
    pub skipped_types: BTreeMap<String, usize>,
    /// Entries past `max_entries`, left out.
    pub dropped: usize,
}

impl ImportedRules {
    fn skip(&mut self, key: &str) {
        self.skipped += 1;
        *self.skipped_types.entry(key.to_owned()).or_default() += 1;
    }
}

/// Auto-detects and transpiles **Clash/Mihomo**, **Surge/Shadowrocket/Loon**,
/// **Quantumult X**, **sing-box/Xray JSON**, **`AdGuard`/Adblock**, hosts files and plain domain or
/// CIDR lists into `WRL v1`. Check `skipped_types` before accepting a partial conversion.
pub fn import_foreign_rules(input: &str, default_action: &str) -> ForeignImportResult {
    let imported = import_rules(input, &ImportOptions::new(default_action));
    let header = match imported.format {
        "sing-box-json" => "# Imported from sing-box JSON into WRL v1",
        "xray-json" => "# Imported from Xray routing JSON into WRL v1",
        _ => "# Imported into Lave Rule Language (WRL v1)",
    };
    let mut wrl = String::with_capacity(imported.body.len() + 128);
    let _ = writeln!(wrl, "{header}\nversion 1\n");
    wrl.push_str(&imported.body);
    if !imported.has_default {
        let _ = writeln!(
            wrl,
            "rule default -> {}",
            WrlAction::parse(default_action).display_wrl()
        );
    }
    ForeignImportResult {
        detected_format: imported.format,
        imported_rules: imported.entries + imported.other_rules,
        skipped_lines: imported.skipped,
        skipped_types: imported.skipped_types,
        set_count: imported.sets,
        wrl,
    }
}

/// Imports one list as a WRL body. Lines are read by [`ListReader`], the same reader the
/// runtime rule-set loader uses. Adjacent entries that share a target (and `no-resolve`)
/// become one `set`, which keeps first-match order while turning thousands of rules into one
/// indexed lookup; Adblock `@@` exceptions become `!item` exceptions of every set.
#[allow(clippy::too_many_lines)]
pub fn import_rules(input: &str, opts: &ImportOptions<'_>) -> ImportedRules {
    let trimmed = input.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('{')
        || (trimmed.starts_with('[') && serde_json::from_str::<serde_json::Value>(trimmed).is_ok())
    {
        return import_json_rules(trimmed, opts);
    }

    let mut out = ImportedRules::default();
    let mut targets = Targets::new(opts.default_action, opts.policy);
    let mut pending: Vec<Pending> = Vec::new();
    let mut important: Vec<ListEntry> = Vec::new();
    let mut allows: Vec<ListEntry> = Vec::new();
    let mut bad_blocks: HashSet<ListEntry> = HashSet::new();
    let mut bad_allows: HashSet<ListEntry> = HashSet::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut reader = ListReader::new(input, opts.dialect);
    for raw in input.lines() {
        reader.read(raw, &mut |item| match item {
            ListLine::Entry {
                entry,
                policy,
                no_resolve,
            } => pending.push(Pending::Entry {
                entry,
                target: targets.id(policy),
                no_resolve: no_resolve || opts.no_resolve,
            }),
            ListLine::Important(entry) => important.push(entry),
            ListLine::Allow(entry) => allows.push(entry),
            ListLine::BadFilter { entry, allow } => {
                if allow {
                    bad_allows.insert(entry);
                } else {
                    bad_blocks.insert(entry);
                }
            }
            ListLine::Rule { kind, text } => {
                match convert_classical_rule(&kind, text, &mut targets, opts.no_resolve) {
                    Ok((rule, is_default)) => {
                        out.has_default |= is_default;
                        pending.push(Pending::Rule(rule));
                    }
                    Err(key) => skipped.push(key),
                }
            }
            ListLine::Skipped(key) => skipped.push(key),
        });
    }
    out.format = reader.format();
    for key in skipped {
        out.skip(&key);
    }
    if !bad_blocks.is_empty() {
        let before = pending.len() + important.len();
        pending
            .retain(|p| !matches!(p, Pending::Entry { entry, .. } if bad_blocks.contains(entry)));
        important.retain(|e| !bad_blocks.contains(e));
        for _ in 0..before - pending.len() - important.len() {
            out.skip("$badfilter");
        }
    }
    allows.retain(|e| !bad_allows.contains(e));
    // Bare addresses are literal-only in a list that also names domains (H5).
    let names_domains = important.iter().any(|e| !e.is_ip())
        || pending
            .iter()
            .any(|p| matches!(p, Pending::Entry { entry, .. } if !entry.is_ip()));
    if !names_domains {
        for p in &mut pending {
            if let Pending::Entry { entry, .. } = p
                && entry.kind == EntryKind::LiteralIp
            {
                entry.kind = EntryKind::Cidr;
            }
        }
    }

    let mut namer = SetNamer::new(opts.set_prefix);
    if !important.is_empty() {
        let keep = opts
            .max_entries
            .saturating_sub(out.entries)
            .min(important.len());
        out.dropped += important.len() - keep;
        important.truncate(keep);
        out.entries += keep;
        if !important.is_empty() {
            let id = targets.id(Some(BLOCK_POLICY));
            let target = targets.name(id).to_owned();
            let name = namer.next(&format!("{target} important"));
            write_set(&mut out.body, &name, &important, &[]);
            let _ = writeln!(out.body, "rule set({name}) -> {target}");
            out.sets += 1;
        }
    }

    let mut blocks: Vec<Block> = Vec::new();
    for p in pending {
        match p {
            Pending::Rule(text) => {
                out.other_rules += 1;
                blocks.push(Block::Rule(text));
            }
            Pending::Entry {
                entry,
                target,
                no_resolve,
            } => {
                if out.entries >= opts.max_entries {
                    out.dropped += 1;
                    continue;
                }
                out.entries += 1;
                let ip = entry.is_ip();
                let nr = no_resolve || entry.kind == EntryKind::LiteralIp;
                if let Some(Block::Run(run)) = blocks.last_mut()
                    && run.target == target
                    && (!ip || !run.has_cidr || run.no_resolve == nr)
                {
                    if ip && !run.has_cidr {
                        run.has_cidr = true;
                        run.no_resolve = nr;
                    }
                    run.entries.push(entry);
                    continue;
                }
                blocks.push(Block::Run(Run {
                    target,
                    no_resolve: ip && nr,
                    has_cidr: ip,
                    entries: vec![entry],
                }));
            }
        }
    }

    for block in blocks {
        match block {
            Block::Rule(text) => {
                out.body.push_str(&text);
                out.body.push('\n');
            }
            Block::Run(run) => {
                let target = targets.name(run.target);
                let nr = |ip: bool| {
                    if ip && run.no_resolve {
                        " @no-resolve"
                    } else {
                        ""
                    }
                };
                let is_block_run = matches!(
                    WrlAction::parse(target),
                    WrlAction::Reject | WrlAction::RejectDrop | WrlAction::RejectQuic
                );
                let run_allows: &[ListEntry] = if is_block_run { &allows } else { &[] };
                let inline = run_allows.is_empty()
                    && run.entries.len() < SET_RUN_MIN
                    && run.entries.iter().all(|e| e.wrl_predicate().is_some());
                if inline {
                    for e in &run.entries {
                        if let Some(pred) = e.wrl_predicate() {
                            let _ = writeln!(out.body, "rule {pred} -> {target}{}", nr(e.is_ip()));
                        }
                    }
                } else {
                    let name = namer.next(target);
                    write_set(&mut out.body, &name, &run.entries, run_allows);
                    let _ = writeln!(out.body, "rule set({name}) -> {target}{}", nr(run.has_cidr));
                    out.sets += 1;
                }
            }
        }
    }
    out
}

enum Pending {
    Entry {
        entry: ListEntry,
        target: u32,
        no_resolve: bool,
    },
    Rule(String),
}

struct Run {
    target: u32,
    /// Applies to the run's address entries; domain entries never resolve anything.
    no_resolve: bool,
    has_cidr: bool,
    entries: Vec<ListEntry>,
}

enum Block {
    Run(Run),
    Rule(String),
}

/// Interned rule targets, so a 300k-line list does not allocate a target name per entry.
struct Targets {
    names: Vec<String>,
    by_raw: HashMap<String, u32>,
    default: u32,
    forced: Option<u32>,
}

impl Targets {
    fn new(default_action: &str, policy: Option<&str>) -> Self {
        let mut t = Self {
            names: vec![WrlAction::parse(default_action).display_wrl()],
            by_raw: HashMap::new(),
            default: 0,
            forced: None,
        };
        t.forced = policy.map(|p| t.id(Some(p)));
        t
    }

    /// The id of `raw` as a target (the default when `None`; the `RULE-SET` policy if forced).
    fn id(&mut self, raw: Option<&str>) -> u32 {
        if let Some(f) = self.forced {
            return f;
        }
        let Some(raw) = raw else {
            return self.default;
        };
        if let Some(&id) = self.by_raw.get(raw) {
            return id;
        }
        let name = WrlAction::parse(raw).display_wrl();
        let id = if let Some(i) = self.names.iter().position(|n| *n == name) {
            i
        } else {
            self.names.push(name);
            self.names.len() - 1
        };
        let id = u32::try_from(id).unwrap_or(self.default);
        self.by_raw.insert(raw.to_owned(), id);
        id
    }

    fn name(&self, id: u32) -> &str {
        &self.names[id as usize]
    }
}

/// Generates readable, unique set names: `proxy_1`, `reject_drop_2`, `<prefix>direct_3`.
struct SetNamer<'a> {
    prefix: &'a str,
    next: usize,
}

impl<'a> SetNamer<'a> {
    fn new(prefix: &'a str) -> Self {
        Self { prefix, next: 1 }
    }

    fn next(&mut self, target: &str) -> String {
        let mut slug = String::new();
        for c in target.chars() {
            if c.is_ascii_alphanumeric() {
                slug.push(c.to_ascii_lowercase());
            } else if !slug.is_empty() && !slug.ends_with('_') {
                slug.push('_');
            }
            if slug.len() >= 24 {
                break;
            }
        }
        let slug = slug.trim_end_matches('_');
        let slug = if slug.is_empty() { "list" } else { slug };
        let name = format!("{}{slug}_{}", self.prefix, self.next);
        self.next += 1;
        name
    }
}

fn write_set(out: &mut String, name: &str, entries: &[ListEntry], exceptions: &[ListEntry]) {
    let _ = writeln!(out, "set {name} = [");
    for e in entries {
        let _ = writeln!(out, "  {}", e.wrl_set_item());
    }
    for e in exceptions {
        let _ = writeln!(out, "  !{}", e.wrl_set_item());
    }
    out.push_str("]\n");
}

/// Converts a classical rule that is not a list entry. Returns the WRL line and whether it
/// is the fallback, or the key to count it under.
fn convert_classical_rule(
    kind: &str,
    text: &str,
    targets: &mut Targets,
    outer_no_resolve: bool,
) -> Result<(String, bool), String> {
    let parts: Vec<&str> = text.split(',').map(str::trim).collect();
    let policy_at = |i: usize| {
        parts
            .get(i)
            .copied()
            .filter(|p| !p.is_empty() && !is_rule_option(p))
    };
    match kind {
        "MATCH" | "FINAL" => {
            let t = targets.id(policy_at(1));
            Ok((format!("rule default -> {}", targets.name(t)), true))
        }
        "AND" | "OR" | "NOT" => {
            let (expr, action, nr) =
                parse_foreign_logical(text, kind).ok_or_else(|| kind.to_owned())?;
            let t = targets.id(action);
            let suffix = no_resolve_suffix(&expr, nr || outer_no_resolve);
            Ok((format!("rule {expr} -> {}{suffix}", targets.name(t)), false))
        }
        _ => {
            let pred = convert_foreign_predicate(kind, parts.get(1).copied().unwrap_or(""))
                .ok_or_else(|| kind.to_owned())?;
            let nr = outer_no_resolve
                || parts
                    .iter()
                    .skip(2)
                    .any(|p| p.eq_ignore_ascii_case("no-resolve"));
            let t = targets.id(policy_at(2));
            let suffix = no_resolve_suffix(&pred, nr);
            Ok((format!("rule {pred} -> {}{suffix}", targets.name(t)), false))
        }
    }
}

/// `@no-resolve` only where it means something: on expressions that look at the address.
fn no_resolve_suffix(expr: &str, no_resolve: bool) -> &'static str {
    if no_resolve && (expr.contains("ip(") || expr.contains("geo(") || expr.contains("asn(")) {
        " @no-resolve"
    } else {
        ""
    }
}

/// Argument that can sit inside `name(...)` without breaking the WRL tokenizer.
fn is_plain_arg(v: &str) -> bool {
    !v.is_empty() && !v.contains(['(', ')', '"', '#', '&', '|', '!'])
}

fn is_valid_cidr(v: &str) -> bool {
    PrefixSet::from_cidrs([normalize_ip_or_cidr(v).as_str()]).is_ok()
}

/// `443`, `8000-8080`, `8000:8080` or `80/443` → a WRL port expression.
fn convert_port_list(v: &str, func: &str) -> Option<String> {
    let alts: Option<Vec<String>> = v
        .split('/')
        .map(|p| {
            let range = p.trim().replace(':', "-");
            parse_port_range(&range, 0).ok().map(|(lo, hi)| {
                if lo == hi {
                    format!("{func}({lo})")
                } else {
                    format!("{func}({lo}..{hi})")
                }
            })
        })
        .collect();
    let alts = alts?;
    match alts.len() {
        0 => None,
        1 => alts.into_iter().next(),
        _ => Some(format!("({})", alts.join(" || "))),
    }
}

fn convert_foreign_predicate(kind: &str, val: &str) -> Option<String> {
    let v = val.trim();
    match kind {
        "DOMAIN" | "HOST" => Domain::parse(v).ok().map(|d| format!("domain({d})")),
        "DOMAIN-SUFFIX" | "HOST-SUFFIX" => {
            let clean = v.strip_prefix("+.").unwrap_or(v).trim_start_matches('.');
            Domain::parse(clean).ok().map(|d| format!("suffix({d})"))
        }
        "DOMAIN-KEYWORD" | "HOST-KEYWORD" => plain_token(v, false).map(|k| format!("keyword({k})")),
        "DOMAIN-WILDCARD" | "HOST-WILDCARD" => plain_token(v, true).map(|g| format!("glob({g})")),
        "IP-CIDR" | "IP-CIDR6" | "IP6-CIDR" => is_valid_cidr(v).then(|| format!("ip({v})")),
        "SRC-IP-CIDR" => is_valid_cidr(v).then(|| format!("src_ip({v})")),
        "DST-PORT" | "DEST-PORT" | "PORT" => convert_port_list(v, "port"),
        "SRC-PORT" => convert_port_list(v, "src_port"),
        // `geo(LAN)` / `geo(PRIVATE)` compile to the built-in private ranges.
        "GEOIP" => (!v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
            .then(|| format!("geo({})", v.to_ascii_uppercase())),
        "IP-ASN" => {
            let stripped = v
                .strip_prefix("AS")
                .or_else(|| v.strip_prefix("as"))
                .unwrap_or(v);
            stripped.parse::<u32>().ok().map(|n| format!("asn({n})"))
        }
        "PROCESS-NAME" => is_plain_arg(v).then(|| format!("process({v})")),
        "NETWORK" | "PROTOCOL" if v.eq_ignore_ascii_case("tcp") => Some("tcp".to_owned()),
        "NETWORK" | "PROTOCOL" if v.eq_ignore_ascii_case("udp") => Some("udp".to_owned()),
        "PROTOCOL" if v.eq_ignore_ascii_case("quic") => Some("udp:443".to_owned()),
        _ => None,
    }
}

/// Converts Clash/Mihomo/Surge Lisp-style logical rules like
/// `AND,((DOMAIN-SUFFIX,google.com),(DST-PORT,443)),Proxy,no-resolve` into WRL infix
/// expressions. Returns the expression, the policy, and whether `no-resolve` appeared after
/// the policy or on any inner rule.
fn parse_foreign_logical<'a>(line: &'a str, kind: &str) -> Option<(String, Option<&'a str>, bool)> {
    let (_, after_kind) = line.split_once(',')?;
    let trimmed = after_kind.trim();
    let trimmed = trimmed.strip_prefix('(')?;
    let mut depth = 1usize;
    let mut end_paren = None;
    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    end_paren = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = end_paren?;
    let body = &trimmed[..end];
    let tail = trimmed[end + 1..].trim();
    let mut action = None;
    let mut no_resolve = false;
    if !tail.is_empty() {
        for (i, field) in tail
            .strip_prefix(',')?
            .split(',')
            .map(str::trim)
            .enumerate()
        {
            if field.eq_ignore_ascii_case("no-resolve") {
                no_resolve = true;
            } else if i == 0 && !field.is_empty() && !is_rule_option(field) {
                action = Some(field);
            } else {
                return None;
            }
        }
    }
    let expr = convert_logical_group(kind, body, &mut no_resolve, 0)?;
    Some((expr, action, no_resolve))
}

fn convert_logical_group(
    op: &str,
    body: &str,
    no_resolve: &mut bool,
    nest: usize,
) -> Option<String> {
    if nest >= MAX_EXPR_DEPTH {
        return None;
    }
    let mut items = Vec::new();
    let mut depth = 0usize;
    let mut item_start = None;
    let mut after_item = false;
    for (idx, ch) in body.char_indices() {
        match ch {
            '(' => {
                if depth == 0 {
                    if after_item {
                        return None;
                    }
                    item_start = Some(idx + 1);
                }
                depth += 1;
            }
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0
                    && let Some(start) = item_start.take()
                {
                    after_item = true;
                    let inner = body[start..idx].trim();
                    let (k, rest) = inner.split_once(',')?;
                    let k_upper = k.trim().to_ascii_uppercase();
                    if matches!(k_upper.as_str(), "AND" | "OR" | "NOT") {
                        let nested_inner = rest.trim().strip_prefix('(')?.strip_suffix(')')?;
                        items.push(convert_logical_group(
                            &k_upper,
                            nested_inner,
                            no_resolve,
                            nest + 1,
                        )?);
                    } else {
                        let mut fields = rest.split(',').map(str::trim);
                        let value = fields.next().unwrap_or("");
                        for field in fields {
                            if !field.eq_ignore_ascii_case("no-resolve") {
                                return None;
                            }
                            *no_resolve = true;
                        }
                        items.push(convert_foreign_predicate(&k_upper, value)?);
                    }
                }
            }
            ',' if depth == 0 && after_item => after_item = false,
            _ if depth == 0 && !ch.is_whitespace() => return None,
            _ => {}
        }
    }
    if !after_item || depth != 0 {
        return None;
    }
    match (op, items.len()) {
        (_, 0) => None,
        // `NOT` negates exactly one rule; Clash refuses more, so must the importer.
        ("NOT", 1) => Some(format!("!({})", items[0])),
        ("AND", _) => Some(format!("({})", items.join(" && "))),
        ("OR", _) => Some(format!("({})", items.join(" || "))),
        _ => None,
    }
}

mod xray;

fn append_json_fallback(out: &mut ImportedRules, targets: &mut Targets, value: &serde_json::Value) {
    if let Some(name) = value
        .as_str()
        .filter(|s| !s.trim().is_empty() && !s.contains(['\r', '\n']))
    {
        let id = targets.id(Some(name));
        let _ = writeln!(out.body, "rule default -> {}", targets.name(id));
        out.has_default = true;
        out.other_rules += 1;
    } else if value != "" {
        out.skip("invalid-final");
    }
}

fn import_json_rules(input: &str, opts: &ImportOptions<'_>) -> ImportedRules {
    let mut out = ImportedRules {
        format: "sing-box-json",
        ..ImportedRules::default()
    };
    let mut targets = Targets::new(opts.default_action, opts.policy);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(input) else {
        out.skip("INVALID-JSON");
        return out;
    };

    let xray = val.get("routing");
    let route = xray.or_else(|| val.get("route"));
    let mut no_resolve = opts.no_resolve;
    if let Some(routing) = xray {
        out.format = "xray-json";
        match xray::skip_dns(routing) {
            Ok(skip) => no_resolve |= skip,
            Err(reason) => {
                out.skip(reason);
                return out;
            }
        }
    }
    let root = route.unwrap_or(&val);
    let rules_arr = root
        .get("rules")
        .and_then(serde_json::Value::as_array)
        .or_else(|| val.as_array());
    if rules_arr.is_none()
        && (root.get("rules").is_some() || route.is_none() || root.get("final").is_none())
    {
        out.skip("UNRECOGNIZED-JSON");
        return out;
    }

    let mut namer = SetNamer::new(opts.set_prefix);
    for item in rules_arr.into_iter().flatten() {
        let Some(obj) = item.as_object() else {
            out.skip("UNRECOGNIZED");
            continue;
        };
        let requested = if xray.is_some() {
            obj.get("outboundTag")
                .and_then(serde_json::Value::as_str)
                .filter(|tag| !tag.trim().is_empty() && !tag.contains(['\r', '\n']))
                .map(|tag| Some(tag.to_owned()))
                .ok_or_else(|| "outboundTag".to_owned())
        } else {
            singbox_target(obj)
        };
        let target = match requested {
            Ok(raw) => targets.id(raw.as_deref()),
            Err(action) => {
                out.skip(&format!("action:{action}"));
                continue;
            }
        };
        let mut sink = JsonRuleSink {
            namer: &mut namer,
            sets: String::new(),
            regex_skips: 0,
            sets_made: 0,
            entries: 0,
        };
        let predicate = if xray.is_some() {
            xray::predicate(obj, &mut sink)
        } else {
            singbox_rule_expr(obj, &mut sink)
        };
        match predicate {
            // A rule's destinations stay together: past `max_entries` the whole rule is left
            // out (it only ever narrows what the list matches).
            Ok(_) if out.entries + sink.entries > opts.max_entries => {
                out.dropped += sink.entries;
            }
            Ok(expr) => {
                out.body.push_str(&sink.sets);
                let suffix = if no_resolve { " @no-resolve" } else { "" };
                let _ = writeln!(out.body, "rule {expr} -> {}{suffix}", targets.name(target));
                if sink.entries == 0 {
                    out.other_rules += 1;
                }
                out.entries += sink.entries;
                out.sets += sink.sets_made;
                for _ in 0..sink.regex_skips {
                    out.skip("domain_regex");
                }
            }
            Err(field) => out.skip(&field),
        }
    }
    // A provider cannot replace the enclosing document's default route.
    if opts.policy.is_none()
        && let Some(route) = route
    {
        let fallback = if xray.is_some() {
            val.pointer("/outbounds/0/tag")
        } else {
            route.get("final")
        };
        if let Some(value) = fallback {
            append_json_fallback(&mut out, &mut targets, value);
        }
    }
    out
}

type JsonMap = serde_json::Map<String, serde_json::Value>;

/// The final action of a sing-box rule (its outbound, `reject` or `reject(drop)`). Non-final
/// actions (`sniff`, `resolve`, `hijack-dns`, `route-options`) cannot become a WRL route and
/// are reported as `Err(action)`.
fn singbox_target(obj: &JsonMap) -> Result<Option<String>, String> {
    let outbound = obj.get("outbound").and_then(serde_json::Value::as_str);
    if obj.contains_key("outbound")
        && outbound.is_none_or(|s| s.trim().is_empty() || s.contains(['\r', '\n']))
    {
        return Err("outbound".into());
    }
    match obj.get("action").and_then(serde_json::Value::as_str) {
        None | Some("route") => Ok(outbound.map(str::to_owned)),
        Some("reject") => Ok(Some(
            if obj.get("method").and_then(serde_json::Value::as_str) == Some("drop") {
                "reject(drop)"
            } else {
                "reject"
            }
            .to_owned(),
        )),
        Some(other) => Err(other.to_owned()),
    }
}

fn validate_json_filters(obj: &JsonMap) -> Result<(), String> {
    let logical = obj.get("type").is_some_and(|v| v == "logical");
    for (key, value) in obj {
        let valid = match key.as_str() {
            "type" => value == "default" || logical,
            "invert" => value.is_boolean(),
            "action" | "method" | "outbound" => value.is_string(),
            "rules" => logical && value.is_array(),
            "mode" => logical && (value == "and" || value == "or"),
            _ if logical => false,
            "ip_is_private" => value.is_boolean(),
            "port" | "source_port" => {
                value.is_u64()
                    || value
                        .as_array()
                        .is_some_and(|a| !a.is_empty() && a.iter().all(serde_json::Value::is_u64))
            }
            _ => {
                value.is_string()
                    || value.as_array().is_some_and(|a| {
                        !a.is_empty() && a.iter().all(serde_json::Value::is_string)
                    })
            }
        };
        if !valid {
            return Err(key.clone());
        }
    }
    Ok(())
}

fn json_strings(v: &serde_json::Value) -> Vec<&str> {
    match v {
        serde_json::Value::String(s) => vec![s.as_str()],
        serde_json::Value::Array(arr) => arr.iter().filter_map(serde_json::Value::as_str).collect(),
        _ => Vec::new(),
    }
}

fn or_group(alts: Vec<String>) -> Option<String> {
    match alts.len() {
        0 => None,
        1 => alts.into_iter().next(),
        _ => Some(format!("({})", alts.join(" || "))),
    }
}

/// Sets a sing-box rule needs, written just before the rule that uses them.
struct JsonRuleSink<'n, 'p> {
    namer: &'n mut SetNamer<'p>,
    sets: String,
    regex_skips: usize,
    sets_made: usize,
    /// Destination items (domains, keywords, CIDRs) the rule carries.
    entries: usize,
}

/// Translates one sing-box rule with sing-box's own grouping:
/// `(domain || domain_suffix || domain_keyword || ip_cidr || ip_is_private) && (port ||
/// port_range) && (source_ip_cidr) && (source_port || source_port_range) && network &&
/// process_name`, honouring `invert` and nested `logical` rules. A leading `.` in
/// `domain_suffix` means subdomains only. Large destination groups go into a `set`.
/// `domain_regex` alternatives are dropped and counted when other destinations remain and
/// the rule is not inverted (dropping an alternative then only narrows the rule); otherwise,
/// and for any field WRL cannot evaluate, the rule is refused whole (`Err(field)`).
#[allow(clippy::too_many_lines)]
fn singbox_rule_expr(obj: &JsonMap, sink: &mut JsonRuleSink<'_, '_>) -> Result<String, String> {
    singbox_rule_expr_depth(obj, sink, 0)
}

#[allow(clippy::too_many_lines)]
fn singbox_rule_expr_depth(
    obj: &JsonMap,
    sink: &mut JsonRuleSink<'_, '_>,
    depth: usize,
) -> Result<String, String> {
    const KNOWN: &[&str] = &[
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "ip_cidr",
        "ip_is_private",
        "port",
        "port_range",
        "source_ip_cidr",
        "source_port",
        "source_port_range",
        "network",
        "process_name",
        "invert",
        "outbound",
        "action",
        "method",
        "type",
        "mode",
        "rules",
    ];
    if depth >= MAX_EXPR_DEPTH {
        return Err("nesting_depth".to_owned());
    }
    if let Some(field) = obj.keys().find(|k| !KNOWN.contains(&k.as_str())) {
        return Err(field.clone());
    }
    // Never silently drop a malformed AND constraint and broaden the rule.
    validate_json_filters(obj)?;
    let invert = obj
        .get("invert")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let wrap = |e: String| if invert { format!("!{e}") } else { e };

    if obj.get("type").and_then(serde_json::Value::as_str) == Some("logical") {
        let joiner = if obj.get("mode").and_then(serde_json::Value::as_str) == Some("or") {
            " || "
        } else {
            " && "
        };
        let mut subs = Vec::new();
        for r in obj
            .get("rules")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| "rules".to_owned())?
        {
            let sub = r.as_object().ok_or_else(|| "rules".to_owned())?;
            let skipped = sink.regex_skips;
            subs.push(singbox_rule_expr_depth(sub, sink, depth + 1)?);
            if invert && sink.regex_skips != skipped {
                return Err("domain_regex".into());
            }
        }
        if subs.is_empty() {
            return Err("rules".to_owned());
        }
        return Ok(wrap(format!("({})", subs.join(joiner))));
    }

    let field = |name: &str| obj.get(name).map(json_strings).unwrap_or_default();
    let bad = |name: &str| Err(name.to_owned());

    let mut dest: Vec<ListEntry> = Vec::new();
    for d in field("domain") {
        let Ok(parsed) = Domain::parse(d) else {
            return bad("domain");
        };
        dest.push(ListEntry::new(EntryKind::Exact, parsed.as_str()));
    }
    for s in field("domain_suffix") {
        let (kind, name) = match s.strip_prefix('.') {
            Some(rest) => (EntryKind::Subdomain, rest),
            None => (EntryKind::Suffix, s),
        };
        let Ok(parsed) = Domain::parse(name) else {
            return bad("domain_suffix");
        };
        dest.push(ListEntry::new(kind, parsed.as_str()));
    }
    for k in field("domain_keyword") {
        let Some(k) = plain_token(k, false) else {
            return bad("domain_keyword");
        };
        dest.push(ListEntry::new(EntryKind::Keyword, k));
    }
    for c in field("ip_cidr") {
        let Some(c) = normalize_cidr(c) else {
            return bad("ip_cidr");
        };
        dest.push(ListEntry::new(EntryKind::Cidr, c));
    }
    if obj
        .get("ip_is_private")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        dest.extend(
            PRIVATE_CIDRS
                .iter()
                .map(|c| ListEntry::new(EntryKind::Cidr, *c)),
        );
    }
    let regexes = field("domain_regex").len();
    if regexes > 0 {
        if invert || dest.is_empty() {
            return bad("domain_regex");
        }
        sink.regex_skips += regexes;
    }

    let ports = |single: &str, range: &str, func: &str| -> Result<Vec<String>, String> {
        let mut alts = Vec::new();
        if let Some(v) = obj.get(single) {
            let values: Vec<u64> = match v {
                serde_json::Value::Number(n) => n.as_u64().into_iter().collect(),
                serde_json::Value::Array(a) => {
                    a.iter().filter_map(serde_json::Value::as_u64).collect()
                }
                _ => Vec::new(),
            };
            for p in values {
                let p = u16::try_from(p)
                    .ok()
                    .filter(|p| *p > 0)
                    .ok_or_else(|| single.to_owned())?;
                alts.push(format!("{func}({p})"));
            }
        }
        for r in field(range) {
            let (lo, hi) = r.split_once(':').ok_or_else(|| range.to_owned())?;
            let lo = if lo.is_empty() { "1" } else { lo };
            let hi = if hi.is_empty() { "65535" } else { hi };
            let (lo, hi) =
                parse_port_range(&format!("{lo}-{hi}"), 0).map_err(|_| range.to_owned())?;
            alts.push(format!("{func}({lo}..{hi})"));
        }
        Ok(alts)
    };

    sink.entries += dest.len();
    let mut groups: Vec<String> = Vec::new();
    if dest.len() > SINGBOX_INLINE_MAX || dest.iter().any(|e| e.wrl_predicate().is_none()) {
        let name = sink.namer.next("singbox");
        write_set(&mut sink.sets, &name, &dest, &[]);
        sink.sets_made += 1;
        groups.push(format!("set({name})"));
    } else {
        groups.extend(or_group(
            dest.iter().filter_map(ListEntry::wrl_predicate).collect(),
        ));
    }
    groups.extend(or_group(ports("port", "port_range", "port")?));
    let mut src = Vec::new();
    for c in field("source_ip_cidr") {
        if !is_valid_cidr(c) {
            return bad("source_ip_cidr");
        }
        src.push(format!("src_ip({c})"));
    }
    groups.extend(or_group(src));
    groups.extend(or_group(ports(
        "source_port",
        "source_port_range",
        "src_port",
    )?));
    let mut nets = Vec::new();
    for n in field("network") {
        match NetworkKind::parse(n) {
            Some(kind) => nets.push(kind.as_str().to_owned()),
            None => return bad("network"),
        }
    }
    groups.extend(or_group(nets));
    let mut procs = Vec::new();
    for p in field("process_name") {
        if !is_plain_arg(p) {
            return bad("process_name");
        }
        procs.push(format!("process({p})"));
    }
    groups.extend(or_group(procs));

    if groups.is_empty() {
        return Err("empty-rule".to_owned());
    }
    let expr = if groups.len() == 1 {
        groups.remove(0)
    } else {
        format!("({})", groups.join(" && "))
    };
    Ok(wrap(expr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action_of(engine: &WrlEngine, host: &str, port: u16, net: NetworkKind) -> Option<WrlAction> {
        match engine.decide(&WrlQuery::simple(host, port, net)) {
            WrlDecisionOutcome::Matched(m) => Some(m.action),
            _ => None,
        }
    }

    #[test]
    fn compiles_evaluates_lints_and_verifies_expectations() {
        let script = r"
            version 1
            set private_net = [ 10.0.0.0/8, 192.168.0.0/16, ::1/128 ]
            set ai = [ suffix(openai.com), suffix(anthropic.com), domain(claude.ai) ]

            rule ip(private_net) @no-resolve                        -> direct
            rule domain(www.google.com) && udp:443                  -> reject(quic)
            rule (set(ai) || keyword(gemini)) && !tcp:22            -> AI @dns(fake)
            rule sni(github.com) || suffix(github.com)              -> Proxy @dns(fake)
            rule suffix(example.com)                                -> direct
            rule domain(sub.example.com)                            -> Proxy
            rule default                                            -> Proxy

            expect www.google.com:443/udp                           -> reject(quic)
            expect api.openai.com:443/tcp                           -> AI
            expect 192.168.1.10:80/tcp                              -> direct
            expect claude.ai:22/tcp                                 -> Proxy
        ";

        let engine = WrlEngine::compile(script).unwrap();
        let rep = engine.report();
        assert_eq!(rep.passed_expectations, 4);
        // Linter must catch that `domain(sub.example.com)` is shadowed by earlier `suffix(example.com)`!
        assert!(
            rep.diagnostics
                .iter()
                .any(|d| d.code == "W003" && d.message.contains("sub.example.com"))
        );

        // Verify SNI sniffing route on literal IP connection
        let mut q = WrlQuery::simple("140.82.121.4", 443, NetworkKind::Tcp);
        q.sni = Some("api.github.com");
        let expl = engine.explain(&q);
        assert!(matches!(
            expl.outcome,
            WrlDecisionOutcome::Matched(ref m) if m.action == WrlAction::Proxy("Proxy".into())
        ));
    }

    #[test]
    fn imports_clash_qx_adguard_and_singbox_cleanly() {
        let clash = r"
            rules:
              - DOMAIN-SUFFIX,google.com,Proxy
              - AND,((DOMAIN-SUFFIX,youtube.com),(DST-PORT,443),(NETWORK,UDP)),REJECT
              - OR,((DOMAIN-KEYWORD,openai),(AND,((DOMAIN-SUFFIX,anthropic.com),(NOT,((DST-PORT,22)))))),AI
              - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
              - HOST-SUFFIX,ad.doubleclick.net,REJECT
              - HOST-KEYWORD,adservice,REJECT
              - ||tracker.example.org^
              - 0.0.0.0 metrics.bad.example
              - FINAL,Proxy
        ";
        let res = import_foreign_rules(clash, "Proxy");
        assert_eq!(res.imported_rules, 9);
        let engine = WrlEngine::compile(&res.wrl).unwrap();
        assert_eq!(
            action_of(&engine, "www.youtube.com", 443, NetworkKind::Udp),
            Some(WrlAction::Reject)
        );
        assert_eq!(
            action_of(&engine, "a.tracker.example.org", 443, NetworkKind::Tcp),
            Some(WrlAction::RejectDrop)
        );
        assert_eq!(
            action_of(&engine, "api.anthropic.com", 443, NetworkKind::Tcp),
            Some(WrlAction::Proxy("AI".into()))
        );
        assert_eq!(
            action_of(&engine, "api.anthropic.com", 22, NetworkKind::Tcp),
            Some(WrlAction::Proxy("Proxy".into()))
        );
        assert_eq!(
            action_of(&engine, "metrics.bad.example", 443, NetworkKind::Tcp),
            Some(WrlAction::RejectDrop)
        );

        // Lint diagnostic coverage: missing version (W001), unreachable after default (W002),
        // ip + @dns(fake) leak hazard (W005), unused set (W006)
        let lint_script = r"
            set unused_group = [ suffix(nowhere.invalid) ]
            rule ip(10.0.0.0/8) -> Proxy @dns(fake)
            rule default -> direct
            rule domain(dead.example) -> reject
        ";
        let linted = WrlEngine::compile(lint_script).unwrap();
        let codes: Vec<&str> = linted.report().diagnostics.iter().map(|d| d.code).collect();
        assert!(codes.contains(&"W001"), "missing W001: {codes:?}");
        assert!(codes.contains(&"W002"), "missing W002: {codes:?}");
        assert!(codes.contains(&"W005"), "missing W005: {codes:?}");
        assert!(codes.contains(&"W006"), "missing W006: {codes:?}");

        let singbox = r#"{
            "route": {
                "rules": [
                    {"domain_suffix": ["openai.com", "chatgpt.com"], "outbound": "AI"},
                    {"ip_cidr": ["10.0.0.0/8"], "outbound": "direct"}
                ]
            }
        }"#;
        let sb_res = import_foreign_rules(singbox, "Proxy");
        assert_eq!(sb_res.detected_format, "sing-box-json");
        let sb_engine = WrlEngine::compile(&sb_res.wrl).unwrap();
        assert_eq!(
            action_of(&sb_engine, "api.chatgpt.com", 443, NetworkKind::Tcp),
            Some(WrlAction::Proxy("AI".into()))
        );
    }

    #[test]
    fn sticky_and_keepalive_modifiers_parse_and_propagate() {
        let script = r"
            version 1
            rule suffix(anthropic.com) -> Proxy @sticky @keepalive
            rule suffix(example.com) @sticky -> Proxy
        ";
        let engine = WrlEngine::compile(script).unwrap();
        match engine.decide(&WrlQuery::simple(
            "api.anthropic.com",
            443,
            NetworkKind::Tcp,
        )) {
            WrlDecisionOutcome::Matched(m) => {
                assert_eq!(m.action, WrlAction::Proxy("Proxy".into()));
                assert!(m.modifiers.sticky);
                assert!(m.modifiers.keepalive);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        match engine.decide(&WrlQuery::simple("sub.example.com", 443, NetworkKind::Tcp)) {
            WrlDecisionOutcome::Matched(m) => {
                assert!(m.modifiers.sticky);
                assert!(!m.modifiers.keepalive);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }

    #[test]
    fn or_and_and_only_ask_for_dns_when_the_answer_depends_on_it() {
        let engine = WrlEngine::compile(
            "version 1\nset lan = [ 192.168.0.0/16 ]\n\
             rule ip(lan) || suffix(local) -> direct\n\
             rule ip(10.0.0.0/8) && udp -> reject\n\
             rule default -> Proxy\n",
        )
        .unwrap();
        // `suffix(local)` decides the OR without an address.
        assert_eq!(
            action_of(&engine, "nas.local", 445, NetworkKind::Tcp),
            Some(WrlAction::Direct)
        );
        // `udp` is false for TCP, so the AND is false whatever the address is.
        assert!(matches!(
            engine.decide(&WrlQuery::simple("example.org", 443, NetworkKind::Tcp)),
            WrlDecisionOutcome::ResolutionRequired { line: 3, .. }
        ));
        let mut q = WrlQuery::simple("example.org", 443, NetworkKind::Tcp);
        q.resolved_ip = Some("93.184.216.34".parse().unwrap());
        assert_eq!(
            match engine.decide(&q) {
                WrlDecisionOutcome::Matched(m) => Some(m.action),
                _ => None,
            },
            Some(WrlAction::Proxy("Proxy".into()))
        );
    }

    #[test]
    fn failed_lookup_keeps_evaluating_the_rest_of_the_layer() {
        let engine = WrlEngine::compile(
            "version 1\nrule geo(CN) -> direct\nrule suffix(blocked.example) -> Proxy\n",
        )
        .unwrap();
        let mut q = WrlQuery::simple("www.blocked.example", 443, NetworkKind::Tcp);
        assert!(matches!(
            engine.decide(&q),
            WrlDecisionOutcome::ResolutionRequired { .. }
        ));
        q.resolution_failed = true;
        assert!(matches!(
            engine.decide(&q),
            WrlDecisionOutcome::Matched(m) if m.action == WrlAction::Proxy("Proxy".into())
        ));
    }

    #[test]
    fn reject_quic_never_refuses_tcp() {
        let engine = WrlEngine::compile(
            "version 1\nrule suffix(youtube.com) -> reject(quic)\nrule default -> Proxy\n\
             expect www.youtube.com:443/udp -> reject(quic)\n\
             expect www.youtube.com:443/tcp -> Proxy\n",
        )
        .unwrap();
        assert_eq!(engine.report().passed_expectations, 2);
        assert!(engine.rejects_quic("m.youtube.com"));
    }

    #[test]
    fn builtin_actions_are_keywords_in_any_case() {
        let engine = WrlEngine::compile(
            "version 1\nrule suffix(a.example) -> Direct\nrule suffix(b.example) -> REJECT-DROP\n\
             rule suffix(c.example) -> reject-tinygif\nrule default -> \"🚀 节点选择\" @sticky\n",
        )
        .unwrap();
        assert_eq!(
            action_of(&engine, "x.a.example", 443, NetworkKind::Tcp),
            Some(WrlAction::Direct)
        );
        assert_eq!(
            action_of(&engine, "x.b.example", 443, NetworkKind::Tcp),
            Some(WrlAction::RejectDrop)
        );
        assert_eq!(
            action_of(&engine, "x.c.example", 443, NetworkKind::Tcp),
            Some(WrlAction::Reject)
        );
        assert_eq!(
            action_of(&engine, "other.example", 443, NetworkKind::Tcp),
            Some(WrlAction::Proxy("🚀 节点选择".into()))
        );
        assert_eq!(
            WrlAction::Proxy("🚀 节点选择".into()).display_wrl(),
            "\"🚀 节点选择\""
        );
        let err = WrlEngine::compile("rule suffix(a.example) -> reject(dorp)").unwrap_err();
        assert!(err.message.contains("unknown action"), "{err}");
    }

    #[test]
    fn unknown_targets_are_reported_with_their_line() {
        let src = "version 1\nrule suffix(a.example) -> Streaming\nrule suffix(b.example) -> Proxy\nrule default -> Typo\n";
        let engine = WrlEngine::compile_with_targets(src, |name| name == "Streaming").unwrap();
        let unknown: Vec<usize> = engine
            .diagnostics()
            .iter()
            .filter(|d| d.code == "W007")
            .map(|d| d.line)
            .collect();
        assert_eq!(unknown, vec![4]);
    }

    #[test]
    fn multi_line_sets_and_validated_items() {
        let engine = WrlEngine::compile(
            "version 1\nset streaming = [\n  suffix(netflix.com),   # video\n  +.nflxvideo.net\n  *.cdn.example\n  10.8.0.0/16\n]\nrule set(streaming) @no-resolve -> Proxy\nrule default -> direct\n",
        )
        .unwrap();
        assert_eq!(
            action_of(&engine, "www.netflix.com", 443, NetworkKind::Tcp),
            Some(WrlAction::Proxy("Proxy".into()))
        );
        assert_eq!(
            action_of(&engine, "a.cdn.example", 443, NetworkKind::Tcp),
            Some(WrlAction::Proxy("Proxy".into()))
        );
        assert_eq!(
            action_of(&engine, "a.b.cdn.example", 443, NetworkKind::Tcp),
            Some(WrlAction::Direct)
        );
        assert_eq!(
            action_of(&engine, "10.8.1.1", 443, NetworkKind::Tcp),
            Some(WrlAction::Proxy("Proxy".into()))
        );
        let long_label = format!("set x = [ suffix({}.example) ]", "a".repeat(70));
        assert!(WrlEngine::compile(&long_label).is_err());
        assert!(WrlEngine::compile("set x = [\n a.example\n").is_err());
    }

    #[test]
    fn linter_reports_broad_keywords_dns_cost_and_more_shadowing() {
        let engine = WrlEngine::compile(
            "version 1\nrule keyword(cn) -> direct\nrule keyword(google) -> Proxy\n\
             rule suffix(googleapis.com) -> Proxy\nrule ip(10.0.0.0/8) -> direct\n\
             rule ip(10.1.0.0/16) -> Proxy\nrule suffix(example.org) -> Proxy\nrule default -> Proxy\n",
        )
        .unwrap();
        let has = |code: &str, line: usize| {
            engine
                .diagnostics()
                .iter()
                .any(|d| d.code == code && d.line == line)
        };
        assert!(has("W008", 2), "{:?}", engine.diagnostics());
        assert!(
            has("W003", 4),
            "keyword shadows suffix: {:?}",
            engine.diagnostics()
        );
        assert!(
            has("W003", 6),
            "CIDR containment: {:?}",
            engine.diagnostics()
        );
        assert!(
            has("W009", 5),
            "IP rule before domain rules: {:?}",
            engine.diagnostics()
        );
    }

    #[test]
    fn parity_wrl_text_and_port_lists() {
        let input = "\u{feff}version\t1\r\nrule\ttcp:443/80/8000:8002 -> direct\r\nrule port(53, 5353) -> reject\nrule default -> Proxy\nexpect\tdemo.test:8001/tcp -> direct\nexpect demo.test:443/udp -> Proxy\nexpect demo.test:5353/udp -> reject";
        assert_eq!(
            WrlEngine::compile(input)
                .unwrap()
                .report()
                .passed_expectations,
            3
        );
        for bad in ["0", "80/", "1,2,,3", "70000", "3-1"] {
            assert!(WrlEngine::compile(&format!("version 1\nrule port({bad}) -> direct")).is_err());
        }
    }

    #[test]
    fn parity_imported_bond_is_a_group_and_quotes_round_trip() {
        for group in ["bond", "HK \"edge\" #1", "wan(primary)"] {
            let action = WrlAction::Proxy(group.into());
            let source = format!("version 1\nrule default -> {}", action.display_wrl());
            let engine = WrlEngine::compile(&source).unwrap();
            assert_eq!(
                action_of(&engine, "a.example", 443, NetworkKind::Tcp),
                Some(action)
            );
        }
    }

    #[test]
    fn parity_xray_json_handles_first_match_without_widening() {
        let input = r#"{"routing":{"rules":[
            {"type":"field","domain":["full:one.example","domain:two.example"],"network":"tcp","port":"443,8000-8002","outboundTag":"Media"},
            {"domain":["bad.example","geosite:cn"],"outboundTag":"direct"},
            {"ip":["192.0.2.0/24"],"outboundTag":"reject"},
            {"domain":["keyword:blocked"],"ip":["198.51.100.0/24"],"outboundTag":"reject"}
        ]},"outbounds":[{"tag":"Default"}]}"#;
        let out = import_foreign_rules(input, "Proxy");
        assert_eq!(out.detected_format, "xray-json");
        assert_eq!(out.skipped_lines, 1);
        let source = format!(
            "{}\nexpect two.example:8001/tcp -> Media\nexpect one.example:443/udp -> Default\nexpect x.one.example:443/tcp -> Default\nexpect bad.example:443/tcp -> Default\nexpect 192.0.2.5:443/tcp -> reject\nexpect blocked.example:80/tcp -> Default\nexpect blocked.example:80/tcp @ip(198.51.100.1) -> reject",
            out.wrl
        );
        let engine = WrlEngine::compile(&source).unwrap();
        assert_eq!(
            action_of(&engine, "normal.example", 443, NetworkKind::Tcp),
            Some(WrlAction::Proxy("Default".into()))
        );
        let two_pass = import_foreign_rules(
            r#"{"routing":{"domainStrategy":"IPIfNonMatch","rules":[]}}"#,
            "Proxy",
        );
        assert_eq!(two_pass.skipped_types.get("xray:domainStrategy"), Some(&1));
    }

    #[test]
    fn parity_dns_modifiers_are_unambiguous() {
        for rule in [
            "rule default @dns(proxy) -> Proxy @dns(real)",
            "rule default -> Proxy @dns(direct) @dns(real)",
        ] {
            assert!(
                WrlEngine::compile(rule)
                    .unwrap_err()
                    .message
                    .contains("conflicting")
            );
        }
        WrlEngine::compile("rule default @dns(proxy) -> Proxy @dns(proxy)").unwrap();
        let nested = r#"{"rules":[{"type":"logical","mode":"and","invert":true,"rules":[{"domain_regex":["test"],"domain":"a.example"}]}]}"#;
        let out = import_foreign_rules(nested, "Proxy");
        assert_eq!((out.imported_rules, out.skipped_lines), (0, 1));
    }

    #[test]
    fn parity_json_fallback_and_invalid_filters() {
        let input = r#"{"route":{"rules":[{"domain":"bad.test","port":"443","outbound":"direct"},{"domain":"bad.test","network":[42],"outbound":"direct"}],"final":"Home"}}"#;
        let out = import_foreign_rules(input, "Proxy");
        assert_eq!(out.skipped_lines, 2);
        let engine = WrlEngine::compile(&out.wrl).unwrap();
        assert_eq!(
            action_of(&engine, "bad.test", 80, NetworkKind::Tcp),
            Some(WrlAction::Proxy("Home".into()))
        );
        assert_eq!(
            import_foreign_rules(r#"{"random":[]}"#, "Proxy").skipped_lines,
            1
        );
        let mut list = ImportOptions::new("Proxy");
        list.policy = Some("direct");
        assert!(!import_rules(input, &list).has_default);
    }

    #[test]
    fn expectations_never_query_dns_and_accept_an_address() {
        let src = "version 1\nrule geo(CN) -> direct\nrule ip(1.2.3.0/24) -> reject\nrule default -> Proxy\n\
                   expect example.cn:443/tcp @ip(1.2.3.4) -> reject\nexpect [::1]:80/tcp -> Proxy\n\
                   expect example.cn -> Proxy\n";
        let engine = WrlEngine::compile(src).unwrap();
        assert_eq!(engine.report().passed_expectations, 3);
        let err = WrlEngine::compile(
            "version 1\nrule ip(1.2.3.0/24) -> reject\nrule default -> Proxy\nexpect example.cn -> reject\n",
        )
        .unwrap_err();
        assert!(err.message.contains("@ip("), "{err}");
    }

    #[test]
    fn modules_compile_independently() {
        let bundle = "version 1\n# module: Ads\nset ads = [ suffix(ads.example) ]\nrule set(ads) -> reject(drop)\n\
                      # module: Broken\nrule suffix( -> direct\n# module: Again\nset ads = [ suffix(more.example) ]\nrule set(ads) -> direct\n";
        let modules = WrlEngine::compile_modules(bundle);
        assert_eq!(modules.len(), 3);
        assert!(modules[0].engine.is_ok());
        assert_eq!(modules[1].engine.as_ref().unwrap_err().line, 6);
        assert!(
            modules[2].engine.is_ok(),
            "same set name in another module is fine"
        );
    }

    #[test]
    fn importer_output_always_compiles_and_reports_what_it_skipped() {
        let clash = "rules:\n  - DOMAIN-SUFFIX,google.com,🚀 节点选择\n  - RULE-SET,proxy_list,Proxy\n\
                     \x20 - GEOSITE,cn,DIRECT\n  - DOMAIN,bad host,DIRECT\n  - DST-PORT,80/443,Proxy\n\
                     \x20 - RULE-SET,https://example.invalid/x.list,Proxy,update-interval=86400\n  - MATCH,DIRECT\n";
        let res = import_foreign_rules(clash, "Proxy");
        let engine = WrlEngine::compile(&res.wrl).unwrap_or_else(|e| panic!("{e}\n{}", res.wrl));
        assert_eq!(
            action_of(&engine, "www.google.com", 443, NetworkKind::Tcp),
            Some(WrlAction::Proxy("🚀 节点选择".into()))
        );
        assert_eq!(res.skipped_types.get("RULE-SET"), Some(&2));
        assert_eq!(res.skipped_types.get("GEOSITE"), Some(&1));
        assert_eq!(res.skipped_types.get("DOMAIN"), Some(&1));

        // A Surge module starts with `[Rule]`, which is not JSON.
        let module = "[Rule]\nDOMAIN-SUFFIX,example.com,DIRECT\n";
        assert_eq!(import_foreign_rules(module, "Proxy").imported_rules, 1);
    }

    #[test]
    fn singbox_import_follows_singbox_grouping() {
        let json = r#"{"route":{"rules":[
            {"domain":["claude.ai"],"domain_suffix":["anthropic.com"],"port":[443],"outbound":"AI"},
            {"ip_is_private":true,"outbound":"direct"},
            {"type":"logical","mode":"and","rules":[{"network":"udp"},{"port":443}],"action":"reject"},
            {"protocol":"dns","action":"hijack-dns"},
            {"rule_set":"geosite-cn","outbound":"direct"},
            {"domain_suffix":["corp.example"],"invert":true,"outbound":"Proxy"}
        ]}}"#;
        let res = import_foreign_rules(json, "Proxy");
        let engine = WrlEngine::compile(&res.wrl).unwrap_or_else(|e| panic!("{e}\n{}", res.wrl));
        // domain OR suffix, AND port: both alternatives match on 443.
        assert_eq!(
            action_of(&engine, "claude.ai", 443, NetworkKind::Tcp),
            Some(WrlAction::Proxy("AI".into()))
        );
        assert_eq!(
            action_of(&engine, "api.anthropic.com", 443, NetworkKind::Tcp),
            Some(WrlAction::Proxy("AI".into()))
        );
        assert_eq!(
            action_of(&engine, "192.168.1.5", 80, NetworkKind::Tcp),
            Some(WrlAction::Direct)
        );
        assert_eq!(
            action_of(&engine, "1.1.1.1", 443, NetworkKind::Udp),
            Some(WrlAction::Reject)
        );
        assert_eq!(res.skipped_types.get("action:hijack-dns"), Some(&1));
        assert_eq!(res.skipped_types.get("rule_set"), Some(&1));
        // Destinations count as entries, like list lines: 2 names + 13 private prefixes + the
        // inverted suffix, plus the logical rule that has no destinations.
        assert_eq!(res.imported_rules, 17);

        // A budget cuts whole rules, never part of one rule's destinations.
        let json = r#"{"rules":[{"domain":["a.example","b.example"]},{"domain":["c.example","d.example"]}]}"#;
        let cut = import_rules(
            json,
            &ImportOptions {
                max_entries: 3,
                ..ImportOptions::new("Proxy")
            },
        );
        assert_eq!((cut.entries, cut.dropped), (2, 2));
        assert!(!cut.body.contains("c.example"), "{}", cut.body);
    }

    fn random_expr(
        next: &mut impl FnMut(usize) -> usize,
        atoms: &dyn Fn() -> Vec<Expr>,
        depth: usize,
    ) -> Expr {
        let pick = if depth == 0 { 0 } else { next(4) };
        match pick {
            0 => atoms().swap_remove(next(9)),
            1 => Expr::Not(Box::new(random_expr(next, atoms, depth - 1))),
            2 => Expr::And(
                Box::new(random_expr(next, atoms, depth - 1)),
                Box::new(random_expr(next, atoms, depth - 1)),
            ),
            _ => Expr::Or(
                Box::new(random_expr(next, atoms, depth - 1)),
                Box::new(random_expr(next, atoms, depth - 1)),
            ),
        }
    }

    #[test]
    fn keyword_index_explains_like_an_in_order_scan() {
        use std::fmt::Write as _;
        let mut seed = 0x7a3d_19c5_e2b4_6f81_u64;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let words = ["cdn", "video", "ads", "track", "api", "img", "edge", "x"];
        let labels = [
            "a", "cdn1", "videos", "ads-x", "tracker", "img", "edge", "example",
        ];
        let mut compared = 0usize;
        for _ in 0..80 {
            let mut src = String::from("version 1\n");
            for _ in 0..(5 + next(25)) {
                let w = words[next(words.len())];
                let l = labels[next(labels.len())];
                let _ = match next(8) {
                    0..=2 => writeln!(src, "rule keyword({w}) -> reject"),
                    3 => writeln!(src, "rule suffix({l}.com) -> direct"),
                    4 => writeln!(src, "rule domain({l}.{w}.net) -> direct"),
                    5 => writeln!(src, "rule ip(10.0.0.0/8) -> direct"),
                    6 => writeln!(src, "rule ip(10.0.0.0/8) @no-resolve -> reject"),
                    _ => writeln!(src, "rule keyword({w}) && tcp:443 -> Proxy"),
                };
            }
            src.push_str("rule default -> direct\n");
            let Ok(engine) = WrlEngine::compile(&src) else {
                continue;
            };
            let mut reference = engine.clone();
            reference
                .general_indices
                .extend(reference.keyword_indices.iter().copied());
            reference.general_indices.sort_unstable();
            reference.keyword_indices = Box::default();
            reference.keyword_index = KeywordAutomaton::default();
            assert_eq!(
                engine.report().general_rules,
                reference.report().general_rules
            );
            for _ in 0..60 {
                let host = match next(6) {
                    0 => "10.1.2.3".to_owned(),
                    1 => "203.0.113.5".to_owned(),
                    _ => format!(
                        "{}.{}{}.{}",
                        labels[next(labels.len())],
                        words[next(words.len())],
                        labels[next(labels.len())],
                        ["com", "net"][next(2)]
                    ),
                };
                for (port, network) in [(443, NetworkKind::Tcp), (80, NetworkKind::Udp)] {
                    let query = WrlQuery::simple(&host, port, network);
                    assert_eq!(
                        format!("{:?}", engine.explain(&query)),
                        format!("{:?}", reference.explain(&query)),
                        "{host}:{port} in\n{src}"
                    );
                    compared += 1;
                }
            }
        }
        assert!(compared > 5_000, "{compared}");
    }

    /// A random WRL expression over every predicate kind, as source text.
    fn random_expr_text(next: &mut impl FnMut(usize) -> usize, depth: usize) -> String {
        const ATOMS: [&str; 17] = [
            "domain(a.example.com)",
            "domain(example.com)",
            "suffix(example.com)",
            "suffix(b.example.com)",
            "suffix(video.example)",
            "suffix(com)",
            "keyword(exam)",
            "glob(*.video.*)",
            "ip(10.0.0.0/8)",
            "geo(cn)",
            "asn(13335)",
            "tcp",
            "udp:443",
            "port(80)",
            "set(media)",
            "sni(example.com)",
            "src_ip(192.168.0.0/16)",
        ];
        match if depth == 0 { 0 } else { next(5) } {
            0 | 1 => ATOMS[next(ATOMS.len())].to_owned(),
            2 => format!("!({})", random_expr_text(next, depth - 1)),
            3 => format!(
                "({} && {})",
                random_expr_text(next, depth - 1),
                random_expr_text(next, depth - 1)
            ),
            _ => format!(
                "({} || {})",
                random_expr_text(next, depth - 1),
                random_expr_text(next, depth - 1)
            ),
        }
    }

    #[test]
    fn domain_guarded_rules_explain_like_an_in_order_scan() {
        use std::fmt::Write as _;
        let mut seed = 0x51d0_7c3a_9e2b_4f17_u64;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let header = "version 1\nset media = [ suffix(video.example), 192.0.2.0/24 ]\n";
        // More rules under one name than a query collects: every guarded rule is scanned.
        let mut sources = vec![format!(
            "{header}{}rule default -> direct\n",
            "rule suffix(com) && udp -> reject\n".repeat(GUARD_HITS + 8)
        )];
        for _ in 0..150 {
            let mut src = header.to_owned();
            for _ in 0..(8 + next(30)) {
                let depth = 1 + next(3);
                let random = random_expr_text(&mut next, depth);
                let names = [
                    "domain(a.example.com)",
                    "domain(example.com)",
                    "suffix(example.com)",
                    "suffix(b.example.com)",
                    "suffix(video.example)",
                    "suffix(com)",
                ];
                let (a, b) = (names[next(6)], names[next(6)]);
                let expr = match next(3) {
                    0 => random,
                    1 => format!("({a} && {random})"),
                    _ => format!("(({a} || {b}) && {random})"),
                };
                let modifier = if next(4) == 0 { " @no-resolve" } else { "" };
                let action = ["direct", "reject"][next(2)];
                let _ = writeln!(src, "rule {expr}{modifier} -> {action}");
            }
            src.push_str("rule default -> direct\n");
            sources.push(src);
        }
        let hosts = [
            "a.example.com",
            "x.b.example.com",
            "example.com",
            "video.example",
            "x.video.example",
            "other.org",
            "com",
            "10.1.2.3",
            "192.0.2.7",
        ];
        let (mut compiled, mut guarded, mut compared) = (0usize, 0usize, 0usize);
        for src in &sources {
            let Ok(engine) = WrlEngine::compile(src) else {
                continue;
            };
            compiled += 1;
            guarded += usize::from(!engine.guarded_indices.is_empty());
            let mut reference = engine.clone();
            reference
                .general_indices
                .extend(reference.guarded_indices.iter().copied());
            reference.general_indices.sort_unstable();
            reference.guarded_indices = Box::default();
            reference.guards = FxHashMap::default();
            assert_eq!(
                engine.report().general_rules,
                reference.report().general_rules
            );
            for host in hosts {
                for sni in [None, Some("example.com")] {
                    for resolved_ip in [None, Some("10.9.9.9"), Some("192.0.2.1")] {
                        for (port, network) in [
                            (443, NetworkKind::Tcp),
                            (443, NetworkKind::Udp),
                            (80, NetworkKind::Tcp),
                        ] {
                            for resolution_failed in [false, true] {
                                let mut query = WrlQuery::simple(host, port, network);
                                query.sni = sni;
                                query.resolved_ip = resolved_ip.map(|ip| ip.parse().unwrap());
                                query.resolution_failed = resolution_failed;
                                query.geo = (next(2) == 0).then_some("CN");
                                query.src_ip =
                                    (next(2) == 0).then(|| "192.168.1.2".parse().unwrap());
                                assert_eq!(
                                    format!("{:?}", engine.explain(&query)),
                                    format!("{:?}", reference.explain(&query)),
                                    "{query:?} in\n{src}"
                                );
                                compared += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(compiled > 100 && guarded > 50, "{compiled} {guarded}");
        assert!(compared > 40_000, "{compared}");
    }

    #[test]
    fn cost_ordered_operands_evaluate_like_source_order() {
        let engine = WrlEngine::compile(
            "version 1\nset media = [ suffix(video.example), 192.0.2.0/24 ]\nrule default -> direct\n",
        )
        .expect("compiles");
        let atoms = || {
            vec![
                Expr::Port(443, 443),
                Expr::Proto(NetworkKind::Udp),
                Expr::Domain("a.example.com".into()),
                Expr::Suffix("example.com".into()),
                Expr::Keyword("exam".into()),
                Expr::Glob("*.video.*".into()),
                Expr::Ip(PrefixSet::from_cidrs(["10.0.0.0/8"]).expect("cidr")),
                Expr::Geo("cn".into()),
                Expr::SetRef(0),
            ]
        };
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let hosts = [
            "a.example.com",
            "x.video.example",
            "other.org",
            "10.1.2.3",
            "192.0.2.7",
        ];
        let resolved = [
            None,
            Some("10.9.9.9".parse().unwrap()),
            Some("192.0.2.1".parse().unwrap()),
        ];
        let mut reordered = 0usize;
        for _ in 0..400 {
            let original = random_expr(&mut next, &atoms, 4);
            let mut ordered = original.clone();
            ordered.order_operands_by_cost();
            reordered += usize::from(format!("{original:?}") != format!("{ordered:?}"));
            for host in hosts {
                for (port, network) in [
                    (443, NetworkKind::Tcp),
                    (443, NetworkKind::Udp),
                    (80, NetworkKind::Tcp),
                ] {
                    for resolved_ip in resolved {
                        for geo in [None, Some("CN")] {
                            for skip_dns in [false, true] {
                                let mut query = WrlQuery::simple(host, port, network);
                                query.resolved_ip = resolved_ip;
                                query.geo = geo;
                                let key = HostKeyRef::parse(host);
                                let ctx = EvalCtx {
                                    domain_only: false,
                                    domain: key.domain_str(),
                                    sni: None,
                                    query: &query,
                                    ip: key.ip.or(resolved_ip),
                                    tables: WrlTables::ALL,
                                };
                                assert_eq!(
                                    engine.eval_expr(&ordered, &ctx, skip_dns),
                                    engine.eval_expr(&original, &ctx, skip_dns),
                                    "{original:?} vs {ordered:?} for {host}:{port}/{network:?} ip={resolved_ip:?} geo={geo:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
        assert!(
            reordered > 100,
            "only {reordered} of 400 trees were reordered"
        );
    }

    fn decide_ip(engine: &WrlEngine, host: &str, ip: Option<&str>) -> WrlDecisionOutcome {
        let mut q = WrlQuery::simple(host, 443, NetworkKind::Tcp);
        q.resolved_ip = ip.map(|i| i.parse().unwrap());
        engine.decide(&q)
    }

    #[test]
    fn domain_and_ipcidr_lists_import_as_sets() {
        // H1: provider payloads, Surge DOMAIN-SET and HaGeZi lists used to import nothing.
        let mihomo = "payload:\n  - '+.ads.example'\n  - '.sub.example'\n  - '*.one.example'\n  - 'exact.example'\n";
        let res = import_foreign_rules(mihomo, "REJECT");
        assert_eq!(res.imported_rules, 4, "{}", res.wrl);
        assert_eq!(res.set_count, 1, "{}", res.wrl);
        let engine = WrlEngine::compile(&res.wrl).unwrap_or_else(|e| panic!("{e}\n{}", res.wrl));
        // Plain lists route to the default action, so a hit is told apart by the rule.
        let listed = |engine: &WrlEngine, h: &str| {
            matches!(decide_ip(engine, h, None),
                WrlDecisionOutcome::Matched(m) if m.rule_text.as_ref() != "rule default -> reject")
        };
        let hit = |h: &str| listed(&engine, h);
        assert!(hit("ads.example") && hit("a.ads.example"));
        assert!(hit("a.sub.example") && !hit("sub.example"), "{}", res.wrl);
        assert!(hit("a.one.example") && !hit("a.b.one.example"));
        assert!(hit("exact.example") && !hit("x.exact.example"));

        let surge = ".apex.example\nplain.example\n";
        let engine = WrlEngine::compile(&import_foreign_rules(surge, "REJECT").wrl).unwrap();
        assert!(listed(&engine, "apex.example") && !listed(&engine, "x.plain.example"));

        let hagezi = "# Syntax: Domains (without subdomains)\nad.example\n";
        let engine = WrlEngine::compile(&import_foreign_rules(hagezi, "REJECT").wrl).unwrap();
        assert!(listed(&engine, "www.ad.example"));

        let cidrs = "payload:\n  - '1.0.1.0/24'\n  - '2001:250::/30'\n";
        let res = import_foreign_rules(cidrs, "DIRECT");
        let engine = WrlEngine::compile(&res.wrl).unwrap();
        assert_eq!(
            decide_ip(&engine, "cn.example", Some("1.0.1.9")),
            WrlDecisionOutcome::Matched(WrlMatch {
                rule_index: 0,
                line: res
                    .wrl
                    .lines()
                    .position(|l| l.starts_with("rule ip(1.0.1"))
                    .unwrap()
                    + 1,
                action: WrlAction::Direct,
                modifiers: WrlModifiers::default(),
                rule_text: std::sync::Arc::from("rule ip(1.0.1.0/24) -> direct"),
            })
        );
    }

    #[test]
    fn adjacent_entries_merge_into_sets_without_changing_first_match() {
        // H2
        let mut list = String::new();
        for i in 0..20 {
            let _ = writeln!(list, "DOMAIN-SUFFIX,p{i}.example,Proxy");
        }
        list.push_str("DOMAIN,direct.p3.example,DIRECT\n");
        for i in 0..20 {
            let _ = writeln!(list, "IP-CIDR,10.{i}.0.0/16,DIRECT,no-resolve");
        }
        list.push_str("DOMAIN-SUFFIX,p3.example,REJECT\n");
        let res = import_foreign_rules(&list, "Proxy");
        assert_eq!(res.imported_rules, 42);
        assert_eq!(res.set_count, 2, "{}", res.wrl);
        assert!(res.wrl.contains("@no-resolve"), "{}", res.wrl);
        let engine = WrlEngine::compile(&res.wrl).unwrap_or_else(|e| panic!("{e}\n{}", res.wrl));
        // Proxy set, direct set (domain + no-resolve CIDRs), the reject rule, the fallback.
        assert_eq!(engine.report().rule_count, 4);
        // The proxy set comes first, so the later direct/reject rules for p3 stay shadowed.
        assert_eq!(
            action_of(&engine, "direct.p3.example", 443, NetworkKind::Tcp),
            Some(WrlAction::Proxy("Proxy".into()))
        );
        // `no-resolve` survived: an unlisted domain never waits for DNS.
        assert!(matches!(
            decide_ip(&engine, "other.example", None),
            WrlDecisionOutcome::Matched(m) if m.action == WrlAction::Proxy("Proxy".into())
        ));
        assert!(matches!(
            decide_ip(&engine, "10.5.1.1", None),
            WrlDecisionOutcome::Matched(m) if m.action == WrlAction::Direct
        ));
        // A short run stays readable, one rule per line.
        let small =
            import_foreign_rules("DOMAIN-SUFFIX,a.com,Proxy\nDOMAIN,b.com,Proxy\n", "Proxy");
        assert_eq!(small.set_count, 0);
        assert!(
            small.wrl.contains("rule suffix(a.com) -> Proxy"),
            "{}",
            small.wrl
        );
    }

    #[test]
    fn strict_import_validates_syntax_and_rejects_partial_or_empty_results() {
        for bad in [
            "",
            "GEOSITE,example,Proxy",
            "AND,((DOMAIN,a.example),junk),DIRECT",
            "AND,((DOMAIN,a.example)(NETWORK,tcp)),DIRECT",
            "AND,((DOMAIN,a.example,unknown)),DIRECT",
            "AND,((DOMAIN,a.example)),DIRECT,unknown",
            "AND,((DOMAIN,a.example))junk,DIRECT",
        ] {
            let input = if bad.is_empty() {
                String::new()
            } else {
                format!("DOMAIN,good.example,DIRECT\n{bad}")
            };
            let result = import_foreign_rules(&input, "Proxy");
            assert!(result.validate_strict().is_err(), "{bad}: {}", result.wrl);
        }
        let mut valid = import_foreign_rules("DOMAIN,a.example,DIRECT", "Proxy");
        valid.validate_strict().unwrap();
        valid.wrl.push_str("rule ???\n");
        assert!(valid.validate_strict().is_err());
    }

    #[test]
    fn no_resolve_survives_logical_rules_and_not_takes_one_rule() {
        // H3 / M5
        let list = "\
AND,((IP-CIDR,10.0.0.0/8,no-resolve),(DST-PORT,443)),DIRECT
OR,((GEOIP,CN),(DOMAIN,cn.example)),DIRECT,no-resolve
NOT,((DOMAIN,a.example),(DOMAIN,b.example)),REJECT
GEOIP,LAN,DIRECT
";
        let res = import_foreign_rules(list, "Proxy");
        assert_eq!(res.skipped_types.get("NOT"), Some(&1), "{}", res.wrl);
        assert!(
            res.wrl
                .contains("rule (ip(10.0.0.0/8) && port(443)) -> direct @no-resolve"),
            "{}",
            res.wrl
        );
        assert!(
            res.wrl
                .contains("rule (geo(CN) || domain(cn.example)) -> direct @no-resolve"),
            "{}",
            res.wrl
        );
        let engine = WrlEngine::compile(&res.wrl).unwrap_or_else(|e| panic!("{e}\n{}", res.wrl));
        // Neither rule asks for DNS; `GEOIP,LAN` needs no GeoIP data (it is a set of the
        // private prefixes, the only rule that waits for the address).
        assert!(matches!(
            decide_ip(&engine, "nas.example", None),
            WrlDecisionOutcome::ResolutionRequired { .. }
        ));
        assert_eq!(res.wrl.matches("@no-resolve").count(), 2, "{}", res.wrl);
        assert!(matches!(
            decide_ip(&engine, "nas.example", Some("192.168.1.2")),
            WrlDecisionOutcome::Matched(m) if m.action == WrlAction::Direct
        ));
    }

    #[test]
    fn adblock_imports_keep_exceptions_and_badfilter() {
        // C2
        let list = "\
[Adblock Plus 2.0]
||ads.example^
@@||ok.ads.example^
||pl.ua^
||pl.ua^$badfilter
||cdn.example^$third-party
||imp.example^$important
@@||imp.example^
127.0.0.1 localhost.localdomain
";
        let res = import_foreign_rules(list, "Proxy");
        let engine = WrlEngine::compile(&res.wrl).unwrap_or_else(|e| panic!("{e}\n{}", res.wrl));
        let act = |h: &str| action_of(&engine, h, 443, NetworkKind::Tcp);
        assert_eq!(act("x.ads.example"), Some(WrlAction::RejectDrop));
        assert_eq!(
            act("ok.ads.example"),
            Some(WrlAction::Proxy("Proxy".into()))
        );
        assert_eq!(act("pl.ua"), Some(WrlAction::Proxy("Proxy".into())));
        assert_eq!(act("cdn.example"), Some(WrlAction::Proxy("Proxy".into())));
        assert_eq!(act("imp.example"), Some(WrlAction::RejectDrop));
        assert_eq!(
            act("localhost.localdomain"),
            Some(WrlAction::Proxy("Proxy".into()))
        );
        assert_eq!(res.skipped_types.get("$third-party"), Some(&1));
        assert_eq!(res.skipped_types.get("$badfilter"), Some(&1));
    }

    #[test]
    fn voice_ip_exceptions_keep_other_ports_and_named_shared_hosts_on_their_own_routes() {
        use NetworkKind::{Tcp, Udp};
        let rules = WrlEngine::compile(r"
            version 1
            set lave_chatgpt_voice_v4 = [
                203.0.113.9/32, 203.0.113.10/32
                203.0.113.42/32
            ]
            rule (udp:3478 || tcp:443) && ip(lave_chatgpt_voice_v4) && (!glob(*) || suffix(chatgpt.com) || suffix(openai.com)) @no-resolve -> OpenAI @wan(primary) @sticky
            rule udp:3478 -> direct @wan(primary)
            rule default -> Other
        ").unwrap();
        for (net, port, fallback) in [
            (Udp, 3478, WrlAction::Direct),
            (Tcp, 443, WrlAction::Proxy("Other".into())),
        ] {
            let literal = "203.0.113.42";
            for host in [
                literal,
                "ws.chatgpt.com",
                "openai.com",
                "example.org",
                "chatgpt.com.example",
            ] {
                let mut q = WrlQuery::simple(host, port, net);
                if host != literal {
                    q.resolved_ip = Some(literal.parse().unwrap());
                }
                let WrlDecisionOutcome::Matched(m) = rules.decide(&q) else {
                    panic!("unexpected resolution for {host}");
                };
                if matches!(host, "example.org" | "chatgpt.com.example") {
                    assert_eq!(m.action, fallback);
                } else {
                    assert_eq!(m.action, WrlAction::Proxy("OpenAI".into()));
                    assert!(m.modifiers.no_resolve && m.modifiers.sticky);
                    assert_eq!(
                        m.modifiers.egress,
                        Some(WrlEgressIntent::parse_wan("primary", 0).unwrap())
                    );
                }
            }
            let mut with_sni = WrlQuery::simple(literal, port, net);
            with_sni.sni = Some("other.example");
            assert!(
                matches!(rules.decide(&with_sni), WrlDecisionOutcome::Matched(m) if m.action == fallback)
            );
            for host in ["203.0.113.41", "ws.chatgpt.com", "example.org"] {
                assert_eq!(action_of(&rules, host, port, net), Some(fallback.clone()));
            }
        }
        for (net, port) in [(Udp, 443), (Tcp, 3478), (Udp, 3479), (Tcp, 8443)] {
            assert_eq!(
                action_of(&rules, "203.0.113.9", port, net),
                Some(WrlAction::Proxy("Other".into()))
            );
        }
    }

    #[test]
    fn opt_in_voice_domains_work_without_an_ip_and_keep_other_stun_routes() {
        use NetworkKind::{Tcp, Udp};
        let rules = WrlEngine::compile(r"
            version 1
            rule domain(skip.chatgpt.com) -> Custom
            rule ip(192.168.0.0/16) @no-resolve -> direct
            set lave_chatgpt_voice_v4 = [ 203.0.113.42/32 ]
            set lave_chatgpt_voice_hosts = [ suffix(chatgpt.com), suffix(openai.com), suffix(chatgpt.livekit.cloud) ]
            rule udp:3478 && set(lave_chatgpt_voice_hosts) @no-resolve -> OpenAI @wan(primary) @sticky
            rule (udp:3478 || tcp:443) && ip(lave_chatgpt_voice_v4) && (!glob(*) || set(lave_chatgpt_voice_hosts)) @no-resolve -> OpenAI @wan(primary) @sticky
            rule udp:3478 -> direct @wan(primary)
            rule default -> Other
        ").unwrap();
        for host in [
            "chatgpt.com",
            "voice.openai.com",
            "chatgpt.livekit.cloud",
            "relay.chatgpt.livekit.cloud",
        ] {
            let mut q = WrlQuery::simple(host, 3478, Udp);
            let WrlDecisionOutcome::Matched(m) = rules.decide(&q) else {
                panic!("unexpected DNS dependency for {host}");
            };
            assert_eq!(m.action, WrlAction::Proxy("OpenAI".into()));
            assert!(m.modifiers.no_resolve && m.modifiers.sticky);
            q.resolved_ip = Some("192.168.1.2".parse().unwrap());
            assert!(
                matches!(rules.decide(&q), WrlDecisionOutcome::Matched(m) if m.action == WrlAction::Direct)
            );
            for (net, port) in [(Tcp, 443), (Udp, 443), (Tcp, 3478), (Udp, 3479)] {
                assert_eq!(
                    action_of(&rules, host, port, net),
                    Some(WrlAction::Proxy("Other".into()))
                );
            }
        }
        assert_eq!(
            action_of(&rules, "skip.chatgpt.com", 3478, Udp),
            Some(WrlAction::Proxy("Custom".into()))
        );
        for host in [
            "turn.livekit.cloud",
            "host.livekit.cloud",
            "other.livekit.cloud",
            "otherchatgpt.livekit.cloud",
            "chatgpt.com.example",
            "stun.cloudflare.com",
        ] {
            let mut q = WrlQuery::simple(host, 3478, Udp);
            q.resolved_ip = Some("203.0.113.42".parse().unwrap());
            assert!(
                matches!(rules.decide(&q), WrlDecisionOutcome::Matched(m) if m.action == WrlAction::Direct)
            );
        }
    }

    #[test]
    fn literal_ips_in_domain_lists_never_wait_for_dns() {
        // H5
        let res = import_foreign_rules("ads.example\n203.0.113.7\n", "REJECT");
        assert!(
            res.wrl
                .contains("rule ip(203.0.113.7/32) -> reject @no-resolve"),
            "{}",
            res.wrl
        );
        let engine = WrlEngine::compile(&res.wrl).unwrap_or_else(|e| panic!("{e}\n{}", res.wrl));
        assert!(matches!(
            decide_ip(&engine, "unlisted.example", None),
            WrlDecisionOutcome::Matched(m) if m.rule_text.as_ref() == "rule default -> reject"
        ));
        // In a pure address list the same address is an ordinary block.
        let res = import_foreign_rules("203.0.113.7\n", "REJECT");
        assert!(
            res.wrl.contains("rule ip(203.0.113.7/32) -> reject\n"),
            "{}",
            res.wrl
        );
    }

    #[test]
    fn singbox_suffix_dot_means_subdomains_and_big_rules_become_sets() {
        // M1
        let json = r#"{"version":2,"rules":[
            {"domain":["a.example","b.example","c.example"],"domain_suffix":[".sub.example","whole.example"],"domain_regex":["^x$"]}
        ]}"#;
        let res = import_foreign_rules(json, "Proxy");
        assert_eq!(res.set_count, 1, "{}", res.wrl);
        assert_eq!(res.skipped_types.get("domain_regex"), Some(&1));
        let engine = WrlEngine::compile(&res.wrl).unwrap_or_else(|e| panic!("{e}\n{}", res.wrl));
        assert_eq!(
            action_of(&engine, "x.sub.example", 443, NetworkKind::Tcp),
            Some(WrlAction::Proxy("Proxy".into()))
        );
        assert_eq!(engine.report().rule_count, 2);
        let only_regex = r#"{"rules":[{"domain_regex":["^x$"]}]}"#;
        assert_eq!(
            import_foreign_rules(only_regex, "Proxy")
                .skipped_types
                .get("domain_regex"),
            Some(&1)
        );
    }

    #[test]
    fn shadow_lint_stays_exact_with_indexed_keywords_and_cidrs() {
        // H2: W003 used to compare every rule with every earlier keyword and CIDR rule.
        let mut src = String::from("version 1\n");
        for i in 0..100 {
            let _ = writeln!(src, "rule keyword(kw{i:03}x) -> Proxy");
        }
        src.push_str("rule ip(10.0.0.0/8) -> direct\nrule ip(2001:db8::/32) -> direct\n");
        src.push_str("rule domain(a.kw050x.example) -> direct\n"); // shadowed by keyword
        src.push_str("rule ip(10.20.0.0/16) -> direct\n"); // shadowed by 10/8
        src.push_str("rule ip(2001:db8:1::/48) -> direct\n"); // shadowed by the /32
        src.push_str("rule ip(11.0.0.0/8) -> direct\n"); // not shadowed
        src.push_str("rule default -> direct\n");
        let engine = WrlEngine::compile(&src).unwrap();
        let shadowed: Vec<usize> = engine
            .diagnostics()
            .iter()
            .filter(|d| d.code == "W003")
            .map(|d| d.line)
            .collect();
        assert_eq!(shadowed, vec![104, 105, 106], "{:?}", engine.diagnostics());
        let msg = &engine
            .diagnostics()
            .iter()
            .find(|d| d.line == 104 && d.code == "W003")
            .unwrap()
            .message;
        assert!(msg.contains("keyword(kw050x) on line 52"), "{msg}");
    }

    #[test]
    fn sets_take_subdomain_items_and_exceptions() {
        let src = "version 1\nset s = [ subdomain(sub.example), +.ads.example, !ok.ads.example, !+.keep.ads.example ]\nrule set(s) -> reject\nrule default -> direct\n";
        let engine = WrlEngine::compile(src).unwrap();
        let act = |h: &str| action_of(&engine, h, 443, NetworkKind::Tcp);
        assert_eq!(act("a.sub.example"), Some(WrlAction::Reject));
        assert_eq!(act("sub.example"), Some(WrlAction::Direct));
        assert_eq!(act("x.ads.example"), Some(WrlAction::Reject));
        assert_eq!(act("ok.ads.example"), Some(WrlAction::Direct));
        assert_eq!(act("a.keep.ads.example"), Some(WrlAction::Direct));
        let err = WrlEngine::compile("set s = [ a.example, !10.0.0.0/8 ]\nrule set(s) -> direct\n")
            .unwrap_err();
        assert!(
            err.message.contains("exceptions take domain items"),
            "{err}"
        );
        let multi = "version 1\nset s = [\n  a.example, # first\n  10.0.0.0/8,\n  ::1\n]\nrule set(s) -> reject\nrule default -> direct\n";
        let engine = WrlEngine::compile(multi).unwrap();
        assert_eq!(
            action_of(&engine, "a.example", 443, NetworkKind::Tcp),
            Some(WrlAction::Reject)
        );
        let err =
            WrlEngine::compile("set s = [ a.example ] extra\nrule set(s) -> direct\n").unwrap_err();
        assert!(err.message.contains("after the closing ']'"), "{err}");
        let err = WrlEngine::compile("set s = [ a.example,\n b.example\n").unwrap_err();
        assert!(err.message.contains("missing its closing ']'"), "{err}");
    }

    #[test]
    fn typo_targets_geo_tables_and_inert_modifiers_are_reported() {
        // #12: built-in lookalikes never pass silently as a proxy group.
        assert_eq!(
            WrlAction::parse("Reject-Quic"),
            WrlAction::RejectQuic,
            "unambiguous spelling is the built-in"
        );
        assert_eq!(WrlAction::builtin_lookalike("direkt"), Some("direct"));
        assert_eq!(
            WrlAction::builtin_lookalike("DIRECT-DROP"),
            Some("direct or reject(drop)")
        );
        assert_eq!(WrlAction::builtin_lookalike("🚀 节点选择"), None);
        assert_eq!(WrlAction::builtin_lookalike("Directory"), None);
        let src = "version 1\nrule domain(a.example) -> direkt\nrule domain(b.example) -> DIRECT-DROP\n\
rule geo(CN) && geo(US) -> direct\nrule asn(13335) -> direct\nrule geo(LAN) -> direct\n\
rule domain(c.example) -> direct @sniff\nrule domain(d.example) -> direct @sniff\n";
        let engine = WrlEngine::compile(src).unwrap();
        let w = |code: &str| {
            engine
                .diagnostics()
                .iter()
                .filter(|d| d.code == code)
                .map(|d| (d.line, d.message.clone()))
                .collect::<Vec<_>>()
        };
        let w012 = w("W012");
        assert_eq!(w012.len(), 2, "{w012:?}");
        assert!(w012[1].1.contains("'direct or reject(drop)'"), "{w012:?}");
        let w014 = w("W014");
        assert_eq!(w014.len(), 1, "{w014:?}");
        assert!(
            w014[0].0 == 7 && w014[0].1.contains("2 rule(s)"),
            "{w014:?}"
        );
        assert!(w("W004")[0].1.contains("falls through to the next layer"));
        // With a target table the typo is an error that names the built-in.
        let with = WrlEngine::compile_with_targets(src, |_| false).unwrap();
        let w007: Vec<_> = with
            .diagnostics()
            .iter()
            .filter(|d| d.code == "W007")
            .collect();
        assert!(
            w007[0]
                .message
                .contains("did you mean the built-in 'direct'")
        );
        assert_eq!(w007[0].severity, DiagnosticSeverity::Error);
        // M4: geo(LAN) is built in; other codes need a table.
        let missing = engine.missing_tables(|c| c == "CN", false);
        let lines: Vec<_> = missing.iter().map(|d| (d.line, d.code)).collect();
        assert_eq!(lines, [(4, "W013"), (5, "W013")]);
        assert!(missing[0].message.starts_with("geo(US)"), "{missing:?}");
        assert_eq!(engine.missing_tables(|_| true, true).len(), 0);
    }
}

#[cfg(test)]
mod expr_limit_tests {
    use super::*;

    #[test]
    fn pathological_expressions_fail_to_compile_instead_of_overflowing() {
        let deep_not = format!(
            "version 1\nrule {}domain(a.com) -> direct\n",
            "!".repeat(100_000)
        );
        let err = WrlEngine::compile(&deep_not).expect_err("deep ! chain must be rejected");
        assert_eq!(err.line, 2);
        let deep_paren = format!(
            "version 1\nrule {}domain(a.com){} -> direct\n",
            "(".repeat(5_000),
            ")".repeat(5_000)
        );
        assert!(WrlEngine::compile(&deep_paren).is_err());
        let long_or = format!(
            "version 1\nrule {} -> direct\n",
            vec!["domain(a.com)"; 5_000].join(" || ")
        );
        assert!(WrlEngine::compile(&long_or).is_err());
        // Ordinary nesting still compiles.
        let ok = "version 1\nrule !(!(suffix(a.com) || domain(b.com)) && tcp) -> direct\n";
        assert!(WrlEngine::compile(ok).is_ok());
    }

    #[test]
    fn wanfuse_egress_modifiers_shorthands_lints_and_expectations() {
        let script = r"
            version 1
            rule suffix(zoom.us) && udp                         -> bond(smoothing)
            rule suffix(steamcontent.com)                       -> bond(fusion)
            rule suffix(steampowered.com)                       -> direct @wan(primary)
            rule suffix(icbc.com.cn)                            -> wan(primary) @sticky
            rule suffix(bilibili.com)                           -> wan(isp_auto)
            rule suffix(openai.com)                             -> AI @wan(ctcc) @sticky @keepalive
            rule suffix(speedtest.net)                          -> direct @wan(balance) @sticky
            rule suffix(ads.invalid)                            -> reject(drop) @wan(cucc)
            rule default                                        -> direct @wan(lowest_latency)

            expect us02web.zoom.us:8801/udp                     -> bond(smoothing)
            expect cache.steamcontent.com:443/tcp               -> bond(fusion)
            expect cdn.steampowered.com:443/tcp                 -> direct @wan(primary)
            expect ebank.icbc.com.cn:443/tcp                    -> wan(primary)
            expect api.openai.com:443/tcp                       -> AI @wan(ctcc)
        ";

        let engine = WrlEngine::compile(script).unwrap();
        let rep = engine.report();
        assert_eq!(rep.diagnostic_schema_version, WRL_DIAGNOSTIC_SCHEMA_VERSION);
        assert_eq!(rep.passed_expectations, 5);

        let codes: Vec<(&str, &str)> = rep.diagnostics.iter().map(|d| (d.code, d.key)).collect();
        assert!(
            codes.contains(&("W010", "egress_on_reject")),
            "expected W010/egress_on_reject on reject+@wan: {codes:?}"
        );
        assert!(
            codes.contains(&("W011", "balance_sticky_conflict")),
            "expected W011/balance_sticky_conflict on @wan(balance)+@sticky: {codes:?}"
        );

        match engine.decide(&WrlQuery::simple(
            "cache.steamcontent.com",
            443,
            NetworkKind::Tcp,
        )) {
            WrlDecisionOutcome::Matched(m) => {
                assert_eq!(m.action, WrlAction::Direct);
                assert_eq!(m.modifiers.egress, Some(WrlEgressIntent::BondFusion));
            }
            other => panic!("unexpected fusion outcome: {other:?}"),
        }

        match engine.decide(&WrlQuery::simple("api.openai.com", 443, NetworkKind::Tcp)) {
            WrlDecisionOutcome::Matched(m) => {
                assert_eq!(m.action, WrlAction::Proxy("AI".into()));
                assert_eq!(
                    m.modifiers.egress,
                    Some(WrlEgressIntent::WanTarget("ctcc".into()))
                );
                assert!(m.modifiers.sticky);
                assert!(m.modifiers.keepalive);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }

        let conflict = "version 1\nrule suffix(example.com) @wan(ctcc) -> bond(dwb)\n";
        assert!(WrlEngine::compile(conflict).is_err());
    }

    #[test]
    fn expects_check_source_port_dns_sticky_and_lane_together() {
        let rules = r"version 1
rule src_port(5000-5010) && udp -> direct @dns(real) @sticky @wan(primary)
rule default -> reject
expect voice.example:443/udp @src_port(5000) -> direct @dns(real) @sticky @wan(primary)
expect voice.example:443/udp @src_port(5011) -> reject
expect voice.example:443/udp -> reject
";
        assert_eq!(
            WrlEngine::compile(rules)
                .unwrap()
                .report()
                .passed_expectations,
            3
        );
        for invalid in ["0", "65536", "5000-5010", "x"] {
            assert!(
                WrlEngine::compile(
                    &rules.replace("@src_port(5000)", &format!("@src_port({invalid})"))
                )
                .is_err()
            );
        }
        let err = WrlEngine::compile(&rules.replacen("@dns(real)", "@dns(fake)", 1)).unwrap_err();
        assert!(
            err.message
                .contains("expected direct @wan(primary) @dns(real) @sticky"),
            "{}",
            err.message
        );
        assert!(err.message.contains("@dns(fake)"));
    }

    #[test]
    fn table_availability_skips_only_impossible_predicates() {
        let rules = WrlEngine::compile(
            "version 1\nrule geo(US) || asn(64512) -> reject\nrule default -> direct",
        )
        .unwrap();
        let mut q = WrlQuery::simple("www.example", 443, NetworkKind::Tcp);
        let none = WrlTables {
            has_country: &|_| false,
            has_asn: false,
        };
        assert!(matches!(
            rules.decide(&q),
            WrlDecisionOutcome::ResolutionRequired { .. }
        ));
        for tables in [
            WrlTables {
                has_country: &|code| code == "US",
                ..none
            },
            WrlTables {
                has_asn: true,
                ..none
            },
        ] {
            assert!(matches!(
                rules.decide_with_tables(&q, tables),
                WrlDecisionOutcome::ResolutionRequired { .. }
            ));
        }
        let action = |q: &WrlQuery<'_>| match rules.explain_with_tables(q, none).outcome {
            WrlDecisionOutcome::Matched(m) => m.action,
            other => panic!("{other:?}"),
        };
        assert_eq!(action(&q), WrlAction::Direct);
        q.geo = Some("US");
        assert_eq!(action(&q), WrlAction::Reject);
        q.geo = None;
        let mixed =
            WrlEngine::compile("version 1\nrule geo(US) || ip(192.0.2.0/24) -> reject").unwrap();
        assert!(matches!(
            mixed.decide_with_tables(&q, none),
            WrlDecisionOutcome::ResolutionRequired { .. }
        ));
    }

    #[test]
    fn wanfuse_legacy_quoted_targets_keep_protocol_and_check_egress() {
        let src = r#"version 1
rule suffix(zoom.us) && udp -> bond(smoothing)
rule default -> wan(primary)
expect "us02web.zoom.us:8801/udp" -> bond(smoothing)
expect "[2001:db8::1]:443/tcp" -> wan(primary)
"#;
        assert_eq!(
            WrlEngine::compile(src)
                .unwrap()
                .report()
                .passed_expectations,
            2
        );
        let err =
            WrlEngine::compile(&src.replace("udp\" -> bond(smoothing)", "udp\" -> bond(dwb)"))
                .unwrap_err();
        assert!(err.message.contains("@bond(dwb)"));
        assert!(err.message.contains("@bond(smoothing)"));
        for target in [r#""site.test"#, r#"site.test""#, r#""""#, r#""a"b""#] {
            let src = format!("version 1\nrule default -> direct\nexpect {target} -> direct");
            assert!(WrlEngine::compile(&src).is_err(), "{target}");
        }
    }

    #[test]
    fn quoted_group_names_src_cidr_reject_quic_expect_and_w003() {
        // Group name containing parentheses & numbered `#2` tag survive foreign import + compile.
        let imported = import_foreign_rules(
            "DOMAIN-SUFFIX,iepl.example,HK(IEPL)\n\
             DOMAIN-SUFFIX,tagged.example,HK #2\n\
             IP-CIDR,198.51.100.0/24,DIRECT,src\n",
            "Proxy",
        );
        let eng = WrlEngine::compile(&imported.wrl).expect("imported WRL compiles");
        assert_eq!(
            eng.decide(&WrlQuery::simple("a.iepl.example", 443, NetworkKind::Tcp)),
            WrlDecisionOutcome::Matched(WrlMatch {
                rule_index: 0,
                line: 4,
                rule_text: std::sync::Arc::from(r#"rule suffix(iepl.example) -> "HK(IEPL)""#),
                action: WrlAction::Proxy("HK(IEPL)".into()),
                modifiers: WrlModifiers::default(),
            })
        );
        match eng.decide(&WrlQuery::simple("a.tagged.example", 443, NetworkKind::Tcp)) {
            WrlDecisionOutcome::Matched(m) => {
                assert_eq!(m.action, WrlAction::Proxy("HK #2".into()));
            }
            other => panic!("expected HK #2, got {other:?}"),
        }
        // SRC-IP-CIDR only matches src_ip, not dst ip (so dst 198.51.100.5 falls through to default Proxy).
        assert!(matches!(
            eng.decide(&WrlQuery::simple("198.51.100.5", 443, NetworkKind::Tcp)),
            WrlDecisionOutcome::Matched(WrlMatch {
                action: WrlAction::Proxy(ref p),
                ..
            }) if p == "Proxy"
        ));
        let mut src_q = WrlQuery::simple("dest.example", 443, NetworkKind::Tcp);
        src_q.src_ip = Some("198.51.100.5".parse().unwrap());
        assert!(matches!(
            eng.decide(&src_q),
            WrlDecisionOutcome::Matched(WrlMatch {
                action: WrlAction::Direct,
                ..
            })
        ));

        // reject(quic) without explicit port targets UDP/443 only (leaves UDP/53 alone);
        // expect supports `-> fallthrough`, @sni/@geo/@asn/@dns/@sticky; W003 flags shadowed rules.
        let script = r"
            version 1
            rule suffix(q.example) -> reject(quic)
            rule suffix(dns-only.example) -> Proxy @dns(fake) @sticky
            rule sni(sni-only.example) -> direct
            rule geo(CN) -> direct
            rule geo(CN) && tcp:443 -> Proxy
            rule asn(AS13335) -> Proxy

            expect a.q.example:443/udp -> reject(quic)
            expect a.q.example:53/udp -> fallthrough
            expect a.dns-only.example:443/tcp -> Proxy @dns(fake) @sticky
            expect 198.51.100.9:443/tcp @sni(a.sni-only.example.) -> direct
            expect 203.0.113.1:443/tcp @geo(CN) -> direct
            expect 1.1.1.1:443/tcp @asn(13335) -> Proxy
        ";
        let eng2 = WrlEngine::compile(script).expect("script with expect compiles");
        assert_eq!(eng2.report().passed_expectations, 6);
        assert!(
            eng2.report()
                .diagnostics
                .iter()
                .any(|d| d.code == "W003" && d.line == 7),
            "expected W003 for shadowed geo(CN) && tcp:443: {:?}",
            eng2.report().diagnostics
        );
    }

    #[test]
    fn first_match_ip_map_matches_linear_evaluation_with_overlaps_and_no_resolve() {
        let script = r"
            version 1
            set vip = [ 10.10.0.0/16, 2001:db8:1::/48 ]
            rule ip(10.10.1.0/24) @no-resolve -> direct
            rule set(vip) @no-resolve -> Proxy
            rule ip(10.0.0.0/8) -> reject
            rule ip(2001:db8::/32) @no-resolve -> direct
            rule domain(needs-dns.example) -> direct
        ";
        let eng = WrlEngine::compile(script).expect("compile");

        // Overlapping IPv4: 10.10.1.5 hits rule 0 (direct), 10.10.2.5 hits rule 1 (Proxy),
        // 10.20.0.1 hits rule 2 (reject).
        for (ip, expected) in [
            ("10.10.1.5", WrlAction::Direct),
            ("10.10.2.5", WrlAction::Proxy("Proxy".into())),
            ("10.20.0.1", WrlAction::Reject),
            ("2001:db8:1::42", WrlAction::Proxy("Proxy".into())),
            ("2001:db8:2::42", WrlAction::Direct),
        ] {
            match eng.decide(&WrlQuery::simple(ip, 443, NetworkKind::Tcp)) {
                WrlDecisionOutcome::Matched(m) => assert_eq!(m.action, expected, "ip={ip}"),
                other => panic!("unexpected outcome for {ip}: {other:?}"),
            }
        }

        // Domain reaching rule 2 (without @no-resolve) before rule 4 MUST return ResolutionRequired.
        assert_eq!(
            eng.decide(&WrlQuery::simple(
                "needs-dns.example",
                443,
                NetworkKind::Tcp
            )),
            WrlDecisionOutcome::ResolutionRequired {
                rule_index: 2,
                line: 6,
            }
        );
    }
}
