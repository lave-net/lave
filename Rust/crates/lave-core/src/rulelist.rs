//! One reader for every external rule-list dialect.
//!
//! The runtime rule-set loader ([`crate::resources`]), the WRL importer
//! ([`crate::wrl::import_foreign_rules`]) and the `OpenWrt` rule-subscription layer read
//! Clash/Mihomo, Surge/Loon/Shadowrocket, Quantumult X, `AdGuard`/Adblock Plus, hosts files,
//! plain domain/CIDR lists and sing-box rule-set JSON through this module, so one spelling
//! means the same thing on every path. Lines that are recognized but cannot become a set
//! entry are reported under a short key, never dropped silently.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::domain::Domain;

/// Private, loopback and link-local ranges: sing-box `ip_is_private`, Clash `GEOIP,LAN` and
/// `GEOIP,PRIVATE`.
pub const PRIVATE_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// Policy that Adblock rules and hosts entries imply: they exist to block.
pub const BLOCK_POLICY: &str = "reject(drop)";

/// What the caller already knows about a list: a Clash provider `behavior`, or that a Surge
/// `DOMAIN-SET` line referenced it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ListDialect {
    /// Guess from the content: a list that uses `+.` anywhere is read the Mihomo way.
    #[default]
    Auto,
    /// Clash/Mihomo `behavior: domain`: `+.x` suffix, `.x` subdomains only, `*.x` one label.
    MihomoDomain,
    /// Surge `DOMAIN-SET`: `.x` covers the apex and every subdomain.
    DomainSet,
    /// Clash/Mihomo `behavior: ipcidr`: bare addresses are address blocks.
    IpCidr,
}

impl ListDialect {
    /// Maps a Clash `behavior` value (or `domain-set`) to a dialect; anything else is `Auto`.
    pub fn from_behavior(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "domain" => Self::MihomoDomain,
            "domain-set" | "domainset" => Self::DomainSet,
            "ipcidr" | "ip-cidr" => Self::IpCidr,
            _ => Self::Auto,
        }
    }
}

/// How an entry matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EntryKind {
    /// The name itself only.
    Exact,
    /// The name and every subdomain.
    Suffix,
    /// Subdomains only, the apex excluded (Mihomo and sing-box `.example.com`).
    Subdomain,
    /// Exactly one extra label (Mihomo `*.example.com`).
    OneLabel,
    /// Case-insensitive substring.
    Keyword,
    /// Character glob (`*` any run, `?` one character): Surge `DOMAIN-WILDCARD`.
    Glob,
    /// Address block. A rule that needs it may wait for DNS to learn the address.
    Cidr,
    /// A bare address listed among domains. It matches connections made to that literal
    /// address and never makes a domain wait for DNS.
    LiteralIp,
}

/// One normalized list entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ListEntry {
    pub kind: EntryKind,
    /// Lower-case domain, keyword or glob, or a canonical `addr/len` CIDR.
    pub value: Box<str>,
}

impl ListEntry {
    pub fn new(kind: EntryKind, value: impl Into<Box<str>>) -> Self {
        Self {
            kind,
            value: value.into(),
        }
    }

    pub fn is_ip(&self) -> bool {
        matches!(self.kind, EntryKind::Cidr | EntryKind::LiteralIp)
    }

    /// The entry written as a WRL `set` item.
    pub fn wrl_set_item(&self) -> String {
        let v = &self.value;
        match self.kind {
            EntryKind::Exact | EntryKind::Cidr | EntryKind::LiteralIp => v.to_string(),
            EntryKind::Suffix => format!("+.{v}"),
            EntryKind::Subdomain => format!("subdomain({v})"),
            EntryKind::OneLabel => format!("*.{v}"),
            EntryKind::Keyword => format!("keyword({v})"),
            EntryKind::Glob => format!("glob({v})"),
        }
    }

    /// The entry as a standalone WRL predicate. Subdomain-only and one-label entries have
    /// none and are always written inside a `set`.
    pub fn wrl_predicate(&self) -> Option<String> {
        let v = &self.value;
        Some(match self.kind {
            EntryKind::Exact => format!("domain({v})"),
            EntryKind::Suffix => format!("suffix({v})"),
            EntryKind::Keyword => format!("keyword({v})"),
            EntryKind::Glob => format!("glob({v})"),
            EntryKind::Cidr | EntryKind::LiteralIp => format!("ip({v})"),
            EntryKind::Subdomain | EntryKind::OneLabel => return None,
        })
    }
}

/// One interpreted line of a rule list. A hosts line naming several hosts yields several.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListLine<'a> {
    /// A set entry. `policy` and `no_resolve` come from a classical rule's tail; Adblock
    /// and hosts entries carry [`BLOCK_POLICY`].
    Entry {
        entry: ListEntry,
        policy: Option<&'a str>,
        no_resolve: bool,
    },
    /// `AdGuard` `$important` block ([`BLOCK_POLICY`]): exceptions do not cancel it.
    Important(ListEntry),
    /// Adblock `@@` exception: names it matches are taken back out of the list's blocks.
    Allow(ListEntry),
    /// Adblock `$badfilter`: cancels the identical block (or, with `allow`, exception).
    BadFilter { entry: ListEntry, allow: bool },
    /// A classical rule that is not a set entry (`GEOIP`, `AND`, `PROCESS-NAME`, `MATCH`…).
    /// `kind` is upper-case and `text` is the rule without list quoting or comments.
    Rule { kind: String, text: &'a str },
    /// Recognized but unusable here, counted under this key.
    Skipped(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    Rules,
    Other,
}

/// Line-by-line reader that remembers the list's dialect and INI section.
#[derive(Debug, Clone)]
pub struct ListReader {
    dialect: ListDialect,
    /// `.x` means subdomains only (Mihomo) rather than apex and subdomains (Surge).
    dot_is_subdomain: bool,
    /// Plain names cover their subdomains (`HaGeZi` "wildcard onlydomains" lists).
    plain_is_suffix: bool,
    /// An Adblock / `AdGuard` list: every pattern in it blocks, including bare `host` and
    /// `.host` lines (a `.host` pattern only reaches subdomains).
    adblock: bool,
    section: Section,
    format: &'static str,
}

impl ListReader {
    /// Prepares a reader for `input`, settling dialect questions that need the whole list.
    pub fn new(input: &str, dialect: ListDialect) -> Self {
        let Prescan {
            saw_plus_dot,
            onlydomains,
            adblock,
        } = prescan(input);
        let adblock = adblock && dialect == ListDialect::Auto;
        Self {
            dialect,
            dot_is_subdomain: match dialect {
                ListDialect::MihomoDomain => true,
                ListDialect::DomainSet => false,
                ListDialect::Auto | ListDialect::IpCidr => saw_plus_dot || adblock,
            },
            plain_is_suffix: onlydomains && !saw_plus_dot && dialect != ListDialect::MihomoDomain,
            adblock,
            section: Section::None,
            format: "",
        }
    }

    /// The dialect detected so far (`"text"` when nothing was recognized).
    pub fn format(&self) -> &'static str {
        if self.format.is_empty() {
            "text"
        } else {
            self.format
        }
    }

    fn mark(&mut self, format: &'static str) {
        if self.format.is_empty() {
            self.format = format;
        }
    }

    /// Interprets one raw line, passing every resulting item to `emit`.
    pub fn read<'a>(&mut self, raw: &'a str, emit: &mut impl FnMut(ListLine<'a>)) {
        let line = raw.trim().trim_start_matches('\u{feff}').trim();
        if line.is_empty() || is_comment(line) || line == "payload:" || line == "rules:" {
            return;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            if is_rule_section(&name) {
                self.section = Section::Rules;
                self.mark("module/plugin");
            } else if is_known_section(&name) {
                self.section = Section::Other;
                self.mark("module/plugin");
            } else if ["adblock", "adguard", "ublock"]
                .iter()
                .any(|p| name.starts_with(p))
            {
                self.mark("adguard");
            } else {
                emit(ListLine::Skipped("UNRECOGNIZED".to_owned()));
            }
            return;
        }
        if self.section == Section::Other {
            return;
        }

        let item = line
            .strip_prefix("- ")
            .or_else(|| line.strip_prefix("-\t"))
            .unwrap_or(line)
            .trim();
        let item = strip_inline_comment(item).trim();
        let item = item.trim_matches('\'').trim_matches('"').trim();
        if item.is_empty() || is_comment(item) {
            return;
        }

        if self.read_adblock(item, emit) || self.read_hosts(item, emit) {
            return;
        }
        if let Some((raw_kind, rest)) = item.split_once(',') {
            self.read_classical(item, raw_kind, rest, emit);
            return;
        }

        let policy = self.adblock.then_some(BLOCK_POLICY);
        if let Some(cidr) = normalize_cidr(item) {
            self.mark("ipcidr-list");
            let kind = if item.contains('/') || self.dialect == ListDialect::IpCidr {
                EntryKind::Cidr
            } else {
                EntryKind::LiteralIp
            };
            emit(ListLine::Entry {
                entry: ListEntry::new(kind, cidr),
                policy,
                no_resolve: false,
            });
            return;
        }

        match self.domain_list_entry(item) {
            Ok(entry) => emit(ListLine::Entry {
                entry,
                policy,
                no_resolve: false,
            }),
            Err(key) => emit(ListLine::Skipped(key.to_owned())),
        }
    }

    /// Adblock / `AdGuard` lines: `||host^`, `|host^`, `@@` exceptions, regexes, cosmetics.
    fn read_adblock<'a>(&mut self, item: &'a str, emit: &mut impl FnMut(ListLine<'a>)) -> bool {
        if let Some(rest) = item.strip_prefix("@@") {
            self.mark("adguard");
            match parse_adblock(rest) {
                Adblock::Rule(entry, false) => emit(ListLine::Allow(entry)),
                Adblock::BadFilter(entry) => emit(ListLine::BadFilter { entry, allow: true }),
                // An exception scoped to some pages or request types cannot unblock a name.
                Adblock::Unsupported(key) => emit(ListLine::Skipped(key)),
                Adblock::Rule(_, true) | Adblock::Ignored => {}
            }
            return true;
        }
        if item.starts_with('|') || (item.starts_with('/') && item.len() > 2 && item.ends_with('/'))
        {
            self.mark("adguard");
            match parse_adblock(item) {
                Adblock::Rule(entry, false) => emit(ListLine::Entry {
                    entry,
                    policy: Some(BLOCK_POLICY),
                    no_resolve: false,
                }),
                Adblock::Rule(entry, true) => emit(ListLine::Important(entry)),
                Adblock::BadFilter(entry) => emit(ListLine::BadFilter {
                    entry,
                    allow: false,
                }),
                Adblock::Unsupported(key) => emit(ListLine::Skipped(key)),
                Adblock::Ignored => {}
            }
            return true;
        }
        if is_cosmetic(item) {
            self.mark("adguard");
            emit(ListLine::Skipped("ADGUARD-COSMETIC".to_owned()));
            return true;
        }
        false
    }

    /// Hosts lines: `0.0.0.0 ads.example.com [more names]`.
    fn read_hosts<'a>(&mut self, item: &'a str, emit: &mut impl FnMut(ListLine<'a>)) -> bool {
        let mut words = item.split_whitespace();
        let Some(addr) = words.next() else {
            return false;
        };
        let Ok(ip) = addr.split('%').next().unwrap_or(addr).parse::<IpAddr>() else {
            return false;
        };
        if !item.contains(char::is_whitespace) {
            return false;
        }
        self.mark("hosts");
        let blocks = ip.is_unspecified() || ip.is_loopback();
        for name in words {
            if is_hosts_boilerplate(name) {
                continue;
            }
            match Domain::parse(name) {
                Ok(d) if blocks => emit(ListLine::Entry {
                    entry: ListEntry::new(EntryKind::Exact, d.as_str()),
                    policy: Some(BLOCK_POLICY),
                    no_resolve: false,
                }),
                // A hosts line pointing a name at a real address is a DNS override, not a block.
                Ok(_) => emit(ListLine::Skipped("HOSTS-MAPPING".to_owned())),
                Err(_) => emit(ListLine::Skipped("HOSTS".to_owned())),
            }
        }
        true
    }

    fn read_classical<'a>(
        &mut self,
        item: &'a str,
        raw_kind: &str,
        rest: &'a str,
        emit: &mut impl FnMut(ListLine<'a>),
    ) {
        let kind = raw_kind.trim().to_ascii_uppercase();
        if kind.is_empty()
            || kind.len() > 32
            || !kind
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        {
            emit(ListLine::Skipped("UNRECOGNIZED".to_owned()));
            return;
        }
        let mut parts = rest.split(',').map(str::trim);
        let value = parts.next().unwrap_or("");
        let tail: Vec<&'a str> = parts.collect();
        let policy = tail.first().copied().filter(|p| !is_rule_option(p));
        let no_resolve = tail.iter().any(|p| p.eq_ignore_ascii_case("no-resolve"));
        let is_src = tail.iter().any(|p| p.eq_ignore_ascii_case("src"));
        let quantumult = kind.starts_with("HOST") || kind == "IP6-CIDR";
        // Mihomo `IP-CIDR,192.168.1.0/24,DIRECT,src` matches the source address, not the
        // destination; emit it as a `SRC-IP-CIDR` rule so it is never widened to destination IP.
        if is_src && matches!(kind.as_str(), "IP-CIDR" | "IP-CIDR6" | "IP6-CIDR") {
            self.mark("clash/surge");
            emit(ListLine::Rule {
                kind: "SRC-IP-CIDR".to_owned(),
                text: item,
            });
            return;
        }
        // `GEOIP,LAN` / `GEOIP,PRIVATE` need no GeoIP table: they are the private prefixes.
        if kind == "GEOIP"
            && (value.eq_ignore_ascii_case("LAN") || value.eq_ignore_ascii_case("PRIVATE"))
        {
            self.mark("clash/surge");
            for cidr in PRIVATE_CIDRS {
                emit(ListLine::Entry {
                    entry: ListEntry::new(EntryKind::Cidr, *cidr),
                    policy,
                    no_resolve,
                });
            }
            return;
        }
        let entry = match kind.as_str() {
            "DOMAIN" | "HOST" => Domain::parse(value)
                .ok()
                .map(|d| ListEntry::new(EntryKind::Exact, d.as_str())),
            "DOMAIN-SUFFIX" | "HOST-SUFFIX" => Domain::parse(
                value
                    .strip_prefix("+.")
                    .unwrap_or(value)
                    .trim_start_matches('.'),
            )
            .ok()
            .map(|d| ListEntry::new(EntryKind::Suffix, d.as_str())),
            "DOMAIN-KEYWORD" | "HOST-KEYWORD" => {
                plain_token(value, false).map(|k| ListEntry::new(EntryKind::Keyword, k))
            }
            "DOMAIN-WILDCARD" | "HOST-WILDCARD" => {
                plain_token(value, true).map(|g| ListEntry::new(EntryKind::Glob, g))
            }
            "IP-CIDR" | "IP-CIDR6" | "IP6-CIDR" => {
                normalize_cidr(value).map(|c| ListEntry::new(EntryKind::Cidr, c))
            }
            _ => {
                self.mark("clash/surge");
                emit(ListLine::Rule { kind, text: item });
                return;
            }
        };
        match entry {
            Some(entry) => {
                self.mark(if quantumult {
                    "quantumult-x"
                } else {
                    "clash/surge"
                });
                emit(ListLine::Entry {
                    entry,
                    policy,
                    no_resolve,
                });
            }
            None => emit(ListLine::Skipped(kind)),
        }
    }

    /// Bare list entry: `+.x`, `.x`, `*.x`, `full:x`, `domain:x`, `keyword:x` or a name.
    fn domain_list_entry(&mut self, item: &str) -> Result<ListEntry, &'static str> {
        let parse = |v: &str| Domain::parse(v).map_err(|_| "UNRECOGNIZED");
        let (kind, value) = if let Some(rest) = item.strip_prefix("+.") {
            (EntryKind::Suffix, parse(rest)?)
        } else if let Some(rest) = item.strip_prefix('.') {
            let kind = if self.dot_is_subdomain {
                EntryKind::Subdomain
            } else {
                EntryKind::Suffix
            };
            (kind, parse(rest)?)
        } else if let Some(parent) = item.strip_prefix("*.")
            && !parent.contains(['*', '?'])
        {
            (
                EntryKind::OneLabel,
                Domain::parse(parent).map_err(|_| "WILDCARD")?,
            )
        } else if item.contains(['*', '?']) {
            let glob = plain_token(item, true).ok_or("WILDCARD")?;
            self.mark("domain-list");
            return Ok(ListEntry::new(EntryKind::Glob, glob));
        } else if let Some(rest) = item.strip_prefix("full:") {
            self.mark("geosite-list");
            (EntryKind::Exact, parse(rest)?)
        } else if let Some(rest) = item.strip_prefix("domain:") {
            self.mark("geosite-list");
            (EntryKind::Suffix, parse(rest)?)
        } else if let Some(rest) = item.strip_prefix("keyword:") {
            self.mark("geosite-list");
            let k = plain_token(rest, false).ok_or("KEYWORD")?;
            return Ok(ListEntry::new(EntryKind::Keyword, k));
        } else if item.starts_with("regexp:") {
            return Err("REGEXP");
        } else if self.plain_is_suffix {
            (EntryKind::Suffix, parse(item)?)
        } else {
            (EntryKind::Exact, parse(item)?)
        };
        self.mark("domain-list");
        Ok(ListEntry::new(kind, value.as_str()))
    }
}

/// Settles what needs the whole list: whether it uses Mihomo's `+.` (so `.x` means
/// subdomains only) and whether a `HaGeZi` header says plain names stand for whole domains.
struct Prescan {
    saw_plus_dot: bool,
    onlydomains: bool,
    adblock: bool,
}

/// Looks ahead for what decides how bare lines read: a Mihomo `+.` entry anywhere, a
/// `HaGeZi` "without subdomains" header, or Adblock syntax (`||host^`, `@@`, an
/// `[Adblock …]` header) within the first 256 lines that are not comments.
fn prescan(input: &str) -> Prescan {
    let mut out = Prescan {
        saw_plus_dot: false,
        onlydomains: false,
        adblock: false,
    };
    let mut rules = 0;
    for (n, raw) in input.lines().enumerate() {
        let t = raw.trim().trim_start_matches('\u{feff}');
        if n < 64 && (t.starts_with('#') || t.starts_with('!')) {
            out.onlydomains |= t.to_ascii_lowercase().contains("without subdomains");
            continue;
        }
        if t.is_empty() {
            continue;
        }
        if rules < 256 {
            rules += 1;
            out.adblock |= t.starts_with("||")
                || t.starts_with("@@")
                || t.get(..8)
                    .is_some_and(|h| h.eq_ignore_ascii_case("[adblock"));
        }
        let t = t.strip_prefix("- ").unwrap_or(t).trim();
        if t.trim_start_matches(['\'', '"']).starts_with("+.") {
            out.saw_plus_dot = true;
            break;
        }
    }
    out
}

fn is_comment(line: &str) -> bool {
    line.starts_with('#')
        || line.starts_with(';')
        || line.starts_with("//")
        || line.starts_with('!')
}

/// Cuts a trailing ` # note` or ` // note` (the marker must follow whitespace, so URLs and
/// Adblock `##` cosmetic rules are left alone). Numbered tags like `HK #2` inside rule targets
/// (where `#` is immediately followed by an ASCII digit) are preserved.
fn strip_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    for i in 0..bytes.len() {
        if bytes[i] == b'"' {
            in_quotes = !in_quotes;
            continue;
        }
        if in_quotes || i == 0 {
            continue;
        }
        if bytes[i - 1].is_ascii_whitespace() {
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
                return &line[..i];
            }
            if bytes[i] == b'#' && !bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
                return &line[..i];
            }
        }
    }
    line
}

/// Sections whose lines are rules (Surge/Loon `[Rule]`, Quantumult X `[filter_local]`).
fn is_rule_section(name: &str) -> bool {
    matches!(name, "rule" | "rules" | "filter_local")
}

/// Other Surge / Loon / Quantumult X / Shadowrocket sections whose lines are not rules.
fn is_known_section(name: &str) -> bool {
    matches!(
        name,
        "general"
            | "host"
            | "rewrite"
            | "url rewrite"
            | "header rewrite"
            | "body rewrite"
            | "map local"
            | "script"
            | "mitm"
            | "proxy"
            | "proxy group"
            | "proxy chain"
            | "remote proxy"
            | "remote rule"
            | "remote filter"
            | "remote rewrite"
            | "remote script"
            | "plugin"
            | "argument"
            | "panel"
            | "replica"
            | "ssid setting"
            | "snell server"
            | "dns"
            | "policy"
            | "server_local"
            | "server_remote"
            | "filter_remote"
            | "rewrite_local"
            | "rewrite_remote"
            | "task_local"
            | "http_backend"
    )
}

/// Element-hiding and scriptlet rules (`example.com##.ad`, `#@#`, `#?#`, `#$#`, `#%#`).
fn is_cosmetic(line: &str) -> bool {
    ["##", "#@#", "#?#", "#$#", "#%#", "#@$#"]
        .iter()
        .any(|m| line.contains(m))
}

/// Loopback names every hosts file carries; blocking them would break the machine.
fn is_hosts_boilerplate(name: &str) -> bool {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    n.parse::<IpAddr>().is_ok()
        || matches!(
            n.as_str(),
            "localhost"
                | "localhost.localdomain"
                | "local"
                | "localdomain"
                | "broadcasthost"
                | "ip6-localhost"
                | "ip6-loopback"
                | "ip6-localnet"
                | "ip6-mcastprefix"
                | "ip6-allnodes"
                | "ip6-allrouters"
                | "ip6-allhosts"
        )
}

/// Trailing options Clash, Surge and Loon append after the policy.
pub fn is_rule_option(token: &str) -> bool {
    let t = token.to_ascii_lowercase();
    t.contains('=')
        || matches!(
            t.as_str(),
            "no-resolve"
                | "extended-matching"
                | "pre-matching"
                | "force-remote-dns"
                | "resolve-on-proxy"
                | "src"
                | "dst"
        )
}

/// A keyword or glob that is safe inside a WRL predicate or set item.
pub(crate) fn plain_token(raw: &str, glob: bool) -> Option<String> {
    let v = raw.trim().to_ascii_lowercase();
    (!v.is_empty()
        && v.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_' | b'.')
                || (glob && matches!(b, b'*' | b'?'))
        }))
    .then_some(v)
}

/// Canonical `addr/len` for a CIDR or bare address; `None` for anything else.
pub fn normalize_cidr(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        let prefix: u32 = prefix_part.parse().ok()?;
        if ip_part.parse::<Ipv4Addr>().is_ok() && prefix <= 32 {
            return Some(format!("{ip_part}/{prefix}"));
        }
        if ip_part.parse::<Ipv6Addr>().is_ok() && prefix <= 128 {
            return Some(format!("{ip_part}/{prefix}"));
        }
        return None;
    }
    if s.parse::<Ipv4Addr>().is_ok() {
        return Some(format!("{s}/32"));
    }
    if s.parse::<Ipv6Addr>().is_ok() {
        return Some(format!("{s}/128"));
    }
    None
}

enum Adblock {
    /// A hostname rule; `true` when it carries `$important`.
    Rule(ListEntry, bool),
    BadFilter(ListEntry),
    Unsupported(String),
    /// A `$badfilter` for a rule that was itself unusable.
    Ignored,
}

/// `||host^`, `|host^` and their `$options`. Options that scope a rule to some pages or
/// request types (`$third-party`, `$domain=`, `$popup`…) cannot be expressed as a whole-name
/// block, so such rules are reported instead of over-blocking the name.
fn parse_adblock(rule: &str) -> Adblock {
    if rule.starts_with('/') {
        return Adblock::Unsupported("ADGUARD-REGEX".to_owned());
    }
    let (pattern, options) = match rule.split_once('$') {
        Some((p, o)) => (p, o),
        None => (rule, ""),
    };
    let (kind, host) = if let Some(h) = pattern.strip_prefix("||") {
        (EntryKind::Suffix, h)
    } else if let Some(h) = pattern.strip_prefix('|') {
        (EntryKind::Exact, h)
    } else {
        return Adblock::Unsupported("ADGUARD".to_owned());
    };
    let host = host.trim_end_matches('|');
    let host = host.strip_suffix('^').unwrap_or(host);
    let Some(domain) = (!host.contains(['/', '*', ':', '^']))
        .then(|| Domain::parse(host).ok())
        .flatten()
    else {
        return Adblock::Unsupported("ADGUARD".to_owned());
    };
    let mut important = false;
    let mut badfilter = false;
    let mut unsupported: Option<String> = None;
    for opt in options.split(',') {
        let name = opt
            .split('=')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match name.as_str() {
            "" | "all" | "document" | "doc" => {}
            "important" => important = true,
            "badfilter" => badfilter = true,
            other => {
                unsupported.get_or_insert_with(|| format!("${other}"));
            }
        }
    }
    let entry = ListEntry::new(kind, domain.as_str());
    match (badfilter, unsupported) {
        (true, None) => Adblock::BadFilter(entry),
        (true, Some(_)) => Adblock::Ignored,
        (false, Some(key)) => Adblock::Unsupported(key),
        (false, None) => Adblock::Rule(entry, important),
    }
}

// ---------------------------------------------------------------------------
// Whole-list parsing for set-shaped consumers (runtime loader, inspector)
// ---------------------------------------------------------------------------

/// A list read into one set: entries in file order, exceptions, and what was left out.
#[derive(Debug, Default, Clone)]
pub struct ParsedRuleList {
    pub format: String,
    pub entries: Vec<ListEntry>,
    /// `$important` blocks (also present in `entries`): exceptions do not cancel them.
    pub important: Vec<ListEntry>,
    /// Adblock `@@` exceptions.
    pub exceptions: Vec<ListEntry>,
    /// Entries recognized but unusable here, by rule type or option.
    pub skipped: BTreeMap<String, usize>,
    /// Entries past `max_entries`, which were not loaded.
    pub dropped: usize,
}

impl ParsedRuleList {
    pub fn truncated(&self) -> bool {
        self.dropped > 0
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped.values().sum()
    }

    pub fn count(&self, kinds: &[EntryKind]) -> usize {
        self.entries
            .iter()
            .filter(|e| kinds.contains(&e.kind))
            .count()
    }

    fn skip(&mut self, key: &str) {
        *self.skipped.entry(key.to_owned()).or_default() += 1;
    }
}

/// Reads a whole list into one set. Classical rules that are not set entries (`GEOIP`,
/// `AND`, `PROCESS-NAME`…) are counted in `skipped`, and entries past `max_entries` in
/// `dropped`.
pub fn parse_rule_list(input: &str, dialect: ListDialect, max_entries: usize) -> ParsedRuleList {
    let mut out = ParsedRuleList::default();
    let trimmed = input.trim_start_matches('\u{feff}').trim_start();
    if trimmed.is_empty() {
        "empty".clone_into(&mut out.format);
        return out;
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        "sing-box-json".clone_into(&mut out.format);
        let mut skipped: BTreeMap<String, usize> = BTreeMap::new();
        let found = read_singbox_ruleset(&val, &mut |key| {
            *skipped.entry(key.to_owned()).or_default() += 1;
        });
        out.skipped = skipped;
        for entry in found {
            push_capped(&mut out, entry, max_entries);
        }
        return out;
    }

    let mut reader = ListReader::new(input, dialect);
    let mut bad_blocks: HashSet<ListEntry> = HashSet::new();
    let mut bad_allows: HashSet<ListEntry> = HashSet::new();
    for raw in input.lines() {
        reader.read(raw, &mut |item| match item {
            ListLine::Entry { entry, .. } => push_capped(&mut out, entry, max_entries),
            ListLine::Important(entry) => {
                out.important.push(entry.clone());
                push_capped(&mut out, entry, max_entries);
            }
            ListLine::Allow(entry) => out.exceptions.push(entry),
            ListLine::BadFilter { entry, allow } => {
                if allow {
                    bad_allows.insert(entry);
                } else {
                    bad_blocks.insert(entry);
                }
            }
            ListLine::Rule { kind, .. } => out.skip(&kind),
            ListLine::Skipped(key) => out.skip(&key),
        });
    }
    if !bad_blocks.is_empty() {
        let before = out.entries.len();
        out.entries.retain(|e| !bad_blocks.contains(e));
        out.important.retain(|e| !bad_blocks.contains(e));
        let cancelled = before - out.entries.len();
        if cancelled > 0 {
            *out.skipped.entry("$badfilter".to_owned()).or_default() += cancelled;
        }
    }
    if !bad_allows.is_empty() {
        out.exceptions.retain(|e| !bad_allows.contains(e));
    }
    settle_literal_ips(&mut out.entries);
    reader.format().clone_into(&mut out.format);
    out
}

fn push_capped(out: &mut ParsedRuleList, entry: ListEntry, max_entries: usize) {
    if out.entries.len() >= max_entries {
        out.dropped += 1;
    } else {
        out.entries.push(entry);
    }
}

/// Bare addresses only stay literal-only when the list also names domains: in a pure address
/// list they are ordinary address blocks.
pub fn settle_literal_ips(entries: &mut [ListEntry]) {
    if entries.iter().any(|e| !e.is_ip()) {
        return;
    }
    for e in entries.iter_mut() {
        if e.kind == EntryKind::LiteralIp {
            e.kind = EntryKind::Cidr;
        }
    }
}

/// Destination entries of a sing-box rule-set, following sing-box semantics: a leading `.`
/// in `domain_suffix` means subdomains only. A rule narrowed by anything a set cannot hold
/// (`invert`, ports, networks, processes, sources, logical rules) is reported whole instead
/// of being widened into its destinations; `domain_regex` alternatives are reported one by one.
pub fn read_singbox_ruleset(
    val: &serde_json::Value,
    skip: &mut impl FnMut(&str),
) -> Vec<ListEntry> {
    let rules = val
        .get("rules")
        .and_then(serde_json::Value::as_array)
        .or_else(|| {
            val.get("route")
                .and_then(|r| r.get("rules"))
                .and_then(serde_json::Value::as_array)
        })
        .or_else(|| val.as_array());
    let mut out = Vec::new();
    for obj in rules
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_object)
    {
        if obj.get("type").and_then(serde_json::Value::as_str) == Some("logical") {
            skip("logical");
            continue;
        }
        let narrowing = obj.iter().find(|(k, v)| match k.as_str() {
            "domain" | "domain_suffix" | "domain_keyword" | "domain_regex" | "ip_cidr"
            | "ip_is_private" | "outbound" | "action" | "method" | "type" => false,
            "invert" => v.as_bool() == Some(true),
            _ => true,
        });
        if let Some((key, _)) = narrowing {
            skip(key);
            continue;
        }
        let strings = |name: &str| -> Vec<&str> {
            match obj.get(name) {
                Some(serde_json::Value::String(s)) => vec![s.as_str()],
                Some(serde_json::Value::Array(a)) => {
                    a.iter().filter_map(serde_json::Value::as_str).collect()
                }
                _ => Vec::new(),
            }
        };
        for d in strings("domain") {
            match Domain::parse(d) {
                Ok(d) => out.push(ListEntry::new(EntryKind::Exact, d.as_str())),
                Err(_) => skip("domain"),
            }
        }
        for s in strings("domain_suffix") {
            let (kind, name) = match s.strip_prefix('.') {
                Some(rest) => (EntryKind::Subdomain, rest),
                None => (EntryKind::Suffix, s),
            };
            match Domain::parse(name) {
                Ok(d) => out.push(ListEntry::new(kind, d.as_str())),
                Err(_) => skip("domain_suffix"),
            }
        }
        for k in strings("domain_keyword") {
            match plain_token(k, false) {
                Some(k) => out.push(ListEntry::new(EntryKind::Keyword, k)),
                None => skip("domain_keyword"),
            }
        }
        for _ in strings("domain_regex") {
            skip("domain_regex");
        }
        for c in strings("ip_cidr") {
            match normalize_cidr(c) {
                Some(c) => out.push(ListEntry::new(EntryKind::Cidr, c)),
                None => skip("ip_cidr"),
            }
        }
        if obj
            .get("ip_is_private")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            out.extend(
                PRIVATE_CIDRS
                    .iter()
                    .map(|c| ListEntry::new(EntryKind::Cidr, *c)),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(input: &str, dialect: ListDialect) -> (Vec<ListLine<'_>>, &'static str) {
        let mut reader = ListReader::new(input, dialect);
        let mut out = Vec::new();
        for line in input.lines() {
            reader.read(line, &mut |item| out.push(item));
        }
        (out, reader.format())
    }

    fn entries(input: &str, dialect: ListDialect) -> Vec<(EntryKind, String)> {
        parse_rule_list(input, dialect, usize::MAX)
            .entries
            .into_iter()
            .map(|e| (e.kind, e.value.into_string()))
            .collect()
    }

    fn e(kind: EntryKind, v: &str) -> (EntryKind, String) {
        (kind, v.to_owned())
    }

    #[test]
    fn adblock_header_is_not_an_ini_section() {
        // C1: `[Adblock Plus 2.0]` used to switch the parser into "skip this section" mode.
        let list = "[Adblock Plus 2.0]\n! Title: x\n||ads.example^\n";
        let parsed = parse_rule_list(list, ListDialect::Auto, usize::MAX);
        assert_eq!(parsed.format, "adguard");
        assert_eq!(
            parsed.entries,
            vec![ListEntry::new(EntryKind::Suffix, "ads.example")]
        );
        assert!(parsed.skipped.is_empty(), "{:?}", parsed.skipped);
        // A real module still only reads its `[Rule]` section.
        let module = "[General]\nskip-proxy = a.com\n[Rule]\nDOMAIN,b.com,DIRECT\n[MITM]\nhostname = c.com\n";
        assert_eq!(
            entries(module, ListDialect::Auto),
            vec![e(EntryKind::Exact, "b.com")]
        );
        // An unknown bracket line is reported rather than silently hiding what follows.
        let odd = "[custom]\nDOMAIN,d.com\n";
        let parsed = parse_rule_list(odd, ListDialect::Auto, usize::MAX);
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.skipped.get("UNRECOGNIZED"), Some(&1));
    }

    #[test]
    fn bare_lines_in_adblock_lists_block_too() {
        // AdGuard DNS carries `.host` / `host` patterns between `||` rules; they block like the
        // rest of the list instead of taking the importer's default action.
        let list = "! Title: test\n||ads.example^\n.sub.tracker.example\nplain.example\n";
        let (lines, _) = read_all(list, ListDialect::Auto);
        assert_eq!(
            lines[1..],
            [
                ListLine::Entry {
                    entry: ListEntry::new(EntryKind::Subdomain, "sub.tracker.example"),
                    policy: Some(BLOCK_POLICY),
                    no_resolve: false,
                },
                ListLine::Entry {
                    entry: ListEntry::new(EntryKind::Exact, "plain.example"),
                    policy: Some(BLOCK_POLICY),
                    no_resolve: false,
                },
            ]
        );
        // A plain domain list keeps policy-less entries and Surge's `.x` = apex + subdomains.
        let (lines, _) = read_all(".sub.example\nplain.example\n", ListDialect::Auto);
        assert_eq!(
            lines[0],
            ListLine::Entry {
                entry: ListEntry::new(EntryKind::Suffix, "sub.example"),
                policy: None,
                no_resolve: false,
            }
        );
    }

    #[test]
    fn adblock_options_exceptions_and_badfilter() {
        // C2
        let list = "\
||ads.example^
||pl.ua^
||pl.ua^$badfilter
@@||ok.ads.example^
||cdn.example^$third-party
||popup.example^$popup,domain=a.com
@@||scoped.example^$domain=b.com
||imp.example^$important
@@||imp.example^
|exact.example^
||doc.example^$document
example.com##.banner
/ads[0-9]+/
||bad/path^
";
        let parsed = parse_rule_list(list, ListDialect::Auto, usize::MAX);
        let got: Vec<_> = parsed.entries.iter().map(|e| (e.kind, &*e.value)).collect();
        assert_eq!(
            got,
            vec![
                (EntryKind::Suffix, "ads.example"),
                (EntryKind::Suffix, "imp.example"),
                (EntryKind::Exact, "exact.example"),
                (EntryKind::Suffix, "doc.example"),
            ]
        );
        assert_eq!(
            parsed.important,
            vec![ListEntry::new(EntryKind::Suffix, "imp.example")]
        );
        assert_eq!(
            parsed.exceptions,
            vec![
                ListEntry::new(EntryKind::Suffix, "ok.ads.example"),
                ListEntry::new(EntryKind::Suffix, "imp.example"),
            ]
        );
        let skipped: Vec<_> = parsed
            .skipped
            .iter()
            .map(|(k, n)| (k.as_str(), *n))
            .collect();
        assert_eq!(
            skipped,
            vec![
                ("$badfilter", 1),
                ("$domain", 1),
                ("$popup", 1),
                ("$third-party", 1),
                ("ADGUARD", 1),
                ("ADGUARD-COSMETIC", 1),
                ("ADGUARD-REGEX", 1),
            ]
        );
    }

    #[test]
    fn hosts_files_skip_loopback_names_and_mappings() {
        let hosts = "\
127.0.0.1 localhost
127.0.0.1 localhost.localdomain
255.255.255.255 broadcasthost
::1 localhost ip6-localhost ip6-loopback
fe80::1%lo0 localhost
0.0.0.0 0.0.0.0
0.0.0.0 ads.example tracker.example # two names
10.0.0.5 nas.example
";
        let parsed = parse_rule_list(hosts, ListDialect::Auto, usize::MAX);
        assert_eq!(parsed.format, "hosts");
        let names: Vec<_> = parsed.entries.iter().map(|e| &*e.value).collect();
        assert_eq!(names, vec!["ads.example", "tracker.example"]);
        assert_eq!(parsed.skipped.get("HOSTS-MAPPING"), Some(&1));
    }

    #[test]
    fn domain_list_dialects() {
        // H1 / M2: Mihomo `.x` is subdomains only; Surge DOMAIN-SET `.x` includes the apex.
        let mihomo = "payload:\n  - '+.a.com'\n  - '.b.com'\n  - '*.c.com'\n  - 'd.com'\n";
        assert_eq!(
            entries(mihomo, ListDialect::Auto),
            vec![
                e(EntryKind::Suffix, "a.com"),
                e(EntryKind::Subdomain, "b.com"),
                e(EntryKind::OneLabel, "c.com"),
                e(EntryKind::Exact, "d.com"),
            ]
        );
        let surge = ".b.com\nd.com\n";
        assert_eq!(
            entries(surge, ListDialect::Auto),
            vec![e(EntryKind::Suffix, "b.com"), e(EntryKind::Exact, "d.com")]
        );
        // The caller's hint wins over guessing.
        assert_eq!(
            entries(surge, ListDialect::MihomoDomain)[0],
            e(EntryKind::Subdomain, "b.com")
        );
        assert_eq!(
            entries("+.a.com\n.b.com\n", ListDialect::DomainSet)[1],
            e(EntryKind::Suffix, "b.com")
        );
        // HaGeZi "wildcard onlydomains": a plain name stands for the whole domain.
        let hagezi = "# Syntax: Domains (without subdomains)\nad.example\n";
        assert_eq!(
            entries(hagezi, ListDialect::Auto),
            vec![e(EntryKind::Suffix, "ad.example")]
        );
        // v2fly geosite text.
        assert_eq!(
            entries(
                "full:a.com\ndomain:b.com\nkeyword:track\n",
                ListDialect::Auto
            ),
            vec![
                e(EntryKind::Exact, "a.com"),
                e(EntryKind::Suffix, "b.com"),
                e(EntryKind::Keyword, "track"),
            ]
        );
    }

    #[test]
    fn bare_ips_in_domain_lists_are_literal_only() {
        // H5: a domain list with a few bare IPs must not make every domain wait for DNS.
        let mixed = "ads.example\n1.2.3.4\n10.0.0.0/8\n";
        assert_eq!(
            entries(mixed, ListDialect::Auto),
            vec![
                e(EntryKind::Exact, "ads.example"),
                e(EntryKind::LiteralIp, "1.2.3.4/32"),
                e(EntryKind::Cidr, "10.0.0.0/8"),
            ]
        );
        // In a pure address list a bare IP is an ordinary block.
        assert_eq!(
            entries("1.2.3.4\n10.0.0.0/8\n", ListDialect::Auto)[0],
            e(EntryKind::Cidr, "1.2.3.4/32")
        );
    }

    #[test]
    fn comments_bom_and_quoting() {
        // M3
        let list = "\u{feff}DOMAIN-SUFFIX,bom.example,Proxy\r\nDOMAIN-SUFFIX,inline.example,DIRECT // note\n\
DOMAIN-SUFFIX,hash.example # note\n  - 'DOMAIN,q.example'\n";
        assert_eq!(
            entries(list, ListDialect::Auto),
            vec![
                e(EntryKind::Suffix, "bom.example"),
                e(EntryKind::Suffix, "inline.example"),
                e(EntryKind::Suffix, "hash.example"),
                e(EntryKind::Exact, "q.example"),
            ]
        );
        let (lines, _) = read_all(
            "DOMAIN-SUFFIX,inline.example,DIRECT // note\n",
            ListDialect::Auto,
        );
        assert_eq!(
            lines,
            vec![ListLine::Entry {
                entry: ListEntry::new(EntryKind::Suffix, "inline.example"),
                policy: Some("DIRECT"),
                no_resolve: false,
            }]
        );
    }

    #[test]
    fn classical_rules_and_clean_skip_keys() {
        let list = "IP-CIDR,1.0.0.0/8,DIRECT,no-resolve\nGEOIP,CN,DIRECT\nPROCESS-NAME,curl\n\
ruleset=🎯 全球直连,https://x\nDOMAIN,bad host\nUSER-AGENT,foo*\n";
        let (lines, format) = read_all(list, ListDialect::Auto);
        assert_eq!(format, "clash/surge");
        assert_eq!(
            lines[0],
            ListLine::Entry {
                entry: ListEntry::new(EntryKind::Cidr, "1.0.0.0/8"),
                policy: Some("DIRECT"),
                no_resolve: true,
            }
        );
        assert_eq!(
            lines[1],
            ListLine::Rule {
                kind: "GEOIP".to_owned(),
                text: "GEOIP,CN,DIRECT"
            }
        );
        let parsed = parse_rule_list(list, ListDialect::Auto, usize::MAX);
        let keys: Vec<_> = parsed.skipped.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec![
                "DOMAIN",
                "GEOIP",
                "PROCESS-NAME",
                "UNRECOGNIZED",
                "USER-AGENT"
            ]
        );
        // M4: GEOIP,LAN needs no table; it is the private prefixes, with the rule's options.
        let (lines, _) = read_all("GEOIP,LAN,DIRECT,no-resolve\n", ListDialect::Auto);
        assert_eq!(lines.len(), PRIVATE_CIDRS.len());
        assert_eq!(
            lines[1],
            ListLine::Entry {
                entry: ListEntry::new(EntryKind::Cidr, "10.0.0.0/8"),
                policy: Some("DIRECT"),
                no_resolve: true,
            }
        );
    }

    #[test]
    fn caps_entries_and_counts_the_rest() {
        let parsed = parse_rule_list("a.com\nb.com\nc.com\n", ListDialect::Auto, 2);
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.dropped, 1);
        assert!(parsed.truncated());
    }

    #[test]
    fn singbox_rule_sets_follow_singbox_semantics() {
        // M1: `.x` is subdomains only; invert / port rules are reported, never widened.
        let json = r#"{"version":2,"rules":[
            {"domain":["a.com"],"domain_suffix":[".sub.com","b.com"],"domain_regex":["^x$"]},
            {"domain_suffix":["inv.com"],"invert":true},
            {"domain":["port.com"],"port":[443]},
            {"type":"logical","mode":"and","rules":[{"domain":["l.com"]}]},
            {"ip_cidr":["10.0.0.0/8"],"invert":false}
        ]}"#;
        let parsed = parse_rule_list(json, ListDialect::Auto, usize::MAX);
        assert_eq!(parsed.format, "sing-box-json");
        let got: Vec<_> = parsed.entries.iter().map(|e| (e.kind, &*e.value)).collect();
        assert_eq!(
            got,
            vec![
                (EntryKind::Exact, "a.com"),
                (EntryKind::Subdomain, "sub.com"),
                (EntryKind::Suffix, "b.com"),
                (EntryKind::Cidr, "10.0.0.0/8"),
            ]
        );
        let skipped: Vec<_> = parsed
            .skipped
            .iter()
            .map(|(k, n)| (k.as_str(), *n))
            .collect();
        assert_eq!(
            skipped,
            vec![
                ("domain_regex", 1),
                ("invert", 1),
                ("logical", 1),
                ("port", 1)
            ]
        );
    }
}
