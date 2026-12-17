//! Matching primitives shared by every Lave rule engine.
//!
//! WRL, the compiled routing profile and external rule-sets used to carry their own copies
//! of suffix matching, host normalization and domain-set storage. Small differences between
//! those copies meant the same host could match in one layer and miss in another. Every
//! engine now asks this module, so "matches" means the same thing everywhere.

use std::collections::HashSet;
use std::net::IpAddr;

use aho_corasick::AhoCorasick;

use crate::domain::Domain;
use crate::policy::SuffixIndex;
use crate::rulelist::{EntryKind, ListEntry};

/// The two identities a destination host can present to rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKey {
    /// Literal IP address, with IPv6 brackets removed.
    pub ip: Option<IpAddr>,
    /// Normalized domain when the host is a valid name rather than a literal.
    pub domain: Option<Domain>,
}

/// Zero-allocation borrowed form of [`HostKey`] for hot-path rule evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyRef<'a> {
    pub ip: Option<IpAddr>,
    pub domain: Option<std::borrow::Cow<'a, str>>,
}

impl<'a> HostKeyRef<'a> {
    #[inline]
    pub fn parse(host: &'a str) -> Self {
        let trimmed = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        // Fast pre-check: an IPv4/IPv6 literal starts with an ASCII hex digit or `:` (never a letter > 'f').
        let maybe_ip = trimmed.as_bytes().first().is_some_and(|b| {
            b.is_ascii_digit() || *b == b':' || (trimmed.contains(':') && b.is_ascii_hexdigit())
        });
        if maybe_ip && let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Self {
                ip: Some(ip),
                domain: None,
            };
        }
        Self {
            ip: None,
            domain: Domain::normalize_cow(trimmed).ok(),
        }
    }

    #[inline]
    pub fn domain_str(&self) -> &str {
        self.domain.as_deref().unwrap_or("")
    }
}

impl HostKey {
    /// Splits `host` into a literal IP or a normalized domain. Invalid names yield neither.
    pub fn parse(host: &str) -> Self {
        let trimmed = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Self {
                ip: Some(ip),
                domain: None,
            };
        }
        Self {
            ip: None,
            domain: Domain::parse(trimmed).ok(),
        }
    }

    /// Normalized domain text, or `""` for literals and invalid names.
    #[inline]
    pub fn domain_str(&self) -> &str {
        self.domain.as_ref().map_or("", Domain::as_str)
    }
}

/// Label-boundary suffix test: `example.com` matches itself and `a.example.com`,
/// never `notexample.com`.
#[inline]
pub fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Non-backtracking linear-time wildcard matcher (`*` matches 0+ chars, `?` matches 1 char).
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pattern: Option<usize> = None;
    let mut star_text = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pattern = Some(pi);
            star_text = ti;
            pi += 1;
        } else if let Some(sp) = star_pattern {
            pi = sp + 1;
            star_text += 1;
            ti = star_text;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Exact domains, label-boundary suffixes, keywords and wildcards behind one `matches` call.
///
/// Four domain matchers are kept apart because ecosystems disagree on what the same spelling
/// means: exact, suffix (apex and subdomains), subdomain-only (Mihomo's `.example.com`) and
/// one-label wildcard (Mihomo's `*.example.com`: `a.example.com`, not `a.b.example.com`).
/// Keywords are substrings and any other pattern with `*` or `?` is a character glob.
///
/// Exceptions (Adblock `@@` rules, WRL `!item`) take names back out: a name matches when a
/// pattern matches it and no exception does.
#[derive(Debug, Clone)]
pub struct DomainMatcher {
    exact: HashSet<Box<str>>,
    suffix: SuffixIndex,
    subdomains: SuffixIndex,
    one_label: SuffixIndex,
    keywords: Box<[Box<str>]>,
    /// One automaton for every keyword once there are enough of them that scanning each in
    /// turn would dominate a miss (ad lists carry hundreds).
    keyword_automaton: Option<AhoCorasick>,
    globs: Box<[Box<str>]>,
    exceptions: Option<Box<DomainMatcher>>,
}

/// Keyword counts above this are matched through one Aho-Corasick automaton.
const KEYWORD_SCAN_LIMIT: usize = 8;

impl Default for DomainMatcher {
    fn default() -> Self {
        DomainMatcherBuilder::default().build()
    }
}

impl DomainMatcher {
    #[inline]
    pub fn matches(&self, domain: &str) -> bool {
        self.matches_patterns(domain)
            && !self.exceptions.as_ref().is_some_and(|e| e.matches(domain))
    }

    #[inline]
    fn matches_patterns(&self, domain: &str) -> bool {
        if domain.is_empty() {
            return false;
        }
        // Empty matchers are skipped outright: most sets use one or two kinds, and this runs
        // for every rule that references a set.
        if (!self.exact.is_empty() && self.exact.contains(domain))
            || self.suffix.matches_str(domain)
        {
            return true;
        }
        if !(self.one_label.is_empty() && self.subdomains.is_empty())
            && let Some((_, parent)) = domain.split_once('.')
            && (self.one_label.lookup_exact(parent) || self.subdomains.matches_str(parent))
        {
            return true;
        }
        let keyword_hit = match &self.keyword_automaton {
            Some(ac) => ac.is_match(domain),
            None => self.keywords.iter().any(|k| domain.contains(k.as_ref())),
        };
        keyword_hit || self.globs.iter().any(|g| glob_matches(g, domain))
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && self.suffix.is_empty()
            && self.subdomains.is_empty()
            && self.one_label.is_empty()
            && self.keywords.is_empty()
            && self.globs.is_empty()
    }
}

/// Collects patterns, deduplicating and validating them before a [`DomainMatcher`] is built.
#[derive(Debug, Default)]
pub struct DomainMatcherBuilder {
    exact: HashSet<Box<str>>,
    suffixes: HashSet<Box<str>>,
    subdomains: HashSet<Box<str>>,
    one_label: HashSet<Box<str>>,
    keywords: HashSet<Box<str>>,
    globs: HashSet<Box<str>>,
    exceptions: Option<Box<DomainMatcherBuilder>>,
}

impl DomainMatcherBuilder {
    /// Patterns that take names back out of this matcher (Adblock `@@`, WRL `!item`).
    pub fn exceptions(&mut self) -> &mut DomainMatcherBuilder {
        self.exceptions.get_or_insert_with(Box::default)
    }

    /// Adds a domain-shaped list entry. Address entries are not domain patterns and are
    /// refused with `false`.
    pub fn entry(&mut self, e: &ListEntry) -> bool {
        match e.kind {
            EntryKind::Exact => self.exact(&e.value),
            EntryKind::Suffix => self.suffix(&e.value),
            EntryKind::Subdomain => self.subdomain(&e.value),
            EntryKind::OneLabel => self.one_label(&e.value),
            EntryKind::Keyword => self.keyword(&e.value),
            EntryKind::Glob => self.glob(&e.value),
            EntryKind::Cidr | EntryKind::LiteralIp => false,
        }
    }

    /// Adds a one-label wildcard parent: `example.com` then matches `a.example.com` only.
    pub fn one_label(&mut self, raw: &str) -> bool {
        Domain::parse(raw.trim_start_matches("*.")).is_ok_and(|d| {
            self.one_label.insert(d.into_boxed_str());
            true
        })
    }

    /// Adds an exact domain. Returns `false` (and adds nothing) for an invalid name.
    pub fn exact(&mut self, raw: &str) -> bool {
        Domain::parse(raw).is_ok_and(|d| {
            self.exact.insert(d.into_boxed_str());
            true
        })
    }

    /// Adds a label-boundary suffix. A leading `.` or `+.` is accepted and ignored.
    pub fn suffix(&mut self, raw: &str) -> bool {
        let clean = raw
            .strip_prefix("+.")
            .unwrap_or(raw)
            .trim_start_matches('.');
        Domain::parse(clean).is_ok_and(|d| {
            self.suffixes.insert(d.into_boxed_str());
            true
        })
    }

    /// Adds a subdomain-only suffix: `example.com` then matches `a.example.com` but not the
    /// apex. This is what Mihomo domain lists mean by `.example.com`.
    pub fn subdomain(&mut self, raw: &str) -> bool {
        Domain::parse(raw.trim_start_matches('.')).is_ok_and(|d| {
            self.subdomains.insert(d.into_boxed_str());
            true
        })
    }

    /// Adds a case-insensitive substring keyword. Empty keywords are refused.
    pub fn keyword(&mut self, raw: &str) -> bool {
        let k = raw.trim().to_ascii_lowercase();
        if k.is_empty() {
            return false;
        }
        self.keywords.insert(k.into_boxed_str());
        true
    }

    /// Adds a bare domain-list wildcard. `*.example.com` follows the Mihomo convention and
    /// matches exactly one extra label; any other pattern is a character glob.
    pub fn wildcard(&mut self, raw: &str) -> bool {
        let p = raw.trim().to_ascii_lowercase();
        if let Some(parent) = p.strip_prefix("*.")
            && !parent.contains(['*', '?'])
        {
            return Domain::parse(parent).is_ok_and(|d| {
                self.one_label.insert(d.into_boxed_str());
                true
            });
        }
        self.glob(&p)
    }

    /// Adds a character glob (`*` = any run of characters, `?` = one character), the
    /// `DOMAIN-WILDCARD` semantics of Surge and Loon.
    pub fn glob(&mut self, raw: &str) -> bool {
        let p = raw.trim().to_ascii_lowercase();
        if p.is_empty() || p.bytes().any(|b| b.is_ascii_whitespace() || b == b',') {
            return false;
        }
        self.globs.insert(p.into_boxed_str());
        true
    }

    /// Number of distinct patterns collected so far.
    pub fn len(&self) -> usize {
        self.exact.len()
            + self.suffixes.len()
            + self.subdomains.len()
            + self.one_label.len()
            + self.keywords.len()
            + self.globs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn build(self) -> DomainMatcher {
        let mut keywords: Vec<Box<str>> = self.keywords.into_iter().collect();
        // Shorter keywords first: they match more hosts and end the scan sooner.
        keywords.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        let mut globs: Vec<Box<str>> = self.globs.into_iter().collect();
        globs.sort();
        let mut exact = self.exact;
        exact.shrink_to_fit();
        let keyword_automaton = (keywords.len() > KEYWORD_SCAN_LIMIT)
            .then(|| AhoCorasick::new(keywords.iter().map(AsRef::<str>::as_ref)).ok())
            .flatten();
        DomainMatcher {
            keyword_automaton,
            exact,
            suffix: SuffixIndex::build(self.suffixes.iter().map(|s| (&**s, 0))),
            subdomains: SuffixIndex::build(self.subdomains.iter().map(|s| (&**s, 0))),
            one_label: SuffixIndex::build(self.one_label.iter().map(|s| (&**s, 0))),
            keywords: keywords.into_boxed_slice(),
            globs: globs.into_boxed_slice(),
            exceptions: self
                .exceptions
                .filter(|e| !e.is_empty())
                .map(|e| Box::new(e.build())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_key_separates_literals_and_names() {
        assert_eq!(
            HostKey::parse("[::1]").ip,
            Some("::1".parse::<IpAddr>().unwrap())
        );
        assert_eq!(HostKey::parse("API.Example.").domain_str(), "api.example");
        let bad = HostKey::parse("bad host");
        assert!(bad.ip.is_none() && bad.domain.is_none());
    }

    #[test]
    fn suffix_respects_label_boundaries() {
        assert!(domain_matches_suffix("example.com", "example.com"));
        assert!(domain_matches_suffix("a.example.com", "example.com"));
        assert!(!domain_matches_suffix("notexample.com", "example.com"));
    }

    #[test]
    fn matcher_combines_every_pattern_kind() {
        let mut b = DomainMatcherBuilder::default();
        assert!(b.exact("Exact.Example"));
        assert!(b.suffix("+.suffix.example"));
        assert!(b.suffix(".dot.example"));
        assert!(b.keyword("Track"));
        assert!(b.wildcard("*.one.example"));
        assert!(b.wildcard("cdn-??.glob.example"));
        assert!(b.glob("*.deep.example"));
        assert!(b.subdomain(".sub.example"));
        assert!(!b.exact("bad host"));
        assert!(!b.keyword("  "));
        let m = b.build();
        assert!(m.matches("exact.example") && !m.matches("x.exact.example"));
        assert!(m.matches("suffix.example") && m.matches("a.b.suffix.example"));
        assert!(m.matches("dot.example"));
        assert!(m.matches("my.tracker.net"));
        assert!(m.matches("a.one.example"));
        assert!(!m.matches("one.example") && !m.matches("a.b.one.example"));
        assert!(m.matches("cdn-01.glob.example") && !m.matches("cdn-1.glob.example"));
        assert!(m.matches("a.b.deep.example"));
        assert!(m.matches("a.b.sub.example") && !m.matches("sub.example"));
        assert!(!m.matches(""));
        assert!(DomainMatcher::default().is_empty());
    }

    #[test]
    fn many_keywords_match_through_one_automaton() {
        let mut b = DomainMatcherBuilder::default();
        for i in 0..40 {
            assert!(b.keyword(&format!("track{i:02}x")));
        }
        let m = b.build();
        assert!(m.keyword_automaton.is_some());
        assert!(m.matches("a.track17x.example") && m.matches("track39xyz.net"));
        assert!(!m.matches("track40x.example") && !m.matches("tracker.example"));
    }

    #[test]
    fn exceptions_take_names_back_out() {
        let mut b = DomainMatcherBuilder::default();
        assert!(b.suffix("ads.example"));
        assert!(b.suffix("imp.example"));
        assert!(b.exceptions().suffix("ok.ads.example"));
        // An exception's own exceptions put names back in (`$important` blocks).
        assert!(b.exceptions().suffix("imp.example"));
        assert!(b.exceptions().exceptions().exact("imp.example"));
        let m = b.build();
        assert!(m.matches("x.ads.example"));
        assert!(!m.matches("ok.ads.example") && !m.matches("a.ok.ads.example"));
        assert!(m.matches("imp.example") && !m.matches("www.imp.example"));
    }
}
