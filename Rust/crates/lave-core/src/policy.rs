use std::collections::HashMap;
#[cfg(test)]
use std::collections::{BTreeMap, VecDeque};

use serde::Deserialize;

use crate::KernelError;
use crate::domain::{Domain, HostLiteral};

const MAX_CONFIG_BYTES: usize = 1_048_576;
const MAX_RULES: usize = 4096;

/// Policy action for a matched domain or fallback target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    Direct,
    Reject,
    Forward,
}

/// HTTPS CONNECT upstream gateway endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Gateway {
    pub host: Domain,
    pub port: u16,
}

/// Routing result paired with the zero-based original rule index (`None` for default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouteDecision {
    pub action: Route,
    pub rule: Option<u32>,
}

/// Compact immutable reverse-label trie stored in flat contiguous slices for
/// zero-allocation, cache-friendly suffix lookup with subtree minimum-index pruning.
#[derive(Debug, Clone)]
pub struct SuffixIndex {
    arena: Box<[u8]>,
    nodes: Box<[IndexNode]>,
    edges: Box<[Edge]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IndexNode {
    /// Minimum rule index matching exactly at this suffix (`u32::MAX` = none).
    exact_rule: u32,
    min_subtree_rule: u32,
    edge_start: u32,
    edge_end: u32,
}

#[cfg(test)]
struct IndexBuilderNode {
    exact_rule: u32,
    min_subtree_rule: u32,
    children: BTreeMap<String, Self>,
}

#[cfg(test)]
impl IndexBuilderNode {
    fn new() -> Self {
        Self {
            exact_rule: u32::MAX,
            min_subtree_rule: u32::MAX,
            children: BTreeMap::new(),
        }
    }
}

/// DNS labels are at most 63 bytes; the edge encoding stores `len - 1` in 6 bits.
const MAX_LABEL_BYTES: usize = 63;

impl Default for SuffixIndex {
    fn default() -> Self {
        Self::empty()
    }
}

impl SuffixIndex {
    pub fn empty() -> Self {
        Self {
            arena: Box::new([]),
            nodes: Box::new([]),
            edges: Box::new([]),
        }
    }

    /// Builds a flat reverse-label trie from `(lowercase_domain, rule_index)` pairs.
    /// When duplicate suffixes appear, the lowest `rule_index` wins. Leading and trailing
    /// dots are ignored; entries with an empty or over-long inner label are skipped.
    ///
    /// The trie is built level by level straight into its flat form: the entries below each
    /// node are sorted by their next label, so siblings come out in byte order and nodes in
    /// breadth-first order, without an intermediate tree of owned labels (which cost about
    /// seven times the finished index in transient heap for large rule-sets).
    #[allow(clippy::too_many_lines)]
    pub fn build<'a>(entries: impl IntoIterator<Item = (&'a str, u32)>) -> Self {
        /// A suffix still being placed: `labels[start..end]` is its next label and
        /// `labels[..end]` the part not yet in the trie.
        struct Pending<'a> {
            labels: &'a str,
            start: usize,
            end: usize,
            rule: u32,
        }
        impl<'a> Pending<'a> {
            fn new(labels: &'a str, rule: u32) -> Self {
                let mut p = Self {
                    labels,
                    start: 0,
                    end: labels.len(),
                    rule,
                };
                p.start = p.label_start();
                p
            }
            fn label_start(&self) -> usize {
                self.labels.as_bytes()[..self.end]
                    .iter()
                    .rposition(|&b| b == b'.')
                    .map_or(0, |dot| dot + 1)
            }
            #[inline]
            fn label(&self) -> &'a str {
                &self.labels[self.start..self.end]
            }
            /// Moves on to the next label towards the left.
            fn descend(&mut self) {
                self.end = self.start - 1;
                self.start = self.label_start();
            }
        }

        let mut pending: Vec<Pending<'a>> = entries
            .into_iter()
            .filter_map(|(raw, rule)| {
                let labels = raw.trim_matches('.');
                let valid = !labels.is_empty()
                    && labels
                        .split('.')
                        .all(|l| !l.is_empty() && l.len() <= MAX_LABEL_BYTES);
                valid.then(|| Pending::new(labels, rule))
            })
            .collect();
        if pending.is_empty() {
            return Self::empty();
        }

        let mut arena: Vec<u8> = Vec::new();
        let mut nodes = Vec::new();
        nodes.push(IndexNode {
            exact_rule: u32::MAX,
            min_subtree_rule: pending.iter().map(|p| p.rule).min().unwrap_or(u32::MAX),
            edge_start: 0,
            edge_end: 0,
        });
        let mut edges: Vec<Edge> = Vec::new();
        let mut label_offsets: HashMap<&'a str, u32> = HashMap::new();
        // (node, range of `pending` that continues below it), in node order.
        let mut level: Vec<(usize, std::ops::Range<usize>)> = vec![(0, 0..pending.len())];
        while !level.is_empty() {
            let mut next = Vec::new();
            for (node_idx, range) in level {
                let below = &mut pending[range.clone()];
                // Sorted by label; within a label, suffixes ending here come first so the
                // ones that continue form one contiguous run.
                below.sort_unstable_by(|a, b| {
                    a.label()
                        .cmp(b.label())
                        .then_with(|| (a.start != 0).cmp(&(b.start != 0)))
                });
                let edge_start = edges.len() as u32;
                let mut i = 0usize;
                while i < below.len() {
                    let label = below[i].label();
                    let mut j = i;
                    let mut exact_rule = u32::MAX;
                    let mut min_subtree_rule = u32::MAX;
                    let mut first_continuing = None;
                    while j < below.len() && below[j].label() == label {
                        let entry = &mut below[j];
                        min_subtree_rule = min_subtree_rule.min(entry.rule);
                        if entry.start == 0 {
                            exact_rule = exact_rule.min(entry.rule);
                        } else {
                            first_continuing.get_or_insert(j);
                            entry.descend();
                        }
                        j += 1;
                    }
                    let child_idx = nodes.len() as u32;
                    nodes.push(IndexNode {
                        exact_rule,
                        min_subtree_rule,
                        edge_start: 0,
                        edge_end: 0,
                    });
                    let offset = if label.len() <= 8 {
                        0
                    } else {
                        *label_offsets.entry(label).or_insert_with(|| {
                            let pos = arena.len() as u32;
                            arena.extend_from_slice(&label.as_bytes()[8..]);
                            pos
                        })
                    };
                    edges.push(Edge::new(label.as_bytes(), offset, child_idx));
                    if let Some(k) = first_continuing {
                        next.push((child_idx as usize, range.start + k..range.start + j));
                    }
                    i = j;
                }
                nodes[node_idx].edge_start = edge_start;
                nodes[node_idx].edge_end = edges.len() as u32;
            }
            level = next;
        }
        drop(label_offsets);
        drop(pending);

        Self {
            arena: arena.into_boxed_slice(),
            nodes: nodes.into_boxed_slice(),
            edges: edges.into_boxed_slice(),
        }
    }

    /// The original `BTreeMap`-based builder, kept to check [`Self::build`] against.
    #[cfg(test)]
    fn build_reference<'a>(entries: impl IntoIterator<Item = (&'a str, u32)>) -> Self {
        let mut root = IndexBuilderNode::new();
        let mut count = 0usize;
        for (raw, rule_idx) in entries {
            let suffix = raw.trim_matches('.');
            if suffix.is_empty()
                || suffix
                    .split('.')
                    .any(|l| l.is_empty() || l.len() > MAX_LABEL_BYTES)
            {
                continue;
            }
            count += 1;
            let mut node = &mut root;
            node.min_subtree_rule = node.min_subtree_rule.min(rule_idx);
            for label in suffix.rsplit('.') {
                node = node
                    .children
                    .entry(label.to_owned())
                    .or_insert_with(IndexBuilderNode::new);
                node.min_subtree_rule = node.min_subtree_rule.min(rule_idx);
            }
            node.exact_rule = node.exact_rule.min(rule_idx);
        }
        if count == 0 {
            return Self::empty();
        }

        // BFS flattening places sibling edges contiguously in sorted byte order.
        let mut arena = Vec::new();
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        let mut label_offsets: HashMap<String, u32> = HashMap::new();
        let mut queue: VecDeque<IndexBuilderNode> = VecDeque::new();

        nodes.push(IndexNode {
            exact_rule: root.exact_rule,
            min_subtree_rule: root.min_subtree_rule,
            edge_start: 0,
            edge_end: 0,
        });
        queue.push_back(root);

        let mut head = 0usize;
        while let Some(current) = queue.pop_front() {
            let edge_start = edges.len() as u32;
            for (label, child) in current.children {
                let child_idx = nodes.len() as u32;
                nodes.push(IndexNode {
                    exact_rule: child.exact_rule,
                    min_subtree_rule: child.min_subtree_rule,
                    edge_start: 0,
                    edge_end: 0,
                });
                let offset = if label.len() <= 8 {
                    0
                } else {
                    *label_offsets.entry(label.clone()).or_insert_with(|| {
                        let pos = arena.len() as u32;
                        arena.extend_from_slice(&label.as_bytes()[8..]);
                        pos
                    })
                };
                edges.push(Edge::new(label.as_bytes(), offset, child_idx));
                queue.push_back(child);
            }
            nodes[head].edge_start = edge_start;
            nodes[head].edge_end = edges.len() as u32;
            head += 1;
        }

        Self {
            arena: arena.into_boxed_slice(),
            nodes: nodes.into_boxed_slice(),
            edges: edges.into_boxed_slice(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Binary-searches the sorted sibling edges of `node_idx` for `label`. Labels of up to
    /// 8 bytes are decided by one 64-bit comparison without touching the arena; this is the
    /// hot path of every domain rule lookup.
    #[inline]
    fn child(&self, node_idx: usize, label: &[u8]) -> Option<usize> {
        let query_prefix = pack_prefix8(label);
        let node = self.nodes[node_idx];
        let slice = &self.edges[node.edge_start as usize..node.edge_end as usize];
        let mut low = 0usize;
        let mut high = slice.len();
        while low < high {
            let mid = low + ((high - low) >> 1);
            let edge = slice[mid];
            let ord = edge.prefix.cmp(&query_prefix).then_with(|| {
                let edge_len = edge.len();
                if edge_len <= 8 && label.len() <= 8 {
                    std::cmp::Ordering::Equal
                } else {
                    let tail_start = edge.offset();
                    let tail_len = edge_len.saturating_sub(8);
                    let query_tail = if label.len() > 8 { &label[8..] } else { &[] };
                    self.arena[tail_start..tail_start + tail_len].cmp(query_tail)
                }
            });
            match ord {
                std::cmp::Ordering::Equal => return Some(edge.child as usize),
                std::cmp::Ordering::Less => low = mid + 1,
                std::cmp::Ordering::Greater => high = mid,
            }
        }
        None
    }

    /// Returns the lowest `rule_index` whose suffix matches lowercase ASCII `domain`, if any.
    #[inline]
    pub fn lookup_str(&self, domain: &str) -> Option<u32> {
        if self.nodes.is_empty() || domain.is_empty() {
            return None;
        }
        let bytes = domain.as_bytes();
        let mut node_idx = 0usize;
        let mut best_rule = u32::MAX;
        let mut end = bytes.len();
        while end > 0 {
            let mut start = end;
            while start > 0 && bytes[start - 1] != b'.' {
                start -= 1;
            }
            let Some(child_idx) = self.child(node_idx, &bytes[start..end]) else {
                break;
            };
            let child = self.nodes[child_idx];
            if child.min_subtree_rule >= best_rule {
                break;
            }
            if child.exact_rule < best_rule {
                best_rule = child.exact_rule;
                if best_rule == 0 {
                    break;
                }
            }
            node_idx = child_idx;
            end = start.saturating_sub(1);
        }
        (best_rule != u32::MAX).then_some(best_rule)
    }

    /// Returns `true` if any stored suffix matches `domain`.
    #[inline]
    pub fn matches_str(&self, domain: &str) -> bool {
        self.lookup_str(domain).is_some()
    }

    /// Returns `true` only when `domain` itself was stored (no parent-suffix match).
    pub fn lookup_exact(&self, domain: &str) -> bool {
        if self.nodes.is_empty() || domain.is_empty() {
            return false;
        }
        let mut node_idx = 0usize;
        for label in domain.as_bytes().rsplit(|&b| b == b'.') {
            if label.is_empty() || label.len() > MAX_LABEL_BYTES {
                return false;
            }
            let Some(child_idx) = self.child(node_idx, label) else {
                return false;
            };
            node_idx = child_idx;
        }
        self.nodes[node_idx].exact_rule != u32::MAX
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Edge {
    /// First up to 8 bytes of the lowercase ASCII label, big-endian zero-padded.
    /// Since every valid DNS label byte is >= b'-' (45) > 0, `prefix` preserves exact
    /// lexicographical order and resolves any label <= 8 bytes in one 64-bit comparison.
    prefix: u64,
    /// Bit-packed `(arena_offset << 6) | (len - 1)` (supports up to 64 MiB arena and len 1..=64).
    offset_and_len: u32,
    child: u32,
}

impl Edge {
    #[inline]
    fn new(label: &[u8], offset: u32, child: u32) -> Self {
        let len_minus_one = u32::from((label.len() - 1) as u8);
        Self {
            prefix: pack_prefix8(label),
            offset_and_len: (offset << 6) | len_minus_one,
            child,
        }
    }

    #[inline]
    fn offset(self) -> usize {
        (self.offset_and_len >> 6) as usize
    }

    #[inline]
    fn len(self) -> usize {
        ((self.offset_and_len & 0x3F) as usize) + 1
    }
}

#[inline]
fn pack_prefix8(label: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let n = label.len().min(8);
    buf[..n].copy_from_slice(&label[..n]);
    u64::from_be_bytes(buf)
}

/// Immutable compiled routing policy snapshot.
#[derive(Debug, Clone)]
pub struct Policy {
    gateway: Option<Gateway>,
    fallback: Route,
    index: SuffixIndex,
    routes: Box<[Route]>,
}

impl Policy {
    /// Direct-only policy with no rules and no gateway.
    pub fn direct() -> Self {
        Self {
            gateway: None,
            fallback: Route::Direct,
            index: SuffixIndex::empty(),
            routes: Box::new([]),
        }
    }

    /// Programmatically builds and validates a policy.
    pub fn new(
        default_route: Route,
        rules: &[(Domain, Route)],
        gateway: Option<Gateway>,
    ) -> Result<Self, KernelError> {
        if rules.len() > MAX_RULES {
            return Err(KernelError::InvalidConfig);
        }
        if let Some(ref gw) = gateway {
            if gw.port == 0 {
                return Err(KernelError::InvalidConfig);
            }
            if HostLiteral::classify(&gw.host) == HostLiteral::InvalidNumeric {
                return Err(KernelError::InvalidHost);
            }
        }
        let needs_gateway = default_route == Route::Forward
            || rules.iter().any(|(_, action)| *action == Route::Forward);
        if needs_gateway && gateway.is_none() {
            return Err(KernelError::InvalidConfig);
        }

        let index = SuffixIndex::build(
            rules
                .iter()
                .enumerate()
                .map(|(i, (suffix, _))| (suffix.as_str(), i as u32)),
        );
        Ok(Self {
            gateway,
            fallback: default_route,
            index,
            routes: rules.iter().map(|(_, r)| *r).collect(),
        })
    }

    /// Strictly parses and validates a JSON v1 policy document (max 1 MiB, max 4096 rules).
    pub fn from_json_bytes(json: &[u8]) -> Result<Self, KernelError> {
        if json.len() > MAX_CONFIG_BYTES {
            return Err(KernelError::InvalidConfig);
        }
        let raw: serde_json::Value =
            serde_json::from_slice(json).map_err(|_| KernelError::InvalidConfig)?;
        let Some(root) = raw.as_object() else {
            return Err(KernelError::InvalidConfig);
        };

        for key in root.keys() {
            if !matches!(key.as_str(), "version" | "default" | "rules" | "gateway") {
                return Err(KernelError::InvalidConfig);
            }
        }

        if root.get("version").and_then(exact_u64) != Some(1) {
            return Err(KernelError::InvalidConfig);
        }

        let fallback = root
            .get("default")
            .and_then(serde_json::Value::as_str)
            .and_then(parse_route)
            .ok_or(KernelError::InvalidConfig)?;

        let entries = root
            .get("rules")
            .and_then(serde_json::Value::as_array)
            .ok_or(KernelError::InvalidConfig)?;
        if entries.len() > MAX_RULES {
            return Err(KernelError::InvalidConfig);
        }

        let mut rules = Vec::with_capacity(entries.len());
        for entry in entries {
            let Some(map) = entry.as_object() else {
                return Err(KernelError::InvalidConfig);
            };
            if map.len() != 2 || !map.contains_key("suffix") || !map.contains_key("action") {
                return Err(KernelError::InvalidConfig);
            }
            let suffix = map
                .get("suffix")
                .and_then(serde_json::Value::as_str)
                .ok_or(KernelError::InvalidConfig)?;
            let action = map
                .get("action")
                .and_then(serde_json::Value::as_str)
                .and_then(parse_route)
                .ok_or(KernelError::InvalidConfig)?;
            rules.push((Domain::parse(suffix)?, action));
        }

        let gateway = if let Some(gw_val) = root.get("gateway") {
            let Some(map) = gw_val.as_object() else {
                return Err(KernelError::InvalidConfig);
            };
            if map.len() != 2 || !map.contains_key("host") || !map.contains_key("port") {
                return Err(KernelError::InvalidConfig);
            }
            let host = map
                .get("host")
                .and_then(serde_json::Value::as_str)
                .ok_or(KernelError::InvalidConfig)?;
            let port_num = map
                .get("port")
                .and_then(exact_u64)
                .ok_or(KernelError::InvalidConfig)?;
            let port = u16::try_from(port_num).map_err(|_| KernelError::InvalidConfig)?;
            if port == 0 {
                return Err(KernelError::InvalidConfig);
            }
            Some(Gateway {
                host: Domain::parse(host)?,
                port,
            })
        } else {
            None
        };

        Self::new(fallback, &rules, gateway)
    }

    #[inline]
    pub fn gateway(&self) -> Option<&Gateway> {
        self.gateway.as_ref()
    }

    /// DNS-free first-match-wins lookup. Literal IP requests (`None`) use the default route.
    #[inline]
    pub fn decide(&self, domain: Option<&Domain>) -> RouteDecision {
        if let Some(d) = domain
            && let Some(rule) = self.index.lookup_str(d.as_str())
        {
            return RouteDecision {
                action: self.routes[rule as usize],
                rule: Some(rule),
            };
        }
        RouteDecision {
            action: self.fallback,
            rule: None,
        }
    }
}

fn exact_u64(value: &serde_json::Value) -> Option<u64> {
    // serde_json strictly separates booleans and floating-point numbers from integers:
    // `as_u64()` returns `None` for `true`, `1.0`, `1.5`, and negative numbers.
    value.as_u64()
}

fn parse_route(s: &str) -> Option<Route> {
    match s {
        "direct" => Some(Route::Direct),
        "reject" => Some(Route::Reject),
        "forward" => Some(Route::Forward),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_matching_suffix_preserves_labels_and_order() {
        let json = br#"{"version":1,"default":"reject","rules":[{"suffix":"API.Example.","action":"direct"},{"suffix":"example","action":"reject"}]}"#;
        let policy = Policy::from_json_bytes(json).unwrap();
        assert_eq!(
            policy.decide(Some(&Domain::parse("x.api.example").unwrap())),
            RouteDecision {
                action: Route::Direct,
                rule: Some(0)
            }
        );
        assert_eq!(
            policy
                .decide(Some(&Domain::parse("api.EXAMPLE.").unwrap()))
                .action,
            Route::Direct
        );
        assert_eq!(
            policy
                .decide(Some(&Domain::parse("notapi.example").unwrap()))
                .rule,
            Some(1)
        );
        assert_eq!(
            policy
                .decide(Some(&Domain::parse("notexample").unwrap()))
                .rule,
            None
        );
        assert_eq!(policy.decide(None).action, Route::Reject);
    }

    #[test]
    fn invalid_configurations_fail_before_publication() {
        let cases = [
            r#"{"version":1,"default":"forward","rules":[]}"#,
            r#"{"version":1,"default":"direct","rule":[]}"#,
            r#"{"version":true,"default":"direct","rules":[]}"#,
            r#"{"version":1.0,"default":"direct","rules":[]}"#,
            r#"{"version":1.5,"default":"direct","rules":[]}"#,
            r#"{"version":1,"default":"direct","rules":[{"suffix":"..example","action":"direct"}]}"#,
            r#"{"version":1,"default":"forward","rules":[],"gateway":{"host":"proxy","port":0}}"#,
            r#"{"version":1,"default":"forward","rules":[],"gateway":{"host":"proxy","port":true}}"#,
            r#"{"version":1,"default":"forward","rules":[],"gateway":{"host":"proxy","port":443.0}}"#,
            r#"{"version":1,"default":"forward","rules":[],"gateway":{"host":"0177.0.0.1","port":443}}"#,
            r#"{"version":1,"default":"forward","rules":[],"gateway":{"host":"127.1","port":443}}"#,
            r#"{"version":1,"default":"forward","rules":[],"gateway":{"host":"256.1.2.3","port":443}}"#,
            r#"{"version":1,"default":"forward","rules":[],"gateway":{"host":"0x7f000001","port":443}}"#,
        ];
        for raw in cases {
            assert!(
                Policy::from_json_bytes(raw.as_bytes()).is_err(),
                "expected config rejection for {raw}"
            );
        }
    }

    #[test]
    fn trie_matches_linear_reference_scan_across_layered_rules() {
        let gw = Gateway {
            host: Domain::parse("127.0.0.1").unwrap(),
            port: 8443,
        };
        let specs = [
            ("b.a.com", Route::Direct),
            ("a.com", Route::Forward),
            ("c.b.a.com", Route::Reject),
            ("com", Route::Reject),
            ("a.com", Route::Direct),
            ("x.net", Route::Forward),
            ("sub.x.net", Route::Direct),
            ("org", Route::Direct),
            ("deep.leaf.org", Route::Forward),
        ];
        let rules: Vec<_> = specs
            .iter()
            .map(|(s, a)| (Domain::parse(s).unwrap(), *a))
            .collect();
        let policy = Policy::new(Route::Reject, &rules, Some(gw)).unwrap();

        for query in [
            "c.b.a.com",
            "d.c.b.a.com",
            "z.b.a.com",
            "other.a.com",
            "a.com",
            "unmatched.com",
            "notcom",
            "a.sub.x.net",
            "x.net",
            "deep.leaf.org",
            "leaf.org",
            "host.org",
            "unknown.io",
        ] {
            let domain = Domain::parse(query).unwrap();
            let expected = rules
                .iter()
                .enumerate()
                .find(|(_, (suffix, _))| {
                    domain.as_str() == suffix.as_str()
                        || domain
                            .as_str()
                            .strip_suffix(suffix.as_str())
                            .is_some_and(|prefix| prefix.ends_with('.'))
                })
                .map_or(
                    RouteDecision {
                        action: Route::Reject,
                        rule: None,
                    },
                    |(idx, (_, action))| RouteDecision {
                        action: *action,
                        rule: Some(idx as u32),
                    },
                );
            assert_eq!(
                policy.decide(Some(&domain)),
                expected,
                "mismatch for {query}"
            );
        }
    }

    #[test]
    fn level_builder_matches_reference_builder() {
        // Deterministic pseudo-random suffix sets: shared parents, long (> 8 byte) labels
        // with repeated tails, duplicates with different rules, stray dots and invalid
        // entries that both builders must skip.
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let labels = [
            "a",
            "com",
            "cn",
            "net",
            "example",
            "cdn",
            "api",
            "googlevideo",
            "longlabel-xyz",
            "longlabel-xyw",
            "b",
            "akamaiedge",
            "sub",
            "x1",
            "edge-cache-01",
            "com.cn",
        ];
        let too_long = "z".repeat(64);
        for round in 0..40 {
            let mut owned: Vec<String> = Vec::new();
            for _ in 0..=(round * 7) {
                let depth = 1 + next(4);
                let mut parts: Vec<&str> = (0..depth).map(|_| labels[next(labels.len())]).collect();
                match next(20) {
                    0 => parts.push(""),
                    1 => parts.push(&too_long),
                    _ => {}
                }
                let mut d = parts.join(".");
                if next(10) == 0 {
                    d = format!(".{d}.");
                }
                owned.push(d);
            }
            let entries: Vec<(&str, u32)> = owned
                .iter()
                .map(|d| (d.as_str(), next(50) as u32))
                .collect();
            let fast = SuffixIndex::build(entries.iter().copied());
            let reference = SuffixIndex::build_reference(entries.iter().copied());
            assert_eq!(fast.arena, reference.arena, "round {round}");
            assert_eq!(fast.edges, reference.edges, "round {round}");
            assert_eq!(fast.nodes.len(), reference.nodes.len(), "round {round}");
            for (a, b) in fast.nodes.iter().zip(reference.nodes.iter()) {
                assert_eq!(
                    (a.exact_rule, a.min_subtree_rule),
                    (b.exact_rule, b.min_subtree_rule)
                );
                // Leaves differ only in where their empty edge range points.
                if b.edge_start == b.edge_end {
                    assert_eq!(a.edge_start, a.edge_end);
                } else {
                    assert_eq!((a.edge_start, a.edge_end), (b.edge_start, b.edge_end));
                }
            }
            for _ in 0..200 {
                let depth = 1 + next(5);
                let q: Vec<&str> = (0..depth).map(|_| labels[next(labels.len())]).collect();
                let q = q.join(".");
                assert_eq!(fast.lookup_str(&q), reference.lookup_str(&q), "{q}");
                assert_eq!(fast.lookup_exact(&q), reference.lookup_exact(&q), "{q}");
            }
        }
        assert!(SuffixIndex::build([("..", 1), ("", 2)]).is_empty());
    }

    #[test]
    fn max_4096_rules_and_overflow_rejection() {
        let mut rules: Vec<_> = (0..4096)
            .map(|i| {
                (
                    Domain::parse(&format!("r{i}.example.net")).unwrap(),
                    Route::Direct,
                )
            })
            .collect();
        let policy = Policy::new(Route::Reject, &rules, None).unwrap();
        assert_eq!(
            policy
                .decide(Some(&Domain::parse("h.r0.example.net").unwrap()))
                .rule,
            Some(0)
        );
        assert_eq!(
            policy
                .decide(Some(&Domain::parse("h.r4095.example.net").unwrap()))
                .rule,
            Some(4095)
        );
        assert_eq!(
            policy
                .decide(Some(&Domain::parse("h.r4096.example.net").unwrap()))
                .rule,
            None
        );

        rules.push((
            Domain::parse("overflow.example.net").unwrap(),
            Route::Direct,
        ));
        assert_eq!(
            Policy::new(Route::Direct, &rules, None).unwrap_err(),
            KernelError::InvalidConfig
        );
    }
}
