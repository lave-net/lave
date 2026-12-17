//! Subscription sources refreshed by `laved` itself: a node (airport) link that feeds the
//! routing profile, and a rule link (Clash/Mihomo, Surge, Loon…) compiled into a WRL layer
//! that sits after the user's own WRL rules.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use lave_core::rulelist::{ListDialect, is_rule_option};
use lave_core::wrl::{ImportOptions, ImportedRules, import_rules};
use lave_core::{
    DEFAULT_ZHIDU_WORKBENCH_ORIGIN, ZhiduProfileMeta, ZhiduUrlResolution,
    inspect_zhidu_delivery_url, mask_zhidu_url,
};
use serde::{Deserialize, Serialize};

pub const MAX_MAIN_BYTES: usize = 8 << 20;
/// Largest single remote list (a full classical ad list is ~11 MiB).
pub const MAX_LIST_BYTES: usize = 16 << 20;
pub const MAX_REMOTE_LISTS: usize = 24;
/// Entries (list members plus the subscription's own rules) a rule layer holds. Lists become
/// indexed sets, so this costs roughly 50 bytes per entry once compiled; the budget is shared
/// fairly between lists instead of going to whichever comes first.
pub const LAYER_ENTRY_BUDGET: usize = 400_000;
/// [`LAYER_ENTRY_BUDGET`] on routers that run in low-memory mode.
pub const LAYER_ENTRY_BUDGET_LOW_MEMORY: usize = 120_000;
/// Header line that separates the user's WRL from the generated subscription layer.
pub const LAYER_HEADER: &str = "# ── 规则订阅（自动生成，请勿编辑）──";
/// Marks the block of active plugins' `[Rule]` modules inside the effective WRL.
pub const PLUGIN_HEADER: &str = "# ── 插件规则（自动生成，请勿编辑）──";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubKind {
    Nodes,
    Rules,
}

impl SubKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "nodes" => Some(Self::Nodes),
            "rules" => Some(Self::Rules),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nodes => "nodes",
            Self::Rules => "rules",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Nodes => 0,
            Self::Rules => 1,
        }
    }
}

/// Airport traffic quota from the `Subscription-Userinfo` response header.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubUsage {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    /// Unix seconds; `0` when the airport did not report an expiry.
    pub expire: u64,
}

/// Parses `upload=1; download=2; total=3; expire=4` (unknown keys ignored).
pub fn parse_userinfo(header: &str) -> Option<SubUsage> {
    let mut usage = SubUsage::default();
    let mut any = false;
    for part in header.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let Ok(n) = v.trim().parse::<f64>() else {
            continue;
        };
        if !n.is_finite() || n < 0.0 || n > 1e18 {
            continue;
        }
        #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
        let n = n as u64;
        match k.trim().to_ascii_lowercase().as_str() {
            "upload" => usage.upload = n,
            "download" => usage.download = n,
            "total" => usage.total = n,
            "expire" => usage.expire = n,
            _ => continue,
        }
        any = true;
    }
    any.then_some(usage)
}

/// Persisted outcome of the last refresh (survives daemon restarts).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SubMeta {
    pub last_ok_ms: u64,
    pub last_attempt_ms: u64,
    pub last_checked_ms: u64,
    pub last_error: Option<String>,
    pub stats: serde_json::Map<String, serde_json::Value>,
    pub usage: Option<SubUsage>,
    pub format: Option<String>,
    pub etag: Option<String>,
    pub not_modified: bool,
    pub profile_digest: Option<String>,
    pub zhidu: Option<ZhiduProfileMeta>,
    pub auto_upgraded_from: Option<String>,
    pub suggested_interval_hours: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct SubSlot {
    pub url: String,
    pub auto_update: bool,
    pub interval_hours: u32,
    pub updating: bool,
    /// Set when a new URL arrives while an older refresh is in flight so `finish()` triggers it.
    pub pending_resync: bool,
    pub meta: SubMeta,
}

impl SubSlot {
    fn due_at_ms(&self) -> Option<u64> {
        if self.url.is_empty() || !self.auto_update {
            return None;
        }
        let interval = u64::from(self.interval_hours.clamp(1, 168)) * 3_600_000;
        // Failed refreshes retry within the hour instead of waiting a full interval.
        let wait = if self.meta.last_error.is_some() {
            interval.min(3_600_000)
        } else {
            interval
        };
        Some(self.meta.last_attempt_ms.saturating_add(wait))
    }
}

/// Shared state for both subscription kinds.
#[derive(Debug)]
pub struct SubscriptionHub {
    slots: Mutex<[SubSlot; 2]>,
    state_path: Option<PathBuf>,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Display form of a link that never reveals the access token:
/// `https://sub.zhidu.app/s/…/lave.json` for 织渡 links, `https://host/…` otherwise.
pub fn mask_url(url: &str) -> String {
    let masked = mask_zhidu_url(url);
    if !masked.is_empty() {
        return masked;
    }
    match crate::fetch::parse_url(url) {
        Ok(u) => format!("{}://{}/…", if u.https { "https" } else { "http" }, u.host),
        Err(_) => String::new(),
    }
}

impl SubscriptionHub {
    pub fn new(cfg: &crate::config::RouterConfig) -> Self {
        let state_path = cfg.state_dir().map(|d| d.join("subscriptions.json"));
        let saved: HashMap<String, SubMeta> = state_path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let slot = |url: &str, auto: bool, hours: u32, kind: SubKind| SubSlot {
            url: url.trim().to_owned(),
            auto_update: auto,
            interval_hours: hours.clamp(1, 168),
            updating: false,
            pending_resync: false,
            meta: saved.get(kind.as_str()).cloned().unwrap_or_default(),
        };
        Self {
            slots: Mutex::new([
                slot(
                    &cfg.subscription_url,
                    cfg.auto_update,
                    cfg.update_interval_hours,
                    SubKind::Nodes,
                ),
                slot(
                    &cfg.rules_url,
                    cfg.rules_auto_update,
                    cfg.rules_update_interval_hours,
                    SubKind::Rules,
                ),
            ]),
            state_path,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, [SubSlot; 2]> {
        self.slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn slot(&self, kind: SubKind) -> SubSlot {
        self.lock()[kind.index()].clone()
    }

    pub fn update_slot(&self, kind: SubKind, f: impl FnOnce(&mut SubSlot)) -> SubSlot {
        let mut slots = self.lock();
        f(&mut slots[kind.index()]);
        slots[kind.index()].clone()
    }

    /// Marks `kind` as updating; returns the link to fetch, or `None` when there is nothing to
    /// do (no link, or a refresh is already running).
    pub fn begin(&self, kind: SubKind) -> Option<String> {
        let mut slots = self.lock();
        let s = &mut slots[kind.index()];
        if s.url.is_empty() || s.updating {
            return None;
        }
        s.updating = true;
        s.meta.last_attempt_ms = now_ms();
        Some(s.url.clone())
    }

    /// Records a refresh outcome and persists it. A link that changed mid-refresh is not
    /// credited with the result; returns `true` when another refresh was queued for a newer URL.
    pub fn finish(&self, kind: SubKind, url: &str, outcome: Result<SubMeta, String>) -> bool {
        let should_resync = {
            let mut slots = self.lock();
            let s = &mut slots[kind.index()];
            s.updating = false;
            let resync = std::mem::take(&mut s.pending_resync) && !s.url.is_empty();
            if s.url != url {
                return resync || !s.url.is_empty();
            }
            match outcome {
                Ok(mut meta) => {
                    let now = now_ms();
                    meta.last_attempt_ms = s.meta.last_attempt_ms;
                    meta.last_checked_ms = now;
                    meta.last_error = None;
                    if meta.auto_upgraded_from.is_none() {
                        meta.auto_upgraded_from
                            .clone_from(&s.meta.auto_upgraded_from);
                    }
                    if meta.suggested_interval_hours.is_none() {
                        meta.suggested_interval_hours = s.meta.suggested_interval_hours;
                    }
                    if meta.not_modified {
                        meta.last_ok_ms = if s.meta.last_ok_ms > 0 {
                            s.meta.last_ok_ms
                        } else {
                            now
                        };
                        if meta.stats.is_empty() {
                            meta.stats.clone_from(&s.meta.stats);
                        } else {
                            let mut merged = s.meta.stats.clone();
                            for (k, v) in meta.stats {
                                merged.insert(k, v);
                            }
                            meta.stats = merged;
                        }
                        if meta.usage.is_none() {
                            meta.usage = s.meta.usage;
                        }
                        if meta.format.is_none() {
                            meta.format.clone_from(&s.meta.format);
                        }
                        if meta.etag.is_none() {
                            meta.etag.clone_from(&s.meta.etag);
                        }
                        if meta.profile_digest.is_none() {
                            meta.profile_digest.clone_from(&s.meta.profile_digest);
                        }
                        if meta.zhidu.is_none() {
                            meta.zhidu.clone_from(&s.meta.zhidu);
                        }
                    } else {
                        meta.last_ok_ms = now;
                    }
                    // Adopt 织渡's published update cadence automatically when the router still
                    // sits on the factory 24h default or previously followed 织渡's suggestion.
                    if let Some(suggested) = meta.suggested_interval_hours {
                        let clamped = suggested.clamp(1, 168);
                        let prev_suggested = s.meta.suggested_interval_hours;
                        if s.interval_hours == 24 || prev_suggested == Some(s.interval_hours) {
                            s.interval_hours = clamped;
                        }
                    }
                    s.meta = meta;
                }
                Err(e) => {
                    s.meta.last_checked_ms = now_ms();
                    s.meta.last_error = Some(e);
                }
            }
            resync
        };
        self.persist();
        should_resync
    }

    /// Kinds whose auto-update is due now.
    pub fn due(&self) -> Vec<SubKind> {
        let now = now_ms();
        let slots = self.lock();
        [SubKind::Nodes, SubKind::Rules]
            .into_iter()
            .filter(|k| {
                let s = &slots[k.index()];
                !s.updating && s.due_at_ms().is_some_and(|t| t <= now)
            })
            .collect()
    }

    pub fn persist(&self) {
        let Some(path) = self.state_path.as_ref() else {
            return;
        };
        let map: HashMap<&str, SubMeta> = {
            let slots = self.lock();
            [SubKind::Nodes, SubKind::Rules]
                .into_iter()
                .map(|k| (k.as_str(), slots[k.index()].meta.clone()))
                .collect()
        };
        if let Ok(bytes) = serde_json::to_vec_pretty(&map)
            && let Err(e) = crate::api::write_atomic(path, &bytes)
        {
            eprintln!(
                "laved: warning: failed to persist subscription state {}: {e}",
                path.display()
            );
        }
    }

    pub fn status_json(&self, kind: SubKind) -> serde_json::Value {
        let s = self.slot(kind);
        let url_resolution = inspect_zhidu_delivery_url(&s.url);
        let is_zhidu =
            s.meta.zhidu.is_some() || !matches!(url_resolution, ZhiduUrlResolution::NonZhidu);
        let workbench_url = s
            .meta
            .zhidu
            .as_ref()
            .map(|z| z.safe_workbench_origin().to_owned())
            .or_else(|| is_zhidu.then(|| DEFAULT_ZHIDU_WORKBENCH_ORIGIN.to_owned()));
        serde_json::json!({
            "kind": kind.as_str(),
            "linked": !s.url.is_empty(),
            "host": crate::fetch::parse_url(&s.url).map(|u| u.host).unwrap_or_default(),
            "urlHint": mask_url(&s.url),
            "isZhidu": is_zhidu,
            "workbenchUrl": workbench_url,
            "autoUpgradedFrom": s.meta.auto_upgraded_from,
            "autoUpdate": s.auto_update,
            "intervalHours": s.interval_hours,
            "suggestedIntervalHours": s.meta.suggested_interval_hours,
            "updating": s.updating,
            "lastOkMs": s.meta.last_ok_ms,
            "lastAttemptMs": s.meta.last_attempt_ms,
            "lastCheckedMs": s.meta.last_checked_ms,
            "nextUpdateMs": s.due_at_ms(),
            "lastError": s.meta.last_error,
            "notModified": s.meta.not_modified,
            "etag": s.meta.etag,
            "profileDigest": s.meta.profile_digest,
            "zhidu": s.meta.zhidu,
            "stats": s.meta.stats,
            "usage": s.meta.usage,
            "format": s.meta.format,
        })
    }
}

/// A remote rule list referenced by a rule subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteList {
    pub name: String,
    pub url: String,
    pub policy: String,
    /// Clash provider behaviour (`domain` / `ipcidr` / `classical`) or Surge `DOMAIN-SET`.
    pub behavior: ListBehavior,
    /// `no-resolve` on the `RULE-SET` line: IP entries never wait for DNS.
    pub no_resolve: bool,
    /// The URL / provider name an inline `RULE-SET` line uses (the list expands in place);
    /// `None` for Loon `[Remote Rule]` lists, which follow the local rules.
    pub reference: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListBehavior {
    Classical,
    /// Clash/Mihomo `behavior: domain` (`.x` = subdomains only).
    Domain,
    /// Surge / Loon `DOMAIN-SET` (`.x` = the domain and its subdomains).
    DomainSet,
    IpCidr,
}

impl ListBehavior {
    /// How the shared list reader should interpret this list.
    pub fn dialect(self) -> ListDialect {
        match self {
            Self::Classical => ListDialect::Auto,
            Self::Domain => ListDialect::MihomoDomain,
            Self::DomainSet => ListDialect::DomainSet,
            Self::IpCidr => ListDialect::IpCidr,
        }
    }
}

fn list_name(url: &str) -> String {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let file = path.rsplit('/').next().unwrap_or(path);
    file.split('.').next().unwrap_or(file).to_owned()
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches('"').trim_matches('\'').trim()
}

fn behavior_of(b: &str) -> ListBehavior {
    match unquote(b).to_ascii_lowercase().as_str() {
        "domain" => ListBehavior::Domain,
        "ipcidr" => ListBehavior::IpCidr,
        _ => ListBehavior::Classical,
    }
}

/// Flow-style provider: `{type: http, behavior: domain, url: "https://…"}`.
fn parse_flow_provider(rest: &str) -> Option<(String, ListBehavior)> {
    let body = rest.trim().trim_matches(['{', '}']);
    let mut url = String::new();
    let mut behavior = ListBehavior::Classical;
    for kv in body.split(',') {
        if let Some((k, v)) = kv.split_once(':') {
            match unquote(k) {
                "url" => unquote(v).clone_into(&mut url),
                "behavior" => behavior = behavior_of(v),
                _ => {}
            }
        }
    }
    (!url.is_empty()).then_some((url, behavior))
}

/// Loon `[Remote Rule]` line: `https://url, policy=AI, tag=ai, enabled=true`.
fn parse_loon_remote(line: &str) -> Option<RemoteList> {
    let mut parts = line.split(',').map(str::trim);
    let url = parts.next()?;
    let mut policy = String::from("Proxy");
    let mut enabled = true;
    let mut tag = None;
    for p in parts {
        if let Some((k, v)) = p.split_once('=') {
            match k.trim().to_ascii_lowercase().as_str() {
                "policy" => v.trim().clone_into(&mut policy),
                "enabled" => enabled = !v.trim().eq_ignore_ascii_case("false"),
                "tag" => tag = Some(v.trim().to_owned()),
                _ => {}
            }
        }
    }
    (enabled && crate::fetch::parse_url(url).is_ok()).then(|| RemoteList {
        name: tag.unwrap_or_else(|| list_name(url)),
        url: url.to_owned(),
        policy,
        behavior: ListBehavior::Classical,
        no_resolve: false,
        reference: None,
    })
}

/// Collects remote lists from Clash `rule-providers` + `RULE-SET,name,POLICY`, Surge / Loon
/// inline `RULE-SET,url,POLICY` / `DOMAIN-SET,url,POLICY`, and Loon `[Remote Rule]` entries.
#[allow(clippy::too_many_lines)]
pub fn extract_remote_lists(text: &str) -> Vec<RemoteList> {
    let mut providers: HashMap<String, (String, ListBehavior)> = HashMap::new();
    let mut in_providers = false;
    let mut in_remote_rule = false;
    let mut current: Option<String> = None;
    let mut out: Vec<RemoteList> = Vec::new();

    for raw in text.lines() {
        let indent = raw.len() - raw.trim_start().len();
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            in_remote_rule = line.eq_ignore_ascii_case("[remote rule]");
            in_providers = false;
            continue;
        }
        if indent == 0 && line.ends_with(':') {
            in_providers = line == "rule-providers:";
            current = None;
            continue;
        }
        if in_providers {
            if indent == 0 {
                in_providers = false;
            } else if let Some((key, rest)) = line.split_once(':') {
                let key = unquote(key);
                let rest = rest.trim();
                if rest.starts_with('{') {
                    if let Some(entry) = parse_flow_provider(rest) {
                        providers.insert(key.to_owned(), entry);
                    }
                } else if rest.is_empty() {
                    current = Some(key.to_owned());
                } else if let Some(name) = current.as_ref() {
                    let entry = providers
                        .entry(name.clone())
                        .or_insert_with(|| (String::new(), ListBehavior::Classical));
                    match key {
                        "url" => unquote(rest).clone_into(&mut entry.0),
                        "behavior" => entry.1 = behavior_of(rest),
                        _ => {}
                    }
                }
                continue;
            }
        }
        if in_remote_rule {
            out.extend(parse_loon_remote(line));
            continue;
        }
        let rule = line.trim_start_matches("- ").trim_matches(['\'', '"']);
        let parts: Vec<&str> = rule.split(',').map(str::trim).collect();
        if parts.len() >= 2 {
            let kind = parts[0].to_ascii_uppercase();
            let policy = parts
                .get(2)
                .copied()
                .filter(|p| !p.is_empty() && !is_rule_option(p))
                .unwrap_or("Proxy")
                .to_owned();
            let no_resolve = parts
                .iter()
                .skip(2)
                .any(|p| p.eq_ignore_ascii_case("no-resolve"));
            if kind == "RULE-SET" || kind == "DOMAIN-SET" {
                let behavior = if kind == "DOMAIN-SET" {
                    ListBehavior::DomainSet
                } else {
                    ListBehavior::Classical
                };
                // Inline URL, a provider already seen, or one declared later in the file.
                let (url, behavior, name) = if crate::fetch::parse_url(parts[1]).is_ok() {
                    (parts[1].to_owned(), behavior, list_name(parts[1]))
                } else if let Some((url, b)) = providers.get(parts[1]) {
                    (url.clone(), *b, parts[1].to_owned())
                } else {
                    (String::new(), behavior, parts[1].to_owned())
                };
                out.push(RemoteList {
                    name,
                    url,
                    policy,
                    behavior,
                    no_resolve,
                    reference: Some(parts[1].to_owned()),
                });
            }
        }
    }
    for item in &mut out {
        if item.url.is_empty()
            && let Some((url, b)) = providers.get(&item.name)
        {
            item.url.clone_from(url);
            item.behavior = *b;
        }
    }
    out.retain(|l| !l.url.is_empty());
    let mut seen = HashSet::new();
    out.retain(|l| seen.insert((l.url.clone(), l.policy.clone())));
    out.truncate(MAX_REMOTE_LISTS);
    out
}

/// Result of compiling a rule subscription into a WRL layer.
#[derive(Debug, Clone, Default)]
pub struct RulesLayer {
    pub text: String,
    /// Rules and list entries in the layer (every set member counts once).
    pub rule_count: usize,
    /// Entries that came from expanded remote lists (subset of `rule_count`).
    pub list_rule_count: usize,
    pub remapped_targets: usize,
    /// Lines the importer could not carry over (budget cuts are in `lists[].dropped`).
    pub skipped: usize,
    pub format: String,
    /// How each remote list fared, in the order they were handed in.
    pub lists: Vec<ListStatus>,
}

/// One remote list handed to [`build_rules_layer`].
#[derive(Debug, Clone)]
pub struct LayerList {
    pub list: RemoteList,
    /// Text to import; `None` when the download failed and no earlier copy exists.
    pub body: Option<String>,
    /// Set when `body` is the last good copy from an earlier refresh because this download
    /// failed (milliseconds since the epoch when that copy was saved).
    pub stale_since_ms: Option<u64>,
    /// Why this refresh could not use a fresh download.
    pub error: Option<String>,
}

impl LayerList {
    pub fn fresh(list: RemoteList, body: String) -> Self {
        Self {
            list,
            body: Some(body),
            stale_since_ms: None,
            error: None,
        }
    }
}

/// How one remote list fared in a rule refresh (reported per list in the API).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListStatus {
    pub name: String,
    pub policy: String,
    /// Detected list format; empty when the list was not imported.
    pub format: String,
    pub bytes: usize,
    /// The list made it into the layer (fresh or from the last good copy).
    pub loaded: bool,
    /// Entries loaded into the layer.
    pub entries: usize,
    /// Entries left out because the layer's entry budget ran out.
    pub dropped: usize,
    pub truncated: bool,
    /// Lines the importer could not carry over.
    pub skipped: usize,
    /// The download failed and the last good copy was used instead.
    pub stale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn target_known<S: std::hash::BuildHasher>(target: &str, known: &HashSet<String, S>) -> bool {
    lave_core::wrl::WrlAction::parse_builtin(target).is_some()
        || target.eq_ignore_ascii_case("proxy")
        || known.contains(target)
}

/// Appends importer output to `layer`, dropping `rule default` lines and rewriting policies
/// the router's profile does not know to `Proxy` (the default exit). Returns how many rules
/// and list entries were added.
fn absorb<S: std::hash::BuildHasher>(
    layer: &mut RulesLayer,
    imported: &ImportedRules,
    known: &HashSet<String, S>,
) -> usize {
    let mut in_set = false;
    for line in imported.body.lines() {
        let t = line.trim();
        if in_set || t.starts_with("set ") {
            in_set = !t.ends_with(']');
            layer.text.push_str(line);
            layer.text.push('\n');
            continue;
        }
        if !t.starts_with("rule ") || t.starts_with("rule default") {
            continue;
        }
        let Some((lhs, rhs)) = t.split_once(" -> ") else {
            continue;
        };
        let Ok((target, _, tail)) = lave_core::wrl::split_action_token(rhs, 0) else {
            continue;
        };
        if target_known(&target, known) {
            let _ = writeln!(layer.text, "{t}");
        } else {
            layer.remapped_targets += 1;
            let _ = writeln!(layer.text, "{lhs} -> Proxy{tail}");
        }
    }
    let added = imported.entries + imported.other_rules - usize::from(imported.has_default);
    layer.rule_count += added;
    added
}

/// A piece of the layer, in layer order: the subscription's own rules between inline lists,
/// or a remote list (index into the lists).
enum Chunk {
    Own(String),
    List(usize),
}

/// Max-min fair split of `capacity` entries: every chunk gets its whole demand when it fits,
/// and the chunks that do not share what is left equally (water-filling).
fn fair_shares(demands: &[usize], capacity: usize) -> Vec<usize> {
    let total = demands.iter().fold(0usize, |a, d| a.saturating_add(*d));
    if total <= capacity {
        return demands.to_vec();
    }
    let mut order: Vec<usize> = (0..demands.len()).collect();
    order.sort_by_key(|&i| demands[i]);
    let mut left = capacity;
    let mut shares = vec![0; demands.len()];
    for (k, &i) in order.iter().enumerate() {
        let give = demands[i].min(left / (order.len() - k));
        shares[i] = give;
        left -= give;
    }
    shares
}

/// Splits the rule section into layer chunks. Inline RULE-SET / DOMAIN-SET lists expand
/// exactly where they appear: order decides precedence (an ad list ahead of `GEOIP,CN,DIRECT`
/// must still win for CN-hosted ads). Loon `[Remote Rule]` lists follow the local rules.
fn layer_chunks(section: &[&str], lists: &[LayerList]) -> Vec<Chunk> {
    let mut chunks: Vec<Chunk> = Vec::new();
    let mut pending = String::new();
    let flush = |chunks: &mut Vec<Chunk>, pending: &mut String| {
        if !pending.trim().is_empty() {
            chunks.push(Chunk::Own(std::mem::take(pending)));
        }
        pending.clear();
    };
    for line in section {
        let item = line
            .trim()
            .trim_start_matches("- ")
            .trim_matches(['\'', '"']);
        let parts: Vec<&str> = item.split(',').map(str::trim).collect();
        let kind = parts[0].to_ascii_uppercase();
        if (kind == "RULE-SET" || kind == "DOMAIN-SET") && parts.len() >= 2 {
            flush(&mut chunks, &mut pending);
            let policy = parts
                .get(2)
                .copied()
                .filter(|p| !p.is_empty() && !is_rule_option(p))
                .unwrap_or("Proxy");
            if let Some(i) = lists.iter().position(|l| {
                l.list.reference.as_deref() == Some(parts[1]) && l.list.policy == policy
            }) {
                chunks.push(Chunk::List(i));
            }
            continue;
        }
        pending.push_str(line);
        pending.push('\n');
    }
    flush(&mut chunks, &mut pending);
    // Loon order: local `[Rule]` lines, then `[Remote Rule]` lists (FINAL is the profile's).
    chunks.extend(
        lists
            .iter()
            .enumerate()
            .filter(|(_, l)| l.list.reference.is_none())
            .map(|(i, _)| Chunk::List(i)),
    );
    chunks
}

/// Compiles the main subscription document plus already-downloaded remote lists into the WRL
/// layer appended after the user's rules. `known_targets` are profile group and node names.
/// At most `entry_budget` list entries are kept; when the lists want more, each gets a fair
/// share (small lists whole, big ones truncated alike) and the cut is reported per list.
pub fn build_rules_layer<S: std::hash::BuildHasher>(
    main: &str,
    mut lists: Vec<LayerList>,
    known_targets: &HashSet<String, S>,
    entry_budget: usize,
) -> RulesLayer {
    let (section, format) = rule_section(main);
    let mut layer = RulesLayer {
        format: format.to_owned(),
        lists: lists.iter().map(initial_status).collect(),
        ..RulesLayer::default()
    };
    let chunks = layer_chunks(&section, &lists);
    // Each set gets a prefix unique within the layer.
    let import = |n: usize, chunk: &Chunk, max_entries: usize| {
        let prefix = format!("__s{}_", n + 1);
        let base = ImportOptions {
            set_prefix: &prefix,
            max_entries,
            ..ImportOptions::new("Proxy")
        };
        match chunk {
            Chunk::Own(t) => Some(import_rules(t, &base)),
            Chunk::List(i) => {
                let LayerList { list, body, .. } = &lists[*i];
                let opts = ImportOptions {
                    default_action: &list.policy,
                    dialect: list.behavior.dialect(),
                    policy: Some(&list.policy),
                    no_resolve: list.no_resolve,
                    ..base
                };
                body.as_deref().map(|t| import_rules(t, &opts))
            }
        }
    };
    let mut imported: Vec<Option<ImportedRules>> = chunks
        .iter()
        .enumerate()
        .map(|(n, c)| import(n, c, entry_budget))
        .collect();
    let demands: Vec<usize> = imported
        .iter()
        .map(|r| r.as_ref().map_or(0, |r| r.entries + r.dropped))
        .collect();
    let shares = fair_shares(&demands, entry_budget);
    for (n, chunk) in chunks.iter().enumerate() {
        if imported[n].as_ref().is_some_and(|r| r.entries > shares[n]) {
            imported[n] = None;
            imported[n] = import(n, chunk, shares[n]);
        }
    }
    // The downloads are no longer needed; free them before the layer text grows.
    for l in &mut lists {
        l.body = None;
    }

    for (chunk, result) in chunks.iter().zip(imported) {
        let Some(result) = result else {
            continue;
        };
        layer.skipped += result.skipped;
        match chunk {
            Chunk::Own(_) => {
                absorb(&mut layer, &result, known_targets);
            }
            Chunk::List(i) => {
                let list = &lists[*i].list;
                let _ = writeln!(layer.text, "# {} → {}", list.name, list.policy);
                layer.list_rule_count += absorb(&mut layer, &result, known_targets);
                let status = &mut layer.lists[*i];
                status.loaded = true;
                result.format.clone_into(&mut status.format);
                status.entries += result.entries;
                status.dropped += result.dropped;
                status.truncated |= result.dropped > 0;
                status.skipped += result.skipped;
            }
        }
    }
    layer
}

fn initial_status(l: &LayerList) -> ListStatus {
    ListStatus {
        name: l.list.name.clone(),
        policy: l.list.policy.clone(),
        bytes: l.body.as_ref().map_or(0, String::len),
        stale: l.stale_since_ms.is_some(),
        cached_at_ms: l.stale_since_ms,
        error: l.error.clone(),
        ..ListStatus::default()
    }
}

/// Directory under the state dir that keeps the last good copy of each remote rule list.
pub const RULE_LIST_CACHE_DIR: &str = "rule-lists";

fn list_cache_file(dir: &Path, url: &str) -> PathBuf {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(url.as_bytes());
    let mut name = String::with_capacity(30);
    for b in &digest[..12] {
        let _ = write!(name, "{b:02x}");
    }
    name.push_str(".list");
    dir.join(name)
}

/// Keeps the last good copy of every remote list in `dir`: fresh downloads are saved (written
/// only when the content changed, to spare router flash), a list whose download failed falls
/// back to its saved copy and is marked stale, and copies no current list uses are removed.
/// Saved copies are loaded only while they fit in `spare_bytes` (the download memory budget
/// the fresh lists left over).
pub fn settle_list_cache(dir: &Path, lists: &mut [LayerList], mut spare_bytes: usize) {
    let mut keep: HashSet<std::ffi::OsString> = HashSet::new();
    for l in lists.iter_mut() {
        let path = list_cache_file(dir, &l.list.url);
        if let Some(name) = path.file_name() {
            keep.insert(name.to_owned());
        }
        if let Some(body) = &l.body {
            if let Err(e) = save_list_copy(dir, &path, body.as_bytes()) {
                eprintln!("laved: 保存规则列表 {} 的副本失败: {e}", l.list.name);
            }
            continue;
        }
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if len > spare_bytes {
            let note = "上次的副本超出下载总量上限，未使用";
            l.error = Some(match l.error.take() {
                Some(e) => format!("{e}；{note}"),
                None => note.to_owned(),
            });
            continue;
        }
        if let Ok(body) = std::fs::read_to_string(&path) {
            spare_bytes -= len;
            l.stale_since_ms = Some(
                meta.modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            );
            l.body = Some(body);
        }
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let ours = Path::new(&name).extension().is_some_and(|e| e == "list");
        if ours && !keep.contains(&name) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Saves `bytes` as the last good copy. Unchanged content only refreshes the timestamp, which
/// records when the copy was last confirmed.
fn save_list_copy(dir: &Path, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if std::fs::metadata(path).is_ok_and(|m| m.len() == bytes.len() as u64)
        && std::fs::read(path).is_ok_and(|old| old == bytes)
    {
        return std::fs::File::options()
            .write(true)
            .open(path)?
            .set_modified(SystemTime::now());
    }
    std::fs::create_dir_all(dir)?;
    // Small-flash routers: never let rule-list copies eat the last of the overlay.
    if let Some(free) = crate::linux_sys::fs_available_bytes(dir)
        && free < bytes.len() as u64 + LIST_COPY_FLASH_RESERVE
    {
        return Err(std::io::Error::other(format!(
            "存储剩余 {} MiB，低于保留余量，未保存副本",
            free >> 20
        )));
    }
    crate::api::write_atomic(path, bytes)
}

/// Free space a saved rule-list copy must leave on the router's storage.
const LIST_COPY_FLASH_RESERVE: u64 = 32 << 20;

/// The lines that hold rules: a Surge/Loon `[Rule]` section, a Clash/Mihomo `rules:` block, or
/// the whole text for a plain rule list. Returns the detected source format too.
fn rule_section(text: &str) -> (Vec<&str>, &'static str) {
    let lines: Vec<&str> = text.lines().collect();
    if let Some(start) = lines
        .iter()
        .position(|l| l.trim().eq_ignore_ascii_case("[rule]"))
    {
        let body = lines[start + 1..]
            .iter()
            .take_while(|l| !l.trim_start().starts_with('['))
            .copied()
            .collect();
        return (body, "Loon / Surge");
    }
    if let Some(start) = lines.iter().position(|l| l.trim_end() == "rules:") {
        let body = lines[start + 1..]
            .iter()
            .take_while(|l| {
                l.trim().is_empty()
                    || l.starts_with(' ')
                    || l.starts_with('-')
                    || l.starts_with('#')
            })
            .copied()
            .collect();
        return (body, "Clash / Mihomo");
    }
    (lines, "规则列表")
}

/// Joins the user's WRL with the subscription layer. Returns the effective source and the line
/// count that precedes the layer (for mapping trace line numbers back to the editor).
pub fn compose_wrl(user: &str, layer: &str) -> (Option<String>, usize) {
    let (src, offsets) = compose_effective_wrl(user, "", layer);
    (src, offsets.layer)
}

/// Header lines of the generated sections inside the effective WRL (0 when a section is absent).
/// A trace line `n > layer` is subscription rule `n - layer`; `plugins < n <= layer` (or any
/// `n > plugins` without a layer) is a plugin rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WrlOffsets {
    pub plugins: usize,
    pub layer: usize,
}

/// Offsets for a user source of `user_lines` lines (1 when empty: `version 1` is inserted),
/// a plugin overlay of `plugin_lines` lines, and an optional subscription layer.
#[must_use]
pub fn wrl_offsets_for(user_lines: usize, plugin_lines: usize, has_layer: bool) -> WrlOffsets {
    let mut offsets = WrlOffsets::default();
    let mut end = user_lines.max(1);
    if plugin_lines > 0 {
        offsets.plugins = end + 2;
        end = offsets.plugins + plugin_lines;
    }
    if has_layer {
        offsets.layer = end + 2;
    }
    offsets
}

/// Splits any top-level `rule default -> ...` catch-all lines out of `user` WRL so they can be
/// appended *after* plugin `[Rule]` modules instead of shadowing every plugin rule into `W002`.
fn split_user_default_rules(user: &str) -> (String, Vec<&str>) {
    let mut main_lines = Vec::new();
    let mut defaults = Vec::new();
    for line in user.lines() {
        let trimmed = line.trim();
        let is_default = trimmed
            .strip_prefix("rule")
            .map(str::trim_start)
            .and_then(|rest| rest.strip_prefix("default"))
            .is_some_and(|after| {
                after.is_empty()
                    || after.starts_with(char::is_whitespace)
                    || after.starts_with("->")
            });
        if is_default {
            defaults.push(line);
        } else {
            main_lines.push(line);
        }
    }
    (main_lines.join("\n"), defaults)
}

/// Builds the WRL the router runs: the user's explicit rules, then the active plugins' `[Rule]`
/// modules, then any user `rule default` catch-all, then the rule-subscription layer. Plugin
/// rules sit before catch-alls and subscription layers so neither can shadow them, while still
/// sitting after the user's explicit rules so the user always wins.
pub fn compose_effective_wrl(
    user: &str,
    plugins: &str,
    layer: &str,
) -> (Option<String>, WrlOffsets) {
    let user_trim = user.trim_end();
    let plugins = plugins.trim_end();
    let has_plugins = !plugins.trim().is_empty();
    let has_layer = !layer.trim().is_empty();
    if !has_plugins && !has_layer {
        return (
            (!user_trim.is_empty()).then(|| user.to_owned()),
            WrlOffsets::default(),
        );
    }
    let (user_body, user_defaults) = if has_plugins && !user_trim.is_empty() {
        split_user_default_rules(user_trim)
    } else {
        (user_trim.to_owned(), Vec::new())
    };
    let head_trim = user_body.trim_end();
    let head = if head_trim.is_empty() {
        "version 1"
    } else {
        head_trim
    };
    let plugin_lines_total = if has_plugins {
        plugins.lines().count()
            + if user_defaults.is_empty() {
                0
            } else {
                1 + user_defaults.len()
            }
    } else {
        0
    };
    let offsets = wrl_offsets_for(head.lines().count(), plugin_lines_total, has_layer);
    let mut out = head.to_owned();
    if has_plugins {
        out.push_str("\n\n");
        out.push_str(PLUGIN_HEADER);
        out.push('\n');
        out.push_str(plugins);
        if !user_defaults.is_empty() {
            out.push('\n');
            for d in user_defaults {
                out.push('\n');
                out.push_str(d);
            }
        }
    }
    if has_layer {
        out.push_str("\n\n");
        out.push_str(LAYER_HEADER);
        out.push('\n');
        out.push_str(layer);
    }
    (Some(out), offsets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_policy_survives_subscription_rewrite() {
        let mut layer = RulesLayer::default();
        let known = HashSet::from(["Edge \"A\" -> HK".to_owned()]);
        let imported = ImportedRules {
            body: "rule domain(a.test) -> \"Edge \"\"A\"\" -> HK\" @sticky\nrule domain(b.test) -> \"missing -> name\" @dns(real)\n".to_owned(),
            entries: 2, ..ImportedRules::default()
        };
        assert_eq!(absorb(&mut layer, &imported, &known), 2);
        assert_eq!(layer.remapped_targets, 1);
        assert!(layer.text.contains("\"Edge \"\"A\"\" -> HK\" @sticky"));
        assert!(layer.text.contains("domain(b.test) -> Proxy @dns(real)"));
        lave_core::wrl::WrlEngine::compile(&layer.text).unwrap();
    }

    #[test]
    fn parses_airport_userinfo() {
        let u = parse_userinfo("upload=1024; download=2048; total=1073741824; expire=1798761600")
            .unwrap();
        assert_eq!(u.total, 1_073_741_824);
        assert_eq!(u.expire, 1_798_761_600);
        assert!(parse_userinfo("nothing").is_none());
    }

    #[test]
    fn masks_tokens_in_links() {
        let masked = mask_url("https://sub.zhidu.app/s/SECRET/loon.conf");
        assert_eq!(masked, "https://sub.zhidu.app/s/…/loon.conf");
        assert!(!masked.contains("SECRET"));
        assert_eq!(
            mask_url("https://airport.example/api/sub?token=SECRET"),
            "https://airport.example/…"
        );
        assert_eq!(mask_url("not a link"), "");
    }

    #[test]
    fn extracts_remote_lists_from_clash_loon_and_surge() {
        let mihomo = "rules:\n  - RULE-SET,ads,REJECT\n  - RULE-SET,ai,AI\nrule-providers:\n  ads:\n    type: http\n    behavior: domain\n    url: \"https://e.com/ads.yaml\"\n  ai: {type: http, behavior: classical, url: https://e.com/ai.yaml}\n";
        let lists = extract_remote_lists(mihomo);
        assert_eq!(lists.len(), 2);
        assert_eq!(lists[0].url, "https://e.com/ads.yaml");
        assert_eq!(lists[0].behavior, ListBehavior::Domain);
        assert_eq!(lists[0].policy, "REJECT");
        assert_eq!(lists[1].url, "https://e.com/ai.yaml");

        let loon = "[Rule]\nDOMAIN-SET,https://e.com/set.txt,Proxy\nRULE-SET,https://e.com/x.list,DIRECT\n[Remote Rule]\nhttps://e.com/ai.list, policy=AI, tag=ai, enabled=true\nhttps://e.com/off.list, policy=AI, enabled=false\n";
        let lists = extract_remote_lists(loon);
        let urls: Vec<&str> = lists.iter().map(|l| l.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "https://e.com/set.txt",
                "https://e.com/x.list",
                "https://e.com/ai.list"
            ]
        );
        assert_eq!(lists[0].behavior, ListBehavior::DomainSet);
        assert_eq!(lists[2].name, "ai");
        assert_eq!(lists[2].policy, "AI");
    }

    #[test]
    fn builds_layer_with_lists_and_remaps_unknown_groups() {
        let known: HashSet<String> = ["🤖 AI 专线".to_owned()].into_iter().collect();
        let main = "[Rule]\nDOMAIN-SUFFIX,openai.com,AI\nDOMAIN,claude.ai,🤖 AI 专线\nGEOIP,CN,DIRECT\nFINAL,Proxy\n";
        let list = RemoteList {
            name: "ads".into(),
            url: "https://e.com/ads".into(),
            policy: "REJECT".into(),
            behavior: ListBehavior::Domain,
            no_resolve: false,
            reference: None,
        };
        let layer = build_rules_layer(
            main,
            vec![LayerList::fresh(
                list,
                "payload:\n  - '+.doubleclick.net'\n  - ads.example.com\n".into(),
            )],
            &known,
            LAYER_ENTRY_BUDGET,
        );
        assert!(
            layer.text.contains("rule suffix(openai.com) -> Proxy"),
            "{}",
            layer.text
        );
        assert!(layer.text.contains("\"🤖 AI 专线\""), "{}", layer.text);
        assert!(
            layer
                .text
                .contains("rule suffix(doubleclick.net) -> reject")
        );
        assert!(
            layer
                .text
                .contains("rule domain(ads.example.com) -> reject")
        );
        assert!(!layer.text.contains("rule default"));
        assert!(!layer.text.contains("version"));
        assert_eq!(layer.remapped_targets, 1);
        assert_eq!(layer.rule_count, 5);
        assert_eq!(layer.list_rule_count, 2);
    }

    #[test]
    fn inline_rule_sets_keep_their_position() {
        let known: HashSet<String> = HashSet::new();
        let mihomo = "rules:\n  - RULE-SET,ads,REJECT\n  - GEOIP,CN,DIRECT\n  - MATCH,Proxy\nrule-providers:\n  ads: {behavior: domain, url: https://e.com/ads.yaml}\n";
        let lists = extract_remote_lists(mihomo);
        assert_eq!(lists[0].reference.as_deref(), Some("ads"));
        let fetched = vec![LayerList::fresh(
            lists[0].clone(),
            "payload:\n  - '+.ad.cn'\n".to_owned(),
        )];
        let layer = build_rules_layer(mihomo, fetched, &known, LAYER_ENTRY_BUDGET);
        assert_eq!(layer.format, "Clash / Mihomo");
        let ad = layer.text.find("suffix(ad.cn)").unwrap();
        let geo = layer.text.find("geo(CN)").unwrap();
        assert!(ad < geo, "{}", layer.text);
    }

    #[test]
    fn layer_lists_become_sets_keep_no_resolve_and_mihomo_dots() {
        // H1 / H3 / M2: `.x` is subdomains only for a Mihomo domain provider, `*.x` is kept,
        // and `no-resolve` on the RULE-SET line reaches the IP list.
        let known: HashSet<String> = HashSet::new();
        let mihomo = "rules:\n  - RULE-SET,ads,REJECT\n  - RULE-SET,cncidr,DIRECT,no-resolve\n  - MATCH,Proxy\n\
rule-providers:\n  ads: {behavior: domain, url: https://e.com/ads.yaml}\n  cncidr: {behavior: ipcidr, url: https://e.com/cn.yaml}\n";
        let lists = extract_remote_lists(mihomo);
        assert!(lists[1].no_resolve);
        let mut ads = String::from("payload:\n  - '.dotonly.example'\n  - '*.star.example'\n");
        let mut cn = String::from("payload:\n");
        for i in 0..40 {
            let _ = writeln!(ads, "  - '+.ad{i}.example'");
            let _ = writeln!(cn, "  - '10.{i}.0.0/16'");
        }
        let fetched = vec![
            LayerList::fresh(lists[0].clone(), ads),
            LayerList::fresh(lists[1].clone(), cn),
        ];
        let layer = build_rules_layer(mihomo, fetched, &known, LAYER_ENTRY_BUDGET);
        assert_eq!(layer.rule_count, 82, "{}", layer.text);
        assert_eq!(layer.skipped, 0);
        let (src, _) = compose_wrl("", &layer.text);
        let engine = lave_core::WrlEngine::compile(&src.unwrap())
            .unwrap_or_else(|e| panic!("{e}\n{}", layer.text));
        let decide = |host: &str| {
            engine.decide(&lave_core::WrlQuery::simple(
                host,
                443,
                lave_core::NetworkKind::Tcp,
            ))
        };
        let action = |host: &str| match decide(host) {
            lave_core::WrlDecisionOutcome::Matched(m) => Some(m.action),
            _ => None,
        };
        assert_eq!(
            action("a.dotonly.example"),
            Some(lave_core::WrlAction::Reject)
        );
        assert_eq!(action("a.star.example"), Some(lave_core::WrlAction::Reject));
        // `.dotonly.example` excludes the apex, and no domain waits for DNS at the CN list.
        assert_eq!(action("dotonly.example"), None, "{}", layer.text);
        assert_eq!(
            decide("example.org"),
            lave_core::WrlDecisionOutcome::NoMatch
        );
    }

    fn domain_list(name: &str, reference: &str) -> RemoteList {
        RemoteList {
            name: name.into(),
            url: format!("https://e.com/{name}.txt"),
            policy: "REJECT".into(),
            behavior: ListBehavior::DomainSet,
            no_resolve: false,
            reference: Some(reference.into()),
        }
    }

    fn names(prefix: &str, n: usize) -> String {
        (0..n).fold(String::new(), |mut out, i| {
            let _ = writeln!(out, "{prefix}{i}.example");
            out
        })
    }

    #[test]
    fn entry_budget_is_shared_fairly_and_truncation_is_reported() {
        // H4: a huge first list must not starve the ones after it.
        assert_eq!(fair_shares(&[10, 500, 40], 100), vec![10, 50, 40]);
        assert_eq!(fair_shares(&[10, 20], 100), vec![10, 20]);
        let known: HashSet<String> = HashSet::new();
        let main =
            "[Rule]\nDOMAIN-SET,big,REJECT\nDOMAIN-SET,small,REJECT\nDOMAIN,own.example,DIRECT\n";
        let lists = vec![
            LayerList::fresh(domain_list("big", "big"), names("big", 500)),
            LayerList::fresh(domain_list("small", "small"), names("small", 40)),
        ];
        let layer = build_rules_layer(main, lists, &known, 100);
        let [big, small] = &layer.lists[..] else {
            panic!("{:?}", layer.lists)
        };
        assert_eq!(
            (small.entries, small.dropped, small.truncated),
            (40, 0, false)
        );
        assert_eq!((big.entries, big.dropped, big.truncated), (59, 441, true));
        assert_eq!(layer.rule_count, 100);
        assert!(layer.text.contains("own.example"), "{}", layer.text);
    }

    #[test]
    fn failed_downloads_fall_back_to_the_last_good_copy() {
        // H4: per-list last-good cache; a failed download is loaded stale, not dropped.
        let dir = std::env::temp_dir().join(format!(
            "lave-rule-list-cache-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let list = domain_list("ads", "ads");
        let mut first = vec![LayerList::fresh(list.clone(), names("ad", 3))];
        settle_list_cache(&dir, &mut first, 1 << 20);
        let mut gone = vec![LayerList::fresh(domain_list("old", "old"), String::new())];
        gone[0].body = None;
        let mut second = vec![LayerList {
            list,
            body: None,
            stale_since_ms: None,
            error: Some("服务器返回 HTTP 502".into()),
        }];
        settle_list_cache(&dir, &mut second, 1 << 20);
        assert_eq!(second[0].body.as_deref(), Some(names("ad", 3).as_str()));
        assert!(second[0].stale_since_ms.is_some());
        let main = "[Rule]\nDOMAIN-SET,ads,REJECT\n";
        let layer = build_rules_layer(main, second.clone(), &HashSet::<String>::new(), 100);
        let status = &layer.lists[0];
        assert!(
            status.loaded && status.stale && status.entries == 3,
            "{status:?}"
        );
        assert_eq!(status.error.as_deref(), Some("服务器返回 HTTP 502"));
        // A copy too big for what is left of the download budget is not loaded.
        second[0].body = None;
        second[0].stale_since_ms = None;
        settle_list_cache(&dir, &mut second, 4);
        assert!(second[0].body.is_none());
        assert!(second[0].error.as_deref().unwrap().contains("上次的副本"));
        // Copies no current list uses are removed.
        settle_list_cache(&dir, &mut gone, 1 << 20);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn composes_layer_after_user_rules() {
        let (src, offset) = compose_wrl(
            "version 1\nrule domain(a.com) -> direct\n",
            "rule domain(b.com) -> Proxy\n",
        );
        let src = src.unwrap();
        assert_eq!(offset, 4);
        assert_eq!(
            src.lines().nth(offset).unwrap(),
            "rule domain(b.com) -> Proxy"
        );
        assert_eq!(compose_wrl("", "").0, None);
        assert!(
            compose_wrl("", "rule domain(b.com) -> Proxy\n")
                .0
                .unwrap()
                .starts_with("version 1\n")
        );
    }

    #[test]
    fn composes_plugin_block_between_user_rules_and_layer() {
        let plugins = "# module: plugin:p1\nrule domain(p.com) -> reject\n";
        let (src, off) = compose_effective_wrl(
            "version 1\nrule domain(a.com) -> direct\n",
            plugins,
            "rule domain(b.com) -> Proxy\n",
        );
        let src = src.unwrap();
        let lines: Vec<&str> = src.lines().collect();
        assert_eq!(off, wrl_offsets_for(2, 2, true));
        assert_eq!(lines[off.plugins - 1], PLUGIN_HEADER);
        assert_eq!(lines[off.plugins + 1], "rule domain(p.com) -> reject");
        assert_eq!(lines[off.layer - 1], LAYER_HEADER);
        assert_eq!(lines[off.layer], "rule domain(b.com) -> Proxy");
        lave_core::WrlEngine::compile(&src).expect("effective WRL compiles");

        // Plugins alone still get a `version 1` head; no layer means no layer offset.
        let (src, off) = compose_effective_wrl("", plugins, "");
        assert!(src.unwrap().starts_with("version 1\n"));
        assert_eq!((off.plugins, off.layer), (3, 0));
        assert_eq!(compose_effective_wrl("", " \n", "").0, None);
    }

    #[test]
    fn compose_effective_wrl_defers_user_default_after_plugins() {
        let user = "version 1\nrule domain(keep-direct.example) -> direct\nrule default -> Proxy\n";
        let plugins = "# module: plugin:adblock\nrule domain(ad.example) -> reject\n";
        let (src, _) = compose_effective_wrl(user, plugins, "");
        let engine = lave_core::WrlEngine::compile(&src.expect("composed")).expect("compile");

        // Specific user rule stays highest priority.
        assert!(matches!(
            engine.decide(&lave_core::WrlQuery::simple(
                "keep-direct.example",
                443,
                lave_core::NetworkKind::Tcp
            )),
            lave_core::WrlDecisionOutcome::Matched(m) if m.action == lave_core::WrlAction::Direct
        ));
        // Plugin rule is NOT shadowed by user's `rule default -> Proxy`.
        assert!(matches!(
            engine.decide(&lave_core::WrlQuery::simple(
                "ad.example",
                443,
                lave_core::NetworkKind::Tcp
            )),
            lave_core::WrlDecisionOutcome::Matched(m) if m.action == lave_core::WrlAction::Reject
        ));
        // Unmatched traffic still falls through to user's `rule default -> Proxy`.
        assert!(matches!(
            engine.decide(&lave_core::WrlQuery::simple(
                "other.example",
                443,
                lave_core::NetworkKind::Tcp
            )),
            lave_core::WrlDecisionOutcome::Matched(m) if m.action == lave_core::WrlAction::Proxy("Proxy".into())
        ));
    }
}
