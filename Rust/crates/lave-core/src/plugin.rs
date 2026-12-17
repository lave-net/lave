//! Unified proxy plugin parser, compiler, placement scheduler, and cross-device sync protocol.
//!
//! Supports mainstream proxy plugin/module formats identically across iOS, macOS, and `OpenWrt`:
//! - **Loon** `.plugin` (`#!name`, `[Argument]`, `[Rule]`, `[Host]`, `[Rewrite]`, `[Script]`, `[MitM]`)
//! - **Surge** `.sgmodule` (`#!name`, `#!arguments`, `[Rule]`, `[Host]`, `[URL Rewrite]`, `[Header Rewrite]`, `[Map Local]`, `[Body Rewrite]`, `[Script]`, `[MITM]`)
//! - **Stash** `.stoverride` (YAML `name`, `desc`, `rules`, `hosts`, `http.mitm`, `http.rewrite`, `http.script`, `script-providers`)
//! - **Quantumult X** modules (`[filter_local]`, `[rewrite_local]`, `[mitm]`)
//! - **Lave** native `.lplug` JSON manifests
//!
//! Pure, zero-`unsafe`, runtime-agnostic: compiled into both `LaveFFI.xcframework` (iOS/macOS)
//! and `laved` (`OpenWrt` static musl binary) so both ends execute the exact same plugin semantics.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::wrl::{ImportOptions, WrlAction, WrlEngine, import_rules};

/// Current wire schema version for cross-device plugin sync bundles.
pub const PLUGIN_SYNC_SCHEMA_VERSION: u32 = 1;
/// Hard cap on compiled regex program size to prevent `ReDoS` / OOM on routers.
const MAX_REGEX_SIZE_BYTES: usize = 512 * 1024;
/// Default script body cap (2 MiB).
pub const DEFAULT_SCRIPT_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Default script execution timeout (3 seconds).
pub const DEFAULT_SCRIPT_TIMEOUT_MS: u64 = 3_000;

/// Supported plugin source dialects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PluginFormat {
    Loon,
    Surge,
    Stash,
    QuantumultX,
    Lave,
}

impl PluginFormat {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Loon => "loon",
            Self::Surge => "surge",
            Self::Stash => "stash",
            Self::QuantumultX => "quantumult-x",
            Self::Lave => "lave",
        }
    }

    #[must_use]
    pub fn from_str_loose(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "loon" | "plugin" | ".plugin" => Some(Self::Loon),
            "surge" | "sgmodule" | ".sgmodule" => Some(Self::Surge),
            "stash" | "stoverride" | ".stoverride" | "yaml" | "yml" => Some(Self::Stash),
            "qx" | "quantumultx" | "quantumult-x" | "quanx" => Some(Self::QuantumultX),
            "lave" | "lplug" | ".lplug" | "json" => Some(Self::Lave),
            _ => None,
        }
    }
}

/// Where an installed plugin should execute when both Apple clients and `OpenWrt` router are synced.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PluginPlacement {
    /// Rules/hosts run everywhere; MITM/Rewrite/Script automatically run on one side (avoiding
    /// double-MITM certificate conflicts when the client is behind a synced `OpenWrt` router).
    #[default]
    Auto,
    /// Explicitly execute on both client and router.
    Both,
    /// Execute only on iOS / macOS clients.
    ClientOnly,
    /// Execute only on the `OpenWrt` soft router.
    RouterOnly,
}

impl PluginPlacement {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Both => "both",
            Self::ClientOnly => "client-only",
            Self::RouterOnly => "router-only",
        }
    }

    #[must_use]
    pub fn from_str_loose(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "smart" => Some(Self::Auto),
            "both" | "all" => Some(Self::Both),
            "client" | "client-only" | "client_only" | "ios" | "apple" => Some(Self::ClientOnly),
            "router" | "router-only" | "router_only" | "openwrt" => Some(Self::RouterOnly),
            _ => None,
        }
    }
}

/// Device role compiling a plugin set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceRole {
    Ios,
    MacOs,
    OpenWrt,
}

impl DeviceRole {
    #[must_use]
    pub const fn is_router(self) -> bool {
        matches!(self, Self::OpenWrt)
    }

    #[must_use]
    pub const fn is_client(self) -> bool {
        !self.is_router()
    }
}

/// UI control type for a configurable plugin argument.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PluginArgumentKind {
    #[default]
    Input,
    Switch,
    Select,
    Number,
}

/// Configurable plugin argument declared in `[Argument]` (Loon) or `#!arguments` (Surge).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginArgumentSpec {
    pub name: String,
    #[serde(default)]
    pub kind: PluginArgumentKind,
    #[serde(default)]
    pub default_value: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Declarative rule entry inside a plugin's `[Rule]` / `[filter_local]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginRuleEntry {
    pub kind: String,
    pub value: String,
    pub action: String,
    #[serde(default)]
    pub no_resolve: bool,
    pub raw_line: String,
}

/// Static host mapping from a plugin's `[Host]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginHostEntry {
    pub pattern: String,
    pub target: String,
}

/// Normalized HTTP rewrite action across Loon / Surge / Stash / Quantumult X.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum RewriteAction {
    Reject,
    Reject200,
    RejectImg,
    RejectDict,
    RejectArray,
    RejectTinyGif,
    Redirect302 {
        target: String,
        /// Surge / Loon `header`: rewrite the request URL in place, no redirect is sent.
        /// Readers that predate the flag fall back to a 302.
        #[serde(default, skip_serializing_if = "is_false")]
        in_place: bool,
    },
    Redirect307 {
        target: String,
    },
    HeaderAdd {
        name: String,
        value: String,
    },
    HeaderReplace {
        name: String,
        pattern: String,
        replacement: String,
    },
    HeaderDel {
        name: String,
    },
    ResponseHeaderAdd {
        name: String,
        value: String,
    },
    ResponseHeaderReplace {
        name: String,
        pattern: String,
        replacement: String,
    },
    ResponseHeaderDel {
        name: String,
    },
    MapLocal {
        status: u16,
        content_type: String,
        body: String,
        /// Binary body (`data-type=base64`, `tiny-gif`, images); `body` is empty then.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body_base64: Option<String>,
        /// Body to download (`data="https://…"`, Loon `data-path`): filled from the plugin's
        /// download cache when compiled.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body_url: Option<String>,
    },
    ResponseBodyReplace {
        pattern: String,
        replacement: String,
    },
}

impl RewriteAction {
    #[must_use]
    pub const fn is_response_phase(&self) -> bool {
        matches!(
            self,
            Self::ResponseHeaderAdd { .. }
                | Self::ResponseHeaderReplace { .. }
                | Self::ResponseHeaderDel { .. }
                | Self::ResponseBodyReplace { .. }
        )
    }

    #[must_use]
    pub const fn is_short_circuit(&self) -> bool {
        matches!(
            self,
            Self::Reject
                | Self::Reject200
                | Self::RejectImg
                | Self::RejectDict
                | Self::RejectArray
                | Self::RejectTinyGif
                | Self::Redirect302 {
                    in_place: false,
                    ..
                }
                | Self::Redirect307 { .. }
                | Self::MapLocal { .. }
        )
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(b: &bool) -> bool {
    !*b
}

/// 1×1 transparent GIF for `reject-img` / `reject-tinygif` / Map Local `tiny-gif`.
pub const TINY_GIF_BASE64: &str = "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7";

/// Single HTTP URL/Header/Body/MapLocal rewrite rule inside a plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginRewriteRule {
    pub pattern: String,
    pub action: RewriteAction,
    #[serde(default)]
    pub source_line: usize,
}

/// Supported script execution trigger kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PluginScriptKind {
    HttpRequest,
    HttpResponse,
    Cron,
    NetworkChanged,
}

/// Script hook declaration from `[Script]` or QX `script-*` rewrite lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginScriptSpec {
    pub name: String,
    pub kind: PluginScriptKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cron_expr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_code: Option<String>,
    #[serde(default)]
    pub requires_body: bool,
    #[serde(default)]
    pub binary_body: bool,
    #[serde(default = "default_script_max_bytes")]
    pub max_size: usize,
    #[serde(default = "default_script_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argument: Option<String>,
    /// `enable=` value (often an argument placeholder); a false value turns the script off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable: Option<String>,
}

const fn default_script_max_bytes() -> usize {
    DEFAULT_SCRIPT_MAX_BYTES
}

const fn default_script_timeout_ms() -> u64 {
    DEFAULT_SCRIPT_TIMEOUT_MS
}

/// Single MITM hostname rule (`*.example.com`, `api.example.com`, or `-exclude.example.com`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MitmHostEntry {
    pub pattern: String,
    #[serde(default)]
    pub excluded: bool,
}

fn default_lave_format() -> PluginFormat {
    PluginFormat::Lave
}

/// Canonical parsed plugin manifest shared across all supported formats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginManifest {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default = "default_lave_format")]
    pub format: PluginFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub raw_source: String,
    #[serde(default)]
    pub arguments: Vec<PluginArgumentSpec>,
    #[serde(default)]
    pub rules: Vec<PluginRuleEntry>,
    #[serde(default)]
    pub hosts: Vec<PluginHostEntry>,
    #[serde(default)]
    pub rewrites: Vec<PluginRewriteRule>,
    #[serde(default)]
    pub scripts: Vec<PluginScriptSpec>,
    #[serde(default)]
    pub mitm_hostnames: Vec<MitmHostEntry>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl PluginManifest {
    /// Returns true when the plugin performs HTTP-layer interception (Rewrite, Script, or MITM).
    #[must_use]
    pub fn has_http_interception(&self) -> bool {
        !self.rewrites.is_empty()
            || self.scripts.iter().any(|s| {
                matches!(
                    s.kind,
                    PluginScriptKind::HttpRequest | PluginScriptKind::HttpResponse
                )
            })
            || !self.mitm_hostnames.is_empty()
    }

    /// Lists every remote script URL that should be cached for offline / router execution.
    #[must_use]
    pub fn remote_script_urls(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let map_local_urls = self.rewrites.iter().filter_map(|rw| match &rw.action {
            RewriteAction::MapLocal { body_url, .. } => body_url.as_ref(),
            _ => None,
        });
        for u in self
            .scripts
            .iter()
            .filter_map(|s| s.script_url.as_ref())
            .chain(map_local_urls)
        {
            let trimmed = u.trim();
            if (trimmed.starts_with("https://") || trimmed.starts_with("http://"))
                && seen.insert(trimmed.to_owned())
            {
                out.push(trimmed.to_owned());
            }
        }
        out
    }
}

/// Persisted and synced plugin installation state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledPlugin {
    pub manifest: PluginManifest,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub placement: PluginPlacement,
    #[serde(default)]
    pub user_args: BTreeMap<String, String>,
    /// Cached JS code keyed by `script_url`, synced so routers execute scripts offline with zero fetch lag.
    #[serde(default)]
    pub script_cache: BTreeMap<String, String>,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

const fn default_true() -> bool {
    true
}

impl InstalledPlugin {
    #[must_use]
    pub fn new(manifest: PluginManifest, now_ms: u64) -> Self {
        Self {
            manifest,
            enabled: true,
            placement: PluginPlacement::Auto,
            user_args: BTreeMap::new(),
            script_cache: BTreeMap::new(),
            updated_at_ms: now_ms,
            etag: None,
        }
    }

    /// Computes effective argument values (`user_args` overlaid onto declared defaults).
    #[must_use]
    pub fn resolved_args(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for arg in &self.manifest.arguments {
            map.insert(arg.name.clone(), arg.default_value.clone());
        }
        for (k, v) in &self.user_args {
            map.insert(k.clone(), v.clone());
        }
        map
    }
}

/// Errors encountered while parsing or syncing plugins.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PluginError {
    #[error("plugin source is empty")]
    EmptySource,
    #[error("invalid plugin syntax: {0}")]
    InvalidSyntax(String),
    #[error("invalid plugin sync bundle: {0}")]
    InvalidBundle(String),
    /// Nothing in the source is something Lave can run; carries the first parse notes.
    #[error("插件中没有 Lave 能使用的条目（规则、重写、脚本、MITM 均为空）{0}")]
    NoUsableEntries(String),
}

/// Cross-device plugin synchronization bundle (`iOS <-> macOS <-> OpenWrt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginSyncBundle {
    pub schema_version: u32,
    pub revision: u64,
    pub updated_at_ms: u64,
    pub origin_device: String,
    #[serde(default)]
    pub mitm_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitm_ca_sha256: Option<String>,
    #[serde(default)]
    pub plugins: Vec<InstalledPlugin>,
    /// Deletion tombstones (`plugin_id -> deleted_at_ms`) so `MergeLatest` propagates deletions
    /// across devices instead of resurrecting removed plugins.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub deleted_ids: BTreeMap<String, u64>,
    #[serde(default)]
    pub bundle_sha256: String,
}

impl Default for PluginSyncBundle {
    fn default() -> Self {
        let mut b = Self {
            schema_version: PLUGIN_SYNC_SCHEMA_VERSION,
            revision: 0,
            updated_at_ms: 0,
            origin_device: "local".to_owned(),
            mitm_enabled: false,
            mitm_ca_sha256: None,
            plugins: Vec::new(),
            deleted_ids: BTreeMap::new(),
            bundle_sha256: String::new(),
        };
        b.bundle_sha256 = b.compute_sha256();
        b
    }
}

impl PluginSyncBundle {
    /// Computes a deterministic SHA-256 over the bundle content (excluding `bundle_sha256` itself).
    #[must_use]
    pub fn compute_sha256(&self) -> String {
        let mut canonical = self.clone();
        canonical.bundle_sha256.clear();
        canonical
            .plugins
            .sort_by(|a, b| a.manifest.id.cmp(&b.manifest.id));
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        sha256_hex(&bytes)
    }

    /// Recomputes and stores `bundle_sha256`.
    pub fn seal(&mut self) {
        self.schema_version = PLUGIN_SYNC_SCHEMA_VERSION;
        self.plugins
            .sort_by(|a, b| a.manifest.id.cmp(&b.manifest.id));
        self.bundle_sha256 = self.compute_sha256();
    }

    /// Validates schema version, duplicate IDs, and optional integrity hash.
    pub fn validate(&self) -> Result<(), PluginError> {
        if self.schema_version != PLUGIN_SYNC_SCHEMA_VERSION {
            return Err(PluginError::InvalidBundle(format!(
                "unsupported schema_version {} (expected {PLUGIN_SYNC_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        let mut ids = BTreeSet::new();
        for p in &self.plugins {
            if p.manifest.id.trim().is_empty() {
                return Err(PluginError::InvalidBundle(
                    "plugin id must not be empty".to_owned(),
                ));
            }
            if !ids.insert(p.manifest.id.as_str()) {
                return Err(PluginError::InvalidBundle(format!(
                    "duplicate plugin id '{}'",
                    p.manifest.id
                )));
            }
        }
        if !self.bundle_sha256.is_empty() {
            let expected = self.compute_sha256();
            if expected != self.bundle_sha256 {
                return Err(PluginError::InvalidBundle(format!(
                    "bundle_sha256 mismatch (expected {expected}, got {})",
                    self.bundle_sha256
                )));
            }
        }
        Ok(())
    }
}

/// Strategy when merging a remote sync bundle into local state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PluginSyncStrategy {
    /// Last-write-wins per plugin ID (`updated_at_ms`), preserving unique plugins from both sides.
    #[default]
    MergeLatest,
    /// Replace local plugin list wholesale with remote bundle.
    Replace,
}

/// Summary diff returned after merging two sync bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginSyncDiff {
    pub added: Vec<String>,
    pub updated: Vec<String>,
    pub removed: Vec<String>,
    pub unchanged: Vec<String>,
    pub merged_revision: u64,
    pub bundle_sha256: String,
}

/// Merges `remote` into `local` according to `strategy`, returning the sealed bundle and diff.
#[allow(clippy::too_many_lines)]
pub fn merge_sync_bundles(
    local: &PluginSyncBundle,
    remote: &PluginSyncBundle,
    strategy: PluginSyncStrategy,
    now_ms: u64,
) -> Result<(PluginSyncBundle, PluginSyncDiff), PluginError> {
    remote.validate()?;
    let local_map: BTreeMap<&str, &InstalledPlugin> = local
        .plugins
        .iter()
        .map(|p| (p.manifest.id.as_str(), p))
        .collect();
    let remote_map: BTreeMap<&str, &InstalledPlugin> = remote
        .plugins
        .iter()
        .map(|p| (p.manifest.id.as_str(), p))
        .collect();

    let mut added = Vec::new();
    let mut updated = Vec::new();
    let mut removed = Vec::new();
    let mut unchanged = Vec::new();
    let mut out_plugins: Vec<InstalledPlugin> = Vec::new();
    let mut out_deleted: BTreeMap<String, u64> = BTreeMap::new();

    match strategy {
        PluginSyncStrategy::Replace => {
            out_deleted.clone_from(&remote.deleted_ids);
            for (id, rp) in &remote_map {
                match local_map.get(id) {
                    None => added.push((*id).to_owned()),
                    Some(lp) if *lp != *rp => updated.push((*id).to_owned()),
                    Some(_) => unchanged.push((*id).to_owned()),
                }
                out_plugins.push((*rp).clone());
            }
            for id in local_map.keys() {
                if !remote_map.contains_key(id) {
                    removed.push((*id).to_owned());
                }
            }
        }
        PluginSyncStrategy::MergeLatest => {
            for (id, &ts) in local.deleted_ids.iter().chain(remote.deleted_ids.iter()) {
                out_deleted
                    .entry(id.clone())
                    .and_modify(|cur| *cur = (*cur).max(ts))
                    .or_insert(ts);
            }
            let mut all_ids: BTreeSet<&str> = BTreeSet::new();
            all_ids.extend(local_map.keys().copied());
            all_ids.extend(remote_map.keys().copied());
            for id in all_ids {
                let deleted_at = out_deleted.get(id).copied().unwrap_or(0);
                match (local_map.get(id), remote_map.get(id)) {
                    (None, Some(rp)) => {
                        if deleted_at > rp.updated_at_ms {
                            continue;
                        }
                        out_deleted.remove(id);
                        added.push(id.to_owned());
                        out_plugins.push((*rp).clone());
                    }
                    (Some(lp), None) => {
                        if deleted_at > lp.updated_at_ms {
                            removed.push(id.to_owned());
                            continue;
                        }
                        out_deleted.remove(id);
                        unchanged.push(id.to_owned());
                        out_plugins.push((*lp).clone());
                    }
                    (Some(lp), Some(rp)) => {
                        let newest_ts = lp.updated_at_ms.max(rp.updated_at_ms);
                        if deleted_at > newest_ts {
                            removed.push(id.to_owned());
                            continue;
                        }
                        out_deleted.remove(id);
                        if *lp == *rp {
                            unchanged.push(id.to_owned());
                            out_plugins.push((*lp).clone());
                        } else if rp.updated_at_ms >= lp.updated_at_ms {
                            let mut merged = (*rp).clone();
                            for (k, v) in &lp.script_cache {
                                merged
                                    .script_cache
                                    .entry(k.clone())
                                    .or_insert_with(|| v.clone());
                            }
                            updated.push(id.to_owned());
                            out_plugins.push(merged);
                        } else {
                            let mut merged = (*lp).clone();
                            let before_scripts = merged.script_cache.len();
                            for (k, v) in &rp.script_cache {
                                merged
                                    .script_cache
                                    .entry(k.clone())
                                    .or_insert_with(|| v.clone());
                            }
                            if merged.script_cache.len() > before_scripts {
                                updated.push(id.to_owned());
                            } else {
                                unchanged.push(id.to_owned());
                            }
                            out_plugins.push(merged);
                        }
                    }
                    (None, None) => {}
                }
            }
        }
    }

    let next_mitm = match strategy {
        PluginSyncStrategy::Replace => remote.mitm_enabled,
        PluginSyncStrategy::MergeLatest => {
            if remote.updated_at_ms >= local.updated_at_ms {
                remote.mitm_enabled
            } else {
                local.mitm_enabled
            }
        }
    };
    let next_ca = remote
        .mitm_ca_sha256
        .clone()
        .or_else(|| local.mitm_ca_sha256.clone());
    let changed = !added.is_empty()
        || !updated.is_empty()
        || !removed.is_empty()
        || next_mitm != local.mitm_enabled
        || next_ca != local.mitm_ca_sha256
        || out_deleted != local.deleted_ids;
    let next_rev = if changed {
        local.revision.max(remote.revision).saturating_add(1)
    } else {
        local.revision.max(remote.revision)
    };
    let mut merged_bundle = PluginSyncBundle {
        schema_version: PLUGIN_SYNC_SCHEMA_VERSION,
        revision: next_rev,
        updated_at_ms: if changed {
            now_ms.max(local.updated_at_ms).max(remote.updated_at_ms)
        } else {
            local.updated_at_ms.max(remote.updated_at_ms)
        },
        origin_device: if remote.updated_at_ms >= local.updated_at_ms {
            remote.origin_device.clone()
        } else {
            local.origin_device.clone()
        },
        mitm_enabled: next_mitm,
        mitm_ca_sha256: next_ca,
        plugins: out_plugins,
        deleted_ids: out_deleted,
        bundle_sha256: String::new(),
    };
    merged_bundle.seal();
    let diff = PluginSyncDiff {
        added,
        updated,
        removed,
        unchanged,
        merged_revision: merged_bundle.revision,
        bundle_sha256: merged_bundle.bundle_sha256.clone(),
    };
    Ok((merged_bundle, diff))
}

/// Pre-compiled HTTP rewrite rule ready for zero-allocation hot-path matching.
#[derive(Debug, Clone)]
pub struct CompiledRewrite {
    pub plugin_id: String,
    pub plugin_name: String,
    pub pattern: String,
    pub regex: Regex,
    pub action: RewriteAction,
}

/// Result of matching a rewrite rule against an HTTP URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MatchedRewrite {
    pub plugin_id: String,
    pub plugin_name: String,
    pub pattern: String,
    pub action: RewriteAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expanded_target: Option<String>,
}

/// Pre-compiled script hook bound to resolved plugin arguments and cached source code.
#[derive(Debug, Clone)]
pub struct CompiledScript {
    pub plugin_id: String,
    pub plugin_name: String,
    pub name: String,
    pub kind: PluginScriptKind,
    pub pattern: Option<String>,
    pub regex: Option<Regex>,
    pub cron_expr: Option<String>,
    pub script_url: Option<String>,
    pub source_code: Option<String>,
    pub requires_body: bool,
    pub binary_body: bool,
    pub max_size: usize,
    pub timeout_ms: u64,
    pub argument: String,
}

/// Active compiled plugin set tailored to a specific `DeviceRole` and double-MITM coordination state.
#[derive(Debug, Clone, Default)]
pub struct CompiledPluginSet {
    pub role: Option<DeviceRole>,
    pub router_mitm_peer_active: bool,
    pub active_plugin_ids: Vec<String>,
    pub skipped_double_mitm_ids: Vec<String>,
    pub rules: Vec<PluginRuleEntry>,
    /// Each active plugin's `[Rule]` entries translated to WRL, one module per plugin.
    pub rule_modules: Vec<PluginRuleModule>,
    pub hosts: BTreeMap<String, String>,
    pub rewrites: Vec<CompiledRewrite>,
    pub scripts: Vec<CompiledScript>,
    pub mitm_include: Vec<String>,
    pub mitm_exclude: Vec<String>,
    pub compile_warnings: Vec<String>,
    rewrite_filter: UrlPrefilter,
    script_filter: UrlPrefilter,
    /// Header/body replace patterns compiled once (`h:`/`b:` + pattern) instead of per request.
    action_regexes: BTreeMap<String, Regex>,
}

/// Size cap for header-replace patterns (body-replace patterns get [`MAX_BODY_REGEX_BYTES`]).
pub const MAX_HEADER_REGEX_BYTES: usize = 64 * 1024;
/// Size cap for body-replace patterns.
pub const MAX_BODY_REGEX_BYTES: usize = 256 * 1024;
/// Cap for one prefilter set (bounded at 4 MiB so 2 prefilters stay well within iOS 50 MiB NE
/// and 128 MiB `OpenWrt` router RAM budgets).
const MAX_PREFILTER_BYTES: usize = 4 * 1024 * 1024;

/// One `RegexSet` over every URL pattern, so a URL costs one scan instead of one per rule.
#[derive(Debug, Clone, Default)]
struct UrlPrefilter {
    set: Option<RegexSet>,
    /// Set pattern index → index of the rule it came from.
    owners: Vec<usize>,
}

impl UrlPrefilter {
    fn build<'a>(regexes: impl Iterator<Item = (usize, &'a Regex)>) -> Self {
        let (owners, patterns): (Vec<usize>, Vec<&str>) =
            regexes.map(|(i, re)| (i, re.as_str())).unzip();
        if patterns.len() < 2 {
            return Self::default();
        }
        let set = RegexSetBuilder::new(patterns)
            .size_limit(MAX_PREFILTER_BYTES)
            .dfa_size_limit(MAX_PREFILTER_BYTES)
            .build()
            .ok();
        Self { set, owners }
    }

    /// Ascending indices of the rules whose pattern matches `url`; `None` means "check them all".
    fn candidates(&self, url: &str) -> Option<Vec<usize>> {
        let set = self.set.as_ref()?;
        Some(set.matches(url).iter().map(|i| self.owners[i]).collect())
    }
}

impl CompiledPluginSet {
    /// Builds the URL prefilters and the precompiled header/body patterns; called once the
    /// rewrite and script lists are final.
    fn finish(&mut self) {
        self.rewrite_filter = UrlPrefilter::build(
            self.rewrites
                .iter()
                .enumerate()
                .map(|(i, rw)| (i, &rw.regex)),
        );
        self.script_filter = UrlPrefilter::build(
            self.scripts
                .iter()
                .enumerate()
                .filter_map(|(i, sc)| sc.regex.as_ref().map(|re| (i, re))),
        );
        self.action_regexes.clear();
        for rw in &self.rewrites {
            let (key, pattern, limit) = match &rw.action {
                RewriteAction::HeaderReplace { pattern, .. }
                | RewriteAction::ResponseHeaderReplace { pattern, .. } => {
                    (format!("h:{pattern}"), pattern, MAX_HEADER_REGEX_BYTES)
                }
                RewriteAction::ResponseBodyReplace { pattern, .. } => {
                    (format!("b:{pattern}"), pattern, MAX_BODY_REGEX_BYTES)
                }
                _ => continue,
            };
            if !self.action_regexes.contains_key(&key)
                && let Ok(re) = RegexBuilder::new(pattern).size_limit(limit).build()
            {
                self.action_regexes.insert(key, re);
            }
        }
    }

    /// The compiled regex of a header-replace (`body == false`) or body-replace pattern, when
    /// this set was built by [`compile_plugin_set`].
    #[must_use]
    pub fn action_regex(&self, pattern: &str, body: bool) -> Option<&Regex> {
        let key = format!("{}:{pattern}", if body { 'b' } else { 'h' });
        self.action_regexes.get(&key)
    }

    fn rewrite_candidates(&self, url: &str) -> Vec<&CompiledRewrite> {
        match self.rewrite_filter.candidates(url) {
            Some(ix) => ix.into_iter().map(|i| &self.rewrites[i]).collect(),
            None => self.rewrites.iter().collect(),
        }
    }

    fn script_candidates(&self, url: &str) -> Vec<&CompiledScript> {
        match self.script_filter.candidates(url) {
            Some(ix) => ix.into_iter().map(|i| &self.scripts[i]).collect(),
            None => self.scripts.iter().collect(),
        }
    }

    /// Returns true if `host` should undergo TLS MITM interception.
    ///
    /// Explicit `-excluded` entries always override include patterns.
    #[must_use]
    pub fn should_mitm(&self, host: &str) -> bool {
        let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() || self.mitm_include.is_empty() {
            return false;
        }
        if self
            .mitm_exclude
            .iter()
            .any(|p| host_wildcard_matches(p, &normalized))
        {
            return false;
        }
        self.mitm_include
            .iter()
            .any(|p| host_wildcard_matches(p, &normalized))
    }

    /// Evaluates request-phase rewrite rules against `url`, expanding `$1..$9` regex captures.
    #[must_use]
    pub fn match_request_rewrites(&self, url: &str) -> Vec<MatchedRewrite> {
        let mut out = Vec::new();
        for rw in self.rewrite_candidates(url) {
            if rw.action.is_response_phase() {
                continue;
            }
            if let Some(caps) = rw.regex.captures(url) {
                let expanded_target = match &rw.action {
                    RewriteAction::Redirect302 { target, .. }
                    | RewriteAction::Redirect307 { target } => {
                        let mut dst = String::new();
                        caps.expand(&brace_numeric_groups(target), &mut dst);
                        Some(dst)
                    }
                    _ => None,
                };
                out.push(MatchedRewrite {
                    plugin_id: rw.plugin_id.clone(),
                    plugin_name: rw.plugin_name.clone(),
                    pattern: rw.pattern.clone(),
                    action: rw.action.clone(),
                    expanded_target,
                });
                if rw.action.is_short_circuit() {
                    break;
                }
            }
        }
        out
    }

    /// Evaluates response-phase rewrite rules against `url`.
    #[must_use]
    pub fn match_response_rewrites(&self, url: &str) -> Vec<MatchedRewrite> {
        let mut out = Vec::new();
        for rw in self.rewrite_candidates(url) {
            if !rw.action.is_response_phase() {
                continue;
            }
            if rw.regex.is_match(url) {
                out.push(MatchedRewrite {
                    plugin_id: rw.plugin_id.clone(),
                    plugin_name: rw.plugin_name.clone(),
                    pattern: rw.pattern.clone(),
                    action: rw.action.clone(),
                    expanded_target: None,
                });
            }
        }
        out
    }

    /// Returns all request-phase scripts matching `url`.
    #[must_use]
    pub fn match_request_scripts(&self, url: &str) -> Vec<&CompiledScript> {
        self.script_candidates(url)
            .into_iter()
            .filter(|s| {
                s.kind == PluginScriptKind::HttpRequest
                    && s.regex.as_ref().is_some_and(|re| re.is_match(url))
            })
            .collect()
    }

    /// Returns all response-phase scripts matching `url`.
    #[must_use]
    pub fn match_response_scripts(&self, url: &str) -> Vec<&CompiledScript> {
        self.script_candidates(url)
            .into_iter()
            .filter(|s| {
                s.kind == PluginScriptKind::HttpResponse
                    && s.regex.as_ref().is_some_and(|re| re.is_match(url))
            })
            .collect()
    }

    /// Returns static `[Host]` overrides compiled from active plugins.
    #[must_use]
    pub fn host_overrides(&self) -> &BTreeMap<String, String> {
        &self.hosts
    }

    /// Renders the active plugins' `[Rule]` entries as WRL, one `# module: plugin:<id>` block
    /// per plugin. Every block was compiled on its own in [`compile_plugin_set`], so the overlay
    /// always compiles and one plugin's bad line can never disable the others.
    #[must_use]
    pub fn render_wrl_overlay(&self) -> String {
        let mut out = String::new();
        for module in &self.rule_modules {
            if module.wrl.trim().is_empty() {
                continue;
            }
            let _ = writeln!(out, "# module: {}", plugin_module_name(&module.plugin_id));
            out.push_str(&module.wrl);
        }
        out
    }
}

/// One plugin's `[Rule]` entries translated to WRL.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginRuleModule {
    pub plugin_id: String,
    pub plugin_name: String,
    /// `rule …` lines only: no `version`, no `rule default` (a plugin never owns the default
    /// route). Empty when nothing could be converted.
    pub wrl: String,
    /// Rules that became WRL.
    pub converted: usize,
    /// Rule types that could not be converted, with how often each appeared.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub skipped: BTreeMap<String, usize>,
}

impl PluginRuleModule {
    /// Total number of rules that were not converted.
    #[must_use]
    pub fn skipped_count(&self) -> usize {
        self.skipped.values().sum()
    }

    /// Policy names this plugin's rules point at that `is_known` does not recognize (WRL `W007`),
    /// with how many rules use each. The router sends such rules through its main proxy group.
    #[must_use]
    pub fn unknown_targets(&self, is_known: impl Fn(&str) -> bool) -> BTreeMap<String, usize> {
        if self.wrl.trim().is_empty() {
            return BTreeMap::new();
        }
        let Ok(engine) = WrlEngine::compile(&format!("version 1\n{}", self.wrl)) else {
            return BTreeMap::new();
        };
        let seen = std::cell::RefCell::new(BTreeMap::<String, usize>::new());
        let _ = engine.unknown_targets(|name| {
            let known = is_known(name) || WrlAction::is_generic_proxy_name(name);
            if !known {
                *seen.borrow_mut().entry(name.to_owned()).or_default() += 1;
            }
            known
        });
        seen.into_inner()
    }
}

/// Module name of a plugin inside the WRL overlay (`# module: plugin:<id>`).
#[must_use]
pub fn plugin_module_name(plugin_id: &str) -> String {
    format!("plugin:{plugin_id}")
}

/// Translates raw plugin rule lines (Surge / Loon / Stash / QX syntax) to WRL through the shared
/// foreign-rule importer, so plugins and rule subscriptions convert rules identically.
///
/// `FINAL` / `MATCH` are skipped (the user's profile owns the default route), and the result is
/// compiled on its own: lines the engine refuses are dropped one by one and counted as `INVALID`.
#[must_use]
pub fn convert_plugin_rules(
    plugin_id: &str,
    plugin_name: &str,
    raw_lines: &[String],
) -> PluginRuleModule {
    let mut skipped: BTreeMap<String, usize> = BTreeMap::new();
    let mut input = String::new();
    for raw in raw_lines {
        let kind = raw
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        if matches!(kind.as_str(), "FINAL" | "MATCH") {
            *skipped.entry(kind).or_default() += 1;
            continue;
        }
        input.push_str(raw.trim());
        input.push('\n');
    }
    let mut wrl = String::new();
    let mut converted = 0usize;
    if !input.is_empty() {
        let id_hash = sha256_hex(plugin_id.as_bytes());
        let prefix = format!("p_{}_", &id_hash[..8]);
        let mut opts = ImportOptions::new("Proxy");
        opts.set_prefix = &prefix;
        let imported = import_rules(&input, &opts);
        let typed: usize = imported.skipped_types.values().sum();
        let untyped = imported.skipped.saturating_sub(typed);
        for (kind, n) in imported.skipped_types {
            *skipped.entry(kind).or_default() += n;
        }
        if untyped > 0 {
            *skipped.entry("UNKNOWN".to_owned()).or_default() += untyped;
        }
        converted = imported.entries + imported.other_rules;
        for line in imported.body.lines() {
            let t = line.trim();
            if t.is_empty()
                || t.starts_with('#')
                || t.starts_with("version")
                || t.starts_with("rule default")
            {
                continue;
            }
            wrl.push_str(t);
            wrl.push('\n');
        }
    }
    if !wrl.is_empty() && WrlEngine::compile(&format!("version 1\n{wrl}")).is_err() {
        // Group multi-line `set ... = [ ... ]` declarations with their referencing `rule set(...)`
        // so valid set blocks are never shredded line-by-line during fallback recovery.
        let units = split_wrl_units(&wrl);
        wrl.clear();
        converted = 0;
        for (unit, weight) in units {
            if WrlEngine::compile(&format!("version 1\n{unit}")).is_ok() {
                wrl.push_str(&unit);
                converted += weight;
            } else {
                *skipped.entry("INVALID".to_owned()).or_default() += weight.max(1);
            }
        }
    }
    PluginRuleModule {
        plugin_id: plugin_id.to_owned(),
        plugin_name: plugin_name.to_owned(),
        wrl,
        converted,
        skipped,
    }
}

/// Splits rendered WRL into self-contained compilation units (`set ... = [...]` + its following
/// `rule set(...)` stay together), returning `(unit_text, entry_weight)`.
fn split_wrl_units(wrl: &str) -> Vec<(String, usize)> {
    let mut units = Vec::new();
    let mut iter = wrl.lines().peekable();
    while let Some(line) = iter.next() {
        if line.starts_with("set ") {
            let mut block = String::from(line);
            block.push('\n');
            let mut weight = 0usize;
            if !line.contains(']') {
                for inner in iter.by_ref() {
                    block.push_str(inner);
                    block.push('\n');
                    if inner.trim() == "]" {
                        break;
                    }
                    weight += inner.split(',').filter(|s| !s.trim().is_empty()).count();
                }
            }
            if iter
                .peek()
                .is_some_and(|next| next.starts_with("rule set("))
                && let Some(rule_line) = iter.next()
            {
                block.push_str(rule_line);
                block.push('\n');
            }
            units.push((block, weight.max(1)));
        } else if line.starts_with("rule ") {
            units.push((format!("{line}\n"), 1));
        }
    }
    units
}

/// Compiles installed plugins for `role`, applying placement and double-MITM coordination.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn compile_plugin_set(
    plugins: &[InstalledPlugin],
    role: DeviceRole,
    router_mitm_peer_active: bool,
) -> CompiledPluginSet {
    let mut set = CompiledPluginSet {
        role: Some(role),
        router_mitm_peer_active,
        ..CompiledPluginSet::default()
    };

    for installed in plugins {
        if !installed.enabled {
            continue;
        }
        let allowed_by_placement = match (installed.placement, role) {
            (PluginPlacement::Auto | PluginPlacement::Both, _) => true,
            (PluginPlacement::ClientOnly, r) => r.is_client(),
            (PluginPlacement::RouterOnly, r) => r.is_router(),
        };
        if !allowed_by_placement {
            continue;
        }

        let resolved_args = installed.resolved_args();
        set.active_plugin_ids.push(installed.manifest.id.clone());

        // Rules and Host overrides are safe to apply on both sides.
        let mut raw_rule_lines = Vec::with_capacity(installed.manifest.rules.len());
        for rule in &installed.manifest.rules {
            let Some(raw_line) = strip_enable_option(&expand_args(&rule.raw_line, &resolved_args))
            else {
                continue;
            };
            set.rules.push(PluginRuleEntry {
                kind: rule.kind.clone(),
                value: expand_args(&rule.value, &resolved_args),
                action: expand_args(&rule.action, &resolved_args),
                no_resolve: rule.no_resolve,
                raw_line: raw_line.clone(),
            });
            raw_rule_lines.push(raw_line);
        }
        if !raw_rule_lines.is_empty() {
            let module = convert_plugin_rules(
                &installed.manifest.id,
                &installed.manifest.name,
                &raw_rule_lines,
            );
            if !module.skipped.is_empty() {
                let detail = module
                    .skipped
                    .iter()
                    .map(|(k, n)| format!("{k} x{n}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                set.compile_warnings.push(format!(
                    "plugin '{}': {} rule(s) not converted ({detail})",
                    installed.manifest.name,
                    module.skipped_count()
                ));
            }
            set.rule_modules.push(module);
        }
        for host in &installed.manifest.hosts {
            let pat = expand_args(&host.pattern, &resolved_args).to_ascii_lowercase();
            let target = expand_args(&host.target, &resolved_args);
            if !pat.is_empty() && !target.is_empty() {
                set.hosts.insert(pat, target);
            }
        }

        // Anti-double-MITM coordination: when an Apple client is behind a synced OpenWrt router
        // that is already executing MITM for `Auto` plugins, the client defers HTTP-layer
        // interception to the router so TLS certificates are never double-terminated.
        let defer_http_to_router = role.is_client()
            && router_mitm_peer_active
            && installed.placement == PluginPlacement::Auto
            && installed.manifest.has_http_interception();
        if defer_http_to_router {
            set.skipped_double_mitm_ids
                .push(installed.manifest.id.clone());
            continue;
        }

        for mitm in &installed.manifest.mitm_hostnames {
            let pat = expand_args(&mitm.pattern, &resolved_args)
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if pat.is_empty() {
                continue;
            }
            if mitm.excluded {
                if !set.mitm_exclude.contains(&pat) {
                    set.mitm_exclude.push(pat);
                }
            } else if !set.mitm_include.contains(&pat) {
                set.mitm_include.push(pat);
            }
        }

        for rw in &installed.manifest.rewrites {
            let pattern = expand_args(&rw.pattern, &resolved_args);
            match compile_safe_regex(&pattern) {
                Ok(regex) => {
                    let mut action = expand_rewrite_action(&rw.action, &resolved_args);
                    if let RewriteAction::MapLocal { body, body_url, .. } = &mut action
                        && let Some(url) = body_url.take()
                    {
                        if let Some(cached) = installed.script_cache.get(&url) {
                            body.clone_from(cached);
                        } else {
                            set.compile_warnings.push(format!(
                                "plugin '{}' line {}: Map Local data '{url}' is not downloaded yet",
                                installed.manifest.name, rw.source_line
                            ));
                            continue;
                        }
                    }
                    set.rewrites.push(CompiledRewrite {
                        plugin_id: installed.manifest.id.clone(),
                        plugin_name: installed.manifest.name.clone(),
                        pattern,
                        regex,
                        action,
                    });
                }
                Err(err) => {
                    set.compile_warnings.push(format!(
                        "plugin '{}' line {}: invalid rewrite regex '{}': {}",
                        installed.manifest.name,
                        rw.source_line,
                        pattern,
                        regex_error_note(&err)
                    ));
                }
            }
        }

        for sc in &installed.manifest.scripts {
            if sc
                .enable
                .as_deref()
                .is_some_and(|e| is_falsy(&expand_args(e, &resolved_args)))
            {
                continue;
            }
            let pattern = sc
                .pattern
                .as_deref()
                .map(|p| expand_args(p, &resolved_args));
            let regex = match &pattern {
                Some(p) => match compile_safe_regex(p) {
                    Ok(re) => Some(re),
                    Err(err) => {
                        set.compile_warnings.push(format!(
                            "plugin '{}' script '{}': invalid regex '{}': {}",
                            installed.manifest.name,
                            sc.name,
                            p,
                            regex_error_note(&err)
                        ));
                        continue;
                    }
                },
                None => None,
            };
            let source_code = sc.inline_code.clone().or_else(|| {
                sc.script_url
                    .as_deref()
                    .and_then(|u| installed.script_cache.get(u).cloned())
            });
            let arg_string = sc.argument.as_deref().map_or_else(
                || encode_default_argument_string(&resolved_args),
                |tmpl| expand_args(tmpl, &resolved_args),
            );
            set.scripts.push(CompiledScript {
                plugin_id: installed.manifest.id.clone(),
                plugin_name: installed.manifest.name.clone(),
                name: sc.name.clone(),
                kind: sc.kind,
                pattern,
                regex,
                cron_expr: sc.cron_expr.clone(),
                script_url: sc.script_url.clone(),
                source_code,
                requires_body: sc.requires_body,
                binary_body: sc.binary_body,
                max_size: sc.max_size.min(8 * 1024 * 1024),
                timeout_ms: sc.timeout_ms.clamp(100, 30_000),
                argument: arg_string,
            });
        }
    }

    set.finish();
    set
}

/// Parses a plugin from raw source text (auto-detecting Loon / Surge / Stash / QX / Lave).
pub fn parse_plugin(
    raw: &str,
    source_url: Option<&str>,
    format_hint: Option<PluginFormat>,
) -> Result<PluginManifest, PluginError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PluginError::EmptySource);
    }

    let format = format_hint.unwrap_or_else(|| detect_plugin_format(trimmed, source_url));
    let mut manifest = match format {
        PluginFormat::Lave => parse_lave_json_plugin(trimmed, source_url)?,
        PluginFormat::Stash => parse_stash_yaml_plugin(trimmed, source_url)?,
        PluginFormat::QuantumultX => parse_qx_plugin(trimmed, source_url),
        PluginFormat::Loon | PluginFormat::Surge => parse_ini_plugin(trimmed, source_url, format),
    };
    note_unconvertible_rules(&mut manifest);
    if manifest.rules.is_empty()
        && manifest.hosts.is_empty()
        && manifest.rewrites.is_empty()
        && manifest.scripts.is_empty()
        && manifest.mitm_hostnames.is_empty()
    {
        let notes: Vec<&str> = manifest
            .warnings
            .iter()
            .take(3)
            .map(String::as_str)
            .collect();
        return Err(PluginError::NoUsableEntries(if notes.is_empty() {
            String::new()
        } else {
            format!("：{}", notes.join("；"))
        }));
    }
    Ok(manifest)
}

/// Adds one parse note for `[Rule]` lines the WRL converter can't use (so they are visible at
/// import time, not only after the plugin is compiled). Uses the arguments' default values.
fn note_unconvertible_rules(manifest: &mut PluginManifest) {
    if manifest.rules.is_empty() {
        return;
    }
    let defaults: BTreeMap<String, String> = manifest
        .arguments
        .iter()
        .map(|a| (a.name.clone(), a.default_value.clone()))
        .collect();
    let lines: Vec<String> = manifest
        .rules
        .iter()
        .filter_map(|r| strip_enable_option(&expand_args(&r.raw_line, &defaults)))
        .collect();
    let module = convert_plugin_rules(&manifest.id, &manifest.name, &lines);
    if module.skipped_count() > 0 {
        let detail: Vec<String> = module
            .skipped
            .iter()
            .map(|(k, n)| format!("{k}×{n}"))
            .collect();
        manifest.warnings.push(format!(
            "{} 条规则无法转换为 Lave 规则，已忽略：{}",
            module.skipped_count(),
            detail.join("、")
        ));
    }
}

/// Collects lines of sections Lave doesn't implement, reported once per section.
#[derive(Default)]
struct IgnoredSections(BTreeMap<String, (usize, usize)>);

impl IgnoredSections {
    fn add(&mut self, section: &str, line_no: usize) {
        let entry = self.0.entry(section.to_owned()).or_insert((line_no, 0));
        entry.1 += 1;
    }

    fn into_warnings(self, warnings: &mut Vec<String>) {
        for (section, (first, count)) in self.0 {
            if section.is_empty() {
                warnings.push(format!("line {first}: 段落外的 {count} 行无法识别，已忽略"));
            } else {
                warnings.push(format!(
                    "line {first}: [{section}] 段暂不支持，已忽略 {count} 行"
                ));
            }
        }
    }
}

/// `at` locates the line (`line 12`, `stash rules #3`).
fn unrecognized_rule_warning(at: &str, line: &str) -> String {
    let kind = line
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    if matches!(kind.as_str(), "FINAL" | "MATCH") {
        format!("{at}: {kind} 由主配置决定，插件里的已忽略")
    } else {
        format!("{at}: unrecognized rule '{line}'")
    }
}

/// QX directive lines look like `<regex> url <action> …`.
fn looks_like_qx_directive(line: &str) -> bool {
    let mut tokens = line.split_whitespace();
    tokens.next().is_some() && tokens.next().is_some_and(|t| t.eq_ignore_ascii_case("url"))
}

/// Rule lines in QX snippets often sit outside `[filter_local]`: `host-suffix, a.com, reject`.
fn looks_like_rule_line(line: &str) -> bool {
    let Some((kind, rest)) = line.split_once(',') else {
        return false;
    };
    !rest.trim().is_empty()
        && matches!(
            kind.trim().to_ascii_uppercase().as_str(),
            "DOMAIN"
                | "DOMAIN-SUFFIX"
                | "DOMAIN-KEYWORD"
                | "DOMAIN-WILDCARD"
                | "HOST"
                | "HOST-SUFFIX"
                | "HOST-KEYWORD"
                | "HOST-WILDCARD"
                | "IP-CIDR"
                | "IP6-CIDR"
                | "IP-CIDR6"
                | "IP-ASN"
                | "GEOIP"
                | "USER-AGENT"
                | "URL-REGEX"
                | "DEST-PORT"
                | "DST-PORT"
                | "PROCESS-NAME"
                | "AND"
                | "OR"
                | "NOT"
        )
}

#[must_use]
pub fn detect_plugin_format(raw: &str, source_url: Option<&str>) -> PluginFormat {
    if raw.starts_with('{') {
        return PluginFormat::Lave;
    }
    if let Some(url) = source_url {
        let lower = url.to_ascii_lowercase();
        let path_only = lower.split(['?', '#']).next().unwrap_or(&lower);
        match std::path::Path::new(path_only)
            .extension()
            .and_then(|e| e.to_str())
        {
            Some("lplug" | "json") => return PluginFormat::Lave,
            Some("stoverride" | "yaml" | "yml") => return PluginFormat::Stash,
            Some("sgmodule") => return PluginFormat::Surge,
            Some("plugin" | "lpx") => return PluginFormat::Loon,
            Some("qx" | "snippet") => return PluginFormat::QuantumultX,
            _ => {}
        }
    }

    let lower = raw.to_ascii_lowercase();
    if lower.contains("[rewrite_local]")
        || lower.contains("[filter_local]")
        || lower.contains("url script-response-")
        || lower.contains("url script-request-")
        || lower.contains("url reject-")
    {
        return PluginFormat::QuantumultX;
    }
    if lower.contains("[url rewrite]")
        || lower.contains("[header rewrite]")
        || lower.contains("[map local]")
        || lower.contains("#!arguments=")
    {
        return PluginFormat::Surge;
    }
    if lower.contains("[argument]")
        || lower.contains("[rewrite]")
        || lower.contains("#!input=")
        || lower.contains("#!system=")
    {
        return PluginFormat::Loon;
    }
    // Check for YAML top-level keys (`name:` + `http:`/`rules:`).
    let has_yaml_name = raw.lines().any(|l| l.starts_with("name:"));
    let has_yaml_section = raw.lines().any(|l| {
        l.starts_with("http:") || l.starts_with("rules:") || l.starts_with("script-providers:")
    });
    if has_yaml_name && has_yaml_section {
        return PluginFormat::Stash;
    }
    // Section-less QX snippets: `<regex> url <action>` lines and a bare `hostname = …`
    // (Surge / Loon keep `hostname` inside `[MITM]`).
    let has_ini_section = raw.lines().any(|l| {
        let t = l.trim();
        t.starts_with('[') && t.ends_with(']') && !t.contains(',')
    });
    let content = || {
        raw.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
    };
    if !has_ini_section
        && content().any(|l| {
            looks_like_qx_directive(l)
                || l.split_once('=')
                    .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("hostname"))
        })
    {
        return PluginFormat::QuantumultX;
    }
    PluginFormat::Loon
}

fn parse_lave_json_plugin(
    raw: &str,
    source_url: Option<&str>,
) -> Result<PluginManifest, PluginError> {
    let mut manifest: PluginManifest =
        serde_json::from_str(raw).map_err(|e| PluginError::InvalidSyntax(e.to_string()))?;
    manifest.format = PluginFormat::Lave;
    if manifest.source_url.is_none() {
        manifest.source_url = source_url.map(str::to_owned);
    }
    if manifest.raw_source.is_empty() {
        raw.clone_into(&mut manifest.raw_source);
    }
    manifest.sha256 = sha256_hex(raw.as_bytes());
    if manifest.id.trim().is_empty() {
        let named = !manifest.name.trim().is_empty();
        manifest.id = derive_plugin_id(&manifest.name, named, source_url, &manifest.sha256);
    }
    Ok(manifest)
}

#[allow(clippy::too_many_lines)]
fn parse_ini_plugin(raw: &str, source_url: Option<&str>, format: PluginFormat) -> PluginManifest {
    let mut name = String::new();
    let mut description = String::new();
    let mut author: Option<String> = None;
    let mut homepage: Option<String> = None;
    let mut icon: Option<String> = None;
    let mut tag: Option<String> = None;
    let mut arguments: Vec<PluginArgumentSpec> = Vec::new();
    let mut rules: Vec<PluginRuleEntry> = Vec::new();
    let mut hosts: Vec<PluginHostEntry> = Vec::new();
    let mut rewrites: Vec<PluginRewriteRule> = Vec::new();
    let mut scripts: Vec<PluginScriptSpec> = Vec::new();
    let mut mitm_hostnames: Vec<MitmHostEntry> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    let mut surge_arg_descs: BTreeMap<String, String> = BTreeMap::new();
    let mut section = String::new();
    let mut ignored = IgnoredSections::default();

    for (idx, line_raw) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(meta) = line.strip_prefix("#!") {
            if let Some((k, v)) = meta.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim();
                match key.as_str() {
                    "name" => val.clone_into(&mut name),
                    "desc" | "description" => val.clone_into(&mut description),
                    "author" => author = Some(val.to_owned()),
                    "homepage" | "openurl" => homepage = Some(val.to_owned()),
                    "icon" => icon = Some(val.to_owned()),
                    "tag" => tag = Some(val.to_owned()),
                    "arguments" => {
                        for pair in split_top_level_csv(val) {
                            // `name:default`, `name:[a,b]` (choices), or a bare `name`.
                            let (ak, av) = pair.split_once(':').unwrap_or((pair.as_str(), ""));
                            let aname = unquote(ak.trim());
                            if aname.is_empty() {
                                continue;
                            }
                            let aval = unquote(av.trim());
                            let options: Vec<String> = aval
                                .strip_prefix('[')
                                .and_then(|v| v.strip_suffix(']'))
                                .map(|inner| {
                                    split_top_level_csv(inner)
                                        .iter()
                                        .map(|o| unquote(o))
                                        .collect()
                                })
                                .unwrap_or_default();
                            let default_value = options.first().cloned().unwrap_or(aval);
                            arguments.push(PluginArgumentSpec {
                                name: aname,
                                kind: infer_arg_kind(&default_value, &options),
                                default_value,
                                options,
                                description: None,
                            });
                        }
                    }
                    // Loon: `#!select = name, a, b` / `#!input = name`; scripts read them
                    // through `$persistentStore`.
                    "select" | "input" => {
                        let parts: Vec<String> = split_top_level_csv(val)
                            .iter()
                            .map(|p| unquote(p))
                            .collect();
                        if let Some((aname, options)) = parts.split_first()
                            && !aname.is_empty()
                        {
                            let select = key == "select" && !options.is_empty();
                            arguments.push(PluginArgumentSpec {
                                name: aname.clone(),
                                kind: if select {
                                    PluginArgumentKind::Select
                                } else {
                                    PluginArgumentKind::Input
                                },
                                default_value: options.first().cloned().unwrap_or_default(),
                                options: if select { options.to_vec() } else { Vec::new() },
                                description: None,
                            });
                        }
                    }
                    "arguments-desc" => {
                        for seg in val.split("\\n") {
                            if let Some((ak, ad)) = seg.split_once(':') {
                                surge_arg_descs.insert(ak.trim().to_owned(), ad.trim().to_owned());
                            }
                        }
                    }
                    _ => {}
                }
            }
            continue;
        }

        if line.starts_with('#') || line.starts_with("//") || line.starts_with(';') {
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }

        match section.as_str() {
            "argument" => {
                if let Some(spec) = parse_loon_argument_line(line) {
                    arguments.push(spec);
                } else {
                    warnings.push(format!("line {line_no}: unrecognized argument '{line}'"));
                }
            }
            "rule" => {
                if let Some(rule) = parse_rule_line(line) {
                    rules.push(rule);
                } else {
                    warnings.push(unrecognized_rule_warning(&format!("line {line_no}"), line));
                }
            }
            "host" => {
                match line
                    .split_once('=')
                    .map(|(k, v)| (k.trim(), v.trim()))
                    .filter(|(k, v)| !k.is_empty() && !v.is_empty())
                {
                    Some((pat, target)) => hosts.push(PluginHostEntry {
                        pattern: pat.to_owned(),
                        target: target.to_owned(),
                    }),
                    None => warnings.push(format!("line {line_no}: unrecognized host '{line}'")),
                }
            }
            "rewrite" | "url rewrite" => {
                if let Some(mut rws) = parse_loon_extended_rewrite(line, line_no) {
                    rewrites.append(&mut rws);
                } else if let Some(rw) = parse_rewrite_line(line, line_no) {
                    rewrites.push(rw);
                } else {
                    warnings.push(format!("line {line_no}: unrecognized rewrite '{line}'"));
                }
            }
            "header rewrite" => {
                if let Some(rw) = parse_header_rewrite_line(line, line_no) {
                    rewrites.push(rw);
                } else {
                    warnings.push(format!(
                        "line {line_no}: unrecognized header rewrite '{line}'"
                    ));
                }
            }
            "map local" => {
                if let Some(rw) = parse_map_local_line(line, line_no) {
                    rewrites.push(rw);
                } else {
                    warnings.push(format!("line {line_no}: unrecognized map local '{line}'"));
                }
            }
            "body rewrite" => {
                if let Some(mut rws) = parse_body_rewrite_line(line, line_no) {
                    rewrites.append(&mut rws);
                } else {
                    warnings.push(format!(
                        "line {line_no}: unrecognized body rewrite '{line}'"
                    ));
                }
            }
            "script" => {
                if let Some(sc) = parse_script_line(line, format) {
                    scripts.push(sc);
                } else {
                    warnings.push(format!("line {line_no}: unrecognized script '{line}'"));
                }
            }
            "mitm" => match line.split_once('=') {
                Some((k, v)) if k.trim().eq_ignore_ascii_case("hostname") => {
                    parse_mitm_hostname_list(v, &mut mitm_hostnames);
                }
                _ => warnings.push(format!(
                    "line {line_no}: MITM 选项 '{}' 暂不支持，已忽略",
                    line.split('=').next().unwrap_or(line).trim()
                )),
            },
            other => ignored.add(other, line_no),
        }
    }
    ignored.into_warnings(&mut warnings);

    for arg in &mut arguments {
        if arg.description.is_none()
            && let Some(d) = surge_arg_descs.get(&arg.name)
        {
            arg.description = Some(d.clone());
        }
    }

    let sha256 = sha256_hex(raw.as_bytes());
    let named = !name.is_empty();
    if !named {
        source_url
            .and_then(|u| u.rsplit('/').next())
            .map(|s| s.split(['?', '#']).next().unwrap_or(s))
            .filter(|s| !s.is_empty())
            .unwrap_or("Unnamed Plugin")
            .clone_into(&mut name);
    }
    let id = derive_plugin_id(&name, named, source_url, &sha256);

    PluginManifest {
        id,
        name,
        description,
        author,
        homepage,
        icon,
        tag,
        format,
        source_url: source_url.map(str::to_owned),
        sha256,
        raw_source: raw.to_owned(),
        arguments,
        rules,
        hosts,
        rewrites,
        scripts,
        mitm_hostnames,
        warnings,
    }
}

fn parse_qx_plugin(raw: &str, source_url: Option<&str>) -> PluginManifest {
    let mut name = String::new();
    let mut description = String::new();
    let mut rules = Vec::new();
    let mut rewrites = Vec::new();
    let mut scripts = Vec::new();
    let mut mitm_hostnames = Vec::new();
    let mut warnings = Vec::new();
    let mut section = String::from("rewrite_local");

    for (idx, line_raw) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(meta) = line.strip_prefix("#!").or_else(|| line.strip_prefix("# @")) {
            if let Some((k, v)) = meta.split_once('=') {
                match k.trim().to_ascii_lowercase().as_str() {
                    "name" => v.trim().clone_into(&mut name),
                    "desc" | "description" => v.trim().clone_into(&mut description),
                    _ => {}
                }
            }
            continue;
        }
        if line.starts_with('#') || line.starts_with(';') || line.starts_with("//") {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case("hostname")
        {
            parse_mitm_hostname_list(v, &mut mitm_hostnames);
            continue;
        }

        match section.as_str() {
            "filter_local" | "rule" => {
                if let Some(r) = parse_rule_line(line) {
                    rules.push(r);
                } else {
                    warnings.push(unrecognized_rule_warning(&format!("line {line_no}"), line));
                }
            }
            "mitm" => {
                parse_mitm_hostname_list(line, &mut mitm_hostnames);
            }
            _ if looks_like_rule_line(line) => {
                if let Some(r) = parse_rule_line(line) {
                    rules.push(r);
                } else {
                    warnings.push(unrecognized_rule_warning(&format!("line {line_no}"), line));
                }
            }
            _ => {
                if let Some(sc) = parse_qx_script_line(line, line_no) {
                    scripts.push(sc);
                } else if let Some(rw) = parse_qx_rewrite_line(line, line_no) {
                    rewrites.push(rw);
                } else {
                    warnings.push(format!(
                        "line {line_no}: unrecognized QX directive '{line}'"
                    ));
                }
            }
        }
    }

    let sha256 = sha256_hex(raw.as_bytes());
    let named = !name.is_empty();
    if !named {
        source_url
            .and_then(|u| u.rsplit('/').next())
            .map(|s| s.split(['?', '#']).next().unwrap_or(s))
            .filter(|s| !s.is_empty())
            .unwrap_or("QX Plugin")
            .clone_into(&mut name);
    }
    let id = derive_plugin_id(&name, named, source_url, &sha256);

    PluginManifest {
        id,
        name,
        description,
        author: None,
        homepage: None,
        icon: None,
        tag: None,
        format: PluginFormat::QuantumultX,
        source_url: source_url.map(str::to_owned),
        sha256,
        raw_source: raw.to_owned(),
        arguments: Vec::new(),
        rules,
        hosts: Vec::new(),
        rewrites,
        scripts,
        mitm_hostnames,
        warnings,
    }
}

#[derive(Debug, Deserialize)]
struct StashOverrideDoc {
    #[serde(default)]
    name: String,
    #[serde(default)]
    desc: String,
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default)]
    hosts: BTreeMap<String, serde_yaml_ng::Value>,
    #[serde(default)]
    http: Option<StashHttpBlock>,
    #[serde(default, rename = "script-providers")]
    script_providers: BTreeMap<String, StashScriptProvider>,
    /// Everything else (`tiles`, `dns`, `proxy-groups`, …): reported, not silently dropped.
    #[serde(flatten)]
    other: BTreeMap<String, serde_yaml_ng::Value>,
}

#[derive(Debug, Deserialize, Default)]
struct StashHttpBlock {
    #[serde(default)]
    mitm: Vec<String>,
    #[serde(default)]
    rewrite: Vec<String>,
    #[serde(default, rename = "url-rewrite")]
    url_rewrite: Vec<String>,
    #[serde(default, rename = "header-rewrite")]
    header_rewrite: Vec<String>,
    #[serde(default)]
    script: Vec<StashScriptItem>,
    #[serde(flatten)]
    other: BTreeMap<String, serde_yaml_ng::Value>,
}

/// Top-level Stash override keys that only describe the override.
const STASH_METADATA_KEYS: &[&str] = &["icon", "category", "author", "homepage", "tag", "version"];
/// `http` keys that tune the engine and don't drop any entry.
const STASH_HTTP_TUNING_KEYS: &[&str] = &["force-http-engine", "skip-server-cert-verify"];

/// Translates a Stash `header-rewrite` line (`<regex> request-add Name Value`) into the Surge
/// `[Header Rewrite]` form the shared parser reads.
fn parse_stash_header_rewrite_line(line: &str, source_line: usize) -> Option<PluginRewriteRule> {
    let mut tokens = line.split_whitespace();
    let pattern = tokens.next()?;
    let op = tokens.next()?.to_ascii_lowercase();
    let rest: Vec<&str> = tokens.collect();
    let (phase, verb) = op
        .strip_prefix("request-")
        .map(|v| ("http-request", v))
        .or_else(|| op.strip_prefix("response-").map(|v| ("http-response", v)))?;
    if !matches!(verb, "add" | "del" | "replace" | "replace-regex") {
        return None;
    }
    parse_header_rewrite_line(
        &format!("{phase} {pattern} header-{verb} {}", rest.join(" ")),
        source_line,
    )
}

#[derive(Debug, Deserialize)]
struct StashScriptItem {
    #[serde(default, rename = "match")]
    pattern: String,
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default, rename = "require-body")]
    require_body: bool,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    argument: Option<String>,
    #[serde(default, rename = "binary-mode")]
    binary_mode: bool,
}

#[derive(Debug, Deserialize)]
struct StashScriptProvider {
    url: String,
}

/// `http.rewrite`, `http.url-rewrite` and `http.header-rewrite`, plus a warning per unknown key.
fn parse_stash_http_rewrites(
    http: &StashHttpBlock,
    rewrites: &mut Vec<PluginRewriteRule>,
    warnings: &mut Vec<String>,
) {
    for (key, list) in [
        ("rewrite", &http.rewrite),
        ("url-rewrite", &http.url_rewrite),
    ] {
        for (i, line) in list.iter().enumerate() {
            if let Some(rw) = parse_rewrite_line(line, i + 1) {
                rewrites.push(rw);
            } else {
                warnings.push(format!("stash {key} #{}: unrecognized '{line}'", i + 1));
            }
        }
    }
    for (i, line) in http.header_rewrite.iter().enumerate() {
        if let Some(rw) = parse_stash_header_rewrite_line(line, i + 1) {
            rewrites.push(rw);
        } else {
            warnings.push(format!(
                "stash header-rewrite #{}: unrecognized '{line}'",
                i + 1
            ));
        }
    }
    for key in http.other.keys() {
        if !STASH_HTTP_TUNING_KEYS.contains(&key.as_str()) {
            warnings.push(format!("Stash 字段 'http.{key}' 暂不支持，已忽略"));
        }
    }
}

#[allow(clippy::too_many_lines)]
fn parse_stash_yaml_plugin(
    raw: &str,
    source_url: Option<&str>,
) -> Result<PluginManifest, PluginError> {
    let doc: StashOverrideDoc =
        serde_yaml_ng::from_str(raw).map_err(|e| PluginError::InvalidSyntax(e.to_string()))?;

    let mut rules = Vec::new();
    let mut warnings = Vec::new();
    for (i, line) in doc.rules.iter().enumerate() {
        if let Some(r) = parse_rule_line(line) {
            rules.push(r);
        } else {
            warnings.push(unrecognized_rule_warning(
                &format!("stash rules #{}", i + 1),
                line,
            ));
        }
    }
    for key in doc.other.keys() {
        if !STASH_METADATA_KEYS.contains(&key.as_str()) {
            warnings.push(format!("Stash 字段 '{key}' 暂不支持，已忽略"));
        }
    }
    let mut hosts = Vec::new();
    for (pattern, val) in doc.hosts {
        match val {
            serde_yaml_ng::Value::String(target) if !target.trim().is_empty() => {
                hosts.push(PluginHostEntry {
                    pattern,
                    target: target.trim().to_owned(),
                });
            }
            serde_yaml_ng::Value::Sequence(items) => {
                if let Some(first) = items
                    .iter()
                    .filter_map(serde_yaml_ng::Value::as_str)
                    .map(str::trim)
                    .find(|s| !s.is_empty())
                {
                    hosts.push(PluginHostEntry {
                        pattern,
                        target: first.to_owned(),
                    });
                }
            }
            _ => {}
        }
    }

    let mut rewrites = Vec::new();
    let mut scripts = Vec::new();
    let mut mitm_hostnames = Vec::new();

    if let Some(http) = doc.http {
        for h in &http.mitm {
            parse_mitm_hostname_list(h, &mut mitm_hostnames);
        }
        parse_stash_http_rewrites(&http, &mut rewrites, &mut warnings);
        for sc in http.script {
            let kind = match sc.kind.to_ascii_lowercase().as_str() {
                "request" | "http-request" => PluginScriptKind::HttpRequest,
                "cron" => PluginScriptKind::Cron,
                _ => PluginScriptKind::HttpResponse,
            };
            let script_url = doc.script_providers.get(&sc.name).map(|p| p.url.clone());
            scripts.push(PluginScriptSpec {
                name: sc.name,
                kind,
                pattern: (!sc.pattern.trim().is_empty()).then_some(sc.pattern),
                cron_expr: None,
                script_url,
                inline_code: None,
                requires_body: sc.require_body,
                binary_body: sc.binary_mode,
                max_size: DEFAULT_SCRIPT_MAX_BYTES,
                timeout_ms: sc
                    .timeout
                    .map_or(DEFAULT_SCRIPT_TIMEOUT_MS, |s| s.saturating_mul(1000)),
                argument: sc.argument,
                enable: None,
            });
        }
    }

    let sha256 = sha256_hex(raw.as_bytes());
    let named = !doc.name.trim().is_empty();
    let name = if named {
        doc.name.trim().to_owned()
    } else {
        source_url
            .and_then(|u| u.rsplit('/').next())
            .unwrap_or("Stash Override")
            .to_owned()
    };
    let id = derive_plugin_id(&name, named, source_url, &sha256);

    Ok(PluginManifest {
        id,
        name,
        description: doc.desc.trim().to_owned(),
        author: None,
        homepage: None,
        icon: None,
        tag: None,
        format: PluginFormat::Stash,
        source_url: source_url.map(str::to_owned),
        sha256,
        raw_source: raw.to_owned(),
        arguments: Vec::new(),
        rules,
        hosts,
        rewrites,
        scripts,
        mitm_hostnames,
        warnings,
    })
}

fn parse_loon_argument_line(line: &str) -> Option<PluginArgumentSpec> {
    // Format: `key = select, "a", "b", tag = Title, desc = Description`
    // or `key = switch, true, false, tag = ...`
    // or `key = input, "default", tag = ...`
    let (lhs, rhs) = line.split_once('=')?;
    let name = lhs.trim().to_owned();
    if name.is_empty() {
        return None;
    }
    let parts = split_top_level_csv(rhs);
    if parts.is_empty() {
        return None;
    }
    let kind_token = parts[0].trim().to_ascii_lowercase();
    let kind = match kind_token.as_str() {
        "switch" | "bool" => PluginArgumentKind::Switch,
        "select" => PluginArgumentKind::Select,
        "number" | "int" => PluginArgumentKind::Number,
        _ => PluginArgumentKind::Input,
    };
    let mut options = Vec::new();
    let mut description = None;
    for part in parts.iter().skip(1) {
        let p = part.trim();
        if let Some((k, v)) = p.split_once('=') {
            let kl = k.trim().to_ascii_lowercase();
            if kl == "desc" || kl == "tag" {
                let val = unquote(v.trim());
                if description.is_none() || kl == "desc" {
                    description = Some(val);
                }
            }
        } else if !p.is_empty() {
            options.push(unquote(p));
        }
    }
    let default_value = options.first().cloned().unwrap_or_default();
    Some(PluginArgumentSpec {
        name,
        kind,
        default_value,
        options,
        description,
    })
}

fn parse_rule_line(line: &str) -> Option<PluginRuleEntry> {
    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
    if parts.len() < 3 {
        return None;
    }
    let kind = parts[0].to_ascii_uppercase();
    let value = parts[1].to_owned();
    let action = parts[2].to_owned();
    let no_resolve = parts
        .iter()
        .skip(3)
        .any(|p| p.eq_ignore_ascii_case("no-resolve"));
    if kind.is_empty() || value.is_empty() || action.is_empty() {
        return None;
    }
    Some(PluginRuleEntry {
        kind,
        value,
        action,
        no_resolve,
        raw_line: line.to_owned(),
    })
}

fn parse_rewrite_line(line: &str, source_line: usize) -> Option<PluginRewriteRule> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }
    let pattern = tokens[0].to_owned();
    // Loon `^url header https://new`: rewrite the request URL in place (no redirect).
    if tokens.len() >= 3 && tokens[1].eq_ignore_ascii_case("header") {
        return Some(PluginRewriteRule {
            pattern,
            action: RewriteAction::Redirect302 {
                target: tokens[2].to_owned(),
                in_place: true,
            },
            source_line,
        });
    }
    // Loon `^url header-del Cookie` has no value.
    if tokens.len() == 3
        && (tokens[1].eq_ignore_ascii_case("header-del")
            || tokens[1].eq_ignore_ascii_case("response-header-del"))
    {
        return parse_header_rewrite_line(line, source_line);
    }
    if tokens.len() >= 4
        && (tokens[1].eq_ignore_ascii_case("header-add")
            || tokens[1].eq_ignore_ascii_case("header-replace")
            || tokens[1].eq_ignore_ascii_case("header-del")
            || tokens[1].eq_ignore_ascii_case("response-header-add")
            || tokens[1].eq_ignore_ascii_case("response-header-replace")
            || tokens[1].eq_ignore_ascii_case("response-header-del"))
    {
        return parse_header_rewrite_line(line, source_line);
    }

    // `^url - reject-img`: `-` is an empty replacement, the action is the third token.
    let action_word = if tokens[1] == "-" && tokens.len() >= 3 {
        tokens[2].to_ascii_lowercase()
    } else {
        tokens[1].to_ascii_lowercase()
    };
    let action = match action_word.as_str() {
        "reject" | "-" => RewriteAction::Reject,
        "reject-200" => RewriteAction::Reject200,
        "reject-img" => RewriteAction::RejectImg,
        "reject-dict" => RewriteAction::RejectDict,
        "reject-array" => RewriteAction::RejectArray,
        "reject-tinygif" => RewriteAction::RejectTinyGif,
        "302" if tokens.len() >= 3 => RewriteAction::Redirect302 {
            target: tokens[2].to_owned(),
            in_place: false,
        },
        "307" if tokens.len() >= 3 => RewriteAction::Redirect307 {
            target: tokens[2].to_owned(),
        },
        _ => {
            // Surge style: `^https://a.com https://b.com 302` or `^https://a.com - reject`
            if tokens.len() >= 3 {
                match tokens[2].to_ascii_lowercase().as_str() {
                    "reject" => RewriteAction::Reject,
                    "reject-200" => RewriteAction::Reject200,
                    "reject-img" => RewriteAction::RejectImg,
                    "reject-dict" => RewriteAction::RejectDict,
                    "reject-array" => RewriteAction::RejectArray,
                    "reject-tinygif" => RewriteAction::RejectTinyGif,
                    "302" => RewriteAction::Redirect302 {
                        target: tokens[1].to_owned(),
                        in_place: false,
                    },
                    // Surge `^a b header`: the request goes to `b` without a redirect.
                    "header" => RewriteAction::Redirect302 {
                        target: tokens[1].to_owned(),
                        in_place: true,
                    },
                    "307" => RewriteAction::Redirect307 {
                        target: tokens[1].to_owned(),
                    },
                    _ => return None,
                }
            } else {
                return None;
            }
        }
    };

    Some(PluginRewriteRule {
        pattern,
        action,
        source_line,
    })
}

fn parse_header_rewrite_line(line: &str, source_line: usize) -> Option<PluginRewriteRule> {
    // Surge `[Header Rewrite]` format:
    // `http-request ^https://... header-add X-Foo bar`
    // `http-response ^https://... header-replace X-Foo old new`
    // or without phase prefix: `^https://... header-del User-Agent`
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 3 {
        return None;
    }
    let (is_response, offset) = if tokens[0].eq_ignore_ascii_case("http-response") {
        (true, 1)
    } else if tokens[0].eq_ignore_ascii_case("http-request") {
        (false, 1)
    } else {
        (false, 0)
    };
    if tokens.len() < offset + 3 {
        return None;
    }
    let pattern = tokens[offset].to_owned();
    let op = tokens[offset + 1].to_ascii_lowercase();
    let name = tokens[offset + 2].to_owned();

    let action = match (is_response, op.as_str()) {
        (false, "header-add") if tokens.len() >= offset + 4 => RewriteAction::HeaderAdd {
            name,
            value: tokens[offset + 3..].join(" "),
        },
        (true, "header-add") | (_, "response-header-add") if tokens.len() >= offset + 4 => {
            RewriteAction::ResponseHeaderAdd {
                name,
                value: tokens[offset + 3..].join(" "),
            }
        }
        (false, "header-del") => RewriteAction::HeaderDel { name },
        (true, "header-del") | (_, "response-header-del") => {
            RewriteAction::ResponseHeaderDel { name }
        }
        (false, "header-replace" | "header-replace-regex") if tokens.len() >= offset + 4 => {
            if tokens.len() >= offset + 5 {
                RewriteAction::HeaderReplace {
                    name,
                    pattern: tokens[offset + 3].to_owned(),
                    replacement: tokens[offset + 4..].join(" "),
                }
            } else {
                RewriteAction::HeaderReplace {
                    name,
                    pattern: "^[\\s\\S]*$".to_owned(),
                    replacement: tokens[offset + 3].to_owned(),
                }
            }
        }
        (true, "header-replace" | "header-replace-regex")
        | (_, "response-header-replace" | "response-header-replace-regex")
            if tokens.len() >= offset + 4 =>
        {
            if tokens.len() >= offset + 5 {
                RewriteAction::ResponseHeaderReplace {
                    name,
                    pattern: tokens[offset + 3].to_owned(),
                    replacement: tokens[offset + 4..].join(" "),
                }
            } else {
                RewriteAction::ResponseHeaderReplace {
                    name,
                    pattern: "^[\\s\\S]*$".to_owned(),
                    replacement: tokens[offset + 3].to_owned(),
                }
            }
        }
        _ => return None,
    };

    Some(PluginRewriteRule {
        pattern,
        action,
        source_line,
    })
}

fn parse_map_local_line(line: &str, source_line: usize) -> Option<PluginRewriteRule> {
    // Surge `[Map Local]`: `^https://api.example.com/ad data="{}" data-type=text header="Content-Type: application/json" status-code=200`
    let (pattern, rest) = line.split_once(char::is_whitespace)?;
    map_local_rule(pattern.trim(), rest, source_line)
}

/// Map Local / Loon `mock-response-body` options (`data=`, `data-type=`, `data-path=`,
/// `header=`, `status-code=`) after the URL pattern.
fn map_local_rule(pattern: &str, options: &str, source_line: usize) -> Option<PluginRewriteRule> {
    let mut data: Option<String> = None;
    let mut data_type = String::new();
    let mut data_path: Option<String> = None;
    let mut header_ct: Option<String> = None;
    let mut status: u16 = 200;
    for part in split_kv_whitespace(options.trim()) {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let val = unquote(v.trim());
        match k.trim().to_ascii_lowercase().as_str() {
            "data" => data = Some(val),
            "data-type" => data_type = val.to_ascii_lowercase(),
            "data-path" => data_path = Some(val),
            "status-code" | "status" => {
                if let Ok(code) = val.parse::<u16>() {
                    status = code;
                }
            }
            "header" => {
                header_ct = val.split('|').find_map(|h| {
                    h.split_once(':')
                        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("content-type"))
                        .map(|(_, ct)| ct.trim().to_owned())
                });
            }
            _ => {}
        }
    }
    let typed_ct = |fallback: &str| header_ct.clone().unwrap_or_else(|| fallback.to_owned());
    let is_url = |d: &str| d.starts_with("https://") || d.starts_with("http://");
    let (content_type, body, body_base64, body_url) = match data_type.as_str() {
        "tiny-gif" => (
            typed_ct("image/gif"),
            String::new(),
            Some(TINY_GIF_BASE64.to_owned()),
            None,
        ),
        "base64" => (
            typed_ct("application/octet-stream"),
            String::new(),
            data,
            None,
        ),
        "gif" | "png" | "jpg" | "jpeg" | "webp" => {
            let ty = if data_type == "jpg" {
                "jpeg"
            } else {
                data_type.as_str()
            };
            (typed_ct(&format!("image/{ty}")), String::new(), data, None)
        }
        _ => {
            let ct = match data_type.as_str() {
                "text" => "text/plain; charset=utf-8",
                "html" => "text/html; charset=utf-8",
                "css" => "text/css; charset=utf-8",
                "js" | "javascript" => "application/javascript; charset=utf-8",
                _ => "application/json; charset=utf-8",
            };
            let remote = data_path.or_else(|| {
                data.as_deref()
                    .filter(|d| data_type != "text" && is_url(d))
                    .map(str::to_owned)
            });
            match remote {
                Some(url) => (typed_ct(ct), String::new(), None, Some(url)),
                None => (typed_ct(ct), data.unwrap_or_default(), None, None),
            }
        }
    };
    if pattern.is_empty() {
        return None;
    }
    Some(PluginRewriteRule {
        pattern: pattern.to_owned(),
        action: RewriteAction::MapLocal {
            status,
            content_type,
            body,
            body_base64,
            body_url,
        },
        source_line,
    })
}

/// Loon `[Rewrite]` lines that expand to several entries or carry Map Local options:
/// `response-body-replace-regex re1 rep1 re2 rep2 …` and `mock-response-body data=… …`.
fn parse_loon_extended_rewrite(line: &str, source_line: usize) -> Option<Vec<PluginRewriteRule>> {
    let (pattern, rest) = line.split_once(char::is_whitespace)?;
    let rest = rest.trim_start();
    let (op, args) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    match op.to_ascii_lowercase().as_str() {
        "response-body-replace-regex" => body_replace_pairs(pattern, args, source_line),
        "mock-response-body" => map_local_rule(pattern, args, source_line).map(|r| vec![r]),
        _ => None,
    }
}

/// `re1 rep1 re2 rep2 …` → one body-replace entry per pair (quotes allowed).
fn body_replace_pairs(
    pattern: &str,
    pairs: &str,
    source_line: usize,
) -> Option<Vec<PluginRewriteRule>> {
    let tokens: Vec<String> = split_kv_whitespace(pairs.trim())
        .iter()
        .map(|t| unquote(t))
        .collect();
    if tokens.is_empty() || !tokens.len().is_multiple_of(2) {
        return None;
    }
    Some(
        tokens
            .chunks(2)
            .map(|pair| PluginRewriteRule {
                pattern: pattern.to_owned(),
                action: RewriteAction::ResponseBodyReplace {
                    pattern: pair[0].clone(),
                    replacement: pair[1].clone(),
                },
                source_line,
            })
            .collect(),
    )
}

fn parse_body_rewrite_line(line: &str, source_line: usize) -> Option<Vec<PluginRewriteRule>> {
    // Surge `[Body Rewrite]`: `http-response ^https://... re1 rep1 [re2 rep2 …]`.
    // `http-request` bodies and `http-response-jq` are not supported.
    let (head, rest) = line.split_once(char::is_whitespace)?;
    let (pattern, pairs) = if head.eq_ignore_ascii_case("http-response") {
        rest.trim_start().split_once(char::is_whitespace)?
    } else if head.len() >= 5 && head[..5].eq_ignore_ascii_case("http-") {
        return None;
    } else {
        (head, rest)
    };
    body_replace_pairs(pattern, pairs, source_line)
}

fn parse_script_line(line: &str, _format: PluginFormat) -> Option<PluginScriptSpec> {
    // Surge style: `my-script = type=http-response,pattern=^https://...,requires-body=1,script-path=https://...,argument=...`
    // Loon style: `http-response ^https://... script-path=https://..., requires-body=true, timeout=10, tag=MyScript`
    // Loon cron: `cron "0 8 * * *" script-path=https://..., tag=Daily`
    let lower = line.to_ascii_lowercase();
    if lower.starts_with("http-request ")
        || lower.starts_with("http-response ")
        || lower.starts_with("cron ")
        || lower.starts_with("network-changed ")
    {
        return parse_loon_script_line(line);
    }

    let (lhs, rhs) = line.split_once('=')?;
    let name = lhs.trim().to_owned();
    let mut kind = PluginScriptKind::HttpResponse;
    let mut pattern = None;
    let mut cron_expr = None;
    let mut script_url = None;
    let mut requires_body = false;
    let mut binary_body = false;
    let mut max_size = DEFAULT_SCRIPT_MAX_BYTES;
    let mut timeout_ms = DEFAULT_SCRIPT_TIMEOUT_MS;
    let mut argument = None;
    let mut enable = None;

    for part in split_top_level_csv(rhs) {
        if let Some((k, v)) = part.split_once('=') {
            let val = unquote(v.trim());
            match k.trim().to_ascii_lowercase().as_str() {
                "type" => {
                    kind = match val.to_ascii_lowercase().as_str() {
                        "http-request" => PluginScriptKind::HttpRequest,
                        "cron" => PluginScriptKind::Cron,
                        "event" | "network-changed" => PluginScriptKind::NetworkChanged,
                        _ => PluginScriptKind::HttpResponse,
                    };
                }
                "pattern" => pattern = Some(val),
                "cronexp" | "cron" => cron_expr = Some(val),
                "script-path" => script_url = Some(val),
                "requires-body" => requires_body = is_truthy(&val),
                "binary-body-mode" => binary_body = is_truthy(&val),
                "max-size" => {
                    if let Ok(n) = val.parse::<usize>()
                        && n > 0
                    {
                        max_size = n;
                    }
                }
                "timeout" => {
                    if let Ok(secs) = val.parse::<u64>() {
                        timeout_ms = secs.saturating_mul(1000).clamp(100, 30_000);
                    }
                }
                "argument" => argument = Some(val),
                "enable" => enable = Some(val),
                _ => {}
            }
        }
    }

    script_url.as_ref()?;
    Some(PluginScriptSpec {
        name,
        kind,
        pattern,
        cron_expr,
        script_url,
        inline_code: None,
        requires_body,
        binary_body,
        max_size,
        timeout_ms,
        argument,
        enable,
    })
}

fn parse_loon_script_line(line: &str) -> Option<PluginScriptSpec> {
    let (head, rest) = line.split_once(char::is_whitespace)?;
    let kind = match head.to_ascii_lowercase().as_str() {
        "http-request" => PluginScriptKind::HttpRequest,
        "http-response" => PluginScriptKind::HttpResponse,
        "cron" => PluginScriptKind::Cron,
        "network-changed" => PluginScriptKind::NetworkChanged,
        _ => return None,
    };
    let rest = rest.trim();
    let (pattern, cron_expr, kv_part) = if kind == PluginScriptKind::Cron {
        if let Some(after_quote) = rest.strip_prefix('"') {
            let (expr, rem) = after_quote.split_once('"')?;
            (None, Some(expr.to_owned()), rem.trim())
        } else {
            let (expr, rem) = rest.split_once("script-path=")?;
            (None, Some(expr.trim().to_owned()), rem)
        }
    } else if kind == PluginScriptKind::NetworkChanged {
        (None, None, rest)
    } else {
        let (pat, rem) = rest.split_once(char::is_whitespace)?;
        (Some(pat.trim().to_owned()), None, rem.trim())
    };

    let kv_normalized = if kv_part.starts_with("http://") || kv_part.starts_with("https://") {
        format!("script-path={kv_part}")
    } else {
        kv_part.to_owned()
    };

    let mut name = String::new();
    let mut script_url = None;
    let mut requires_body = false;
    let mut binary_body = false;
    let mut max_size = DEFAULT_SCRIPT_MAX_BYTES;
    let mut timeout_ms = DEFAULT_SCRIPT_TIMEOUT_MS;
    let mut argument = None;
    let mut enable = None;

    for part in split_top_level_csv(&kv_normalized) {
        if let Some((k, v)) = part.split_once('=') {
            let val = unquote(v.trim());
            match k.trim().to_ascii_lowercase().as_str() {
                "script-path" => script_url = Some(val),
                "tag" | "name" => name = val,
                "requires-body" => requires_body = is_truthy(&val),
                "binary-body-mode" => binary_body = is_truthy(&val),
                "max-size" => {
                    if let Ok(n) = val.parse::<usize>()
                        && n > 0
                    {
                        max_size = n;
                    }
                }
                "timeout" => {
                    if let Ok(secs) = val.parse::<u64>() {
                        timeout_ms = secs.saturating_mul(1000).clamp(100, 30_000);
                    }
                }
                "argument" => argument = Some(val),
                "enable" => enable = Some(val),
                _ => {}
            }
        }
    }

    let url = script_url?;
    if name.is_empty() {
        url.rsplit('/')
            .next()
            .unwrap_or("script")
            .split(['?', '#'])
            .next()
            .unwrap_or("script")
            .clone_into(&mut name);
    }
    Some(PluginScriptSpec {
        name,
        kind,
        pattern,
        cron_expr,
        script_url: Some(url),
        inline_code: None,
        requires_body,
        binary_body,
        max_size,
        timeout_ms,
        argument,
        enable,
    })
}

fn parse_qx_script_line(line: &str, source_line: usize) -> Option<PluginScriptSpec> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 4 || !tokens[1].eq_ignore_ascii_case("url") {
        return None;
    }
    let pattern = tokens[0].to_owned();
    let directive = tokens[2].to_ascii_lowercase();
    let (kind, requires_body) = match directive.as_str() {
        // `*-echo-response`: the script answers the request itself (QX `$done({ response })`).
        "script-request-header" | "script-echo-response" => (PluginScriptKind::HttpRequest, false),
        "script-request-body" | "script-analyze-echo-response" => {
            (PluginScriptKind::HttpRequest, true)
        }
        "script-response-header" => (PluginScriptKind::HttpResponse, false),
        "script-response-body" => (PluginScriptKind::HttpResponse, true),
        _ => return None,
    };
    let script_url = tokens[3].to_owned();
    let name = script_url
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .map_or_else(|| format!("qx-script-{source_line}"), str::to_owned);
    Some(PluginScriptSpec {
        name,
        kind,
        pattern: Some(pattern),
        cron_expr: None,
        script_url: Some(script_url),
        inline_code: None,
        requires_body,
        binary_body: false,
        max_size: DEFAULT_SCRIPT_MAX_BYTES,
        timeout_ms: DEFAULT_SCRIPT_TIMEOUT_MS,
        argument: None,
        enable: None,
    })
}

fn parse_qx_rewrite_line(line: &str, source_line: usize) -> Option<PluginRewriteRule> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 3 || !tokens[1].eq_ignore_ascii_case("url") {
        return None;
    }
    let pattern = tokens[0].to_owned();
    let directive = tokens[2].to_ascii_lowercase();
    let action = match directive.as_str() {
        "reject" => RewriteAction::Reject,
        "reject-200" => RewriteAction::Reject200,
        "reject-img" | "reject-tinygif" => RewriteAction::RejectImg,
        "reject-dict" => RewriteAction::RejectDict,
        "reject-array" => RewriteAction::RejectArray,
        "302" if tokens.len() >= 4 => RewriteAction::Redirect302 {
            target: tokens[3].to_owned(),
            in_place: false,
        },
        "307" if tokens.len() >= 4 => RewriteAction::Redirect307 {
            target: tokens[3].to_owned(),
        },
        "request-header" if tokens.len() >= 5 => {
            let rep_start = if tokens
                .get(4)
                .is_some_and(|t| t.eq_ignore_ascii_case("request-header"))
            {
                5
            } else {
                4
            };
            if tokens.len() <= rep_start {
                return None;
            }
            RewriteAction::HeaderReplace {
                name: "*".to_owned(),
                pattern: tokens[3].to_owned(),
                replacement: tokens[rep_start..].join(" "),
            }
        }
        "response-header" if tokens.len() >= 5 => {
            let rep_start = if tokens
                .get(4)
                .is_some_and(|t| t.eq_ignore_ascii_case("response-header"))
            {
                5
            } else {
                4
            };
            if tokens.len() <= rep_start {
                return None;
            }
            RewriteAction::ResponseHeaderReplace {
                name: "*".to_owned(),
                pattern: tokens[3].to_owned(),
                replacement: tokens[rep_start..].join(" "),
            }
        }
        "response-body" if tokens.len() >= 5 => {
            let rep_start = if tokens
                .get(4)
                .is_some_and(|t| t.eq_ignore_ascii_case("response-body"))
            {
                5
            } else {
                4
            };
            if tokens.len() <= rep_start {
                return None;
            }
            RewriteAction::ResponseBodyReplace {
                pattern: tokens[3].to_owned(),
                replacement: tokens[rep_start..].join(" "),
            }
        }
        _ => return None,
    };
    Some(PluginRewriteRule {
        pattern,
        action,
        source_line,
    })
}

fn parse_mitm_hostname_list(raw: &str, out: &mut Vec<MitmHostEntry>) {
    let cleaned = raw
        .replace("%APPEND%", "")
        .replace("%INSERT%", "")
        .replace("%append%", "")
        .replace("%insert%", "");
    for item in cleaned.split([',', ' ', '\t']) {
        let token = item.trim().trim_matches('"').trim_matches('\'');
        if token.is_empty() {
            continue;
        }
        let (excluded, pat) = if let Some(stripped) = token.strip_prefix('-') {
            (true, stripped.trim())
        } else {
            (false, token)
        };
        let pat = strip_mitm_port(pat);
        if !pat.is_empty() {
            let entry = MitmHostEntry {
                pattern: pat.to_ascii_lowercase(),
                excluded,
            };
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
    }
}

/// `host:port` / `[v6]:port` → host. Lave decides MITM by host name; the port is dropped.
fn strip_mitm_port(entry: &str) -> &str {
    if let Some(rest) = entry.strip_prefix('[') {
        return rest.split_once(']').map_or(entry, |(host, _)| host);
    }
    match entry.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && port.chars().all(|c| c.is_ascii_digit()) => {
            host
        }
        _ => entry,
    }
}

/// Single-pass argument expansion (`{{{k}}}` and `{k}`): values inserted for one key are
/// never re-scanned as placeholders for another key.
fn expand_args(input: &str, args: &BTreeMap<String, String>) -> String {
    if !input.contains('{') {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if input[i..].starts_with("{{{")
            && let Some(end_rel) = input[i + 3..].find("}}}")
        {
            let key = &input[i + 3..i + 3 + end_rel];
            if let Some(val) = args.get(key) {
                out.push_str(val);
            }
            // Unset Surge `{{{name}}}` expands to empty.
            i += 3 + end_rel + 3;
            continue;
        }
        if bytes[i] == b'{'
            && let Some(end_rel) = input[i + 1..].find('}')
        {
            let key = &input[i + 1..i + 1 + end_rel];
            if let Some(val) = args.get(key) {
                out.push_str(val);
                i += 1 + end_rel + 1;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('{');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn expand_rewrite_action(action: &RewriteAction, args: &BTreeMap<String, String>) -> RewriteAction {
    match action {
        RewriteAction::Redirect302 { target, in_place } => RewriteAction::Redirect302 {
            target: expand_args(target, args),
            in_place: *in_place,
        },
        RewriteAction::Redirect307 { target } => RewriteAction::Redirect307 {
            target: expand_args(target, args),
        },
        RewriteAction::HeaderAdd { name, value } => RewriteAction::HeaderAdd {
            name: expand_args(name, args),
            value: expand_args(value, args),
        },
        RewriteAction::HeaderReplace {
            name,
            pattern,
            replacement,
        } => RewriteAction::HeaderReplace {
            name: expand_args(name, args),
            pattern: expand_args(pattern, args),
            replacement: expand_args(replacement, args),
        },
        RewriteAction::HeaderDel { name } => RewriteAction::HeaderDel {
            name: expand_args(name, args),
        },
        RewriteAction::ResponseHeaderAdd { name, value } => RewriteAction::ResponseHeaderAdd {
            name: expand_args(name, args),
            value: expand_args(value, args),
        },
        RewriteAction::ResponseHeaderReplace {
            name,
            pattern,
            replacement,
        } => RewriteAction::ResponseHeaderReplace {
            name: expand_args(name, args),
            pattern: expand_args(pattern, args),
            replacement: expand_args(replacement, args),
        },
        RewriteAction::ResponseHeaderDel { name } => RewriteAction::ResponseHeaderDel {
            name: expand_args(name, args),
        },
        RewriteAction::MapLocal {
            status,
            content_type,
            body,
            body_base64,
            body_url,
        } => RewriteAction::MapLocal {
            status: *status,
            content_type: expand_args(content_type, args),
            body: expand_args(body, args),
            body_base64: body_base64.clone(),
            body_url: body_url.as_deref().map(|u| expand_args(u, args)),
        },
        RewriteAction::ResponseBodyReplace {
            pattern,
            replacement,
        } => RewriteAction::ResponseBodyReplace {
            pattern: expand_args(pattern, args),
            replacement: expand_args(replacement, args),
        },
        other => other.clone(),
    }
}

fn encode_default_argument_string(args: &BTreeMap<String, String>) -> String {
    if args.is_empty() {
        return String::new();
    }
    args.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn compile_safe_regex(pattern: &str) -> Result<Regex, regex::Error> {
    let build = |p: &str| {
        RegexBuilder::new(p)
            .size_limit(MAX_REGEX_SIZE_BYTES)
            .dfa_size_limit(MAX_REGEX_SIZE_BYTES)
            .build()
    };
    match build(pattern) {
        // Unicode classes (`\w{10}`) blow the size cap; URLs are ASCII, so retry with ASCII
        // classes. (A blanket `(?-u)` would also make `.` match bytes, which `Regex` refuses.)
        Err(err @ regex::Error::CompiledTooBig(_)) => build(&ascii_perl_classes(pattern))
            .or_else(|_| build(&format!("(?-u){pattern}")))
            .map_err(|_| err),
        other => other,
    }
}

/// `\d \w \s` (and negations) → their ASCII POSIX forms, inside and outside `[...]`.
fn ascii_perl_classes(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut depth = 0usize;
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let Some(next) = chars.next() else {
                    out.push(c);
                    break;
                };
                let posix = match next {
                    'd' => Some("[:digit:]"),
                    'D' => Some("[:^digit:]"),
                    'w' => Some("[:word:]"),
                    'W' => Some("[:^word:]"),
                    's' => Some("[:space:]"),
                    'S' => Some("[:^space:]"),
                    _ => None,
                };
                match posix {
                    Some(class) if depth > 0 => out.push_str(class),
                    Some(class) => {
                        out.push('[');
                        out.push_str(class);
                        out.push(']');
                    }
                    None => {
                        out.push(c);
                        out.push(next);
                    }
                }
            }
            '[' => {
                depth += 1;
                out.push(c);
                // A `]` (after an optional `^`) right after `[` is a literal.
                if chars.peek() == Some(&'^') {
                    out.push('^');
                    chars.next();
                }
                if chars.peek() == Some(&']') {
                    out.push(']');
                    chars.next();
                }
            }
            ']' if depth > 0 => {
                depth -= 1;
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Plain-language reason for a rejected plugin regex.
fn regex_error_note(err: &regex::Error) -> String {
    let text = err.to_string();
    if text.contains("look-around") || text.contains("backreferences") {
        "uses look-ahead/look-behind or a backreference, which Lave's regex engine does not \
         support; entry skipped"
            .to_owned()
    } else if matches!(err, regex::Error::CompiledTooBig(_)) {
        "pattern is too large to compile safely; entry skipped".to_owned()
    } else {
        text
    }
}

/// `$1` → `${1}` so a following letter or `_` (`$1_x`) is not read as part of a group name.
#[must_use]
pub fn brace_numeric_groups(template: &str) -> String {
    let mut out = String::with_capacity(template.len() + 4);
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' {
            if chars.peek() == Some(&'$') {
                out.push_str("$$");
                chars.next();
                continue;
            }
            if chars.peek().is_some_and(char::is_ascii_digit) {
                out.push_str("${");
                while let Some(d) = chars.peek().copied().filter(char::is_ascii_digit) {
                    out.push(d);
                    chars.next();
                }
                out.push('}');
                continue;
            }
        }
        out.push(c);
    }
    out
}

/// Drops a rule's `enable=` option; `None` when it turns the rule off.
fn strip_enable_option(raw: &str) -> Option<String> {
    if !raw.to_ascii_lowercase().contains("enable=") {
        return Some(raw.to_owned());
    }
    let mut kept = Vec::new();
    for part in raw.split(',') {
        if let Some((k, v)) = part.split_once('=')
            && k.trim().eq_ignore_ascii_case("enable")
        {
            if is_falsy(&unquote(v.trim())) {
                return None;
            }
            continue;
        }
        kept.push(part);
    }
    Some(kept.join(","))
}

fn is_falsy(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "false" | "0" | "no" | "off" | "disable" | "disabled"
    )
}

/// Wildcard hostname matcher supporting `*` (single/multi-segment) and `*.example.com`.
/// Zero-allocation fast path for already-lowercase inputs.
#[must_use]
pub fn host_wildcard_matches(pattern: &str, host: &str) -> bool {
    let pat_raw = pattern.trim().trim_end_matches('.');
    let h_raw = host.trim().trim_end_matches('.');
    let pat: std::borrow::Cow<'_, str> = if pat_raw.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(pat_raw.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(pat_raw)
    };
    let h: std::borrow::Cow<'_, str> = if h_raw.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(h_raw.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(h_raw)
    };
    if pat == "*" || pat == h {
        return true;
    }
    // `*.example.com` covers subdomains only, as in Surge / Loon / QX.
    if let Some(suffix) = pat.strip_prefix("*.")
        && !suffix.contains(['*', '?'])
    {
        return h.len() > suffix.len()
            && h.ends_with(suffix)
            && h.as_bytes()[h.len() - suffix.len() - 1] == b'.';
    }
    if !pat.contains(['*', '?']) {
        return false;
    }
    wildcard_glob_match(pat.as_bytes(), h.as_bytes())
}

fn wildcard_glob_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while t < text.len() {
        if p < pat.len() && (pat[p] == b'?' || pat[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pat.len() && pat[p] == b'*' {
            star_p = Some(p);
            star_t = t;
            p += 1;
        } else if let Some(sp) = star_p {
            p = sp + 1;
            star_t += 1;
            t = star_t;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}

fn split_top_level_csv(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut in_quotes = false;
    let mut quote_char = '"';
    let mut escaped = false;
    for ch in input.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if in_quotes {
            if ch == quote_char {
                in_quotes = false;
            }
            cur.push(ch);
        } else if ch == '"' || ch == '\'' {
            in_quotes = true;
            quote_char = ch;
            cur.push(ch);
        } else if ch == ',' && depth == 0 {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_owned());
            }
            cur.clear();
        } else {
            // Commas inside `{1,2}` quantifiers and `[a,b]` lists belong to the value.
            match ch {
                '{' | '[' => depth += 1,
                '}' | ']' => depth = depth.saturating_sub(1),
                _ => {}
            }
            cur.push(ch);
        }
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_owned());
    }
    out
}

fn split_kv_whitespace(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut quote_char = '"';
    for ch in input.chars() {
        if in_quotes {
            if ch == quote_char {
                in_quotes = false;
            }
            cur.push(ch);
        } else if ch == '"' || ch == '\'' {
            in_quotes = true;
            quote_char = ch;
            cur.push(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn unquote(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return trimmed[1..trimmed.len() - 1].to_owned();
    }
    trimmed.to_owned()
}

fn is_truthy(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn infer_arg_kind(val: &str, options: &[String]) -> PluginArgumentKind {
    if !options.is_empty() {
        return PluginArgumentKind::Select;
    }
    let lower = val.to_ascii_lowercase();
    if lower == "true" || lower == "false" {
        return PluginArgumentKind::Switch;
    }
    if !val.is_empty() && val.chars().all(|c| c.is_ascii_digit()) {
        return PluginArgumentKind::Number;
    }
    PluginArgumentKind::Input
}

/// Stable plugin id: `<ascii-slug>-<8 hex>`, the same across re-imports of the same plugin.
///
/// The hash covers what identifies the plugin, never its content (which changes on update):
/// the source URL (plus the name when the name has no ASCII to slug, e.g. all-Chinese names),
/// else the plugin's own name. Only a plugin with neither a URL nor a name falls back to its
/// content, so two different unnamed snippets never share an id.
fn derive_plugin_id(name: &str, named: bool, source_url: Option<&str>, sha256: &str) -> String {
    let slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let url = source_url.map(str::trim).filter(|u| !u.is_empty());
    let basis = match url {
        // Unchanged from earlier releases so installed plugins keep their ids.
        Some(u) if !slug.is_empty() => u.to_owned(),
        Some(u) => format!("{name}\n{u}"),
        None if named => name.to_owned(),
        None => format!("content:{sha256}"),
    };
    let short_hash = &sha256_hex(basis.as_bytes())[..8];
    let prefix = if slug.is_empty() { "plugin" } else { &slug };
    format!("{prefix}-{short_hash}")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_LOON_PLUGIN: &str = r#"
#!name = AdClean Pro
#!desc = Removes splash ads and rewrites mobile headers
#!author = LaveLabs
#!homepage = https://example.com/adclean
#!tag = AdBlock

[Argument]
block_splash = switch, true, false, desc = Block startup splash ads
region = select, "US", "JP", tag = Region

[Rule]
DOMAIN-SUFFIX, ads.example.com, REJECT
IP-CIDR, 203.0.113.0/24, DIRECT, no-resolve

[Host]
api.local.test = 192.168.1.50

[Rewrite]
^https://api\.example\.com/v1/splash reject-dict
^https://old\.example\.com/(.*) 302 https://new.example.com/$1

[Script]
http-response ^https://api\.example\.com/v1/feed script-path=https://scripts.example.com/feed.js, requires-body=true, timeout=5, tag=FeedCleaner, argument=region={region}

[MitM]
hostname = %APPEND% api.example.com, *.ads.example.com, -safe.ads.example.com
"#;

    const SAMPLE_SURGE_MODULE: &str = r#"
#!name=Surge Demo Module
#!desc=Header rewrite and map local
#!arguments=token:abc123
#!arguments-desc=token:Auth header value

[URL Rewrite]
^https://track\.example\.com/pixel - reject-img

[Header Rewrite]
http-request ^https://api\.example\.com/ header-add X-Lave-Token {{{token}}}

[Map Local]
^https://api\.example\.com/mock data="{\"ok\":true}" status-code=200 header="Content-Type: application/json"

[Script]
RespHook = type=http-response,pattern=^https://api\.example\.com/user,requires-body=1,script-path=https://scripts.example.com/user.js,argument=t={{{token}}}

[MITM]
hostname = %APPEND% api.example.com, track.example.com
"#;

    const SAMPLE_STASH_OVERRIDE: &str = r#"
name: Stash Clean
desc: YAML override test
rules:
  - DOMAIN,ad.stash.test,REJECT
hosts:
  stash.local: 10.0.0.2
http:
  mitm:
    - "*.stash.test"
  rewrite:
    - "^https://ad\\.stash\\.test/banner reject-200"
  script:
    - match: "^https://api\\.stash\\.test/v2"
      name: stash_cleaner
      type: response
      require-body: true
script-providers:
  stash_cleaner:
    url: https://scripts.example.com/stash.js
"#;

    const SAMPLE_QX_MODULE: &str = r"
#!name = QX Demo
[filter_local]
HOST-SUFFIX, qx-ads.test, REJECT

[rewrite_local]
^https://qx\.test/ad url reject-dict
^https://qx\.test/v1/info url script-response-body https://scripts.example.com/qx.js

[mitm]
hostname = qx.test, *.qx-ads.test
";

    #[test]
    fn parses_loon_surge_stash_and_qx_plugins_cleanly() {
        let loon = parse_plugin(
            SAMPLE_LOON_PLUGIN,
            Some("https://example.com/ad.plugin"),
            None,
        )
        .expect("parse loon");
        assert_eq!(loon.format, PluginFormat::Loon);
        assert_eq!(loon.name, "AdClean Pro");
        assert_eq!(loon.arguments.len(), 2);
        assert_eq!(loon.rules.len(), 2);
        assert_eq!(loon.hosts.len(), 1);
        assert_eq!(loon.rewrites.len(), 2);
        assert_eq!(loon.scripts.len(), 1);
        assert_eq!(loon.mitm_hostnames.len(), 3);

        let surge = parse_plugin(
            SAMPLE_SURGE_MODULE,
            Some("https://example.com/m.sgmodule"),
            None,
        )
        .expect("parse surge");
        assert_eq!(surge.format, PluginFormat::Surge);
        assert_eq!(surge.arguments.len(), 1);
        assert_eq!(surge.rewrites.len(), 3);
        assert_eq!(surge.scripts.len(), 1);

        let stash = parse_plugin(
            SAMPLE_STASH_OVERRIDE,
            Some("https://example.com/s.stoverride"),
            None,
        )
        .expect("parse stash");
        assert_eq!(stash.format, PluginFormat::Stash);
        assert_eq!(stash.rules.len(), 1);
        assert_eq!(stash.hosts.len(), 1);
        assert_eq!(stash.rewrites.len(), 1);
        assert_eq!(
            stash.scripts[0].script_url.as_deref(),
            Some("https://scripts.example.com/stash.js")
        );

        let qx = parse_plugin(SAMPLE_QX_MODULE, None, None).expect("parse qx");
        assert_eq!(qx.format, PluginFormat::QuantumultX);
        assert_eq!(qx.rules.len(), 1);
        assert_eq!(qx.rewrites.len(), 1);
        assert_eq!(qx.scripts.len(), 1);
        assert!(qx.scripts[0].requires_body);
    }

    #[test]
    fn compiles_arguments_mitm_exclusions_rewrites_and_anti_double_mitm() {
        let loon = parse_plugin(SAMPLE_LOON_PLUGIN, None, None).unwrap();
        let surge = parse_plugin(SAMPLE_SURGE_MODULE, None, None).unwrap();

        let mut p1 = InstalledPlugin::new(loon, 100);
        p1.user_args.insert("region".to_owned(), "JP".to_owned());
        let mut p2 = InstalledPlugin::new(surge, 200);
        p2.placement = PluginPlacement::Both;
        p2.user_args
            .insert("token".to_owned(), "secret999".to_owned());

        // On OpenWrt router: both Auto (p1) and Both (p2) execute full MITM + scripts.
        let router_set = compile_plugin_set(&[p1.clone(), p2.clone()], DeviceRole::OpenWrt, false);
        assert!(router_set.should_mitm("api.example.com"));
        assert!(router_set.should_mitm("sub.ads.example.com"));
        assert!(!router_set.should_mitm("safe.ads.example.com"));

        let rws = router_set.match_request_rewrites("https://old.example.com/a/b");
        assert_eq!(rws.len(), 1);
        assert_eq!(
            rws[0].expanded_target.as_deref(),
            Some("https://new.example.com/a/b")
        );

        let hdr_rws = router_set.match_request_rewrites("https://api.example.com/v1/test");
        assert!(hdr_rws.iter().any(|r| matches!(
            &r.action,
            RewriteAction::HeaderAdd { name, value } if name == "X-Lave-Token" && value == "secret999"
        )));

        let scripts = router_set.match_response_scripts("https://api.example.com/v1/feed");
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0].argument, "region=JP");

        let wrl = router_set.render_wrl_overlay();
        assert!(
            wrl.contains("rule suffix(ads.example.com) -> reject"),
            "{wrl}"
        );
        assert!(
            wrl.contains("rule ip(203.0.113.0/24) -> direct @no-resolve"),
            "{wrl}"
        );
        WrlEngine::compile(&format!("version 1\n{wrl}")).expect("plugin overlay must compile");

        // On iOS behind synced OpenWrt router: Auto plugin (p1) defers HTTP/MITM to router,
        // while explicit Both plugin (p2) still executes on iOS.
        let ios_behind_router =
            compile_plugin_set(&[p1.clone(), p2.clone()], DeviceRole::Ios, true);
        assert_eq!(
            ios_behind_router.skipped_double_mitm_ids,
            vec![p1.manifest.id.clone()]
        );
        assert!(!ios_behind_router.should_mitm("sub.ads.example.com"));
        assert!(ios_behind_router.should_mitm("track.example.com"));
        // Rules from p1 still remain active on iOS!
        assert_eq!(ios_behind_router.rules.len(), 2);
    }

    #[test]
    fn sync_bundle_merge_preserves_latest_state_and_script_cache() {
        let m1 = parse_plugin(SAMPLE_LOON_PLUGIN, Some("https://a.test/1.plugin"), None).unwrap();
        let m2 =
            parse_plugin(SAMPLE_SURGE_MODULE, Some("https://a.test/2.sgmodule"), None).unwrap();

        let mut local_p1 = InstalledPlugin::new(m1.clone(), 1000);
        local_p1.script_cache.insert(
            "https://scripts.example.com/feed.js".to_owned(),
            "$done({});".to_owned(),
        );
        let mut local = PluginSyncBundle {
            schema_version: PLUGIN_SYNC_SCHEMA_VERSION,
            revision: 1,
            updated_at_ms: 1000,
            origin_device: "OpenWrt".to_owned(),
            mitm_enabled: true,
            mitm_ca_sha256: Some("ca11".to_owned()),
            plugins: vec![local_p1],
            deleted_ids: BTreeMap::new(),
            bundle_sha256: String::new(),
        };
        local.seal();

        let mut remote_p1 = InstalledPlugin::new(m1, 2000);
        remote_p1.enabled = false;
        let remote_p2 = InstalledPlugin::new(m2, 2000);
        let mut remote = PluginSyncBundle {
            schema_version: PLUGIN_SYNC_SCHEMA_VERSION,
            revision: 2,
            updated_at_ms: 2000,
            origin_device: "iPhone".to_owned(),
            mitm_enabled: true,
            mitm_ca_sha256: Some("ca11".to_owned()),
            plugins: vec![remote_p1, remote_p2],
            deleted_ids: BTreeMap::new(),
            bundle_sha256: String::new(),
        };
        remote.seal();

        let (merged, diff) =
            merge_sync_bundles(&local, &remote, PluginSyncStrategy::MergeLatest, 3000).unwrap();
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.updated.len(), 1);
        assert_eq!(merged.plugins.len(), 2);
        // Script cache from local survives remote update when remote didn't carry it.
        let p1_after = merged
            .plugins
            .iter()
            .find(|p| p.manifest.name == "AdClean Pro")
            .unwrap();
        assert!(!p1_after.enabled);
        assert!(
            p1_after
                .script_cache
                .contains_key("https://scripts.example.com/feed.js")
        );
        assert!(merged.validate().is_ok());
    }

    fn installed_from(src: &str, url: &str) -> InstalledPlugin {
        InstalledPlugin::new(parse_plugin(src, Some(url), None).expect("parse"), 1)
    }

    #[test]
    fn rule_overlay_compiles_and_keeps_one_module_per_plugin() {
        let a = installed_from(
            "#!name=Rules A\n[Rule]\nDOMAIN-SUFFIX,ads.a.test,REJECT\nIP-CIDR,198.51.100.0/24,REJECT-NO-DROP,no-resolve\nDEST-PORT,4480,REJECT-DROP\nAND,((PROTOCOL,UDP),(DOMAIN-SUFFIX,video.a.test)),REJECT\nURL-REGEX,^https?://a\\.test/ad,REJECT\nFINAL,DIRECT\n",
            "https://p.test/a.plugin",
        );
        let b = installed_from(
            "#!name=Rules B\n[Rule]\nDOMAIN,api.b.test,🚀 节点选择\nDOMAIN-KEYWORD,trackb,PROXY\n",
            "https://p.test/b.sgmodule",
        );
        let set = compile_plugin_set(&[a.clone(), b.clone()], DeviceRole::OpenWrt, false);
        let overlay = set.render_wrl_overlay();
        assert!(
            overlay.contains(&format!("# module: plugin:{}", a.manifest.id)),
            "{overlay}"
        );
        assert!(
            overlay.contains(&format!("# module: plugin:{}", b.manifest.id)),
            "{overlay}"
        );
        // no-resolve survives, REJECT-NO-DROP is a plain reject, REJECT-DROP drops.
        assert!(
            overlay.contains("rule ip(198.51.100.0/24) -> reject @no-resolve"),
            "{overlay}"
        );
        assert!(
            overlay.contains("rule port(4480) -> reject(drop)"),
            "{overlay}"
        );
        assert!(overlay.contains("udp"), "AND rule converted: {overlay}");
        assert!(
            overlay.contains("-> \"🚀 节点选择\""),
            "quoted group: {overlay}"
        );
        // A plugin never owns the default route.
        assert!(!overlay.contains("rule default"), "{overlay}");

        let full = format!("version 1\nrule domain(user.test) -> direct\n\n{overlay}");
        WrlEngine::compile(&full).expect("user rules + plugin overlay compile");
        let modules = WrlEngine::compile_modules(&full);
        assert_eq!(modules.len(), 2);
        assert!(modules.iter().all(|m| m.engine.is_ok()));

        let ma = &set.rule_modules[0];
        assert_eq!(ma.skipped.get("URL-REGEX"), Some(&1));
        assert_eq!(ma.converted, 4);
        let final_only = convert_plugin_rules("f", "F", &["MATCH,DIRECT,extra".to_owned()]);
        assert_eq!(final_only.skipped.get("MATCH"), Some(&1));
        assert_eq!(final_only.wrl, "");
        assert!(
            set.compile_warnings
                .iter()
                .any(|w| w.contains("URL-REGEX x1")),
            "{:?}",
            set.compile_warnings
        );
    }

    #[test]
    fn rule_overlay_drops_only_the_broken_line() {
        let module = convert_plugin_rules(
            "p",
            "P",
            &[
                "DOMAIN,ok.test,REJECT".to_owned(),
                "IP-CIDR,not-an-ip,REJECT".to_owned(),
            ],
        );
        assert_eq!(module.converted, 1, "{module:?}");
        assert!(module.wrl.contains("domain(ok.test)"));
        assert!(module.skipped_count() >= 1);
        WrlEngine::compile(&format!("version 1\n{}", module.wrl)).expect("compiles");
    }

    #[test]
    fn rule_overlay_expands_plugin_arguments() {
        let mut p = installed_from(
            "#!name=Args\n#!arguments=policy:DIRECT\n[Rule]\nDOMAIN,arg.test,{{{policy}}}\n",
            "https://p.test/args.sgmodule",
        );
        p.user_args.insert("policy".to_owned(), "REJECT".to_owned());
        let set = compile_plugin_set(&[p], DeviceRole::Ios, false);
        assert!(
            set.render_wrl_overlay()
                .contains("rule domain(arg.test) -> reject")
        );
    }

    fn has_warning(m: &PluginManifest, needle: &str) -> bool {
        m.warnings.iter().any(|w| w.contains(needle))
    }

    #[test]
    fn every_dropped_ini_line_is_reported() {
        let src = "#!name = Drops\n\
            [General]\n\
            skip-proxy = 192.168.0.0/16\n\
            bypass-tun = 10.0.0.0/8\n\
            [Rule]\n\
            DOMAIN-SUFFIX,ok.example,REJECT\n\
            USER-AGENT,Foo*,REJECT\n\
            FINAL,DIRECT\n\
            [Map Local]\n\
            nopattern\n\
            [MITM]\n\
            hostname = %APPEND% a.example\n\
            h2 = true\n\
            [Panel]\n\
            p = title=x\n";
        let m = parse_plugin(src, None, Some(PluginFormat::Surge)).expect("parse");
        assert_eq!(m.rules.len(), 2, "{:?}", m.rules);
        assert!(
            has_warning(&m, "[general] 段暂不支持，已忽略 2 行"),
            "{:?}",
            m.warnings
        );
        assert!(has_warning(&m, "[panel] 段暂不支持"), "{:?}", m.warnings);
        assert!(has_warning(&m, "FINAL 由主配置决定"), "{:?}", m.warnings);
        assert!(has_warning(&m, "USER-AGENT×1"), "{:?}", m.warnings);
        assert!(
            has_warning(&m, "unrecognized map local"),
            "{:?}",
            m.warnings
        );
        assert!(has_warning(&m, "MITM 选项 'h2'"), "{:?}", m.warnings);
    }

    #[test]
    fn refuses_a_plugin_with_nothing_usable() {
        let err = parse_plugin(
            "#!name = Only General\n[General]\nskip-proxy = 1.1.1.1\n",
            None,
            Some(PluginFormat::Surge),
        )
        .expect_err("nothing to import");
        let text = err.to_string();
        assert!(matches!(err, PluginError::NoUsableEntries(_)), "{text}");
        assert!(text.contains("[general]"), "{text}");
    }

    #[test]
    fn detects_section_less_qx_snippets_and_their_rules() {
        let src = "hostname = api.example.com, -skip.example.com\n\
            ^https?://api\\.example\\.com/ad url reject-200\n\
            ^https?://api\\.example\\.com/feed url script-analyze-echo-response https://scripts.example/echo.js\n\
            host-suffix, tracker.example, reject\n";
        assert_eq!(detect_plugin_format(src, None), PluginFormat::QuantumultX);
        let m = parse_plugin(src, None, None).expect("parse");
        assert_eq!(m.format, PluginFormat::QuantumultX);
        assert_eq!(m.rewrites.len(), 1);
        assert_eq!(m.scripts.len(), 1);
        assert_eq!(m.scripts[0].kind, PluginScriptKind::HttpRequest);
        assert!(m.scripts[0].requires_body);
        assert_eq!(m.rules.len(), 1);
        assert_eq!(m.mitm_hostnames.len(), 2);
        assert!(m.warnings.is_empty(), "{:?}", m.warnings);
        let module = convert_plugin_rules(
            "qx",
            "QX",
            &m.rules
                .iter()
                .map(|r| r.raw_line.clone())
                .collect::<Vec<_>>(),
        );
        assert!(
            module.wrl.contains("suffix(tracker.example) -> reject"),
            "{}",
            module.wrl
        );
        // Surge keeps `hostname` inside [MITM]: still Surge/Loon, not QX.
        assert_ne!(
            detect_plugin_format(
                "[MITM]\nhostname = a.example\n[Rule]\nDOMAIN,a.example,REJECT\n",
                None
            ),
            PluginFormat::QuantumultX
        );
    }

    #[test]
    fn stash_url_and_header_rewrites_binary_mode_and_unknown_keys() {
        let src = "name: Stash Mix\n\
            tiles:\n  - name: t\n\
            http:\n\
            \x20 force-http-engine:\n    - '*.example.com'\n\
            \x20 body-rewrite:\n    - response-jq ^https://a.example 'del(.ad)'\n\
            \x20 url-rewrite:\n\
            \x20   - ^https?://ad\\.example\\.com - reject\n\
            \x20   - ^https?://old\\.example\\.com https://new.example.com 302\n\
            \x20   - ^https?://x\\.example\\.com - transparent\n\
            \x20 header-rewrite:\n\
            \x20   - ^https?://api\\.example\\.com request-add DNT 1\n\
            \x20   - ^https?://api\\.example\\.com response-del Set-Cookie\n\
            \x20 script:\n\
            \x20   - match: ^https?://api\\.example\\.com/pb\n\
            \x20     name: pb\n\
            \x20     type: response\n\
            \x20     require-body: true\n\
            \x20     binary-mode: true\n\
            script-providers:\n\
            \x20 pb:\n    url: https://scripts.example/pb.js\n";
        let m = parse_plugin(src, None, Some(PluginFormat::Stash)).expect("parse");
        assert_eq!(m.rewrites.len(), 4, "{:?}", m.rewrites);
        assert!(m.rewrites.iter().any(|r| matches!(&r.action, RewriteAction::HeaderAdd { name, value } if name == "DNT" && value == "1")));
        assert!(m.rewrites.iter().any(|r| matches!(&r.action, RewriteAction::ResponseHeaderDel { name } if name == "Set-Cookie")));
        assert!(m.scripts[0].binary_body);
        assert!(has_warning(&m, "'tiles'"), "{:?}", m.warnings);
        assert!(has_warning(&m, "'http.body-rewrite'"), "{:?}", m.warnings);
        assert!(!has_warning(&m, "force-http-engine"), "{:?}", m.warnings);
        assert!(has_warning(&m, "url-rewrite #3"), "{:?}", m.warnings);
    }

    #[test]
    fn plugin_ids_are_stable_across_updates_and_never_collide() {
        let cjk = |body: &str, url: Option<&str>| {
            parse_plugin(
                &format!("#!name = 去广告合集\n[Rule]\n{body}\n"),
                url,
                Some(PluginFormat::Loon),
            )
            .expect("parse")
            .id
        };
        let url = Some("https://plugins.example/ad.plugin");
        // A content update keeps the id (it used to be a content hash).
        let v1 = cjk("DOMAIN,a.example,REJECT", url);
        assert_eq!(v1, cjk("DOMAIN,b.example,REJECT", url));
        assert!(v1.starts_with("plugin-"), "{v1}");
        assert_ne!(
            v1,
            cjk(
                "DOMAIN,a.example,REJECT",
                Some("https://other.example/ad.plugin")
            )
        );
        assert_eq!(
            cjk("DOMAIN,a.example,REJECT", None),
            cjk("DOMAIN,c.example,REJECT", None)
        );

        // Unnamed QX snippets without a URL: distinct per content, idempotent on re-import.
        let qx = |body: &str| {
            parse_plugin(body, None, Some(PluginFormat::QuantumultX))
                .expect("qx")
                .id
        };
        let a = qx("^https://a\\.example/ad url reject\n");
        let b = qx("^https://b\\.example/ad url reject\n");
        assert_ne!(a, b);
        assert_eq!(a, qx("^https://a\\.example/ad url reject\n"));

        // ASCII names with a URL keep the id format of earlier releases.
        let ascii = parse_plugin(
            "#!name = Ad Block\n[Rule]\nDOMAIN,a.example,REJECT\n",
            url,
            Some(PluginFormat::Loon),
        )
        .expect("ascii")
        .id;
        assert_eq!(
            ascii,
            format!(
                "ad-block-{}",
                &sha256_hex(b"https://plugins.example/ad.plugin")[..8]
            )
        );
    }

    fn compile_one(src: &str, url: &str) -> CompiledPluginSet {
        compile_plugin_set(&[installed_from(src, url)], DeviceRole::OpenWrt, false)
    }

    #[test]
    fn rewrite_semantics_match_surge_and_loon() {
        let m = parse_plugin(
            "#!name=Sem\n[URL Rewrite]\n^https://a\\.example/(\\w+) https://b.example/$1_v2 header\n^https://c\\.example https://d.example 302\n",
            None,
            Some(PluginFormat::Surge),
        )
        .expect("surge");
        assert!(matches!(
            &m.rewrites[0].action,
            RewriteAction::Redirect302 { in_place: true, .. }
        ));
        assert!(matches!(
            &m.rewrites[1].action,
            RewriteAction::Redirect302 {
                in_place: false,
                ..
            }
        ));
        let loon = parse_plugin(
            "#!name=L\n[Rewrite]\n^https://a\\.example header https://b.example\n^https://c\\.example header-del Cookie\n^https://e\\.example response-body-replace-regex \"ad\":true \"ad\":false banner none\n^https://f\\.example mock-response-body data-type=json data=\"{}\" status-code=201\n",
            None,
            Some(PluginFormat::Loon),
        )
        .expect("loon");
        assert!(matches!(
            &loon.rewrites[0].action,
            RewriteAction::Redirect302 { in_place: true, .. }
        ));
        assert!(
            matches!(&loon.rewrites[1].action, RewriteAction::HeaderDel { name } if name == "Cookie")
        );
        let pairs: Vec<_> = loon
            .rewrites
            .iter()
            .filter_map(|r| match &r.action {
                RewriteAction::ResponseBodyReplace {
                    pattern,
                    replacement,
                } => Some((pattern.as_str(), replacement.as_str())),
                _ => None,
            })
            .collect();
        assert_eq!(pairs, [("\"ad\":true", "\"ad\":false"), ("banner", "none")]);
        assert!(
            matches!(&loon.rewrites[4].action, RewriteAction::MapLocal { status: 201, body, .. } if body == "{}")
        );
        assert!(loon.warnings.is_empty(), "{:?}", loon.warnings);

        // `$1_v2` is group 1 followed by `_v2`, not a group named `1_v2`.
        let set = compile_one(
            "#!name=Sem\n[URL Rewrite]\n^https://a\\.example/(\\w+) https://b.example/$1_v2 header\n",
            "https://p.test/sem.sgmodule",
        );
        let hit = &set.match_request_rewrites("https://a.example/feed")[0];
        assert_eq!(
            hit.expanded_target.as_deref(),
            Some("https://b.example/feed_v2")
        );
    }

    #[test]
    fn map_local_data_types_and_downloaded_bodies() {
        let src = "#!name=Map\n[Map Local]\n^https://a\\.example/gif data-type=tiny-gif\n^https://a\\.example/b64 data=\"eyJhIjoxfQ==\" data-type=base64 header=\"Content-Type: application/json\"\n^https://a\\.example/remote data=\"https://cdn.example/body.json\"\n^https://a\\.example/text data=\"https://not-a-download\" data-type=text\n";
        let m = parse_plugin(src, None, Some(PluginFormat::Surge)).expect("parse");
        let actions: Vec<_> = m.rewrites.iter().map(|r| r.action.clone()).collect();
        assert!(
            matches!(&actions[0], RewriteAction::MapLocal { content_type, body_base64: Some(b), .. } if content_type == "image/gif" && b == TINY_GIF_BASE64)
        );
        assert!(
            matches!(&actions[1], RewriteAction::MapLocal { content_type, body_base64: Some(b), .. } if content_type == "application/json" && b == "eyJhIjoxfQ==")
        );
        assert!(
            matches!(&actions[2], RewriteAction::MapLocal { body_url: Some(u), body, .. } if u == "https://cdn.example/body.json" && body.is_empty())
        );
        assert!(
            matches!(&actions[3], RewriteAction::MapLocal { body, body_url: None, .. } if body == "https://not-a-download")
        );
        assert_eq!(m.remote_script_urls(), ["https://cdn.example/body.json"]);

        // Not downloaded: the entry is left out with a note; downloaded: its body is served.
        let mut installed = installed_from(src, "https://p.test/map.sgmodule");
        let set = compile_plugin_set(std::slice::from_ref(&installed), DeviceRole::OpenWrt, false);
        assert_eq!(set.rewrites.len(), 3);
        assert!(
            set.compile_warnings
                .iter()
                .any(|w| w.contains("not downloaded")),
            "{:?}",
            set.compile_warnings
        );
        installed.script_cache.insert(
            "https://cdn.example/body.json".to_owned(),
            "{\"ok\":1}".to_owned(),
        );
        let set = compile_plugin_set(&[installed], DeviceRole::OpenWrt, false);
        assert!(set.rewrites.iter().any(|r| matches!(&r.action, RewriteAction::MapLocal { body, body_url: None, .. } if body == "{\"ok\":1}")));
    }

    #[test]
    fn surge_body_rewrite_keeps_each_pair_separate() {
        let m = parse_plugin(
            "#!name=B\n[Body Rewrite]\nhttp-response ^https://a\\.example/feed \"ads\":\\[.*?\\] \"ads\":[] \"vip\":0 \"vip\":1\nhttp-request ^https://a\\.example/x a b\n",
            None,
            Some(PluginFormat::Surge),
        )
        .expect("parse");
        assert_eq!(m.rewrites.len(), 2);
        assert!(
            has_warning(&m, "unrecognized body rewrite"),
            "{:?}",
            m.warnings
        );
    }

    #[test]
    fn regex_limits_quantifier_commas_and_lookaround_notes() {
        // `\w{40}` is ASCII-only in practice; the Unicode form exceeds the size cap.
        let big = r"^https?://x\.example/\w{40}/\w{40}";
        assert!(
            RegexBuilder::new(big)
                .size_limit(MAX_REGEX_SIZE_BYTES)
                .build()
                .is_err(),
            "fixture must exceed the cap in Unicode mode"
        );
        assert!(compile_safe_regex(big).is_ok());
        // Same with `.*`, which a blanket `(?-u)` retry could not compile.
        let re = compile_safe_regex(r"^https://x\.example/(?:BV\w{40}|av\d{9})(/?\?.*)")
            .expect("ascii retry");
        assert!(re.is_match("https://x.example/av123456789?p=1"));
        assert_eq!(
            ascii_perl_classes(r"a\d[\w.-]\\w[^]\S]"),
            r"a[[:digit:]][[:word:].-]\\w[^][:^space:]]"
        );
        let err = compile_safe_regex(r"^https://x\.example/(?!ad)").expect_err("look-ahead");
        assert!(
            regex_error_note(&err).contains("look-ahead"),
            "{}",
            regex_error_note(&err)
        );

        let m = parse_plugin(
            "#!name=Q\n[Script]\nq = type=http-response,pattern=^https://a\\.example/\\d{1,2}/x,requires-body=1,script-path=https://s.example/q.js\n",
            None,
            Some(PluginFormat::Surge),
        )
        .expect("parse");
        assert_eq!(
            m.scripts[0].pattern.as_deref(),
            Some("^https://a\\.example/\\d{1,2}/x")
        );
        assert!(m.scripts[0].requires_body);
    }

    #[test]
    fn arguments_without_defaults_lists_select_input_and_enable() {
        let src = "#!name=Args\n#!arguments=on:true,blank,mode:[fast,slow]\n#!select = 线路, A, B\n#!input = token\n[Rule]\nDOMAIN,{{{blank}}}x.example,REJECT\nDOMAIN,off.example,REJECT,enable={{{on}}}\n[Script]\ns = type=http-response,pattern=^https://a\\.example,script-path=https://s.example/s.js,enable={{{on}}},argument=m={{{mode}}}&u={{{undeclared}}}\n";
        let m = parse_plugin(src, None, Some(PluginFormat::Surge)).expect("parse");
        let arg = |n: &str| m.arguments.iter().find(|a| a.name == n).cloned().expect(n);
        assert_eq!(arg("blank").default_value, "");
        assert_eq!(arg("mode").options, ["fast", "slow"]);
        assert_eq!(arg("mode").default_value, "fast");
        assert_eq!(arg("线路").kind, PluginArgumentKind::Select);
        assert_eq!(arg("线路").options, ["A", "B"]);
        assert_eq!(arg("token").kind, PluginArgumentKind::Input);

        let mut installed = InstalledPlugin::new(m, 1);
        let set = compile_plugin_set(std::slice::from_ref(&installed), DeviceRole::OpenWrt, false);
        assert_eq!(set.scripts.len(), 1);
        assert_eq!(set.scripts[0].argument, "m=fast&u=");
        assert!(
            set.rule_modules[0].wrl.contains("domain(x.example)"),
            "{}",
            set.rule_modules[0].wrl
        );
        assert!(set.rule_modules[0].wrl.contains("off.example"));

        installed
            .user_args
            .insert("on".to_owned(), "false".to_owned());
        let set = compile_plugin_set(&[installed], DeviceRole::OpenWrt, false);
        assert_eq!(set.scripts.len(), 0);
        assert!(!set.rule_modules[0].wrl.contains("off.example"));
    }

    #[test]
    fn url_prefilter_matches_exactly_like_checking_every_rule() {
        use std::fmt::Write as _;
        let mut src = String::from("#!name=Many\n[Rewrite]\n");
        for i in 0..60 {
            writeln!(src, "^https?://ad{i}\\.example\\.com/ reject").unwrap();
            writeln!(
                src,
                "^https://api{i}\\.example\\.com/(\\w+) https://new{i}.example.com/$1 302"
            )
            .unwrap();
            writeln!(src, "^https://api{i}\\.example\\.com/ header-add X-N {i}").unwrap();
        }
        src.push_str("^https://api7\\.example\\.com/ response-header-replace Server (\\w+) Lave\n");
        src.push_str(
            "^https://api7\\.example\\.com/ response-body-replace-regex \"ad\":\\d+ \"ad\":0\n",
        );
        src.push_str("[Script]\n");
        for i in 0..30 {
            writeln!(
                src,
                "http-response ^https://api{i}\\.example\\.com/feed script-path=https://s.test/{i}.js, tag=S{i}"
            )
            .unwrap();
        }
        src.push_str("[MitM]\nhostname = *.example.com\n");
        let set = compile_one(&src, "https://p.test/many.plugin");
        assert!(set.rewrite_filter.set.is_some() && set.script_filter.set.is_some());
        assert!(set.action_regex("(\\w+)", false).is_some());
        assert!(set.action_regex("\"ad\":\\d+", true).is_some());

        let mut linear = set.clone();
        linear.rewrite_filter = UrlPrefilter::default();
        linear.script_filter = UrlPrefilter::default();
        for url in [
            "https://ad3.example.com/x",
            "http://ad59.example.com/",
            "https://api7.example.com/feed",
            "https://api42.example.com/v1",
            "https://api29.example.com/feed?x=1",
            "https://nothing.example.org/",
        ] {
            assert_eq!(
                set.match_request_rewrites(url),
                linear.match_request_rewrites(url),
                "{url}"
            );
            assert_eq!(
                set.match_response_rewrites(url),
                linear.match_response_rewrites(url),
                "{url}"
            );
            let names =
                |v: Vec<&CompiledScript>| v.into_iter().map(|s| s.name.clone()).collect::<Vec<_>>();
            assert_eq!(
                names(set.match_response_scripts(url)),
                names(linear.match_response_scripts(url)),
                "{url}"
            );
        }
        let hit = set.match_request_rewrites("https://api42.example.com/v1");
        assert_eq!(hit.len(), 1, "a 302 ends request rewriting: {hit:?}");
        assert_eq!(
            hit[0].expanded_target.as_deref(),
            Some("https://new42.example.com/v1")
        );
        assert_eq!(
            set.match_response_scripts("https://api29.example.com/feed")
                .len(),
            1
        );
    }

    #[test]
    fn mitm_host_patterns_follow_surge_semantics() {
        assert!(!host_wildcard_matches("*.example.com", "example.com"));
        assert!(host_wildcard_matches("*.example.com", "api.example.com"));
        assert!(host_wildcard_matches(
            "api?.example.com",
            "api1.example.com"
        ));
        assert!(!host_wildcard_matches(
            "api?.example.com",
            "api12.example.com"
        ));
        let mut hosts = Vec::new();
        parse_mitm_hostname_list(
            "%APPEND% example.com:8443, -[2001:db8::1]:443, *.x.example",
            &mut hosts,
        );
        let pats: Vec<&str> = hosts.iter().map(|h| h.pattern.as_str()).collect();
        assert_eq!(pats, ["example.com", "2001:db8::1", "*.x.example"]);
        assert!(hosts[1].excluded);
    }

    #[test]
    fn multi_plugin_large_rule_sets_avoid_set_name_collision_and_keep_sync_tombstones() {
        use std::fmt::Write as _;
        let mut p1_src = String::from("#!name = AdPack A\n[Rule]\n");
        let mut p2_src = String::from("#!name = AdPack B\n[Rule]\n");
        for i in 0..10 {
            let _ = writeln!(p1_src, "DOMAIN-SUFFIX,ad-a-{i}.example,REJECT");
            let _ = writeln!(p2_src, "DOMAIN-SUFFIX,ad-b-{i}.example,REJECT");
        }
        p1_src.push_str("[URL Rewrite]\n^https://h\\.example/ header-replace X-Test new-val\n");

        let m1 = parse_plugin(&p1_src, None, Some(PluginFormat::Loon)).expect("p1");
        let m2 = parse_plugin(&p2_src, None, Some(PluginFormat::Loon)).expect("p2");
        assert!(matches!(
            &m1.rewrites[0].action,
            RewriteAction::HeaderReplace { pattern, .. } if pattern == "^[\\s\\S]*$"
        ));

        let p1 = InstalledPlugin::new(m1, 100);
        let p2 = InstalledPlugin::new(m2, 100);
        let compiled = compile_plugin_set(&[p1.clone(), p2.clone()], DeviceRole::OpenWrt, false);
        assert!(
            compiled.compile_warnings.is_empty(),
            "unexpected warnings: {:?}",
            compiled.compile_warnings
        );
        let total_converted: usize = compiled.rule_modules.iter().map(|m| m.converted).sum();
        assert_eq!(total_converted, 20);
        let mut full_wrl = String::from("version 1\n");
        for m in &compiled.rule_modules {
            let _ = writeln!(
                full_wrl,
                "# module: {}\n{}",
                plugin_module_name(&m.plugin_id),
                m.wrl
            );
        }
        let engine = crate::WrlEngine::compile(&full_wrl).expect("combined plugins compile");
        assert!(matches!(
            engine.decide(&crate::WrlQuery::simple(
                "x.ad-a-5.example",
                443,
                crate::NetworkKind::Tcp
            )),
            crate::WrlDecisionOutcome::Matched(m) if m.action == crate::WrlAction::Reject
        ));
        assert!(matches!(
            engine.decide(&crate::WrlQuery::simple(
                "x.ad-b-7.example",
                443,
                crate::NetworkKind::Tcp
            )),
            crate::WrlDecisionOutcome::Matched(m) if m.action == crate::WrlAction::Reject
        ));

        // Sync tombstones prevent deleted plugins from resurrecting on MergeLatest.
        let mut local = PluginSyncBundle {
            plugins: vec![p1.clone(), p2.clone()],
            revision: 1,
            updated_at_ms: 100,
            ..PluginSyncBundle::default()
        };
        local.seal();

        let mut remote = local.clone();
        remote.plugins.retain(|p| p.manifest.id != p2.manifest.id);
        remote.deleted_ids.insert(p2.manifest.id.clone(), 200);
        remote.revision = 2;
        remote.updated_at_ms = 200;
        remote.seal();

        let (merged, diff) =
            merge_sync_bundles(&local, &remote, PluginSyncStrategy::MergeLatest, 250)
                .expect("merge");
        assert_eq!(merged.plugins.len(), 1);
        assert_eq!(merged.plugins[0].manifest.id, p1.manifest.id);
        assert_eq!(diff.removed, vec![p2.manifest.id]);
    }
}
