//! Cross-platform plugin runtime: pure-Rust MITM CA + dynamic leaf certificate issuer,
//! HTTP Rewrite / `MapLocal` / Header & Body modifier, and sandboxed JavaScript execution engine
//! (`boa_engine`) compatible with Loon / Surge / Stash / Quantumult X scripts.
//!
//! Zero `unsafe` code: runs identically inside iOS/macOS (`LaveFFI.xcframework`) and `OpenWrt` (`laved`).

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
#[cfg(feature = "plugin-js")]
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use base64::Engine as _;
use lave_core::plugin::{
    CompiledPluginSet, CompiledScript, DeviceRole, InstalledPlugin, PluginSyncBundle,
    RewriteAction, compile_plugin_set,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use regex::RegexBuilder;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Tiny 1x1 transparent GIF returned for `reject-tinygif` / `reject-img`.
const TINY_GIF_BASE64: &str = "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7";
const MAX_LEAF_CERT_CACHE: usize = 512;
const MAX_PLUGIN_LOG_ENTRIES: usize = 256;
#[cfg(feature = "plugin-js")]
const JS_LOOP_ITERATION_LIMIT: u64 = 250_000;
/// Boa's default value-stack size (the old 256 failed at ~24 levels of recursion).
#[cfg(feature = "plugin-js")]
const JS_STACK_LIMIT: usize = 10 * 1024;
#[cfg(feature = "plugin-js")]
const JS_RECURSION_LIMIT: usize = 400;
/// Largest `ArrayBuffer` a script may allocate.
#[cfg(feature = "plugin-js")]
const JS_MAX_BUFFER_BYTES: u64 = 32 * 1024 * 1024;
/// Promise jobs + timer callbacks one script may run.
#[cfg(feature = "plugin-js")]
const JS_MAX_JOBS: usize = 20_000;
/// Scripts running at once; a script that overran its timeout keeps its slot until it stops.
#[cfg(feature = "plugin-js")]
const JS_MAX_CONCURRENT: usize = 4;
/// Native stack for the script thread (Boa recurses natively for callbacks and parsing).
#[cfg(feature = "plugin-js")]
const JS_THREAD_STACK_BYTES: usize = 16 * 1024 * 1024;
const MAX_KV_KEYS_PER_PLUGIN: usize = 256;
const MAX_KV_VALUE_BYTES: usize = 16 * 1024;
#[cfg(any(feature = "plugin-js", test))]
const MAX_SCRIPT_LOG_COUNT: usize = 64;
#[cfg(feature = "plugin-js")]
const MAX_SCRIPT_LOG_BYTES: usize = 16 * 1024;

/// Errors returned by the MITM CA or script runtime.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PluginRuntimeError {
    #[error("CA generation/signing failed: {0}")]
    Certificate(String),
    #[error("TLS config failed: {0}")]
    Tls(String),
    #[error("script execution failed: {0}")]
    Script(String),
}

/// Serializable Root CA bundle persisted locally (never logged or returned over unauthenticated APIs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MitmCaBundle {
    pub common_name: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_der_base64: String,
    pub sha256: String,
    pub created_at_ms: u64,
}

impl MitmCaBundle {
    /// Public-only metadata safe to expose to UI, CLI, and sync metadata (private key stripped).
    #[must_use]
    pub fn public_info(&self) -> MitmCaPublicInfo {
        MitmCaPublicInfo {
            common_name: self.common_name.clone(),
            sha256: self.sha256.clone(),
            cert_pem: self.cert_pem.clone(),
            created_at_ms: self.created_at_ms,
        }
    }

    /// Generates an Apple `.mobileconfig` profile so iOS / macOS users can install and trust
    /// this Lave MITM Root CA in one tap.
    #[must_use]
    pub fn mobileconfig_profile(&self) -> String {
        let short: String = self.sha256.chars().take(12).collect();
        let cn = xml_escape(&self.common_name);
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>Lave-MITM-CA.cer</string>
      <key>PayloadContent</key>
      <data>{}</data>
      <key>PayloadDescription</key>
      <string>Lave Unified Plugin MITM Root CA ({short})</string>
      <key>PayloadDisplayName</key>
      <string>{cn}</string>
      <key>PayloadIdentifier</key>
      <string>studio.lave.mitm.ca.{short}</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>4C415645-4341-4000-8000-{short}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Installs the local Lave Root CA so synchronized iOS/macOS and OpenWrt plugins can inspect approved MITM hostnames.</string>
  <key>PayloadDisplayName</key>
  <string>{cn}</string>
  <key>PayloadIdentifier</key>
  <string>studio.lave.mitm.profile.{short}</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>4C415645-5052-4000-8000-{short}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"#,
            self.cert_der_base64
        )
    }
}

/// Public Root CA view without the private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MitmCaPublicInfo {
    pub common_name: String,
    pub sha256: String,
    pub cert_pem: String,
    pub created_at_ms: u64,
}

/// Active Root CA signer with bounded in-memory per-SNI `rustls::ServerConfig` cache.
pub struct MitmCaAuthority {
    bundle: MitmCaBundle,
    ca_cert_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    leaf_cache: Mutex<LeafCertCache>,
}

impl std::fmt::Debug for MitmCaAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MitmCaAuthority")
            .field("common_name", &self.bundle.common_name)
            .field("sha256", &self.bundle.sha256)
            .finish_non_exhaustive()
    }
}

/// Maximum lifetime a cached leaf cert is reused before re-signing (300d < 397d cert validity).
const LEAF_CERT_CACHE_TTL: Duration = Duration::from_hours(300 * 24);

struct LeafCertCache {
    order: VecDeque<(String, u64)>,
    entries: BTreeMap<String, (Arc<ServerConfig>, Instant, u64)>,
    seq: u64,
}

impl LeafCertCache {
    fn new() -> Self {
        Self {
            order: VecDeque::new(),
            entries: BTreeMap::new(),
            seq: 0,
        }
    }

    fn get(&mut self, host: &str) -> Option<Arc<ServerConfig>> {
        let now = Instant::now();
        let expired = self.entries.get(host).is_some_and(|(_, created, _)| {
            now.saturating_duration_since(*created) >= LEAF_CERT_CACHE_TTL
        });
        if expired {
            self.entries.remove(host);
            return None;
        }
        let (cfg, _, stamp) = self.entries.get_mut(host)?;
        self.seq = self.seq.wrapping_add(1);
        *stamp = self.seq;
        let out = Arc::clone(cfg);
        self.order.push_back((host.to_owned(), self.seq));
        if self.order.len() > MAX_LEAF_CERT_CACHE * 4 {
            self.order
                .retain(|(k, s)| self.entries.get(k).is_some_and(|(_, _, cur)| *cur == *s));
        }
        Some(out)
    }

    fn insert(&mut self, host: String, cfg: Arc<ServerConfig>) {
        self.seq = self.seq.wrapping_add(1);
        let stamp = self.seq;
        if self.entries.contains_key(&host) {
            self.entries
                .insert(host.clone(), (cfg, Instant::now(), stamp));
            self.order.push_back((host, stamp));
            return;
        }
        while self.entries.len() >= MAX_LEAF_CERT_CACHE {
            if let Some((oldest, s)) = self.order.pop_front() {
                if self
                    .entries
                    .get(&oldest)
                    .is_some_and(|(_, _, cur)| *cur == s)
                {
                    self.entries.remove(&oldest);
                }
            } else {
                break;
            }
        }
        self.order.push_back((host.clone(), stamp));
        self.entries.insert(host, (cfg, Instant::now(), stamp));
    }
}

/// Leaf certificates: valid from a day ago (clock skew) for 397 days — Apple's TLS limit is 398.
const LEAF_VALIDITY_DAYS: i64 = 397;
/// Root CA: ten years, so the installed profile doesn't silently expire.
const CA_VALIDITY_DAYS: i64 = 3652;

fn validity_from_now(days: i64) -> (time::OffsetDateTime, time::OffsetDateTime) {
    let now = time::OffsetDateTime::from_unix_timestamp(
        i64::try_from(now_ms() / 1000).unwrap_or(i64::MAX / 2),
    )
    .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    (
        now - time::Duration::days(1),
        now + time::Duration::days(days),
    )
}

fn build_ca_params(cn: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    (params.not_before, params.not_after) = validity_from_now(CA_VALIDITY_DAYS);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn.push(DnType::OrganizationName, "Lave Network");
    params.distinguished_name = dn;
    params
}

impl MitmCaAuthority {
    /// Generates a fresh ECDSA P-256 self-signed Root CA.
    pub fn generate(common_name: &str, now_ms: u64) -> Result<Self, PluginRuntimeError> {
        let cn = if common_name.trim().is_empty() {
            "Lave Unified MITM CA"
        } else {
            common_name.trim()
        };
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| PluginRuntimeError::Certificate(e.to_string()))?;
        let params = build_ca_params(cn);

        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| PluginRuntimeError::Certificate(e.to_string()))?;
        let cert_der = cert.der().to_vec();
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();
        let sha256 = sha256_hex(&cert_der);
        let cert_der_base64 = base64::engine::general_purpose::STANDARD.encode(&cert_der);

        let bundle = MitmCaBundle {
            common_name: cn.to_owned(),
            cert_pem,
            key_pem,
            cert_der_base64,
            sha256,
            created_at_ms: now_ms,
        };
        Self::from_bundle(bundle)
    }

    /// Reconstructs an active CA signer from a persisted [`MitmCaBundle`].
    pub fn from_bundle(bundle: MitmCaBundle) -> Result<Self, PluginRuntimeError> {
        let key_pair = KeyPair::from_pem(&bundle.key_pem)
            .map_err(|e| PluginRuntimeError::Certificate(e.to_string()))?;
        let issuer = Issuer::new(build_ca_params(&bundle.common_name), key_pair);
        let der_bytes = base64::engine::general_purpose::STANDARD
            .decode(bundle.cert_der_base64.trim())
            .map_err(|e| {
                PluginRuntimeError::Certificate(format!("invalid cert_der_base64: {e}"))
            })?;
        let ca_cert_der = CertificateDer::from(der_bytes);

        Ok(Self {
            bundle,
            ca_cert_der,
            issuer,
            leaf_cache: Mutex::new(LeafCertCache::new()),
        })
    }

    #[must_use]
    pub fn bundle(&self) -> &MitmCaBundle {
        &self.bundle
    }

    #[must_use]
    pub fn cached_leaf_count(&self) -> usize {
        self.leaf_cache
            .lock()
            .map_or(0, |guard| guard.entries.len())
    }

    /// Signs (or retrieves from cache) a leaf TLS `ServerConfig` for `host`.
    pub fn issue_leaf_server_config(
        &self,
        host: &str,
    ) -> Result<Arc<ServerConfig>, PluginRuntimeError> {
        let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(PluginRuntimeError::Certificate(
                "empty host for leaf cert".to_owned(),
            ));
        }
        if let Ok(mut guard) = self.leaf_cache.lock()
            && let Some(cached) = guard.get(&normalized)
        {
            return Ok(cached);
        }

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| PluginRuntimeError::Certificate(e.to_string()))?;
        let mut params = CertificateParams::default();
        (params.not_before, params.not_after) = validity_from_now(LEAF_VALIDITY_DAYS);
        params.is_ca = IsCa::NoCa;
        // ECDSA keys sign; KeyEncipherment is for RSA key transport only.
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, normalized.clone());
        params.distinguished_name = dn;
        if let Ok(ip) = normalized.parse::<std::net::IpAddr>() {
            params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else {
            let ia5 = rcgen::string::Ia5String::try_from(normalized.clone())
                .map_err(|e| PluginRuntimeError::Certificate(e.to_string()))?;
            params.subject_alt_names = vec![SanType::DnsName(ia5)];
        }

        let leaf_cert = params
            .signed_by(&leaf_key, &self.issuer)
            .map_err(|e| PluginRuntimeError::Certificate(e.to_string()))?;
        let leaf_der = CertificateDer::from(leaf_cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der, self.ca_cert_der.clone()], key_der)
            .map_err(|e| PluginRuntimeError::Tls(e.to_string()))?;
        // Offer h2 like the real server would; the interception path must then speak h2.
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let arc_cfg = Arc::new(cfg);

        if let Ok(mut guard) = self.leaf_cache.lock() {
            guard.insert(normalized, arc_cfg.clone());
        }
        Ok(arc_cfg)
    }
}

/// Normalized HTTP request passed through the plugin rewrite & script pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRequestEnvelope {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: String,
}

/// Normalized HTTP response passed through the plugin rewrite & script pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpResponseEnvelope {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: String,
    /// Binary body (GIF from `reject-img`, base64 Map Local); `body` is empty when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
}

/// Action to take after evaluating request-phase plugin rewrites and scripts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum PluginRequestAction {
    Continue { request: HttpRequestEnvelope },
    ShortCircuit { response: HttpResponseEnvelope },
    RejectConnection,
}

/// Full trace of evaluating a single HTTP request against active plugins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginRequestEvalResult {
    pub action: PluginRequestAction,
    pub matched_plugins: Vec<String>,
    pub logs: Vec<String>,
    pub notifications: Vec<PluginNotification>,
}

/// Full trace of evaluating a single HTTP response against active plugins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginResponseEvalResult {
    pub response: HttpResponseEnvelope,
    pub matched_plugins: Vec<String>,
    pub logs: Vec<String>,
    pub notifications: Vec<PluginNotification>,
}

/// Notification posted by a script via `$notification.post` or `$notify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginNotification {
    pub plugin_name: String,
    pub title: String,
    pub subtitle: String,
    pub body: String,
}

/// Log entry captured in the engine's bounded ring buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginLogEntry {
    pub timestamp_ms: u64,
    pub level: String,
    pub plugin_name: String,
    pub message: String,
}

/// Live telemetry snapshot of the plugin engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginEngineStats {
    pub active_plugins: usize,
    pub skipped_double_mitm: usize,
    pub active_rules: usize,
    pub active_rewrites: usize,
    pub active_scripts: usize,
    pub mitm_host_patterns: usize,
    pub request_hits: u64,
    pub response_hits: u64,
    pub script_runs: u64,
    pub script_errors: u64,
    pub js_engine_enabled: bool,
    pub mitm_ca_sha256: Option<String>,
}

/// Thread-safe, hot-reloadable unified plugin execution engine.
pub struct PluginEngine {
    role: DeviceRole,
    compiled: ArcSwap<CompiledPluginSet>,
    mitm_ca: ArcSwap<Option<Arc<MitmCaAuthority>>>,
    mitm_enabled: std::sync::atomic::AtomicBool,
    kv_store: Arc<Mutex<BTreeMap<String, String>>>,
    logs: Mutex<VecDeque<PluginLogEntry>>,
    request_hits: AtomicU64,
    response_hits: AtomicU64,
    script_runs: AtomicU64,
    script_errors: AtomicU64,
}

impl std::fmt::Debug for PluginEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginEngine")
            .field("role", &self.role)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl PluginEngine {
    #[must_use]
    pub fn new(role: DeviceRole) -> Self {
        Self {
            role,
            compiled: ArcSwap::from_pointee(CompiledPluginSet::default()),
            mitm_ca: ArcSwap::from_pointee(None),
            mitm_enabled: std::sync::atomic::AtomicBool::new(true),
            kv_store: Arc::new(Mutex::new(BTreeMap::new())),
            logs: Mutex::new(VecDeque::new()),
            request_hits: AtomicU64::new(0),
            response_hits: AtomicU64::new(0),
            script_runs: AtomicU64::new(0),
            script_errors: AtomicU64::new(0),
        }
    }

    /// Atomically recompiles and swaps the active plugin set (zero connection disruption).
    pub fn apply_plugins(&self, plugins: &[InstalledPlugin], router_mitm_peer_active: bool) {
        let next = compile_plugin_set(plugins, self.role, router_mitm_peer_active);
        self.compiled.store(Arc::new(next));
    }

    /// Applies an entire [`PluginSyncBundle`] atomically.
    pub fn apply_bundle(&self, bundle: &PluginSyncBundle, router_mitm_peer_active: bool) {
        self.mitm_enabled
            .store(bundle.mitm_enabled, Ordering::Release);
        self.apply_plugins(&bundle.plugins, router_mitm_peer_active);
    }

    /// Enables or disables MITM interception on this engine.
    pub fn set_mitm_enabled(&self, enabled: bool) {
        self.mitm_enabled.store(enabled, Ordering::Release);
    }

    #[must_use]
    pub fn is_mitm_enabled(&self) -> bool {
        self.mitm_enabled.load(Ordering::Acquire)
    }

    /// Installs or clears the active MITM Root CA authority.
    pub fn set_mitm_ca(&self, ca: Option<Arc<MitmCaAuthority>>) {
        self.mitm_ca.store(Arc::new(ca));
    }

    #[must_use]
    pub fn mitm_ca(&self) -> Option<Arc<MitmCaAuthority>> {
        self.mitm_ca.load().as_ref().clone()
    }

    #[must_use]
    pub fn compiled(&self) -> Arc<CompiledPluginSet> {
        self.compiled.load_full()
    }

    /// Returns true if MITM is enabled, CA is loaded, and `host` matches active MITM host patterns.
    #[must_use]
    pub fn should_mitm_host(&self, host: &str) -> bool {
        self.mitm_enabled.load(Ordering::Acquire)
            && self.mitm_ca.load().is_some()
            && self.compiled.load().should_mitm(host)
    }

    /// Reads a value from the `$persistentStore` KV map using its raw (or namespaced) key.
    #[must_use]
    pub fn kv_get(&self, key: &str) -> Option<String> {
        self.kv_store.lock().ok()?.get(key).cloned()
    }

    /// Reads a plugin-namespaced `$persistentStore` key (`{plugin_id}::{key}`).
    #[must_use]
    pub fn kv_get_scoped(&self, plugin_id: &str, key: &str) -> Option<String> {
        self.kv_get(&scoped_kv_key(plugin_id, key))
    }

    /// Writes a value into the `$persistentStore` KV map (capped at 16 KiB).
    pub fn kv_set(&self, key: String, value: String) {
        if value.len() > MAX_KV_VALUE_BYTES {
            return;
        }
        if let Ok(mut guard) = self.kv_store.lock() {
            guard.insert(key, value);
        }
    }

    /// Writes a plugin-namespaced `$persistentStore` key, enforcing per-plugin key count and
    /// value size caps. Returns `true` if persisted.
    pub fn kv_set_scoped(&self, plugin_id: &str, key: &str, value: String) -> bool {
        if value.len() > MAX_KV_VALUE_BYTES {
            return false;
        }
        let full = scoped_kv_key(plugin_id, key);
        let prefix = format!("{plugin_id}::");
        if let Ok(mut guard) = self.kv_store.lock() {
            if !guard.contains_key(&full) {
                let count = guard.keys().filter(|k| k.starts_with(&prefix)).count();
                if count >= MAX_KV_KEYS_PER_PLUGIN {
                    return false;
                }
            }
            guard.insert(full, value);
            return true;
        }
        false
    }

    /// Returns recent captured plugin/script logs (newest last).
    #[must_use]
    pub fn recent_logs(&self, limit: usize) -> Vec<PluginLogEntry> {
        let Ok(guard) = self.logs.lock() else {
            return Vec::new();
        };
        let n = limit.min(guard.len());
        guard.iter().skip(guard.len() - n).cloned().collect()
    }

    fn push_log(&self, level: &str, plugin_name: &str, message: String) {
        if let Ok(mut guard) = self.logs.lock() {
            if guard.len() >= MAX_PLUGIN_LOG_ENTRIES {
                guard.pop_front();
            }
            guard.push_back(PluginLogEntry {
                timestamp_ms: now_ms(),
                level: level.to_owned(),
                plugin_name: plugin_name.to_owned(),
                message,
            });
        }
    }

    #[must_use]
    pub fn stats(&self) -> PluginEngineStats {
        let set = self.compiled.load();
        let ca_sha = self
            .mitm_ca
            .load()
            .as_ref()
            .as_ref()
            .map(|ca| ca.bundle().sha256.clone());
        PluginEngineStats {
            active_plugins: set.active_plugin_ids.len(),
            skipped_double_mitm: set.skipped_double_mitm_ids.len(),
            active_rules: set.rules.len(),
            active_rewrites: set.rewrites.len(),
            active_scripts: set.scripts.len(),
            mitm_host_patterns: set.mitm_include.len(),
            request_hits: self.request_hits.load(Ordering::Relaxed),
            response_hits: self.response_hits.load(Ordering::Relaxed),
            script_runs: self.script_runs.load(Ordering::Relaxed),
            script_errors: self.script_errors.load(Ordering::Relaxed),
            js_engine_enabled: cfg!(feature = "plugin-js"),
            mitm_ca_sha256: ca_sha,
        }
    }

    /// Runs request-phase rewrites followed by matching `http-request` JS scripts.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn eval_http_request(&self, mut req: HttpRequestEnvelope) -> PluginRequestEvalResult {
        let set = self.compiled.load();
        let mut matched_plugins = Vec::new();
        let mut logs = Vec::new();
        let mut notifications = Vec::new();

        for hit in set.match_request_rewrites(&req.url) {
            self.request_hits.fetch_add(1, Ordering::Relaxed);
            push_unique(&mut matched_plugins, &hit.plugin_name);
            match hit.action {
                RewriteAction::Reject => {
                    self.push_log(
                        "info",
                        &hit.plugin_name,
                        format!("reject {}", strip_url_query_fragment(&req.url)),
                    );
                    return PluginRequestEvalResult {
                        action: PluginRequestAction::RejectConnection,
                        matched_plugins,
                        logs,
                        notifications,
                    };
                }
                RewriteAction::Reject200 => {
                    return PluginRequestEvalResult {
                        action: PluginRequestAction::ShortCircuit {
                            response: synthetic_response(200, "text/plain; charset=utf-8", ""),
                        },
                        matched_plugins,
                        logs,
                        notifications,
                    };
                }
                RewriteAction::RejectDict => {
                    return PluginRequestEvalResult {
                        action: PluginRequestAction::ShortCircuit {
                            response: synthetic_response(
                                200,
                                "application/json; charset=utf-8",
                                "{}",
                            ),
                        },
                        matched_plugins,
                        logs,
                        notifications,
                    };
                }
                RewriteAction::RejectArray => {
                    return PluginRequestEvalResult {
                        action: PluginRequestAction::ShortCircuit {
                            response: synthetic_response(
                                200,
                                "application/json; charset=utf-8",
                                "[]",
                            ),
                        },
                        matched_plugins,
                        logs,
                        notifications,
                    };
                }
                RewriteAction::RejectImg | RewriteAction::RejectTinyGif => {
                    return PluginRequestEvalResult {
                        action: PluginRequestAction::ShortCircuit {
                            response: synthetic_binary_response(200, "image/gif", TINY_GIF_BASE64),
                        },
                        matched_plugins,
                        logs,
                        notifications,
                    };
                }
                RewriteAction::Redirect302 {
                    target,
                    in_place: true,
                } => {
                    // Surge / Loon `header`: send the request to the new URL, no redirect.
                    let next = hit.expanded_target.unwrap_or(target);
                    if let Some(host) = url_authority(&next) {
                        let keys: Vec<String> = req
                            .headers
                            .keys()
                            .filter(|k| k.eq_ignore_ascii_case("host"))
                            .cloned()
                            .collect();
                        for k in keys {
                            req.headers.insert(k, host.to_owned());
                        }
                    }
                    req.url = next;
                }
                RewriteAction::Redirect302 { target, .. } => {
                    let loc = sanitize_header_value(&hit.expanded_target.unwrap_or(target));
                    let mut resp = synthetic_response(302, "text/plain; charset=utf-8", "");
                    resp.headers.insert("Location".to_owned(), loc);
                    return PluginRequestEvalResult {
                        action: PluginRequestAction::ShortCircuit { response: resp },
                        matched_plugins,
                        logs,
                        notifications,
                    };
                }
                RewriteAction::Redirect307 { target } => {
                    let loc = sanitize_header_value(&hit.expanded_target.unwrap_or(target));
                    let mut resp = synthetic_response(307, "text/plain; charset=utf-8", "");
                    resp.headers.insert("Location".to_owned(), loc);
                    return PluginRequestEvalResult {
                        action: PluginRequestAction::ShortCircuit { response: resp },
                        matched_plugins,
                        logs,
                        notifications,
                    };
                }
                RewriteAction::MapLocal {
                    status,
                    content_type,
                    body,
                    body_base64,
                    ..
                } => {
                    let ct = sanitize_header_value(&content_type);
                    let response = match body_base64 {
                        Some(b64) => synthetic_binary_response(status, &ct, &b64),
                        None => synthetic_response(status, &ct, &body),
                    };
                    return PluginRequestEvalResult {
                        action: PluginRequestAction::ShortCircuit { response },
                        matched_plugins,
                        logs,
                        notifications,
                    };
                }
                RewriteAction::HeaderAdd { name, value } => {
                    if is_safe_header_name(&name) {
                        req.headers.insert(name, sanitize_header_value(&value));
                    }
                }
                RewriteAction::HeaderDel { name } => {
                    remove_header_ci(&mut req.headers, &name);
                }
                RewriteAction::HeaderReplace {
                    name,
                    pattern,
                    replacement,
                } => {
                    apply_header_replace(
                        &mut req.headers,
                        &name,
                        &pattern,
                        &replacement,
                        set.action_regex(&pattern, false),
                    );
                }
                _ => {}
            }
        }

        // Run matching request-phase JS scripts.
        for sc in set.match_request_scripts(&req.url) {
            let Some(code) = sc.source_code.as_deref() else {
                continue;
            };
            self.script_runs.fetch_add(1, Ordering::Relaxed);
            push_unique(&mut matched_plugins, &sc.plugin_name);
            match self.run_script(sc, code, &req, None) {
                Ok(out) => {
                    for l in out.logs {
                        self.push_log("info", &sc.plugin_name, l.clone());
                        logs.push(l);
                    }
                    for n in out.notifications {
                        self.push_log(
                            "notify",
                            &sc.plugin_name,
                            format!("{}: {} {}", n.title, n.subtitle, n.body),
                        );
                        notifications.push(n);
                    }
                    if let Some(short_resp) = out.short_circuit_response {
                        self.request_hits.fetch_add(1, Ordering::Relaxed);
                        return PluginRequestEvalResult {
                            action: PluginRequestAction::ShortCircuit {
                                response: short_resp,
                            },
                            matched_plugins,
                            logs,
                            notifications,
                        };
                    }
                    if let Some(next_url) = out.url {
                        req.url = next_url;
                    }
                    if let Some(next_headers) = out.headers {
                        req.headers = next_headers;
                    }
                    if let Some(next_body) = out.body {
                        req.body = next_body;
                    }
                }
                Err(err) => {
                    self.script_errors.fetch_add(1, Ordering::Relaxed);
                    let msg = format!("script '{}' error: {err}", sc.name);
                    self.push_log("error", &sc.plugin_name, msg.clone());
                    logs.push(msg);
                }
            }
        }

        PluginRequestEvalResult {
            action: PluginRequestAction::Continue { request: req },
            matched_plugins,
            logs,
            notifications,
        }
    }

    /// Runs response-phase rewrites followed by matching `http-response` JS scripts.
    #[must_use]
    pub fn eval_http_response(
        &self,
        req: &HttpRequestEnvelope,
        mut resp: HttpResponseEnvelope,
    ) -> PluginResponseEvalResult {
        let set = self.compiled.load();
        let mut matched_plugins = Vec::new();
        let mut logs = Vec::new();
        let mut notifications = Vec::new();

        for hit in set.match_response_rewrites(&req.url) {
            self.response_hits.fetch_add(1, Ordering::Relaxed);
            push_unique(&mut matched_plugins, &hit.plugin_name);
            match hit.action {
                RewriteAction::ResponseHeaderAdd { name, value } => {
                    if is_safe_header_name(&name) {
                        resp.headers.insert(name, sanitize_header_value(&value));
                    }
                }
                RewriteAction::ResponseHeaderDel { name } => {
                    remove_header_ci(&mut resp.headers, &name);
                }
                RewriteAction::ResponseHeaderReplace {
                    name,
                    pattern,
                    replacement,
                } => {
                    apply_header_replace(
                        &mut resp.headers,
                        &name,
                        &pattern,
                        &replacement,
                        set.action_regex(&pattern, false),
                    );
                }
                RewriteAction::ResponseBodyReplace {
                    pattern,
                    replacement,
                } => {
                    // Precompiled by `compile_plugin_set`; a hand-built set compiles here.
                    let re = set.action_regex(&pattern, true).cloned().or_else(|| {
                        RegexBuilder::new(&pattern)
                            .size_limit(lave_core::plugin::MAX_BODY_REGEX_BYTES)
                            .build()
                            .ok()
                    });
                    if let Some(re) = re {
                        let template = lave_core::plugin::brace_numeric_groups(&replacement);
                        resp.body = re.replace_all(&resp.body, template.as_str()).into_owned();
                    }
                }
                _ => {}
            }
        }

        for sc in set.match_response_scripts(&req.url) {
            let Some(code) = sc.source_code.as_deref() else {
                continue;
            };
            self.script_runs.fetch_add(1, Ordering::Relaxed);
            push_unique(&mut matched_plugins, &sc.plugin_name);
            match self.run_script(sc, code, req, Some(&resp)) {
                Ok(out) => {
                    self.response_hits.fetch_add(1, Ordering::Relaxed);
                    for l in out.logs {
                        self.push_log("info", &sc.plugin_name, l.clone());
                        logs.push(l);
                    }
                    for n in out.notifications {
                        self.push_log(
                            "notify",
                            &sc.plugin_name,
                            format!("{}: {} {}", n.title, n.subtitle, n.body),
                        );
                        notifications.push(n);
                    }
                    if let Some(status) = out.status {
                        resp.status = status;
                    }
                    if let Some(headers) = out.headers {
                        resp.headers = headers;
                    }
                    if let Some(body) = out.body {
                        resp.body = body;
                        resp.body_base64 = None;
                    }
                    if let Some(b64) = out.body_base64 {
                        resp.body = String::new();
                        resp.body_base64 = Some(b64);
                    }
                }
                Err(err) => {
                    self.script_errors.fetch_add(1, Ordering::Relaxed);
                    let msg = format!("script '{}' error: {err}", sc.name);
                    self.push_log("error", &sc.plugin_name, msg.clone());
                    logs.push(msg);
                }
            }
        }

        PluginResponseEvalResult {
            response: resp,
            matched_plugins,
            logs,
            notifications,
        }
    }

    fn run_script(
        &self,
        spec: &CompiledScript,
        code: &str,
        req: &HttpRequestEnvelope,
        resp: Option<&HttpResponseEnvelope>,
    ) -> Result<ScriptExecOutput, PluginRuntimeError> {
        #[cfg(feature = "plugin-js")]
        {
            let prefix = format!("{}::", spec.plugin_id);
            let kv_snapshot: BTreeMap<String, String> = self
                .kv_store
                .lock()
                .map(|g| {
                    g.iter()
                        .filter_map(|(k, v)| {
                            k.strip_prefix(&prefix)
                                .map(|local| (local.to_owned(), v.clone()))
                        })
                        .collect()
                })
                .unwrap_or_default();
            if spec.requires_body {
                let body_len = resp.map_or(req.body.len(), |r| {
                    r.body.len() + r.body_base64.as_ref().map_or(0, |b| b.len() / 4 * 3)
                });
                if spec.max_size > 0 && body_len > spec.max_size {
                    return Err(PluginRuntimeError::Script(format!(
                        "body of {body_len} bytes exceeds max-size {} — script skipped",
                        spec.max_size
                    )));
                }
            }
            let result = run_boa_with_deadline(self.role, spec, code, req, resp, kv_snapshot)?;
            if !result.kv_writes.is_empty()
                && let Ok(mut guard) = self.kv_store.lock()
            {
                let mut existing_count = guard.keys().filter(|k| k.starts_with(&prefix)).count();
                for (k, v) in result.kv_writes {
                    if v.len() > MAX_KV_VALUE_BYTES {
                        continue;
                    }
                    let full_key = format!("{prefix}{k}");
                    if !guard.contains_key(&full_key) {
                        if existing_count >= MAX_KV_KEYS_PER_PLUGIN {
                            continue;
                        }
                        existing_count += 1;
                    }
                    guard.insert(full_key, v);
                }
            }
            Ok(result.output)
        }
        #[cfg(not(feature = "plugin-js"))]
        {
            let _ = (self, spec, code, req, resp);
            Err(PluginRuntimeError::Script(
                "plugin-js feature disabled in this build".to_owned(),
            ))
        }
    }
}

struct ScriptExecOutput {
    url: Option<String>,
    status: Option<u16>,
    headers: Option<BTreeMap<String, String>>,
    body: Option<String>,
    body_base64: Option<String>,
    short_circuit_response: Option<HttpResponseEnvelope>,
    logs: Vec<String>,
    notifications: Vec<PluginNotification>,
}

#[cfg(feature = "plugin-js")]
struct BoaRunResult {
    output: ScriptExecOutput,
    kv_writes: BTreeMap<String, String>,
}

#[cfg(feature = "plugin-js")]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawJsResult {
    #[serde(default)]
    done_called: bool,
    #[serde(default)]
    done_value: serde_json::Value,
    #[serde(default)]
    logs: Vec<String>,
    #[serde(default)]
    notifications: Vec<RawJsNotify>,
    #[serde(default)]
    kv_writes: BTreeMap<String, String>,
}

#[cfg(feature = "plugin-js")]
#[derive(Debug, Deserialize)]
struct RawJsNotify {
    #[serde(default)]
    title: String,
    #[serde(default)]
    subtitle: String,
    #[serde(default)]
    body: String,
}

/// Longest string `repeat` / `padStart` / `padEnd` may build inside a script.
#[cfg(feature = "plugin-js")]
const JS_MAX_STRING_CHARS: usize = 8 * 1024 * 1024;

#[cfg(feature = "plugin-js")]
static SCRIPT_SLOTS: (Mutex<usize>, std::sync::Condvar) =
    (Mutex::new(0), std::sync::Condvar::new());

/// A running-script slot, released when the script thread ends (not when the caller gives up).
#[cfg(feature = "plugin-js")]
struct ScriptSlot;

#[cfg(feature = "plugin-js")]
impl ScriptSlot {
    /// Waits until `deadline` for one of the [`JS_MAX_CONCURRENT`] slots.
    fn acquire(deadline: Instant) -> Option<Self> {
        let (lock, freed) = &SCRIPT_SLOTS;
        let mut running = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *running >= JS_MAX_CONCURRENT {
            let left = deadline.checked_duration_since(Instant::now())?;
            running = freed
                .wait_timeout(running, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
        *running += 1;
        Some(Self)
    }
}

#[cfg(feature = "plugin-js")]
impl Drop for ScriptSlot {
    fn drop(&mut self) {
        let (lock, freed) = &SCRIPT_SLOTS;
        let mut running = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *running = running.saturating_sub(1);
        freed.notify_one();
    }
}

/// Runs a script on its own thread and waits at most the script's declared timeout.
///
/// Promise jobs and timers stop at the deadline, but Boa has no interrupt hook: nested loops
/// (the iteration limit applies per loop), a catastrophic regex or one huge native call cannot
/// be stopped from outside. The caller still gets a timeout error at the deadline, while the
/// thread finishes on its own and keeps its slot until then. At most [`JS_MAX_CONCURRENT`]
/// scripts run at once (a new script waits for a slot within its own timeout), which bounds
/// what runaway scripts can take. Memory is bounded by the buffer and string caps, not
/// absolutely: Boa has no heap limit.
#[cfg(feature = "plugin-js")]
fn run_boa_with_deadline(
    role: DeviceRole,
    spec: &CompiledScript,
    code: &str,
    req: &HttpRequestEnvelope,
    resp: Option<&HttpResponseEnvelope>,
    kv_snapshot: BTreeMap<String, String>,
) -> Result<BoaRunResult, PluginRuntimeError> {
    let timeout = Duration::from_millis(spec.timeout_ms.max(1));
    let deadline = Instant::now() + timeout;
    let slot = ScriptSlot::acquire(deadline).ok_or_else(|| {
        PluginRuntimeError::Script(
            "script sandbox busy: earlier scripts are still running".to_owned(),
        )
    })?;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let (spec, code, req, resp) = (spec.clone(), code.to_owned(), req.clone(), resp.cloned());
    std::thread::Builder::new()
        .name("lave-plugin-js".to_owned())
        .stack_size(JS_THREAD_STACK_BYTES)
        .spawn(move || {
            let _slot = slot;
            let result = execute_boa_script(
                role,
                &spec,
                &code,
                &req,
                resp.as_ref(),
                &kv_snapshot,
                deadline,
            );
            let _ = tx.send(result);
        })
        .map_err(|e| PluginRuntimeError::Script(format!("cannot start script thread: {e}")))?;
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(result) => result,
        Err(_) => Err(PluginRuntimeError::Script(format!(
            "script timed out after {} ms",
            timeout.as_millis()
        ))),
    }
}

/// Caps `ArrayBuffer` allocations.
#[cfg(feature = "plugin-js")]
#[derive(Debug)]
struct SandboxHooks;

#[cfg(feature = "plugin-js")]
impl boa_engine::context::HostHooks for SandboxHooks {
    fn max_buffer_size(&self, _context: &mut boa_engine::Context) -> u64 {
        JS_MAX_BUFFER_BYTES
    }
}

/// Promise job queue that stops at the script deadline or after [`JS_MAX_JOBS`] jobs. Other job
/// kinds (native async, host timers, finalization) are never created by plugin scripts.
#[cfg(feature = "plugin-js")]
struct BudgetedJobs {
    queue: std::cell::RefCell<VecDeque<boa_engine::job::PromiseJob>>,
    deadline: Instant,
    ran: std::cell::Cell<usize>,
}

#[cfg(feature = "plugin-js")]
impl BudgetedJobs {
    fn new(deadline: Instant) -> Self {
        Self {
            queue: std::cell::RefCell::new(VecDeque::new()),
            deadline,
            ran: std::cell::Cell::new(0),
        }
    }

    fn charge(&self) {
        self.ran.set(self.ran.get().saturating_add(1));
    }

    fn exhausted(&self) -> bool {
        self.ran.get() >= JS_MAX_JOBS
    }
}

#[cfg(feature = "plugin-js")]
impl boa_engine::job::JobExecutor for BudgetedJobs {
    fn enqueue_job(self: Rc<Self>, job: boa_engine::job::Job, _context: &mut boa_engine::Context) {
        if let boa_engine::job::Job::PromiseJob(job) = job {
            self.queue.borrow_mut().push_back(job);
        }
    }

    fn run_jobs(self: Rc<Self>, context: &mut boa_engine::Context) -> boa_engine::JsResult<()> {
        loop {
            if Instant::now() >= self.deadline || self.exhausted() {
                self.queue.borrow_mut().clear();
                return Err(boa_engine::JsNativeError::error()
                    .with_message("script timed out")
                    .into());
            }
            let Some(job) = self.queue.borrow_mut().pop_front() else {
                return Ok(());
            };
            self.charge();
            job.call(context)?;
        }
    }
}

#[cfg(feature = "plugin-js")]
#[allow(clippy::too_many_lines)]
fn execute_boa_script(
    role: DeviceRole,
    spec: &CompiledScript,
    user_code: &str,
    req: &HttpRequestEnvelope,
    resp: Option<&HttpResponseEnvelope>,
    kv_snapshot: &BTreeMap<String, String>,
    deadline: Instant,
) -> Result<BoaRunResult, PluginRuntimeError> {
    use boa_engine::{Context, Source};

    let jobs = Rc::new(BudgetedJobs::new(deadline));
    let mut ctx = Context::builder()
        .host_hooks(Rc::new(SandboxHooks))
        .job_executor(Rc::clone(&jobs))
        .build()
        .map_err(|e| PluginRuntimeError::Script(format!("context error: {e}")))?;
    ctx.runtime_limits_mut()
        .set_loop_iteration_limit(JS_LOOP_ITERATION_LIMIT);
    ctx.runtime_limits_mut()
        .set_stack_size_limit(JS_STACK_LIMIT);
    ctx.runtime_limits_mut()
        .set_recursion_limit(JS_RECURSION_LIMIT);

    // Register native Rust Base64 & UTF-8 codecs so multi-MB `binary-body-mode` payloads never
    // exhaust `JS_LOOP_ITERATION_LIMIT` (183 KiB crash fix + ~50-100x speedup).
    register_native_byte_helpers(&mut ctx)?;

    let system_name = match role {
        DeviceRole::Ios => "iOS",
        DeviceRole::MacOs => "macOS",
        DeviceRole::OpenWrt => "OpenWrt",
    };

    let bootstrap_data = serde_json::json!({
        "request": req,
        "response": resp,
        "binary": spec.binary_body,
        "argument": spec.argument,
        "kv": kv_snapshot,
        "env": {
            "system": system_name,
            "lave-version": env!("CARGO_PKG_VERSION"),
            "language": "zh-Hans",
        }
    });
    let data_json = serde_json::to_string(&bootstrap_data)
        .map_err(|e| PluginRuntimeError::Script(e.to_string()))?;

    let prelude = format!(
        r#"
var __lave_init = {data_json};
var __lave_done_called = false;
var __lave_done_value = null;
var __lave_logs = [];
var __lave_log_bytes = 0;
var __lave_notifications = [];
var __lave_kv = Object.assign({{}}, __lave_init.kv || {{}});
var __lave_kv_writes = {{}};
var __lave_kv_count = Object.keys(__lave_kv).length;
var __lave_max_kv_keys = {MAX_KV_KEYS_PER_PLUGIN};
var __lave_max_kv_val = {MAX_KV_VALUE_BYTES};
var __lave_max_logs = {MAX_SCRIPT_LOG_COUNT};
var __lave_max_log_bytes = {MAX_SCRIPT_LOG_BYTES};

function __lave_push_log(line) {{
  if (__lave_logs.length >= __lave_max_logs) return;
  var s = String(line);
  var rem = __lave_max_log_bytes - __lave_log_bytes;
  if (rem <= 0) return;
  if (s.length > rem) s = s.slice(0, rem);
  __lave_logs.push(s);
  __lave_log_bytes += s.length;
}}

var $request = __lave_init.request;
var $response = __lave_init.response;

// Byte helpers backed by native Rust codecs (no JS loop budget consumed on multi-MB protobufs).
function __lave_u8(bytes) {{
  return ArrayBuffer.isView(bytes)
    ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    : new Uint8Array(bytes);
}}
function __lave_is_bytes(x) {{
  return x instanceof ArrayBuffer || ArrayBuffer.isView(x);
}}
function __lave_b64_to_bytes(s) {{
  return __lave_native_b64_to_bytes(String(s));
}}
function __lave_bytes_to_b64(bytes) {{
  return __lave_native_bytes_to_b64(__lave_u8(bytes));
}}
function atob(s) {{
  var b = __lave_b64_to_bytes(s), out = [];
  for (var i = 0; i < b.length; i++) out.push(String.fromCharCode(b[i]));
  return out.join("");
}}
function btoa(s) {{
  s = String(s);
  var b = new Uint8Array(s.length);
  for (var i = 0; i < s.length; i++) {{
    var c = s.charCodeAt(i);
    if (c > 255) throw new Error("btoa: character out of range");
    b[i] = c;
  }}
  return __lave_bytes_to_b64(b);
}}
function TextEncoder() {{}}
TextEncoder.prototype.encode = function(str) {{
  return __lave_native_utf8_encode(String(str === undefined ? "" : str));
}};
function TextDecoder() {{}}
TextDecoder.prototype.decode = function(bytes) {{
  if (!bytes) return "";
  return __lave_native_utf8_decode(__lave_u8(bytes));
}};
var __lave_json_stringify = JSON.stringify;
// binary-body-mode: Surge / Loon / Stash hand `body` over as a Uint8Array, Quantumult X
// hands `bodyBytes` over as an ArrayBuffer.
if (__lave_init.binary && $response) {{
  var __lave_body = $response.bodyBase64
    ? __lave_b64_to_bytes($response.bodyBase64)
    : new TextEncoder().encode($response.body);
  $response.body = __lave_body;
  $response.bodyBytes = __lave_body.buffer.slice(
    __lave_body.byteOffset, __lave_body.byteOffset + __lave_body.byteLength);
  delete $response.bodyBase64;
}}

// Strings may not outgrow the sandbox through one call.
(function() {{
  var cap = {JS_MAX_STRING_CHARS};
  var wrap = function(name, size) {{
    var orig = String.prototype[name];
    String.prototype[name] = function() {{
      if (size(this, arguments) > cap) throw new RangeError("string too large for the plugin sandbox");
      return orig.apply(this, arguments);
    }};
  }};
  wrap("repeat", function(s, a) {{ return String(s).length * (Number(a[0]) || 0); }});
  wrap("padStart", function(s, a) {{ return Number(a[0]) || 0; }});
  wrap("padEnd", function(s, a) {{ return Number(a[0]) || 0; }});
}})();

// Timers run on virtual time after the script body and its promise jobs.
var __lave_timers = [];
var __lave_timer_seq = 0;
var __lave_now = 0;
function setTimeout(fn, ms) {{
  var id = ++__lave_timer_seq;
  var args = Array.prototype.slice.call(arguments, 2);
  __lave_timers.push({{ id: id, at: __lave_now + Math.max(0, Number(ms) || 0), fn: fn, args: args }});
  return id;
}}
function clearTimeout(id) {{
  __lave_timers = __lave_timers.filter(function(t) {{ return t.id !== id; }});
}}
var setInterval = setTimeout;
var clearInterval = clearTimeout;
function __lave_run_next_timer() {{
  if (__lave_done_called || __lave_timers.length === 0) return false;
  var k = 0;
  for (var i = 1; i < __lave_timers.length; i++) if (__lave_timers[i].at < __lave_timers[k].at) k = i;
  var t = __lave_timers.splice(k, 1)[0];
  __lave_now = t.at;
  if (typeof t.fn === "function") t.fn.apply(null, t.args);
  return true;
}}
var $argument = __lave_init.argument || "";
var $environment = __lave_init.env;

var console = {{
  log: function() {{ __lave_push_log(Array.prototype.slice.call(arguments).map(String).join(" ")); }},
  info: function() {{ __lave_push_log(Array.prototype.slice.call(arguments).map(String).join(" ")); }},
  warn: function() {{ __lave_push_log("[warn] " + Array.prototype.slice.call(arguments).map(String).join(" ")); }},
  error: function() {{ __lave_push_log("[error] " + Array.prototype.slice.call(arguments).map(String).join(" ")); }}
}};

var $persistentStore = {{
  read: function(key) {{
    var k = String(key);
    return Object.prototype.hasOwnProperty.call(__lave_kv, k) ? __lave_kv[k] : null;
  }},
  write: function(val, key) {{
    var k = String(key);
    var v = (val === null || val === undefined) ? "" : String(val);
    if (v.length > __lave_max_kv_val) return false;
    var exists = Object.prototype.hasOwnProperty.call(__lave_kv, k);
    if (!exists) {{
      if (__lave_kv_count >= __lave_max_kv_keys) return false;
      __lave_kv_count += 1;
    }}
    __lave_kv[k] = v;
    __lave_kv_writes[k] = v;
    return true;
  }}
}};

var $prefs = {{
  valueForKey: function(key) {{ return $persistentStore.read(key); }},
  setValueForKey: function(val, key) {{ return $persistentStore.write(val, key); }}
}};

var $notification = {{
  post: function(title, subtitle, body) {{
    __lave_notifications.push({{
      title: String(title || ""),
      subtitle: String(subtitle || ""),
      body: String(body || "")
    }});
  }}
}};

function $notify(title, subtitle, body) {{
  $notification.post(title, subtitle, body);
}}

// The first `$done` wins and ends the script: later code (and later `$done`s) never run.
var __lave_done_signal = {{ toString: function() {{ return "$done"; }} }};
function $done(val) {{
  if (!__lave_done_called) {{
    __lave_done_called = true;
    __lave_done_value = (val === undefined) ? {{}} : val;
  }}
  throw __lave_done_signal;
}}

var $httpClient = {{
  get: function(_req, cb) {{ if (typeof cb === "function") cb("offline_sandbox", {{ status: 0, headers: {{}} }}, ""); }},
  post: function(_req, cb) {{ if (typeof cb === "function") cb("offline_sandbox", {{ status: 0, headers: {{}} }}, ""); }}
}};
"#
    );

    ctx.eval(Source::from_bytes(prelude.as_bytes()))
        .map_err(|e| PluginRuntimeError::Script(format!("prelude error: {e}")))?;

    let done = |ctx: &mut Context| {
        ctx.eval(Source::from_bytes(b"__lave_done_called"))
            .is_ok_and(|v| v.to_boolean())
    };
    let timed_out = || Instant::now() >= deadline;

    // The body, then promise jobs, then virtual timers (each followed by its jobs), until
    // `$done`, the deadline, or nothing is left to run. An error after `$done` is the `$done`
    // signal itself (or code that should never have run) and is not a failure.
    let mut failure = ctx
        .eval(Source::from_bytes(user_code.as_bytes()))
        .err()
        .map(|e| format!("runtime error: {e}"));
    while failure.is_none() && !done(&mut ctx) {
        if let Err(e) = ctx.run_jobs() {
            failure = Some(format!("runtime error: {e}"));
            break;
        }
        if done(&mut ctx) {
            break;
        }
        if timed_out() || jobs.exhausted() {
            failure = Some("script timed out".to_owned());
            break;
        }
        match ctx.eval(Source::from_bytes(b"__lave_run_next_timer()")) {
            Ok(v) if v.to_boolean() => jobs.charge(),
            Ok(_) => break,
            Err(e) => failure = Some(format!("runtime error: {e}")),
        }
    }
    if let Some(msg) = failure
        && !done(&mut ctx)
    {
        return Err(PluginRuntimeError::Script(msg));
    }

    let epilogue = r"
(function() {
  var v = __lave_done_value;
  if (v && typeof v === 'object') {
    // Byte bodies (`bodyBytes`, or a Uint8Array / ArrayBuffer `body`) travel back as base64.
    var fix = function(o) {
      if (!o) return;
      if (__lave_is_bytes(o.bodyBytes)) o.bodyBase64 = __lave_bytes_to_b64(o.bodyBytes);
      delete o.bodyBytes;
      if (__lave_is_bytes(o.body)) {
        o.bodyBase64 = __lave_bytes_to_b64(o.body);
        delete o.body;
      }
    };
    fix(v);
    fix(v.response);
  }
  return __lave_json_stringify({
    doneCalled: __lave_done_called,
    doneValue: v,
    logs: __lave_logs,
    notifications: __lave_notifications,
    kvWrites: __lave_kv_writes
  });
})()
";
    let val = ctx
        .eval(Source::from_bytes(epilogue.as_bytes()))
        .map_err(|e| PluginRuntimeError::Script(format!("result serialize error: {e}")))?;
    let json_str = val
        .as_string()
        .map(|s| s.to_std_string_escaped())
        .ok_or_else(|| {
            PluginRuntimeError::Script("script result was not a JSON string".to_owned())
        })?;
    let parsed: RawJsResult =
        serde_json::from_str(&json_str).map_err(|e| PluginRuntimeError::Script(e.to_string()))?;

    let mut capped_logs = Vec::new();
    let mut total_log_bytes = 0usize;
    for mut line in parsed.logs.into_iter().take(MAX_SCRIPT_LOG_COUNT) {
        let remaining = MAX_SCRIPT_LOG_BYTES.saturating_sub(total_log_bytes);
        if remaining == 0 {
            break;
        }
        if line.len() > remaining {
            let mut end = remaining;
            while end > 0 && !line.is_char_boundary(end) {
                end -= 1;
            }
            line.truncate(end);
        }
        total_log_bytes += line.len();
        capped_logs.push(line);
    }

    let mut out = ScriptExecOutput {
        url: None,
        status: None,
        headers: None,
        body: None,
        body_base64: None,
        short_circuit_response: None,
        logs: capped_logs,
        notifications: parsed
            .notifications
            .into_iter()
            .take(16)
            .map(|n| PluginNotification {
                plugin_name: spec.plugin_name.clone(),
                title: truncate_utf8(&n.title, 1024),
                subtitle: truncate_utf8(&n.subtitle, 1024),
                body: truncate_utf8(&n.body, 2048),
            })
            .collect(),
    };

    if parsed.done_called
        && let Some(obj) = parsed.done_value.as_object()
    {
        // Request-phase short-circuit: `$done({ response: { status: 200, headers: {...}, body: "..." } })`
        if let Some(resp_obj) = obj.get("response").and_then(serde_json::Value::as_object) {
            let status = parse_status_value(resp_obj.get("status")).unwrap_or(200);
            let headers = parse_headers_value(resp_obj.get("headers")).unwrap_or_default();
            let body = resp_obj
                .get("body")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let body_base64 = resp_obj
                .get("bodyBase64")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            out.short_circuit_response = Some(HttpResponseEnvelope {
                status,
                headers,
                body: if body_base64.is_some() {
                    String::new()
                } else {
                    body
                },
                body_base64,
            });
        } else {
            if let Some(u) = obj.get("url").and_then(serde_json::Value::as_str) {
                out.url = Some(u.to_owned());
            }
            if let Some(st) = parse_status_value(obj.get("status")) {
                out.status = Some(st);
            }
            if let Some(hdrs) = parse_headers_value(obj.get("headers")) {
                out.headers = Some(hdrs);
            }
            if let Some(b) = obj.get("body").and_then(serde_json::Value::as_str) {
                out.body = Some(b.to_owned());
            }
            if let Some(b) = obj.get("bodyBase64").and_then(serde_json::Value::as_str) {
                out.body_base64 = Some(b.to_owned());
            }
        }
    }

    Ok(BoaRunResult {
        output: out,
        kv_writes: parsed.kv_writes,
    })
}

#[cfg(feature = "plugin-js")]
fn parse_status_value(val: Option<&serde_json::Value>) -> Option<u16> {
    let v = val?;
    if let Some(n) = v.as_u64() {
        return u16::try_from(n).ok();
    }
    // Quantumult X uses `"HTTP/1.1 200 OK"`
    if let Some(s) = v.as_str() {
        for tok in s.split_whitespace() {
            if let Ok(code) = tok.parse::<u16>()
                && (100..=599).contains(&code)
            {
                return Some(code);
            }
        }
    }
    None
}

#[cfg(feature = "plugin-js")]
fn parse_headers_value(val: Option<&serde_json::Value>) -> Option<BTreeMap<String, String>> {
    let obj = val?.as_object()?;
    let mut map = BTreeMap::new();
    for (k, v) in obj {
        if !is_safe_header_name(k) {
            continue;
        }
        if let Some(s) = v.as_str() {
            map.insert(k.clone(), sanitize_header_value(s));
        } else if !v.is_null() {
            map.insert(k.clone(), sanitize_header_value(&v.to_string()));
        }
    }
    Some(map)
}

/// Validates an HTTP/1.1 header field-name (RFC 9110 tchar, rejecting CR/LF/NUL/colon/spaces).
fn is_safe_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Strips CR, LF, and NUL bytes from HTTP header values to prevent HTTP response splitting /
/// request smuggling when plugins inject or rewrite headers.
fn sanitize_header_value(raw: &str) -> String {
    if !raw.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return raw.to_owned();
    }
    raw.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect()
}

#[cfg(feature = "plugin-js")]
fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(feature = "plugin-js")]
fn register_native_byte_helpers(ctx: &mut boa_engine::Context) -> Result<(), PluginRuntimeError> {
    use base64::Engine as _;
    use boa_engine::{
        JsArgs, JsResult, JsString, JsValue, NativeFunction, object::builtins::JsUint8Array,
    };

    fn extract_u8_bytes(val: &JsValue, ctx: &mut boa_engine::Context) -> JsResult<Vec<u8>> {
        if let Some(obj) = val.as_object()
            && let Ok(arr) = JsUint8Array::from_object(obj.clone())
        {
            let len = arr.length(ctx)?;
            let cap = len.min(JS_MAX_BUFFER_BYTES as usize);
            let mut out = Vec::with_capacity(cap);
            for i in 0..cap {
                let b = arr.get(i, ctx)?.to_u32(ctx)? as u8;
                out.push(b);
            }
            return Ok(out);
        }
        Ok(Vec::new())
    }

    fn native_b64_to_bytes(
        _this: &JsValue,
        args: &[JsValue],
        ctx: &mut boa_engine::Context,
    ) -> JsResult<JsValue> {
        let s = args
            .get_or_undefined(0)
            .to_string(ctx)?
            .to_std_string_escaped();
        let cleaned: String = s
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_'))
            .collect();
        let decoded = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(&cleaned)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&cleaned))
            .unwrap_or_default();
        let arr = JsUint8Array::from_iter(decoded, ctx)?;
        Ok(arr.into())
    }

    fn native_bytes_to_b64(
        _this: &JsValue,
        args: &[JsValue],
        ctx: &mut boa_engine::Context,
    ) -> JsResult<JsValue> {
        let bytes = extract_u8_bytes(args.get_or_undefined(0), ctx)?;
        let encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);
        Ok(JsValue::from(JsString::from(encoded)))
    }

    fn native_utf8_encode(
        _this: &JsValue,
        args: &[JsValue],
        ctx: &mut boa_engine::Context,
    ) -> JsResult<JsValue> {
        let s = args
            .get_or_undefined(0)
            .to_string(ctx)?
            .to_std_string_escaped();
        let arr = JsUint8Array::from_iter(s.into_bytes(), ctx)?;
        Ok(arr.into())
    }

    fn native_utf8_decode(
        _this: &JsValue,
        args: &[JsValue],
        ctx: &mut boa_engine::Context,
    ) -> JsResult<JsValue> {
        let bytes = extract_u8_bytes(args.get_or_undefined(0), ctx)?;
        let s = String::from_utf8_lossy(&bytes).into_owned();
        Ok(JsValue::from(JsString::from(s)))
    }

    for (name, func) in [
        (
            "__lave_native_b64_to_bytes",
            NativeFunction::from_fn_ptr(native_b64_to_bytes),
        ),
        (
            "__lave_native_bytes_to_b64",
            NativeFunction::from_fn_ptr(native_bytes_to_b64),
        ),
        (
            "__lave_native_utf8_encode",
            NativeFunction::from_fn_ptr(native_utf8_encode),
        ),
        (
            "__lave_native_utf8_decode",
            NativeFunction::from_fn_ptr(native_utf8_decode),
        ),
    ] {
        ctx.register_global_builtin_callable(JsString::from(name), 1, func)
            .map_err(|e| {
                PluginRuntimeError::Script(format!("register native helper {name}: {e}"))
            })?;
    }
    Ok(())
}

fn synthetic_response(status: u16, content_type: &str, body: &str) -> HttpResponseEnvelope {
    let mut headers = BTreeMap::new();
    headers.insert("Content-Type".to_owned(), content_type.to_owned());
    headers.insert("X-Lave-Plugin".to_owned(), "intercepted".to_owned());
    HttpResponseEnvelope {
        status,
        headers,
        body: body.to_owned(),
        body_base64: None,
    }
}

fn synthetic_binary_response(
    status: u16,
    content_type: &str,
    base64_body: &str,
) -> HttpResponseEnvelope {
    let mut resp = synthetic_response(status, content_type, "");
    resp.body_base64 = Some(base64_body.to_owned());
    resp
}

/// `scheme://host[:port]/…` → `host[:port]`.
fn url_authority(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    (!authority.is_empty()).then_some(authority)
}

fn remove_header_ci(headers: &mut BTreeMap<String, String>, target: &str) {
    let keys: Vec<String> = headers
        .keys()
        .filter(|k| k.eq_ignore_ascii_case(target))
        .cloned()
        .collect();
    for k in keys {
        headers.remove(&k);
    }
}

fn apply_header_replace(
    headers: &mut BTreeMap<String, String>,
    name: &str,
    pattern: &str,
    replacement: &str,
    compiled: Option<&regex::Regex>,
) {
    let Some(re) = compiled.cloned().or_else(|| {
        RegexBuilder::new(pattern)
            .size_limit(lave_core::plugin::MAX_HEADER_REGEX_BYTES)
            .build()
            .ok()
    }) else {
        return;
    };
    let keys: Vec<String> = headers
        .keys()
        .filter(|k| name == "*" || k.eq_ignore_ascii_case(name))
        .cloned()
        .collect();
    for k in keys {
        if let Some(val) = headers.get_mut(&k) {
            let replaced = re.replace_all(val, replacement);
            *val = sanitize_header_value(&replaced);
        }
    }
}

fn scoped_kv_key(plugin_id: &str, key: &str) -> String {
    format!("{plugin_id}::{key}")
}

fn strip_url_query_fragment(url: &str) -> &str {
    let end = url.find(['?', '#']).unwrap_or(url.len());
    &url[..end]
}

fn push_unique(list: &mut Vec<String>, val: &str) {
    if !list.iter().any(|existing| existing == val) {
        list.push(val.to_owned());
    }
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lave_core::plugin::parse_plugin;

    #[test]
    fn generates_ca_issues_cached_leaf_cert_and_renders_mobileconfig() {
        let ca = MitmCaAuthority::generate("Lave Test CA", 1_700_000_000_000).expect("gen ca");
        assert_eq!(ca.bundle().sha256.len(), 64);
        assert!(ca.bundle().cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(ca.bundle().key_pem.contains("BEGIN PRIVATE KEY"));

        let restored = MitmCaAuthority::from_bundle(ca.bundle().clone()).expect("restore ca");
        let _leaf1 = restored
            .issue_leaf_server_config("api.example.com")
            .expect("leaf 1");
        let _leaf2 = restored
            .issue_leaf_server_config("API.EXAMPLE.COM.")
            .expect("leaf cached");
        assert_eq!(restored.cached_leaf_count(), 1);

        let profile = restored.bundle().mobileconfig_profile();
        assert!(profile.contains("com.apple.security.root"));
        assert!(profile.contains("Lave Test CA"));
    }

    #[cfg(feature = "plugin-js")]
    fn js_spec(timeout_ms: u64, binary_body: bool) -> CompiledScript {
        CompiledScript {
            plugin_id: "js-limits".to_owned(),
            plugin_name: "JS Limits".to_owned(),
            name: "probe".to_owned(),
            kind: lave_core::plugin::PluginScriptKind::HttpResponse,
            pattern: None,
            regex: None,
            cron_expr: None,
            script_url: None,
            source_code: None,
            requires_body: true,
            binary_body,
            max_size: 64,
            timeout_ms,
            argument: String::new(),
        }
    }

    #[cfg(feature = "plugin-js")]
    fn run_js(
        spec: &CompiledScript,
        code: &str,
        body: &str,
    ) -> Result<BoaRunResult, PluginRuntimeError> {
        let req = HttpRequestEnvelope {
            method: "GET".to_owned(),
            url: "https://api.example.com/x".to_owned(),
            headers: BTreeMap::new(),
            body: String::new(),
        };
        let resp = HttpResponseEnvelope {
            status: 200,
            headers: BTreeMap::new(),
            body: body.to_owned(),
            body_base64: None,
        };
        run_boa_with_deadline(
            DeviceRole::OpenWrt,
            spec,
            code,
            &req,
            Some(&resp),
            BTreeMap::new(),
        )
    }

    #[cfg(feature = "plugin-js")]
    #[test]
    fn scripts_finish_async_work_and_stop_at_the_first_done() {
        let spec = js_spec(3_000, false);
        let body_of = |r: Result<BoaRunResult, PluginRuntimeError>| {
            r.unwrap_or_else(|e| panic!("script failed: {e}"))
                .output
                .body
        };

        // The first `$done` wins and nothing after it runs.
        let first = run_js(
            &spec,
            r#"$done({ body: "first" }); $done({ body: "second" }); console.log("after");"#,
            "orig",
        )
        .unwrap();
        assert_eq!(first.output.body.as_deref(), Some("first"));
        assert!(!first.output.logs.iter().any(|l| l.contains("after")));
        // ...even when user code catches the signal.
        assert_eq!(
            body_of(run_js(
                &spec,
                r#"try { $done({ body: "a" }) } catch (e) { $done({ body: "b" }) }"#,
                ""
            )),
            Some("a".to_owned())
        );

        // Promise / async scripts call `$done` from the job queue.
        assert_eq!(
            body_of(run_js(
                &spec,
                r#"(async () => { const v = await Promise.resolve($response.body); $done({ body: v + "!" }); })();"#,
                "async",
            )),
            Some("async!".to_owned())
        );
        // setTimeout runs on virtual time, in order, and clearTimeout cancels.
        assert_eq!(
            body_of(run_js(
                &spec,
                r#"var out = [];
                   setTimeout(() => out.push("b"), 50);
                   var t = setTimeout(() => out.push("x"), 10);
                   setTimeout(() => { out.push("a"); clearTimeout(t); }, 5);
                   setTimeout(() => $done({ body: out.join("") }), 100);"#,
                "",
            )),
            Some("ab".to_owned())
        );
        // Byte helpers.
        assert_eq!(
            body_of(run_js(
                &spec,
                r#"var s = new TextDecoder().decode(new TextEncoder().encode("é中"));
                   $done({ body: btoa("hi\u00ff") + "|" + atob("aGVsbG8=") + "|" + s });"#,
                "",
            )),
            Some("aGn/|hello|é中".to_owned())
        );
        // Ordinary recursion depth works (the old stack limit failed at ~24 frames).
        assert_eq!(
            body_of(run_js(
                &spec,
                "function d(n) { return n === 0 ? 0 : 1 + d(n - 1); } $done({ body: String(d(200)) });",
                "",
            )),
            Some("200".to_owned())
        );
    }

    #[cfg(feature = "plugin-js")]
    #[test]
    fn scripts_are_bounded_in_time_memory_and_body_size() {
        let spec = js_spec(100, false);

        // An endless promise chain stops at the deadline or the job budget.
        let started = Instant::now();
        let err = run_js(
            &spec,
            "function f() { return Promise.resolve().then(f); } f();",
            "",
        )
        .err()
        .expect("endless promise chain must fail");
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2));

        // Endless timers stop the same way.
        let err = run_js(&spec, "function t() { setTimeout(t, 1); } t();", "")
            .err()
            .expect("endless timers must fail");
        assert!(err.to_string().contains("timed out"), "{err}");

        // A body that outlives the declared timeout returns to the caller on time. A native
        // callback loop is not counted by Boa's loop limit, so only the deadline stops the wait.
        let started = Instant::now();
        let err = run_js(
            &spec,
            "Array.from({ length: 1000000 }, function (_, i) { return i; }); $done({});",
            "",
        )
        .err()
        .expect("slow script must time out");
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(1));

        // Allocation caps.
        let err = run_js(
            &js_spec(3_000, false),
            "new ArrayBuffer(64 * 1024 * 1024);",
            "",
        )
        .err()
        .expect("oversized buffer must fail");
        assert!(err.to_string().contains("runtime error"), "{err}");
        let err = run_js(&js_spec(3_000, false), r#""x".repeat(1e9);"#, "")
            .err()
            .expect("oversized string must fail");
        assert!(err.to_string().contains("too large"), "{err}");

        // Bodies over max-size are not handed to the script.
        let engine = PluginEngine::new(DeviceRole::OpenWrt);
        let req = HttpRequestEnvelope {
            method: "GET".to_owned(),
            url: "https://api.example.com/x".to_owned(),
            headers: BTreeMap::new(),
            body: String::new(),
        };
        let big = HttpResponseEnvelope {
            status: 200,
            headers: BTreeMap::new(),
            body: "x".repeat(65),
            body_base64: None,
        };
        let err = engine
            .run_script(&js_spec(3_000, false), "$done({})", &req, Some(&big))
            .err()
            .expect("oversized body must be skipped");
        assert!(err.to_string().contains("exceeds max-size"), "{err}");
    }

    #[cfg(feature = "plugin-js")]
    #[test]
    fn binary_scripts_read_and_return_body_bytes() {
        let engine = PluginEngine::new(DeviceRole::OpenWrt);
        let spec = js_spec(3_000, true);
        let req = HttpRequestEnvelope {
            method: "GET".to_owned(),
            url: "https://api.example.com/x".to_owned(),
            headers: BTreeMap::new(),
            body: String::new(),
        };
        let resp = HttpResponseEnvelope {
            status: 200,
            headers: BTreeMap::new(),
            body: String::new(),
            body_base64: Some("AAEC/w==".to_owned()), // 00 01 02 ff
        };
        // Surge / Loon style: `body` is a Uint8Array and may be returned as one.
        let out = engine
            .run_script(
                &spec,
                r"var b = $response.body;
                   var o = new Uint8Array(b.length + 1);
                   o.set(b); o[b.length] = b[3] - 1;
                   $done({ body: o });",
                &req,
                Some(&resp),
            )
            .unwrap();
        assert_eq!(out.body_base64.as_deref(), Some("AAEC//4="));
        assert_eq!(out.body, None);
        // Quantumult X style: `bodyBytes` is an ArrayBuffer, returned the same way.
        let out = engine
            .run_script(
                &spec,
                r"var v = new DataView($response.bodyBytes);
                   var o = new Uint8Array([v.getUint8(3), v.getUint8(0)]);
                   $done({ bodyBytes: o.buffer });",
                &req,
                Some(&resp),
            )
            .unwrap();
        assert_eq!(out.body_base64.as_deref(), Some("/wA="));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn evaluates_rewrites_js_scripts_kv_store_and_loop_guard() {
        let src = r#"
#!name = Feed Cleaner
[Argument]
tag = input, "clean"

[Rewrite]
^https://ads\.example\.com/splash reject-dict
^https://api\.example\.com/ header-add X-Lave-Injected yes

[Script]
http-request ^https://mock\.example\.com/early script-path=https://s.test/early.js, tag=EarlyMock
http-response ^https://api\.example\.com/feed script-path=https://s.test/feed.js, requires-body=true, tag=FeedClean, argument={tag}
http-response ^https://evil\.example\.com/hang script-path=https://s.test/hang.js, requires-body=true, tag=HangGuard

[MitM]
hostname = api.example.com, mock.example.com, evil.example.com
"#;
        let manifest = parse_plugin(src, None, None).unwrap();
        let plugin_id = manifest.id.clone();
        let mut installed = InstalledPlugin::new(manifest, 100);
        installed.script_cache.insert(
            "https://s.test/early.js".to_owned(),
            r#"
$persistentStore.write("hit1", "last_early");
$notification.post("Lave", "Mocked", $request.url);
$done({ response: { status: 200, headers: { "Content-Type": "application/json" }, body: "{\"mocked\":true}" } });
"#
            .to_owned(),
        );
        installed.script_cache.insert(
            "https://s.test/feed.js".to_owned(),
            r#"
var data = JSON.parse($response.body);
data.ads = [];
data.tag = $argument;
data.prev = $prefs.valueForKey("last_early");
console.log("cleaned feed on " + $environment.system);
$done({ body: JSON.stringify(data) });
"#
            .to_owned(),
        );
        installed.script_cache.insert(
            "https://s.test/hang.js".to_owned(),
            "while (true) {}".to_owned(),
        );

        let engine = PluginEngine::new(DeviceRole::OpenWrt);
        let ca = Arc::new(MitmCaAuthority::generate("Lave Test", 1).unwrap());
        engine.set_mitm_ca(Some(ca));
        engine.apply_plugins(&[installed], false);
        assert!(engine.should_mitm_host("api.example.com"));

        // 1. Short-circuit reject-dict rewrite
        let reject_res = engine.eval_http_request(HttpRequestEnvelope {
            method: "GET".to_owned(),
            url: "https://ads.example.com/splash".to_owned(),
            headers: BTreeMap::new(),
            body: String::new(),
        });
        assert!(matches!(
            reject_res.action,
            PluginRequestAction::ShortCircuit { ref response } if response.body == "{}"
        ));

        // 2. Request JS short-circuit + $persistentStore + $notification
        let early_res = engine.eval_http_request(HttpRequestEnvelope {
            method: "GET".to_owned(),
            url: "https://mock.example.com/early".to_owned(),
            headers: BTreeMap::new(),
            body: String::new(),
        });
        if cfg!(feature = "plugin-js") {
            assert!(matches!(
                early_res.action,
                PluginRequestAction::ShortCircuit { ref response } if response.body == r#"{"mocked":true}"#
            ));
            assert_eq!(early_res.notifications.len(), 1);
            assert_eq!(
                engine.kv_get_scoped(&plugin_id, "last_early").as_deref(),
                Some("hit1")
            );
            assert_eq!(
                engine.kv_get("last_early"),
                None,
                "KV entries must be namespaced by plugin_id"
            );
        } else {
            assert!(matches!(
                early_res.action,
                PluginRequestAction::Continue { .. }
            ));
            assert_eq!(early_res.notifications.len(), 0);
            assert_eq!(engine.kv_get_scoped(&plugin_id, "last_early"), None);
            assert_eq!(engine.stats().script_errors, 1);
        }

        // 3. Request header inject + Response JS JSON modification reading KV written earlier
        let req = HttpRequestEnvelope {
            method: "GET".to_owned(),
            url: "https://api.example.com/feed".to_owned(),
            headers: BTreeMap::new(),
            body: String::new(),
        };
        let req_out = engine.eval_http_request(req.clone());
        let PluginRequestAction::Continue { request: next_req } = req_out.action else {
            panic!("expected Continue");
        };
        assert_eq!(
            next_req.headers.get("X-Lave-Injected").map(String::as_str),
            Some("yes")
        );

        let resp_out = engine.eval_http_response(
            &next_req,
            HttpResponseEnvelope {
                status: 200,
                headers: BTreeMap::new(),
                body: r#"{"items":[1,2],"ads":["banner"]}"#.to_owned(),
                body_base64: None,
            },
        );
        let json: serde_json::Value = serde_json::from_str(&resp_out.response.body).unwrap();
        if cfg!(feature = "plugin-js") {
            assert_eq!(json["ads"], serde_json::json!([]));
            assert_eq!(json["tag"], "clean");
            assert_eq!(json["prev"], "hit1");
            assert!(
                resp_out
                    .logs
                    .iter()
                    .any(|l| l.contains("cleaned feed on OpenWrt"))
            );
        } else {
            assert_eq!(json["ads"], serde_json::json!(["banner"]));
            assert!(json.get("tag").is_none());
        }

        // 4. Infinite-loop script is terminated cleanly by Boa loop limit without hanging
        let hang_out = engine.eval_http_response(
            &HttpRequestEnvelope {
                method: "GET".to_owned(),
                url: "https://evil.example.com/hang".to_owned(),
                headers: BTreeMap::new(),
                body: String::new(),
            },
            HttpResponseEnvelope {
                status: 200,
                headers: BTreeMap::new(),
                body: "orig".to_owned(),
                body_base64: None,
            },
        );
        assert_eq!(hang_out.response.body, "orig");
        assert!(engine.stats().script_errors >= 1);
    }

    #[test]
    fn kv_store_is_isolated_per_plugin_and_enforces_caps_and_strips_reject_url_query() {
        let src_a = r"
#!name = Plugin Alpha
[Rewrite]
^https://track\.example\.com/pixel reject
[Script]
http-request ^https://a\.example\.com/ script-path=https://s.test/a.js, tag=Alpha
";
        let src_b = r"
#!name = Plugin Beta
[Script]
http-request ^https://b\.example\.com/ script-path=https://s.test/b.js, tag=Beta
";
        let m_a = parse_plugin(src_a, None, None).unwrap();
        let id_a = m_a.id.clone();
        let mut inst_a = InstalledPlugin::new(m_a, 1);
        inst_a.script_cache.insert(
            "https://s.test/a.js".to_owned(),
            r#"
$persistentStore.write("alpha-secret", "token");
var tooBig = $persistentStore.write("x".repeat(20000), "oversized");
for (var i = 0; i < 100; i++) { console.log("line-" + i); }
$done({ response: { status: 200, body: String(tooBig) } });
"#
            .to_owned(),
        );

        let m_b = parse_plugin(src_b, None, None).unwrap();
        let id_b = m_b.id.clone();
        assert_ne!(id_a, id_b);
        let mut inst_b = InstalledPlugin::new(m_b, 2);
        inst_b.script_cache.insert(
            "https://s.test/b.js".to_owned(),
            r#"
var leaked = $persistentStore.read("token");
$done({ response: { status: 200, body: leaked === null ? "isolated" : leaked } });
"#
            .to_owned(),
        );

        let engine = PluginEngine::new(DeviceRole::OpenWrt);
        engine.apply_plugins(&[inst_a, inst_b], false);

        // Plugin Alpha writes key, oversized value is rejected, logs are capped at MAX_SCRIPT_LOG_COUNT.
        let res_a = engine.eval_http_request(get("https://a.example.com/run"));
        if cfg!(feature = "plugin-js") {
            assert!(matches!(
                res_a.action,
                PluginRequestAction::ShortCircuit { ref response } if response.body == "false"
            ));
            assert!(res_a.logs.len() <= MAX_SCRIPT_LOG_COUNT);
            assert_eq!(
                engine.kv_get_scoped(&id_a, "token").as_deref(),
                Some("alpha-secret")
            );
        } else {
            assert!(matches!(res_a.action, PluginRequestAction::Continue { .. }));
            assert_eq!(engine.kv_get_scoped(&id_a, "token"), None);
            assert!(engine.kv_set_scoped(&id_a, "token", "alpha".to_owned()));
        }

        assert_eq!(engine.kv_get_scoped(&id_a, "oversized"), None);

        // Plugin Beta cannot read Plugin Alpha's key.
        let res_b = engine.eval_http_request(get("https://b.example.com/run"));
        if cfg!(feature = "plugin-js") {
            assert!(matches!(
                res_b.action,
                PluginRequestAction::ShortCircuit { ref response } if response.body == "isolated"
            ));
        } else {
            assert!(matches!(res_b.action, PluginRequestAction::Continue { .. }));
            assert_eq!(engine.kv_get_scoped(&id_b, "token"), None);
        }

        // Per-plugin max key cap is enforced.
        for i in 0..MAX_KV_KEYS_PER_PLUGIN {
            assert!(engine.kv_set_scoped(&id_b, &format!("k{i}"), "v".to_owned()));
        }
        assert!(
            !engine.kv_set_scoped(&id_b, "overflow_key", "v".to_owned()),
            "writing past MAX_KV_KEYS_PER_PLUGIN must be rejected"
        );

        // Reject rewrite strips query string and fragment before logging.
        let rej = engine.eval_http_request(HttpRequestEnvelope {
            method: "GET".to_owned(),
            url: "https://track.example.com/pixel?token=SUPER_SECRET#frag".to_owned(),
            headers: BTreeMap::new(),
            body: String::new(),
        });
        assert!(matches!(rej.action, PluginRequestAction::RejectConnection));
        let logs = engine.recent_logs(10);
        let last_msg = &logs.last().unwrap().message;
        assert!(
            last_msg.contains("https://track.example.com/pixel"),
            "{last_msg}"
        );
        assert!(
            !last_msg.contains("SUPER_SECRET"),
            "query string leaked into log: {last_msg}"
        );
        assert!(
            !last_msg.contains("#frag"),
            "fragment leaked into log: {last_msg}"
        );
    }

    fn engine_with(src: &str) -> PluginEngine {
        let manifest = parse_plugin(src, None, None).expect("parse");
        let engine = PluginEngine::new(DeviceRole::OpenWrt);
        engine.apply_plugins(&[InstalledPlugin::new(manifest, 1)], false);
        engine
    }

    fn get(url: &str) -> HttpRequestEnvelope {
        let mut headers = BTreeMap::new();
        headers.insert("Host".to_owned(), "a.example".to_owned());
        HttpRequestEnvelope {
            method: "GET".to_owned(),
            url: url.to_owned(),
            headers,
            body: String::new(),
        }
    }

    #[test]
    fn rewrites_follow_surge_semantics_and_return_real_bytes() {
        let engine = engine_with(
            "#!name=Sem\n[URL Rewrite]\n^https://a\\.example/v1/(\\w+) https://b.example:8443/v2/$1_x header\n^https://a\\.example/img reject-img\n[Map Local]\n^https://a\\.example/b64 data=\"eyJhIjoxfQ==\" data-type=base64\n",
        );
        // `header`: the request continues to the new URL with a matching Host header.
        let out = engine.eval_http_request(get("https://a.example/v1/feed"));
        let PluginRequestAction::Continue { request } = out.action else {
            panic!("expected continue, got {:?}", out.action);
        };
        assert_eq!(request.url, "https://b.example:8443/v2/feed_x");
        assert_eq!(
            request.headers.get("Host").map(String::as_str),
            Some("b.example:8443")
        );

        let out = engine.eval_http_request(get("https://a.example/img"));
        let PluginRequestAction::ShortCircuit { response } = out.action else {
            panic!("expected short-circuit");
        };
        assert_eq!(response.body, "");
        let gif = base64::engine::general_purpose::STANDARD
            .decode(response.body_base64.expect("binary body"))
            .expect("base64");
        assert!(gif.starts_with(b"GIF8"), "{gif:?}");

        let out = engine.eval_http_request(get("https://a.example/b64"));
        let PluginRequestAction::ShortCircuit { response } = out.action else {
            panic!("expected short-circuit");
        };
        assert_eq!(response.body_base64.as_deref(), Some("eyJhIjoxfQ=="));
    }

    #[test]
    fn leaf_certificates_offer_h2_and_bounded_validity() {
        let ca = MitmCaAuthority::generate("Lave Test CA", 1_700_000_000_000).expect("gen ca");
        let leaf = ca
            .issue_leaf_server_config("api.example.com")
            .expect("leaf");
        assert_eq!(leaf.alpn_protocols, [b"h2".to_vec(), b"http/1.1".to_vec()]);
        let (from, to) = validity_from_now(LEAF_VALIDITY_DAYS);
        assert!((to - from).whole_days() <= 398);
        let (from, to) = validity_from_now(CA_VALIDITY_DAYS);
        assert!((to - from).whole_days() >= 3650);
    }

    #[cfg(feature = "plugin-js")]
    #[test]
    fn binary_body_large_payload_and_header_injection_sanitization() {
        let plugin_src = r#"
#!name = Binary & Header Safety
[Rewrite]
^https://hdr\.example/ header-replace X-Clean ok-once
^https://inj\.example/ header-add X-Safe "good\r\nEvil: injected"
[Script]
http-response ^https://bin\.example/ script-path=https://s.example/bin.js, requires-body=true, binary-body-mode=true, max-size=524288, tag=bigbin
[MITM]
hostname = bin.example
"#;
        let manifest = parse_plugin(
            plugin_src,
            None,
            Some(lave_core::plugin::PluginFormat::Loon),
        )
        .expect("parse");
        let mut installed = InstalledPlugin::new(manifest, 10);
        installed.script_cache.insert(
            "https://s.example/bin.js".to_owned(),
            r#"
                var bytes = new Uint8Array($response.bodyBytes);
                bytes[0] = 0xAA;
                bytes[bytes.length - 1] = 0xBB;
                $done({ bodyBytes: bytes.buffer, headers: { "X-Out": "ok\r\nX-Injected: bad", "Bad\r\nKey": "nope" } });
            "#
            .to_owned(),
        );

        let engine = PluginEngine::new(DeviceRole::OpenWrt);
        let mut bundle = PluginSyncBundle::default();
        bundle.plugins.push(installed);
        bundle.mitm_enabled = false;
        bundle.seal();
        engine.apply_bundle(&bundle, false);
        // `mitm_enabled: false` in bundle must disable MITM even when CA is present.
        let ca = MitmCaAuthority::generate("Test CA", 1_700_000_000_000).expect("ca");
        engine.set_mitm_ca(Some(Arc::new(ca)));
        assert!(!engine.should_mitm_host("bin.example"));
        engine.set_mitm_enabled(true);
        assert!(engine.should_mitm_host("bin.example"));

        // 4-token header-replace must replace once (not double the value).
        let mut req = get("https://hdr.example/test");
        req.headers.insert("X-Clean".to_owned(), "old".to_owned());
        let out = engine.eval_http_request(req);
        let PluginRequestAction::Continue { request } = out.action else {
            panic!("expected continue");
        };
        assert_eq!(
            request.headers.get("X-Clean").map(String::as_str),
            Some("ok-once")
        );

        // 256 KiB binary payload (> old 183 KiB JS loop limit) completes cleanly via native codec.
        let payload = vec![0x42u8; 256 * 1024];
        let b64 = base64::engine::general_purpose::STANDARD.encode(&payload);
        let resp = HttpResponseEnvelope {
            status: 200,
            headers: BTreeMap::new(),
            body: String::new(),
            body_base64: Some(b64),
        };
        let eval = engine.eval_http_response(&get("https://bin.example/pb"), resp);
        assert!(
            !eval.logs.iter().any(|l| l.contains("error")),
            "unexpected script error logs: {:?}",
            eval.logs
        );
        let out_bytes = base64::engine::general_purpose::STANDARD
            .decode(eval.response.body_base64.expect("binary output"))
            .expect("decode");
        assert_eq!(out_bytes.len(), 256 * 1024);
        assert_eq!(out_bytes[0], 0xAA);
        assert_eq!(out_bytes[out_bytes.len() - 1], 0xBB);
        assert_eq!(
            eval.response.headers.get("X-Out").map(String::as_str),
            Some("okX-Injected: bad")
        );
        assert!(!eval.response.headers.keys().any(|k| k.contains('\r')));
    }
}
