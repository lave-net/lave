//! 织渡 account binding for `laved` — the router-side twin of the Apple app's
//! `ZhiduAccountController`: sign in once (password login or a `lave://account?…` connect link),
//! browse every airport (collection) and Rule Library scheme of the account, switch the node
//! subscription to any published airport, and overlay another airport's / scheme's rules onto the
//! current nodes (`lave_core::mix_rule_overlay`, re-applied on every refresh).
//!
//! The read-only account token lives only in a root-only `0600` state file (never in UCI, logs or
//! API responses); delivery links with tokens are never returned to the UI either.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use lave_core::{DEFAULT_ZHIDU_WORKBENCH_ORIGIN, RuleOverlayInfo};
use serde::{Deserialize, Serialize};

use crate::api::{ApiContext, HttpRequest, HttpResponse, locked};
use crate::fetch::{JsonPost, Route, origin_of, parse_url};
use crate::subscription::{SubKind, now_ms};

/// Every account endpoint lives under this prefix (mirrors the app's path guard).
pub const ACCOUNT_API_PREFIX: &str = "/api/lave/account/";
/// Legacy account API prefix retained for backward compatibility with older 织渡 deployments.
pub const LEGACY_ACCOUNT_API_PREFIX: &str = "/api/wayline/account/";

fn is_account_api_path(path: &str) -> bool {
    path.starts_with(ACCOUNT_API_PREFIX) || path.starts_with(LEGACY_ACCOUNT_API_PREFIX)
}
const MAX_CATALOG_BYTES: usize = 2 << 20;
const MAX_OVERLAY_BYTES: usize = 8 << 20;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CatalogUsage {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: u64,
}

/// One airport of the account (`/api/lave/account/catalog` → `collections[]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CatalogCollection {
    pub id: String,
    pub name: String,
    pub published: bool,
    pub has_unpublished_changes: bool,
    pub health_status: String,
    pub current_release_id: Option<String>,
    pub node_count: Option<u64>,
    pub policy_count: Option<u64>,
    pub service_rule_set_count: Option<u64>,
    pub custom_rule_count: Option<u64>,
    pub updated_at: Option<String>,
    pub last_refresh_at: Option<String>,
    /// Tokenized public delivery link (`https://sub.zhidu.app/s/<token>/lave.json`). Secret.
    pub lave_url: Option<String>,
    /// Legacy name of the same link. 织渡 sends it next to `laveUrl`, so it can't be a serde
    /// alias (both keys at once is a duplicate-field error); [`parse_catalog`] folds it into
    /// `lave_url` when that is missing. Never written back out.
    #[serde(rename = "waylineUrl", skip_serializing)]
    pub wayline_url: Option<String>,
    pub profile_api_path: String,
    pub usage: Option<CatalogUsage>,
}

/// One Rule Library scheme (`ruleSchemes[]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CatalogRuleScheme {
    pub id: String,
    pub name: String,
    pub origin_collection_id: Option<String>,
    pub latest_version: i64,
    pub graph_sha256: String,
    pub service_count: u64,
    pub rule_count: u64,
    pub group_count: u64,
    pub updated_at: String,
    pub rules_api_path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CatalogAccount {
    pub name: String,
    pub workbench_origin: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Catalog {
    pub schema_version: u32,
    pub account: CatalogAccount,
    pub fetched_at: String,
    pub collections: Vec<CatalogCollection>,
    pub rule_schemes: Vec<CatalogRuleScheme>,
}

/// The active rule overlay and where to (re-)download it from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OverlaySpec {
    pub info: RuleOverlayInfo,
    /// Account API path (`/api/lave/account/…`), fetched with the account token.
    pub api_path: String,
    /// Public delivery link of a collection overlay (no token needed); preferred when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
}

/// Persisted account binding (`<state_dir>/zhidu-account.json`, mode `0600`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AccountState {
    pub origin: String,
    pub token: String,
    pub account_name: String,
    pub expires_at: Option<String>,
    pub connected_at_ms: u64,
    pub catalog: Option<Catalog>,
    pub catalog_ok_ms: u64,
    pub last_error: Option<String>,
    pub auth_expired: bool,
    pub overlay: Option<OverlaySpec>,
}

impl AccountState {
    fn collection(&self, id: &str) -> Option<&CatalogCollection> {
        self.catalog
            .as_ref()?
            .collections
            .iter()
            .find(|c| c.id == id)
    }

    fn scheme(&self, id: &str) -> Option<&CatalogRuleScheme> {
        self.catalog
            .as_ref()?
            .rule_schemes
            .iter()
            .find(|s| s.id == id)
    }

    /// Full account-API URL of a collection profile (used when it has no public delivery link).
    fn account_url(&self, api_path: &str) -> Option<String> {
        account_api_url(&self.origin, api_path)
    }

    /// The node-subscription link that selecting `c` installs.
    fn subscription_url_for(&self, c: &CatalogCollection) -> Option<String> {
        c.lave_url
            .as_deref()
            .filter(|u| parse_url(u).is_ok())
            .map(str::to_owned)
            .or_else(|| self.account_url(&c.profile_api_path))
    }

    /// Which airport of the account the node subscription currently points at.
    pub fn active_collection_id(&self, nodes_url: &str) -> Option<String> {
        if nodes_url.is_empty() {
            return None;
        }
        let catalog = self.catalog.as_ref()?;
        catalog
            .collections
            .iter()
            .find(|c| {
                c.lave_url.as_deref() == Some(nodes_url)
                    || self.account_url(&c.profile_api_path).as_deref() == Some(nodes_url)
            })
            .map(|c| c.id.clone())
    }
}

/// Shared, persisted account state.
#[derive(Debug)]
pub struct ZhiduAccountHub {
    state: Mutex<Option<AccountState>>,
    path: Option<PathBuf>,
    overlay_cache_path: Option<PathBuf>,
    /// In-memory overlay copy when there is no state dir (demo) or the file is unreadable.
    overlay_cache: Mutex<Option<(String, Vec<u8>)>>,
}

impl ZhiduAccountHub {
    pub fn new(cfg: &crate::config::RouterConfig) -> Self {
        let dir = cfg.state_dir();
        let path = dir.as_ref().map(|d| d.join("zhidu-account.json"));
        let state = path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<AccountState>(&b).ok())
            .filter(|s| !s.token.is_empty() && normalize_origin(&s.origin).is_ok());
        Self {
            state: Mutex::new(state),
            path,
            overlay_cache_path: dir.map(|d| d.join("zhidu-overlay.json")),
            overlay_cache: Mutex::new(None),
        }
    }

    pub fn snapshot(&self) -> Option<AccountState> {
        locked(&self.state).clone()
    }

    pub fn overlay(&self) -> Option<OverlaySpec> {
        locked(&self.state).as_ref().and_then(|s| s.overlay.clone())
    }

    /// Mutates the binding (no-op when signed out) and persists it.
    pub fn update(&self, f: impl FnOnce(&mut AccountState)) -> Option<AccountState> {
        let snap = {
            let mut guard = locked(&self.state);
            let s = guard.as_mut()?;
            f(s);
            s.clone()
        };
        self.persist(Some(&snap));
        Some(snap)
    }

    pub fn replace(&self, state: AccountState) {
        self.persist(Some(&state));
        *locked(&self.state) = Some(state);
    }

    pub fn clear(&self) {
        *locked(&self.state) = None;
        *locked(&self.overlay_cache) = None;
        self.persist(None);
        if let Some(p) = self.overlay_cache_path.as_ref() {
            let _ = std::fs::remove_file(p);
        }
    }

    fn persist(&self, state: Option<&AccountState>) {
        let Some(path) = self.path.as_ref() else {
            return;
        };
        let res = match state {
            Some(s) => serde_json::to_vec_pretty(s)
                .map_err(std::io::Error::other)
                .and_then(|b| crate::api::write_atomic(path, &b)),
            None => match std::fs::remove_file(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                other => other,
            },
        };
        if let Err(e) = res {
            eprintln!("laved: warning: failed to persist 织渡 account state: {e}");
        }
    }

    /// `Authorization` for `url` when it is an account-API link of the bound account.
    pub fn bearer_for(&self, url: &str) -> Option<(String, String)> {
        let guard = locked(&self.state);
        let s = guard.as_ref()?;
        let target = parse_url(url).ok()?;
        let origin = origin_of(url)?;
        (origin == s.origin && is_account_api_path(&target.path))
            .then(|| (s.origin.clone(), s.token.clone()))
    }

    fn cache_overlay(&self, key: &str, bytes: &[u8]) {
        *locked(&self.overlay_cache) = Some((key.to_owned(), bytes.to_vec()));
        if let Some(p) = self.overlay_cache_path.as_ref() {
            let doc = serde_json::json!({ "key": key, "content": String::from_utf8_lossy(bytes) });
            if let Ok(b) = serde_json::to_vec(&doc) {
                let _ = crate::api::write_atomic(p, &b);
            }
        }
    }

    fn cached_overlay(&self, key: &str) -> Option<Vec<u8>> {
        if let Some((k, b)) = locked(&self.overlay_cache).as_ref()
            && k == key
        {
            return Some(b.clone());
        }
        let raw = std::fs::read(self.overlay_cache_path.as_ref()?).ok()?;
        let doc: serde_json::Value = serde_json::from_slice(&raw).ok()?;
        (doc.get("key")?.as_str()? == key)
            .then(|| doc.get("content")?.as_str().map(|c| c.as_bytes().to_vec()))?
    }
}

fn allow_insecure_zhidu_loopback_env() -> bool {
    std::env::var("LAVE_ALLOW_INSECURE_ZHIDU_LOOPBACK")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

/// `https://host[:port]` (rejecting loopback, private, and reserved IPs in production).
/// `http://localhost` / `http://127.0.0.1` are only accepted under `#[cfg(test)]` or when
/// `LAVE_ALLOW_INSECURE_ZHIDU_LOOPBACK=1` is explicitly set. Empty input means the official workbench.
pub fn normalize_origin(raw: &str) -> Result<String, String> {
    normalize_origin_with_loopback(raw, cfg!(test) || allow_insecure_zhidu_loopback_env())
}

fn normalize_origin_with_loopback(
    raw: &str,
    allow_insecure_loopback: bool,
) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(DEFAULT_ZHIDU_WORKBENCH_ORIGIN.to_owned());
    }
    let invalid = || "织渡地址无效，请输入 https://app.zhidu.app 或有效的 HTTPS 地址。".to_owned();
    let parsed = parse_url(trimmed).map_err(|_| invalid())?;
    if parsed.path != "/" || trimmed.contains(['?', '#']) {
        return Err(invalid());
    }
    let host = parsed.host.trim_end_matches('.');
    let is_dev_loopback = host == "localhost" || host == "127.0.0.1";
    if is_dev_loopback {
        if !allow_insecure_loopback {
            return Err(invalid());
        }
        return origin_of(trimmed).ok_or_else(invalid);
    }
    if !parsed.https
        || host.ends_with(".internal")
        || host
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("local"))
        || host.ends_with(".localhost")
    {
        return Err(invalid());
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>()
        && crate::fetch::is_blocked_private_ip(ip)
    {
        return Err(invalid());
    }
    origin_of(trimmed).ok_or_else(invalid)
}

/// Joins an account API `path` onto `origin`, refusing anything outside the account prefix.
pub fn account_api_url(origin: &str, path: &str) -> Option<String> {
    (is_account_api_path(path)
        && !path.contains("..")
        && !path.contains(['?', '#', ' ', '\\', '@']))
    .then(|| format!("{origin}{path}"))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
                if let Some(v) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    out.push(v);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses 织渡's connect link `lave://account?origin=…&token=…&account=…`
/// (also accepting legacy `wayline://account?…` links).
pub fn parse_connect_link(link: &str) -> Result<(String, String, Option<String>), String> {
    parse_connect_link_with_loopback(link, cfg!(test) || allow_insecure_zhidu_loopback_env())
}

fn parse_connect_link_with_loopback(
    link: &str,
    allow_insecure_loopback: bool,
) -> Result<(String, String, Option<String>), String> {
    let link = link.trim();
    let query = link
        .strip_prefix("lave://account?")
        .or_else(|| link.strip_prefix("lave://account/?"))
        .or_else(|| link.strip_prefix("wayline://account?"))
        .or_else(|| link.strip_prefix("wayline://account/?"))
        .ok_or("请粘贴织渡「连接 Lave 账号」生成的 lave://account 链接。")?;
    let (mut origin, mut token, mut name) = (String::new(), String::new(), None);
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let v = percent_decode(v);
        match k {
            "origin" => origin = v,
            "token" => token = v,
            "account" if !v.trim().is_empty() => name = Some(v.trim().chars().take(48).collect()),
            _ => {}
        }
    }
    let origin = normalize_origin_with_loopback(&origin, allow_insecure_loopback)?;
    validate_token(&token)?;
    Ok((origin, token, name))
}

fn validate_token(token: &str) -> Result<(), String> {
    let ok = (20..=2048).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err("连接链接中的账号令牌无效，请在织渡重新生成。".to_owned())
    }
}

/// Failure of an account API call.
#[derive(Debug)]
pub enum AccountError {
    Unauthorized,
    Other(String),
}

impl AccountError {
    pub fn message(&self) -> String {
        match self {
            Self::Unauthorized => {
                "织渡账号授权已失效（可能已改密码或过期），请重新连接账号。".to_owned()
            }
            Self::Other(m) => m.clone(),
        }
    }
}

fn server_message(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let e = v.get("error")?;
    e.get("message")
        .and_then(serde_json::Value::as_str)
        .or_else(|| e.as_str())
        .map(|m| m.chars().take(200).collect())
}

async fn authed_get(
    route: &Route,
    origin: &str,
    token: &str,
    path: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, AccountError> {
    let url = account_api_url(origin, path)
        .ok_or_else(|| AccountError::Other("织渡返回了不受信任的接口路径。".to_owned()))?;
    let mut route = route.clone();
    route.if_none_match = None;
    route.bearer = Some((origin.to_owned(), token.to_owned()));
    route.send_lave_capabilities = true;
    let resp = crate::fetch::request(&url, &route, max_bytes, None, true)
        .await
        .map_err(|e| AccountError::Other(format!("未能连接到织渡服务器：{e}")))?;
    match resp.status {
        200..=299 if !resp.body.is_empty() => Ok(resp.body),
        200..=299 => Err(AccountError::Other("织渡返回了空响应。".to_owned())),
        401 | 403 => Err(AccountError::Unauthorized),
        s => Err(AccountError::Other(
            server_message(&resp.body).unwrap_or_else(|| format!("织渡服务返回 HTTP {s}。")),
        )),
    }
}

pub async fn fetch_catalog(
    route: &Route,
    origin: &str,
    token: &str,
) -> Result<Catalog, AccountError> {
    let body = authed_get(
        route,
        origin,
        token,
        "/api/lave/account/catalog",
        MAX_CATALOG_BYTES,
    )
    .await?;
    parse_catalog(&body).map_err(|_| {
        AccountError::Other("织渡返回的账号目录格式暂不兼容，请确认服务端已更新。".to_owned())
    })
}

/// Decodes a catalog, taking a collection's legacy `waylineUrl` when it has no `laveUrl`.
fn parse_catalog(body: &[u8]) -> serde_json::Result<Catalog> {
    let mut catalog = serde_json::from_slice::<Catalog>(body)?;
    for c in &mut catalog.collections {
        let legacy = c.wayline_url.take();
        if c.lave_url.is_none() {
            c.lave_url = legacy;
        }
    }
    Ok(catalog)
}

#[derive(Deserialize)]
struct LoginResponse {
    ok: Option<bool>,
    token: Option<String>,
    #[serde(rename = "expiresAt")]
    expires_at: Option<String>,
    account: Option<LoginAccount>,
}

#[derive(Deserialize)]
struct LoginAccount {
    name: Option<String>,
}

/// `POST <origin>/api/lave/auth/login` → read-only account token.
pub async fn login(
    route: &Route,
    origin: &str,
    username: &str,
    password: &str,
) -> Result<(String, Option<String>, Option<String>), String> {
    let body = serde_json::to_vec(&serde_json::json!({
        "username": username.trim(),
        "password": password,
    }))
    .map_err(|e| e.to_string())?;
    let mut route = route.clone();
    route.if_none_match = None;
    route.bearer = None;
    route.send_lave_capabilities = true;
    let resp = crate::fetch::request(
        &format!("{origin}/api/lave/auth/login"),
        &route,
        64 * 1024,
        Some(&JsonPost { body }),
        true,
    )
    .await
    .map_err(|e| format!("未能连接到织渡服务器：{e}"))?;
    let parsed: Option<LoginResponse> = serde_json::from_slice(&resp.body).ok();
    match parsed {
        Some(LoginResponse {
            ok: Some(true),
            token: Some(token),
            expires_at,
            account,
        }) if (200..300).contains(&resp.status) && validate_token(&token).is_ok() => Ok((
            token,
            account
                .and_then(|a| a.name)
                .filter(|n| !n.trim().is_empty()),
            expires_at,
        )),
        _ => Err(server_message(&resp.body)
            .unwrap_or_else(|| format!("登录失败（HTTP {}）。", resp.status))),
    }
}

/// Downloads the overlay source (falls back to the last good copy on transient failures).
pub async fn fetch_overlay(
    ctx: &ApiContext,
    route: &Route,
    spec: &OverlaySpec,
) -> Result<Vec<u8>, String> {
    let key = format!("{}:{}", spec.info.source_type, spec.info.source_id);
    let state = ctx
        .zhidu
        .snapshot()
        .ok_or("规则混搭需要已连接的织渡账号，请重新连接或取消混搭。")?;
    let mut fresh: Result<Vec<u8>, String> = Err(String::new());
    if let Some(url) = spec.public_url.as_deref() {
        let mut r = route.clone();
        r.if_none_match = None;
        r.bearer = None;
        r.send_lave_capabilities = true;
        fresh = crate::fetch::fetch(url, &r, MAX_OVERLAY_BYTES)
            .await
            .map(|f| f.body);
    }
    if fresh.is_err() {
        fresh = authed_get(
            route,
            &state.origin,
            &state.token,
            &spec.api_path,
            MAX_OVERLAY_BYTES,
        )
        .await
        .map_err(|e| {
            if matches!(e, AccountError::Unauthorized) {
                ctx.zhidu.update(|s| s.auth_expired = true);
            }
            e.message()
        });
    }
    match fresh {
        Ok(bytes) => {
            ctx.zhidu.cache_overlay(&key, &bytes);
            Ok(bytes)
        }
        Err(e) => ctx
            .zhidu
            .cached_overlay(&key)
            .ok_or_else(|| format!("规则混搭来源「{}」下载失败：{e}", spec.info.source_name)),
    }
}

/// JSON for the `LuCI` / `WebUI` account card. Never includes the token or tokenized links.
pub fn status_json(ctx: &ApiContext) -> serde_json::Value {
    let nodes = ctx.subs.slot(SubKind::Nodes);
    let Some(s) = ctx.zhidu.snapshot() else {
        return serde_json::json!({
            "ok": true,
            "connected": false,
            "defaultOrigin": DEFAULT_ZHIDU_WORKBENCH_ORIGIN,
        });
    };
    let active = s.active_collection_id(&nodes.url);
    let catalog = s.catalog.clone().unwrap_or_default();
    let collections: Vec<serde_json::Value> = catalog
        .collections
        .iter()
        .map(|c| {
            serde_json::json!({
                "id": c.id,
                "name": c.name,
                "published": c.published,
                "hasUnpublishedChanges": c.has_unpublished_changes,
                "healthStatus": c.health_status,
                "nodeCount": c.node_count,
                "policyCount": c.policy_count,
                "serviceRuleSetCount": c.service_rule_set_count,
                "customRuleCount": c.custom_rule_count,
                "updatedAt": c.updated_at,
                "lastRefreshAt": c.last_refresh_at,
                "usage": c.usage,
                "hasPublicUrl": c.lave_url.is_some(),
                "active": active.as_deref() == Some(c.id.as_str()),
            })
        })
        .collect();
    let schemes: Vec<serde_json::Value> = catalog
        .rule_schemes
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.id,
                "name": r.name,
                "originCollectionId": r.origin_collection_id,
                "latestVersion": r.latest_version,
                "serviceCount": r.service_count,
                "ruleCount": r.rule_count,
                "groupCount": r.group_count,
                "updatedAt": r.updated_at,
            })
        })
        .collect();
    serde_json::json!({
        "ok": true,
        "connected": true,
        "origin": s.origin,
        "accountName": if catalog.account.name.is_empty() { s.account_name.clone() } else { catalog.account.name.clone() },
        "expiresAt": s.expires_at,
        "connectedAtMs": s.connected_at_ms,
        "catalogOkMs": s.catalog_ok_ms,
        "fetchedAt": catalog.fetched_at,
        "authExpired": s.auth_expired,
        "lastError": s.last_error,
        "collections": collections,
        "ruleSchemes": schemes,
        "activeCollectionId": active,
        "overlay": s.overlay.as_ref().map(|o| &o.info),
        "nodesLinked": !nodes.url.is_empty(),
        "nodesUpdating": nodes.updating,
        "nodesLastError": nodes.meta.last_error,
    })
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct ConnectReq {
    origin: String,
    username: String,
    password: String,
    link: String,
    token: String,
    account_name: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct SelectReq {
    collection_id: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct OverlayReq {
    source_type: String,
    source_id: String,
    clear: bool,
}

fn ok_with(ctx: &ApiContext, note: impl Into<String>) -> HttpResponse {
    let mut status = status_json(ctx);
    if let Some(obj) = status.as_object_mut() {
        obj.insert("note".to_owned(), note.into().into());
    }
    HttpResponse::json(200, &status)
}

/// Signs in (password or connect link), fetches the catalog and persists the binding.
async fn connect(req: &HttpRequest, ctx: &Arc<ApiContext>) -> HttpResponse {
    let Ok(p) = serde_json::from_slice::<ConnectReq>(&req.body) else {
        return HttpResponse::error(400, "invalid JSON payload");
    };
    let route = crate::api::fetch_route(ctx);
    let allow_loopback = ctx
        .allow_private_fetch
        .load(std::sync::atomic::Ordering::Relaxed)
        || allow_insecure_zhidu_loopback_env();
    let (origin, token, mut name, expires_at) = if !p.link.trim().is_empty() {
        match parse_connect_link_with_loopback(&p.link, allow_loopback) {
            Ok((o, t, n)) => (o, t, n, None),
            Err(e) => return HttpResponse::error(400, e),
        }
    } else if !p.token.trim().is_empty() {
        let origin = match normalize_origin_with_loopback(&p.origin, allow_loopback) {
            Ok(o) => o,
            Err(e) => return HttpResponse::error(400, e),
        };
        let token = p.token.trim().to_owned();
        if let Err(e) = validate_token(&token) {
            return HttpResponse::error(400, e);
        }
        let name = Some(p.account_name.trim().to_owned()).filter(|n| !n.is_empty());
        (origin, token, name, None)
    } else {
        let origin = match normalize_origin_with_loopback(&p.origin, allow_loopback) {
            Ok(o) => o,
            Err(e) => return HttpResponse::error(400, e),
        };
        if p.password.is_empty() || p.password.len() > 128 || p.username.trim().len() > 254 {
            return HttpResponse::error(400, "请输入织渡账号与密码。");
        }
        match login(&route, &origin, &p.username, &p.password).await {
            Ok((token, n, exp)) => (
                origin,
                token,
                n.or_else(|| Some(p.username.trim().to_owned()).filter(|u| !u.is_empty())),
                exp,
            ),
            Err(e) => return HttpResponse::error(400, e),
        }
    };
    let catalog = match fetch_catalog(&route, &origin, &token).await {
        Ok(c) => c,
        Err(e) => return HttpResponse::error(400, e.message()),
    };
    if !catalog.account.name.trim().is_empty() {
        name = Some(catalog.account.name.trim().to_owned());
    }
    let counts = (catalog.collections.len(), catalog.rule_schemes.len());
    let account_name = name.unwrap_or_else(|| "织渡账号".to_owned());
    // Re-connecting the same account keeps an active overlay; a different account resets it.
    let keep_overlay = ctx
        .zhidu
        .snapshot()
        .filter(|s| s.origin == origin && s.account_name == account_name)
        .and_then(|s| s.overlay);
    ctx.zhidu.replace(AccountState {
        origin,
        token,
        account_name: account_name.clone(),
        expires_at,
        connected_at_ms: now_ms(),
        catalog: Some(catalog),
        catalog_ok_ms: now_ms(),
        last_error: None,
        auth_expired: false,
        overlay: keep_overlay,
    });
    ok_with(
        ctx,
        format!(
            "已连接织渡账号「{account_name}」（{} 个机场 · {} 套规则方案）",
            counts.0, counts.1
        ),
    )
}

/// Re-downloads the catalog; marks the binding expired on `401`.
pub async fn refresh_catalog(ctx: &ApiContext) -> Result<(), String> {
    let s = ctx.zhidu.snapshot().ok_or("尚未连接织渡账号")?;
    let route = crate::api::fetch_route(ctx);
    match fetch_catalog(&route, &s.origin, &s.token).await {
        Ok(catalog) => {
            ctx.zhidu.update(|st| {
                if !catalog.account.name.trim().is_empty() {
                    catalog.account.name.trim().clone_into(&mut st.account_name);
                }
                st.catalog = Some(catalog);
                st.catalog_ok_ms = now_ms();
                st.last_error = None;
                st.auth_expired = false;
            });
            Ok(())
        }
        Err(e) => {
            let msg = e.message();
            ctx.zhidu.update(|st| {
                st.auth_expired |= matches!(e, AccountError::Unauthorized);
                st.last_error = Some(msg.clone());
            });
            Err(msg)
        }
    }
}

async fn select(req: &HttpRequest, ctx: &Arc<ApiContext>) -> HttpResponse {
    let Ok(p) = serde_json::from_slice::<SelectReq>(&req.body) else {
        return HttpResponse::error(400, "invalid JSON payload");
    };
    if ctx.zhidu.snapshot().is_none() {
        return HttpResponse::error(400, "尚未连接织渡账号");
    }
    // Fresh catalog first: delivery links rotate when the user resets a token in 织渡.
    let _ = refresh_catalog(ctx).await;
    let Some(state) = ctx.zhidu.snapshot() else {
        return HttpResponse::error(400, "尚未连接织渡账号");
    };
    let Some(c) = state.collection(&p.collection_id).cloned() else {
        return HttpResponse::error(404, "账号中找不到这个机场，请先同步账号。");
    };
    if !c.published {
        return HttpResponse::error(400, "该机场尚未在织渡发布，请先在织渡完成首次检查并发布。");
    }
    let Some(url) = state.subscription_url_for(&c) else {
        return HttpResponse::error(400, "织渡没有返回这个机场的 Lave 配置地址。");
    };
    // Like the app: choosing an airport means its own nodes AND its own rules.
    let had_overlay = state.overlay.is_some();
    ctx.zhidu.update(|s| s.overlay = None);
    let settings = crate::api::SubSettings {
        url: Some(url),
        apply_now: true,
        force: true,
        clear_rules_sub: true,
        ..crate::api::SubSettings::default()
    };
    match crate::api::apply_subscription_settings(ctx, SubKind::Nodes, settings).await {
        Ok(_) => ok_with(
            ctx,
            if had_overlay {
                format!("正在切换至「{}」（已恢复该机场自己的规则）…", c.name)
            } else {
                format!("正在切换至「{}」…", c.name)
            },
        ),
        Err(resp) => resp,
    }
}

fn overlay(req: &HttpRequest, ctx: &Arc<ApiContext>) -> HttpResponse {
    let Ok(p) = serde_json::from_slice::<OverlayReq>(&req.body) else {
        return HttpResponse::error(400, "invalid JSON payload");
    };
    let Some(state) = ctx.zhidu.snapshot() else {
        return HttpResponse::error(400, "尚未连接织渡账号");
    };
    let nodes = ctx.subs.slot(SubKind::Nodes);
    let (spec, note) = if p.clear {
        if state.overlay.is_none() {
            return ok_with(ctx, "当前没有规则混搭");
        }
        (None, "已取消规则混搭，正在恢复机场自己的规则…".to_owned())
    } else {
        if nodes.url.is_empty() {
            return HttpResponse::error(400, "请先选择一个机场（节点来源），再套用规则。");
        }
        let spec = match p.source_type.as_str() {
            "ruleScheme" => {
                let Some(r) = state.scheme(&p.source_id) else {
                    return HttpResponse::error(404, "账号中找不到这套规则方案，请先同步账号。");
                };
                OverlaySpec {
                    info: RuleOverlayInfo {
                        source_type: "ruleScheme".to_owned(),
                        source_id: r.id.clone(),
                        source_name: r.name.clone(),
                        version: Some(r.latest_version),
                        sha256: Some(r.graph_sha256.clone()).filter(|h| !h.is_empty()),
                    },
                    api_path: r.rules_api_path.clone(),
                    public_url: None,
                }
            }
            "collection" => {
                let Some(c) = state.collection(&p.source_id) else {
                    return HttpResponse::error(404, "账号中找不到这个机场，请先同步账号。");
                };
                if !c.published {
                    return HttpResponse::error(400, "该机场尚未在织渡发布，无法借用它的规则。");
                }
                OverlaySpec {
                    info: RuleOverlayInfo {
                        source_type: "collection".to_owned(),
                        source_id: c.id.clone(),
                        source_name: format!("{} 规则", c.name),
                        version: None,
                        sha256: None,
                    },
                    api_path: c.profile_api_path.clone(),
                    public_url: c.lave_url.clone(),
                }
            }
            _ => return HttpResponse::error(400, "unknown overlay source"),
        };
        if account_api_url(&state.origin, &spec.api_path).is_none() {
            return HttpResponse::error(400, "织渡返回了不受信任的接口路径。");
        }
        let note = format!("正在把「{}」套用到当前节点…", spec.info.source_name);
        (Some(spec), note)
    };
    ctx.zhidu.update(|s| s.overlay = spec);
    if !nodes.url.is_empty() {
        crate::api::trigger_subscription_opts(ctx, SubKind::Nodes, true);
    }
    ok_with(ctx, note)
}

async fn disconnect(ctx: &Arc<ApiContext>) -> HttpResponse {
    let Some(state) = ctx.zhidu.snapshot() else {
        return ok_with(ctx, "未连接织渡账号");
    };
    let nodes = ctx.subs.slot(SubKind::Nodes);
    let needs_token = ctx.zhidu.bearer_for(&nodes.url).is_some();
    ctx.zhidu.clear();
    let mut note = "已退出织渡账号（软路由当前配置保留）".to_owned();
    if needs_token {
        // That link only works with the account token: stop refreshing it, keep the nodes.
        let settings = crate::api::SubSettings {
            url: Some(String::new()),
            ..crate::api::SubSettings::default()
        };
        if let Err(resp) =
            crate::api::apply_subscription_settings(ctx, SubKind::Nodes, settings).await
        {
            return resp;
        }
        note.push_str("；该机场只能通过账号读取，已停止自动更新");
    } else if state.overlay.is_some() && !nodes.url.is_empty() {
        crate::api::trigger_subscription_opts(ctx, SubKind::Nodes, true);
        note.push_str("；规则混搭已取消，正在恢复机场自己的规则");
    }
    ok_with(ctx, note)
}

/// `GET /api/v1/zhidu/account` and `POST /api/v1/zhidu/account/{connect,refresh,select,overlay,disconnect}`.
pub(crate) async fn handle(req: &HttpRequest, ctx: &Arc<ApiContext>, action: &str) -> HttpResponse {
    match (req.method.as_str(), action) {
        ("GET", "") => HttpResponse::json(200, &status_json(ctx)),
        ("POST", "connect" | "login") => connect(req, ctx).await,
        ("POST", "refresh") => match refresh_catalog(ctx).await {
            Ok(()) => ok_with(ctx, "已同步织渡账号的机场与规则方案"),
            Err(e) => HttpResponse::error(400, e),
        },
        ("POST", "select") => select(req, ctx).await,
        ("POST", "overlay") => overlay(req, ctx),
        ("POST", "disconnect") => disconnect(ctx).await,
        _ => HttpResponse::error(404, "unknown 织渡 account action"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 织渡 sends both `laveUrl` and the legacy `waylineUrl` on every collection (published or
    /// not); a serde alias would reject that object as a duplicate field and fail the catalog.
    #[test]
    fn catalog_accepts_lave_and_legacy_wayline_url_side_by_side() {
        let body = r#"{
            "schemaVersion": 1,
            "account": { "name": "owner", "workbenchOrigin": "https://app.zhidu.app" },
            "fetchedAt": "2026-12-07T07:54:00.000Z",
            "collections": [
                {
                    "id": "c1", "name": "ExampleProvider", "published": true,
                    "hasUnpublishedChanges": false, "healthStatus": "healthy",
                    "currentReleaseId": "release-1", "nodeCount": 91, "policyCount": 35,
                    "serviceRuleSetCount": 59, "customRuleCount": 0,
                    "updatedAt": "2026-12-07T06:38:29.943Z", "lastRefreshAt": null,
                    "laveUrl": "https://sub.zhidu.app/s/t1/lave.json",
                    "waylineUrl": "https://sub.zhidu.app/s/t1/wayline.json",
                    "profileApiPath": "/api/lave/account/collections/c1/lave.json",
                    "usage": { "upload": 1, "download": 2, "total": 3, "expire": 4 }
                },
                {
                    "id": "c2", "name": "ExampleBackup", "published": false,
                    "hasUnpublishedChanges": false, "healthStatus": "unknown",
                    "currentReleaseId": null, "nodeCount": null, "policyCount": null,
                    "serviceRuleSetCount": null, "customRuleCount": null,
                    "updatedAt": null, "lastRefreshAt": null,
                    "laveUrl": null, "waylineUrl": null,
                    "profileApiPath": "/api/lave/account/collections/c2/lave.json",
                    "usage": null
                }
            ],
            "ruleSchemes": []
        }"#;
        let catalog = parse_catalog(body.as_bytes()).expect("catalog must parse");
        assert_eq!(catalog.collections.len(), 2);
        assert_eq!(
            catalog.collections[0].lave_url.as_deref(),
            Some("https://sub.zhidu.app/s/t1/lave.json")
        );
        assert_eq!(catalog.collections[1].lave_url, None);
        assert!(catalog.collections.iter().all(|c| c.wayline_url.is_none()));
        let saved = serde_json::to_string(&catalog).unwrap();
        assert!(
            !saved.contains("waylineUrl"),
            "legacy link is never persisted"
        );

        // An older 织渡 that only sends `waylineUrl` still yields the delivery link.
        let legacy = parse_catalog(
            br#"{"collections":[{"id":"c3","waylineUrl":"https://sub.zhidu.app/s/t3/wayline.json"}]}"#,
        )
        .unwrap();
        assert_eq!(
            legacy.collections[0].lave_url.as_deref(),
            Some("https://sub.zhidu.app/s/t3/wayline.json")
        );
    }

    #[test]
    fn origins_are_https_only_except_local_dev() {
        assert_eq!(
            normalize_origin("").unwrap(),
            DEFAULT_ZHIDU_WORKBENCH_ORIGIN
        );
        assert_eq!(
            normalize_origin(" https://App.Zhidu.app/ ").unwrap(),
            "https://app.zhidu.app"
        );
        assert_eq!(
            normalize_origin("http://127.0.0.1:8787").unwrap(),
            "http://127.0.0.1:8787"
        );
        for bad in [
            "http://app.zhidu.app",
            "https://app.zhidu.app/path",
            "https://a.internal",
            "https://router.local",
            "https://192.168.1.1",
            "https://10.0.0.1",
            "https://169.254.169.254",
            "https://[::1]",
            "ftp://x",
            "https://u:p@x.com",
            "https://x.com?x=1",
        ] {
            assert!(normalize_origin(bad).is_err(), "{bad}");
        }
        // In production mode (allow_insecure_loopback = false), loopback is also refused.
        for prod_blocked in [
            "http://127.0.0.1:8787",
            "https://127.0.0.1:8787",
            "http://localhost:8787",
            "https://localhost",
        ] {
            assert!(
                normalize_origin_with_loopback(prod_blocked, false).is_err(),
                "production must block {prod_blocked}"
            );
        }
    }

    #[test]
    fn connect_links_parse_and_validate() {
        let tok = ["fixture", "claims", "sig_part-123"].join(".");
        let (o, t, n) = parse_connect_link(&format!(
            "lave://account?origin=https%3A%2F%2Fapp.zhidu.app&token={tok}&account=%E5%AE%B6"
        ))
        .unwrap();
        assert_eq!(o, "https://app.zhidu.app");
        assert_eq!(t, tok);
        assert_eq!(n.as_deref(), Some("家"));
        assert!(parse_connect_link("https://app.zhidu.app").is_err());
        assert!(
            parse_connect_link("lave://account?origin=https%3A%2F%2Fapp.zhidu.app&token=short")
                .is_err()
        );
        assert!(
            parse_connect_link(&format!(
                "lave://account?origin=http%3A%2F%2Fevil.com&token={tok}"
            ))
            .is_err()
        );
    }

    #[test]
    fn account_paths_and_active_collection() {
        assert_eq!(
            account_api_url("https://app.zhidu.app", "/api/lave/account/catalog").as_deref(),
            Some("https://app.zhidu.app/api/lave/account/catalog")
        );
        assert!(account_api_url("https://app.zhidu.app", "/api/admin").is_none());
        assert!(account_api_url("https://app.zhidu.app", "/api/lave/account/../x").is_none());

        let state = AccountState {
            origin: "https://app.zhidu.app".into(),
            token: "t".repeat(40),
            catalog: Some(Catalog {
                collections: vec![
                    CatalogCollection {
                        id: "a".into(),
                        published: true,
                        lave_url: Some("https://sub.zhidu.app/s/aaa/lave.json".into()),
                        profile_api_path: "/api/lave/account/collections/a/lave.json".into(),
                        ..CatalogCollection::default()
                    },
                    CatalogCollection {
                        id: "b".into(),
                        published: true,
                        lave_url: None,
                        profile_api_path: "/api/lave/account/collections/b/lave.json".into(),
                        ..CatalogCollection::default()
                    },
                ],
                ..Catalog::default()
            }),
            ..AccountState::default()
        };
        assert_eq!(
            state
                .active_collection_id("https://sub.zhidu.app/s/aaa/lave.json")
                .as_deref(),
            Some("a")
        );
        let b_url = state
            .subscription_url_for(state.collection("b").unwrap())
            .unwrap();
        assert_eq!(
            b_url,
            "https://app.zhidu.app/api/lave/account/collections/b/lave.json"
        );
        assert_eq!(state.active_collection_id(&b_url).as_deref(), Some("b"));
        assert_eq!(
            state.active_collection_id("https://other.example/sub"),
            None
        );
    }

    #[test]
    fn catalog_decodes_zhidu_schema_and_tolerates_nulls() {
        let raw = br#"{"schemaVersion":1,"account":{"name":"owner","workbenchOrigin":"https://app.zhidu.app"},
          "fetchedAt":"2026-12-03T00:00:00Z",
          "collections":[{"id":"c1","name":"example-airport","published":true,"hasUnpublishedChanges":false,
            "healthStatus":"healthy","currentReleaseId":"rel-1","nodeCount":58,"policyCount":35,
            "serviceRuleSetCount":null,"customRuleCount":null,"updatedAt":null,"lastRefreshAt":null,
            "laveUrl":"https://sub.zhidu.app/s/x/lave.json",
            "profileApiPath":"/api/lave/account/collections/c1/lave.json",
            "usage":{"upload":1,"download":2,"total":3,"expire":4}}],
          "ruleSchemes":[{"id":"r1","name":"home","originCollectionId":null,"latestVersion":2,
            "graphSha256":"ab","serviceCount":3,"ruleCount":40,"groupCount":5,"updatedAt":"x",
            "rulesApiPath":"/api/lave/account/schemes/r1/rules.json","futureField":true}]}"#;
        let c: Catalog = serde_json::from_slice(raw).unwrap();
        assert_eq!(c.collections[0].node_count, Some(58));
        assert_eq!(c.collections[0].usage.unwrap().total, 3);
        assert_eq!(c.rule_schemes[0].latest_version, 2);
        assert_eq!(percent_decode("a%2Fb+c"), "a/b c");
    }
}
