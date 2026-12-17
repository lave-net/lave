//! Shared 织渡 (`RuleWeaver` / `zhidu.app`) delivery metadata, URL normalization,
//! token-safe redaction, and rule-feedback handoff helpers.

use serde::{Deserialize, Serialize};

/// Default 织渡 web workbench origin when a profile does not advertise a custom origin.
pub const DEFAULT_ZHIDU_WORKBENCH_ORIGIN: &str = "https://app.zhidu.app";

/// Request header through which Lave clients announce optional profile features to 织渡.
pub const LAVE_CAPABILITIES_HEADER: &str = "X-Lave-Capabilities";

/// Features this kernel understands:
/// - `anytls-ca`: `AnyTLS` nodes without a pinned `fingerprint` (verified against the system CA
///   store, or skipped under `skip-cert-verify: true`).
/// - `ss-aead-obfs-http`: Shadowsocks AEAD nodes, plain or with HTTP `simple-obfs`.
/// - `domain-wildcards`: exact `.domain` (subdomain-only), `*.domain` (one-label wildcard), and
///   `*`/`?` glob patterns inside `DomainSet` providers without lossy widening.
///
/// 织渡 only emits these features to clients that announce them, so older builds keep receiving
/// backward-compatible profiles.
pub const LAVE_CLIENT_CAPABILITIES: &str = "anytls-ca,ss-aead-obfs-http,domain-wildcards";

/// Default public edge-cached CN CIDR list served by 织渡 for profiles with empty `GEOIP:CN`.
pub const DEFAULT_ZHIDU_CN_CIDR_URL: &str = "https://app.zhidu.app/rules/github/loyal-cncidr.list";

/// A node omitted during 织渡's Mihomo → Lave compilation (e.g. Shadowsocks / `VMess` / VLESS).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZhiduOmittedNode {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Companion rule/GeoIP resources referenced by a 织渡 `lave.json` profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZhiduGeoResources {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cn_cidr_url: Option<String>,
}

/// Non-secret metadata embedded by 织渡 (`RuleWeaver`) at top-level `"zhidu"` in `lave.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZhiduProfileMeta {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workbench_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_interval_hours: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted_nodes: Vec<ZhiduOmittedNode>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub dropped_rules: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo_resources: Option<ZhiduGeoResources>,
    /// Set when the profile's rules come from another airport / Rule Library scheme
    /// (`ProfileRuleMixer` / [`crate::rule_mixer::mix_rule_overlay`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_overlay: Option<crate::rule_mixer::RuleOverlayInfo>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

impl ZhiduProfileMeta {
    /// Returns a safe HTTPS (or localhost dev) workbench origin, defaulting to `https://app.zhidu.app`.
    #[must_use]
    pub fn safe_workbench_origin(&self) -> &str {
        self.workbench_origin
            .as_deref()
            .and_then(sanitize_origin)
            .unwrap_or(DEFAULT_ZHIDU_WORKBENCH_ORIGIN)
    }

    /// Returns the CN CIDR resource URL advertised by 织渡, or the default public 织渡 CN CIDR list.
    #[must_use]
    pub fn cn_cidr_url(&self) -> &str {
        self.geo_resources
            .as_ref()
            .and_then(|g| g.cn_cidr_url.as_deref())
            .filter(|u| is_safe_http_url(u))
            .unwrap_or(DEFAULT_ZHIDU_CN_CIDR_URL)
    }
}

/// Classification of a user-supplied subscription URL against 织渡 delivery conventions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZhiduUrlResolution {
    /// Already a native 织渡 Lave delivery URL (`/s/<token>/lave.json`).
    LaveNative { url: String, origin: String },
    /// A 织渡 Mihomo/Shadowrocket URL that shares the same capability token and was
    /// automatically upgraded to `/s/<token>/lave.json`.
    UpgradedToLave {
        url: String,
        original_artifact: String,
        origin: String,
    },
    /// A 织渡 delivery URL belonging to a separate capability token (`loon.conf`, `surge.conf`,
    /// `openclash.yaml`) that cannot be rewritten by filename swap alone.
    DifferentTokenArtifact { artifact: String, origin: String },
    /// Any other subscription URL (third-party airport, local host, etc.).
    NonZhidu,
}

impl ZhiduUrlResolution {
    /// Returns the effective URL to fetch when auto-upgrading is enabled.
    #[must_use]
    pub fn effective_url<'a>(&'a self, original: &'a str) -> &'a str {
        match self {
            Self::LaveNative { url, .. } | Self::UpgradedToLave { url, .. } => url.as_str(),
            Self::DifferentTokenArtifact { .. } | Self::NonZhidu => original.trim(),
        }
    }
}

/// Inspects `raw` to determine whether it is a 织渡 delivery URL (`/s/<capability>/<artifact>`).
///
/// 织渡 derives `lave.json` and `shadowrocket.yaml` from the `mihomo` release under the
/// SAME capability token, so pasting `mihomo.yaml` or `shadowrocket.yaml` can be upgraded
/// seamlessly to `lave.json`. By contrast, `loon.conf`, `surge.conf`, and `openclash.yaml`
/// use independent capability tokens and must not have their filename rewritten.
#[must_use]
pub fn inspect_zhidu_delivery_url(raw: &str) -> ZhiduUrlResolution {
    let trimmed = raw.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return ZhiduUrlResolution::NonZhidu;
    };
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return ZhiduUrlResolution::NonZhidu;
    }
    let Some((authority, path_and_more)) = rest.split_once('/') else {
        return ZhiduUrlResolution::NonZhidu;
    };
    if authority.is_empty() || authority.contains('@') {
        return ZhiduUrlResolution::NonZhidu;
    }
    // Strip fragment; preserve optional query suffix only when rebuilding.
    let without_frag = path_and_more.split('#').next().unwrap_or(path_and_more);
    let (path, query) = match without_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_frag, None),
    };

    let mut segs = path.split('/');
    let (Some(prefix), Some(token), Some(artifact), None) =
        (segs.next(), segs.next(), segs.next(), segs.next())
    else {
        return ZhiduUrlResolution::NonZhidu;
    };
    if prefix != "s" || !is_plausible_capability_token(authority, token) {
        return ZhiduUrlResolution::NonZhidu;
    }

    let origin = format!("{}://{authority}", scheme.to_ascii_lowercase());
    let artifact_lower = artifact.to_ascii_lowercase();
    match artifact_lower.as_str() {
        "lave.json" => ZhiduUrlResolution::LaveNative {
            url: rebuild_url(&origin, token, "lave.json", query),
            origin,
        },
        "wayline.json" => ZhiduUrlResolution::LaveNative {
            url: rebuild_url(&origin, token, "wayline.json", query),
            origin,
        },
        "mihomo.yaml" | "shadowrocket.yaml" => ZhiduUrlResolution::UpgradedToLave {
            url: rebuild_url(&origin, token, "lave.json", query),
            original_artifact: artifact.to_owned(),
            origin,
        },
        "loon.conf" | "surge.conf" | "openclash.yaml" => {
            ZhiduUrlResolution::DifferentTokenArtifact {
                artifact: artifact.to_owned(),
                origin,
            }
        }
        _ => ZhiduUrlResolution::NonZhidu,
    }
}

/// Masks secret capability tokens and query strings so a subscription URL can be shown safely
/// in UI status lines, telemetry, or logs.
#[must_use]
pub fn mask_zhidu_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return String::new();
    };
    let Some((authority, path_and_more)) = rest.split_once('/') else {
        let clean_host = rest.rsplit('@').next().unwrap_or(rest);
        return format!("{}://{clean_host}", scheme.to_ascii_lowercase());
    };
    let path = path_and_more
        .split(['?', '#'])
        .next()
        .unwrap_or(path_and_more);
    let clean_host = authority.rsplit('@').next().unwrap_or(authority);
    let mut segs = path.split('/');
    if let (Some("s"), Some(token), Some(artifact), None) =
        (segs.next(), segs.next(), segs.next(), segs.next())
        && !token.is_empty()
        && !artifact.is_empty()
    {
        return format!(
            "{}://{clean_host}/s/…/{artifact}",
            scheme.to_ascii_lowercase()
        );
    }
    format!("{}://{clean_host}/…", scheme.to_ascii_lowercase())
}

/// Builds a safe 织渡 workbench URL that opens the rule-handoff banner prefilled with a rule
/// discovered during Lave live traffic / trace inspection.
#[must_use]
pub fn build_zhidu_rule_handoff_url(
    workbench_origin: Option<&str>,
    domain: &str,
    action: &str,
    kind: &str,
) -> String {
    build_zhidu_rule_handoff_url_with_collection(workbench_origin, domain, action, kind, None)
}

/// Builds a safe 织渡 workbench rule-handoff URL with an optional `collectionName` hint so
/// multi-airport users land on the matching airport directly.
#[must_use]
pub fn build_zhidu_rule_handoff_url_with_collection(
    workbench_origin: Option<&str>,
    domain: &str,
    action: &str,
    kind: &str,
    collection_name: Option<&str>,
) -> String {
    let origin = workbench_origin
        .and_then(sanitize_origin)
        .unwrap_or(DEFAULT_ZHIDU_WORKBENCH_ORIGIN);
    let normalized_action = match action.trim().to_ascii_lowercase().as_str() {
        "direct" => "direct",
        "reject" | "reject-drop" | "reject(quic)" => "reject",
        _ => "proxy",
    };
    let normalized_kind = match kind.trim().to_ascii_lowercase().as_str() {
        "domain" => "domain",
        "ip-cidr" | "ip-cidr6" => "ip-cidr",
        _ => "domain-suffix",
    };
    let mut url = format!(
        "{origin}/?laveRule=1&domain={}&action={normalized_action}&kind={normalized_kind}",
        percent_encode_query(domain.trim())
    );
    if let Some(name) = collection_name.map(str::trim).filter(|s| !s.is_empty()) {
        url.push_str("&collectionName=");
        url.push_str(&percent_encode_query(name));
    }
    url
}

fn rebuild_url(origin: &str, token: &str, artifact: &str, query: Option<&str>) -> String {
    match query {
        Some(q) if !q.is_empty() => format!("{origin}/s/{token}/{artifact}?{q}"),
        _ => format!("{origin}/s/{token}/{artifact}"),
    }
}

fn is_plausible_capability_token(authority: &str, token: &str) -> bool {
    if token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return false;
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or(authority)
        .to_ascii_lowercase();
    let is_zhidu_host = host == "zhidu.app"
        || host.ends_with(".zhidu.app")
        || host == "localhost"
        || host == "127.0.0.1";
    token.len() >= 16 || (is_zhidu_host && token.len() >= 6)
}

fn sanitize_origin(raw: &str) -> Option<&str> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !is_safe_http_url(trimmed) {
        return None;
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    if rest.is_empty()
        || rest.contains(['/', '?', '#', '@', '"', '\'', '<', '>', '\\'])
        || rest.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    Some(trimmed)
}

fn is_safe_http_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '\\')
        })
    {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        return !authority.is_empty() && !authority.contains('@');
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return false;
        }
        let host = authority
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        return matches!(host.as_str(), "localhost" | "127.0.0.1");
    }
    false
}

fn percent_encode_query(input: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The iPhone / Mac app fetches 织渡 itself and announces capabilities in Swift. If it
    /// lags this list, 织渡 omits nodes the kernel can dial (Shadowsocks-only airports then
    /// arrive with every group empty and every proxied flow rejected).
    #[test]
    fn apple_app_announces_every_kernel_capability() {
        let swift_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../Apps/LaveDemo/Source/ZhiduSync.swift");
        let swift = match std::fs::read_to_string(&swift_path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => panic!("failed to read {}: {e}", swift_path.display()),
        };
        let expected = format!("static let clientCapabilities = \"{LAVE_CLIENT_CAPABILITIES}\"");
        assert!(
            swift.contains(&expected),
            "ZhiduURLHelper.clientCapabilities must equal LAVE_CLIENT_CAPABILITIES ({LAVE_CLIENT_CAPABILITIES})"
        );
    }

    #[test]
    fn upgrades_mihomo_and_shadowrocket_zhidu_urls_to_lave_json() {
        let mihomo = "https://sub.zhidu.app/s/abcdef0123456789abcdef0123456789/mihomo.yaml";
        assert_eq!(
            inspect_zhidu_delivery_url(mihomo),
            ZhiduUrlResolution::UpgradedToLave {
                url: "https://sub.zhidu.app/s/abcdef0123456789abcdef0123456789/lave.json"
                    .to_owned(),
                original_artifact: "mihomo.yaml".to_owned(),
                origin: "https://sub.zhidu.app".to_owned(),
            }
        );

        let sr = "https://sub.example.com/s/tok_0123456789abcdef0123/shadowrocket.yaml";
        assert_eq!(
            inspect_zhidu_delivery_url(sr),
            ZhiduUrlResolution::UpgradedToLave {
                url: "https://sub.example.com/s/tok_0123456789abcdef0123/lave.json".to_owned(),
                original_artifact: "shadowrocket.yaml".to_owned(),
                origin: "https://sub.example.com".to_owned(),
            }
        );

        let native = "https://sub.zhidu.app/s/abcdef0123456789abcdef0123456789/lave.json";
        assert_eq!(
            inspect_zhidu_delivery_url(native),
            ZhiduUrlResolution::LaveNative {
                url: native.to_owned(),
                origin: "https://sub.zhidu.app".to_owned(),
            }
        );
    }

    #[test]
    fn detects_separate_token_artifacts_without_rewriting() {
        for artifact in ["loon.conf", "surge.conf", "openclash.yaml"] {
            let url =
                format!("https://sub.zhidu.app/s/abcdef0123456789abcdef0123456789/{artifact}");
            assert_eq!(
                inspect_zhidu_delivery_url(&url),
                ZhiduUrlResolution::DifferentTokenArtifact {
                    artifact: artifact.to_owned(),
                    origin: "https://sub.zhidu.app".to_owned(),
                }
            );
        }
    }

    #[test]
    fn masks_capability_token_and_builds_handoff_url() {
        assert_eq!(
            mask_zhidu_url("https://sub.zhidu.app/s/super_secret_token_123456/lave.json"),
            "https://sub.zhidu.app/s/…/lave.json"
        );
        assert_eq!(
            build_zhidu_rule_handoff_url(
                Some("https://app.zhidu.app/"),
                "api.openai.com",
                "proxy",
                "domain-suffix"
            ),
            "https://app.zhidu.app/?laveRule=1&domain=api.openai.com&action=proxy&kind=domain-suffix"
        );
        // Strip userinfo `@` when masking and reject `@` spoofing in origin
        assert_eq!(
            mask_zhidu_url("https://user:pass@sub.zhidu.app/s/super_secret_token_123456/lave.json"),
            "https://sub.zhidu.app/s/…/lave.json"
        );
        assert_eq!(
            build_zhidu_rule_handoff_url_with_collection(
                Some("https://evil.com@app.zhidu.app"),
                "example.com",
                "direct",
                "domain",
                Some("家庭机场"),
            ),
            "https://app.zhidu.app/?laveRule=1&domain=example.com&action=direct&kind=domain&collectionName=%E5%AE%B6%E5%BA%AD%E6%9C%BA%E5%9C%BA"
        );
        // Reject untrusted http origins
        assert_eq!(
            build_zhidu_rule_handoff_url(
                Some("http://evil.example"),
                "example.com",
                "direct",
                "domain"
            ),
            "https://app.zhidu.app/?laveRule=1&domain=example.com&action=direct&kind=domain"
        );
    }
}
