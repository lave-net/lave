//! Share-link (URI) parsing. Every link becomes a Mihomo-style proxy map (the same shape
//! Mihomo's own converter produces), so URI lists go through exactly the node checks a Clash
//! config does. Links Lave cannot dial are reported with their protocol and name.

use serde_json::{Map, Value, json};

use super::Notes;
use super::mihomo::normalize_cert_fingerprint;

/// uTLS client fingerprints accepted in `fp=` (anything else that is not a certificate hash is
/// an error rather than a silent downgrade).
const CLIENT_FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
    "none",
];

const UNSUPPORTED: &[(&str, &str)] = &[
    ("vmess", "VMess"),
    ("vless", "VLESS"),
    ("ssr", "ShadowsocksR"),
    ("hysteria", "Hysteria"),
    ("hysteria2", "Hysteria2"),
    ("hy2", "Hysteria2"),
    ("tuic", "TUIC"),
    ("wireguard", "WireGuard"),
    ("wg", "WireGuard"),
    ("http", "HTTP 代理"),
    ("https", "HTTPS 代理"),
    ("snell", "Snell"),
    ("naive+https", "NaiveProxy"),
    ("naive+quic", "NaiveProxy"),
    ("juicity", "Juicity"),
    ("mieru", "Mieru"),
    ("ssh", "SSH"),
    ("shadowtls", "ShadowTLS"),
    ("trojan-go", "Trojan-Go"),
    ("brook", "Brook"),
];

/// Display name of a protocol Lave cannot dial (`vmess` → `VMess`); unknown ones as given.
pub(super) fn protocol_label(kind: &str) -> &str {
    UNSUPPORTED
        .iter()
        .find(|(s, _)| *s == kind)
        .map_or(kind, |(_, label)| *label)
}

/// Parses every share link in `text`. `None` when the text contains no share link at all.
pub(super) fn parse_lines(text: &str, notes: &mut Notes) -> Option<Vec<Map<String, Value>>> {
    let mut proxies = Vec::new();
    let mut saw_link = false;
    let mut unknown_lines = 0usize;
    for line in text.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let Some((scheme, rest)) = split_scheme(line) else {
            unknown_lines += 1;
            continue;
        };
        saw_link = true;
        match parse_link(&scheme, rest) {
            Ok(proxy) => proxies.push(proxy),
            Err((name, kind, reason)) => notes.omit(&name, &kind, reason),
        }
    }
    if !saw_link {
        return None;
    }
    if unknown_lines > 0 {
        notes.warn(format!("{unknown_lines} 行不是节点链接，已忽略"));
    }
    Some(proxies)
}

/// `scheme://rest` with a plausible scheme, lowercased (`ANYTLS://` is accepted).
fn split_scheme(line: &str) -> Option<(String, &str)> {
    let (scheme, rest) = line.split_once("://")?;
    let ok = (2..=16).contains(&scheme.len())
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    ok.then(|| (scheme.to_ascii_lowercase(), rest))
}

type LinkError = (String, String, String);

fn parse_link(scheme: &str, rest: &str) -> Result<Map<String, Value>, LinkError> {
    match scheme {
        "anytls" => anytls(rest),
        "trojan" => trojan(rest),
        "ss" => shadowsocks(rest),
        "socks5" | "socks" | "socks5h" => socks5(rest),
        other => {
            let label = protocol_label(other);
            Err((
                unsupported_name(other, rest),
                other.to_owned(),
                format!("Lave 暂不支持 {label} 协议"),
            ))
        }
    }
}

/// Best-effort display name for a link Lave cannot use.
fn unsupported_name(scheme: &str, rest: &str) -> String {
    if scheme == "vmess"
        && let Some(json) = super::decode_base64_bytes(rest.split('#').next().unwrap_or(rest))
        && let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&json)
        && let Some(ps) = obj.get("ps").and_then(Value::as_str)
        && !ps.is_empty()
    {
        return ps.to_owned();
    }
    if let Some((_, fragment)) = rest.split_once('#') {
        let name = percent_decode(fragment);
        if !name.is_empty() {
            return name;
        }
    }
    if scheme == "ssr"
        && let Some(decoded) = super::decode_base64_bytes(rest)
        && let Ok(text) = String::from_utf8(decoded)
        && let Some(remarks) = text
            .split(['?', '&'])
            .find_map(|kv| kv.strip_prefix("remarks="))
        && let Some(name) = super::decode_base64_bytes(remarks)
        && let Ok(name) = String::from_utf8(name)
    {
        return name;
    }
    let host = rest
        .rsplit_once('@')
        .map_or(rest, |(_, h)| h)
        .split(['?', '#', '/'])
        .next()
        .unwrap_or_default();
    format!("{scheme}://{host}")
}

/// Components of `userinfo@host:port/path?query#fragment`.
#[derive(Debug, Default)]
struct Link {
    userinfo: Option<String>,
    host: String,
    /// `None` when absent; `Some(Err)` when present but not a valid port.
    port: Option<Result<u16, ()>>,
    query: Vec<(String, String)>,
    name: String,
}

impl Link {
    fn param(&self, keys: &[&str]) -> Option<&str> {
        keys.iter().find_map(|k| {
            self.query
                .iter()
                .find(|(qk, _)| qk.eq_ignore_ascii_case(k))
                .map(|(_, v)| v.as_str())
        })
    }

    fn display_name(&self, scheme: &str) -> String {
        if !self.name.is_empty() {
            return self.name.clone();
        }
        match self.port {
            Some(Ok(p)) => format!("{}:{p}", self.host),
            _ if !self.host.is_empty() => self.host.clone(),
            _ => format!("{scheme} 节点"),
        }
    }

    fn port_or(&self, default: Option<u16>) -> Result<u16, &'static str> {
        match self.port {
            Some(Ok(p)) if p != 0 => Ok(p),
            Some(_) => Err("端口无效"),
            None => default.ok_or("缺少端口"),
        }
    }
}

fn parse_link_parts(rest: &str) -> Link {
    let (main, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let (before_query, query) = main.split_once('?').unwrap_or((main, ""));
    let authority = before_query.split('/').next().unwrap_or_default();
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u.to_owned()), h),
        None => (None, authority),
    };
    let (host, port) = split_host_port(host_port);
    Link {
        userinfo,
        host,
        port,
        query: parse_query(query),
        name: percent_decode(fragment).trim().to_owned(),
    }
}

fn split_host_port(raw: &str) -> (String, Option<Result<u16, ()>>) {
    if let Some(inner) = raw.strip_prefix('[') {
        let Some((ip, tail)) = inner.split_once(']') else {
            return (raw.to_owned(), None);
        };
        let port = tail
            .strip_prefix(':')
            .map(|p| p.parse::<u16>().map_err(|_| ()));
        return (ip.to_owned(), port);
    }
    match raw.rsplit_once(':') {
        // A bare IPv6 literal without brackets has several colons: no port.
        Some((h, _)) if h.contains(':') => (raw.to_owned(), None),
        Some((h, p)) => (h.to_owned(), Some(p.parse::<u16>().map_err(|_| ()))),
        None => (raw.to_owned(), None),
    }
}

fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(k), percent_decode(v))
        })
        .collect()
}

pub(super) fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn truthy_param(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn err(link: &Link, scheme: &str, reason: impl Into<String>) -> LinkError {
    (link.display_name(scheme), scheme.to_owned(), reason.into())
}

/// TLS parameters shared by `anytls://` and `trojan://` links: `sni`, `alpn`, `insecure`, and the
/// certificate pin. `fp` is a certificate SHA-256 when it is 64 hex digits (Lave's historical
/// form) and a uTLS client fingerprint when it names one; `hpkp` / `pcs` / `pinSHA256` are
/// certificate pins (Mihomo maps `hpkp` to `fingerprint`). A pin Lave cannot verify drops the
/// node instead of silently falling back to system CA verification.
fn tls_params(link: &Link, scheme: &str, proxy: &mut Map<String, Value>) -> Result<(), LinkError> {
    if let Some(sni) = link
        .param(&["sni", "peer", "servername"])
        .filter(|s| !s.is_empty())
    {
        proxy.insert("sni".into(), sni.into());
    }
    if let Some(alpn) = link.param(&["alpn"]).filter(|s| !s.is_empty()) {
        let list: Vec<&str> = alpn
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            proxy.insert("alpn".into(), json!(list));
        }
    }
    if link
        .param(&[
            "insecure",
            "allowInsecure",
            "allow_insecure",
            "skip-cert-verify",
        ])
        .is_some_and(truthy_param)
    {
        proxy.insert("skip-cert-verify".into(), true.into());
    }
    if let Some(fp) = link.param(&["fp", "fingerprint"]).filter(|s| !s.is_empty()) {
        if let Some(pin) = normalize_cert_fingerprint(fp) {
            proxy.insert("fingerprint".into(), pin.into());
        } else if CLIENT_FINGERPRINTS.contains(&fp.to_ascii_lowercase().as_str()) {
            proxy.insert("client-fingerprint".into(), fp.to_ascii_lowercase().into());
        } else {
            return Err(err(
                link,
                scheme,
                format!("fp 参数「{fp}」既不是 SHA-256 证书指纹，也不是已知的 TLS 客户端指纹"),
            ));
        }
    }
    for key in [
        "hpkp",
        "pcs",
        "pinSHA256",
        "pin-sha256",
        "cert-sha256",
        "certsha",
    ] {
        if let Some(pin) = link.param(&[key]).filter(|s| !s.is_empty()) {
            let Some(pin) = normalize_cert_fingerprint(pin) else {
                return Err(err(
                    link,
                    scheme,
                    format!(
                        "证书固定参数 {key} 不是 SHA-256 证书指纹（可能是公钥固定），Lave 无法校验；为避免降级为系统证书校验已略过"
                    ),
                ));
            };
            proxy.insert("fingerprint".into(), pin.into());
        }
    }
    Ok(())
}

fn base_proxy(link: &Link, kind: &str, port: u16) -> Map<String, Value> {
    let mut proxy = Map::new();
    proxy.insert("name".into(), link.name.clone().into());
    proxy.insert("type".into(), kind.into());
    proxy.insert("server".into(), link.host.clone().into());
    proxy.insert("port".into(), port.into());
    // Share links carry no UDP switch by default; Mihomo's converter enables UDP.
    let udp = link.param(&["udp"]).is_none_or(|v| {
        !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        )
    });
    proxy.insert("udp".into(), udp.into());
    proxy
}

/// `anytls://<secret>@host[:port][/]?sni=…&insecure=1&fp=…&hpkp=…#name` (anytls-go URI
/// scheme; the port defaults to 443).
fn anytls(rest: &str) -> Result<Map<String, Value>, LinkError> {
    let link = parse_link_parts(rest);
    let userinfo = link.userinfo.as_deref().unwrap_or_default();
    // Mihomo: `user:pass@` uses `pass`; a bare userinfo is the password.
    let password = match userinfo.split_once(':') {
        Some((_, pass)) => percent_decode(pass),
        None => percent_decode(userinfo),
    };
    if password.is_empty() {
        return Err(err(&link, "anytls", "缺少密码"));
    }
    if link.host.is_empty() {
        return Err(err(&link, "anytls", "缺少服务器地址"));
    }
    let port = link
        .port_or(Some(443))
        .map_err(|e| err(&link, "anytls", e))?;
    let mut proxy = base_proxy(&link, "anytls", port);
    proxy.insert("password".into(), password.into());
    tls_params(&link, "anytls", &mut proxy)?;
    if proxy.contains_key("fingerprint") {
        proxy.remove("skip-cert-verify");
    }
    Ok(proxy)
}

/// `trojan://password@host[:port]?security=tls&type=tcp&sni=…#name`.
fn trojan(rest: &str) -> Result<Map<String, Value>, LinkError> {
    let link = parse_link_parts(rest);
    let password = link
        .userinfo
        .as_deref()
        .map(percent_decode)
        .unwrap_or_default();
    if password.is_empty() {
        return Err(err(&link, "trojan", "缺少密码"));
    }
    if link.host.is_empty() {
        return Err(err(&link, "trojan", "缺少服务器地址"));
    }
    let port = link
        .port_or(Some(443))
        .map_err(|e| err(&link, "trojan", e))?;
    let mut proxy = base_proxy(&link, "trojan", port);
    proxy.insert("password".into(), password.into());
    let network = link
        .param(&["type", "network"])
        .filter(|s| !s.is_empty())
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    proxy.insert("network".into(), network.into());
    if link
        .param(&["security"])
        .is_some_and(|s| s.eq_ignore_ascii_case("reality"))
    {
        proxy.insert("reality-opts".into(), json!({}));
    }
    tls_params(&link, "trojan", &mut proxy)?;
    Ok(proxy)
}

/// SIP002 `ss://<userinfo>@host:port/?plugin=…#name` (userinfo = base64 of `method:secret`), the
/// plain `ss://<method>:<secret>@host:port` form, and legacy `ss://<base64 of method:secret@host:port>#name`.
fn shadowsocks(rest: &str) -> Result<Map<String, Value>, LinkError> {
    let (main, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let name = percent_decode(fragment).trim().to_owned();
    let (before_query, query) = main.split_once('?').unwrap_or((main, ""));
    let before_query = before_query.trim_end_matches('/');
    let expanded;
    let body = if before_query.contains('@') {
        before_query
    } else {
        let decoded = super::decode_base64_bytes(before_query)
            .and_then(|b| String::from_utf8(b).ok())
            .filter(|s| s.contains('@'));
        let Some(decoded) = decoded else {
            return Err((
                if name.is_empty() {
                    "ss 节点".to_owned()
                } else {
                    name
                },
                "ss".to_owned(),
                "Shadowsocks 链接格式无效".to_owned(),
            ));
        };
        expanded = decoded;
        expanded.as_str()
    };
    // Split `userinfo@host:port` directly so legacy Base64 passwords containing `#`, `?`, or `/`
    // are never corrupted by URL delimiter splitting.
    let (raw_userinfo, host_port) = body.rsplit_once('@').unwrap_or(("", body));
    let mut link = parse_link_parts(&format!("{host_port}?{query}"));
    link.name = name;
    let plain = if before_query.contains('@') {
        percent_decode(raw_userinfo)
    } else {
        raw_userinfo.to_owned()
    };
    let credentials = if plain.contains(':') {
        plain
    } else {
        super::decode_base64_bytes(&plain)
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default()
    };
    let Some((cipher, password)) = credentials.split_once(':') else {
        return Err(err(&link, "ss", "Shadowsocks 链接缺少加密方式或密码"));
    };
    if link.host.is_empty() {
        return Err(err(&link, "ss", "缺少服务器地址"));
    }
    let port = link.port_or(None).map_err(|e| err(&link, "ss", e))?;
    let mut proxy = base_proxy(&link, "ss", port);
    proxy.insert("cipher".into(), cipher.to_ascii_lowercase().into());
    proxy.insert("password".into(), password.into());
    if let Some(plugin) = link.param(&["plugin"]).filter(|p| !p.is_empty()) {
        let mut parts = plugin.split(';');
        let plugin_name = parts.next().unwrap_or_default().trim();
        let opts: Vec<(&str, &str)> = parts
            .map(|kv| kv.split_once('=').unwrap_or((kv, "")))
            .collect();
        if matches!(plugin_name, "obfs-local" | "simple-obfs" | "obfs") {
            let mode = opts
                .iter()
                .find(|(k, _)| *k == "obfs")
                .map_or("http", |(_, v)| *v);
            let host = opts
                .iter()
                .find(|(k, _)| *k == "obfs-host")
                .map_or("bing.com", |(_, v)| *v);
            proxy.insert("plugin".into(), "obfs".into());
            proxy.insert("plugin-opts".into(), json!({ "mode": mode, "host": host }));
        } else {
            proxy.insert("plugin".into(), plugin_name.into());
            proxy.insert("plugin-opts".into(), json!({}));
        }
    }
    Ok(proxy)
}

/// `socks5://[user:pass@]host:port#name`. Lave dials SOCKS5 only as a chained exit behind a
/// front proxy, which a share link cannot declare.
fn socks5(rest: &str) -> Result<Map<String, Value>, LinkError> {
    let link = parse_link_parts(rest);
    Err(err(
        &link,
        "socks5",
        "SOCKS5 出口必须经前置代理（dialer-proxy），节点链接无法声明；请在 Clash/Mihomo 配置中使用",
    ))
}
