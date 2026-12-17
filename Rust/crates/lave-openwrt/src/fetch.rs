//! Minimal HTTP/1.1 (+TLS) fetcher for subscription links, so the router needs no extra HTTP stack.
//!
//! On a real router requests are tunnelled through the local mixed proxy (`CONNECT`): the
//! routing engine then picks direct vs. proxy for the subscription host and resolves real
//! addresses (the router's own resolver may answer with Fake-IPs, which would blackhole a
//! plain socket). Bodies are size-capped, redirects are followed (at most four) and the whole
//! exchange is bounded by a timeout.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use lave_runtime::{DnsPurpose, RuntimeDns};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Mihomo-style user agent: airports return full Clash YAML (with groups and rules) for it.
pub const SUBSCRIPTION_UA: &str = "Lave/0.1 (OpenWrt; mihomo)";
/// Minimal non-fingerprinting user agent for generic plugin, script, `GeoIP`, and rule-list fetches.
pub const GENERIC_UA: &str = concat!("Lave/", env!("CARGO_PKG_VERSION"));
const HEAD_LIMIT: usize = 64 * 1024;
const TOTAL_TIMEOUT: Duration = Duration::from_secs(45);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// A completed HTTP response (status 2xx after redirects).
#[derive(Debug)]
pub struct Fetched {
    pub status: u16,
    pub body: Vec<u8>,
    /// Header names are lower-cased.
    pub headers: Vec<(String, String)>,
}

impl Fetched {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// A parsed `http(s)://host[:port]/path?query` link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl ParsedUrl {
    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default = if self.https { 443 } else { 80 };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    fn origin(&self) -> String {
        format!(
            "{}://{}",
            if self.https { "https" } else { "http" },
            self.authority()
        )
    }
}

/// Parses and validates a subscription link (http/https only, no credentials, no whitespace).
pub fn parse_url(url: &str) -> Result<ParsedUrl, String> {
    let url = url.trim();
    if url.len() > 4096 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("链接包含空白或控制字符".to_owned());
    }
    let lower = url.get(..8).unwrap_or(url).to_ascii_lowercase();
    let (https, rest) = if lower.starts_with("https://") {
        (true, &url[8..])
    } else if lower.starts_with("http://") {
        (false, &url[7..])
    } else {
        return Err("仅支持 http:// 或 https:// 链接".to_owned());
    };
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(split);
    if authority.contains('@') {
        return Err("不支持在链接中携带账号密码".to_owned());
    }
    let mut path = tail.split('#').next().unwrap_or("").to_owned();
    if path.is_empty() || path.starts_with('?') {
        path.insert(0, '/');
    }
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (ip, after) = v6.split_once(']').ok_or("IPv6 地址缺少 ]")?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "端口无效")?,
            None if after.is_empty() => default_port,
            None => return Err("主机格式无效".to_owned()),
        };
        (ip.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_owned(), p.parse::<u16>().map_err(|_| "端口无效")?)
    } else {
        (authority.to_owned(), default_port)
    };
    if host.is_empty() || port == 0 {
        return Err("链接缺少主机名".to_owned());
    }
    Ok(ParsedUrl {
        https,
        host: host.to_ascii_lowercase(),
        port,
        path,
    })
}

/// Returns `true` if `ip` is a loopback, private, link-local, CGNAT, Fake-IP, ULA,
/// unspecified, multicast, broadcast, reserved, or IPv4-mapped private address.
#[must_use]
pub fn is_blocked_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_this_network = o[0] == 0;
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            let is_fake_ip = o[0] == 198 && (o[1] & 0xfe) == 18;
            let is_reserved = o[0] >= 240;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || is_this_network
                || is_cgnat
                || is_fake_ip
                || is_reserved
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_private_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96 wrapping an embedded IPv4 address.
            if segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0
            {
                let v4 = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_blocked_private_ip(IpAddr::V4(v4));
            }
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
                || is_site_local
        }
    }
}

/// `CONNECT` header asking the local mixed proxy to refuse DIRECT dials to private or reserved
/// addresses for this tunnel. The proxy applies it to the addresses it resolves itself, which
/// is what makes the guard hold for host names (a pre-check here would race DNS rebinding).
pub const PUBLIC_ONLY_HEADER: &str = "X-Lave-Public-Only";

fn validate_target_ssrf(target: &ParsedUrl, allow_private_addrs: bool) -> Result<(), String> {
    if allow_private_addrs {
        return Ok(());
    }
    let host = target.host.trim_end_matches('.');
    if host == "localhost"
        || host.ends_with(".localhost")
        || host
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("local"))
        || host.ends_with(".internal")
    {
        return Err("拒绝访问本机或内网保留域名".to_owned());
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && is_blocked_private_ip(ip)
    {
        return Err(format!("拒绝访问内网或保留地址（{ip}）"));
    }
    Ok(())
}

fn validate_redirect_hop(prev: &ParsedUrl, next: &ParsedUrl, route: &Route) -> Result<(), String> {
    if prev.https && !next.https {
        return Err("禁止从 HTTPS 重定向降级到 HTTP".to_owned());
    }
    validate_target_ssrf(next, route.allow_private_addrs)
}

/// How a download reaches the origin.
#[derive(Clone, Default)]
pub struct Route {
    /// Local HTTP `CONNECT` proxy (the routing engine picks direct vs. proxy per rules).
    pub proxy: Option<SocketAddr>,
    /// Real-IP resolver for the direct path (the system resolver may answer with Fake-IPs).
    /// Used directly when there is no proxy, and as a fallback when the tunnel fails (e.g. every
    /// node of a stale profile is dead and only a fresh node subscription would fix it).
    pub dns: Option<Arc<RuntimeDns>>,
    /// Optional custom `User-Agent` header (defaults to minimal [`GENERIC_UA`]).
    pub user_agent: Option<String>,
    /// Optional `If-None-Match` `ETag` header for conditional GET (`304 Not Modified`).
    pub if_none_match: Option<String>,
    /// `(origin, token)`: sends `Authorization: Bearer <token>` only to that exact origin
    /// (`https://host[:port]`), never to a host a redirect points elsewhere.
    pub bearer: Option<(String, String)>,
    /// Explicitly opt in to connecting to loopback/private/reserved IP addresses (tests only;
    /// MUST stay `false` in production).
    pub allow_private_addrs: bool,
    /// When `true`, attaches `X-Lave-Capabilities` (only for verified 织渡 / `RuleWeaver` fetches).
    pub send_lave_capabilities: bool,
}

/// A JSON request body (`POST`), e.g. the 织渡 account login.
#[derive(Clone)]
pub struct JsonPost {
    pub body: Vec<u8>,
}

/// Never prints the body: it may carry a password.
impl std::fmt::Debug for JsonPost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JsonPost")
            .field("len", &self.body.len())
            .finish()
    }
}

/// Normalizes `scheme://host[:port]` the way [`ParsedUrl::origin`] prints it (default port
/// elided, lower-case host) so bearer origins compare reliably.
#[must_use]
pub fn origin_of(url: &str) -> Option<String> {
    parse_url(url).ok().map(|u| u.origin())
}

impl Route {
    /// Returns a sanitized single-line `User-Agent` header value, falling back to [`GENERIC_UA`].
    #[must_use]
    pub fn effective_user_agent(&self) -> &str {
        self.user_agent
            .as_deref()
            .map(str::trim)
            .filter(|ua| !ua.is_empty() && !ua.bytes().any(|b| b == b'\r' || b == b'\n'))
            .unwrap_or(GENERIC_UA)
    }

    /// Returns a sanitized single-line `If-None-Match` header value, if present.
    #[must_use]
    pub fn effective_if_none_match(&self) -> Option<&str> {
        self.if_none_match
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty() && !v.bytes().any(|b| b == b'\r' || b == b'\n'))
    }
}

impl std::fmt::Debug for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Route")
            .field("proxy", &self.proxy)
            .field("dns", &self.dns.is_some())
            .field("has_custom_ua", &self.user_agent.is_some())
            .field("has_etag", &self.if_none_match.is_some())
            .field("has_bearer", &self.bearer.is_some())
            .field("allow_private_addrs", &self.allow_private_addrs)
            .field("send_lave_capabilities", &self.send_lave_capabilities)
            .finish()
    }
}

/// Downloads `url` (following redirects) with an overall timeout and a body cap.
pub async fn fetch(url: &str, route: &Route, max_bytes: usize) -> Result<Fetched, String> {
    request(url, route, max_bytes, None, false).await
}

/// General request used by the 织渡 account API: optional JSON `POST` body (never redirected),
/// and with `allow_error_status` the final non-2xx response is returned for the caller to read
/// (e.g. `401` → re-login, `422` → server message) instead of becoming an error string.
pub async fn request(
    url: &str,
    route: &Route,
    max_bytes: usize,
    post: Option<&JsonPost>,
    allow_error_status: bool,
) -> Result<Fetched, String> {
    timeout(
        TOTAL_TIMEOUT,
        fetch_following(url, route, max_bytes, post, allow_error_status),
    )
    .await
    .map_err(|_| "下载超时（45 秒）".to_owned())?
}

async fn fetch_following(
    url: &str,
    route: &Route,
    max_bytes: usize,
    post: Option<&JsonPost>,
    allow_error_status: bool,
) -> Result<Fetched, String> {
    let mut target = parse_url(url)?;
    validate_target_ssrf(&target, route.allow_private_addrs)?;
    for _ in 0..5 {
        let resp = fetch_once(&target, route, max_bytes, post).await?;
        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            if post.is_some() {
                return Err(format!(
                    "服务器返回 HTTP {}（不跟随 POST 重定向）",
                    resp.status
                ));
            }
            let loc = resp.header("location").ok_or("重定向缺少 Location")?;
            let next_url = resolve_location(&target, loc);
            let next_target = parse_url(&next_url)?;
            validate_redirect_hop(&target, &next_target, route)?;
            target = next_target;
            continue;
        }
        if resp.status == 304 && route.effective_if_none_match().is_some() {
            return Ok(resp);
        }
        if !(200..300).contains(&resp.status) && !allow_error_status {
            return Err(format!("服务器返回 HTTP {}", resp.status));
        }
        return Ok(resp);
    }
    Err("重定向次数过多".to_owned())
}

fn resolve_location(base: &ParsedUrl, loc: &str) -> String {
    let loc = loc.trim();
    let lower = loc.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        loc.to_owned()
    } else if let Some(rest) = loc.strip_prefix("//") {
        format!("{}://{rest}", if base.https { "https" } else { "http" })
    } else if loc.starts_with('/') {
        format!("{}{loc}", base.origin())
    } else {
        let dir = base
            .path
            .split('?')
            .next()
            .and_then(|p| p.rsplit_once('/'))
            .map_or("", |(d, _)| d);
        format!("{}{dir}/{loc}", base.origin())
    }
}

async fn fetch_once(
    target: &ParsedUrl,
    route: &Route,
    max_bytes: usize,
    post: Option<&JsonPost>,
) -> Result<Fetched, String> {
    let ua = route.effective_user_agent();
    let if_none_match = route.effective_if_none_match();
    let origin = target.origin();
    let bearer = route
        .bearer
        .as_ref()
        .filter(|(o, t)| *o == origin && valid_header_token(t))
        .map(|(_, t)| t.as_str());
    let spec = RequestSpec {
        ua,
        if_none_match,
        bearer,
        post,
        send_capabilities: route.send_lave_capabilities,
    };
    let allow_private = route.allow_private_addrs;
    let tcp = match route.proxy {
        Some(proxy) => match connect_via_proxy(target, proxy, ua, allow_private).await {
            Ok(s) => s,
            Err(e) if route.dns.is_some() => {
                connect_direct(target, route.dns.as_ref(), route.allow_private_addrs)
                    .await
                    .map_err(|direct| format!("{e}；直连也失败：{direct}"))?
            }
            Err(e) => return Err(e),
        },
        None => connect_direct(target, route.dns.as_ref(), route.allow_private_addrs).await?,
    };
    if target.https {
        let connector = lave_runtime::tls::build_platform_tls_connector()
            .map_err(|e| format!("TLS 初始化失败: {e}"))?;
        let name = match target.host.parse::<IpAddr>() {
            Ok(ip) => ServerName::IpAddress(ip.into()),
            Err(_) => ServerName::try_from(target.host.clone()).map_err(|_| "主机名无效")?,
        };
        let mut tls = timeout(CONNECT_TIMEOUT, connector.connect(name, tcp))
            .await
            .map_err(|_| "TLS 握手超时".to_owned())?
            .map_err(|e| format!("TLS 握手失败: {e}"))?;
        exchange(&mut tls, target, &spec, max_bytes).await
    } else {
        let mut tcp = tcp;
        exchange(&mut tcp, target, &spec, max_bytes).await
    }
}

async fn connect_via_proxy(
    target: &ParsedUrl,
    proxy: SocketAddr,
    ua: &str,
    allow_private_addrs: bool,
) -> Result<TcpStream, String> {
    let mut s = timeout(CONNECT_TIMEOUT, TcpStream::connect(proxy))
        .await
        .map_err(|_| "连接本机代理超时".to_owned())?
        .map_err(|e| format!("连接本机代理失败: {e}"))?;
    let authority = format!(
        "{}:{}",
        if target.host.contains(':') {
            format!("[{}]", target.host)
        } else {
            target.host.clone()
        },
        target.port
    );
    let guard = if allow_private_addrs {
        String::new()
    } else {
        format!("{PUBLIC_ONLY_HEADER}: 1\r\n")
    };
    s.write_all(
        format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {ua}\r\n{guard}\r\n"
        )
        .as_bytes(),
    )
    .await
    .map_err(|e| format!("代理握手失败: {e}"))?;
    // Read the tunnel reply byte-wise so no TLS bytes are consumed past the header block.
    let mut head = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = timeout(CONNECT_TIMEOUT, s.read(&mut byte))
            .await
            .map_err(|_| "代理隧道超时".to_owned())?
            .map_err(|e| format!("代理隧道失败: {e}"))?;
        if n == 0 || head.len() > 8192 {
            return Err("代理隧道被关闭".to_owned());
        }
        head.push(byte[0]);
    }
    let status = parse_status(&head).unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err(format!(
            "路由引擎拒绝了订阅主机（HTTP {status}），请检查规则"
        ));
    }
    Ok(s)
}

async fn connect_direct(
    target: &ParsedUrl,
    dns: Option<&Arc<RuntimeDns>>,
    allow_private_addrs: bool,
) -> Result<TcpStream, String> {
    let resolved: Vec<SocketAddr> = if let Ok(ip) = target.host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, target.port)]
    } else {
        match dns {
            Some(dns) => timeout(
                CONNECT_TIMEOUT,
                dns.resolve(&target.host, DnsPurpose::ProxyServer),
            )
            .await
            .map_err(|_| "域名解析超时".to_owned())?
            .map_err(|e| format!("域名解析失败: {e}"))?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, target.port))
            .collect(),
            None => timeout(
                CONNECT_TIMEOUT,
                tokio::net::lookup_host((target.host.as_str(), target.port)),
            )
            .await
            .map_err(|_| "域名解析超时".to_owned())?
            .map_err(|e| format!("域名解析失败: {e}"))?
            .collect(),
        }
    };
    if !allow_private_addrs {
        for addr in &resolved {
            if is_blocked_private_ip(addr.ip()) {
                return Err(format!(
                    "拒绝访问解析到内网或保留地址的主机（{}）",
                    addr.ip()
                ));
            }
        }
    }
    let mut last = "域名没有可用地址".to_owned();
    for addr in resolved.into_iter().take(4) {
        match timeout(CONNECT_TIMEOUT, lave_runtime::connect_outbound_tcp(addr)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = format!("连接 {addr} 失败: {e}"),
            Err(_) => last = format!("连接 {addr} 超时"),
        }
    }
    Err(last)
}

fn parse_status(head: &[u8]) -> Option<u16> {
    let line = head.split(|&b| b == b'\n').next()?;
    std::str::from_utf8(line)
        .ok()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// Bearer tokens are JWT-like (`[A-Za-z0-9._-]`), which also rules out header injection.
fn valid_header_token(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 4096
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

struct RequestSpec<'a> {
    ua: &'a str,
    if_none_match: Option<&'a str>,
    bearer: Option<&'a str>,
    post: Option<&'a JsonPost>,
    send_capabilities: bool,
}

/// Serializes the request head. `X-Lave-Capabilities` is only attached when
/// `spec.send_capabilities` is explicitly enabled (e.g. verified 织渡 / `RuleWeaver` fetches).
fn request_head(target: &ParsedUrl, spec: &RequestSpec<'_>) -> String {
    use std::fmt::Write as _;
    let method = if spec.post.is_some() { "POST" } else { "GET" };
    let accept = if spec.post.is_some() || spec.bearer.is_some() {
        "application/json"
    } else {
        "*/*"
    };
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: {accept}\r\nAccept-Encoding: identity\r\n",
        target.path,
        target.authority(),
        spec.ua,
    );
    if spec.send_capabilities {
        let _ = write!(
            &mut req,
            "{}: {}\r\n",
            lave_core::LAVE_CAPABILITIES_HEADER,
            lave_core::LAVE_CLIENT_CAPABILITIES,
        );
    }
    if let Some(etag) = spec.if_none_match {
        let _ = write!(&mut req, "If-None-Match: {etag}\r\n");
    }
    if let Some(token) = spec.bearer {
        let _ = write!(&mut req, "Authorization: Bearer {token}\r\n");
    }
    if let Some(post) = spec.post {
        let _ = write!(
            &mut req,
            "Content-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n",
            post.body.len()
        );
    }
    req.push_str("Connection: close\r\n\r\n");
    req
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    target: &ParsedUrl,
    spec: &RequestSpec<'_>,
    max_bytes: usize,
) -> Result<Fetched, String> {
    let mut req = request_head(target, spec).into_bytes();
    if let Some(post) = spec.post {
        req.extend_from_slice(&post.body);
    }
    s.write_all(&req)
        .await
        .map_err(|e| format!("发送请求失败: {e}"))?;
    s.flush().await.map_err(|e| format!("发送请求失败: {e}"))?;

    let cap = max_bytes.saturating_add(HEAD_LIMIT);
    let mut raw = Vec::with_capacity(16 * 1024);
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        match s.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > cap {
                    return Err(format!("内容超过 {} MiB 上限", max_bytes >> 20));
                }
            }
            // Many servers close TLS without `close_notify`; the framing check below decides.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("读取响应失败: {e}")),
        }
    }
    parse_response(&raw)
}

/// Parses a complete `Connection: close` HTTP/1.1 response (status, headers, de-chunked body).
pub fn parse_response(raw: &[u8]) -> Result<Fetched, String> {
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("响应不完整（缺少头部）")?;
    if head_end > HEAD_LIMIT {
        return Err("响应头过大".to_owned());
    }
    let head = std::str::from_utf8(&raw[..head_end]).map_err(|_| "响应头不是 UTF-8")?;
    let mut lines = head.split("\r\n");
    let status = parse_status(lines.next().unwrap_or("").as_bytes()).ok_or("响应状态行无效")?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let find = |name: &str| headers.iter().find(|(k, _)| k == name).map(|(_, v)| v);
    let body_raw = &raw[head_end + 4..];
    // RFC 9110 §8.6 / §15.4.5: 1xx, 204, and 304 responses MUST NOT contain a message body,
    // even when Content-Length or Transfer-Encoding metadata headers are echoed from the origin.
    let body = if status == 304 || status == 204 || (100..200).contains(&status) {
        Vec::new()
    } else if find("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        dechunk(body_raw)?
    } else if let Some(len) = find("content-length").and_then(|v| v.parse::<usize>().ok()) {
        if body_raw.len() < len {
            return Err("下载中断（内容不完整）".to_owned());
        }
        body_raw[..len].to_vec()
    } else {
        body_raw.to_vec()
    };
    Ok(Fetched {
        status,
        body,
        headers,
    })
}

fn dechunk(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(data.len());
    loop {
        let line_end = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("分块数据不完整")?;
        let size_str = std::str::from_utf8(&data[..line_end]).map_err(|_| "分块长度无效")?;
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "分块长度无效")?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        // A hostile size (e.g. `ffffffffffffffff`) must not overflow.
        if size.checked_add(2).is_none_or(|end| data.len() < end) {
            return Err("下载中断（分块不完整）".to_owned());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_links_and_rejects_unsafe_ones() {
        let u = parse_url("https://Sub.Example.com/s/abc/loon.conf?token=x#frag").unwrap();
        assert_eq!(u.host, "sub.example.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.path, "/s/abc/loon.conf?token=x");
        let u = parse_url("http://[fd00::1]:8080").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("fd00::1", 8080, "/")
        );
        assert!(parse_url("ftp://x").is_err());
        assert!(parse_url("https://u:p@x.com/").is_err());
        assert!(parse_url("https://x.com/a b").is_err());
        assert!(parse_url("https://:443/").is_err());
    }

    #[test]
    fn resolves_relative_redirects() {
        let base = parse_url("https://a.com/x/y/sub.yaml?t=1").unwrap();
        assert_eq!(resolve_location(&base, "/z"), "https://a.com/z");
        assert_eq!(
            resolve_location(&base, "next.yaml"),
            "https://a.com/x/y/next.yaml"
        );
        assert_eq!(
            resolve_location(&base, "//cdn.b.com/f"),
            "https://cdn.b.com/f"
        );
    }

    #[tokio::test]
    async fn custom_user_agent_is_sent_and_sanitized() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = vec![0u8; 2048];
            let n = sock.read(&mut req).await.unwrap();
            let req_text = String::from_utf8_lossy(&req[..n]).into_owned();
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            req_text
        });

        let route = Route {
            user_agent: Some("CustomSubUA/2.0 (ClashMeta)".to_owned()),
            allow_private_addrs: true,
            send_lave_capabilities: true,
            ..Route::default()
        };
        let fetched = fetch(&format!("http://{addr}/sub"), &route, 1024)
            .await
            .unwrap();
        assert_eq!(fetched.body, b"ok");
        let seen_req = srv.await.unwrap();
        assert!(
            seen_req.contains("User-Agent: CustomSubUA/2.0 (ClashMeta)\r\n"),
            "expected custom UA in request, got: {seen_req}"
        );
        assert!(
            seen_req
                .contains("X-Lave-Capabilities: anytls-ca,ss-aead-obfs-http,domain-wildcards\r\n"),
            "explicit capability opt-in must announce kernel capabilities: {seen_req}"
        );
        assert!(!seen_req.contains("Authorization"));

        // Default Route does not emit X-Lave-Capabilities and uses minimal GENERIC_UA.
        let generic_head = request_head(
            &parse_url("https://cdn.example.com/plugin.js").unwrap(),
            &RequestSpec {
                ua: Route::default().effective_user_agent(),
                if_none_match: None,
                bearer: None,
                post: None,
                send_capabilities: Route::default().send_lave_capabilities,
            },
        );
        assert!(generic_head.contains(&format!("User-Agent: {GENERIC_UA}\r\n")));
        assert!(!generic_head.contains("X-Lave-Capabilities"));
        assert!(!generic_head.contains("mihomo"));

        // Header-injection attempts fall back to default GENERIC_UA.
        let bad = Route {
            user_agent: Some("Bad\r\nX-Injected: 1".to_owned()),
            ..Route::default()
        };
        assert_eq!(bad.effective_user_agent(), GENERIC_UA);
    }

    #[test]
    fn is_blocked_private_ip_covers_reserved_and_mapped_ranges() {
        for blocked in [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.169.254",
            "198.18.0.1",
            "198.19.255.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
            "::ffff:169.254.169.254",
            "::ffff:198.18.0.10",
            "64:ff9b::10.0.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                is_blocked_private_ip(ip),
                "expected {blocked} to be blocked"
            );
        }
        for allowed in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "198.20.0.1",
            "2606:4700:4700::1111",
            "::ffff:1.1.1.1",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                !is_blocked_private_ip(ip),
                "expected {allowed} to be allowed"
            );
        }
    }

    #[tokio::test]
    async fn ssrf_blocks_private_addrs_and_https_to_http_redirect_downgrade() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let err = fetch(&format!("http://{addr}/secret"), &Route::default(), 1024)
            .await
            .unwrap_err();
        assert!(
            err.contains("内网") || err.contains("保留"),
            "unexpected err: {err}"
        );

        let err_local = fetch("https://router.local/config", &Route::default(), 1024)
            .await
            .unwrap_err();
        assert!(
            err_local.contains("内网") || err_local.contains("本机"),
            "{err_local}"
        );

        // HTTPS -> HTTP redirect downgrade must be refused.
        let https_src = parse_url("https://sub.example.com/start").unwrap();
        let http_dst = parse_url("http://sub.example.com/downgraded").unwrap();
        let err_down = validate_redirect_hop(&https_src, &http_dst, &Route::default()).unwrap_err();
        assert!(
            err_down.contains("降级"),
            "unexpected downgrade err: {err_down}"
        );

        // Redirect into cloud metadata / private IP must be refused.
        let meta_dst = parse_url("https://169.254.169.254/latest/meta-data/").unwrap();
        let err_meta = validate_redirect_hop(&https_src, &meta_dst, &Route::default()).unwrap_err();
        assert!(
            err_meta.contains("内网") || err_meta.contains("保留"),
            "{err_meta}"
        );
    }

    #[test]
    fn bearer_is_origin_bound_and_posts_carry_json_bodies() {
        let api = parse_url("https://app.zhidu.app/api/lave/account/catalog").unwrap();
        let other = parse_url("https://cdn.example.com/x").unwrap();
        let fixture = ["fixture", "abc_DEF-123"].join(".");
        let route = Route {
            bearer: Some((
                origin_of("https://app.zhidu.app/").unwrap(),
                fixture.clone(),
            )),
            ..Route::default()
        };
        let pick = |t: &ParsedUrl| {
            route
                .bearer
                .as_ref()
                .filter(|(o, tok)| *o == t.origin() && valid_header_token(tok))
                .map(|(_, tok)| tok.as_str())
        };
        assert_eq!(pick(&api), Some(fixture.as_str()));
        assert_eq!(
            pick(&other),
            None,
            "redirects to another host never see the token"
        );
        assert!(!valid_header_token("abc\r\nX-Evil: 1"));

        let post = JsonPost {
            body: br#"{"username":"u","password":"p"}"#.to_vec(),
        };
        let head = request_head(
            &api,
            &RequestSpec {
                ua: SUBSCRIPTION_UA,
                if_none_match: None,
                bearer: pick(&api),
                post: Some(&post),
                send_capabilities: true,
            },
        );
        assert!(head.starts_with("POST /api/lave/account/catalog HTTP/1.1\r\n"));
        assert!(head.contains(&format!("Authorization: Bearer {fixture}\r\n")));
        assert!(head.contains("Content-Type: application/json; charset=utf-8\r\n"));
        assert!(head.contains(&format!("Content-Length: {}\r\n", post.body.len())));
        assert!(head.contains("Accept: application/json\r\n"));
        assert!(head.ends_with("\r\n\r\n"));
        assert_eq!(
            origin_of("HTTPS://App.Zhidu.App:443/s/x").as_deref(),
            Some("https://app.zhidu.app")
        );
    }

    #[test]
    fn decodes_chunked_and_length_framed_bodies() {
        let r = parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nSubscription-Userinfo: upload=1\r\n\r\n4\r\nWiki\r\n5;x=y\r\npedia\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.body, b"Wikipedia");
        assert_eq!(r.header("subscription-userinfo"), Some("upload=1"));
        let r = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdef").unwrap();
        assert_eq!(r.body, b"abc");
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc").is_err());
        assert!(
            parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWi")
                .is_err()
        );
        assert!(
            parse_response(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nx"
            )
            .is_err(),
            "oversized chunk length must be an error, not an overflow panic"
        );
        // RFC 9110: 304 Not Modified may carry non-zero Content-Length / chunked metadata without body.
        let r304 = parse_response(
            b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 4096\r\nProfile-Update-Interval: 6\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r304.status, 304);
        assert_eq!(r304.body.len(), 0);
        assert_eq!(r304.header("etag"), Some("\"v1\""));
        assert_eq!(r304.header("profile-update-interval"), Some("6"));
    }
}
