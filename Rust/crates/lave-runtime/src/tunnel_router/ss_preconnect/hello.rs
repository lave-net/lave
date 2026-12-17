//! A single fresh handshake on the original route. No pooling, route
//! evaluation or replay of SS ciphertext.
use super::{Epoch, ShadowsocksNode};
use crate::{shadowsocks_client::ProxyIo, tunnel_router::TunnelRouter};
use lave_core::socks::SocksTarget;
use std::{
    io::ErrorKind,
    net::SocketAddr,
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::TcpStream,
    sync::{Semaphore, SemaphorePermit},
    time::timeout,
};

pub const SS_HELLO_REPLY_TIMEOUT: Duration = Duration::from_millis(1100);
const MAX_HELLO: usize = 4096;
const REOPEN: Duration = Duration::from_millis(450);
const RETRY_GAP: Duration = Duration::from_secs(1);
// Cap temporary copies at 256 KiB even if no peer ever answers. Never
// queue a healthy dial behind another handshake.
static SLOTS: Semaphore = Semaphore::const_new(64);

#[derive(Default)]
struct Counts {
    ineligible: AtomicU64,
    suppressed: AtomicU64,
    attempted: AtomicU64,
    reopened: AtomicU64,
    replied: AtomicU64,
}

static COUNTS: LazyLock<Counts> = LazyLock::new(Counts::default);
static LAST: Mutex<Option<Instant>> = Mutex::new(None);

/// Aggregate telemetry snapshot for bounded single-hop Shadowsocks `ClientHello` recovery.
#[must_use]
pub fn ss_hello_recovery_snapshot() -> serde_json::Value {
    COUNTS.snapshot()
}

impl Counts {
    fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "ineligible": self.ineligible.load(Ordering::Relaxed),
            "suppressed": self.suppressed.load(Ordering::Relaxed),
            "attempted": self.attempted.load(Ordering::Relaxed),
            "reopened": self.reopened.load(Ordering::Relaxed),
            "replied": self.replied.load(Ordering::Relaxed),
        })
    }
}

/// Records that a reopened Shadowsocks handshake stream received its first server byte.
pub fn record_ss_hello_replied() {
    COUNTS.replied.fetch_add(1, Ordering::Relaxed);
}

fn permit(last: &Mutex<Option<Instant>>, now: Instant) -> bool {
    let mut at = last
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if at.is_some_and(|ts| now.saturating_duration_since(ts) < RETRY_GAP) {
        return false;
    }
    *at = Some(now);
    true
}

fn is_chatgpt_hello_host(name: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "chatgpt.com",
        "openai.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "chatgpt.livekit.cloud",
    ];
    lave_core::domain::Domain::normalize_cow(name.trim()).is_ok_and(|normalized| {
        SUFFIXES
            .iter()
            .any(|suffix| lave_core::matcher::domain_matches_suffix(&normalized, suffix))
    })
}

/// One-use route captured during the initial single-hop SS dial. Contains
/// neither credentials nor client bytes, and is never exported in the trace.
pub struct SsHelloRoute {
    router: u64,
    revision: u64,
    epoch: Epoch,
    peer: SocketAddr,
    tos: u8,
    allow_cake_cs4: bool,
    exit: std::sync::Arc<str>,
    target: SocksTarget,
    opened: Instant,
}

impl std::fmt::Debug for SsHelloRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsHelloRoute").finish_non_exhaustive()
    }
}

impl SsHelloRoute {
    pub(in crate::tunnel_router) fn capture(
        router: &TunnelRouter,
        initial: (u64, Epoch),
        node: &ShadowsocksNode,
        tcp: &TcpStream,
        tos: u8,
        allow_cake_cs4: bool,
        target: &SocksTarget,
    ) -> Option<Box<Self>> {
        let name = target.address.domain()?.as_str();
        if target.port != 443 || !is_chatgpt_hello_host(name) {
            return None;
        }
        let peer = tcp.peer_addr().ok()?;
        let plan = Self {
            router: router.router_id(),
            revision: initial.0,
            epoch: initial.1,
            peer,
            tos,
            allow_cake_cs4,
            exit: node.name.clone(),
            target: target.clone(),
            opened: Instant::now(),
        };
        (peer.port() == node.port && plan.current(router)).then(|| Box::new(plan))
    }

    fn current(&self, router: &TunnelRouter) -> bool {
        self.router == router.router_id()
            && self.revision == router.route_memo_epoch()
            && self.epoch.same_route(router.ss_preconnect.epoch())
            && !router.stopped.load(Ordering::Acquire)
            && self.opened.elapsed() <= Duration::from_secs(2)
    }

    /// Accept only an entire single TLS record with exactly one matching
    /// `ClientHello`. This check runs only after an unexpected pre-reply EOF.
    pub fn accepts(&self, bytes: &[u8]) -> bool {
        self.target
            .address
            .domain()
            .is_some_and(|host| hello_for(bytes, host.as_str()))
    }

    /// Reopen on the original proxy socket address and traffic class only.
    /// One new cipher stream owns the fresh socket. No fallback or recursion.
    pub async fn reopen(self, router: &TunnelRouter, hello: &[u8]) -> Option<Box<dyn ProxyIo>> {
        if !self.current(router) || !self.accepts(hello) {
            return None;
        }
        let node = router.ss_configs.get(self.exit.as_ref())?;
        let tcp = node
            .connect_tcp([self.peer.ip()].as_slice().into(), self.tos)
            .await
            .ok()?;
        if !self.current(router) || tcp.peer_addr().ok()? != self.peer {
            return None;
        }
        if self.allow_cake_cs4 {
            let _ = crate::apply_tunnel_socket_tos(&tcp, crate::TOS_CS4);
        }
        let fresh = node.open_on_tcp(tcp, &self.target, hello).await.ok()?;
        self.current(router).then_some(fresh)
    }
}

/// Strictly bounded multi-segment TLS `ClientHello` capture & single pre-reply EOF repair.
/// Retains at most one initial TLS `ClientHello` record (`<= 4096` bytes) across TCP segments
/// (e.g. Post-Quantum `X25519MLKEM768` split `ClientHello`) and disarms immediately on any extra
/// client data, non-TLS bytes, or first downstream reply byte.
pub struct SsHelloHandshake(Mutex<Option<Attempt>>);

impl std::fmt::Debug for SsHelloHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsHelloHandshake").finish_non_exhaustive()
    }
}

struct Attempt {
    route: Box<SsHelloRoute>,
    first: Vec<u8>,
    expected: Option<usize>,
    _slot: SemaphorePermit<'static>,
}

#[inline]
fn byte_at(first: &[u8], extra: &[u8], idx: usize) -> u8 {
    if let Some(&b) = first.get(idx) {
        b
    } else {
        extra[idx - first.len()]
    }
}

impl Attempt {
    fn capture(&mut self, bytes: &[u8]) -> Option<()> {
        if bytes.is_empty() {
            return Some(());
        }
        if self.expected.is_some_and(|exp| self.first.len() >= exp) {
            return None;
        }
        let new_len = self.first.len().checked_add(bytes.len())?;
        if new_len > MAX_HELLO {
            return None;
        }
        if byte_at(&self.first, bytes, 0) != 22 {
            return None;
        }
        if new_len >= 2 && byte_at(&self.first, bytes, 1) != 3 {
            return None;
        }
        if new_len >= 3 && !matches!(byte_at(&self.first, bytes, 2), 1 | 3) {
            return None;
        }
        if let Some(exp) = self.expected {
            if new_len > exp {
                return None;
            }
        } else if new_len >= 5 {
            let exp = usize::from(u16::from_be_bytes([
                byte_at(&self.first, bytes, 3),
                byte_at(&self.first, bytes, 4),
            ])) + 5;
            if !(48..=MAX_HELLO).contains(&exp) || new_len > exp {
                return None;
            }
            self.expected = Some(exp);
        }
        if new_len >= 6 && byte_at(&self.first, bytes, 5) != 1 {
            return None;
        }
        self.first.extend_from_slice(bytes);
        Some(())
    }

    fn take_if_eligible(self, sent: u64) -> Option<Self> {
        if self.expected == Some(self.first.len())
            && self.first.len() as u64 == sent
            && self.route.accepts(&self.first)
        {
            Some(self)
        } else {
            COUNTS.ineligible.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    async fn reopen_bounded(self, router: &TunnelRouter) -> Option<Box<dyn ProxyIo>> {
        timeout(REOPEN, async {
            if !permit(&LAST, Instant::now()) {
                COUNTS.suppressed.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            COUNTS.attempted.fetch_add(1, Ordering::Relaxed);
            self.route.reopen(router, &self.first).await
        })
        .await
        .ok()
        .flatten()
    }
}

impl SsHelloHandshake {
    #[must_use]
    pub fn new(route: Option<Box<SsHelloRoute>>, early: &[u8]) -> Option<Self> {
        let mut state = Attempt {
            route: route?,
            first: Vec::new(),
            expected: None,
            _slot: SLOTS.try_acquire().ok()?,
        };
        if !early.is_empty() {
            state.capture(early)?;
        }
        Some(Self(Mutex::new(Some(state))))
    }

    /// Captures prefix chunks belonging exclusively to the initial TLS `ClientHello` record.
    /// Returns `false` and disarms immediately once non-hello or trailing bytes appear.
    pub fn uplink(&self, bytes: &[u8]) -> bool {
        let mut slot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(mut h) = slot.take() else {
            return false;
        };
        if h.capture(bytes).is_some() {
            *slot = Some(h);
            true
        } else {
            false
        }
    }

    pub fn answered(&self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }

    pub async fn repair_tcp(
        self,
        router: &TunnelRouter,
        client: &TcpStream,
        kind: Option<ErrorKind>,
        sent: u64,
    ) -> Option<Box<dyn ProxyIo>> {
        if kind != Some(ErrorKind::UnexpectedEof) {
            return None;
        }
        let h = self
            .0
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)?
            .take_if_eligible(sent)?;

        // Check nonblocking socket before spending the process-wide permit, then
        // continue watching during the dial without consuming client bytes.
        let socket = socket2::SockRef::from(client);
        if !matches!(
            socket.peek(&mut [std::mem::MaybeUninit::uninit()]),
            Err(e) if e.kind() == ErrorKind::WouldBlock
        ) {
            return None;
        }
        let mut probe = [0];
        let reopened = tokio::select! {
            biased;
            _ = client.peek(&mut probe) => None,
            result = h.reopen_bounded(router) => result,
        }?;
        COUNTS.reopened.fetch_add(1, Ordering::Relaxed);
        Some(reopened)
    }

    pub async fn repair_if_idle(
        self,
        router: &TunnelRouter,
        kind: Option<ErrorKind>,
        sent: u64,
        is_idle: impl Fn() -> bool,
    ) -> Option<Box<dyn ProxyIo>> {
        if kind != Some(ErrorKind::UnexpectedEof) {
            return None;
        }
        let h = self
            .0
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)?
            .take_if_eligible(sent)?;
        if !is_idle() {
            return None;
        }
        let reopened = h.reopen_bounded(router).await?;
        if !is_idle() {
            return None;
        }
        COUNTS.reopened.fetch_add(1, Ordering::Relaxed);
        Some(reopened)
    }
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = data.split_at_checked(n)?;
    *data = tail;
    Some(head)
}

fn vector<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = u16::from_be_bytes(take(data, 2)?.try_into().ok()?);
    take(data, usize::from(n))
}

fn hello_for(bytes: &[u8], name: &str) -> bool {
    // An incomplete record, another handshake in the same record, an
    // appended CCS or 0-RTT data must all decline recovery.
    if !(48..=4096).contains(&bytes.len())
        || !matches!(bytes[2], 1 | 3)
        || !lave_core::sniff::is_strictly_replayable_tls_client_hello(bytes)
        || usize::from(u16::from_be_bytes([bytes[3], bytes[4]])) + 5 != bytes.len()
        || bytes[6] != 0
        || usize::from(u16::from_be_bytes([bytes[7], bytes[8]])) + 9 != bytes.len()
        || bytes[9..11] != [3, 3]
    {
        return false;
    }
    if ordinary_extensions(&bytes[43..]).is_none() {
        return false;
    }
    // Use the existing TLS decoder for SNI, duplicate extensions and
    // structure. Never complete a server-side handshake or inspect records
    // that follow the hello.
    let mut input = bytes;
    let mut acceptor = rustls::server::Acceptor::default();
    if acceptor.read_tls(&mut input).ok() != Some(bytes.len()) {
        return false;
    }
    let Ok(Some(accepted)) = acceptor.accept() else {
        return false;
    };
    accepted
        .client_hello()
        .server_name()
        .is_some_and(|sni| sni.eq_ignore_ascii_case(name))
}

fn ordinary_extensions(mut data: &[u8]) -> Option<()> {
    let sid = usize::from(*take(&mut data, 1)?.first()?);
    if sid > 32 {
        return None;
    }
    take(&mut data, sid)?;
    let suites = vector(&mut data)?;
    if suites.is_empty() || !suites.len().is_multiple_of(2) || take(&mut data, 2)? != [1, 0] {
        return None;
    }
    let mut exts = vector(&mut data)?;
    if !data.is_empty() {
        return None;
    }
    while !exts.is_empty() {
        let code = u16::from_be_bytes(take(&mut exts, 2)?.try_into().ok()?);
        // Exclude PSK, early data, ECH and any non-empty session ticket.
        let body = vector(&mut exts)?;
        if matches!(code, 41 | 42 | 0xfe0d) || (code == 35 && !body.is_empty()) {
            return None;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ClientConfig, ClientConnection, RootCertStore};
    use std::sync::Arc;

    fn client(name: &'static str) -> Vec<u8> {
        let cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
        let mut conn = ClientConnection::new(Arc::new(cfg), name.try_into().unwrap()).unwrap();
        let mut bytes = Vec::new();
        conn.write_tls(&mut bytes).unwrap();
        bytes
    }

    fn extend(mut ch: Vec<u8>, ext: &[u8]) -> Vec<u8> {
        let mut q = &ch[43..];
        let n = usize::from(q[0]);
        q = &q[1 + n..];
        vector(&mut q).unwrap();
        let at = ch.len() - q.len() + 2;
        for i in [3, 7, at] {
            let n = u16::from_be_bytes([ch[i], ch[i + 1]]) + u16::try_from(ext.len()).unwrap();
            ch[i..i + 2].copy_from_slice(&n.to_be_bytes());
        }
        ch.extend_from_slice(ext);
        ch
    }

    #[test]
    fn only_an_entire_single_matching_handshake_is_considered() {
        let name = "chatgpt.com";
        let hello = client(name);
        assert!(hello_for(&hello, name));
        assert!(!hello_for(&hello, "api.openai.com"));
        assert!(!hello_for(&client("chatgpt.com.example"), name));
        for n in 0..hello.len() {
            assert!(!hello_for(&hello[..n], name));
        }
        for extra in [
            &[0x14, 3, 3, 0, 1, 1][..],
            &[0x17, 3, 3, 0, 1, 1],
            &[0],
            &hello,
        ] {
            assert!(!hello_for(&[hello.as_slice(), extra].concat(), name));
        }
        for i in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 43] {
            let mut altered = hello.clone();
            altered[i] = 255;
            assert!(!hello_for(&altered, name));
        }
        assert!(!hello_for(b"POST / HTTP/1.1\r\n\r\n", name));
    }

    #[test]
    fn no_early_data_psk_ech_or_resumption() {
        let name = "chatgpt.com";
        let hello = client(name);
        for ext in [
            &[0, 41, 0, 1, 1][..],
            &[0, 42, 0, 0],
            &[0xfe, 0x0d, 0, 1, 0],
            &[0, 35, 0, 1, 7],
            &[0, 0, 0, 1, 1],
            &[0, 41, 0, 7, 1],
            &[0, 42, 0],
        ] {
            assert!(!hello_for(&extend(hello.clone(), ext), name));
        }
        assert!(!hello_for(&extend(hello, &[0; 4096]), name));
    }

    #[test]
    fn admission_is_bounded_even_when_the_clock_samples_race() {
        let at = Instant::now();
        let limit = Mutex::new(None);
        assert!(permit(&limit, at));
        assert!(!permit(&limit, at));
        assert!(!permit(
            &limit,
            at + RETRY_GAP.saturating_sub(Duration::from_millis(1))
        ));
        assert!(permit(&limit, at + RETRY_GAP));
        assert!(!permit(&limit, at));
    }

    #[test]
    fn hello_host_matching_covers_chatgpt_app_and_rejects_unrelated() {
        for host in [
            "chatgpt.com",
            "ws.chatgpt.com",
            "ab.chatgpt.com",
            "api.openai.com",
            "ios.chat.openai.com",
            "auth.openai.com",
            "sentinel.openai.com",
            "cdn.oaistatic.com",
            "files.oaiusercontent.com",
            "chatgpt.livekit.cloud",
            "us-east.turn.chatgpt.livekit.cloud.",
        ] {
            assert!(is_chatgpt_hello_host(host), "expected match for {host}");
        }
        for host in [
            "chatgpt.com.test",
            "mychatgpt.com",
            "unrelated.livekit.cloud",
            "turn.livekit.cloud",
            "mychatgpt.livekit.cloud",
            "openai.com.evil.example",
            "example.org",
        ] {
            assert!(!is_chatgpt_hello_host(host), "unexpected match for {host}");
        }
    }
}
