//! Native Shadowsocks AEAD transport. The optional simple-obfs HTTP header applies
//! to TCP only. UDP uses standard Shadowsocks datagrams.
use crate::{RuntimeError, anytls_client::dial_tcp_with_tail};
use base64::{Engine, engine::general_purpose::URL_SAFE};
use lave_core::{
    profile::ProfileNode,
    socks::{Address as LaveAddress, SocksTarget},
};
use shadowsocks::{
    ProxyClientStream, ServerConfig,
    config::ServerType,
    context::{Context as SsContext, SharedContext},
    relay::socks5::Address,
};
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncBufRead, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::TcpStream,
};

pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone)]
pub struct ShadowsocksNode {
    pub(crate) name: Arc<str>,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) config: Arc<ServerConfig>,
    pub(crate) context: SharedContext,
    obfs_host: Option<String>,
    node_tos: Option<u8>,
}

impl std::fmt::Debug for ShadowsocksNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowsocksNode")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl ShadowsocksNode {
    pub(crate) fn from_profile(node: &ProfileNode) -> Result<Self, RuntimeError> {
        node.validate_shadowsocks()
            .map_err(|_| RuntimeError::Protocol("invalid Shadowsocks configuration".into()))?;
        let cipher = node
            .cipher
            .as_deref()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| RuntimeError::Protocol("invalid Shadowsocks cipher".into()))?;
        let config = ServerConfig::new(
            (node.server.clone(), node.port),
            node.password
                .as_ref()
                .ok_or_else(|| RuntimeError::Protocol("missing Shadowsocks password".into()))?
                .clone(),
            cipher,
        )
        .map_err(|_| RuntimeError::Protocol("invalid Shadowsocks configuration".into()))?;
        Ok(Self {
            name: Arc::from(node.name.as_str()),
            host: node.server.clone(),
            port: node.port,
            config: Arc::new(config),
            context: SsContext::new_shared(ServerType::Local),
            obfs_host: node.plugin_opts.as_ref().map(|o| o.host.clone()),
            node_tos: node.wanfuse_egress.as_deref().and_then(parse_node_tos),
        })
    }

    /// Resolve once per session so SOCKS control and data sockets use the same lane.
    /// Explicit WRL keeps its existing behavior even if automatic tagging is off.
    pub(crate) fn egress_tos(&self, rule_tos: u8, bridge_tos: u8) -> u8 {
        if rule_tos != 0 || bridge_tos == 0 {
            rule_tos
        } else {
            self.node_tos.unwrap_or(bridge_tos)
        }
    }

    /// Whether this node configures an explicit per-node `WanFuse` DSCP class.
    pub(crate) const fn has_explicit_tos(&self) -> bool {
        self.node_tos.is_some()
    }

    pub(crate) async fn open(
        &self,
        addrs: &[IpAddr],
        target: &SocksTarget,
        tos: u8,
        early: &[u8],
    ) -> Result<Box<dyn ProxyIo>, RuntimeError> {
        let tcp = self.connect_tcp(addrs.into(), tos).await?;
        self.open_on_tcp(tcp, target, early).await
    }

    pub(crate) async fn connect_tcp(
        &self,
        addrs: crate::dial::Candidates<'_>,
        tos: u8,
    ) -> Result<TcpStream, RuntimeError> {
        let tcp =
            dial_tcp_with_tail(&addrs.initial, self.port, CONNECT_TIMEOUT, tos, addrs.tail).await?;
        crate::configure_tunnel_tcp_bbr(&tcp);
        Ok(tcp)
    }

    /// Consume a pristine TCP socket exactly once, with a new cipher stream
    /// for this destination. Never retry after the first encrypted write.
    pub(crate) async fn open_on_tcp(
        &self,
        tcp: TcpStream,
        target: &SocksTarget,
        early: &[u8],
    ) -> Result<Box<dyn ProxyIo>, RuntimeError> {
        let addr = ss_address(target);
        let mut stream: Box<dyn ProxyIo> = if let Some(host) = &self.obfs_host {
            Box::new(ProxyClientStream::from_stream(
                self.context.clone(),
                HttpObfs::new(tcp, host, self.port)?,
                &self.config,
                addr,
            ))
        } else {
            Box::new(ProxyClientStream::from_stream(
                self.context.clone(),
                tcp,
                &self.config,
                addr,
            ))
        };
        // A zero-byte first write sends the encrypted destination for server-first protocols.
        if early.is_empty() {
            let _ = stream.write(&[]).await?;
        } else {
            stream.write_all(early).await?;
        }
        Ok(stream)
    }
}

// Parse once when building the profile. Unknown optional hints use the bridge default.
fn parse_node_tos(raw: &str) -> Option<u8> {
    use lave_core::WrlEgressIntent;
    let (kind, arg) = raw
        .trim()
        .trim_start_matches('@')
        .strip_suffix(')')?
        .split_once('(')?;
    let intent = if kind.eq_ignore_ascii_case("wan") {
        WrlEgressIntent::parse_wan(arg, 0)
    } else if kind.eq_ignore_ascii_case("bond") {
        WrlEgressIntent::parse_bond(arg, 0)
    } else {
        return None;
    };
    intent.as_ref().ok().map(crate::egress_intent_to_tos)
}

pub(crate) fn ss_address(target: &SocksTarget) -> Address {
    match &target.address {
        LaveAddress::Domain(domain) => Address::DomainNameAddress(domain.to_string(), target.port),
        LaveAddress::Ipv4(ip) => Address::SocketAddress((*ip, target.port).into()),
        LaveAddress::Ipv6(ip) => Address::SocketAddress((*ip, target.port).into()),
    }
}

/// Stream shared by the byte-oriented relays. Keep access to `TCP_INFO` on the real socket.
pub trait ProxyIo: AsyncRead + AsyncWrite + Send + Sync + Unpin + std::fmt::Debug {
    fn tcp_socket(&self) -> &TcpStream;
}
impl ProxyIo for tokio_rustls::client::TlsStream<TcpStream> {
    fn tcp_socket(&self) -> &TcpStream {
        self.get_ref().0
    }
}
impl ProxyIo for ProxyClientStream<TcpStream> {
    fn tcp_socket(&self) -> &TcpStream {
        self.get_ref()
    }
}
impl ProxyIo for ProxyClientStream<HttpObfs> {
    fn tcp_socket(&self) -> &TcpStream {
        self.get_ref().socket.get_ref()
    }
}

#[derive(Debug)]
struct HttpObfs {
    socket: BufReader<TcpStream>,
    request: Option<String>,
    prefix_pos: usize,
    response_header: Option<Vec<u8>>,
}

impl HttpObfs {
    fn new(tcp: TcpStream, host: &str, port: u16) -> io::Result<Self> {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(io::Error::other)?;
        let key = URL_SAFE.encode(nonce);
        let authority = if port == 80 {
            host.to_owned()
        } else {
            format!("{host}:{port}")
        };
        let header = format!(
            "GET / HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: curl/7.52.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {key}\r\n"
        );
        Ok(Self {
            socket: BufReader::new(tcp),
            request: Some(header),
            prefix_pos: 0,
            response_header: Some(Vec::new()),
        })
    }
}

impl AsyncWrite for HttpObfs {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(prefix) = &mut this.request {
            if !prefix.ends_with("\r\n\r\n") {
                use std::fmt::Write;
                let _ = write!(prefix, "Content-Length: {}\r\n\r\n", buf.len());
            }
            while this.prefix_pos < prefix.len() {
                // Submit the transport header and first ciphertext in one
                // syscall. Report only body bytes, even on a short write.
                let header = &prefix.as_bytes()[this.prefix_pos..];
                let chunks = [io::IoSlice::new(header), io::IoSlice::new(buf)];
                let n = ready!(Pin::new(this.socket.get_mut()).poll_write_vectored(cx, &chunks))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                if n > header.len() {
                    let written = n - header.len();
                    this.request = None;
                    return Poll::Ready(Ok(written));
                }
                this.prefix_pos += n;
            }
            this.request = None;
        }
        Pin::new(this.socket.get_mut()).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().socket.get_mut()).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().socket.get_mut()).poll_shutdown(cx)
    }
}

impl AsyncRead for HttpObfs {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while let Some(header) = &mut this.response_header {
            let buf = ready!(Pin::new(&mut this.socket).poll_fill_buf(cx))?;
            if buf.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            let mut used = 0;
            for byte in buf {
                used += 1;
                header.push(*byte);
                if header.len() > 8192 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "oversize obfs HTTP header",
                    )));
                }
                if header.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let complete = header.ends_with(b"\r\n\r\n");
            Pin::new(&mut this.socket).consume(used);
            if complete {
                if !header.starts_with(b"HTTP/1.1 101 ") {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid obfs upgrade response",
                    )));
                }
                this.response_header = None;
            }
        }
        Pin::new(&mut this.socket).poll_read(cx, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn fragmented_obfs_upgrade_preserves_first_encrypted_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(tcp);
            let mut header = String::new();
            loop {
                let bytes = reader.read_line(&mut header).await.unwrap();
                assert!(bytes > 0 && header.len() <= 1024);
                if header.ends_with("\r\n\r\n") {
                    break;
                }
            }
            assert!(header.starts_with("GET / HTTP/1.1\r\n"));
            assert!(header.contains("Host: obfs.example:9999\r\n"));
            assert!(header.contains("Content-Length: 5\r\n"));
            let mut body = [0; 5];
            reader.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"first");
            let socket = reader.get_mut();
            socket
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r")
                .await
                .unwrap();
            tokio::task::yield_now().await;
            socket.write_all(b"\nabcde").await.unwrap();
        });
        let mut stream = HttpObfs::new(
            TcpStream::connect(addr).await.unwrap(),
            "obfs.example",
            9999,
        )
        .unwrap();
        stream.write_all(b"first").await.unwrap();
        let mut resp = [0; 5];
        stream.read_exact(&mut resp[..2]).await.unwrap();
        stream.read_exact(&mut resp[2..]).await.unwrap();
        assert_eq!(&resp, b"abcde");
        server.await.unwrap();
    }

    #[test]
    fn wanfuse_rule_precedes_node_and_bridge_for_tcp_and_udp() {
        let mut profile: ProfileNode = serde_json::from_value(serde_json::json!({
            "name":"sample","type":"ss","server":"example.test","port":443,
            "cipher":"aes-128-gcm","password":"fixture","udp":true
        }))
        .unwrap();
        let primary = crate::TOS_WANFUSE_PRIMARY;
        let balance = crate::TOS_WANFUSE_BALANCE;
        for (hint, expected) in [
            (None, primary),
            (Some("bond(smoothing)"), crate::TOS_WANFUSE_BOND_SMOOTHING),
            (
                Some("@wan(lowest_latency)"),
                crate::TOS_WANFUSE_LOWEST_LATENCY,
            ),
            (Some("bond(invalid)"), primary),
        ] {
            profile.wanfuse_egress = hint.map(str::to_owned);
            let node = ShadowsocksNode::from_profile(&profile).unwrap();
            assert_eq!(node.egress_tos(0, primary), expected);
            assert_eq!(node.egress_tos(balance, primary), balance);
            assert_eq!(node.egress_tos(0, 0), 0);
            assert_eq!(node.egress_tos(balance, 0), balance);
        }
    }

    #[test]
    fn rejects_unknown_transports_before_building_a_client() {
        let plain = serde_json::json!({
            "name": "sample", "type": "ss", "server": "example.test", "port": 443,
            "cipher": "aes-128-gcm", "password": "fixture", "udp": true
        });
        let build = |j| ShadowsocksNode::from_profile(&serde_json::from_value(j).unwrap());
        assert!(build(plain.clone()).is_ok());
        let mut obfs = plain.clone();
        obfs["plugin"] = "obfs".into();
        obfs["plugin-opts"] = serde_json::json!({"mode":"http","host":"safe.test"});
        assert!(build(obfs.clone()).is_ok());
        obfs["plugin-opts"]["host"] = "header\r\nInjected: 1".into();
        assert!(build(obfs.clone()).is_err());
        obfs["plugin-opts"] = serde_json::json!({"mode":"tls","host":"safe.test"});
        assert!(build(obfs).is_err());
        let mut missing_password = plain.clone();
        missing_password.as_object_mut().unwrap().remove("password");
        assert!(build(missing_password).is_err());
        let mut wrong_cipher = plain;
        wrong_cipher["cipher"] = "none".into();
        assert!(build(wrong_cipher).is_err());
    }

    #[tokio::test]
    async fn connect_tcp_invokes_tunnel_bbr_tuning() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let profile: ProfileNode = serde_json::from_value(serde_json::json!({
            "name": "bbr-sample", "type": "ss", "server": "127.0.0.1", "port": addr.port(),
            "cipher": "aes-128-gcm", "password": "fixture"
        }))
        .unwrap();
        let node = ShadowsocksNode::from_profile(&profile).unwrap();

        let prev_bbr = crate::tide_bbr_enabled();
        crate::set_tide_bbr_enabled(true);
        let before = crate::tide_bbr_stats();
        let ips = [addr.ip()];
        let tcp = node.connect_tcp(ips.as_slice().into(), 0).await.unwrap();
        let after = crate::tide_bbr_stats();
        crate::set_tide_bbr_enabled(prev_bbr);
        drop(tcp);
        let _ = srv.await;

        assert!(
            after.0.saturating_add(after.1) > before.0.saturating_add(before.1),
            "ShadowsocksNode::connect_tcp must apply configure_tunnel_tcp_bbr"
        );
    }
}
