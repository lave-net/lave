//! For a configured SS → SOCKS5 route, a spare may negotiate the fixed hop.
//! A spare never receives CONNECT, the final destination, or application data.
use crate::{
    RuntimeError,
    anytls_client::Socks5HopConfig,
    shadowsocks_client::{ProxyIo, ShadowsocksNode},
    trojan_client::{
        TROJAN_SOCKS_TIMEOUT, negotiate_socks5_auth_after_method,
        send_socks5_connect_and_read_reply,
    },
};
use lave_core::socks::SocksTarget;
use std::{
    pin::Pin,
    task::{Context, Waker},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    time::timeout,
};

pub(in crate::tunnel_router) enum Connection {
    Tcp(TcpStream),
    Hop(Prepared),
}

pub(in crate::tunnel_router) struct Prepared {
    pub(super) stream: Box<dyn ProxyIo>,
    pub(super) auth_rtt: Duration,
}

impl Connection {
    pub(in crate::tunnel_router) fn socket(&self) -> &TcpStream {
        match self {
            Self::Tcp(tcp) => tcp,
            Self::Hop(ready) => ready.stream.tcp_socket(),
        }
    }

    // A TCP peek cannot see a queued EOF or bytes already held in a decoder.
    // An idle SOCKS5 hop has no legal server messages before CONNECT.
    pub(super) fn quiet(&mut self) -> bool {
        let Self::Hop(ready) = self else { return true };
        let mut one = [0; 1];
        Pin::new(&mut ready.stream)
            .poll_read(
                &mut Context::from_waker(Waker::noop()),
                &mut ReadBuf::new(&mut one),
            )
            .is_pending()
    }

    pub(super) async fn prepare(
        tcp: TcpStream,
        node: &ShadowsocksNode,
        hop: &Socks5HopConfig,
        on_method: impl FnOnce(),
    ) -> Result<Prepared, RuntimeError> {
        // Use the first encrypted write for the fixed hop and method greeting.
        // Wait for the correct method before proceeding with normal negotiation.
        let mut stream = node.open_on_tcp(tcp, &hop.target()?, &[5, 1, 2]).await?;
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).await?;
        if reply == [5, 2] {
            on_method();
        }
        let start = Instant::now();
        negotiate_socks5_auth_after_method(&mut stream, hop, reply).await?;
        Ok(Prepared {
            stream,
            auth_rtt: start.elapsed(),
        })
    }

    pub(in crate::tunnel_router) async fn open_chain(
        self,
        node: &ShadowsocksNode,
        hop: &Socks5HopConfig,
        target: &SocksTarget,
        early: &[u8],
        on_ready: impl FnOnce(&TcpStream, Duration),
    ) -> Result<Box<dyn ProxyIo>, RuntimeError> {
        // Exactly one foreground owner, even when CONNECT fails. No replay.
        let mut stream = timeout(TROJAN_SOCKS_TIMEOUT, async {
            let Prepared {
                stream: mut io,
                auth_rtt,
            } = match self {
                Self::Tcp(tcp) => Self::prepare(tcp, node, hop, || {}).await?,
                Self::Hop(ready) => ready,
            };
            // Refill after a successful hop handshake, in parallel with the
            // foreground CONNECT. No additional work for a refused method.
            on_ready(io.tcp_socket(), auth_rtt);
            send_socks5_connect_and_read_reply(&mut io, target).await?;
            Ok::<_, RuntimeError>(io)
        })
        .await
        .map_err(|_| RuntimeError::Timeout)??;
        if !early.is_empty() {
            stream.write_all(early).await?;
        }
        Ok(stream)
    }
}
