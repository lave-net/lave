use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use lave_core::KernelError;
use lave_core::connect::ConnectResponse;
use lave_core::policy::{Policy, Route, RouteDecision};
use lave_core::socks::{
    Address, ReplyCode, SOCKS5_VERSION, SocksTarget, encode_reply, parse_connect_header,
    reply_code_for_direct_error,
};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::server::{EventCallback, ProxyEvent, ProxyMetrics};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_CHUNK_SIZE: usize = 16_384;

enum EstablishedRemote {
    Direct(TcpStream),
    Gateway {
        stream: Box<tokio_rustls::client::TlsStream<TcpStream>>,
        initial: Vec<u8>,
    },
}

/// Executes a single SOCKS5 session end-to-end with an immutable policy snapshot.
pub async fn handle_flow(
    mut client: TcpStream,
    policy: Arc<Policy>,
    tls: TlsConnector,
    metrics: Arc<ProxyMetrics>,
    on_event: Option<EventCallback>,
) {
    let _ = client.set_nodelay(true);

    let Ok(Some(established)) = timeout(
        HANDSHAKE_TIMEOUT,
        handshake_and_dial(&mut client, &policy, &tls, &metrics, on_event.as_ref()),
    )
    .await
    else {
        return;
    };

    match established {
        EstablishedRemote::Direct(mut remote) => {
            let (mut cr, mut cw) = client.split();
            let (mut rr, mut rw) = remote.split();
            let _ = tokio::try_join!(
                relay_half(&mut cr, &mut rw, &metrics.bytes_up),
                relay_half(&mut rr, &mut cw, &metrics.bytes_down),
            );
        }
        EstablishedRemote::Gateway {
            stream: remote,
            initial,
        } => {
            if !initial.is_empty() {
                if client.write_all(&initial).await.is_err() {
                    return;
                }
                metrics
                    .bytes_down
                    .fetch_add(initial.len() as u64, Ordering::Relaxed);
            }
            let (mut cr, mut cw) = client.split();
            let (mut rr, mut rw) = tokio::io::split(remote);
            let _ = tokio::try_join!(
                relay_half(&mut cr, &mut rw, &metrics.bytes_up),
                relay_half(&mut rr, &mut cw, &metrics.bytes_down),
            );
        }
    }
}

async fn handshake_and_dial(
    client: &mut TcpStream,
    policy: &Policy,
    tls: &TlsConnector,
    metrics: &ProxyMetrics,
    on_event: Option<&EventCallback>,
) -> Option<EstablishedRemote> {
    // 1. SOCKS5 method negotiation (RFC 1928 §3).
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting).await.ok()?;
    if greeting[0] != SOCKS5_VERSION || greeting[1] == 0 {
        return None;
    }

    let method_count = usize::from(greeting[1]);
    let mut methods = [0u8; 255];
    client.read_exact(&mut methods[..method_count]).await.ok()?;

    let allowed = methods[..method_count].contains(&0);
    client
        .write_all(&[SOCKS5_VERSION, if allowed { 0 } else { 0xFF }])
        .await
        .ok()?;
    if !allowed {
        return None;
    }

    // 2. SOCKS5 request header + target (RFC 1928 §4).
    let mut header = [0u8; 4];
    client.read_exact(&mut header).await.ok()?;
    let atyp = match parse_connect_header(header) {
        Ok(atyp) => atyp,
        Err(KernelError::UnsupportedCommand) => {
            send_reply(client, ReplyCode::CommandNotSupported, None).await;
            return None;
        }
        Err(KernelError::UnsupportedAddress) => {
            send_reply(client, ReplyCode::AddressTypeNotSupported, None).await;
            return None;
        }
        Err(_) => {
            send_reply(client, ReplyCode::GeneralFailure, None).await;
            return None;
        }
    };

    let mut addr_buf = [0u8; 255];
    let addr_len = match atyp {
        1 => 4,
        4 => 16,
        3 => {
            let mut len_byte = [0u8; 1];
            client.read_exact(&mut len_byte).await.ok()?;
            if len_byte[0] == 0 {
                send_reply(client, ReplyCode::AddressTypeNotSupported, None).await;
                return None;
            }
            usize::from(len_byte[0])
        }
        _ => {
            send_reply(client, ReplyCode::AddressTypeNotSupported, None).await;
            return None;
        }
    };

    client.read_exact(&mut addr_buf[..addr_len]).await.ok()?;
    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes).await.ok()?;

    let Ok(target) = SocksTarget::parse(atyp, &addr_buf[..addr_len], port_bytes) else {
        send_reply(client, ReplyCode::GeneralFailure, None).await;
        return None;
    };

    // 3. Evaluate immutable policy snapshot.
    let decision = policy.decide(target.address.domain());
    record_decision(metrics, decision);
    if let Some(cb) = on_event {
        cb(ProxyEvent::Decision(decision));
    }

    // 4. Execute route decision.
    match decision.action {
        Route::Reject => {
            send_reply(client, ReplyCode::NotAllowedByRuleset, None).await;
            None
        }
        Route::Direct => dial_direct(client, &target).await,
        Route::Forward => dial_gateway(client, policy, tls, &target).await,
    }
}

async fn dial_direct(client: &mut TcpStream, target: &SocksTarget) -> Option<EstablishedRemote> {
    let connect_result = match &target.address {
        Address::Ipv4(ip) => {
            TcpStream::connect(SocketAddr::new(IpAddr::V4(*ip), target.port)).await
        }
        Address::Ipv6(ip) => {
            TcpStream::connect(SocketAddr::new(IpAddr::V6(*ip), target.port)).await
        }
        Address::Domain(domain) => TcpStream::connect((domain.as_str(), target.port)).await,
    };

    match connect_result {
        Ok(remote) => {
            let _ = remote.set_nodelay(true);
            let local_addr = remote.local_addr().ok();
            let reply = encode_reply(ReplyCode::Succeeded, local_addr);
            client.write_all(reply.as_bytes()).await.ok()?;
            Some(EstablishedRemote::Direct(remote))
        }
        Err(err) => {
            send_reply(client, reply_code_for_direct_error(&err), None).await;
            None
        }
    }
}

async fn dial_gateway(
    client: &mut TcpStream,
    policy: &Policy,
    tls: &TlsConnector,
    target: &SocksTarget,
) -> Option<EstablishedRemote> {
    let Some(gateway) = policy.gateway() else {
        send_reply(client, ReplyCode::GeneralFailure, None).await;
        return None;
    };

    let Ok(tcp) = TcpStream::connect((gateway.host.as_str(), gateway.port)).await else {
        send_reply(client, ReplyCode::GeneralFailure, None).await;
        return None;
    };
    let _ = tcp.set_nodelay(true);

    let Ok(server_name) = ServerName::try_from(gateway.host.as_str().to_owned()) else {
        send_reply(client, ReplyCode::GeneralFailure, None).await;
        return None;
    };

    let Ok(mut stream) = tls.connect(server_name, tcp).await else {
        send_reply(client, ReplyCode::GeneralFailure, None).await;
        return None;
    };

    let endpoint = target.address.format_authority(target.port);
    let request = format!("CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\n");
    if stream.write_all(request.as_bytes()).await.is_err() {
        send_reply(client, ReplyCode::GeneralFailure, None).await;
        return None;
    }

    let mut parser = ConnectResponse::new();
    let mut chunk = vec![0u8; CONNECT_CHUNK_SIZE];
    let initial = loop {
        let Ok(n) = stream.read(&mut chunk).await else {
            send_reply(client, ReplyCode::GeneralFailure, None).await;
            return None;
        };
        if n == 0 {
            send_reply(client, ReplyCode::GeneralFailure, None).await;
            return None;
        }
        match parser.receive(&chunk[..n]) {
            Ok(Some(prefix)) => break prefix,
            Ok(None) => {}
            Err(_) => {
                send_reply(client, ReplyCode::GeneralFailure, None).await;
                return None;
            }
        }
    };

    let reply = encode_reply(ReplyCode::Succeeded, None);
    client.write_all(reply.as_bytes()).await.ok()?;
    Some(EstablishedRemote::Gateway {
        stream: Box::new(stream),
        initial,
    })
}

async fn send_reply(client: &mut TcpStream, status: ReplyCode, bound: Option<SocketAddr>) {
    let reply = encode_reply(status, bound);
    let _ = client.write_all(reply.as_bytes()).await;
}

/// Copies one half-duplex direction with a bounded 32 KiB buffer and propagates TCP FIN cleanly.
async fn relay_half<R, W>(
    reader: &mut R,
    writer: &mut W,
    byte_counter: &AtomicU64,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    while let Some(chunk) = crate::RelayChunk::read_32k(reader).await? {
        writer.write_all(&chunk).await?;
        byte_counter.fetch_add(chunk.len() as u64, Ordering::Relaxed);
    }
    let _ = writer.shutdown().await;
    Ok(())
}

fn record_decision(metrics: &ProxyMetrics, decision: RouteDecision) {
    match decision.action {
        Route::Direct => metrics.decisions_direct.fetch_add(1, Ordering::Relaxed),
        Route::Forward => metrics.decisions_forward.fetch_add(1, Ordering::Relaxed),
        Route::Reject => metrics.decisions_reject.fetch_add(1, Ordering::Relaxed),
    };
}
