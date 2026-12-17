//! Same-port UDP/TCP loopback pairs. No socket is allowed off host.
use super::*;
use tokio::net::{TcpListener, UdpSocket};

const IP: [u8; 4] = [192, 0, 2, 49];

pub(super) async fn endpoint() -> (UdpSocket, TcpListener, SocketAddr) {
    // The system assigns ephemeral TCP and UDP ports independently.
    for _ in 0..64 {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = tcp.local_addr().unwrap();
        match UdpSocket::bind(addr).await {
            Ok(udp) => return (udp, tcp, addr),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
            Err(e) => panic!("UDP bind failed: {e}"),
        }
    }
    panic!("no shared TCP/UDP loopback port");
}

async fn udp_reply(socket: &UdpSocket, truncated: bool) {
    let mut buffer = [0; 512];
    let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
    let query = DnsRequest::parse_wire(&buffer[..len]).unwrap();
    let mut wire = query.build_response(&[(&IP, 60)], 0);
    if truncated {
        wire[2] |= 2;
    }
    socket.send_to(&wire, peer).await.unwrap();
}

async fn tcp_reply(listener: &TcpListener) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let len = stream.read_u16().await.unwrap();
    let mut body = vec![0; len.into()];
    stream.read_exact(&mut body).await.unwrap();
    let query = DnsRequest::parse_wire(&body).unwrap();
    let mut wire = query.build_response(&[(&IP, 60)], 0);
    wire.splice(..0, (wire.len() as u16).to_be_bytes());
    stream.write_all(&wire).await.unwrap();
}

async fn fallback_time(wan: bool, truncated: bool) -> Duration {
    let (udp, tcp, primary) = endpoint().await;
    let (backup, _tcp_backup, secondary) = endpoint().await;
    let dns = RuntimeDns::system_default().unwrap();
    let query = DnsRequest::build_query("resolver.test", 1, 42).unwrap();
    let servers = [primary, secondary];
    // Keep the primary UDP and TCP sockets open even while silent. A closed
    // port would test connection refusal instead of unanswered packets.
    let server = async {
        if truncated {
            udp_reply(&udp, true).await;
        }
        if wan {
            udp_reply(&backup, false).await;
        } else {
            tcp_reply(&tcp).await;
        }
    };
    let start = Instant::now();
    let (wire, ()) = timeout(Duration::from_secs(6), async {
        tokio::join!(
            dns.query_system_with_wan_servers(&query, true, &servers),
            server
        )
    })
    .await
    .unwrap();
    let elapsed = start.elapsed();
    let answer = query.parse_address_answer(&wire.unwrap()).unwrap();
    assert_eq!(answer.addresses, [IpAddr::from(IP)]);
    if !wan {
        assert_eq!(
            backup.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    elapsed
}

#[tokio::test]
async fn bootstrap_primary_success_skips_alternate_and_tcp() {
    let (udp, tcp, primary) = endpoint().await;
    let (backup, _other, secondary) = endpoint().await;
    let dns = RuntimeDns::system_default().unwrap();
    let query = DnsRequest::build_query("resolver.test", 1, 42).unwrap();
    let servers = [primary, secondary];
    let (wire, ()) = tokio::join!(
        dns.query_system_with_wan_servers(&query, true, &servers),
        udp_reply(&udp, false),
    );
    let answer = query.parse_address_answer(&wire.unwrap()).unwrap();
    assert_eq!(answer.addresses, [IpAddr::from(IP)]);
    assert_eq!(
        backup.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(
        timeout(Duration::from_millis(15), tcp.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn wan_bootstrap_fallback_keeps_truncation_fast_and_bounds_loss() {
    let immediate = fallback_time(false, true).await;
    let tcp = fallback_time(false, false).await;
    let wan = fallback_time(true, false).await;
    assert!(
        immediate < Duration::from_millis(200),
        "TC took {immediate:?}"
    );
    assert!(tcp < Duration::from_millis(700), "UDP loss took {tcp:?}");
    assert!(wan < Duration::from_secs(2), "silent primary took {wan:?}");
}

#[cfg(feature = "perf-probe")]
#[tokio::test]
async fn bootstrap_fallback_latency() {
    for (name, wan, tc, n) in [
        ("dns-tc", false, true, 48),
        ("dns-udp-loss", false, false, 8),
        ("wan-bootstrap-loss", true, false, 4),
    ] {
        let mut times = Vec::with_capacity(n);
        for _ in 0..n {
            times.push(fallback_time(wan, tc).await.as_nanos());
        }
        times.sort_unstable();
        println!(
            "{name} n={n} p50_ns={} p95_ns={} elapsed_us={}",
            times[n / 2],
            times[n * 95 / 100],
            times.iter().sum::<u128>() / 1000
        );
    }
}
