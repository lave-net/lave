//! Emergency proxy-host bootstrap only. No system resolver or actual WAN.
use super::fallback_tests::endpoint;
use super::*;
use tokio::net::UdpSocket;

const PROXY: &str = "entrance.test";
const V4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 49));
const V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 49));

async fn receive(udp: &UdpSocket) -> (DnsRequest, SocketAddr) {
    let mut bytes = [0; 512];
    let (len, peer) = udp.recv_from(&mut bytes).await.unwrap();
    let req = DnsRequest::parse_wire(&bytes[..len]).unwrap();
    assert_eq!(req.name, PROXY);
    (req, peer)
}

async fn reply(udp: &UdpSocket, (req, peer): (DnsRequest, SocketAddr), addrs: &[IpAddr]) {
    let packet = req.build_address_response(addrs.iter().copied(), 60);
    udp.send_to(&packet, peer).await.unwrap();
}

#[tokio::test]
async fn proxy_fallback_does_not_hold_the_only_usable_family_for_a_transport_timeout() {
    for responding in [1, 28] {
        let (udp, _tcp, primary) = endpoint().await;
        let (alternate, _unused, backup) = endpoint().await;
        let dns = RuntimeDns::system_default().unwrap();
        dns.set_ipv6_enabled(true);
        let servers = [primary, backup];
        let server = async {
            let first = receive(&udp).await;
            let second = receive(&udp).await;
            assert_ne!(first.0.qtype, second.0.qtype);
            for query in [first, second] {
                if query.0.qtype == responding {
                    reply(&udp, query, &[if responding == 1 { V4 } else { V6 }]).await;
                }
            }
        };
        let client = dns.resolve_proxy_via_wan(PROXY, &servers, AddressFamilies::Both);
        let start = Instant::now();
        let (got, ()) = timeout(Duration::from_secs(1), async {
            tokio::join!(client, server)
        })
        .await
        .expect("usable family should not wait for the silent one");
        eprintln!("answered qtype={responding} elapsed={:?}", start.elapsed());
        assert_eq!(got.unwrap(), [if responding == 1 { V4 } else { V6 }]);
        assert_eq!(
            alternate.try_recv(&mut [0; 512]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
        );
    }
}

#[tokio::test]
async fn proxy_fallback_collects_both_families_and_prefers_ipv4() {
    let (udp, _tcp, primary) = endpoint().await;
    let dns = RuntimeDns::system_default().unwrap();
    dns.set_ipv6_enabled(true);
    let server = async {
        let a = receive(&udp).await;
        let b = receive(&udp).await;
        let (v4, v6) = if a.0.qtype == 1 { (a, b) } else { (b, a) };
        assert_eq!((v4.0.qtype, v6.0.qtype), (1, 28));
        reply(&udp, v6, &[V6]).await;
        reply(&udp, v4, &[V4, V4]).await;
    };
    let servers = [primary];
    let client = dns.resolve_proxy_via_wan(PROXY, &servers, AddressFamilies::Both);
    let (got, ()) = timeout(Duration::from_secs(1), async {
        tokio::join!(client, server)
    })
    .await
    .unwrap();
    assert_eq!(got.unwrap(), [V4, V6]);
}

#[tokio::test]
async fn proxy_fallback_skips_fake_answers_and_respects_ipv6_off() {
    let (first, _tcp1, primary) = endpoint().await;
    let (second, _tcp2, backup) = endpoint().await;
    let dns = RuntimeDns::system_default().unwrap();
    dns.set_ipv6_enabled(false);
    let servers = [primary, backup];
    let fake = IpAddr::V4(Ipv4Addr::new(198, 19, 0, 42));
    let server = async {
        for (socket, answer) in [(&first, vec![fake]), (&second, vec![fake, V4])] {
            let query = receive(socket).await;
            assert_eq!(query.0.qtype, 1);
            reply(socket, query, &answer).await;
        }
    };
    let client = dns.resolve_proxy_via_wan(PROXY, &servers, AddressFamilies::V4);
    let (got, ()) = timeout(Duration::from_secs(1), async {
        tokio::join!(client, server)
    })
    .await
    .unwrap();
    assert_eq!(got.unwrap(), [V4]);
    for socket in [first, second] {
        assert_eq!(
            socket.try_recv(&mut [0; 512]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
        );
    }
}

#[tokio::test]
async fn valid_wan_denials_never_contact_another_server() {
    for rcode in [0, 3, DNS_RCODE_REFUSED] {
        for ipv6 in [false, true] {
            let (udp, tcp, primary) = endpoint().await;
            let (unused, _unused_tcp, backup) = endpoint().await;
            let dns = RuntimeDns::system_default().unwrap();
            let server = async {
                for _ in 0..=usize::from(ipv6) {
                    let (q, peer) = receive(&udp).await;
                    udp.send_to(&q.build_response(&[], rcode), peer)
                        .await
                        .unwrap();
                }
            };
            let servers = [primary, backup];
            let client = dns.resolve_proxy_via_wan(
                PROXY,
                &servers,
                if ipv6 {
                    AddressFamilies::Both
                } else {
                    AddressFamilies::V4
                },
            );
            let (answer, ()) = timeout(Duration::from_secs(1), async {
                tokio::join!(client, server)
            })
            .await
            .unwrap();
            assert_eq!(answer, Ok(Vec::<IpAddr>::new()));
            assert_eq!(
                unused.try_recv(&mut [0; 512]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            assert!(
                timeout(Duration::from_millis(10), tcp.accept())
                    .await
                    .is_err()
            );
        }
    }
}

#[tokio::test]
async fn truncated_or_unmatched_refusal_does_not_suppress_legitimate_tcp_fallback() {
    for mismatch in [false, true] {
        let (udp, tcp, addr) = endpoint().await;
        let req = DnsRequest::build_query(PROXY, 1, 103).unwrap();
        let server = async {
            let (q, peer) = receive(&udp).await;
            let mut rejected = q.build_response(&[], DNS_RCODE_REFUSED);
            if mismatch {
                rejected[1] ^= 1;
            } else {
                rejected[2] |= 2;
            }
            udp.send_to(&rejected, peer).await.unwrap();
            let (mut stream, _) = tcp.accept().await.unwrap();
            let mut body = vec![0; usize::from(stream.read_u16().await.unwrap())];
            stream.read_exact(&mut body).await.unwrap();
            assert_eq!(body, q.raw);
            let wire = q.build_address_response([V4], 30);
            stream.write_u16(wire.len() as u16).await.unwrap();
            stream.write_all(&wire).await.unwrap();
        };
        let client = query_plain_udp_tcp(&req, addr.ip(), addr.port());
        let (reply, ()) = timeout(Duration::from_secs(1), async {
            tokio::join!(client, server)
        })
        .await
        .unwrap();
        assert_eq!(
            req.parse_address_answer(&reply.unwrap()).unwrap().addresses,
            [V4]
        );
    }
}

#[tokio::test]
async fn tcp_refusal_is_terminal_even_after_udp_truncation() {
    let (udp, tcp, addr) = endpoint().await;
    let req = DnsRequest::build_query(PROXY, 1, 7).unwrap();
    let server = async {
        let (q, peer) = receive(&udp).await;
        let mut truncated = q.build_response(&[], 0);
        truncated[2] |= 2;
        udp.send_to(&truncated, peer).await.unwrap();
        let (mut stream, _) = tcp.accept().await.unwrap();
        let mut body = vec![0; usize::from(stream.read_u16().await.unwrap())];
        stream.read_exact(&mut body).await.unwrap();
        let wire = q.build_response(&[], DNS_RCODE_REFUSED);
        stream.write_u16(wire.len() as u16).await.unwrap();
        stream.write_all(&wire).await.unwrap();
    };
    let client = query_plain_udp_tcp(&req, addr.ip(), addr.port());
    let (reply, ()) = timeout(Duration::from_secs(1), async {
        tokio::join!(client, server)
    })
    .await
    .unwrap();
    assert!(matches!(reply, Err(RuntimeError::Rejected)));
}

#[tokio::test]
async fn mixed_wan_nodata_retries_only_the_failing_family() {
    for (failed, expected) in [(1, V4), (28, V6)] {
        let (udp, tcp, primary) = endpoint().await;
        let (backup, _tcp2, other) = endpoint().await;
        let dns = RuntimeDns::system_default().unwrap();
        let server = async {
            for _ in 0..2 {
                let (q, peer) = receive(&udp).await;
                let code = if q.qtype == failed {
                    DNS_RCODE_SERVFAIL
                } else {
                    0
                };
                udp.send_to(&q.build_response(&[], code), peer)
                    .await
                    .unwrap();
            }
            let (mut stream, _) = tcp.accept().await.unwrap();
            let mut body = vec![0; usize::from(stream.read_u16().await.unwrap())];
            stream.read_exact(&mut body).await.unwrap();
            let q = DnsRequest::parse_wire(&body).unwrap();
            assert_eq!(q.qtype, failed);
            let wire = q.build_response(&[], DNS_RCODE_SERVFAIL);
            stream.write_u16(wire.len() as u16).await.unwrap();
            stream.write_all(&wire).await.unwrap();
            let retry = receive(&backup).await;
            assert_eq!(retry.0.qtype, failed);
            reply(&backup, retry, &[expected]).await;
        };
        let servers = [primary, other];
        let client = dns.resolve_proxy_via_wan(PROXY, &servers, AddressFamilies::Both);
        let (answer, ()) = timeout(Duration::from_secs(1), async {
            tokio::join!(client, server)
        })
        .await
        .unwrap();
        assert_eq!(answer.unwrap(), [expected]);
        assert_eq!(
            backup.try_recv(&mut [0; 512]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
