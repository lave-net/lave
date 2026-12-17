//! Real TLS loopback transports. The first IP accepts TCP but stalls before
//! the server handshake. Only the second endpoint can receive a DNS question.

use super::*;
use crate::tls::{test_dual_listeners, test_tls_endpoints};
use std::sync::atomic::AtomicUsize;
use tokio_rustls::server::TlsStream;

const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
const HOST: &str = "loop.test";
const PATH: &str = "/dns-query";

#[test]
fn handoff_guard_does_not_reserve_two_complete_lookup_states() {
    let dns = Arc::new(RuntimeDns::system_default().unwrap());
    let req = DnsRequest::build_query("layout.example", 1, 42).unwrap();
    let (tx, _rx) = watch::channel(None);
    let start = || dns.direct_answer(&req, &dns.normal, 0, &tx);
    let plain = std::mem::size_of_val(&start());
    let guarded = std::mem::size_of_val(&dns.current_lookup(start, 0));
    // Compare on the same target and compiler, without pinning an ABI size.
    assert!(guarded < 2 * plain, "plain {plain}, guarded {guarded}");
}

pub(super) async fn http_head(stream: &mut TlsStream<TcpStream>) -> String {
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        assert!(buf.len() < 2048);
        buf.push(stream.read_u8().await.unwrap());
    }
    String::from_utf8(buf).unwrap()
}

async fn http_reply(stream: &mut TlsStream<TcpStream>, wire: &[u8]) {
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
        wire.len()
    );
    let mut buf = headers.into_bytes();
    buf.extend_from_slice(wire);
    stream.write_all(&buf).await.unwrap();
    stream.flush().await.unwrap();
}

pub(super) async fn serve_pair(stream: &mut TlsStream<TcpStream>, doh: bool, size: usize) {
    for _ in 0..2 {
        if doh {
            assert!(
                http_head(stream)
                    .await
                    .starts_with("POST /dns-query HTTP/1.1\r\n")
            );
        } else {
            assert_eq!(usize::from(stream.read_u16().await.unwrap()), size);
        }
        let mut raw = vec![0; size];
        stream.read_exact(&mut raw).await.unwrap();
        let q = DnsRequest::parse_wire(&raw).unwrap();
        let wire = q.build_response(&[(&[192, 0, 2, 13], 120)], 0);
        if doh {
            http_reply(stream, &wire).await;
        } else {
            let mut reply = (wire.len() as u16).to_be_bytes().to_vec();
            reply.extend_from_slice(&wire);
            stream.write_all(&reply).await.unwrap();
            stream.flush().await.unwrap();
        }
    }
}

struct Samples {
    slow_dials: usize,
    cold: Vec<u128>,
    warm: Vec<u128>,
}

async fn encrypted_samples(doh: bool, pairs: usize) -> Option<Samples> {
    let (slow, fast, port) = test_dual_listeners().await?;
    let (client, acceptor) = test_tls_endpoints();
    let mut dns = RuntimeDns::system_default().unwrap();
    dns.dot_tls = client.clone();
    dns.tls = client;
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&attempts);
    let staller = tokio::spawn(async move {
        while let Ok((stream, _)) = slow.accept().await {
            count.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(350)).await;
                drop(stream);
            });
        }
    });
    let mut req = DnsRequest::build_query("encrypted.example", 1, 777).unwrap();
    let size = req.raw.len();
    let server = tokio::spawn(async move {
        for _ in 0..pairs {
            let (tcp, _) = fast.accept().await.unwrap();
            tcp.set_nodelay(true).unwrap();
            let mut stream = acceptor.accept(tcp).await.unwrap();
            serve_pair(&mut stream, doh, size).await;
        }
    });
    let mut cold = Vec::new();
    let mut warm = Vec::new();
    for _ in 0..pairs {
        for samples in [&mut cold, &mut warm] {
            req.id += 1;
            req.raw[..2].copy_from_slice(&req.id.to_be_bytes());
            let t = Instant::now();
            let wire = if doh {
                dns.query_doh_addresses(&req, HOST, port, PATH, &[V4, V6])
                    .await
            } else {
                dns.query_dot_addresses(&req, HOST, port, &[V4, V6], None)
                    .await
            }
            .unwrap();
            samples.push(t.elapsed().as_nanos());
            let ans = req.parse_address_answer(&wire).unwrap();
            assert_eq!(ans.addresses, [IpAddr::from([192, 0, 2, 13])]);
            assert_eq!(dns.doh_permits.available_permits(), MAX_CONCURRENT_DOH);
        }
        dns.clear_on_network_change().await;
    }
    server.await.unwrap();
    staller.abort();
    Some(Samples {
        slow_dials: attempts.load(Ordering::Relaxed),
        cold,
        warm,
    })
}

#[tokio::test]
async fn encrypted_dns_races_handshakes_and_skips_slow_ip_on_reuse() {
    for doh in [false, true] {
        let Some(rows) = encrypted_samples(doh, 2).await else {
            return;
        };
        assert_eq!(rows.slow_dials, 2, "only cold queries should dial IPv4");
        assert_eq!((rows.cold.len(), rows.warm.len()), (2, 2));
    }
}

#[cfg(feature = "perf-probe")]
#[tokio::test]
async fn encrypted_dns_latency() {
    for (name, doh) in [("dot", false), ("doh", true)] {
        let rows = encrypted_samples(doh, 12)
            .await
            .expect("loopback IPv6 required");
        for (state, mut times) in [("cold", rows.cold), ("warm", rows.warm)] {
            times.sort_unstable();
            let n = times.len();
            println!(
                "{name}-{state} n={n} p50_ns={} p95_ns={} elapsed_us={} queries={n} pair_slow_dials={}",
                times[n / 2],
                times[n * 95 / 100],
                times.iter().sum::<u128>() / 1000,
                rows.slow_dials
            );
        }
    }
}

#[tokio::test]
async fn doh_refused_answer_does_not_replay_or_discard_an_eligible_connection() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let (connector, acceptor) = test_tls_endpoints();
    let mut dns = RuntimeDns::system_default().unwrap();
    dns.tls = connector;
    let req = DnsRequest::build_query("refusal.example", 1, 0x6300).unwrap();
    let ok = req.build_response(&[(&[192, 0, 2, 14], 60)], 0);
    let refused = req.build_response(&[], 5);
    let next = DnsRequest::build_query("healthy.example", 1, 0x6301).unwrap();
    let healthy = next.build_response(&[(&[192, 0, 2, 15], 60)], 0);
    let serve = async {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(tcp).await.unwrap();
        for body in [&ok, &refused] {
            assert!(http_head(&mut stream).await.starts_with("POST "));
            let mut buf = vec![0; req.raw.len()];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, req.raw);
            http_reply(&mut stream, body).await;
        }
        // A valid DNS refusal does not invalidate the HTTP connection.
        let mut method = [0; 5];
        if stream.read_exact(&mut method).await.is_err() {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut replay = acceptor.accept(tcp).await.unwrap();
            assert!(http_head(&mut replay).await.starts_with("POST "));
            let mut buf = vec![0; req.raw.len()];
            replay.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, req.raw);
            panic!("received a duplicate DNS POST on a second TLS connection");
        }
        assert_eq!(&method, b"POST ");
        http_head(&mut stream).await;
        let mut buf = vec![0; next.raw.len()];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, next.raw);
        http_reply(&mut stream, &healthy).await;
    };
    let client = async {
        for (query, expected) in [(&req, Some(&ok)), (&req, None), (&next, Some(&healthy))] {
            let result = dns
                .query_doh_addresses(query, HOST, port, PATH, &[V4])
                .await;
            if let Some(wire) = expected {
                assert_eq!(&result.unwrap(), wire);
            } else {
                assert!(matches!(result, Err(ExchangeError::Refused)));
            }
        }
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(client, serve)
    })
    .await
    .unwrap();
    assert_eq!(dns.encrypted_reply_errors()["refused"], 1);
    assert_eq!(dns.doh_permits.available_permits(), MAX_CONCURRENT_DOH);
}

#[test]
fn encrypted_reply_error_counts_exclude_nxdomain_and_validate_question_before_rcode() {
    let dns = RuntimeDns::system_default().unwrap();
    let req = DnsRequest::build_query("count.example", 1, 1).unwrap();
    let stats = &dns.encrypted_reply_errors;
    for rcode in [0, 1, 2, 3, 5] {
        let answer = req.build_response(&[], rcode);
        assert_eq!(
            stats.validate(&req, &answer).is_ok(),
            matches!(rcode, 0 | 3)
        );
    }
    let mut wrong = req.build_response(&[], 5);
    wrong[0] ^= 1;
    assert!(stats.validate(&req, &wrong).is_err());
    assert!(stats.validate(&req, &[]).is_err());
    assert_eq!(
        dns.encrypted_reply_errors(),
        serde_json::json!({
            "servfail": 1, "refused": 1, "otherRcode": 1, "invalidReply": 2, "httpStatus": 0
        })
    );
}

#[tokio::test]
async fn doh_reuses_only_complete_matching_refusals_and_retries_stale_streams() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let (connector, acceptor) = test_tls_endpoints();
    let mut dns = RuntimeDns::system_default().unwrap();
    dns.tls = connector;
    let req = DnsRequest::build_query("reopen.example", 1, 4).unwrap();
    let good = req.build_response(&[(&[192, 0, 2, 16], 60)], 0);
    let mut wrong = req.build_response(&[], 5);
    wrong[0] ^= 1;
    let serve = async {
        for last in [Some(&wrong), None, Some(&good)] {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(tcp).await.unwrap();
            for body in [Some(&good), last] {
                http_head(&mut stream).await;
                let mut raw = vec![0; req.raw.len()];
                stream.read_exact(&mut raw).await.unwrap();
                assert_eq!(raw, req.raw);
                if let Some(wire) = body {
                    http_reply(&mut stream, wire).await;
                } else {
                    stream.shutdown().await.unwrap();
                }
            }
        }
    };
    let client = async {
        for _ in 0..4 {
            assert_eq!(
                dns.query_doh_addresses(&req, HOST, port, PATH, &[V4])
                    .await
                    .unwrap(),
                good
            );
        }
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(client, serve)
    })
    .await
    .unwrap();
    assert_eq!(dns.encrypted_reply_errors()["refused"], 0);
    assert_eq!(dns.encrypted_reply_errors()["invalidReply"], 1);
    assert_eq!(dns.doh_permits.available_permits(), MAX_CONCURRENT_DOH);
}

#[tokio::test]
async fn refused_address_keeps_the_other_family_available() {
    let mut known = ResolverAddresses::new(&[V4, V6]);
    known.discard_answered(V4).await;
    assert_eq!(known.remaining(), &[V6]);
    let generation = AtomicU64::new(0);
    let mut late = ResolverAddresses::new(&[V4]);
    late.refused = true;
    let answer = DnsAnswer {
        addresses: vec![V6],
        ttl: 120,
        rcode: 0,
    };
    late.tail = Some(PendingIpv6 {
        generation: &generation,
        started: 0,
        answer: PendingAnswer::ready(Ok(AddressReply::fresh(Arc::new(answer)))),
        deadline: tokio::time::Instant::now() + Duration::from_secs(1),
    });
    late.discard_answered(V4).await;
    assert_eq!(late.remaining(), &[V6]);
    assert!(late.tail.is_none());
    assert!(matches!(
        late.finish(Err(RuntimeError::Timeout.into())),
        Err(ExchangeError::Refused)
    ));
    assert!(late.finish(Ok(vec![])).is_ok());
}

#[tokio::test]
async fn doh_silent_peer_is_a_timeout() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let (connector, acceptor) = test_tls_endpoints();
    let (client, _peer) = tokio::join!(connect_doh(&connector, HOST, port, V4), async {
        let (socket, _) = listener.accept().await.unwrap();
        acceptor.accept(socket).await.unwrap()
    });
    let req = DnsRequest::build_query("silent.example", 1, 42).unwrap();
    let result = exchange_doh_http(
        client.unwrap(),
        &req,
        HOST,
        port,
        PATH,
        false,
        Duration::from_millis(50),
    )
    .await;
    assert!(matches!(result, Err(DohError::Timeout)));
}

#[tokio::test]
async fn doh_peer_eof_is_a_transport_failure() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let (connector, acceptor) = test_tls_endpoints();
    let mut dns = RuntimeDns::system_default().unwrap();
    dns.tls = connector;
    let req = DnsRequest::build_query("eof.example", 1, 9).unwrap();
    let peer = async {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(tcp).await.unwrap();
        http_head(&mut stream).await;
        let mut buf = vec![0; req.raw.len()];
        stream.read_exact(&mut buf).await.unwrap();
        stream.shutdown().await.unwrap();
    };
    let (result, ()) = tokio::join!(dns.query_doh_addresses(&req, HOST, port, PATH, &[V4]), peer);
    assert!(
        matches!(result, Err(ExchangeError::Other(RuntimeError::Io(_)))),
        "{result:?}"
    );
    assert_eq!(dns.doh_permits.available_permits(), MAX_CONCURRENT_DOH);
}

// If a pooled connection starts rejecting POST, GET must be next on a new
// connection, with no second failed POST and no change of authority.
#[tokio::test]
async fn doh_pooled_method_refusal_switches_to_get_once() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let (connector, acceptor) = test_tls_endpoints();
    let mut dns = RuntimeDns::system_default().unwrap();
    dns.tls = connector;
    let q = DnsRequest::build_query("method.example", 1, 0x6021).unwrap();
    let wire = q.build_response(&[(&[192, 0, 2, 13], 120)], 0);
    let expected = wire.clone();
    let query = q.raw.clone();
    let peer = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(tcp).await.unwrap();
        for ok in [true, false] {
            let headers = http_head(&mut stream).await;
            assert!(headers.starts_with("POST /dns-query?x=1 HTTP/1.1\r\n"));
            let mut raw = vec![0; query.len()];
            stream.read_exact(&mut raw).await.unwrap();
            assert_eq!(raw, query);
            if ok {
                http_reply(&mut stream, &wire).await;
            } else {
                stream
                    .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
            }
        }
        drop(stream);
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(tcp).await.unwrap();
        let headers = http_head(&mut stream).await;
        let encoded = base64url_nopad(&query);
        assert!(headers.starts_with(&format!(
            "GET /dns-query?x=1&dns={encoded} HTTP/1.1\r\nHost: {HOST}:{port}\r\n"
        )));
        http_reply(&mut stream, &wire).await;
    });
    for _ in 0..2 {
        let response = dns
            .query_doh_addresses(&q, HOST, port, "/dns-query?x=1", &[V4])
            .await
            .unwrap();
        assert_eq!(response, expected);
    }
    peer.await.unwrap();
    assert_eq!(dns.doh_permits.available_permits(), MAX_CONCURRENT_DOH);
}

#[tokio::test]
async fn canceled_doh_dials_return_all_permits_and_no_stream() {
    let Some((a, b, port)) = test_dual_listeners().await else {
        return;
    };
    let dns = RuntimeDns::system_default().unwrap();
    let q = DnsRequest::build_query("cancel.example", 1, 0x4082).unwrap();
    {
        let query = dns.query_doh_addresses(&q, HOST, port, PATH, &[V4, V6]);
        tokio::pin!(query);
        tokio::select! {
            res = &mut query => panic!("both TLS peers stalled: {res:?}"),
            sockets = timeout(Duration::from_secs(2), async { tokio::try_join!(a.accept(), b.accept()) }) => {
                let _held = sockets.unwrap().unwrap();
                assert_eq!(dns.doh_permits.available_permits(), MAX_CONCURRENT_DOH - 2);
            }
        }
    }
    assert_eq!(dns.doh_permits.available_permits(), MAX_CONCURRENT_DOH);
    assert!(dns.doh_pool.lock().await.is_empty());
}

// Same local resolver, same session. A complete SERVFAIL may be transient.
// A rejection or authoritative negative, by contrast, must not be retried.
async fn scripted_resolver(
    doh: bool,
    rcodes: &'static [u8],
) -> (Arc<RuntimeDns>, DnsResolver, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let (connector, acceptor) = test_tls_endpoints();
    let mut dns = RuntimeDns::system_default().unwrap();
    dns.tls = connector.clone();
    dns.dot_tls = connector;
    dns.set_ipv6_enabled(false);
    dns.hosts.insert(HOST.into(), vec!["127.0.0.1".into()]);
    dns.bootstrap.clear();
    let server = if doh {
        DnsResolver::Https {
            host: HOST.into(),
            port,
            path: PATH.into(),
        }
    } else {
        DnsResolver::Tls {
            connect_ip: Some(V4),
            sni: HOST.into(),
            port,
        }
    };
    dns.normal = vec![server.clone()];
    let peer = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        tcp.set_nodelay(true).unwrap();
        let mut stream = acceptor.accept(tcp).await.unwrap();
        for &rcode in rcodes {
            let len = if doh {
                let head = http_head(&mut stream).await;
                assert!(head.starts_with("POST /dns-query HTTP/1.1"));
                head.lines()
                    .find_map(|v| v.strip_prefix("Content-Length: "))
                    .unwrap()
                    .parse()
                    .unwrap()
            } else {
                usize::from(stream.read_u16().await.unwrap())
            };
            let mut wire = vec![0; len];
            stream.read_exact(&mut wire).await.unwrap();
            let q = DnsRequest::parse_wire(&wire).unwrap();
            if rcode == u8::MAX {
                // A fully read request whose encrypted reply never arrives.
                std::future::pending::<()>().await;
            }
            let answer = if rcode == 0 && q.qtype == 28 {
                let v6 = "2001:db8::51".parse::<Ipv6Addr>().unwrap().octets();
                q.build_response(&[(&v6, 60)], 0)
            } else if rcode == 0 {
                q.build_response(&[(&[192, 0, 2, 51], 60)], 0)
            } else {
                q.build_response(&[], rcode)
            };
            if doh {
                http_reply(&mut stream, &answer).await;
            } else {
                stream
                    .write_u16(u16::try_from(answer.len()).unwrap())
                    .await
                    .unwrap();
                stream.write_all(&answer).await.unwrap();
                stream.flush().await.unwrap();
            }
        }
    });
    (Arc::new(dns), server, peer)
}

#[tokio::test]
async fn shared_encrypted_servfail_recovers_once_on_the_original_session() {
    for doh in [true, false] {
        let (dns, _, peer) = scripted_resolver(doh, &[2, 0]).await;
        let mut waiters = tokio::task::JoinSet::new();
        for id in 1..=16 {
            let dns = Arc::clone(&dns);
            waiters.spawn(async move {
                let q = DnsRequest::build_query("temporary.test", 1, id).unwrap();
                let w = dns.reply_request(&q, DnsPurpose::Routing).await.unwrap();
                let answer = q.parse_address_answer(&w).unwrap();
                assert_eq!(answer.addresses, [IpAddr::from([192, 0, 2, 51])]);
            });
        }
        while let Some(joined) = waiters.join_next().await {
            joined.unwrap();
        }
        timeout(Duration::from_secs(1), peer)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dns.encrypted_reply_errors()["servfail"], 1);
        assert_eq!(dns.upstream_recovery()["attempts"], 1);
        assert_eq!(dns.upstream_recovery()["recovered"], 1);
        let q = DnsRequest::build_query("temporary.test", 1, 202).unwrap();
        let (_, source) = dns
            .reply_request_with_source(&q, DnsPurpose::Routing)
            .await
            .unwrap();
        assert_eq!(source, DnsReplySource::Local);
        q.validate_response(&dns.try_cached_reply(&q, DnsPurpose::Routing).unwrap())
            .unwrap();
    }
}

#[tokio::test]
async fn persistent_servfail_stops_after_one_retry_and_cannot_poison_cache() {
    for doh in [true, false] {
        let (dns, _, peer) = scripted_resolver(doh, &[2, 2, 0]).await;
        let q = DnsRequest::build_query("recover.test", 1, 80).unwrap();
        let first = dns.reply_request(&q, DnsPurpose::Routing).await;
        assert!(matches!(first, Err(RuntimeError::Protocol(_))));
        assert!(dns.try_cached_reply(&q, DnsPurpose::Routing).is_none());
        assert_eq!(dns.upstream_recovery()["attempts"], 1);
        assert_eq!(dns.upstream_recovery()["failed"], 1);
        assert_eq!(dns.encrypted_reply_errors()["servfail"], 2);
        let (wire, source) = dns
            .reply_request_with_source(&q, DnsPurpose::Routing)
            .await
            .unwrap();
        assert_eq!(source, DnsReplySource::Upstream);
        assert_eq!(q.parse_address_answer(&wire).unwrap().addresses.len(), 1);
        timeout(Duration::from_secs(1), peer)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dns.upstream_recovery()["attempts"], 1);
    }
}

#[tokio::test]
async fn no_retry_on_refused_negative_or_mismatched_encrypted_reply() {
    for doh in [true, false] {
        let (dns, _, peer) = scripted_resolver(doh, &[5, 3, 0]).await;
        let q = DnsRequest::build_query("refused.test", 1, 81).unwrap();
        assert!(dns.reply_request(&q, DnsPurpose::Routing).await.is_err());
        let w = dns.reply_request(&q, DnsPurpose::Routing).await.unwrap();
        assert_eq!(q.parse_address_answer(&w).unwrap().rcode, 3);
        let other = DnsRequest::build_query("other.test", 1, 81).unwrap();
        assert!(dns.reply_request(&other, DnsPurpose::Routing).await.is_ok());
        timeout(Duration::from_secs(1), peer)
            .await
            .unwrap()
            .unwrap();
        let wrong = other.build_response(&[], 2);
        let target = if doh {
            RetryTarget::Doh {
                addr: V4,
                get: false,
            }
        } else {
            RetryTarget::Dot(V4)
        };
        assert!(matches!(
            dns.encrypted_reply_errors
                .validate_encrypted(&q, &wrong, target),
            Err(ExchangeError::Other(_))
        ));
        assert_eq!(dns.encrypted_reply_errors()["invalidReply"], 1);
        assert_eq!(dns.encrypted_reply_errors()["servfail"], 0);
        assert_eq!(dns.upstream_recovery()["attempts"], 0);
    }
}

#[tokio::test]
async fn pool_negative_beats_servfail_without_retry() {
    for doh in [true, false] {
        let (dns, first, peer) = scripted_resolver(doh, &[2]).await;
        let udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let servers = [
            first,
            DnsResolver::Udp(V4, udp.local_addr().unwrap().port()),
        ];
        let req = DnsRequest::build_query("negative.test", 1, 89).unwrap();
        let serve = async {
            let mut buf = [0; 512];
            let (len, from) = udp.recv_from(&mut buf).await.unwrap();
            let request = DnsRequest::parse_wire(&buf[..len]).unwrap();
            timeout(Duration::from_secs(1), peer)
                .await
                .unwrap()
                .unwrap();
            udp.send_to(&request.build_response(&[], 3), from)
                .await
                .unwrap();
        };
        let (answer, ()) = tokio::join!(dns.ask_pool(&req, &servers, false), serve);
        assert_eq!(req.parse_address_answer(&answer.unwrap()).unwrap().rcode, 3);
        assert_eq!(dns.encrypted_reply_errors()["servfail"], 1);
        assert_eq!(dns.upstream_recovery()["attempts"], 0);
    }
}

#[tokio::test]
async fn network_change_during_backoff_cancels_retry_on_both_transports() {
    for doh in [true, false] {
        let (dns, server, peer) = scripted_resolver(doh, &[2]).await;
        let q = DnsRequest::build_query("handoff.test", 1, 91).unwrap();
        let servers = [server];
        let change = async {
            timeout(Duration::from_secs(1), async {
                while dns.encrypted_reply_errors.servfail.load(Ordering::Relaxed) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            dns.clear_on_network_change().await;
        };
        let (answer, ()) = tokio::join!(dns.ask_pool(&q, &servers, false), change);
        assert!(answer.is_err());
        peer.await.unwrap();
        assert_eq!(dns.upstream_recovery()["attempts"], 0);
        assert_eq!(dns.upstream_recovery()["skipped"], 1);
        assert!(dns.doh_pool.lock().await.is_empty());
        assert!(dns.dot_pool.lock().await.is_empty());
    }
}

#[tokio::test]
async fn non_address_system_nodata_is_not_upstream_health_evidence() {
    let mut runtime = RuntimeDns::system_default().unwrap();
    runtime.normal = vec![DnsResolver::System];
    let q = DnsRequest::build_query("service.test", 65, 70).unwrap();
    let (wire, source) = Arc::new(runtime)
        .reply_request_with_source(&q, DnsPurpose::Routing)
        .await
        .unwrap();
    assert_eq!(source, DnsReplySource::Local);
    q.validate_response(&wire).unwrap();
}

#[tokio::test]
async fn multiplexed_servfails_share_one_pool_retry_and_reject_invalid_answers() {
    // Both concurrent requests use the same DoT lane. Only a single third
    // question may be delivered after the two failures.
    let (dns, server, peer) = scripted_resolver(false, &[2, 2, 0]).await;
    let q = DnsRequest::build_query("race.test", 1, 46).unwrap();
    let answers = [server.clone(), server];
    let reply = timeout(Duration::from_secs(2), dns.ask_pool(&q, &answers, false))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        q.parse_address_answer(&reply).unwrap().addresses,
        [IpAddr::from([192, 0, 2, 51])]
    );
    peer.await.unwrap();
    assert_eq!(dns.dot_stats(), (3, 2, 0));
    assert_eq!(dns.encrypted_reply_errors()["servfail"], 2);
    assert_eq!(dns.upstream_recovery()["recovered"], 1);
    let fake = q.build_response(&[(&[198, 18, 0, 7], 60)], 0);
    assert!(RuntimeDns::checked_answer(&q, fake).is_err());
    let mut malformed = reply;
    malformed.pop();
    assert!(RuntimeDns::checked_answer(&q, malformed).is_err());
}

#[tokio::test]
async fn no_recovery_beyond_deadline_or_without_remaining_budget() {
    let (dns, server, peer) = scripted_resolver(true, &[2]).await;
    let q = DnsRequest::build_query("deadline.test", 1, 55).unwrap();
    let first = dns.exchange(&q, &server, false, None).await.unwrap_err();
    let ExchangeError::ServFail(target) = first else {
        panic!("matched SERVFAIL expected")
    };
    let start = tokio::time::Instant::now() - DOH_TOTAL_TIMEOUT;
    let generation = dns.generation.load(Ordering::Acquire);
    assert!(
        dns.recover(&q, &server, target, start, generation, RetryTiming::Normal)
            .await
            .is_err()
    );
    assert_eq!(dns.upstream_recovery()["skipped"], 1);
    assert_eq!(dns.upstream_recovery()["attempts"], 0);
    peer.await.unwrap();
}

async fn silent_peer() -> (tokio::net::TcpListener, DnsResolver) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let server = DnsResolver::Tls {
        connect_ip: Some(V4),
        sni: HOST.into(),
        port: listener.local_addr().unwrap().port(),
    };
    (listener, server)
}

#[tokio::test]
async fn silent_peer_does_not_delay_an_eligible_servfail_until_io_timeout() {
    for doh in [true, false] {
        let (dns, first, peer) = scripted_resolver(doh, &[2, 0]).await;
        let (listener, second) = silent_peer().await;
        let servers = [first, second];
        let req = DnsRequest::build_query("one-silent.test", 1, 88).unwrap();
        let reply = timeout(Duration::from_secs(2), dns.ask_pool(&req, &servers, false))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            req.parse_address_answer(&reply).unwrap().addresses,
            [IpAddr::from([192, 0, 2, 51])]
        );
        // The other endpoint really received a TCP connection.
        timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap();
        peer.await.unwrap();
        assert_eq!(dns.upstream_recovery()["attempts"], 1);
        assert_eq!(dns.upstream_recovery()["recovered"], 1);
        assert_eq!(dns.doh_permits.available_permits(), MAX_CONCURRENT_DOH);
    }
}

#[tokio::test]
async fn domestic_dot_recovers_a_and_aaaa_without_opening_other_resolver_pools() {
    for qtype in [1, 28] {
        let (mut dns, server, peer) = scripted_resolver(false, &[2, 0]).await;
        let (listener, silent) = silent_peer().await;
        let dns_mut = Arc::get_mut(&mut dns).unwrap();
        dns_mut.normal.clear();
        dns_mut.direct.clear();
        dns_mut.domestic_dot = if qtype == 1 {
            vec![silent, server]
        } else {
            vec![server, silent]
        };
        let req = DnsRequest::build_query("domestic.test", qtype, 90).unwrap();
        let answer = timeout(Duration::from_secs(2), dns.query_domestic_request(&req))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer.addresses.len(), 1);
        assert_eq!(answer.addresses[0].is_ipv6(), qtype == 28);
        assert_eq!(
            dns.upstream_recovery()["queryTypes"][if qtype == 28 { "aaaa" } else { "a" }],
            1
        );
        assert_eq!(dns.upstream_recovery()["recovered"], 1);
        // Starts count both candidates (including the canceled handshake)
        // and one recovery. Only the matched SERVFAIL counts as an error.
        assert_eq!(dns.dot_stats(), (3, 1, 0));
        timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap();
        peer.await.unwrap();
    }
}

#[tokio::test]
async fn domestic_direct_preference_leaves_retry_to_the_final_pool() {
    let (mut dns, server, peer) = scripted_resolver(false, &[2, 2]).await;
    Arc::get_mut(&mut dns).unwrap().domestic_dot = vec![server.clone(), server];
    let req = DnsRequest::build_query("local-first.test", 1, 80).unwrap();
    assert!(dns.query_domestic_request_inner(&req, false).await.is_err());
    peer.await.unwrap();
    assert_eq!(dns.dot_stats(), (2, 2, 0));
    assert_eq!(dns.upstream_recovery()["attempts"], 0);
}

#[tokio::test]
async fn late_primary_answer_survives_a_failed_or_still_pending_retry() {
    for (doh, stall) in [(true, false), (false, false), (true, true), (false, true)] {
        let (dns, first, peer) =
            scripted_resolver(doh, if stall { &[2, u8::MAX] } else { &[2, 2] }).await;
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let servers = [
            first,
            DnsResolver::Udp(V4, socket.local_addr().unwrap().port()),
        ];
        let req = DnsRequest::build_query("late.test", 1, 55).unwrap();
        let respond = async {
            let mut buf = [0; 512];
            let (_, from) = socket.recv_from(&mut buf).await.unwrap();
            let key = if stall { "attempts" } else { "failed" };
            while dns.upstream_recovery()[key] != 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            socket
                .send_to(&req.build_response(&[(&[192, 0, 2, 81], 30)], 0), from)
                .await
                .unwrap();
        };
        let (answer, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(dns.ask_pool(&req, &servers, false), respond)
        })
        .await
        .unwrap();
        assert_eq!(
            req.parse_address_answer(&answer.unwrap())
                .unwrap()
                .addresses,
            [IpAddr::from([192, 0, 2, 81])]
        );
        if stall {
            peer.abort();
            assert!(peer.await.unwrap_err().is_cancelled());
        } else {
            peer.await.unwrap();
        }
        assert_eq!(dns.upstream_recovery()["attempts"], 1);
        assert_eq!(dns.upstream_recovery()["canceled"], u64::from(stall));
        assert_eq!(dns.doh_permits.available_permits(), MAX_CONCURRENT_DOH);
        for lane in dns.dot_pool.lock().await.values() {
            assert!(lane.pending.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn domestic_terminal_reply_never_starts_a_second_lookup() {
    for rc in [0, 3] {
        let (mut dns, primary, peer) =
            scripted_resolver(false, if rc == 0 { &[0] } else { &[3] }).await;
        let (listener, backup) = silent_peer().await;
        Arc::get_mut(&mut dns).unwrap().domestic_dot = vec![primary, backup];
        let req = DnsRequest::build_query("local.test", 1, 19).unwrap();
        let answer = dns.query_domestic_request(&req).await.unwrap();
        assert_eq!(answer.rcode, rc);
        peer.await.unwrap();
        assert_eq!(dns.upstream_recovery()["attempts"], 0);
        assert!(
            timeout(Duration::from_millis(10), listener.accept())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn network_change_before_peer_grace_prevents_sending_a_retry() {
    for doh in [true, false] {
        let (dns, first, peer) = scripted_resolver(doh, &[2]).await;
        let (listener, second) = silent_peer().await;
        let servers = [first, second];
        let req = DnsRequest::build_query("changed.test", 1, 69).unwrap();
        let change = async {
            while dns.encrypted_reply_errors()["servfail"] == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            dns.clear_on_network_change().await;
            while dns.upstream_recovery()["skipped"] == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            drop(listener);
        };
        let (answer, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(dns.ask_pool(&req, &servers, false), change)
        })
        .await
        .unwrap();
        assert!(answer.is_err());
        peer.await.unwrap();
        assert_eq!(dns.upstream_recovery()["attempts"], 0);
        assert_eq!(dns.upstream_recovery()["skipped"], 1);
        assert!(dns.doh_pool.lock().await.is_empty());
        assert!(dns.dot_pool.lock().await.is_empty());
    }
}

#[tokio::test]
async fn handoff_retires_the_old_socket_and_reuses_only_the_fresh_one() {
    for doh in [false, true] {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let (connector, acceptor) = test_tls_endpoints();
        let mut dns = RuntimeDns::system_default().unwrap();
        dns.tls = connector.clone();
        dns.dot_tls = connector;
        let req = DnsRequest::build_query("handoff.example", 1, 52).unwrap();
        let peer = async {
            // Keep the original socket open: reconnecting on EOF would mask
            // a stale checkout during the gap before asynchronous cleanup.
            let mut connections = Vec::new();
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(tcp).await.unwrap();
                serve_pair(&mut stream, doh, req.raw.len()).await;
                connections.push(stream);
            }
            connections
        };
        let client = async {
            for step in 0..4 {
                if step == 2 {
                    dns.clear_cache_sync();
                } else if step == 3 {
                    dns.finish_network_change().await;
                    dns.finish_network_change().await;
                }
                let wire = if doh {
                    dns.query_doh_addresses(&req, HOST, port, PATH, &[V4]).await
                } else {
                    dns.query_dot_addresses(&req, HOST, port, &[V4], None).await
                }
                .unwrap();
                assert_eq!(
                    req.parse_address_answer(&wire).unwrap().addresses,
                    [IpAddr::from([192, 0, 2, 13])]
                );
            }
            dns.release_idle().await;
            assert!(dns.dot_pool.lock().await.is_empty());
            assert!(dns.doh_pool.lock().await.is_empty());
        };
        timeout(Duration::from_secs(8), async { tokio::join!(client, peer) })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn matched_refusal_survives_an_unavailable_second_ip() {
    for doh in [false, true] {
        let (dns, endpoint, peer) = scripted_resolver(doh, &[DNS_RCODE_REFUSED]).await;
        let (DnsResolver::Tls { port, .. } | DnsResolver::Https { port, .. }) = endpoint else {
            unreachable!()
        };
        let req = DnsRequest::build_query("blocked.example", 1, 42).unwrap();
        let result = if doh {
            dns.query_doh_addresses(&req, HOST, port, PATH, &[V4, V6])
                .await
        } else {
            dns.query_dot_addresses(&req, HOST, port, &[V4, V6], None)
                .await
        };
        peer.await.unwrap();
        assert!(
            matches!(result, Err(ExchangeError::Refused)),
            "doh={doh}: {result:?}"
        );
        assert_eq!(dns.encrypted_reply_errors()["refused"], 1);
    }
}
