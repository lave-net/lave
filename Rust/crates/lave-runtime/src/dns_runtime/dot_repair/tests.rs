use super::*;
use crate::{
    RuntimeError,
    dns_runtime::{DnsPurpose, DnsResolver, DohPoolKey},
    tls::test_tls_endpoints,
};
use std::{io::ErrorKind, net::Ipv4Addr};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex},
    net::TcpListener,
    task::JoinSet,
    time::advance,
};
use tokio_rustls::TlsAcceptor;

const HOST: &str = "loop.test";
const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

async fn question(s: &mut (impl AsyncRead + Unpin)) -> DnsRequest {
    let mut raw = vec![0; s.read_u16().await.unwrap() as usize];
    s.read_exact(&mut raw).await.unwrap();
    DnsRequest::parse_wire(&raw).unwrap()
}

async fn answer(s: &mut (impl AsyncWrite + Unpin), q: &DnsRequest, rcode: u8) {
    let address: &[u8] = if q.qtype == 28 {
        &[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    } else {
        &[192, 0, 2, 50]
    };
    let raw = if rcode == 0 {
        q.build_response(&[(address, 60)], 0)
    } else {
        q.build_response(&[], rcode)
    };
    s.write_u16(raw.len() as u16).await.unwrap();
    s.write_all(&raw).await.unwrap();
    s.flush().await.unwrap();
}

struct Fixture {
    dns: Arc<RuntimeDns>,
    key: DohPoolKey,
    old: Arc<DotMuxLane>,
    peer: DuplexStream,
    listener: TcpListener,
    acceptor: TlsAcceptor,
}

impl Fixture {
    async fn new() -> Self {
        let listener = TcpListener::bind((IP, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tls, acceptor) = test_tls_endpoints();
        let mut d = RuntimeDns::system_default().unwrap();
        d.dot_tls = tls;
        d.normal = vec![DnsResolver::Tls {
            connect_ip: Some(IP),
            sni: HOST.into(),
            port,
        }];
        d.direct.clear();
        d.policy.clear();
        d.domestic_dot.clear();
        d.system_fallback_permits.close();
        d.set_ipv6_enabled(true);
        let dns = Arc::new(d);
        let (local, mut peer) = duplex(16_384);
        let old = DotMuxLane::spawn(local);
        let key = (HOST.to_owned(), port, IP);
        dns.dot_pool
            .lock()
            .await
            .insert(key.clone(), Arc::clone(&old));
        let q = DnsRequest::build_query("prime.test", 1, 300).unwrap();
        let (r, ()) = tokio::join!(dns.ask_pool(&q, &dns.normal, false), async {
            let first = question(&mut peer).await;
            answer(&mut peer, &first, 0).await;
        });
        q.validate_response(&r.unwrap()).unwrap();
        Self {
            dns,
            key,
            old,
            peer,
            listener,
            acceptor,
        }
    }

    fn request(&self, tasks: &mut JoinSet<u8>, name: &str, family: u16, id: u16) {
        let dns = Arc::clone(&self.dns);
        let q = DnsRequest::build_query(name, family, id).unwrap();
        tasks.spawn(async move {
            let Ok(reply) = dns.reply_request(&q, DnsPurpose::Direct).await else {
                return u8::MAX;
            };
            q.validate_response(&reply).unwrap();
            let a = q.parse_address_answer(&reply).unwrap();
            if a.rcode == 0 {
                assert_eq!(a.addresses.len(), 1);
                assert_eq!(a.addresses[0].is_ipv6(), family == 28);
            }
            a.rcode
        });
    }

    async fn has_original(&self) -> bool {
        self.dns
            .dot_pool
            .lock()
            .await
            .get(&self.key)
            .is_some_and(|p| Arc::ptr_eq(p, &self.old))
    }
}

async fn finish(tasks: &mut JoinSet<u8>, count: usize, status: u8) {
    assert_eq!(tasks.len(), count);
    while let Some(v) = tasks.join_next().await {
        assert_eq!(v.unwrap(), status);
    }
}

#[tokio::test]
async fn silent_warm_connection_repairs_once_for_coalesced_and_distinct_queries() {
    let mut f = Fixture::new().await;
    let mut tasks = JoinSet::new();
    for id in 1..=7 {
        f.request(&mut tasks, "a.test", 1, id);
    }
    f.request(&mut tasks, "b.test", 28, 8);
    f.request(&mut tasks, "c.test", 1, 9);
    f.request(&mut tasks, "e.test", 1, 11);
    f.request(&mut tasks, "f.test", 28, 12);
    f.request(&mut tasks, "g.test", 1, 13);
    f.request(&mut tasks, "h.test", 1, 14);
    f.request(&mut tasks, "i.test", 28, 15);
    for _ in 0..8 {
        question(&mut f.peer).await;
    }
    let (socket, _) = timeout(Duration::from_secs(3), f.listener.accept())
        .await
        .unwrap()
        .unwrap();
    socket.set_nodelay(true).unwrap();
    let mut fresh = f.acceptor.accept(socket).await.unwrap();
    let mut names = Vec::new();
    for _ in 0..8 {
        let q = timeout(Duration::from_secs(2), question(&mut fresh))
            .await
            .unwrap();
        names.push(q.name.clone());
        answer(&mut fresh, &q, 0).await;
    }
    names.sort();
    assert_eq!(
        names,
        [
            "a.test", "b.test", "c.test", "e.test", "f.test", "g.test", "h.test", "i.test"
        ]
    );
    finish(&mut tasks, 14, 0).await;
    assert!(!f.has_original().await);
    assert!(f.old.pending.lock().unwrap().is_empty());
    let stats = &f.dns.upstream_recovery()["dotTransport"];
    assert_eq!(stats["recovered"], 8);
    assert_eq!(stats["dials"], 1);
    assert_eq!(stats["joins"], 7);
    // A new, uncached request must reuse the verified replacement.
    f.request(&mut tasks, "d.test", 1, 10);
    let q = timeout(Duration::from_secs(2), question(&mut fresh))
        .await
        .unwrap();
    assert_eq!(q.name, "d.test");
    answer(&mut fresh, &q, 0).await;
    finish(&mut tasks, 1, 0).await;
}

#[tokio::test]
async fn original_can_win_during_replacement_handshake() {
    let mut f = Fixture::new().await;
    let mut tasks = JoinSet::new();
    f.request(&mut tasks, "original.test", 28, 1);
    let q = question(&mut f.peer).await;
    let (_stalled, _) = timeout(Duration::from_secs(3), f.listener.accept())
        .await
        .unwrap()
        .unwrap();
    answer(&mut f.peer, &q, 0).await;
    finish(&mut tasks, 1, 0).await;
    assert!(f.has_original().await);
    assert_eq!(f.dns.upstream_recovery()["dotTransport"]["canceled"], 1);
}

#[tokio::test]
async fn refused_repair_cannot_replace_original_or_cache_an_error() {
    let mut f = Fixture::new().await;
    let mut tasks = JoinSet::new();
    f.request(&mut tasks, "pending.test", 1, 1);
    let q = question(&mut f.peer).await;
    let (socket, _) = timeout(Duration::from_secs(3), f.listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut fresh = f.acceptor.accept(socket).await.unwrap();
    let second = question(&mut fresh).await;
    answer(&mut fresh, &second, 5).await;
    timeout(Duration::from_secs(1), async {
        while f.dns.upstream_recovery()["dotTransport"]["failed"] != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(f.dns.try_cached_reply(&q, DnsPurpose::Direct).is_none());
    assert!(f.has_original().await);
    answer(&mut f.peer, &q, 0).await;
    finish(&mut tasks, 1, 0).await;
}

#[tokio::test(start_paused = true)]
async fn sibling_progress_and_network_change_suppress_repairs() {
    for handoff in [false, true] {
        let mut f = Fixture::new().await;
        let mut tasks = JoinSet::new();
        f.request(&mut tasks, "slow.test", 1, 1);
        let q = question(&mut f.peer).await;
        if handoff {
            f.dns.clear_on_network_change().await;
        } else {
            f.request(&mut tasks, "other.test", 1, 2);
            let sibling = question(&mut f.peer).await;
            answer(&mut f.peer, &sibling, 0).await;
            assert_eq!(tasks.join_next().await.unwrap().unwrap(), 0);
        }
        advance(SILENCE + Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(f.dns.upstream_recovery()["dotTransport"]["attempts"], 0);
        if handoff {
            assert!(!f.has_original().await);
            tasks.shutdown().await;
        } else {
            answer(&mut f.peer, &q, 0).await;
            finish(&mut tasks, 1, 0).await;
            assert!(f.has_original().await);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn matching_negative_stops_a_pending_repair_during_grace() {
    let mut f = Fixture::new().await;
    let (local, mut second) = duplex(2048);
    let second_port = f.key.1.wrapping_add(1);
    let spare = DnsResolver::Tls {
        connect_ip: Some(IP),
        sni: HOST.into(),
        port: second_port,
    };
    f.dns
        .dot_pool
        .lock()
        .await
        .insert((HOST.into(), second_port, IP), DotMuxLane::spawn(local));
    let dns = Arc::clone(&f.dns);
    let servers = [dns.normal[0].clone(), spare];
    let q = DnsRequest::build_query("negative.test", 1, 9).unwrap();
    let run = tokio::spawn(async move { dns.ask_pool(&q, &servers, false).await });
    question(&mut f.peer).await;
    let pending = question(&mut second).await;
    advance(SILENCE.checked_sub(Duration::from_millis(50)).unwrap()).await;
    answer(&mut second, &pending, 3).await;
    let reply = run.await.unwrap().unwrap();
    assert_eq!(reply[3] & 15, 3);
    assert_eq!(f.dns.upstream_recovery()["dotTransport"]["attempts"], 0);
}

#[tokio::test]
async fn failure_counters_separate_one_upstream_lookup_from_six_waiters() {
    let mut f = Fixture::new().await;
    let mut tasks = JoinSet::new();
    for id in 1..=7 {
        f.request(&mut tasks, "refused.test", 1, id);
    }
    let first = question(&mut f.peer).await;
    tokio::task::yield_now().await;
    answer(&mut f.peer, &first, 5).await;
    finish(&mut tasks, 7, u8::MAX).await;
    assert!(f.dns.try_cached_reply(&first, DnsPurpose::Direct).is_none());
    let stats = f.dns.upstream_recovery();
    assert_eq!(
        stats["addressFailures"]["direct"],
        serde_json::json!({"leaders":1, "followers":6})
    );
    assert_eq!(stats["attempts"], 0);
    assert_eq!(stats["dotTransport"]["attempts"], 0);
}

#[tokio::test]
async fn handoff_during_tls_does_not_send_a_query_or_publish_a_lane() {
    let mut f = Fixture::new().await;
    let mut tasks = JoinSet::new();
    let initial = f.dns.dot_stats().0;
    f.request(&mut tasks, "handoff.test", 1, 1);
    let q = question(&mut f.peer).await;
    let (socket, _) = timeout(Duration::from_secs(3), f.listener.accept())
        .await
        .unwrap()
        .unwrap();
    f.dns.clear_on_network_change().await;
    // The old lookup must complete without waiting for TLS to finish.
    timeout(Duration::from_secs(1), finish(&mut tasks, 1, u8::MAX))
        .await
        .unwrap();
    let closed = timeout(Duration::from_secs(1), async {
        match f.acceptor.accept(socket).await {
            Ok(mut fresh) => fresh
                .read_u8()
                .await
                .expect_err("no DNS bytes after a handoff"),
            Err(e) => e,
        }
    })
    .await
    .unwrap();
    assert!(
        matches!(
            closed.kind(),
            ErrorKind::ConnectionReset
                | ErrorKind::UnexpectedEof
                | ErrorKind::BrokenPipe
                | ErrorKind::ConnectionAborted
        ),
        "{closed}"
    );
    assert!(f.dns.dot_pool.lock().await.is_empty());
    assert!(f.dns.try_cached_reply(&q, DnsPurpose::Direct).is_none());
    let stats = f.dns.upstream_recovery();
    assert_eq!(stats["invalidatedLookups"], 1);
    assert_eq!(
        f.dns.dot_stats().0,
        initial + 1,
        "only the original query was sent"
    );
    assert_eq!(stats["dotTransport"]["attempts"], 1);
    assert_eq!(stats["dotTransport"]["canceled"], 1);
    assert_eq!(stats["dotTransport"]["recovered"], 0);
}

#[tokio::test(start_paused = true)]
async fn shared_limiter_does_not_interrupt_original_lookup() {
    let mut f = Fixture::new().await;
    let permits: Vec<_> = (0..4)
        .map(|_| f.dns.recovery.repair(Instant::now()).unwrap())
        .collect();
    let mut tasks = JoinSet::new();
    f.request(&mut tasks, "limited.test", 1, 1);
    let q = question(&mut f.peer).await;
    advance(SILENCE + Duration::from_millis(5)).await;
    tokio::task::yield_now().await;
    answer(&mut f.peer, &q, 0).await;
    finish(&mut tasks, 1, 0).await;
    assert!(f.has_original().await);
    let stats = &f.dns.upstream_recovery()["dotTransport"];
    assert_eq!(stats["skipped"], 1);
    assert_eq!(stats["dials"], 0);
    drop(permits);
}

#[test]
fn transport_repair_requires_an_ordinary_final_address_query() {
    for kind in [1, 28, 12, 64, 65] {
        let mut q = DnsRequest::build_query("ordinary.test", kind, 1).unwrap();
        assert!(Budget::new(&q, 0, false).is_none());
        assert_eq!(Budget::new(&q, 0, true).is_some(), matches!(kind, 1 | 28));
        q.raw[2] |= 0x80;
        assert!(Budget::new(&q, 0, true).is_none());
    }
}

#[tokio::test]
async fn in_flight_positive_repair_beats_a_negative_during_grace() {
    let mut f = Fixture::new().await;
    let (local, mut secondary) = duplex(2048);
    let peer = DotMuxLane::spawn(local);
    let port = f.key.1.wrapping_add(1);
    f.dns
        .dot_pool
        .lock()
        .await
        .insert((HOST.into(), port, IP), Arc::clone(&peer));
    Arc::get_mut(&mut f.dns)
        .unwrap()
        .normal
        .push(DnsResolver::Tls {
            connect_ip: Some(IP),
            sni: HOST.into(),
            port,
        });
    let mut tasks = JoinSet::new();
    f.request(&mut tasks, "grace.test", 1, 7);
    question(&mut f.peer).await;
    let other = question(&mut secondary).await;
    let (socket, _) = timeout(Duration::from_secs(3), f.listener.accept())
        .await
        .unwrap()
        .unwrap();
    socket.set_nodelay(true).unwrap();
    let mut fresh = f.acceptor.accept(socket).await.unwrap();
    let retry = question(&mut fresh).await;
    // The second reply has already been parsed before we answer the repair.
    answer(&mut secondary, &other, 3).await;
    timeout(Duration::from_secs(1), async {
        while peer.replies.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    answer(&mut fresh, &retry, 0).await;
    finish(&mut tasks, 1, 0).await;
    let cached = f.dns.try_cached_reply(&other, DnsPurpose::Direct).unwrap();
    assert_eq!(
        other.parse_address_answer(&cached).unwrap().addresses.len(),
        1
    );
    assert_eq!(f.dns.upstream_recovery()["dotTransport"]["recovered"], 1);
}

#[tokio::test(start_paused = true)]
async fn queued_frame_keeps_its_timeout_and_pending_id_cleanup() {
    for release in [true, false] {
        let mut f = Fixture::new().await;
        let lane = &f.old;
        let held = lane.tx.reserve_many(lane.tx.max_capacity()).await.unwrap();
        let q = DnsRequest::build_query("busy.test", 1, 777).unwrap();
        let budget = Duration::from_millis(120);
        let start = Instant::now();
        let (reply, ()) = tokio::join!(
            lane.query(&q, budget, &f.dns.encrypted_reply_errors, IP),
            async {
                if release {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    drop(held);
                    let req = question(&mut f.peer).await;
                    answer(&mut f.peer, &req, 0).await;
                } else {
                    tokio::time::sleep(budget + Duration::from_millis(30)).await;
                    drop(held);
                }
            }
        );
        if release {
            q.validate_response(&reply.unwrap()).unwrap();
            assert!(start.elapsed() < budget);
        } else {
            assert!(matches!(
                reply,
                Err(crate::dns_runtime::ExchangeError::Other(
                    crate::RuntimeError::Timeout
                ))
            ));
        }
        assert_eq!(lane.is_usable(), release);
        assert!(lane.pending.lock().unwrap().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn a_stalled_dot_writer_has_one_deadline_even_with_partial_progress() {
    let (local, mut peer) = duplex(1);
    let lane = DotMuxLane::spawn(local);
    let dns = RuntimeDns::system_default().unwrap();
    let req = DnsRequest::build_query("writer.test", 1, 123).unwrap();
    let start = Instant::now();
    let (result, ()) = tokio::join!(
        lane.query(
            &req,
            Duration::from_secs(5),
            &dns.encrypted_reply_errors,
            IP
        ),
        async {
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_millis(700)).await;
                peer.read_u8().await.unwrap();
            }
        }
    );
    let elapsed = start.elapsed();
    assert!(result.is_err());
    assert!(!lane.is_usable());
    assert!(lane.pending.lock().unwrap().is_empty());
    assert!(elapsed >= super::super::DNS_IO_TIMEOUT && elapsed < Duration::from_millis(2600));
}

#[tokio::test]
async fn refused_repair_blocks_fallback_when_the_old_lane_also_fails() {
    let mut f = Fixture::new().await;
    let dns = Arc::clone(&f.dns);
    let job = tokio::spawn(async move {
        let q = DnsRequest::build_query("refused.test", 1, 42).unwrap();
        dns.ask_pool(&q, &dns.normal, false).await
    });
    let first = question(&mut f.peer).await;
    let (socket, _) = timeout(Duration::from_secs(3), f.listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut fresh = f.acceptor.accept(socket).await.unwrap();
    let second = question(&mut fresh).await;
    answer(&mut fresh, &second, 5).await;
    timeout(Duration::from_secs(1), async {
        while f.dns.upstream_recovery()["dotTransport"]["failed"] != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    answer(&mut f.peer, &first, 2).await;
    assert!(matches!(job.await.unwrap(), Err(RuntimeError::Rejected)));
    assert_eq!(f.dns.upstream_recovery()["attempts"], 0);
    assert!(f.has_original().await);
}
