//! Node dials share these in-memory encrypted lanes. Emergency I/O is
//! disabled so an accidental fallback is both observable and local.
use super::*;

mod udp;

const NODE: &str = "entry.test";
const PURPOSE: DnsPurpose = DnsPurpose::ProxyServer;

async fn fixture(ipv6: bool) -> (Arc<RuntimeDns>, DuplexStream) {
    let mut dns = RuntimeDns::system_default().unwrap();
    dns.set_ipv6_enabled(ipv6);
    dns.system_fallback_permits.close();
    let (resolver, peer) = pool(&dns, 1).await;
    dns.proxy = vec![resolver];
    (Arc::new(dns), peer)
}

async fn questions(peer: &mut DuplexStream) -> (DnsRequest, DnsRequest) {
    let first = read(peer).await;
    let second = read(peer).await;
    let pair = if first.qtype == 1 {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!((pair.0.qtype, pair.1.qtype), (1, 28));
    pair
}

fn no_fallback(dns: &RuntimeDns) {
    assert_eq!(
        dns.upstream_recovery()["proxyFallback"],
        serde_json::json!({"joins":0,"recovered":0,"failed":0,"canceled":0})
    );
}

#[tokio::test(start_paused = true)]
async fn negative_cache_and_live_denials_never_launch_emergency_resolution() {
    for ipv6 in [false, true] {
        for rcode in [0, 3, 5] {
            let (dns, mut peer) = fixture(ipv6).await;
            let reply = async {
                for _ in 0..=usize::from(ipv6) {
                    let q = read(&mut peer).await;
                    let wire = q.build_response(&[], rcode);
                    peer.write_u16(wire.len() as u16).await.unwrap();
                    peer.write_all(&wire).await.unwrap();
                }
            };
            let (answer, ()) = tokio::join!(dns.resolve(NODE, PURPOSE), reply);
            assert!(answer.is_err());
            if rcode != DNS_RCODE_REFUSED {
                timeout(Duration::from_millis(1), dns.proxy_candidates(NODE))
                    .await
                    .expect("negative cache hit")
                    .err()
                    .expect("unexpected address");
            }
            no_fallback(&dns);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn later_family_may_supply_an_address_without_automatic_fallback() {
    for good in [1, 28] {
        for code in [1, 3, 5] {
            let (dns, mut peer) = fixture(true).await;
            let reply = async {
                let (a, aaaa) = questions(&mut peer).await;
                let (positive, other) = if good == 1 { (a, aaaa) } else { (aaaa, a) };
                send(&mut peer, &other, code).await;
                tokio::task::yield_now().await;
                send(&mut peer, &positive, 0).await;
            };
            let (answer, ()) = tokio::join!(dns.resolve(NODE, PURPOSE), reply);
            let ips = answer.unwrap();
            assert_eq!(ips.len(), 1);
            assert_eq!(ips[0].is_ipv4(), good == 1);
            no_fallback(&dns);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn terminal_response_from_one_family_survives_failure_of_the_other() {
    for first in [1, 28] {
        for code in [3, 5] {
            for denial_first in [true, false] {
                let (dns, mut peer) = fixture(true).await;
                let reply = async {
                    let (a, aaaa) = questions(&mut peer).await;
                    let (q1, q2) = if first == 1 { (a, aaaa) } else { (aaaa, a) };
                    send(&mut peer, &q1, if denial_first { code } else { 1 }).await;
                    tokio::task::yield_now().await;
                    send(&mut peer, &q2, if denial_first { 1 } else { code }).await;
                };
                let (answer, ()) = tokio::join!(dns.proxy_candidates(NODE), reply);
                assert!(answer.is_err());
                no_fallback(&dns);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn failure_of_both_families_joins_one_host_recovery() {
    let (dns, mut peer) = fixture(true).await;
    let key = CacheKey {
        name: NODE.to_owned(),
        purpose: PURPOSE,
        query: CacheQuery::ProxyFallback(AddressFamilies::Both),
    };
    // Park an emergency flight without using a WAN or the OS resolver.
    let (tx, rx) = watch::channel(None);
    dns.cache.for_name(NODE).inflight.insert(key, (42, rx));
    let mut jobs = Vec::new();
    for _ in 0..32 {
        let dns = Arc::clone(&dns);
        let mut job = Box::pin(async move { dns.resolve(NODE, PURPOSE).await });
        std::future::poll_fn(|cx| {
            assert!(job.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        jobs.push(tokio::spawn(job));
    }
    // First failure and existing bounded SERVFAIL repair, once per family.
    for _ in 0..2 {
        let (a, aaaa) = questions(&mut peer).await;
        send(&mut peer, &a, DNS_RCODE_SERVFAIL).await;
        send(&mut peer, &aaaa, DNS_RCODE_SERVFAIL).await;
    }
    timeout(Duration::from_millis(10), async {
        while tx.receiver_count() != 33 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let address = IpAddr::from([192, 0, 2, 42]);
    tx.send(Some(Ok(Arc::new(DnsAnswer {
        addresses: vec![address],
        ttl: 0,
        rcode: 0,
    }))))
    .unwrap();
    for job in jobs {
        assert_eq!(job.await.unwrap().unwrap(), [address]);
    }
    assert_eq!(dns.upstream_recovery()["proxyFallback"]["joins"], 32);
    assert_eq!(dns.upstream_recovery()["attempts"], 2);
}

#[tokio::test(start_paused = true)]
async fn network_change_while_waiting_for_aaaa_discards_early_a() {
    let (dns, mut peer) = fixture(true).await;
    let other = Arc::clone(&dns);
    let job = tokio::spawn(async move { other.resolve(NODE, PURPOSE).await });
    let (a, _) = questions(&mut peer).await;
    send(&mut peer, &a, 0).await;
    dns.address_in(NODE, PURPOSE, CacheQuery::ProxyHost(1), None)
        .await
        .unwrap();
    tokio::task::yield_now().await;
    assert!(!job.is_finished());
    dns.clear_on_network_change().await;
    assert!(matches!(job.await.unwrap(), Err(RuntimeError::Timeout)));
    no_fallback(&dns);
}

#[tokio::test(start_paused = true)]
async fn late_tcp_batch_checks_epoch_even_if_aaaa_already_arrived() {
    let (dns, mut peer) = fixture(true).await;
    let server = async {
        let (a, aaaa) = questions(&mut peer).await;
        send(&mut peer, &a, 0).await;
        aaaa
    };
    let (answer, aaaa) = tokio::join!(dns.proxy_candidates(NODE), server);
    let tail = answer.unwrap().tail.unwrap();
    send(&mut peer, &aaaa, 0).await;
    dns.address_in(NODE, PURPOSE, CacheQuery::ProxyHost(28), None)
        .await
        .unwrap();
    dns.clear_cache_sync();
    assert_eq!(tail.await, Vec::<IpAddr>::new());
    no_fallback(&dns);
}

#[tokio::test(start_paused = true)]
async fn canceled_proxy_name_must_not_restart_on_the_new_network() {
    let (dns, mut peer) = fixture(false).await;
    let other = Arc::clone(&dns);
    let job = tokio::spawn(async move { other.resolve(NODE, PURPOSE).await });
    read(&mut peer).await;
    dns.clear_on_network_change().await;
    assert!(matches!(job.await.unwrap(), Err(RuntimeError::Timeout)));
    no_fallback(&dns);
}

#[tokio::test(start_paused = true)]
async fn refusal_survives_later_failed_peer_but_does_not_hide_an_answer() {
    for code in [0, 1] {
        let mut dns = RuntimeDns::system_default().unwrap();
        dns.set_ipv6_enabled(false);
        dns.system_fallback_permits.close();
        let (a, mut refused) = pool(&dns, 1).await;
        let (b, mut other) = pool(&dns, 2).await;
        dns.proxy = vec![a, b];
        let dns = Arc::new(dns);
        let reply = async {
            let q = read(&mut refused).await;
            let q2 = read(&mut other).await;
            send(&mut refused, &q, DNS_RCODE_REFUSED).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
            send(&mut other, &q2, code).await;
        };
        let (answer, ()) = tokio::join!(dns.resolve(NODE, PURPOSE), reply);
        assert_eq!(answer.is_ok(), code == 0);
        no_fallback(&dns);
    }
}

#[tokio::test(start_paused = true)]
async fn emergency_cache_does_not_shadow_configured_dns_or_single_family_queries() {
    let (dns, mut peer) = fixture(false).await;
    let key = CacheKey {
        name: NODE.to_owned(),
        purpose: PURPOSE,
        query: CacheQuery::ProxyFallback(AddressFamilies::V4),
    };
    let (tx, rx) = watch::channel(None);
    dns.cache
        .for_name(NODE)
        .inflight
        .insert(key.clone(), (1, rx));
    dns.cache.complete(
        key.clone(),
        1,
        Some(Arc::new(DnsAnswer {
            addresses: vec![IpAddr::from([192, 0, 2, 58])],
            ttl: 60,
            rcode: 0,
        })),
    );
    drop(tx);
    let q = DnsRequest::build_query(NODE, 1, 42).unwrap();
    assert!(dns.try_cached_reply(&q, PURPOSE).is_none());
    let reply = async {
        let q = read(&mut peer).await;
        send(&mut peer, &q, 0).await;
    };
    let (answer, ()) = tokio::join!(dns.resolve(NODE, PURPOSE), reply);
    assert_eq!(answer.unwrap(), [IpAddr::from([192, 0, 2, 8])]);
    let mut state = dns.cache.for_name(NODE);
    let until = state.entries.get(&key).unwrap().until;
    let borrowed = CacheKey {
        name: NODE,
        purpose: PURPOSE,
        query: key.query,
    };
    let (_, _, refresh) = state
        .cached(
            borrowed,
            until.checked_sub(Duration::from_secs(1)).unwrap(),
            false,
        )
        .unwrap();
    assert!(!refresh);
    assert!(state.cached(borrowed, until, false).is_none());
}

#[tokio::test(start_paused = true)]
async fn preferred_address_stops_at_network_change_before_second_family() {
    let (dns, mut peer) = fixture(true).await;
    let other = Arc::clone(&dns);
    let job = tokio::spawn(async move { other.preferred_address(NODE, PURPOSE).await });
    assert_eq!(read(&mut peer).await.qtype, 1);
    dns.clear_cache_sync();
    let (_, _replacement) = pool(&dns, 1).await;
    let outcome = timeout(Duration::from_millis(5), job)
        .await
        .expect("old A must not start a new AAAA");
    assert!(matches!(outcome.unwrap(), Err(RuntimeError::Timeout)));
    assert_eq!(dns.dot_stats().0, 1);
}

#[tokio::test(start_paused = true)]
async fn direct_pool_preserves_a_refusal_when_another_pool_fails() {
    for denied in 0..3 {
        let (dns, mut pinned, mut direct, mut normal) = configured().await;
        let job = begin(&Arc::new(dns), 1);
        for (index, peer) in [&mut pinned, &mut direct, &mut normal]
            .into_iter()
            .enumerate()
        {
            let q = read(peer).await;
            send(
                peer,
                &q,
                if denied == index {
                    DNS_RCODE_REFUSED
                } else {
                    1
                },
            )
            .await;
        }
        assert!(
            matches!(job.await.unwrap(), Err(RuntimeError::Rejected)),
            "pool {denied}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn nodata_does_not_mask_failure_of_the_other_family() {
    for failed in [1, 28] {
        for error_first in [true, false] {
            let (dns, mut peer) = fixture(true).await;
            let reply = async {
                let (a, aaaa) = questions(&mut peer).await;
                let (broken, empty) = if failed == 1 { (a, aaaa) } else { (aaaa, a) };
                let ordered = if error_first {
                    [broken, empty]
                } else {
                    [empty, broken]
                };
                for q in ordered {
                    let wire = q.build_response(&[], u8::from(q.qtype == failed));
                    peer.write_u16(wire.len() as u16).await.unwrap();
                    peer.write_all(&wire).await.unwrap();
                    tokio::task::yield_now().await;
                }
            };
            let (answer, ()) = tokio::join!(dns.resolve(NODE, PURPOSE), reply);
            assert!(answer.is_err()); // Emergency I/O disabled by fixture.
            assert_eq!(dns.upstream_recovery()["proxyFallback"]["failed"], 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn pinned_pool_deadline_does_not_erase_an_earlier_refusal() {
    let (mut dns, mut first, _second, _last) = configured().await;
    let (resolver, _silent) = pool(&dns, 4).await;
    dns.domestic_dot.push(resolver);
    let dns = Arc::new(dns);
    let query = DnsRequest::build_query("refused.test", 1, 7).unwrap();
    let server = async {
        let q = read(&mut first).await;
        send(&mut first, &q, DNS_RCODE_REFUSED).await;
    };
    let (outcome, ()) = tokio::join!(dns.query_domestic_request_inner(&query, false), server);
    assert!(matches!(outcome, Err(RuntimeError::Rejected)));
}

#[tokio::test(start_paused = true)]
async fn direct_dial_cannot_use_aaaa_from_the_previous_network() {
    for early in [true, false] {
        let (dns, _pin, mut direct, _normal) = configured().await;
        dns.set_prefer_domestic_dot_for_direct(false);
        let dns = Arc::new(dns);
        let mut candidates = std::pin::pin!(dns.dual_candidates(NODE, DnsPurpose::Direct));
        let (a, aaaa) = tokio::select! {
            _ = &mut candidates => panic!("unexpected local answer"),
            pair = questions(&mut direct) => pair,
        };
        if early {
            send(&mut direct, &aaaa, 0).await;
            dns.address_answer(NODE, 28, DnsPurpose::Direct, false)
                .await
                .unwrap();
            assert!(
                timeout(Duration::from_millis(1), &mut candidates)
                    .await
                    .is_err()
            );
            dns.clear_cache_sync();
            let (ips, tail) = candidates.await;
            assert!(ips.is_empty() && tail.is_none());
        } else {
            send(&mut direct, &a, 0).await;
            let (ips, tail) = candidates.await;
            assert_eq!(ips.len(), 1);
            send(&mut direct, &aaaa, 0).await;
            dns.address_answer(NODE, 28, DnsPurpose::Direct, false)
                .await
                .unwrap();
            dns.clear_cache_sync();
            assert_eq!(tail.unwrap().collect().await, Vec::<IpAddr>::new());
        }
    }
}
