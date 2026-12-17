//! Keep the slow original peers in the race without spending the only
//! recovery on the same burst as the fast peers.
use super::*;
use tokio::time::{Instant, sleep, sleep_until};

struct Race {
    dns: Arc<RuntimeDns>,
    jobs: Vec<tokio::task::JoinHandle<Result<DnsAnswer, RuntimeError>>>,
    first: DuplexStream,
    _middle: DuplexStream,
    late: DuplexStream,
    pending: DnsRequest,
    start: Instant,
}

async fn race(kind: u16, second: u8, initial_delay: u64) -> Race {
    let (mut dns, _pinned, mut middle, mut first) = configured().await;
    dns.set_prefer_domestic_dot_for_direct(false);
    dns.normal.append(&mut dns.direct);
    let (extra, mut late) = pool(&dns, 4).await;
    dns.normal.push(extra);
    let dns = Arc::new(dns);
    let jobs = (0..7).map(|_| begin(&dns, kind)).collect();
    let q = read(&mut first).await;
    let m = read(&mut middle).await;
    let pending = read(&mut late).await;
    if initial_delay > 0 {
        sleep(Duration::from_millis(initial_delay)).await;
    }
    let start = Instant::now();
    send(&mut first, &q, 2).await;
    sleep(Duration::from_millis(10)).await;
    send(&mut middle, &m, second).await;
    Race {
        dns,
        jobs,
        first,
        _middle: middle,
        late,
        pending,
        start,
    }
}

#[tokio::test(start_paused = true)]
async fn canceled_wait_does_not_take_a_slot_or_rate_token() {
    let mut r = race(1, 2, 0).await;
    sleep_until(r.start + Duration::from_millis(300)).await;
    let now = Instant::now();
    let slots: Vec<_> = (0..4)
        .map(|_| r.dns.recovery.repair(now).expect("all four slots free"))
        .collect();
    send(&mut r.late, &r.pending, 0).await;
    for job in r.jobs {
        assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
    }
    drop(slots);
    for _ in 0..4 {
        assert!(r.dns.recovery.repair(now).is_some());
    }
    assert!(r.dns.recovery.repair(now).is_none());
    assert_eq!(r.dns.upstream_recovery()["attempts"], 0);
}

#[tokio::test(start_paused = true)]
async fn stalled_retry_stays_inside_budget_without_canceling_originals() {
    let mut r = race(28, 2, 0).await;
    read(&mut r.first).await;
    sleep_until(r.start + Duration::from_millis(495)).await;
    assert_eq!(r.dns.upstream_recovery()["failed"], 1);
    send(&mut r.late, &r.pending, 0).await;
    for job in r.jobs {
        assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
    }
    assert_eq!(r.dns.upstream_recovery()["attempts"], 1);
    assert_eq!(r.dns.dot_stats().0, 4);
}

#[tokio::test(start_paused = true)]
async fn staggered_failures_share_one_deferred_retry() {
    for kind in [1, 28] {
        let mut r = race(kind, 2, 0).await;
        sleep_until(r.start + Duration::from_millis(230)).await;
        send(&mut r.late, &r.pending, 2).await;
        let retry = read(&mut r.first).await;
        assert!((320..340).contains(&r.start.elapsed().as_millis()));
        send(&mut r.first, &retry, 0).await;
        for job in r.jobs {
            assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
        }
        let stats = r.dns.upstream_recovery();
        assert_eq!(stats["attempts"], 1);
        assert_eq!(stats["staggeredServfail"]["attempts"], 1);
        assert_eq!(stats["staggeredServfail"]["recovered"], 1);
        assert_eq!(stats["unanimousServfail"]["attempts"], 0);
        assert_eq!(r.dns.dot_stats().0, 4);
    }
}

#[tokio::test(start_paused = true)]
async fn late_original_answers_suppress_the_deferred_retry() {
    for code in [0, 3] {
        let mut r = race(1, 2, 0).await;
        sleep_until(r.start + Duration::from_millis(240)).await;
        send(&mut r.late, &r.pending, code).await;
        for job in r.jobs {
            assert_eq!(job.await.unwrap().unwrap().rcode, code);
        }
        assert!(r.start.elapsed() < Duration::from_millis(260));
        assert_eq!(r.dns.upstream_recovery()["attempts"], 0);
        assert_eq!(r.dns.dot_stats().0, 3);
    }
}

#[tokio::test(start_paused = true)]
async fn mixed_or_slow_failures_keep_the_original_io_window() {
    for (code, delay) in [(5, 0), (2, 180)] {
        let mut r = race(1, code, delay).await;
        let retry = read(&mut r.first).await;
        assert!((200..220).contains(&r.start.elapsed().as_millis()));
        sleep(Duration::from_millis(230)).await;
        send(&mut r.first, &retry, 0).await;
        for job in r.jobs {
            assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
        }
        assert_eq!(r.dns.upstream_recovery()["attempts"], 1);
    }
}

#[derive(Clone, Copy, Debug)]
enum Case {
    Duplicate,
    Mixed,
    Bootstrap,
    LateError,
    LateWake,
}

async fn pending_case(case: Case) {
    let (dns, _pinned, _direct, mut first) = configured().await;
    let q = DnsRequest::build_query("timing.example", 1, 3).unwrap();
    let generation = dns.generation.load(Ordering::Acquire);
    let transport = dot_repair::Budget::new(&q, generation, !matches!(case, Case::Bootstrap));
    let mut servers = dns.normal.clone();
    servers.push(if matches!(case, Case::Duplicate) {
        dns.normal[0].clone()
    } else {
        dns.direct[0].clone()
    });
    servers.push(if matches!(case, Case::Mixed) {
        DnsResolver::System
    } else {
        dns.domestic_dot[0].clone()
    });
    // Model an outstanding third peer without ever invoking system DNS.
    let peers = servers
        .iter()
        .enumerate()
        .map(|(i, server)| {
            Box::pin(async move {
                if i == 2 {
                    std::future::pending::<()>().await;
                }
                if i == 1 && matches!(case, Case::LateError) {
                    sleep(Duration::from_millis(180)).await;
                }
                let DnsResolver::Tls {
                    connect_ip: Some(addr),
                    ..
                } = server
                else {
                    unreachable!()
                };
                (
                    server,
                    Err(ExchangeError::ServFail(RetryTarget::Dot(*addr))),
                )
            })
        })
        .collect();
    let start = Instant::now();
    let query = dns.race_peers(
        &q,
        peers,
        start,
        generation,
        true,
        peers::Pool::Standard(transport.as_ref(), &servers, None),
    );

    let mut query = std::pin::pin!(query);
    let pause = match case {
        Case::LateError => 185,
        Case::LateWake => 265,
        _ => 0,
    };
    if pause != 0 {
        std::future::poll_fn(|cx| {
            assert!(query.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        tokio::time::advance(Duration::from_millis(pause)).await;
    }
    let (answer, ()) = tokio::join!(query, async {
        let retry = read(&mut first).await;
        let expected = match case {
            Case::LateError => 220..250,
            Case::LateWake => 320..340,
            _ => 200..220,
        };
        assert!(
            expected.contains(&start.elapsed().as_millis()),
            "{case:?} {:?}",
            start.elapsed()
        );
        send(&mut first, &retry, 0).await;
    });
    q.validate_response(&answer.unwrap()).unwrap();
    assert_eq!(
        dns.upstream_recovery()["staggeredServfail"]["attempts"],
        u64::from(matches!(case, Case::LateWake))
    );
}

#[tokio::test(start_paused = true)]
async fn duplicate_peers_mixed_transports_and_bootstrap_do_not_defer() {
    for case in [Case::Duplicate, Case::Mixed, Case::Bootstrap] {
        pending_case(case).await;
    }
}

#[tokio::test(start_paused = true)]
async fn delayed_poll_cannot_promote_an_error_past_the_grace() {
    pending_case(Case::LateError).await;
}

#[tokio::test(start_paused = true)]
async fn delayed_poll_cannot_restart_the_grace_after_early_consensus() {
    pending_case(Case::LateWake).await;
}

#[tokio::test(start_paused = true)]
async fn exhausted_pool_measures_original_peers_and_excludes_partial_failures() {
    for (delay, code, bucket) in [
        (90, 2, Some("through160ms")),
        (230, 2, Some("through320ms")),
        (415, 2, Some("through650ms")),
        (705, 2, Some("over650ms")),
        (415, 5, None),
    ] {
        let mut r = race(1, 2, 0).await;
        let ((), ()) = tokio::join!(
            async {
                sleep_until(r.start + Duration::from_millis(delay)).await;
                send(&mut r.late, &r.pending, code).await;
            },
            async {
                let retry = read(&mut r.first).await;
                send(&mut r.first, &retry, 2).await;
            }
        );
        for job in r.jobs {
            assert!(job.await.unwrap().is_err());
        }
        let stats = r.dns.upstream_recovery();
        let totals = stats["exhaustedServfail"].as_object().unwrap();
        assert_eq!(totals.len(), 4);
        for (key, value) in totals {
            assert_eq!(*value, u64::from(bucket == Some(key.as_str())));
            assert_eq!(
                stats["mixedServfail"][key],
                u64::from(code == 5 && key == "through650ms")
            );
        }
        assert_eq!(stats["attempts"], 1);
        assert_eq!(stats["failed"], 1);
    }
}

#[tokio::test(start_paused = true)]
async fn network_change_cancels_before_retry_dispatch() {
    let mut r = race(1, 2, 0).await;
    sleep_until(r.start + Duration::from_millis(235)).await;
    r.dns.clear_cache_sync();
    send(&mut r.late, &r.pending, 2).await;
    for job in r.jobs {
        assert!(job.await.unwrap().is_err());
    }
    assert_eq!(r.dns.upstream_recovery()["attempts"], 0);
    assert_eq!(r.dns.dot_stats().0, 3);
}
