//! Synthetic in-memory encrypted lanes. One shared A or AAAA question, no system DNS.
use super::*;
use tokio::time::{Instant, sleep_until};

mod delayed;

struct Race {
    dns: Arc<RuntimeDns>,
    jobs: Vec<tokio::task::JoinHandle<Result<DnsAnswer, RuntimeError>>>,
    first: DuplexStream,
    _peers: [DuplexStream; 3],
    last: DuplexStream,
    q: DnsRequest,
    start: Instant,
}

async fn race(kind: u16, preferred: bool, third: u8, delay: u64) -> Race {
    race_with_clients(kind, preferred, third, delay, 7, false).await
}

async fn race_with_clients(
    kind: u16,
    preferred: bool,
    third: u8,
    delay: u64,
    clients: usize,
    silent: bool,
) -> Race {
    timed_race(kind, preferred, third, clients, silent, [0, 8, delay]).await
}

async fn timed_race(
    kind: u16,
    preferred: bool,
    third: u8,
    clients: usize,
    silent: bool,
    [initial, middle, delay]: [u64; 3],
) -> Race {
    let (mut dns, mut pin, mut b, mut first) = configured().await;
    dns.set_prefer_domestic_dot_for_direct(preferred);
    dns.normal.append(&mut dns.direct);
    let (extra, mut c) = pool(&dns, 4).await;
    let (slow, mut last) = pool(&dns, 5).await;
    dns.normal.extend([extra, slow]);
    let dns = Arc::new(dns);
    let jobs = (0..clients).map(|_| begin(&dns, kind)).collect();
    if preferred {
        let q = read(&mut pin).await;
        if !silent {
            send(&mut pin, &q, 2).await;
        }
    }
    let a = read(&mut first).await;
    let qb = read(&mut b).await;
    let qc = read(&mut c).await;
    let q = read(&mut last).await;
    let start = Instant::now();
    if initial > 0 {
        sleep_until(start + Duration::from_millis(initial)).await;
    }
    send(&mut first, &a, 2).await;
    sleep_until(start + Duration::from_millis(middle)).await;
    send(&mut b, &qb, 2).await;
    sleep_until(start + Duration::from_millis(delay)).await;
    send(&mut c, &qc, third).await;
    Race {
        dns,
        jobs,
        first,
        _peers: [b, c, pin],
        last,
        q,
        start,
    }
}

impl Race {
    async fn last_reply(&mut self, when: u64, code: u8) {
        sleep_until(self.start + Duration::from_millis(when)).await;
        send(&mut self.last, &self.q, code).await;
    }

    async fn retry(&mut self, expected: u128, code: u8) {
        let retry = read(&mut self.first).await;
        let ms = self.start.elapsed().as_millis();
        assert!((expected..expected + 16).contains(&ms), "{ms}");
        assert_eq!((retry.qtype, &retry.name), (self.q.qtype, &self.q.name));
        send(&mut self.first, &retry, code).await;
    }
}

#[tokio::test(start_paused = true)]
async fn three_distinct_fast_errors_can_outlast_a_longer_shared_outage() {
    for kind in [1, 28] {
        let mut r = race(kind, true, 2, 16).await;
        r.retry(690, 0).await;
        for job in r.jobs {
            assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
        }
        assert!(r.dns.try_cached_reply(&r.q, DnsPurpose::Direct).is_some());
        assert_eq!(r.dns.dot_stats().0, 6);
        let stats = r.dns.upstream_recovery();
        assert_eq!(stats["attempts"], 1);
        assert_eq!(
            stats["heldServfail"],
            serde_json::json!({"waits":1,"attempts":1,"recovered":1})
        );
    }
}

#[tokio::test(start_paused = true)]
async fn last_error_ends_the_hold_while_preserving_the_original_floor() {
    for (end, due) in [(230, 320), (440, 440)] {
        let mut r = race(1, true, 2, 16).await;
        r.last_reply(end, 2).await;
        r.retry(due, 2).await;
        for job in r.jobs {
            assert!(job.await.unwrap().is_err());
        }
        assert!(r.dns.try_cached_reply(&r.q, DnsPurpose::Direct).is_none());
        let stats = r.dns.upstream_recovery();
        assert_eq!(stats["attempts"], 1);
        assert_eq!(stats["failed"], 1);
        assert_eq!(
            stats["addressFailures"]["direct"],
            serde_json::json!({"leaders":1,"followers":6})
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_late_positive_or_negative_suppresses_the_retry_without_charging_the_limiter() {
    for code in [0, 3] {
        let mut r = race(1, true, 2, 16).await;
        r.last_reply(485, code).await;
        for job in r.jobs {
            assert_eq!(job.await.unwrap().unwrap().rcode, code);
        }
        let stats = r.dns.upstream_recovery();
        assert_eq!(stats["heldServfail"]["waits"], 1);
        assert_eq!(stats["attempts"], 0);
        assert_eq!(r.dns.dot_stats().0, 5);
        let slots: Vec<_> = (0..4)
            .map(|_| r.dns.recovery.repair(Instant::now()).unwrap())
            .collect();
        drop(slots);
        for _ in 0..4 {
            assert!(r.dns.recovery.repair(Instant::now()).is_some());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn no_hold_on_unpreferred_or_late_or_mixed_failures() {
    for (preferred, code, delay, due) in [
        (false, 2, 16, 320),
        (true, 2, 295, 320),
        (true, 5, 16, 200),
        (true, 5, 205, 320),
    ] {
        let mut r = race(28, preferred, code, delay).await;
        r.retry(due, 0).await;
        for job in r.jobs {
            assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
        }
        assert_eq!(r.dns.upstream_recovery()["heldServfail"]["waits"], 0);
    }
}

#[tokio::test(start_paused = true)]
async fn third_matching_error_during_stagger_needs_three_live_callers() {
    for clients in [1, 2, 3, 7] {
        let mut r = race_with_clients(28, true, 2, 205, clients, false).await;
        let hold = clients >= 3;
        r.retry(if hold { 690 } else { 320 }, 0).await;
        for job in r.jobs {
            assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
        }
        let stats = r.dns.upstream_recovery();
        assert_eq!(stats["recheckedHolds"], u64::from(hold));
        assert_eq!(stats["heldServfail"]["recovered"], u64::from(hold));
        assert_eq!(stats["attempts"], 1);
    }
}

#[tokio::test(start_paused = true)]
async fn callers_joining_or_leaving_during_stagger_change_only_the_pending_hold() {
    for joining in [false, true] {
        let mut r = race_with_clients(1, true, 2, 205, if joining { 1 } else { 5 }, false).await;
        if joining {
            r.jobs.extend((0..4).map(|_| begin(&r.dns, 1)));
        } else {
            for job in r.jobs.drain(2..) {
                job.abort();
                assert!(job.await.unwrap_err().is_cancelled());
            }
        }
        r.retry(if joining { 690 } else { 320 }, 0).await;
        for job in r.jobs {
            assert!(job.await.unwrap().is_ok());
        }
        assert_eq!(
            r.dns.upstream_recovery()["recheckedHolds"],
            u64::from(joining)
        );
        assert_eq!(r.dns.dot_stats().0, 6);
    }
}

#[tokio::test(start_paused = true)]
async fn all_peers_finishing_during_stagger_preserves_dispatch_or_cancels() {
    for code in [0, 2, 3] {
        let mut r = race(1, true, 2, 205).await;
        r.last_reply(240, code).await;
        if code == 2 {
            r.retry(320, 0).await;
        }
        for job in r.jobs {
            assert_eq!(job.await.unwrap().unwrap().addresses.is_empty(), code == 3);
        }
        let stats = r.dns.upstream_recovery();
        assert_eq!(stats["recheckedHolds"], 0);
        assert_eq!(stats["attempts"], u64::from(code == 2));
    }
}

#[tokio::test(start_paused = true)]
async fn rechecking_neither_reserves_a_slot_nor_survives_network_change() {
    for at in [250, 450] {
        let r = race(1, true, 2, 205).await;
        sleep_until(r.start + Duration::from_millis(at)).await;
        let leases: Vec<_> = (0..4)
            .map(|_| r.dns.recovery.repair(Instant::now()).unwrap())
            .collect();
        r.dns.clear_cache_sync();
        for job in r.jobs {
            assert!(job.await.unwrap().is_err());
        }
        assert_eq!(r.dns.upstream_recovery()["attempts"], 0);
        assert_eq!(
            r.dns.upstream_recovery()["recheckedHolds"],
            u64::from(at == 450)
        );
        drop(leases);
    }
}

#[tokio::test(start_paused = true)]
async fn invalidation_during_a_hold_prevents_dispatch_and_storage() {
    for at in [100, 480] {
        let r = race(1, true, 2, 16).await;
        sleep_until(r.start + Duration::from_millis(at)).await;
        r.dns.clear_cache_sync();
        // No further reply on the last lane. Do not wait for its I/O timeout.
        for job in r.jobs {
            assert!(
                timeout(Duration::from_millis(20), job)
                    .await
                    .unwrap()
                    .unwrap()
                    .is_err()
            );
        }
        let stats = r.dns.upstream_recovery();
        assert_eq!(stats["heldServfail"]["waits"], u64::from(at == 480));
        assert_eq!(stats["attempts"], 0);
        assert_eq!(stats["invalidatedLookups"], 1);
        assert_eq!(r.dns.dot_stats().0, 5);
        assert!(r.dns.try_cached_reply(&r.q, DnsPurpose::Direct).is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn a_silent_retry_cannot_take_more_io_time_or_cancel_the_last_peer() {
    let mut r = race(1, true, 2, 16).await;
    read(&mut r.first).await;
    sleep_until(r.start + Duration::from_millis(870)).await;
    assert_eq!(r.dns.upstream_recovery()["failed"], 1);
    r.last_reply(900, 0).await;
    for job in r.jobs {
        assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
    }
    assert_eq!(r.dns.dot_stats().0, 6);
}

#[tokio::test(start_paused = true)]
async fn only_live_waiters_justify_holding_the_shared_retry() {
    for clients in [1, 2, 7] {
        let mut r = race_with_clients(1, true, 2, 16, clients, false).await;
        if clients == 7 {
            for job in r.jobs.drain(1..) {
                job.abort();
                assert!(job.await.unwrap_err().is_cancelled());
            }
        }
        let shared = r.jobs.len() == 2;
        r.retry(if shared { 690 } else { 320 }, 0).await;
        for job in r.jobs {
            assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
        }
        assert_eq!(
            r.dns.upstream_recovery()["heldServfail"]["waits"],
            u64::from(shared)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_busy_recovery_budget_cannot_displace_a_valid_last_peer() {
    let mut r = race(1, true, 2, 16).await;
    sleep_until(r.start + Duration::from_millis(575)).await;
    let dns = Arc::clone(&r.dns);
    let slots: Vec<_> = (0..4)
        .map(|_| dns.recovery.repair(Instant::now()).unwrap())
        .collect();
    r.last_reply(775, 0).await;
    for job in r.jobs {
        assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
    }
    assert_eq!(r.dns.upstream_recovery()["attempts"], 0);
    assert_eq!(r.dns.upstream_recovery()["skipped"], 1);
    assert_eq!(r.dns.dot_stats().0, 5);
    drop(slots);
}

#[tokio::test(start_paused = true)]
async fn duplicate_entries_do_not_turn_two_failing_resolvers_into_three() {
    let (mut dns, mut pin, mut b, mut first) = configured().await;
    dns.normal.append(&mut dns.direct);
    dns.normal.push(dns.normal[1].clone());
    let (extra, _last) = pool(&dns, 4).await;
    dns.normal.push(extra);
    let dns = Arc::new(dns);
    let jobs: Vec<_> = (0..7).map(|_| begin(&dns, 1)).collect();
    let q = read(&mut pin).await;
    send(&mut pin, &q, 2).await;
    let a = read(&mut first).await;
    let start = Instant::now();
    send(&mut first, &a, 2).await;
    sleep_until(start + Duration::from_millis(10)).await;
    for _ in 0..2 {
        let q = read(&mut b).await;
        send(&mut b, &q, 2).await;
    }
    let retry = read(&mut first).await;
    assert!((320..340).contains(&start.elapsed().as_millis()));
    send(&mut first, &retry, 0).await;
    for job in jobs {
        assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
    }
    assert_eq!(dns.upstream_recovery()["heldServfail"]["waits"], 0);
}

#[tokio::test(start_paused = true)]
async fn descheduling_past_the_hold_cannot_start_a_fresh_recovery_window() {
    let (dns, _pin, _b, _first) = configured().await;
    let q = DnsRequest::build_query("clock.test", 1, 55).unwrap();
    let generation = dns.generation.load(Ordering::Acquire);
    let transport = dot_repair::Budget::new(&q, generation, true);
    let (tx, table) = watch::channel(None);
    let _callers = [table.clone(), table.clone()];
    let servers: Vec<_> = (1..=4)
        .map(|id| DnsResolver::Tls {
            connect_ip: Some(IpAddr::from([192, 0, 2, id])),
            sni: format!("resolver-{id}.test"),
            port: 853,
        })
        .collect();
    let start = Instant::now();
    let query = &q;
    let peers = servers
        .iter()
        .enumerate()
        .map(|(i, server)| {
            Box::pin(async move {
                let DnsResolver::Tls {
                    connect_ip: Some(addr),
                    ..
                } = server
                else {
                    unreachable!()
                };
                if i == 3 {
                    sleep_until(start + Duration::from_millis(1150)).await;
                    return (
                        server,
                        Ok(query.build_response(&[(&[192, 0, 2, 22], 60)], 0)),
                    );
                }
                (
                    server,
                    Err(ExchangeError::ServFail(RetryTarget::Dot(*addr))),
                )
            })
        })
        .collect();
    let run = dns.race_peers(
        &q,
        peers,
        start,
        generation,
        true,
        peers::Pool::Standard(transport.as_ref(), &servers, Some(&tx)),
    );
    let mut run = std::pin::pin!(run);
    std::future::poll_fn(|cx| {
        assert!(run.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    tokio::time::advance(Duration::from_millis(910)).await;
    q.validate_response(&run.await.unwrap()).unwrap();
    let stats = dns.upstream_recovery();
    assert_eq!(stats["attempts"], 0);
    assert_eq!(stats["skipped"], 1);
}

#[tokio::test(start_paused = true)]
async fn a_notification_for_an_earlier_generation_keeps_the_current_deadline() {
    let mut r = race(1, true, 2, 16).await;
    // A new lookup may start between the epoch increment and the broadcast.
    sleep_until(r.start + Duration::from_millis(350)).await;
    r.dns.recovery.invalidated.notify_waiters();
    r.retry(690, 0).await;
    for job in r.jobs {
        assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
    }
    assert_eq!(r.dns.upstream_recovery()["skipped"], 0);
}

#[tokio::test(start_paused = true)]
async fn change_also_interrupts_a_silent_preferred_pool_and_sent_or_failed_recovery() {
    for (silent, ms) in [(true, 480), (false, 710), (false, 870)] {
        let r = race_with_clients(1, true, 2, 16, 7, silent).await;
        sleep_until(r.start + Duration::from_millis(ms)).await;
        r.dns.clear_cache_sync();
        for job in r.jobs {
            let result = timeout(Duration::from_millis(20), job).await;
            assert!(result.is_ok(), "old wait survived a change at {ms}ms");
            assert!(result.unwrap().unwrap().is_err());
        }
        assert_eq!(r.dns.upstream_recovery()["attempts"], u64::from(ms > 690));
        assert_eq!(r.dns.upstream_recovery()["invalidatedLookups"], 1);
        assert!(r.dns.try_cached_reply(&r.q, DnsPurpose::Direct).is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn an_unpolled_old_leader_cannot_start_on_the_replacement_network() {
    let (dns, _pin, _b, _first) = configured().await;
    let dns = Arc::new(dns);
    let pending = dns.address_answer("deferred.example", 1, DnsPurpose::Direct, false);
    dns.clear_cache_sync();
    assert!(matches!(pending.await, Err(RuntimeError::Timeout)));
    assert_eq!(dns.dot_stats().0, 0);
    assert_eq!(dns.upstream_recovery()["invalidatedLookups"], 1);
}
