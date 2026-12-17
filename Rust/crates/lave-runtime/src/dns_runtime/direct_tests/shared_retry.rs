//! Short recovery deadlines must never evict unrelated multiplexed queries.
use super::*;
use tokio::time::{Instant, sleep};

async fn shared(dns: &RuntimeDns) -> (&DnsResolver, IpAddr, Arc<DotMuxLane>) {
    let server = &dns.normal[0];
    let DnsResolver::Tls {
        connect_ip: Some(addr),
        port,
        sni,
    } = server
    else {
        unreachable!()
    };
    let lane = dns.dot_pool.lock().await[&(sni.clone(), *port, *addr)].clone();
    (server, *addr, lane)
}

#[tokio::test(start_paused = true)]
async fn two_short_retries_do_not_retire_a_shared_dot_lane() {
    let (dns, _pinned, _direct, mut first) = configured().await;
    let generation = dns.generation.load(Ordering::Acquire);
    let (server, addr, lane) = shared(&dns).await;
    let start = Instant::now();
    let a = DnsRequest::build_query("one.example", 1, 11).unwrap();
    let b = DnsRequest::build_query("two.example", 1, 12).unwrap();
    let other = DnsRequest::build_query("unrelated.example", 1, 13).unwrap();
    let retry = |q| {
        dns.recover(
            q,
            server,
            RetryTarget::Dot(addr),
            start,
            generation,
            RetryTiming::Staggered(start),
        )
    };
    let (one, two, sibling, ()) = tokio::join!(
        retry(&a),
        retry(&b),
        lane.query(&other, DNS_IO_TIMEOUT, &dns.encrypted_reply_errors, addr),
        async {
            let query = read(&mut first).await;
            assert_eq!(query.name, other.name);
            read(&mut first).await;
            read(&mut first).await;
            sleep(Duration::from_millis(200)).await;
            assert!(lane.is_usable());
            assert_eq!(lane.consecutive_timeouts.load(Ordering::Acquire), 0);
            assert_eq!(lane.pending.lock().unwrap().len(), 1);
            send(&mut first, &query, 0).await;
        }
    );
    assert!(matches!(one, Err(RuntimeError::Timeout)));
    assert!(matches!(two, Err(RuntimeError::Timeout)));
    other.validate_response(&sibling.unwrap()).unwrap();
    assert_eq!(dns.upstream_recovery()["failed"], 2);
    assert!(lane.pending.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn queued_retry_timeout_keeps_the_lane_and_releases_its_wire_id() {
    let (dns, _pinned, _direct, mut first) = configured().await;
    let generation = dns.generation.load(Ordering::Acquire);
    let (server, addr, lane) = shared(&dns).await;
    let permits = lane.tx.reserve_many(lane.tx.max_capacity()).await.unwrap();
    let req = DnsRequest::build_query("queued.example", 1, 14).unwrap();
    let start = Instant::now();
    let outcome = dns
        .recover(
            &req,
            server,
            RetryTarget::Dot(addr),
            start,
            generation,
            RetryTiming::Staggered(start),
        )
        .await;
    assert!(matches!(outcome, Err(RuntimeError::Timeout)));
    assert!((320..340).contains(&start.elapsed().as_millis()));
    assert!(lane.pending.lock().unwrap().is_empty());
    assert!(lane.is_usable());
    drop(permits);
    let q = DnsRequest::build_query("subsequent.example", 1, 15).unwrap();
    let (response, ()) = tokio::join!(
        lane.query(&q, DNS_IO_TIMEOUT, &dns.encrypted_reply_errors, addr),
        async {
            let next = read(&mut first).await;
            assert_eq!(next.name, q.name);
            send(&mut first, &next, 0).await;
        }
    );
    q.validate_response(&response.unwrap()).unwrap();
}

#[tokio::test(start_paused = true)]
async fn ordinary_consecutive_io_timeouts_still_retire_a_silent_lane() {
    let (dns, _pinned, _direct, _first) = configured().await;
    let (_, addr, lane) = shared(&dns).await;
    let req = DnsRequest::build_query("timeout.example", 1, 16).unwrap();
    for alive in [true, false] {
        let result = lane
            .query(&req, DNS_IO_TIMEOUT, &dns.encrypted_reply_errors, addr)
            .await;
        assert!(matches!(
            result,
            Err(ExchangeError::Other(RuntimeError::Timeout))
        ));
        assert_eq!(lane.is_usable(), alive);
        assert!(lane.pending.lock().unwrap().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn delayed_recheck_spends_only_the_remaining_retry_budget() {
    let (dns, _pin, _direct, mut first) = configured().await;
    let generation = dns.generation.load(Ordering::Acquire);
    let (server, addr, _) = shared(&dns).await;
    let start = Instant::now();
    let q = DnsRequest::build_query("recheck.example", 1, 11).unwrap();
    let grace = start + Duration::from_millis(160);
    for elapsed in [450, 490] {
        tokio::time::sleep_until(start + Duration::from_millis(elapsed)).await;
        let result = dns.recover(
            &q,
            server,
            RetryTarget::Dot(addr),
            start,
            generation,
            RetryTiming::Staggered(grace),
        );
        if elapsed == 450 {
            let (wire, ()) = tokio::join!(result, async {
                let retry = timeout(Duration::from_millis(10), read(&mut first))
                    .await
                    .expect("remaining time permits immediate retry");
                send(&mut first, &retry, 0).await;
            });
            q.validate_response(&wire.unwrap()).unwrap();
        } else {
            assert!(result.await.is_err());
        }
    }
    assert_eq!(dns.upstream_recovery()["attempts"], 1);
    assert_eq!(dns.upstream_recovery()["skipped"], 1);
}
