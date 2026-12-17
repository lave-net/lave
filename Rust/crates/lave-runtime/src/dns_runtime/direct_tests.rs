//! End-to-end direct lookup tests. Only in-memory, preinstalled `DoT` lanes.
use super::*;
use tokio::io::{DuplexStream, duplex};

mod handoff;
mod held;
mod proxy_host;
mod shared_retry;
mod staggered;

async fn pool(dns: &RuntimeDns, id: u8) -> (DnsResolver, DuplexStream) {
    let (client, peer) = duplex(4096);
    let addr = IpAddr::from([192, 0, 2, id]);
    let host = format!("resolver-{id}.test");
    dns.dot_pool
        .lock()
        .await
        .insert((host.clone(), 853, addr), DotMuxLane::spawn(client));
    (
        DnsResolver::Tls {
            connect_ip: Some(addr),
            sni: host,
            port: 853,
        },
        peer,
    )
}

async fn configured() -> (RuntimeDns, DuplexStream, DuplexStream, DuplexStream) {
    let mut dns = RuntimeDns::system_default().unwrap();
    dns.bootstrap.clear();
    dns.policy.clear();
    dns.system_fallback_permits.close();
    dns.set_ipv6_enabled(true);
    dns.set_prefer_domestic_dot_for_direct(true);
    let (p, first) = pool(&dns, 1).await;
    let (d, second) = pool(&dns, 2).await;
    let (n, last) = pool(&dns, 3).await;
    dns.domestic_dot = vec![p];
    dns.direct = vec![d];
    dns.normal = vec![n];
    assert!(!dns.has_loopback_resolver());
    (dns, first, second, last)
}

async fn read(s: &mut DuplexStream) -> DnsRequest {
    let mut buf = vec![0; s.read_u16().await.unwrap() as usize];
    s.read_exact(&mut buf).await.unwrap();
    DnsRequest::parse_wire(&buf).unwrap()
}

async fn send(s: &mut DuplexStream, q: &DnsRequest, code: u8) {
    let wire = if code == 0 {
        let ip: &[u8] = if q.qtype == 1 {
            &[192, 0, 2, 8]
        } else {
            &[32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8]
        };
        q.build_response(&[(ip, 50)], 0)
    } else {
        q.build_response(&[], code)
    };
    s.write_u16(wire.len() as u16).await.unwrap();
    s.write_all(&wire).await.unwrap();
}

fn begin(
    dns: &Arc<RuntimeDns>,
    qtype: u16,
) -> tokio::task::JoinHandle<Result<DnsAnswer, RuntimeError>> {
    let dns = Arc::clone(dns);
    tokio::spawn(async move {
        let q = DnsRequest::build_query("preferred.example", qtype, 5).unwrap();
        let wire = dns.reply_request(&q, DnsPurpose::Direct).await?;
        q.validate_response(&wire).unwrap();
        Ok(q.parse_address_answer(&wire).unwrap())
    })
}

#[tokio::test(start_paused = true)]
async fn two_silent_preferred_pools_do_not_exhaust_the_mobile_deadline() {
    for kind in [1, 28] {
        let (dns, mut pinned, mut direct, mut normal) = configured().await;
        let dns = Arc::new(dns);
        let start = tokio::time::Instant::now();
        let job = begin(&dns, kind);
        assert_eq!(read(&mut pinned).await.qtype, kind);
        assert_eq!(read(&mut direct).await.qtype, kind);
        let q = timeout(Duration::from_secs(2), read(&mut normal))
            .await
            .expect("configured encrypted failover did not start promptly");
        assert!(start.elapsed() <= Duration::from_millis(1600));
        send(&mut normal, &q, 0).await;
        assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
        assert!(dns.try_cached_reply(&q, DnsPurpose::Direct).is_some());
        assert_eq!(dns.upstream_recovery()["attempts"], 0);
        assert!(start.elapsed() < Duration::from_secs(4));
    }
}

#[tokio::test(start_paused = true)]
async fn timely_negative_from_preferred_never_starts_a_later_pool() {
    let (dns, mut pinned, mut direct, mut normal) = configured().await;
    let dns = Arc::new(dns);
    let job = begin(&dns, 1);
    let q = read(&mut pinned).await;
    send(&mut pinned, &q, 3).await;
    assert_eq!(job.await.unwrap().unwrap().rcode, 3);
    for s in [&mut direct, &mut normal] {
        assert!(timeout(Duration::from_secs(1), s.read_u16()).await.is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn errors_skip_the_wait_and_only_the_last_pool_may_retry() {
    let (dns, mut pinned, mut direct, mut normal) = configured().await;
    let dns = Arc::new(dns);
    let start = tokio::time::Instant::now();
    let job = begin(&dns, 1);
    for s in [&mut pinned, &mut direct, &mut normal] {
        let q = read(s).await;
        send(s, &q, 2).await;
    }
    let q = read(&mut normal).await;
    assert!(start.elapsed() < Duration::from_millis(100));
    send(&mut normal, &q, 0).await;
    assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
    assert_eq!(dns.upstream_recovery()["attempts"], 1);
    assert_eq!(dns.upstream_recovery()["recovered"], 1);
}

#[tokio::test(start_paused = true)]
async fn earlier_query_can_beat_a_failed_or_negative_backup() {
    for code in [5, 3] {
        let (dns, mut pinned, mut direct, mut normal) = configured().await;
        let dns = Arc::new(dns);
        let job = begin(&dns, 1);
        let q = read(&mut pinned).await;
        let d = read(&mut direct).await;
        send(&mut direct, &d, code).await;
        if code == 5 {
            let n = read(&mut normal).await;
            send(&mut normal, &n, 5).await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        send(&mut pinned, &q, 0).await;
        assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
        if code == 3 {
            assert!(
                timeout(Duration::from_secs(1), normal.read_u16())
                    .await
                    .is_err()
            );
        }
        assert_eq!(dns.upstream_recovery()["attempts"], 0);
    }
}

#[tokio::test(start_paused = true)]
async fn handoff_blocks_the_next_pool() {
    let (dns, mut pinned, mut direct, mut normal) = configured().await;
    let dns = Arc::new(dns);
    let job = begin(&dns, 1);
    let q = read(&mut pinned).await;
    dns.clear_cache_sync();
    assert!(
        timeout(Duration::from_millis(800), job)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    for s in [&mut direct, &mut normal] {
        assert!(timeout(Duration::from_secs(1), s.read_u16()).await.is_err());
    }
    assert!(dns.try_cached_reply(&q, DnsPurpose::Direct).is_none());
}

#[tokio::test(start_paused = true)]
async fn policy_mixed_system_or_loopback_do_not_overlap() {
    for case in 0..4 {
        let (mut dns, mut pinned, mut direct, mut normal) = configured().await;
        match case {
            0 => {
                dns.follow_direct_policy = true;
                dns.policy.push(("+.example".into(), dns.direct.clone()));
            }
            1 => dns.normal.push(DnsResolver::Udp([192, 0, 2, 4].into(), 53)),
            2 => dns.normal.push(DnsResolver::System),
            _ => dns
                .bootstrap
                .push(DnsResolver::Udp([127, 0, 0, 1].into(), 53)),
        }
        let dns = Arc::new(dns);
        let job = begin(&dns, 1);
        if case != 3 {
            let p = read(&mut pinned).await;
            assert!(
                timeout(Duration::from_secs(1), direct.read_u16())
                    .await
                    .is_err()
            );
            send(&mut pinned, &p, 5).await;
        }
        let q = read(&mut direct).await;
        assert!(
            timeout(Duration::from_secs(1), normal.read_u16())
                .await
                .is_err()
        );
        send(&mut direct, &q, 0).await;
        assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn local_names_keep_the_original_order() {
    let (dns, mut pinned, mut direct, mut normal) = configured().await;
    let dns = Arc::new(dns);
    let q = DnsRequest::build_query("printer.lan", 1, 90).unwrap();
    let (response, ()) = tokio::join!(dns.reply_request(&q, DnsPurpose::Direct), async {
        let d = read(&mut direct).await;
        assert!(
            timeout(Duration::from_millis(800), normal.read_u16())
                .await
                .is_err()
        );
        send(&mut direct, &d, 0).await;
    });
    q.validate_response(&response.unwrap()).unwrap();
    assert!(
        timeout(Duration::from_secs(1), pinned.read_u16())
            .await
            .is_err()
    );
}

#[tokio::test(start_paused = true)]
async fn pending_direct_negative_does_not_start_another_pool_during_grace() {
    let (mut dns, _pinned, mut direct, mut normal) = configured().await;
    dns.set_prefer_domestic_dot_for_direct(false);
    let (other, mut silent) = pool(&dns, 4).await;
    dns.direct.push(other);
    let dns = Arc::new(dns);
    let job = begin(&dns, 1);
    let q = read(&mut direct).await;
    read(&mut silent).await;
    tokio::time::sleep(Duration::from_millis(610)).await;
    send(&mut direct, &q, 3).await;
    assert_eq!(job.await.unwrap().unwrap().rcode, 3);
    assert!(
        timeout(Duration::from_millis(200), normal.read_u16())
            .await
            .is_err()
    );
}

#[tokio::test(start_paused = true)]
async fn unanimous_servfail_waits_out_a_short_burst_without_extra_queries() {
    for (rcode, early_limit) in [(2, false), (5, true)] {
        let (mut dns, _pinned, mut direct, mut normal) = configured().await;
        dns.set_prefer_domestic_dot_for_direct(false);
        dns.normal.append(&mut dns.direct);
        let dns = Arc::new(dns);
        let start = tokio::time::Instant::now();
        let jobs: Vec<_> = (0..7).map(|_| begin(&dns, 1)).collect();
        let n = read(&mut normal).await;
        let d = read(&mut direct).await;
        send(&mut normal, &n, 2).await;
        tokio::task::yield_now().await;
        send(&mut direct, &d, rcode).await;
        let retry = read(&mut normal).await;
        let elapsed = start.elapsed();
        if early_limit {
            assert!((Duration::from_millis(40)..Duration::from_millis(80)).contains(&elapsed));
        } else {
            assert!((Duration::from_millis(120)..Duration::from_millis(140)).contains(&elapsed));
        }
        send(&mut normal, &retry, 0).await;
        for job in jobs {
            assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
        }
        let counters = dns.upstream_recovery();
        assert_eq!(counters["attempts"], 1);
        assert_eq!(counters["recovered"], 1);
        assert_eq!(
            counters["unanimousServfail"]["attempts"],
            u64::from(!early_limit)
        );
        assert_eq!(
            counters["unanimousServfail"]["recovered"],
            u64::from(!early_limit)
        );
        assert_eq!(dns.dot_stats().0, 3);
    }
}
