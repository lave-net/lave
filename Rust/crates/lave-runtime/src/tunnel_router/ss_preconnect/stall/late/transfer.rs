use super::*;
use crate::tunnel_router::ss_preconnect::{Acquisition, DIAL_LIMIT, refill::Pending};
use std::sync::atomic::AtomicUsize;
use tokio::sync::Notify;

fn assert_transfer_counters(pool: &Pool) {
    let s = pool.snapshot();
    for k in ["overlapHits", "overlapTransfers", "opened"] {
        assert_eq!(s[k], 1, "{k}");
    }
    for k in [
        "misses",
        "stalls",
        "stallRaces",
        "stallWins",
        "stallReuses",
        "throttled",
        "failed",
    ] {
        assert_eq!(s[k], 0, "{k}");
    }
    assert_eq!(s["hits"], 2);
}

#[tokio::test]
async fn a_pending_dial_retains_its_socket_and_never_consumes_a_second_permit() {
    for mut policy in [PoolPolicy::openwrt(), PoolPolicy::ios()] {
        policy.max_per_node = 1;
        policy.max_handshakes_per_sec = 1;
        let pool = Arc::new(Pool::default());
        let budget = AnyTlsSessionPool::with_policy(policy, true);
        let hedges = Mutex::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        let key = Key {
            node: Arc::from("same-peer"),
            chain: None,
            peer,
            tos: 0,
            epoch: pool.epoch(),
        };
        let spare = TcpStream::connect(peer).await.unwrap();
        let (mut first, _) = listener.accept().await.unwrap();
        assert_eq!(budget.try_acquire_handshake_budget(1), 1);
        assert_eq!(pool.state().target(&key, policy, Instant::now(), false), 0);
        let (id, _cancel) = pool.state().reserve_dial(&key, true);
        let calls = AtomicUsize::new(0);
        let resume = Arc::new(Notify::new());
        let start = Arc::new(Notify::new());
        let connect = || {
            calls.fetch_add(1, Ordering::Relaxed);
            let (start, resume) = (start.clone(), resume.clone());
            async move {
                let stream = TcpStream::connect(peer).await?;
                start.notify_one();
                resume.notified().await;
                Ok(stream)
            }
        };
        let foreground = pool.race(&key, &budget, &hedges, || true, connect);
        let publish = async {
            let (server, _) = listener.accept().await.unwrap();
            start.notified().await;
            publish_refill(
                &pool,
                id,
                Idle {
                    stream: Connection::Tcp(spare),
                    ttl: ROUTER_IDLE,
                    since: Instant::now(),
                    wall: SystemTime::now(),
                },
            );
            server
        };
        let (got, mut second) = timeout(Duration::from_secs(2), async {
            tokio::join!(foreground, publish)
        })
        .await
        .unwrap();
        let Opened::Overlap {
            ready: Connection::Tcp(mut active),
            dial,
            deadline,
        } = got.unwrap()
        else {
            panic!("the spare should have completed before the foreground dial");
        };
        active.write_all(b"first").await.unwrap();
        active.shutdown().await.unwrap();
        let mut payload = Vec::new();
        first.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"first");
        pool.replenish(
            &key,
            &budget,
            None,
            Acquisition::Overlap(Pending {
                key: key.clone(),
                dial,
                deadline,
            }),
        );
        assert_eq!(pool.snapshot()["connecting"], 1);
        // A following request can subscribe to this replacement. Dropping the
        // observer leaves it available for a regular checkout as well.
        assert!(pool.state().watch_refill(&key).is_some());
        resume.notify_one();
        crate::tunnel_router::ss_preconnect::tests::wait_for(|| pool.idle_count() == 1).await;
        let Some(Connection::Tcp(mut next)) = pool.ready_on_stall(&key) else {
            panic!("expected the original TCP dial")
        };
        assert_eq!(next.local_addr().unwrap(), second.peer_addr().unwrap());
        next.write_all(b"second").await.unwrap();
        next.shutdown().await.unwrap();
        payload.clear();
        second.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"second");
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_transfer_counters(&pool);
        assert_eq!(budget.try_acquire_handshake_budget(1), 0);
    }
}

fn pending(key: &Key, deadline: Clock) -> Acquisition {
    Acquisition::Overlap(Pending {
        key: key.clone(),
        deadline,
        dial: Box::pin(std::future::pending()),
    })
}

#[tokio::test(start_paused = true)]
async fn a_transfer_keeps_its_original_deadline_and_stops_on_pool_clear() {
    for clear in [true, false] {
        let pool = Arc::new(Pool::default());
        let (key, _idle, _server) = fixture(&pool).await;
        let mut policy = PoolPolicy::openwrt();
        policy.max_per_node = 1;
        let budget = AnyTlsSessionPool::with_policy(policy, true);
        pool.state().target(&key, policy, Instant::now(), false);
        let deadline = Clock::now() + DIAL_LIMIT;
        tokio::time::advance(DIAL_LIMIT.saturating_sub(Duration::from_millis(50))).await;
        pool.replenish(&key, &budget, None, pending(&key, deadline));
        tokio::task::yield_now().await;
        assert_eq!(pool.snapshot()["connecting"], 1);
        if clear {
            pool.clear();
        }
        tokio::time::advance(Duration::from_millis(55)).await;
        tokio::task::yield_now().await;
        let stats = pool.snapshot();
        assert_eq!(stats["connecting"], 0);
        assert_eq!(stats["dialTimeouts"], u64::from(!clear));
        assert_eq!(stats["failed"], u64::from(!clear));
        assert_eq!(stats["ready"], 0);
        assert_eq!(budget.try_acquire_handshake_budget(8), 8);
    }
}

#[tokio::test(start_paused = true)]
async fn an_invalid_or_expired_transfer_cannot_change_the_target_or_start_a_new_dial() {
    let pool = Arc::new(Pool::default());
    let (key, _idle, _server) = fixture(&pool).await;
    let policy = PoolPolicy::openwrt();
    let budget = AnyTlsSessionPool::with_policy(policy, true);
    pool.state().target(&key, policy, Instant::now(), false);
    let other = Key {
        tos: 1,
        ..key.clone()
    };
    pool.replenish(
        &key,
        &budget,
        None,
        pending(&other, Clock::now() + DIAL_LIMIT),
    );
    pool.replenish(&key, &budget, None, pending(&key, Clock::now()));
    assert_eq!(pool.state().history[0].streak, 1);
    assert_eq!(pool.snapshot()["overlapTransfers"], 0);
    assert_eq!(pool.snapshot()["connecting"], 0);
    assert_eq!(budget.try_acquire_handshake_budget(8), 8);
}

#[tokio::test(start_paused = true)]
async fn a_queued_transfer_cannot_accept_an_already_expired_socket() {
    let pool = Arc::new(Pool::default());
    let (key, idle, _server) = fixture(&pool).await;
    let Connection::Tcp(stream) = idle.stream else {
        unreachable!()
    };
    let mut policy = PoolPolicy::openwrt();
    policy.max_per_node = 1;
    let budget = AnyTlsSessionPool::with_policy(policy, true);
    pool.state().target(&key, policy, Instant::now(), false);
    let polls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&polls);
    let dial = Pending {
        key: key.clone(),
        deadline: Clock::now() + DIAL_LIMIT,
        dial: Box::pin(async move {
            counter.fetch_add(1, Ordering::Relaxed);
            Ok(stream)
        }),
    };
    pool.replenish(&key, &budget, None, Acquisition::Overlap(dial));
    assert_eq!(pool.snapshot()["connecting"], 1);
    // Move the clock before the worker's first poll. A ready future can
    // otherwise beat an already-elapsed timeout on a saturated executor.
    tokio::time::advance(DIAL_LIMIT).await;
    tokio::task::yield_now().await;
    assert_eq!(polls.load(Ordering::Relaxed), 0);
    let s = pool.snapshot();
    assert_eq!(s["dialTimeouts"], 1);
    assert_eq!(s["failed"], 1);
    assert_eq!(s["ready"], 0);
    assert_eq!(s["connecting"], 0);
}

#[tokio::test(start_paused = true)]
async fn a_transfer_cannot_bypass_policy_demand_or_pool_limits() {
    for case in [
        "global", "node", "enough", "cooldown", "disabled", "epoch", "expired",
    ] {
        let pool = Arc::new(Pool::default());
        let (key, _idle, _server) = fixture(&pool).await;
        let mut policy = PoolPolicy::openwrt();
        policy.max_per_node = 1;
        policy.max_total = 2;
        let mut active = 0;
        pool.state().target(&key, policy, Instant::now(), false);
        match case {
            "global" => {
                for tos in 1..=2 {
                    let other = Key {
                        node: Arc::from("other"),
                        tos,
                        ..key.clone()
                    };
                    let _ = pool.state().reserve(&other);
                }
                active = 2;
            }
            "node" | "enough" => {
                let other = Key {
                    tos: u8::from(case == "node"),
                    ..key.clone()
                };
                let _ = pool.state().reserve(&other);
                active = 1;
            }
            "cooldown" => pool.state().pause(
                &key,
                Instant::now(),
                crate::tunnel_router::ss_preconnect::Failure::Dial,
            ),
            "disabled" => policy.max_handshakes_per_sec = 0,
            "epoch" => pool.clear(),
            "expired" => pool.state().history.clear(),
            _ => unreachable!(),
        }
        let budget = AnyTlsSessionPool::with_policy(policy, true);
        pool.replenish(
            &key,
            &budget,
            None,
            pending(&key, Clock::now() + DIAL_LIMIT),
        );
        let s = pool.snapshot();
        assert_eq!(s["connecting"], active, "{case}");
        assert_eq!(s["overlapTransfers"], 0, "{case}");
        assert_eq!(s["throttled"], 0, "{case}");
    }
}
