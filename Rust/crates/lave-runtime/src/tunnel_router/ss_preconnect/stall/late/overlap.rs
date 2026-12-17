use super::*;

#[tokio::test(start_paused = true)]
async fn a_fast_primary_wins_a_tie_and_immediate_errors_do_not_wait_for_a_refill() {
    for fail in [false, true] {
        let pool = Arc::new(Pool::default());
        let (key, idle, _server) = fixture(&pool).await;
        let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        let hedges = Mutex::default();
        let (id, _cancel) = pool.state().reserve_dial(&key, true);
        let ready = Cell::new(Some(idle));
        let start = Clock::now();
        let result = pool
            .race(
                &key,
                &budget,
                &hedges,
                || true,
                || async {
                    if fail {
                        return Err(RuntimeError::Protocol("primary failed".into()));
                    }
                    publish_refill(&pool, id, ready.take().unwrap());
                    Ok(())
                },
            )
            .await;
        if fail {
            assert!(matches!(result, Err(RuntimeError::Protocol(_))));
            assert!(pool.state().watch_refill(&key).is_some());
        } else {
            assert!(matches!(result, Ok(Opened::Dialed(()))));
            assert_eq!(pool.idle_count(), 1);
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(pool.snapshot()["misses"], 1);
        assert_eq!(pool.snapshot()["overlapHits"], 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_late_refill_is_counted_as_a_stall_without_recycling_the_slow_dial() {
    let pool = Arc::new(Pool::default());
    let (key, idle, _server) = fixture(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let hedges = Mutex::default();
    let (id, _cancel) = pool.state().reserve_dial(&key, true);
    let dial = pool.race(&key, &budget, &hedges, || true, slow);
    let (got, ()) = tokio::join!(dial, async {
        sleep(Duration::from_millis(310)).await;
        publish_refill(&pool, id, idle);
    });
    assert!(matches!(got, Ok(Opened::Reused(Connection::Tcp(_)))));
    let s = pool.snapshot();
    for k in ["stalls", "stallReuses", "stallWakeHits", "hits"] {
        assert_eq!(s[k], 1, "{k}");
    }
    for k in ["stallRaces", "overlapHits", "overlapTransfers", "misses"] {
        assert_eq!(s[k], 0, "{k}");
    }
}

#[tokio::test(start_paused = true)]
async fn only_plain_refills_for_the_exact_lane_are_eligible_and_a_burst_keeps_its_spares() {
    let pool = Pool::default();
    let (key, idle, _server) = fixture(&pool).await;
    let (id, _cancel) = pool.state().reserve_dial(&key, true);
    for other in [
        Key {
            peer: "127.0.0.2:80".parse().unwrap(),
            ..key.clone()
        },
        Key {
            peer: std::net::SocketAddr::new(key.peer.ip(), 0),
            ..key.clone()
        },
        Key {
            node: Arc::from("other"),
            ..key.clone()
        },
        Key {
            tos: 0x48,
            ..key.clone()
        },
        Key {
            chain: Some(Arc::from("exit")),
            ..key.clone()
        },
    ] {
        assert!(pool.state().watch_refill(&other).is_none());
    }
    let watch = pool.state().watch_refill(&key).unwrap();
    assert!(pool.state().watch_refill(&key).is_none());
    drop(watch);
    let watch = pool.state().watch_refill(&key).unwrap();
    publish_refill(&pool, id, idle);
    assert_eq!(watch.receive().await, Some(id));
    let (_more, _more_cancel) = pool.state().reserve_dial(&key, true);
    let (_third, _third_cancel) = pool.state().reserve_dial(&key, true);
    assert!(pool.state().watch_refill(&key).is_none());
    assert!(pool.take_refill(&key, id).is_none());
    assert!(pool.ready_on_stall(&key).is_some());
    pool.clear();
    assert!(pool.state().watch_refill(&key).is_none());
}

#[tokio::test]
async fn only_the_oldest_of_two_refills_can_notify_even_after_a_slot_swap() {
    let pool = Pool::default();
    let (key, idle, _peer) = fixture(&pool).await;
    pool.state().next = u64::MAX - 1;
    let (first, _first_cancel) = pool.state().reserve_dial(&key, true);
    let (second, _second_cancel) = pool.state().reserve_dial(&key, true);
    pool.state().slots.swap(0, 1);
    let watch = pool.state().watch_refill(&key).unwrap();
    assert!(pool.state().watch_refill(&key).is_none());
    publish_refill(&pool, first, idle);
    assert_eq!(watch.receive().await, Some(first));
    assert!(pool.take_refill(&key, second).is_none());
    assert!(pool.take_refill(&key, first).is_some());
    assert_eq!(pool.state().slots[0].id, second);
    assert_eq!(pool.counters(), (1, 0, 0));
}

#[tokio::test]
async fn a_stall_hedge_cannot_be_substituted_for_an_ordinary_refill() {
    let pool = Pool::default();
    let (key, idle, _peer) = fixture(&pool).await;
    let (id, _cancel) = pool.state().reserve_dial(&key, true);
    let watch = pool.state().watch_refill(&key).unwrap();
    let (_hedge, _hedge_cancel) = pool.state().reserve(&key);
    publish_refill(&pool, id, idle);
    assert_eq!(watch.receive().await, Some(id));
    assert!(pool.take_refill(&key, id).is_none());
    assert!(pool.ready_on_stall(&key).is_some());
    assert!(pool.state().watch_refill(&key).is_none());
}

#[tokio::test(start_paused = true)]
async fn a_notification_cannot_claim_another_socket_or_cross_a_network_change() {
    for clear in [false, true] {
        let pool = Arc::new(Pool::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (key, idle, _server) = fixture_on(&pool, &listener).await;
        let (_, replacement, _keep) = fixture_on(&pool, &listener).await;
        let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        let hedges = Mutex::default();
        let (id, _cancel) = pool.state().reserve_dial(&key, true);
        let dial = pool.race(
            &key,
            &budget,
            &hedges,
            || true,
            || async {
                sleep(Duration::from_millis(80)).await;
                Ok(())
            },
        );
        let swap = async {
            sleep(Duration::from_millis(20)).await;
            publish_refill(&pool, id, idle);
            if clear {
                pool.clear();
            } else {
                assert!(pool.ready_on_stall(&key).is_some());
            }
            let current = Key {
                epoch: pool.epoch(),
                ..key.clone()
            };
            let (next, _cancel) = pool.state().reserve_dial(&current, true);
            publish_refill(&pool, next, replacement);
        };
        let (got, ()) = tokio::join!(biased; dial, swap);
        assert!(matches!(got, Ok(Opened::Dialed(()))));
        assert_eq!(pool.idle_count(), 1);
        assert_eq!(pool.snapshot()["overlapHits"], 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_disabled_or_unusable_spare_cannot_displace_the_primary() {
    for mode in ["deny", "cooldown", "expired", "unexpected", "eof"] {
        let pool = Arc::new(Pool::default());
        let (key, mut idle, mut server) = fixture(&pool).await;
        let policy = PoolPolicy::openwrt();
        let budget = AnyTlsSessionPool::with_policy(policy, true);
        let hedges = Mutex::default();
        pool.state().target(&key, policy, Instant::now(), false);
        let (id, _cancel) = pool.state().reserve_dial(&key, true);
        let permitted = Cell::new(true);
        if mode == "unexpected" || mode == "eof" {
            if mode == "unexpected" {
                server.write_all(b"not a spare").await.unwrap();
            }
            server.shutdown().await.unwrap();
            idle.stream.socket().readable().await.unwrap();
        }
        let dial = pool.race(
            &key,
            &budget,
            &hedges,
            || permitted.get(),
            || async {
                sleep(Duration::from_millis(80)).await;
                Ok(())
            },
        );
        let update = async {
            sleep(Duration::from_millis(10)).await;
            match mode {
                "deny" => permitted.set(false),
                "cooldown" => pool.state().pause(
                    &key,
                    Instant::now(),
                    crate::tunnel_router::ss_preconnect::Failure::Dial,
                ),
                "expired" => idle.ttl = Duration::ZERO,
                _ => {}
            }
            publish_refill(&pool, id, idle);
        };
        let (got, ()) = tokio::join!(biased; dial, update);
        assert!(matches!(got, Ok(Opened::Dialed(()))), "{mode}");
        let s = pool.snapshot();
        assert_eq!(s["misses"], 1);
        assert_eq!(s["hits"], 0);
        assert_eq!(s["overlapHits"], 0);
        match mode {
            "deny" | "cooldown" => assert_eq!(pool.idle_count(), 1),
            "expired" => assert_eq!(s["expired"], 1),
            _ => assert_eq!(s["discarded"], 1),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_canceled_observer_is_replaceable_but_two_live_callers_cannot_share_one_spare() {
    let pool = Arc::new(Pool::default());
    let (key, idle, _peer) = fixture(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let hedges = Mutex::default();
    let (id, _cancel) = pool.state().reserve_dial(&key, true);
    let dial = || {
        pool.race(
            &key,
            &budget,
            &hedges,
            || true,
            || async {
                sleep(Duration::from_millis(80)).await;
                Ok(())
            },
        )
    };
    assert!(timeout(Duration::from_millis(10), dial()).await.is_err());
    let (a, b, ()) = tokio::join!(dial(), dial(), async {
        sleep(Duration::from_millis(20)).await;
        publish_refill(&pool, id, idle);
    });
    let outcomes = [a.unwrap(), b.unwrap()];
    assert_eq!(
        outcomes
            .iter()
            .filter(|v| matches!(v, Opened::Overlap { .. }))
            .count(),
        1
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|v| matches!(v, Opened::Dialed(())))
            .count(),
        1
    );
    assert_eq!(pool.counters(), (1, 1, 0));
}

#[tokio::test]
async fn a_ready_plain_socket_skips_dial_and_hedge_accounting() {
    let pool = Arc::new(Pool::default());
    let (key, idle, _peer) = fixture(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let hedges = Mutex::new(HedgeBudgetState {
        tokens: 0.0,
        ..Default::default()
    });
    let (id, _cancel) = pool.state().reserve_dial(&key, true);
    publish_refill(&pool, id, idle);
    let starts = Cell::new(0);
    let got = pool
        .race(
            &key,
            &budget,
            &hedges,
            || true,
            || {
                starts.set(starts.get() + 1);
                std::future::ready(Ok(()))
            },
        )
        .await;
    assert!(matches!(got, Ok(Opened::Reused(Connection::Tcp(_)))));
    assert_eq!(starts.get(), 0);
    assert!(hedges.lock().unwrap().tokens < f64::EPSILON);
    assert_eq!(pool.counters(), (1, 0, 0));
    assert_eq!(pool.snapshot()["overlapHits"], 0);
}
