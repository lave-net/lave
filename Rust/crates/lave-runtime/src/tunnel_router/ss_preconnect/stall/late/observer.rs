use super::*;

#[tokio::test(start_paused = true)]
async fn a_spare_completing_after_the_threshold_can_still_win() {
    let pool = Arc::new(Pool::default());
    let (key, idle, _peer) = fixture(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let hedges = Mutex::default();
    let (id, _cancel) = pool.state().reserve(&key);
    miss(&pool, &key);
    let attempts = Cell::new(0);
    let started = Clock::now();
    let dial = pool.race(
        &key,
        &budget,
        &hedges,
        || true,
        || {
            attempts.set(attempts.get() + 1);
            slow()
        },
    );
    let after_threshold = async {
        sleep(Duration::from_millis(385)).await;
        let mut state = pool.state();
        let slot = state.slots.iter_mut().find(|s| s.id == id).unwrap();
        slot.publish(idle);
    };
    let (result, ()) = tokio::join!(dial, after_threshold);
    assert!(
        (385..=387).contains(&started.elapsed().as_millis()),
        "{:?}",
        started.elapsed()
    );
    assert!(matches!(
        result.unwrap(),
        Opened::Reused(Connection::Tcp(_))
    ));
    assert_eq!(attempts.get(), 1);
    assert_eq!((pool.counters().0, pool.counters().1), (1, 0));
    assert_eq!(pool.snapshot()["stallRaces"], 0);
    assert_eq!(pool.snapshot()["stalls"], 1);
    assert_eq!(pool.snapshot()["stallReuses"], 1);
}

#[tokio::test(start_paused = true)]
async fn watching_a_spare_never_extends_a_primary_error_or_success() {
    for success in [false, true] {
        let pool = Arc::new(Pool::default());
        let (key, idle, _peer) = fixture(&pool).await;
        let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        let hedges = Mutex::default();
        let (id, _cancel) = pool.state().reserve(&key);
        let t = Clock::now();
        let result = pool
            .race(
                &key,
                &budget,
                &hedges,
                || true,
                || async {
                    sleep(Duration::from_millis(310)).await;
                    if success {
                        Ok(())
                    } else {
                        Err(RuntimeError::Protocol("primary failed".into()))
                    }
                },
            )
            .await;
        assert!((310..=312).contains(&t.elapsed().as_millis()));
        if success {
            assert!(matches!(result, Ok(Opened::Dialed(()))));
        } else {
            assert!(matches!(result, Err(RuntimeError::Protocol(s)) if s=="primary failed"));
        }
        let counters = pool.snapshot();
        assert_eq!(counters["stallReuses"], 0);
        assert_eq!(counters["stallRaces"], 0);
        assert_eq!(counters["misses"], 1);
        let mut state = pool.state();
        let slot = state.slots.iter_mut().find(|s| s.id == id).unwrap();
        assert!(slot.observer.as_ref().unwrap().is_closed());
        slot.publish(idle);
        drop(state);
        assert!(pool.ready_on_stall(&key).is_some());
    }
}

#[tokio::test(start_paused = true)]
async fn notification_does_not_reserve_an_idle_connection_or_steal_it_back() {
    let pool = Arc::new(Pool::default());
    let (key, idle, _peer) = fixture(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let hedges = Mutex::default();
    let (id, _cancel) = pool.state().reserve(&key);
    let dial = pool.race(&key, &budget, &hedges, || true, slow);
    let take = async {
        sleep(Duration::from_millis(310)).await;
        pool.state()
            .slots
            .iter_mut()
            .find(|s| s.id == id)
            .unwrap()
            .publish(idle);
        pool.ready_on_stall(&key)
            .expect("normal foreground checkout has priority");
    };
    let (result, ()) = tokio::join!(dial, take);
    assert!(matches!(result.unwrap(), Opened::Dialed(())));
    let counters = pool.snapshot();
    assert_eq!(counters["stallReuses"], 0);
    assert_eq!(counters["stallRaces"], 0);
    assert_eq!(counters["hits"], 1);
    assert_eq!(counters["misses"], 1);
}

#[tokio::test(start_paused = true)]
async fn an_observer_can_be_replaced_after_cancellation_but_cannot_multiply() {
    let pool = Arc::new(Pool::default());
    let (key, idle, _peer) = fixture(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let hedges = Mutex::default();
    let (id, _cancel) = pool.state().reserve(&key);
    let dial = || pool.race(&key, &budget, &hedges, || true, slow);
    assert!(timeout(Duration::from_millis(305), dial()).await.is_err());
    let publish = async {
        sleep(Duration::from_millis(310)).await;
        let mut state = pool.state();
        let slot = state.slots.iter_mut().find(|s| s.id == id).unwrap();
        assert!(!slot.observer.as_ref().unwrap().is_closed());
        slot.publish(idle);
    };
    let (a, b, ()) = tokio::join!(dial(), dial(), publish);
    assert_eq!(
        [a.unwrap(), b.unwrap()]
            .iter()
            .filter(|v| matches!(v, Opened::Reused(_)))
            .count(),
        1
    );
    let counters = pool.snapshot();
    assert_eq!(counters["stallReuses"], 1);
    assert_eq!(counters["stallWakeHits"], 1);
    assert_eq!(counters["stallRaces"], 0);
    assert_eq!(counters["hits"], 1);
    assert_eq!(counters["misses"], 1);
}

#[tokio::test(start_paused = true)]
async fn notification_rechecks_policy_generation_and_eof_even_after_publication() {
    for case in ["policy", "clear", "eof", "drop"] {
        let pool = Arc::new(Pool::default());
        let (key, idle, mut peer) = fixture(&pool).await;
        if case == "eof" {
            // TCP uses real I/O. Waiting for FIN alongside the two virtual
            // timers can advance the paused clock past the primary dial.
            peer.shutdown().await.unwrap();
            assert_eq!(idle.stream.socket().peek(&mut [0]).await.unwrap(), 0);
        }
        let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        let hedges = Mutex::default();
        let (id, _cancel) = pool.state().reserve(&key);
        let allowed = Cell::new(true);
        let dial = pool.race(&key, &budget, &hedges, || allowed.get(), slow);
        let publish = async {
            sleep(Duration::from_millis(310)).await;
            if case == "drop" {
                pool.release_idle();
                return;
            }
            {
                let mut state = pool.state();
                let slot = state.slots.iter_mut().find(|s| s.id == id).unwrap();
                assert!(slot.observer.as_ref().is_some_and(|tx| !tx.is_closed()));
                slot.publish(idle);
            }
            match case {
                "policy" => allowed.set(false),
                "clear" => pool.clear(),
                _ => {}
            }
        };
        let (result, ()) = tokio::join!(dial, publish);
        assert!(matches!(result.unwrap(), Opened::Dialed(())));
        let counters = pool.snapshot();
        assert_eq!(counters["hits"], 0);
        assert_eq!(counters["stallWakeHits"], 0);
        assert_eq!(counters["misses"], 1);
        assert_eq!(counters["stallRaces"], 0);
        assert_eq!(pool.idle_count(), usize::from(case == "policy"), "{case}");
        if case == "eof" {
            assert_eq!(counters["discarded"], 1);
        }
    }
}
