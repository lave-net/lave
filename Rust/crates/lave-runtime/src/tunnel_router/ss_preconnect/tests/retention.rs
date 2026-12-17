use super::*;

#[test]
fn only_measured_slow_fixed_hops_on_router_get_a_longer_demand_window() {
    let key = Key {
        chain: Some(Arc::from("voice")),
        ..example_key()
    };
    let start = Instant::now();
    let router = PoolPolicy::openwrt();
    let slow = Some(SLOW_AUTH);
    let fast = SLOW_AUTH.checked_sub(Duration::from_millis(1));
    for (policy, auth, gap, expected) in [
        (router, slow, CHAIN_WINDOW * 2, 1),
        (router, slow, CHAIN_WINDOW * 2 + Duration::from_millis(1), 0),
        (router, fast, CHAIN_WINDOW, 0),
        (router, None, CHAIN_WINDOW, 0),
        (PoolPolicy::ios(), slow, CHAIN_WINDOW, 0),
    ] {
        let mut state = State::default();
        assert_eq!(state.demand_target(&key, policy, start, false, auth), 0);
        let t = start + gap;
        assert_eq!(state.demand_target(&key, policy, t, false, auth), expected);
        for _ in 0..6 {
            assert_eq!(state.demand_target(&key, policy, t, true, auth), 1);
        }
        assert!(state.slots.is_empty());
    }
    let mut state = State::default();
    state.demand_target(&key, router, start, false, slow);
    state.pause(&key, start, Failure::Dial);
    let retry = start + RETRY_AFTER;
    assert_eq!(state.demand_target(&key, router, retry, false, slow), 0);
    let later = retry + CHAIN_WINDOW;
    assert_eq!(state.demand_target(&key, router, later, false, slow), 0);
    assert_eq!(state.demand_target(&key, router, later, false, slow), 1);
    state.hit(&key, later);
    assert_eq!(
        state.demand_target(&key, router, later + CHAIN_WINDOW, true, slow),
        1
    );
}

fn age_spare(pool: &Pool, seconds: u64) {
    let mut state = pool.state();
    let age = Duration::from_secs(seconds);
    let idle = state.slots[0].idle.as_mut().unwrap();
    idle.since = idle.since.checked_sub(age).unwrap();
    idle.wall = idle.wall.checked_sub(age).unwrap();
    state.history[0].last = state.history[0].last.checked_sub(age).unwrap();
}

#[test]
fn fin_history_is_bounded_and_refreshes_only_the_observed_path() {
    let mut state = State::default();
    let now = Instant::now();
    let key = example_key();
    for i in 0..HISTORY {
        let other = Key {
            tos: u8::try_from(i).unwrap(),
            ..key.clone()
        };
        state.note_retained_fin(&other, now, ROUTER_IDLE);
    }
    state.note_retained_fin(&key, now + RECENT, ROUTER_IDLE);
    assert_eq!(state.short_idle.len(), HISTORY);
    let extra = Key {
        tos: 128,
        ..key.clone()
    };
    state.note_retained_fin(&extra, now + RECENT, ROUTER_IDLE);
    assert_eq!(state.short_idle.len(), HISTORY);
    let evicted = Key {
        tos: 1,
        ..key.clone()
    };
    assert_eq!(
        state.idle_ttl(&evicted, STEADY_IDLE, now + RECENT),
        STEADY_IDLE
    );
    assert_eq!(
        state.idle_ttl(&key, STEADY_IDLE, now + COOLDOWN),
        ROUTER_IDLE
    );
    assert_eq!(
        state.idle_ttl(&key, STEADY_IDLE, now + COOLDOWN + RECENT),
        STEADY_IDLE
    );
    state.note_retained_fin(&extra, now + COOLDOWN + RECENT, ROUTER_IDLE);
    assert_eq!(state.short_idle.len(), 1);
}

async fn wait_for_input(pool: &Pool) {
    wait_for(|| {
        let state = pool.state();
        let spare = state.slots[0].idle.as_ref().unwrap();
        socket2::SockRef::from(spare.stream.socket())
            .peek(&mut [MaybeUninit::uninit()])
            .is_ok()
    })
    .await;
}

#[tokio::test]
async fn late_fin_discards_socket_but_keeps_recent_demand_eligible() {
    let pool = Arc::new(Pool::default());
    let (listener, key) = listener(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let mut peer = park(&pool, &listener, &key, &budget).await;
    age_spare(&pool, 4);
    peer.shutdown().await.unwrap();
    wait_for_input(&pool).await;
    assert!(take(&pool, &key).is_none());
    assert_eq!(pool.snapshot()["discarded"], 1);
    assert_eq!(pool.snapshot()["retainedFin"], 1);
    assert_eq!(pool.snapshot()["hits"], 0);
    assert_eq!(pool.snapshot()["opened"], 1);
    pool.replenish(&key, &budget, None, Acquisition::Cold);
    assert!(pool.state().slots.is_empty());
    pool.replenish(&key, &budget, None, Acquisition::Cold);
    assert_eq!(pool.state().slots.len(), 1);
    let (mut new_peer, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    wait_for(|| pool.idle_count() == 1).await;
    assert_eq!(
        pool.state().slots[0].idle.as_ref().unwrap().ttl,
        ROUTER_IDLE
    );
    // A short spare that is actually consumed after 2.5 seconds is proof
    // of continued demand. The two-second rule only applies to cold opens.
    {
        let mut state = pool.state();
        let gap = Duration::from_millis(2500);
        let idle = state.slots[0].idle.as_mut().unwrap();
        idle.since = idle.since.checked_sub(gap).unwrap();
        idle.wall = idle.wall.checked_sub(gap).unwrap();
        state.history[0].last = state.history[0].last.checked_sub(gap).unwrap();
    }
    let mut fresh = take(&pool, &key).unwrap();
    fresh.write_u8(91).await.unwrap();
    assert_eq!(new_peer.read_u8().await.unwrap(), 91);
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(pool.snapshot()["retainedHits"], 0);
    assert_eq!(pool.snapshot()["cooldownSkips"], 0);
    pool.replenish(&key, &budget, None, Acquisition::Warm);
    assert_eq!(pool.state().slots.len(), 1);
    wait_for(|| pool.idle_count() == 1).await;
    assert_eq!(
        pool.state().slots[0].idle.as_ref().unwrap().ttl,
        ROUTER_IDLE
    );
}

#[tokio::test]
async fn late_bytes_and_early_fin_still_pause_the_route() {
    for (age, data) in [(1, false), (4, true)] {
        let pool = Arc::new(Pool::default());
        let (listener, key) = listener(&pool).await;
        let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        let mut peer = park(&pool, &listener, &key, &budget).await;
        age_spare(&pool, age);
        if data {
            peer.write_u8(17).await.unwrap();
        }
        peer.shutdown().await.unwrap();
        wait_for_input(&pool).await;
        assert!(take(&pool, &key).is_none());
        for _ in 0..3 {
            pool.replenish(&key, &budget, None, Acquisition::Cold);
        }
        assert!(pool.state().slots.is_empty());
        assert_eq!(pool.snapshot()["cooldownSkips"], 3);
        assert_eq!(pool.snapshot()["discarded"], 1);
        assert_eq!(pool.snapshot()["retainedFin"], 0);
    }
}

#[tokio::test]
async fn retention_limit_is_local_and_expires_without_a_background_dial() {
    let pool = Arc::new(Pool::default());
    let (listener, key) = listener(&pool).await;
    let policy = PoolPolicy::openwrt();
    let budget = AnyTlsSessionPool::with_policy(policy, true);
    let mut peer = park(&pool, &listener, &key, &budget).await;
    age_spare(&pool, 4);
    peer.shutdown().await.unwrap();
    wait_for_input(&pool).await;
    assert!(take(&pool, &key).is_none());
    let mut other = key.clone();
    other.tos = 0x28;
    {
        let state = pool.state();
        let until = state.short_idle[0].until;
        let prior = until.checked_sub(Duration::from_millis(1)).unwrap();
        assert_eq!(state.idle_ttl(&key, STEADY_IDLE, prior), ROUTER_IDLE);
        assert_eq!(state.idle_ttl(&other, STEADY_IDLE, prior), STEADY_IDLE);
        assert_eq!(state.idle_ttl(&key, STEADY_IDLE, until), STEADY_IDLE);
        assert!(state.slots.is_empty());
    }
    pool.clear();
    assert!(pool.state().history.is_empty());
    assert!(pool.state().short_idle.is_empty());
    assert_eq!(pool.snapshot()["opened"], 1);
}

#[tokio::test]
async fn a_late_fin_cannot_clear_an_existing_failure_pause() {
    let pool = Arc::new(Pool::default());
    let (listener, key) = listener(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let mut peer = park(&pool, &listener, &key, &budget).await;
    age_spare(&pool, 4);
    let now = Instant::now();
    pool.state().pause(&key, now, Failure::Unusable);
    peer.shutdown().await.unwrap();
    wait_for_input(&pool).await;
    assert!(take(&pool, &key).is_none());
    assert_eq!(pool.state().history[0].paused_until, Some(now + COOLDOWN));
    pool.replenish(&key, &budget, None, Acquisition::Cold);
    assert_eq!(pool.snapshot()["cooldownSkips"], 1);
    assert_eq!(pool.snapshot()["resumed"], 0);
}

#[tokio::test]
async fn checkout_after_expiry_matches_timer_even_if_executor_runs_late() {
    for (policy, age) in [(PoolPolicy::openwrt(), 7), (PoolPolicy::ios(), 2)] {
        let pool = Arc::new(Pool::default());
        let (listener, key) = listener(&pool).await;
        let budget = AnyTlsSessionPool::with_policy(policy, true);
        let _peer = park(&pool, &listener, &key, &budget).await;
        age_spare(&pool, age);
        assert!(take(&pool, &key).is_none());
        tokio::task::yield_now().await;
        assert_eq!(pool.snapshot()["expired"], 1);
        assert_eq!(pool.snapshot()["discarded"], 0);
        assert!(pool.state().history[0].paused_until.is_none());
        assert_eq!(pool.snapshot()["opened"], 1);
    }
}

#[tokio::test]
async fn elapsed_expiry_wins_even_on_a_wall_clock_rollback() {
    let pool = Arc::new(Pool::default());
    let (listener, key) = listener(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let _peer = park(&pool, &listener, &key, &budget).await;
    age_spare(&pool, 7);
    pool.state().slots[0].idle.as_mut().unwrap().wall = SystemTime::now() + COOLDOWN;
    assert!(take(&pool, &key).is_none());
    assert_eq!(pool.snapshot()["expired"], 1);
    assert!(pool.state().history[0].paused_until.is_none());
}

#[tokio::test]
async fn pending_job_rechecks_retention_at_publication() {
    let pool = Arc::new(Pool::default());
    let (listener, key) = listener(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let mut peer = park(&pool, &listener, &key, &budget).await;
    age_spare(&pool, 4);
    peer.shutdown().await.unwrap();
    wait_for_input(&pool).await;
    // Model another foreground task scheduling a replacement in the gap
    // between taking the first socket and observing its FIN.
    let slot = pool.state().slots.swap_remove(0);
    pool.replenish(&key, &budget, None, Acquisition::Cold);
    pool.replenish(&key, &budget, None, Acquisition::Cold);
    assert_eq!(pool.snapshot()["connecting"], 1);
    assert!(pool.accept_idle(&key, slot.idle.unwrap()).is_none());
    wait_for(|| pool.idle_count() == 1).await;
    assert_eq!(
        pool.state().slots[0].idle.as_ref().unwrap().ttl,
        ROUTER_IDLE
    );
}

#[tokio::test]
async fn ordinary_history_churn_cannot_erase_fin_feedback() {
    let pool = Arc::new(Pool::default());
    let (listener, key) = listener(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let mut peer = park(&pool, &listener, &key, &budget).await;
    age_spare(&pool, 4);
    peer.shutdown().await.unwrap();
    wait_for_input(&pool).await;
    for pass in 0..2 {
        for i in 0..HISTORY {
            let other = Key {
                node: format!("other-{pass}-{i}").into(),
                ..key.clone()
            };
            pool.replenish(&other, &budget, None, Acquisition::Cold);
        }
        if pass == 0 {
            assert!(take(&pool, &key).is_none());
        }
    }
    pool.replenish(&key, &budget, None, Acquisition::Cold);
    pool.replenish(&key, &budget, None, Acquisition::Cold);
    wait_for(|| pool.idle_count() == 1).await;
    assert_eq!(
        pool.state().slots[0].idle.as_ref().unwrap().ttl,
        ROUTER_IDLE
    );
}

#[tokio::test]
async fn a_retained_plain_hit_keeps_one_spare_across_a_longer_foreground_gap() {
    let pool = Arc::new(Pool::default());
    let (listener, key) = listener(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let mut peers = vec![park(&pool, &listener, &key, &budget).await];
    for (i, age) in [4, 7].into_iter().enumerate() {
        age_spare(&pool, age);
        let mut fresh = take(&pool, &key).unwrap();
        fresh.write_u8(81).await.unwrap();
        assert_eq!(peers[i].read_u8().await.unwrap(), 81);
        assert!(take(&pool, &key).is_none());
        pool.replenish(&key, &budget, None, Acquisition::Warm);
        wait_for(|| pool.idle_count() == 1).await;
        assert_eq!(
            pool.state().slots[0].idle.as_ref().unwrap().ttl,
            Duration::from_secs(9)
        );
        peers.push(listener.accept().await.unwrap().0);
    }
    assert_eq!(pool.snapshot()["retainedHits"], 2);
    assert_eq!(pool.snapshot()["extendedHits"], 1);
    for _ in 0..6 {
        pool.replenish(&key, &budget, None, Acquisition::Cold);
    }
    wait_for(|| pool.idle_count() == 3).await;
    let mut ttls = pool
        .state()
        .slots
        .iter()
        .map(|s| s.idle.as_ref().unwrap().ttl)
        .collect::<Vec<_>>();
    ttls.sort_unstable();
    assert_eq!(ttls, [ROUTER_IDLE, ROUTER_IDLE, Duration::from_secs(9)]);
}

#[tokio::test]
async fn bursts_consume_the_shorter_lived_spare_first_without_changing_peer_order() {
    let pool = Arc::new(Pool::default());
    let (listener, key) = listener(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let _first = park(&pool, &listener, &key, &budget).await;
    pool.replenish(&key, &budget, None, Acquisition::Cold);
    wait_for(|| pool.idle_count() == 2).await;
    let mut second = listener.accept().await.unwrap().0;
    let mut fresh = take(&pool, &key).unwrap();
    assert_eq!(
        pool.state().slots[0].idle.as_ref().unwrap().ttl,
        STEADY_IDLE
    );
    fresh.write_u8(7).await.unwrap();
    assert_eq!(second.read_u8().await.unwrap(), 7);
    age_spare(&pool, 4);
    assert!(take(&pool, &key).is_some());
    assert!(take(&pool, &key).is_none());
}

#[tokio::test]
async fn extended_window_requires_real_recent_history_on_the_same_route() {
    let pool = Arc::new(Pool::default());
    let (listener, key) = listener(&pool).await;
    let other = Key {
        tos: key.tos ^ 4,
        ..key.clone()
    };
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let _peer = park(&pool, &listener, &key, &budget).await;
    age_spare(&pool, 4);
    assert!(take(&pool, &key).is_some());
    let mut state = pool.state();
    let (cutoff, now) = (state.history[0].retained_until.unwrap(), Instant::now());
    assert_eq!(state.idle_ttl(&key, STEADY_IDLE, now), EXTENDED_IDLE);
    assert_eq!(state.idle_ttl(&other, STEADY_IDLE, now), STEADY_IDLE);
    assert_eq!(state.idle_ttl(&key, STEADY_IDLE, cutoff), STEADY_IDLE);
    assert_eq!(state.idle_ttl(&key, ROUTER_IDLE, now), ROUTER_IDLE);
    assert_eq!(
        state.target(
            &key,
            PoolPolicy::openwrt(),
            now + Duration::from_secs(3),
            false
        ),
        0
    );
    state.pause(&key, now, Failure::Dial);
    assert_eq!(state.idle_ttl(&key, STEADY_IDLE, now), STEADY_IDLE);
    assert_eq!(state.history[0].retained_until, None);
}

#[tokio::test]
async fn a_fin_on_an_extended_plain_spare_reduces_the_next_ttl() {
    let pool = Arc::new(Pool::default());
    let (listener, key) = listener(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let _first = park(&pool, &listener, &key, &budget).await;
    age_spare(&pool, 4);
    assert!(take(&pool, &key).is_some());
    pool.replenish(&key, &budget, None, Acquisition::Warm);
    wait_for(|| pool.idle_count() == 1).await;
    let mut second = listener.accept().await.unwrap().0;
    age_spare(&pool, 7);
    second.shutdown().await.unwrap();
    wait_for_input(&pool).await;
    assert!(take(&pool, &key).is_none());
    assert_eq!(pool.snapshot()["retainedFin"], 1);
    assert_eq!(pool.snapshot()["extendedHits"], 0);
    let now = Instant::now();
    let mut state = pool.state();
    assert_eq!(state.history[0].retained_until, None);
    assert_eq!(state.idle_ttl(&key, STEADY_IDLE, now), STEADY_IDLE);
    state.retained_hit(&key, ROUTER_IDLE, now);
    assert_eq!(state.history[0].retained_until, None);
    state.note_retained_fin(&key, now, ROUTER_IDLE);
    state.note_retained_fin(&key, now, STEADY_IDLE);
    assert_eq!(state.idle_ttl(&key, STEADY_IDLE, now), ROUTER_IDLE);
    assert_eq!(
        state.idle_ttl(&key, STEADY_IDLE, now + COOLDOWN),
        STEADY_IDLE
    );
}
