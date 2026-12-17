use super::*;
use crate::RuntimeError;

impl TestChain {
    // Keep the actual TCP connection, method selection and encrypted handshake.
    // Only shift the measured timestamps so scheduling cannot decide admission.
    fn near_reply(&self) {
        let mut state = self.router.ss_preconnect.state();
        let slot = state.slots.iter_mut().find(|s| s.key == self.key).unwrap();
        assert!(slot.auth.is_some());
        let method = Instant::now()
            .checked_sub(Duration::from_millis(240))
            .unwrap();
        slot.auth = Some(handoff::Auth::new(method, Duration::from_millis(320)));
    }

    fn claim(&self, key: &Key) -> Option<handoff::Handoff> {
        self.router.ss_preconnect.finishing_hop(
            key.epoch,
            &key.node,
            key.peer.port(),
            key.tos,
            &[key.peer.ip()],
            key.chain.as_deref()?,
        )
    }
}

#[tokio::test]
async fn an_unanswered_greeting_and_wrong_keys_never_wait() {
    let fixture = TestChain::new().await;
    fixture.replenish();
    fixture.replenish();
    let _waiting_for_method = fixture.greet().await;
    assert!(fixture.claim(&fixture.key).is_none());
    let f = TestChain::new().await;
    let _peer = f.pending_auth().await;
    f.near_reply();
    let mut key = f.key.clone();
    key.tos ^= 4;
    assert!(f.claim(&key).is_none());
    key = f.key.clone();
    key.chain = Some(Arc::from("unrelated"));
    assert!(f.claim(&key).is_none());
    key = f.key.clone();
    key.node = Arc::from("different");
    assert!(f.claim(&key).is_none());
    key = f.key.clone();
    key.peer.set_ip("192.0.2.33".parse().unwrap());
    assert!(f.claim(&key).is_none());
    key = f.key.clone();
    key.peer.set_port(key.peer.port().wrapping_add(1));
    assert!(f.claim(&key).is_none());
    key = f.key.clone();
    key.epoch.routing = key.epoch.routing.wrapping_add(1);
    assert!(f.claim(&key).is_none());
    assert!(f.claim(&f.key).is_some());
    assert!(f.claim(&f.key).is_none());
    assert_eq!(f.router.ss_preconnect.snapshot()["chainWaits"], 1);
}

#[tokio::test]
async fn only_the_owner_of_the_finished_hop_can_send_one_connect() {
    let f = TestChain::new().await;
    let mut peer = f.pending_auth().await;
    f.near_reply();
    let pool = &f.router.ss_preconnect;
    let server = async {
        tests::wait_for(|| pool.snapshot()["chainWaits"] == 1).await;
        assert!(f.claim(&f.key).is_none());
        assert!(
            timeout(Duration::from_millis(3), peer.read_u8())
                .await
                .is_err()
        );
        peer.write_all(&[1, 0]).await.unwrap();
        expect_one_connect(&mut peer).await;
    };
    let client = async {
        let target = SocksTarget::from_host_port("echo.test", 443).unwrap();
        let mut trace = FlowWaterfallTrace::new_at_accept();
        let (stream, _, sent) = f
            .router
            .dial_tcp_with_trace(&target, None, b"once", &mut trace)
            .await
            .unwrap();
        assert!(sent);
        assert_eq!(trace.session_source, SessionSource::Warm);
        let EgressTcpStream::Shadowsocks { mut stream, .. } = stream else {
            panic!("missing chain")
        };
        stream.shutdown().await.unwrap();
    };
    timeout(Duration::from_secs(3), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
    let snap = pool.snapshot();
    for key in [
        "chainPrepared",
        "chainWaits",
        "chainWaitHits",
        "chainHits",
        "hits",
    ] {
        assert_eq!(snap[key], 1, "{key}");
    }
    assert_eq!(snap["misses"], 0);
    assert!(f.checkout(&f.key).is_none());
}

#[tokio::test]
async fn timeout_or_cancellation_leaves_a_late_spare_available_once() {
    for cancel in [true, false] {
        let f = TestChain::new().await;
        let mut peer = f.pending_auth().await;
        f.near_reply();
        let pool = &f.router.ss_preconnect;
        let wait = f.claim(&f.key).unwrap();
        if cancel {
            drop(wait);
        } else {
            let res = timeout(Duration::from_secs(1), wait.receive(pool))
                .await
                .unwrap()
                .unwrap();
            assert!(res.is_none());
            assert_eq!(pool.snapshot()["chainWaitTimeouts"], 1);
        }
        assert!(f.claim(&f.key).is_none());
        peer.write_all(&[1, 0]).await.unwrap();
        tests::wait_for(|| pool.idle_count() == 1).await;
        assert!(f.claim(&f.key).is_none());
        assert!(matches!(f.checkout(&f.key), Some(Connection::Hop(_))));
        assert!(f.checkout(&f.key).is_none());
        assert_eq!(pool.snapshot()["chainWaitHits"], 0);
    }
}

#[tokio::test]
async fn rejected_auth_and_unsolicited_data_cannot_satisfy_a_waiter() {
    for reply in [&[1, 1][..], &[1, 0, 99][..]] {
        let f = TestChain::new().await;
        let mut peer = f.pending_auth().await;
        f.near_reply();
        let pool = &f.router.ss_preconnect;
        let wait = f.claim(&f.key).unwrap();
        peer.write_all(reply).await.unwrap();
        assert!(wait.receive(pool).await.unwrap().is_none());
        assert_eq!(pool.snapshot()["chainWaitHits"], 0);
        assert!(f.checkout(&f.key).is_none());
        assert!(pool.state().slots.is_empty());
    }
}

#[tokio::test]
async fn generation_change_cancels_waiters_even_after_delivery() {
    for delivered in [true, false] {
        let f = TestChain::new().await;
        let mut peer = f.pending_auth().await;
        f.near_reply();
        let pool = &f.router.ss_preconnect;
        let wait = f.claim(&f.key).unwrap();
        if delivered {
            peer.write_all(&[1, 0]).await.unwrap();
            tests::wait_for(|| pool.snapshot()["chainPrepared"] == 1).await;
        }
        pool.clear();
        assert!(matches!(
            wait.receive(pool).await,
            Err(RuntimeError::Timeout)
        ));
        assert_eq!(pool.snapshot()["hits"], 0);
        assert!(pool.state().slots.is_empty());
    }
}

#[tokio::test]
async fn one_timing_miss_pauses_only_waits_and_not_the_ready_pool() {
    let f = TestChain::new().await;
    let mut peer = f.pending_auth().await;
    f.near_reply();
    let pool = &f.router.ss_preconnect;
    let wait = f.claim(&f.key).unwrap();
    assert!(wait.receive(pool).await.unwrap().is_none());
    {
        let state = pool.state();
        let demand = state.history.iter().find(|d| d.key == f.key).unwrap();
        assert!(demand.wait_after.unwrap() > Instant::now());
        assert!(demand.paused_until.is_none());
    }
    // Even with a new near-ready estimate, a second wait must not be offered.
    f.near_reply();
    assert!(f.claim(&f.key).is_none());
    peer.write_all(&[1, 0]).await.unwrap();
    tests::wait_for(|| pool.idle_count() == 1).await;
    assert!(matches!(f.checkout(&f.key), Some(Connection::Hop(_))));
    assert_eq!(pool.snapshot()["chainWaitTimeouts"], 1);
    assert_eq!(pool.snapshot()["hits"], 1);
    assert_eq!(pool.snapshot()["chainErrors"], 0);
}

#[tokio::test]
async fn cancellation_after_notification_releases_the_hop_exactly_once() {
    let f = TestChain::new().await;
    let mut peer = f.pending_auth().await;
    f.near_reply();
    let pool = &f.router.ss_preconnect;
    let wait = f.claim(&f.key).unwrap();
    peer.write_all(&[1, 0]).await.unwrap();
    tests::wait_for(|| pool.snapshot()["chainPrepared"] == 1).await;
    assert!(
        f.checkout(&f.key).is_none(),
        "the first request owns the reservation"
    );
    drop(wait);
    assert!(matches!(f.checkout(&f.key), Some(Connection::Hop(_))));
    assert!(f.checkout(&f.key).is_none());
    assert_eq!(pool.snapshot()["chainWaitHits"], 0);
    assert_eq!(pool.snapshot()["chainWaitTimeouts"], 0);
    assert_eq!(pool.snapshot()["chainHits"], 1);
}

#[tokio::test]
async fn late_notification_before_first_poll_still_counts_as_a_timeout() {
    let f = TestChain::new().await;
    let mut peer = f.pending_auth().await;
    f.near_reply();
    let pool = &f.router.ss_preconnect;
    let wait = f.claim(&f.key).unwrap();
    tokio::time::sleep(Duration::from_millis(110)).await;
    peer.write_all(&[1, 0]).await.unwrap();
    tests::wait_for(|| pool.snapshot()["chainPrepared"] == 1).await;
    assert!(wait.receive(pool).await.unwrap().is_none());
    assert_eq!(pool.snapshot()["chainWaitTimeouts"], 1);
    assert_eq!(pool.snapshot()["chainWaitHits"], 0);
    assert!(matches!(f.checkout(&f.key), Some(Connection::Hop(_))));
    assert!(f.checkout(&f.key).is_none());
    assert!(
        pool.state()
            .history
            .iter()
            .any(|d| d.key == f.key && d.wait_after.is_some())
    );
}

#[tokio::test]
async fn an_idle_plain_parent_takes_precedence_over_an_unfinished_hop() {
    let f = TestChain::new().await;
    let _pending = f.pending_auth().await;
    let pool = &f.router.ss_preconnect;
    let mut parent = f.key.clone();
    parent.chain = None;
    for _ in 0..2 {
        pool.replenish(&parent, &f.router.anytls_pool, None, Acquisition::Cold);
    }
    let _idle = timeout(Duration::from_secs(2), f.listener.accept())
        .await
        .unwrap()
        .unwrap();
    tests::wait_for(|| pool.idle_count() == 1).await;
    f.near_reply();
    assert!(f.claim(&f.key).is_none());
    assert!(matches!(f.checkout(&f.key), Some(Connection::Tcp(_))));
    assert_eq!(pool.snapshot()["chainWaits"], 0);
}

#[tokio::test]
async fn memory_relief_during_auth_allows_a_fresh_foreground_dial() {
    let f = TestChain::new().await;
    let mut old = f.pending_auth().await;
    f.near_reply();
    let pool = &f.router.ss_preconnect;
    let server = async {
        tests::wait_for(|| pool.snapshot()["chainWaits"] == 1).await;
        f.router.on_sleep_or_memory_relief();
        assert!(pool.epoch() != f.key.epoch);
        assert_eq!(old.read(&mut [0; 1]).await.unwrap(), 0);
        let mut fresh = f.accept_auth().await;
        fresh.write_all(&[1, 0]).await.unwrap();
        let mut request = [0; 16];
        fresh.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"\x05\x01\x00\x03\x09echo.test\x01\xbb");
        fresh
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let mut data = [0; 4];
        fresh.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"once");
        assert_eq!(fresh.read(&mut data).await.unwrap(), 0);
    };
    let client = async {
        let target = SocksTarget::from_host_port("echo.test", 443).unwrap();
        let mut trace = FlowWaterfallTrace::new_at_accept();
        let (stream, _, sent) = f
            .router
            .dial_tcp_with_trace(&target, None, b"once", &mut trace)
            .await
            .unwrap();
        assert!(sent);
        assert_eq!(trace.session_source, SessionSource::Cold);
        let EgressTcpStream::Shadowsocks { mut stream, .. } = stream else {
            panic!("missing chain")
        };
        stream.shutdown().await.unwrap();
    };
    timeout(Duration::from_secs(3), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
    assert_eq!(pool.snapshot()["chainWaitHits"], 0);
    assert_eq!(pool.snapshot()["chainWaitTimeouts"], 0);
    assert!(pool.state().slots.is_empty());
}

#[tokio::test]
async fn memory_relief_cannot_mask_a_hard_route_invalidation() {
    for stop in [false, true] {
        let f = TestChain::new().await;
        let _old = f.pending_auth().await;
        f.near_reply();
        let pool = &f.router.ss_preconnect;
        let wait = f.claim(&f.key).unwrap();
        f.router.on_sleep_or_memory_relief();
        if stop {
            f.router.stop();
        } else {
            f.router.on_network_change();
        }
        f.router.on_sleep_or_memory_relief();
        assert!(matches!(
            wait.receive(pool).await,
            Err(RuntimeError::Timeout)
        ));
        assert!(pool.state().slots.is_empty());
    }
}

async fn expect_one_connect(peer: &mut Peer) {
    let mut connect = [0; 16];
    peer.read_exact(&mut connect).await.unwrap();
    assert_eq!(&connect, b"\x05\x01\x00\x03\x09echo.test\x01\xbb");
    assert!(
        timeout(Duration::from_millis(3), peer.read_u8())
            .await
            .is_err()
    );
    peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
        .await
        .unwrap();
    let mut data = [0; 4];
    peer.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"once");
    assert_eq!(peer.read(&mut data).await.unwrap(), 0);
}

// Pause only the dial clock after the real encrypted setup and notification.
// The handoff reservation uses the wall duration of the live exchange.
async fn recheck(
    f: &TestChain,
) -> stall::Opened<(), impl Future<Output = Result<(), RuntimeError>>> {
    tokio::time::pause();
    let result = f
        .router
        .ss_preconnect
        .race(
            &f.key,
            &f.router.anytls_pool,
            &f.router.hedge_state,
            || true,
            || async {
                tokio::time::sleep(Duration::from_millis(1050)).await;
                Ok(())
            },
        )
        .await
        .unwrap();
    tokio::time::resume();
    result
}

#[tokio::test]
async fn a_finished_hop_can_rescue_a_dial_and_count_as_one_router_hit() {
    let f = TestChain::new().await;
    let mut peer = f.pending_auth().await;
    assert!(f.checkout(&f.key).is_none());
    peer.write_all(&[1, 0]).await.unwrap();
    let pool = &f.router.ss_preconnect;
    tests::wait_for(|| pool.idle_count() == 1).await;
    let stall::Opened::Reused(ready @ Connection::Hop(_)) = recheck(&f).await else {
        panic!("the ready hop should have won");
    };
    let counters = f.router.counters_snapshot();
    assert_eq!((counters.pool_hits, counters.pool_misses), (1, 0));
    let stats = pool.snapshot();
    assert_eq!(stats["chainHits"], 1);
    assert_eq!(stats["stallReuses"], 1);
    assert_eq!(stats["stallRaces"], 0);
    assert!(f.checkout(&f.key).is_none());
    let client = async {
        let target = SocksTarget::from_host_port("echo.test", 443).unwrap();
        let mut stream = ready
            .open_chain(
                &f.router.ss_configs["entry"],
                &f.hop,
                &target,
                b"once",
                |_, _| {},
            )
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    };
    timeout(Duration::from_secs(3), async {
        tokio::join!(expect_one_connect(&mut peer), client)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_stalled_dial_cannot_take_a_hop_owned_by_a_waiter() {
    let f = TestChain::new().await;
    let mut peer = f.pending_auth().await;
    assert!(f.checkout(&f.key).is_none());
    f.near_reply();
    let wait = f.claim(&f.key).unwrap();
    peer.write_all(&[1, 0]).await.unwrap();
    let pool = &f.router.ss_preconnect;
    tests::wait_for(|| pool.idle_count() == 1).await;
    assert!(matches!(recheck(&f).await, stall::Opened::Dialed(())));
    assert_eq!(pool.snapshot()["stallReuses"], 0);
    assert_eq!(pool.snapshot()["stallRaces"], 0);
    assert!(matches!(
        wait.receive(pool).await.unwrap(),
        Some(Connection::Hop(_))
    ));
    let counters = f.router.counters_snapshot();
    assert_eq!((counters.pool_hits, counters.pool_misses), (1, 1));
    assert_eq!(pool.snapshot()["chainWaitHits"], 1);
}
