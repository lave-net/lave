use super::*;
use crate::tunnel_router::{
    EgressTcpStream, FlowWaterfallTrace, SessionSource, TunnelRouter, TunnelRouterOptions,
};
use lave_core::{
    domain::Domain,
    profile::CompiledRoutingProfile,
    socks::{Address, SocksTarget},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

mod retention;

impl State {
    pub(super) fn target(
        &mut self,
        key: &Key,
        policy: PoolPolicy,
        now: Instant,
        warm: bool,
    ) -> usize {
        self.demand_target(key, policy, now, warm, None)
    }
}

#[test]
fn preconnect_skips_local_and_non_unicast_peers_but_allows_lan() {
    for addr in [
        "127.0.0.1",
        "127.12.0.9",
        "::1",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "::",
        "::ffff:0.0.0.0",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
    ] {
        assert!(!eligible_peer(addr.parse().unwrap()), "{addr}");
    }
    for addr in [
        "10.0.0.2",
        "192.168.1.1",
        "fd00::2",
        "192.0.2.9",
        "::ffff:192.0.2.9",
        "2001:db8::1",
    ] {
        assert!(eligible_peer(addr.parse().unwrap()), "{addr}");
    }
}

fn example_key() -> Key {
    Key {
        node: Arc::from("local-fixture"),
        chain: None,
        peer: "192.0.2.1:443".parse().unwrap(),
        tos: 0,
        epoch: Pool::default().epoch(),
    }
}

#[test]
fn isolated_dial_failure_needs_fresh_demand_and_a_real_hit_to_resume() {
    let mut state = State::default();
    let key = example_key();
    let policy = PoolPolicy::openwrt();
    let start = Instant::now();
    assert_eq!(state.target(&key, policy, start, false), 0);
    state.pause(&key, start, Failure::Dial);
    let retry = start + RETRY_AFTER;
    assert_eq!(
        state.target(
            &key,
            policy,
            retry.checked_sub(Duration::from_millis(1)).unwrap(),
            false
        ),
        0
    );
    assert_eq!(state.cooldown_skips, 1);
    assert_eq!(state.target(&key, policy, retry, false), 0);
    for _ in 0..8 {
        assert_eq!(state.target(&key, policy, retry, false), 1);
    }
    // Checking out an older socket must not unpause the route.
    state.hit(&key, start);
    assert_eq!(state.target(&key, policy, retry, false), 1);
    assert_eq!(state.resumed, 0);
    state.hit(&key, retry);
    assert_eq!(state.resumed, 1);
    assert_eq!(state.target(&key, policy, retry, false), 1);
    assert_eq!(state.target(&key, policy, retry, false), 1);
    assert_eq!(state.target(&key, policy, retry, false), 2);
}

#[test]
fn repeated_failure_or_unusable_socket_keeps_long_pause_scoped_to_route() {
    let key = example_key();
    let mut other = key.clone();
    other.tos = 0x68;
    let policy = PoolPolicy::openwrt();
    for repeated in [true, false] {
        let mut state = State::default();
        let mut start = Instant::now();
        assert_eq!(state.target(&key, policy, start, false), 0);
        if repeated {
            state.pause(&key, start, Failure::Dial);
            start += RETRY_AFTER;
            assert_eq!(state.target(&key, policy, start, false), 0);
            assert_eq!(state.target(&key, policy, start, false), 1);
        }
        state.pause(
            &key,
            start,
            if repeated {
                Failure::Dial
            } else {
                Failure::Unusable
            },
        );
        assert_eq!(state.target(&other, policy, start, false), 0);
        assert_eq!(state.target(&other, policy, start, false), 1);
        let retry = start + COOLDOWN;
        assert_eq!(
            state.target(
                &key,
                policy,
                retry.checked_sub(Duration::from_millis(1)).unwrap(),
                false
            ),
            0
        );
        assert_eq!(state.cooldown_skips, 1);
        assert_eq!(state.target(&key, policy, retry, false), 0);
        assert_eq!(state.target(&key, policy, retry, false), 1);
        assert_eq!(state.resumed, 0);
    }
}

async fn listener(pool: &Pool) -> (TcpListener, Key) {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let key = Key {
        node: Arc::from("echo"),
        chain: None,
        peer: socket.local_addr().unwrap(),
        tos: 0,
        epoch: pool.epoch(),
    };
    (socket, key)
}

pub(super) async fn wait_for(mut condition: impl FnMut() -> bool) {
    timeout(Duration::from_secs(2), async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

async fn park(
    pool: &Arc<Pool>,
    listener: &TcpListener,
    key: &Key,
    budget: &AnyTlsSessionPool,
) -> TcpStream {
    pool.replenish(key, budget, None, Acquisition::Cold);
    assert!(pool.state().slots.is_empty());
    pool.replenish(key, budget, None, Acquisition::Cold);
    let (peer, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    wait_for(|| pool.idle_count() == 1).await;
    peer
}

fn take(pool: &Pool, key: &Key) -> Option<TcpStream> {
    let Connection::Tcp(stream) = pool.checkout(
        key.epoch,
        &key.node,
        key.peer.port(),
        key.tos,
        &[key.peer.ip()],
        None,
    )?
    else {
        panic!("unexpected SS hop")
    };
    Some(stream)
}

#[tokio::test]
async fn untouched_socket_is_bound_to_current_node_address_egress_and_epoch() {
    let pool = Arc::new(Pool::default());
    let (socket, key) = listener(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::ios(), true);
    let mut peer = park(&pool, &socket, &key, &budget).await;
    assert!(
        timeout(Duration::from_millis(20), peer.read_u8())
            .await
            .is_err()
    );
    let mut different = key.clone();
    different.tos = 0x68;
    assert!(take(&pool, &different).is_none());
    different = key.clone();
    different.peer.set_ip("127.0.0.2".parse().unwrap());
    assert!(take(&pool, &different).is_none());
    different = key.clone();
    different.node = Arc::from("another");
    assert!(take(&pool, &different).is_none());
    different = key.clone();
    different.epoch.routing = different.epoch.routing.wrapping_add(1);
    assert!(take(&pool, &different).is_none());
    let mut client = take(&pool, &key).unwrap();
    assert!(take(&pool, &key).is_none());
    pool.clear();
    // Active sockets have left the pool and remain usable after a reset.
    client.write_u8(42).await.unwrap();
    assert_eq!(peer.read_u8().await.unwrap(), 42);
    pool.replenish(&key, &budget, None, Acquisition::Cold);
    pool.replenish(&key, &budget, None, Acquisition::Cold);
    assert!(pool.state().slots.is_empty());
    assert_eq!(pool.counters().0, 1);
}

#[tokio::test]
async fn unsolicited_bytes_and_fin_are_discarded_before_application_write() {
    for stray in [false, true] {
        let pool = Arc::new(Pool::default());
        let (socket, key) = listener(&pool).await;
        let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        let mut peer = park(&pool, &socket, &key, &budget).await;
        if stray {
            peer.write_u8(1).await.unwrap();
        } else {
            peer.shutdown().await.unwrap();
        }
        wait_for(|| {
            let state = pool.state();
            let idle = state.slots[0].idle.as_ref().unwrap();
            idle.check().is_err()
        })
        .await;
        assert!(take(&pool, &key).is_none());
        assert_eq!(pool.snapshot()["discarded"], 1);
        pool.replenish(&key, &budget, None, Acquisition::Cold);
        assert!(pool.state().slots.is_empty());
    }
}

#[tokio::test]
async fn expiry_does_not_refill_or_consume_the_next_handshake_budget() {
    let pool = Arc::new(Pool::default());
    let (socket, key) = listener(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(
        PoolPolicy {
            idle_flow_cutoff: Some(Duration::from_millis(100)),
            ..PoolPolicy::ios()
        },
        true,
    );
    let mut peer = park(&pool, &socket, &key, &budget).await;
    wait_for(|| pool.snapshot()["expired"] == 1).await;
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(pool.idle_count(), 0);
    assert_eq!(budget.try_acquire_handshake_budget(10), 3);
    pool.replenish(&key, &budget, None, Acquisition::Cold);
    assert_eq!(pool.snapshot()["throttled"], 1);
    assert!(pool.state().slots.is_empty());
}

#[tokio::test]
async fn demand_is_bounded_and_reset_cancels_unpolled_jobs() {
    let pool = Arc::new(Pool::default());
    let (socket, key) = listener(&pool).await;
    for (policy, max) in [(PoolPolicy::ios(), 2), (PoolPolicy::openwrt(), 8)] {
        let budget = AnyTlsSessionPool::with_policy(policy, true);
        let now = Instant::now();
        let mut stats = State::default();
        assert_eq!(stats.target(&key, policy, now, false), 0);
        assert_eq!(stats.target(&key, policy, now + RECENT + BURST, false), 0);
        for idx in 0..40 {
            let key = Key {
                node: format!("loop-{idx}").into(),
                epoch: pool.epoch(),
                ..key.clone()
            };
            for _ in 0..15 {
                pool.replenish(&key, &budget, None, Acquisition::Cold);
            }
        }
        assert_eq!(pool.state().slots.len(), max);
        assert!(pool.state().history.len() <= HISTORY);
        pool.clear();
        tokio::task::yield_now().await;
        assert!(pool.state().slots.is_empty());
        assert!(
            timeout(Duration::from_millis(20), socket.accept())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn router_consumes_preconnected_tcp_for_exactly_one_fresh_encrypted_flow() {
    use shadowsocks::{
        ServerConfig, config::ServerType, context::Context, relay::tcprelay::ProxyServerStream,
    };
    let endpoint = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = endpoint.local_addr().unwrap();
    let ephemeral = format!("synthetic-{}", addr.port());
    let server =
        ServerConfig::new(addr, ephemeral.clone(), "aes-128-gcm".parse().unwrap()).unwrap();
    let spec = serde_json::json!({
        "version":1, "sourceSHA256":"fixture",
        "nodes":[{"name":"echo","type":"ss","server":"127.0.0.1","port":addr.port(),"password":ephemeral,"cipher":"aes-128-gcm"}],
        "groups":[],"rules":[{"target":"echo","atoms":[]}],"providers":{},"geo":{},"settings":{}
    });
    let profile = CompiledRoutingProfile::from_json_bytes(spec.to_string().as_bytes()).unwrap();
    let options = || TunnelRouterOptions {
        mode: "rule".into(),
        tide_geoip_accel: false,
        tide_cn_real_ip: false,
        pool_policy: PoolPolicy::ios(),
        ..TunnelRouterOptions::default()
    };
    let router = Arc::new(TunnelRouter::new(Arc::new(profile), options()).unwrap());
    let pool = &router.ss_preconnect;
    let key = Key {
        node: Arc::from("echo"),
        chain: None,
        peer: addr,
        tos: crate::wanfuse_tunnel_tos(),
        epoch: pool.epoch(),
    };
    let mut peer = park(pool, &endpoint, &key, &router.anytls_pool).await;
    assert!(
        timeout(Duration::from_millis(10), peer.read_u8())
            .await
            .is_err()
    );
    let serve = async {
        let ctx = Context::new_shared(ServerType::Server);
        let mut server = ProxyServerStream::from_stream(ctx, peer, server.method(), server.key());
        let target = server.handshake().await.unwrap();
        assert_eq!(target.to_string(), "echo.test:443");
        let mut got = [0u8; 12];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"one delivery");
        server.write_all(&got).await.unwrap();
        server.flush().await.unwrap();
        assert_eq!(server.read(&mut got).await.unwrap(), 0);
    };
    let client = async {
        let mut trace = FlowWaterfallTrace::new_at_accept();
        let target = SocksTarget {
            address: Address::Domain(Domain::parse("echo.test").unwrap()),
            port: 443,
        };
        let (stream, _, wrote) = router
            .dial_tcp_with_trace(&target, None, b"one delivery", &mut trace)
            .await
            .unwrap();
        assert!(wrote);
        assert_eq!(trace.session_source, SessionSource::Warm);
        assert!(trace.tcp_connected_us.is_none());
        assert!(trace.stream_open_sent_us.is_some());
        let EgressTcpStream::Shadowsocks { mut stream, .. } = stream else {
            panic!("expected SS")
        };
        let mut buf = [0u8; 12];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"one delivery");
        stream.shutdown().await.unwrap();
    };
    timeout(Duration::from_secs(3), async {
        tokio::join!(serve, client)
    })
    .await
    .unwrap();
    assert_eq!(router.counters_snapshot().pool_hits, 1);
    assert!(
        pool.state().slots.is_empty(),
        "a warm loopback flow must not schedule another TCP connection"
    );
    pool.clear();
    let key = Key {
        epoch: pool.epoch(),
        ..key
    };
    let _pending = park(pool, &endpoint, &key, &router.anytls_pool).await;
    router
        .update_live_config(TunnelRouterOptions {
            tide_warm_pool: false,
            ..options()
        })
        .unwrap();
    assert_eq!(pool.idle_count(), 0);
    assert!(!router.tide_warm_pool());
    assert!(pool.epoch() != key.epoch);
    let epoch = pool.epoch();
    router.on_network_change();
    assert!(pool.epoch() != epoch);
    router.stop();
}

#[test]
fn only_a_real_hit_can_sustain_a_plain_router_route_across_a_short_gap() {
    let start = Instant::now();
    for (policy, chain, warm, gap, expected) in [
        (PoolPolicy::openwrt(), false, false, 4, 0),
        (PoolPolicy::openwrt(), false, true, 4, 1),
        (PoolPolicy::openwrt(), false, true, 7, 0),
        (PoolPolicy::openwrt(), true, true, 4, 0),
        (PoolPolicy::ios(), false, true, 4, 0),
    ] {
        let mut state = State::default();
        let mut key = example_key();
        if chain {
            key.chain = Some(Arc::from("fixed-hop"));
        }
        assert_eq!(state.target(&key, policy, start, false), 0);
        let then = start + Duration::from_secs(gap);
        assert_eq!(state.target(&key, policy, then, warm), expected);
        state.pause(&key, then, Failure::Dial);
        assert_eq!(
            state.target(&key, policy, then + Duration::from_secs(4), warm),
            0
        );
    }
}

#[tokio::test]
async fn router_extends_only_one_plain_socket_and_mobile_keeps_its_cutoff() {
    for (policy, count) in [(PoolPolicy::openwrt(), 3), (PoolPolicy::ios(), 1)] {
        let pool = Arc::new(Pool::default());
        let (socket, key) = listener(&pool).await;
        let budget = AnyTlsSessionPool::with_policy(policy, true);
        for _ in 0..7 {
            pool.replenish(&key, &budget, None, Acquisition::Cold);
        }
        let mut peers = Vec::new();
        for _ in 0..count {
            let (peer, _) = timeout(Duration::from_secs(2), socket.accept())
                .await
                .unwrap()
                .unwrap();
            peers.push(peer);
        }
        wait_for(|| pool.idle_count() == count).await;
        let mut ttls = pool
            .state()
            .slots
            .iter()
            .map(|s| s.idle.as_ref().unwrap().ttl)
            .collect::<Vec<_>>();
        ttls.sort_unstable();
        if policy.idle_flow_cutoff.is_some() {
            assert_eq!(ttls, [Duration::from_millis(1500)]);
        } else {
            assert_eq!(ttls, [ROUTER_IDLE, ROUTER_IDLE, STEADY_IDLE]);
        }
    }
}

#[tokio::test]
async fn retained_socket_obeys_wall_age_and_is_consumed_only_once() {
    for seconds in [4, 7] {
        let pool = Arc::new(Pool::default());
        let (socket, key) = listener(&pool).await;
        let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        let _peer = park(&pool, &socket, &key, &budget).await;
        {
            let mut state = pool.state();
            let idle = state.slots[0].idle.as_mut().unwrap();
            idle.since = idle.since.checked_sub(Duration::from_secs(4)).unwrap();
            idle.wall = idle.wall.checked_sub(Duration::from_secs(seconds)).unwrap();
        }
        assert_eq!(take(&pool, &key).is_some(), seconds == 4);
        assert!(take(&pool, &key).is_none());
        assert_eq!(pool.snapshot()["retainedHits"], u64::from(seconds == 4));
    }
}

#[tokio::test(start_paused = true)]
async fn warm_on_dns_caps_one_spare_sets_plain_refill_and_respects_cooldown_and_mobile_cutoff() {
    let pool = Arc::new(Pool::default());
    let key = Key {
        node: Arc::from("ss-chatgpt"),
        chain: None,
        peer: "192.0.2.5:443".parse().unwrap(),
        tos: 0,
        epoch: pool.epoch(),
    };

    // 1. Mobile policy (`idle_flow_cutoff.is_some()`) never pre-dials SS TCP on DNS.
    let mobile = AnyTlsSessionPool::with_policy(PoolPolicy::ios(), true);
    pool.warm_on_dns(&key, &mobile);
    assert!(pool.state().slots.is_empty());

    // 2. Paused route (after dial/unusable failure) skips DNS preconnect and counts cooldownSkips.
    let router = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let now = Instant::now();
    pool.state().target(&key, router.policy(), now, false);
    pool.state().pause(&key, now, Failure::Dial);
    pool.warm_on_dns(&key, &router);
    assert!(pool.state().slots.is_empty());
    assert_eq!(pool.snapshot()["cooldownSkips"], 1);

    // 3. Unpaused router route reserves at most 1 slot with plain_refill = true.
    let pool = Arc::new(Pool::default());
    let key = Key {
        epoch: pool.epoch(),
        ..key
    };
    pool.warm_on_dns(&key, &router);
    pool.warm_on_dns(&key, &router);
    {
        let mut state = pool.state();
        assert_eq!(state.slots.len(), 1);
        assert!(state.slots[0].plain_refill);
        assert!(state.watch_refill(&key).is_some());
    }
    pool.clear();
}
