use super::*;
use crate::tunnel_router::{
    EgressTcpStream, FlowWaterfallTrace, SessionSource, TunnelRouter, TunnelRouterOptions,
};
use lave_core::{profile::CompiledRoutingProfile, socks::SocksTarget};
use shadowsocks::{
    ServerConfig, config::ServerType, context::Context, relay::tcprelay::ProxyServerStream,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

type Peer = ProxyServerStream<TcpStream>;

struct TestChain {
    listener: TcpListener,
    server: ServerConfig,
    router: Arc<TunnelRouter>,
    key: Key,
    hop: Socks5HopConfig,
}

impl TestChain {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        let ephemeral = format!("fixture-{}", peer.port());
        let server =
            ServerConfig::new(peer, ephemeral.clone(), "aes-128-gcm".parse().unwrap()).unwrap();
        let spec = serde_json::json!({
            "version":1,"sourceSHA256":"synthetic",
            "nodes":[
                {"name":"entry","type":"ss","server":"127.0.0.1","port":peer.port(),"password":ephemeral,"cipher":"aes-128-gcm"},
                {"name":"exit","type":"socks5","server":"hop.test","port":1080,"username":"fixture","password":ephemeral,"dialer-proxy":"entry","udp":true}
            ],
            "groups":[],"rules":[{"target":"exit","atoms":[]}],"providers":{},"geo":{},"settings":{}
        });
        let profile = CompiledRoutingProfile::from_json_bytes(spec.to_string().as_bytes()).unwrap();
        let router = Arc::new(
            TunnelRouter::new(
                Arc::new(profile),
                TunnelRouterOptions {
                    tide_warm_pool: true,
                    tide_cn_real_ip: false,
                    tide_geoip_accel: false,
                    mode: "rule".into(),
                    pool_policy: PoolPolicy::openwrt(),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let key = Key {
            node: Arc::from("entry"),
            chain: Some(Arc::from("exit")),
            peer,
            tos: crate::wanfuse_tunnel_tos(),
            epoch: router.ss_preconnect.epoch(),
        };
        let (_, hop) = router
            .resolve_socks5_chain(&router.profile.nodes["exit"])
            .unwrap();
        Self {
            listener,
            server,
            router,
            key,
            hop,
        }
    }

    fn replenish(&self) {
        self.router.ss_preconnect.replenish(
            &self.key,
            &self.router.anytls_pool,
            Some((
                &self.router.ss_configs["entry"],
                &self.hop,
                Duration::from_millis(320),
            )),
            Acquisition::Cold,
        );
    }

    async fn greet(&self) -> Peer {
        let (tcp, _) = timeout(Duration::from_secs(2), self.listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut stream = ProxyServerStream::from_stream(
            Context::new_shared(ServerType::Server),
            tcp,
            self.server.method(),
            self.server.key(),
        );
        let hop = stream.handshake().await.unwrap();
        assert_eq!(hop.to_string(), "hop.test:1080");
        let mut method = [0; 3];
        stream.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 1, 2]);
        stream
    }

    async fn pending_auth(&self) -> Peer {
        self.replenish();
        assert!(self.router.ss_preconnect.state().slots.is_empty());
        for _ in 0..8 {
            self.replenish();
        }
        assert_eq!(self.router.ss_preconnect.state().slots.len(), 1);
        self.accept_auth().await
    }

    async fn accept_auth(&self) -> Peer {
        let mut stream = self.greet().await;
        stream.write_all(&[5, 2]).await.unwrap();
        let mut request = [0; 2];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request[0], 1);
        let mut user = vec![0; request[1] as usize];
        stream.read_exact(&mut user).await.unwrap();
        assert_eq!(user, self.hop.username.as_bytes());
        let mut code = vec![0; stream.read_u8().await.unwrap() as usize];
        stream.read_exact(&mut code).await.unwrap();
        assert!(code == self.hop.password.as_bytes());
        stream
    }

    async fn prepare(&self, reply: &[u8]) -> Peer {
        let mut stream = self.pending_auth().await;
        stream.write_all(reply).await.unwrap();
        stream
    }

    fn checkout(&self, key: &Key) -> Option<Connection> {
        self.router.ss_preconnect.checkout(
            key.epoch,
            &key.node,
            key.peer.port(),
            key.tos,
            &[key.peer.ip()],
            key.chain.as_deref(),
        )
    }
}

#[tokio::test]
async fn slow_hop_rejects_late_fin_and_shortens_only_the_next_spare() {
    let f = TestChain::new().await;
    let pool = &f.router.ss_preconnect;
    let mut peer = f.prepare(&[1, 0]).await;
    tests::wait_for(|| pool.idle_count() == 1).await;
    {
        let mut state = pool.state();
        let spare = state.slots[0].idle.as_mut().unwrap();
        assert_eq!(spare.ttl, CHAIN_WINDOW);
        spare.since -= STEADY_IDLE;
        spare.wall -= STEADY_IDLE;
    }
    peer.shutdown().await.unwrap();
    tests::wait_for(|| {
        let state = pool.state();
        let spare = state.slots[0].idle.as_ref().unwrap();
        matches!(
            socket2::SockRef::from(spare.stream.socket()).peek(&mut [MaybeUninit::uninit()]),
            Ok(0)
        )
    })
    .await;
    assert!(f.checkout(&f.key).is_none());
    assert_eq!(pool.snapshot()["retainedFin"], 1);
    assert_eq!(pool.snapshot()["chainHits"], 0);
    assert_eq!(pool.snapshot()["opened"], 1);
    f.replenish();
    let mut fresh = f.accept_auth().await;
    fresh.write_all(&[1, 0]).await.unwrap();
    tests::wait_for(|| pool.idle_count() == 1).await;
    assert_eq!(
        pool.state().slots[0].idle.as_ref().unwrap().ttl,
        ROUTER_IDLE
    );
    assert!(matches!(f.checkout(&f.key), Some(Connection::Hop(_))));
}

#[tokio::test]
async fn prepared_hop_is_partitioned_and_has_no_target_until_foreground_connect() {
    let fixture = TestChain::new().await;
    let mut peer = fixture.prepare(&[1, 0]).await;
    let pool = &fixture.router.ss_preconnect;
    tests::wait_for(|| pool.idle_count() == 1).await;
    let mut key = fixture.key.clone();
    key.chain = None;
    assert!(fixture.checkout(&key).is_none());
    key.chain = Some(Arc::from("other"));
    assert!(fixture.checkout(&key).is_none());
    key = fixture.key.clone();
    key.node = Arc::from("different");
    assert!(fixture.checkout(&key).is_none());
    key = fixture.key.clone();
    key.tos ^= 4;
    assert!(fixture.checkout(&key).is_none());
    key = fixture.key.clone();
    key.peer.set_ip("127.0.0.2".parse().unwrap());
    assert!(fixture.checkout(&key).is_none());
    key = fixture.key.clone();
    key.peer.set_port(0);
    assert!(fixture.checkout(&key).is_none());
    assert!(
        timeout(Duration::from_millis(20), peer.read_u8())
            .await
            .is_err()
    );
    let server = async {
        let mut req = [0; 16];
        peer.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"\x05\x01\x00\x03\x09echo.test\x01\xbb");
        assert!(
            timeout(Duration::from_millis(20), peer.read_u8())
                .await
                .is_err()
        );
        peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let mut data = [0; 12];
        peer.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"one delivery");
        peer.write_all(&data).await.unwrap();
        assert_eq!(peer.read(&mut data).await.unwrap(), 0);
    };
    let client = async {
        let target = SocksTarget::from_host_port("echo.test", 443).unwrap();
        let mut trace = FlowWaterfallTrace::new_at_accept();
        let (stream, _, wrote) = fixture
            .router
            .dial_tcp_with_trace(&target, None, b"one delivery", &mut trace)
            .await
            .unwrap();
        assert!(wrote);
        assert_eq!(trace.session_source, SessionSource::Warm);
        let EgressTcpStream::Shadowsocks { mut stream, .. } = stream else {
            panic!("SS chain expected")
        };
        let mut got = [0; 12];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"one delivery");
        stream.shutdown().await.unwrap();
    };
    timeout(Duration::from_secs(3), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
    assert_eq!(pool.snapshot()["chainHits"], 1);
    assert_eq!(pool.snapshot()["chainPrepared"], 1);
    assert!(fixture.checkout(&fixture.key).is_none());
    assert_eq!(pool.idle_count(), 0);
}

#[tokio::test]
async fn hop_refusal_and_buffered_bytes_pause_the_same_route() {
    for refuse in [true, false] {
        let fixture = TestChain::new().await;
        let mut peer = fixture
            .prepare(if refuse { &[1, 1] } else { &[1, 0, 77] })
            .await;
        let pool = &fixture.router.ss_preconnect;
        if refuse {
            tests::wait_for(|| pool.state().slots.is_empty()).await;
            assert_eq!(pool.snapshot()["chainErrors"], 1);
        } else {
            tests::wait_for(|| pool.idle_count() == 1).await;
            assert!(fixture.checkout(&fixture.key).is_none());
            assert_eq!(pool.snapshot()["discarded"], 1);
        }
        fixture.replenish();
        assert!(pool.state().slots.is_empty());
        assert_eq!(pool.snapshot()["cooldownSkips"], 1);
        let mut byte = [0];
        assert_eq!(
            timeout(Duration::from_secs(1), peer.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}

#[tokio::test]
async fn network_change_cancels_hop_setup_and_discards_ready_connections() {
    for ready in [true, false] {
        let fixture = TestChain::new().await;
        let pool = &fixture.router.ss_preconnect;
        let mut peer = if ready {
            let peer = fixture.prepare(&[1, 0]).await;
            tests::wait_for(|| pool.idle_count() == 1).await;
            peer
        } else {
            fixture.replenish();
            fixture.replenish();
            fixture.greet().await
        };
        fixture.router.on_network_change();
        assert!(pool.state().slots.is_empty());
        let mut byte = [0];
        assert_eq!(
            timeout(Duration::from_secs(1), peer.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(fixture.checkout(&fixture.key).is_none());
        assert_eq!(pool.snapshot()["chainHits"], 0);
    }
}

#[tokio::test]
async fn rejected_method_ends_cold_attempt_before_auth_or_payload() {
    let fixture = TestChain::new().await;
    let server = async {
        let mut stream = fixture.greet().await;
        stream.write_all(&[5, 0xff]).await.unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
    };
    let client = async {
        let target = SocksTarget::from_host_port("unreached.test", 443).unwrap();
        let res = fixture
            .router
            .dial_tcp_with_early(&target, None, b"must not be sent")
            .await;
        assert!(res.is_err());
    };
    timeout(Duration::from_secs(3), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
    assert!(fixture.router.ss_preconnect.state().slots.is_empty());
    assert!(
        timeout(Duration::from_millis(10), fixture.listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn failed_connect_does_not_send_early_bytes_or_reopen_a_hop() {
    let fixture = TestChain::new().await;
    let mut peer = fixture.prepare(&[1, 0]).await;
    let pool = &fixture.router.ss_preconnect;
    tests::wait_for(|| pool.idle_count() == 1).await;
    let server = async {
        let mut req = [0; 16];
        peer.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"\x05\x01\x00\x03\x09echo.test\x01\xbb");
        peer.write_all(&[5, 5, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    };
    let client = async {
        let target = SocksTarget::from_host_port("echo.test", 443).unwrap();
        assert!(
            fixture
                .router
                .dial_tcp_with_early(&target, None, b"not sent")
                .await
                .is_err()
        );
    };
    timeout(Duration::from_secs(3), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
    assert_eq!(pool.snapshot()["chainHits"], 1);
    assert!(
        timeout(Duration::from_millis(10), fixture.listener.accept())
            .await
            .is_err()
    );
}

mod waiting;

mod udp;
