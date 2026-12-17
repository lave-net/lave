//! Proves WP2's hard invariant: **zero heap allocations per frame** across both uplink and
//! downlink `AnyTLS` v2 frames (including `HeartRequest` pongs and `Unknown(u8)` skipping)
//! inside `relay_tcp_anytls_owned` over real `tokio::net::TcpStream` sockets.

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use lave_core::anytls::{FrameCommand, FrameHeader, PaddingScheme};
use lave_runtime::{
    AnyTlsSession, AnyTlsSessionState, relay_tcp_anytls_owned, warm_local_buf_pool,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct CountingAlloc;

static TRACKING: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Thin delegating wrapper over `std::alloc::System` for allocation counting in tests.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: Delegates directly to `System::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to `System::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: Delegates directly to `System::realloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (a, (b, _)) = tokio::join!(async { TcpStream::connect(addr).await.unwrap() }, async {
        listener.accept().await.unwrap()
    });
    let _ = a.set_nodelay(true);
    let _ = b.set_nodelay(true);
    (a, b)
}

#[test]
#[allow(clippy::too_many_lines)]
fn wp2_owned_relay_zero_heap_allocations_per_frame() {
    const WARMUP_FRAMES: usize = 4;
    const FRAMES: usize = 200;
    const CHUNK_LEN: usize = 1024;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("single-thread tokio runtime");

    rt.block_on(async {
        setup_allocations().await;
        udp_reply_allocations().await;

        // Pre-warm thread-local 32 KiB buffer pool before entering the measured frame loop.
        warm_local_buf_pool(4);

        let (mut client_app, relay_client) = tcp_pair().await;
        let (relay_tunnel, mut mock_server) = tcp_pair().await;
        let scheme = Arc::new(PaddingScheme::default_scheme());
        let mut session = AnyTlsSession::new_for_test(relay_tunnel, 7, scheme, false);

        // Pre-allocate all test fixture buffers outside the allocation-counted window.
        let mut up_payload = [0u8; CHUNK_LEN];
        for (i, b) in up_payload.iter_mut().enumerate() {
            *b = ((i * 37) & 0xFF) as u8;
        }
        let mut down_frame = [0u8; FrameHeader::WIRE_LEN + CHUNK_LEN];
        down_frame[..7].copy_from_slice(
            &FrameHeader {
                command: FrameCommand::Psh,
                stream_id: 7,
                length: CHUNK_LEN as u16,
            }
            .encode(),
        );
        for (i, b) in down_frame[7..].iter_mut().enumerate() {
            *b = ((i * 53 + 11) & 0xFF) as u8;
        }
        let heart_req = FrameHeader {
            command: FrameCommand::HeartRequest,
            stream_id: 99,
            length: 0,
        }
        .encode();
        let unknown_frame = {
            let mut f = [0u8; FrameHeader::WIRE_LEN + 8];
            f[..7].copy_from_slice(
                &FrameHeader {
                    command: FrameCommand::Unknown(200),
                    stream_id: 0,
                    length: 8,
                }
                .encode(),
            );
            f
        };
        let server_fin = FrameHeader {
            command: FrameCommand::Fin,
            stream_id: 7,
            length: 0,
        }
        .encode();

        let mut client_rx = [0u8; CHUNK_LEN];
        let mut srv_hdr = [0u8; FrameHeader::WIRE_LEN];
        let mut srv_body = [0u8; CHUNK_LEN];

        let (start_tx, start_rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let relay_handle = tokio::spawn(async move {
            let outcome = relay_tcp_anytls_owned(relay_client, &mut session, |_| {}).await;
            (outcome, session.state())
        });

        let server_handle = tokio::spawn(async move {
            for _ in 0..WARMUP_FRAMES {
                mock_server.read_exact(&mut srv_hdr).await.unwrap();
                let h = FrameHeader::decode_infallible(srv_hdr);
                assert_eq!(h.command, FrameCommand::Psh);
                mock_server.read_exact(&mut srv_body).await.unwrap();
                mock_server.write_all(&down_frame).await.unwrap();
                mock_server.flush().await.unwrap();
            }
            let _ = start_rx.await;
            let mut pongs_seen = 0usize;
            for idx in 0..FRAMES {
                loop {
                    mock_server.read_exact(&mut srv_hdr).await.unwrap();
                    let h = FrameHeader::decode_infallible(srv_hdr);
                    if h.command == FrameCommand::HeartResponse {
                        assert_eq!(h.stream_id, 99);
                        pongs_seen += 1;
                        continue;
                    }
                    assert_eq!(h.command, FrameCommand::Psh);
                    assert_eq!(h.stream_id, 7);
                    assert_eq!(usize::from(h.length), CHUNK_LEN);
                    mock_server.read_exact(&mut srv_body).await.unwrap();
                    assert_eq!(srv_body, up_payload);
                    break;
                }
                if idx.is_multiple_of(25) {
                    mock_server.write_all(&heart_req).await.unwrap();
                    mock_server.write_all(&unknown_frame).await.unwrap();
                }
                mock_server.write_all(&down_frame).await.unwrap();
                mock_server.flush().await.unwrap();
            }
            let _ = done_tx.send(());
            loop {
                mock_server.read_exact(&mut srv_hdr).await.unwrap();
                let h = FrameHeader::decode_infallible(srv_hdr);
                if h.command == FrameCommand::HeartResponse {
                    pongs_seen += 1;
                    continue;
                }
                assert_eq!(h.command, FrameCommand::Fin);
                assert_eq!(h.stream_id, 7);
                break;
            }
            mock_server.write_all(&server_fin).await.unwrap();
            mock_server.flush().await.unwrap();
            pongs_seen
        });

        // Warm up relay buffers + OS TCP readiness registrations before enabling the counter.
        for _ in 0..WARMUP_FRAMES {
            client_app.write_all(&up_payload).await.unwrap();
            client_app.flush().await.unwrap();
            client_app.read_exact(&mut client_rx).await.unwrap();
            assert_eq!(client_rx, down_frame[7..]);
        }

        // Count ALL heap allocations across 200 uplink + 200 downlink + 8 ping + 8 unknown frames!
        ALLOC_COUNT.store(0, Ordering::SeqCst);
        TRACKING.store(true, Ordering::SeqCst);
        let _ = start_tx.send(());

        for _ in 0..FRAMES {
            client_app.write_all(&up_payload).await.unwrap();
            client_app.flush().await.unwrap();
            client_app.read_exact(&mut client_rx).await.unwrap();
            assert_eq!(client_rx, down_frame[7..]);
        }
        let _ = done_rx.await;

        TRACKING.store(false, Ordering::SeqCst);
        let allocs_during_416_frames = ALLOC_COUNT.load(Ordering::SeqCst);

        // Clean bidirectional close.
        client_app.shutdown().await.unwrap();
        let mut eof = [0u8; 8];
        assert_eq!(client_app.read(&mut eof).await.unwrap(), 0);

        let pongs_seen = server_handle.await.unwrap();
        let (outcome, final_state) = relay_handle.await.unwrap();

        assert_eq!(
            allocs_during_416_frames, 0,
            "expected ZERO heap allocations across 400 data frames + 16 control/unknown frames, got {allocs_during_416_frames}"
        );
        assert_eq!(pongs_seen, FRAMES / 25);
        assert_eq!(outcome.up, ((WARMUP_FRAMES + FRAMES) * CHUNK_LEN) as u64);
        assert_eq!(outcome.down, ((WARMUP_FRAMES + FRAMES) * CHUNK_LEN) as u64);
        assert!(!outcome.upstream_aborted);
        assert_eq!(final_state, AnyTlsSessionState::WarmIdle);
    });
}

// Warm once before counting. The output buffer and input objects are
// deliberately independent of the measured transient workspace.
macro_rules! measure {
    ($name:literal, $expected:expr, $body:block) => {{
        $body
        ALLOC_COUNT.store(0, Ordering::SeqCst);
        TRACKING.store(true, Ordering::SeqCst);
        for _ in 0..256 {
            $body
        }
        TRACKING.store(false, Ordering::SeqCst);
        let count = ALLOC_COUNT.load(Ordering::SeqCst);
        eprintln!("{} n=256 allocs={}", $name, count);
        assert_eq!(count, $expected * 256, "unexpected allocations for {}", $name);
    }}
}

// This is the only test in this binary so the process-wide counter
// measures one current-thread runtime. Keep both sockets and the relay
// alive between samples, and send only replies in the measured interval.
async fn udp_reply_allocations() {
    use lave_core::{profile::CompiledRoutingProfile, socks::SocksTarget};
    use lave_runtime::{TunnelRouter, TunnelRouterOptions};
    use std::time::Duration;
    use tokio::{net::UdpSocket, sync::Notify, time::timeout};
    const PACKET: [u8; 160] = [0x7d; 160];
    let profile = CompiledRoutingProfile::from_json_bytes(
        br#"{
        "version":1,"sourceSHA256":"0000","nodes":[],"groups":[],
        "rules":[{"target":"DIRECT","atoms":[]}],"providers":{},"geo":{},"settings":{}
    }"#,
    )
    .unwrap();
    let router = Arc::new(
        TunnelRouter::new(
            Arc::new(profile),
            TunnelRouterOptions {
                mode: "rules".into(),
                tide_geoip_accel: false,
                tide_cn_real_ip: false,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    timeout(Duration::from_secs(12), async {
        for borrowed in [false, true] {
            let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let dst = SocksTarget::from_host_port("127.0.0.1", server.local_addr().unwrap().port())
                .unwrap();
            let plan = router.plan_udp_for_client(&dst, None).await.unwrap();
            let seen = Arc::new(Notify::new());
            let ack = Arc::clone(&seen);
            let reply = move |bytes: &[u8]| {
                assert_eq!(std::hint::black_box(bytes), PACKET);
                ack.notify_one();
            };
            let (done, closed) = tokio::sync::oneshot::channel();
            let finished = move || {
                let _ = done.send(());
            };
            let sender = if borrowed {
                plan.spawn_borrowed(Some(vec![1]), reply, finished)
            } else {
                plan.spawn(Some(vec![1]), move |buf| reply(&buf), finished)
            };
            let (_, peer) = server.recv_from(&mut [0]).await.unwrap();
            server.connect(peer).await.unwrap();
            for _ in 0..16 {
                server.send(&PACKET).await.unwrap();
                seen.notified().await;
            }
            eprintln!("UDP callback borrowed={borrowed}");
            let expected = usize::from(!borrowed);
            measure!("udp-reply", expected, {
                assert_eq!(server.send(&PACKET).await.unwrap(), PACKET.len());
                seen.notified().await;
            });
            drop(sender);
            closed.await.unwrap();
        }
    })
    .await
    .unwrap();
}

async fn queue_allocations() {
    use std::hint::black_box;
    let block = vec![0x56; 32_768];
    measure!("packet-16k-read-and-queue", 0, {
        let mut bytes = black_box(&block[..]);
        let data = lave_runtime::RelayChunk::read_16k(&mut bytes)
            .await
            .unwrap()
            .unwrap()
            .for_queue();
        assert_eq!(&*data, &block[..16_384]);
    });
    measure!("packet-32k-vectored", 0, {
        let data = lave_runtime::RelayChunk::copy_prefix(&[
            std::io::IoSlice::new(&block[..8192]),
            std::io::IoSlice::new(&block[8192..]),
        ]);
        assert_eq!(&*data, &block);
    });
    measure!("packet-16k-upload-ring", 0, {
        let mut data = lave_runtime::RelayChunk::with_capacity(16_384);
        data.extend_from_slice(black_box(&block[..8191]));
        data.extend_from_slice(black_box(&block[8191..16_384]));
        assert_eq!(&*data, &block[..16_384]);
    });
}

async fn dual_dns_allocations(
    dns: &std::sync::Arc<lave_runtime::RuntimeDns>,
    sock: &tokio::net::UdpSocket,
    host: &str,
) {
    use lave_core::dns::DnsRequest;
    use lave_runtime::DnsPurpose;
    use std::hint::black_box;
    use std::net::{IpAddr, Ipv6Addr};
    dns.set_ipv6_enabled(true);
    let query = DnsRequest::build_query(host, 28, 42).unwrap();
    let (ans, ()) = tokio::join!(dns.reply(&query.raw, DnsPurpose::Routing), async {
        let mut buf = [0; 512];
        let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
        let q = DnsRequest::parse_wire(&buf[..n]).unwrap();
        assert_eq!(q.qtype, 28);
        let answer = q.build_response(&[(&Ipv6Addr::LOCALHOST.octets(), 600)], 0);
        sock.send_to(&answer, peer).await.unwrap();
    });
    assert!(ans.is_ok());
    let expected = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];
    measure!("dns-dual-preferred-hit", 0, {
        assert_eq!(
            dns.preferred_address(black_box(host), DnsPurpose::Routing)
                .await
                .unwrap(),
            expected[0]
        );
    });
    measure!("dns-dual-resolve-hit", 1, {
        assert_eq!(
            dns.resolve(black_box(host), DnsPurpose::Routing)
                .await
                .unwrap(),
            expected
        );
    });
}

// Keep this in the same single-threaded test as the relay. The allocation
// counter is process-wide, so two independently scheduled tests would race.
async fn setup_allocations() {
    use lave_core::{
        anytls::{encode_open_stream, encode_session_open_with_scheme},
        dns::DnsRequest,
        packet::FakeIpPool,
        socks::SocksTarget,
    };
    use lave_runtime::{
        DnsPurpose, RuntimeDns,
        tls::{NodeCertMode, build_node_tls_connector},
        trojan_client::{
            TrojanNodeConfig, TrojanTlsPool, encode_trojan_request, try_open_trojan_tcp_pooled,
        },
    };
    use std::hint::black_box;

    let host = "warm.example";
    let target = SocksTarget::from_host_port(host, 443).unwrap();
    let scheme = PaddingScheme::default_scheme();
    let mut wire = Vec::with_capacity(2048);
    let hello = [0x16, 3, 3, 0, 4, 1, 0, 0, 0];
    let pool = TrojanTlsPool::default();
    let node = TrojanNodeConfig {
        host: host.to_owned(),
        sni: host.to_owned(),
        port: 443,
        password_hash: [b'0'; 56],
        udp: false,
        connector: build_node_tls_connector(&[], NodeCertMode::Pinned([0; 32])).unwrap(),
    };
    let ips = FakeIpPool::new(128);
    let ip = ips.allocate(host);
    let sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let uri = format!("udp://{}", sock.local_addr().unwrap());
    let settings = serde_json::from_value(serde_json::json!({"dns":{
        "enable":true, "ipv6":false, "enhanced-mode":"redir-host",
        "nameserver":[uri],"default-nameserver":[uri]
    }}))
    .unwrap();
    let dns = Arc::new(RuntimeDns::from_settings(Some(&settings)).unwrap());
    let (first, ()) = tokio::join!(dns.preferred_address(host, DnsPurpose::Routing), async {
        let mut buf = [0; 512];
        let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
        let q = DnsRequest::parse_wire(&buf[..n]).unwrap();
        let answer = q.build_response(&[(&Ipv4Addr::LOCALHOST.octets(), 600)], 0);
        sock.send_to(&answer, peer).await.unwrap();
    });
    assert!(first.unwrap().is_loopback());

    queue_allocations().await;
    measure!("fake-ip-hit", 0, {
        assert_eq!(ips.allocate(black_box(host)), ip);
    });
    measure!("fake-ip-mapping", 0, {
        assert!(ips.has_mapping(ip.into()));
        assert_eq!(ips.lookup_shared(ip.into()).as_deref(), Some(host));
        ips.bind_healed(ip, host);
    });
    measure!("dns-preferred-hit", 0, {
        assert!(
            dns.preferred_address(black_box(host), DnsPurpose::Routing)
                .await
                .unwrap()
                .is_loopback()
        );
    });
    dual_dns_allocations(&dns, &sock, host).await;
    measure!("anytls-reuse-encode", 0, {
        wire.clear();
        encode_open_stream(1, black_box(&target), &mut wire);
        black_box(&wire);
    });
    measure!("anytls-cold-encode", 0, {
        wire.clear();
        encode_session_open_with_scheme("test", 1, black_box(&target), &hello, &scheme, &mut wire);
        black_box(&wire);
    });
    measure!("trojan-pool-miss", 0, {
        assert!(
            try_open_trojan_tcp_pooled(&pool, "empty", &node, &target, &hello)
                .await
                .is_none()
        );
    });
    measure!("trojan-request", 1, {
        let buf = encode_trojan_request(&node.password_hash, 1, black_box(&target), &hello);
        assert!(black_box(&buf).ends_with(&hello));
    });
}
