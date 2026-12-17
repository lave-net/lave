//! Repeat an entire owned `AnyTLS` stream, including pool confirmation, relay,
//! mutual FIN and recycle. The peer checks every stream ID on one TLS socket.
//! Use a separate runtime so the peer never borrows the client's worker.

#[path = "support/loopback.rs"]
mod loopback;
use lave_core::{
    anytls::{FrameCommand as Cmd, FrameHeader, encode_frame},
    profile::CompiledRoutingProfile,
    socks::SocksTarget,
};
use lave_runtime::{
    EgressTcpStream, FlowWaterfallTrace, TunnelRouter, TunnelRouterOptions,
    anytls_client::{
        AnyTlsNodeConfig, OwnedPooledConfirm, OwnedPooledConfirmWithHedge, prewarm_anytls_session,
    },
};
use serde_json::json;
use std::{
    net::Ipv4Addr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::{sleep, timeout},
};

// Synthetic handshake marker. It contains no user data.
const RECORD: &[u8] = &[22, 3, 3, 0, 4, 1, 0, 0, 0];
const SKIP: u32 = 16;

async fn receive(reader: &mut (impl AsyncReadExt + Unpin), cmd: Cmd, sid: u32) -> Vec<u8> {
    loop {
        let mut header = [0; FrameHeader::WIRE_LEN];
        reader.read_exact(&mut header).await.unwrap();
        let h = FrameHeader::decode_infallible(header);
        let mut p = vec![0; usize::from(h.length)];
        reader.read_exact(&mut p).await.unwrap();
        if h.command == Cmd::Waste {
            continue;
        }
        assert_eq!(h.command, cmd);
        assert_eq!(h.stream_id, sid);
        return p;
    }
}

async fn serve(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    count: u32,
    streams: u32,
    ack: bool,
    mut verified: tokio::sync::mpsc::Receiver<()>,
) {
    let mut address = vec![];
    SocksTarget::from_host_port("target.bench.example", 443)
        .unwrap()
        .encode_wire(&mut address);
    for _ in 0..count {
        let (tcp, _) = listener.accept().await.unwrap();
        tcp.set_nodelay(true).unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut prelude = [0u8; 34];
        tls.read_exact(&mut prelude).await.unwrap();
        let pad = u16::from_be_bytes([prelude[32], prelude[33]]);
        tls.read_exact(&mut vec![0; usize::from(pad)])
            .await
            .unwrap();
        receive(&mut tls, Cmd::Settings, 0).await;
        for sid in 1..=streams {
            assert_eq!(receive(&mut tls, Cmd::Syn, sid).await, Vec::<u8>::new());
            assert_eq!(receive(&mut tls, Cmd::Psh, sid).await, address);
            assert_eq!(receive(&mut tls, Cmd::Psh, sid).await, RECORD);
            let mut wire = vec![];
            if sid == 1 {
                encode_frame(Cmd::ServerSettings, 0, b"v=2\n", &mut wire);
            }
            if ack {
                encode_frame(Cmd::SynAck, sid, &[], &mut wire);
            }
            encode_frame(Cmd::Psh, sid, &sid.to_be_bytes(), &mut wire);
            tls.write_all(&wire).await.unwrap();
            tls.flush().await.unwrap();
            assert_eq!(receive(&mut tls, Cmd::Fin, sid).await, Vec::<u8>::new());
            wire.clear();
            encode_frame(Cmd::Fin, sid, &[], &mut wire);
            tls.write_all(&wire).await.unwrap();
            tls.flush().await.unwrap();
        }
        // Keep the pooled TLS socket open until the client has checked every
        // return. A real peer disconnect must invalidate an otherwise clean slot.
        verified.recv().await.unwrap();
    }
}

async fn exchange(
    router: &Arc<TunnelRouter>,
    target: &SocksTarget,
    sid: u32,
    prewarm: Instant,
) -> [Duration; 4] {
    let (mut client, mut app) = tokio::io::duplex(1024);
    let start = Instant::now();
    let mut trace = FlowWaterfallTrace::new_at_accept();
    let (out, _, sent) = router
        .dial_tcp_with_trace(target, None, RECORD, &mut trace)
        .await
        .unwrap();
    assert!(sent);
    let EgressTcpStream::AnyTlsOwned { mut session, .. } = out else {
        panic!("legacy stream")
    };
    assert!(session.is_from_pool());
    let dial = start.elapsed();
    let proxy = async {
        let hedge = session.wp3_stale_hedge_delay();
        let confirm = lave_runtime::confirm_pooled_anytls_owned_with_hedge(
            &mut client,
            &mut session,
            RECORD,
            16384,
            hedge,
            Duration::from_millis(1800),
            |_| async { panic!("unexpected redial") },
        )
        .await;
        let OwnedPooledConfirmWithHedge::Confirmed(OwnedPooledConfirm::Ready {
            extra_up,
            extra_down,
            ..
        }) = confirm
        else {
            panic!("bad confirm")
        };
        let result = lave_runtime::relay_tcp_anytls_owned(&mut client, &mut session, |_| {}).await;
        assert_eq!(result.up + extra_up, 0);
        assert_eq!(result.down + extra_down, 4);
        assert!(!result.upstream_aborted && !session.client_aborted_write());
        session.finish_and_try_recycle();
    };
    let application = async {
        let value = app.read_u32().await.unwrap();
        let first = Instant::now();
        assert_eq!(value, sid);
        app.shutdown().await.unwrap();
        assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
        first
    };
    let ((), first) = tokio::join!(biased; proxy, application);
    let done = start.elapsed();
    [
        first.duration_since(start),
        dial,
        done,
        first.duration_since(prewarm),
    ]
}

fn report(name: &str, field: &str, mut ns: Vec<u128>) {
    ns.sort_unstable();
    let n = ns.len();
    println!(
        "{name}-{field} n={n} p50_ns={} p95_ns={} p99_ns={} max_ns={} elapsed_us={}",
        ns[n / 2],
        ns[n * 95 / 100],
        ns[n * 99 / 100],
        ns[n - 1],
        ns.iter().sum::<u128>() / 1000
    );
}

fn local_router(port: u16, pin: &str) -> (Arc<TunnelRouter>, std::net::UdpSocket) {
    let resolver = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    resolver.set_nonblocking(true).unwrap();
    let local = format!("udp://{}", resolver.local_addr().unwrap());
    let spec = json!({
        "version":1, "sourceSHA256":"bench",
        "nodes":[{
            "name":"loop", "type":"anytls", "server":"127.0.0.1", "port":port,
            "sni":"loop.test", "password":loopback::ephemeral_password(),
            "alpn":["h2"], "fingerprint":pin
        }],
        "groups":[], "rules":[{"target":"loop","atoms":[]}], "providers":{}, "geo":{},
        "settings":{"dns":{
            "enable":true, "ipv6":false, "enhanced-mode":"redir-host",
            "nameserver":[local], "default-nameserver":[local], "proxy-server-nameserver":[local]
        }}
    });
    let profile = CompiledRoutingProfile::from_json_bytes(spec.to_string().as_bytes()).unwrap();
    let router = Arc::new(
        TunnelRouter::new(
            Arc::new(profile),
            TunnelRouterOptions {
                mode: "rule".into(),
                tide_zero_alloc: true,
                tide_geoip_accel: false,
                tide_warm_pool: true,
                has_probe_memory_headroom: Some(Arc::new(|| false)),
                ..TunnelRouterOptions::default()
            },
        )
        .unwrap(),
    );
    (router, resolver)
}

// The production proxy accepts a new task per flow and replenishes its pool
// on separate workers. Compare that case with a caller driving both inline.
async fn run<T: Send + 'static>(
    as_task: bool,
    work: impl Future<Output = T> + Send + 'static,
) -> T {
    if as_task {
        tokio::spawn(work).await.unwrap()
    } else {
        work.await
    }
}

async fn measure(name: &str, count: u32, streams: u32, ack: bool) {
    let as_task = std::env::args().any(|arg| arg == "--tasks");
    let (acceptor, pin) = loopback::tls_server();
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (verified_tx, verified_rx) = tokio::sync::mpsc::channel(1);
    let server = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                serve(
                    TcpListener::from_std(listener).unwrap(),
                    acceptor,
                    count,
                    streams,
                    ack,
                    verified_rx,
                )
                .await;
            });
    });
    let (router, resolver) = local_router(port, &pin);
    let node =
        Arc::new(AnyTlsNodeConfig::from_profile_node(&router.profile.nodes["loop"]).unwrap());
    let target = Arc::new(SocksTarget::from_host_port("target.bench.example", 443).unwrap());
    let mut times = Vec::with_capacity((streams * count) as usize);
    let mut totals = Vec::with_capacity(count as usize);
    for _ in 0..count {
        router.anytls_pool.clear();
        let config = Arc::clone(&node);
        let pool = Arc::clone(&router.anytls_pool);
        let prewarm = run(as_task, async move {
            let start = Instant::now();
            prewarm_anytls_session(&config, &[Ipv4Addr::LOCALHOST.into()], &pool)
                .await
                .unwrap();
            start
        })
        .await;
        if streams > 1 {
            sleep(Duration::from_millis(10)).await;
        }
        for sid in 1..=streams {
            assert_eq!(router.anytls_pool.len_for("loop"), 1);
            let instance = Arc::clone(&router);
            let destination = Arc::clone(&target);
            let [first, dial, done, total] = run(as_task, async move {
                exchange(&instance, &destination, sid, prewarm).await
            })
            .await;
            assert_eq!(
                router.anytls_pool.len_for("loop"),
                1,
                "did not recycle after {sid}"
            );
            assert_eq!(router.anytls_pool.active_len_for("loop"), 0);
            if streams == 1 {
                totals.push(total);
            }
            if streams == 1 || sid > SKIP {
                times.push([first, dial, done]);
            }
        }
        verified_tx.send(()).await.unwrap();
    }
    server.join().unwrap();
    let stats = router.anytls_pool.snapshot();
    assert_eq!(
        resolver.recv(&mut [0]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(stats.prewarmed, u64::from(count));
    assert_eq!(stats.hits, u64::from(count * streams));
    assert_eq!(stats.recycled, stats.hits);
    assert_eq!(stats.misses, 0);
    for (i, field) in ["first", "dial", "cycle"].iter().enumerate() {
        report(name, field, times.iter().map(|s| s[i].as_nanos()).collect());
    }
    if !totals.is_empty() {
        report(
            name,
            "including-prewarm",
            totals.iter().map(Duration::as_nanos).collect(),
        );
    }
    println!("{name}-reuse n={} hits={}", count * streams, stats.hits);
    router.stop();
}

#[tokio::main(worker_threads = 4)]
async fn main() {
    timeout(Duration::from_secs(12), async {
        measure("owned-renew", 1, 1024 + SKIP, false).await;
        measure("owned-renew-ack", 1, 1024 + SKIP, true).await;
        measure("owned-instant", 128, 1, false).await;
    })
    .await
    .unwrap();
}
