//! Persistent SOCKS5 loopback. Both endpoints and the profile
//! server run in this process. No system DNS or external network access.
//! Requires a descriptor limit of at least 600. Optional --rss uses ps.
use lave_core::profile::CompiledRoutingProfile;
use lave_runtime::{ProfileProxyServer, TunnelRouter, TunnelRouterOptions};
use serde_json::json;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

#[path = "support/loopback.rs"]
mod loopback;

const LANES: usize = 128;
const BULK: usize = 256 * 1024;
const ROUNDS: usize = 64;

fn rss_bytes() -> usize {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .expect("ps");
    assert!(out.status.success());
    std::str::from_utf8(&out.stdout)
        .unwrap()
        .trim()
        .parse::<usize>()
        .unwrap()
        * 1024
}

async fn connect(proxy: u16, echo: u16) -> TcpStream {
    let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy))
        .await
        .unwrap();
    socket.set_nodelay(true).unwrap();
    socket.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let [hi, lo] = echo.to_be_bytes();
    socket
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, hi, lo])
        .await
        .unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    socket
}

async fn exchange(socket: &mut TcpStream, input: &[u8], output: &mut [u8]) {
    let (mut r, mut w) = socket.split();
    tokio::try_join!(w.write_all(input), r.read_exact(output)).unwrap();
    assert_eq!(input, output);
}

async fn finish(mut socket: TcpStream) {
    socket.shutdown().await.unwrap();
    let mut end = [0u8; 1];
    assert_eq!(socket.read(&mut end).await.unwrap(), 0);
}

async fn bulk(mut sockets: Vec<TcpStream>, name: &str) {
    let concurrency = sockets.len();
    let mut set = JoinSet::new();
    let ready = Arc::new(tokio::sync::Barrier::new(concurrency + 1));
    let mut times = Vec::with_capacity(ROUNDS * concurrency);
    for (id, mut socket) in sockets.drain(..).enumerate() {
        let barrier = Arc::clone(&ready);
        set.spawn(async move {
            let mut input = vec![id as u8; BULK];
            let mut output = vec![0; BULK];
            let mut samples = Vec::with_capacity(ROUNDS);
            barrier.wait().await;
            let start = Instant::now();
            for i in 0..ROUNDS {
                input[0] = i as u8;
                input[BULK - 1] = !(i as u8);
                let t = Instant::now();
                exchange(&mut socket, &input, &mut output).await;
                samples.push(t.elapsed().as_nanos());
            }
            (socket, samples, start, Instant::now())
        });
    }
    ready.wait().await;
    let mut first = Instant::now();
    let mut last = None;
    while let Some(res) = set.join_next().await {
        let (socket, results, start, end) = res.unwrap();
        first = first.min(start);
        last = Some(last.map_or(end, |previous: Instant| previous.max(end)));
        times.extend(results);
        sockets.push(socket);
    }
    let elapsed = last.unwrap().duration_since(first);
    let n = times.len();
    assert_eq!(n, ROUNDS * concurrency);
    times.sort_unstable();
    let rate = (BULK * n * 2) as u128 * 1_000_000_000 / elapsed.as_nanos();
    println!(
        "{name} n={n} p50_ns={} p95_ns={} p99_ns={} max_ns={} elapsed_us={} bytes_per_s={rate}",
        times[n / 2],
        times[n * 95 / 100],
        times[n * 99 / 100],
        times[n - 1],
        elapsed.as_micros()
    );
    for socket in sockets {
        finish(socket).await;
    }
}

// Echo stream 1 only, inside pinned TLS. The opening target is checked,
// never dialed. Keep the same peer implementation for both revisions.
async fn echo_anytls(tls: tokio_rustls::TlsAcceptor, socket: TcpStream, port: u16) -> u64 {
    use lave_core::anytls::{FrameCommand, FrameHeader};
    let mut stream = tls.accept(socket).await.unwrap();
    let mut header = [0; FrameHeader::WIRE_LEN];
    let mut prefix = [0; 34];
    stream.read_exact(&mut prefix).await.unwrap();
    let mut frame = vec![0; u16::from_be_bytes([prefix[32], prefix[33]]) as usize];
    stream.read_exact(&mut frame).await.unwrap();
    let [hi, lo] = port.to_be_bytes();
    let mut bytes = 0;
    let mut awaiting_target = true;
    loop {
        stream.read_exact(&mut header).await.unwrap();
        let h = FrameHeader::decode_infallible(header);
        frame.resize(FrameHeader::WIRE_LEN + usize::from(h.length), 0);
        stream
            .read_exact(&mut frame[FrameHeader::WIRE_LEN..])
            .await
            .unwrap();
        match h.command {
            FrameCommand::Psh if awaiting_target => {
                assert_eq!(&frame[FrameHeader::WIRE_LEN..], &[1, 127, 0, 0, 1, hi, lo]);
                awaiting_target = false;
                continue;
            }
            FrameCommand::Psh => bytes += u64::from(h.length),
            FrameCommand::Fin => assert_eq!(h.length, 0),
            FrameCommand::Syn | FrameCommand::Settings | FrameCommand::Waste => continue,
            other => panic!("unexpected event {other:?}"),
        }
        assert_eq!(h.stream_id, 1);
        frame[..FrameHeader::WIRE_LEN].copy_from_slice(&header);
        stream.write_all(&frame).await.unwrap();
        stream.flush().await.unwrap();
        if h.command == FrameCommand::Fin {
            return bytes;
        }
    }
}

async fn serve_echo(listener: TcpListener, tls: Option<tokio_rustls::TlsAcceptor>) -> u64 {
    let port = listener.local_addr().unwrap().port();
    let mut peers = JoinSet::new();
    for _ in 0..LANES {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.set_nodelay(true).unwrap();
        let acceptor = tls.clone();
        peers.spawn(async move {
            if let Some(tls) = acceptor {
                return echo_anytls(tls, stream, port).await;
            }
            let (mut reader, mut writer) = stream.split();
            let bytes = tokio::io::copy(&mut reader, &mut writer).await.unwrap();
            writer.shutdown().await.unwrap();
            bytes
        });
    }
    let mut total = 0;
    while let Some(res) = peers.join_next().await {
        total += res.unwrap();
    }
    total
}

// Same-task duplex isolates framing and scratch management from kernel
// scheduling. Each observation averages 64 fully checked round trips.
fn frame_cost(size: usize) {
    use lave_core::anytls::{FrameCommand, FrameHeader, PaddingScheme};
    use lave_runtime::{AnyTlsSession, relay_tcp_anytls_owned};
    const GROUPS: usize = 1024;
    const BATCH: usize = 64;
    let (mut app, local) = tokio::io::duplex(size);
    let (mut peer, tunnel) = tokio::io::duplex(size + FrameHeader::WIRE_LEN);
    let mut session =
        AnyTlsSession::new_for_test(tunnel, 1, Arc::new(PaddingScheme::default_scheme()), false);
    let mut frame = vec![0; size + FrameHeader::WIRE_LEN];
    let header = FrameHeader {
        command: FrameCommand::Psh,
        stream_id: 1,
        length: size as u16,
    }
    .encode();
    let mut body = vec![0x5a; size];
    let mut read = vec![0; size];
    let mut times = Vec::with_capacity(GROUPS);
    let test = async {
        for i in 0..=GROUPS {
            let start = Instant::now();
            for j in 0..BATCH {
                body[..2].copy_from_slice(&((i * BATCH + j) as u16).to_be_bytes());
                app.write_all(&body).await.unwrap();
                peer.read_exact(&mut frame).await.unwrap();
                assert_eq!(&frame[..header.len()], &header);
                assert_eq!(&frame[header.len()..], &body);
                peer.write_all(&frame).await.unwrap();
                app.read_exact(&mut read).await.unwrap();
                assert_eq!(read, body);
            }
            if i > 0 {
                times.push(start.elapsed().as_nanos() / BATCH as u128);
            }
        }
    };
    // Both in-memory peers are always driven here. A bounded poll loop
    // removes scheduler wakeups without substituting another relay.
    {
        let mut test = std::pin::pin!(tokio::task::unconstrained(test));
        let mut relay = std::pin::pin!(tokio::task::unconstrained(relay_tcp_anytls_owned(
            local,
            &mut session,
            |_| {}
        )));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut polls = 0;
        while test.as_mut().poll(&mut cx).is_pending() {
            polls += 1;
            assert!(polls < (GROUPS + 1) * BATCH * 8, "stalled duplex");
            assert!(
                relay.as_mut().poll(&mut cx).is_pending(),
                "premature end of relay"
            );
        }
    }
    times.sort_unstable();
    println!(
        "duplex-{size} n={GROUPS} p50_ns={} p95_ns={} p99_ns={} max_ns={}",
        times[GROUPS / 2],
        times[GROUPS * 95 / 100],
        times[GROUPS * 99 / 100],
        times[GROUPS - 1]
    );
}

async fn run() {
    if std::env::args().any(|s| s == "--in-memory") {
        frame_cost(64);
        frame_cost(4096);
        return;
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let owned = std::env::args().any(|s| s == "--owned");
    let encrypted = owned || std::env::args().any(|s| s == "--split");
    let (tls, nodes, exit) = if encrypted {
        let (server, pin) = loopback::tls_server();
        let node = json!({"name":"loop","type":"anytls","server":"127.0.0.1","port":port,
                        "sni":"loop.test","password":loopback::ephemeral_password(),"alpn":["h2"],"fingerprint":pin});
        (Some(server), vec![node], "loop")
    } else {
        (None, Vec::new(), "DIRECT")
    };
    let echo = tokio::spawn(serve_echo(listener, tls));
    let spec = json!({"version":1,"sourceSHA256":"relay","nodes":nodes,"groups":[],
                    "rules":[{"target":exit,"atoms":[]}],"providers":{},"geo":{},
                    "settings":{"dns":{"ipv6":false,"nameserver":["udp://127.0.0.1:1"]}}});
    let profile = CompiledRoutingProfile::from_json_bytes(spec.to_string().as_bytes()).unwrap();
    let router = TunnelRouter::new(
        Arc::new(profile),
        TunnelRouterOptions {
            mode: "rule".into(),
            tide_geoip_accel: false,
            tide_zero_alloc: owned,
            tide_warm_pool: false,
            has_probe_memory_headroom: Some(Arc::new(|| false)),
            ..TunnelRouterOptions::default()
        },
    )
    .unwrap();
    let proxy = ProfileProxyServer::start(0, Arc::new(router), LANES + 8)
        .await
        .unwrap();
    let rss = std::env::args().any(|s| s == "--rss");
    let base = rss.then(rss_bytes);
    let mut sockets = Vec::with_capacity(LANES);
    let mut input = vec![0x55; 64 * 1024];
    let mut output = vec![0; input.len()];
    for i in 0..LANES {
        let mut socket = connect(proxy.port(), port).await;
        input[0] = i as u8;
        exchange(&mut socket, &input, &mut output).await;
        sockets.push(socket);
    }
    sleep(Duration::from_millis(80)).await;
    assert_eq!(proxy.active_flows(), LANES);
    if let Some(base) = base {
        let current = rss_bytes();
        println!(
            "relay-idle n={LANES} bytes={current} growth_bytes={}",
            current.saturating_sub(base)
        );
    }
    let mut quick = sockets.pop().unwrap();
    let mut small = Vec::with_capacity(1024);
    for i in 0_u16..1024 {
        input[..2].copy_from_slice(&i.to_be_bytes());
        let start = Instant::now();
        exchange(&mut quick, &input[..64], &mut output[..64]).await;
        small.push(start.elapsed().as_nanos());
    }
    small.sort_unstable();
    let n = small.len();
    println!(
        "relay-64b n={n} p50_ns={} p95_ns={} p99_ns={} max_ns={}",
        small[n / 2],
        small[n * 95 / 100],
        small[n * 99 / 100],
        small[n - 1]
    );
    bulk(vec![quick], "relay-256k-x1").await;
    let concurrent = sockets.split_off(sockets.len() - 8);
    bulk(concurrent, "relay-256k-x8").await;
    for socket in sockets {
        finish(socket).await;
    }
    let expected = (LANES * input.len() + 1024 * 64 + 9 * BULK * ROUNDS) as u64;
    assert_eq!(echo.await.unwrap(), expected);
    while proxy.active_flows() != 0 {
        sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(proxy.bytes_up(), expected);
    assert_eq!(proxy.bytes_down(), expected);
    proxy.stop().await;
}

fn main() {
    let mut runtime = if std::env::args().any(|s| s == "--single-worker") {
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(4);
        builder
    };
    runtime.enable_all().build().unwrap().block_on(async {
        timeout(Duration::from_secs(45), run())
            .await
            .expect("relay stalled");
    });
}
