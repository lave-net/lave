//! Loopback-only benchmark of DNS hits and proxy time to first byte.
//! Run both revisions in release mode on the same machine. No external nodes,
//! credentials, system proxy changes or production configuration are needed.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use lave_core::{
    anytls::{FrameCommand, FrameHeader, encode_frame},
    dns::DnsRequest,
    domain::Domain,
    packet::PacketDnsAssociations,
    profile::CompiledRoutingProfile,
    socks::{Address, SocksTarget},
};
use lave_runtime::{DnsPurpose, EgressTcpStream, RuntimeDns, TunnelRouter, TunnelRouterOptions};
use serde_json::json;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    task::JoinSet,
    time::{sleep, timeout},
};
#[path = "support/loopback.rs"]
mod loopback;

fn report(name: &str, mut times: Vec<u128>, elapsed: Duration, queries: usize) {
    times.sort_unstable();
    let n = times.len();
    println!(
        "{name} n={n} p50_ns={} p95_ns={} p99_ns={} max_ns={} elapsed_us={} queries={queries}",
        times[n / 2],
        times[n * 95 / 100],
        times[n * 99 / 100],
        times[n - 1],
        elapsed.as_micros()
    );
}

async fn resolver() -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let addr = sock.local_addr().unwrap();
    let queries = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&queries);
    tokio::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let q = DnsRequest::parse_wire(&buf[..n]).unwrap();
            count.fetch_add(1, Relaxed);
            let tx = Arc::clone(&sock);
            tokio::spawn(async move {
                if q.name == "slow.bench.example" {
                    // A succeeds quickly while AAAA lags behind the collection budget.
                    sleep(Duration::from_millis(if q.qtype == 1 { 6 } else { 85 })).await;
                }
                let answer = if q.name == "multi.bench.example" {
                    let ips: [[u8; 4]; 8] = std::array::from_fn(|i| [127, 0, 0, (i + 1) as u8]);
                    let rrs = ips.each_ref().map(|ip| (ip.as_slice(), 600));
                    q.build_response(&rrs, 0)
                } else if q.qtype == 1 {
                    q.build_response(&[(&Ipv4Addr::LOCALHOST.octets(), 600)], 0)
                } else {
                    q.build_response(&[], 0)
                };
                tx.send_to(&answer, peer).await.unwrap();
            });
        }
    });
    (addr, queries)
}

fn settings(addr: SocketAddr, ipv6: bool) -> serde_json::Value {
    json!({"dns":{
        "enable":true, "ipv6":ipv6, "enhanced-mode":"redir-host",
        "nameserver":[format!("udp://{addr}")],
        "default-nameserver":[format!("udp://{addr}")],
        "proxy-server-nameserver":[format!("udp://{addr}")]
    }})
}

async fn dns_hits(addr: SocketAddr, count: &AtomicUsize) {
    let dns = Arc::new(
        RuntimeDns::from_settings(Some(
            &serde_json::from_value(settings(addr, false)).unwrap(),
        ))
        .unwrap(),
    );
    let names = Arc::new(
        (0..512)
            .map(|i| format!("site-{i}.bench.example"))
            .collect::<Vec<_>>(),
    );
    for host in &*names {
        assert!(
            dns.preferred_address(host, DnsPurpose::Routing)
                .await
                .unwrap()
                .is_loopback()
        );
    }
    for (workers, same) in [(1, false), (4, false), (4, true)] {
        let queries = count.load(Relaxed);
        let mut set = JoinSet::new();
        let start = Instant::now();
        for worker in 0..workers {
            let names = Arc::clone(&names);
            let dns = Arc::clone(&dns);
            set.spawn(async move {
                let mut times = Vec::with_capacity(65_536);
                for i in 0..65_536 {
                    let name = &names[if same {
                        0
                    } else {
                        (worker * 127 + i) % names.len()
                    }];
                    let t = Instant::now();
                    let result = dns
                        .preferred_address(name, DnsPurpose::Routing)
                        .await
                        .unwrap();
                    times.push(t.elapsed().as_nanos());
                    assert!(result.is_loopback());
                }
                times
            });
        }
        let mut times = Vec::with_capacity(65_536 * workers);
        while let Some(part) = set.join_next().await {
            times.extend(part.unwrap());
        }
        let extra = count.load(Relaxed) - queries;
        assert_eq!(extra, 0);
        let kind = if same { "same" } else { "hot" };
        report(
            &format!("dns-{kind}-{workers}"),
            times,
            start.elapsed(),
            extra,
        );
    }
}

async fn dns_wire(addr: SocketAddr, count: &AtomicUsize) {
    let dns = Arc::new(
        RuntimeDns::from_settings(Some(
            &serde_json::from_value(settings(addr, false)).unwrap(),
        ))
        .unwrap(),
    );
    let req = DnsRequest::build_query("multi.bench.example", 1, 37).unwrap();
    let warm = dns.reply(&req.raw, DnsPurpose::Routing).await.unwrap();
    assert_eq!(req.parse_address_answer(&warm).unwrap().addresses.len(), 8);
    let queries = count.load(Relaxed);
    let mut times = Vec::with_capacity(65_536);
    let start = Instant::now();
    for _ in 0..65_536 {
        let t = Instant::now();
        let wire = dns.reply(&req.raw, DnsPurpose::Routing).await.unwrap();
        times.push(t.elapsed().as_nanos());
        assert_eq!(wire.len(), warm.len());
        std::hint::black_box(wire);
    }
    let extra = count.load(Relaxed) - queries;
    assert_eq!(extra, 0);
    report("dns-wire-8", times, start.elapsed(), extra);

    let table = PacketDnsAssociations::new();
    let mut times = Vec::with_capacity(65_536);
    let start = Instant::now();
    for _ in 0..65_536 {
        let t = Instant::now();
        let wire = dns.reply(&req.raw, DnsPurpose::Routing).await.unwrap();
        let associations = req.extract_response_associations(&wire).unwrap().unwrap();
        assert!(table.admit(&associations, &req.name));
        times.push(t.elapsed().as_nanos());
        assert_eq!(associations.len(), 8);
    }
    let extra = count.load(Relaxed) - queries;
    assert_eq!(extra, 0);
    report("dns-associate-8", times, start.elapsed(), extra);
}

// A pinned test peer only acknowledges the marker at the end of the opening
// request. It never resolves a target or opens an outbound socket.
async fn tls_peer(kind: &'static str) -> (u16, String) {
    let (acceptor, pin) = loopback::tls_server();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                tcp.set_nodelay(true).unwrap();
                let warm = kind.starts_with("warm-");
                if warm {
                    sleep(Duration::from_millis(6)).await;
                }
                let mut tls = acceptor.accept(tcp).await.unwrap();
                if kind.ends_with("-chain") {
                    chain_peer(tls, warm).await;
                    return;
                }
                let mut buf = [0; 8192];
                let mut used = 0;
                let marker = if warm { WARM_MARKER } else { MARKER };
                while !buf[..used].ends_with(marker) {
                    let n = match tls.read(&mut buf[used..]).await {
                        // A prepared but unused socket is closed between iterations.
                        Err(_) | Ok(0) if warm => return,
                        res => res.unwrap(),
                    };
                    assert!(n > 0);
                    used += n;
                }
                let mut reply = Vec::new();
                if kind.ends_with("anytls") {
                    encode_frame(FrameCommand::Psh, 1, b"y", &mut reply);
                } else {
                    reply.push(b'y');
                }
                tls.write_all(&reply).await.unwrap();
                tls.flush().await.unwrap();
            });
        }
    });
    (port, pin)
}

async fn frame(r: &mut (impl tokio::io::AsyncRead + Unpin), command: FrameCommand) -> Vec<u8> {
    let mut buf = [0; FrameHeader::WIRE_LEN];
    r.read_exact(&mut buf).await.unwrap();
    let h = FrameHeader::decode_infallible(buf);
    assert_eq!(h.command, command);
    assert_eq!(h.stream_id, u32::from(command != FrameCommand::Settings));
    let mut payload = vec![0; usize::from(h.length)];
    r.read_exact(&mut payload).await.unwrap();
    payload
}

// Each request gets its own response deadline. The peer keeps reading while the
// first acknowledgement is in flight, so the same link model covers both builds.
async fn chain_peer(tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>, warm: bool) {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::time::{Instant as Tick, sleep_until};
    let rtt = if warm {
        Duration::ZERO
    } else {
        Duration::from_millis(12)
    };
    let mut tls = BufReader::new(tls);
    let mut prefix = [0; 34];
    tls.read_exact(&mut prefix).await.unwrap();
    let pad = u16::from_be_bytes([prefix[32], prefix[33]]);
    tls.read_exact(&mut vec![0; usize::from(pad)])
        .await
        .unwrap();
    frame(&mut tls, FrameCommand::Settings).await;
    // Unused sessions on older builds are closed on the next reset. No stream
    // was opened in that case. Validate every frame once a stream starts.
    if warm && !matches!(tls.fill_buf().await, Ok([_, ..])) {
        return;
    }
    assert_eq!(frame(&mut tls, FrameCommand::Syn).await, Vec::<u8>::new());
    let mut hop = Vec::new();
    SocksTarget::from_host_port("hop.bench.example", 1080)
        .unwrap()
        .encode_wire(&mut hop);
    assert_eq!(frame(&mut tls, FrameCommand::Psh).await, hop);
    let (mut reader, mut writer) = tokio::io::split(tls);
    let (tx, mut rx) =
        tokio::sync::mpsc::unbounded_channel::<(Tick, FrameCommand, &'static [u8])>();
    let send = tokio::spawn(async move {
        while let Some((at, cmd, body)) = rx.recv().await {
            if !rtt.is_zero() {
                sleep_until(at).await;
            }
            let mut reply = Vec::new();
            encode_frame(cmd, 1, body, &mut reply);
            writer.write_all(&reply).await.unwrap();
            writer.flush().await.unwrap();
        }
    });
    tx.send((Tick::now() + rtt, FrameCommand::SynAck, &[]))
        .unwrap();
    assert_eq!(frame(&mut reader, FrameCommand::Psh).await, [5, 1, 2]);
    tx.send((Tick::now() + rtt, FrameCommand::Psh, &[5, 2]))
        .unwrap();
    let auth = frame(&mut reader, FrameCommand::Psh).await;
    let password = loopback::ephemeral_password().as_bytes();
    assert_eq!(auth.len(), password.len() + 4);
    assert_eq!(
        &auth[..4],
        &[1, 1, b'a', u8::try_from(password.len()).unwrap()]
    );
    assert!(&auth[4..] == password);
    tx.send((Tick::now() + rtt, FrameCommand::Psh, &[1, 0]))
        .unwrap();
    let mut request = vec![5, 1, 0];
    SocksTarget::from_host_port("target.bench.example", 443)
        .unwrap()
        .encode_wire(&mut request);
    assert_eq!(frame(&mut reader, FrameCommand::Psh).await, request);
    tx.send((
        Tick::now() + rtt,
        FrameCommand::Psh,
        &[5, 0, 0, 1, 127, 0, 0, 1, 4, 56],
    ))
    .unwrap();
    assert_eq!(frame(&mut reader, FrameCommand::Psh).await, MARKER);
    tx.send((Tick::now() + rtt, FrameCommand::Psh, b"y"))
        .unwrap();
    drop(tx);
    send.await.unwrap();
}

const MARKER: &[u8] = b"loopback-request";

// A synthetic handshake record, with no application bytes.
const WARM_MARKER: &[u8] = &[22, 3, 3, 0, 4, 1, 0, 0, 0];

struct Phases {
    dial: Duration,
    reply: Duration,
    acquire: Duration,
    write: Duration,
}

async fn request(router: &Arc<TunnelRouter>, target: &SocksTarget, marker: &[u8]) -> Phases {
    let at = Instant::now();
    let mut trace = lave_runtime::FlowWaterfallTrace::new_at_accept();
    let (out, _, sent) = router
        .dial_tcp_with_trace(target, None, marker, &mut trace)
        .await
        .unwrap();
    let after_dial = Instant::now();
    let dial = after_dial.duration_since(at);
    assert!(sent || (marker == MARKER && matches!(out, EgressTcpStream::AnyTls { .. })));
    // Take the timestamp before dropping the connection and its buffers.
    let received = |byte| (byte, after_dial.elapsed());
    let (byte, reply) = match out {
        EgressTcpStream::Trojan { mut stream, .. } => received(stream.read_u8().await.unwrap()),
        EgressTcpStream::AnyTlsOwned { session, .. } => {
            let (mut reader, _writer) = session.into_split_legacy();
            received(reader.read_chunk().await.unwrap().unwrap()[0])
        }
        EgressTcpStream::AnyTls {
            mut reader, writer, ..
        } => {
            if !sent {
                writer.write_payload(marker).await.unwrap();
            }
            received(reader.read_chunk().await.unwrap().unwrap()[0])
        }
        _ => panic!("unexpected route"),
    };
    assert_eq!(byte, b'y');
    let acquired = trace.session_acquired_us.unwrap_or_default();
    Phases {
        dial,
        reply,
        acquire: Duration::from_micros(
            acquired.saturating_sub(trace.decision_end_us.unwrap_or_default()),
        ),
        write: Duration::from_micros(
            trace
                .stream_open_sent_us
                .unwrap_or_default()
                .saturating_sub(acquired),
        ),
    }
}

async fn cold_proxy(kind: &'static str, addr: SocketAddr, count: &AtomicUsize) {
    let (port, pin) = tls_peer(kind).await;
    let target = SocksTarget {
        address: Address::Domain(Domain::parse("target.bench.example").unwrap()),
        port: 443,
    };
    let chain = kind == "anytls-chain";
    for dual in [false, true] {
        if chain && dual {
            break;
        }
        let mut nodes = vec![json!({
            "name":"loop","type":if chain {"anytls"} else {kind},
            "server":if chain {"127.0.0.1"} else {"slow.bench.example"},"port":port,
            "password":loopback::ephemeral_password(),"sni":"loop.test","alpn":["h2"],"fingerprint":pin
        })];
        if chain {
            nodes.push(
                json!({"name":"hop","type":"socks5","server":"hop.bench.example","port":1080,
            "dialer-proxy":"loop","username":"a","password":loopback::ephemeral_password()}),
            );
        }
        let spec = json!({
            "version":1,"sourceSHA256":"bench", "nodes":nodes,
            "groups":[],"rules":[{"target":if chain {"hop"} else {"loop"},"atoms":[]}],
            "providers":{},"geo":{},"settings":settings(addr, dual)
        });
        let profile = CompiledRoutingProfile::from_json_bytes(spec.to_string().as_bytes()).unwrap();
        let router = Arc::new(
            TunnelRouter::new(
                Arc::new(profile),
                TunnelRouterOptions {
                    mode: "rule".into(),
                    tide_geoip_accel: false,
                    tide_warm_pool: false,
                    // Disable legacy AnyTLS replenishment too, so every sample is cold.
                    has_probe_memory_headroom: Some(Arc::new(|| false)),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );
        let mut times = Vec::new();
        let queries = count.load(Relaxed);
        let start = Instant::now();
        let n = if chain { 40 } else { 100 };
        for _ in 0..n {
            router.dns.clear_cache_sync();
            let sample = timeout(Duration::from_secs(3), request(&router, &target, MARKER))
                .await
                .unwrap();
            times.push((sample.dial + sample.reply).as_nanos());
        }
        let extra = count.load(Relaxed) - queries;
        let family = if dual { "dual" } else { "v4" };
        report(&format!("{kind}-{family}"), times, start.elapsed(), extra);
        assert_eq!(
            extra,
            if chain {
                0
            } else if dual {
                2 * n
            } else {
                n
            }
        );
    }
}

async fn warm_router(addr: SocketAddr, kind: &str, owned: bool, chain: bool) -> Arc<TunnelRouter> {
    let (port, pin) = tls_peer(if chain {
        "warm-chain"
    } else if kind == "anytls" {
        "warm-anytls"
    } else {
        "warm-trojan"
    })
    .await;
    let mut nodes = vec![json!({"name":"loop","type":kind,
    "server":if chain {"entry.bench.example"} else {"127.0.0.1"},"port":port,
    "sni":"loop.test","password":loopback::ephemeral_password(),"alpn":["h2"],"fingerprint":pin})];
    if chain {
        nodes.push(
            json!({"name":"hop","type":"socks5","server":"hop.bench.example","port":1080,
        "dialer-proxy":"loop","username":"a","password":loopback::ephemeral_password()}),
        );
    }
    let spec = json!({"version":1,"sourceSHA256":"bench","nodes":nodes,
    "groups":[],"rules":[{"target":if chain {"hop"} else {"loop"},"atoms":[]}],
    "providers":{},"geo":{},"settings":settings(addr,false)});
    let profile = CompiledRoutingProfile::from_json_bytes(spec.to_string().as_bytes()).unwrap();
    Arc::new(
        TunnelRouter::new(
            Arc::new(profile),
            TunnelRouterOptions {
                mode: "rule".into(),
                tide_zero_alloc: owned,
                tide_geoip_accel: false,
                tide_warm_pool: true,
                has_probe_memory_headroom: Some(Arc::new(|| false)),
                ..TunnelRouterOptions::default()
            },
        )
        .unwrap(),
    )
}

// Each sample starts with exactly one fresh prewarmed TLS socket. The peer
// introduces a delay before accepting TLS, outside the measured fast path.
async fn warm_pool(addr: SocketAddr, count: &AtomicUsize) {
    use lave_runtime::{
        anytls_client::{AnyTlsNodeConfig, prewarm_anytls_session},
        trojan_client::TrojanNodeConfig,
    };
    const N: usize = 96;
    let settle = std::env::args().any(|arg| arg == "--settled");
    let ips = [Ipv4Addr::LOCALHOST.into()];
    let target = SocksTarget::from_host_port("target.bench.example", 443).unwrap();
    for (kind, owned, label) in [
        ("anytls", false, "warm-split"),
        ("anytls", true, "warm-owned"),
        ("trojan", true, "warm-trojan"),
        ("anytls", false, "warm-chain"),
    ] {
        let chain = label == "warm-chain";
        let router = warm_router(addr, kind, owned, chain).await;
        let node = &router.profile.nodes["loop"];
        let any = (kind == "anytls").then(|| AnyTlsNodeConfig::from_profile_node(node).unwrap());
        let trojan = (kind == "trojan").then(|| TrojanNodeConfig::from_profile_node(node).unwrap());
        let queries = count.load(Relaxed);
        let mut times = Vec::with_capacity(N);
        let mut phases = Vec::with_capacity(N);
        let mut elapsed = Duration::ZERO;
        for _ in 0..N {
            if chain {
                router.dns.clear_cache_sync();
            }
            if let Some(ref node) = any {
                router.anytls_pool.clear();
                prewarm_anytls_session(node, &ips, &router.anytls_pool)
                    .await
                    .unwrap();
                assert_eq!(router.anytls_pool.len_for("loop"), 1);
            }
            if let Some(ref node) = trojan {
                router.trojan_pool.clear();
                router
                    .trojan_pool
                    .prewarm_one("loop", node, &ips)
                    .await
                    .unwrap();
                assert_eq!(router.trojan_pool.len_for("loop"), 1);
            }
            if settle {
                sleep(Duration::from_millis(20)).await;
            }
            let sample = timeout(
                Duration::from_secs(3),
                request(&router, &target, if chain { MARKER } else { WARM_MARKER }),
            )
            .await
            .unwrap();
            let took = sample.dial + sample.reply;
            elapsed += took;
            times.push(took.as_nanos());
            phases.push(sample);
        }
        let hits = if any.is_some() {
            router.anytls_pool.snapshot().hits
        } else {
            router.trojan_pool.counters().0
        };
        let extra = count.load(Relaxed) - queries;
        assert_eq!(extra, if chain { N - hits as usize } else { 0 });
        report(label, times, elapsed, extra);
        println!("{label}-checkouts n={N} hits={hits}");
        let stage = |name: &str, get: fn(&Phases) -> Duration| {
            let timings = phases.iter().map(|s| get(s).as_nanos()).collect();
            report(
                &format!("{label}-{name}"),
                timings,
                phases.iter().map(get).sum(),
                0,
            );
        };
        stage("dial", |s| s.dial);
        stage("reply", |s| s.reply);
        // Both versions capture distinct acquisition and write timestamps only
        // for these AnyTLS paths. The oldest chain has no intermediate trace.
        if any.is_some() && !chain {
            stage("acquire", |s| s.acquire);
            stage("write", |s| s.write);
        }
        router.stop();
    }
}

fn fake_ip_hits() {
    let pool = lave_core::packet::FakeIpPool::new(4096);
    let names: Vec<_> = (0..2048)
        .map(|i| format!("host-{i}.bench.example"))
        .collect();
    let ips: Vec<_> = names.iter().map(|name| pool.allocate(name)).collect();
    let mut times = Vec::with_capacity(131_072);
    let start = Instant::now();
    for i in 0..131_072 {
        let index = i % names.len();
        let t = Instant::now();
        let ip = pool.allocate(&names[index]);
        let name = pool.lookup(ip.into()).unwrap();
        times.push(t.elapsed().as_nanos());
        assert_eq!(ip, ips[index]);
        assert_eq!(name, names[index]);
    }
    report("fake-ip-roundtrip", times, start.elapsed(), 0);
}

#[cfg(feature = "perf-probe")]
async fn route_hits(addr: SocketAddr) {
    use lave_core::profile::NetworkKind;
    use std::mem::size_of_val as state;
    let spec = json!({"version":1, "sourceSHA256":"bench", "nodes":[], "groups":[],
        "rules":[{"target":"DIRECT","atoms":[]}], "providers":{}, "geo":{}, "settings":settings(addr,false)});
    let profile = CompiledRoutingProfile::from_json_bytes(spec.to_string().as_bytes()).unwrap();
    let router = Arc::new(
        TunnelRouter::new(
            Arc::new(profile),
            TunnelRouterOptions {
                mode: "rule".into(),
                tide_geoip_accel: false,
                wrl_rules: Some(
                    "version 1\nrule suffix(bench.example) -> direct\nrule default -> reject"
                        .into(),
                ),
                ..TunnelRouterOptions::default()
            },
        )
        .unwrap(),
    );
    let targets: Vec<_> = (0..512)
        .map(|i| SocksTarget {
            address: Address::Domain(Domain::parse(&format!("h{i}.bench.example")).unwrap()),
            port: 443,
        })
        .collect();
    // Only the size of the future itself, before polling. No heap storage
    // owned indirectly, OS socket buffers or runtime scheduling are counted.
    let question = DnsRequest::build_query("h0.bench.example", 1, 123).unwrap();
    let host = question.name.as_str();
    let dns = &router.dns;
    for (name, bytes) in [
        (
            "dns-reply",
            state(&dns.reply(&question.raw, DnsPurpose::Routing)),
        ),
        (
            "dns-preferred",
            state(&dns.preferred_address(host, DnsPurpose::Routing)),
        ),
        (
            "dns-resolve",
            state(&dns.resolve(host, DnsPurpose::Routing)),
        ),
        (
            "route-tcp",
            state(&router.route_decision_probe(&targets[0], None, NetworkKind::Tcp)),
        ),
        (
            "dial-tcp",
            state(&router.dial_tcp_with_early(&targets[0], None, &[])),
        ),
        ("route-udp", state(&router.resolve_udp_egress(&targets[0]))),
    ] {
        println!("state-{name} n=1 bytes={bytes}");
    }
    for sniff in [false, true] {
        let mut times = Vec::with_capacity(131_072);
        let start = Instant::now();
        for i in 0..131_072 {
            let target = &targets[i % targets.len()];
            let Address::Domain(host) = &target.address else {
                unreachable!()
            };
            let t = Instant::now();
            let (exit, source) = router
                .route_decision_probe(target, sniff.then_some(host.as_str()), NetworkKind::Tcp)
                .await
                .unwrap();
            times.push(t.elapsed().as_nanos());
            assert_eq!(exit, "DIRECT");
            assert_eq!(source, "wrl");
        }
        report(
            if sniff { "route-sni" } else { "route-host" },
            times,
            start.elapsed(),
            0,
        );
    }
}

// Fixed clock and seed exercise both the sticky table under churn and
// deterministic selection. Compare the decision signatures across revisions.
fn smart_model() {
    use lave_runtime::SmartRouteEngine;
    use std::collections::HashMap;
    let nodes: Vec<_> = (0..64).map(|i| format!("Tokyo node {i:02}")).collect();
    let hints = HashMap::new();
    let epoch = Instant::now();
    let hosts: Vec<_> = (0..32_768)
        .map(|i| format!("api.service{i}.example"))
        .collect();
    for (name, stride) in [("smart-sticky", 64), ("smart-churn", hosts.len())] {
        let model = SmartRouteEngine::new_with_seed(713);
        for (i, node) in nodes.iter().enumerate() {
            model.observe_flow_at(
                node,
                Some(f32::from((i % 9) as u8) + 47.0),
                5000,
                0.1,
                true,
                1000,
                12,
            );
        }
        let mut times = Vec::with_capacity(hosts.len());
        let mut signature = 0u64;
        let start = Instant::now();
        for i in 0..hosts.len() {
            let now = epoch + Duration::from_micros(i as u64);
            let t = Instant::now();
            let d = model
                .select_node_at(
                    "Auto",
                    &nodes,
                    &hints,
                    None,
                    &hosts[i % stride],
                    false,
                    now,
                    1001,
                    12,
                )
                .unwrap();
            times.push(t.elapsed().as_nanos());
            for byte in d.node.bytes().chain(d.reason.bytes()) {
                signature = signature.wrapping_mul(31).wrapping_add(u64::from(byte));
            }
        }
        report(name, times, start.elapsed(), 0);
        println!("{name}-decisions n={} digest={signature}", hosts.len());
    }
}

// Exercise TunnelRouter with an immutable group and no probe URL.
#[cfg(feature = "perf-probe")]
async fn smart_router(addr: SocketAddr) {
    use lave_core::profile::NetworkKind;
    let names: Vec<_> = (0..64).map(|i| format!("JP-local-{i:02}")).collect();
    let nodes: Vec<_> = names
        .iter()
        .map(|name| {
            json!({"name":name,"type":"trojan",
        "server":"127.0.0.1","port":443,"password":loopback::ephemeral_password(),"sni":"loop.test"})
        })
        .collect();
    let spec = json!({"version":1,"sourceSHA256":"bench","nodes":nodes,
        "groups":[{"name":"Auto","type":"url-test","proxies":names}],
        "rules":[{"target":"Auto","atoms":[]}],"providers":{}, "geo":{}, "settings":settings(addr,false)});
    let profile = CompiledRoutingProfile::from_json_bytes(spec.to_string().as_bytes()).unwrap();
    let router = Arc::new(
        TunnelRouter::new(
            Arc::new(profile),
            TunnelRouterOptions {
                mode: "rule".into(),
                tide_smart_route: true,
                tide_geoip_accel: false,
                has_probe_memory_headroom: Some(Arc::new(|| false)),
                ..TunnelRouterOptions::default()
            },
        )
        .unwrap(),
    );
    let target = SocksTarget::from_host_port("api.sticky.example", 443).unwrap();
    let mut times = Vec::with_capacity(32_768);
    let start = Instant::now();
    for _ in 0..32_768 {
        let t = Instant::now();
        let (exit, _) = router
            .route_decision_probe(&target, None, NetworkKind::Tcp)
            .await
            .unwrap();
        times.push(t.elapsed().as_nanos());
        assert!(exit.starts_with("JP-local-"));
    }
    report("smart-route-64", times, start.elapsed(), 0);
    router.stop();
}

#[tokio::main(worker_threads = 4)]
async fn main() {
    let (addr, count) = resolver().await;
    if std::env::args().any(|arg| arg == "--pool-only") {
        warm_pool(addr, &count).await;
        return;
    }
    if std::env::args().any(|arg| arg == "--chain-only") {
        cold_proxy("anytls-chain", addr, &count).await;
        return;
    }
    smart_model();
    #[cfg(feature = "perf-probe")]
    smart_router(addr).await;
    assert_eq!(count.load(Relaxed), 0);
    if std::env::args().any(|arg| arg == "--smart-only") {
        return;
    }
    fake_ip_hits();
    #[cfg(feature = "perf-probe")]
    route_hits(addr).await;
    dns_hits(addr, &count).await;
    dns_wire(addr, &count).await;
    if std::env::args().any(|arg| arg == "--cache-only") {
        return;
    }
    warm_pool(addr, &count).await;
    for kind in ["trojan", "anytls", "anytls-chain"] {
        cold_proxy(kind, addr, &count).await;
    }
}
