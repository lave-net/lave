//! Reproducible first-byte benchmark with an in-process resolver and TCP echo.
//! All endpoints use loopback. No production profiles or interfaces are needed.
//! From `Rust/`, run `cargo run -p lave-runtime --release --no-default-features --example direct_latency`.

use lave_core::{
    dns::DnsRequest,
    domain::Domain,
    profile::CompiledRoutingProfile,
    socks::{Address, SocksTarget},
};
use lave_runtime::{DnsPurpose, EgressTcpStream, RuntimeDns, TunnelRouter, TunnelRouterOptions};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::sleep,
};

use serde_json::json;

fn report(name: &str, mut times: Vec<u128>, queries: usize) {
    times.sort_unstable();
    println!(
        "{name} n={} p50={}us p95={}us queries={queries}",
        times.len(),
        times[times.len() / 2],
        times[times.len() * 95 / 100]
    );
}

/// A cached A can win and complete the echo before the task serving the last
/// AAAA datagram is scheduled. Count that work outside the timed interval.
async fn count_queries(counter: &AtomicUsize, old: usize, expected: usize) -> usize {
    let received = || counter.load(Relaxed) - old;
    if received() < expected {
        tokio::time::timeout(Duration::from_millis(500), async {
            while received() < expected {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("resolver did not receive every query");
    }
    let actual = received();
    assert_eq!(actual, expected);
    actual
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let (dns_addr, counter) = start_resolver().await;
    if std::env::args().any(|arg| arg == "--family-cache") {
        cached_families(dns_addr, &counter).await;
        return;
    }
    let port = start_echo().await;
    run_probes(dns_addr, port, &counter).await;
}

async fn start_resolver() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let dns_addr = sock.local_addr().unwrap();
    let counter = Arc::new(AtomicUsize::new(0));
    let received = Arc::clone(&counter);
    tokio::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let q = DnsRequest::parse_wire(&buf[..n]).unwrap();
            received.fetch_add(1, Relaxed);
            let sender = Arc::clone(&sock);
            tokio::spawn(async move {
                let v6 = q.name.starts_with("v6");
                let both = q.name.starts_with("both.");
                // A and usable AAAA take 12 ms. Simulate an 85 ms AAAA NODATA
                // response on dual-stack requests with a reachable IPv4 service.
                let delay = if q.qtype == 28 && !v6 && !both {
                    85
                } else {
                    12
                };
                sleep(Duration::from_millis(delay)).await;
                let resp = match (q.qtype, v6) {
                    (1, false) => q.build_response(&[(&[127, 0, 0, 1], 120)], 0),
                    (28, _) if v6 || both => {
                        q.build_response(&[(&std::net::Ipv6Addr::LOCALHOST.octets(), 120)], 0)
                    }
                    _ => q.build_response(&[], 0),
                };
                sender.send_to(&resp, peer).await.unwrap();
            });
        }
    });
    (dns_addr, counter)
}

async fn start_echo() -> u16 {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = tcp.accept().await {
            tokio::spawn(async move {
                let b = c.read_u8().await.unwrap();
                c.write_u8(b).await.unwrap();
            });
        }
    });
    port
}

fn settings(dns_addr: std::net::SocketAddr, v6: bool) -> serde_json::Value {
    json!({
        "dns": {
            "enable": true, "ipv6": v6, "enhanced-mode": "redir-host",
            "nameserver": [format!("udp://{dns_addr}")],
            "default-nameserver": [format!("udp://{dns_addr}")]
        }
    })
}

/// Exercise IPv6-enabled address lookup after both families have been cached.
async fn cached_families(addr: std::net::SocketAddr, counter: &AtomicUsize) {
    let dns = Arc::new(
        RuntimeDns::from_settings(Some(&serde_json::from_value(settings(addr, true)).unwrap()))
            .unwrap(),
    );
    let host = "both.bench.example";
    for kind in [1, 28] {
        let q = DnsRequest::build_query(host, kind, 41).unwrap();
        let wire = dns.reply(&q.raw, DnsPurpose::Routing).await.unwrap();
        assert_eq!(q.parse_address_answer(&wire).unwrap().addresses.len(), 1);
    }
    let old = count_queries(counter, 0, 2).await;
    for all in [false, true] {
        let mut times = Vec::with_capacity(65_536);
        let start = Instant::now();
        for _ in 0..65_536 {
            let at = Instant::now();
            if all {
                let ips = dns.resolve(host, DnsPurpose::Routing).await.unwrap();
                times.push(at.elapsed().as_nanos());
                assert!(ips.len() == 2 && ips[0].is_ipv4() && ips[1].is_ipv6());
            } else {
                let first = dns
                    .preferred_address(host, DnsPurpose::Routing)
                    .await
                    .unwrap();
                times.push(at.elapsed().as_nanos());
                assert!(first.is_ipv4());
            }
        }
        let elapsed = start.elapsed().as_micros();
        let queries = count_queries(counter, old, 0).await;
        let n = times.len();
        times.sort_unstable();
        let name = if all {
            "dual-resolve"
        } else {
            "dual-preferred"
        };
        println!(
            "{name} n={n} p50_ns={} p95_ns={} p99_ns={} elapsed_us={elapsed} queries={queries}",
            times[n / 2],
            times[n * 95 / 100],
            times[n * 99 / 100]
        );
    }
}

async fn run_probes(dns_addr: std::net::SocketAddr, port: u16, counter: &AtomicUsize) {
    let dns = Arc::new(
        RuntimeDns::from_settings(Some(
            &serde_json::from_value(settings(dns_addr, true)).unwrap(),
        ))
        .unwrap(),
    );
    for warm in [false, true] {
        let mut times = Vec::new();
        let old = counter.load(Relaxed);
        for i in 0..25 {
            let host = format!("v6-{i}.bench.example");
            let t = Instant::now();
            let addr = dns
                .preferred_address(&host, DnsPurpose::Routing)
                .await
                .unwrap();
            assert!(addr.is_ipv6());
            times.push(t.elapsed().as_micros());
        }
        report(
            if warm { "cached-v6" } else { "cold-v6" },
            times,
            count_queries(counter, old, if warm { 0 } else { 50 }).await,
        );
    }
    for (tag, rule, v6) in [
        ("ip-direct", "ip(127.0.0.0/8)", false),
        ("geo-missing", "geo(CN)", false),
        ("domain", "suffix(bench.example)", false),
        ("dual", "suffix(bench.example)", true),
        ("dual-ip", "ip(127.0.0.0/8)", true),
    ] {
        let profile = json!({
            "version": 1, "sourceSHA256": "bench", "nodes": [], "groups": [],
            "rules": [{"target":"DIRECT","atoms":[]}],
            "providers": {}, "geo": {}, "settings": settings(dns_addr, v6)
        });
        let compiled = Arc::new(
            CompiledRoutingProfile::from_json_bytes(profile.to_string().as_bytes()).unwrap(),
        );
        let router = Arc::new(
            TunnelRouter::new(
                compiled,
                TunnelRouterOptions {
                    mode: "rule".into(),
                    // Exercise configured DNS only. Exclude domestic DoT and its cache.
                    tide_geoip_accel: false,
                    wrl_rules: Some(format!(
                        "version 1\nrule {rule} -> direct\nrule default -> direct"
                    )),
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );
        let mut times = Vec::new();
        let old = counter.load(Relaxed);
        for i in 0..32 {
            let target = SocksTarget {
                address: Address::Domain(Domain::parse(&format!("h{i}.bench.example")).unwrap()),
                port,
            };
            let t = Instant::now();
            let (stream, _) = router.dial_tcp(&target).await.unwrap();
            let EgressTcpStream::Direct { mut stream, .. } = stream else {
                panic!("expected a direct connection for {tag}")
            };
            stream.write_u8(71).await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 71);
            times.push(t.elapsed().as_micros());
        }
        let expected = times.len() * if v6 { 2 } else { 1 };
        report(tag, times, count_queries(counter, old, expected).await);
    }
}
