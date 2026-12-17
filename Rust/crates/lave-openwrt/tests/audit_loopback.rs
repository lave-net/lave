//! AUDIT: the LAN-facing mixed proxy (`0.0.0.0:7890` by default) dials loopback targets
//! DIRECT, so any LAN device can (1) reach the loopback-only control API, which ships
//! without an `api_secret`, and (2) make the proxy connect to itself in a loop until every
//! connection slot is gone. Both tests must fail on the vulnerable code.

use std::sync::atomic::Ordering;
use std::time::Duration;

use lave_openwrt::LaveDaemon;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

async fn read_some(sock: &mut TcpStream) -> String {
    let mut buf = vec![0u8; 8192];
    let mut out = Vec::new();
    let _ = timeout(Duration::from_secs(3), async {
        loop {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if out.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
    })
    .await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn audit_lan_client_must_not_reach_loopback_control_api_via_mixed_proxy() {
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    let api_port = daemon.api_server.local_addr().port();
    let mixed = daemon.mixed_server.as_ref().unwrap().local_addr();

    let mut sock = TcpStream::connect(mixed).await.unwrap();
    sock.write_all(format!("CONNECT 127.0.0.1:{api_port} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let connect_reply = read_some(&mut sock).await;
    let mut api_reply = String::new();
    if connect_reply.starts_with("HTTP/1.1 200") {
        sock.write_all(
            b"GET /api/v1/config HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        api_reply = read_some(&mut sock).await;
    }
    daemon.stop().await;
    assert!(
        !api_reply.starts_with("HTTP/1.1 200"),
        "LAN client reached the unauthenticated control API through the mixed proxy:\n\
         CONNECT -> {connect_reply:?}\nGET /api/v1/config -> {api_reply:?}"
    );
}

#[tokio::test]
async fn audit_mixed_proxy_must_not_dial_itself_in_a_loop() {
    use lave_openwrt::mixed_proxy::{DataPlaneStats, MixedProxyServer};
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    // A dedicated proxy instance (fresh counters, 64 slots) sharing the demo router.
    let stats = std::sync::Arc::new(DataPlaneStats::new(false));
    let proxy = MixedProxyServer::start(
        "127.0.0.1:0".parse().unwrap(),
        std::sync::Arc::clone(&daemon.ctx.router),
        std::sync::Arc::clone(&stats),
        64,
    )
    .await
    .unwrap();
    let mixed = proxy.local_addr();

    let mut sock = TcpStream::connect(mixed).await.unwrap();
    sock.write_all(
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", mixed.port()).as_bytes(),
    )
    .await
    .unwrap();
    // Sample from a dedicated OS thread so the reading is not starved by the runtime.
    let sampler_stats = std::sync::Arc::clone(&stats);
    let sampler = std::thread::spawn(move || {
        let mut peak = 0;
        let until = std::time::Instant::now() + Duration::from_millis(1500);
        while std::time::Instant::now() < until {
            peak = peak.max(sampler_stats.active_tcp.load(Ordering::Relaxed));
            std::thread::sleep(Duration::from_micros(200));
        }
        peak
    });
    let reply = read_some(&mut sock).await;
    let peak = tokio::task::spawn_blocking(move || sampler.join().unwrap())
        .await
        .unwrap();
    eprintln!("self-loop peak={peak} reply={reply:?}");
    drop(sock);
    proxy.stop().await;
    daemon.stop().await;
    assert!(
        peak <= 2,
        "one 40-byte request made the proxy recurse into itself: {peak} live proxy connections"
    );
}

/// The host's own non-loopback address, standing in for a LAN peer (no packet is sent).
fn lan_ip() -> Option<std::net::IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:9").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// Control API bound to a LAN address (plus its companion loopback listener), with a secret.
async fn start_lan_api(daemon: &LaveDaemon, ip: std::net::IpAddr) -> lave_openwrt::api::ApiServer {
    daemon.ctx.config.lock().unwrap().api_secret = "a".repeat(32);
    lave_openwrt::api::ApiServer::start(
        std::net::SocketAddr::new(ip, 0),
        std::sync::Arc::clone(&daemon.ctx),
    )
    .await
    .expect("bind API on LAN address")
}

/// Idle LAN sockets (no request bytes) used to exhaust the control API's shared slots for up to
/// the 15 s request timeout, so the watchdog's loopback `laved health` probe failed and, after 3
/// misses, released the LAN takeover (whole-home traffic bypasses the proxy).
#[tokio::test]
async fn audit_idle_sockets_must_not_starve_control_api_health() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback address on this host");
        return;
    };
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    let api = start_lan_api(&daemon, ip).await;
    let lan_addr = api.local_addr();
    let mut idle = Vec::new();
    for _ in 0..80 {
        if let Ok(s) = TcpStream::connect(lan_addr).await {
            idle.push(s);
        }
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let loopback = std::net::SocketAddr::from(([127, 0, 0, 1], lan_addr.port()));
    let mut probe = TcpStream::connect(loopback).await.unwrap();
    let _ = probe
        .write_all(b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await;
    let reply = read_some(&mut probe).await;
    drop(idle);
    api.stop().await;
    daemon.stop().await;
    assert!(
        reply.starts_with("HTTP/1.1 200"),
        "health probe starved by idle LAN sockets: {reply:?}"
    );
}

/// An unauthenticated request announcing a large body is refused without waiting for (and
/// buffering) the body.
#[tokio::test]
async fn audit_unauthenticated_request_body_is_not_read() {
    let Some(ip) = lan_ip() else {
        eprintln!("skipped: no non-loopback address on this host");
        return;
    };
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    let api = start_lan_api(&daemon, ip).await;
    let mut sock = TcpStream::connect(api.local_addr()).await.unwrap();
    let _ = sock
        .write_all(
            b"POST /api/v1/subscription/convert HTTP/1.1\r\nHost: 127.0.0.1\r\n\
              Authorization: Bearer wrong\r\nContent-Type: application/json\r\n\
              Content-Length: 8000000\r\n\r\n",
        )
        .await;
    let reply = read_some(&mut sock).await;
    api.stop().await;
    daemon.stop().await;
    assert!(
        reply.starts_with("HTTP/1.1 401"),
        "server waited for the body of an unauthenticated request: {reply:?}"
    );
}
