//! AUDIT M6: subscription downloads go through the local mixed proxy, whose DIRECT dial resolves
//! the host itself. The fetcher's SSRF guard only looked at literal addresses and reserved names,
//! so a public-looking host name resolving to a private address (or rebinding to one) reached
//! LAN and loopback services.

use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use lave_core::dns::DnsRequest;
use lave_core::profile::CompiledRoutingProfile;
use lave_openwrt::fetch::{Route, fetch};
use lave_openwrt::mixed_proxy::{DataPlaneStats, MixedProxyServer};
use lave_runtime::{TunnelRouter, TunnelRouterOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// Answers every A query with `127.0.0.1` (a hostile public domain pointing at loopback).
async fn spawn_loopback_dns() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let Ok(req) = DnsRequest::parse_wire(&buf[..n]) else {
                continue;
            };
            let reply = if req.qtype == 1 {
                req.build_response(&[(&[127, 0, 0, 1][..], 60)], 0)
            } else {
                req.build_response(&[], 0)
            };
            let _ = sock.send_to(&reply, peer).await;
        }
    });
    addr
}

/// A loopback-only HTTP service standing in for a LAN device's admin page.
async fn spawn_private_http() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 2048];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nprivate")
                    .await;
            });
        }
    });
    addr
}

async fn start_proxy(dns: SocketAddr) -> MixedProxyServer {
    let json = format!(
        r#"{{
            "version": 1, "sourceSHA256": "audit-fetch-ssrf", "nodes": [], "groups": [],
            "rules": [{{"target": "DIRECT", "atoms": []}}],
            "providers": {{}}, "geo": {{}},
            "settings": {{ "dns": {{ "enable": true, "enhanced-mode": "fake-ip",
                "nameserver": ["udp://{dns}"], "default-nameserver": ["udp://{dns}"] }} }}
        }}"#
    );
    let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(json.as_bytes()).unwrap());
    let opts = TunnelRouterOptions {
        mode: "rules".into(),
        tide_geoip_accel: false,
        ..TunnelRouterOptions::default()
    };
    let router = Arc::new(TunnelRouter::new(profile, opts).unwrap());
    MixedProxyServer::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ArcSwap::from(router)),
        Arc::new(DataPlaneStats::new(false)),
        16,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn audit_proxied_fetch_must_not_reach_private_addresses_via_host_names() {
    let dns = spawn_loopback_dns().await;
    let private = spawn_private_http().await;
    let proxy = start_proxy(dns).await;
    let url = format!("http://subscription.example:{}/sub", private.port());

    let guarded = Route {
        proxy: Some(proxy.local_addr()),
        ..Route::default()
    };
    let blocked = fetch(&url, &guarded, 1 << 20).await;

    // Control: with the explicit (test-only) opt-in the same path does reach the service.
    let opted_in = Route {
        proxy: Some(proxy.local_addr()),
        allow_private_addrs: true,
        ..Route::default()
    };
    let reached = fetch(&url, &opted_in, 1 << 20).await;
    proxy.stop().await;

    assert!(
        blocked.is_err(),
        "fetch reached a loopback service through a host name: {:?}",
        blocked.map(|f| String::from_utf8_lossy(&f.body).into_owned())
    );
    assert_eq!(reached.expect("opt-in fetch").body, b"private");
}
