//! AUDIT H1/H2: a LAN client must never make a DIRECT dial land on this host, including via a
//! Fake-IP whose domain resolves to `127.0.0.1` (the TPROXY route), while loopback-origin
//! clients keep reaching local services.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use lave_core::dns::DnsRequest;
use lave_core::profile::CompiledRoutingProfile;
use lave_core::socks::{Address, SocksTarget};
use lave_runtime::{FlowWaterfallTrace, RuntimeError, TunnelRouter, TunnelRouterOptions};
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

async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 || s.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

fn direct_router(dns: SocketAddr) -> Arc<TunnelRouter> {
    let json = format!(
        r#"{{
            "version": 1, "sourceSHA256": "audit-local-guard", "nodes": [], "groups": [],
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
    Arc::new(TunnelRouter::new(profile, opts).unwrap())
}

#[tokio::test]
async fn lan_client_fake_ip_resolving_to_loopback_is_refused_but_local_client_is_not() {
    let dns = spawn_loopback_dns().await;
    let echo = spawn_echo().await;
    let router = direct_router(dns);
    let fake = router.fake_ip.allocate("loopback-trap.example");
    let target = SocksTarget {
        address: Address::Ipv4(fake),
        port: echo.port(),
    };
    let lan_client = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));

    let mut trace = FlowWaterfallTrace::new_at_accept();
    let lan = router
        .dial_tcp_with_trace_for_client(&target, None, b"", &mut trace, lan_client)
        .await;
    assert!(
        matches!(lan, Err(RuntimeError::Rejected)),
        "LAN client reached 127.0.0.1 through a Fake-IP domain: {:?}",
        lan.as_ref().map(|_| ())
    );
    let udp = router
        .resolve_udp_egress_for_client(&target, lan_client)
        .await;
    assert!(matches!(udp, Err(RuntimeError::Rejected)));

    let mut trace = FlowWaterfallTrace::new_at_accept();
    let local = router
        .dial_tcp_with_trace_for_client(
            &target,
            None,
            b"",
            &mut trace,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        )
        .await;
    assert!(
        local.is_ok(),
        "loopback-origin clients keep reaching local services"
    );
    router.stop();
}
