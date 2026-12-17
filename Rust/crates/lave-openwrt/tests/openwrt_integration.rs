use std::net::{Ipv4Addr, SocketAddr};

use lave_core::dns::DnsRequest;
use lave_core::packet::FakeIpPool;
use lave_openwrt::LaveDaemon;
use lave_openwrt::config::{AclMode, DnsMode, Ipv6Mode, ProxyMode, RouterConfig, RouterTopology};
use lave_openwrt::nftables::{CnIpSets, generate_nftables_ruleset, render_ip_route_commands};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[tokio::test]
async fn api_keeps_pipelined_responses_intact_through_final_close() {
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .unwrap();
    let addr = daemon.api_server.local_addr();
    for half_close in [false, true] {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                b"GET /atlas.json HTTP/1.1\r\nHost: localhost\r\n\r\n\
              GET /atlas.webp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        if half_close {
            client.shutdown().await.unwrap();
        }
        let mut data = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_end(&mut data),
        )
        .await
        .unwrap()
        .unwrap();
        let mut rest = data.as_slice();
        for (conn, bytes) in [
            ("keep-alive", include_bytes!("../src/atlas.json").as_slice()),
            ("close", include_bytes!("../src/atlas.webp").as_slice()),
        ] {
            let end = rest.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let head = std::str::from_utf8(&rest[..end]).unwrap();
            assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(head.contains(&format!("\r\nConnection: {conn}\r\n")));
            assert!(head.contains(&format!("\r\nContent-Length: {}\r\n", bytes.len())));
            rest = rest[end..]
                .strip_prefix(bytes)
                .expect("complete asset bytes");
        }
        assert_eq!(rest, b"");
    }
    daemon.stop().await;
}

fn build_dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    pkt
}

async fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect api");
    let body_bytes = body.unwrap_or("").as_bytes();
    let auth = token.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body_bytes.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await.unwrap();
    }
    stream.flush().await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body_part.to_owned())
}

/// nft rejects `redirect to :p` / `tproxy ... to :p` unless the same rule matches the transport
/// protocol ("transport protocol mapping is only valid after transport protocol match").
#[test]
fn every_port_mapping_carries_a_transport_match() {
    for proxy_mode in [ProxyMode::Tproxy, ProxyMode::Redirect, ProxyMode::Tun] {
        for dns_mode in [
            DnsMode::Dnsmasq,
            DnsMode::NftHijack,
            DnsMode::MosdnsCoop,
            DnsMode::Disabled,
        ] {
            for proxy_router_self in [false, true] {
                let cfg = RouterConfig {
                    proxy_mode,
                    dns_mode,
                    proxy_router_self,
                    ..RouterConfig::default()
                };
                let nft = generate_nftables_ruleset(&cfg, &CnIpSets::default());
                for line in nft.lines().filter(|l| l.contains(" to :")) {
                    assert!(
                        line.contains("l4proto")
                            || line.contains("tcp dport")
                            || line.contains("th dport"),
                        "{proxy_mode:?}/{dns_mode:?}: `{}` lacks a transport match",
                        line.trim()
                    );
                }
            }
        }
    }
}

#[test]
fn dnsmasq_mode_hijacks_public_dns_but_not_lan_resolvers() {
    let cfg = RouterConfig::default();
    assert_eq!(cfg.dns_mode, DnsMode::Dnsmasq);
    let nft = generate_nftables_ruleset(&cfg, &CnIpSets::default());
    let chain = nft
        .split("chain dns_hijack {")
        .nth(1)
        .and_then(|c| c.split("\n    }").next())
        .expect("dnsmasq mode must hijack public DNS");
    assert!(chain.contains("type nat hook prerouting"));
    assert!(chain.contains("iifname != { \"br-lan\" } return"));
    assert!(
        chain.contains("192.168.0.0/16"),
        "LAN resolvers stay reachable"
    );
    assert!(chain.contains("fib daddr type local return"));
    assert!(chain.trim_end().ends_with("redirect to :53"));

    let mixed = RouterConfig {
        proxy_mode: ProxyMode::Mixed,
        ..RouterConfig::default()
    };
    assert!(!generate_nftables_ruleset(&mixed, &CnIpSets::default()).contains("dns_hijack"));
}

#[test]
fn nftables_generator_covers_tproxy_side_router_mosdns_acl_and_sanitization() {
    let mut cfg = RouterConfig {
        proxy_mode: ProxyMode::Tproxy,
        topology: RouterTopology::SideRouter,
        ipv6_mode: Ipv6Mode::DualStack,
        dns_mode: DnsMode::MosdnsCoop,
        acl_mode: AclMode::Blocklist,
        acl_ips: vec![
            "192.168.1.50".to_owned(),
            "192.168.1.0/24; drop".to_owned(), // injection attempt MUST be stripped!
            "fd00::10/128".to_owned(),
        ],
        acl_macs: vec!["AA:BB:CC:DD:EE:FF".to_owned(), "not-a-mac".to_owned()],
        common_ports_only: true,
        ..RouterConfig::default()
    };
    let cn = CnIpSets {
        ipv4: vec!["1.0.1.0/24".to_owned(), "223.5.5.0/24".to_owned()],
        ipv6: vec!["2400:3200::/32".to_owned()],
    };

    let ruleset = generate_nftables_ruleset(&cfg, &cn);
    assert!(ruleset.contains("table inet lave"));
    assert!(ruleset.contains("flush table inet lave"));
    assert!(!ruleset.contains("fw4"), "must stay isolated from fw4");
    assert!(
        ruleset.contains("meta mark & 0x0000ffff == 0x162 return"),
        "must bypass daemon SO_MARK with 16-bit bitfield mask"
    );
    assert!(
        ruleset.contains("100.64.0.0/10"),
        "must bypass Tailscale/CGNAT"
    );
    assert!(
        ruleset.contains("\"docker*\""),
        "must bypass Docker interfaces"
    );
    assert!(
        ruleset.contains("chain side_router_nat"),
        "side_router must emit LAN masquerade"
    );
    assert!(
        !ruleset.contains("chain dns_hijack"),
        "MosDNS coop must NOT hijack port 53"
    );
    assert!(ruleset.contains("192.168.1.50/32"));
    assert!(
        !ruleset.contains("; drop"),
        "sanitization must drop invalid CIDRs"
    );
    assert!(ruleset.contains("aa:bb:cc:dd:ee:ff"));
    assert!(ruleset.contains("set cn_ipv4"));
    assert!(ruleset.contains("set cn_ipv6"));
    // Uses `tproxy ip6 to :7895` (NOT `[::1]`/`127.0.0.1`) to avoid OpenWrt `route_localnet=0` drops!
    assert!(ruleset.contains("tproxy ip6 to :7895"));
    assert!(!ruleset.contains("tproxy ip to 127.0.0.1:"));

    // Router-self packets re-routed on `lo` MUST be intercepted before `fib daddr type`
    let pre_pos = ruleset.find("chain prerouting_tproxy").unwrap();
    let pre_slice = &ruleset[pre_pos..];
    assert!(
        pre_slice
            .find("iifname \"lo\" meta mark & 0x0000ffff == 0x161")
            .unwrap()
            < pre_slice.find("fib daddr type").unwrap(),
        "router-self lo mark rule must precede fib check"
    );
    assert!(ruleset.contains("th sport @local_service_ports return"));

    // Fake-IP interception MUST appear before reserved/CN bypasses inside tproxy_dispatch!
    let disp_pos = ruleset.find("chain tproxy_dispatch").unwrap();
    let disp_slice = &ruleset[disp_pos..];
    assert!(
        disp_slice.find("ip daddr 198.19.0.0/16").unwrap()
            < disp_slice.find("ip daddr @reserved_ipv4 return").unwrap(),
        "Fake-IP must be intercepted before private/CN bypass"
    );
    // And Fake-IP MUST precede ACL `ip saddr @acl_ipv4 return` in prerouting_tproxy so
    // ACL-bypassed LAN hosts never blackhole shared-dnsmasq Fake-IPs!
    assert!(
        pre_slice
            .find("ip daddr 198.19.0.0/16 meta l4proto { tcp, udp } tproxy ip to :7895")
            .unwrap()
            < pre_slice.find("ip saddr @acl_ipv4 return").unwrap(),
        "Fake-IP must precede ACL gating in prerouting_tproxy"
    );

    // Allowlist mode MUST use terminal `goto tproxy_dispatch` (NOT falling through to `return`!)
    cfg.acl_mode = AclMode::Allowlist;
    let allow_nft = generate_nftables_ruleset(&cfg, &cn);
    assert!(allow_nft.contains("ip saddr @acl_ipv4 goto tproxy_dispatch"));
    assert!(allow_nft.contains("ether saddr @acl_mac goto tproxy_dispatch"));
    assert!(!allow_nft.contains("lave_acl_pass"));

    let routes = render_ip_route_commands(&cfg);
    assert_eq!(routes.len(), 4);
    assert!(routes[0].contains("fwmark 0x161/0xffff table 161"));

    // Switch to MainRouter + NftHijack + Tun mode + Allowlist
    cfg.topology = RouterTopology::MainRouter;
    cfg.dns_mode = DnsMode::NftHijack;
    cfg.proxy_mode = ProxyMode::Tun;
    let tun_nft = generate_nftables_ruleset(&cfg, &cn);
    assert!(tun_nft.contains("chain dns_hijack"));
    assert!(tun_nft.contains("chain prerouting_tun"));
    assert!(tun_nft.contains("ip saddr @acl_ipv4 goto tun_dispatch"));
    assert!(!tun_nft.contains("chain side_router_nat"));
    let tun_routes = render_ip_route_commands(&cfg);
    assert!(tun_routes.iter().any(|c| c.contains("dev lave0")));
}

#[tokio::test]
async fn demo_mode_routes_live_traffic_probes_nodes_and_regenerates_nftables() {
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    let api_addr = daemon.api_server.local_addr();

    let (st, tel_body) = http_call(api_addr, "GET", "/api/v1/telemetry", None, None).await;
    assert_eq!(st, 200);
    let tel: serde_json::Value = serde_json::from_str(&tel_body).unwrap();
    assert_eq!(tel["demoMode"], true);
    assert_eq!(tel["summary"]["nodeCount"], 6);
    assert!(tel["recentFlows"].as_array().unwrap().len() >= 10);

    // Streaming demo probe completes across all 6 nodes
    let (st, start_b) = http_call(api_addr, "POST", "/api/v1/probe/start", None, Some("{}")).await;
    assert_eq!(st, 200);
    let job_id = serde_json::from_str::<serde_json::Value>(&start_b).unwrap()["jobId"]
        .as_u64()
        .unwrap();
    let (st, poll_b) = http_call(
        api_addr,
        "GET",
        &format!("/api/v1/probe/{job_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let poll_json: serde_json::Value = serde_json::from_str(&poll_b).unwrap();
    assert_eq!(poll_json["total"], 6);

    // Updating router config regenerates side-router + allowlist nftables immediately
    let (st, rc_body) = http_call(
        api_addr,
        "PUT",
        "/api/v1/router-config",
        None,
        Some(
            r#"{"proxyMode":"tproxy","topology":"side_router","dnsMode":"mosdns_coop","aclMode":"allowlist","aclMacs":["aa:bb:cc:dd:ee:ff"]}"#,
        ),
    )
    .await;
    assert_eq!(st, 200);
    let rc_json: serde_json::Value = serde_json::from_str(&rc_body).unwrap();
    let nft = rc_json["ruleset"].as_str().unwrap();
    assert!(nft.contains("chain side_router_nat"));
    assert!(nft.contains("ether saddr @acl_mac goto tproxy_dispatch"));
    assert!(!nft.contains("chain dns_hijack"));

    daemon.stop().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_daemon_end_to_end_dns_mixed_proxy_wrl_trace_and_auth() {
    // 1. Start a local TCP echo server for SOCKS5 & HTTP CONNECT proxy verification.
    let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    // 2. Boot LaveDaemon in Mixed mode on ephemeral localhost ports with Bearer auth.
    let cfg = RouterConfig {
        proxy_mode: ProxyMode::Mixed,
        routing_mode: "rules".to_owned(),
        routing_mark: 0,
        mixed_listen: "127.0.0.1:0".to_owned(),
        dns_listen: "127.0.0.1:0".to_owned(),
        api_listen: "127.0.0.1:0".to_owned(),
        api_secret: "secret-openwrt-token".to_owned(),
        ipv6_mode: Ipv6Mode::FilterAaaa,
        dns_mode: DnsMode::MosdnsCoop,
        ..RouterConfig::default()
    };
    let daemon = LaveDaemon::start(cfg).await.expect("start laved");
    let api_addr = daemon.api_server.local_addr();
    let mixed_addr = daemon.mixed_server.as_ref().unwrap().local_addr();
    let dns_addr = daemon.dns_server.as_ref().unwrap().local_addr();

    // 3. Verify embedded Switchyard WebUI + Auth enforcement
    let (status, html) = http_call(api_addr, "GET", "/", None, None).await;
    assert_eq!(status, 200);
    assert!(html.contains("Lave OpenWrt"));
    assert!(html.contains("yardCanvas"));

    let (unauth, _) = http_call(api_addr, "GET", "/api/v1/telemetry", None, None).await;
    assert_eq!(unauth, 401);

    let tok = Some("secret-openwrt-token");
    let (ok_tel, tel_body) = http_call(api_addr, "GET", "/api/v1/telemetry", tok, None).await;
    assert_eq!(ok_tel, 200);
    let tel_json: serde_json::Value = serde_json::from_str(&tel_body).unwrap();
    assert_eq!(tel_json["ok"], true);
    assert_eq!(tel_json["proxyMode"], "mixed");
    for k in [
        "extraReservedBytes",
        "extendedPackets",
        "overflowDrops",
        "handoffDrops",
        "abandonedPackets",
    ] {
        assert!(tel_json["tproxyUdpSetup"][k].is_u64(), "{k}");
    }

    for scope in ["all", "port3478"] {
        for key in [
            "deniedFlows",
            "deniedQueued",
            "failedPlans",
            "failedQueued",
            "retiredQueued",
            "overflowDrops",
            "handoffDrops",
            "activeQueueDrops",
            "clientSendErrors",
            "retiredReplies",
        ] {
            assert!(
                tel_json["tproxyUdpDelivery"][scope][key].is_u64(),
                "{scope}.{key}"
            );
        }
    }
    for key in [
        "readReset",
        "readUnexpectedEof",
        "readTimeout",
        "readOther",
        "write",
        "afterClientFin",
        "shortUpload",
    ] {
        assert!(tel_json["aiFirstReplyAborts"][key].is_u64(), "{key}");
    }

    for key in [
        "ineligible",
        "suppressed",
        "attempted",
        "reopened",
        "replied",
    ] {
        assert!(tel_json["ssHelloRecovery"][key].is_u64(), "{key}");
    }

    // 4. Hot-load WRL rules with @dns(fake) & reject(drop) + test compile/lint & rollback
    let wrl = "\
version 1
rule suffix(openai.com) -> Proxy @dns(fake)
rule suffix(ads.test) -> reject(drop)
rule ip(127.0.0.0/8) @no-resolve -> direct
expect api.openai.com:443/tcp -> Proxy
expect tracker.ads.test:443/tcp -> reject(drop)
";
    let (st, chk_body) = http_call(
        api_addr,
        "POST",
        "/api/v1/wrl/check",
        tok,
        Some(&serde_json::json!({ "source": wrl }).to_string()),
    )
    .await;
    assert_eq!(st, 200);
    let chk_json: serde_json::Value = serde_json::from_str(&chk_body).unwrap();
    assert_eq!(chk_json["ok"], true);
    assert_eq!(chk_json["report"]["passedExpectations"], 2);

    let (st, _) = http_call(
        api_addr,
        "PUT",
        "/api/v1/config",
        tok,
        Some(&serde_json::json!({ "wrlRules": wrl }).to_string()),
    )
    .await;
    assert_eq!(st, 200);

    // Invalid WRL must be rejected atomically without breaking live rules!
    let (bad_st, _) = http_call(
        api_addr,
        "PUT",
        "/api/v1/config",
        tok,
        Some(&serde_json::json!({ "wrlRules": "rule broken syntax !!!" }).to_string()),
    )
    .await;
    assert_eq!(bad_st, 400);

    // 5. Verify Trace (`explain_route`) hits the live WRL rule with exact line number
    let (st, trace_body) = http_call(
        api_addr,
        "POST",
        "/api/v1/trace",
        tok,
        Some(r#"{"target":"tracker.ads.test:443/tcp"}"#),
    )
    .await;
    assert_eq!(st, 200);
    let trace_json: serde_json::Value = serde_json::from_str(&trace_body).unwrap();
    assert_eq!(trace_json["explanation"]["decision"], "reject");
    assert_eq!(trace_json["explanation"]["ruleSource"], "wrl");
    assert_eq!(trace_json["explanation"]["ruleLine"], 3);

    // 6. Verify built-in UDP + TCP DNS server (Fake-IP + AAAA filter + HTTPS/65 filter!)
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let q_a = build_dns_query(0x1234, "api.openai.com", 1);
    udp.send_to(&q_a, dns_addr).await.unwrap();
    let mut rbuf = [0u8; 512];
    let (rn, _) = udp.recv_from(&mut rbuf).await.unwrap();
    let req_a = DnsRequest::parse_wire(&q_a).unwrap();
    let ans_a = req_a.parse_address_answer(&rbuf[..rn]).unwrap();
    assert_eq!(ans_a.addresses.len(), 1);
    assert!(FakeIpPool::is_fake_ip(ans_a.addresses[0]));

    // HTTPS(65) query on Fake-IP domain must return instant empty NOERROR (zero ipv4hint leak)
    let q_h65 = build_dns_query(0x1235, "api.openai.com", 65);
    udp.send_to(&q_h65, dns_addr).await.unwrap();
    let (rn65, _) = udp.recv_from(&mut rbuf).await.unwrap();
    assert_eq!(rbuf[rn65.min(3)] & 0x0F, 0); // RCODE = NOERROR
    assert_eq!(u16::from_be_bytes([rbuf[6], rbuf[7]]), 0); // ANCOUNT = 0

    // TCP RFC 1035 DNS AAAA query must return instant empty NOERROR under FilterAaaa
    let mut tcp_dns = TcpStream::connect(dns_addr).await.unwrap();
    let q_aaaa = build_dns_query(0x1236, "api.openai.com", 28);
    tcp_dns
        .write_all(&(q_aaaa.len() as u16).to_be_bytes())
        .await
        .unwrap();
    tcp_dns.write_all(&q_aaaa).await.unwrap();
    let mut lbuf = [0u8; 2];
    tcp_dns.read_exact(&mut lbuf).await.unwrap();
    let mut treply = vec![0u8; usize::from(u16::from_be_bytes(lbuf))];
    tcp_dns.read_exact(&mut treply).await.unwrap();
    assert_eq!(u16::from_be_bytes([treply[6], treply[7]]), 0);

    // 7. Verify Mixed proxy port works for BOTH SOCKS5 AND HTTP CONNECT!
    // 7a. SOCKS5 CONNECT to local echo server
    let mut s5 = TcpStream::connect(mixed_addr).await.unwrap();
    s5.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut s5_sel = [0u8; 2];
    s5.read_exact(&mut s5_sel).await.unwrap();
    assert_eq!(s5_sel, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    s5.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s5.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00);
    s5.write_all(b"lave-s5").await.unwrap();
    let mut echo = [0u8; 7];
    s5.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"lave-s5");

    // 7b. HTTP CONNECT to local echo server on the SAME mixed port!
    let mut hc = TcpStream::connect(mixed_addr).await.unwrap();
    hc.write_all(
        format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo_addr.port(),
            echo_addr.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut hbuf = [0u8; 64];
    let hn = hc.read(&mut hbuf).await.unwrap();
    assert!(
        std::str::from_utf8(&hbuf[..hn])
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );
    hc.write_all(b"lave-http").await.unwrap();
    let mut hecho = [0u8; 9];
    hc.read_exact(&mut hecho).await.unwrap();
    assert_eq!(&hecho, b"lave-http");

    // 8. Verify Foreign Rule Importer, Subscription Convert, Doctor & nftables preview API
    let (st, imp_body) = http_call(
        api_addr,
        "POST",
        "/api/v1/wrl/import",
        tok,
        Some(r#"{"content":"DOMAIN-SUFFIX,github.com,Proxy\n||ads.example.com^","defaultAction":"Proxy"}"#),
    )
    .await;
    assert_eq!(st, 200);
    let imp_json: serde_json::Value = serde_json::from_str(&imp_body).unwrap();
    assert!(
        imp_json["result"]["wrl"]
            .as_str()
            .unwrap()
            .contains("suffix(github.com)")
    );

    let sub_uri = "anytls://demo-pass@127.0.0.1:443?sni=edge.example.com&fp=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&udp=1#Tokyo-01\nhysteria2://fixture-only@203.0.113.9:443#HY-01";
    let (st, sub_body) = http_call(
        api_addr,
        "POST",
        "/api/v1/subscription/convert",
        tok,
        Some(&serde_json::json!({ "content": sub_uri, "applyLive": true }).to_string()),
    )
    .await;
    assert_eq!(st, 200);
    let sub_json: serde_json::Value = serde_json::from_str(&sub_body).unwrap();
    assert_eq!(sub_json["summary"]["nodeCount"], 1);
    assert_eq!(sub_json["report"]["format"], "uri-list");
    assert_eq!(sub_json["report"]["omittedNodeCount"], 1);
    assert_eq!(sub_json["report"]["omittedNodes"][0]["name"], "HY-01");

    let (st, doc_body) = http_call(api_addr, "POST", "/api/v1/doctor", tok, Some("{}")).await;
    assert_eq!(st, 200);
    assert!(doc_body.contains("fake_ip"));

    let (st, nft_body) = http_call(api_addr, "GET", "/api/v1/nftables/preview", tok, None).await;
    assert_eq!(st, 200);
    assert!(nft_body.contains("table inet lave"));

    let (st, final_body) = http_call(api_addr, "GET", "/api/v1/telemetry", tok, None).await;
    assert_eq!(st, 200);
    let final_tel: serde_json::Value = serde_json::from_str(&final_body).unwrap();
    assert!(final_tel["dns"]["queries"].as_u64().unwrap() >= 3);
    assert!(final_tel["dns"]["fakeIpHits"].as_u64().unwrap() >= 1);
    assert!(final_tel["dns"]["httpsFiltered"].as_u64().unwrap() >= 1);

    // 8b. Verify /api/v1/health apiVersion + /api/v1/waterfall & /api/v1/waterfall/summary
    drop(s5);
    drop(hc);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let (st, health_body) = http_call(api_addr, "GET", "/api/v1/health", None, None).await;
    assert_eq!(st, 200);
    let health_json: serde_json::Value = serde_json::from_str(&health_body).unwrap();
    assert_eq!(health_json["apiVersion"], 2);

    let (st, waterfall_body) =
        http_call(api_addr, "GET", "/api/v1/waterfall?limit=10", tok, None).await;
    assert_eq!(st, 200);
    let waterfall_json: serde_json::Value = serde_json::from_str(&waterfall_body).unwrap();
    assert_eq!(waterfall_json["capacity"], 4096);
    assert!(
        waterfall_json["records"].as_array().unwrap().len() >= 2,
        "direct SOCKS5 and HTTP CONNECT flows must be recorded in waterfall: {waterfall_body}"
    );
    let (st, summary_body) =
        http_call(api_addr, "GET", "/api/v1/waterfall/summary", tok, None).await;
    assert_eq!(st, 200);
    let summary_json: serde_json::Value = serde_json::from_str(&summary_body).unwrap();
    assert!(summary_json["summary"]["totalFlows"].as_u64().unwrap() >= 2);
    assert!(
        summary_json["summary"]["overall"]["directFlows"]
            .as_u64()
            .unwrap()
            >= 2
    );

    // 9. Single-label LAN hostnames & .lan/.local must NEVER receive Fake-IPs even in Global Proxy mode!
    let (st, _) = http_call(
        api_addr,
        "PUT",
        "/api/v1/config",
        tok,
        Some(r#"{"routingMode":"proxy"}"#),
    )
    .await;
    assert_eq!(st, 200);
    let router = daemon.router();
    assert!(!router.should_fake_ip("nas", 1));
    assert!(!router.should_fake_ip("openwrt", 1));
    assert!(!router.should_fake_ip("openwrt.lan", 1));
    assert!(!router.should_fake_ip("printer.local", 1));
    assert!(!router.should_fake_ip("router.home.arpa", 1));
    assert!(router.should_fake_ip("api.openai.com", 1));

    daemon.stop().await;
    echo_task.abort();
}

async fn read_one_http(stream: &mut TcpStream) -> (u16, String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF on keep-alive connection");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let clen = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = buf[hdr_end..].to_vec();
    while body.len() < clen {
        let need = (clen - body.len()).min(tmp.len());
        let n = stream.read(&mut tmp[..need]).await.unwrap();
        assert!(n > 0);
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(clen);
    (status, head, body)
}

#[tokio::test]
async fn http_keepalive_etag_304_and_inline_fast_dns_throughput() {
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    let api_addr = daemon.api_server.local_addr();
    let dns_addr = daemon.dns_server.as_ref().unwrap().local_addr();

    // 1. Single TCP connection HTTP/1.1 Keep-Alive: GET / -> ETag -> 304 Not Modified -> /api/v1/telemetry
    let mut stream = TcpStream::connect(api_addr).await.unwrap();

    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let (st1, hdr1, body1) = read_one_http(&mut stream).await;
    assert_eq!(st1, 200);
    assert!(hdr1.to_ascii_lowercase().contains("connection: keep-alive"));
    // Budget: the page inlines the shared Junction motion core and canonical CSS block
    // (byte-identical with luci-app-lave) plus the system check / one-click tuning panel, so it
    // is ~170 KB uncompressed; ETag/304 keeps reloads at zero bytes.
    assert!(
        !body1.is_empty() && body1.len() < 174_000,
        "embedded WebUI should stay lightweight (got {} bytes)",
        body1.len()
    );
    let html_str = String::from_utf8_lossy(&body1);
    assert!(html_str.contains("tabThumb"));
    assert!(html_str.contains("evalTrackPoint"));
    assert!(html_str.contains("page-settings"));
    let etag = hdr1
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("etag").then(|| v.trim())
        })
        .expect("ETag header on GET /");

    // City art is local, immutable public content. It must work before control-plane login.
    for (asset, kind) in [
        ("atlas.json", "application/json"),
        ("atlas.webp", "image/webp"),
    ] {
        let req = format!("GET /{asset}?v=1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let (status, headers, body) = read_one_http(&mut stream).await;
        assert_eq!(status, 200);
        assert!(headers.contains(kind));
        if asset == "atlas.json" {
            let cities: Vec<Vec<Vec<String>>> = serde_json::from_slice(&body).unwrap();
            assert_eq!(cities.len(), 2);
            assert!(cities.iter().all(|v| v.len() == 64));
        } else {
            assert_eq!(body.get(8..12), Some(b"WEBP".as_slice()));
            assert!(body.len() < 400_000);
        }
    }

    // Revalidate on SAME TCP connection with If-None-Match -> 304 Not Modified (0-byte body)
    let req2 = format!("GET / HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: {etag}\r\n\r\n");
    stream.write_all(req2.as_bytes()).await.unwrap();
    let (st2, _, body2) = read_one_http(&mut stream).await;
    assert_eq!(st2, 304);
    assert_eq!(body2.len(), 0);

    // Third request on SAME TCP connection -> telemetry JSON
    stream
        .write_all(
            b"GET /api/v1/telemetry HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let (st3, _, body3) = read_one_http(&mut stream).await;
    assert_eq!(st3, 200);
    assert!(String::from_utf8_lossy(&body3).contains("\"demoMode\":true"));

    // 2. Inline zero-spawn UDP DNS fast path: 200 back-to-back queries
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut rbuf = [0u8; 512];
    let q_a = build_dns_query(0x4242, "api.openai.com", 1);
    let q_h65 = build_dns_query(0x4243, "api.openai.com", 65);
    let t0 = std::time::Instant::now();
    for i in 0..100u16 {
        let mut qa = q_a.clone();
        qa[0..2].copy_from_slice(&i.to_be_bytes());
        udp.send_to(&qa, dns_addr).await.unwrap();
        let (n, _) = udp.recv_from(&mut rbuf).await.unwrap();
        assert!(n >= 12);
        assert_eq!(u16::from_be_bytes([rbuf[6], rbuf[7]]), 1);

        let mut qh = q_h65.clone();
        qh[0..2].copy_from_slice(&(i + 1000).to_be_bytes());
        udp.send_to(&qh, dns_addr).await.unwrap();
        let (n2, _) = udp.recv_from(&mut rbuf).await.unwrap();
        assert!(n2 >= 12);
        assert_eq!(u16::from_be_bytes([rbuf[6], rbuf[7]]), 0);
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed.as_secs() < 2,
        "200 inline UDP fast-path DNS round-trips should complete quickly, took {elapsed:?}"
    );

    // 3. RFC 7766 TCP DNS Keep-Alive: 2 sequential queries on ONE TCP socket
    let mut tcp = TcpStream::connect(dns_addr).await.unwrap();
    for q in [&q_a, &q_h65] {
        tcp.write_all(&(q.len() as u16).to_be_bytes())
            .await
            .unwrap();
        tcp.write_all(q).await.unwrap();
        let mut lb = [0u8; 2];
        tcp.read_exact(&mut lb).await.unwrap();
        let mut r = vec![0u8; usize::from(u16::from_be_bytes(lb))];
        tcp.read_exact(&mut r).await.unwrap();
        assert!(r.len() >= 12);
    }

    daemon.stop().await;
}

#[test]
fn nftables_skips_replies_gates_lan_ingress_and_always_steers_router_fake_ip() {
    let mut cfg = RouterConfig {
        proxy_mode: ProxyMode::Tproxy,
        ipv6_mode: Ipv6Mode::DualStack,
        acl_mode: AclMode::Allowlist,
        acl_ips: vec!["192.168.1.0/24".to_owned(), "192.168.1.5".to_owned()],
        lan_interfaces: vec!["br-lan".to_owned(), "br-guest".to_owned()],
        proxy_router_self: false,
        ..RouterConfig::default()
    };
    let cn = CnIpSets::default();
    let nft = generate_nftables_ruleset(&cfg, &cn);

    let pre = &nft[nft.find("chain prerouting_tproxy").unwrap()..];
    let pre = &pre[..pre.find("\n    }").unwrap()];
    // Replies of tracked flows and WAN-inbound packets never enter the proxy.
    assert!(pre.contains("ct direction reply return"));
    assert!(pre.contains("iifname != { \"br-lan\", \"br-guest\" } return"));
    assert!(
        pre.find("iifname != {").unwrap() < pre.find("goto tproxy_dispatch").unwrap(),
        "LAN ingress gate must precede ACL dispatch"
    );
    // Router-self lo re-entry stays handled even with proxy_router_self off (Fake-IP steering).
    assert!(pre.contains("iifname \"lo\" meta mark & 0x0000ffff == 0x161"));
    assert!(
        pre.contains("meta l4proto tcp socket transparent 1"),
        "UDP must never short-circuit into the per-flow reply sockets"
    );
    let guard = &nft[nft.find("chain input_guard").unwrap()..];
    assert!(guard.contains("meta mark & 0x0000ffff == 0x161 return"));
    assert!(guard.contains("th dport 7895 drop"));

    let out = &nft[nft.find("chain output_tproxy").unwrap()..];
    let out = &out[..out.find("\n    }").unwrap()];
    assert!(out.contains("ct direction reply return"));
    assert!(
        out.contains("ip daddr 198.19.0.0/16 meta mark set meta mark & 0xffff0000 | 0x161 accept")
    );
    assert!(
        !out.contains("ip daddr @reserved_ipv4 return"),
        "without proxy_router_self only Fake-IP destinations are steered"
    );

    // Overlapping ACL CIDRs must stay loadable.
    let acl = &nft[nft.find("set acl_ipv4").unwrap()..];
    assert!(acl[..acl.find('}').unwrap()].contains("auto-merge"));

    cfg.proxy_router_self = true;
    cfg.proxy_mode = ProxyMode::Redirect;
    let redir = generate_nftables_ruleset(&cfg, &cn);
    let out = &redir[redir.find("chain output_redirect").unwrap()..];
    assert!(out.contains("ip daddr 198.19.0.0/16 meta l4proto tcp redirect to :7896"));
    assert!(out.contains("ip daddr @reserved_ipv4 return"));
}

#[test]
fn uci_batch_only_carries_sanitized_values() {
    let cfg = RouterConfig {
        acl_ips: vec![
            "192.168.1.50".to_owned(),
            "1.2.3.4'; reboot; '".to_owned(),
            "fd00::1/128".to_owned(),
        ],
        acl_macs: vec!["aa:bb:cc:dd:ee:ff".to_owned(), "x y".to_owned()],
        ..RouterConfig::default()
    };
    let batch = lave_openwrt::linux_sys::render_uci_batch(&cfg);
    assert!(batch.contains("set lave.main.proxy_mode='tproxy'"));
    assert!(batch.contains("add_list lave.main.acl_ip='192.168.1.50'"));
    assert!(batch.contains("add_list lave.main.acl_ip='fd00::1/128'"));
    assert!(batch.contains("add_list lave.main.acl_mac='aa:bb:cc:dd:ee:ff'"));
    assert!(!batch.contains("reboot") && !batch.contains("x y"));
    assert!(batch.trim_end().ends_with("commit lave"));
}

async fn raw_http(addr: SocketAddr, req: &str) -> u16 {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    String::from_utf8_lossy(&resp)
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn control_api_rejects_cross_site_and_rebinding_requests() {
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    let api = daemon.api_server.local_addr();
    let body = r#"{"routingMode":"direct"}"#;
    let post = |extra: &str, ct: &str| {
        format!(
            "PUT /api/v1/config HTTP/1.1\r\nHost: 192.168.1.1:9090\r\n{extra}Content-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    // Simple-request CSRF (text/plain form post) is refused.
    assert_eq!(raw_http(api, &post("", "text/plain")).await, 415);
    // Cross-origin JSON is refused even though no secret is configured.
    assert_eq!(
        raw_http(
            api,
            &post("Origin: http://evil.example\r\n", "application/json")
        )
        .await,
        403
    );
    // Same-origin JSON (the embedded WebUI) and origin-less clients (rpcd/curl) pass.
    assert_eq!(
        raw_http(
            api,
            &post("Origin: http://192.168.1.1:9090\r\n", "application/json")
        )
        .await,
        200
    );
    assert_eq!(raw_http(api, &post("", "application/json")).await, 200);
    // DNS rebinding: a public host name is refused while the API runs without a secret.
    let rebinding = "GET /api/v1/telemetry HTTP/1.1\r\nHost: attacker.example:9090\r\nConnection: close\r\n\r\n";
    assert_eq!(raw_http(api, rebinding).await, 403);
    let lan_name =
        "GET /api/v1/telemetry HTTP/1.1\r\nHost: openwrt.lan:9090\r\nConnection: close\r\n\r\n";
    assert_eq!(raw_http(api, lan_name).await, 200);
}

/// Minimal HTTP/1.1 file server for subscription tests (`Connection: close`).
async fn serve_files(files: Vec<(&'static str, String)>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let files = files.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_owned();
                let resp = match files.iter().find(|(p, _)| *p == path) {
                    Some((_, body)) => format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nSubscription-Userinfo: upload=1; download=2; total=100\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    ),
                    None => {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    }
                };
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn master_switch_and_rule_subscription_layer_round_trip() {
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    daemon
        .ctx
        .allow_private_fetch
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let api = daemon.api_server.local_addr();
    let json = |b: &str| serde_json::from_str::<serde_json::Value>(b).unwrap();

    // Master switch: off pauses takeover (demo traffic stops), on resumes it.
    let (st, body) = http_call(api, "POST", "/api/v1/switch", None, Some(r#"{"on":false}"#)).await;
    assert_eq!(st, 200, "{body}");
    let (_, tel) = http_call(api, "GET", "/api/v1/telemetry", None, None).await;
    let tel = json(&tel);
    assert_eq!(tel["intercept"], false);
    assert_eq!(tel["demoActive"], false);
    let (st, _) = http_call(api, "POST", "/api/v1/switch", None, Some(r#"{"on":true}"#)).await;
    assert_eq!(st, 200);

    // Rule subscription: a Loon profile whose DOMAIN-SET list lives on the same server.
    let base = serve_files(vec![("/ads.txt", ".only-in-list.example\n".to_owned())]).await;
    let loon = format!(
        "[Rule]\nDOMAIN-SUFFIX,only-in-sub.example,UnknownGroup\nDOMAIN-SET,http://{base}/ads.txt,REJECT\nFINAL,Proxy\n"
    );
    let sub = serve_files(vec![("/loon.conf", loon)]).await;
    let put = format!(r#"{{"url":"http://{sub}/loon.conf","intervalHours":12}}"#);
    let (st, body) = http_call(api, "PUT", "/api/v1/subscriptions/rules", None, Some(&put)).await;
    assert_eq!(st, 200, "{body}");

    let mut status = serde_json::Value::Null;
    for _ in 0..50 {
        let (_, b) = http_call(api, "GET", "/api/v1/subscriptions", None, None).await;
        status = json(&b)["rules"].clone();
        if status["updating"] == false && status["lastAttemptMs"].as_u64().unwrap_or(0) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(status["lastError"], serde_json::Value::Null, "{status}");
    assert_eq!(status["stats"]["listCount"], 1, "{status}");
    assert_eq!(
        status["stats"]["remapped"], 1,
        "unknown policy group falls back to Proxy"
    );
    assert_eq!(status["intervalHours"], 12);
    assert!(status["urlHint"].as_str().unwrap().ends_with("/…"));

    let (_, tel) = http_call(api, "GET", "/api/v1/telemetry", None, None).await;
    let offset = json(&tel)["wrlLayerOffset"].as_u64().unwrap();
    assert!(offset > 0);
    for (host, expect_action) in [
        ("a.only-in-sub.example", "Proxy"),
        ("x.only-in-list.example", "reject"),
    ] {
        let (_, tr) = http_call(
            api,
            "POST",
            "/api/v1/trace",
            None,
            Some(&format!(r#"{{"target":"{host}"}}"#)),
        )
        .await;
        let e = json(&tr)["explanation"].clone();
        assert_eq!(e["ruleSource"], "wrl", "{e}");
        assert!(e["ruleLine"].as_u64().unwrap() > offset, "{e}");
        assert!(e["action"].as_str().unwrap().contains(expect_action), "{e}");
    }

    // Unlinking removes the layer; the user's own rules stay.
    let (st, _) = http_call(
        api,
        "PUT",
        "/api/v1/subscriptions/rules",
        None,
        Some(r#"{"url":""}"#),
    )
    .await;
    assert_eq!(st, 200);
    let (_, tel) = http_call(api, "GET", "/api/v1/telemetry", None, None).await;
    assert_eq!(json(&tel)["wrlLayerOffset"], 0);
}

#[test]
fn wp5_nftables_static_quic_reject_rules_and_toggle() {
    let cfg_on = RouterConfig {
        proxy_mode: ProxyMode::Tproxy,
        ipv6_mode: Ipv6Mode::DualStack,
        tide_quic_reject: true,
        ..RouterConfig::default()
    };
    let nft_on = generate_nftables_ruleset(&cfg_on, &CnIpSets::default());
    assert!(nft_on.contains("set quic_reject_v4 {"));
    assert!(nft_on.contains("set quic_reject_v6 {"));
    assert!(nft_on.contains("timeout 10m"));
    assert!(nft_on.contains("chain quic_reject_forward {"));
    assert!(nft_on.contains("chain quic_reject_output {"));
    assert!(
        nft_on
            .contains("ip daddr 198.19.128.0/17 udp dport 443 reject with icmpx port-unreachable")
    );
    assert!(
        nft_on
            .contains("ip daddr @quic_reject_v4 udp dport 443 reject with icmpx port-unreachable")
    );
    assert!(
        nft_on
            .contains("ip6 daddr @quic_reject_v6 udp dport 443 reject with icmpx port-unreachable")
    );

    // Bypass MUST appear before Fake-IP tproxy capture in `tproxy_dispatch` and `output_tproxy`
    let disp = nft_on.split("chain tproxy_dispatch {").nth(1).unwrap();
    assert!(
        disp.find("ip daddr 198.19.128.0/17 udp dport 443 return")
            .unwrap()
            < disp.find("tproxy ip to :").unwrap()
    );
    let out_chain = nft_on.split("chain output_tproxy {").nth(1).unwrap();
    assert!(
        out_chain
            .find("ip daddr 198.19.128.0/17 udp dport 443 return")
            .unwrap()
            < out_chain
                .find("meta mark set meta mark & 0xffff0000 | 0x")
                .unwrap()
    );

    // Toggle OFF omits all WP5 sets and chains cleanly
    let cfg_off = RouterConfig {
        tide_quic_reject: false,
        ..cfg_on
    };
    let nft_off = generate_nftables_ruleset(&cfg_off, &CnIpSets::default());
    assert!(!nft_off.contains("quic_reject_v4"));
    assert!(!nft_off.contains("quic_reject_forward"));
    assert!(!nft_off.contains("198.19.128.0/17"));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn wp5_dns_server_allocates_partitioned_fake_ip_and_migrates_on_hot_reload() {
    let dir = std::env::temp_dir().join(format!(
        "lave-wp5-dns-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let profile_path = dir.join("profile.json");
    let wrl_path = dir.join("rules.wrl");
    std::fs::write(
        &profile_path,
        br#"{
            "version": 1,
            "sourceSHA256": "wp5-e2e-dns",
            "nodes": [{
                "name": "HK-Test",
                "type": "anytls",
                "server": "198.51.100.1",
                "port": 443,
                "sni": "hk.example.com",
                "password": "secret",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "udp": true
            }],
            "groups": [{"name": "Proxy", "type": "select", "proxies": ["HK-Test", "DIRECT"]}],
            "rules": [{"target": "Proxy", "atoms": []}],
            "providers": {},
            "geo": {},
            "settings": {
                "mode": "rule",
                "dns": {
                    "enable": true,
                    "enhanced-mode": "fake-ip",
                    "fake-ip-range": "198.19.0.0/16",
                    "default-nameserver": ["223.5.5.5"],
                    "nameserver": ["223.5.5.5"],
                    "direct-nameserver": ["223.5.5.5"],
                    "proxy-server-nameserver": ["223.5.5.5"]
                }
            }
        }"#,
    )
    .unwrap();
    std::fs::write(
        &wrl_path,
        "version 1\nrule suffix(youtube.com) -> Proxy\nrule geo(CN) -> direct\n",
    )
    .unwrap();

    let cfg = RouterConfig {
        proxy_mode: ProxyMode::Mixed,
        routing_mark: 0,
        dns_listen: "127.0.0.1:0".to_owned(),
        api_listen: "127.0.0.1:0".to_owned(),
        mixed_listen: "127.0.0.1:0".to_owned(),
        tide_quic_reject: true,
        block_quic_udp_443: true,
        profile_path: Some(profile_path),
        wrl_path: Some(wrl_path),
        ..RouterConfig::default()
    };
    let daemon = LaveDaemon::start(cfg).await.unwrap();
    let dns_addr = daemon.dns_server.as_ref().unwrap().local_addr();
    let api_addr = daemon.api_server.local_addr();

    let query_a = |host: String| async move {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let req = build_dns_query(0x4242, &host, 1);
        sock.send_to(&req, dns_addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = sock.recv_from(&mut buf).await.unwrap();
        Ipv4Addr::new(buf[n - 4], buf[n - 3], buf[n - 2], buf[n - 1])
    };

    let yt_ip1 = query_a("www.youtube.com".to_owned()).await;
    assert!(
        FakeIpPool::is_reject_quic_fake_ip(std::net::IpAddr::V4(yt_ip1)),
        "explicit Proxy domain should land in 198.19.128.0/17, got {yt_ip1}"
    );
    let zhihu_ip = query_a("www.zhihu.com".to_owned()).await;
    assert!(
        FakeIpPool::is_fake_ip(std::net::IpAddr::V4(zhihu_ip))
            && !FakeIpPool::is_reject_quic_fake_ip(std::net::IpAddr::V4(zhihu_ip)),
        "GEOIP-pending domain should stay in Normal 198.19.0.0/17, got {zhihu_ip}"
    );

    // Hot-reload rules via API: turn off preferReliableGoogle & add explicit reject(quic) rule
    let (st, _) = http_call(
        api_addr,
        "PUT",
        "/api/v1/config",
        None,
        Some(r#"{"preferReliableGoogle":false,"wrlRules":"version 1\nrule suffix(video.quic.example) && udp:443 -> reject(quic)\nrule suffix(youtube.com) -> Proxy\n"}"#),
    )
    .await;
    assert_eq!(st, 200);

    let yt_ip2 = query_a("www.youtube.com".to_owned()).await;
    assert!(
        FakeIpPool::is_fake_ip(std::net::IpAddr::V4(yt_ip2))
            && !FakeIpPool::is_reject_quic_fake_ip(std::net::IpAddr::V4(yt_ip2)),
        "hot-reload should migrate www.youtube.com into Normal 198.19.0.0/17, got {yt_ip2}"
    );
    assert_ne!(yt_ip1, yt_ip2);
    // Old IP remains resolvable in daemon router until expiry
    assert_eq!(
        daemon
            .router()
            .fake_ip
            .lookup(std::net::IpAddr::V4(yt_ip1))
            .as_deref(),
        Some("www.youtube.com")
    );
    let q_ip = query_a("a.video.quic.example".to_owned()).await;
    assert!(
        FakeIpPool::is_reject_quic_fake_ip(std::net::IpAddr::V4(q_ip)),
        "explicit reject(quic) domain should land in 198.19.128.0/17, got {q_ip}"
    );

    daemon.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn wp3_config_defaults_and_telemetry_expose_warm_pool_and_tfo() {
    let default_cfg = RouterConfig::default();
    assert!(default_cfg.tide_warm_pool);
    assert!(!default_cfg.tide_tfo);

    let parsed: RouterConfig =
        serde_json::from_str(r#"{"tideWarmPool":false,"tideTfo":true}"#).unwrap();
    assert!(!parsed.tide_warm_pool);
    assert!(parsed.tide_tfo);

    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    let api = daemon.api_server.local_addr();
    let (status, body) = http_call(api, "GET", "/api/v1/telemetry", None, None).await;
    assert_eq!(status, 200, "{body}");
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    let wp = &json["warmPool"];
    assert_eq!(wp["enabled"], true, "{wp}");
    assert!(wp["targetW"].as_u64().unwrap_or(0) >= 2, "{wp}");
    assert!(wp["aimdCap"].as_u64().unwrap_or(0) >= 2, "{wp}");
    let dp = &json["dataPlane"];
    assert!(dp.get("tfoApplied").is_some(), "{dp}");
    assert!(dp.get("tfoFallback").is_some(), "{dp}");
    daemon.stop().await;
}

#[tokio::test]
async fn fix0_direct_mixed_half_close_receives_delayed_256k() {
    let expected: Vec<u8> = (0..262_144usize).map(|i| (i % 251) as u8).collect();
    let expected_srv = expected.clone();

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut s, _) = origin.accept().await.unwrap();
        let mut req = Vec::new();
        s.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"GET /delay256k HTTP/1.0\r\n\r\n");
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        s.write_all(&expected_srv).await.unwrap();
        s.shutdown().await.unwrap();
    });

    let cfg = RouterConfig {
        proxy_mode: ProxyMode::Mixed,
        routing_mode: "direct".to_owned(),
        routing_mark: 0,
        dns_mode: DnsMode::Disabled,
        api_listen: "127.0.0.1:0".to_owned(),
        mixed_listen: "127.0.0.1:0".to_owned(),
        ..RouterConfig::default()
    };
    let daemon = LaveDaemon::start(cfg).await.unwrap();
    let mixed = daemon.mixed_server.as_ref().unwrap().local_addr();

    let mut client = TcpStream::connect(mixed).await.unwrap();
    // SOCKS5 no-auth greeting + CONNECT to origin_addr (127.0.0.1:origin_port).
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greet = [0u8; 2];
    client.read_exact(&mut greet).await.unwrap();
    assert_eq!(greet, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&origin_addr.port().to_be_bytes());
    client.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00);

    // Send request and IMMEDIATELY half-close write side (`shutdown(SHUT_WR)`).
    client
        .write_all(b"GET /delay256k HTTP/1.0\r\n\r\n")
        .await
        .unwrap();
    client.shutdown().await.unwrap();

    let mut got = Vec::with_capacity(262_144);
    client.read_to_end(&mut got).await.unwrap();
    srv.await.unwrap();
    assert_eq!(got.len(), expected.len());
    assert_eq!(got, expected);
    daemon.stop().await;
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn wp4_config_defaults_telemetry_and_cn_real_ip_guards() {
    use lave_core::dns::DnsRequest;
    use lave_core::packet::DnsAssociationMatch;
    use lave_core::profile::CompiledRoutingProfile;
    use lave_openwrt::dns_server::{DnsCounters, handle_dns_wire_query};
    use lave_runtime::{DomainGeoClass, GeoClassRecord, TunnelRouter, TunnelRouterOptions};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    // 1. Config defaults & JSON toggle deserialization
    let default_cfg = RouterConfig::default();
    assert!(default_cfg.tide_geoip_accel);
    assert!(default_cfg.tide_cn_real_ip);
    let parsed: RouterConfig =
        serde_json::from_str(r#"{"tideGeoipAccel":false,"tideCnRealIp":false}"#).unwrap();
    assert!(!parsed.tide_geoip_accel);
    assert!(!parsed.tide_cn_real_ip);

    // 2. Demo daemon telemetry + config endpoints expose WP4 `geoAccel` & switches
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    let api = daemon.api_server.local_addr();
    let (status, body) = http_call(api, "GET", "/api/v1/telemetry", None, None).await;
    assert_eq!(status, 200, "{body}");
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    let ga = &json["geoAccel"];
    assert_eq!(ga["enabled"], true, "{ga}");
    assert_eq!(ga["cnRealIpEnabled"], true, "{ga}");
    assert_eq!(ga["cacheCapacity"], 8192, "{ga}");
    let budget = ga["adaptiveBudgetMs"].as_u64().unwrap_or(0);
    assert!((25..=80).contains(&budget), "unexpected budget {budget}");
    let (cfg_status, cfg_body) = http_call(api, "GET", "/api/v1/config", None, None).await;
    assert_eq!(cfg_status, 200, "{cfg_body}");
    let cfg_json: serde_json::Value = serde_json::from_str(&cfg_body).unwrap();
    assert_eq!(cfg_json["routerConfig"]["tideGeoipAccel"], true);
    assert_eq!(cfg_json["routerConfig"]["tideCnRealIp"], true);
    daemon.stop().await;

    // 3. Strict WP4 `tide_cn_real_ip` + `DirectPromotionCache` guards on live DNS handler
    let profile_json = r#"{
        "version": 1,
        "sourceSHA256": "0000000000000000000000000000000000000000000000000000000000000000",
        "nodes": [{
            "name": "HK-1",
            "type": "anytls",
            "server": "127.0.0.1",
            "port": 443,
            "password": "secret",
            "sni": "example.com",
            "alpn": ["http/1.1"],
            "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        }],
        "groups": [{"name": "Proxy", "type": "select", "proxies": ["HK-1"]}],
        "providers": {},
        "geo": {"GEOIP:CN": ["114.114.0.0/16", "223.5.5.0/24"]},
        "rules": [
            {"atoms": [{"kind": "DOMAIN-SUFFIX", "value": "google.com", "noResolve": false}], "target": "Proxy"},
            {"atoms": [{"kind": "GEOIP", "value": "CN", "noResolve": false}], "target": "DIRECT"},
            {"atoms": [], "target": "Proxy"}
        ],
        "settings": {
            "dns": {
                "enable": true,
                "ipv6": false,
                "enhanced-mode": "fake-ip",
                "nameserver": ["udp://127.0.0.1:5353"],
                "default-nameserver": ["udp://127.0.0.1:5353"]
            }
        }
    }"#;
    let profile =
        Arc::new(CompiledRoutingProfile::from_json_bytes(profile_json.as_bytes()).unwrap());
    let router = Arc::new(
        TunnelRouter::new(
            profile,
            TunnelRouterOptions {
                mode: "rules".to_owned(),
                tide_geoip_accel: true,
                tide_cn_real_ip: true,
                ..TunnelRouterOptions::default()
            },
        )
        .unwrap(),
    );
    let counters = DnsCounters::default();
    let epoch = router.config_epoch();
    let cn_ip = Ipv4Addr::new(114, 114, 114, 114);

    // 3a. Guard: unencrypted record must NEVER trigger real-IP reply (stays Fake-IP).
    router.geo_classifier.store(
        "unencrypted.zhihu.com",
        GeoClassRecord {
            class: DomainGeoClass::Cn,
            ipv4s: vec![cn_ip],
            primary_ip: Some(IpAddr::V4(cn_ip)),
            from_encrypted_upstream: false,
            ttl_secs: 60,
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(60),
            last_used: 0,
        },
        router.geo_classifier.generation(),
    );
    router
        .direct_promotion
        .promote("unencrypted.zhihu.com", epoch);
    assert!(
        router
            .try_cn_real_ip_reply("unencrypted.zhihu.com")
            .is_none()
    );

    // 3b. Guard: explicit Proxy domain (`www.google.com`) must NEVER return real CN IP.
    router.geo_classifier.store(
        "www.google.com",
        GeoClassRecord {
            class: DomainGeoClass::Cn,
            ipv4s: vec![cn_ip],
            primary_ip: Some(IpAddr::V4(cn_ip)),
            from_encrypted_upstream: true,
            ttl_secs: 60,
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(60),
            last_used: 0,
        },
        router.geo_classifier.generation(),
    );
    router.direct_promotion.promote("www.google.com", epoch);
    assert!(router.try_cn_real_ip_reply("www.google.com").is_none());

    // 3c. Verified encrypted CN + GEOIP -> DIRECT + promoted -> returns real CN IPv4 (TTL ≤ 60),
    //     populates `router.associations`, returns empty NOERROR for HTTPS(65) & AAAA (FilterAaaa).
    router.geo_classifier.store(
        "www.zhihu.com",
        GeoClassRecord {
            class: DomainGeoClass::Cn,
            ipv4s: vec![cn_ip],
            primary_ip: Some(IpAddr::V4(cn_ip)),
            from_encrypted_upstream: true,
            ttl_secs: 300,
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
            last_used: 0,
        },
        router.geo_classifier.generation(),
    );
    router.direct_promotion.promote("www.zhihu.com", epoch);

    let q_a = DnsRequest::build_query("www.zhihu.com", 1, 0x6101).unwrap();
    let reply_a = handle_dns_wire_query(&router, &q_a.raw, Ipv6Mode::FilterAaaa, &counters)
        .await
        .expect("A reply");
    let ans_a = q_a.parse_address_answer(&reply_a).unwrap();
    assert_eq!(ans_a.addresses, vec![IpAddr::V4(cn_ip)]);
    assert!(ans_a.ttl >= 1 && ans_a.ttl <= 60, "ttl={}", ans_a.ttl);
    assert_eq!(
        router.associations.lookup(IpAddr::V4(cn_ip)),
        DnsAssociationMatch::Unique("www.zhihu.com".to_owned())
    );

    let q_https = DnsRequest::build_query("www.zhihu.com", 65, 0x6102).unwrap();
    let reply_https = handle_dns_wire_query(&router, &q_https.raw, Ipv6Mode::FilterAaaa, &counters)
        .await
        .expect("HTTPS reply");
    assert_eq!(reply_https[3] & 0x0F, 0, "HTTPS(65) must be NOERROR");
    assert_eq!(
        u16::from_be_bytes([reply_https[6], reply_https[7]]),
        0,
        "HTTPS(65) for CN real-IP domain must return empty answer"
    );

    // 3d. Rule hot-reload bumps `config_epoch` and clears both `geo_classifier` & `direct_promotion`.
    router
        .update_live_config(TunnelRouterOptions {
            mode: "rules".to_owned(),
            tide_geoip_accel: true,
            tide_cn_real_ip: true,
            ..TunnelRouterOptions::default()
        })
        .unwrap();
    assert!(router.try_cn_real_ip_reply("www.zhihu.com").is_none());
}

#[tokio::test]
async fn wp6_cake_nftables_dscp_ctmark_uci_and_telemetry() {
    // 1. Default OFF emits ZERO `cake_dscp` rules (no residue when disabled).
    let cfg_off = RouterConfig {
        proxy_mode: ProxyMode::Tproxy,
        ipv6_mode: Ipv6Mode::DualStack,
        tide_cake: false,
        tide_cake_ingress: false,
        ..RouterConfig::default()
    };
    let nft_off = generate_nftables_ruleset(&cfg_off, &CnIpSets::default());
    assert!(!nft_off.contains("chain cake_dscp"));
    assert!(!nft_off.contains("ct bytes"));

    // 2. Phase A (`tide_cake = true`, `tide_cake_ingress = false`): pure-kernel DSCP by `ct bytes`,
    //    preserves Lave tunnel CS4/CS1 and DoT probe CS0, zero ct mark writes.
    let cfg_egress = RouterConfig {
        tide_cake: true,
        tide_cake_ingress: false,
        tide_cake_up_mbps: Some(50.0),
        ..cfg_off.clone()
    };
    let nft_egress = generate_nftables_ruleset(&cfg_egress, &CnIpSets::default());
    assert!(nft_egress.contains("chain cake_dscp {"));
    assert!(nft_egress.contains("ip daddr { 223.5.5.5, 1.12.12.12 } tcp dport 853 return"));
    assert!(nft_egress.contains("meta mark & 0x0000ffff == 0x162 ip dscp cs4 return"));
    assert!(nft_egress.contains("meta mark & 0x0000ffff == 0x162 ip dscp cs1 return"));
    assert!(nft_egress.contains("ct bytes > 1048576 ip dscp set cs1 return"));
    assert!(nft_egress.contains("ct bytes > 131072 ip dscp set cs0 return"));
    assert!(nft_egress.contains("ct bytes <= 131072 ip dscp set cs4 return"));
    assert!(!nft_egress.contains("0x82000000"));

    // 3. Phase B (`tide_cake_ingress = true`): mirrors CS4/CS0/CS1 into top 7 bits of `ct mark`
    //    (`0xfc000000`/`0x02000000`), completely disjoint from `0x161`/`0x162`.
    let cfg_both = RouterConfig {
        tide_cake: true,
        tide_cake_ingress: true,
        tide_cake_up_mbps: Some(50.0),
        tide_cake_down_mbps: Some(300.0),
        ..cfg_off
    };
    let nft_both = generate_nftables_ruleset(&cfg_both, &CnIpSets::default());
    assert!(nft_both.contains("ct mark set ct mark & 0x01ffffff | 0x82000000 return"));
    assert!(nft_both.contains("ct mark set ct mark & 0x01ffffff | 0x02000000 return"));
    assert!(nft_both.contains("ct mark set ct mark & 0x01ffffff | 0x22000000 return"));
    // Verify top-7-bit mask never touches 0x161 / 0x162!
    assert_eq!(0x8200_0000u32 & 0x0000_0161u32, 0);
    assert_eq!(0x8200_0000u32 & 0x0000_0162u32, 0);
    assert_eq!(0x0200_0000u32 & 0x0000_0161u32, 0);
    assert_eq!(0x0200_0000u32 & 0x0000_0162u32, 0);
    assert_eq!(0x2200_0000u32 & 0x0000_0161u32, 0);
    assert_eq!(0x2200_0000u32 & 0x0000_0162u32, 0);

    // 4. UCI serialization persists switches & capacities cleanly.
    let uci = lave_openwrt::linux_sys::render_uci_batch(&cfg_both);
    assert!(uci.contains("set lave.main.tide_cake='1'"));
    assert!(uci.contains("set lave.main.tide_cake_ingress='1'"));
    assert!(uci.contains("set lave.main.tide_cake_up_mbps='50'"));
    assert!(uci.contains("set lave.main.tide_cake_down_mbps='300'"));

    // 5. Telemetry & config API expose WP6 `cake` status and switches.
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    let api = daemon.api_server.local_addr();
    let (st, body) = http_call(api, "GET", "/api/v1/telemetry", None, None).await;
    assert_eq!(st, 200, "{body}");
    let tel: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(tel["cake"].is_object(), "{tel}");
    let (st2, cfg_body) = http_call(api, "GET", "/api/v1/config", None, None).await;
    assert_eq!(st2, 200, "{cfg_body}");
    let cfg_json: serde_json::Value = serde_json::from_str(&cfg_body).unwrap();
    assert!(cfg_json["routerConfig"].get("tideCake").is_some());
    assert!(cfg_json["routerConfig"].get("tideCakeIngress").is_some());
    assert!(cfg_json["routerConfig"].get("tideCakeUpMbps").is_some());
    assert!(cfg_json["routerConfig"].get("tideCakeDownMbps").is_some());
    daemon.stop().await;
}

#[tokio::test]
async fn wp7_smart_route_config_uci_api_heatmap_and_live_mode_toggle() {
    // 1. Default off until 24-hour real-network eval completes; UCI batch serializes cleanly.
    let mut cfg = RouterConfig::default();
    assert!(!cfg.tide_smart_route);
    cfg.tide_smart_route = true;
    let uci = lave_openwrt::linux_sys::render_uci_batch(&cfg);
    assert!(uci.contains("set lave.main.tide_smart_route='1'"));

    // 2. Live API exposes `smartRoute`, `fdCount`, `/api/v1/smart-route/heatmap`, and
    //    `/api/v1/smart-route/mode` zero-restart toggle + reset!
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    let api = daemon.api_server.local_addr();

    let (st, body) = http_call(api, "GET", "/api/v1/telemetry", None, None).await;
    assert_eq!(st, 200, "{body}");
    let tel: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(tel.get("fdCount").is_some(), "{tel}");
    assert_eq!(tel["smartRoute"]["enabled"], false);
    assert_eq!(
        tel["smartRoute"]["memoryBudgetBytes"],
        lave_runtime::SMART_ROUTE_MAX_MEMORY_BYTES
    );

    let (st2, body2) = http_call(
        api,
        "POST",
        "/api/v1/smart-route/mode",
        None,
        Some(r#"{"enabled":true}"#),
    )
    .await;
    assert_eq!(st2, 200, "{body2}");
    let m: serde_json::Value = serde_json::from_str(&body2).unwrap();
    assert_eq!(m["ok"], true);
    assert_eq!(m["enabled"], true);
    assert_eq!(m["smartRoute"]["enabled"], true);

    let (st3, body3) = http_call(api, "GET", "/api/v1/smart-route/heatmap", None, None).await;
    assert_eq!(st3, 200, "{body3}");
    let hm: serde_json::Value = serde_json::from_str(&body3).unwrap();
    assert_eq!(hm["ok"], true);
    assert!(hm["smartRoute"]["heatmap"].is_array());

    let (st4, cfg_body) = http_call(api, "GET", "/api/v1/config", None, None).await;
    assert_eq!(st4, 200, "{cfg_body}");
    let cfg_json: serde_json::Value = serde_json::from_str(&cfg_body).unwrap();
    assert_eq!(cfg_json["routerConfig"]["tideSmartRoute"], true);

    // Toggle back off without restarting daemon.
    let (st5, body5) = http_call(
        api,
        "POST",
        "/api/v1/smart-route/mode",
        None,
        Some(r#"{"enabled":false,"reset":true}"#),
    )
    .await;
    assert_eq!(st5, 200, "{body5}");
    let m2: serde_json::Value = serde_json::from_str(&body5).unwrap();
    assert_eq!(m2["enabled"], false);

    daemon.stop().await;
}

#[tokio::test]
async fn openwrt_dns_direct_domains_use_direct_purpose_and_fast_path_https65() {
    use lave_core::dns::DnsRequest;
    use lave_core::profile::CompiledRoutingProfile;
    use lave_openwrt::config::Ipv6Mode;
    use lave_openwrt::dns_server::{DnsCounters, handle_dns_wire_query};
    use lave_runtime::{TunnelRouter, TunnelRouterOptions};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    // Mock direct-nameserver returns a Mainland China Baidu IP; `nameserver` points to an
    // unreachable loopback port (`127.0.0.1:1`) to prove explicit DIRECT domains NEVER hit the
    // overseas `nameserver` pool on OpenWrt.
    let direct_sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let direct_port = direct_sock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = direct_sock.recv_from(&mut buf).await {
            if let Ok(req) = DnsRequest::parse_wire(&buf[..n]) {
                let reply = req.build_response(&[(&[180, 101, 49, 44], 120)], 0);
                let _ = direct_sock.send_to(&reply, peer).await;
            }
        }
    });

    let profile_json = format!(
        r#"{{
            "version": 1,
            "sourceSHA256": "openwrt-direct-dns-test",
            "nodes": [{{
                "name": "US-1",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 443,
                "password": "pw",
                "sni": "us.example",
                "alpn": ["h2"],
                "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "udp": true
            }}],
            "groups": [
                {{ "name": "Proxy", "type": "select", "proxies": ["US-1"] }}
            ],
            "rules": [
                {{ "target": "DIRECT", "atoms": [{{ "kind": "DOMAIN-SUFFIX", "value": "baidu.com", "noResolve": false }}] }},
                {{ "target": "Proxy", "atoms": [] }}
            ],
            "providers": {{}},
            "geo": {{}},
            "settings": {{
                "dns": {{
                    "enable": true,
                    "ipv6": true,
                    "enhanced-mode": "fake-ip",
                    "nameserver": ["udp://127.0.0.1:1"],
                    "direct-nameserver": ["udp://127.0.0.1:{direct_port}"],
                    "default-nameserver": ["udp://127.0.0.1:{direct_port}"]
                }}
            }}
        }}"#
    );
    let profile =
        Arc::new(CompiledRoutingProfile::from_json_bytes(profile_json.as_bytes()).unwrap());
    let router = Arc::new(TunnelRouter::new(profile, TunnelRouterOptions::default()).unwrap());
    let counters = DnsCounters::default();

    // 1. HTTPS(65) for explicit DIRECT domain must fast-path immediately (empty NOERROR).
    let q_https = DnsRequest::build_query("www.baidu.com", 65, 0x9401).unwrap();
    let reply_https = handle_dns_wire_query(&router, &q_https.raw, Ipv6Mode::FilterAaaa, &counters)
        .await
        .expect("HTTPS(65) fast-path reply");
    let ans_https = q_https.parse_address_answer(&reply_https).unwrap();
    assert_eq!(ans_https.addresses, Vec::<IpAddr>::new());
    assert_eq!(ans_https.rcode, 0);
    assert_eq!(counters.snapshot().https_filtered, 1);

    // 2. A(1) for explicit DIRECT domain must resolve via DnsPurpose::Direct (180.101.49.44).
    let q_a = DnsRequest::build_query("www.baidu.com", 1, 0x9402).unwrap();
    let reply_a = handle_dns_wire_query(&router, &q_a.raw, Ipv6Mode::FilterAaaa, &counters)
        .await
        .expect("A query direct reply");
    let ans_a = q_a.parse_address_answer(&reply_a).unwrap();
    assert_eq!(
        ans_a.addresses,
        vec![IpAddr::V4(Ipv4Addr::new(180, 101, 49, 44))]
    );
    assert_eq!(counters.snapshot().real_replies, 1);
    assert_eq!(counters.snapshot().errors, 0);
}

#[test]
fn block_quic_udp_443_protects_tproxy_and_tun_real_overseas_ips() {
    let cn = CnIpSets {
        ipv4: vec!["113.142.0.0/16".to_owned()],
        ipv6: Vec::new(),
    };
    let tproxy_cfg = RouterConfig {
        proxy_mode: ProxyMode::Tproxy,
        block_quic_udp_443: true,
        proxy_router_self: true,
        acl_mode: AclMode::Blocklist,
        acl_ips: vec!["10.0.0.11".to_owned()],
        bypass_cn_ip: true,
        ..RouterConfig::default()
    };
    let nft = generate_nftables_ruleset(&tproxy_cfg, &cn);

    // Forward leak_guard protects LAN real overseas IP UDP/443 while skipping daemon, tproxy, ACL, LAN & CN.
    let lg_start = nft.find("chain leak_guard {").expect("leak_guard chain");
    let lg_end = nft[lg_start..].find("\n    }").unwrap() + lg_start;
    let lg = &nft[lg_start..lg_end];
    assert!(lg.contains("meta mark & 0x0000ffff == 0x162 return"));
    assert!(lg.contains("meta mark & 0x0000ffff == 0x161 return"));
    assert!(lg.contains("ip saddr @acl_ipv4 return"));
    assert!(lg.contains("ip daddr @reserved_ipv4 return"));
    assert!(lg.contains("ip daddr @cn_ipv4 return"));
    assert!(lg.contains("udp dport 443 reject with icmpx port-unreachable"));

    // Router-self output leak_guard_output rejects real overseas IP UDP/443 while preserving lo, daemon, tproxy & CN.
    let output_guard_start = nft
        .find("chain leak_guard_output {")
        .expect("leak_guard_output chain");
    let output_guard_end = nft[output_guard_start..].find("\n    }").unwrap() + output_guard_start;
    let lgo = &nft[output_guard_start..output_guard_end];
    assert!(lgo.contains("meta mark & 0x0000ffff == 0x162 return"));
    assert!(lgo.contains("meta mark & 0x0000ffff == 0x161 return"));
    assert!(lgo.contains("oifname \"lo\" return"));
    assert!(lgo.contains("ip daddr @cn_ipv4 return"));
    assert!(lgo.contains("udp dport 443 reject with icmpx port-unreachable"));

    // tproxy_dispatch lets real overseas IP UDP/443 return AFTER @cn_ipv4 bypass and BEFORE catch-all tproxy.
    let td_start = nft
        .find("chain tproxy_dispatch {")
        .expect("tproxy_dispatch chain");
    let td_end = nft[td_start..].find("\n    }").unwrap() + td_start;
    let td = &nft[td_start..td_end];
    let cn_pos = td.find("ip daddr @cn_ipv4 return").unwrap();
    let quic_ret_pos = td.find("\n        udp dport 443 return").unwrap();
    let catchall_pos = td
        .find("meta nfproto ipv4 meta l4proto { tcp, udp } tproxy ip to :")
        .unwrap();
    assert!(cn_pos < quic_ret_pos && quic_ret_pos < catchall_pos);

    // TUN mode also emits leak_guard + udp dport 443 return in tun_dispatch.
    let tun_cfg = RouterConfig {
        proxy_mode: ProxyMode::Tun,
        ..tproxy_cfg
    };
    let tun_nft = generate_nftables_ruleset(&tun_cfg, &cn);
    assert!(tun_nft.contains("chain leak_guard {"));
    let tund_start = tun_nft.find("chain tun_dispatch {").unwrap();
    let tund_end = tun_nft[tund_start..].find("\n    }").unwrap() + tund_start;
    let tund = &tun_nft[tund_start..tund_end];
    assert!(tund.contains("\n        udp dport 443 return"));
}

#[tokio::test]
async fn dns_server_returns_rfc_nxdomain_for_port_agnostic_wrl_reject() {
    use lave_core::dns::DnsRequest;
    use lave_core::profile::CompiledRoutingProfile;
    use lave_openwrt::dns_server::{DnsCounters, handle_dns_wire_query};
    use lave_runtime::{TunnelRouter, TunnelRouterOptions};
    use std::sync::Arc;

    let profile_json = br#"{
        "version": 1,
        "sourceSHA256": "openwrt-nxdomain-test",
        "nodes": [{
            "name": "US-1",
            "type": "anytls",
            "server": "127.0.0.1",
            "port": 443,
            "password": "pw",
            "sni": "us.example",
            "alpn": ["h2"],
            "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "udp": true
        }],
        "groups": [{ "name": "Proxy", "type": "select", "proxies": ["US-1"] }],
        "rules": [{ "target": "Proxy", "atoms": [] }],
        "providers": {},
        "geo": {},
        "settings": {
            "dns": {
                "enable": true,
                "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.19.0.0/16",
                "nameserver": ["udp://127.0.0.1:1"],
                "default-nameserver": ["udp://127.0.0.1:1"]
            }
        }
    }"#;
    let profile = Arc::new(CompiledRoutingProfile::from_json_bytes(profile_json).unwrap());
    let opts = TunnelRouterOptions {
        wrl_rules: Some(
            "version 1\n\
             rule domain(mask.icloud.com) || domain(mask-h2.icloud.com) || domain(use-application-dns.net) -> reject\n\
             rule domain(only443.example) && tcp:443 -> reject\n"
                .to_owned(),
        ),
        ..TunnelRouterOptions::default()
    };
    let router = Arc::new(TunnelRouter::new(profile, opts).unwrap());
    let counters = DnsCounters::default();

    for (host, qtype) in [
        ("mask.icloud.com", 1u16),
        ("mask.icloud.com", 28u16),
        ("mask.icloud.com", 65u16),
        ("mask-h2.icloud.com", 1u16),
        ("use-application-dns.net", 1u16),
    ] {
        let req = DnsRequest::build_query(host, qtype, 0x9501).unwrap();
        let reply = handle_dns_wire_query(&router, &req.raw, Ipv6Mode::FilterAaaa, &counters)
            .await
            .expect("NXDOMAIN reply");
        assert_eq!(
            reply[3] & 0x0F,
            3,
            "{host} qtype={qtype} must return NXDOMAIN"
        );
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 0);
    }

    // Port-specific reject must NOT NXDOMAIN DNS A queries.
    let q_only443 = DnsRequest::build_query("only443.example", 1, 0x9502).unwrap();
    let r_only443 = handle_dns_wire_query(&router, &q_only443.raw, Ipv6Mode::FilterAaaa, &counters)
        .await
        .expect("Fake-IP reply");
    assert_eq!(r_only443[3] & 0x0F, 0);
    assert_eq!(u16::from_be_bytes([r_only443[6], r_only443[7]]), 1);
}

#[test]
fn nftables_enforces_16bit_mark_bitfield_dscp_bridge_coexistence_and_loopback_api_default() {
    // 1. Default API listen address MUST be loopback-only (`127.0.0.1:9090`).
    let default_cfg = RouterConfig::default();
    assert_eq!(default_cfg.api_listen, "127.0.0.1:9090");

    // 2. Across EVERY proxy/DNS/CAKE mode, zero unmasked full-word `meta mark 0x` or
    //    `meta mark set 0x` may appear (upper 16 bits belong to WanFuse & CAKE act_ctinfo).
    for proxy_mode in [ProxyMode::Tproxy, ProxyMode::Tun, ProxyMode::Redirect] {
        let cfg = RouterConfig {
            proxy_mode,
            ipv6_mode: Ipv6Mode::DualStack,
            dns_mode: DnsMode::NftHijack,
            proxy_router_self: true,
            tide_cake: true,
            tide_cake_ingress: true,
            wanfuse_dscp_bridge: false,
            ..RouterConfig::default()
        };
        let nft = generate_nftables_ruleset(&cfg, &CnIpSets::default());
        assert!(
            !nft.contains("meta mark 0x"),
            "{proxy_mode:?} emitted unmasked full-word mark match:\n{nft}"
        );
        assert!(
            !nft.contains("meta mark set 0x"),
            "{proxy_mode:?} emitted unmasked full-word mark write:\n{nft}"
        );
        for cmd in render_ip_route_commands(&cfg) {
            if cmd.contains("fwmark") {
                assert!(
                    cmd.contains("/0xffff"),
                    "ip rule must mask lower 16 bits: {cmd}"
                );
            }
        }
    }

    // 3. When `wanfuse_dscp_bridge = true` alongside `tide_cake`, `chain cake_dscp` MUST coexist:
    //    preserve WanFuse Schema v1 DSCP intents (`10/12/18/26/34/46`) and guard 3-tier `ct bytes`
    //    with `ct state established` so `ct state new` packets reach main-router WanFuse intact!
    let bridge_cfg = RouterConfig {
        tide_cake: true,
        tide_cake_ingress: true,
        wanfuse_dscp_bridge: true,
        ..RouterConfig::default()
    };
    let bridge_nft = generate_nftables_ruleset(&bridge_cfg, &CnIpSets::default());
    assert!(
        bridge_nft.contains("chain cake_dscp {"),
        "cake_dscp must coexist with wanfuse_dscp_bridge for established flows"
    );
    assert!(bridge_nft.contains("ip dscp { af11, af12, af21, af31, af41, ef } return"));
    assert!(bridge_nft.contains("ip6 dscp { af11, af12, af21, af31, af41, ef } return"));
    assert!(bridge_nft.contains("ct state established ct bytes > 1048576 ip dscp set cs1"));
    assert!(bridge_nft.contains("ct state established ct bytes <= 131072 ip dscp set cs4"));
    assert!(bridge_nft.contains("ct state established ct bytes > 1048576 ip6 dscp set cs1"));
}

#[test]
fn write_atomic_creates_mode_0600_files_and_propagates_errors() {
    let dir = std::env::temp_dir().join(format!("lave-write-atomic-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let target = dir.join("secret.json");
    lave_openwrt::api::write_atomic(&target, br#"{"secret":"ok"}"#).expect("write_atomic");
    assert_eq!(std::fs::read(&target).unwrap(), br#"{"secret":"ok"}"#);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "atomic target must have 0600 permissions");
    }

    // Writing over a directory path must return Err rather than silently succeeding.
    let err = lave_openwrt::api::write_atomic(&dir, b"bad");
    assert!(err.is_err(), "writing to directory path must return Err");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn zhidu_subscription_auto_upgrade_etag_304_and_metadata_roundtrip() {
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    daemon
        .ctx
        .allow_private_fetch
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let api = daemon.api_server.local_addr();
    let json = |b: &str| serde_json::from_str::<serde_json::Value>(b).unwrap();

    // Build a 织渡 lave.json payload with metadata and serve it with ETag + 304 support.
    let mut profile_doc: serde_json::Value = serde_json::from_str(include_str!(
        "../../lave-core/tests/fixtures/public-routing.json"
    ))
    .unwrap();
    // Imported subscriptions are egress-validated like on the iPhone: give the structural
    // fixture's nodes the fields a dialable AnyTLS node needs.
    for node in profile_doc["nodes"].as_array_mut().unwrap() {
        let server = node["server"].clone();
        node["password"] = "fixture-only".into();
        node["sni"] = server;
        node["alpn"] = serde_json::json!(["h2", "http/1.1"]);
    }
    profile_doc["zhidu"] = serde_json::json!({
        "schemaVersion": 1,
        "provider": "zhidu",
        "workbenchOrigin": "https://app.zhidu.app",
        "collectionName": "软路由织渡合集",
        "releaseId": "rel_openwrt_01",
        "publishedAt": "2026-11-30T15:00:00Z",
        "refreshIntervalHours": 6,
        "omittedNodes": [{ "name": "旧节点", "type": "ss" }],
        "droppedRules": 1
    });
    let body_str = serde_json::to_string(&profile_doc).unwrap();
    let etag = "\"zhidu-etag-v1\"";

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sub_addr = listener.local_addr().unwrap();
    let seen_304 = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen_304_srv = std::sync::Arc::clone(&seen_304);
    let body_srv = body_str.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let body = body_srv.clone();
            let c304 = std::sync::Arc::clone(&seen_304_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = req.split_whitespace().nth(1).unwrap_or("/");
                let has_etag = req.lines().any(|l| {
                    l.to_ascii_lowercase().starts_with("if-none-match:") && l.contains(etag)
                });
                let resp = if path == "/s/tok_0123456789abcdef0123/lave.json" {
                    if has_etag {
                        c304.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        format!(
                            "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nSubscription-Userinfo: upload=10; download=20; total=1000; expire=1900000000\r\nConnection: close\r\n\r\n"
                        )
                    } else {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {etag}\r\nSubscription-Userinfo: upload=10; download=20; total=1000; expire=1900000000\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned()
                };
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 1. Separate-token Loon link pasted into `nodes` slot must return actionable 400 error.
    let bad_loon = format!(r#"{{"url":"http://{sub_addr}/s/tok_0123456789abcdef0123/loon.conf"}}"#);
    let (st_bad, body_bad) = http_call(
        api,
        "PUT",
        "/api/v1/subscriptions/nodes",
        None,
        Some(&bad_loon),
    )
    .await;
    assert_eq!(st_bad, 400, "{body_bad}");
    assert!(body_bad.contains("lave.json"), "{body_bad}");

    // 2. Pasting Mihomo link auto-upgrades to `lave.json` and fetches 200 with metadata.
    let mihomo_req =
        format!(r#"{{"url":"http://{sub_addr}/s/tok_0123456789abcdef0123/mihomo.yaml"}}"#);
    let (st_ok, body_ok) = http_call(
        api,
        "PUT",
        "/api/v1/subscriptions/nodes",
        None,
        Some(&mihomo_req),
    )
    .await;
    assert_eq!(st_ok, 200, "{body_ok}");
    let put_json = json(&body_ok);
    assert_eq!(put_json["autoUpgradedFrom"], "mihomo.yaml");
    assert!(
        put_json["status"]["urlHint"]
            .as_str()
            .unwrap()
            .ends_with("/s/…/lave.json")
    );

    // Wait for first background fetch to finish.
    let mut nodes_st = serde_json::Value::Null;
    for _ in 0..50 {
        let (_, b) = http_call(api, "GET", "/api/v1/subscriptions", None, None).await;
        nodes_st = json(&b)["nodes"].clone();
        if nodes_st["updating"] == false && nodes_st["lastOkMs"].as_u64().unwrap_or(0) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    }
    assert_eq!(nodes_st["lastError"], serde_json::Value::Null, "{nodes_st}");
    assert_eq!(nodes_st["isZhidu"], true);
    assert_eq!(nodes_st["format"], "zhidu-lave");
    assert_eq!(nodes_st["etag"], etag);
    assert_eq!(nodes_st["notModified"], false);
    assert_eq!(nodes_st["zhidu"]["collectionName"], "软路由织渡合集");
    assert_eq!(nodes_st["zhidu"]["omittedNodes"][0]["type"], "ss");

    // 3. Second refresh sends If-None-Match and handles 304 Not Modified without losing metadata.
    let (st_upd, _) = http_call(
        api,
        "POST",
        "/api/v1/subscriptions/nodes/update",
        None,
        Some("{}"),
    )
    .await;
    assert_eq!(st_upd, 200);
    for _ in 0..50 {
        let (_, b) = http_call(api, "GET", "/api/v1/subscriptions", None, None).await;
        nodes_st = json(&b)["nodes"].clone();
        if nodes_st["updating"] == false && nodes_st["notModified"] == true {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    }
    assert_eq!(seen_304.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(nodes_st["notModified"], true, "{nodes_st}");
    assert_eq!(nodes_st["zhidu"]["collectionName"], "软路由织渡合集");
    assert_eq!(nodes_st["usage"]["total"], 1000);

    // 4. Telemetry exposes zhiduWorkbenchOrigin and summary.zhidu.
    let (_, tel_raw) = http_call(api, "GET", "/api/v1/telemetry", None, None).await;
    let tel = json(&tel_raw);
    assert_eq!(tel["zhiduWorkbenchOrigin"], "https://app.zhidu.app");
    assert_eq!(tel["summary"]["zhidu"]["releaseId"], "rel_openwrt_01");

    daemon.stop().await;
}

#[tokio::test]
async fn hardening_regressions_http_framing_acl_fake_ip_and_cake_wanfuse_dscp() {
    let mut cfg = RouterConfig {
        topology: RouterTopology::SideRouter,
        dns_mode: DnsMode::NftHijack,
        acl_mode: AclMode::Blocklist,
        acl_ips: vec!["10.0.0.50".to_owned()],
        tide_cake: true,
        ipv6_mode: Ipv6Mode::FilterAaaa,
        ..RouterConfig::default()
    };
    let nft = generate_nftables_ruleset(&cfg, &CnIpSets::default());
    let dns_chain = &nft[nft.find("chain dns_hijack").unwrap()..];
    let dns_chain = &dns_chain[..dns_chain.find("\n    }").unwrap()];
    assert!(
        dns_chain.contains("ip saddr @acl_ipv4 return"),
        "Blocklist hosts must bypass dns_hijack"
    );
    assert!(
        dns_chain.contains("meta nfproto ipv4"),
        "non-dual-stack dns_hijack must not trap IPv6 UDP/TCP 53 into IPv4-only listener"
    );
    let cake_chain = &nft[nft.find("chain cake_dscp").unwrap()..];
    let cake_chain = &cake_chain[..cake_chain.find("\n    }").unwrap()];
    assert!(cake_chain.contains("ip dscp { af11, af12, af21, af31, af41, ef } return"));
    assert!(cake_chain.contains("ip6 dscp set"));
    let side_nat = &nft[nft.find("chain side_router_nat").unwrap()..];
    let side_nat = &side_nat[..side_nat.find("\n    }").unwrap()];
    assert!(side_nat.contains("meta nfproto ipv4"));

    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    let api_addr = daemon.api_server.local_addr();

    let mut s1 = TcpStream::connect(api_addr).await.unwrap();
    s1.write_all(
        b"POST /api/v1/trace HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    )
    .await
    .unwrap();
    let (st_te, _, _) = read_one_http(&mut s1).await;
    assert_eq!(st_te, 501);

    let mut s2 = TcpStream::connect(api_addr).await.unwrap();
    s2.write_all(
        b"POST /api/v1/trace HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: notanumber\r\n\r\n",
    )
    .await
    .unwrap();
    let (st_cl, _, _) = read_one_http(&mut s2).await;
    assert_eq!(st_cl, 400);

    cfg.low_memory = true;
    let large_cn = CnIpSets {
        ipv4: (0..300)
            .map(|i| format!("114.{}.{}.0/24", i / 256, i % 256))
            .collect(),
        ipv6: Vec::new(),
    };
    let low_nft = generate_nftables_ruleset(&cfg, &large_cn);
    assert!(low_nft.contains("policy memory"));

    // 3. Telemetry exposes explicit `interceptDesired` & `dataplaneActive` alongside `intercept`.
    let (st_tel, tel_body) = http_call(api_addr, "GET", "/api/v1/telemetry", None, None).await;
    assert_eq!(st_tel, 200);
    let tel: serde_json::Value = serde_json::from_str(&tel_body).unwrap();
    assert_eq!(tel["intercept"], true);
    assert_eq!(tel["interceptDesired"], true);
    assert_eq!(tel["dataplaneActive"], true);

    // 4. Device ACL applies consistently across `dns_hijack`, `leak_guard`, AND `quic_reject_forward`:
    //    - Blocklist: excluded IP bypasses real-IP `@quic_reject_v4/v6`, while Fake-IP `198.19.128.0/17` stays rejected.
    let qrf_block = &nft[nft.find("chain quic_reject_forward").unwrap()..];
    let qrf_block = &qrf_block[..qrf_block.find("\n    }").unwrap()];
    let fake_pos = qrf_block.find("ip daddr 198.19.128.0/17").unwrap();
    let acl_pos = qrf_block.find("ip saddr @acl_ipv4 return").unwrap();
    let real_pos = qrf_block.find("ip daddr @quic_reject_v4").unwrap();
    assert!(
        fake_pos < acl_pos && acl_pos < real_pos,
        "Blocklist must keep Fake-IP QUIC reject while bypassing real-IP @quic_reject_v4/v6"
    );

    //    - Allowlist: non-allowlisted hosts bypass `dns_hijack`, `leak_guard`, and real-IP `@quic_reject_v4/v6`.
    let allow_cfg = RouterConfig {
        dns_mode: DnsMode::Dnsmasq,
        acl_mode: AclMode::Allowlist,
        acl_ips: vec!["10.0.0.88".to_owned()],
        acl_macs: vec!["aa:bb:cc:dd:ee:01".to_owned()],
        block_dot_853: true,
        block_quic_udp_443: true,
        tide_quic_reject: true,
        ..RouterConfig::default()
    };
    let allow_nft = generate_nftables_ruleset(&allow_cfg, &CnIpSets::default());
    assert!(allow_nft.contains("chain dns_hijack_action {"));
    assert!(allow_nft.contains("ip saddr @acl_ipv4 goto dns_hijack_action"));
    assert!(allow_nft.contains("ether saddr @acl_mac goto dns_hijack_action"));
    assert!(allow_nft.contains("chain leak_guard_action {"));
    assert!(allow_nft.contains("ip saddr @acl_ipv4 goto leak_guard_action"));
    assert!(allow_nft.contains("chain quic_reject_real_action {"));
    assert!(allow_nft.contains("ip saddr @acl_ipv4 goto quic_reject_real_action"));

    daemon.stop().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn home_gate_daemon_lifecycle_redacts_password_and_relays_pinned_client() {
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    let tmp_dir = std::env::temp_dir().join(format!("lave-openwrt-hg-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let key_path = tmp_dir.join("key.pem");
    let cert_path = tmp_dir.join("cert.pem");
    let cnf_path = tmp_dir.join("openssl.cnf");
    let pw_path = tmp_dir.join("home_gate.pass");
    std::fs::write(
        &cnf_path,
        "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=home.example.com\n[v3]\nsubjectAltName=DNS:home.example.com,IP:127.0.0.1\n",
    )
    .unwrap();
    let test_auth = "example-home-gate-fixture";
    std::fs::write(&pw_path, format!("{test_auth}\n")).unwrap();

    assert!(
        std::process::Command::new("openssl")
            .args([
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out"
            ])
            .arg(&key_path)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::process::Command::new("openssl")
            .args(["req", "-new", "-x509", "-key"])
            .arg(&key_path)
            .args(["-out"])
            .arg(&cert_path)
            .args(["-days", "1", "-config"])
            .arg(&cnf_path)
            .status()
            .unwrap()
            .success()
    );

    // Local echo backend inside allowed CIDR 127.0.0.1/32
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let mut buf = [0u8; 256];
            if let Ok(n) = s.read(&mut buf).await
                && n > 0
            {
                let _ = s.write_all(&buf[..n]).await;
            }
            let _ = s.shutdown().await;
        }
    });

    let cfg = RouterConfig {
        proxy_mode: ProxyMode::Mixed,
        routing_mark: 0,
        mixed_listen: "127.0.0.1:0".to_owned(),
        dns_listen: "127.0.0.1:0".to_owned(),
        api_listen: "127.0.0.1:0".to_owned(),
        home_gate_enabled: true,
        home_gate_listen: "127.0.0.1:0".to_owned(),
        home_gate_cert_path: Some(cert_path),
        home_gate_key_path: Some(key_path),
        home_gate_password_file: Some(pw_path),
        home_gate_allowed_cidrs: vec!["127.0.0.1/32".to_owned()],
        home_gate_allow_all_targets: false,
        home_gate_allow_udp: true,
        ..RouterConfig::default()
    };

    let daemon = LaveDaemon::start(cfg)
        .await
        .expect("start daemon with home gate");
    let api_addr = daemon.api_server.local_addr();
    let hg_port = daemon
        .home_gate
        .as_ref()
        .expect("home_gate running")
        .local_addr()
        .port();

    // 1. Telemetry exposes sanitized Home Gate snapshot + 64-char SHA-256 cert fingerprint.
    let (st_tel, tel_body) = http_call(api_addr, "GET", "/api/v1/telemetry", None, None).await;
    assert_eq!(st_tel, 200);
    assert!(!tel_body.contains(test_auth));
    let tel: serde_json::Value = serde_json::from_str(&tel_body).unwrap();
    assert_eq!(tel["homeGate"]["running"], true);
    let fp = tel["homeGate"]["certFingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(fp.len(), 64);

    // 2. Config API reports password configured boolean and NEVER leaks the password.
    let (st_cfg, cfg_body) = http_call(api_addr, "GET", "/api/v1/config", None, None).await;
    assert_eq!(st_cfg, 200);
    assert!(!cfg_body.contains(test_auth));
    let cfg_json: serde_json::Value = serde_json::from_str(&cfg_body).unwrap();
    assert_eq!(cfg_json["routerConfig"]["homeGateEnabled"], true);
    assert_eq!(cfg_json["routerConfig"]["homeGatePasswordConfigured"], true);

    // 3. Snippet API returns password-redacted client node + valid WRL v1 rule.
    let (st_snip, snip_body) = http_call(
        api_addr,
        "GET",
        "/api/v1/home-gate/snippet?host=home.example.com&sni=home.example.com",
        None,
        None,
    )
    .await;
    assert_eq!(st_snip, 200);
    assert!(!snip_body.contains(test_auth));
    let snip_json: serde_json::Value = serde_json::from_str(&snip_body).unwrap();
    assert_eq!(snip_json["snippet"]["profileNode"]["fingerprint"], fp);
    let wrl_rule = snip_json["snippet"]["wrlRule"].as_str().unwrap();
    assert!(lave_core::WrlEngine::compile(wrl_rule).is_ok());

    // 4. Real pinned AnyTLS client connects through LaveDaemon's Home Gate to echo server.
    let node = lave_runtime::AnyTlsNodeConfig::new_direct(
        "HomeGateLive".to_owned(),
        "127.0.0.1".to_owned(),
        hg_port,
        "home.example.com".to_owned(),
        test_auth.to_owned(),
        vec!["h2".to_owned()],
        &fp,
        true,
    )
    .unwrap();
    let echo_target =
        lave_core::socks::SocksTarget::from_host_port("127.0.0.1", echo_addr.port()).unwrap();
    let (mut reader, writer, _peer_ip) = lave_runtime::anytls_client::open_anytls_stream(
        &node,
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        &echo_target,
    )
    .await
    .expect("pinned AnyTLS client must dial Home Gate");
    writer.write_payload(b"ping-home-gate").await.unwrap();
    let chunk = reader.read_chunk().await.unwrap().expect("echo payload");
    assert_eq!(chunk, b"ping-home-gate");
    let _ = writer.send_fin().await;

    // 5. Public IP outside allowed_cidrs is denied by Home Gate ACL.
    let blocked_target = lave_core::socks::SocksTarget::from_host_port("1.1.1.1", 80).unwrap();
    assert!(
        lave_runtime::anytls_client::open_anytls_stream(
            &node,
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            &blocked_target
        )
        .await
        .is_err()
    );

    echo_task.abort();
    daemon.stop().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// Minimal 织渡 server for the account-binding round trip: password login, Bearer-guarded
/// catalog / collection profile / rule-scheme pack, and a public tokenized delivery link.
#[allow(clippy::too_many_lines)]
/// Synthetic account token for the mock 织渡 (assembled from parts so it never reads like a
/// real credential in source).
fn mock_account_token() -> String {
    ["fixture", "mock-account", "sig_0123456789"].join(".")
}

#[allow(clippy::too_many_lines)] // one self-contained fixture server
async fn spawn_mock_zhidu(seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> SocketAddr {
    let acct = mock_account_token();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");
    let anytls = |name: &str, extra: serde_json::Value| {
        let mut n = serde_json::json!({
            "name": name, "type": "anytls", "server": "127.0.0.1", "port": 9,
            "password": "p", "sni": "node.example", "alpn": ["h2", "http/1.1"], "udp": true
        });
        n.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        n
    };
    let profile = |collection: &str, nodes: Vec<serde_json::Value>| {
        let names: Vec<String> = nodes
            .iter()
            .map(|n| n["name"].as_str().unwrap().to_owned())
            .collect();
        let mut select = vec!["♻️ 自动选择".to_owned()];
        select.extend(names.iter().cloned());
        select.push("DIRECT".to_owned());
        serde_json::to_string(&serde_json::json!({
            "version": 1,
            "sourceSHA256": format!("src-{collection}"),
            "nodes": nodes,
            "groups": [
                {"name": "🚀 节点选择", "type": "select", "proxies": select},
                {"name": "♻️ 自动选择", "type": "url-test", "proxies": names,
                 "url": "http://www.gstatic.com/generate_204", "interval": 300, "tolerance": 50},
                {"name": "🇺🇸 美国节点", "type": "select", "proxies": [names[0].clone()]}
            ],
            "rules": [
                {"target": "DIRECT", "atoms": [{"kind": "DOMAIN-SUFFIX", "value": "cn", "noResolve": false}]},
                {"target": "🚀 节点选择", "atoms": []}
            ],
            "providers": {},
            "geo": {},
            "settings": {"mode": "rule"},
            "zhidu": {"schemaVersion": 1, "provider": "zhidu", "workbenchOrigin": "https://app.zhidu.app",
                      "collectionName": collection, "releaseId": format!("rel-{collection}")}
        }))
        .unwrap()
    };
    let profile_a = profile(
        "example-airport",
        vec![
            anytls("🇺🇸 US Edge 1", serde_json::json!({})),
            anytls(
                "🇭🇰 HK Edge 1",
                serde_json::json!({ "skip-cert-verify": true }),
            ),
        ],
    );
    let profile_b = profile("备用机场", vec![anytls("🇯🇵 JP 1", serde_json::json!({}))]);
    let pack = serde_json::to_string(&serde_json::json!({
        "schemaVersion": 1, "kind": "lave-rule-pack",
        "groups": [{"name": "🤖 AI 服务", "type": "select", "proxies": ["节点选择"]}],
        "rules": [
            {"target": "🤖 AI 服务", "atoms": [{"kind": "DOMAIN-SUFFIX", "value": "openai.com", "noResolve": false}]},
            {"target": "DIRECT", "atoms": [{"kind": "DOMAIN-SUFFIX", "value": "baidu.com", "noResolve": false}]},
            {"target": "节点选择", "atoms": []}
        ],
        "providers": {}, "geo": {}
    }))
    .unwrap();
    let catalog = serde_json::to_string(&serde_json::json!({
        "schemaVersion": 1,
        "account": {"name": "owner", "workbenchOrigin": origin},
        "fetchedAt": "2026-12-03T00:00:00Z",
        "collections": [
            {"id": "11111111-1111-4111-8111-111111111111", "name": "example-airport", "published": true,
             "hasUnpublishedChanges": false, "healthStatus": "healthy", "currentReleaseId": "rel-example-airport",
             "nodeCount": 2, "policyCount": 3, "serviceRuleSetCount": 1, "customRuleCount": 0,
             "updatedAt": null, "lastRefreshAt": null,
             "laveUrl": format!("{origin}/s/tokA_0123456789abcdef0123/lave.json"),
             "profileApiPath": "/api/lave/account/collections/11111111-1111-4111-8111-111111111111/lave.json",
             "usage": {"upload": 1, "download": 2, "total": 100, "expire": 1_900_000_000}},
            {"id": "22222222-2222-4222-8222-222222222222", "name": "备用机场", "published": true,
             "hasUnpublishedChanges": true, "healthStatus": "healthy", "currentReleaseId": "rel-b",
             "nodeCount": 1, "policyCount": 3, "serviceRuleSetCount": null, "customRuleCount": null,
             "updatedAt": null, "lastRefreshAt": null, "laveUrl": null,
             "profileApiPath": "/api/lave/account/collections/22222222-2222-4222-8222-222222222222/lave.json",
             "usage": null},
            {"id": "33333333-3333-4333-8333-333333333333", "name": "草稿", "published": false,
             "hasUnpublishedChanges": false, "healthStatus": "unknown", "currentReleaseId": null,
             "nodeCount": null, "policyCount": null, "serviceRuleSetCount": null, "customRuleCount": null,
             "updatedAt": null, "lastRefreshAt": null, "laveUrl": null,
             "profileApiPath": "/api/lave/account/collections/33333333-3333-4333-8333-333333333333/lave.json",
             "usage": null}
        ],
        "ruleSchemes": [
            {"id": "44444444-4444-4444-8444-444444444444", "name": "家庭规则", "originCollectionId": null,
             "latestVersion": 3, "graphSha256": "ab12", "serviceCount": 2, "ruleCount": 3, "groupCount": 1,
             "updatedAt": "2026-12-02T00:00:00Z",
             "rulesApiPath": "/api/lave/account/schemes/44444444-4444-4444-8444-444444444444/rules.json"}
        ]
    }))
    .unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let (seen, profile_a, profile_b, pack, catalog, acct) = (
                std::sync::Arc::clone(&seen),
                profile_a.clone(),
                profile_b.clone(),
                pack.clone(),
                catalog.clone(),
                acct.clone(),
            );
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&raw);
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let len = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if body.len() >= len {
                            break;
                        }
                    }
                }
                let req = String::from_utf8_lossy(&raw).into_owned();
                let lower = req.to_ascii_lowercase();
                let mut parts = req.split_whitespace();
                let method = parts.next().unwrap_or("").to_owned();
                let path = parts.next().unwrap_or("/").to_owned();
                let authed = lower.contains(&format!(
                    "authorization: bearer {}",
                    acct.to_ascii_lowercase()
                ));
                seen.lock().unwrap().push(format!(
                    "{method} {path} auth={} caps={}",
                    lower.contains("authorization:"),
                    lower.contains("x-lave-capabilities: anytls-ca")
                ));
                let ok = |body: &str| {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let unauthorized = {
                    let body =
                        r#"{"ok":false,"error":{"code":"auth","message":"请重新连接织渡账号。"}}"#;
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let resp = match (method.as_str(), path.as_str()) {
                    ("POST", "/api/lave/auth/login") => {
                        if req.contains("\"password\":\"pw\"")
                            && req.contains("\"username\":\"owner\"")
                        {
                            ok(&format!(
                                r#"{{"ok":true,"token":"{acct}","expiresAt":"2027-03-01T00:00:00Z","account":{{"name":"owner"}}}}"#
                            ))
                        } else {
                            let body = r#"{"ok":false,"error":{"code":"invalid_credentials","message":"账号或密码错误"}}"#;
                            format!(
                                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                    }
                    ("GET", "/api/lave/account/catalog") if authed => ok(&catalog),
                    (
                        "GET",
                        "/api/lave/account/collections/22222222-2222-4222-8222-222222222222/lave.json",
                    ) if authed => ok(&profile_b),
                    (
                        "GET",
                        "/api/lave/account/schemes/44444444-4444-4444-8444-444444444444/rules.json",
                    ) if authed => ok(&pack),
                    ("GET", p) if p.starts_with("/api/lave/account/") => unauthorized,
                    ("GET", "/s/tokA_0123456789abcdef0123/lave.json") => ok(&profile_a),
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned(),
                };
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn zhidu_account_binding_lists_airports_switches_and_overlays_rule_schemes() {
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    daemon
        .ctx
        .allow_private_fetch
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let api = daemon.api_server.local_addr();
    let json = |b: &str| serde_json::from_str::<serde_json::Value>(b).unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let zhidu = spawn_mock_zhidu(std::sync::Arc::clone(&seen)).await;
    let origin = format!("http://{zhidu}");
    let wait_nodes = |pred: fn(&serde_json::Value) -> bool| async move {
        let mut st = serde_json::Value::Null;
        for _ in 0..80 {
            let (_, b) = http_call(api, "GET", "/api/v1/subscriptions", None, None).await;
            st = serde_json::from_str::<serde_json::Value>(&b).unwrap()["nodes"].clone();
            if st["updating"] == false && pred(&st) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        }
        st
    };

    // 1. Signed out; a wrong password surfaces 织渡's own message.
    let (_, b) = http_call(api, "GET", "/api/v1/zhidu/account", None, None).await;
    assert_eq!(json(&b)["connected"], false);
    let bad = format!(r#"{{"origin":"{origin}","username":"owner","password":"nope"}}"#);
    let (st, b) = http_call(
        api,
        "POST",
        "/api/v1/zhidu/account/connect",
        None,
        Some(&bad),
    )
    .await;
    assert_eq!(st, 400, "{b}");
    assert!(b.contains("账号或密码错误"), "{b}");

    // 2. Password login lists every airport + rule scheme, never leaking secrets.
    let good = format!(r#"{{"origin":"{origin}","username":"owner","password":"pw"}}"#);
    let (st, b) = http_call(
        api,
        "POST",
        "/api/v1/zhidu/account/connect",
        None,
        Some(&good),
    )
    .await;
    assert_eq!(st, 200, "{b}");
    let acct = json(&b);
    assert_eq!(acct["connected"], true);
    assert_eq!(acct["accountName"], "owner");
    assert_eq!(acct["collections"].as_array().unwrap().len(), 3);
    assert_eq!(acct["ruleSchemes"][0]["name"], "家庭规则");
    assert_eq!(acct["collections"][0]["hasPublicUrl"], true);
    assert!(
        !b.contains("mock-account"),
        "token must never reach the UI: {b}"
    );
    assert!(
        !b.contains("tokA_"),
        "tokenized delivery links must never reach the UI: {b}"
    );

    // 3. Switch to airport A (public link): fingerprint-less AnyTLS nodes load.
    let (st, b) = http_call(
        api,
        "POST",
        "/api/v1/zhidu/account/select",
        None,
        Some(r#"{"collectionId":"11111111-1111-4111-8111-111111111111"}"#),
    )
    .await;
    assert_eq!(st, 200, "{b}");
    let nodes = wait_nodes(|s| s["lastOkMs"].as_u64().unwrap_or(0) > 0).await;
    assert_eq!(nodes["lastError"], serde_json::Value::Null, "{nodes}");
    assert_eq!(nodes["stats"]["nodeCount"], 2);
    assert_eq!(nodes["zhidu"]["collectionName"], "example-airport");
    let (_, b) = http_call(api, "GET", "/api/v1/zhidu/account", None, None).await;
    assert_eq!(
        json(&b)["activeCollectionId"],
        "11111111-1111-4111-8111-111111111111"
    );
    let (_, tel) = http_call(api, "GET", "/api/v1/telemetry", None, None).await;
    let tel = json(&tel);
    assert_eq!(
        tel["summary"]["anytlsNodes"],
        serde_json::json!(["🇺🇸 US Edge 1", "🇭🇰 HK Edge 1"])
    );

    // 4. Overlay the Rule Library scheme onto A's nodes (re-mixed on refresh).
    let (st, b) = http_call(
        api,
        "POST",
        "/api/v1/zhidu/account/overlay",
        None,
        Some(r#"{"sourceType":"ruleScheme","sourceId":"44444444-4444-4444-8444-444444444444"}"#),
    )
    .await;
    assert_eq!(st, 200, "{b}");
    let nodes = wait_nodes(|s| !s["zhidu"]["ruleOverlay"].is_null()).await;
    assert_eq!(nodes["lastError"], serde_json::Value::Null, "{nodes}");
    assert_eq!(nodes["zhidu"]["ruleOverlay"]["sourceName"], "家庭规则");
    assert_eq!(nodes["zhidu"]["ruleOverlay"]["version"], 3);
    assert_eq!(nodes["zhidu"]["collectionName"], "example-airport");
    assert_eq!(nodes["stats"]["ruleCount"], 3);
    let (_, tel) = http_call(api, "GET", "/api/v1/telemetry", None, None).await;
    let groups = json(&tel)["summary"]["groupOrder"].clone();
    assert_eq!(groups[0], "🚀 节点选择", "{groups}");
    assert!(
        groups.as_array().unwrap().iter().any(|g| g == "🤖 AI 服务"),
        "{groups}"
    );
    let (_, b) = http_call(api, "GET", "/api/v1/zhidu/account", None, None).await;
    assert_eq!(
        json(&b)["overlay"]["sourceId"],
        "44444444-4444-4444-8444-444444444444"
    );

    // 5. A refresh with nothing changed keeps the live engine (byte-identical mix).
    let (st, _) = http_call(
        api,
        "POST",
        "/api/v1/subscriptions/nodes/update",
        None,
        Some("{}"),
    )
    .await;
    assert_eq!(st, 200);
    let nodes = wait_nodes(|s| s["notModified"] == true).await;
    assert_eq!(nodes["notModified"], true, "{nodes}");
    assert_eq!(nodes["zhidu"]["ruleOverlay"]["sourceName"], "家庭规则");

    // 6. Airport B has no public link → read through the account API; overlay resets.
    let (st, b) = http_call(
        api,
        "POST",
        "/api/v1/zhidu/account/select",
        None,
        Some(r#"{"collectionId":"22222222-2222-4222-8222-222222222222"}"#),
    )
    .await;
    assert_eq!(st, 200, "{b}");
    assert_eq!(json(&b)["overlay"], serde_json::Value::Null);
    let nodes = wait_nodes(|s| s["zhidu"]["collectionName"] == "备用机场").await;
    assert_eq!(nodes["lastError"], serde_json::Value::Null, "{nodes}");
    assert!(nodes["zhidu"]["ruleOverlay"].is_null(), "{nodes}");
    let (_, b) = http_call(api, "GET", "/api/v1/zhidu/account", None, None).await;
    assert_eq!(
        json(&b)["activeCollectionId"],
        "22222222-2222-4222-8222-222222222222"
    );

    // 7. Unpublished airports are refused.
    let (st, b) = http_call(
        api,
        "POST",
        "/api/v1/zhidu/account/select",
        None,
        Some(r#"{"collectionId":"33333333-3333-4333-8333-333333333333"}"#),
    )
    .await;
    assert_eq!(st, 400, "{b}");

    // 8. Signing out stops the token-only subscription but keeps the running nodes.
    let (st, b) = http_call(
        api,
        "POST",
        "/api/v1/zhidu/account/disconnect",
        None,
        Some("{}"),
    )
    .await;
    assert_eq!(st, 200, "{b}");
    assert_eq!(json(&b)["connected"], false);
    let (_, b) = http_call(api, "GET", "/api/v1/subscriptions", None, None).await;
    assert_eq!(json(&b)["nodes"]["linked"], false);
    let (_, tel) = http_call(api, "GET", "/api/v1/telemetry", None, None).await;
    assert_eq!(
        json(&tel)["summary"]["anytlsNodes"],
        serde_json::json!(["🇯🇵 JP 1"])
    );

    // 9. A 织渡 connect link signs straight back in.
    let link = format!(
        r#"{{"link":"lave://account?origin={}&token={}&account=owner"}}"#,
        origin.replace(':', "%3A").replace('/', "%2F"),
        mock_account_token()
    );
    let (st, b) = http_call(
        api,
        "POST",
        "/api/v1/zhidu/account/connect",
        None,
        Some(&link),
    )
    .await;
    assert_eq!(st, 200, "{b}");
    assert_eq!(json(&b)["connected"], true);

    // Wire-level guarantees: capability header on every request; the Bearer token only on
    // account-API calls, never on the public delivery link.
    let seen = seen.lock().unwrap().clone();
    assert!(seen.iter().all(|l| l.ends_with("caps=true")), "{seen:#?}");
    assert!(
        seen.iter()
            .filter(|l| l.contains("/s/tokA_"))
            .all(|l| l.contains("auth=false")),
        "{seen:#?}"
    );
    assert!(
        seen.iter()
            .filter(|l| l.starts_with("GET /api/lave/account/"))
            .all(|l| l.contains("auth=true")),
        "{seen:#?}"
    );
    assert!(
        seen.iter().any(|l| l.contains("/schemes/44444444")),
        "{seen:#?}"
    );
    daemon.stop().await;
}

#[tokio::test]
async fn doctor_distinguishes_an_explicit_proxy_from_an_unmarked_transparent_proxy() {
    let daemon = LaveDaemon::start_demo("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
        .await
        .expect("start demo");
    let api = daemon.api_server.local_addr();
    for (mode, intercept, mark, expected) in [
        (ProxyMode::Mixed, false, 0, true),
        (ProxyMode::Mixed, true, 0, false),
        (ProxyMode::Tproxy, false, 0, false),
        (ProxyMode::Tun, false, 0, false),
        (ProxyMode::Redirect, false, 0, false),
        (ProxyMode::Mixed, false, 0x1_0162, false),
        (ProxyMode::Tproxy, true, 0x162, true),
    ] {
        {
            let mut cfg = lave_openwrt::api::locked(&daemon.ctx.config);
            cfg.proxy_mode = mode;
            cfg.dns_mode = DnsMode::Disabled;
            cfg.intercept = intercept;
            cfg.proxy_router_self = false;
            cfg.routing_mark = mark;
        }
        let (status, body) = http_call(api, "POST", "/api/v1/doctor", None, Some("{}")).await;
        assert_eq!(status, 200);
        let doc: serde_json::Value = serde_json::from_str(&body).unwrap();
        let guard = doc["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["id"] == "loop_guard")
            .unwrap();
        assert_eq!(guard["ok"], expected, "{mode:?} {intercept} {mark}");
        if mark == 0 && expected {
            assert!(guard["detail"].as_str().unwrap().contains("显式代理"));
        }
    }
}
