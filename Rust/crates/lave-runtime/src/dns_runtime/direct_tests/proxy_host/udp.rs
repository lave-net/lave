//! Exercise the actual UDP planner with a local, manually sequenced DNS lane.
use super::*;
use crate::{TunnelRouter, TunnelRouterOptions, UdpEgress};
use lave_core::{profile::CompiledRoutingProfile, socks::SocksTarget};

const V4: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 8));
const V6: IpAddr = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 8));

async fn router(chain: bool) -> (Arc<TunnelRouter>, DuplexStream) {
    let spec = serde_json::json!({
        "version":1,"sourceSHA256":"local",
        "nodes":[
            {"name":"entry","type":"ss","server":NODE,"port":443,"cipher":"aes-128-gcm","password":"fixture"},
            {"name":"exit","type":"socks5","server":"hop.test","port":1080,"username":"fixture","password":"fixture","dialer-proxy":"entry","udp":true}
        ],
        "groups":[],"rules":[{"target":if chain { "exit" } else { "entry" },"atoms":[]}],
        "providers":{},"geo":{},"settings":{}
    });
    let profile = CompiledRoutingProfile::from_json_bytes(spec.to_string().as_bytes()).unwrap();
    let mut r = TunnelRouter::new(
        Arc::new(profile),
        TunnelRouterOptions {
            mode: "rules".into(),
            tide_cn_real_ip: false,
            tide_geoip_accel: false,
            ..Default::default()
        },
    )
    .unwrap();
    let (dns, peer) = fixture(true).await;
    r.dns = dns;
    (Arc::new(r), peer)
}

fn target() -> SocksTarget {
    SocksTarget::from_host_port("192.0.2.80", 3478).unwrap()
}

fn addresses(egress: UdpEgress, chain: bool) -> Vec<IpAddr> {
    let UdpEgress::Shadowsocks {
        node_addrs, hop, ..
    } = egress
    else {
        panic!("expected Shadowsocks")
    };
    assert_eq!(hop.is_some(), chain);
    node_addrs
}

#[tokio::test(start_paused = true)]
async fn plain_udp_starts_on_a_while_the_same_aaaa_still_serves_other_callers() {
    let (r, mut peer) = router(false).await;
    let dst = target();
    let mut plan = std::pin::pin!(r.plan_udp_for_client(&dst, None));
    let mut list = std::pin::pin!(r.resolve_udp_egress(&dst));
    let (a, aaaa) = tokio::select! {
        _ = &mut plan => panic!("answered before DNS"),
        _ = &mut list => panic!("answered before DNS"),
        qs = questions(&mut peer) => qs,
    };
    send(&mut peer, &a, 0).await;
    let route = timeout(Duration::from_millis(2), &mut plan)
        .await
        .expect("plain UDP waited for unused AAAA")
        .unwrap();
    assert_eq!(addresses(route.egress, false), [V4]);
    assert!(timeout(Duration::from_millis(2), &mut list).await.is_err());
    send(&mut peer, &aaaa, 0).await;
    let (_, both) = list.await.unwrap();
    assert_eq!(addresses(both, false), [V4, V6]);
    assert_eq!(r.dns.resolve(NODE, PURPOSE).await.unwrap(), [V4, V6]);
    assert!(
        timeout(Duration::from_millis(5), read(&mut peer))
            .await
            .is_err()
    );
    no_fallback(&r.dns);
}

#[tokio::test(start_paused = true)]
async fn udp_over_a_socks_hop_still_collects_both_control_addresses() {
    let (r, mut peer) = router(true).await;
    let dst = target();
    let mut plan = std::pin::pin!(r.plan_udp_for_client(&dst, None));
    let (a, aaaa) = tokio::select! {
        _ = &mut plan => panic!("answered before DNS"),
        qs = questions(&mut peer) => qs,
    };
    send(&mut peer, &a, 0).await;
    assert!(timeout(Duration::from_millis(2), &mut plan).await.is_err());
    send(&mut peer, &aaaa, 0).await;
    assert_eq!(addresses(plan.await.unwrap().egress, true), [V4, V6]);
    no_fallback(&r.dns);
}

#[tokio::test(start_paused = true)]
async fn plain_udp_keeps_ipv6_only_reachability_and_ipv4_preference() {
    for ipv4 in [true, false] {
        let (r, mut peer) = router(false).await;
        let serve = async {
            let (a, aaaa) = questions(&mut peer).await;
            send(&mut peer, &aaaa, 0).await;
            tokio::time::sleep(Duration::from_millis(4)).await;
            if ipv4 {
                send(&mut peer, &a, 0).await;
            } else {
                let wire = a.build_response(&[], 0);
                peer.write_u16(wire.len() as u16).await.unwrap();
                peer.write_all(&wire).await.unwrap();
            }
        };
        let dst = target();
        let (plan, ()) = tokio::join!(r.plan_udp_for_client(&dst, None), serve);
        let ips = addresses(plan.unwrap().egress, false);
        assert_eq!(ips[0], if ipv4 { V4 } else { V6 });
        no_fallback(&r.dns);
    }
}

#[tokio::test(start_paused = true)]
async fn network_change_or_denial_prevents_udp_setup() {
    for change in [false, true] {
        let (r, mut peer) = router(false).await;
        let serve = async {
            let (a, aaaa) = questions(&mut peer).await;
            if change {
                r.dns.clear_cache_sync();
            }
            let code = if change { 0 } else { DNS_RCODE_REFUSED };
            send(&mut peer, &a, code).await;
            send(&mut peer, &aaaa, code).await;
        };
        let dst = target();
        let (plan, ()) = tokio::join!(r.plan_udp_for_client(&dst, None), serve);
        assert!(plan.is_err());
        no_fallback(&r.dns);
    }
}
