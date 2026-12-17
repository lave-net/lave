//! Network resets must not turn cleanup into a second DNS failure.
use super::*;
use crate::{TunnelRouter, TunnelRouterOptions};
use lave_core::profile::CompiledRoutingProfile;

async fn router() -> (TunnelRouter, DuplexStream) {
    let profile = CompiledRoutingProfile::from_json_bytes(
        br#"{
        "version":1,"sourceSHA256":"cleanup","nodes":[],"groups":[],
        "rules":[{"target":"DIRECT","atoms":[]}],"geo":{},"providers":{}
    }"#,
    )
    .unwrap();
    let mut r = TunnelRouter::new(Arc::new(profile), TunnelRouterOptions::default()).unwrap();
    let mut dns = RuntimeDns::system_default().unwrap();
    dns.bootstrap.clear();
    dns.domestic_dot.clear();
    dns.system_fallback_permits.close();
    let (server, peer) = pool(&dns, 1).await;
    dns.normal = vec![server];
    r.dns = Arc::new(dns);
    (r, peer)
}

#[tokio::test(start_paused = true)]
async fn handoff_completion_keeps_the_new_lookup_and_lane() {
    let (r, _old) = router().await;
    r.on_network_change();
    let generation = r.dns.generation.load(Ordering::Acquire);
    let (_, mut fresh) = pool(&r.dns, 1).await;
    let job = begin(&r.dns, 1);
    let q = read(&mut fresh).await;
    r.flush_dns_on_network_change().await;
    send(&mut fresh, &q, 0).await;
    let answer = job.await.unwrap().expect("new network lookup was canceled");
    assert_eq!(answer.addresses.len(), 1);
    assert_eq!(r.dns.generation.load(Ordering::Acquire), generation);
    assert!(r.dns.try_cached_reply(&q, DnsPurpose::Direct).is_some());
    assert_eq!(r.dns.dot_pool.lock().await.len(), 1);
    assert_eq!(r.dns.upstream_recovery()["invalidatedLookups"], 0);
}

#[tokio::test(start_paused = true)]
async fn sync_reset_retires_the_old_lane_before_the_first_new_checkout() {
    let (r, _old) = router().await;
    assert_eq!(r.dns.dot_pool.lock().await.len(), 1);
    r.on_network_change();
    assert!(r.dns.dot_pool.lock().await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn sleep_relief_preserves_one_active_question_and_its_followers() {
    let (r, mut peer) = router().await;
    let (_, _idle) = pool(&r.dns, 2).await;
    let req = DnsRequest::build_query("cleanup.example", 1, 82).unwrap();
    let start = || {
        r.dns
            .address_answer(&req.name, 1, DnsPurpose::Routing, false)
    };
    let leader = start();
    let first_follower = start();
    let q = read(&mut peer).await;
    r.on_sleep_or_memory_relief();
    r.dns.release_idle().await;
    let late_follower = start();
    send(&mut peer, &q, 0).await;
    for job in [leader, first_follower, late_follower] {
        let answer = timeout(Duration::from_millis(200), job)
            .await
            .expect("must join the same lookup")
            .expect("memory relief canceled routing");
        assert_eq!(answer.into_ips(), [IpAddr::from([192, 0, 2, 8])]);
    }
    assert_eq!(r.dns.upstream_recovery()["invalidatedLookups"], 0);
    assert!(r.dns.try_cached_reply(&req, DnsPurpose::Routing).is_some());
    assert_eq!(r.dns.dot_pool.lock().await.len(), 1);
    r.dns.release_idle().await;
    assert!(r.dns.dot_pool.lock().await.is_empty());
    assert!(r.dns.try_cached_reply(&req, DnsPurpose::Routing).is_none());
}

#[tokio::test(start_paused = true)]
async fn handoff_stops_standalone_domestic_and_other_record_queries() {
    for qtype in [1, 28, 65, 12] {
        let (mut dns, mut peer, _direct, mut normal) = configured().await;
        dns.set_prefer_domestic_dot_for_direct(false);
        dns.direct.clear();
        let dns = Arc::new(dns);
        let job = {
            let dns = Arc::clone(&dns);
            tokio::spawn(async move {
                match qtype {
                    1 => dns
                        .resolve_domestic_encrypted_a("local.example")
                        .await
                        .map(|_| ()),
                    28 => dns
                        .resolve_domestic_encrypted_aaaa("local.example")
                        .await
                        .map(|_| ()),
                    _ => {
                        let req = DnsRequest::build_query("other.example", qtype, 51).unwrap();
                        dns.reply_request(&req, DnsPurpose::Routing)
                            .await
                            .map(|_| ())
                    }
                }
            })
        };
        let stream = if matches!(qtype, 1 | 28) {
            &mut peer
        } else {
            &mut normal
        };
        let seen = read(stream).await;
        assert_eq!(seen.qtype, qtype);
        dns.clear_cache_sync();
        let result = timeout(Duration::from_millis(10), job)
            .await
            .expect("old socket still waiting")
            .unwrap();
        assert!(result.is_err());
        assert_eq!(dns.upstream_recovery()["invalidatedLookups"], 1);
    }
}

#[tokio::test(start_paused = true)]
async fn domestic_reply_shares_the_network_and_ttl_guard_across_listeners() {
    let (mut r, _old) = router().await;
    let (dns, mut peer, _direct, _normal) = configured().await;
    r.dns = Arc::new(dns);
    let generation = r.associations.generation();
    let req = DnsRequest::build_query("domestic.example", 28, 8).unwrap();
    let (wire, ()) = tokio::join!(r.domestic_aaaa_reply(&req, generation), async {
        let q = read(&mut peer).await;
        let wire = q.build_response(
            &[(&[32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 14], 300)],
            0,
        );
        peer.write_u16(wire.len() as u16).await.unwrap();
        peer.write_all(&wire).await.unwrap();
    });
    let ans = req.parse_address_answer(&wire.unwrap()).unwrap();
    assert_eq!(ans.ttl, 60);
    let ip = ans.addresses[0];
    assert_eq!(
        r.associations.lookup(ip),
        lave_core::packet::DnsAssociationMatch::Unique(req.name.clone())
    );
    r.on_network_change();
    assert!(r.domestic_aaaa_reply(&req, generation).await.is_err());
    assert_eq!(
        r.associations.lookup(ip),
        lave_core::packet::DnsAssociationMatch::Unknown
    );
}
