use super::*;
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
};

async fn expect_associate(peer: &mut Peer) {
    let mut cmd = [0; 10];
    peer.read_exact(&mut cmd).await.unwrap();
    assert_eq!(cmd, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
}

#[tokio::test]
async fn udp_only_claims_one_matching_unused_hop_and_keeps_control_open() {
    for (warm, trim_before, trim_during) in [
        (true, false, false),
        (false, false, false),
        (false, true, false),
        (true, false, true),
    ] {
        let f = TestChain::new().await;
        let socket = UdpSocket::bind(f.key.peer).await.unwrap();
        let pool = &f.router.ss_preconnect;
        let target = SocksTarget::from_host_port("192.0.2.80", 3478).unwrap();
        let ready = if warm {
            let peer = f.prepare(&[1, 0]).await;
            tests::wait_for(|| pool.idle_count() == 1).await;
            Some(peer)
        } else {
            None
        };
        let route = f.router.plan_udp_for_client(&target, None).await.unwrap();
        if trim_before {
            f.router.on_sleep_or_memory_relief();
        }
        assert_eq!(pool.idle_count(), usize::from(warm));
        let (tx, mut rx) = mpsc::channel(64);
        let (close, closed) = oneshot::channel();
        let sender = route.spawn(
            Some(vec![0; 160]),
            move |data| {
                tx.try_send(data).unwrap();
            },
            move || {
                let _ = close.send(());
            },
        );
        let server = async {
            let mut peer = if let Some(p) = ready {
                p
            } else {
                let mut p = f.accept_auth().await;
                p.write_all(&[1, 0]).await.unwrap();
                p
            };
            expect_associate(&mut peer).await;
            if trim_during {
                f.router.on_sleep_or_memory_relief();
            }
            let mut wire = [0; 1024];
            assert_eq!(
                socket.try_recv(&mut wire).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            // A wildcard BND.ADDR must map back to this configured hop.
            peer.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 13, 150])
                .await
                .unwrap();
            for _ in 0..40 {
                let (n, src) = socket.recv_from(&mut wire).await.unwrap();
                socket.send_to(&wire[..n], src).await.unwrap();
            }
            assert_eq!(peer.read(&mut wire).await.unwrap(), 0);
        };
        let client = async {
            // Queue a burst before the control channel has finished.
            for i in 1..40 {
                sender.try_send_slice(&[i; 160]).unwrap();
            }
            for i in 0..40 {
                assert_eq!(rx.recv().await.unwrap(), [i; 160]);
            }
            assert!(f.checkout(&f.key).is_none());
            drop(sender);
            closed.await.unwrap();
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(client, server)
        })
        .await
        .unwrap();
        assert_eq!(pool.snapshot()["chainUdpHits"], u64::from(warm));
        assert_eq!(pool.snapshot()["chainHits"], u64::from(warm));
        assert_eq!(pool.snapshot()["misses"], u64::from(!warm && !trim_before));
        assert!(
            timeout(Duration::from_millis(15), f.listener.accept())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn stale_or_rejected_udp_association_never_sends_or_reopens() {
    for (stale, handoff) in [(true, false), (false, true), (false, false)] {
        let f = TestChain::new().await;
        let socket = UdpSocket::bind(f.key.peer).await.unwrap();
        let mut peer = f.prepare(&[1, 0]).await;
        let pool = &f.router.ss_preconnect;
        tests::wait_for(|| pool.idle_count() == 1).await;
        let dst = SocksTarget::from_host_port("192.0.2.80", 3478).unwrap();
        let route = f.router.plan_udp_for_client(&dst, None).await.unwrap();
        if stale {
            f.router.on_network_change();
        }
        let (tx, rx) = oneshot::channel();
        let _sender = route.spawn(
            Some(vec![7; 85]),
            |_| panic!("unexpected reply"),
            move || {
                let _ = tx.send(());
            },
        );
        timeout(Duration::from_secs(2), async {
            if !stale {
                expect_associate(&mut peer).await;
                let reply = if handoff {
                    f.router.on_network_change();
                    [5, 0, 0, 1, 0, 0, 0, 0, 13, 150]
                } else {
                    [5, 7, 0, 1, 0, 0, 0, 0, 0, 0]
                };
                peer.write_all(&reply).await.unwrap();
            }
            rx.await.unwrap();
            assert_eq!(peer.read(&mut [0; 8]).await.unwrap(), 0);
        })
        .await
        .unwrap();
        assert_eq!(pool.snapshot()["chainUdpHits"], 0);
        assert!(
            timeout(Duration::from_millis(15), f.listener.accept())
                .await
                .is_err()
        );
        assert_eq!(
            socket.try_recv(&mut [0; 8]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[tokio::test]
async fn last_owner_retires_blocked_association_without_replaying_queued_voice() {
    let f = TestChain::new().await;
    let socket = UdpSocket::bind(f.key.peer).await.unwrap();
    let dst = SocksTarget::from_host_port("192.0.2.80", 3478).unwrap();
    let plan = f.router.plan_udp_for_client(&dst, None).await.unwrap();
    let (tx, rx) = oneshot::channel();
    let owner = plan.spawn(
        Some(vec![0; 160]),
        |_| panic!("retired reply"),
        move || {
            let _ = tx.send(());
        },
    );
    let last = owner.clone();
    drop(owner);
    let mut peer = f.accept_auth().await;
    peer.write_all(&[1, 0]).await.unwrap();
    expect_associate(&mut peer).await;
    for id in 1..40 {
        last.try_send_slice(&[id; 160]).unwrap();
    }
    let total = 2 * 1024 * 1024;
    assert!(!f.router.udp_budget.try_reserve(total));
    drop(last);
    timeout(Duration::from_secs(1), rx).await.unwrap().unwrap();
    assert!(f.router.udp_budget.try_reserve(total));
    f.router.udp_budget.release(total);
    assert_eq!(peer.read(&mut [0; 8]).await.unwrap(), 0);
    assert_eq!(
        socket.try_recv(&mut [0; 8]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
