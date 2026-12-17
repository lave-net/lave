//! Self-target guard for DIRECT dials.
//!
//! A LAN-facing ingress (mixed proxy, TPROXY, redirect, TUN) must never let a remote client make
//! this host connect to itself:
//! - loopback / unspecified targets would expose loopback-only services (the control API ships
//!   without a secret and trusts loopback) to every LAN device;
//! - the proxy's own listen sockets (on any local address) would make one request recurse until
//!   every slot is gone.
//!
//! The listen-socket rule applies to every peer; the loopback rule applies to peers that are not
//! this host (loopback, one of its interface addresses, or the iOS tunnel's own client address
//! keep today's behaviour). Other services on the router's LAN addresses stay reachable: remote
//! peers can reach them directly anyway, and domains pointing at them must keep working. Checks run on resolved addresses, so a domain that resolves
//! to `127.0.0.1` is caught as well.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use arc_swap::ArcSwap;
use lave_core::packet::{TUNNEL_CLIENT_V4, TUNNEL_CLIENT_V6};

use crate::RuntimeError;

static LISTEN_LOCK: Mutex<()> = Mutex::new(());
static LISTEN_SOCKETS: LazyLock<ArcSwap<Vec<SocketAddr>>> =
    LazyLock::new(|| ArcSwap::from_pointee(Vec::new()));
static LOCAL_ADDRS: LazyLock<ArcSwap<Option<Arc<[IpAddr]>>>> =
    LazyLock::new(|| ArcSwap::from_pointee(None));

/// Keeps a listen socket registered as "self" until dropped.
#[derive(Debug)]
pub struct ListenRegistration(SocketAddr);

impl Drop for ListenRegistration {
    fn drop(&mut self) {
        let _guard = LISTEN_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = (**LISTEN_SOCKETS.load()).clone();
        if let Some(pos) = next.iter().position(|a| *a == self.0) {
            next.swap_remove(pos);
            LISTEN_SOCKETS.store(Arc::new(next));
        }
    }
}

/// Registers one of this process's bound listen sockets (use the real, post-bind address).
#[must_use = "the registration is removed when dropped"]
pub fn register_listen_socket(addr: SocketAddr) -> ListenRegistration {
    let _guard = LISTEN_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let mut next = (**LISTEN_SOCKETS.load()).clone();
    next.push(addr);
    LISTEN_SOCKETS.store(Arc::new(next));
    ListenRegistration(addr)
}

/// Replaces the snapshot of this host's interface addresses (refresh periodically).
pub fn set_local_interface_addrs(addrs: Vec<IpAddr>) {
    let canon: Vec<IpAddr> = addrs.into_iter().map(|ip| ip.to_canonical()).collect();
    LOCAL_ADDRS.store(Arc::new(Some(canon.into())));
}

/// `true` for loopback, unspecified, or one of this host's interface addresses (lock-free).
#[must_use]
pub fn is_local_ip(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    LOCAL_ADDRS
        .load()
        .as_deref()
        .is_some_and(|addrs| addrs.contains(&ip))
}

/// `true` when `addr` reaches one of this process's own listen sockets (lock-free).
#[must_use]
pub fn is_own_listen_socket(addr: SocketAddr) -> bool {
    let sockets = LISTEN_SOCKETS.load();
    let has_port = sockets.iter().any(|l| l.port() == addr.port());
    has_port && is_local_ip(addr.ip())
}

/// `true` when the connection came from another machine (not this host, not the iOS tunnel).
#[must_use]
pub fn is_remote_peer(client: Option<IpAddr>) -> bool {
    client.is_some_and(|c| {
        let c = c.to_canonical();
        c != IpAddr::V4(TUNNEL_CLIENT_V4) && c != IpAddr::V6(TUNNEL_CLIENT_V6) && !is_local_ip(c)
    })
}

tokio::task_local! {
    /// Extra refusal for the DIRECT targets of the flow being dialled.
    static REFUSE_DIRECT: fn(IpAddr) -> bool;
}

/// Runs `dial` with `refuse` applied to every DIRECT address it resolves, after the router's own
/// lookup (e.g. "public addresses only" for subscription downloads, so DNS rebinding cannot slip
/// a private address past a check made on an earlier lookup).
pub async fn refusing_direct<F: std::future::Future>(
    refuse: fn(IpAddr) -> bool,
    dial: F,
) -> F::Output {
    REFUSE_DIRECT.scope(refuse, dial).await
}

/// Same policy as a singleton address list, without allocating per datagram.
#[must_use]
pub fn allows_direct_addr(client: Option<IpAddr>, ip: IpAddr, port: u16) -> bool {
    allowed(
        ip,
        port,
        is_remote_peer(client),
        REFUSE_DIRECT.try_with(|f| *f).ok(),
    )
}

fn allowed(ip: IpAddr, port: u16, remote: bool, refuse: Option<fn(IpAddr) -> bool>) -> bool {
    // The router's LAN services stay reachable to a remote peer, its
    // loopback services do not. Never dial Lave's own listeners.
    let canon = ip.to_canonical();
    !is_own_listen_socket(SocketAddr::new(ip, port))
        && !(remote && (canon.is_loopback() || canon.is_unspecified()))
        && !refuse.is_some_and(|f| f(ip))
}

/// Drops DIRECT candidates that would loop back into this host (or that the flow's
/// [`refusing_direct`] policy refuses); `Rejected` when none remain.
pub fn filter_direct_addrs(
    client: Option<IpAddr>,
    addrs: Vec<IpAddr>,
    port: u16,
) -> Result<Vec<IpAddr>, RuntimeError> {
    if addrs.is_empty() {
        return Ok(addrs);
    }
    let remote = is_remote_peer(client);
    let refuse = REFUSE_DIRECT.try_with(|f| *f).ok();
    let kept: Vec<IpAddr> = addrs
        .into_iter()
        .filter(|&ip| allowed(ip, port, remote, refuse))
        .collect();
    if kept.is_empty() {
        Err(RuntimeError::Rejected)
    } else {
        Ok(kept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[tokio::test]
    async fn single_datagram_uses_the_same_local_and_task_policy() {
        let own = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = own.local_addr().unwrap();
        let _registration = register_listen_socket(addr);
        let remote = Some("192.0.2.50".parse().unwrap());
        let refused = "203.0.113.77".parse::<IpAddr>().unwrap();
        refusing_direct(
            |ip| ip == "203.0.113.77".parse::<IpAddr>().unwrap(),
            async {
                for peer in [None, remote, Some(TUNNEL_CLIENT_V4.into())] {
                    for ip in [
                        refused,
                        addr.ip(),
                        "::1".parse().unwrap(),
                        "192.0.2.11".parse().unwrap(),
                    ] {
                        for port in [addr.port(), 3478] {
                            assert_eq!(
                                allows_direct_addr(peer, ip, port),
                                filter_direct_addrs(peer, vec![ip], port).is_ok()
                            );
                        }
                    }
                    assert!(!allows_direct_addr(peer, refused, 3478));
                    assert!(!allows_direct_addr(peer, addr.ip(), addr.port()));
                }
            },
        )
        .await;
        assert!(allows_direct_addr(remote, refused, 3478));
    }

    #[test]
    fn remote_peers_cannot_reach_local_addresses_and_nobody_reaches_own_listeners() {
        let lan = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));
        let lo = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let loopback = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        assert!(filter_direct_addrs(lan, loopback.clone(), 80).is_err());
        assert!(filter_direct_addrs(lan, vec![IpAddr::V6(Ipv6Addr::UNSPECIFIED)], 80).is_err());
        assert_eq!(
            filter_direct_addrs(lo, loopback.clone(), 80).unwrap(),
            loopback
        );
        assert_eq!(
            filter_direct_addrs(None, loopback.clone(), 80).unwrap(),
            loopback
        );
        let tun = Some(IpAddr::V4(TUNNEL_CLIENT_V4));
        assert_eq!(
            filter_direct_addrs(tun, loopback.clone(), 80).unwrap(),
            loopback
        );
        // Mixed public + loopback answers keep only the public address for remote peers.
        let mixed = vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
        ];
        assert_eq!(
            filter_direct_addrs(lan, mixed, 80).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]
        );

        // The router's own LAN address stays reachable for remote peers on ports that are not
        // Lave listeners (services hosted on the router behind a domain).
        let router_lan = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        set_local_interface_addrs(vec![router_lan]);
        assert_eq!(
            filter_direct_addrs(lan, vec![router_lan], 8080).unwrap(),
            vec![router_lan]
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let own = listener.local_addr().unwrap();
        let reg = register_listen_socket(own);
        assert!(filter_direct_addrs(lo, loopback.clone(), own.port()).is_err());
        assert!(filter_direct_addrs(None, loopback.clone(), own.port()).is_err());
        drop(reg);
        assert!(filter_direct_addrs(lo, loopback, own.port()).is_ok());
    }
}
