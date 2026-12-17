//! An unused authenticated SOCKS hop can serve either CONNECT or UDP
//! ASSOCIATE, never both. Do not prepare associations speculatively.
use super::{Acquisition, Connection, Epoch, Key, ShadowsocksNode, Socks5HopConfig, eligible_peer};
use crate::{
    RuntimeError,
    shadowsocks_client::ProxyIo,
    trojan_client::{TROJAN_SOCKS_TIMEOUT, associate_authenticated_udp},
    tunnel_router::TunnelRouter,
};
use lave_core::socks::SocksTarget;
use std::{
    net::IpAddr,
    sync::{Arc, Weak},
    time::Instant,
};
use tokio::time::timeout;

pub(crate) struct UdpChain {
    pub(in crate::tunnel_router) router: Weak<TunnelRouter>,
    pub(in crate::tunnel_router) exit: Arc<str>,
    pub(in crate::tunnel_router) epoch: Epoch,
}

impl UdpChain {
    fn check_route(&self, router: &TunnelRouter) -> Result<(), RuntimeError> {
        if router.stopped.load(std::sync::atomic::Ordering::Acquire)
            || !self.epoch.same_route(router.ss_preconnect.epoch())
        {
            return Err(RuntimeError::Timeout);
        }
        Ok(())
    }

    pub(crate) async fn associate(
        route: Option<Self>,
        node: &ShadowsocksNode,
        addrs: &[IpAddr],
        hop: &Socks5HopConfig,
        tos: u8,
    ) -> Result<(SocksTarget, Box<dyn ProxyIo>), RuntimeError> {
        let pool = match route {
            None => None,
            Some(route) => {
                let router = route.router.upgrade().ok_or(RuntimeError::Timeout)?;
                route.check_route(&router)?;
                Some((router, route))
            }
        };
        let parked = if let Some((router, route)) = &pool
            && router.tide_warm_pool()
            && router.ss_preconnect.epoch() == route.epoch
        {
            // Never wait behind another TCP handshake for a voice datagram.
            let parked = router.ss_preconnect.checkout(
                route.epoch,
                &node.name,
                node.port,
                tos,
                addrs,
                Some(&route.exit),
            );
            if parked.is_none() {
                router.ss_preconnect.record_miss();
            }
            parked
        } else {
            None
        };
        let hit = matches!(parked, Some(Connection::Hop(_)));
        let started = Instant::now();
        let io = match parked {
            Some(c) => c,
            None => Connection::Tcp(node.connect_tcp(addrs.into(), tos).await?),
        };
        let (prepared, bound) = timeout(TROJAN_SOCKS_TIMEOUT, async {
            let mut prepared = match io {
                Connection::Hop(ready) => ready,
                Connection::Tcp(tcp) => Connection::prepare(tcp, node, hop, || {}).await?,
            };
            if let Some((router, route)) = &pool {
                route.check_route(router)?;
            }
            let bound = associate_authenticated_udp(&mut prepared.stream, hop).await?;
            Ok::<_, RuntimeError>((prepared, bound))
        })
        .await
        .map_err(|_| RuntimeError::Timeout)??;
        if let Some((router, route)) = pool {
            route.check_route(&router)?;
            if hit {
                router.ss_preconnect.state().chain_udp_hits += 1;
            }
            let peer = prepared.stream.tcp_socket().peer_addr()?;
            if router.tide_warm_pool()
                && router.ss_preconnect.epoch() == route.epoch
                && router.can_prewarm()
                && eligible_peer(peer.ip())
                && (hit || started.elapsed() >= super::MIN_CONNECT)
            {
                router.ss_preconnect.replenish(
                    &Key {
                        node: Arc::clone(&node.name),
                        chain: Some(route.exit),
                        peer,
                        tos,
                        epoch: route.epoch,
                    },
                    &router.anytls_pool,
                    Some((node, hop, prepared.auth_rtt)),
                    if hit {
                        Acquisition::Warm
                    } else {
                        Acquisition::Cold
                    },
                );
            }
        }
        Ok((bound, prepared.stream))
    }
}
