//! Emergency proxy-node lookups. The caller owns the shared flight and
//! generation checks. No destination or ordinary DNS request enters here.
use super::*;

impl RuntimeDns {
    pub(super) async fn resolve_system_fallback(
        &self,
        name: &str,
        mut families: AddressFamilies,
    ) -> Result<DnsAnswer, RuntimeError> {
        let Ok(_permit) = self.system_fallback_permits.try_acquire() else {
            return Err(RuntimeError::Protocol("system fallback busy".into()));
        };
        // P0-6: On OpenWrt, query WAN DHCP/PPPoE upstream servers from `/tmp/resolv.conf.d/resolv.conf.auto`
        // directly over UDP instead of calling `getaddrinfo` (which loops through dnsmasq -> laved!).
        // Interleave IPv4 & IPv6 servers (up to 4) so 2 dead wan6 IPv6 servers never starve wan IPv4 DNS.
        let wan_servers = parse_openwrt_wan_resolvers();
        if !wan_servers.is_empty() {
            let mut interleaved = Vec::with_capacity(wan_servers.len().min(4));
            let mut v4s = wan_servers.iter().copied().filter(IpAddr::is_ipv4);
            let mut v6s = wan_servers.iter().copied().filter(IpAddr::is_ipv6);
            while interleaved.len() < 4 {
                let mut pushed = false;
                if let Some(ip) = v4s.next() {
                    interleaved.push(SocketAddr::new(ip, 53));
                    pushed = true;
                }
                if interleaved.len() < 4
                    && let Some(ip) = v6s.next()
                {
                    interleaved.push(SocketAddr::new(ip, 53));
                    pushed = true;
                }
                if !pushed {
                    break;
                }
            }
            match self
                .resolve_proxy_via_wan(name, &interleaved, families)
                .await
            {
                // Keep WAN emergency results out of both regular and stale caches.
                Ok(addresses) => return Self::proxy_answer(addresses, 0),
                Err(missing) => families = missing,
            }
        }
        // A configured System resolver has already used the native lookup.
        if self
            .select_resolvers(name, DnsPurpose::ProxyServer)
            .contains(&DnsResolver::System)
        {
            return Err(RuntimeError::Protocol(
                "system resolver already used".into(),
            ));
        }
        if system_resolv_is_loopback_only() {
            return Err(RuntimeError::Protocol(
                "system resolver points only to loopback (prevented dnsmasq recursion)".into(),
            ));
        }
        let lookup = timeout(DNS_IO_TIMEOUT, tokio::net::lookup_host((name, 0)))
            .await
            .map_err(|_| RuntimeError::Timeout)??;
        let mut out = Vec::new();
        for addr in lookup {
            let ip = addr.ip();
            if families.accepts(ip) && Self::usable_proxy_answer(ip) && !out.contains(&ip) {
                out.push(ip);
            }
        }
        // Native System answers have the same TTL as query_system().
        Self::proxy_answer(out, 60)
    }

    fn proxy_answer(addresses: Vec<IpAddr>, ttl: u32) -> Result<DnsAnswer, RuntimeError> {
        if addresses.is_empty() {
            return Err(RuntimeError::Protocol(
                "no emergency proxy addresses".into(),
            ));
        }
        Ok(DnsAnswer {
            addresses,
            ttl,
            rcode: 0,
        })
    }

    fn usable_proxy_answer(ip: IpAddr) -> bool {
        !matches!(ip, IpAddr::V4(v4) if Self::is_benchmark_fake_ip_v4(v4))
    }

    fn proxy_wan_answer(req: &DnsRequest, srv: SocketAddr) -> PendingAnswer<'_> {
        PendingAnswer::Waiting(Box::pin(async move {
            let wire = query_plain_udp_tcp(req, srv.ip(), srv.port()).await?;
            let mut answer = req
                .parse_address_answer(&wire)
                .map_err(|_| RuntimeError::Protocol("invalid WAN DNS answer".into()))?;
            if !answer.addresses.is_empty() {
                answer.addresses.retain(|&ip| Self::usable_proxy_answer(ip));
                if answer.addresses.is_empty() {
                    return Err(RuntimeError::Protocol(
                        "WAN DNS returned only fake addresses".into(),
                    ));
                }
            }
            Ok(AddressReply::fresh(Arc::new(answer)))
        }))
    }

    /// Emergency node lookup only, after the configured proxy resolvers
    /// failed. Keep the ISP order, and never send the name to another
    /// server when one family already yielded a usable answer.
    pub(super) async fn resolve_proxy_via_wan(
        &self,
        name: &str,
        servers: &[SocketAddr],
        mut families: AddressFamilies,
    ) -> Result<Vec<IpAddr>, AddressFamilies> {
        let question = |qtype| {
            let id = self
                .txid_keys
                .hash_one(self.serial.fetch_add(1, Ordering::Relaxed)) as u16;
            DnsRequest::build_query(name, qtype, id).ok()
        };
        let a = (families != AddressFamilies::V6)
            .then(|| question(1))
            .flatten();
        let aaaa = (families != AddressFamilies::V4)
            .then(|| question(28))
            .flatten();
        let generation = self.generation.load(Ordering::Acquire);
        for &server in servers {
            let v4 = a.as_ref().filter(|_| families != AddressFamilies::V6);
            let v6 = aaaa.as_ref().filter(|_| families != AddressFamilies::V4);
            let result = match (v4, v6) {
                (Some(a), Some(aaaa)) => {
                    self.collect_families(
                        Self::proxy_wan_answer(aaaa, server),
                        Self::proxy_wan_answer(a, server),
                        RESOLVE_V6_AFTER_V4_DELAY,
                        generation,
                    )
                    .await
                }
                (Some(a), None) => {
                    Self::settled_families(Some(Self::proxy_wan_answer(a, server).await), None)
                }
                (None, Some(aaaa)) => {
                    Self::settled_families(None, Some(Self::proxy_wan_answer(aaaa, server).await))
                }
                (None, None) => return Ok(Vec::new()),
            };
            let (mut ips, tail) = match result {
                Ok(pair) => pair,
                Err(missing) => {
                    families = missing;
                    continue;
                }
            };
            if let Some(tail) = tail {
                ips.extend(tail.collect().await);
            }
            // A valid negative ends fallback too. Only transport / invalid
            // answers permit sending this name to another WAN resolver.
            let mut out = Vec::with_capacity(ips.len());
            for ip in ips {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
            return Ok(out);
        }
        Err(families)
    }
}

impl AddressFamilies {
    fn accepts(self, ip: IpAddr) -> bool {
        match self {
            Self::V4 => ip.is_ipv4(),
            Self::V6 => ip.is_ipv6(),
            Self::Both => true,
        }
    }
}
