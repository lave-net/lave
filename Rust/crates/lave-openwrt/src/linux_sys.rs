//! Audited, minimal Linux OS syscall boundary for `OpenWrt` transparent proxying:
//! - `IP_TRANSPARENT` / `IPV6_TRANSPARENT` TCP & UDP listeners (TPROXY)
//! - `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR` + `recvmsg(2)` original destination extraction
//! - `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` for Redirect fallback mode
//! - `/dev/net/tun` `TUNSETIFF` (`IFF_TUN | IFF_NO_PI`) for pure-Rust `smoltcp` TUN mode
//! - `/proc/self/statm` physical RSS reporting
//! - TCP send queue accounting at HTTP connection teardown
//!
//! All other crates (`lave-core`, `lave-runtime`, `lave-packet-plane`) remain
//! `#![forbid(unsafe_code)]`. On non-Linux targets (macOS development & tests), clean safe
//! stubs allow the entire workspace to build, clippy, and run integration tests seamlessly.

/// Allow a final TCP write to reach the peer before giving up the last socket
/// descriptor. On some router paths, closing with unsent bytes stalls a large
/// reply. An early FIN from the client only closes its write half, so waiting
/// for a read-side EOF cannot establish that the response was received.
#[cfg(target_os = "linux")]
pub(crate) async fn finish_pending_tcp_send(
    stream: &mut tokio::net::TcpStream,
    budget: std::time::Duration,
) {
    use std::os::fd::AsRawFd;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    let fd = stream.as_raw_fd();
    let pending = || {
        let mut bytes: libc::c_int = 0;
        // SAFETY: TIOCOUTQ writes a single int. The stream owns fd
        // throughout this function and each call has exclusive access to bytes.
        let rc = unsafe { libc::ioctl(fd, libc::TIOCOUTQ, &raw mut bytes) };
        rc == 0 && bytes > 0
    };
    // Include data already sent but still awaiting ACK. Check before shutdown
    // so an empty connection never waits on a timer just for its own FIN.
    let outstanding = pending();
    // Always flush a corked tail and queue FIN before waiting. SO_LINGER
    // would stall the executor, so keep only a bounded asynchronous drain.
    if stream.shutdown().await.is_err() || !outstanding {
        return;
    }
    let _ = tokio::time::timeout(budget, async {
        let mut delay = Duration::from_millis(1);
        while pending() {
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_millis(16));
        }
    })
    .await;
}

/// Returns current process resident memory (RSS) in bytes (`0` if unavailable on this OS).
#[cfg(target_os = "linux")]
pub fn read_process_rss_bytes() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let pages: u64 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions and returns a positive page size.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_bytes = u64::try_from(page_size).unwrap_or(4096);
    pages.saturating_mul(page_bytes)
}

#[cfg(not(target_os = "linux"))]
pub fn read_process_rss_bytes() -> u64 {
    0
}

/// Every IPv4/IPv6 address currently assigned to one of this host's interfaces (`getifaddrs`).
#[cfg(target_os = "linux")]
pub fn local_interface_addrs() -> Vec<std::net::IpAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` fills `head` with a list we free below with `freeifaddrs`.
    if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the list returned by `getifaddrs` and not yet freed.
        let ifa = unsafe { &*cur };
        let addr = ifa.ifa_addr;
        if !addr.is_null() {
            // SAFETY: `ifa_addr` points to a sockaddr whose family tells its concrete layout.
            let family = i32::from(unsafe { (*addr).sa_family });
            if family == libc::AF_INET {
                // SAFETY: AF_INET guarantees a `sockaddr_in`.
                let sa = unsafe { std::ptr::read_unaligned(addr.cast::<libc::sockaddr_in>()) };
                out.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr))));
            } else if family == libc::AF_INET6 {
                // SAFETY: AF_INET6 guarantees a `sockaddr_in6`.
                let sa = unsafe { std::ptr::read_unaligned(addr.cast::<libc::sockaddr_in6>()) };
                out.push(IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr)));
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: `head` came from a successful `getifaddrs` call and is freed exactly once.
    unsafe { libc::freeifaddrs(head) };
    out.sort_unstable();
    out.dedup();
    out
}

#[cfg(not(target_os = "linux"))]
pub fn local_interface_addrs() -> Vec<std::net::IpAddr> {
    Vec::new()
}

/// Returns current open file descriptor count for this process (`0` if unavailable on this OS).
#[cfg(target_os = "linux")]
pub fn read_process_fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd").map_or(0, std::iter::Iterator::count)
}

#[cfg(not(target_os = "linux"))]
pub fn read_process_fd_count() -> usize {
    0
}

/// Characters allowed in UCI values written from the control API (enum names, CIDRs, MACs,
/// interface names): no quotes, spaces or shell/UCI metacharacters can ever reach `uci batch`.
fn is_safe_uci_value(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'/' | b'_' | b'-'))
}

/// Renders the `uci batch` script that mirrors the router settings editable in the `WebUI`.
pub fn render_uci_batch(cfg: &crate::config::RouterConfig) -> String {
    use std::fmt::Write as _;
    let flag = |v: bool| if v { "1" } else { "0" };
    let mut script = String::new();
    for (opt, value) in [
        ("proxy_mode", cfg.proxy_mode.as_str()),
        ("topology", cfg.topology.as_str()),
        ("dns_mode", cfg.dns_mode.as_str()),
        ("ipv6_mode", cfg.ipv6_mode.as_str()),
        ("acl_mode", cfg.acl_mode.as_str()),
        ("proxy_router_self", flag(cfg.proxy_router_self)),
        ("block_dot_853", flag(cfg.block_dot_853)),
        ("block_quic_udp_443", flag(cfg.block_quic_udp_443)),
        ("tide_quic_reject", flag(cfg.tide_quic_reject)),
        ("tide_zero_alloc", flag(cfg.tide_zero_alloc)),
        ("tide_bbr", flag(cfg.tide_bbr)),
        ("tide_warm_pool", flag(cfg.tide_warm_pool)),
        ("tide_tfo", flag(cfg.tide_tfo)),
        ("tide_geoip_accel", flag(cfg.tide_geoip_accel)),
        ("tide_cn_real_ip", flag(cfg.tide_cn_real_ip)),
        ("tide_cake", flag(cfg.tide_cake)),
        ("tide_cake_ingress", flag(cfg.tide_cake_ingress)),
        ("wanfuse_dscp_bridge", flag(cfg.wanfuse_dscp_bridge)),
        ("home_gate_enabled", flag(cfg.home_gate_enabled)),
        (
            "home_gate_allow_all_targets",
            flag(cfg.home_gate_allow_all_targets),
        ),
        ("home_gate_allow_udp", flag(cfg.home_gate_allow_udp)),
        ("tide_smart_route", flag(cfg.tide_smart_route)),
        ("bypass_private_lan", flag(cfg.bypass_private_lan)),
        ("bypass_docker_tailscale", flag(cfg.bypass_docker_tailscale)),
        ("bypass_cn_ip", flag(cfg.bypass_cn_ip)),
        ("common_ports_only", flag(cfg.common_ports_only)),
        ("low_memory", flag(cfg.low_memory)),
    ] {
        let _ = writeln!(script, "set lave.main.{opt}='{value}'");
    }
    for (opt, val) in [
        ("tide_cake_up_mbps", cfg.tide_cake_up_mbps),
        ("tide_cake_down_mbps", cfg.tide_cake_down_mbps),
    ] {
        match val.filter(|v| v.is_finite() && *v > 0.0) {
            Some(v) => {
                let _ = writeln!(script, "set lave.main.{opt}='{v}'");
            }
            None => {
                let _ = writeln!(script, "set lave.main.{opt}=''");
            }
        }
    }
    if is_safe_uci_value(cfg.home_gate_listen.trim()) {
        let _ = writeln!(
            script,
            "set lave.main.home_gate_listen='{}'",
            cfg.home_gate_listen.trim()
        );
    }
    for (opt, items) in [
        ("acl_ip", &cfg.acl_ips),
        ("acl_mac", &cfg.acl_macs),
        ("lan_interface", &cfg.lan_interfaces),
        ("home_gate_allowed_cidr", &cfg.home_gate_allowed_cidrs),
    ] {
        let _ = writeln!(script, "delete lave.main.{opt}");
        for item in items
            .iter()
            .map(|s| s.trim())
            .filter(|s| is_safe_uci_value(s))
        {
            let _ = writeln!(script, "add_list lave.main.{opt}='{item}'");
        }
    }
    script.push_str("commit lave\n");
    script
}

/// Persists router settings into `/etc/config/lave` and schedules a detached, delayed
/// `/etc/init.d/lave reload` (which respawns this daemon when the runtime config changed).
/// Returns `false` when not running on `OpenWrt` (no UCI config present).
#[cfg(target_os = "linux")]
pub fn persist_router_config_uci(cfg: &crate::config::RouterConfig) -> bool {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    if !std::path::Path::new("/etc/config/lave").exists() {
        return false;
    }
    let Ok(mut child) = Command::new("uci")
        .arg("batch")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let write_ok = if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(render_uci_batch(cfg).as_bytes()).is_ok()
    } else {
        false
    };
    // `delete` of an absent list reports an error yet the batch continues; verify actual commit
    // to flash with an explicit `uci commit lave` exit-code check!
    if !write_ok || child.wait().is_err() {
        return false;
    }
    let committed = Command::new("uci")
        .args(["commit", "lave"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !committed {
        return false;
    }
    schedule_service_action("reload")
}

/// Sends `SIGHUP` to `dnsmasq` so stale cached DNS answers flush immediately on live routing/mode
/// changes without restarting `dnsmasq` or interrupting `DHCPv4` leases.
#[cfg(target_os = "linux")]
pub fn flush_dnsmasq_cache() {
    use std::process::{Command, Stdio};
    let _ = Command::new("killall")
        .args(["-HUP", "dnsmasq"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(target_os = "linux"))]
pub fn flush_dnsmasq_cache() {}

/// Self-bootstraps the non-persistent Linux TUN interface (`ip link up`, address, `rp_filter=0`,
/// and policy routing `table <route_table>`) right after `laved` creates `/dev/net/tun` so
/// any `procd` OOM/crash respawn heals immediately without waiting for `service_started` or watchdog!
#[cfg(target_os = "linux")]
pub fn bootstrap_tun_interface(cfg: &crate::config::RouterConfig) {
    use std::process::{Command, Stdio};
    let tun = cfg.tun_name.trim();
    if tun.is_empty()
        || tun.len() > 15
        || !tun
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return;
    }
    let run_ip = |args: &[&str]| {
        let _ = Command::new("ip")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    };
    let mtu_s = cfg.tun_mtu.clamp(1280, 9000).to_string();
    let table_s = cfg.route_table.to_string();
    run_ip(&["link", "set", "dev", tun, "mtu", &mtu_s, "up"]);
    if !cfg.tun_ipv4.trim().is_empty() {
        run_ip(&["-4", "addr", "replace", cfg.tun_ipv4.trim(), "dev", tun]);
    }
    run_ip(&[
        "-4", "route", "replace", "default", "dev", tun, "table", &table_s,
    ]);
    if cfg.ipv6_mode == crate::config::Ipv6Mode::DualStack {
        if !cfg.tun_ipv6.trim().is_empty() {
            run_ip(&["-6", "addr", "replace", cfg.tun_ipv6.trim(), "dev", tun]);
        }
        run_ip(&[
            "-6", "route", "replace", "default", "dev", tun, "table", &table_s,
        ]);
    }
    let _ = std::fs::write(format!("/proc/sys/net/ipv4/conf/{tun}/rp_filter"), b"0\n");
}

#[cfg(not(target_os = "linux"))]
pub fn bootstrap_tun_interface(_cfg: &crate::config::RouterConfig) {}

#[cfg(not(target_os = "linux"))]
pub fn persist_router_config_uci(cfg: &crate::config::RouterConfig) -> bool {
    let _ = render_uci_batch(cfg);
    false
}

/// Runs `/etc/init.d/lave <action>` one second from now in a detached subshell, so the
/// current HTTP reply flushes before procd respawns this daemon (the subshell is re-parented
/// to init and survives our exit). Returns `false` off-`OpenWrt`.
#[cfg(target_os = "linux")]
pub fn schedule_service_action(action: &'static str) -> bool {
    use std::process::{Command, Stdio};
    if !matches!(action, "reload" | "restart") || !std::path::Path::new("/etc/init.d/lave").exists()
    {
        return false;
    }
    Command::new("/bin/sh")
        .arg("-c")
        .arg(format!(
            "(sleep 1; /etc/init.d/lave {action}) </dev/null >/dev/null 2>&1 &"
        ))
        .stdin(Stdio::null())
        .spawn()
        .and_then(|mut c| c.wait())
        .is_ok()
}

#[cfg(not(target_os = "linux"))]
pub fn schedule_service_action(_action: &'static str) -> bool {
    false
}

#[cfg(target_os = "linux")]
mod imp {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::mem::{MaybeUninit, size_of};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    use socket2::{Domain, Protocol, SockRef, Socket, Type};
    use tokio::io::Interest;
    use tokio::net::TcpStream;

    const IP_RECVORIGDSTADDR: libc::c_int = 20;
    const IP_ORIGDSTADDR: libc::c_int = 20;
    const IPV6_TRANSPARENT: libc::c_int = 75;
    const IPV6_RECVORIGDSTADDR: libc::c_int = 74;
    const IPV6_ORIGDSTADDR: libc::c_int = 74;
    const SO_ORIGINAL_DST: libc::c_int = 80;
    const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;

    fn setsockopt_int(
        fd: libc::c_int,
        level: libc::c_int,
        opt: libc::c_int,
        val: libc::c_int,
    ) -> io::Result<()> {
        // SAFETY: `val` is a valid stack `c_int` whose size matches `size_of::<libc::c_int>()`.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                (&raw const val).cast::<libc::c_void>(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn create_tproxy_tcp_listener(addr: SocketAddr) -> io::Result<tokio::net::TcpListener> {
        let domain = match addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        sock.set_reuse_address(true)?;
        if addr.is_ipv6() {
            sock.set_only_v6(true)?;
            setsockopt_int(sock.as_raw_fd(), libc::SOL_IPV6, IPV6_TRANSPARENT, 1)?;
        } else {
            sock.set_ip_transparent_v4(true)?;
        }
        sock.set_nonblocking(true)?;
        sock.bind(&addr.into())?;
        sock.listen(1024)?;
        let std_listener: std::net::TcpListener = sock.into();
        tokio::net::TcpListener::from_std(std_listener)
    }

    pub fn create_tproxy_udp_socket(addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
        let domain = match addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_reuse_address(true)?;
        let _ = sock.set_recv_buffer_size(256 * 1024);
        let _ = sock.set_send_buffer_size(256 * 1024);
        if addr.is_ipv6() {
            sock.set_only_v6(true)?;
            setsockopt_int(sock.as_raw_fd(), libc::SOL_IPV6, IPV6_TRANSPARENT, 1)?;
            setsockopt_int(sock.as_raw_fd(), libc::SOL_IPV6, IPV6_RECVORIGDSTADDR, 1)?;
        } else {
            sock.set_ip_transparent_v4(true)?;
            setsockopt_int(sock.as_raw_fd(), libc::SOL_IP, IP_RECVORIGDSTADDR, 1)?;
        }
        sock.set_nonblocking(true)?;
        sock.bind(&addr.into())?;
        let std_sock: std::net::UdpSocket = sock.into();
        tokio::net::UdpSocket::from_std(std_sock)
    }

    fn parse_sockaddr_storage(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match libc::c_int::from(storage.ss_family) {
            libc::AF_INET => {
                // SAFETY: `ss_family == AF_INET` guarantees a valid `sockaddr_in` prefix.
                let sa = unsafe { *std::ptr::from_ref(storage).cast::<libc::sockaddr_in>() };
                let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
                let port = u16::from_be(sa.sin_port);
                Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            libc::AF_INET6 => {
                // SAFETY: `ss_family == AF_INET6` guarantees a valid `sockaddr_in6` prefix.
                let sa = unsafe { *std::ptr::from_ref(storage).cast::<libc::sockaddr_in6>() };
                let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
                let port = u16::from_be(sa.sin6_port);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    sa.sin6_flowinfo,
                    sa.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    /// 8-byte aligned cmsg buffer eliminating undefined unaligned `cmsghdr` / `sockaddr` reads
    /// on strict-alignment MIPS32/ARMv5/ARMv7 `OpenWrt` routers (P0-5).
    #[repr(C, align(8))]
    #[derive(Clone, Copy)]
    struct AlignedCmsg([u8; 256]);

    impl AlignedCmsg {
        const ZERO: Self = Self([0u8; 256]);
    }

    pub async fn recv_tproxy_udp(
        sock: &tokio::net::UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, SocketAddr)> {
        loop {
            sock.readable().await?;
            let res = sock.try_io(tokio::io::Interest::READABLE, || {
                let mut src_storage: libc::sockaddr_storage =
                    // SAFETY: zero-initializing POD `sockaddr_storage`.
                    unsafe { MaybeUninit::zeroed().assume_init() };
                let mut cmsg_buf = AlignedCmsg::ZERO;
                let mut iov = libc::iovec {
                    iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
                    iov_len: buf.len(),
                };
                // SAFETY: zero-initializing POD `msghdr` and setting all fields explicitly.
                let mut msg: libc::msghdr = unsafe { MaybeUninit::zeroed().assume_init() };
                msg.msg_name = (&raw mut src_storage).cast::<libc::c_void>();
                msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                msg.msg_iov = &raw mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
                msg.msg_controllen = cmsg_buf.0.len() as _;

                // SAFETY: valid fd and properly bounded `msghdr` buffers.
                let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &raw mut msg, 0) };
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                if (msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC)) != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated UDP datagram or cmsg",
                    ));
                }
                let src = parse_sockaddr_storage(&src_storage).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid peer addr")
                })?;

                let mut orig_dst: Option<SocketAddr> = None;
                // SAFETY: walking kernel-populated cmsg headers within `msg` with `read_unaligned`.
                unsafe {
                    let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
                    while !cmsg.is_null() {
                        let hdr = std::ptr::read_unaligned(cmsg);
                        if hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == IP_ORIGDSTADDR {
                            let sa = std::ptr::read_unaligned(
                                libc::CMSG_DATA(cmsg).cast::<libc::sockaddr_in>(),
                            );
                            orig_dst = Some(SocketAddr::V4(SocketAddrV4::new(
                                Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)),
                                u16::from_be(sa.sin_port),
                            )));
                            break;
                        }
                        if hdr.cmsg_level == libc::SOL_IPV6 && hdr.cmsg_type == IPV6_ORIGDSTADDR {
                            let sa = std::ptr::read_unaligned(
                                libc::CMSG_DATA(cmsg).cast::<libc::sockaddr_in6>(),
                            );
                            orig_dst = Some(SocketAddr::V6(SocketAddrV6::new(
                                Ipv6Addr::from(sa.sin6_addr.s6_addr),
                                u16::from_be(sa.sin6_port),
                                sa.sin6_flowinfo,
                                sa.sin6_scope_id,
                            )));
                            break;
                        }
                        cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
                    }
                }
                let dst = orig_dst.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "missing IP_ORIGDSTADDR cmsg")
                })?;
                Ok((n.cast_unsigned(), src, dst))
            });
            // `WouldBlock` (spurious readiness) simply waits for the next readable edge.
            if !matches!(&res, Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
                return res;
            }
        }
    }

    /// Creates a reusable non-blocking transparent UDP reply socket bound to `orig_dst`
    /// with `SO_REUSEADDR` + `SO_REUSEPORT` + `IP_TRANSPARENT` + `SO_MARK` so high-pps UDP
    /// flows reuse a single socket instead of churning syscalls on every datagram.
    pub fn create_tproxy_udp_reply_socket(
        orig_dst: SocketAddr,
        mark: u32,
    ) -> io::Result<std::net::UdpSocket> {
        let domain = match orig_dst {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_reuse_address(true)?;
        let _ = sock.set_reuse_port(true);
        if orig_dst.is_ipv6() {
            setsockopt_int(sock.as_raw_fd(), libc::SOL_IPV6, IPV6_TRANSPARENT, 1)?;
        } else {
            sock.set_ip_transparent_v4(true)?;
        }
        if mark != 0 {
            sock.set_mark(mark)?;
        }
        sock.set_nonblocking(true)?;
        sock.bind(&orig_dst.into())?;
        Ok(sock.into())
    }

    pub fn send_tproxy_udp_reply(
        orig_dst: SocketAddr,
        client_src: SocketAddr,
        payload: &[u8],
        mark: u32,
    ) -> io::Result<usize> {
        let sock = create_tproxy_udp_reply_socket(orig_dst, mark)?;
        sock.send_to(payload, client_src)
    }

    pub fn get_original_dst_tcp(stream: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
        let local = stream.local_addr()?;
        match local.ip() {
            IpAddr::V4(_) => {
                // SAFETY: zeroed `sockaddr_in` populated by `getsockopt(SO_ORIGINAL_DST)`.
                let mut sa: libc::sockaddr_in = unsafe { MaybeUninit::zeroed().assume_init() };
                let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
                let rc = unsafe {
                    libc::getsockopt(
                        stream.as_raw_fd(),
                        libc::SOL_IP,
                        SO_ORIGINAL_DST,
                        (&raw mut sa).cast::<libc::c_void>(),
                        &raw mut len,
                    )
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)),
                    u16::from_be(sa.sin_port),
                )))
            }
            IpAddr::V6(_) => {
                // SAFETY: zeroed `sockaddr_in6` populated by `getsockopt(IP6T_SO_ORIGINAL_DST)`.
                let mut sa: libc::sockaddr_in6 = unsafe { MaybeUninit::zeroed().assume_init() };
                let mut len = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
                let rc = unsafe {
                    libc::getsockopt(
                        stream.as_raw_fd(),
                        libc::SOL_IPV6,
                        IP6T_SO_ORIGINAL_DST,
                        (&raw mut sa).cast::<libc::c_void>(),
                        &raw mut len,
                    )
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(sa.sin6_addr.s6_addr),
                    u16::from_be(sa.sin6_port),
                    sa.sin6_flowinfo,
                    sa.sin6_scope_id,
                )))
            }
        }
    }

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    pub fn open_tun_device(name: &str) -> io::Result<File> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TUN interface name",
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            // Neither the driver nor its writer may block a runtime worker.
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")?;
        let mut req = IfReq {
            ifr_name: [0u8; libc::IFNAMSIZ],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        req.ifr_name[..name.len()].copy_from_slice(name.as_bytes());
        // SAFETY: `TUNSETIFF` expects a valid pointer to `ifreq` on `/dev/net/tun`.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &raw mut req) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }

    /// Writes a single L3 packet to a non-blocking `/dev/net/tun` fd, retrying transient
    /// `WouldBlock`/`EAGAIN` via a short `poll(POLLOUT, 10 ms)` wait so high-throughput bursts
    /// do not drop entire downlink batches.
    pub fn write_tun_packet(file: &mut std::fs::File, pkt: &[u8]) -> bool {
        use std::io::Write as _;
        for _ in 0..4 {
            match file.write(pkt) {
                Ok(n) if n == pkt.len() => return true,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let mut pfd = libc::pollfd {
                        fd: file.as_raw_fd(),
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    // SAFETY: valid stack `pollfd` with count 1 and open TUN fd.
                    let rc = unsafe { libc::poll(&raw mut pfd, 1, 10) };
                    if rc <= 0 {
                        return false;
                    }
                }
                Ok(_) | Err(_) => return false,
            }
        }
        false
    }

    /// Subset of Linux UAPI `struct tcp_info` through `tcpi_min_rtt` (152 bytes, ABI-stable
    /// across Linux 4.10+ on both 32-bit and 64-bit targets: 8×u8, 24×u32, 4×u64, 4×u32).
    #[repr(C)]
    struct LinuxTcpInfo {
        bytes: [u8; 8],
        words_a: [u32; 15],
        tcpi_rtt: u32,
        words_b: [u32; 7],
        tcpi_total_retrans: u32,
        counters64: [u64; 4],
        words_c: [u32; 3],
        tcpi_min_rtt: u32,
    }

    /// Reads Linux kernel `TCP_INFO` (`tcpi_rtt`, `tcpi_min_rtt`, `tcpi_total_retrans`) for an
    /// outbound TCP socket at stream end.
    pub fn read_tcp_info(stream: &TcpStream) -> Option<lave_runtime::TcpInfoSnapshot> {
        // SAFETY: `LinuxTcpInfo` is a POD C-layout struct safe to zero-initialize.
        let mut info: LinuxTcpInfo = unsafe { MaybeUninit::zeroed().assume_init() };
        let mut len = size_of::<LinuxTcpInfo>() as libc::socklen_t;
        // SAFETY: valid TCP socket fd and `LinuxTcpInfo` buffer matching `len`.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                (&raw mut info).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        if rc != 0 || (len as usize) < 104 {
            return None;
        }
        let tcpi_min_rtt = if (len as usize) >= 152 && info.tcpi_min_rtt != u32::MAX {
            info.tcpi_min_rtt
        } else {
            0
        };
        Some(lave_runtime::TcpInfoSnapshot {
            tcpi_rtt: info.tcpi_rtt,
            tcpi_min_rtt,
            tcpi_total_retrans: info.tcpi_total_retrans,
        })
    }

    /// Attempts to set `TCP_CONGESTION = "bbr"` on a single Lave tunnel socket (`IPPROTO_TCP`).
    /// Silently falls back to the kernel default (`cubic`) if `tcp_bbr` is unavailable; never
    /// modifies global router sysctls.
    pub fn apply_tunnel_tcp_bbr(stream: &TcpStream) -> bool {
        const ALG: &[u8] = b"bbr\0";
        // SAFETY: `stream.as_raw_fd()` is an open TCP socket, `ALG` is a valid static NUL-terminated
        // congestion algorithm name, and `ALG.len()` matches its byte length.
        let rc = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                ALG.as_ptr().cast::<libc::c_void>(),
                ALG.len() as libc::socklen_t,
            )
        };
        rc == 0
    }

    /// Attempts to set `TCP_FASTOPEN_CONNECT = 1` on a single Lave tunnel socket BEFORE
    /// `connect(2)`. Silently returns `false` if unsupported; never touches global router sysctls.
    pub fn apply_tunnel_tcp_tfo(sock: &tokio::net::TcpSocket) -> bool {
        const TCP_FASTOPEN_CONNECT: libc::c_int = 30;
        let val: libc::c_int = 1;
        // SAFETY: `sock.as_raw_fd()` is an open unconnected TCP socket and `val` is a valid `c_int`.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_TCP,
                TCP_FASTOPEN_CONNECT,
                std::ptr::from_ref(&val).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        rc == 0
    }

    /// Sets `IP_TOS` (IPv4) or `IPV6_TCLASS` (IPv6) on a single Lave tunnel socket for WP6
    /// CAKE `diffserv4` classification (`0x80` = `CS4` interactive, `0x20` = `CS1` bulk).
    pub fn apply_tunnel_socket_tos(stream: &TcpStream, tos: u8) -> bool {
        let fd = stream.as_raw_fd();
        let val = libc::c_int::from(tos);
        let is_v6 = match stream.peer_addr().or_else(|_| stream.local_addr()) {
            Ok(SocketAddr::V6(v6)) => v6.ip().to_ipv4_mapped().is_none(),
            _ => false,
        };
        if is_v6 {
            setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, val).is_ok()
        } else {
            setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_TOS, val).is_ok()
        }
    }

    /// Tunes accepted LAN client sockets for low latency AND dead-peer reaping (P1-15):
    /// - `TCP_QUICKACK` eliminates initial 40ms Delayed-ACK stall on TLS handshake.
    /// - `SO_KEEPALIVE(60/10/6)` + `TCP_USER_TIMEOUT=60s` reaps half-open zombies when mobile
    ///   clients walk off Wi-Fi so 6-fd splice relays never accumulate indefinitely.
    pub fn tune_accepted_client_tcp(stream: &TcpStream) {
        let fd = stream.as_raw_fd();
        let sock = SockRef::from(stream);
        let _ = sock.set_tcp_quickack(true);
        let _ = setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
        let _ = setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 60);
        let _ = setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 10);
        let _ = setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 6);
        let _ = setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, 60_000);
    }

    struct PipePair {
        rd: OwnedFd,
        wr: OwnedFd,
    }

    impl PipePair {
        fn new(low_memory: bool) -> io::Result<Self> {
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: `fds` is a valid 2-element `c_int` array for `pipe2`.
            let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `pipe2` succeeded and returned two newly opened, unique file descriptors.
            let (rd, wr) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
            if low_memory {
                // Best-effort shrink pipe ring to 16 KiB on <=256 MiB routers (ignores error).
                // SAFETY: valid newly created pipe fd with integer size argument.
                let _ = unsafe {
                    libc::fcntl(wr.as_raw_fd(), libc::F_SETPIPE_SZ, 16_384 as libc::c_int)
                };
            }
            Ok(Self { rd, wr })
        }
    }

    enum SpliceErr {
        Src,
        Dst,
        IdleTimeout,
    }

    async fn wait_readable_or_idle(
        src: &TcpStream,
        half_closed: &mut tokio::sync::watch::Receiver<bool>,
        half_closed_at: &mut Option<tokio::time::Instant>,
        idle_limit: std::time::Duration,
        last_progress: tokio::time::Instant,
    ) -> Result<(), SpliceErr> {
        loop {
            if *half_closed.borrow() {
                let hc_at = *half_closed_at.get_or_insert_with(tokio::time::Instant::now);
                let deadline = last_progress.max(hc_at) + idle_limit;
                return match tokio::time::timeout_at(deadline, src.readable()).await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(_)) => Err(SpliceErr::Src),
                    Err(_) => Err(SpliceErr::IdleTimeout),
                };
            }
            tokio::select! {
                res = src.readable() => return res.map_err(|_| SpliceErr::Src),
                changed = half_closed.changed() => {
                    if changed.is_err() {
                        return Err(SpliceErr::IdleTimeout);
                    }
                    if *half_closed.borrow() {
                        let _ = half_closed_at.get_or_insert_with(tokio::time::Instant::now);
                    }
                }
            }
        }
    }

    async fn wait_writable_or_idle(
        dst: &TcpStream,
        half_closed: &mut tokio::sync::watch::Receiver<bool>,
        half_closed_at: &mut Option<tokio::time::Instant>,
        idle_limit: std::time::Duration,
        last_progress: tokio::time::Instant,
    ) -> Result<(), SpliceErr> {
        loop {
            if *half_closed.borrow() {
                let hc_at = *half_closed_at.get_or_insert_with(tokio::time::Instant::now);
                let deadline = last_progress.max(hc_at) + idle_limit;
                return match tokio::time::timeout_at(deadline, dst.writable()).await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(_)) => Err(SpliceErr::Dst),
                    Err(_) => Err(SpliceErr::IdleTimeout),
                };
            }
            tokio::select! {
                res = dst.writable() => return res.map_err(|_| SpliceErr::Dst),
                changed = half_closed.changed() => {
                    if changed.is_err() {
                        return Err(SpliceErr::IdleTimeout);
                    }
                    if *half_closed.borrow() {
                        let _ = half_closed_at.get_or_insert_with(tokio::time::Instant::now);
                    }
                }
            }
        }
    }

    fn splice_chunk(src: BorrowedFd<'_>, dst: BorrowedFd<'_>, len: usize) -> io::Result<usize> {
        const FLAGS: libc::c_uint = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
        // SAFETY: the borrowed descriptors stay open through the syscall. Each direction
        // connects a non-blocking pipe and TCP socket, both with null stream offsets.
        let n = unsafe {
            libc::splice(
                src.as_raw_fd(),
                std::ptr::null_mut(),
                dst.as_raw_fd(),
                std::ptr::null_mut(),
                len,
                FLAGS,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n.cast_unsigned())
        }
    }

    /// Publish once per burst or before sleeping. Also commit bytes already delivered
    /// if the relay future is dropped before its next flush.
    struct SpliceBytes<'a> {
        counter: &'a AtomicU64,
        pending: u64,
    }

    impl SpliceBytes<'_> {
        fn flush(&mut self) {
            if self.pending != 0 {
                self.counter
                    .fetch_add(std::mem::take(&mut self.pending), Ordering::Relaxed);
            }
        }
    }

    impl Drop for SpliceBytes<'_> {
        fn drop(&mut self) {
            self.flush();
        }
    }

    async fn splice_one_way<F: FnOnce()>(
        src: &TcpStream,
        dst: &TcpStream,
        pipe: &PipePair,
        counter: &AtomicU64,
        mut half_closed: tokio::sync::watch::Receiver<bool>,
        idle_limit: std::time::Duration,
        mut on_first: Option<F>,
    ) -> Result<u64, (SpliceErr, u64)> {
        const CHUNK: usize = 65_536;
        const MAX_BURST_CHUNKS: usize = 8;
        let mut total: u64 = 0;
        let mut last_progress = tokio::time::Instant::now();
        let mut half_closed_at: Option<tokio::time::Instant> = None;

        let mut bytes = SpliceBytes {
            counter,
            pending: 0,
        };

        loop {
            let mut burst = 0usize;
            while burst < MAX_BURST_CHUNKS {
                let res = src.try_io(Interest::READABLE, || {
                    splice_chunk(src.as_fd(), pipe.wr.as_fd(), CHUNK)
                });
                let mut in_pipe = match res {
                    Ok(0) => {
                        // SAFETY: half-close only the write side of this live TCP socket.
                        let _ = unsafe { libc::shutdown(dst.as_raw_fd(), libc::SHUT_WR) };
                        return Ok(total);
                    }
                    Ok(n) => {
                        if half_closed_at.is_some() {
                            last_progress = tokio::time::Instant::now();
                        }
                        n
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        bytes.flush();
                        if let Err(wait_err) = wait_readable_or_idle(
                            src,
                            &mut half_closed,
                            &mut half_closed_at,
                            idle_limit,
                            last_progress,
                        )
                        .await
                        {
                            return Err((wait_err, total));
                        }
                        continue;
                    }
                    Err(_) => {
                        return Err((SpliceErr::Src, total));
                    }
                };
                while in_pipe > 0 {
                    let res = dst.try_io(Interest::WRITABLE, || {
                        splice_chunk(pipe.rd.as_fd(), dst.as_fd(), in_pipe)
                    });
                    match res {
                        Ok(0) => return Err((SpliceErr::Dst, total)),
                        Ok(n) => {
                            in_pipe -= n;
                            total = total.saturating_add(n as u64);
                            bytes.pending = bytes.pending.saturating_add(n as u64);
                            if half_closed_at.is_some() {
                                last_progress = tokio::time::Instant::now();
                            }
                            if let Some(cb) = on_first.take() {
                                cb();
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            bytes.flush();
                            if let Err(wait_err) = wait_writable_or_idle(
                                dst,
                                &mut half_closed,
                                &mut half_closed_at,
                                idle_limit,
                                last_progress,
                            )
                            .await
                            {
                                return Err((wait_err, total));
                            }
                        }
                        Err(_) => {
                            return Err((SpliceErr::Dst, total));
                        }
                    }
                }
                burst += 1;
            }
            bytes.flush();
            tokio::task::yield_now().await;
        }
    }

    /// Zero-copy kernel-space TCP↔TCP relay via `splice(2)` + non-blocking kernel pipes.
    ///
    /// Keeps `DIRECT` payloads entirely in Linux page cache with zero userspace buffer copies.
    /// Once either direction hits EOF, the remaining direction switches to a 30 s **idle** timeout
    /// (reset on every spliced chunk, so long half-closed downloads continue uninterrupted while
    /// idle zombies are still reaped).
    /// Returns `None` if pipes cannot be allocated so callers cleanly fall back to async copy.
    pub async fn splice_tcp_bidirectional<F1: FnOnce(), F2: FnOnce()>(
        client: &mut TcpStream,
        remote: &mut TcpStream,
        bytes_up: &AtomicU64,
        bytes_down: &AtomicU64,
        low_memory: bool,
        on_first_up: F1,
        on_first_down: F2,
    ) -> Option<(u64, u64, bool)> {
        const SPLICE_HALF_CLOSE_IDLE: std::time::Duration = std::time::Duration::from_secs(30);
        splice_tcp_bidirectional_with_idle(
            client,
            remote,
            bytes_up,
            bytes_down,
            low_memory,
            SPLICE_HALF_CLOSE_IDLE,
            on_first_up,
            on_first_down,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn splice_tcp_bidirectional_with_idle<F1: FnOnce(), F2: FnOnce()>(
        client: &mut TcpStream,
        remote: &mut TcpStream,
        bytes_up: &AtomicU64,
        bytes_down: &AtomicU64,
        low_memory: bool,
        idle_limit: std::time::Duration,
        on_first_up: F1,
        on_first_down: F2,
    ) -> Option<(u64, u64, bool)> {
        let up_pipe = PipePair::new(low_memory).ok()?;
        let down_pipe = PipePair::new(low_memory).ok()?;
        let client_ref: &TcpStream = client;
        let remote_ref: &TcpStream = remote;
        let (half_closed_tx, half_closed_rx) = tokio::sync::watch::channel(false);
        let up_half_closed = half_closed_rx.clone();

        let up_fut = async {
            let res = splice_one_way(
                client_ref,
                remote_ref,
                &up_pipe,
                bytes_up,
                up_half_closed,
                idle_limit,
                Some(on_first_up),
            )
            .await;
            let _ = half_closed_tx.send(true);
            res
        };
        let down_fut = async {
            let res = splice_one_way(
                remote_ref,
                client_ref,
                &down_pipe,
                bytes_down,
                half_closed_rx,
                idle_limit,
                Some(on_first_down),
            )
            .await;
            let _ = half_closed_tx.send(true);
            res
        };
        let (up_res, down_res) = tokio::join!(up_fut, down_fut);
        let up_bytes = match up_res {
            Ok(n) | Err((_, n)) => n,
        };
        let (down_bytes, upstream_aborted) = match down_res {
            Ok(n) | Err((SpliceErr::Dst | SpliceErr::IdleTimeout, n)) => (n, false),
            Err((SpliceErr::Src, n)) => (n, true),
        };
        Some((up_bytes, down_bytes, upstream_aborted))
    }

    struct UdpBatchScratchInner {
        srcs: [libc::sockaddr_storage; 32],
        cmsgs: [AlignedCmsg; 32],
        iovs: [libc::iovec; 32],
        hdrs: [libc::mmsghdr; 32],
    }

    /// Reusable heap-backed `recvmmsg(2)` scratch arena allocated once per UDP worker loop
    /// (zero per-batch heap allocation and zero 14 KiB async stack frame, P0-5).
    pub struct TproxyUdpScratch {
        inner: Box<UdpBatchScratchInner>,
    }

    impl std::fmt::Debug for TproxyUdpScratch {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TproxyUdpScratch").finish_non_exhaustive()
        }
    }

    // SAFETY: Raw pointers inside `iovs`/`hdrs` are freshly populated and consumed strictly
    // inside the synchronous `recvmmsg` syscall before returning; no pointer is ever dereferenced
    // across `.await` or shared across threads concurrently.
    unsafe impl Send for TproxyUdpScratch {}

    impl Default for TproxyUdpScratch {
        fn default() -> Self {
            Self::new()
        }
    }

    impl TproxyUdpScratch {
        #[must_use]
        pub fn new() -> Self {
            // SAFETY: all fields are POD C structs/arrays valid when zero-initialized.
            let inner = unsafe {
                let mut b = Box::<UdpBatchScratchInner>::new_uninit();
                std::ptr::write_bytes(b.as_mut_ptr(), 0, 1);
                b.assume_init()
            };
            Self { inner }
        }
    }

    /// Batched Linux `recvmmsg(2)` TPROXY UDP receiver draining up to 32 packets + `ORIGDSTADDR`
    /// cmsgs in ONE single syscall using 8-byte aligned heap scratch buffers and truncation checks
    /// (P0-5: zero MIPS/ARM alignment UB, zero 14 KiB async stack frame, drops truncated datagrams).
    #[allow(clippy::too_many_lines)]
    pub async fn recv_tproxy_udp_batch(
        sock: &tokio::net::UdpSocket,
        scratch_wrap: &mut TproxyUdpScratch,
        bufs: &mut [Vec<u8>],
        out: &mut Vec<(usize, usize, SocketAddr, SocketAddr)>,
    ) -> io::Result<usize> {
        const MAX_BATCH: usize = 32;
        out.clear();
        let batch_n = bufs.len().min(MAX_BATCH);
        if batch_n == 0 {
            return Ok(0);
        }
        loop {
            sock.readable().await?;
            let scratch = &mut *scratch_wrap.inner;
            let res = sock.try_io(Interest::READABLE, || {
                for i in 0..batch_n {
                    scratch.iovs[i] = libc::iovec {
                        iov_base: bufs[i].as_mut_ptr().cast::<libc::c_void>(),
                        iov_len: bufs[i].len(),
                    };
                    scratch.hdrs[i].msg_hdr.msg_name =
                        (&raw mut scratch.srcs[i]).cast::<libc::c_void>();
                    scratch.hdrs[i].msg_hdr.msg_namelen =
                        size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                    scratch.hdrs[i].msg_hdr.msg_iov = &raw mut scratch.iovs[i];
                    scratch.hdrs[i].msg_hdr.msg_iovlen = 1;
                    scratch.hdrs[i].msg_hdr.msg_control =
                        scratch.cmsgs[i].0.as_mut_ptr().cast::<libc::c_void>();
                    scratch.hdrs[i].msg_hdr.msg_controllen = scratch.cmsgs[i].0.len() as _;
                    scratch.hdrs[i].msg_hdr.msg_flags = 0;
                    scratch.hdrs[i].msg_len = 0;
                }

                // SAFETY: valid non-blocking UDP fd and properly initialized `mmsghdr` array.
                #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
                let rc = unsafe {
                    libc::recvmmsg(
                        sock.as_raw_fd(),
                        scratch.hdrs.as_mut_ptr(),
                        batch_n as libc::c_uint,
                        libc::MSG_DONTWAIT as _,
                        std::ptr::null_mut(),
                    )
                };
                if rc < 0 {
                    return Err(io::Error::last_os_error());
                }
                let received = rc.cast_unsigned() as usize;
                for i in 0..received {
                    // P0-5: drop truncated datagrams or truncated cmsgs instead of forwarding garbage.
                    if (scratch.hdrs[i].msg_hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC))
                        != 0
                    {
                        continue;
                    }
                    let pkt_len = scratch.hdrs[i].msg_len as usize;
                    if pkt_len > bufs[i].len() {
                        continue;
                    }
                    let Some(src) = parse_sockaddr_storage(&scratch.srcs[i]) else {
                        continue;
                    };
                    let mut orig_dst: Option<SocketAddr> = None;
                    // SAFETY: walking kernel-populated cmsg headers within `scratch.hdrs[i].msg_hdr`.
                    unsafe {
                        let mut cmsg = libc::CMSG_FIRSTHDR(&raw const scratch.hdrs[i].msg_hdr);
                        while !cmsg.is_null() {
                            let hdr = std::ptr::read_unaligned(cmsg);
                            if hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == IP_ORIGDSTADDR {
                                let sa = std::ptr::read_unaligned(
                                    libc::CMSG_DATA(cmsg).cast::<libc::sockaddr_in>(),
                                );
                                orig_dst = Some(SocketAddr::V4(SocketAddrV4::new(
                                    Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)),
                                    u16::from_be(sa.sin_port),
                                )));
                                break;
                            }
                            if hdr.cmsg_level == libc::SOL_IPV6 && hdr.cmsg_type == IPV6_ORIGDSTADDR
                            {
                                let sa = std::ptr::read_unaligned(
                                    libc::CMSG_DATA(cmsg).cast::<libc::sockaddr_in6>(),
                                );
                                orig_dst = Some(SocketAddr::V6(SocketAddrV6::new(
                                    Ipv6Addr::from(sa.sin6_addr.s6_addr),
                                    u16::from_be(sa.sin6_port),
                                    sa.sin6_flowinfo,
                                    sa.sin6_scope_id,
                                )));
                                break;
                            }
                            cmsg = libc::CMSG_NXTHDR(&raw const scratch.hdrs[i].msg_hdr, cmsg);
                        }
                    }
                    if let Some(dst) = orig_dst {
                        out.push((i, pkt_len, src, dst));
                    }
                }
                Ok(out.len())
            });
            if !matches!(&res, Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
                return res;
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        #[test]
        fn linux_tcp_info_uapi_offsets_match_kernel() {
            assert_eq!(std::mem::offset_of!(LinuxTcpInfo, tcpi_rtt), 68);
            assert_eq!(std::mem::offset_of!(LinuxTcpInfo, tcpi_total_retrans), 100);
            assert_eq!(std::mem::offset_of!(LinuxTcpInfo, tcpi_min_rtt), 148);
            assert_eq!(size_of::<LinuxTcpInfo>(), 152);
        }

        async fn connected_pair() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (peer, (stream, _)) =
                tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
            (peer, stream)
        }

        #[tokio::test]
        async fn tcp_send_drain_signals_eof_even_when_the_send_queue_is_empty() {
            use std::time::Duration;
            use tokio::time::timeout;

            let (mut peer, mut stream) = connected_pair().await;
            stream.write_all(b"ok").await.unwrap();
            let mut body = [0; 2];
            peer.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"ok");
            crate::linux_sys::finish_pending_tcp_send(&mut stream, Duration::from_secs(1)).await;
            // Keep the server descriptor alive. A peer waiting for EOF must
            // not depend on the last handle being dropped by the executor.
            assert_eq!(
                timeout(Duration::from_secs(1), peer.read(&mut body))
                    .await
                    .expect("server must send FIN before giving up the socket")
                    .unwrap(),
                0
            );
            drop(stream);
        }

        #[tokio::test]
        async fn tcp_send_drain_respects_backpressure_and_deadline_after_peer_fin() {
            use std::time::Duration;
            use tokio::time::timeout;

            let body = vec![0x5a; 64 * 1024];
            for stalled in [false, true] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let peer = tokio::net::TcpSocket::new_v4().unwrap();
                peer.set_recv_buffer_size(4096).unwrap();
                let (mut peer, (mut stream, _)) = tokio::try_join!(
                    peer.connect(listener.local_addr().unwrap()),
                    listener.accept()
                )
                .unwrap();
                // The whole response fits in the sender, but not in the receiver.
                SockRef::from(&stream)
                    .set_send_buffer_size(128 * 1024)
                    .unwrap();
                peer.shutdown().await.unwrap();
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
                timeout(Duration::from_secs(2), stream.write_all(&body))
                    .await
                    .unwrap()
                    .unwrap();
                let limit = if stalled {
                    Duration::from_millis(100)
                } else {
                    Duration::from_secs(5)
                };
                let drain = crate::linux_sys::finish_pending_tcp_send(&mut stream, limit);
                tokio::pin!(drain);
                assert!(
                    timeout(Duration::from_millis(10), &mut drain)
                        .await
                        .is_err()
                );
                if stalled {
                    timeout(Duration::from_secs(2), drain).await.unwrap();
                } else {
                    // Read through FIN while the sender is still alive.
                    let mut got = Vec::new();
                    timeout(Duration::from_secs(2), peer.read_to_end(&mut got))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(got, body);
                    timeout(Duration::from_secs(2), drain).await.unwrap();
                }
            }
        }

        #[test]
        fn splice_publishes_bytes_once_when_cancelled_after_a_flush() {
            let counter = AtomicU64::new(0);
            let mut progress = SpliceBytes {
                counter: &counter,
                pending: 17,
            };
            progress.flush();
            progress.flush();
            assert_eq!(counter.load(Ordering::Relaxed), 17);
            progress.pending = 5;
            drop(progress);
            assert_eq!(counter.load(Ordering::Relaxed), 22);
        }

        async fn exchange(mut stream: TcpStream, data: &[u8], expected: &[u8]) {
            let (mut r, mut w) = stream.split();
            let mut received = Vec::new();
            let send = async {
                w.write_all(data).await?;
                w.shutdown().await
            };
            tokio::try_join!(send, r.read_to_end(&mut received)).unwrap();
            assert_eq!(received.len(), expected.len());
            assert!(received == expected);
        }

        #[tokio::test]
        async fn splice_duplex_preserves_bytes_callbacks_and_totals_over_many_bursts() {
            let request: Vec<u8> = (0u32..1_048_607).map(|i| (i % 251) as u8).collect();
            let reply: Vec<u8> = (0u32..2_097_191).map(|i| (i % 239) as u8).collect();
            let sizes = (request.len() as u64, reply.len() as u64);
            for low_memory in [true, false] {
                let (client, mut a) = connected_pair().await;
                let (server, mut b) = connected_pair().await;
                let up = AtomicU64::new(0);
                let down = AtomicU64::new(0);
                let mut first_up = 0;
                let mut first_down = 0;
                let totals = tokio::time::timeout(std::time::Duration::from_secs(20), async {
                    let relay = splice_tcp_bidirectional(
                        &mut a,
                        &mut b,
                        &up,
                        &down,
                        low_memory,
                        || first_up += 1,
                        || first_down += 1,
                    );
                    tokio::join!(
                        relay,
                        exchange(client, &request, &reply),
                        exchange(server, &reply, &request)
                    )
                    .0
                })
                .await
                .unwrap();
                assert_eq!(totals, Some((sizes.0, sizes.1, false)));
                assert_eq!((first_up, first_down), (1, 1));
                assert_eq!(
                    (up.load(Ordering::Relaxed), down.load(Ordering::Relaxed)),
                    sizes
                );
            }
        }

        #[tokio::test]
        async fn splice_half_close_uses_idle_timeout_not_total_duration() {
            let (mut client_peer, mut relay_client) = connected_pair().await;
            let (mut remote_peer, mut relay_remote) = connected_pair().await;

            assert!(read_tcp_info(&relay_remote).is_some());

            let up = AtomicU64::new(0);
            let down = AtomicU64::new(0);
            let relay_task = tokio::spawn(async move {
                splice_tcp_bidirectional_with_idle(
                    &mut relay_client,
                    &mut relay_remote,
                    &up,
                    &down,
                    true,
                    std::time::Duration::from_millis(120),
                    || {},
                    || {},
                )
                .await
            });

            // Client sends request and immediately half-closes write side (SHUT_WR).
            client_peer.write_all(b"GET /").await.unwrap();
            client_peer.shutdown().await.unwrap();
            let mut req = [0u8; 5];
            remote_peer.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"GET /");

            // Server streams 5 chunks spaced 50 ms apart (total 250 ms > 120 ms idle limit!).
            // Because each chunk resets the idle timer, all 5 chunks MUST arrive without truncation.
            let sender = tokio::spawn(async move {
                for _ in 0..5 {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    remote_peer.write_all(b"chunk").await.unwrap();
                }
                remote_peer.shutdown().await.unwrap();
            });
            let mut got = Vec::new();
            client_peer.read_to_end(&mut got).await.unwrap();
            sender.await.unwrap();
            assert_eq!(got.len(), 25);
            let res = relay_task.await.unwrap().expect("splice succeeded");
            assert_eq!(res.0, 5);
            assert_eq!(res.1, 25);
            assert!(!res.2);
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::fs::File;
    use std::io;
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicU64;

    use tokio::net::TcpStream;

    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "Linux TPROXY/TUN/Redirect syscalls are only supported on Linux/OpenWrt",
        )
    }

    pub fn create_tproxy_tcp_listener(_addr: SocketAddr) -> io::Result<tokio::net::TcpListener> {
        Err(unsupported())
    }

    pub fn create_tproxy_udp_socket(_addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
        Err(unsupported())
    }

    pub async fn recv_tproxy_udp(
        _sock: &tokio::net::UdpSocket,
        _buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, SocketAddr)> {
        Err(unsupported())
    }

    pub fn create_tproxy_udp_reply_socket(
        _orig_dst: SocketAddr,
        _mark: u32,
    ) -> io::Result<std::net::UdpSocket> {
        Err(unsupported())
    }

    pub fn send_tproxy_udp_reply(
        _orig_dst: SocketAddr,
        _client_src: SocketAddr,
        _payload: &[u8],
        _mark: u32,
    ) -> io::Result<usize> {
        Err(unsupported())
    }

    pub fn get_original_dst_tcp(_stream: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
        Err(unsupported())
    }

    pub fn open_tun_device(_name: &str) -> io::Result<File> {
        Err(unsupported())
    }

    pub fn read_tcp_info(_stream: &TcpStream) -> Option<lave_runtime::TcpInfoSnapshot> {
        None
    }

    pub fn apply_tunnel_tcp_bbr(_stream: &TcpStream) -> bool {
        false
    }

    pub fn apply_tunnel_tcp_tfo(_sock: &tokio::net::TcpSocket) -> bool {
        false
    }

    pub fn apply_tunnel_socket_tos(_stream: &TcpStream, _tos: u8) -> bool {
        false
    }

    pub fn tune_accepted_client_tcp(_stream: &TcpStream) {}

    pub async fn splice_tcp_bidirectional<F1: FnOnce(), F2: FnOnce()>(
        _client: &mut TcpStream,
        _remote: &mut TcpStream,
        _bytes_up: &AtomicU64,
        _bytes_down: &AtomicU64,
        _low_memory: bool,
        _on_first_up: F1,
        _on_first_down: F2,
    ) -> Option<(u64, u64, bool)> {
        None
    }

    #[derive(Debug, Default)]
    pub struct TproxyUdpScratch;

    impl TproxyUdpScratch {
        #[must_use]
        pub fn new() -> Self {
            Self
        }
    }

    pub fn write_tun_packet(_file: &mut std::fs::File, _pkt: &[u8]) -> bool {
        false
    }

    pub async fn recv_tproxy_udp_batch(
        _sock: &tokio::net::UdpSocket,
        _scratch: &mut TproxyUdpScratch,
        _bufs: &mut [Vec<u8>],
        _out: &mut Vec<(usize, usize, SocketAddr, SocketAddr)>,
    ) -> io::Result<usize> {
        Err(unsupported())
    }
}

pub use imp::{
    TproxyUdpScratch, apply_tunnel_socket_tos, apply_tunnel_tcp_bbr, apply_tunnel_tcp_tfo,
    create_tproxy_tcp_listener, create_tproxy_udp_reply_socket, create_tproxy_udp_socket,
    get_original_dst_tcp, open_tun_device, read_tcp_info, recv_tproxy_udp, recv_tproxy_udp_batch,
    send_tproxy_udp_reply, splice_tcp_bidirectional, tune_accepted_client_tcp, write_tun_packet,
};

/// Writes `lave.main.<key>='<value>'` pairs to UCI and commits (no service reload).
/// Values containing quotes, backslashes or newlines are refused. `false` off-`OpenWrt`.
#[cfg(target_os = "linux")]
pub fn persist_uci_options(pairs: &[(&str, String)]) -> bool {
    use std::fmt::Write as _;
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    if !std::path::Path::new("/etc/config/lave").exists()
        || pairs
            .iter()
            .any(|(k, v)| !is_safe_uci_value(k) || v.contains(['\'', '\\', '\n', '\r']))
    {
        return false;
    }
    let mut script = String::new();
    for (k, v) in pairs {
        let _ = writeln!(script, "set lave.main.{k}='{v}'");
    }
    script.push_str("commit lave\n");
    let Ok(mut child) = Command::new("uci")
        .arg("batch")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes());
    }
    child.wait().is_ok_and(|s| s.success())
}

#[cfg(not(target_os = "linux"))]
pub fn persist_uci_options(_pairs: &[(&str, String)]) -> bool {
    false
}

/// Runs `/etc/init.d/lave <action> <arg>` synchronously (e.g. `intercept on`).
#[cfg(target_os = "linux")]
pub fn run_service_action(action: &'static str, arg: &'static str) -> Result<(), String> {
    use std::process::{Command, Stdio};
    let script = std::path::Path::new("/etc/init.d/lave");
    if !script.exists() {
        return Err("未找到 /etc/init.d/lave（仅在 OpenWrt 上可用）".to_owned());
    }
    let status = Command::new(script)
        .args([action, arg])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("init.d {action} {arg} 退出码 {:?}", status.code()))
    }
}

#[cfg(not(target_os = "linux"))]
pub fn run_service_action(_action: &'static str, _arg: &'static str) -> Result<(), String> {
    Err("仅在 OpenWrt 上可用".to_owned())
}

/// Inserts a real destination IP (IPv4 or IPv6) into the dynamic `table inet lave`
/// `quic_reject_v4` / `quic_reject_v6` nft set (`timeout 10m`) as the WP5 runtime fallback
/// for non-Fake-IP QUIC flows. Deduplicated in memory (5m per-IP cooldown, capped at 4096 entries)
/// so burst packets never fork repeated `nft` subprocesses.
#[cfg(target_os = "linux")]
pub fn add_quic_reject_ip(ip: std::net::IpAddr) {
    use std::collections::HashMap;
    use std::process::{Command, Stdio};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    const COOLDOWN: Duration = Duration::from_secs(300);
    const MAX_TRACKED: usize = 4096;

    static RECENT: OnceLock<Mutex<HashMap<std::net::IpAddr, Instant>>> = OnceLock::new();
    let cache = RECENT.get_or_init(|| Mutex::new(HashMap::new()));
    let now = Instant::now();
    {
        let mut map = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&prev) = map.get(&ip)
            && now.duration_since(prev) < COOLDOWN
        {
            return;
        }
        if map.len() >= MAX_TRACKED {
            map.retain(|_, ts| now.duration_since(*ts) < COOLDOWN);
            if map.len() >= MAX_TRACKED {
                map.clear();
            }
        }
        map.insert(ip, now);
    }

    let set_name = match ip {
        std::net::IpAddr::V4(_) => "quic_reject_v4",
        std::net::IpAddr::V6(_) => "quic_reject_v6",
    };
    let elem = format!("{{ {ip} timeout 10m }}");
    let _ = Command::new("nft")
        .args(["add", "element", "inet", "lave", set_name, &elem])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(target_os = "linux"))]
pub fn add_quic_reject_ip(_ip: std::net::IpAddr) {}

/// Bytes still available to unprivileged writers on the filesystem holding `path`, if known.
#[cfg(target_os = "linux")]
#[allow(clippy::useless_conversion)] // field widths differ per libc
pub fn fs_available_bytes(path: &std::path::Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &raw mut st) } != 0 {
        return None;
    }
    Some(u64::from(st.f_bavail).saturating_mul(u64::from(st.f_frsize)))
}

#[cfg(not(target_os = "linux"))]
pub fn fs_available_bytes(_path: &std::path::Path) -> Option<u64> {
    None
}
