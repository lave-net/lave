use super::*;
use crate::mixed_proxy::{DataPlaneStats, relay_established_tcp};
use lave_core::{
    Domain,
    profile::CompiledRoutingProfile,
    socks::{Address, SocksTarget},
};
use lave_runtime::{
    FlowWaterfallTrace, SessionSource, TunnelRouter, TunnelRouterOptions,
    tunnel_router::SsHelloRoute,
};
use shadowsocks::{
    ServerConfig, config::ServerType, context::Context, relay::tcprelay::ProxyServerStream,
};
use std::{
    io::ErrorKind,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const SITE: &str = "chatgpt.com";

fn hello() -> Vec<u8> {
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), SITE.try_into().unwrap()).unwrap();
    let mut bytes = Vec::new();
    conn.write_tls(&mut bytes).unwrap();
    bytes
}

struct Fixture {
    proxy: TcpListener,
    server: ServerConfig,
    router: Arc<TunnelRouter>,
    target: SocksTarget,
}

impl Fixture {
    async fn new() -> Self {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = proxy.local_addr().unwrap();
        let pw = format!("local-{}", addr.port());
        let server = ServerConfig::new(addr, pw.clone(), "aes-128-gcm".parse().unwrap()).unwrap();
        let settings = serde_json::json!({
            "version":1,"sourceSHA256":"fixture","groups":[],
            "nodes":[{"name":"local","type":"ss","server":"127.0.0.1","port":addr.port(),"password":pw,"cipher":"aes-128-gcm"}],
            "rules":[{"target":"local","atoms":[]}],"providers":{},"geo":{},"settings":{}
        });
        let profile =
            CompiledRoutingProfile::from_json_bytes(settings.to_string().as_bytes()).unwrap();
        let router = Arc::new(
            TunnelRouter::new(
                Arc::new(profile),
                TunnelRouterOptions {
                    mode: "rule".into(),
                    tide_warm_pool: false,
                    tide_geoip_accel: false,
                    tide_cn_real_ip: false,
                    ..TunnelRouterOptions::default()
                },
            )
            .unwrap(),
        );
        let target = SocksTarget {
            address: Address::Domain(Domain::parse(SITE).unwrap()),
            port: 443,
        };
        Self {
            proxy,
            server,
            router,
            target,
        }
    }
    async fn receive(&self, expected: &[u8]) -> ProxyServerStream<TcpStream> {
        let (tcp, _) = self.proxy.accept().await.unwrap();
        let mut ss = ProxyServerStream::from_stream(
            Context::new_shared(ServerType::Server),
            tcp,
            self.server.method(),
            self.server.key(),
        );
        assert_eq!(ss.handshake().await.unwrap().to_string(), "chatgpt.com:443");
        let mut buf = vec![0; expected.len()];
        ss.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, expected);
        ss
    }
}

async fn pair() -> (TcpStream, TcpStream) {
    let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (a, b) = tokio::join!(
        local.accept(),
        TcpStream::connect(local.local_addr().unwrap())
    );
    (a.unwrap().0, b.unwrap())
}

static RECOVERY_TEST_GATE: tokio::sync::Mutex<Option<Instant>> =
    tokio::sync::Mutex::const_new(None);

struct RecoveryGateGuard(tokio::sync::MutexGuard<'static, Option<Instant>>);

impl Drop for RecoveryGateGuard {
    fn drop(&mut self) {
        *self.0 = Some(Instant::now());
    }
}

async fn acquire_recovery_gate() -> RecoveryGateGuard {
    let guard = RECOVERY_TEST_GATE.lock().await;
    if let Some(last) = *guard
        && let Some(wait) = Duration::from_millis(1050).checked_sub(last.elapsed())
    {
        tokio::time::sleep(wait).await;
    }
    RecoveryGateGuard(guard)
}

#[tokio::test]
async fn one_fresh_ss_hello_then_forward_application_bytes_once() {
    let _gate = acquire_recovery_gate().await;
    let f = Fixture::new().await;
    let hello = hello();
    let (client, mut app) = pair().await;
    let mut trace = FlowWaterfallTrace::new_at_accept();
    let mut plan = None;
    let (outbound, hint, wrote) = f
        .router
        .dial_tcp_for_relay(&f.target, None, &[], &mut trace, None, Some(&mut plan))
        .await
        .unwrap();
    assert!(!wrote && plan.is_some());
    let run = async {
        let stats = DataPlaneStats::default();
        let relay = relay_established_tcp(
            client,
            outbound,
            &f.router,
            &f.target,
            hint.as_deref(),
            &[],
            false,
            Instant::now(),
            &stats,
            trace,
            plan,
        );
        let server = async {
            let mut first = f.receive(&hello).await;
            first.shutdown().await.unwrap();
            let mut fresh = f.receive(&hello).await;
            fresh.write_all(b"hello-reply").await.unwrap();
            let mut once = [0; 5];
            fresh.read_exact(&mut once).await.unwrap();
            assert_eq!(&once, b"hello");
            fresh.write_all(b"ok").await.unwrap();
            fresh.shutdown().await.unwrap();
            assert_eq!(first.read(&mut once).await.unwrap(), 0);
        };
        let user = async {
            app.write_all(&hello).await.unwrap();
            let mut header = [0; 11];
            app.read_exact(&mut header)
                .await
                .unwrap_or_else(|e| panic!("{e} counters {:?}", snapshot()));
            assert_eq!(&header, b"hello-reply");
            app.write_all(b"hello").await.unwrap();
            app.shutdown().await.unwrap();
            let mut reply = Vec::new();
            app.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"ok");
        };
        tokio::join!(relay, server, user);
        assert_eq!(stats.bytes_up.load(Relaxed), hello.len() as u64 + 5);
        assert_eq!(stats.bytes_down.load(Relaxed), 13);
    };
    timeout(Duration::from_secs(6), run).await.unwrap();
    let rows = f.router.recent_waterfall(10);
    assert_eq!(rows.len(), 1);
    let record = &rows[0];
    assert_eq!(record.session_source, SessionSource::Redial);
    assert_eq!(record.bytes_down, 13);
    assert_eq!(record.bytes_up, hello.len() as u64 + 5);
    assert_eq!(record.close_reason, "ok");
    assert!(record.first_down_byte_us > record.first_up_byte_us);
    assert!(
        timeout(Duration::from_millis(20), f.proxy.accept())
            .await
            .is_err()
    );
    f.router.stop();
}

fn extend_padding_hello(mut ch: Vec<u8>, pad_bytes: usize) -> Vec<u8> {
    // Extension type 21 (0x0015 = padding) with `pad_bytes` zero payload, increasing record,
    // handshake, and extension lengths coherently so `rustls::server::Acceptor` accepts it.
    let mut q = &ch[43..];
    let sid_len = usize::from(q[0]);
    q = &q[1 + sid_len..];
    let cs_len = usize::from(u16::from_be_bytes([q[0], q[1]]));
    q = &q[2 + cs_len..];
    let comp_len = usize::from(q[0]);
    q = &q[1 + comp_len..];
    let ext_len_pos = ch.len() - q.len();
    let added = 4 + pad_bytes;
    for i in [3, 7, ext_len_pos] {
        let n = u16::from_be_bytes([ch[i], ch[i + 1]]) + u16::try_from(added).unwrap();
        ch[i..i + 2].copy_from_slice(&n.to_be_bytes());
    }
    ch.extend_from_slice(&21u16.to_be_bytes());
    ch.extend_from_slice(&u16::try_from(pad_bytes).unwrap().to_be_bytes());
    ch.resize(ch.len() + pad_bytes, 0);
    ch
}

#[tokio::test]
async fn split_post_quantum_hello_across_two_segments_recovers_once() {
    let _gate = acquire_recovery_gate().await;
    let f = Fixture::new().await;
    let hello = extend_padding_hello(hello(), 1650);
    assert!(
        hello.len() > 1448 && hello.len() < 4096,
        "expected > 1 MSS PQ-sized hello, got {}",
        hello.len()
    );
    let (first_seg, second_seg) = hello.split_at(1448);
    let (client, mut app) = pair().await;
    let mut trace = FlowWaterfallTrace::new_at_accept();
    let mut plan = None;
    let (outbound, hint, wrote) = f
        .router
        .dial_tcp_for_relay(&f.target, None, &[], &mut trace, None, Some(&mut plan))
        .await
        .unwrap();
    assert!(!wrote && plan.is_some());
    let run = async {
        let stats = DataPlaneStats::default();
        let relay = relay_established_tcp(
            client,
            outbound,
            &f.router,
            &f.target,
            hint.as_deref(),
            &[],
            false,
            Instant::now(),
            &stats,
            trace,
            plan,
        );
        let server = async {
            let mut first = f.receive(&hello).await;
            first.shutdown().await.unwrap();
            let mut fresh = f.receive(&hello).await;
            fresh.write_all(b"pq-ok").await.unwrap();
            fresh.shutdown().await.unwrap();
        };
        let user = async {
            app.write_all(first_seg).await.unwrap();
            app.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            app.write_all(second_seg).await.unwrap();
            app.flush().await.unwrap();
            let mut reply = Vec::new();
            app.read_to_end(&mut reply)
                .await
                .unwrap_or_else(|e| panic!("{e} counters {:?}", snapshot()));
            assert_eq!(reply, b"pq-ok");
        };
        tokio::join!(relay, server, user);
        assert_eq!(stats.bytes_up.load(Relaxed), hello.len() as u64);
        assert_eq!(stats.bytes_down.load(Relaxed), 5);
    };
    timeout(Duration::from_secs(6), run).await.unwrap();
    let rows = f.router.recent_waterfall(10);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].session_source, SessionSource::Redial);
    assert_eq!(rows[0].close_reason, "ok");
    f.router.stop();
}

impl Fixture {
    async fn plan(&self, initial: &[u8]) -> Box<SsHelloRoute> {
        let mut trace = FlowWaterfallTrace::new_at_accept();
        let mut plan = None;
        let (stream, _, _) = self
            .router
            .dial_tcp_for_relay(
                &self.target,
                None,
                initial,
                &mut trace,
                None,
                Some(&mut plan),
            )
            .await
            .unwrap();
        drop(self.receive(initial).await);
        drop(stream);
        plan.unwrap()
    }
}

#[tokio::test]
async fn valid_hello_loses_eligibility_on_route_change_and_shutdown() {
    let f = Fixture::new().await;
    let h = hello();
    assert!(f.plan(&h).await.accepts(&h));
    let old = f.plan(&h).await;
    f.router.on_network_change();
    assert!(old.reopen(&f.router, &h).await.is_none());
    let old = f.plan(&h).await;
    f.router
        .update_live_config(TunnelRouterOptions {
            mode: "rule".into(),
            ..TunnelRouterOptions::default()
        })
        .unwrap();
    assert!(old.reopen(&f.router, &h).await.is_none());
    let old = f.plan(&h).await;
    f.router.stop();
    assert!(old.reopen(&f.router, &h).await.is_none());
    assert!(
        timeout(Duration::from_millis(20), f.proxy.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn literal_ips_non_chat_hosts_and_other_ports_get_no_plan() {
    let f = Fixture::new().await;
    for host in [
        "ios.chat.openai.com",
        "files.oaiusercontent.com",
        "cdn.oaistatic.com",
        "us-east.turn.chatgpt.livekit.cloud",
    ] {
        let mut trace = FlowWaterfallTrace::new_at_accept();
        let mut plan = None;
        let target = SocksTarget {
            address: Address::Domain(Domain::parse(host).unwrap()),
            port: 443,
        };
        let _ = f
            .router
            .dial_tcp_for_relay(&target, None, &[], &mut trace, None, Some(&mut plan))
            .await
            .unwrap();
        drop(f.proxy.accept().await.unwrap());
        assert!(plan.is_some(), "expected hello plan for {host}");
    }
    let mut plan = Some(f.plan(&[]).await);
    for (address, port) in [
        (
            Address::Domain(Domain::parse("chatgpt.com.test").unwrap()),
            443,
        ),
        (
            Address::Domain(Domain::parse("unrelated.livekit.cloud").unwrap()),
            443,
        ),
        (
            Address::Domain(Domain::parse("ws.chatgpt.com").unwrap()),
            80,
        ),
        (Address::Ipv4("203.0.113.19".parse().unwrap()), 443),
    ] {
        let mut trace = FlowWaterfallTrace::new_at_accept();
        let target = SocksTarget { address, port };
        let _ = f
            .router
            .dial_tcp_for_relay(&target, None, &[], &mut trace, None, Some(&mut plan))
            .await
            .unwrap();
        assert!(plan.is_none());
    }
    f.router.stop();
}

#[tokio::test]
async fn no_repair_when_more_bytes_were_sent_or_a_reply_arrived() {
    let f = Fixture::new().await;
    let hello = hello();
    let (client, _app) = pair().await;
    let make = || async { Handshake::new(Some(f.plan(&hello).await), &hello).unwrap() };
    let n = hello.len() as u64;
    let eof = Some(ErrorKind::UnexpectedEof);
    for reason in [
        None,
        Some(ErrorKind::ConnectionReset),
        Some(ErrorKind::TimedOut),
    ] {
        assert!(
            make()
                .await
                .repair_tcp(&f.router, &client, reason, n)
                .await
                .is_none()
        );
    }
    assert!(
        make()
            .await
            .repair_tcp(&f.router, &client, eof, n + 1)
            .await
            .is_none()
    );
    let a = make().await;
    a.answered();
    assert!(a.repair_tcp(&f.router, &client, eof, n).await.is_none());
    let b = make().await;
    assert!(!b.uplink(b"more"));
    assert!(b.repair_tcp(&f.router, &client, eof, n).await.is_none());
    for msg in [
        b"POST / HTTP/1.0\r\n".as_slice(),
        &[&hello[..], b"x"].concat(),
    ] {
        assert!(Handshake::new(Some(f.plan(&[]).await), msg).is_none());
    }
    let partial = Handshake::new(Some(f.plan(&[]).await), &hello[..20]).unwrap();
    assert!(
        partial
            .repair_tcp(&f.router, &client, eof, 20)
            .await
            .is_none()
    );
    assert!(
        timeout(Duration::from_millis(20), f.proxy.accept())
            .await
            .is_err()
    );
    f.router.stop();
}

#[tokio::test]
async fn pending_client_fin_or_unread_data_cancels_before_the_fresh_dial() {
    let f = Fixture::new().await;
    let hello = hello();
    for fin in [true, false] {
        let (mut client, mut app) = pair().await;
        let plan = f.plan(&hello).await;
        if fin {
            app.shutdown().await.unwrap();
        } else {
            app.write_all(b"data").await.unwrap();
        }
        // A readiness edge alone is not evidence that a FIN or a byte
        // has reached this side. Confirm the precondition without consuming it.
        let mut buf = [0u8; 1];
        assert_eq!(client.peek(&mut buf).await.unwrap(), usize::from(!fin));
        let h = Handshake::new(Some(plan), &hello).unwrap();
        assert!(
            h.repair_tcp(
                &f.router,
                &client,
                Some(ErrorKind::UnexpectedEof),
                hello.len() as u64
            )
            .await
            .is_none()
        );
        if !fin {
            let mut suffix = [0; 4];
            client.read_exact(&mut suffix).await.unwrap();
            assert_eq!(&suffix, b"data");
        }
    }
    assert!(
        timeout(Duration::from_millis(20), f.proxy.accept())
            .await
            .is_err()
    );
    f.router.stop();
}
