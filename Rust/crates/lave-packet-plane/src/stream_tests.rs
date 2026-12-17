use super::{DownEvent, TcpTuple, run_upstream_tcp_flow};
use lave_core::profile::CompiledRoutingProfile;
use lave_runtime::{TunnelRouter, TunnelRouterOptions};
use shadowsocks::{
    ServerConfig, config::ServerType, context::Context, relay::tcprelay::ProxyServerStream,
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{Notify, mpsc, oneshot},
    time::timeout,
};

#[derive(Clone, Copy, Debug)]
enum Event {
    Reset,
    Reply,
    ReplyThenReset,
}

async fn exchange(
    router: &Arc<TunnelRouter>,
    peer: &TcpListener,
    server: &ServerConfig,
    event: Event,
) {
    let tuple = TcpTuple {
        src_ip: "192.0.2.2".parse().unwrap(),
        src_port: 54322,
        dst_ip: "192.0.2.1".parse().unwrap(),
        dst_port: 443,
    };
    let (up, rx) = mpsc::channel(4);
    let (tx, mut down) = mpsc::channel(4);
    let (delivered, ack) = oneshot::channel();
    let relay = Box::pin(run_upstream_tcp_flow(
        router.clone(),
        tuple,
        rx,
        tx,
        Arc::new(Notify::new()),
    ));
    let client = async {
        up.send(b"x".to_vec().into()).await.unwrap();
        if !matches!(event, Event::Reset) {
            let Some(DownEvent::Data(reply)) = down.recv().await else {
                panic!("missing reply for {event:?}")
            };
            assert_eq!(&*reply, b"y");
            delivered.send(()).unwrap();
        }
        let end = down.recv().await;
        match event {
            Event::Reply => assert!(matches!(end, Some(DownEvent::Eof))),
            _ => assert!(matches!(end, Some(DownEvent::Abort))),
        }
        drop(up);
    };
    let serve = async {
        let (socket, _) = peer.accept().await.unwrap();
        let mut flow = ProxyServerStream::from_stream(
            Context::new_shared(ServerType::Server),
            socket,
            server.method(),
            server.key(),
        );
        flow.handshake().await.unwrap();
        assert_eq!(flow.read_u8().await.unwrap(), b'x');
        if !matches!(event, Event::Reset) {
            flow.write_all(b"y").await.unwrap();
            flow.flush().await.unwrap();
            // A later upstream reset must not race delivery of the first reply.
            ack.await.unwrap();
        }
        match event {
            Event::Reply => flow.shutdown().await.unwrap(),
            _ => socket2::SockRef::from(&*flow.get_mut())
                .set_linger(Some(Duration::ZERO))
                .unwrap(),
        }
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(relay, client, serve);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn answered_stream_breaks_the_url_test_failure_streak() {
    use Event::{Reply, ReplyThenReset, Reset};
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = peer.local_addr().unwrap();
    let key = format!("local-test-{}", addr.port());
    let server = ServerConfig::new(addr, key.clone(), "aes-128-gcm".parse().unwrap()).unwrap();
    let nodes=["first","second"].map(|name|serde_json::json!({
        "name":name,"type":"ss","server":"127.0.0.1","port":addr.port(),"password":key,"cipher":"aes-128-gcm"
    }));
    let spec = serde_json::json!({
        "version":1,"sourceSHA256":"test","nodes":nodes,
        "groups":[{"name":"auto","type":"url-test","proxies":["first","second"]}],
        "rules":[{"target":"auto","atoms":[]}],"providers":{},"geo":{},"settings":{}
    });
    let profile = CompiledRoutingProfile::from_json_bytes(spec.to_string().as_bytes()).unwrap();
    let router = Arc::new(
        TunnelRouter::new(
            Arc::new(profile),
            TunnelRouterOptions {
                mode: "rule".into(),
                tide_geoip_accel: false,
                tide_cn_real_ip: false,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    for (index, event) in [Reset, Reply, Reset, ReplyThenReset, Reset, Reset, Reply]
        .into_iter()
        .enumerate()
    {
        exchange(&router, &peer, &server, event).await;
        let expected = if index == 6 { "second" } else { "first" };
        assert_eq!(
            router.recent_flows_snapshot()[0].exit,
            expected,
            "request {index} ({event:?})"
        );
    }
    router.stop();
}
