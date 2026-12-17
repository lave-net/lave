//! Aggregate pre-reply errors for sampled AI byte streams. No endpoints,
//! payloads, error strings or individual event timestamps are stored.
use std::io::ErrorKind;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Default)]
struct Counters {
    read_reset: AtomicU64,
    read_eof: AtomicU64,
    read_timeout: AtomicU64,
    read_other: AtomicU64,
    write: AtomicU64,
    after_client_fin: AtomicU64,
    short_upload: AtomicU64,
}

impl Counters {
    // A downstream cancellation on this path can originate from the client
    // or a failed upstream write. The caller already excluded client errors.
    fn record(&self, read_error: Option<ErrorKind>, client_fin: bool, up: u64) {
        match read_error {
            Some(ErrorKind::ConnectionReset) => &self.read_reset,
            Some(ErrorKind::UnexpectedEof) => &self.read_eof,
            Some(ErrorKind::TimedOut) => &self.read_timeout,
            Some(_) => &self.read_other,
            None => &self.write,
        }
        .fetch_add(1, Relaxed);
        if client_fin {
            self.after_client_fin.fetch_add(1, Relaxed);
        }
        if (1..=256).contains(&up) {
            self.short_upload.fetch_add(1, Relaxed);
        }
    }

    fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "readReset":self.read_reset.load(Relaxed),
            "readUnexpectedEof":self.read_eof.load(Relaxed),
            "readTimeout":self.read_timeout.load(Relaxed),
            "readOther":self.read_other.load(Relaxed),
            "write":self.write.load(Relaxed),
            "afterClientFin":self.after_client_fin.load(Relaxed),
            "shortUpload":self.short_upload.load(Relaxed),
        })
    }
}

static ERRORS: std::sync::LazyLock<Counters> = std::sync::LazyLock::new(Counters::default);

pub(super) fn record(read_error: Option<ErrorKind>, client_fin: bool, up: u64) {
    ERRORS.record(read_error, client_fin, up);
}

pub(crate) fn snapshot() -> serde_json::Value {
    ERRORS.snapshot()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_abort_has_one_cause_and_optional_overlapping_attributes() {
        let c = Counters::default();
        c.record(Some(ErrorKind::ConnectionReset), false, 171);
        c.record(Some(ErrorKind::UnexpectedEof), true, 256);
        c.record(Some(ErrorKind::TimedOut), false, 0);
        c.record(Some(ErrorKind::InvalidData), true, 257);
        c.record(Some(ErrorKind::ConnectionAborted), false, 4096);
        c.record(None, false, 1);
        assert_eq!(
            c.snapshot(),
            serde_json::json!({
                "readReset":1,"readUnexpectedEof":1,"readTimeout":1,"readOther":2,"write":1,
                "afterClientFin":2,"shortUpload":3
            })
        );
    }
}

#[cfg(test)]
mod relay_tests {
    use super::*;
    use crate::mixed_proxy::{DataPlaneStats, relay_established_tcp};
    use lave_core::{
        profile::CompiledRoutingProfile,
        socks::{Address, SocksTarget},
    };
    use lave_runtime::{
        EgressTcpStream, FlowWaterfallTrace, TunnelRouter, shadowsocks_client::ProxyIo,
    };
    use std::{
        io,
        pin::Pin,
        sync::Arc,
        task::{Context, Poll},
        time::{Duration, Instant},
    };
    use tokio::{
        io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
        net::{TcpListener, TcpStream},
    };

    #[derive(Debug)]
    struct Peer {
        tcp: TcpStream,
        write_fails: bool,
        answer: bool,
    }

    impl ProxyIo for Peer {
        fn tcp_socket(&self) -> &TcpStream {
            &self.tcp
        }
    }

    impl AsyncRead for Peer {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            dest: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.write_fails {
                return Poll::Pending;
            }
            if self.answer {
                self.answer = false;
                dest.put_slice(b"x");
                Poll::Ready(Ok(()))
            } else {
                Poll::Ready(Err(ErrorKind::ConnectionReset.into()))
            }
        }
    }

    impl AsyncWrite for Peer {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.write_fails {
                return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
            }
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    async fn pair() -> (TcpStream, TcpStream) {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (left, right) = tokio::join!(
            server.accept(),
            TcpStream::connect(server.local_addr().unwrap())
        );
        (left.unwrap().0, right.unwrap())
    }

    #[tokio::test]
    async fn relay_counts_only_pre_reply_ai_aborts_and_keeps_flow_reasons() {
        let profile=CompiledRoutingProfile::from_json_bytes(br#"{"version":1,"sourceSHA256":"0000","nodes":[],"groups":[],"rules":[{"target":"DIRECT","atoms":[]}],"providers":{},"geo":{},"settings":{}}"#).unwrap();
        let router = Arc::new(
            TunnelRouter::new(
                Arc::new(profile),
                lave_runtime::TunnelRouterOptions::default(),
            )
            .unwrap(),
        );
        let before = snapshot();
        for (host, write_fails, answer) in [
            ("chatgpt.com", false, false),
            ("ws.chatgpt.com", true, false),
            ("chatgpt.com", false, true),
            ("example.org", false, false),
        ] {
            let (client, mut app) = pair().await;
            let (tcp, _peer) = pair().await;
            let mut trace = FlowWaterfallTrace::new_at_accept();
            trace.host = host.into();
            let egress = EgressTcpStream::Shadowsocks {
                stream: Box::new(Peer {
                    tcp,
                    write_fails,
                    answer,
                }),
                business_group: None,
                flow_id: 0,
            };
            let target = SocksTarget {
                address: Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                port: 443,
            };
            if write_fails {
                app.write_all(b"a").await.unwrap();
            }
            tokio::time::timeout(
                Duration::from_secs(3),
                relay_established_tcp(
                    client,
                    egress,
                    &router,
                    &target,
                    None,
                    &[],
                    false,
                    Instant::now(),
                    &DataPlaneStats::default(),
                    trace,
                    None,
                ),
            )
            .await
            .unwrap();
            let rows = router.recent_waterfall(1);
            assert_eq!(rows[0].close_reason, "upstream_abort");
            assert_eq!(rows[0].bytes_down, u64::from(answer));
        }
        let after = snapshot();
        for key in ["readReset", "write", "shortUpload"] {
            assert_eq!(
                after[key].as_u64().unwrap(),
                before[key].as_u64().unwrap() + 1
            );
        }
        router.stop();
    }
}
