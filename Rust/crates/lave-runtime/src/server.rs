use std::fmt;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use arc_swap::ArcSwap;
use lave_core::policy::{Policy, RouteDecision};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use crate::RuntimeError;
use crate::flow::handle_flow;
use crate::tls::build_platform_tls_connector;

/// Backoff between `accept()` retries after a transient error such as `EMFILE`.
pub(crate) const ACCEPT_BACKOFF_START: std::time::Duration = std::time::Duration::from_millis(50);
pub(crate) const ACCEPT_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(1);

/// Observable lifecycle and routing events emitted by [`ProxyServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyEvent {
    Listening(u16),
    Decision(RouteDecision),
    Stopped,
    Failed(String),
}

pub type EventCallback = Arc<dyn Fn(ProxyEvent) + Send + Sync + 'static>;

/// Configuration options for [`ProxyServer`].
#[derive(Debug, Clone, Copy)]
pub struct RuntimeConfig {
    pub max_connections: usize,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            max_connections: 256,
        }
    }
}

/// Lock-free atomic operational counters shared across all active sessions.
#[derive(Debug, Default)]
pub struct ProxyMetrics {
    pub active_flows: AtomicUsize,
    pub peak_flows: AtomicUsize,
    pub total_accepted: AtomicU64,
    pub decisions_direct: AtomicU64,
    pub decisions_forward: AtomicU64,
    pub decisions_reject: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
}

/// Point-in-time snapshot of [`ProxyMetrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProxyMetricsSnapshot {
    pub active_flows: usize,
    pub peak_flows: usize,
    pub total_accepted: u64,
    pub decisions_direct: u64,
    pub decisions_forward: u64,
    pub decisions_reject: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

impl ProxyMetrics {
    pub fn snapshot(&self) -> ProxyMetricsSnapshot {
        ProxyMetricsSnapshot {
            active_flows: self.active_flows.load(Ordering::Relaxed),
            peak_flows: self.peak_flows.load(Ordering::Relaxed),
            total_accepted: self.total_accepted.load(Ordering::Relaxed),
            decisions_direct: self.decisions_direct.load(Ordering::Relaxed),
            decisions_forward: self.decisions_forward.load(Ordering::Relaxed),
            decisions_reject: self.decisions_reject.load(Ordering::Relaxed),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
        }
    }

    fn record_open(&self) {
        self.total_accepted.fetch_add(1, Ordering::Relaxed);
        let current = self.active_flows.fetch_add(1, Ordering::Relaxed) + 1;
        let mut peak = self.peak_flows.load(Ordering::Relaxed);
        while current > peak {
            match self.peak_flows.compare_exchange_weak(
                peak,
                current,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => peak = observed,
            }
        }
    }

    fn record_close(&self) {
        self.active_flows.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Loopback SOCKS5 proxy server with lock-free policy hot reload and graceful cancellation.
pub struct ProxyServer {
    port: u16,
    policy: Arc<ArcSwap<Policy>>,
    metrics: Arc<ProxyMetrics>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
}

impl fmt::Debug for ProxyServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyServer")
            .field("port", &self.port)
            .field("metrics", &self.metrics.snapshot())
            .finish_non_exhaustive()
    }
}

impl ProxyServer {
    /// Binds `127.0.0.1:<port>` (pass `0` for an ephemeral port) and starts accepting connections.
    pub async fn start(
        port: u16,
        policy: Policy,
        config: RuntimeConfig,
        on_event: Option<EventCallback>,
    ) -> Result<Self, RuntimeError> {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        let listener = TcpListener::bind(addr).await?;
        let bound_port = listener.local_addr()?.port();
        let tls = build_platform_tls_connector()?;

        let policy_swap = Arc::new(ArcSwap::from_pointee(policy));
        let metrics = Arc::new(ProxyMetrics::default());
        let permits = Arc::new(Semaphore::new(config.max_connections.max(1)));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        if let Some(ref cb) = on_event {
            cb(ProxyEvent::Listening(bound_port));
        }

        let accept_policy = Arc::clone(&policy_swap);
        let accept_metrics = Arc::clone(&metrics);
        let accept_events = on_event.clone();

        let accept_task = tokio::spawn(async move {
            let mut backoff = ACCEPT_BACKOFF_START;
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    res = listener.accept() => res,
                };

                let (stream, _) = match accepted {
                    Ok(pair) => {
                        backoff = ACCEPT_BACKOFF_START;
                        pair
                    }
                    Err(err) => {
                        // Running out of descriptors or a client aborting mid-handshake is
                        // temporary. Giving up would leave a port that looks open but never
                        // answers, so report, back off and keep accepting.
                        if let Some(ref cb) = accept_events {
                            cb(ProxyEvent::Failed(err.to_string()));
                        }
                        tokio::select! {
                            biased;
                            _ = shutdown_rx.changed() => break,
                            () = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
                        continue;
                    }
                };

                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };

                // Lock-free atomic snapshot: active sessions keep their original policy forever.
                let snapshot = accept_policy.load_full();
                let flow_tls = tls.clone();
                let flow_metrics = Arc::clone(&accept_metrics);
                let flow_events = accept_events.clone();
                let mut flow_shutdown = shutdown_rx.clone();

                flow_metrics.record_open();
                tokio::spawn(async move {
                    let _permit = permit;
                    tokio::select! {
                        biased;
                        _ = flow_shutdown.changed() => {}
                        () = handle_flow(stream, snapshot, flow_tls, Arc::clone(&flow_metrics), flow_events) => {}
                    }
                    flow_metrics.record_close();
                });
            }

            if let Some(ref cb) = accept_events {
                cb(ProxyEvent::Stopped);
            }
        });

        Ok(Self {
            port: bound_port,
            policy: policy_swap,
            metrics,
            shutdown_tx,
            accept_task: Some(accept_task),
        })
    }

    #[inline]
    pub fn port(&self) -> u16 {
        self.port
    }

    #[inline]
    pub fn metrics(&self) -> ProxyMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Atomically publishes a replacement policy for new connections.
    /// Returns `false` if the server has already been stopped.
    pub fn replace_policy(&self, replacement: Policy) -> bool {
        if *self.shutdown_tx.borrow() {
            return false;
        }
        self.policy.store(Arc::new(replacement));
        true
    }

    /// Signals shutdown, cancels all active flows, and waits for the accept loop to exit.
    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for ProxyServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lave_core::policy::Route;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn dropping_server_closes_accepted_session_immediately() {
        let server = ProxyServer::start(0, Policy::direct(), RuntimeConfig::default(), None)
            .await
            .unwrap();
        let port = server.port();

        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [5, 0]);

        drop(server);
        let mut eof_probe = [0u8; 1];
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.read(&mut eof_probe),
        )
        .await
        .expect("must close before 15s deadline")
        .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn hot_reload_isolates_active_flows_and_fragmented_handshake() {
        // Half-close echo server: responds only after client sends FIN.
        let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = echo_listener.accept().await {
                let mut data = Vec::new();
                let _ = sock.read_to_end(&mut data).await;
                let _ = sock.write_all(&data).await;
                let _ = sock.shutdown().await;
            }
        });

        let server = ProxyServer::start(0, Policy::direct(), RuntimeConfig::default(), None)
            .await
            .unwrap();
        let port = server.port();

        // Single-byte fragmented handshake.
        let mut active = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        for b in [5u8, 1, 0] {
            active.write_all(&[b]).await.unwrap();
        }
        let mut sel = [0u8; 2];
        active.read_exact(&mut sel).await.unwrap();
        assert_eq!(sel, [5, 0]);

        let req = [
            5,
            1,
            0,
            1,
            127,
            0,
            0,
            1,
            (echo_port >> 8) as u8,
            echo_port as u8,
        ];
        for b in req {
            active.write_all(&[b]).await.unwrap();
        }
        let mut reply = [0u8; 10];
        active.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..3], &[5, 0, 0]);

        // Hot-reload to reject-all.
        let reject_all = Policy::new(Route::Reject, &[], None).unwrap();
        assert!(server.replace_policy(reject_all));

        // New connection gets status 2.
        let mut rejected = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        rejected.write_all(&[5, 1, 0]).await.unwrap();
        rejected.read_exact(&mut sel).await.unwrap();
        rejected.write_all(&req).await.unwrap();
        let mut rej_reply = [0u8; 10];
        rejected.read_exact(&mut rej_reply).await.unwrap();
        assert_eq!(rej_reply[1], 2);

        // Active session completes full half-close echo.
        let payload = b"rust-lave-snapshot-isolation";
        active.write_all(payload).await.unwrap();
        active.shutdown().await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        active.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed.as_slice(), payload);

        server.stop().await;
    }
}
