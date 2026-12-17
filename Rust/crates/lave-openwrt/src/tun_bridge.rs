//! Linux `/dev/net/tun` L3 bridge feeding Lave's pure-Rust `lave-packet-plane` (`smoltcp`
//! TCP CUBIC, ML-KEM-768 split `ClientHello` coalescing, sub-5µs Fake-IP DNS, ICMP PTB & Echo,
//! and Full-Cone Direct UDP NAT).

#[cfg(any(target_os = "linux", all(test, unix)))]
mod output;

use std::sync::Arc;

use arc_swap::ArcSwap;
#[cfg(target_os = "linux")]
use lave_packet_plane::PacketPlaneConfig;
use lave_packet_plane::{PacketEngine, PacketResourceCounts};
use lave_runtime::TunnelRouter;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Running Linux TUN packet-plane handle.
pub struct TunBridge {
    engine: Option<Arc<PacketEngine>>,
    shutdown_tx: watch::Sender<bool>,
    reader_task: Option<JoinHandle<()>>,
    writer_task: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for TunBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunBridge")
            .field("active", &self.engine.is_some())
            .finish_non_exhaustive()
    }
}

impl TunBridge {
    #[cfg(target_os = "linux")]
    pub fn start(
        tun_name: &str,
        mtu: usize,
        max_tcp_flows: usize,
        max_udp_sessions: usize,
        low_memory: bool,
        router: Arc<ArcSwap<TunnelRouter>>,
        stats: Arc<crate::DataPlaneStats>,
    ) -> std::io::Result<Self> {
        use std::io::Read;
        use std::sync::atomic::Ordering;
        use tokio::io::{Interest, unix::AsyncFd};

        let file = crate::linux_sys::open_tun_device(tun_name)?;
        let write_file = file.try_clone()?;
        // SAFETY: the registered non-blocking handle owns its descriptor until
        // the reader drops it. Register both halves before starting the engine.
        let async_fd = unsafe { AsyncFd::register_with_interest(file, Interest::READABLE) }?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (sink, writer_task) =
            output::start(write_file, Arc::clone(&stats), shutdown_rx.clone())?;

        let cfg = PacketPlaneConfig {
            mtu: mtu.clamp(1280, 9000),
            max_tcp_flows: if low_memory {
                max_tcp_flows.min(192)
            } else {
                max_tcp_flows.max(128)
            },
            max_udp_sessions: if low_memory {
                max_udp_sessions.min(192)
            } else {
                max_udp_sessions.max(128)
            },
            tcp_rx_buffer: if low_memory { 49_152 } else { 131_072 },
            tcp_tx_buffer: if low_memory { 65_536 } else { 131_072 },
            ..PacketPlaneConfig::default()
        };

        let reader_mtu = cfg.mtu;
        let engine_arc = Arc::new(PacketEngine::start_shared(router, cfg, sink));
        let reader_engine = Arc::clone(&engine_arc);
        let reader_task = tokio::spawn(async move {
            let mut buf = vec![0u8; reader_mtu + 128];
            loop {
                let mut guard = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    res = async_fd.readable() => match res {
                        Ok(g) => g,
                        Err(_) => break,
                    }
                };
                // An empty readiness event needs no heap allocation.
                let mut batch = Vec::new();
                let mut ingress_bytes = 0u64;
                let mut fatal = None;
                for _ in 0..32 {
                    match guard.try_io(|inner| inner.get_ref().read(&mut buf)) {
                        Ok(Ok(n)) if n > 0 => {
                            if batch.is_empty() {
                                batch.reserve_exact(32);
                            }
                            ingress_bytes += n as u64;
                            batch.push(buf[..n].to_vec());
                        }
                        // Drained (`try_io` turns `WouldBlock` into `Err` and clears readiness).
                        Err(_) => break,
                        Ok(Ok(_)) => {
                            fatal = Some(std::io::ErrorKind::UnexpectedEof.into());
                            break;
                        }
                        Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Ok(Err(e)) => {
                            fatal = Some(e);
                            break;
                        }
                    }
                }
                if !batch.is_empty() {
                    stats.bytes_up.fetch_add(ingress_bytes, Ordering::Relaxed);
                    let _ = reader_engine.push_packets(batch);
                }
                // A hard error (device removed / EIO) would otherwise spin this loop at 100% CPU.
                if let Some(e) = fatal {
                    eprintln!("laved: TUN read failed, stopping TUN ingress: {e}");
                    break;
                }
            }
        });

        Ok(Self {
            engine: Some(engine_arc),
            shutdown_tx,
            reader_task: Some(reader_task),
            writer_task: Some(writer_task),
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn start(
        _tun_name: &str,
        _mtu: usize,
        _max_tcp_flows: usize,
        _max_udp_sessions: usize,
        _low_memory: bool,
        _router: Arc<ArcSwap<TunnelRouter>>,
        _stats: Arc<crate::DataPlaneStats>,
    ) -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Linux TUN mode is only available on Linux/OpenWrt",
        ))
    }

    pub fn notify_network_change(&self) {
        if let Some(ref engine) = self.engine {
            engine.notify_network_change();
        }
    }

    pub(crate) fn notify_shared_router_reset(&self) {
        if let Some(ref engine) = self.engine {
            engine.notify_shared_router_reset();
        }
    }

    pub fn resource_counts(&self) -> PacketResourceCounts {
        self.engine
            .as_deref()
            .map(PacketEngine::resource_counts)
            .unwrap_or_default()
    }

    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.reader_task.take() {
            h.abort();
            let _ = h.await;
        }
        if let Some(h) = self.writer_task.take() {
            h.abort();
            let _ = h.await;
        }
        if let Some(engine_arc) = self.engine.take()
            && let Ok(engine) = Arc::try_unwrap(engine_arc)
        {
            engine.stop().await;
        }
    }
}

impl Drop for TunBridge {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}
