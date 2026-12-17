//! Single-producer TUN egress. The packet driver calls its sink serially.
//! Never wait for the device in that task. The writer owns any blocked suffix.
use std::fs::File;
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use lave_packet_plane::PacketSink;
use tokio::io::{Interest, unix::AsyncFd};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::DataPlaneStats;

const QUEUE_LEN: usize = 256;
// Keep the driver's work bounded even if the host delivers a large burst.
const INLINE_PACKETS: usize = 8;

/// The packet plane recycles the source Vecs as soon as the sink returns.
/// Store queued packets in a single allocation with local 16-bit lengths.
/// Only the payload of each whole datagram may be written to the TUN fd.
struct Batch(Vec<u8>);

impl Batch {
    fn copy_from(packets: &[Vec<u8>]) -> Option<Self> {
        let size = packets.iter().map(|p| p.len() + 2).sum();
        let mut bytes = Vec::with_capacity(size);
        for packet in packets {
            let len = u16::try_from(packet.len()).ok()?;
            bytes.extend_from_slice(&len.to_ne_bytes());
            bytes.extend_from_slice(packet);
        }
        Some(Self(bytes))
    }

    fn packets(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = &self.0[..];
        std::iter::from_fn(move || {
            let (header, payload) = rest.split_first_chunk::<2>()?;
            let (packet, next) = payload.split_at(usize::from(u16::from_ne_bytes(*header)));
            rest = next;
            Some(packet)
        })
    }
}

struct Output {
    fd: AsyncFd<File>,
    stats: Arc<DataPlaneStats>,
    // Includes the batch taken out of the channel but still being written.
    // Queue capacity alone cannot prevent a later DNS reply overtaking it.
    pending: AtomicUsize,
}

impl Output {
    fn submit(
        &self,
        tx: &mpsc::Sender<Batch>,
        mut packets: &[Vec<u8>],
        mut write: impl FnMut(&[u8]) -> io::Result<usize>,
    ) -> bool {
        if packets.is_empty() {
            return true;
        }
        if tx.is_closed() {
            return false;
        }

        let mut ok = true;
        if packets.len() <= INLINE_PACKETS && self.pending.load(Ordering::Acquire) == 0 {
            let mut written = 0;
            while let Some((pkt, tail)) = packets.split_first() {
                match write(pkt) {
                    Ok(n) if n == pkt.len() => written += n as u64,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        break;
                    }
                    // Short writes are failed datagrams. Never send a fragment as a new packet.
                    _ => ok = false,
                }
                packets = tail;
            }
            if written != 0 {
                self.stats.bytes_down.fetch_add(written, Ordering::Relaxed);
            }
        }

        if !packets.is_empty() {
            // Under congestion reject the batch before allocating or copying.
            let Ok(permit) = tx.try_reserve() else {
                return false;
            };
            let Some(batch) = Batch::copy_from(packets) else {
                return false;
            };
            self.pending.fetch_add(1, Ordering::Relaxed);
            permit.send(batch);
        }
        ok
    }

    async fn drain(&self, mut rx: mpsc::Receiver<Batch>) {
        while let Some(batch) = rx.recv().await {
            let mut written = 0;
            let mut packets = batch.packets().peekable();
            while packets.peek().is_some() {
                let Ok(mut guard) = self.fd.writable().await else {
                    return;
                };
                // Reuse the readiness guard, but re-enter Tokio after a bounded burst.
                for _ in 0..32 {
                    let Some(&pkt) = packets.peek() else { break };
                    match guard.try_io(|fd| fd.get_ref().write(pkt)) {
                        Err(_) => break, // WouldBlock clears readiness
                        Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Ok(Ok(n)) if n == pkt.len() => written += n as u64,
                        _ => {}
                    }
                    packets.next();
                }
            }
            if written != 0 {
                self.stats.bytes_down.fetch_add(written, Ordering::Relaxed);
            }
            self.pending.fetch_sub(1, Ordering::Release);
        }
    }
}

pub(super) fn start(
    file: File,
    stats: Arc<DataPlaneStats>,
    mut stop: watch::Receiver<bool>,
) -> io::Result<(PacketSink, JoinHandle<()>)> {
    // SAFETY: the nonblocking file is owned by the registration and its
    // descriptor remains open and unchanged for both users of the Arc.
    let fd = unsafe { AsyncFd::register_with_interest(file, Interest::WRITABLE) }?;
    let output = Arc::new(Output {
        fd,
        stats,
        pending: AtomicUsize::new(0),
    });
    let (tx, rx) = mpsc::channel(QUEUE_LEN);
    let writer = Arc::clone(&output);
    let task = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = stop.changed() => {}
            () = writer.drain(rx) => {}
        }
    });
    let sink: PacketSink = Arc::new(move |packets| {
        output.submit(&tx, packets, |pkt| {
            output.fd.try_io(Interest::WRITABLE, |mut fd| fd.write(pkt))
        })
    });
    Ok((sink, task))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::{fd::OwnedFd, unix::net::UnixDatagram};
    use std::time::Duration;
    use tokio::time::timeout;

    fn pair() -> (File, tokio::net::UnixDatagram) {
        let (tx, rx) = UnixDatagram::pair().unwrap();
        tx.set_nonblocking(true).unwrap();
        rx.set_nonblocking(true).unwrap();
        (
            OwnedFd::from(tx).into(),
            tokio::net::UnixDatagram::from_std(rx).unwrap(),
        )
    }

    fn output() -> Output {
        let (file, _rx) = pair();
        // SAFETY: as in start, the owned descriptor stays open and unchanged.
        let fd = unsafe { AsyncFd::register_with_interest(file, Interest::WRITABLE) }.unwrap();
        Output {
            fd,
            stats: Arc::new(DataPlaneStats::default()),
            pending: AtomicUsize::new(0),
        }
    }

    #[tokio::test]
    async fn inline_writes_skip_the_queue_and_never_replay_short_datagrams() {
        let output = output();
        let (tx, mut rx) = mpsc::channel(1);
        let packets = [vec![1; 64], vec![2; 1500], vec![3; 37]];
        assert!(output.submit(&tx, &packets, |p| Ok(p.len())));
        let mut calls = Vec::new();
        assert!(!output.submit(&tx, &packets, |p| {
            calls.push(p[0]);
            match p[0] {
                1 => Ok(p.len() - 1),
                2 => Err(io::ErrorKind::BrokenPipe.into()),
                _ => Ok(p.len()),
            }
        }));
        assert_eq!(calls, [1, 2, 3]);
        assert_eq!(
            output.stats.bytes_down.load(Ordering::Relaxed),
            64 + 1500 + 37 + 37
        );
        assert_eq!(output.pending.load(Ordering::Relaxed), 0);
        assert!(rx.try_recv().is_err());
        rx.close();
        assert!(!output.submit(&tx, &packets, |_| panic!("writer stopped")));
        assert!(output.submit(&tx, &[], |_| panic!("empty batch")));
    }

    #[tokio::test]
    async fn queued_suffix_cannot_be_replayed_or_overtaken_even_after_dequeue() {
        for error in [io::ErrorKind::Interrupted, io::ErrorKind::WouldBlock] {
            let output = output();
            let (tx, mut rx) = mpsc::channel(1);
            let mut packets = [vec![1; 37], vec![2; 9000], vec![3; 1512]];
            assert!(output.submit(&tx, &packets, |p| {
                if p[0] == 1 {
                    Ok(p.len())
                } else {
                    Err(error.into())
                }
            }));
            packets[1].fill(9);
            assert!(!output.submit(&tx, &packets, |_| panic!("queue full")));
            let taken = rx.try_recv().unwrap();
            assert_eq!(
                taken.packets().collect::<Vec<_>>(),
                [vec![2; 9000], vec![3; 1512]]
            );
            assert!(output.submit(&tx, &packets[..1], |_| panic!("batch in flight")));
            assert_eq!(
                rx.try_recv().unwrap().packets().next(),
                Some(packets[0].as_slice())
            );
            assert_eq!(output.pending.load(Ordering::Relaxed), 2);
            assert_eq!(output.stats.bytes_down.load(Ordering::Relaxed), 37);
        }
    }

    #[tokio::test]
    async fn datagram_boundaries_and_order_survive_large_batches_and_stop() {
        let (file, peer) = pair();
        // On Darwin a full AF_UNIX datagram receive queue returns ENOBUFS
        // instead of EAGAIN. Exercise actual backpressure on a stream below.
        socket2::SockRef::from(&peer)
            .set_recv_buffer_size(128 * 1024)
            .unwrap();
        let stats = Arc::new(DataPlaneStats::default());
        let (stop, rx) = watch::channel(false);
        let (sink, worker) = start(file, Arc::clone(&stats), rx).unwrap();
        let packets: Vec<_> = (0..100u8).map(|n| vec![n; 512 + usize::from(n)]).collect();
        assert!(sink(&packets[..99]));
        assert!(sink(&packets[99..]));
        let mut buf = [0u8; 9000];
        timeout(Duration::from_secs(3), async {
            for packet in &packets {
                let n = peer.recv(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], packet);
            }
            let total: usize = packets.iter().map(Vec::len).sum();
            while stats.bytes_down.load(Ordering::Relaxed) != total as u64 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // Stop while the peer is no longer reading.
        for _ in 0..QUEUE_LEN {
            assert!(sink(&packets[..16]));
        }
        assert!(!sink(&packets[..1]));
        stop.send(true).unwrap();
        timeout(Duration::from_secs(1), worker)
            .await
            .unwrap()
            .unwrap();
        assert!(!sink(&packets[..1]));
    }

    #[tokio::test]
    async fn blocked_writer_resumes_once_or_stops_without_readiness() {
        use std::os::unix::net::UnixStream;
        use tokio::io::AsyncReadExt;
        for resume in [true, false] {
            let (mut file, peer) = UnixStream::pair().unwrap();
            file.set_nonblocking(true).unwrap();
            peer.set_nonblocking(true).unwrap();
            let mut filled = 0usize;
            loop {
                match file.write(&[0; 4096]) {
                    Ok(0) => panic!("unexpected EOF"),
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("could not fill socket: {e}"),
                }
            }
            let mut peer = tokio::net::UnixStream::from_std(peer).unwrap();
            let stats = Arc::new(DataPlaneStats::default());
            let (stop, rx) = watch::channel(false);
            let (sink, worker) = start(OwnedFd::from(file).into(), Arc::clone(&stats), rx).unwrap();
            assert!(sink(&[vec![41; 64]]));
            tokio::task::yield_now().await;
            assert!(sink(&[vec![42; 64]]));
            assert_eq!(stats.bytes_down.load(Ordering::Relaxed), 0);
            if resume {
                let mut buf = vec![0; filled + 128];
                timeout(Duration::from_secs(2), peer.read_exact(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&buf[filled..filled + 64], &[41; 64]);
                assert_eq!(&buf[filled + 64..], &[42; 64]);
            }
            stop.send(true).unwrap();
            timeout(Duration::from_secs(1), worker)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                stats.bytes_down.load(Ordering::Relaxed),
                if resume { 128 } else { 0 }
            );
        }
    }
}
