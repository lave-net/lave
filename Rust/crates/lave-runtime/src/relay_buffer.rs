//! Bounded per-worker scratch shared by TCP and the owned `AnyTLS` relay.
//! A blocked read holds no lease. Backpressure after a successful read
//! keeps just that chunk alive until it has been consumed or cancelled.

use std::cell::RefCell;
use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Poll, ready};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Maximum size of each local I/O buffer (two full TLS records).
pub const LOCAL_BUF_SIZE: usize = 32_768;
const HALF: usize = LOCAL_BUF_SIZE / 2;
const DEFAULT_LOCAL_BUF_POOL_CAP: usize = 8;
static LOCAL_BUF_POOL_CAP: AtomicUsize = AtomicUsize::new(DEFAULT_LOCAL_BUF_POOL_CAP);

type Workspace = Box<[u8; LOCAL_BUF_SIZE]>;

/// Bound a busy TCP relay's uninterrupted work in each direction. Tokio's
/// cooperative I/O budget counts operations, which can mean many records of
/// encryption before a short read or a UDP socket gets another turn.
#[derive(Debug, Default)]
pub struct RelayBurst(usize);

impl RelayBurst {
    const LIMIT: usize = 32 * 1024;

    /// Called only after successful delivery and after releasing the buffer.
    /// No timer or queueing delay is added to short bursts.
    #[inline]
    pub async fn after_write(&mut self, bytes: usize) {
        self.0 = self.0.saturating_add(bytes);
        if self.0 >= Self::LIMIT {
            self.0 = 0;
            tokio::task::yield_now().await;
        }
    }
}

fn alloc_zeroed_buf() -> Workspace {
    // Allocate directly on the heap, including on small packet-plane worker stacks.
    vec![0u8; LOCAL_BUF_SIZE]
        .into_boxed_slice()
        .try_into()
        .expect("fixed workspace")
}

/// Initialized codec workspaces and variable length queue chunks share one
/// limit. Keep them in separate stacks: mixing them would re-zero up to
/// 32 KiB after every short read on an otherwise hot worker.
#[derive(Default)]
struct BufferPool {
    workspaces: Vec<Workspace>,
    chunks: Vec<Vec<u8>>,
}

impl BufferPool {
    fn len(&self) -> usize {
        self.workspaces.len() + self.chunks.len()
    }

    fn truncate(&mut self, cap: usize) {
        if self.len() > cap {
            self.workspaces.truncate(cap);
            self.chunks.truncate(cap - self.workspaces.len());
        }
    }

    #[inline]
    fn keep_workspace(&mut self, cap: usize, bytes: Workspace) {
        if self.len() == cap && self.chunks.pop().is_none() {
            return;
        }
        self.workspaces.push(bytes);
    }

    fn keep_chunk(&mut self, cap: usize, bytes: Vec<u8>) {
        if self.len() == cap {
            if self.workspaces.len() > 2 || self.chunks.is_empty() {
                self.workspaces.pop();
            } else if let Some(i) = self
                .chunks
                .iter()
                .position(|b| b.capacity() != bytes.capacity())
            {
                self.chunks.swap_remove(i);
            } else {
                return;
            }
        }
        self.chunks.push(bytes);
    }
}

thread_local! {
    static BUFFERS: RefCell<BufferPool> = const { RefCell::new(BufferPool {
        workspaces: Vec::new(), chunks: Vec::new(),
    }) };
}

/// Adjusts the maximum number of buffers retained per worker thread.
pub fn set_local_buf_pool_cap(cap: usize) {
    LOCAL_BUF_POOL_CAP.store(cap.min(32), Ordering::Relaxed);
}

/// Returns the active per-thread buffer cap.
#[must_use]
pub fn local_buf_pool_cap() -> usize {
    LOCAL_BUF_POOL_CAP.load(Ordering::Relaxed)
}

/// Pre-warms full-size buffers on the current worker, within the shared cap.
pub fn warm_local_buf_pool(count: usize) {
    let cap = local_buf_pool_cap();
    BUFFERS.with(|cell| {
        let mut pool = cell.borrow_mut();
        pool.truncate(cap);
        for _ in pool.workspaces.len()..count.min(cap) {
            pool.keep_workspace(cap, alloc_zeroed_buf());
        }
    });
}

#[inline]
fn take(size: usize) -> Vec<u8> {
    BUFFERS.with(|cell| {
        let mut pool = cell.borrow_mut();
        pool.truncate(local_buf_pool_cap());
        if let Some(bytes) = pool.chunks.pop_if(|b| b.capacity() == size) {
            return bytes;
        }
        if let Some(i) = pool.chunks.iter().rposition(|b| b.capacity() == size) {
            pool.chunks.swap_remove(i)
        } else if size == LOCAL_BUF_SIZE && pool.workspaces.len() > 2 {
            let bytes: Box<[u8]> = pool.workspaces.pop().expect("spare workspace");
            bytes.into_vec()
        } else {
            Vec::with_capacity(size)
        }
    })
}

#[inline]
fn give_back(bytes: Vec<u8>) {
    let cap = local_buf_pool_cap();
    if cap == 0 || !matches!(bytes.capacity(), HALF | LOCAL_BUF_SIZE) {
        return;
    }
    let _ = BUFFERS.try_with(|cell| {
        if let Ok(mut pool) = cell.try_borrow_mut() {
            pool.truncate(cap);
            pool.keep_chunk(cap, bytes);
        }
    });
}

/// Fully initialized workspace for the in-place `AnyTLS` frame codec.
#[derive(Default)]
pub(crate) struct PooledBuf(Option<Workspace>);

impl PooledBuf {
    #[inline]
    pub(crate) fn take() -> Self {
        BUFFERS.with(|cell| {
            let mut pool = cell.borrow_mut();
            pool.truncate(local_buf_pool_cap());
            Self(Some(pool.workspaces.pop().unwrap_or_else(alloc_zeroed_buf)))
        })
    }

    /// Borrow both workspaces in one visit to thread-local storage. No
    /// thread-local borrow may survive a socket poll or a client callback.
    #[inline]
    pub(crate) fn acquire_pair<'a>(
        tx: &'a mut Self,
        rx: &'a mut Self,
    ) -> (&'a mut [u8; LOCAL_BUF_SIZE], &'a mut [u8; LOCAL_BUF_SIZE]) {
        if tx.0.is_none() || rx.0.is_none() {
            BUFFERS.with(|cell| {
                let mut pool = cell.borrow_mut();
                pool.truncate(local_buf_pool_cap());
                for slot in [&mut *tx, &mut *rx] {
                    slot.0.get_or_insert_with(|| {
                        pool.workspaces.pop().unwrap_or_else(alloc_zeroed_buf)
                    });
                }
            });
        }
        (tx, rx)
    }

    #[inline]
    pub(crate) fn park_pair(tx: &mut Self, rx: &mut Self, tx_free: bool, rx_free: bool) {
        let cap = local_buf_pool_cap();
        if cap < 2 || !(tx_free || rx_free) {
            return;
        }
        BUFFERS.with(|cell| {
            let mut pool = cell.borrow_mut();
            pool.truncate(cap);
            if tx_free {
                pool.keep_workspace(cap, tx.0.take().expect("active tx"));
            }
            if rx_free {
                pool.keep_workspace(cap, rx.0.take().expect("active rx"));
            }
        });
    }
}

impl Deref for PooledBuf {
    type Target = [u8; LOCAL_BUF_SIZE];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.0.as_deref().expect("active workspace")
    }
}

impl DerefMut for PooledBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_deref_mut().expect("active workspace")
    }
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        if let Some(bytes) = self.0.take() {
            let cap = local_buf_pool_cap();
            let _ = BUFFERS.try_with(|cell| {
                if let Ok(mut pool) = cell.try_borrow_mut() {
                    pool.truncate(cap);
                    pool.keep_workspace(cap, bytes);
                }
            });
        }
    }
}

/// An owned relay read. Only the bytes supplied by this read are visible.
/// A short packet can be compacted before entering a bounded downstream queue.
pub struct RelayChunk(Vec<u8>);

impl std::fmt::Debug for RelayChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayChunk")
            .field("len", &self.len())
            .finish()
    }
}

impl RelayChunk {
    #[inline]
    async fn read(
        reader: &mut (impl AsyncRead + Unpin),
        size: usize,
        prefix: usize,
    ) -> io::Result<Option<Self>> {
        poll_fn(|cx| {
            let mut chunk = Self(take(size));
            chunk.0.clear();
            chunk.0.resize(prefix, 0);
            // read_buf treats recycled capacity as uninitialized. Recreating
            // this cancellation-safe future on Pending neither consumes data
            // nor exposes an earlier flow's bytes to the reader.
            {
                if chunk.0.capacity() == size {
                    ready!(std::pin::pin!(reader.read_buf(&mut chunk.0)).poll(cx))?;
                } else {
                    let mut limited = (&mut *reader).take((size - prefix) as u64);
                    ready!(std::pin::pin!(limited.read_buf(&mut chunk.0)).poll(cx))?;
                }
            }
            Poll::Ready(Ok((chunk.len() > prefix).then_some(chunk)))
        })
        .await
    }

    /// Read at most one 16 KiB record (packet plane and mixed listener).
    #[inline]
    pub async fn read_16k(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Self>> {
        Self::read(reader, HALF, 0).await
    }

    /// Read at most 32 KiB (profile proxy and `SOCKS5`).
    #[inline]
    pub async fn read_32k(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Self>> {
        Self::read(reader, LOCAL_BUF_SIZE, 0).await
    }

    /// Read straight into the body of a frame, leaving space for its header.
    pub(crate) async fn read_framed(
        reader: &mut (impl AsyncRead + Unpin),
        header: usize,
    ) -> io::Result<Option<Self>> {
        assert!(header < LOCAL_BUF_SIZE);
        Self::read(reader, LOCAL_BUF_SIZE, header).await
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// Avoid pinning a whole record for a tiny, potentially queued message.
    #[must_use]
    pub fn for_queue(self) -> Self {
        if self.len() < self.0.capacity() - self.0.capacity() / 4 {
            Self(self.to_vec())
        } else {
            self
        }
    }

    /// Prepare an empty chunk for `size` bytes from a ring buffer.
    /// Only full record sizes are drawn from the worker cache.
    #[must_use]
    pub fn with_capacity(size: usize) -> Self {
        match size {
            HALF | LOCAL_BUF_SIZE => {
                let mut bytes = take(size);
                bytes.clear();
                Self(bytes)
            }
            _ => Self(Vec::with_capacity(size)),
        }
    }

    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// Fold a vectored write into a single owned chunk, limited to 32 KiB.
    #[must_use]
    pub fn copy_prefix(parts: &[IoSlice<'_>]) -> Self {
        let mut len = 0;
        for part in parts {
            len += part.len().min(LOCAL_BUF_SIZE - len);
            if len == LOCAL_BUF_SIZE {
                break;
            }
        }
        let mut buf = Self::with_capacity(len);
        for part in parts {
            buf.extend_from_slice(&part[..part.len().min(len - buf.len())]);
            if buf.len() == len {
                break;
            }
        }
        buf
    }
}

impl From<Vec<u8>> for RelayChunk {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}
impl AsRef<[u8]> for RelayChunk {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for RelayChunk {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Drop for RelayChunk {
    fn drop(&mut self) {
        self.0.clear();
        give_back(std::mem::take(&mut self.0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Waker};
    use tokio::io::{AsyncWriteExt, duplex};

    #[tokio::test]
    async fn relay_yields_once_per_busy_direction_after_delivery() {
        let mut upload = RelayBurst::default();
        let mut download = RelayBurst::default();
        let mut cx = Context::from_waker(Waker::noop());
        for burst in [&mut upload, &mut download] {
            let mut small = std::pin::pin!(burst.after_write(RelayBurst::LIMIT - 1));
            assert!(small.as_mut().poll(&mut cx).is_ready());
        }
        for burst in [&mut upload, &mut download] {
            {
                let mut last = std::pin::pin!(burst.after_write(1));
                assert!(last.as_mut().poll(&mut cx).is_pending());
                assert!(last.as_mut().poll(&mut cx).is_ready());
            }
            let mut next = std::pin::pin!(burst.after_write(160));
            assert!(next.as_mut().poll(&mut cx).is_ready());
        }
    }

    #[tokio::test]
    async fn framed_read_reserves_header_and_returns_none_on_empty_input() {
        let data = vec![0xa1; LOCAL_BUF_SIZE];
        let mut input = &data[..];
        let chunk = RelayChunk::read_framed(&mut input, 7)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(chunk.len(), LOCAL_BUF_SIZE);
        assert_eq!(&chunk[..7], &[0; 7]);
        assert_eq!(&chunk[7..], &data[..LOCAL_BUF_SIZE - 7]);
        let last = RelayChunk::read_framed(&mut input, 7)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&last[7..], &data[LOCAL_BUF_SIZE - 7..]);
        assert!(
            RelayChunk::read_framed(&mut input, 7)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn owned_relay_releases_only_fully_consumed_buffers_under_bidirectional_backpressure() {
        use crate::{AnyTlsSession, relay_tcp_anytls_owned};
        use lave_core::anytls::{FrameCommand, PaddingScheme, encode_frame};
        use std::sync::Arc;
        let (mut app, local) = duplex(4);
        let (mut peer, tunnel) = duplex(6);
        let mut session = AnyTlsSession::new_for_test(
            tunnel,
            1,
            Arc::new(PaddingScheme::default_scheme()),
            false,
        );
        let mut relay = std::pin::pin!(relay_tcp_anytls_owned(local, &mut session, |_| {}));
        BUFFERS.with(|b| *b.borrow_mut() = BufferPool::default());
        warm_local_buf_pool(2);
        let mut poll_and_check = |available| {
            let mut cx = Context::from_waker(Waker::noop());
            assert!(relay.as_mut().poll(&mut cx).is_pending());
            BUFFERS.with(|b| assert_eq!(b.borrow().len(), available));
        };
        poll_and_check(2);
        let mut down = Vec::new();
        encode_frame(FrameCommand::Psh, 1, b"abcdefgh", &mut down);
        peer.write_all(&down[..5]).await.unwrap();
        poll_and_check(2); // split header lives in decoder state
        peer.write_all(&down[5..11]).await.unwrap();
        poll_and_check(2); // first payload has filled the client socket
        peer.write_all(&down[11..]).await.unwrap();
        poll_and_check(1); // remaining payload still referenced by an iovec
        app.write_all(b"UP!!").await.unwrap();
        poll_and_check(0); // upstream frame also partially written
        let mut got_down = [0; 8];
        let mut got_up = [0; 11];
        app.read_exact(&mut got_down[..4]).await.unwrap();
        peer.read_exact(&mut got_up[..6]).await.unwrap();
        poll_and_check(2);
        app.read_exact(&mut got_down[4..]).await.unwrap();
        peer.read_exact(&mut got_up[6..]).await.unwrap();
        let mut up = Vec::new();
        encode_frame(FrameCommand::Psh, 1, b"UP!!", &mut up);
        assert_eq!(got_up.as_slice(), up);
        assert_eq!(&got_down, b"abcdefgh");
    }

    #[tokio::test]
    async fn pending_and_cancelled_reads_leave_no_lease_or_stale_payload() {
        let (mut reader, mut writer) = duplex(64);
        let old = vec![0xcc; HALF];
        let address = old.as_ptr();
        BUFFERS.with(|buffers| buffers.borrow_mut().chunks = vec![old]);
        {
            let mut read = std::pin::pin!(RelayChunk::read_16k(&mut reader));
            for _ in 0..5 {
                let mut cx = Context::from_waker(Waker::noop());
                assert!(read.as_mut().poll(&mut cx).is_pending());
                BUFFERS.with(|buffers| {
                    assert_eq!(buffers.borrow().chunks.last().unwrap().as_ptr(), address);
                });
            }
        }
        writer.write_all(b"fresh").await.unwrap();
        writer.shutdown().await.unwrap();
        let got = RelayChunk::read_16k(&mut reader).await.unwrap().unwrap();
        assert_eq!(got.as_ptr(), address);
        assert_eq!(&*got, b"fresh");
        let small = got.for_queue();
        assert_eq!(small.0.capacity(), 5);
        assert!(RelayChunk::read_16k(&mut reader).await.unwrap().is_none());
        assert_eq!(&*small, b"fresh");
    }

    #[tokio::test]
    async fn held_queue_blocks_are_immutable_and_complete_until_consumed() {
        let bytes: Vec<_> = (0..HALF * 3 + 13).map(|i| (i % 251) as u8).collect();
        let mut reader = &bytes[..];
        let first = RelayChunk::read_16k(&mut reader).await.unwrap().unwrap();
        let address = first.as_ptr();
        let first = first.for_queue();
        assert_eq!(address, first.as_ptr());
        let second = RelayChunk::read_32k(&mut reader).await.unwrap().unwrap();
        let third = RelayChunk::read_16k(&mut reader)
            .await
            .unwrap()
            .unwrap()
            .for_queue();
        assert_eq!(third.0.capacity(), 13);
        assert_eq!(&*first, &bytes[..HALF]);
        assert_eq!(&*second, &bytes[HALF..3 * HALF]);
        assert_eq!(&*third, &bytes[3 * HALF..]);
        assert_eq!(reader.len(), 0);
    }

    #[test]
    fn vectored_queue_preserves_order_and_stops_at_two_records() {
        let first = vec![1_u8; HALF];
        let second = vec![2_u8; LOCAL_BUF_SIZE];
        let data = RelayChunk::copy_prefix(&[
            IoSlice::new(&[]),
            IoSlice::new(&first),
            IoSlice::new(&second),
        ]);
        assert_eq!(data.len(), LOCAL_BUF_SIZE);
        assert_eq!(&data[..HALF], first);
        assert_eq!(&data[HALF..], &second[..HALF]);
        assert!(RelayChunk::copy_prefix(&[]).is_empty());
    }

    #[test]
    fn short_queue_reads_do_not_clear_or_replace_the_codec_pair() {
        BUFFERS.with(|b| *b.borrow_mut() = BufferPool::default());
        warm_local_buf_pool(2);
        let (mut tx, mut rx) = (PooledBuf::default(), PooledBuf::default());
        let (a, b) = PooledBuf::acquire_pair(&mut tx, &mut rx);
        a.fill(0xaa);
        b.fill(0xbb);
        let original = [a.as_ptr(), b.as_ptr()];
        PooledBuf::park_pair(&mut tx, &mut rx, true, true);
        for _ in 0..16 {
            for size in [HALF, LOCAL_BUF_SIZE] {
                let mut chunk = RelayChunk::with_capacity(size);
                chunk.extend_from_slice(b"abc");
                assert_eq!(&*chunk, b"abc");
                assert!(!original.contains(&chunk.as_ptr()));
            }
            let (tx_bytes, rx_bytes) = PooledBuf::acquire_pair(&mut tx, &mut rx);
            for buf in [tx_bytes, rx_bytes] {
                let index = original.iter().position(|&p| p == buf.as_ptr()).unwrap();
                assert_eq!(buf[LOCAL_BUF_SIZE - 1], [0xaa, 0xbb][index]);
            }
            PooledBuf::park_pair(&mut tx, &mut rx, true, true);
        }
        BUFFERS.with(|b| {
            let mut pool = b.borrow_mut();
            assert_eq!(pool.len(), 4);
            pool.truncate(1);
            assert_eq!(pool.len(), 1);
            pool.truncate(0);
            assert_eq!(pool.len(), 0);
        });
    }

    #[test]
    fn both_sizes_respect_one_cap_and_ignore_oversized_allocations() {
        let cap = local_buf_pool_cap();
        warm_local_buf_pool(cap + 1);
        let blocks: Vec<_> = (0..cap + 3)
            .map(|_| RelayChunk::from(vec![1; HALF]))
            .collect();
        drop(blocks);
        drop(RelayChunk::from(vec![1; LOCAL_BUF_SIZE + 1]));
        BUFFERS.with(|buffers| {
            let pool = buffers.borrow();
            assert_eq!(pool.len(), cap);
            assert!(pool.chunks.iter().all(|b| b.capacity() <= LOCAL_BUF_SIZE));
            assert!(pool.chunks.iter().any(|b| b.capacity() == HALF));
        });
        warm_local_buf_pool(cap);
        BUFFERS.with(|buffers| {
            assert_eq!(buffers.borrow().workspaces.len(), cap);
            assert_eq!(buffers.borrow().len(), cap);
        });
    }
}
