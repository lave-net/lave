//! Idle timeout for a response that outlives the client's write half.

use std::io;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};

const IDLE: Duration = Duration::from_secs(30);

/// One per relay. Keep the original downlink future alive across the client's FIN,
/// including any write that was already in progress.
#[derive(Debug, Default)]
pub struct DownlinkDrain {
    started: OnceLock<Instant>,
    progress_us: AtomicU64,
}

impl DownlinkDrain {
    #[inline]
    fn progress(&self) {
        // Most transfers never enter the drain phase. Avoid reading the clock
        // and updating a timestamp for every packet on that path.
        if let Some(start) = self.started.get() {
            let us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
            self.progress_us.store(us, Ordering::Relaxed);
        }
    }

    /// Forward a nonempty received chunk. A slow reader can take multiple idle
    /// windows to consume even one chunk, so count partial writes as progress.
    pub async fn write_all<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        mut buf: &[u8],
    ) -> io::Result<()> {
        if !buf.is_empty() {
            self.progress();
        }
        while !buf.is_empty() {
            let written = writer.write(buf).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            buf = &buf[written..];
            self.progress();
        }
        Ok(())
    }

    /// Start the first idle window at half-close, regardless of upload duration.
    /// Return the relay's abort flag, or false on idle expiry. Recheck progress
    /// only when the current timer fires, without rebuilding a timer per write.
    pub async fn finish(&self, down: impl Future<Output = bool>) -> bool {
        tokio::pin!(down);
        let start = *self.started.get_or_init(Instant::now);
        let mut deadline = start + IDLE;
        loop {
            if let Ok(aborted) = timeout_at(deadline, &mut down).await {
                return aborted;
            }
            deadline =
                start + Duration::from_micros(self.progress_us.load(Ordering::Relaxed)) + IDLE;
            if deadline <= Instant::now() {
                return false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, duplex};
    use tokio::time::{advance, sleep};

    #[tokio::test(start_paused = true)]
    async fn long_upload_and_early_response_do_not_consume_the_post_fin_window() {
        let drain = DownlinkDrain::default();
        let mut client = Vec::new();
        drain.write_all(&mut client, b"early").await.unwrap();
        advance(Duration::from_secs(40)).await;
        assert!(drain.started.get().is_none());
        let down = async {
            sleep(Duration::from_secs(29)).await;
            drain.write_all(&mut client, b"reply").await.unwrap();
            false
        };
        assert!(!drain.finish(down).await);
        assert_eq!(client, b"earlyreply");
    }

    #[tokio::test(start_paused = true)]
    async fn half_closed_download_runs_while_data_flows_and_stops_on_silence() {
        let drain = DownlinkDrain::default();
        let mut client = Vec::new();
        let mut last = Instant::now();
        let down = async {
            for index in 0..12 {
                sleep(Duration::from_secs(10)).await;
                drain.write_all(&mut client, &[index]).await.unwrap();
                last = Instant::now();
            }
            std::future::pending().await
        };
        assert!(!drain.finish(down).await);
        assert_eq!(client, (0..12).collect::<Vec<_>>());
        assert!((IDLE..IDLE + Duration::from_millis(5)).contains(&last.elapsed()));
    }

    #[tokio::test(start_paused = true)]
    async fn partial_writes_across_fin_keep_the_original_downlink_alive() {
        let drain = DownlinkDrain::default();
        let (mut writer, mut reader) = duplex(1);
        let mut down = Box::pin(async {
            drain.write_all(&mut writer, b"response").await.unwrap();
            true // propagate a subsequent upstream abort
        });
        assert!(
            timeout_at(Instant::now() + Duration::from_secs(40), &mut down)
                .await
                .is_err()
        );
        let consume = async {
            for byte in b"response" {
                sleep(Duration::from_secs(10)).await;
                assert_eq!(reader.read_u8().await.unwrap(), *byte);
            }
        };
        let (aborted, ()) = tokio::join!(drain.finish(&mut down), consume);
        assert!(aborted);
    }

    #[tokio::test(start_paused = true)]
    async fn no_first_byte_times_out_and_zero_write_is_an_error() {
        let drain = DownlinkDrain::default();
        let start = Instant::now();
        assert!(!drain.finish(std::future::pending()).await);
        assert!((IDLE..IDLE + Duration::from_millis(5)).contains(&start.elapsed()));
        let mut sink = io::Cursor::new(&mut [0u8; 0][..]);
        drain.write_all(&mut sink, b"").await.unwrap();
        let err = drain.write_all(&mut sink, b"x").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
    }
}
