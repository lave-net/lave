//! Bounded diagnostics, never a reason to retry, change routes or replay a write.
//! These are encrypted-stream read boundaries, not tokens or audio frames.
use std::time::{Duration, Instant};

use serde::Serialize;

const SMALL: usize = 4096;
const CADENCE: Duration = Duration::from_millis(150);
const PAUSE: Duration = Duration::from_millis(250);
const IDLE: Duration = Duration::from_secs(2);
const SLOW_WRITE: Duration = Duration::from_millis(20);

/// Read wait starts at completion of the previous local write. Local write
/// duration includes time blocked on the socket or packet-plane mailbox.
#[derive(Debug, Clone, Copy, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamTiming {
    pub small_reads: u32,
    pub active_pauses: u32,
    pub max_pause_us: u32,
    pub slow_writes: u32,
    pub max_write_us: u32,
}

/// Constant storage per eligible stream. No bytes, individual timestamps or
/// addresses are added to the completed record.
#[derive(Debug, Default)]
pub struct DownlinkSampler {
    prev: Option<Instant>,
    streak: u8,
    pending: Option<Duration>,
    timing: StreamTiming,
}

fn micros(d: Duration) -> u32 {
    u32::try_from(d.as_micros()).unwrap_or(u32::MAX)
}

impl DownlinkSampler {
    #[must_use]
    pub fn for_host(host: &str) -> Option<Self> {
        use crate::smart_route::{is_ai_domain, site_key};
        is_ai_domain(host, &site_key(host)).then(Self::default)
    }

    pub fn observe(&mut self, len: usize, arrival: Instant, delivered: Instant) {
        let write = delivered.saturating_duration_since(arrival);
        self.timing.max_write_us = self.timing.max_write_us.max(micros(write));
        if write >= SLOW_WRITE {
            self.timing.slow_writes = self.timing.slow_writes.saturating_add(1);
        }
        if !(1..=SMALL).contains(&len) {
            self.prev = None;
            self.pending = None;
            self.streak = 0;
            return;
        }
        self.timing.small_reads = self.timing.small_reads.saturating_add(1);
        let wait = self
            .prev
            .replace(delivered)
            .map(|t| arrival.saturating_duration_since(t));
        // Require three consecutive small reads before a gap and a prompt
        // follow-up after it. Ignore idle time and an isolated final record.
        if let Some(gap) = self.pending.take()
            && wait.is_some_and(|d| d <= CADENCE)
        {
            self.timing.active_pauses = self.timing.active_pauses.saturating_add(1);
            self.timing.max_pause_us = self.timing.max_pause_us.max(micros(gap));
        }
        if self.streak >= 3 {
            self.pending = wait.filter(|d| (PAUSE..IDLE).contains(d));
        }
        self.streak = if wait.is_some_and(|d| d <= CADENCE) {
            self.streak.saturating_add(1)
        } else {
            1
        };
    }

    pub(crate) fn finish(self) -> Option<StreamTiming> {
        (self.timing.small_reads >= 5 || self.timing.slow_writes > 0).then_some(self.timing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_wait_excludes_local_backpressure_idle_bulk_and_trailing_silence() {
        let mut sampler = DownlinkSampler::for_host("ws.chatgpt.com").unwrap();
        let t = Instant::now();
        for (when, len, write) in [
            (0, 80, 0),
            (30, 80, 0),
            (70, 80, 360),
            (450, 80, 0),
            (790, 80, 0),
            (820, 80, 0),
            (850, 80, 0),
            (2850, 80, 0),
            (2900, 80, 0),
            (2940, 80, 0),
            (3240, 8192, 0),
            (3250, 80, 0),
            (3280, 80, 0),
            (3300, 80, 0),
            (3750, 80, 0),
        ] {
            let a = t + Duration::from_millis(when);
            sampler.observe(len, a, a + Duration::from_millis(write));
        }
        let m = sampler.finish().unwrap();
        assert_eq!(m.small_reads, 14);
        assert_eq!(m.active_pauses, 1);
        assert_eq!(m.max_pause_us, 340_000);
        assert_eq!(m.slow_writes, 1);
        assert_eq!(m.max_write_us, 360_000);
        assert!(DownlinkSampler::for_host("chatgpt.com.example").is_none());
        assert!(
            DownlinkSampler::for_host("api.openai.com")
                .unwrap()
                .finish()
                .is_none()
        );
    }
}
