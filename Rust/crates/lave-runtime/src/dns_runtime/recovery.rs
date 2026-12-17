//! A matched SERVFAIL can be transient. Give the *whole resolver race* one
//! extra exchange if peers failed or are still silent after the response grace period.
//! Use the original encrypted endpoint, never a new pool, bootstrap or OS DNS.
use super::{
    DNS_RCODE_REFUSED, DNS_RCODE_SERVFAIL, DOH_TOTAL_TIMEOUT, DOT_TOTAL_TIMEOUT, DnsRequest,
    DnsResolver, DnsWireError, DohError, Duration, EncryptedReplyErrors, IpAddr, Ordering,
    RuntimeDns, RuntimeError, Semaphore, StdMutex, connect_doh, exchange_doh_http,
};
use std::collections::VecDeque;
use tokio::time::{Instant, sleep_until, timeout_at};

pub(super) const BACKOFF: Duration = Duration::from_millis(40);
// When all encrypted peers return matching SERVFAIL immediately, avoid
// spending the single retry inside the same short failure burst.
pub(super) const BURST_FLOOR: Duration = Duration::from_millis(120);
const MAX_EXTRA: Duration = Duration::from_millis(320);
// Leave a short interval for the ongoing DoT repair to answer.
pub(super) const HOLD_LIMIT: Duration = super::direct::PREFERENCE.saturating_add(BACKOFF);
const NORMAL_IO: Duration = MAX_EXTRA.saturating_sub(BACKOFF);
const HELD_IO: Duration = NORMAL_IO.saturating_sub(BURST_FLOOR);
const MAX_IN_FLIGHT: usize = 4;
const MAX_PER_SECOND: usize = 8;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(super) enum RetryTiming {
    Normal,
    Unanimous,
    Staggered(Instant),
    Held(Instant),
    Backoff(Instant),
    LateHeld(Instant),
}

#[derive(Debug, Copy, Clone)]
pub(super) enum RetryTarget {
    Dot(IpAddr),
    Doh { addr: IpAddr, get: bool },
}

#[derive(Debug)]
pub(super) enum ExchangeError {
    ServFail(RetryTarget),
    Refused,
    Other(RuntimeError),
}

pub(super) type ExchangeResult = Result<Vec<u8>, ExchangeError>;

impl From<RuntimeError> for ExchangeError {
    fn from(err: RuntimeError) -> Self {
        Self::Other(err)
    }
}

impl From<ExchangeError> for RuntimeError {
    fn from(err: ExchangeError) -> Self {
        match err {
            ExchangeError::Other(e) => e,
            ExchangeError::Refused => Self::Rejected,
            ExchangeError::ServFail(_) => Self::Protocol(DnsWireError::Upstream.to_string()),
        }
    }
}

impl EncryptedReplyErrors {
    pub(super) fn validate_encrypted(
        &self,
        req: &DnsRequest,
        wire: &[u8],
        target: RetryTarget,
    ) -> Result<(), ExchangeError> {
        match self.validate(req, wire) {
            Ok(()) => Ok(()),
            // Only Upstream guarantees an untruncated response matching the whole question.
            Err(DnsWireError::Upstream) if wire[3] & 15 == DNS_RCODE_SERVFAIL => {
                Err(ExchangeError::ServFail(target))
            }
            Err(DnsWireError::Upstream) if wire[3] & 15 == DNS_RCODE_REFUSED => {
                Err(ExchangeError::Refused)
            }
            Err(e) => Err(RuntimeError::Protocol(e.to_string()).into()),
        }
    }
}

#[derive(Default)]
struct Stats {
    recent: VecDeque<Instant>,
    attempts: u64,
    recovered: u64,
    failed: u64,
    skipped: u64,
    canceled: u64,
    by_type: [u64; 5],
    unanimous: u64,
    unanimous_recovered: u64,
    staggered: u64,
    staggered_recovered: u64,
    invalidated_lookups: u64,
    held: u64,
    rechecked_holds: u64,
    late_holds: u64,
    late_attempts: u64,
    late_recovered: u64,
    mixed: [u64; 4],
    held_attempts: u64,
    held_recovered: u64,
    exhausted: [u64; 4],
    repair_dials: u64,
    repair_joins: u64,
    repair_attempts: u64,
    repair_recovered: u64,
    repair_failed: u64,
    repair_canceled: u64,
    repair_skipped: u64,
    node_joins: u64,
    node_recovered: u64,
    node_failed: u64,
    node_canceled: u64,
    failed_leaders: [u64; 4],
    failed_followers: [u64; 4],
}

pub(super) struct Recovery {
    pub(super) invalidated: tokio::sync::Notify,
    permits: Semaphore,
    stats: StdMutex<Stats>,
}

impl Default for Recovery {
    fn default() -> Self {
        Self {
            invalidated: tokio::sync::Notify::new(),
            permits: Semaphore::new(MAX_IN_FLIGHT),
            stats: StdMutex::default(),
        }
    }
}

impl Recovery {
    pub(super) fn node_join(&self) {
        self.stats().node_joins += 1;
    }

    pub(super) fn node_result(&self, success: bool, canceled: bool) {
        let mut s = self.stats();
        if canceled {
            s.node_canceled += 1;
        } else if success {
            s.node_recovered += 1;
        } else {
            s.node_failed += 1;
        }
    }

    // Only the last original response matters here. A backoff or a retry
    // finishing later must not move the pool to a slower bucket.
    pub(super) fn exhausted_servfail(&self, elapsed: Duration, unanimous: bool) {
        let bucket = [160, 320, 650]
            .iter()
            .take_while(|&&ms| elapsed > Duration::from_millis(ms))
            .count();
        let mut stats = self.stats();
        if unanimous {
            stats.exhausted[bucket] += 1;
        } else {
            stats.mixed[bucket] += 1;
        }
    }

    pub(super) fn hold(&self, rechecked: bool) {
        let mut stats = self.stats();
        stats.held += 1;
        stats.rechecked_holds += u64::from(rechecked);
    }

    pub(super) fn late_hold(&self) {
        self.stats().late_holds += 1;
    }

    fn stats(&self) -> std::sync::MutexGuard<'_, Stats> {
        self.stats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn reserve(&self, now: Instant) -> Option<tokio::sync::SemaphorePermit<'_>> {
        let permit = self.permits.try_acquire().ok()?;
        self.admit(now).then_some(permit)
    }

    fn admit(&self, now: Instant) -> bool {
        let mut stats = self.stats();
        while stats
            .recent
            .front()
            .is_some_and(|&t| now.saturating_duration_since(t) >= Duration::from_secs(1))
        {
            stats.recent.pop_front();
        }
        if stats.recent.len() >= MAX_PER_SECOND {
            return false;
        }
        stats.recent.push_back(now);
        true
    }
}

struct Attempt<'a>(&'a Recovery, Option<bool>);

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        let mut stats = self.0.stats();
        match self.1 {
            None => stats.canceled += 1,
            Some(true) => stats.recovered += 1,
            Some(false) => stats.failed += 1,
        }
    }
}

impl RuntimeDns {
    /// Counters for bounded retries, distinct from per-wire errors and listener failures.
    #[must_use]
    pub fn upstream_recovery(&self) -> serde_json::Value {
        let s = self.recovery.stats();
        let [a, aaaa, service, ptr, other] = s.by_type;
        serde_json::json!({
            "unanimousServfail": {
                "attempts":s.unanimous, "recovered":s.unanimous_recovered,
            },
            "staggeredServfail": {
                "attempts":s.staggered, "recovered":s.staggered_recovered,
            },
            "invalidatedLookups": s.invalidated_lookups,
            "proxyFallback": {
                "joins":s.node_joins, "recovered":s.node_recovered,
                "failed":s.node_failed,"canceled":s.node_canceled,
            },
            "heldServfail": {
                "waits":s.held, "attempts":s.held_attempts, "recovered":s.held_recovered,
            },
            "recheckedHolds": s.rechecked_holds,
            "lateServfail": {
                "waits":s.late_holds, "attempts":s.late_attempts, "recovered":s.late_recovered,
            },
            "mixedServfail": {
                "through160ms":s.mixed[0], "through320ms":s.mixed[1],
                "through650ms":s.mixed[2], "over650ms":s.mixed[3],
            },
            "exhaustedServfail": {
                "through160ms":s.exhausted[0], "through320ms":s.exhausted[1],
                "through650ms":s.exhausted[2], "over650ms":s.exhausted[3],
            },
            "dotTransport": {
                "dials":s.repair_dials, "joins":s.repair_joins,
                "attempts":s.repair_attempts, "recovered":s.repair_recovered, "failed":s.repair_failed,
                "canceled":s.repair_canceled, "skipped":s.repair_skipped,
            },
            "addressFailures": {
                "direct":{"leaders":s.failed_leaders[0], "followers":s.failed_followers[0]},
                "routing":{"leaders":s.failed_leaders[1], "followers":s.failed_followers[1]},
                "proxy":{"leaders":s.failed_leaders[2], "followers":s.failed_followers[2]},
                "bootstrap":{"leaders":s.failed_leaders[3], "followers":s.failed_followers[3]},
            },
            "attempts":s.attempts, "recovered":s.recovered, "failed":s.failed,
            "skipped":s.skipped, "canceled":s.canceled,
            "queryTypes":{"a":a, "aaaa":aaaa, "svcbHttps":service, "ptr":ptr, "other":other},
        })
    }

    // Keep one notification per active cache miss, including its preferred
    // pools, repairs and final fallback. Hits and followers need none.
    // Construct the lookup in its pinned slot. Taking the already-built
    // future by value would reserve the full transport state in both
    // the unpolled argument and the active branch of this async frame.
    pub(super) async fn current_lookup<T, F: Future<Output = Result<T, RuntimeError>>>(
        &self,
        start: impl FnOnce() -> F,
        generation: u64,
    ) -> Result<T, RuntimeError> {
        let mut pending = std::pin::pin!(start());
        loop {
            // Subscribe before reading generation. A lookup that started just
            // after the increment must tolerate a delayed broadcast.
            let changed = self.recovery.invalidated.notified();
            if self.generation.load(Ordering::Acquire) != generation {
                break;
            }
            let result = tokio::select! {
                biased;
                () = changed => continue,
                result = &mut pending => result,
            };
            if self.generation.load(Ordering::Acquire) == generation {
                return result;
            }
            break;
        }
        self.recovery.stats().invalidated_lookups += 1;
        Err(RuntimeError::Timeout)
    }

    pub(super) async fn recover(
        &self,
        req: &DnsRequest,
        server: &DnsResolver,
        target: RetryTarget,
        started: Instant,
        generation: u64,
        timing: RetryTiming,
    ) -> Result<Vec<u8>, RuntimeError> {
        let now = Instant::now();
        let budget = match target {
            RetryTarget::Dot(_) => DOT_TOTAL_TIMEOUT,
            RetryTarget::Doh { .. } => DOH_TOTAL_TIMEOUT,
        };
        // A recheck spends part of the existing window. It must not
        // restart the I/O deadline when dispatch is polled later.
        let deadline = (started + budget).min(match timing {
            RetryTiming::Staggered(grace) | RetryTiming::Backoff(grace) => grace + MAX_EXTRA,
            _ => now + MAX_EXTRA,
        });
        let skipped = || {
            self.recovery.stats().skipped += 1;
            RuntimeError::from(ExchangeError::ServFail(target))
        };
        let retry_at = match timing {
            RetryTiming::Normal => now + BACKOFF,
            RetryTiming::Backoff(grace) | RetryTiming::LateHeld(grace) => now.max(grace + BACKOFF),
            RetryTiming::Unanimous => (now + BACKOFF).max(started + BURST_FLOOR),
            // The backoff runs concurrently with the remaining peers. Once
            // they all fail, do not add another delay before dispatch.
            RetryTiming::Staggered(grace_end) | RetryTiming::Held(grace_end) => {
                now.max(grace_end + BURST_FLOOR + BACKOFF)
            }
        };
        // Preserve the I/O budget of the original schedule. A late first
        // answer does not imply that the next round trip fits in 160 ms.
        // A delayed poll after HOLD_LIMIT must not move either deadline.
        let held_start = retry_at.min(started + HOLD_LIMIT);
        let deadline = match timing {
            RetryTiming::Held(_) => deadline.min(held_start + HELD_IO),
            RetryTiming::LateHeld(_) => deadline.min(held_start + NORMAL_IO),
            _ => deadline,
        };
        if retry_at >= deadline
            || req.raw.get(2).is_none_or(|v| v & 0xf8 != 0)
            || generation != self.generation.load(Ordering::Acquire)
        {
            return Err(skipped());
        }
        // A late original answer can cancel a staggered retry right up to
        // dispatch. Do not tie up a shared slot or rate token in that window.
        let early = if matches!(timing, RetryTiming::Normal | RetryTiming::Unanimous) {
            Some(self.recovery.reserve(now).ok_or_else(skipped)?)
        } else {
            None
        };
        sleep_until(retry_at).await;
        let dispatch = Instant::now();
        if dispatch >= deadline || generation != self.generation.load(Ordering::Acquire) {
            return Err(skipped());
        }
        let _permit = early
            .or_else(|| self.recovery.reserve(dispatch))
            .ok_or_else(skipped)?;
        {
            let mut stats = self.recovery.stats();
            stats.attempts += 1;
            stats.unanimous += u64::from(timing == RetryTiming::Unanimous);
            stats.staggered += u64::from(matches!(
                timing,
                RetryTiming::Staggered(_) | RetryTiming::Held(_)
            ));
            stats.late_attempts += u64::from(matches!(timing, RetryTiming::LateHeld(_)));
            stats.held_attempts += u64::from(matches!(timing, RetryTiming::Held(_)));
            stats.by_type[match req.qtype {
                1 => 0,
                28 => 1,
                64 | 65 => 2,
                12 => 3,
                _ => 4,
            }] += 1;
        }
        let mut attempt = Attempt(&self.recovery, None);
        let result = timeout_at(
            deadline,
            self.retry_once(req, server, target, deadline, generation),
        )
        .await
        .unwrap_or(Err(RuntimeError::Timeout))
        .and_then(|w| Self::checked_answer(req, w));
        attempt.1 = Some(result.is_ok());
        if result.is_ok() {
            match timing {
                RetryTiming::Normal | RetryTiming::Backoff(_) => {}
                RetryTiming::LateHeld(_) => self.recovery.stats().late_recovered += 1,
                RetryTiming::Unanimous => self.recovery.stats().unanimous_recovered += 1,
                RetryTiming::Staggered(_) | RetryTiming::Held(_) => {
                    let mut stats = self.recovery.stats();
                    stats.staggered_recovered += 1;
                    stats.held_recovered += u64::from(matches!(timing, RetryTiming::Held(_)));
                }
            }
        }
        result
    }

    // No transport-level replay here. Even EOF or a method refusal ends this attempt.
    async fn retry_once(
        &self,
        req: &DnsRequest,
        server: &DnsResolver,
        target: RetryTarget,
        deadline: Instant,
        generation: u64,
    ) -> Result<Vec<u8>, RuntimeError> {
        let check = || {
            if self.generation.load(Ordering::Acquire) == generation && Instant::now() < deadline {
                Ok(())
            } else {
                Err(RuntimeError::Timeout)
            }
        };
        match (server, target) {
            (DnsResolver::Tls { sni, port, .. }, RetryTarget::Dot(ip)) => {
                let lane = self.ensure_dot_lane(sni, *port, ip, deadline).await?;
                check()?;
                self.dot_queries.fetch_add(1, Ordering::Relaxed);
                let result = lane
                    .query_with_lane_timeout(req, None, &self.encrypted_reply_errors, ip)
                    .await;
                if result.is_err() {
                    self.dot_errors.fetch_add(1, Ordering::Relaxed);
                }
                check()?;
                Ok(result?)
            }
            (DnsResolver::Https { host, port, path }, RetryTarget::Doh { addr, get }) => {
                let _slot = self
                    .doh_permits
                    .try_acquire()
                    .map_err(|_| RuntimeError::Timeout)?;
                let stream = match self.take_doh_stream(host, *port, &[addr]).await {
                    Some((_, stream)) => stream,
                    None => connect_doh(&self.tls, host, *port, addr).await?,
                };
                check()?;
                let (wire, reusable) = exchange_doh_http(
                    stream,
                    req,
                    host,
                    *port,
                    path,
                    get,
                    deadline.saturating_duration_since(Instant::now()),
                )
                .await
                .map_err(|e| match e {
                    DohError::Io(err) => RuntimeError::Io(err),
                    DohError::Timeout => RuntimeError::Timeout,
                    error => {
                        if matches!(error, DohError::UnsupportedMethod | DohError::HttpStatus) {
                            self.encrypted_reply_errors
                                .http_status
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        RuntimeError::Protocol(format!("doh exchange: {error:?}"))
                    }
                })?;
                check()?;
                let answer = self
                    .encrypted_reply_errors
                    .validate_encrypted(req, &wire, target);
                if !matches!(answer, Err(ExchangeError::Other(_)))
                    && let Some(s) = reusable
                {
                    self.return_doh_stream((host.to_owned(), *port, addr), s, generation)
                        .await;
                }
                answer?;
                Ok(wire)
            }
            _ => Err(RuntimeError::Protocol(
                "inconsistent encrypted resolver".into(),
            )),
        }
    }
}

/// Only the failure path needs to distinguish a shared lookup from the
/// callers waiting on it. No question, address or resolver name is recorded.
impl Recovery {
    pub(super) fn address_failure(
        &self,
        purpose: super::DnsPurpose,
        bootstrap: bool,
        shared: bool,
    ) {
        let index = if bootstrap {
            3
        } else {
            match purpose {
                super::DnsPurpose::Direct => 0,
                super::DnsPurpose::Routing => 1,
                super::DnsPurpose::ProxyServer => 2,
            }
        };
        let mut stats = self.stats();
        if shared {
            stats.failed_followers[index] += 1;
        } else {
            stats.failed_leaders[index] += 1;
        }
    }

    pub(super) fn repair(&self, now: Instant) -> Option<Repair<'_>> {
        self.repair_slot(self.reserve(now))
    }

    // Only a question joining an already validated lane can wait briefly
    // for a free exchange slot. Never queue a new dial or SERVFAIL retry.
    pub(super) async fn join_repair(&self, deadline: Instant) -> Option<Repair<'_>> {
        let until = deadline.min(Instant::now() + Duration::from_millis(160));
        let permit = timeout_at(until, self.permits.acquire())
            .await
            .ok()
            .and_then(Result::ok)
            .filter(|_| Instant::now() < until && self.admit(Instant::now()));
        self.repair_slot(permit)
    }

    fn repair_slot<'a>(
        &'a self,
        permit: Option<tokio::sync::SemaphorePermit<'a>>,
    ) -> Option<Repair<'a>> {
        let Some(permit) = permit else {
            self.stats().repair_skipped += 1;
            return None;
        };
        self.stats().repair_attempts += 1;
        Some(Repair {
            recovery: self,
            _permit: permit,
            outcome: None,
        })
    }
}

pub(super) struct Repair<'a> {
    recovery: &'a Recovery,
    _permit: tokio::sync::SemaphorePermit<'a>,
    outcome: Option<bool>,
}

impl Repair<'_> {
    pub(super) fn record_transport(&self, reused: bool) {
        let mut stats = self.recovery.stats();
        if reused {
            stats.repair_joins += 1;
        } else {
            stats.repair_dials += 1;
        }
    }

    pub(super) fn finish(&mut self, success: bool) {
        self.outcome = Some(success);
    }
}

impl Drop for Repair<'_> {
    fn drop(&mut self) {
        let mut stats = self.recovery.stats();
        match self.outcome {
            None => stats.repair_canceled += 1,
            Some(true) => stats.repair_recovered += 1,
            Some(false) => stats.repair_failed += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturation_and_rolling_rate_limit_never_queue_recovery_work() {
        let now = Instant::now();
        let recovery = Recovery::default();
        let slots: Vec<_> = (0..MAX_IN_FLIGHT)
            .map(|_| recovery.reserve(now).unwrap())
            .collect();
        assert!(recovery.reserve(now).is_none());
        drop(slots);
        for _ in MAX_IN_FLIGHT..MAX_PER_SECOND {
            drop(recovery.reserve(now).unwrap());
        }
        assert!(recovery.reserve(now + Duration::from_millis(999)).is_none());
        assert!(recovery.reserve(now + Duration::from_secs(1)).is_some());
    }
    #[tokio::test(start_paused = true)]
    async fn joining_a_verified_replacement_obeys_both_shared_limits() {
        let recovery = Recovery::default();
        let start = Instant::now();
        let deadline = start + Duration::from_millis(800);
        let permits: Vec<_> = (0..MAX_IN_FLIGHT)
            .map(|_| recovery.reserve(start).unwrap())
            .collect();
        assert!(recovery.join_repair(deadline).await.is_none());
        assert!(start.elapsed() <= Duration::from_millis(165));
        drop(permits);
        for _ in MAX_IN_FLIGHT..MAX_PER_SECOND {
            drop(recovery.join_repair(deadline).await.unwrap());
        }
        assert!(recovery.join_repair(deadline).await.is_none());
        assert!(recovery.reserve(Instant::now()).is_none());
        tokio::time::sleep_until(start + Duration::from_secs(1)).await;
        assert!(recovery.join_repair(deadline).await.is_none());
        assert!(recovery.reserve(Instant::now()).is_some());
        assert_eq!(recovery.stats().repair_skipped, 3);
    }
}
