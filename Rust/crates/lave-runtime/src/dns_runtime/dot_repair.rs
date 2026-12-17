//! A reused `DoT` connection can stop receiving data without a FIN. Let a
//! verified replacement race it once, without retiring unrelated requests.
use super::{DnsRequest, DotMuxLane, ExchangeError, ExchangeResult, RuntimeDns};
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::time::{Instant, timeout, timeout_at};

const SILENCE: Duration = Duration::from_millis(650);
const REPAIR_LIMIT: Duration = Duration::from_millis(800);

/// Shared by every server participating in one final lookup.
pub(super) struct Budget {
    generation: u64,
    taken: AtomicBool,
    canceled: AtomicBool,
}

impl Budget {
    pub(super) fn cancel(&self) {
        self.canceled.store(true, Ordering::Release);
    }

    pub(super) fn new(req: &DnsRequest, generation: u64, allowed: bool) -> Option<Self> {
        (allowed
            && matches!(req.qtype, 1 | 28)
            && req.raw.get(2).is_some_and(|flags| flags & 0xf8 == 0))
        .then(|| Self {
            generation,
            taken: AtomicBool::new(false),
            canceled: AtomicBool::new(false),
        })
    }
}

pub(super) struct Watch<'a> {
    pub(super) budget: &'a Budget,
    pub(super) lane: &'a Arc<DotMuxLane>,
    pub(super) host: &'a str,
    pub(super) port: u16,
    pub(super) addr: IpAddr,
    pub(super) deadline: Instant,
}

impl Watch<'_> {
    pub(super) async fn race(
        self,
        dns: &RuntimeDns,
        req: &DnsRequest,
        mut original: std::pin::Pin<&mut (impl Future<Output = ExchangeResult> + Send)>,
        refused: &mut bool,
    ) -> ExchangeResult {
        let seen = self.lane.replies.load(Ordering::Acquire);
        if seen == 0 || self.budget.taken.load(Ordering::Relaxed) {
            return original.await;
        }
        if let Ok(answer) = timeout(SILENCE, &mut original).await {
            return answer;
        }
        tokio::select! {
            biased;
            reply = &mut original => reply,
            Some(wire) = Box::pin(self.repair(dns, req, seen, refused)) => Ok(wire),
        }
    }

    fn still_quiet(&self, dns: &RuntimeDns, seen: u64) -> bool {
        !self.budget.canceled.load(Ordering::Acquire)
            && self.budget.generation == dns.generation.load(Ordering::Acquire)
            && self.lane.replies.load(Ordering::Acquire) == seen
            && self.lane.is_usable()
    }

    async fn repair(
        &self,
        dns: &RuntimeDns,
        req: &DnsRequest,
        seen: u64,
        refused: &mut bool,
    ) -> Option<Vec<u8>> {
        let now = Instant::now();
        let deadline = self.deadline.min(now + REPAIR_LIMIT);
        if !self.still_quiet(dns, seen) || now >= deadline {
            return None;
        }
        if self.budget.taken.swap(true, Ordering::AcqRel) {
            return None;
        }
        // Only the actual dial and DNS exchanges use the shared limiter.
        // Other questions stranded on this connection can wait for proof
        // that its replacement works without occupying all recovery slots.
        let key = (self.host.to_owned(), self.port, self.addr);
        let dial = dns.dot_dial_lock_for(&key);
        let mut lock = dial.try_lock().ok();
        let can_dial = lock.is_some();
        if !can_dial {
            lock = Some(timeout_at(deadline, dial.lock()).await.ok()?);
        }
        let joined = {
            let pool = timeout_at(deadline, dns.dot_pool.lock()).await.ok()?;
            let current = pool.get(&key)?;
            if Arc::ptr_eq(current, self.lane) {
                // A canceled or unsuccessful dial must not cause a queue of redials.
                if !can_dial {
                    return None;
                }
                None
            } else if current.is_usable() && current.replies.load(Ordering::Acquire) > 0 {
                drop(lock.take());
                Some(Arc::clone(current))
            } else {
                return None;
            }
        };
        if !self.still_quiet(dns, seen) || Instant::now() >= deadline {
            return None;
        }
        let mut attempt = if joined.is_some() {
            dns.recovery.join_repair(deadline).await?
        } else {
            dns.recovery.repair(Instant::now())?
        };
        if !self.still_quiet(dns, seen) || Instant::now() >= deadline {
            return None;
        }
        let result = timeout_at(deadline, async {
            attempt.record_transport(joined.is_some());
            let fresh = match joined {
                Some(ready) => ready,
                None => dns.open_dot_lane(&key, deadline).await.ok()?,
            };
            if !self.still_quiet(dns, seen) || Instant::now() >= deadline {
                return None;
            }
            dns.dot_queries.fetch_add(1, Ordering::Relaxed);
            let reply = fresh
                .query_with_lane_timeout(req, None, &dns.encrypted_reply_errors, self.addr)
                .await;
            if reply.is_err() {
                dns.dot_errors.fetch_add(1, Ordering::Relaxed);
            }
            // The old lane can still supply a valid answer, but its later
            // failure must not erase a matching refusal on the fresh lane.
            *refused |= matches!(reply, Err(ExchangeError::Refused));
            let wire = RuntimeDns::checked_answer(req, reply.ok()?).ok()?;
            let mut pool = dns.dot_pool.lock().await;
            // A negative answer stops *new* work. A positive answer to an
            // already sent question may still win the pool's grace period.
            if self.budget.generation != dns.generation.load(Ordering::Acquire) {
                return None;
            }
            if let Some(slot) = pool.get_mut(&key)
                && Arc::ptr_eq(slot, self.lane)
                && self.lane.replies.load(Ordering::Acquire) == seen
                && fresh.is_usable()
            {
                *slot = fresh;
            }
            Some(wire)
        })
        .await
        .ok()
        .flatten();
        attempt.finish(result.is_some());
        result
    }
}

#[cfg(test)]
mod tests;
