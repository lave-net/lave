//! A foreground request can arrive just before the spare finishes its last round trip.
//! Only the fixed hop is in progress. No destination or application data is handed off.
use super::{Connection, Epoch, Job, Key, Pool};
use crate::RuntimeError;
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};
use tokio::{sync::watch, time::timeout_at};

const MAX_WAIT: Duration = Duration::from_millis(96);

pub(super) struct Auth {
    method: Instant,
    rtt: Duration,
    waiter: Option<Reservation>,
}

// Keep the stream in its original slot. Even after notification, cancellation
// releases the claim by dropping the receiver, without losing the connection.
struct Reservation {
    until: Instant,
    ready: watch::Sender<()>,
}

impl Auth {
    pub(super) fn new(method: Instant, rtt: Duration) -> Self {
        Self {
            method,
            rtt,
            waiter: None,
        }
    }

    fn until(&self, now: Instant) -> Option<Instant> {
        // Predict from the previous successful auth on this exact route.
        // Join only in the final third of the estimated reply window. Never
        // wait on a slow TCP dial, an unanswered greeting or an overdue hop.
        let cap = (self.rtt / 3).min(MAX_WAIT);
        let expected = self.method + self.rtt;
        let end = expected + cap.min(Duration::from_millis(20));
        (self.rtt >= Duration::from_millis(24)
            && self.waiter.is_none()
            && expected.saturating_duration_since(now) <= cap
            && now < end)
            .then(|| end.min(now + cap))
    }

    pub(super) fn reserved(&self) -> bool {
        self.waiter
            .as_ref()
            .is_some_and(|w| !w.ready.is_closed() && Instant::now() < w.until)
    }

    pub(super) fn notify(&self) {
        if let Some(w) = &self.waiter {
            let _ = w.ready.send(());
        }
    }
}

impl Job {
    pub(super) fn method_accepted(&self, previous_rtt: Duration) {
        let now = Instant::now();
        if let Some(pool) = self.pool.upgrade()
            && let Some(slot) = pool.state().slots.iter_mut().find(|s| s.id == self.id)
        {
            slot.auth = Some(Auth::new(now, previous_rtt));
        }
    }
}

pub(super) struct Handoff {
    key: Key,
    id: u64,
    until: Instant,
    receiver: watch::Receiver<()>,
}

impl Pool {
    pub(super) fn finishing_hop(
        &self,
        epoch: Epoch,
        node: &str,
        port: u16,
        tos: u8,
        current: &[IpAddr],
        chain: &str,
    ) -> Option<Handoff> {
        let mut state = self.state();
        if self.epoch() != epoch {
            return None;
        }
        let peer = |s: &super::Slot| s.key.matches_peer(epoch, node, port, tos, current);
        if state.slots.iter().any(|s| {
            s.idle.is_some() && peer(s) && s.key.chain.as_deref().is_none_or(|exit| exit == chain)
        }) {
            return None;
        }
        let now = Instant::now();
        let (index, until) = state
            .slots
            .iter()
            .enumerate()
            .filter(|(_, s)| peer(s) && s.key.chain.as_deref() == Some(chain))
            .filter_map(|(i, s)| Some((i, s.auth.as_ref()?.until(now)?)))
            .min_by_key(|&(_, until)| until)?;
        let key = &state.slots[index].key;
        // A miss here is a timing error. Keep ordinary ready hits usable.
        if state
            .history
            .iter()
            .any(|d| d.key == *key && d.wait_after.is_some_and(|t| now < t))
        {
            return None;
        }
        let key = key.clone();
        let (ready, receiver) = watch::channel(());
        state.slots[index].auth.as_mut()?.waiter = Some(Reservation { until, ready });
        state.chain_waits += 1;
        Some(Handoff {
            key,
            id: state.slots[index].id,
            until,
            receiver,
        })
    }
}

impl Handoff {
    pub(super) async fn receive(mut self, pool: &Pool) -> Result<Option<Connection>, RuntimeError> {
        let result = timeout_at(self.until.into(), self.receiver.changed()).await;
        let idle = {
            let mut state = pool.state();
            let epoch = pool.epoch();
            if !self.key.epoch.same_route(epoch) {
                return Err(RuntimeError::Timeout);
            }
            // Memory relief cancels the spare, but leaves this route valid.
            if self.key.epoch != epoch || matches!(result, Ok(Err(_))) {
                return Ok(None);
            }
            // The timer may be polled after both branches have become ready.
            // A late result is available for normal checkout, never a wait hit.
            let now = Instant::now();
            if result.is_err() || now >= self.until {
                state.chain_wait_timeouts += 1;
                if let Some(d) = state.history.iter_mut().find(|d| d.key == self.key) {
                    d.wait_after = Some(now + super::COOLDOWN);
                }
                return Ok(None);
            }
            let Some(i) = state
                .slots
                .iter()
                .position(|s| s.id == self.id && s.key == self.key && s.idle.is_some())
            else {
                return Ok(None);
            };
            state.slots.swap_remove(i).idle
        };
        let connection = idle.and_then(|idle| pool.accept_idle(&self.key, idle));
        if connection.is_some() {
            pool.state().chain_wait_hits += 1;
        }
        Ok(connection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_only_near_predicted_arrival_and_never_beyond_the_cap() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let method = start + ms(300);
        let a = Auth::new(method, ms(300));
        assert_eq!(a.until(method), None);
        assert_eq!(a.until(method + ms(203)), None);
        assert_eq!(a.until(method + ms(204)), Some(method + ms(300)));
        assert_eq!(a.until(method + ms(290)), Some(method + ms(320)));
        assert_eq!(a.until(method + ms(320)), None);
        let b = Auth::new(start + ms(60), ms(60));
        assert_eq!(b.until(start + ms(100)), Some(start + ms(120)));
        assert_eq!(Auth::new(start + ms(6), ms(6)).until(start + ms(11)), None);
    }
}
