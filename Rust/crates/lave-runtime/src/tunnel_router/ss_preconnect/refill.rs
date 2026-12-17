//! A normal foreground dial can overlap an older TCP refill. If the refill
//! finishes first, only the caller gets to write an encrypted destination.
//! Its untouched foreground connect can replace the consumed pool slot.
use super::{Connection, Key, Pool, State};
use crate::RuntimeError;
use std::pin::Pin;
use tokio::{net::TcpStream, sync::oneshot, time::Instant};

pub(in crate::tunnel_router) enum Acquisition {
    Cold,
    Warm,
    Overlap(Pending),
}

impl Acquisition {
    pub(in crate::tunnel_router) fn warm(&self) -> bool {
        !matches!(self, Self::Cold)
    }
}

pub(in crate::tunnel_router) struct Pending {
    pub(super) key: Key,
    pub(super) deadline: Instant,
    pub(super) dial: Pin<Box<dyn Future<Output = Result<TcpStream, RuntimeError>> + Send>>,
}

impl Pending {
    pub(super) async fn finish(self) -> Option<Result<TcpStream, RuntimeError>> {
        // timeout_at may poll the socket first, even after the executor
        // has been busy for longer than the remaining preconnect budget.
        if Instant::now() >= self.deadline {
            return None;
        }
        tokio::time::timeout_at(self.deadline, self.dial)
            .await
            .ok()
            .filter(|_| Instant::now() < self.deadline)
    }
}

pub(super) struct Watch {
    id: u64,
    ready: oneshot::Receiver<()>,
}

impl Watch {
    pub(super) async fn receive(self) -> Option<u64> {
        self.ready.await.ok().map(|()| self.id)
    }
}

impl State {
    fn oldest_refill(&self, key: &Key) -> Option<usize> {
        if key.chain.is_some() {
            return None;
        }
        // A request just behind an early hit can overlap its replacement.
        // Only observe the oldest reservation, even if another one is free.
        // Once the lane grows to three slots, leave them to normal checkout.
        let mut slots = self.slots.iter().enumerate().filter(|(_, s)| s.key == *key);
        let (mut index, first) = slots.next()?;
        if !first.plain_refill {
            return None;
        }
        if let Some((other, second)) = slots.next() {
            if !second.plain_refill || slots.next().is_some() {
                return None;
            }
            // swap_remove can change vector order. IDs wrap with State::next.
            if self.next.wrapping_sub(second.id) > self.next.wrapping_sub(first.id) {
                index = other;
            }
        }
        if self
            .history
            .iter()
            .any(|d| d.key == *key && d.paused_until.is_some())
        {
            return None;
        }
        Some(index)
    }

    pub(super) fn watch_refill(&mut self, key: &Key) -> Option<Watch> {
        let index = self.oldest_refill(key)?;
        let slot = &mut self.slots[index];
        Some(Watch {
            id: slot.id,
            ready: slot.observe()?,
        })
    }
}

impl Pool {
    pub(super) fn take_refill(&self, key: &Key, id: u64) -> Option<Connection> {
        // Publication is a hint, never a reservation. A normal checkout
        // may have taken that specific slot while this caller was asleep.
        let slot = {
            let mut state = self.state();
            if self.epoch() != key.epoch {
                return None;
            }
            let index = state.oldest_refill(key)?;
            let slot = &state.slots[index];
            if slot.id != id || slot.idle.is_none() {
                return None;
            }
            state.slots.swap_remove(index)
        };
        self.accept_idle(key, slot.idle?)
    }
}
