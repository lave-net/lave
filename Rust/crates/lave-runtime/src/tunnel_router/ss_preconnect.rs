//! One-use spare connections. Ordinary SS keeps pristine TCP only. A
//! configured SOCKS5 exit may prepare its fixed hop without a destination.
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::oneshot;

use super::{AnyTlsSessionPool, PoolPolicy, ShadowsocksNode, Socks5HopConfig};

mod chain;
mod hello;
pub use hello::{
    SS_HELLO_REPLY_TIMEOUT, SsHelloHandshake, SsHelloRoute, record_ss_hello_replied,
    ss_hello_recovery_snapshot,
};
mod udp_chain;
pub(super) use chain::Connection;
pub(crate) use udp_chain::UdpChain;

mod handoff;
mod refill;
pub(super) use refill::Acquisition;
mod stall;

const HISTORY: usize = 24;
const RECENT: Duration = Duration::from_secs(2);
const ROUTER_IDLE: Duration = Duration::from_secs(3);
const STEADY_IDLE: Duration = Duration::from_secs(6);
// A real reuse beyond the short idle window is evidence that this peer
// permits quiet connections. Extend one replacement on an active route.
const EXTENDED_IDLE: Duration = Duration::from_secs(9);
const RETENTION_HISTORY: Duration = Duration::from_secs(30);
// Router-only. Preparing a slow fixed hop costs several RTTs. On observed
// demand, keep one single-use spare through a short pause between requests.
const CHAIN_WINDOW: Duration = Duration::from_secs(10);
const SLOW_AUTH: Duration = Duration::from_millis(120);
const BURST: Duration = Duration::from_millis(400);
const DIAL_LIMIT: Duration = Duration::from_millis(900);
const RETRY_AFTER: Duration = Duration::from_secs(2);
const COOLDOWN: Duration = Duration::from_secs(30);
pub(super) const MIN_CONNECT: Duration = Duration::from_millis(4);

// Under scheduler pressure even a loopback connect can exceed MIN_CONNECT.
// There is no network RTT to hide there. Keep real LAN proxy peers eligible.
pub(super) fn eligible_peer(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Epoch {
    pool: u64,
    routing: u64,
    route: u64,
}

impl Epoch {
    // Dropping idle sockets under memory pressure changes only the pool.
    // A foreground dial belongs to the route, not to the idle inventory.
    fn same_route(self, current: Self) -> bool {
        self.route == current.route && self.routing == current.routing
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Key {
    pub(super) node: Arc<str>,
    // The immutable router profile owns both configurations. Never key by credentials.
    pub(super) chain: Option<Arc<str>>,
    pub(super) peer: SocketAddr,
    pub(super) tos: u8,
    pub(super) epoch: Epoch,
}

impl Key {
    fn matches_peer(
        &self,
        epoch: Epoch,
        node: &str,
        port: u16,
        tos: u8,
        current: &[IpAddr],
    ) -> bool {
        self.epoch == epoch
            && self.tos == tos
            && self.peer.port() == port
            && self.node.as_ref() == node
            && current.contains(&self.peer.ip())
    }
}

struct Demand {
    key: Key,
    last: Instant,
    streak: usize,
    // After this deadline allow a single candidate, until a socket prepared
    // after the pause is actually consumed by a foreground flow.
    paused_until: Option<Instant>,
    wait_after: Option<Instant>,
    retained_until: Option<Instant>,
}

impl Demand {
    fn plain_window(&self, now: Instant) -> Duration {
        if self.retained_until.is_some_and(|until| now < until) {
            EXTENDED_IDLE
        } else {
            STEADY_IDLE
        }
    }
}

struct Idle {
    stream: Connection,
    since: Instant,
    wall: SystemTime,
    ttl: Duration,
}

enum Rejection {
    Expired,
    RetainedFin(Duration),
    Unusable,
}

impl Idle {
    fn check(&self) -> Result<Duration, Rejection> {
        // Peek the nonblocking socket directly. A fresh Tokio readiness cache
        // alone cannot distinguish a quiet connection from a queued FIN.
        let age = self.since.elapsed();
        if age >= self.ttl {
            return Err(Rejection::Expired);
        }
        let wall = self.wall.elapsed().map_err(|_| Rejection::Unusable)?;
        if wall >= self.ttl {
            return Err(Rejection::Expired);
        }
        if !matches!(self.stream.socket().take_error(), Ok(None)) {
            return Err(Rejection::Unusable);
        }
        let confirmed = age.min(wall);
        match socket2::SockRef::from(self.stream.socket()).peek(&mut [MaybeUninit::uninit()]) {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(confirmed),
            Ok(0) if self.ttl > ROUTER_IDLE && confirmed >= ROUTER_IDLE => {
                Err(Rejection::RetainedFin(confirmed))
            }
            _ => Err(Rejection::Unusable),
        }
    }
}

struct Slot {
    id: u64,
    key: Key,
    idle: Option<Idle>,
    auth: Option<handoff::Auth>,
    // One passive observer per spare. A notification never reserves it.
    observer: Option<oneshot::Sender<()>>,
    // Includes untouched foreground connects admitted for replenishment.
    // Stall hedges and chain setups are never early handoff candidates.
    plain_refill: bool,
    // Dropping this slot cancels both pending TCP connects and expiry timers.
    _cancel: oneshot::Sender<()>,
}

impl Slot {
    fn observe(&mut self) -> Option<oneshot::Receiver<()>> {
        if self.idle.is_some()
            || self.auth.as_ref().is_some_and(handoff::Auth::reserved)
            || self.observer.as_ref().is_some_and(|tx| !tx.is_closed())
        {
            return None;
        }
        let (tx, rx) = oneshot::channel();
        self.observer = Some(tx);
        Some(rx)
    }

    fn publish(&mut self, idle: Idle) {
        self.idle = Some(idle);
        if let Some(auth) = &self.auth {
            auth.notify();
        }
        if let Some(observer) = self.observer.take() {
            let _ = observer.send(());
        }
    }
}

struct IdleLimit {
    key: Key,
    until: Instant,
    ttl: Duration,
}

#[derive(Default)]
struct State {
    next: u64,
    history: Vec<Demand>,
    // Keep the bounded list separate from demand history. Unrelated
    // single-use destinations must not evict recent FIN observations.
    short_idle: Vec<IdleLimit>,
    slots: Vec<Slot>,
    hits: u64,
    misses: u64,
    opened: u64,
    expired: u64,
    discarded: u64,
    failed: u64,
    dial_timeouts: u64,
    cooldown_skips: u64,
    resumed: u64,
    stalls: u64,
    stall_races: u64,
    stall_wins: u64,
    stall_reuses: u64,
    overlap_hits: u64,
    overlap_transfers: u64,
    stall_wake_hits: u64,
    chain_ready_total: u64,
    chain_udp_hits: u64,
    chain_hits: u64,
    chain_errors: u64,
    retained_hits: u64,
    extended_hits: u64,
    retained_fin: u64,
    chain_waits: u64,
    chain_wait_hits: u64,
    chain_wait_timeouts: u64,
    throttled: u64,
}

#[derive(Clone, Copy)]
enum Failure {
    Dial,
    Unusable,
}

impl State {
    fn note_retained_fin(&mut self, key: &Key, now: Instant, age: Duration) {
        self.discarded += 1;
        self.retained_fin += 1;
        if let Some(d) = self.history.iter_mut().find(|d| d.key == *key) {
            d.retained_until = None;
        }
        // A FIN first noticed after six seconds says nothing about when
        // the peer closed. Revert the trial to its old limit. A subsequent
        // earlier FIN still reduces that route to the short window.
        let mut ttl = if key.chain.is_none() && age >= STEADY_IDLE {
            STEADY_IDLE
        } else {
            ROUTER_IDLE
        };
        self.short_idle.retain(|limit| {
            if now >= limit.until {
                return false;
            }
            if limit.key == *key {
                ttl = ttl.min(limit.ttl);
                return false;
            }
            true
        });
        if self.short_idle.len() == HISTORY {
            self.short_idle.remove(0);
        }
        self.short_idle.push(IdleLimit {
            key: key.clone(),
            until: now + COOLDOWN,
            ttl,
        });
    }

    fn idle_limit(&self, key: &Key, now: Instant) -> Option<Duration> {
        self.short_idle
            .iter()
            .find(|l| now < l.until && l.key == *key)
            .map(|l| l.ttl)
    }

    fn idle_ttl(&self, key: &Key, requested: Duration, now: Instant) -> Duration {
        if requested <= ROUTER_IDLE {
            return requested;
        }
        if let Some(ttl) = self.idle_limit(key, now) {
            return requested.min(ttl);
        }
        if requested == STEADY_IDLE && key.chain.is_none() {
            return self
                .history
                .iter()
                .find(|d| d.key == *key)
                .map_or(requested, |d| d.plain_window(now));
        }
        requested
    }

    fn retained_hit(&mut self, key: &Key, age: Duration, now: Instant) {
        self.retained_hits += 1;
        if key.chain.is_some() {
            return;
        }
        self.extended_hits += u64::from(age >= STEADY_IDLE);
        if self.idle_limit(key, now).is_none()
            && let Some(d) = self.history.iter_mut().find(|d| d.key == *key)
            && d.paused_until.is_none()
        {
            d.retained_until = Some(now + RETENTION_HISTORY);
        }
    }

    fn soonest_plain(&self, first: usize) -> usize {
        let key = &self.slots[first].key;
        if key.chain.is_some() || first + 1 == self.slots.len() {
            return first;
        }
        self.slots
            .iter()
            .enumerate()
            .skip(first)
            .filter_map(|(i, slot)| {
                let idle = slot.idle.as_ref()?;
                (slot.auth.is_none() && slot.key == *key).then_some((i, idle.since + idle.ttl))
            })
            .min_by_key(|(_, until)| *until)
            .map_or(first, |(i, _)| i)
    }

    fn reserve(&mut self, key: &Key) -> (u64, oneshot::Receiver<()>) {
        self.reserve_dial(key, false)
    }

    fn reserve_dial(&mut self, key: &Key, plain_refill: bool) -> (u64, oneshot::Receiver<()>) {
        self.next = self.next.wrapping_add(1);
        let id = self.next;
        let (tx, rx) = oneshot::channel();
        self.slots.push(Slot {
            id,
            key: key.clone(),
            idle: None,
            auth: None,
            observer: None,
            plain_refill,
            _cancel: tx,
        });
        (id, rx)
    }

    fn pause(&mut self, key: &Key, now: Instant, failure: Failure) {
        if let Some(demand) = self.history.iter_mut().find(|d| d.key == *key) {
            // An isolated connect error can be a brief link interruption.
            // A second failure, EOF, or unexpected bytes get the full cooldown.
            let delay = if matches!(failure, Failure::Dial) && demand.paused_until.is_none() {
                RETRY_AFTER
            } else {
                COOLDOWN
            };
            demand.paused_until = Some(now + delay);
            demand.retained_until = None;
            demand.streak = 0;
        }
    }

    fn hit(&mut self, key: &Key, since: Instant) {
        self.hits += 1;
        if let Some(demand) = self.history.iter_mut().find(|d| d.key == *key)
            && demand.paused_until.is_some_and(|until| since >= until)
        {
            demand.paused_until = None;
            demand.streak = 0;
            self.resumed += 1;
        }
    }

    // Replenish only on foreground demand. A slow authenticated hop
    // can take nearly a second to prepare, so two genuine uses can be
    // further apart than two plain TCP opens. Never grow the chain pool.
    fn demand_target(
        &mut self,
        key: &Key,
        policy: PoolPolicy,
        now: Instant,
        warm: bool,
        auth: Option<Duration>,
    ) -> usize {
        let Some(demand) = self.history.iter_mut().find(|d| d.key == *key) else {
            if self.history.len() == HISTORY {
                let oldest = self
                    .history
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, d)| d.last)
                    .map_or(0, |(i, _)| i);
                self.history.swap_remove(oldest);
            }
            self.history.push(Demand {
                key: key.clone(),
                last: now,
                streak: 1,
                paused_until: None,
                wait_after: None,
                retained_until: None,
            });
            return 0;
        };
        if demand.paused_until.is_some_and(|t| t > now) {
            self.cooldown_skips += 1;
            return 0;
        }
        let first_after_pause = demand.paused_until.is_some_and(|t| demand.last < t);
        let gap = now.saturating_duration_since(demand.last);
        demand.last = now;
        demand.streak = if gap > BURST {
            1
        } else {
            demand.streak.saturating_add(1)
        };
        let limit = if key.chain.is_some()
            || policy.idle_flow_cutoff.is_some()
            || demand.paused_until.is_some()
        {
            1
        } else {
            3
        };
        let recent = if policy.idle_flow_cutoff.is_some() || demand.paused_until.is_some() {
            RECENT
        } else if slow_chain(key, auth) {
            // A new request shortly after a spare expired is still evidence
            // of demand. Expiry on its own never starts another handshake.
            CHAIN_WINDOW * 2
        } else if warm && key.chain.is_none() {
            demand.plain_window(now)
        } else {
            RECENT
        };
        let target = if first_after_pause || gap > recent {
            0
        } else {
            1 + demand.streak / 3
        };
        target.min(limit).min(policy.max_per_node)
    }
}

#[derive(Default)]
pub(super) struct Pool {
    generation: AtomicU64,
    route_epoch: AtomicU64,
    state: Mutex<State>,
}

impl Pool {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn epoch(&self) -> Epoch {
        Epoch {
            pool: self.generation.load(Ordering::Acquire),
            routing: crate::OUTBOUND_ROUTE_EPOCH.load(Ordering::Acquire),
            route: self.route_epoch.load(Ordering::Acquire),
        }
    }

    pub(super) fn clear(&self) {
        let mut state = self.state();
        self.route_epoch.fetch_add(1, Ordering::AcqRel);
        self.drain(&mut state);
    }

    pub(super) fn release_idle(&self) {
        self.drain(&mut self.state());
    }

    fn drain(&self, state: &mut State) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        state.history.clear();
        state.short_idle.clear();
        state.slots.clear();
    }

    pub(super) async fn acquire(
        &self,
        epoch: Epoch,
        node: &str,
        port: u16,
        tos: u8,
        current: &[IpAddr],
        chain: Option<&str>,
    ) -> Result<Option<Connection>, crate::RuntimeError> {
        if let Some(exit) = chain
            && let Some(wait) = self.finishing_hop(epoch, node, port, tos, current, exit)
            && let Some(conn) = Box::pin(wait.receive(self)).await?
        {
            return Ok(Some(conn));
        }
        Ok(self.checkout(epoch, node, port, tos, current, chain))
    }

    fn checkout(
        &self,
        epoch: Epoch,
        node: &str,
        port: u16,
        tos: u8,
        current: &[IpAddr],
        chain: Option<&str>,
    ) -> Option<Connection> {
        self.checkout_matching(
            epoch,
            chain,
            |k| k.matches_peer(epoch, node, port, tos, current),
            |_| None,
        )
        .ok()
    }

    fn checkout_matching(
        &self,
        epoch: Epoch,
        chain: Option<&str>,
        eligible: impl Fn(&Key) -> bool,
        on_miss: impl FnOnce(&mut State) -> Option<refill::Watch>,
    ) -> Result<Connection, Option<refill::Watch>> {
        loop {
            let slot = {
                let mut state = self.state();
                if epoch != self.epoch() {
                    return Err(None);
                }
                let matches = |s: &Slot| {
                    s.idle.is_some()
                        && eligible(&s.key)
                        && !s.auth.as_ref().is_some_and(handoff::Auth::reserved)
                };
                let exact = state
                    .slots
                    .iter()
                    .position(|s| matches(s) && s.key.chain.as_deref() == chain);
                // A pristine socket can serve either path. A prepared hop
                // belongs exclusively to the requested exit and its parent.
                let index = exact.or_else(|| {
                    chain?;
                    state
                        .slots
                        .iter()
                        .position(|s| matches(s) && s.key.chain.is_none())
                });
                let Some(index) = index else {
                    return Err(on_miss(&mut state));
                };
                // Preserve peer and chain selection. For interchangeable plain
                // spares use the one expiring first, keeping the longer slot
                // available across a gap after a burst.
                let index = state.soonest_plain(index);
                state.slots.swap_remove(index)
            };
            if let Some(idle) = slot.idle
                && let Some(stream) = self.accept_idle(&slot.key, idle)
            {
                return Ok(stream);
            }
        }
    }

    // An empty checkout may still be followed by a hit during the dial.
    // Count one outcome per request without ever decrementing a counter.
    pub(super) fn record_miss(&self) {
        self.state().misses += 1;
    }

    fn accept_idle(&self, key: &Key, mut idle: Idle) -> Option<Connection> {
        // A handoff gets the same EOF, decoder, TTL and generation checks as an idle hit.
        let check = idle.check().and_then(|age| {
            idle.stream
                .quiet()
                .then_some(age)
                .ok_or(Rejection::Unusable)
        });
        let mut state = self.state();
        if key.epoch != self.epoch() {
            return None;
        }
        let age = match check {
            Ok(age) => age,
            Err(reason) => {
                match reason {
                    // The expiry task may not have been scheduled yet. Removing
                    // its slot here is equivalent to the timer winning the race.
                    Rejection::Expired => state.expired += 1,
                    Rejection::RetainedFin(age) => {
                        state.note_retained_fin(key, Instant::now(), age);
                    }
                    Rejection::Unusable => {
                        state.discarded += 1;
                        state.pause(key, Instant::now(), Failure::Unusable);
                    }
                }
                return None;
            }
        };
        state.hit(key, idle.since);
        if age >= ROUTER_IDLE {
            state.retained_hit(key, age, Instant::now());
        }
        state.chain_hits += u64::from(key.chain.is_some());
        Some(idle.stream)
    }

    pub(super) fn replenish(
        self: &Arc<Self>,
        key: &Key,
        budget: &AnyTlsSessionPool,
        hop: Option<(&ShadowsocksNode, &Socks5HopConfig, Duration)>,
        acquisition: Acquisition,
    ) {
        if key.chain.is_some() != hop.is_some() {
            return;
        }
        let policy = budget.policy();
        let (capacity, ttl) = limits(policy);
        if capacity == 0 || policy.max_handshakes_per_sec == 0 || ttl.is_zero() {
            return;
        }
        let warm = acquisition.warm();
        let mut pending = match acquisition {
            Acquisition::Overlap(dial) => {
                // Do not update demand or claim a slot for a different route.
                if dial.key != *key
                    || key.chain.is_some()
                    || dial.deadline <= tokio::time::Instant::now()
                {
                    return;
                }
                Some(dial)
            }
            Acquisition::Cold | Acquisition::Warm => None,
        };
        let mut state = self.state();
        if self.epoch() != key.epoch {
            return;
        }
        let auth = hop.map(|(_, _, rtt)| rtt);
        let target = state.demand_target(key, policy, Instant::now(), warm, auth);
        if target == 0 || state.slots.len() >= capacity {
            return;
        }
        let have = state.slots.iter().filter(|s| s.key == *key).count();
        let node_total = state
            .slots
            .iter()
            .filter(|s| s.key.node == key.node)
            .count();
        let want = target
            .saturating_sub(have)
            .min(policy.max_per_node.saturating_sub(node_total))
            .min(capacity - state.slots.len());
        if want == 0 {
            return;
        }
        // The transferred TCP setup occupies a normal slot. Charge only
        // newly started handshakes against the background rate limit.
        state.overlap_transfers += u64::from(pending.is_some());
        let keep = usize::from(pending.is_some());
        let granted = keep + budget.try_acquire_handshake_budget(want - keep);
        state.throttled += (want - granted) as u64;
        let mut reservations = Vec::with_capacity(granted);
        for _ in 0..granted {
            reservations.push(state.reserve_dial(key, key.chain.is_none()));
        }
        // An executor shutting down can drop a just-spawned future immediately.
        // Its reservation guard must be able to acquire this same lock.
        drop(state);
        for (i, (id, rx)) in reservations.into_iter().enumerate() {
            // At most one extended slot per exact route. A fixed hop may
            // only use its own parent, peer, egress lane and generation.
            // Leave burst spares and mobile clients at their short TTL.
            let ttl = if i != 0 || have != 0 || policy.idle_flow_cutoff.is_some() {
                ttl
            } else if slow_chain(key, auth) {
                CHAIN_WINDOW
            } else if key.chain.is_none() {
                STEADY_IDLE
            } else {
                ttl
            };
            let job = Job {
                pool: Arc::downgrade(self),
                id,
            };
            let setup = match (pending.take(), hop) {
                (Some(dial), _) => Setup::Transfer(dial),
                (_, Some((node, hop, rtt))) => Setup::Chain(node.clone(), hop.clone(), rtt),
                _ => Setup::Plain,
            };
            tokio::spawn(job.run(key.peer, key.tos, key.epoch, ttl, rx, setup));
        }
    }

    /// Bounded router-only DNS-triggered single-spare preconnect (`idle_flow_cutoff.is_none()`).
    /// Respects cooldowns, rate limits, and caps ready/pending spares at 1 per exact route
    /// while setting `plain_refill = true` so immediate dials catch an in-flight SYN via overlap.
    pub(super) fn warm_on_dns(self: &Arc<Self>, key: &Key, budget: &AnyTlsSessionPool) {
        if key.chain.is_some() || !eligible_peer(key.peer.ip()) {
            return;
        }
        let policy = budget.policy();
        let (capacity, ttl) = limits(policy);
        if policy.idle_flow_cutoff.is_some()
            || capacity == 0
            || policy.max_handshakes_per_sec == 0
            || ttl.is_zero()
        {
            return;
        }
        let now = Instant::now();
        let mut state = self.state();
        if self.epoch() != key.epoch || state.slots.len() >= capacity {
            return;
        }
        if state
            .history
            .iter()
            .any(|d| d.key == *key && d.paused_until.is_some_and(|t| t > now))
        {
            state.cooldown_skips += 1;
            return;
        }
        let node_total = state
            .slots
            .iter()
            .filter(|s| s.key.node == key.node)
            .count();
        let have = state.slots.iter().filter(|s| s.key == *key).count();
        if have >= 1 || node_total >= policy.max_per_node {
            return;
        }
        if budget.try_acquire_handshake_budget(1) == 0 {
            state.throttled += 1;
            return;
        }
        let (id, cancel) = state.reserve_dial(key, true);
        drop(state);
        let job = Job {
            pool: Arc::downgrade(self),
            id,
        };
        tokio::spawn(job.run(
            key.peer,
            key.tos,
            key.epoch,
            ROUTER_IDLE.min(ttl),
            cancel,
            Setup::Plain,
        ));
    }

    pub(super) fn counters(&self) -> (u64, u64, u64) {
        let s = self.state();
        (s.hits, s.misses, s.opened)
    }

    pub(super) fn idle_count(&self) -> usize {
        self.state()
            .slots
            .iter()
            .filter(|s| s.idle.is_some())
            .count()
    }

    pub(super) fn snapshot(&self) -> serde_json::Value {
        let state = self.state();
        let ready = state.slots.iter().filter(|s| s.idle.is_some()).count();
        serde_json::json!({
            "ready":ready, "connecting":state.slots.len() - ready, "hits":state.hits, "misses":state.misses,
            "opened":state.opened, "expired":state.expired, "discarded":state.discarded,
            "failed":state.failed, "throttled":state.throttled,
            "dialTimeouts":state.dial_timeouts, "cooldownSkips":state.cooldown_skips,
            "resumed":state.resumed, "stalls":state.stalls,
            "stallRaces":state.stall_races, "stallWins":state.stall_wins,
            "stallReuses":state.stall_reuses, "stallWakeHits":state.stall_wake_hits,
            "overlapHits":state.overlap_hits, "overlapTransfers":state.overlap_transfers,
            "chainUdpHits":state.chain_udp_hits, "chainPrepared":state.chain_ready_total, "chainHits":state.chain_hits, "chainErrors":state.chain_errors,
            "chainWaits":state.chain_waits, "chainWaitHits":state.chain_wait_hits,
            "chainWaitTimeouts":state.chain_wait_timeouts, "retainedHits":state.retained_hits,
            "retainedFin":state.retained_fin, "extendedHits":state.extended_hits,
        })
    }
}

fn slow_chain(key: &Key, auth: Option<Duration>) -> bool {
    key.chain.is_some() && auth.is_some_and(|rtt| rtt >= SLOW_AUTH)
}

fn limits(policy: PoolPolicy) -> (usize, Duration) {
    if let Some(cutoff) = policy.idle_flow_cutoff {
        (
            policy.max_total.min(2),
            Duration::from_millis(1500).min(cutoff),
        )
    } else {
        (policy.max_total.min(8), ROUTER_IDLE)
    }
}

// The job owns no router or node configuration. Cancellation and runtime
// shutdown release the reservation even if the future was never polled.
struct Job {
    pool: Weak<Pool>,
    id: u64,
}

enum Setup {
    Plain,
    Chain(ShadowsocksNode, Socks5HopConfig, Duration),
    Transfer(refill::Pending),
}

impl Job {
    async fn run(
        self,
        peer: SocketAddr,
        tos: u8,
        epoch: Epoch,
        ttl: Duration,
        mut cancel: oneshot::Receiver<()>,
        setup: Setup,
    ) {
        let (pending, hop) = match setup {
            Setup::Plain => (None, None),
            Setup::Chain(node, hop, rtt) => (None, Some((node, hop, rtt))),
            Setup::Transfer(dial) => (Some(dial), None),
        };
        let connect = async move {
            if let Some(pending) = pending {
                pending.finish().await
            } else {
                tokio::time::timeout(DIAL_LIMIT, crate::connect_outbound_tcp_with_tos(peer, tos))
                    .await
                    .ok()
                    .map(|result| result.map_err(Into::into))
            }
        };
        let result = tokio::select! {
            biased;
            _ = &mut cancel => return,
            result = connect => result,
        };
        let Some(Ok(stream)) = result else {
            if let Some(pool) = self.pool.upgrade() {
                let mut state = pool.state();
                if let Some(key) = state
                    .slots
                    .iter()
                    .find(|s| s.id == self.id)
                    .map(|s| s.key.clone())
                {
                    state.failed += 1;
                    state.dial_timeouts += u64::from(result.is_none());
                    state.pause(&key, Instant::now(), Failure::Dial);
                }
            }
            return;
        };
        crate::configure_tunnel_tcp_bbr(&stream);
        let stream = if let Some((node, hop, previous_rtt)) = hop {
            if !self
                .pool
                .upgrade()
                .is_some_and(|pool| pool.epoch() == epoch)
            {
                return;
            }
            let prepared = tokio::select! {
                biased;
                _ = &mut cancel => return,
                result = tokio::time::timeout(Duration::from_secs(2),Connection::prepare(stream, &node, &hop, || self.method_accepted(previous_rtt))) => result,
            };
            let Ok(Ok(io)) = prepared else {
                if let Some(pool) = self.pool.upgrade() {
                    let mut state = pool.state();
                    if let Some(key) = state
                        .slots
                        .iter()
                        .find(|s| s.id == self.id)
                        .map(|s| s.key.clone())
                    {
                        state.chain_errors += 1;
                        state.failed += 1;
                        state.pause(&key, Instant::now(), Failure::Unusable);
                    }
                }
                return;
            };
            Connection::Hop(io)
        } else {
            Connection::Tcp(stream)
        };
        let ttl = {
            let Some(pool) = self.pool.upgrade() else {
                return;
            };
            let mut state = pool.state();
            if epoch != pool.epoch() {
                return;
            }
            let Some(index) = state.slots.iter().position(|s| s.id == self.id) else {
                return;
            };
            // Another checkout can discover a late FIN during this dial.
            // Publish the idle slot and arm its timer with the same limit.
            let since = Instant::now();
            let ttl = state.idle_ttl(&state.slots[index].key, ttl, since);
            state.opened += 1;
            state.chain_ready_total += u64::from(state.slots[index].key.chain.is_some());
            state.slots[index].publish(Idle {
                stream,
                since,
                wall: SystemTime::now(),
                ttl,
            });
            ttl
        };
        tokio::select! {
            _ = &mut cancel => {}
            () = tokio::time::sleep(ttl) => {}
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.upgrade() {
            let mut state = pool.state();
            if let Some(i) = state.slots.iter().position(|s| s.id == self.id)
                && state.slots.swap_remove(i).idle.is_some()
            {
                state.expired += 1;
            }
        }
    }
}

#[cfg(test)]
mod chain_tests;
#[cfg(test)]
mod tests;
