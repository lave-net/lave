//! A lost SYN to a single-address peer can cost an entire retransmission
//! interval. Race only TCP setup. Only the winner receives the destination
//! and application data. An untouched dial may become a single-use spare.
use super::{
    Acquisition, AnyTlsSessionPool, Connection, DIAL_LIMIT, Job, Key, Pool, limits, refill,
};
use crate::{
    RuntimeError,
    dial::{Winner, hedge_on_stall},
    shadowsocks_client::CONNECT_TIMEOUT,
    tunnel_router::{HedgeBudgetState, TunnelRouter},
};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::{sync::oneshot, time::timeout};

pub(super) enum Opened<T, F> {
    Dialed(T),
    Reused(Connection),
    Overlap {
        ready: Connection,
        dial: Pin<Box<F>>,
        deadline: tokio::time::Instant,
    },
}

impl Pool {
    fn observe_stall(&self, key: &Key) -> Option<oneshot::Receiver<()>> {
        let mut state = self.state();
        if key.epoch != self.epoch() {
            return None;
        }
        state.stalls += 1;
        // Only observe an existing setup that already rules out an extra
        // dial. Register before checkout so publication cannot fall in a gap.
        state
            .slots
            .iter_mut()
            .filter(|s| s.key == *key)
            .find_map(super::Slot::observe)
    }

    fn ready_on_stall(&self, key: &Key) -> Option<Connection> {
        self.checkout(
            key.epoch,
            &key.node,
            key.peer.port(),
            key.tos,
            &[key.peer.ip()],
            key.chain.as_deref(),
        )
    }

    fn reserve_stall(
        self: &Arc<Self>,
        key: &Key,
        budget: &AnyTlsSessionPool,
        hedges: &Mutex<HedgeBudgetState>,
    ) -> Option<(Job, oneshot::Receiver<()>)> {
        let policy = budget.policy();
        let (capacity, ttl) = limits(policy);
        let mut state = self.state();
        if key.epoch != self.epoch() {
            return None;
        }
        // A pending/ready spare already paid for another socket. Neither a
        // cooldown nor a pending one-socket recovery can be bypassed here.
        if policy.max_handshakes_per_sec == 0
            || ttl.is_zero()
            || state.slots.len() >= capacity
            || state.slots.iter().any(|s| s.key == *key)
            || state
                .slots
                .iter()
                .filter(|s| s.key.node == key.node)
                .count()
                >= policy.max_per_node
            || state
                .history
                .iter()
                .any(|d| d.key == *key && d.paused_until.is_some())
            || !hedges
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .consume_on_stall()
            || budget.try_acquire_handshake_budget(1) == 0
        {
            return None;
        }
        state.stall_races += 1;
        let (id, cancel) = state.reserve(key);
        Some((
            Job {
                pool: Arc::downgrade(self),
                id,
            },
            cancel,
        ))
    }

    // Only allocate a movable TCP future if an older, exact-lane refill
    // exists. Ordinary misses still poll the foreground connect directly.
    async fn foreground<T, F>(
        &self,
        key: &Key,
        watch: Option<refill::Watch>,
        stalled: &AtomicBool,
        permitted: impl Fn() -> bool,
        connect: impl FnOnce() -> F,
    ) -> Result<Opened<T, F>, RuntimeError>
    where
        F: Future<Output = Result<T, RuntimeError>>,
    {
        let Some(watch) = watch else {
            return connect().await.map(Opened::Dialed);
        };
        let deadline = tokio::time::Instant::now() + DIAL_LIMIT;
        let mut dial = Box::pin(connect());
        tokio::select! {
            biased;
            result = &mut dial => result.map(Opened::Dialed),
            id = watch.receive() => {
                if let Some(id) = id
                    && permitted()
                    && let Some(ready) = self.take_refill(key, id)
                {
                    let mut state = self.state();
                    if stalled.load(Ordering::Relaxed) {
                        state.stall_wake_hits += 1;
                        state.stall_reuses += 1;
                        return Ok(Opened::Reused(ready));
                    }
                    state.overlap_hits += 1;
                    return Ok(Opened::Overlap { ready, dial, deadline });
                }
                dial.await.map(Opened::Dialed)
            }
        }
    }

    pub(super) async fn race<T, F>(
        self: &Arc<Self>,
        key: &Key,
        budget: &AnyTlsSessionPool,
        hedges: &Mutex<HedgeBudgetState>,
        permitted: impl Fn() -> bool,
        connect: impl Fn() -> F,
    ) -> Result<Opened<T, F>, RuntimeError>
    where
        F: Future<Output = Result<T, RuntimeError>>,
    {
        let watch = if key.chain.is_none() {
            match self.checkout_matching(key.epoch, None, |k| k == key, |s| s.watch_refill(key)) {
                Ok(ready) => return Ok(Opened::Reused(ready)),
                Err(watch) => watch,
            }
        } else {
            // The chain path already checked out, including an auth wait.
            None
        };
        let delay = hedges
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .prepare_delay(&key.node, false)
            .unwrap_or(CONNECT_TIMEOUT);
        let start = Instant::now();
        let failed = tokio::sync::Notify::new();
        let stalled = AtomicBool::new(false);
        let primary = || async {
            self.foreground(key, watch, &stalled, &permitted, &connect)
                .await
                .inspect_err(|_| failed.notify_one())
        };
        let attempt = hedge_on_stall(primary, delay, || {
            if !permitted() {
                return None;
            }
            Some(async {
                // A spare may have become ready since the initial miss. Check
                // inside the backup future so a ready primary still wins
                // without taking the spare. Do not wait or charge a new dial.
                stalled.store(true, Ordering::Relaxed);
                let observer = self.observe_stall(key);
                if let Some(ready) = self.ready_on_stall(key) {
                    self.state().stall_reuses += 1;
                    return Ok(Opened::Reused(ready));
                }
                if let Some(ready) = observer {
                    // hedge_on_stall normally lets an active backup finish
                    // after a primary error. Never extend a failed dial for
                    // a passive observation, even if the spare stays silent.
                    tokio::select! {
                        biased;
                        () = failed.notified() => return Err(RuntimeError::Timeout),
                        result = ready => result.map_err(|_| RuntimeError::Timeout)?,
                    }
                    if permitted()
                        && let Some(conn) = self.ready_on_stall(key)
                    {
                        let mut state = self.state();
                        state.stall_wake_hits += 1;
                        state.stall_reuses += 1;
                        return Ok(Opened::Reused(conn));
                    }
                    return Err(RuntimeError::Timeout);
                }
                let (_reservation, cancel) = self
                    .reserve_stall(key, budget, hedges)
                    .ok_or(RuntimeError::Timeout)?;
                tokio::select! {
                    biased;
                    _ = cancel => Err(RuntimeError::Timeout),
                    result = connect() => {
                        if self.epoch() == key.epoch { result.map(Opened::Dialed) } else { Err(RuntimeError::Timeout) }
                    }
                }
            })
        });
        let result = timeout(CONNECT_TIMEOUT, attempt)
            .await
            .unwrap_or(Err(RuntimeError::Timeout));
        match result.inspect_err(|_| self.record_miss())? {
            Winner::Primary(Opened::Dialed(tcp)) => {
                self.record_miss();
                hedges
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .record_dial(
                        &key.node,
                        u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                    );
                Ok(Opened::Dialed(tcp))
            }
            Winner::Backup(Opened::Dialed(tcp)) => {
                // The delay paid before starting the second socket is not a peer RTT.
                let mut state = self.state();
                state.misses += 1;
                state.stall_wins += 1;
                Ok(Opened::Dialed(tcp))
            }
            Winner::Primary(opened) | Winner::Backup(opened) => Ok(opened),
        }
    }
}

impl TunnelRouter {
    pub(in crate::tunnel_router) async fn connect_single_ss(
        &self,
        key: &Key,
    ) -> Result<(Connection, Acquisition), RuntimeError> {
        let (peer, tos) = (key.peer, key.tos);
        let opened = self
            .ss_preconnect
            .race(
                key,
                &self.anytls_pool,
                &self.hedge_state,
                || self.tide_warm_pool() && self.can_prewarm(),
                || async move { Ok(crate::connect_outbound_tcp_with_tos(peer, tos).await?) },
            )
            .await?;
        match opened {
            Opened::Dialed(tcp) => {
                crate::configure_tunnel_tcp_bbr(&tcp);
                Ok((Connection::Tcp(tcp), Acquisition::Cold))
            }
            Opened::Reused(ready) => Ok((ready, Acquisition::Warm)),
            Opened::Overlap {
                ready,
                dial,
                deadline,
            } => Ok((
                ready,
                Acquisition::Overlap(refill::Pending {
                    key: key.clone(),
                    deadline,
                    dial,
                }),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PoolPolicy;
    use std::{cell::Cell, time::Duration};
    use tokio::time::{Instant, sleep};

    fn route(pool: &Pool) -> Key {
        Key {
            node: Arc::from("fixture"),
            chain: None,
            epoch: pool.epoch(),
            peer: "192.0.2.5:443".parse().unwrap(),
            tos: 0,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_stalled_handshake_gets_a_second_socket_and_the_loser_is_dropped() {
        let pool = Arc::new(Pool::default());
        let key = route(&pool);
        let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        let hedges = Mutex::default();
        let attempts = Cell::new(0);
        let started = Instant::now();
        let result = pool
            .race(
                &key,
                &budget,
                &hedges,
                || true,
                || async {
                    let index = attempts.get();
                    attempts.set(index + 1);
                    sleep(if index == 0 {
                        Duration::from_secs(1)
                    } else {
                        Duration::from_millis(30)
                    })
                    .await;
                    Ok(index)
                },
            )
            .await
            .unwrap();
        assert!(matches!(result, Opened::Dialed(1)));
        assert_eq!(attempts.get(), 2);
        assert!(started.elapsed() < Duration::from_millis(300));
        let snapshot = pool.snapshot();
        assert_eq!(snapshot["stallRaces"], 1);
        assert_eq!(snapshot["stallWins"], 1);
        assert_eq!(snapshot["connecting"], 0);
        // The token bucket cannot cover another immediate stall.
        assert!(pool.reserve_stall(&key, &budget, &hedges).is_none());
        let error = pool
            .race::<(), _>(
                &key,
                &budget,
                &hedges,
                || panic!(),
                || async { Err(RuntimeError::Timeout) },
            )
            .await;
        assert!(matches!(error, Err(RuntimeError::Timeout)));
    }

    #[tokio::test(start_paused = true)]
    async fn network_change_cancels_the_extra_dial_without_promoting_it() {
        let pool = Arc::new(Pool::default());
        let key = route(&pool);
        let budget = AnyTlsSessionPool::with_policy(PoolPolicy::ios(), true);
        let hedges = Mutex::default();
        let attempts = Cell::new(0);
        let attempt = pool.race(
            &key,
            &budget,
            &hedges,
            || true,
            || async {
                let i = attempts.get();
                attempts.set(i + 1);
                sleep(if i == 0 {
                    Duration::from_secs(1)
                } else {
                    Duration::from_millis(200)
                })
                .await;
                Ok(i)
            },
        );
        let clear = async {
            sleep(Duration::from_millis(300)).await;
            assert_eq!(pool.snapshot()["connecting"], 1);
            pool.clear();
            assert!(pool.reserve_stall(&key, &budget, &hedges).is_none());
        };
        let (got, ()) = tokio::join!(attempt, clear);
        assert!(matches!(got.unwrap(), Opened::Dialed(0)));
        assert_eq!(attempts.get(), 2);
        assert_eq!(pool.snapshot()["stallWins"], 0);
        assert_eq!(pool.snapshot()["connecting"], 0);
    }

    #[tokio::test(start_paused = true)]
    async fn canceled_or_denied_races_preserve_the_original_deadline_and_limits() {
        let pool = Arc::new(Pool::default());
        let key = route(&pool);
        let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        for allow in [false, true] {
            let hedges = Mutex::default();
            let started = Instant::now();
            let calls = Cell::new(0);
            let result = pool
                .race::<(), _>(
                    &key,
                    &budget,
                    &hedges,
                    || allow,
                    || {
                        calls.set(calls.get() + 1);
                        std::future::pending()
                    },
                )
                .await;
            assert!(matches!(result, Err(RuntimeError::Timeout)));
            assert_eq!(calls.get(), if allow { 2 } else { 1 });
            assert!(started.elapsed() <= CONNECT_TIMEOUT + Duration::from_millis(5));
            assert_eq!(pool.snapshot()["connecting"], 0);
        }
        let hedges = Mutex::default();
        let (lease, _) = pool.reserve_stall(&key, &budget, &hedges).unwrap();
        assert!(
            pool.reserve_stall(&key, &budget, &Mutex::default())
                .is_none()
        );
        drop(lease);
        let now = std::time::Instant::now();
        pool.state().target(&key, budget.policy(), now, false);
        pool.state().pause(&key, now, super::super::Failure::Dial);
        assert!(
            pool.reserve_stall(&key, &budget, &Mutex::default())
                .is_none()
        );
        let other = Key { tos: 32, ..key };
        let _ = budget.try_acquire_handshake_budget(100);
        assert!(
            pool.reserve_stall(&other, &budget, &Mutex::default())
                .is_none()
        );
    }
}

#[cfg(test)]
mod late;
