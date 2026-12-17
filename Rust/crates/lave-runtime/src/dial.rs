//! Bounded Happy Eyeballs for TCP and authenticated transports.
//!
//! A pending AAAA response may add candidates without restarting a live
//! attempt. Keep the racers in the caller's task: cancellation drops every
//! socket and task-local policies remain in scope. Only connection setup
//! belongs in the race. Caller data is sent afterwards, on the winner.

use crate::RuntimeError;
use std::{borrow::Cow, future::poll_fn, net::IpAddr, pin::Pin, task::Poll, time::Duration};
use tokio::time::{Instant, sleep_until};

pub(crate) type AddressTail<'a> = Pin<Box<dyn Future<Output = Vec<IpAddr>> + Send + 'a>>;

pub(crate) struct Candidates<'a> {
    pub initial: Cow<'a, [IpAddr]>,
    pub tail: Option<AddressTail<'a>>,
}

impl<'a> From<&'a [IpAddr]> for Candidates<'a> {
    fn from(addresses: &'a [IpAddr]) -> Self {
        Self {
            initial: Cow::Borrowed(addresses),
            tail: None,
        }
    }
}

impl Candidates<'_> {
    /// Used only when node history or entry policy calls for comparing both
    /// families before the first attempt. The DNS tail has its own deadline.
    pub async fn collect_tail(&mut self) {
        if let Some(tail) = self.tail.take() {
            self.initial.to_mut().extend(tail.await);
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Race {
    pub stagger: Duration,
    pub parallel: usize,
    pub limit: usize,
}

impl Race {
    /// The ordering callback returns unique candidates in policy order.
    /// A failure advances immediately. A late DNS result does not restart the
    /// stagger or allow a previously attempted address to be tried again.
    pub async fn connect<F, T>(
        self,
        candidates: Candidates<'_>,
        mut order: impl FnMut(&[IpAddr]) -> Vec<IpAddr>,
        start: impl Fn(IpAddr) -> F,
        mut failed: impl FnMut(IpAddr),
    ) -> Result<T, RuntimeError>
    where
        F: Future<Output = Result<T, RuntimeError>>,
    {
        let Candidates {
            mut initial,
            mut tail,
        } = candidates;
        let mut queue = order(&initial).into_iter();
        let Some(first) = queue.next() else {
            return Err(RuntimeError::Protocol("no connection candidates".into()));
        };
        let first_attempt = Box::pin(start(first));
        if self.limit == 1 || (queue.len() == 0 && tail.is_none()) {
            return first_attempt.await.inspect_err(|_| failed(first));
        }

        let mut active = vec![(first, first_attempt)];
        let mut launched = vec![first];
        let mut next_at = Instant::now() + self.stagger;
        let mut last_error = None;
        loop {
            let can_add = launched.len() < self.limit;
            let ready = can_add && queue.len() != 0 && active.len() < self.parallel;
            if active.is_empty() && !ready && (!can_add || tail.is_none()) {
                return Err(last_error.expect("all completed attempts failed"));
            }

            // Prefer a completed handshake to DNS or a timer in the same poll.
            tokio::select! {
                biased;
                (index, result) = poll_fn(|cx| {
                    for (i, (_, future)) in active.iter_mut().enumerate() {
                        if let Poll::Ready(result) = future.as_mut().poll(cx) {
                            return Poll::Ready((i, result));
                        }
                    }
                    Poll::Pending
                }), if !active.is_empty() => {
                    let (ip, _) = active.remove(index);
                    match result {
                        Ok(stream) => return Ok(stream),
                        Err(e) => {
                            failed(ip);
                            last_error = Some(e);
                        }
                    }
                },
                more = async { tail.as_mut().expect("guarded tail").await }, if can_add && tail.is_some() => {
                    tail = None;
                    if !more.is_empty() {
                        initial.to_mut().extend(more);
                        let mut updated = order(&initial);
                        updated.retain(|ip| !launched.contains(ip));
                        queue = updated.into_iter();
                    }
                    if !active.is_empty() {
                        continue;
                    }
                },
                () = sleep_until(next_at), if ready => {}
            }
            if can_add && let Some(ip) = queue.next() {
                active.push((ip, Box::pin(start(ip))));
                launched.push(ip);
                next_at = Instant::now() + self.stagger;
            }
        }
    }
}

pub(crate) enum Winner<T, U> {
    Primary(T),
    Backup(U),
}

/// Primary errors before the delay go back to the caller's normal failover
/// policy. Only a sustained stall can consume a hedge token. The optional
/// secondary future is allocated on that path alone, with no detached task.
pub(crate) async fn hedge_on_stall<T, U, P, F>(
    primary: impl FnOnce() -> P,
    delay: Duration,
    backup: impl FnOnce() -> Option<F>,
) -> Result<Winner<T, U>, RuntimeError>
where
    P: Future<Output = Result<T, RuntimeError>>,
    F: Future<Output = Result<U, RuntimeError>>,
{
    let primary = primary();
    tokio::pin!(primary);
    if let Ok(result) = tokio::time::timeout(delay, &mut primary).await {
        return result.map(Winner::Primary);
    }
    let Some(backup) = backup() else {
        return primary.await.map(Winner::Primary);
    };
    let mut backup = Box::pin(backup);
    tokio::select! {
        biased;
        value = &mut primary => match value {
            Ok(first) => Ok(Winner::Primary(first)),
            Err(error) => backup.await.map(Winner::Backup).map_err(|_| error),
        },
        value = &mut backup => match value {
            Ok(second) => Ok(Winner::Backup(second)),
            Err(_) => primary.await.map(Winner::Primary),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anytls_client::interleave_addresses;
    use std::{
        cell::{Cell, RefCell},
        future::{pending, ready},
        net::{Ipv4Addr, Ipv6Addr},
    };
    use tokio::time::timeout;

    const A: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const B: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
    const TWO: Race = Race {
        stagger: Duration::from_secs(60),
        parallel: 2,
        limit: 2,
    };

    #[tokio::test]
    async fn only_stalls_can_start_a_hedge_and_budget_denial_keeps_primary() {
        let starts = Cell::new(0);
        for value in [Ok(1), Err(RuntimeError::Timeout)] {
            let success = value.is_ok();
            let got = hedge_on_stall(
                || ready(value),
                Duration::from_secs(5),
                || {
                    starts.set(starts.get() + 1);
                    Some(ready(Ok(2)))
                },
            )
            .await;
            assert_eq!(matches!(got, Ok(Winner::Primary(1))), success);
        }
        assert_eq!(starts.get(), 0);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let got = hedge_on_stall(
            || async { Ok(rx.await.unwrap()) },
            Duration::ZERO,
            || {
                tx.send(7).unwrap();
                None::<std::future::Ready<Result<i32, RuntimeError>>>
            },
        )
        .await;
        assert!(matches!(got, Ok(Winner::Primary(7))));
    }

    #[tokio::test]
    async fn hedge_failure_waits_for_primary_and_success_cancels_it() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let got = hedge_on_stall(
            || async { Ok(rx.await.unwrap()) },
            Duration::ZERO,
            || {
                Some(async {
                    tx.send(9).unwrap();
                    Err::<i32, _>(RuntimeError::Rejected)
                })
            },
        )
        .await;
        assert!(matches!(got, Ok(Winner::Primary(9))));
        let (tx, rx) = tokio::sync::oneshot::channel::<u8>();
        let got = hedge_on_stall(
            || async { Ok(rx.await.unwrap()) },
            Duration::ZERO,
            || Some(ready(Ok(42))),
        )
        .await;
        assert!(matches!(got, Ok(Winner::Backup(42))));
        assert!(tx.is_closed());
    }

    #[tokio::test]
    async fn late_primary_failure_prefers_a_usable_backup_and_preserves_original_error() {
        for ok in [true, false] {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let got = hedge_on_stall(
                || async {
                    rx.await.unwrap();
                    Err::<u8, _>(RuntimeError::Timeout)
                },
                Duration::ZERO,
                || {
                    tx.send(()).unwrap();
                    Some(ready(if ok {
                        Ok(5)
                    } else {
                        Err(RuntimeError::Rejected)
                    }))
                },
            )
            .await;
            if ok {
                assert!(matches!(got, Ok(Winner::Backup(5))));
            } else {
                assert!(matches!(got, Err(RuntimeError::Timeout)));
            }
        }
    }

    #[tokio::test]
    async fn success_beats_dns_and_never_starts_another_attempt() {
        let candidates = Candidates {
            initial: vec![A, B].into(),
            tail: Some(Box::pin(async {
                panic!("winner must not wait for a late answer")
            })),
        };
        let result = TWO
            .connect(
                candidates,
                interleave_addresses,
                |ip| ready(Ok(ip)),
                |_| panic!(),
            )
            .await
            .unwrap();
        assert_eq!(result, A);
    }

    #[tokio::test]
    async fn failed_attempt_advances_immediately_and_cannot_reappear_in_tail() {
        let candidates = Candidates {
            initial: vec![A].into(),
            tail: Some(Box::pin(ready(vec![A, V6, V6]))),
        };
        let failures = RefCell::new(Vec::new());
        let dial = TWO.connect(
            candidates,
            interleave_addresses,
            |ip| async move {
                if ip == V6 {
                    Ok(ip)
                } else {
                    Err(RuntimeError::Rejected)
                }
            },
            |ip| failures.borrow_mut().push(ip),
        );
        assert_eq!(
            timeout(Duration::from_secs(2), dial)
                .await
                .unwrap()
                .unwrap(),
            V6
        );
        assert_eq!(*failures.borrow(), [A]);
    }

    #[tokio::test]
    async fn late_family_is_interleaved_behind_live_socket_within_total_limit() {
        let candidates = Candidates {
            initial: vec![A, B].into(),
            tail: Some(Box::pin(ready(vec![V6]))),
        };
        let started = RefCell::new(Vec::new());
        let race = Race {
            stagger: Duration::ZERO,
            ..TWO
        };
        let result = race
            .connect(
                candidates,
                interleave_addresses,
                |ip| {
                    started.borrow_mut().push(ip);
                    async move {
                        if ip == A {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                        Err::<(), _>(RuntimeError::Rejected)
                    }
                },
                |_| {},
            )
            .await;
        assert!(matches!(result, Err(RuntimeError::Rejected)));
        assert_eq!(*started.borrow(), [A, V6]);
    }

    #[tokio::test]
    async fn cancellation_drops_all_racers_and_respects_parallel_limit() {
        struct Active<'a>(&'a Cell<usize>);
        impl Drop for Active<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() - 1);
            }
        }
        let live = Cell::new(0);
        let started = Cell::new(0);
        let candidates = Candidates::from([A, B, V6].as_slice());
        let dial = Race {
            stagger: Duration::ZERO,
            parallel: 2,
            limit: 3,
        }
        .connect(
            candidates,
            interleave_addresses,
            |_| {
                started.set(started.get() + 1);
                live.set(live.get() + 1);
                let guard = Active(&live);
                async move {
                    let _guard = guard;
                    pending::<Result<(), RuntimeError>>().await
                }
            },
            |_| panic!("cancellation is not a failed address"),
        );
        assert!(timeout(Duration::from_millis(100), dial).await.is_err());
        assert_eq!(started.get(), 2);
        assert_eq!(live.get(), 0);
    }
}
