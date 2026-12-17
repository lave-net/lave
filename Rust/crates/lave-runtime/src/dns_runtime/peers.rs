//! Keep the original candidates alive while a matched SERVFAIL recovers.
//! A peer that accepts TLS and then goes silent must not hold up the one
//! encrypted retry for an entire DNS I/O timeout.
use super::{
    DnsRequest, DnsResolver, ExchangeError, ExchangeResult, NEGATIVE_GRACE_A, NEGATIVE_GRACE_AAAA,
    RetryTarget, RetryTiming, RuntimeDns, RuntimeError,
};
use std::{future::poll_fn, pin::Pin, task::Poll, time::Duration};
use tokio::time::{Instant, timeout_at};

// Plus the 40 ms backoff in recover(). A slow but responsive resolver can
// still win at any time, even after the recovery query has left the socket.
const PEER_GRACE: Duration = Duration::from_millis(160);
// Leave at least the observed round trip plus 40 ms for the retry.
const FAST_REPLY: Duration = Duration::from_millis(120);

type Reply = Result<Vec<u8>, RuntimeError>;

pub(super) enum Stage<'a> {
    Ordinary,
    Preferred(&'a super::direct::Preference),
    FinalDirect(&'a super::AnswerSender),
}

#[derive(Clone, Copy)]
pub(super) enum Pool<'a> {
    Standard(
        Option<&'a super::dot_repair::Budget>,
        &'a [DnsResolver],
        Option<&'a super::AnswerSender>,
    ),
    Preferred(&'a super::direct::Preference),
    PinnedDomestic,
}

impl Pool<'_> {
    fn pending_timing(self, start: Instant, grace_end: Instant, multiple: bool) -> RetryTiming {
        // A sole fast error could be racing a silent peer. Defer only on
        // matching errors from distinct peers in an encrypted address pool.
        if multiple && grace_end <= start + FAST_REPLY + PEER_GRACE && self.encrypted_address_pool()
        {
            RetryTiming::Staggered(grace_end)
        } else {
            RetryTiming::Normal
        }
    }

    fn encrypted_address_pool(self) -> bool {
        matches!(self, Self::Standard(Some(_), servers, _)
            if servers.iter().all(|s|
                matches!(s, DnsResolver::Tls { .. } | DnsResolver::Https { .. })))
    }

    fn shared_encrypted(self) -> bool {
        matches!(self, Self::Standard(_, servers, _) if servers.len() >= 4)
            && self.direct_waiters().is_some_and(|n| n >= 3)
            && self.encrypted_address_pool()
    }

    fn direct_waiters(self) -> Option<usize> {
        // join_lookup keeps one receiver in the inflight table.
        match self {
            Self::Standard(_, _, Some(sender)) => Some(sender.receiver_count().saturating_sub(1)),
            _ => None,
        }
    }

    fn received_negative(self) {
        match self {
            Self::Standard(Some(budget), ..) => budget.cancel(),
            Self::Preferred(preference) => preference.received_negative(),
            _ => {}
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Window {
    Grace,
    Stagger,
    Backoff,
    Hold,
    LateHold,
}

// Track at most three distinct replies without allocating on a healthy query.
struct Wait<'a> {
    first: &'a DnsResolver,
    target: RetryTarget,
    grace: Instant,
    second: Option<&'a DnsResolver>,
    third: bool,
    window: Window,
}

impl<'a> Wait<'a> {
    fn new(first: &'a DnsResolver, target: RetryTarget) -> Self {
        Self {
            first,
            target,
            grace: Instant::now() + PEER_GRACE,
            second: None,
            third: false,
            window: Window::Grace,
        }
    }

    fn observe(&mut self, server: &'a DnsResolver, start: Instant) {
        // timeout_at can yield a peer past the timer. Never count it as
        // evidence for a window that had already ended.
        if self.first != server
            && !matches!(self.window, Window::Hold | Window::LateHold)
            && Instant::now() <= self.deadline(start)
        {
            self.third |= self.second.is_some_and(|s| s != server);
            self.second.get_or_insert(server);
        }
    }

    fn deadline(&self, start: Instant) -> Instant {
        match self.window {
            Window::Grace => self.grace,
            Window::Stagger => self.grace + super::recovery::BURST_FLOOR,
            Window::Backoff => self.grace + super::recovery::BACKOFF,
            Window::Hold | Window::LateHold => start + super::recovery::HOLD_LIMIT,
        }
    }

    fn pending(
        &mut self,
        dns: &RuntimeDns,
        pool: Pool<'_>,
        start: Instant,
        unanimous: bool,
    ) -> Option<RetryTiming> {
        use super::recovery::{BACKOFF, HOLD_LIMIT};
        match self.window {
            Window::Hold | Window::LateHold => return Some(self.finished(unanimous)),
            Window::Backoff => {
                // Use only the normal 40 ms backoff to collect evidence. Do
                // not turn a late second reply into a new 120 ms stagger.
                if self.third
                    && unanimous
                    && pool.shared_encrypted()
                    && Instant::now() < start + HOLD_LIMIT
                {
                    dns.recovery.late_hold();
                    self.window = Window::LateHold;
                    return None;
                }
                return Some(RetryTiming::Backoff(self.grace));
            }
            Window::Grace | Window::Stagger => {}
        }
        let timing = pool.pending_timing(start, self.grace, unanimous && self.second.is_some());
        if let RetryTiming::Staggered(_) = timing
            && let Some(waiters) = pool.direct_waiters()
        {
            // Two distinct failures already qualify for the existing
            // stagger. Recheck at its end if a third reply or more callers
            // could change the decision. No new delay or permit to recheck.
            let required = if self.window == Window::Grace { 2 } else { 3 };
            if self.third && waiters >= required {
                dns.recovery.hold(self.window == Window::Stagger);
                self.window = Window::Hold;
                return None;
            }
            if self.window == Window::Grace {
                self.window = Window::Stagger;
                return None;
            }
        }
        // A mixed response ends eligibility for a hold. Keep the already
        // selected dispatch time even if the final peer is still silent.
        if self.window == Window::Stagger {
            return Some(RetryTiming::Staggered(self.grace));
        }
        // A slow first SERVFAIL or a second reply just beyond grace can
        // still be part of a shared outage. Recheck at the existing send
        // time only while there is room left for a bounded hold.
        if timing == RetryTiming::Normal
            && unanimous
            && self.grace + BACKOFF < start + HOLD_LIMIT
            && pool.shared_encrypted()
        {
            self.window = Window::Backoff;
            return None;
        }
        Some(timing)
    }

    fn run<'s>(
        &self,
        dns: &'s RuntimeDns,
        req: &'s DnsRequest,
        start: Instant,
        generation: u64,
        timing: RetryTiming,
    ) -> Retry<'s>
    where
        'a: 's,
    {
        Retry::Running(
            self.first,
            Box::pin(dns.recover(req, self.first, self.target, start, generation, timing)),
        )
    }

    fn finished(&self, unanimous: bool) -> RetryTiming {
        match self.window {
            Window::Hold => RetryTiming::Held(self.grace),
            Window::LateHold => RetryTiming::LateHeld(self.grace),
            Window::Backoff => RetryTiming::Backoff(self.grace),
            Window::Stagger => RetryTiming::Staggered(self.grace),
            Window::Grace if unanimous => RetryTiming::Unanimous,
            Window::Grace => RetryTiming::Normal,
        }
    }
}

enum Retry<'a> {
    Available,
    Waiting(Wait<'a>),
    Running(
        &'a DnsResolver,
        Pin<Box<dyn Future<Output = Reply> + Send + 'a>>,
    ),
    Closed,
}

impl Retry<'_> {
    async fn finish(
        self,
        dns: &RuntimeDns,
        req: &DnsRequest,
        start: Instant,
        generation: u64,
        unanimous: bool,
        last_error: Option<RuntimeError>,
    ) -> Reply {
        match self {
            Self::Waiting(wait) => {
                let timing = wait.finished(unanimous);
                Box::pin(dns.recover(req, wait.first, wait.target, start, generation, timing)).await
            }
            Self::Running(_, attempt) => attempt.await,
            _ => Err(last_error
                .unwrap_or_else(|| RuntimeError::Protocol("all dns resolvers failed".into()))),
        }
    }
}

async fn next_peer<'s, F>(peers: &mut Vec<Pin<Box<F>>>) -> (&'s DnsResolver, ExchangeResult)
where
    F: Future<Output = (&'s DnsResolver, ExchangeResult)>,
{
    poll_fn(|cx| {
        for i in 0..peers.len() {
            if let Poll::Ready(reply) = peers[i].as_mut().poll(cx) {
                drop(peers.swap_remove(i));
                return Poll::Ready(reply);
            }
        }
        Poll::Pending
    })
    .await
}

impl RuntimeDns {
    // A zero grace period is the domestic DoT contract: a matching negative
    // is immediately terminal. Only the last distinct resolver pool may retry.
    pub(super) async fn race_peers<'s, F>(
        &self,
        req: &DnsRequest,
        mut peers: Vec<Pin<Box<F>>>,
        start: Instant,
        generation: u64,
        allow_recovery: bool,
        pool: Pool<'_>,
    ) -> Reply
    where
        F: Future<Output = (&'s DnsResolver, ExchangeResult)>,
    {
        let mut retry = if allow_recovery {
            Retry::Available
        } else {
            Retry::Closed
        };
        // The transport budget exists only for ordinary final A/AAAA
        // queries. Bootstrap, pinned and preliminary pools keep their timing.
        let track_pool = peers.len() > 1 && matches!(pool, Pool::Standard(Some(_), ..));
        let mut unanimous = track_pool;
        let mut saw_servfail = false;
        let mut negative = None;
        let mut last_error = None;
        let mut refused = false;
        let mut record = |err| {
            refused |= matches!(err, RuntimeError::Rejected);
            last_error = Some(err);
        };
        while !peers.is_empty() {
            let next = next_peer(&mut peers);
            let (server, reply) = if let Some((_, deadline)) = &negative {
                tokio::select! {
                    biased;
                    () = tokio::time::sleep_until(*deadline) => break,
                    pair = next => pair,
                }
            } else {
                match &mut retry {
                    Retry::Waiting(wait) => {
                        if let Ok(pair) = timeout_at(wait.deadline(start), next).await {
                            pair
                        } else {
                            let Some(timing) = wait.pending(self, pool, start, unanimous) else {
                                continue;
                            };
                            retry = wait.run(self, req, start, generation, timing);
                            continue;
                        }
                    }
                    Retry::Running(server, attempt) => {
                        tokio::select! {
                            biased;
                            pair = next => pair,
                            recovered = attempt => {
                                let peer = *server;
                                retry = Retry::Closed;
                                match recovered {
                                    Ok(wire) => (peer, Ok(wire)),
                                    Err(error) => {
                                        // The retry is not an original peer.
                                        record(error);
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    _ => next.await,
                }
            };
            let servfail = matches!(reply, Err(ExchangeError::ServFail(_)));
            saw_servfail |= servfail;
            unanimous &= servfail;
            if unanimous && let Retry::Waiting(wait) = &mut retry {
                wait.observe(server, start);
            }
            match reply {
                Err(ExchangeError::ServFail(target)) if matches!(retry, Retry::Available) => {
                    retry = Retry::Waiting(Wait::new(server, target));
                }
                Err(err) => record(err.into()),
                Ok(wire) => match Self::positive_answer(req, &wire) {
                    Ok(false) if !matches!(pool, Pool::PinnedDomestic) => {
                        pool.received_negative();
                        retry = Retry::Closed;
                        negative.get_or_insert_with(|| (wire, negative_until(req)));
                    }
                    Ok(_) => return Ok(wire),
                    Err(err) => record(err),
                },
            }
        }
        if let Some((wire, _)) = negative {
            return Ok(wire);
        }
        let original_time = (track_pool && saw_servfail).then(|| start.elapsed());
        let result = retry
            .finish(self, req, start, generation, unanimous, last_error)
            .await;
        if result.is_err()
            && let Some(elapsed) = original_time
        {
            self.recovery.exhausted_servfail(elapsed, unanimous);
        }
        // A configured peer may still succeed, but an explicit refusal
        // must survive a later timeout when all candidates failed.
        if refused && result.is_err() {
            return Err(RuntimeError::Rejected);
        }
        result
    }
}

fn negative_until(req: &DnsRequest) -> Instant {
    Instant::now()
        + if req.qtype == 28 {
            NEGATIVE_GRACE_AAAA
        } else {
            NEGATIVE_GRACE_A
        }
}
