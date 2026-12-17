//! Short UDP bursts arriving while TPROXY is still resolving the route.
//! The first datagram belongs to the resolver. No timers or extra queues
//! are involved once the session is active.
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use lave_runtime::{RuntimeError, UdpSessionSender};

/// Keep the packet counters independent of the initial datagram. A refused
/// plan can have no queued packets. A retired flow is not a DNS failure.
#[derive(Clone, Copy)]
pub(super) enum Failure {
    Denied,
    Plan,
}

impl From<&RuntimeError> for Failure {
    fn from(error: &RuntimeError) -> Self {
        match error {
            RuntimeError::Rejected | RuntimeError::SilentDrop => Self::Denied,
            _ => Self::Plan,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Event {
    Denied(usize),
    Failed(usize),
    Retired(usize),
    Overflow,
    Handoff,
    QueueFull,
    SendError,
    RetiredReply,
}

#[derive(Default)]
struct Delivery {
    all: Scope,
    port_3478: Scope,
}

#[derive(Default)]
struct Scope {
    denied: AtomicU64,
    denied_queued: AtomicU64,
    failed: AtomicU64,
    failed_queued: AtomicU64,
    retired: AtomicU64,
    overflow: AtomicU64,
    handoff: AtomicU64,
    queue_full: AtomicU64,
    send_errors: AtomicU64,
    retired_replies: AtomicU64,
}

impl Scope {
    fn abandoned(&self) -> u64 {
        self.denied_queued
            .load(Ordering::Relaxed)
            .wrapping_add(self.failed_queued.load(Ordering::Relaxed))
            .wrapping_add(self.retired.load(Ordering::Relaxed))
    }

    fn record(&self, event: Event) {
        let (counter, n) = match event {
            Event::Denied(n) => {
                self.denied.fetch_add(1, Ordering::Relaxed);
                (&self.denied_queued, n)
            }
            Event::Failed(n) => {
                self.failed.fetch_add(1, Ordering::Relaxed);
                (&self.failed_queued, n)
            }
            Event::Retired(n) => (&self.retired, n),
            Event::Overflow => (&self.overflow, 1),
            Event::Handoff => (&self.handoff, 1),
            Event::QueueFull => (&self.queue_full, 1),
            Event::SendError => (&self.send_errors, 1),
            Event::RetiredReply => (&self.retired_replies, 1),
        };
        if n > 0 {
            counter.fetch_add(n as u64, Ordering::Relaxed);
        }
    }

    fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "deniedFlows": self.denied.load(Ordering::Relaxed),
            "deniedQueued": self.denied_queued.load(Ordering::Relaxed),
            "failedPlans": self.failed.load(Ordering::Relaxed),
            "failedQueued": self.failed_queued.load(Ordering::Relaxed),
            "retiredQueued": self.retired.load(Ordering::Relaxed),
            "overflowDrops": self.overflow.load(Ordering::Relaxed),
            "handoffDrops": self.handoff.load(Ordering::Relaxed),
            "activeQueueDrops": self.queue_full.load(Ordering::Relaxed),
            "clientSendErrors": self.send_errors.load(Ordering::Relaxed),
            "retiredReplies": self.retired_replies.load(Ordering::Relaxed),
        })
    }
}

impl Delivery {
    fn record(&self, port: u16, event: Event) {
        self.all.record(event);
        if port == 3478 {
            self.port_3478.record(event);
        }
    }
}

pub(super) fn record(port: u16, event: Event) {
    SETUP.delivery.record(port, event);
}

pub(crate) fn delivery_snapshot() -> serde_json::Value {
    serde_json::json!({
        "all": SETUP.delivery.all.snapshot(),
        "port3478": SETUP.delivery.port_3478.snapshot(),
    })
}

// Preserve the original 16 slots on every flow even if other resolutions
// exhaust the extension. At 20 ms per packet, 64 slots cover about 1.28 s.
const BASE: usize = 16;
pub(super) const LIMIT: usize = 64;
const FLOW_EXTRA: usize = 32 * 1024;
const TOTAL_EXTRA: usize = 512 * 1024;
// Charge tiny datagrams for allocation and Vec growth as well. Even an
// all-tiny burst occupies at most 2048 additional slots across both families.
const MIN_CHARGE: usize = 256;

#[derive(Default)]
struct Counters {
    reserved: AtomicUsize,
    extended: AtomicU64,
    delivery: Delivery,
}

impl Counters {
    fn reserve(&self, charge: usize) -> bool {
        let mut used = self.reserved.load(Ordering::Relaxed);
        while charge <= TOTAL_EXTRA - used {
            match self.reserved.compare_exchange_weak(
                used,
                used + charge,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(current) => used = current,
            }
        }
        false
    }
}

static SETUP: std::sync::LazyLock<Counters> = std::sync::LazyLock::new(Counters::default);

pub(crate) fn snapshot() -> serde_json::Value {
    let all = &SETUP.delivery.all;
    serde_json::json!({
        "extraReservedBytes": SETUP.reserved.load(Ordering::Relaxed),
        "extendedPackets": SETUP.extended.load(Ordering::Relaxed),
        "overflowDrops": all.overflow.load(Ordering::Relaxed),
        "handoffDrops": all.handoff.load(Ordering::Relaxed),
        "abandonedPackets": all.abandoned(),
    })
}

pub(super) struct Burst<'a> {
    packets: Vec<Vec<u8>>,
    reserved: usize,
    counters: &'a Counters,
    port: u16,
}

impl Burst<'static> {
    pub(super) fn for_port(port: u16) -> Self {
        Self::new(&SETUP, port)
    }
}

impl<'a> Burst<'a> {
    fn new(counters: &'a Counters, port: u16) -> Self {
        Self {
            packets: Vec::new(),
            reserved: 0,
            counters,
            port,
        }
    }

    pub(super) fn push(&mut self, payload: &[u8]) {
        if self.packets.len() >= BASE {
            let charge = payload.len().max(MIN_CHARGE);
            if self.packets.len() >= LIMIT
                || charge > FLOW_EXTRA - self.reserved
                || !self.counters.reserve(charge)
            {
                self.counters.delivery.record(self.port, Event::Overflow);
                return;
            }
            self.reserved += charge;
            self.counters.extended.fetch_add(1, Ordering::Relaxed);
        }
        self.packets.push(payload.to_vec());
    }

    // Called once on the matching generation after removal from the map.
    // Clearing here keeps Drop from also classifying the packets as retired.
    pub(super) fn abort(&mut self, why: Failure) {
        let count = self.packets.len();
        let event = match why {
            Failure::Denied => Event::Denied(count),
            Failure::Plan => Event::Failed(count),
        };
        self.counters.delivery.record(self.port, event);
        self.packets.clear();
    }

    // Caller holds the flow lock until all older packets have been offered
    // in order. The relay has its own byte and packet limits.
    pub(super) fn flush(&mut self, sender: &UdpSessionSender) {
        for packet in self.packets.drain(..) {
            if !sender.try_send(packet) {
                self.counters.delivery.record(self.port, Event::Handoff);
            }
        }
    }
}

impl Drop for Burst<'_> {
    fn drop(&mut self) {
        if self.reserved != 0 {
            self.counters
                .reserved
                .fetch_sub(self.reserved, Ordering::Relaxed);
        }
        if !self.packets.is_empty() {
            self.counters
                .delivery
                .record(self.port, Event::Retired(self.packets.len()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_failures_keep_the_original_packet_total_and_separate_the_initial_flow() {
        use lave_runtime::RuntimeError;
        let counters = Counters::default();
        for (port, error, length) in [
            (443, Some(RuntimeError::Rejected), 4),
            (3478, Some(RuntimeError::SilentDrop), 2),
            (3478, Some(RuntimeError::Timeout), 0),
            (3478, Some(RuntimeError::Protocol(String::new())), BASE + 1),
            (53, None, 3),
        ] {
            let mut queued = Burst::new(&counters, port);
            for _ in 0..length {
                queued.push(&[1; 160]);
            }
            if let Some(error) = error {
                queued.abort(Failure::from(&error));
            }
        }
        let all = counters.delivery.all.snapshot();
        let stun = counters.delivery.port_3478.snapshot();
        assert_eq!(all["deniedFlows"], 2);
        assert_eq!(all["deniedQueued"], 6);
        assert_eq!(all["failedPlans"], 2);
        assert_eq!(all["failedQueued"], BASE + 1);
        assert_eq!(all["retiredQueued"], 3);
        assert_eq!(stun["deniedFlows"], 1);
        assert_eq!(stun["deniedQueued"], 2);
        assert_eq!(stun["failedPlans"], 2);
        assert_eq!(stun["failedQueued"], BASE + 1);
        assert_eq!(stun["retiredQueued"], 0);
        assert_eq!(counters.delivery.all.abandoned() as usize, BASE + 10);
        assert_eq!(counters.reserved.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn relay_errors_count_only_the_affected_stage_and_port() {
        let delivery = Delivery::default();
        delivery.record(443, Event::QueueFull);
        delivery.record(3478, Event::SendError);
        delivery.record(3478, Event::RetiredReply);
        let all = delivery.all.snapshot();
        let stun = delivery.port_3478.snapshot();
        assert_eq!(all["activeQueueDrops"], 1);
        assert_eq!(stun["activeQueueDrops"], 0);
        for key in ["clientSendErrors", "retiredReplies"] {
            assert_eq!(all[key], 1);
            assert_eq!(stun[key], 1);
        }
        assert_eq!(all["failedPlans"], 0);
        assert_eq!(all["deniedQueued"], 0);
    }

    fn fill_base(counters: &Counters) -> Burst<'_> {
        let mut queue = Burst::new(counters, 3478);
        for i in 0..BASE {
            queue.push(&[i as u8]);
        }
        assert_eq!(queue.reserved, 0);
        queue
    }

    #[test]
    fn failed_admission_does_not_consume_space_for_a_later_short_packet() {
        let counters = Counters::default();
        let mut burst = fill_base(&counters);
        for _ in 0..3 {
            burst.push(&[0; 8192]);
        }
        burst.push(&[0; 8192 - MIN_CHARGE]);
        burst.push(&[3; MIN_CHARGE + 1]);
        burst.push(&[4; 160]);
        assert_eq!(burst.packets.last().unwrap(), &[4; 160]);
        assert_eq!(burst.reserved, FLOW_EXTRA);
        assert_eq!(counters.extended.load(Ordering::Relaxed), 5);
        assert_eq!(counters.delivery.all.overflow.load(Ordering::Relaxed), 1);
        drop(burst);
        assert_eq!(counters.reserved.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn closed_handoff_does_not_leave_a_reservation_or_replay_packets() {
        use lave_core::socks::SocksTarget;
        use lave_runtime::{UdpEgress, spawn_udp_session};
        use std::net::Ipv4Addr;
        let counters = Counters::default();
        let mut burst = fill_base(&counters);
        burst.push(&[1; 160]);
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let (done, closed) = tokio::sync::oneshot::channel();
        let sender = spawn_udp_session(
            SocksTarget::from_host_port("127.0.0.1", port).unwrap(),
            UdpEgress::Direct {
                dial_ip: Ipv4Addr::LOCALHOST.into(),
                port,
                tos: 0,
            },
            Some(vec![0; 65536]),
            std::sync::Arc::default(),
            |_| {},
            move || {
                let _ = done.send(());
            },
        );
        tokio::time::timeout(std::time::Duration::from_secs(2), closed)
            .await
            .unwrap()
            .unwrap();
        burst.flush(&sender);
        burst.flush(&sender);
        drop(burst);
        assert_eq!(counters.reserved.load(Ordering::Relaxed), 0);
        assert_eq!(
            counters.delivery.all.handoff.load(Ordering::Relaxed) as usize,
            BASE + 1
        );
        assert_eq!(counters.delivery.all.abandoned(), 0);
    }

    #[test]
    fn extended_packets_obey_both_caps_and_leave_the_base_available() {
        let counters = Counters::default();
        let mut queues: Vec<_> = (0..TOTAL_EXTRA / FLOW_EXTRA)
            .map(|_| {
                let mut burst = fill_base(&counters);
                for _ in 0..FLOW_EXTRA / 8192 {
                    burst.push(&[0; 8192]);
                }
                burst.push(&[0]);
                assert_eq!(burst.packets.len(), BASE + FLOW_EXTRA / 8192);
                assert_eq!(burst.reserved, FLOW_EXTRA);
                burst
            })
            .collect();
        assert_eq!(counters.reserved.load(Ordering::Relaxed), TOTAL_EXTRA);
        let mut next = fill_base(&counters);
        next.push(&[1]);
        assert_eq!(next.packets.len(), BASE);
        assert_eq!(
            counters.delivery.all.overflow.load(Ordering::Relaxed),
            queues.len() as u64 + 1
        );
        queues.pop();
        for _ in 0..LIMIT {
            next.push(&[2]);
        }
        assert_eq!(next.packets.len(), LIMIT);
        assert_eq!(next.reserved, (LIMIT - BASE) * MIN_CHARGE);
        drop(queues);
        drop(next);
        assert_eq!(counters.reserved.load(Ordering::Relaxed), 0);
        assert_eq!(
            counters.delivery.all.abandoned() as usize,
            TOTAL_EXTRA / FLOW_EXTRA * (BASE + FLOW_EXTRA / 8192) + LIMIT
        );
    }
}
