use super::super::{Idle, ROUTER_IDLE};
use super::*;
use crate::PoolPolicy;
use std::{
    cell::Cell,
    task::Poll,
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant as Clock, sleep},
};

async fn fixture(pool: &Pool) -> (Key, Idle, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    fixture_on(pool, &listener).await
}

async fn fixture_on(pool: &Pool, listener: &TcpListener) -> (Key, Idle, TcpStream) {
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (peer, _) = listener.accept().await.unwrap();
    let key = Key {
        node: Arc::from("fixture"),
        chain: None,
        peer: addr,
        tos: 0,
        epoch: pool.epoch(),
    };
    let idle = Idle {
        stream: Connection::Tcp(client),
        since: Instant::now(),
        wall: SystemTime::now(),
        ttl: ROUTER_IDLE,
    };
    (key, idle, peer)
}

fn miss(pool: &Pool, key: &Key) {
    assert!(
        pool.checkout(
            key.epoch,
            &key.node,
            key.peer.port(),
            key.tos,
            &[key.peer.ip()],
            key.chain.as_deref()
        )
        .is_none()
    );
}

fn publish_refill(pool: &Pool, id: u64, idle: Idle) {
    let mut state = pool.state();
    state
        .slots
        .iter_mut()
        .find(|s| s.id == id)
        .unwrap()
        .publish(idle);
}

async fn publish(pool: &Pool, key: &Key, idle: Idle) {
    sleep(Duration::from_millis(65)).await;
    let mut state = pool.state();
    let (id, _) = state.reserve(key);
    let slot = state.slots.iter_mut().find(|s| s.id == id).unwrap();
    slot.publish(idle);
}

async fn slow() -> Result<(), RuntimeError> {
    sleep(Duration::from_millis(1050)).await;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn checkout_missed_a_spare_ready_during_a_stalled_dial() {
    let pool = Arc::new(Pool::default());
    let (key, idle, mut peer) = fixture(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let hedges = Mutex::default();
    miss(&pool, &key);
    let attempts = Cell::new(0);
    let t = Clock::now();
    let dial = pool.race(
        &key,
        &budget,
        &hedges,
        || true,
        || {
            attempts.set(attempts.get() + 1);
            slow()
        },
    );
    let (result, ()) = tokio::join!(dial, publish(&pool, &key, idle));
    let Opened::Reused(Connection::Tcp(mut tcp)) = result.unwrap() else {
        panic!("expected a ready socket")
    };
    assert!((240..=242).contains(&t.elapsed().as_millis()));
    assert_eq!(attempts.get(), 1);
    assert_eq!(pool.idle_count(), 0);
    let stats = pool.snapshot();
    assert_eq!(pool.counters().0, 1);
    assert_eq!(pool.counters().1, 0);
    for k in ["hits", "stalls", "stallReuses"] {
        assert_eq!(stats[k], 1);
    }
    for k in ["misses", "stallRaces", "stallWins", "connecting"] {
        assert_eq!(stats[k], 0);
    }
    // Only the new owner sends the payload. No token was consumed for another dial.
    tcp.write_all(b"one").await.unwrap();
    tcp.shutdown().await.unwrap();
    let mut received = Vec::new();
    peer.read_to_end(&mut received).await.unwrap();
    assert_eq!(&received, b"one");
    assert!(pool.reserve_stall(&key, &budget, &hedges).is_some());
}

#[tokio::test(start_paused = true)]
async fn a_primary_ready_on_the_stall_poll_keeps_the_spare_in_the_pool() {
    let pool = Arc::new(Pool::default());
    let (key, idle, _peer) = fixture(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let hedges = Mutex::default();
    miss(&pool, &key);
    let ready = Cell::new(false);
    let dial = pool.race(
        &key,
        &budget,
        &hedges,
        || {
            ready.set(true);
            true
        },
        || {
            std::future::poll_fn(|_| {
                if ready.get() {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            })
        },
    );
    let (result, ()) = tokio::join!(dial, publish(&pool, &key, idle));
    assert!(matches!(result.unwrap(), Opened::Dialed(())));
    assert_eq!(pool.idle_count(), 1);
    assert_eq!(pool.snapshot()["stallReuses"], 0);
    assert_eq!(pool.snapshot()["hits"], 0);
    assert_eq!(pool.snapshot()["misses"], 1);
}

#[tokio::test(start_paused = true)]
async fn two_stalled_callers_cannot_claim_the_same_spare() {
    let pool = Arc::new(Pool::default());
    let (key, idle, _peer) = fixture(&pool).await;
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let hedges = Mutex::new(HedgeBudgetState {
        tokens: 0.0,
        ..Default::default()
    });
    miss(&pool, &key);
    miss(&pool, &key);
    let dial = || pool.race(&key, &budget, &hedges, || true, slow);
    let (a, b, ()) = tokio::join!(dial(), dial(), publish(&pool, &key, idle));
    let outcomes = [a.unwrap(), b.unwrap()];
    assert_eq!(
        outcomes
            .iter()
            .filter(|v| matches!(v, Opened::Reused(_)))
            .count(),
        1
    );
    let stats = pool.snapshot();
    assert_eq!(stats["stallReuses"], 1);
    assert_eq!(stats["stallRaces"], 0);
    assert_eq!(stats["hits"], 1);
    assert_eq!(stats["misses"], 1);
}

#[tokio::test(start_paused = true)]
async fn denied_or_changed_route_leaves_the_spare_to_its_owner() {
    for case in ["policy", "epoch", "tos", "address", "node", "chain", "port"] {
        let pool = Arc::new(Pool::default());
        let (key, idle, _peer) = fixture(&pool).await;
        let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
        let hedges = Mutex::new(HedgeBudgetState {
            tokens: 0.0,
            ..Default::default()
        });
        miss(&pool, &key);
        let dial = pool.race(&key, &budget, &hedges, || case != "policy", slow);
        let change = async {
            let mut other = key.clone();
            match case {
                "epoch" => {
                    pool.clear();
                    other.epoch = pool.epoch();
                }
                "tos" => other.tos = 16,
                "address" => other.peer.set_ip("127.0.0.2".parse().unwrap()),
                "node" => other.node = Arc::from("other"),
                "chain" => other.chain = Some(Arc::from("other")),
                "port" => other.peer.set_port(0),
                _ => {}
            }
            publish(&pool, &other, idle).await;
        };
        let (result, ()) = tokio::join!(dial, change);
        assert!(matches!(result.unwrap(), Opened::Dialed(())));
        assert_eq!(pool.idle_count(), 1, "{case}");
        let stats = pool.snapshot();
        assert_eq!(stats["stallReuses"], 0);
        assert_eq!(stats["misses"], 1);
    }
}

#[tokio::test(start_paused = true)]
async fn a_closed_spare_never_displaces_a_live_primary_or_bypasses_cooldown() {
    let pool = Arc::new(Pool::default());
    let (key, idle, mut peer) = fixture(&pool).await;
    peer.shutdown().await.unwrap();
    idle.stream.socket().readable().await.unwrap();
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    pool.state()
        .target(&key, budget.policy(), Instant::now(), false);
    let hedges = Mutex::default();
    miss(&pool, &key);
    let attempts = Cell::new(0);
    let dial = pool.race(
        &key,
        &budget,
        &hedges,
        || true,
        || {
            attempts.set(attempts.get() + 1);
            slow()
        },
    );
    let (got, ()) = tokio::join!(dial, publish(&pool, &key, idle));
    assert!(matches!(got.unwrap(), Opened::Dialed(())));
    assert_eq!(attempts.get(), 1);
    assert_eq!(pool.idle_count(), 0);
    let stats = pool.snapshot();
    assert_eq!(stats["discarded"], 1);
    assert_eq!(stats["hits"], 0);
    assert_eq!(stats["misses"], 1);
    assert_eq!(stats["stallRaces"], 0);
    assert_eq!(stats["stallReuses"], 0);
}

#[tokio::test(start_paused = true)]
async fn a_chain_can_take_a_pristine_parent_without_spending_another_handshake() {
    let pool = Arc::new(Pool::default());
    let (key, idle, _peer) = fixture(&pool).await;
    let chain = Key {
        chain: Some(Arc::from("fixed-exit")),
        ..key.clone()
    };
    let budget = AnyTlsSessionPool::with_policy(PoolPolicy::openwrt(), true);
    let hedges = Mutex::default();
    let _ = budget.try_acquire_handshake_budget(100);
    miss(&pool, &chain);
    let dial = pool.race(&chain, &budget, &hedges, || true, slow);
    let (got, ()) = tokio::join!(dial, publish(&pool, &key, idle));
    assert!(matches!(got.unwrap(), Opened::Reused(Connection::Tcp(_))));
    let stats = pool.snapshot();
    assert_eq!(stats["stallReuses"], 1);
    assert_eq!(stats["stallRaces"], 0);
    assert_eq!(stats["chainHits"], 0);
    assert_eq!(stats["hits"], 1);
}

mod observer;
mod overlap;
mod transfer;
