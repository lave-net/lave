use super::*;

// Stop the synthetic clock after 4,096 completed 300ms buckets.
// An identical active bucket in each iteration isolates policy lookup
// from TCP/TLS scheduling, without spending 20 minutes filling the window.
#[test]
fn pool_history_latency() {
    use std::hint::black_box;
    let base = Instant::now();
    let mut tracker = PoolActivityTracker {
        started_at: base,
        ..PoolActivityTracker::default()
    };
    let policy = PoolPolicy::openwrt();
    for bucket in 0..4096 {
        let now = base + BURST_BUCKET_WINDOW * bucket;
        for _ in 0..=(bucket * 7 % 12) {
            tracker.record_flow(now);
        }
    }
    let now = base + BURST_BUCKET_WINDOW * 4096;
    tracker.record_flow(now);
    assert_eq!(tracker.history_30m.len(), 4096);
    let mut times = Vec::with_capacity(16_384);
    let start = Instant::now();
    for _ in 0..16_384 {
        let t = Instant::now();
        let w = black_box(&mut tracker).target_w(black_box(now), policy, policy.max_per_node);
        times.push(t.elapsed().as_nanos());
        assert_eq!(w, 11);
    }
    let elapsed = start.elapsed().as_micros();
    times.sort_unstable();
    let n = times.len();
    println!(
        "pool-history n={n} p50_ns={} p95_ns={} p99_ns={} elapsed_us={elapsed}",
        times[n / 2],
        times[n * 95 / 100],
        times[n * 99 / 100]
    );
}
