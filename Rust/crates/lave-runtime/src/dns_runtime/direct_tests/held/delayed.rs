//! Late consensus must not spend the sole exchange inside the same failure burst.
use super::*;

#[tokio::test(start_paused = true)]
async fn delayed_first_error_can_recover_shared_direct_questions() {
    for kind in [1, 28] {
        for times in [
            [150, 165, 192],
            [280, 305, 380],
            [335, 420, 460],
            [4, 177, 185],
        ] {
            let mut r = timed_race(kind, true, 2, 7, false, times).await;
            r.retry(690, 0).await;
            for job in r.jobs {
                assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
            }
            assert_eq!(r.dns.dot_stats().0, 6);
            assert_eq!(r.dns.upstream_recovery()["attempts"], 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn backoff_needs_three_live_callers_and_three_matching_replies_before_dispatch() {
    for (clients, preferred, code, times, due) in [
        (1, true, 2, [150, 165, 192], 350),
        (2, true, 2, [150, 165, 192], 350),
        (7, false, 2, [150, 165, 192], 350),
        (7, true, 5, [150, 165, 192], 350),
        (7, true, 5, [150, 165, 330], 350),
        (7, true, 2, [520, 547, 588], 720),
        (3, true, 2, [150, 165, 330], 690),
    ] {
        let mut r = timed_race(1, preferred, code, clients, false, times).await;
        r.retry(due, 0).await;
        for job in r.jobs {
            assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
        }
        let s = r.dns.upstream_recovery();
        assert_eq!(s["attempts"], 1);
        assert_eq!(s["staggeredServfail"]["attempts"], 0);
        assert_eq!(s["lateServfail"]["waits"], u64::from(due == 690));
        assert_eq!(s["lateServfail"]["recovered"], u64::from(due == 690));
    }
}

#[tokio::test(start_paused = true)]
async fn a_departure_during_backoff_keeps_the_normal_dispatch_and_io_deadline() {
    let mut r = timed_race(1, true, 2, 3, false, [150, 165, 328]).await;
    let job = r.jobs.pop().unwrap();
    job.abort();
    assert!(job.await.unwrap_err().is_cancelled());
    read(&mut r.first).await;
    assert!((350..366).contains(&r.start.elapsed().as_millis()));
    sleep_until(r.start + Duration::from_millis(646)).await;
    assert_eq!(r.dns.upstream_recovery()["failed"], 1);
    r.last_reply(707, 0).await;
    for job in r.jobs {
        assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn last_peer_during_backoff_or_hold_can_cancel_or_release_the_only_retry() {
    for end in [330, 515] {
        for code in [0, 2, 3] {
            let mut r = timed_race(28, true, 2, 3, false, [150, 165, 192]).await;
            r.last_reply(end, code).await;
            if code == 2 {
                r.retry(u128::from(end.max(350)), 0).await;
            }
            for job in r.jobs {
                assert_eq!(
                    job.await.unwrap().unwrap().rcode,
                    if code == 3 { 3 } else { 0 }
                );
            }
            let s = r.dns.upstream_recovery();
            assert_eq!(s["attempts"], u64::from(code == 2));
            assert_eq!(s["lateServfail"]["waits"], u64::from(end > 350));
            assert_eq!(
                s["lateServfail"]["attempts"],
                u64::from(end > 350 && code == 2)
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn late_hold_is_interruptible_and_spends_no_permit_before_dispatch() {
    for at in [330, 500, 715] {
        let r = timed_race(1, true, 2, 7, false, [150, 165, 192]).await;
        sleep_until(r.start + Duration::from_millis(at)).await;
        if at < 690 {
            let slots: Vec<_> = (0..4)
                .map(|_| r.dns.recovery.repair(Instant::now()).unwrap())
                .collect();
            drop(slots);
            for _ in 0..4 {
                assert!(r.dns.recovery.repair(Instant::now()).is_some());
            }
        }
        r.dns.clear_cache_sync();
        for job in r.jobs {
            assert!(
                timeout(Duration::from_millis(20), job)
                    .await
                    .unwrap()
                    .unwrap()
                    .is_err()
            );
        }
        assert!(r.dns.try_cached_reply(&r.q, DnsPurpose::Direct).is_none());
        let s = r.dns.upstream_recovery();
        assert_eq!(s["invalidatedLookups"], 1);
        assert_eq!(s["lateServfail"]["attempts"], u64::from(at > 690));
    }
}

#[tokio::test(start_paused = true)]
async fn a_silent_late_retry_does_not_cancel_the_original_or_extend_its_own_deadline() {
    let mut r = timed_race(1, true, 2, 7, false, [150, 165, 192]).await;
    read(&mut r.first).await;
    sleep_until(r.start + Duration::from_millis(950)).await;
    assert_eq!(r.dns.upstream_recovery()["failed"], 0);
    sleep_until(r.start + Duration::from_millis(985)).await;
    assert_eq!(r.dns.upstream_recovery()["failed"], 1);
    r.last_reply(1015, 0).await;
    for job in r.jobs {
        assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
    }
    assert_eq!(r.dns.dot_stats().0, 6);
}

#[tokio::test(start_paused = true)]
async fn late_consensus_keeps_the_ordinary_io_budget_for_a_slow_resolver() {
    let mut r = timed_race(1, true, 2, 7, false, [235, 270, 305]).await;
    let retry = read(&mut r.first).await;
    tokio::time::sleep(Duration::from_millis(235)).await;
    send(&mut r.first, &retry, 0).await;
    r.last_reply(1050, 2).await;
    for job in r.jobs {
        assert_eq!(job.await.unwrap().unwrap().addresses.len(), 1);
    }
    assert_eq!(r.dns.upstream_recovery()["lateServfail"]["recovered"], 1);
}
