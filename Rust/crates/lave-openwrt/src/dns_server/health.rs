//! Track client-visible failures independently of lifetime telemetry. A cached
//! answer (including stale-while-revalidate) never clears a resolver incident.
use std::sync::Mutex;
use std::time::{Duration, Instant};

use lave_runtime::DnsPurpose;
use serde_json::{Value, json};

const QUIET: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
pub(super) enum Scope {
    Routing,
    Direct,
    DomesticV6,
}

impl From<DnsPurpose> for Scope {
    fn from(value: DnsPurpose) -> Self {
        match value {
            DnsPurpose::Direct => Self::Direct,
            DnsPurpose::Routing | DnsPurpose::ProxyServer => Self::Routing,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Path {
    last_failure: Option<Instant>,
    successes: u64,
    failures: u64,
}

impl Path {
    fn active(self, now: Instant) -> bool {
        self.last_failure
            .is_some_and(|last| self.successes == 0 || now.saturating_duration_since(last) < QUIET)
    }

    fn snapshot(self, now: Instant) -> Value {
        json!({
            "active": self.active(now),
            "failures": self.failures,
            "lastFailureAgeSecs": self.last_failure.map(|last| now.saturating_duration_since(last).as_secs()),
            "successesSinceFailure": self.successes,
        })
    }
}

#[derive(Clone, Copy, Default)]
struct State {
    paths: [Path; 3],
    qtypes: [u64; 5],
    overloaded: u64,
    filtered_v6: u64,
}

#[derive(Default)]
pub(crate) struct Health(Mutex<State>);

impl Health {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn failure(&self, scope: Scope, qtype: u16, overloaded: bool) {
        self.failure_at(scope, qtype, overloaded, Instant::now());
    }

    fn failure_at(&self, scope: Scope, qtype: u16, overloaded: bool, now: Instant) {
        let mut state = self.state();
        let path = &mut state.paths[scope as usize];
        path.failures += 1;
        path.last_failure = Some(now);
        path.successes = 0;
        state.overloaded += u64::from(overloaded);
        state.qtypes[match qtype {
            1 => 0,
            28 => 1,
            64 | 65 => 2,
            12 => 3,
            _ => 4,
        }] += 1;
    }

    pub(super) fn success(&self, scope: Scope) {
        let mut state = self.state();
        let path = &mut state.paths[scope as usize];
        if path.last_failure.is_some() {
            path.successes += 1;
        }
    }

    pub(super) fn filtered_v6(&self) {
        self.state().filtered_v6 += 1;
    }

    pub(crate) fn snapshot(&self) -> Value {
        self.snapshot_at(Instant::now())
    }

    fn snapshot_at(&self, now: Instant) -> Value {
        let state = *self.state();
        let [a, aaaa, service, ptr, other] = state.qtypes;
        let [routing, direct, domestic] = state.paths;
        json!({
            "active": state.paths.iter().any(|p| p.active(now)),
            "quietSecs": QUIET.as_secs(),
            "overloaded": state.overloaded,
            "domesticAaaaFallbacks": state.filtered_v6,
            "queryFailures": {"a":a, "aaaa":aaaa, "svcbHttps":service, "ptr":ptr, "other":other},
            "routing": routing.snapshot(now),
            "direct": direct.snapshot(now),
            "domesticV6": domestic.snapshot(now),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_server::ListenerCounters;

    #[test]
    fn requires_a_live_answer_on_each_failed_path_and_a_quiet_window() {
        let health = Health::default();
        let start = Instant::now();
        let active = |secs| health.snapshot_at(start + Duration::from_secs(secs))["active"] == true;
        assert!(!active(0));
        health.failure_at(Scope::Routing, 1, false, start);
        health.success(Scope::Direct);
        assert!(active(600));
        health.success(Scope::Routing);
        assert!(active(59));
        assert!(!active(60));
        health.failure_at(Scope::Routing, 65, false, start + QUIET);
        health.failure_at(Scope::Direct, 28, false, start + QUIET);
        health.success(Scope::Direct);
        assert!(active(120));
        health.success(Scope::Routing);
        assert!(!active(120));
        let snapshot = health.snapshot_at(start + QUIET + QUIET);
        assert_eq!(snapshot["routing"]["failures"], 2);
        assert_eq!(
            snapshot["queryFailures"],
            json!({"a":1,"aaaa":1,"svcbHttps":1,"ptr":0,"other":0})
        );
    }

    #[test]
    fn capacity_failures_count_once_and_ipv4_fallback_is_distinct() {
        let listener = ListenerCounters::default();
        listener.overloaded(Scope::DomesticV6, 28);
        listener.health.filtered_v6();
        let snapshot = listener.health.snapshot();
        assert_eq!(listener.totals.snapshot().errors, 1);
        assert_eq!(listener.error_breakdown()["other"], 1);
        assert_eq!(snapshot["active"], true);
        assert_eq!(snapshot["domesticAaaaFallbacks"], 1);
        assert_eq!(snapshot["overloaded"], 1);
        assert_eq!(snapshot["domesticV6"]["successesSinceFailure"], 0);
    }
}
