//! Epoch-scoped Direct-Promotion domain cache extracted during Tide WP0.
//!
//! Tracks domains previously discovered via IP-level (`GEOIP`/`IP-CIDR`) rules to resolve to
//! `DIRECT`. Staged here in WP0 without wiring into the live DNS/routing hot path; WP4 will
//! activate it with strict guards (encrypted domestic `DoT` resolution, all A records CN, and
//! explicit `GEOIP -> DIRECT` rule provenance).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Maximum dynamically learned direct-promoted domains kept in RAM for the active `config_epoch`.
pub const MAX_PROMOTED_DIRECT_DOMAINS: usize = 2048;

/// Bounded, `config_epoch`-scoped domain table for Direct-Promotion.
#[derive(Debug, Default)]
pub struct DirectPromotionCache {
    inner: StdMutex<(u64, HashMap<String, Instant>)>,
    promotions_total: AtomicU64,
}

impl DirectPromotionCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `domain` as direct-promoted for `config_epoch`.
    /// Rejects empty names, single-label hosts, and literal IP addresses.
    pub fn promote(&self, domain: &str, config_epoch: u64) {
        let lower = domain.trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty() || !lower.contains('.') || lower.parse::<IpAddr>().is_ok() {
            return;
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.0 != config_epoch {
            guard.0 = config_epoch;
            guard.1.clear();
        }
        if !guard.1.contains_key(&lower) {
            if guard.1.len() >= MAX_PROMOTED_DIRECT_DOMAINS
                && let Some(oldest) = guard
                    .1
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k.clone())
            {
                guard.1.remove(&oldest);
            }
            self.promotions_total.fetch_add(1, Ordering::Relaxed);
        }
        guard.1.insert(lower, Instant::now());
    }

    /// Returns `true` iff `domain` is promoted under the current `config_epoch`.
    pub fn is_promoted(&self, domain: &str, config_epoch: u64) -> bool {
        let lower = domain.trim_end_matches('.').to_ascii_lowercase();
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.0 == config_epoch && guard.1.contains_key(&lower)
    }

    /// Clears all promotions and advances to `next_epoch`.
    pub fn clear(&self, next_epoch: u64) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.0 = next_epoch;
        guard.1.clear();
    }

    /// Current number of active promoted domains for `config_epoch`.
    pub fn len_for(&self, config_epoch: u64) -> usize {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.0 == config_epoch {
            guard.1.len()
        } else {
            0
        }
    }

    /// Total promotion count observed over the lifetime of this cache.
    pub fn promotions_total(&self) -> u64 {
        self.promotions_total.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_promotion_normalizes_and_scopes_by_epoch() {
        let cache = DirectPromotionCache::new();
        cache.promote("WWW.EXAMPLE.CN.", 1);
        assert!(cache.is_promoted("www.example.cn", 1));
        assert!(!cache.is_promoted("www.example.cn", 2));
        assert_eq!(cache.len_for(1), 1);
        assert_eq!(cache.len_for(2), 0);
        assert_eq!(cache.promotions_total(), 1);

        // Literal IPs and single-label hostnames are ignored.
        cache.promote("223.5.5.5", 1);
        cache.promote("localhost", 1);
        assert_eq!(cache.len_for(1), 1);

        cache.clear(2);
        assert!(!cache.is_promoted("www.example.cn", 1));
        assert_eq!(cache.len_for(2), 0);
    }
}
