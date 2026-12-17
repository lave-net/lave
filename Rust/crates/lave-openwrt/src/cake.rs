//! WP6 Load Latency Guard (负载延迟守护): adaptive CAKE egress & IFB+`act_ctinfo` ingress shaper.
//!
//! Architecture:
//! - **Phase A (`tide_cake`)**: Attaches CAKE (`diffserv4 nat ack-filter`) on the router's WAN
//!   egress interface at `95%` of uplink capacity (manual UCI value or 7-day rolling max of
//!   sustained 5-second WAN TX rate). **When capacity is unknown, NEVER shapes and NEVER guesses.**
//! - **Dual-gated adaptive rate control**:
//!   1. *TX Load Gate*: reads WAN sysfs `tx_bytes`; only permits congestion cuts when current
//!      WAN TX rate exceeds `65%` of the active shaping ceiling (immune to remote airport slowdowns!).
//!   2. *Bufferbloat Signal*: samples kernel `TCP_INFO.tcpi_rtt` from the persistent WP4 domestic
//!      `DoT` connection (`223.5.5.5#dns.alidns.com`) relative to its idle baseline.
//!   3. *Action*: RTT inflation `> 15 ms` sustained for `2 s` cuts rate by `10%`; once inflation
//!      clears (`< 8 ms`, with `[8, 15] ms` deadband to avoid oscillation), recovers `+2% / s` up
//!      to nominal (`95%` of capacity, never exceeding configured capacity).
//! - **Phase B (`tide_cake_ingress`)**: Mirrors WAN ingress through `ifb4lave` with
//!   `act_ctinfo dscp 0xfc000000 0x02000000` (disjoint from `0x161`/`0x162` marks) into CAKE
//!   (`diffserv4 nat ingress`). Detects `fw4` software/hardware flow offloading conflicts and
//!   surfaces explicit warnings for logs and `LuCI`.
//! - **Zero-residue teardown**: Disabling switches or stopping the daemon completely removes the
//!   WAN root/ingress qdiscs and deletes `ifb4lave`.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use lave_runtime::TunnelRouter;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::RouterConfig;

/// Dedicated IFB interface name for WP6 Phase B ingress shaping (disjoint from testbed `ifb901`).
pub const CAKE_IFB_DEV: &str = "ifb4lave";
/// `act_ctinfo` DSCP mask in top 6 bits of `ct mark` (completely disjoint from `0x161`/`0x162`).
pub const CTINFO_DSCP_MASK: &str = "0xfc000000";
/// `act_ctinfo` valid-bit mask at bit 25 of `ct mark`.
pub const CTINFO_STATE_MASK: &str = "0x02000000";

const SEVEN_DAYS_HOURS: u64 = 7 * 24;
const SUSTAINED_WINDOW_SECS: f64 = 5.0;
const SUSTAINED_MIN_ELAPSED_SECS: f64 = 4.5;
/// Minimum sustained 5s rate (`5 Mbps`) before auto-learning treats capacity as known when
/// unloaded, preventing idle background chatter from locking in a tiny cap.
const AUTO_MIN_CAPACITY_KBPS: u32 = 5_000;
/// Lower floor (`1 Mbps`) accepted only if RTT inflation (`>= 10 ms`) proves real saturation on
/// a slow ADSL/cellular uplink.
const AUTO_CONGESTED_MIN_CAPACITY_KBPS: u32 = 1_000;
const MIN_MANUAL_KBPS: u32 = 500;
const MAX_CAPACITY_KBPS: u32 = 10_000_000;

/// Nominal egress CAKE shaping fraction (`95%` of uplink capacity).
pub const NOMINAL_RATE_PCT: u64 = 95;
/// Nominal ingress CAKE shaping fraction (`88%` of downlink capacity) to provide headroom for
/// draining an unmanaged upstream ISP FIFO behind `ifb4lave`.
pub const INGRESS_NOMINAL_RATE_PCT: u64 = 88;
/// Minimum ratio of the lowest 1-second interval rate to the 5-second mean (`75%`) required to
/// qualify as a genuine sustained 5-second plateau (prevents idle ramp-in seconds from locking a
/// half-speed capacity estimate).
const SUSTAINED_MIN_STEADY_RATIO: f64 = 0.75;
/// Load gate threshold (`65%` of current shaping limit) before RTT inflation may trigger a cut.
pub const LOAD_GATE_RATIO: f64 = 0.65;
/// RTT inflation threshold above idle baseline (`15 ms`) that indicates home-WAN bufferbloat.
pub const RTT_INFLATION_CUT_MS: f64 = 15.0;
/// RTT inflation recovery threshold (`< 8 ms`; `[8, 15] ms` is a hold deadband preventing sawtooth).
pub const RTT_INFLATION_RECOVER_MS: f64 = 8.0;
/// Continuous duration (`2 s`) of `> 15 ms` inflation required before cutting `-10%`.
pub const RTT_INFLATION_SUSTAIN_SECS: f64 = 2.0;
/// Downward step multiplier (`-10%`).
pub const CUT_MULTIPLIER: f64 = 0.90;
/// Upward recovery multiplier per second (`+2%/s`).
pub const RECOVER_MULTIPLIER_PER_SEC: f64 = 1.02;
/// Floor fraction (`20%` of capacity) so adaptive cuts never stall a connection to zero.
const MIN_SHAPED_FRACTION: f64 = 0.20;
/// Idle baseline refresh interval when WAN is below the load gate.
const IDLE_PROBE_INTERVAL: Duration = Duration::from_secs(15);

/// Persisted 7-day hourly peak table for auto-observed WAN capacity.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedCapacity {
    wan_iface: String,
    up_hourly_kbps: Vec<(u64, u32)>,
    down_hourly_kbps: Vec<(u64, u32)>,
}

/// Tracks 5-second sustained TX/RX rates and retains the 7-day rolling peak per direction.
#[derive(Debug)]
pub struct CapacityTracker {
    last_sample: Option<(Instant, u64, u64)>,
    /// Recent per-interval observations `(end_time, dt_secs, tx_kbps, rx_kbps)` spanning ~6 s.
    intervals: VecDeque<(Instant, f64, f64, f64)>,
    up_hourly_kbps: Vec<(u64, u32)>,
    down_hourly_kbps: Vec<(u64, u32)>,
    last_tx_kbps: f64,
    last_rx_kbps: f64,
    last_sustained_up_kbps: u32,
    last_sustained_down_kbps: u32,
    persist_path: Option<PathBuf>,
    wan_iface: String,
    dirty: bool,
    last_saved: Instant,
}

impl CapacityTracker {
    #[must_use]
    pub fn new(wan_iface: String, persist_path: Option<PathBuf>) -> Self {
        let mut tracker = Self {
            last_sample: None,
            intervals: VecDeque::with_capacity(8),
            up_hourly_kbps: Vec::new(),
            down_hourly_kbps: Vec::new(),
            last_tx_kbps: 0.0,
            last_rx_kbps: 0.0,
            last_sustained_up_kbps: 0,
            last_sustained_down_kbps: 0,
            persist_path,
            wan_iface,
            dirty: false,
            last_saved: Instant::now(),
        };
        tracker.load_persisted();
        tracker
    }

    fn current_epoch_hour() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() / 3600)
    }

    fn load_persisted(&mut self) {
        let Some(ref path) = self.persist_path else {
            return;
        };
        let Ok(bytes) = std::fs::read(path) else {
            return;
        };
        let Ok(doc) = serde_json::from_slice::<PersistedCapacity>(&bytes) else {
            return;
        };
        if !doc.wan_iface.is_empty() && doc.wan_iface != self.wan_iface {
            return;
        }
        let now_h = Self::current_epoch_hour();
        let cutoff = now_h.saturating_sub(SEVEN_DAYS_HOURS);
        self.up_hourly_kbps = doc
            .up_hourly_kbps
            .into_iter()
            .filter(|&(h, v)| h >= cutoff && v > 0)
            .collect();
        self.down_hourly_kbps = doc
            .down_hourly_kbps
            .into_iter()
            .filter(|&(h, v)| h >= cutoff && v > 0)
            .collect();
    }

    fn maybe_persist(&mut self, force: bool) {
        let Some(ref path) = self.persist_path else {
            return;
        };
        if !self.dirty {
            return;
        }
        if !force && self.last_saved.elapsed() < Duration::from_secs(300) {
            return;
        }
        let doc = PersistedCapacity {
            wan_iface: self.wan_iface.clone(),
            up_hourly_kbps: self.up_hourly_kbps.clone(),
            down_hourly_kbps: self.down_hourly_kbps.clone(),
        };
        if let Ok(bytes) = serde_json::to_vec_pretty(&doc) {
            if let Err(e) = crate::api::write_atomic(path, &bytes) {
                eprintln!(
                    "laved: warning: failed to persist CAKE capacity {}: {e}",
                    path.display()
                );
            } else {
                self.dirty = false;
                self.last_saved = Instant::now();
            }
        }
    }

    fn record_peak(buckets: &mut Vec<(u64, u32)>, epoch_hour: u64, kbps: u32) -> bool {
        let cutoff = epoch_hour.saturating_sub(SEVEN_DAYS_HOURS);
        buckets.retain(|&(h, _)| h >= cutoff);
        if let Some((_, val)) = buckets.iter_mut().find(|(h, _)| *h == epoch_hour) {
            if kbps > *val {
                let significant = kbps >= val.saturating_add((*val / 20).max(250));
                *val = kbps;
                return significant;
            }
            return false;
        }
        buckets.push((epoch_hour, kbps));
        true
    }

    /// Feeds one monotonic `(now, tx_bytes, rx_bytes)` observation and optional current RTT
    /// inflation (ms). Returns `(instant_tx_kbps, instant_rx_kbps)`.
    pub fn observe(
        &mut self,
        now: Instant,
        epoch_hour: u64,
        tx_bytes: u64,
        rx_bytes: u64,
        rtt_inflation_ms: Option<f64>,
    ) -> (f64, f64) {
        if let Some((prev_t, prev_tx, prev_rx)) = self.last_sample {
            let dt = now.saturating_duration_since(prev_t).as_secs_f64();
            if (0.05..=5.0).contains(&dt) && tx_bytes >= prev_tx && rx_bytes >= prev_rx {
                #[allow(clippy::cast_precision_loss)]
                let tx_kbps = ((tx_bytes - prev_tx) as f64 * 8.0) / (dt * 1000.0);
                #[allow(clippy::cast_precision_loss)]
                let rx_kbps = ((rx_bytes - prev_rx) as f64 * 8.0) / (dt * 1000.0);
                self.last_tx_kbps = tx_kbps;
                self.last_rx_kbps = rx_kbps;
                self.intervals.push_back((now, dt, tx_kbps, rx_kbps));
            } else if tx_bytes < prev_tx || rx_bytes < prev_rx || dt > 5.0 {
                // Interface counter reset (e.g. PPPoE redial) or long scheduling stall.
                self.intervals.clear();
                self.last_tx_kbps = 0.0;
                self.last_rx_kbps = 0.0;
            }
        }
        self.last_sample = Some((now, tx_bytes, rx_bytes));

        while self.intervals.len() > 4 {
            let total_dt: f64 = self.intervals.iter().map(|(_, dt, _, _)| *dt).sum();
            let oldest_dt = self.intervals.front().map_or(0.0, |(_, dt, _, _)| *dt);
            if total_dt - oldest_dt >= SUSTAINED_WINDOW_SECS {
                self.intervals.pop_front();
            } else {
                break;
            }
        }

        // Require a genuine 5-second steady plateau: >= 4 intervals spanning >= 4.5 s where EVERY
        // individual interval rate stays >= 75% of the 5-second average (rejects idle ramp-in
        // windows such as [0, 0, 0, 50, 50] Mbps that would otherwise lock in half-speed).
        let span: f64 = self.intervals.iter().map(|(_, dt, _, _)| *dt).sum();
        if self.intervals.len() >= 4 && span >= SUSTAINED_MIN_ELAPSED_SECS {
            let mut tx_weighted = 0.0;
            let mut rx_weighted = 0.0;
            let mut tx_min = f64::INFINITY;
            let mut rx_min = f64::INFINITY;
            for &(_, dt, tx_r, rx_r) in &self.intervals {
                tx_weighted += tx_r * dt;
                rx_weighted += rx_r * dt;
                tx_min = tx_min.min(tx_r);
                rx_min = rx_min.min(rx_r);
            }
            let up_avg = (tx_weighted / span).clamp(0.0, f64::from(MAX_CAPACITY_KBPS));
            let down_avg = (rx_weighted / span).clamp(0.0, f64::from(MAX_CAPACITY_KBPS));
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let up_5s = up_avg.round() as u32;
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let down_5s = down_avg.round() as u32;
            self.last_sustained_up_kbps = up_5s;
            self.last_sustained_down_kbps = down_5s;

            let congested = rtt_inflation_ms.is_some_and(|d| d >= 10.0);
            let min_thresh = f64::from(if congested {
                AUTO_CONGESTED_MIN_CAPACITY_KBPS
            } else {
                AUTO_MIN_CAPACITY_KBPS
            });
            let up_steady = up_avg >= min_thresh
                && tx_min >= (up_avg * SUSTAINED_MIN_STEADY_RATIO).max(min_thresh);
            let down_steady = down_avg >= min_thresh
                && rx_min >= (down_avg * SUSTAINED_MIN_STEADY_RATIO).max(min_thresh);

            let mut significant = false;
            if up_steady && Self::record_peak(&mut self.up_hourly_kbps, epoch_hour, up_5s) {
                significant = true;
            }
            if down_steady && Self::record_peak(&mut self.down_hourly_kbps, epoch_hour, down_5s) {
                significant = true;
            }
            if significant {
                self.dirty = true;
                self.maybe_persist(true);
            } else {
                self.maybe_persist(false);
            }
        }

        (self.last_tx_kbps, self.last_rx_kbps)
    }

    #[must_use]
    pub fn auto_up_capacity_kbps(&self, epoch_hour: u64) -> Option<u32> {
        let cutoff = epoch_hour.saturating_sub(SEVEN_DAYS_HOURS);
        self.up_hourly_kbps
            .iter()
            .filter(|&&(h, _)| h >= cutoff)
            .map(|&(_, v)| v)
            .max()
            .filter(|&v| v >= AUTO_CONGESTED_MIN_CAPACITY_KBPS)
    }

    #[must_use]
    pub fn auto_down_capacity_kbps(&self, epoch_hour: u64) -> Option<u32> {
        let cutoff = epoch_hour.saturating_sub(SEVEN_DAYS_HOURS);
        self.down_hourly_kbps
            .iter()
            .filter(|&&(h, _)| h >= cutoff)
            .map(|&(_, v)| v)
            .max()
            .filter(|&v| v >= AUTO_CONGESTED_MIN_CAPACITY_KBPS)
    }
}

/// Converts an optional manual Mbps value into validated `kbit/s` (`None` if unset or `<= 0`).
#[must_use]
pub fn manual_mbps_to_kbps(mbps: Option<f64>) -> Option<u32> {
    let val = mbps?;
    if !val.is_finite() || val <= 0.0 {
        return None;
    }
    let kbps = (val * 1000.0).round();
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Some(kbps.clamp(f64::from(MIN_MANUAL_KBPS), f64::from(MAX_CAPACITY_KBPS)) as u32)
}

/// Computes the nominal CAKE shaping ceiling (`pct%` of capacity, strictly `<= capacity`).
#[must_use]
pub fn nominal_rate_kbps_with_pct(capacity_kbps: u32, pct: u64) -> u32 {
    let scaled = (u64::from(capacity_kbps) * pct.min(100)) / 100;
    u32::try_from(scaled)
        .unwrap_or(capacity_kbps)
        .max(MIN_MANUAL_KBPS)
        .min(capacity_kbps)
}

/// Computes the nominal egress CAKE shaping ceiling (`95%` of capacity, strictly `<= capacity`).
#[must_use]
pub fn nominal_rate_kbps(capacity_kbps: u32) -> u32 {
    nominal_rate_kbps_with_pct(capacity_kbps, NOMINAL_RATE_PCT)
}

/// Computes the nominal ingress CAKE shaping ceiling (`88%` of capacity, strictly `<= capacity`).
#[must_use]
pub fn nominal_ingress_rate_kbps(capacity_kbps: u32) -> u32 {
    nominal_rate_kbps_with_pct(capacity_kbps, INGRESS_NOMINAL_RATE_PCT)
}

/// Pure, deterministic adaptive rate state machine for a single direction (egress or ingress).
#[derive(Debug, Clone)]
pub struct AdaptiveRateState {
    nominal_pct: u64,
    capacity_kbps: u32,
    nominal_kbps: u32,
    current_kbps: u32,
    min_kbps: u32,
    sustained_high_rtt_secs: f64,
    cuts_total: u64,
    recoveries_total: u64,
    gate_blocked_total: u64,
    rate_history_kbps: VecDeque<u32>,
}

/// Outcome of one adaptive control tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdaptiveAction {
    Hold,
    Cut { from_kbps: u32, to_kbps: u32 },
    Recover { from_kbps: u32, to_kbps: u32 },
}

impl AdaptiveRateState {
    #[must_use]
    pub fn new(capacity_kbps: u32) -> Self {
        Self::new_with_nominal_pct(capacity_kbps, NOMINAL_RATE_PCT)
    }

    #[must_use]
    pub fn new_with_nominal_pct(capacity_kbps: u32, nominal_pct: u64) -> Self {
        let nominal = nominal_rate_kbps_with_pct(capacity_kbps, nominal_pct);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let min_kbps = ((f64::from(capacity_kbps) * MIN_SHAPED_FRACTION).round() as u32)
            .max(MIN_MANUAL_KBPS)
            .min(nominal);
        Self {
            nominal_pct,
            capacity_kbps,
            nominal_kbps: nominal,
            current_kbps: nominal,
            min_kbps,
            sustained_high_rtt_secs: 0.0,
            cuts_total: 0,
            recoveries_total: 0,
            gate_blocked_total: 0,
            rate_history_kbps: VecDeque::with_capacity(600),
        }
    }

    pub fn update_capacity(&mut self, capacity_kbps: u32) -> bool {
        if capacity_kbps == self.capacity_kbps {
            return false;
        }
        let nominal = nominal_rate_kbps_with_pct(capacity_kbps, self.nominal_pct);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let min_kbps = ((f64::from(capacity_kbps) * MIN_SHAPED_FRACTION).round() as u32)
            .max(MIN_MANUAL_KBPS)
            .min(nominal);
        let prev = self.current_kbps;
        self.capacity_kbps = capacity_kbps;
        self.nominal_kbps = nominal;
        self.min_kbps = min_kbps;
        if capacity_kbps > prev && self.current_kbps == prev {
            self.current_kbps = nominal;
        } else {
            self.current_kbps = self.current_kbps.clamp(min_kbps, nominal);
        }
        self.current_kbps != prev
    }

    #[must_use]
    pub const fn current_kbps(&self) -> u32 {
        self.current_kbps
    }

    #[must_use]
    pub const fn nominal_kbps(&self) -> u32 {
        self.nominal_kbps
    }

    #[must_use]
    pub const fn capacity_kbps(&self) -> u32 {
        self.capacity_kbps
    }

    #[must_use]
    pub const fn cuts_total(&self) -> u64 {
        self.cuts_total
    }

    #[must_use]
    pub const fn recoveries_total(&self) -> u64 {
        self.recoveries_total
    }

    #[must_use]
    pub const fn gate_blocked_total(&self) -> u64 {
        self.gate_blocked_total
    }

    /// Standard deviation of shaping rate relative to nominal (in percentage points) over the
    /// recent history window (up to 600 samples = 10 minutes at 1 Hz).
    #[must_use]
    pub fn rate_stddev_pct(&self) -> f64 {
        if self.rate_history_kbps.len() < 2 || self.nominal_kbps == 0 {
            return 0.0;
        }
        #[allow(clippy::cast_precision_loss)]
        let n = self.rate_history_kbps.len() as f64;
        let norm = f64::from(self.nominal_kbps);
        let mean = self
            .rate_history_kbps
            .iter()
            .map(|&r| f64::from(r) * 100.0 / norm)
            .sum::<f64>()
            / n;
        let var = self
            .rate_history_kbps
            .iter()
            .map(|&r| {
                let pct = f64::from(r) * 100.0 / norm;
                let d = pct - mean;
                d * d
            })
            .sum::<f64>()
            / n;
        var.sqrt()
    }

    fn record_history(&mut self) {
        if self.rate_history_kbps.len() >= 600 {
            self.rate_history_kbps.pop_front();
        }
        self.rate_history_kbps.push_back(self.current_kbps);
    }

    /// Executes one control tick (`dt_secs`, observed WAN rate in kbps, optional RTT inflation in ms).
    ///
    /// - Enforces the `65%` load gate: if `observed_rate_kbps <= 0.65 * current_kbps`, congestion
    ///   cutting is strictly blocked (preventing remote airport stalls from throttling home WAN).
    /// - When loaded (`> 65%`) and `rtt_inflation_ms > 15.0` continuously for `>= 2.0 s`, cuts
    ///   `-10%` and resets the sustain timer.
    /// - When healthy (`rtt_inflation_ms < 8.0` or unloaded), recovers `+2% / s` up to
    ///   `nominal_kbps` (`95%` of capacity, never exceeding configured capacity).
    pub fn tick(
        &mut self,
        dt_secs: f64,
        observed_rate_kbps: f64,
        rtt_inflation_ms: Option<f64>,
    ) -> AdaptiveAction {
        let dt = dt_secs.clamp(0.1, 5.0);
        let load_gate_kbps = f64::from(self.current_kbps) * LOAD_GATE_RATIO;
        let gate_open = observed_rate_kbps > load_gate_kbps;

        let action = if !gate_open {
            if rtt_inflation_ms.is_some_and(|d| d > RTT_INFLATION_CUT_MS) {
                self.gate_blocked_total = self.gate_blocked_total.saturating_add(1);
            }
            self.sustained_high_rtt_secs = 0.0;
            self.recover_step(dt)
        } else if let Some(inflation) = rtt_inflation_ms {
            if inflation > RTT_INFLATION_CUT_MS {
                self.sustained_high_rtt_secs += dt;
                if self.sustained_high_rtt_secs >= RTT_INFLATION_SUSTAIN_SECS {
                    self.sustained_high_rtt_secs = 0.0;
                    let from = self.current_kbps;
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let next = ((f64::from(from) * CUT_MULTIPLIER).round() as u32)
                        .clamp(self.min_kbps, self.nominal_kbps);
                    if next < from {
                        self.current_kbps = next;
                        self.cuts_total = self.cuts_total.saturating_add(1);
                        AdaptiveAction::Cut {
                            from_kbps: from,
                            to_kbps: next,
                        }
                    } else {
                        AdaptiveAction::Hold
                    }
                } else {
                    AdaptiveAction::Hold
                }
            } else {
                self.sustained_high_rtt_secs = 0.0;
                if inflation < RTT_INFLATION_RECOVER_MS {
                    self.recover_step(dt)
                } else {
                    // Deadband [8 ms, 15 ms]: hold steady to eliminate oscillation.
                    AdaptiveAction::Hold
                }
            }
        } else {
            self.sustained_high_rtt_secs = 0.0;
            AdaptiveAction::Hold
        };

        self.record_history();
        action
    }

    fn recover_step(&mut self, dt_secs: f64) -> AdaptiveAction {
        if self.current_kbps >= self.nominal_kbps {
            return AdaptiveAction::Hold;
        }
        let from = self.current_kbps;
        let factor = RECOVER_MULTIPLIER_PER_SEC.powf(dt_secs);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let next = ((f64::from(from) * factor).ceil() as u32).min(self.nominal_kbps);
        if next > from {
            self.current_kbps = next;
            self.recoveries_total = self.recoveries_total.saturating_add(1);
            AdaptiveAction::Recover {
                from_kbps: from,
                to_kbps: next,
            }
        } else {
            AdaptiveAction::Hold
        }
    }
}

/// Tracks the idle baseline RTT (in microseconds) of the persistent `223.5.5.5` `DoT` socket.
#[derive(Debug, Default)]
pub struct IdleRttBaseline {
    samples_us: VecDeque<u32>,
    baseline_us: Option<u32>,
    last_rtt: Option<u32>,
}

impl IdleRttBaseline {
    pub fn observe_idle(&mut self, rtt_us: u32, min_rtt_us: u32) {
        if rtt_us == 0 {
            return;
        }
        let sample = if min_rtt_us > 0 && min_rtt_us <= rtt_us {
            // Anchor lightly toward min_rtt when fresh so transient jitter does not raise baseline.
            rtt_us.min(min_rtt_us.saturating_add(10_000))
        } else {
            rtt_us
        };
        if self.samples_us.len() >= 16 {
            self.samples_us.pop_front();
        }
        self.samples_us.push_back(sample);
        let mut sorted: Vec<u32> = self.samples_us.iter().copied().collect();
        sorted.sort_unstable();
        // 25th percentile idle RTT resists isolated spikes while tracking genuine ISP route changes.
        let idx = sorted.len() / 4;
        self.baseline_us = Some(sorted[idx]);
    }

    #[must_use]
    pub const fn baseline_us(&self) -> Option<u32> {
        self.baseline_us
    }

    #[must_use]
    pub fn inflation_ms(&self, current_rtt_us: u32) -> Option<f64> {
        let base = self.baseline_us?;
        if current_rtt_us == 0 {
            return None;
        }
        Some(f64::from(current_rtt_us.saturating_sub(base)) / 1000.0)
    }

    /// Updates the previous `tcpi_rtt` sample and returns `true` when kernel SRTT is rapidly
    /// decaying (`<= 92%` of the previous tick). Linux's RFC 6298 `tcpi_rtt` decays by `7/8`
    /// (`-12.5%`) per ACK even after an upstream queue has completely drained; pausing further
    /// downward cuts during active decay eliminates SRTT-lag over-cutting.
    pub fn observe_rtt_draining(&mut self, current_rtt_us: u32) -> bool {
        if current_rtt_us == 0 {
            return false;
        }
        let draining = self
            .last_rtt
            .is_some_and(|prev| u64::from(current_rtt_us) * 100 <= u64::from(prev) * 92);
        self.last_rtt = Some(current_rtt_us);
        draining
    }
}

/// Live WP6 status snapshot surfaced by `/api/v1/telemetry`, `/api/v1/doctor`, and `LuCI`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CakeStatusSnapshot {
    pub enabled: bool,
    pub ingress_enabled: bool,
    pub wan_iface: Option<String>,
    pub ifb_iface: String,
    pub deps_ok: bool,
    pub egress_active: bool,
    pub ingress_active: bool,
    pub egress_reason: String,
    pub ingress_reason: String,
    pub up_capacity_source: &'static str,
    pub down_capacity_source: &'static str,
    pub up_capacity_kbps: Option<u32>,
    pub down_capacity_kbps: Option<u32>,
    pub egress_rate_kbps: Option<u32>,
    pub ingress_rate_kbps: Option<u32>,
    pub tx_rate_kbps: f64,
    pub rx_rate_kbps: f64,
    pub dot_baseline_rtt_ms: Option<f64>,
    pub dot_current_rtt_ms: Option<f64>,
    pub dot_inflation_ms: Option<f64>,
    pub egress_cuts: u64,
    pub egress_recoveries: u64,
    pub gate_blocked: u64,
    pub rate_stddev_pct: f64,
    pub proxy_cs4_marked: u64,
    pub proxy_cs1_demoted: u64,
    pub flow_offloading_conflict: bool,
    pub flow_offloading_mode: Option<String>,
    pub warning: Option<String>,
}

/// Live background controller managing CAKE qdiscs, 7-day auto-capacity observation, and adaptive
/// RTT-inflation control on `OpenWrt`.
pub struct CakeController {
    snapshot: Arc<Mutex<CakeStatusSnapshot>>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    wan_iface: Option<String>,
}

impl std::fmt::Debug for CakeController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CakeController")
            .field("wan_iface", &self.wan_iface)
            .finish_non_exhaustive()
    }
}

impl CakeController {
    /// Starts the WP6 controller (or tears down any residual CAKE/IFB state when both switches are off).
    #[must_use]
    pub fn start(
        cfg: &RouterConfig,
        router_holder: Arc<ArcSwap<TunnelRouter>>,
        intercept: Arc<AtomicBool>,
    ) -> Self {
        let wan_iface = resolve_wan_interface(cfg.outbound_interface.as_deref());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        if !cfg.tide_cake && !cfg.tide_cake_ingress {
            if let Some(ref wan) = wan_iface {
                sys::teardown_egress(wan);
                sys::teardown_ingress(wan);
            }
            let snap = CakeStatusSnapshot {
                enabled: false,
                ingress_enabled: false,
                wan_iface: wan_iface.clone(),
                ifb_iface: CAKE_IFB_DEV.to_owned(),
                deps_ok: sys::check_cake_deps(false).is_ok(),
                egress_reason: "disabled".to_owned(),
                ingress_reason: "disabled".to_owned(),
                up_capacity_source: "none",
                down_capacity_source: "none",
                ..CakeStatusSnapshot::default()
            };
            return Self {
                snapshot: Arc::new(Mutex::new(snap)),
                shutdown_tx,
                task: None,
                wan_iface,
            };
        }

        let initial_snap = CakeStatusSnapshot {
            enabled: cfg.tide_cake,
            ingress_enabled: cfg.tide_cake_ingress,
            wan_iface: wan_iface.clone(),
            ifb_iface: CAKE_IFB_DEV.to_owned(),
            egress_reason: if cfg.tide_cake {
                "initializing".to_owned()
            } else {
                "disabled".to_owned()
            },
            ingress_reason: if cfg.tide_cake_ingress {
                "initializing".to_owned()
            } else {
                "disabled".to_owned()
            },
            up_capacity_source: "unknown",
            down_capacity_source: "unknown",
            ..CakeStatusSnapshot::default()
        };
        let snapshot = Arc::new(Mutex::new(initial_snap));
        let persist_path = cfg.state_dir().map(|d| d.join("cake-capacity.json"));

        let cfg_clone = CakeRunConfig {
            egress_enabled: cfg.tide_cake,
            ingress_enabled: cfg.tide_cake_ingress,
            manual_up_kbps: manual_mbps_to_kbps(cfg.tide_cake_up_mbps),
            manual_down_kbps: manual_mbps_to_kbps(cfg.tide_cake_down_mbps),
            wan_iface: wan_iface.clone(),
            persist_path,
        };
        let snap_ref = Arc::clone(&snapshot);
        let task = tokio::spawn(async move {
            run_cake_loop(cfg_clone, router_holder, intercept, snap_ref, shutdown_rx).await;
        });

        Self {
            snapshot,
            shutdown_tx,
            task: Some(task),
            wan_iface,
        }
    }

    pub fn snapshot_handle(&self) -> impl Fn() -> CakeStatusSnapshot + Send + Sync + 'static {
        let snap = Arc::clone(&self.snapshot);
        move || {
            let mut s = snap
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let (cs4, cs1) = lave_runtime::tide_cake_dscp_stats();
            s.proxy_cs4_marked = cs4;
            s.proxy_cs1_demoted = cs1;
            s
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> CakeStatusSnapshot {
        (self.snapshot_handle())()
    }

    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        if let Some(ref wan) = self.wan_iface {
            sys::teardown_egress(wan);
            sys::teardown_ingress(wan);
        }
    }
}

impl Drop for CakeController {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

struct CakeRunConfig {
    egress_enabled: bool,
    ingress_enabled: bool,
    manual_up_kbps: Option<u32>,
    manual_down_kbps: Option<u32>,
    wan_iface: Option<String>,
    persist_path: Option<PathBuf>,
}

#[allow(clippy::too_many_lines)]
async fn run_cake_loop(
    cfg: CakeRunConfig,
    router_holder: Arc<ArcSwap<TunnelRouter>>,
    intercept: Arc<AtomicBool>,
    snapshot: Arc<Mutex<CakeStatusSnapshot>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let wan = if let Some(w) = cfg.wan_iface.clone() {
        w
    } else {
        // Retry WAN discovery every 5 s (e.g. PPPoE dialing at boot) instead of exiting forever.
        loop {
            {
                let mut s = snapshot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                "wan_not_found".clone_into(&mut s.egress_reason);
                "wan_not_found".clone_into(&mut s.ingress_reason);
                s.warning = Some("等待默认 WAN 出口网卡就绪（PPPoE 拨号中）…".to_owned());
            }
            tokio::select! {
                _ = shutdown_rx.changed() => return,
                () = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
            if let Some(w) = resolve_wan_interface(None) {
                let mut s = snapshot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                s.wan_iface = Some(w.clone());
                s.warning = None;
                break w;
            }
        }
    };

    if !cfg.egress_enabled {
        sys::teardown_egress(&wan);
    }
    if !cfg.ingress_enabled {
        sys::teardown_ingress(&wan);
    }

    let deps_res = sys::check_cake_deps(cfg.ingress_enabled);
    let deps_ok = deps_res.is_ok();
    let deps_err = deps_res.err();

    let flow_offload = sys::detect_fw4_flow_offloading();
    if let Some(ref mode) = flow_offload {
        let msg = format!(
            "检测到 fw4 {mode} flow offloading 已开启，与 WP6 CAKE / 下行 act_ctinfo 互斥（可能导致 DSCP 分级或整形失效），请在防火墙设置中关闭 flow offloading"
        );
        eprintln!("laved: warning: {msg}");
        sys::log_warn(&msg);
    }

    if let Some(ref err) = deps_err {
        eprintln!("laved: warning: WP6 CAKE 依赖缺失: {err}");
        sys::log_warn(&format!("WP6 CAKE 依赖缺失: {err}"));
    }

    let mut tracker = CapacityTracker::new(wan.clone(), cfg.persist_path.clone());
    let mut egress_state: Option<AdaptiveRateState> = None;
    let mut ingress_state: Option<AdaptiveRateState> = None;
    let mut egress_applied_kbps: Option<u32> = None;
    let mut ingress_applied_kbps: Option<u32> = None;
    let mut baseline = IdleRttBaseline::default();
    let mut last_dot_rtt_ms: Option<f64> = None;
    let mut last_inflation_ms: Option<f64> = None;
    let mut last_dot_draining = false;
    let mut last_dot_sample_at: Option<Instant> = None;
    let mut last_idle_probe = Instant::now()
        .checked_sub(IDLE_PROBE_INTERVAL)
        .unwrap_or_else(Instant::now);
    let mut last_tick = Instant::now();
    let mut last_qdisc_verify = Instant::now();
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            _ = interval.tick() => {}
        }

        let now = Instant::now();
        let dt_secs = now
            .saturating_duration_since(last_tick)
            .as_secs_f64()
            .clamp(0.2, 5.0);
        last_tick = now;

        // Master switch OFF (`intercept off`): cleanly release CAKE qdiscs/IFB and idle.
        if !intercept.load(Ordering::Relaxed) {
            if egress_applied_kbps.take().is_some() {
                sys::teardown_egress(&wan);
            }
            if ingress_applied_kbps.take().is_some() {
                sys::teardown_ingress(&wan);
            }
            let mut s = snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            s.egress_active = false;
            s.ingress_active = false;
            s.egress_rate_kbps = None;
            s.ingress_rate_kbps = None;
            "intercept_off".clone_into(&mut s.egress_reason);
            "intercept_off".clone_into(&mut s.ingress_reason);
            continue;
        }

        let epoch_hour = CapacityTracker::current_epoch_hour();

        let (tx_kbps, rx_kbps) = if let Some((tx_b, rx_b)) = sys::read_iface_bytes(&wan) {
            tracker.observe(now, epoch_hour, tx_b, rx_b, last_inflation_ms)
        } else {
            (0.0, 0.0)
        };

        // Determine current capacity (manual overrides 7-day auto; unknown => None => NO shaping!).
        let (up_cap, up_src) = match cfg.manual_up_kbps {
            Some(v) => (Some(v), "manual"),
            None => match tracker.auto_up_capacity_kbps(epoch_hour) {
                Some(v) => (Some(v), "auto_7d"),
                None => (None, "unknown"),
            },
        };
        let (down_cap, down_src) = match cfg.manual_down_kbps {
            Some(v) => (Some(v), "manual"),
            None => match tracker.auto_down_capacity_kbps(epoch_hour) {
                Some(v) => (Some(v), "auto_7d"),
                None => (None, "unknown"),
            },
        };

        // Sync AdaptiveRateState instances with capacity.
        if cfg.egress_enabled && deps_ok {
            if let Some(cap) = up_cap {
                match egress_state.as_mut() {
                    Some(st) => {
                        let _ = st.update_capacity(cap);
                    }
                    None => {
                        egress_state = Some(AdaptiveRateState::new(cap));
                    }
                }
            } else {
                egress_state = None;
                if egress_applied_kbps.take().is_some() {
                    sys::teardown_egress(&wan);
                }
            }
        }
        if cfg.ingress_enabled && deps_ok {
            if let Some(cap) = down_cap {
                match ingress_state.as_mut() {
                    Some(st) => {
                        let _ = st.update_capacity(cap);
                    }
                    None => {
                        ingress_state = Some(AdaptiveRateState::new_with_nominal_pct(
                            cap,
                            INGRESS_NOMINAL_RATE_PCT,
                        ));
                    }
                }
            } else {
                ingress_state = None;
                if ingress_applied_kbps.take().is_some() {
                    sys::teardown_ingress(&wan);
                }
            }
        }

        // Check whether either direction is currently above its 65% load gate.
        let egress_loaded = egress_state
            .as_ref()
            .is_some_and(|st| tx_kbps > f64::from(st.current_kbps()) * LOAD_GATE_RATIO);
        let ingress_loaded = ingress_state
            .as_ref()
            .is_some_and(|st| rx_kbps > f64::from(st.current_kbps()) * LOAD_GATE_RATIO);
        let any_active_shaper = egress_state.is_some() || ingress_state.is_some();

        // Sample TCP_INFO from the persistent 223.5.5.5 DoT connection:
        // - Every second while loaded (>65% gate) so bufferbloat is detected within 2 s.
        // - Every 15 s (or reusing organic WP4 queries) while idle to keep baseline fresh.
        // - Passively reuse organic WP4 queries even while capacity is unknown (zero extra traffic).
        {
            let router = router_holder.load_full();
            let tcp_info = if any_active_shaper && (egress_loaded || ingress_loaded) {
                router.probe_primary_domestic_dot_tcp_info().await
            } else if any_active_shaper && last_idle_probe.elapsed() >= IDLE_PROBE_INTERVAL {
                last_idle_probe = now;
                router.probe_primary_domestic_dot_tcp_info().await
            } else if let Some((info, at)) = router.latest_primary_domestic_dot_tcp_info().await
                && at.elapsed() < Duration::from_secs(2)
            {
                Some(info)
            } else {
                None
            };

            if let Some(info) = tcp_info
                && info.tcpi_rtt > 0
            {
                last_dot_rtt_ms = Some(f64::from(info.tcpi_rtt) / 1000.0);
                let idle_both = egress_state
                    .as_ref()
                    .is_none_or(|st| tx_kbps < f64::from(st.current_kbps()) * 0.30)
                    && ingress_state
                        .as_ref()
                        .is_none_or(|st| rx_kbps < f64::from(st.current_kbps()) * 0.30);
                if idle_both || baseline.baseline_us().is_none() {
                    baseline.observe_idle(info.tcpi_rtt, info.tcpi_min_rtt);
                }
                last_dot_draining = baseline.observe_rtt_draining(info.tcpi_rtt);
                last_inflation_ms = baseline.inflation_ms(info.tcpi_rtt);
                last_dot_sample_at = Some(now);
            } else if last_dot_sample_at
                .is_none_or(|at| now.saturating_duration_since(at) > Duration::from_secs(3))
            {
                // Do not feed stale RTT inflation across idle windows (avoids false gate_blocked).
                last_inflation_ms = None;
                last_dot_draining = false;
            }
        }

        // While kernel SRTT is rapidly decaying (-8%+ per tick), the previous cut has already
        // cleared the queue; hold steady inside the deadband instead of over-cutting on SRTT lag.
        let control_inflation_ms =
            if last_dot_draining && last_inflation_ms.is_some_and(|d| d > RTT_INFLATION_CUT_MS) {
                Some(RTT_INFLATION_RECOVER_MS + 1.0)
            } else {
                last_inflation_ms
            };

        // Every 15 s verify our dedicated `8016:` root qdisc / IFB ingress filter are still
        // attached (heals automatically after 24h/48h PPPoE redials recreating `pppoe-wan`).
        if last_qdisc_verify.elapsed() >= Duration::from_secs(15) {
            last_qdisc_verify = Instant::now();
            if egress_applied_kbps.is_some() && !sys::egress_qdisc_present(&wan) {
                egress_applied_kbps = None;
            }
            if ingress_applied_kbps.is_some() && !sys::ingress_qdisc_present(&wan) {
                ingress_applied_kbps = None;
            }
        }

        // Run adaptive ticks & apply tc changes when rate changes or qdisc not yet attached.
        let mut egress_err: Option<String> = None;
        if let Some(st) = egress_state.as_mut() {
            let _ = st.tick(dt_secs, tx_kbps, control_inflation_ms);
            let want = st.current_kbps();
            if egress_applied_kbps != Some(want) {
                let res = if egress_applied_kbps.is_some() {
                    sys::change_egress_cake(&wan, want)
                        .or_else(|_| sys::apply_egress_cake(&wan, want))
                } else {
                    sys::apply_egress_cake(&wan, want)
                };
                match res {
                    Ok(()) => egress_applied_kbps = Some(want),
                    Err(e) => egress_err = Some(e),
                }
            }
        }

        let mut ingress_err: Option<String> = None;
        if let Some(st) = ingress_state.as_mut() {
            let _ = st.tick(dt_secs, rx_kbps, control_inflation_ms);
            let want = st.current_kbps();
            if ingress_applied_kbps != Some(want) {
                let res = if ingress_applied_kbps.is_some() {
                    sys::change_ingress_cake(&wan, want)
                        .or_else(|_| sys::apply_ingress_cake(&wan, want))
                } else {
                    sys::apply_ingress_cake(&wan, want)
                };
                match res {
                    Ok(()) => ingress_applied_kbps = Some(want),
                    Err(e) => ingress_err = Some(e),
                }
            }
        }

        // Build human-readable warning & snapshot.
        let warning = if let Some(ref e) = deps_err {
            Some(format!(
                "缺少 CAKE 依赖（{e}），请运行 install-to-router.sh --deps 安装"
            ))
        } else if let Some(ref mode) = flow_offload {
            Some(format!(
                "检测到 fw4 {mode} flow offloading 已开启，与 CAKE / 下行 act_ctinfo 互斥，请在防火墙中关闭"
            ))
        } else {
            egress_err.clone().or_else(|| ingress_err.clone())
        };

        let egress_reason = if !cfg.egress_enabled {
            "disabled".to_owned()
        } else if !deps_ok {
            "missing_deps".to_owned()
        } else if up_cap.is_none() {
            "capacity_unknown".to_owned()
        } else if let Some(ref e) = egress_err {
            format!("tc_error: {e}")
        } else if egress_applied_kbps.is_some() {
            "active".to_owned()
        } else {
            "pending".to_owned()
        };

        let ingress_reason = if !cfg.ingress_enabled {
            "disabled".to_owned()
        } else if !deps_ok {
            "missing_deps".to_owned()
        } else if down_cap.is_none() {
            "capacity_unknown".to_owned()
        } else if let Some(ref e) = ingress_err {
            format!("tc_error: {e}")
        } else if ingress_applied_kbps.is_some() {
            "active".to_owned()
        } else {
            "pending".to_owned()
        };

        let mut s = snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.enabled = cfg.egress_enabled;
        s.ingress_enabled = cfg.ingress_enabled;
        s.wan_iface = Some(wan.clone());
        s.deps_ok = deps_ok;
        s.egress_active = egress_applied_kbps.is_some();
        s.ingress_active = ingress_applied_kbps.is_some();
        s.egress_reason = egress_reason;
        s.ingress_reason = ingress_reason;
        s.up_capacity_source = up_src;
        s.down_capacity_source = down_src;
        s.up_capacity_kbps = up_cap;
        s.down_capacity_kbps = down_cap;
        s.egress_rate_kbps = egress_applied_kbps;
        s.ingress_rate_kbps = ingress_applied_kbps;
        s.tx_rate_kbps = (tx_kbps * 10.0).round() / 10.0;
        s.rx_rate_kbps = (rx_kbps * 10.0).round() / 10.0;
        s.dot_baseline_rtt_ms = baseline
            .baseline_us()
            .map(|u| (f64::from(u) / 100.0).round() / 10.0);
        s.dot_current_rtt_ms = last_dot_rtt_ms.map(|v| (v * 10.0).round() / 10.0);
        s.dot_inflation_ms = last_inflation_ms.map(|v| (v * 10.0).round() / 10.0);
        if let Some(ref st) = egress_state {
            s.egress_cuts = st.cuts_total();
            s.egress_recoveries = st.recoveries_total();
            s.gate_blocked = st.gate_blocked_total();
            s.rate_stddev_pct = (st.rate_stddev_pct() * 100.0).round() / 100.0;
        }
        s.flow_offloading_conflict = flow_offload.is_some();
        s.flow_offloading_mode.clone_from(&flow_offload);
        s.warning = warning;
    }

    tracker.maybe_persist(true);
    sys::teardown_egress(&wan);
    sys::teardown_ingress(&wan);
}

/// Validates a Linux network interface name (prevents shell/arg injection).
fn is_valid_iface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Parses the default IPv4 egress interface name from Linux `/proc/net/route` content.
#[must_use]
pub fn parse_default_wan_from_proc_route(content: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
        // RTF_UP (0x1) | RTF_GATEWAY (0x2) and default destination 00000000.
        if dest == "00000000"
            && (flags & 0x3) == 0x3
            && iface != "lo"
            && is_valid_iface(iface)
            && best.as_ref().is_none_or(|(m, _)| metric < *m)
        {
            best = Some((metric, iface.to_owned()));
        }
    }
    best.map(|(_, dev)| dev)
}

/// Resolves the router's WAN egress device: prefers explicit `outbound_interface`, else parses
/// Linux `/proc/net/route` default route.
#[must_use]
pub fn resolve_wan_interface(configured: Option<&str>) -> Option<String> {
    if let Some(dev) = configured.map(str::trim).filter(|s| is_valid_iface(s)) {
        return Some(dev.to_owned());
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/net/route")
            && let Some(dev) = parse_default_wan_from_proc_route(&text)
        {
            return Some(dev);
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Parses `OpenWrt` `/etc/config/firewall` text to detect `flow_offloading` / `flow_offloading_hw`.
#[must_use]
pub fn parse_fw4_flow_offloading_config(text: &str) -> Option<String> {
    let mut sw = false;
    let mut hw = false;
    for line in text.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        let mut parts = trimmed.split_whitespace();
        if parts.next() != Some("option") {
            continue;
        }
        let key = parts.next().unwrap_or("");
        let val = parts
            .next()
            .unwrap_or("")
            .trim_matches(|c| c == '\'' || c == '"');
        if key == "flow_offloading_hw" && val == "1" {
            hw = true;
        } else if key == "flow_offloading" && val == "1" {
            sw = true;
        }
    }
    if hw {
        Some("hardware".to_owned())
    } else if sw {
        Some("software".to_owned())
    } else {
        None
    }
}

/// Checks whether a `tc` / sysfs path exists safely.
#[cfg(target_os = "linux")]
mod sys {
    use std::path::Path;
    use std::process::{Command, Stdio};

    use super::{
        CAKE_IFB_DEV, CTINFO_DSCP_MASK, CTINFO_STATE_MASK, parse_fw4_flow_offloading_config,
    };

    fn run_cmd(prog: &str, args: &[&str]) -> Result<(), String> {
        let out = Command::new(prog)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("{prog}: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            Err(if err.is_empty() {
                format!("{prog} exited {:?}", out.status.code())
            } else {
                err
            })
        }
    }

    pub fn log_warn(msg: &str) {
        let _ = Command::new("logger")
            .args(["-t", "lave-cake", "-p", "daemon.warn", msg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    /// Dedicated tc root handle (`8016:`) identifying Lave-owned egress CAKE so teardown
    /// NEVER deletes unrelated `sqm-scripts` or `WanFuse` qdiscs on the WAN interface!
    const CAKE_EGRESS_HANDLE: &str = "8016:";
    /// Above 300 Mbps, enable `no-split-gso` so gigabit/2Gbps fiber doesn't saturate softirq.
    const HIGH_SPEED_NO_SPLIT_GSO_KBPS: u32 = 300_000;

    fn kmod_available(name: &str) -> bool {
        if Path::new(&format!("/sys/module/{name}")).exists() {
            return true;
        }
        if let Ok(modules) = std::fs::read_to_string("/proc/modules")
            && modules
                .lines()
                .any(|l| l.starts_with(name) && l.as_bytes().get(name.len()) == Some(&b' '))
        {
            return true;
        }
        if let Ok(out) = Command::new("uname").arg("-r").output()
            && out.status.success()
        {
            let rel = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            for ext in ["ko", "ko.gz", "ko.xz", "ko.zst"] {
                if Path::new(&format!("/lib/modules/{rel}/{name}.{ext}")).exists() {
                    return true;
                }
            }
        }
        run_cmd("modprobe", &[name]).is_ok()
    }

    pub fn check_cake_deps(need_ingress: bool) -> Result<(), String> {
        if run_cmd("tc", &["-V"]).is_err() {
            return Err("tc-tiny".to_owned());
        }
        if !kmod_available("sch_cake") {
            return Err("kmod-sched-cake".to_owned());
        }
        if need_ingress {
            if !kmod_available("ifb") {
                return Err("kmod-ifb".to_owned());
            }
            if !kmod_available("act_ctinfo") {
                return Err("kmod-sched-ctinfo".to_owned());
            }
            if !kmod_available("act_mirred") {
                return Err("kmod-sched-core (act_mirred)".to_owned());
            }
        }
        Ok(())
    }

    pub fn detect_fw4_flow_offloading() -> Option<String> {
        if let Ok(text) = std::fs::read_to_string("/etc/config/firewall")
            && let Some(mode) = parse_fw4_flow_offloading_config(&text)
        {
            return Some(mode);
        }
        if let Ok(out) = Command::new("nft")
            .args(["list", "table", "inet", "fw4"])
            .stdin(Stdio::null())
            .output()
            && out.status.success()
        {
            let body = String::from_utf8_lossy(&out.stdout);
            if body.contains("flags offload") {
                return Some("hardware".to_owned());
            }
            if body.contains("flow offload") {
                return Some("software".to_owned());
            }
        }
        None
    }

    pub fn read_iface_bytes(iface: &str) -> Option<(u64, u64)> {
        let tx = std::fs::read_to_string(format!("/sys/class/net/{iface}/statistics/tx_bytes"))
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()?;
        let rx = std::fs::read_to_string(format!("/sys/class/net/{iface}/statistics/rx_bytes"))
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()?;
        Some((tx, rx))
    }

    fn build_egress_cake_args<'a>(
        op: &'a str,
        wan: &'a str,
        bw: &'a str,
        rate_kbps: u32,
    ) -> Vec<&'a str> {
        let mut args = vec![
            "qdisc",
            op,
            "dev",
            wan,
            "root",
            "handle",
            CAKE_EGRESS_HANDLE,
            "cake",
            "bandwidth",
            bw,
            "diffserv4",
            "dual-srchost",
            "nat",
            "ack-filter",
            "rtt",
            "100ms",
        ];
        if rate_kbps >= HIGH_SPEED_NO_SPLIT_GSO_KBPS {
            args.push("no-split-gso");
        }
        if wan.starts_with("pppoe-") {
            args.extend_from_slice(&["overhead", "34", "mpu", "64"]);
        }
        args
    }

    fn build_ingress_cake_args<'a>(
        op: &'a str,
        wan: &'a str,
        bw: &'a str,
        rate_kbps: u32,
    ) -> Vec<&'a str> {
        let mut args = vec![
            "qdisc",
            op,
            "dev",
            CAKE_IFB_DEV,
            "root",
            "cake",
            "bandwidth",
            bw,
            "diffserv4",
            "dual-dsthost",
            "nat",
            "ingress",
            "rtt",
            "50ms",
        ];
        if rate_kbps >= HIGH_SPEED_NO_SPLIT_GSO_KBPS {
            args.push("no-split-gso");
        }
        if wan.starts_with("pppoe-") {
            args.extend_from_slice(&["overhead", "34", "mpu", "64"]);
        }
        args
    }

    pub fn apply_egress_cake(wan: &str, rate_kbps: u32) -> Result<(), String> {
        let bw = format!("{rate_kbps}kbit");
        let args = build_egress_cake_args("replace", wan, &bw, rate_kbps);
        run_cmd("tc", &args)
    }

    pub fn change_egress_cake(wan: &str, rate_kbps: u32) -> Result<(), String> {
        let bw = format!("{rate_kbps}kbit");
        let args = build_egress_cake_args("change", wan, &bw, rate_kbps);
        run_cmd("tc", &args)
    }

    pub fn apply_ingress_cake(wan: &str, rate_kbps: u32) -> Result<(), String> {
        let _ = run_cmd("modprobe", &["ifb", "numifbs=0"]);
        let _ = run_cmd("modprobe", &["act_ctinfo"]);
        let _ = run_cmd("modprobe", &["act_mirred"]);
        let _ = run_cmd("modprobe", &["cls_matchall"]);
        if !Path::new(&format!("/sys/class/net/{CAKE_IFB_DEV}")).exists() {
            run_cmd("ip", &["link", "add", CAKE_IFB_DEV, "type", "ifb"])?;
        }
        run_cmd("ip", &["link", "set", CAKE_IFB_DEV, "up"])?;
        run_cmd(
            "tc",
            &["qdisc", "replace", "dev", wan, "handle", "ffff:", "ingress"],
        )?;
        let _ = run_cmd("tc", &["filter", "del", "dev", wan, "parent", "ffff:"]);
        run_cmd(
            "tc",
            &[
                "filter",
                "replace",
                "dev",
                wan,
                "parent",
                "ffff:",
                "protocol",
                "all",
                "matchall",
                "action",
                "ctinfo",
                "dscp",
                CTINFO_DSCP_MASK,
                CTINFO_STATE_MASK,
                "action",
                "mirred",
                "egress",
                "redirect",
                "dev",
                CAKE_IFB_DEV,
            ],
        )?;
        let bw = format!("{rate_kbps}kbit");
        let args = build_ingress_cake_args("replace", wan, &bw, rate_kbps);
        run_cmd("tc", &args)
    }

    pub fn change_ingress_cake(wan: &str, rate_kbps: u32) -> Result<(), String> {
        let bw = format!("{rate_kbps}kbit");
        let args = build_ingress_cake_args("change", wan, &bw, rate_kbps);
        run_cmd("tc", &args)
    }

    pub fn egress_qdisc_present(wan: &str) -> bool {
        Command::new("tc")
            .args(["qdisc", "show", "dev", wan])
            .stdin(Stdio::null())
            .output()
            .is_ok_and(|out| {
                String::from_utf8_lossy(&out.stdout)
                    .contains(&format!("qdisc cake {CAKE_EGRESS_HANDLE} root"))
            })
    }

    pub fn ingress_qdisc_present(wan: &str) -> bool {
        Path::new(&format!("/sys/class/net/{CAKE_IFB_DEV}")).exists()
            && Command::new("tc")
                .args(["filter", "show", "dev", wan, "parent", "ffff:"])
                .stdin(Stdio::null())
                .output()
                .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).contains(CAKE_IFB_DEV))
    }

    pub fn teardown_egress(wan: &str) {
        // Strictly remove ONLY Lave-owned `8016:` root CAKE qdisc (never clobbers sqm-scripts/WanFuse).
        if egress_qdisc_present(wan) {
            let _ = run_cmd("tc", &["qdisc", "del", "dev", wan, "root"]);
        }
    }

    pub fn teardown_ingress(wan: &str) {
        // Only remove the WAN ingress qdisc when Lave actually owns `ifb4lave`
        // (or a matching `ifb4lave` redirect filter exists) so unrelated SQM/QoS ingress
        // qdiscs are never clobbered.
        let owns_ifb = Path::new(&format!("/sys/class/net/{CAKE_IFB_DEV}")).exists();
        let filter_targets_ifb = Command::new("tc")
            .args(["filter", "show", "dev", wan, "parent", "ffff:"])
            .stdin(Stdio::null())
            .output()
            .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).contains(CAKE_IFB_DEV));
        if owns_ifb || filter_targets_ifb {
            let _ = run_cmd("tc", &["qdisc", "del", "dev", wan, "ingress"]);
        }
        if owns_ifb {
            let _ = run_cmd("tc", &["qdisc", "del", "dev", CAKE_IFB_DEV, "root"]);
            let _ = run_cmd("ip", &["link", "set", CAKE_IFB_DEV, "down"]);
            let _ = run_cmd("ip", &["link", "del", CAKE_IFB_DEV]);
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod sys {
    pub fn log_warn(_msg: &str) {}
    pub fn check_cake_deps(_need_ingress: bool) -> Result<(), String> {
        Err("仅在 Linux/OpenWrt 上可用".to_owned())
    }
    pub fn detect_fw4_flow_offloading() -> Option<String> {
        None
    }
    pub fn read_iface_bytes(_iface: &str) -> Option<(u64, u64)> {
        None
    }
    pub fn apply_egress_cake(_wan: &str, _rate_kbps: u32) -> Result<(), String> {
        Err("unsupported".to_owned())
    }
    pub fn change_egress_cake(_wan: &str, _rate_kbps: u32) -> Result<(), String> {
        Err("unsupported".to_owned())
    }
    pub fn apply_ingress_cake(_wan: &str, _rate_kbps: u32) -> Result<(), String> {
        Err("unsupported".to_owned())
    }
    pub fn change_ingress_cake(_wan: &str, _rate_kbps: u32) -> Result<(), String> {
        Err("unsupported".to_owned())
    }
    pub fn egress_qdisc_present(_wan: &str) -> bool {
        false
    }
    pub fn ingress_qdisc_present(_wan: &str) -> bool {
        false
    }
    pub fn teardown_egress(_wan: &str) {}
    pub fn teardown_ingress(_wan: &str) {}
}

/// Ensures any stale CAKE/IFB state on `wan` is cleaned up when `lave-firewall.sh stop` or
/// startup with CAKE disabled runs (exposed for tests / CLI helpers).
pub fn teardown_all_for_iface(wan: &str) {
    if is_valid_iface(wan) {
        sys::teardown_egress(wan);
        sys::teardown_ingress(wan);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_unknown_does_not_guess_or_shape() {
        let mut tracker = CapacityTracker::new("eth1".to_owned(), None);
        let t0 = Instant::now();
        // 6 seconds of light 200 kbps idle chatter (25 KB/s) with zero RTT inflation.
        for i in 0..=6u64 {
            tracker.observe(
                t0 + Duration::from_secs(i),
                100,
                i * 25_000,
                i * 25_000,
                Some(0.5),
            );
        }
        assert_eq!(tracker.auto_up_capacity_kbps(100), None);
        assert_eq!(tracker.auto_down_capacity_kbps(100), None);

        // Now sustain 50 Mbps (6.25 MB/s) for 5 seconds -> capacity learned accurately!
        let base = 6 * 25_000;
        for i in 1..=6u64 {
            tracker.observe(
                t0 + Duration::from_secs(6 + i),
                100,
                base + i * 6_250_000,
                base + i * 6_250_000,
                Some(2.0),
            );
        }
        let up = tracker.auto_up_capacity_kbps(100).expect("50 Mbps learned");
        assert!((48_000..=52_000).contains(&up), "got {up}");
        assert_eq!(nominal_rate_kbps(50_000), 47_500);
        assert_eq!(nominal_ingress_rate_kbps(50_000), 44_000);
        // 7-day expiry: after 169 hours, old peak expires back to unknown.
        assert_eq!(tracker.auto_up_capacity_kbps(100 + 169), None);
    }

    #[test]
    fn capacity_ramp_in_does_not_lock_prematurely() {
        let mut tracker = CapacityTracker::new("eth1".to_owned(), None);
        let t0 = Instant::now();
        let mut tx = 0u64;
        tracker.observe(t0, 200, tx, 0, None);
        // 3 idle seconds followed by 2 seconds at 50 Mbps (average over 5s = 20 Mbps):
        // MUST NOT lock capacity at 20 Mbps!
        let step_50m = 6_250_000u64;
        for sec in 1..=3u64 {
            tracker.observe(t0 + Duration::from_secs(sec), 200, tx, 0, None);
            assert_eq!(tracker.auto_up_capacity_kbps(200), None);
        }
        for sec in 4..=5u64 {
            tx += step_50m;
            tracker.observe(t0 + Duration::from_secs(sec), 200, tx, 0, None);
            assert_eq!(
                tracker.auto_up_capacity_kbps(200),
                None,
                "must not lock half-window capacity at sec={sec}"
            );
        }
        // Seconds 6..8 complete a true 5-second steady plateau at 50 Mbps -> learns ~50,000 kbps!
        for sec in 6..=8u64 {
            tx += step_50m;
            tracker.observe(t0 + Duration::from_secs(sec), 200, tx, 0, None);
        }
        let up = tracker
            .auto_up_capacity_kbps(200)
            .expect("true 5s plateau learned");
        assert!((48_000..=52_000).contains(&up), "got {up}");
    }

    #[test]
    fn adaptive_gate_blocks_airport_congestion_and_cuts_real_wan_bloat() {
        let mut st = AdaptiveRateState::new(50_000);
        assert_eq!(st.nominal_kbps(), 47_500);
        assert_eq!(st.current_kbps(), 47_500);

        // Simulated airport congestion: RTT inflation is huge (+80 ms), but WAN TX is only 15 Mbps
        // (<= 65% of 47.5 Mbps = 30.875 Mbps) -> MUST NOT CUT!
        for _ in 0..10 {
            let act = st.tick(1.0, 15_000.0, Some(80.0));
            assert_eq!(act, AdaptiveAction::Hold);
            assert_eq!(st.current_kbps(), 47_500);
        }
        assert_eq!(st.cuts_total(), 0);
        assert_eq!(st.gate_blocked_total(), 10);

        // Real home WAN congestion: WAN TX = 45 Mbps (> 65% gate) + inflation = 25 ms (> 15 ms).
        // Second 1: waiting for 2 s sustain -> Hold.
        assert_eq!(st.tick(1.0, 45_000.0, Some(25.0)), AdaptiveAction::Hold);
        assert_eq!(st.current_kbps(), 47_500);
        // Second 2: sustained 2 s -> cut -10% (47500 -> 42750 kbps).
        assert_eq!(
            st.tick(1.0, 45_000.0, Some(25.0)),
            AdaptiveAction::Cut {
                from_kbps: 47_500,
                to_kbps: 42_750
            }
        );
        assert_eq!(st.current_kbps(), 42_750);

        // Deadband [8, 15] ms holds steady without oscillation.
        assert_eq!(st.tick(1.0, 40_000.0, Some(10.0)), AdaptiveAction::Hold);
        assert_eq!(st.current_kbps(), 42_750);

        // Inflation clears (< 8 ms): recovers +2%/s, never exceeding nominal (47500 <= 50000).
        let rec = st.tick(1.0, 40_000.0, Some(2.0));
        assert!(matches!(rec, AdaptiveAction::Recover { .. }));
        assert_eq!(st.current_kbps(), 43_605);
        for _ in 0..30 {
            let _ = st.tick(1.0, 40_000.0, Some(1.0));
        }
        assert_eq!(st.current_kbps(), 47_500);
    }

    #[test]
    fn adaptive_ten_minute_stability_stddev_below_5_pct() {
        let mut st = AdaptiveRateState::new(50_000);
        // 10 minutes (600s) of sustained load at 47.5 Mbps with occasional minor jitter (< 15 ms)
        // and one brief 2s congestion blip at t=200s.
        for sec in 0..600 {
            let inf = if sec == 200 || sec == 201 { 22.0 } else { 3.0 };
            let _ = st.tick(1.0, 46_000.0, Some(inf));
        }
        let sd = st.rate_stddev_pct();
        assert!(sd < 5.0, "expected stddev < 5%, got {sd:.2}%");

        // Verify SRTT decay guard detects -12.5% per-ACK decay while still flagging flat/rising bloat.
        let mut base = IdleRttBaseline::default();
        base.observe_idle(2_500, 2_500);
        assert!(!base.observe_rtt_draining(200_000));
        assert!(!base.observe_rtt_draining(205_000)); // rising -> not draining
        assert!(!base.observe_rtt_draining(198_000)); // flat (-3.4%) -> still congested
        assert!(base.observe_rtt_draining(173_000)); // -12.6% kernel SRTT decay -> draining!
    }

    #[test]
    fn parse_proc_route_and_fw4_flow_offloading() {
        let proc_route = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
br-lan\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
eth1\t00000000\t0100000A\t0003\t0\t0\t10\t00000000\t0\t0\t0
wwan0\t00000000\t0100000B\t0003\t0\t0\t50\t00000000\t0\t0\t0
";
        assert_eq!(
            parse_default_wan_from_proc_route(proc_route).as_deref(),
            Some("eth1")
        );

        let fw_none = "config defaults\n\toption syn_flood '1'\n";
        assert_eq!(parse_fw4_flow_offloading_config(fw_none), None);

        let fw_soft = "config defaults\n\toption flow_offloading '1'\n";
        assert_eq!(
            parse_fw4_flow_offloading_config(fw_soft).as_deref(),
            Some("software")
        );

        let fw_hard =
            "config defaults\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n";
        assert_eq!(
            parse_fw4_flow_offloading_config(fw_hard).as_deref(),
            Some("hardware")
        );
    }
}
