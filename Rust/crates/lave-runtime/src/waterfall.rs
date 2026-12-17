//! Per-flow TCP waterfall telemetry ring buffer and stage percentile aggregator (Tide WP1).
//!
//! Records every TCP flow (proxied, direct, and rejected) into a bounded ring buffer
//! (`4096` entries on `OpenWrt`, `256` entries on iOS), capturing microsecond stage timestamps,
//! `geoip_dns_wait`, session source, transfer byte counts, close reason, and Linux `TCP_INFO`.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex as StdMutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

mod stream;
pub use stream::{DownlinkSampler, StreamTiming};

/// Default waterfall ring capacity for memory-constrained targets (iOS Network Extension).
pub const DEFAULT_IOS_WATERFALL_CAPACITY: usize = 256;
/// Default waterfall ring capacity for `OpenWrt` routers.
pub const DEFAULT_OPENWRT_WATERFALL_CAPACITY: usize = 4096;

/// Snapshot of kernel `TCP_INFO` counters read at stream end (Linux / `OpenWrt`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpInfoSnapshot {
    /// Smoothed RTT in microseconds (`tcpi_rtt`).
    pub tcpi_rtt: u32,
    /// Minimum observed RTT in microseconds (`tcpi_min_rtt`, `0` if unavailable).
    pub tcpi_min_rtt: u32,
    /// Total TCP retransmissions over the socket lifetime (`tcpi_total_retrans`).
    pub tcpi_total_retrans: u32,
}

/// Origin of the upstream session used by a TCP flow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SessionSource {
    #[default]
    None,
    Warm,
    Cold,
    StaleHedge,
    Redial,
    Direct,
}

impl SessionSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Warm => "warm",
            Self::Cold => "cold",
            Self::StaleHedge => "stale-hedge",
            Self::Redial => "redial",
            Self::Direct => "direct",
        }
    }
}

/// Completed per-flow waterfall telemetry entry stored in the bounded ring buffer.
///
/// All `*_us` timestamps are relative microseconds elapsed since `accept` (`accept_us == 0`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WaterfallRecord {
    pub id: u64,
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    pub port: u16,
    /// `"proxy"` | `"direct"` | `"reject"`
    pub decision: &'static str,
    pub exit: String,
    pub rule_source: &'static str,
    pub session_source: SessionSource,
    pub accept_epoch_ms: u64,
    pub accept_us: u64,
    pub first_client_byte_us: Option<u64>,
    pub sniff_done_us: Option<u64>,
    pub decision_start_us: Option<u64>,
    pub decision_end_us: Option<u64>,
    /// Standalone microseconds spent waiting on routing/`GeoIP` DNS resolution during decision.
    pub geoip_dns_wait_us: u64,
    pub session_acquired_us: Option<u64>,
    pub tcp_connected_us: Option<u64>,
    pub tls_done_us: Option<u64>,
    pub stream_open_sent_us: Option<u64>,
    pub first_up_byte_us: Option<u64>,
    pub first_down_byte_us: Option<u64>,
    pub closed_us: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub close_reason: &'static str,
    pub tcp_info: Option<TcpInfoSnapshot>,
}

/// Mutable in-flight waterfall tracer attached to one accepted TCP connection.
#[derive(Debug, Clone)]
pub struct FlowWaterfallTrace {
    accept_at: Instant,
    accept_epoch_ms: u64,
    pub id: u64,
    pub host: String,
    pub dst_ip: Option<String>,
    pub port: u16,
    pub decision: &'static str,
    pub exit: String,
    pub rule_source: &'static str,
    pub session_source: SessionSource,
    pub first_client_byte_us: Option<u64>,
    pub sniff_done_us: Option<u64>,
    pub decision_start_us: Option<u64>,
    pub decision_end_us: Option<u64>,
    pub geoip_dns_wait_us: u64,
    pub session_acquired_us: Option<u64>,
    pub tcp_connected_us: Option<u64>,
    pub tls_done_us: Option<u64>,
    pub stream_open_sent_us: Option<u64>,
    pub first_up_byte_us: Option<u64>,
    pub first_down_byte_us: Option<u64>,
}

impl FlowWaterfallTrace {
    /// Starts a new waterfall trace anchored at the moment the TCP connection was accepted.
    #[must_use]
    pub fn new_at_accept() -> Self {
        let accept_epoch_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        Self {
            accept_at: Instant::now(),
            accept_epoch_ms,
            id: 0,
            host: String::new(),
            dst_ip: None,
            port: 0,
            decision: "reject",
            exit: String::new(),
            rule_source: "profile",
            session_source: SessionSource::None,
            first_client_byte_us: None,
            sniff_done_us: None,
            decision_start_us: None,
            decision_end_us: None,
            geoip_dns_wait_us: 0,
            session_acquired_us: None,
            tcp_connected_us: None,
            tls_done_us: None,
            stream_open_sent_us: None,
            first_up_byte_us: None,
            first_down_byte_us: None,
        }
    }

    /// Microseconds elapsed since `accept`.
    #[inline]
    #[must_use]
    pub fn elapsed_us(&self) -> u64 {
        u64::try_from(self.accept_at.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    /// Converts an `Instant` recorded during this flow to relative microseconds since `accept`.
    #[inline]
    #[must_use]
    pub fn offset_us(&self, instant: Instant) -> u64 {
        u64::try_from(
            instant
                .saturating_duration_since(self.accept_at)
                .as_micros(),
        )
        .unwrap_or(u64::MAX)
    }

    pub fn mark_first_client_byte(&mut self) {
        if self.first_client_byte_us.is_none() {
            self.first_client_byte_us = Some(self.elapsed_us());
        }
    }

    pub fn mark_sniff_done(&mut self) {
        if self.sniff_done_us.is_none() {
            self.sniff_done_us = Some(self.elapsed_us());
        }
    }

    pub fn mark_decision_start(&mut self) {
        self.decision_start_us = Some(self.elapsed_us());
    }

    pub fn mark_decision_end(&mut self, geoip_dns_wait_us: u64) {
        self.decision_end_us = Some(self.elapsed_us());
        self.geoip_dns_wait_us = geoip_dns_wait_us;
    }

    pub fn mark_session_acquired(&mut self, source: SessionSource, at: Instant) {
        self.session_source = source;
        self.session_acquired_us = Some(self.offset_us(at));
    }

    pub fn mark_tcp_connected(&mut self, at: Instant) {
        self.tcp_connected_us = Some(self.offset_us(at));
    }

    pub fn mark_tls_done(&mut self, at: Instant) {
        self.tls_done_us = Some(self.offset_us(at));
    }

    pub fn mark_stream_open_sent(&mut self, at: Instant) {
        self.stream_open_sent_us = Some(self.offset_us(at));
    }

    pub fn mark_first_up_byte(&mut self) {
        if self.first_up_byte_us.is_none() {
            self.first_up_byte_us = Some(self.elapsed_us());
        }
    }

    pub fn mark_first_up_byte_at(&mut self, at: Instant) {
        if self.first_up_byte_us.is_none() {
            self.first_up_byte_us = Some(self.offset_us(at));
        }
    }

    pub fn mark_first_down_byte(&mut self) {
        if self.first_down_byte_us.is_none() {
            self.first_down_byte_us = Some(self.elapsed_us());
        }
    }

    pub fn mark_first_down_byte_at(&mut self, at: Instant) {
        if self.first_down_byte_us.is_none() {
            self.first_down_byte_us = Some(self.offset_us(at));
        }
    }

    /// Finalizes this trace into an immutable [`WaterfallRecord`].
    #[must_use]
    pub fn finish(
        self,
        bytes_up: u64,
        bytes_down: u64,
        close_reason: &'static str,
        tcp_info: Option<TcpInfoSnapshot>,
    ) -> WaterfallRecord {
        let closed_us = self.elapsed_us();
        WaterfallRecord {
            id: self.id,
            host: self.host,
            dst_ip: self.dst_ip,
            port: self.port,
            decision: self.decision,
            exit: self.exit,
            rule_source: self.rule_source,
            session_source: self.session_source,
            accept_epoch_ms: self.accept_epoch_ms,
            accept_us: 0,
            first_client_byte_us: self.first_client_byte_us,
            sniff_done_us: self.sniff_done_us,
            decision_start_us: self.decision_start_us,
            decision_end_us: self.decision_end_us,
            geoip_dns_wait_us: self.geoip_dns_wait_us,
            session_acquired_us: self.session_acquired_us,
            tcp_connected_us: self.tcp_connected_us,
            tls_done_us: self.tls_done_us,
            stream_open_sent_us: self.stream_open_sent_us,
            first_up_byte_us: self.first_up_byte_us,
            first_down_byte_us: self.first_down_byte_us,
            closed_us,
            bytes_up,
            bytes_down,
            close_reason,
            tcp_info,
        }
    }
}

/// Summary percentiles (in milliseconds, rounded to 0.1 ms) for a single waterfall stage.
#[derive(Debug, Clone, Copy, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StagePercentiles {
    pub count: usize,
    pub p50_ms: Option<f64>,
    pub p90_ms: Option<f64>,
}

/// Counts of flows broken down by [`SessionSource`].
#[derive(Debug, Clone, Copy, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSourceCounts {
    pub warm: usize,
    pub cold: usize,
    pub stale_hedge: usize,
    pub redial: usize,
    pub direct: usize,
    pub none: usize,
}

impl SessionSourceCounts {
    fn add(&mut self, src: SessionSource) {
        match src {
            SessionSource::Warm => self.warm += 1,
            SessionSource::Cold => self.cold += 1,
            SessionSource::StaleHedge => self.stale_hedge += 1,
            SessionSource::Redial => self.redial += 1,
            SessionSource::Direct => self.direct += 1,
            SessionSource::None => self.none += 1,
        }
    }
}

/// Stage-by-stage waterfall percentile summary for a group of flows (overall or one exit node).
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeWaterfallSummary {
    pub flows: usize,
    pub proxy_flows: usize,
    pub direct_flows: usize,
    pub reject_flows: usize,
    pub session_sources: SessionSourceCounts,
    pub total_bytes_up: u64,
    pub total_bytes_down: u64,
    pub total_retrans: u64,
    /// `sniff_done - accept`
    pub sniff: StagePercentiles,
    /// `decision_end - decision_start`
    pub decision: StagePercentiles,
    /// `geoip_dns_wait` across all flows in this bucket
    pub geoip_dns_wait: StagePercentiles,
    /// `geoip_dns_wait` across flows that actually triggered a routing/GeoIP DNS lookup (`> 0`)
    pub geoip_dns_wait_triggered: StagePercentiles,
    /// `tcp_connected - decision_end` (for cold proxy or direct flows)
    pub tcp_connect: StagePercentiles,
    /// `tls_done - tcp_connected` (cold proxy TLS handshake)
    pub tls_handshake: StagePercentiles,
    /// `stream_open_sent - decision_end` (session acquisition + stream open frame send)
    pub stream_open: StagePercentiles,
    /// `stream_open_sent - first_client_byte` (Lave's own local processing overhead on proxy flows)
    pub lave_overhead: StagePercentiles,
    /// `first_down_byte - stream_open_sent` (proxy) or `first_down_byte - tcp_connected` (direct)
    pub origin_ttfb: StagePercentiles,
    /// `first_down_byte - accept`
    pub total_ttfb: StagePercentiles,
    /// `TCP_INFO` `tcpi_rtt` in ms
    pub tcp_rtt: StagePercentiles,
    /// `TCP_INFO` `tcpi_min_rtt` in ms
    pub tcp_min_rtt: StagePercentiles,
}

/// Top-level response payload for `GET /api/v1/waterfall/summary`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WaterfallSummary {
    pub capacity: usize,
    pub total_flows: usize,
    pub overall: NodeWaterfallSummary,
    pub by_node: BTreeMap<String, NodeWaterfallSummary>,
}

/// Extended diagnostics for the router API. The original record, FFI
/// response and summary remain available without the extra timings.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DetailedWaterfallRecord {
    #[serde(flatten)]
    pub flow: WaterfallRecord,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_timing: Option<StreamTiming>,
}

/// Bounded thread-safe ring buffer of completed TCP waterfall records.
#[derive(Debug)]
pub struct WaterfallRing {
    capacity: usize,
    records: StdMutex<VecDeque<DetailedWaterfallRecord>>,
}

impl WaterfallRing {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            records: StdMutex::new(VecDeque::with_capacity(cap.min(256))),
        }
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn push(&self, record: WaterfallRecord) {
        self.push_detailed(record, None);
    }

    pub(crate) fn push_detailed(&self, flow: WaterfallRecord, stream_timing: Option<StreamTiming>) {
        let mut ring = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if ring.len() >= self.capacity {
            ring.pop_front();
        }
        ring.push_back(DetailedWaterfallRecord {
            flow,
            stream_timing,
        });
    }

    /// Returns up to `limit` most recent waterfall records (newest first).
    #[must_use]
    pub fn recent(&self, limit: usize) -> Vec<WaterfallRecord> {
        let cap = limit.clamp(1, self.capacity);
        let ring = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ring.iter()
            .rev()
            .take(cap)
            .map(|r| r.flow.clone())
            .collect()
    }

    pub(crate) fn recent_detailed(&self, limit: usize) -> Vec<DetailedWaterfallRecord> {
        let ring = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ring.iter()
            .rev()
            .take(limit.clamp(1, self.capacity))
            .cloned()
            .collect()
    }

    /// Computes overall and per-node stage p50/p90 summary across the entire ring buffer.
    #[must_use]
    pub fn summary(&self) -> WaterfallSummary {
        let snapshot: Vec<WaterfallRecord> = {
            let ring = self
                .records
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ring.iter().map(|r| r.flow.clone()).collect()
        };
        let total_flows = snapshot.len();
        let overall = summarize_slice(&snapshot);
        let mut grouped: BTreeMap<String, Vec<&WaterfallRecord>> = BTreeMap::new();
        for rec in &snapshot {
            let key = if rec.exit.is_empty() {
                rec.decision.to_ascii_uppercase()
            } else {
                rec.exit.clone()
            };
            grouped.entry(key).or_default().push(rec);
        }
        let mut by_node = BTreeMap::new();
        for (node, recs) in grouped {
            by_node.insert(node, summarize_refs(&recs));
        }
        WaterfallSummary {
            capacity: self.capacity,
            total_flows,
            overall,
            by_node,
        }
    }
}

fn summarize_slice(records: &[WaterfallRecord]) -> NodeWaterfallSummary {
    let refs: Vec<&WaterfallRecord> = records.iter().collect();
    summarize_refs(&refs)
}

fn summarize_refs(records: &[&WaterfallRecord]) -> NodeWaterfallSummary {
    let mut out = NodeWaterfallSummary {
        flows: records.len(),
        ..NodeWaterfallSummary::default()
    };
    let mut sniff = Vec::new();
    let mut decision = Vec::new();
    let mut geoip_all = Vec::new();
    let mut geoip_trig = Vec::new();
    let mut tcp_connect = Vec::new();
    let mut tls_hs = Vec::new();
    let mut stream_open = Vec::new();
    let mut lave_oh = Vec::new();
    let mut origin_ttfb = Vec::new();
    let mut total_ttfb = Vec::new();
    let mut tcp_rtt = Vec::new();
    let mut tcp_min_rtt = Vec::new();

    for r in records {
        match r.decision {
            "proxy" => out.proxy_flows += 1,
            "direct" => out.direct_flows += 1,
            _ => out.reject_flows += 1,
        }
        out.session_sources.add(r.session_source);
        out.total_bytes_up = out.total_bytes_up.saturating_add(r.bytes_up);
        out.total_bytes_down = out.total_bytes_down.saturating_add(r.bytes_down);

        if let Some(s) = r.sniff_done_us {
            sniff.push(s);
        }
        if let (Some(ds), Some(de)) = (r.decision_start_us, r.decision_end_us) {
            decision.push(de.saturating_sub(ds));
        }
        geoip_all.push(r.geoip_dns_wait_us);
        if r.geoip_dns_wait_us > 0 {
            geoip_trig.push(r.geoip_dns_wait_us);
        }
        if let (Some(de), Some(tc)) = (r.decision_end_us, r.tcp_connected_us) {
            tcp_connect.push(tc.saturating_sub(de));
        }
        if let (Some(tc), Some(td)) = (r.tcp_connected_us, r.tls_done_us) {
            tls_hs.push(td.saturating_sub(tc));
        }
        if let (Some(de), Some(so)) = (r.decision_end_us, r.stream_open_sent_us) {
            stream_open.push(so.saturating_sub(de));
        }
        if let (Some(fcb), Some(so)) = (r.first_client_byte_us, r.stream_open_sent_us)
            && so >= fcb
        {
            lave_oh.push(so - fcb);
        }
        if let Some(fd) = r.first_down_byte_us {
            total_ttfb.push(fd);
            if let Some(so) = r.stream_open_sent_us {
                if fd >= so {
                    origin_ttfb.push(fd - so);
                }
            } else if let Some(tc) = r.tcp_connected_us
                && fd >= tc
            {
                origin_ttfb.push(fd - tc);
            }
        }
        if let Some(ti) = r.tcp_info {
            out.total_retrans = out
                .total_retrans
                .saturating_add(u64::from(ti.tcpi_total_retrans));
            if ti.tcpi_rtt > 0 {
                tcp_rtt.push(u64::from(ti.tcpi_rtt));
            }
            if ti.tcpi_min_rtt > 0 && ti.tcpi_min_rtt < u32::MAX {
                tcp_min_rtt.push(u64::from(ti.tcpi_min_rtt));
            }
        }
    }

    out.sniff = compute_percentiles(&mut sniff);
    out.decision = compute_percentiles(&mut decision);
    out.geoip_dns_wait = compute_percentiles(&mut geoip_all);
    out.geoip_dns_wait_triggered = compute_percentiles(&mut geoip_trig);
    out.tcp_connect = compute_percentiles(&mut tcp_connect);
    out.tls_handshake = compute_percentiles(&mut tls_hs);
    out.stream_open = compute_percentiles(&mut stream_open);
    out.lave_overhead = compute_percentiles(&mut lave_oh);
    out.origin_ttfb = compute_percentiles(&mut origin_ttfb);
    out.total_ttfb = compute_percentiles(&mut total_ttfb);
    out.tcp_rtt = compute_percentiles(&mut tcp_rtt);
    out.tcp_min_rtt = compute_percentiles(&mut tcp_min_rtt);
    out
}

fn compute_percentiles(us_samples: &mut [u64]) -> StagePercentiles {
    if us_samples.is_empty() {
        return StagePercentiles::default();
    }
    us_samples.sort_unstable();
    let pick = |q: f64| -> f64 {
        let max_idx = us_samples.len() - 1;
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let idx = ((max_idx as f64) * q).round() as usize;
        let us = us_samples[idx.min(max_idx)];
        #[allow(clippy::cast_precision_loss)]
        let ms = (us as f64) / 1000.0;
        (ms * 10.0).round() / 10.0
    };
    StagePercentiles {
        count: us_samples.len(),
        p50_ms: Some(pick(0.50)),
        p90_ms: Some(pick(0.90)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(
        id: u64,
        exit: &str,
        decision: &'static str,
        src: SessionSource,
    ) -> WaterfallRecord {
        WaterfallRecord {
            id,
            host: format!("host{id}.example"),
            dst_ip: None,
            port: 443,
            decision,
            exit: exit.to_owned(),
            rule_source: "profile",
            session_source: src,
            accept_epoch_ms: 1_700_000_000_000 + id,
            accept_us: 0,
            first_client_byte_us: Some(500),
            sniff_done_us: Some(1_000),
            decision_start_us: Some(1_000),
            decision_end_us: Some(1_000 + id * 10_000),
            geoip_dns_wait_us: if id.is_multiple_of(2) { id * 9_000 } else { 0 },
            session_acquired_us: Some(2_000 + id * 10_000),
            tcp_connected_us: if src == SessionSource::Cold {
                Some(52_000 + id * 10_000)
            } else {
                None
            },
            tls_done_us: if src == SessionSource::Cold {
                Some(102_000 + id * 10_000)
            } else {
                None
            },
            stream_open_sent_us: Some(103_000 + id * 10_000),
            first_up_byte_us: Some(103_000 + id * 10_000),
            first_down_byte_us: Some(203_000 + id * 10_000),
            closed_us: 250_000 + id * 10_000,
            bytes_up: 1024,
            bytes_down: 4096,
            close_reason: "ok",
            tcp_info: Some(TcpInfoSnapshot {
                tcpi_rtt: 45_000,
                tcpi_min_rtt: 41_000,
                tcpi_total_retrans: 1,
            }),
        }
    }

    #[test]
    fn stream_timing_is_optional_flat_and_evicts_with_its_flow() {
        let ring = WaterfallRing::new(2);
        let plain = sample_record(1, "A", "proxy", SessionSource::Warm);
        let flow = sample_record(2, "B", "proxy", SessionSource::Cold);
        let timing = StreamTiming {
            small_reads: 12,
            active_pauses: 1,
            max_pause_us: 410_000,
            ..Default::default()
        };
        ring.push(plain.clone());
        ring.push_detailed(flow.clone(), Some(timing));
        let mut data = serde_json::to_value(ring.recent_detailed(2)).unwrap();
        assert_eq!(data[0]["streamTiming"]["maxPauseUs"], 410_000);
        assert_eq!(data[0]["streamTiming"]["activePauses"], 1);
        data[0].as_object_mut().unwrap().remove("streamTiming");
        assert_eq!(data, serde_json::to_value(ring.recent(2)).unwrap());
        let reference = WaterfallRing::new(2);
        reference.push(plain);
        reference.push(flow);
        assert_eq!(
            serde_json::to_value(ring.summary()).unwrap(),
            serde_json::to_value(reference.summary()).unwrap()
        );
        for id in [3, 4] {
            ring.push(sample_record(id, "C", "proxy", SessionSource::Warm));
        }
        assert!(
            ring.recent_detailed(10)
                .iter()
                .all(|r| r.stream_timing.is_none())
        );
    }

    #[test]
    fn ring_evicts_oldest_and_summarizes_by_node() {
        let ring = WaterfallRing::new(4);
        ring.push(sample_record(1, "HK-01", "proxy", SessionSource::Warm));
        ring.push(sample_record(2, "HK-01", "proxy", SessionSource::Cold));
        ring.push(sample_record(3, "DIRECT", "direct", SessionSource::Direct));
        ring.push(sample_record(4, "REJECT", "reject", SessionSource::None));
        ring.push(sample_record(5, "HK-01", "proxy", SessionSource::Warm));

        let recent = ring.recent(10);
        assert_eq!(recent.len(), 4);
        assert_eq!(recent[0].id, 5);
        assert_eq!(recent[3].id, 2);

        let sum = ring.summary();
        assert_eq!(sum.capacity, 4);
        assert_eq!(sum.total_flows, 4);
        assert_eq!(sum.overall.proxy_flows, 2);
        assert_eq!(sum.overall.direct_flows, 1);
        assert_eq!(sum.overall.reject_flows, 1);
        assert_eq!(sum.overall.session_sources.warm, 1);
        assert_eq!(sum.overall.session_sources.cold, 1);
        assert_eq!(sum.overall.total_retrans, 4);
        assert!(sum.by_node.contains_key("HK-01"));
        assert!(sum.by_node.contains_key("DIRECT"));
        assert!(sum.by_node.contains_key("REJECT"));
        let hk = &sum.by_node["HK-01"];
        assert_eq!(hk.flows, 2);
        assert_eq!(hk.tcp_rtt.p50_ms, Some(45.0));
        assert_eq!(hk.tcp_min_rtt.p50_ms, Some(41.0));
        assert_eq!(hk.origin_ttfb.p50_ms, Some(100.0));
    }
}
