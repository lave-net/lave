//! Interactive live Demo engine (`laved demo`) backed by the REAL Lave Rust 2024
//! routing profile, `WRL v1` compiler/explainer, Fake-IP DNS server, Mixed proxy, and `nftables`
//! ruleset generator.
//!
//! Synthetic LAN traffic flows through the REAL `TunnelRouter::explain_route()` so switching
//! modes, changing policy groups, or hot-applying custom `WRL v1` rules immediately alters live
//! switchyard routing, counters, and itinerary traces!

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use lave_core::profile::{CompiledRoutingProfile, NetworkKind};
use lave_runtime::{NodeProbeResult, ProbeProgressSnapshot, RecentFlowRecord, TunnelRouter};

use crate::dns_server::DnsCountersSnapshot;
use crate::mixed_proxy::DataPlaneStats;
use crate::nftables::CnIpSets;

/// Starter `WRL v1` overlay loaded in `laved demo`.
pub const DEMO_WRL_RULES: &str = "\
version 1

# Lave OpenWrt 演示规则叠层（修改并点击「热应用规则」可即时影响右侧分流道岔图）
set lan = [ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, fc00::/7 ]
set ai  = [ suffix(openai.com), suffix(chatgpt.com), suffix(anthropic.com), domain(claude.ai), suffix(gemini.google.com) ]

# 1. 局域网 / Tailscale 零解析直连
rule ip(lan) @no-resolve -> direct

# 2. 常见广告与追踪静默丢弃
rule suffix(doubleclick.net) || suffix(ads.example.com) -> reject(drop)

# 3. YouTube 代理 QUIC 秒退 HTTP/2（根治 4K 视频转圈）
rule (suffix(googlevideo.com) || suffix(youtube.com)) && udp:443 -> reject(quic)

# 4. AI 服务固定出口（@sticky 禁用对冲，防风控掉登）
rule set(ai) -> \"🤖 AI 专线\" @dns(fake) @sticky

# 5. 编译期回归自检断言
expect 192.168.1.50:445/tcp -> direct
expect api.openai.com:443/tcp -> \"🤖 AI 专线\"
expect r3.googlevideo.com:443/udp -> reject(quic)
expect pixel.doubleclick.net:443/tcp -> reject(drop)
";

/// Sample China IPv4/IPv6 CIDR list used for live `nftables` preview in Demo mode.
pub fn demo_cn_ip_sets() -> CnIpSets {
    CnIpSets {
        ipv4: vec![
            "1.0.1.0/24".to_owned(),
            "14.116.0.0/16".to_owned(),
            "36.96.0.0/12".to_owned(),
            "114.114.114.0/24".to_owned(),
            "119.29.29.0/24".to_owned(),
            "223.5.5.0/24".to_owned(),
        ],
        ipv6: vec![
            "2400:3200::/32".to_owned(),
            "2408:8000::/20".to_owned(),
            "2409:8000::/20".to_owned(),
        ],
    }
}

/// Builds a rich, valid `CompiledRoutingProfile` with 6 demo `AnyTLS` nodes, 5 strategy groups,
/// and realistic split-routing rules for `laved demo`.
#[allow(clippy::too_many_lines)]
pub fn demo_profile_json() -> Vec<u8> {
    let nodes = [
        (
            "🇭🇰 香港 01 · IPLC",
            "198.51.100.11",
            443,
            "hk01.demo.lave.invalid",
            "1111111111111111111111111111111111111111111111111111111111111111",
        ),
        (
            "🇯🇵 东京 01 · IIJ",
            "198.51.100.12",
            443,
            "jp01.demo.lave.invalid",
            "2222222222222222222222222222222222222222222222222222222222222222",
        ),
        (
            "🇸🇬 新加坡 02 · BGP",
            "198.51.100.13",
            443,
            "sg02.demo.lave.invalid",
            "3333333333333333333333333333333333333333333333333333333333333333",
        ),
        (
            "🇺🇸 洛杉矶 01 · CN2",
            "198.51.100.14",
            443,
            "us01.demo.lave.invalid",
            "4444444444444444444444444444444444444444444444444444444444444444",
        ),
        (
            "🇬🇧 伦敦 01 · 住宅",
            "198.51.100.15",
            443,
            "uk01.demo.lave.invalid",
            "5555555555555555555555555555555555555555555555555555555555555555",
        ),
        (
            "🇩🇪 法兰克福 01",
            "198.51.100.16",
            443,
            "de01.demo.lave.invalid",
            "6666666666666666666666666666666666666666666666666666666666666666",
        ),
    ];
    let node_json: Vec<serde_json::Value> = nodes
        .iter()
        .map(|(name, ip, port, sni, fp)| {
            serde_json::json!({
                "name": name,
                "type": "anytls",
                "server": ip,
                "port": port,
                "password": String::from("demo-not-a-real-secret"),
                "sni": sni,
                "alpn": ["h2", "http/1.1"],
                "fingerprint": fp,
                "udp": true
            })
        })
        .collect();
    let names: Vec<&str> = nodes.iter().map(|n| n.0).collect();

    let doc = serde_json::json!({
        "version": 1,
        "sourceSHA256": "lave-openwrt-interactive-demo-v1",
        "nodes": node_json,
        "groups": [
            {
                "name": "🚀 节点选择",
                "type": "select",
                "proxies": ["⚡ 自动优选", names[0], names[1], names[2], names[3], names[4], names[5], "DIRECT"]
            },
            {
                "name": "⚡ 自动优选",
                "type": "url-test",
                "proxies": names,
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
                "tolerance": 40
            },
            {
                "name": "🤖 AI 专线",
                "type": "select",
                "proxies": [names[1], names[3], names[2], names[4], "🚀 节点选择"]
            },
            {
                "name": "🎬 流媒体",
                "type": "select",
                "proxies": [names[2], names[0], names[1], names[3], "🚀 节点选择"]
            },
            {
                "name": "🍎 苹果服务",
                "type": "select",
                "proxies": ["DIRECT", "🚀 节点选择", names[0]]
            }
        ],
        "rules": [
            { "target": "DIRECT", "atoms": [{ "kind": "IP-CIDR", "value": "10.0.0.0/8", "noResolve": true }] },
            { "target": "DIRECT", "atoms": [{ "kind": "IP-CIDR", "value": "172.16.0.0/12", "noResolve": true }] },
            { "target": "DIRECT", "atoms": [{ "kind": "IP-CIDR", "value": "192.168.0.0/16", "noResolve": true }] },
            { "target": "DIRECT", "atoms": [{ "kind": "IP-CIDR", "value": "127.0.0.0/8", "noResolve": true }] },
            { "target": "DIRECT", "atoms": [{ "kind": "IP-CIDR", "value": "100.64.0.0/10", "noResolve": true }] },
            { "target": "REJECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "doubleclick.net", "noResolve": false }] },
            { "target": "REJECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "googlesyndication.com", "noResolve": false }] },
            { "target": "🤖 AI 专线", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "openai.com", "noResolve": false }] },
            { "target": "🤖 AI 专线", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "anthropic.com", "noResolve": false }] },
            { "target": "🤖 AI 专线", "atoms": [{ "kind": "DOMAIN", "value": "claude.ai", "noResolve": false }] },
            { "target": "🎬 流媒体", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "youtube.com", "noResolve": false }] },
            { "target": "🎬 流媒体", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "googlevideo.com", "noResolve": false }] },
            { "target": "🎬 流媒体", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "netflix.com", "noResolve": false }] },
            { "target": "🍎 苹果服务", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "apple.com", "noResolve": false }] },
            { "target": "🍎 苹果服务", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "icloud.com", "noResolve": false }] },
            { "target": "DIRECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "cn", "noResolve": false }] },
            { "target": "DIRECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "baidu.com", "noResolve": false }] },
            { "target": "DIRECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "qq.com", "noResolve": false }] },
            { "target": "DIRECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "weixin.qq.com", "noResolve": false }] },
            { "target": "DIRECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "bilibili.com", "noResolve": false }] },
            { "target": "DIRECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "taobao.com", "noResolve": false }] },
            { "target": "DIRECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "jd.com", "noResolve": false }] },
            { "target": "DIRECT", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "163.com", "noResolve": false }] },
            { "target": "🚀 节点选择", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "google.com", "noResolve": false }] },
            { "target": "🚀 节点选择", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "github.com", "noResolve": false }] },
            { "target": "🚀 节点选择", "atoms": [{ "kind": "DOMAIN-SUFFIX", "value": "cloudflare.com", "noResolve": false }] },
            { "target": "🚀 节点选择", "atoms": [] }
        ],
        "providers": {},
        "geo": {},
        "settings": {
            "mode": "rule",
            "unified-delay": true,
            "dns": {
                "enable": true,
                "ipv6": false,
                "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.19.0.0/16",
                "default-nameserver": ["223.5.5.5", "119.29.29.29"],
                "nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
                "direct-nameserver": ["223.5.5.5", "119.29.29.29"],
                "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29"]
            }
        }
    });
    let bytes = serde_json::to_vec(&doc).expect("serialize demo profile");
    assert!(
        CompiledRoutingProfile::from_json_bytes(&bytes).is_ok(),
        "demo profile must pass strict validation"
    );
    bytes
}

fn base_latency_for_node(name: &str) -> u32 {
    if name.contains("香港") {
        28
    } else if name.contains("东京") {
        54
    } else if name.contains("新加坡") {
        68
    } else if name.contains("洛杉矶") {
        142
    } else if name.contains("法兰克福") {
        196
    } else if name.contains("伦敦") {
        214
    } else {
        88
    }
}

struct DemoProbeJob {
    job_id: u64,
    started: Instant,
    nodes: Vec<(String, u32)>,
}

/// Live demo traffic & streaming probe simulator layered over the real `TunnelRouter`.
pub struct DemoSimulator {
    pub active: AtomicBool,
    pub forwarded: AtomicU64,
    pub direct: AtomicU64,
    pub rejected: AtomicU64,
    pub pool_hits: AtomicU64,
    pub pool_misses: AtomicU64,
    pub pool_prewarmed: AtomicU64,
    pub pool_recycled: AtomicU64,
    pub sni_healed: AtomicU64,
    pub hedged_wins: AtomicU64,
    pub ewma_ttfb_ms: AtomicU64,
    pub dns_queries: AtomicU64,
    pub dns_fake_hits: AtomicU64,
    pub dns_aaaa_filtered: AtomicU64,
    pub dns_https_filtered: AtomicU64,
    pub dns_real_replies: AtomicU64,
    pub next_flow_id: AtomicU64,
    pub flows: Mutex<VecDeque<RecentFlowRecord>>,
    pub ttfb_samples: Mutex<VecDeque<u64>>,
    pub latencies: Mutex<HashMap<String, u32>>,
    probe_seq: AtomicU64,
    active_probe: Mutex<Option<DemoProbeJob>>,
}

impl std::fmt::Debug for DemoSimulator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DemoSimulator")
            .field("active", &self.active.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Default for DemoSimulator {
    fn default() -> Self {
        Self::new()
    }
}

impl DemoSimulator {
    pub fn new() -> Self {
        let mut init_lat = HashMap::new();
        for name in [
            "🇭🇰 香港 01 · IPLC",
            "🇯🇵 东京 01 · IIJ",
            "🇸🇬 新加坡 02 · BGP",
            "🇺🇸 洛杉矶 01 · CN2",
            "🇬🇧 伦敦 01 · 住宅",
            "🇩🇪 法兰克福 01",
        ] {
            init_lat.insert(name.to_owned(), base_latency_for_node(name));
        }
        Self {
            active: AtomicBool::new(true),
            forwarded: AtomicU64::new(0),
            direct: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            pool_hits: AtomicU64::new(0),
            pool_misses: AtomicU64::new(0),
            pool_prewarmed: AtomicU64::new(3),
            pool_recycled: AtomicU64::new(0),
            sni_healed: AtomicU64::new(1),
            hedged_wins: AtomicU64::new(0),
            ewma_ttfb_ms: AtomicU64::new(0),
            dns_queries: AtomicU64::new(0),
            dns_fake_hits: AtomicU64::new(0),
            dns_aaaa_filtered: AtomicU64::new(0),
            dns_https_filtered: AtomicU64::new(0),
            dns_real_replies: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(10_000),
            flows: Mutex::new(VecDeque::with_capacity(64)),
            ttfb_samples: Mutex::new(VecDeque::with_capacity(60)),
            latencies: Mutex::new(init_lat),
            probe_seq: AtomicU64::new(9000),
            active_probe: Mutex::new(None),
        }
    }

    /// Generates one synthetic LAN request and routes it through the REAL `TunnelRouter::explain_route()`.
    #[allow(clippy::too_many_lines)]
    pub fn emit_tick(&self, router: &TunnelRouter, stats: &DataPlaneStats, tick: u64) {
        const SAMPLES: &[(&str, u16, NetworkKind)] = &[
            ("api.openai.com", 443, NetworkKind::Tcp),
            ("www.youtube.com", 443, NetworkKind::Tcp),
            ("r3.googlevideo.com", 443, NetworkKind::Udp),
            ("github.com", 443, NetworkKind::Tcp),
            ("weixin.qq.com", 443, NetworkKind::Tcp),
            ("www.baidu.com", 443, NetworkKind::Tcp),
            ("claude.ai", 443, NetworkKind::Tcp),
            ("pixel.doubleclick.net", 443, NetworkKind::Tcp),
            ("www.bilibili.com", 443, NetworkKind::Tcp),
            ("www.google.com", 443, NetworkKind::Tcp),
            ("192.168.1.50", 445, NetworkKind::Tcp),
            ("www.apple.com", 443, NetworkKind::Tcp),
            ("api.github.com", 443, NetworkKind::Tcp),
            ("netflix.com", 443, NetworkKind::Tcp),
            ("tracker.ads.example.com", 443, NetworkKind::Tcp),
            ("uu.163.com", 443, NetworkKind::Udp),
        ];

        let (host, port, net) = SAMPLES[(tick as usize) % SAMPLES.len()];
        let exp = router.explain_route(host, port, net, None);

        // Simulate DNS query matching real Fake-IP decision
        if host.parse::<std::net::IpAddr>().is_err() {
            self.dns_queries.fetch_add(1, Ordering::Relaxed);
            if router.should_fake_ip(host, 1) {
                let _ = router.fake_ip.allocate(host);
                self.dns_fake_hits.fetch_add(1, Ordering::Relaxed);
                if tick.is_multiple_of(2) {
                    self.dns_aaaa_filtered.fetch_add(1, Ordering::Relaxed);
                }
                if tick.is_multiple_of(3) {
                    self.dns_https_filtered.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                self.dns_real_replies.fetch_add(1, Ordering::Relaxed);
            }
        }

        let jitter = tick.wrapping_mul(37) % 23;
        let (pool_hit, hedged, dial_ms, ttfb_ms) = match exp.decision {
            "proxy" => {
                self.forwarded.fetch_add(1, Ordering::Relaxed);
                let base = u64::from(base_latency_for_node(&exp.exit));
                let hit = !tick.is_multiple_of(5);
                if hit {
                    self.pool_hits.fetch_add(1, Ordering::Relaxed);
                    self.pool_recycled.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.pool_misses.fetch_add(1, Ordering::Relaxed);
                    self.pool_prewarmed.fetch_add(1, Ordering::Relaxed);
                }
                let h = tick.is_multiple_of(11)
                    && !exp.rule_text.as_deref().unwrap_or("").contains("@sticky");
                if h {
                    self.hedged_wins.fetch_add(1, Ordering::Relaxed);
                }
                let dial = if hit { 1 } else { base / 2 + jitter };
                let ttfb = base + jitter + if hit { 8 } else { base / 2 };
                stats
                    .bytes_up
                    .fetch_add(1_800 + jitter * 120, Ordering::Relaxed);
                stats
                    .bytes_down
                    .fetch_add(24_000 + jitter * 4_200, Ordering::Relaxed);
                (hit, h, Some(dial), Some(ttfb))
            }
            "direct" => {
                self.direct.fetch_add(1, Ordering::Relaxed);
                let ttfb = 14 + (jitter % 18);
                stats
                    .bytes_up
                    .fetch_add(1_200 + jitter * 90, Ordering::Relaxed);
                stats
                    .bytes_down
                    .fetch_add(18_000 + jitter * 2_400, Ordering::Relaxed);
                (false, false, Some(6 + jitter % 8), Some(ttfb))
            }
            _ => {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                (false, false, Some(0), None)
            }
        };

        if let Some(ms) = ttfb_ms {
            let prev = self.ewma_ttfb_ms.load(Ordering::Relaxed);
            let smoothed = if prev == 0 { ms } else { (prev * 3 + ms) / 4 };
            self.ewma_ttfb_ms.store(smoothed, Ordering::Relaxed);
            let mut ring = self
                .ttfb_samples
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if ring.len() >= 60 {
                ring.pop_front();
            }
            ring.push_back(ms);
        }

        let id = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let mut ring = self
            .flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if ring.len() >= 64 {
            ring.pop_front();
        }
        ring.push_back(RecentFlowRecord {
            id,
            host: host.to_owned(),
            port,
            network: net.as_str(),
            action: exp.action,
            exit: exp.exit,
            rule_source: exp.rule_source,
            rule_line: exp.rule_line,
            rule_name: exp.rule_text.clone(),
            rule_group: exp.group_chain.first().cloned(),
            pool_hit,
            stale_redial: false,
            dial_ms,
            ttfb_ms,
            hedged,
            sticky: exp
                .rule_text
                .as_deref()
                .is_some_and(|t| t.contains("@sticky")),
            failed: false,
            timestamp_ms: ts,
        });
    }

    pub fn dns_snapshot(&self, real: &DnsCountersSnapshot) -> DnsCountersSnapshot {
        DnsCountersSnapshot {
            queries: real.queries + self.dns_queries.load(Ordering::Relaxed),
            fake_ip_hits: real.fake_ip_hits + self.dns_fake_hits.load(Ordering::Relaxed),
            real_replies: real.real_replies + self.dns_real_replies.load(Ordering::Relaxed),
            aaaa_filtered: real.aaaa_filtered + self.dns_aaaa_filtered.load(Ordering::Relaxed),
            https_filtered: real.https_filtered + self.dns_https_filtered.load(Ordering::Relaxed),
            errors: real.errors,
        }
    }

    /// Starts a smooth streaming demo latency sweep across the current profile's nodes.
    pub fn start_demo_probe(&self, node_names: &[String]) -> u64 {
        let job_id = self.probe_seq.fetch_add(1, Ordering::Relaxed);
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(7, |d| d.subsec_millis());
        let nodes: Vec<(String, u32)> = node_names
            .iter()
            .enumerate()
            .map(|(idx, name)| {
                let jitter = (seed.wrapping_add((idx as u32) * 19)) % 15;
                (name.clone(), base_latency_for_node(name) + jitter)
            })
            .collect();
        *self
            .active_probe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(DemoProbeJob {
            job_id,
            started: Instant::now(),
            nodes,
        });
        job_id
    }

    pub fn poll_demo_probe(&self, job_id: u64) -> Option<ProbeProgressSnapshot> {
        let guard = self
            .active_probe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let job = guard.as_ref().filter(|j| j.job_id == job_id)?;
        let elapsed_ms = u64::try_from(job.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let total = job.nodes.len();
        let completed = ((elapsed_ms / 180) as usize + 1).min(total);
        let mut results = Vec::with_capacity(completed);
        let mut lat_map = self
            .latencies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (name, ms) in job.nodes.iter().take(completed) {
            lat_map.insert(name.clone(), *ms);
            results.push(NodeProbeResult {
                name: name.clone(),
                latency_ms: Some(*ms),
                ok: true,
            });
        }
        Some(ProbeProgressSnapshot {
            job_id,
            total,
            completed,
            done: completed >= total,
            elapsed_ms,
            results,
        })
    }

    /// Spawns a background task feeding realistic routed requests every 1.25s while `active == true`.
    pub fn spawn_driver(
        self: &Arc<Self>,
        router: Arc<ArcSwap<TunnelRouter>>,
        stats: Arc<DataPlaneStats>,
    ) -> tokio::task::JoinHandle<()> {
        let sim = Arc::clone(self);
        // Pre-seed 14 realistic initial requests so the Switchyard & latency strip look alive on first load!
        {
            let r = router.load_full();
            for t in 0..14 {
                sim.emit_tick(&r, &stats, t);
            }
        }
        tokio::spawn(async move {
            let mut tick = 14u64;
            let mut interval = tokio::time::interval(Duration::from_millis(1250));
            loop {
                interval.tick().await;
                if sim.active.load(Ordering::Relaxed) {
                    let r = router.load_full();
                    sim.emit_tick(&r, &stats, tick);
                    tick = tick.wrapping_add(1);
                }
            }
        })
    }
}
