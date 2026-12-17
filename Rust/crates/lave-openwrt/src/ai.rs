//! Native AI & MCP (Model Context Protocol, Streamable HTTP JSON-RPC 2.0) Control Plane
//! for `laved` (Lave `OpenWrt` soft-router proxy daemon).
//!
//! Exposes a rich, self-describing, safety-hardened AI interface:
//! - `GET  /.well-known/agent.json` & `GET /ai/v1/manifest` — Agent Card & capability manifest
//! - `GET  /ai/v1/llms.txt` — Token-efficient Markdown guide for LLMs
//! - `GET  /ai/v1/openapi.json` — `OpenAPI` 3.1.0 specification
//! - `GET  /ai/v1/context` — Compact token-budgeted household/router context digest
//! - `GET  /ai/v1/tools` — Complete tool catalog (JSON Schema + `OpenAI` function schema + MCP annotations)
//! - `POST /ai/v1/tools/{name}` & `POST /ai/v1/invoke` — Direct REST tool invocation with `dryRun` & `autoRollbackSecs`
//! - `POST /ai/v1/batch` — Multi-tool batch execution in one round-trip
//! - `POST /ai/v1/mcp` — Native MCP Streamable HTTP JSON-RPC 2.0 (`tools`, `resources`, `prompts`)
//! - `GET/POST /ai/v1/snapshots`, `POST /ai/v1/rollback`, `POST /ai/v1/confirm`, `GET /ai/v1/audit`
//!
//! Security invariants:
//! - Secrets (`api_secret`, raw subscription URLs with tokens, node passwords/usernames) are NEVER
//!   returned in any AI read, context, resource, or audit payload.
//! - All mutating operations capture a pre-change snapshot, support `dryRun: true`, and optionally
//!   arm a dead-man's-switch `autoRollbackSecs` timer so an AI agent can never brick the router.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lave_core::resources::inspect_external_resource;
use lave_core::wrl::{WrlEngine, import_foreign_rules};
use lave_runtime::TunnelRouterOptions;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::oneshot;

use crate::api::{
    ApiContext, CONTROL_API_VERSION, HttpRequest, HttpResponse, UpdateRouterCfgReq,
    apply_router_cfg_patch, build_doctor_json, build_telemetry_json, handle_network_reset_inner,
    load_cn_sets_for_preview, locked, parse_trace_spec, read_dataplane_active_state,
    router_hostname, trigger_subscription_opts,
};
use crate::config::{AclMode, RouterConfig, save_persisted_choices};
use crate::linux_sys::{read_process_fd_count, read_process_rss_bytes};
use crate::nftables::{generate_nftables_ruleset, render_ip_route_commands};
use crate::subscription::{SubKind, now_ms};

pub const AI_PROTOCOL_VERSION: &str = "1.0.0";
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_SNAPSHOTS: usize = 32;
const MAX_AUDIT_ENTRIES: usize = 256;
const MAX_BATCH_CALLS: usize = 32;
const MAX_BATCH_TARGETS: usize = 50;
const MIN_AUTO_ROLLBACK_SECS: u64 = 5;
const MAX_AUTO_ROLLBACK_SECS: u64 = 600;

/// Serializable snapshot of mutable Lave runtime & router settings for instant rollback.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LaveSnapshot {
    pub id: String,
    pub created_at_ms: u64,
    pub label: String,
    pub reason: Option<String>,
    pub routing_mode: String,
    pub forced_node: Option<String>,
    pub choices: HashMap<String, String>,
    pub prefer_reliable_google: bool,
    pub wrl_source: String,
    pub intercept: bool,
    #[serde(skip)]
    pub router_config: RouterConfig,
}

impl LaveSnapshot {
    fn summary_json(&self) -> Value {
        json!({
            "id": self.id,
            "createdAtMs": self.created_at_ms,
            "label": self.label,
            "reason": self.reason,
            "routingMode": self.routing_mode,
            "forcedNode": self.forced_node,
            "choiceCount": self.choices.len(),
            "wrlLines": self.wrl_source.lines().count(),
            "intercept": self.intercept,
            "topology": self.router_config.topology.as_str(),
            "proxyMode": self.router_config.proxy_mode.as_str(),
            "wanfuseDscpBridge": self.router_config.wanfuse_dscp_bridge,
        })
    }
}

struct PendingRollback {
    change_id: String,
    snapshot_id: String,
    tool: String,
    armed_at_ms: u64,
    expires_at_ms: u64,
    cancel_tx: Option<oneshot::Sender<()>>,
}

impl PendingRollback {
    fn summary_json(&self) -> Value {
        let now = now_ms();
        json!({
            "changeId": self.change_id,
            "snapshotId": self.snapshot_id,
            "tool": self.tool,
            "armedAtMs": self.armed_at_ms,
            "expiresAtMs": self.expires_at_ms,
            "remainingSecs": self.expires_at_ms.saturating_sub(now) / 1000,
        })
    }
}

/// Structured audit record for every AI tool call (secrets strictly redacted).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub id: u64,
    pub timestamp_ms: u64,
    pub caller: String,
    pub protocol: String,
    pub tool: String,
    pub risk_level: &'static str,
    pub dry_run: bool,
    pub ok: bool,
    pub duration_ms: u64,
    pub snapshot_id: Option<String>,
    pub change_id: Option<String>,
    pub reason: Option<String>,
    pub summary: String,
    pub error: Option<String>,
}

/// Runtime state for Lave's AI control plane (snapshots, dead-man's switch, audit ring buffer).
pub struct AiRuntime {
    dns_listener: Option<Arc<crate::dns_server::ListenerCounters>>,
    snapshots: Mutex<VecDeque<LaveSnapshot>>,
    pending_rollback: Mutex<Option<PendingRollback>>,
    audit_log: Mutex<VecDeque<AuditEntry>>,
    seq: AtomicU64,
}

impl std::fmt::Debug for AiRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AiRuntime")
            .field("snapshots", &locked(&self.snapshots).len())
            .field("audit_entries", &locked(&self.audit_log).len())
            .finish_non_exhaustive()
    }
}

impl Default for AiRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl AiRuntime {
    #[must_use]
    pub fn new() -> Self {
        Self::with_dns(None)
    }

    pub(crate) fn with_dns(dns: Option<&crate::dns_server::RouterDnsServer>) -> Self {
        Self {
            dns_listener: dns.map(|server| Arc::clone(&server.counters)),
            snapshots: Mutex::new(VecDeque::with_capacity(MAX_SNAPSHOTS)),
            pending_rollback: Mutex::new(None),
            audit_log: Mutex::new(VecDeque::with_capacity(MAX_AUDIT_ENTRIES)),
            seq: AtomicU64::new(1),
        }
    }

    pub(crate) fn dns_health(&self) -> Option<Value> {
        self.dns_listener
            .as_ref()
            .map(|stats| stats.health.snapshot())
    }

    fn dns_error_breakdown(&self) -> Option<Value> {
        self.dns_listener
            .as_ref()
            .map(|stats| stats.error_breakdown())
    }

    fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn capture_snapshot(
        &self,
        ctx: &ApiContext,
        label: impl Into<String>,
        reason: Option<String>,
    ) -> LaveSnapshot {
        let router = ctx.router.load_full();
        let cfg = locked(&ctx.config).clone();
        let wrl = locked(&ctx.wrl_source).clone();
        let intercept = ctx.intercept.load(Ordering::Relaxed);
        let id = format!("wl-snap-{}", self.next_seq());
        let snap = LaveSnapshot {
            id,
            created_at_ms: now_ms(),
            label: label.into(),
            reason,
            routing_mode: router.current_mode().to_owned(),
            forced_node: router.current_forced_node(),
            choices: router.current_choices(),
            prefer_reliable_google: router.prefer_reliable_google(),
            wrl_source: wrl,
            intercept,
            router_config: cfg,
        };
        let mut guard = locked(&self.snapshots);
        if guard.len() >= MAX_SNAPSHOTS {
            guard.pop_front();
        }
        guard.push_back(snap.clone());
        snap
    }

    fn get_snapshot(&self, id: Option<&str>) -> Option<LaveSnapshot> {
        let guard = locked(&self.snapshots);
        match id {
            Some(target) => guard.iter().rev().find(|s| s.id == target).cloned(),
            None => guard.back().cloned(),
        }
    }

    fn list_snapshots_json(&self) -> Vec<Value> {
        locked(&self.snapshots)
            .iter()
            .rev()
            .map(LaveSnapshot::summary_json)
            .collect()
    }

    fn pending_rollback_json(&self) -> Option<Value> {
        locked(&self.pending_rollback)
            .as_ref()
            .map(PendingRollback::summary_json)
    }

    fn record_audit(&self, entry: AuditEntry) {
        let mut guard = locked(&self.audit_log);
        if guard.len() >= MAX_AUDIT_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(entry);
    }

    fn list_audit(&self, limit: usize) -> Vec<AuditEntry> {
        let guard = locked(&self.audit_log);
        guard
            .iter()
            .rev()
            .take(limit.clamp(1, MAX_AUDIT_ENTRIES))
            .cloned()
            .collect()
    }

    fn confirm_change(&self, change_id: Option<&str>) -> Result<Value, String> {
        let mut guard = locked(&self.pending_rollback);
        let Some(ref pending) = *guard else {
            return Err("no pending rollback timer is currently armed".to_owned());
        };
        if let Some(cid) = change_id
            && !cid.trim().is_empty()
            && pending.change_id != cid.trim()
        {
            return Err(format!(
                "pending changeId mismatch: active is '{}', got '{}'",
                pending.change_id, cid
            ));
        }
        let mut taken = guard.take().expect("checked Some");
        if let Some(tx) = taken.cancel_tx.take() {
            let _ = tx.send(());
        }
        Ok(json!({
            "confirmed": true,
            "changeId": taken.change_id,
            "snapshotId": taken.snapshot_id,
            "tool": taken.tool,
        }))
    }

    #[allow(clippy::needless_pass_by_value)]
    fn arm_auto_rollback(
        &self,
        ctx: &Arc<ApiContext>,
        snapshot_id: String,
        tool: String,
        secs: u64,
    ) -> Value {
        let clamped = secs.clamp(MIN_AUTO_ROLLBACK_SECS, MAX_AUTO_ROLLBACK_SECS);
        let change_id = format!("wl-chg-{}", self.next_seq());
        let armed_at = now_ms();
        let expires_at = armed_at.saturating_add(clamped * 1000);
        let (tx, rx) = oneshot::channel::<()>();

        {
            let mut guard = locked(&self.pending_rollback);
            if let Some(mut old) = guard.take()
                && let Some(old_tx) = old.cancel_tx.take()
            {
                let _ = old_tx.send(());
            }
            *guard = Some(PendingRollback {
                change_id: change_id.clone(),
                snapshot_id: snapshot_id.clone(),
                tool: tool.clone(),
                armed_at_ms: armed_at,
                expires_at_ms: expires_at,
                cancel_tx: Some(tx),
            });
        }

        let ctx_bg = Arc::clone(ctx);
        let cid_bg = change_id.clone();
        let sid_bg = snapshot_id.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = rx => {}
                () = tokio::time::sleep(Duration::from_secs(clamped)) => {
                    let should_revert = {
                        let mut guard = locked(&ctx_bg.ai.pending_rollback);
                        if guard.as_ref().is_some_and(|p| p.change_id == cid_bg) {
                            guard.take();
                            true
                        } else {
                            false
                        }
                    };
                    if should_revert {
                        let res = rollback_to_snapshot(&ctx_bg, Some(&sid_bg)).await;
                        ctx_bg.ai.record_audit(AuditEntry {
                            id: ctx_bg.ai.next_seq(),
                            timestamp_ms: now_ms(),
                            caller: "dead-mans-switch".to_owned(),
                            protocol: "timer".to_owned(),
                            tool: "lave_rollback_snapshot".to_owned(),
                            risk_level: "high",
                            dry_run: false,
                            ok: res.is_ok(),
                            duration_ms: 0,
                            snapshot_id: Some(sid_bg),
                            change_id: Some(cid_bg),
                            reason: Some(format!("unconfirmed after {clamped}s timeout")),
                            summary: "auto-reverted unconfirmed change".to_owned(),
                            error: res.err(),
                        });
                    }
                }
            }
        });

        json!({
            "changeId": change_id,
            "snapshotId": snapshot_id,
            "autoRollbackSecs": clamped,
            "expiresAtMs": expires_at,
            "confirmEndpoint": "POST /ai/v1/confirm",
        })
    }
}

/// Tool metadata descriptor supporting REST, `OpenAI` Function Calling, and MCP 2025-03-26.
#[allow(clippy::struct_excessive_bools)]
struct ToolSpec {
    name: &'static str,
    category: &'static str,
    title: &'static str,
    description: &'static str,
    risk_level: &'static str,
    read_only: bool,
    destructive: bool,
    idempotent: bool,
    open_world: bool,
    supports_dry_run: bool,
    supports_rollback: bool,
    input_schema: Value,
}

impl ToolSpec {
    fn to_catalog_json(&self) -> Value {
        json!({
            "name": self.name,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "riskLevel": self.risk_level,
            "supportsDryRun": self.supports_dry_run,
            "supportsRollback": self.supports_rollback,
            "inputSchema": self.input_schema,
            "annotations": {
                "title": self.title,
                "readOnlyHint": self.read_only,
                "destructiveHint": self.destructive,
                "idempotentHint": self.idempotent,
                "openWorldHint": self.open_world,
            },
            "openaiFunction": {
                "type": "function",
                "function": {
                    "name": self.name,
                    "description": self.description,
                    "parameters": self.input_schema,
                }
            }
        })
    }

    fn to_mcp_tool_json(&self) -> Value {
        json!({
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": {
                "title": self.title,
                "readOnlyHint": self.read_only,
                "destructiveHint": self.destructive,
                "idempotentHint": self.idempotent,
                "openWorldHint": self.open_world,
            }
        })
    }
}

fn empty_obj_schema() -> Value {
    json!({
        "type": "object",
        "properties": {},
        "additionalProperties": false
    })
}

#[allow(clippy::too_many_lines)]
fn tool_catalog() -> Vec<ToolSpec> {
    vec![
        // ── Group A: Observability & Context (Read-Only) ──
        ToolSpec {
            name: "lave_get_context_digest",
            category: "observability",
            title: "Get AI Context Digest",
            description: "Return a compact, token-efficient summary of Lave health, topology, active exit path, DNS/GeoAccel/WarmPool/SmartRoute/CAKE KPIs, WanFuse DSCP bridge state, and detected anomalies.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: empty_obj_schema(),
        },
        ToolSpec {
            name: "lave_get_health",
            category: "observability",
            title: "Get Daemon Health",
            description: "Return laved liveness, version, uptime, RSS memory, FD count, and intercept/dataplane state.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: empty_obj_schema(),
        },
        ToolSpec {
            name: "lave_get_telemetry",
            category: "observability",
            title: "Get Full Telemetry",
            description: "Return full real-time Lave telemetry including counters, DNS, dataPlane, warmPool, geoAccel, geoCnStatus, cake, smartRoute, choices, latencies, and epochs.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "includeFlows": { "type": "boolean", "description": "Include recentFlows array (default false to save tokens)" },
                    "includeSummary": { "type": "boolean", "description": "Include full profile summary (default false to save tokens)" }
                }
            }),
        },
        ToolSpec {
            name: "lave_get_doctor",
            category: "observability",
            title: "Run Built-in Health Doctor",
            description: "Run all 7 internal diagnostics: profile integrity, deterministic FNV-1a Fake-IP roundtrip, smart bypass (WeChat/Alipay/LAN), CN GeoIP, SO_MARK loop guard, rule warnings, and CAKE QoS.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: empty_obj_schema(),
        },
        ToolSpec {
            name: "lave_list_groups",
            category: "observability",
            title: "List Strategy Groups",
            description: "List routing strategy groups, their type (select/url-test/fallback), active selection, and candidate members with optional substring/type filter.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Case-insensitive substring filter on group name" },
                    "kind": { "type": "string", "description": "Filter by group type (e.g. select, url-test, fallback)" },
                    "includeMembers": { "type": "boolean", "description": "Include candidate member lists (default true)" }
                }
            }),
        },
        ToolSpec {
            name: "lave_list_nodes",
            category: "observability",
            title: "List Proxy Nodes",
            description: "List sanitized proxy nodes (protocol, dialer-proxy chain, WanFuse egress intent, measured latency). udp is the declared value (defaults to true). udpRelayAllowed reflects local relay eligibility with the current parent selection, without a connectivity probe. Credentials and endpoints are never exposed.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Case-insensitive substring filter on node name" },
                    "kind": { "type": "string", "description": "Filter by protocol kind (anytls, trojan, socks5)" },
                    "maxLatencyMs": { "type": "integer", "minimum": 1, "description": "Only return nodes with measured latency <= maxLatencyMs" },
                    "sortBy": { "type": "string", "enum": ["order", "latency", "name"], "description": "Sort order (default: order)" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
                }
            }),
        },
        ToolSpec {
            name: "lave_get_recent_flows",
            category: "observability",
            title: "Query Recent Traffic Flows",
            description: "Inspect recent proxy/direct/reject traffic flows with filters by host, action, ruleGroup, exit, network, or failedOnly.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string", "description": "Substring match on target host" },
                    "action": { "type": "string", "description": "Filter by action (DIRECT, REJECT, ANYTLS, TROJAN, SOCKS5)" },
                    "group": { "type": "string", "description": "Substring match on ruleGroup" },
                    "exit": { "type": "string", "description": "Substring match on resolved exit node" },
                    "network": { "type": "string", "enum": ["tcp", "udp"] },
                    "failedOnly": { "type": "boolean" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                }
            }),
        },
        ToolSpec {
            name: "lave_get_waterfall",
            category: "observability",
            title: "Get Per-Flow Latency Waterfall",
            description: "Inspect per-flow latency (decision, sniff, geoipDnsWait, streamOpen, originTtfb, totalTtfb, laveOverhead, tcpRtt, retrans). Optional streamTiming separates small-read gaps from local write waits. Neither measures individual tokens.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "exit": { "type": "string", "description": "Optional substring filter on exit node name" },
                    "host": { "type": "string", "description": "Optional substring filter on host" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "description": "Max records (default 50)" }
                }
            }),
        },
        ToolSpec {
            name: "lave_get_waterfall_summary",
            category: "observability",
            title: "Get Aggregated Latency Summary",
            description: "Return P50/P90 waterfall latencies overall and grouped per exit node.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: empty_obj_schema(),
        },
        ToolSpec {
            name: "lave_get_smart_route_heatmap",
            category: "observability",
            title: "Get WP7 SmartRoute Heatmap",
            description: "Return WP7 SmartRoute telemetry, tracked nodes, sticky entries, offload stats, and hourly heatmap.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: empty_obj_schema(),
        },
        ToolSpec {
            name: "lave_get_warm_pool",
            category: "observability",
            title: "Get WP3 Warm Pool Metrics",
            description: "Inspect WP3 warm TLS connection pool health, hit rate, AIMD cap, draining reuse, and stale hedge stats.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: empty_obj_schema(),
        },
        ToolSpec {
            name: "lave_get_geo_accel",
            category: "observability",
            title: "Get WP4 GeoIP & DoT Accelerator",
            description: "Inspect WP4 domestic DoT classifier, CN real-IP promotion counters, and kernel CN IPv4/IPv6 bypass counts.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: empty_obj_schema(),
        },
        ToolSpec {
            name: "lave_get_cake_status",
            category: "observability",
            title: "Get WP6 CAKE QoS Telemetry",
            description: "Inspect WP6 adaptive CAKE egress/ingress shaping rates, DoT RTT inflation, and fw4 flow-offloading conflict status.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: empty_obj_schema(),
        },
        ToolSpec {
            name: "lave_get_dns_status",
            category: "observability",
            title: "Get DNS & Fake-IP Status",
            description: "Inspect built-in Rust DNS engine counters, DNS mode, IPv6 mode, Fake-IP CIDR, and DNS profile flags.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: empty_obj_schema(),
        },
        ToolSpec {
            name: "lave_dns_inspect_domain",
            category: "diagnostics",
            title: "Inspect Domain DNS Classification",
            description: "Inspect how Lave DNS classifies one or more domains: shouldFakeIp, fakeIpZone, allocatedFakeIp, shouldNxdomain, isCnRealIp, dnsNeedsGeoip, and prefersReliableHttps.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "domain": { "type": "string", "description": "Single domain name to inspect" },
                    "domains": { "type": "array", "items": { "type": "string" }, "maxItems": 50, "description": "Batch of domain names (up to 50)" }
                }
            }),
        },
        ToolSpec {
            name: "lave_get_config",
            category: "observability",
            title: "Get Sanitized Configuration",
            description: "Read current routingMode, forcedNode, group choices, and all routerConfig flags (Tide, ACL, DNS, IPv6, WanFuse DSCP bridge). Secrets are never returned.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: empty_obj_schema(),
        },
        ToolSpec {
            name: "lave_get_wrl_rules",
            category: "observability",
            title: "Get WRL v1 Overlay Rules",
            description: "Read the active user WRL v1 overlay ruleset (with optional line numbers) and subscription layer offset metadata.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "numbered": { "type": "boolean", "description": "Include 1-based line numbers" }
                }
            }),
        },
        ToolSpec {
            name: "lave_get_subscriptions",
            category: "observability",
            title: "Get Subscription Sync Status",
            description: "Inspect node (Zhidu/airport) and rule subscription sync status, release IDs, ETag, schedule, usage, and last errors (URLs are safely masked).",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: empty_obj_schema(),
        },
        ToolSpec {
            name: "lave_preview_nftables",
            category: "observability",
            title: "Preview nftables & Policy Routes",
            description: "Render the generated isolated `table inet lave` nftables ruleset, Linux `ip rule`/`ip route` commands, and CN IPv4/IPv6 CIDR counts.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: empty_obj_schema(),
        },
        // ── Group B: Diagnostics, Tracing & Simulation ──
        ToolSpec {
            name: "lave_trace_route",
            category: "diagnostics",
            title: "Trace Single Route Decision",
            description: "Explain the exact Switchyard routing decision for `host[:port][/tcp|udp]` including matched rule, WRL line, group traversal chain, resolved exit node, DNS policy, and WanFuse intent.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "required": ["target"],
                "properties": {
                    "target": { "type": "string", "description": "Target in format host[:port][/tcp|udp], e.g. claude.ai:443/tcp" },
                    "resolvedIp": { "type": "string", "description": "Optional pre-resolved IPv4/IPv6 address" }
                }
            }),
        },
        ToolSpec {
            name: "lave_batch_trace",
            category: "diagnostics",
            title: "Batch Trace Multiple Routes",
            description: "Trace up to 50 targets in a single call to verify routing policies across AI services, streaming, domestic sites, LAN DDNS, and WanFuse bulk/primary domains.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "required": ["targets"],
                "properties": {
                    "targets": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 50,
                        "items": {
                            "oneOf": [
                                { "type": "string" },
                                {
                                    "type": "object",
                                    "required": ["target"],
                                    "properties": {
                                        "target": { "type": "string" },
                                        "resolvedIp": { "type": "string" }
                                    }
                                }
                            ]
                        }
                    }
                }
            }),
        },
        ToolSpec {
            name: "lave_check_wrl",
            category: "diagnostics",
            title: "Static Check WRL v1 Rules",
            description: "Compile and lint candidate WRL v1 source against the live profile (W001–W014 warnings/errors and all inline `expect` assertions) without applying.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "required": ["source"],
                "properties": {
                    "source": { "type": "string", "description": "Candidate WRL v1 source text" }
                }
            }),
        },
        ToolSpec {
            name: "lave_import_foreign_rules",
            category: "diagnostics",
            title: "Convert Foreign Rules to WRL v1",
            description: "Convert Clash/Mihomo, Surge, Loon, Quantumult X, or sing-box rule lines into WRL v1 syntax without applying.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "required": ["content"],
                "properties": {
                    "content": { "type": "string" },
                    "defaultAction": { "type": "string", "description": "Fallback policy name (default: Proxy)" }
                }
            }),
        },
        ToolSpec {
            name: "lave_inspect_external_resource",
            category: "diagnostics",
            title: "Inspect External Rule/Geo Resource",
            description: "Validate and summarize an external rule-set, domain-set, or GeoIP payload.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "required": ["kind", "content"],
                "properties": {
                    "kind": { "type": "string" },
                    "content": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "lave_probe_nodes",
            category: "diagnostics",
            title: "Run Live Node Latency Probe",
            description: "Start a concurrent latency probe across all exit nodes using SO_MARK physical-NIC bypass. Optionally waits up to `waitMs` (<=8000ms) for inline results.",
            risk_level: "low",
            read_only: true,
            destructive: false,
            idempotent: false,
            open_world: true,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "waitMs": { "type": "integer", "minimum": 0, "maximum": 8000, "description": "Optional synchronous wait in ms before returning snapshot (default 0 = async jobId)" }
                }
            }),
        },
        ToolSpec {
            name: "lave_poll_probe",
            category: "diagnostics",
            title: "Poll Node Latency Probe Job",
            description: "Poll progress and latency results of a node probe job started by lave_probe_nodes.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "required": ["jobId"],
                "properties": {
                    "jobId": { "type": "integer", "minimum": 1 }
                }
            }),
        },
        ToolSpec {
            name: "lave_diagnose_household",
            category: "diagnostics",
            title: "Run Household Full Network Diagnosis",
            description: "Composite one-shot audit combining doctor checks, critical household route traces (AI, Google, LAN DDNS, Tailscale, Apple Music, bulk CDN, gaming, QUIC), WanFuse DSCP bridge alignment, ACL bypass sanity, and anomaly detection.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "extraTargets": { "type": "array", "items": { "type": "string" }, "maxItems": 20 }
                }
            }),
        },
        // ── Group C: Safe Controlled Mutations ──
        ToolSpec {
            name: "lave_select_group_choice",
            category: "mutation",
            title: "Select Strategy Group Exit",
            description: "Switch one or more strategy group selections (validated against live profile members). Captures pre-change snapshot and supports dryRun & autoRollbackSecs.",
            risk_level: "medium",
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: true,
            supports_rollback: true,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "group": { "type": "string", "description": "Single strategy group name" },
                    "choice": { "type": "string", "description": "Selected member name for `group`" },
                    "choices": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Map of group -> member updates" }
                }
            }),
        },
        ToolSpec {
            name: "lave_set_routing_mode",
            category: "mutation",
            title: "Set Routing Mode",
            description: "Switch global routing mode (`rules`, `proxy`, `direct`, or `node` with `forcedNode`). Supports dryRun, auto-snapshot, and autoRollbackSecs.",
            risk_level: "medium",
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: true,
            supports_rollback: true,
            input_schema: json!({
                "type": "object",
                "required": ["routingMode"],
                "properties": {
                    "routingMode": { "type": "string", "enum": ["rules", "proxy", "direct", "node"] },
                    "forcedNode": { "type": ["string", "null"], "description": "Required when routingMode is `node`" }
                }
            }),
        },
        ToolSpec {
            name: "lave_update_wrl_rules",
            category: "mutation",
            title: "Update WRL v1 Rules",
            description: "Validate (compile + all `expect` assertions) and hot-apply user WRL v1 overlay rules (`mode: replace | append`). Returns diff summary, supports dryRun & autoRollbackSecs.",
            risk_level: "medium",
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: true,
            supports_rollback: true,
            input_schema: json!({
                "type": "object",
                "required": ["source"],
                "properties": {
                    "source": { "type": "string", "description": "WRL v1 text to replace or append" },
                    "mode": { "type": "string", "enum": ["replace", "append"], "description": "Default: replace" }
                }
            }),
        },
        ToolSpec {
            name: "lave_manage_device_acl",
            category: "mutation",
            title: "Manage Per-Device LAN ACL",
            description: "Update per-device LAN proxy ACL (`aclMode`: all/allowlist/blocklist, add/remove/set IPv4/IPv6 CIDRs or MACs). Supports dryRun with nftables preview & autoRollbackSecs.",
            risk_level: "medium",
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: true,
            supports_rollback: true,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "aclMode": { "type": "string", "enum": ["all", "allowlist", "blocklist"] },
                    "setIps": { "type": "array", "items": { "type": "string" } },
                    "addIps": { "type": "array", "items": { "type": "string" } },
                    "removeIps": { "type": "array", "items": { "type": "string" } },
                    "setMacs": { "type": "array", "items": { "type": "string" } },
                    "addMacs": { "type": "array", "items": { "type": "string" } },
                    "removeMacs": { "type": "array", "items": { "type": "string" } }
                }
            }),
        },
        ToolSpec {
            name: "lave_update_router_settings",
            category: "mutation",
            title: "Update Router & Tide Settings",
            description: "Patch router-level settings (proxyMode, topology, ipv6Mode, dnsMode, wanfuseDscpBridge, blockDot853, blockQuicUdp443, bypass toggles, and all Tide WP2-WP7 flags) with dryRun nft preview, auto-snapshot, and autoRollbackSecs.",
            risk_level: "high",
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: true,
            supports_rollback: true,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "proxyMode": { "type": "string", "enum": ["tproxy", "tun", "redirect", "mixed"] },
                    "topology": { "type": "string", "enum": ["main_router", "side_router"] },
                    "ipv6Mode": { "type": "string", "enum": ["off", "filter_aaaa", "dual_stack"] },
                    "dnsMode": { "type": "string", "enum": ["dnsmasq", "nft_hijack", "mosdns_coop", "disabled"] },
                    "proxyRouterSelf": { "type": "boolean" },
                    "blockDot853": { "type": "boolean" },
                    "blockQuicUdp443": { "type": "boolean" },
                    "wanfuseDscpBridge": { "type": "boolean" },
                    "tideQuicReject": { "type": "boolean" },
                    "tideZeroAlloc": { "type": "boolean" },
                    "tideBbr": { "type": "boolean" },
                    "tideWarmPool": { "type": "boolean" },
                    "tideTfo": { "type": "boolean" },
                    "tideGeoipAccel": { "type": "boolean" },
                    "tideCnRealIp": { "type": "boolean" },
                    "tideCake": { "type": "boolean" },
                    "tideCakeIngress": { "type": "boolean" },
                    "tideCakeUpMbps": { "type": ["number", "null"] },
                    "tideCakeDownMbps": { "type": ["number", "null"] },
                    "tideSmartRoute": { "type": "boolean" },
                    "bypassPrivateLan": { "type": "boolean" },
                    "bypassDockerTailscale": { "type": "boolean" },
                    "bypassCnIp": { "type": "boolean" },
                    "commonPortsOnly": { "type": "boolean" },
                    "lowMemory": { "type": "boolean" },
                    "lanInterfaces": { "type": "array", "items": { "type": "string" } }
                }
            }),
        },
        ToolSpec {
            name: "lave_set_smart_route",
            category: "mutation",
            title: "Configure WP7 SmartRoute",
            description: "Enable/disable WP7 SmartRoute and/or reset its learned latency statistics.",
            risk_level: "low",
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: true,
            supports_rollback: true,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "enabled": { "type": "boolean" },
                    "reset": { "type": "boolean" }
                }
            }),
        },
        ToolSpec {
            name: "lave_set_intercept",
            category: "mutation",
            title: "Toggle LAN Traffic Intercept",
            description: "Master switch to enable or release OpenWrt LAN interception (isolated table inet lave + dnsmasq) while keeping laved running. Supports dryRun and autoRollbackSecs.",
            risk_level: "high",
            read_only: false,
            destructive: true,
            idempotent: true,
            open_world: false,
            supports_dry_run: true,
            supports_rollback: true,
            input_schema: json!({
                "type": "object",
                "required": ["on"],
                "properties": {
                    "on": { "type": "boolean" }
                }
            }),
        },
        ToolSpec {
            name: "lave_trigger_subscription_update",
            category: "mutation",
            title: "Refresh Node or Rule Subscription",
            description: "Trigger an asynchronous refresh of the linked `nodes` (Zhidu/airport) or `rules` subscription.",
            risk_level: "low",
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: true,
            supports_dry_run: true,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "required": ["kind"],
                "properties": {
                    "kind": { "type": "string", "enum": ["nodes", "rules"] },
                    "force": { "type": "boolean", "description": "Bypass HTTP ETag 304 check (default false)" }
                }
            }),
        },
        ToolSpec {
            name: "lave_network_reset",
            category: "mutation",
            title: "Reset Pools & Flush DNS",
            description: "Trigger network-change recovery: flush DNS cache, recycle warm pools, prewarm active egress, and bump networkEpoch.",
            risk_level: "low",
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: false,
            supports_dry_run: true,
            supports_rollback: false,
            input_schema: empty_obj_schema(),
        },
        // ── Group D: Safety, Snapshots, Dead-Man's Switch & Audit ──
        ToolSpec {
            name: "lave_create_snapshot",
            category: "safety",
            title: "Create Config Snapshot",
            description: "Capture a named rollback checkpoint of current routing mode, choices, WRL rules, router settings, and intercept state.",
            risk_level: "low",
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "label": { "type": "string", "description": "Short human-readable checkpoint label" },
                    "reason": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "lave_list_snapshots",
            category: "safety",
            title: "List Config Snapshots",
            description: "List available rollback snapshots and any currently armed dead-man's-switch timer.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: empty_obj_schema(),
        },
        ToolSpec {
            name: "lave_rollback_snapshot",
            category: "safety",
            title: "Rollback to Snapshot",
            description: "Restore routing mode, strategy group choices, WRL rules, and router config from a saved snapshot (defaults to the most recent snapshot).",
            risk_level: "high",
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: true,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "snapshotId": { "type": "string", "description": "Snapshot ID (omit for latest)" }
                }
            }),
        },
        ToolSpec {
            name: "lave_confirm_change",
            category: "safety",
            title: "Confirm Pending Auto-Rollback Change",
            description: "Cancel an armed dead-man's-switch auto-rollback timer once connectivity and routing health have been verified.",
            risk_level: "low",
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "changeId": { "type": "string", "description": "Optional changeId returned when autoRollbackSecs was armed" }
                }
            }),
        },
        ToolSpec {
            name: "lave_get_audit_log",
            category: "safety",
            title: "Get AI Audit Log",
            description: "Return recent AI tool invocations (caller, protocol, tool, dryRun, outcome, durationMs, snapshotId, reason) with secrets excluded.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 256, "description": "Max entries (default 50)" }
                }
            }),
        },
        ToolSpec {
            name: "lave_list_plugins",
            category: "plugin",
            title: "List Unified Plugins",
            description: "List all installed Loon/Surge/Stash/QX/Lave plugins with active status, placement, resolved arguments, MITM hostnames, and cross-device sync digest.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: empty_obj_schema(),
        },
        ToolSpec {
            name: "lave_import_plugin",
            category: "plugin",
            title: "Import Proxy Plugin",
            description: "Import a Loon (.plugin), Surge (.sgmodule), Stash (.stoverride), Quantumult X, or Lave (.lplug) plugin from inline source text with optional placement and script cache.",
            risk_level: "medium",
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: true,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "required": ["source"],
                "properties": {
                    "source": { "type": "string", "description": "Raw plugin text (Loon/Surge/Stash/QX/Lave)" },
                    "url": { "type": "string", "description": "Optional canonical source URL" },
                    "format": { "type": "string", "enum": ["loon", "surge", "stash", "quantumult-x", "lave"] },
                    "placement": { "type": "string", "enum": ["auto", "both", "client-only", "router-only"] },
                    "enabled": { "type": "boolean" },
                    "args": { "type": "object", "additionalProperties": { "type": "string" } },
                    "scripts": { "type": "object", "additionalProperties": { "type": "string" } }
                }
            }),
        },
        ToolSpec {
            name: "lave_configure_plugin",
            category: "plugin",
            title: "Configure Plugin",
            description: "Toggle an installed plugin, update its cross-device placement (auto/both/client-only/router-only), or override plugin arguments.",
            risk_level: "medium",
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: true,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string" },
                    "enabled": { "type": "boolean" },
                    "placement": { "type": "string", "enum": ["auto", "both", "client-only", "router-only"] },
                    "args": { "type": "object", "additionalProperties": { "type": "string" } }
                }
            }),
        },
        ToolSpec {
            name: "lave_delete_plugin",
            category: "plugin",
            title: "Delete Plugin",
            description: "Remove an installed plugin by ID and hot-reload active rules and MITM hostnames.",
            risk_level: "medium",
            read_only: false,
            destructive: true,
            idempotent: false,
            open_world: false,
            supports_dry_run: true,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "lave_sync_plugins",
            category: "plugin",
            title: "Sync Plugins Bundle",
            description: "Export the current PluginSyncBundle (when bundle omitted) or merge a remote iOS/macOS PluginSyncBundle into OpenWrt using merge-latest or replace strategy.",
            risk_level: "medium",
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: true,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "bundle": { "type": "object", "description": "Optional remote PluginSyncBundle to merge; omit to export current bundle" },
                    "strategy": { "type": "string", "enum": ["merge-latest", "replace"] }
                }
            }),
        },
        ToolSpec {
            name: "lave_test_plugin_http",
            category: "diagnose",
            title: "Test Plugin HTTP Rewrite & Script",
            description: "Dry-run a synthetic HTTP request (and optional response) through active plugin rewrites and the embedded JavaScript sandbox.",
            risk_level: "read",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            supports_dry_run: false,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "required": ["url"],
                "properties": {
                    "method": { "type": "string", "default": "GET" },
                    "url": { "type": "string" },
                    "headers": { "type": "object", "additionalProperties": { "type": "string" } },
                    "body": { "type": "string" },
                    "response": { "type": "object", "description": "Optional {status, headers, body} response envelope" }
                }
            }),
        },
        ToolSpec {
            name: "lave_manage_mitm_ca",
            category: "plugin",
            title: "Manage MITM Root CA",
            description: "Inspect the local MITM Root CA, generate/rotate a fresh ECDSA P-256 Root CA with Apple .mobileconfig, or toggle MITM globally.",
            risk_level: "high",
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: false,
            supports_dry_run: true,
            supports_rollback: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["status", "generate", "enable", "disable"] },
                    "commonName": { "type": "string" }
                }
            }),
        },
    ]
}

/// Public machine-readable catalog of every Lave AI tool (reused by the standardized CLI).
#[must_use]
pub fn catalog_json(category_filter: Option<&str>) -> Value {
    let tools: Vec<Value> = tool_catalog()
        .into_iter()
        .filter(|t| category_filter.is_none_or(|c| t.category.eq_ignore_ascii_case(c)))
        .map(|t| t.to_catalog_json())
        .collect();
    json!({
        "protocolVersion": AI_PROTOCOL_VERSION,
        "count": tools.len(),
        "tools": tools,
    })
}

/// Public single-tool schema lookup for CLI `ai describe <tool>`.
#[must_use]
pub fn describe_tool_json(name: &str) -> Option<Value> {
    find_tool_spec(name).map(|t| t.to_catalog_json())
}

fn find_tool_spec(name: &str) -> Option<ToolSpec> {
    tool_catalog().into_iter().find(|t| t.name == name)
}

/// Top-level HTTP dispatcher for `/ai/v1/*` and `/.well-known/agent.json`.
#[allow(clippy::too_many_lines)]
pub(crate) async fn dispatch_ai_request(req: &HttpRequest, ctx: &Arc<ApiContext>) -> HttpResponse {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/.well-known/agent.json" | "/ai/v1/manifest") => {
            HttpResponse::json(200, &build_manifest_json(ctx))
        }
        ("GET", "/ai/v1/llms.txt") => HttpResponse::markdown(200, build_llms_txt(ctx)),
        ("GET", "/ai/v1/openapi.json") => HttpResponse::json(200, &build_openapi_json()),
        ("GET", "/ai/v1/context") => HttpResponse::json(200, &build_context_digest(ctx)),
        ("GET", "/ai/v1/tools") => {
            let tools: Vec<Value> = tool_catalog()
                .iter()
                .map(ToolSpec::to_catalog_json)
                .collect();
            HttpResponse::json(
                200,
                &json!({
                    "ok": true,
                    "service": "laved",
                    "aiProtocolVersion": AI_PROTOCOL_VERSION,
                    "mcpProtocolVersion": MCP_PROTOCOL_VERSION,
                    "toolCount": tools.len(),
                    "tools": tools,
                }),
            )
        }
        ("GET", "/ai/v1/snapshots") => HttpResponse::json(
            200,
            &json!({
                "ok": true,
                "snapshots": ctx.ai.list_snapshots_json(),
                "pendingRollback": ctx.ai.pending_rollback_json(),
            }),
        ),
        ("POST", "/ai/v1/snapshots") => {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
            let label = body
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("manual-snapshot");
            let reason = body
                .get("reason")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let snap = ctx.ai.capture_snapshot(ctx, label, reason);
            HttpResponse::json(200, &json!({ "ok": true, "snapshot": snap.summary_json() }))
        }
        ("POST", "/ai/v1/rollback") => {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
            let snapshot_id = body.get("snapshotId").and_then(Value::as_str);
            let dry_run = body.get("dryRun").and_then(Value::as_bool).unwrap_or(false);
            let caller = caller_from_req(req, &body);
            let res = invoke_tool_audited(
                ctx,
                "lave_rollback_snapshot",
                json!({ "snapshotId": snapshot_id }),
                InvokeOpts {
                    dry_run,
                    caller,
                    protocol: "rest",
                    reason: body
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    auto_rollback_secs: None,
                },
            )
            .await;
            tool_result_to_http(res)
        }
        ("POST", "/ai/v1/confirm") => {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
            let cid = body.get("changeId").and_then(Value::as_str);
            match ctx.ai.confirm_change(cid) {
                Ok(val) => HttpResponse::json(200, &json!({ "ok": true, "result": val })),
                Err(e) => HttpResponse::error(409, e),
            }
        }
        ("GET", "/ai/v1/audit") => {
            let limit = parse_query_usize(&req.query, "limit").unwrap_or(50);
            let entries = ctx.ai.list_audit(limit);
            HttpResponse::json(
                200,
                &json!({
                    "ok": true,
                    "count": entries.len(),
                    "entries": entries,
                }),
            )
        }
        ("POST", "/ai/v1/invoke") => handle_rest_invoke(req, ctx, None).await,
        ("POST", p) if p.starts_with("/ai/v1/tools/") => {
            let tool_name = &p["/ai/v1/tools/".len()..];
            if tool_name.is_empty() || tool_name.contains('/') {
                return HttpResponse::error(404, "invalid tool path");
            }
            handle_rest_invoke(req, ctx, Some(tool_name)).await
        }
        ("POST", "/ai/v1/batch") => handle_rest_batch(req, ctx).await,
        ("POST", "/ai/v1/mcp") => handle_mcp_jsonrpc(req, ctx).await,
        _ => HttpResponse::error(
            404,
            format!("unknown AI endpoint: {} {}", req.method, req.path),
        ),
    }
}

fn parse_query_usize(query: &str, key: &str) -> Option<usize> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then(|| v.parse::<usize>().ok()).flatten()
    })
}

fn caller_from_req(req: &HttpRequest, body: &Value) -> String {
    body.get("caller")
        .and_then(Value::as_str)
        .or_else(|| req.headers.get("x-ai-caller").map(String::as_str))
        .or_else(|| req.headers.get("user-agent").map(String::as_str))
        .unwrap_or("ai-client")
        .chars()
        .take(64)
        .collect()
}

struct InvokeOpts {
    dry_run: bool,
    caller: String,
    protocol: &'static str,
    reason: Option<String>,
    auto_rollback_secs: Option<u64>,
}

struct ToolOutcome {
    status: u16,
    ok: bool,
    data: Value,
    error: Option<String>,
    snapshot_id: Option<String>,
    rollback_timer: Option<Value>,
}

fn tool_result_to_http(outcome: ToolOutcome) -> HttpResponse {
    if outcome.ok {
        let mut payload = json!({
            "ok": true,
            "result": outcome.data,
        });
        if let Some(obj) = payload.as_object_mut() {
            if let Some(sid) = outcome.snapshot_id {
                obj.insert("snapshotId".to_owned(), Value::String(sid));
            }
            if let Some(timer) = outcome.rollback_timer {
                obj.insert("autoRollback".to_owned(), timer);
            }
        }
        HttpResponse::json(outcome.status, &payload)
    } else {
        HttpResponse::json(
            outcome.status,
            &json!({
                "ok": false,
                "error": outcome.error.unwrap_or_else(|| "tool invocation failed".to_owned()),
                "detail": outcome.data,
            }),
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestInvokeReq {
    tool: Option<String>,
    #[serde(default)]
    arguments: Value,
    #[serde(default)]
    dry_run: bool,
    reason: Option<String>,
    caller: Option<String>,
    auto_rollback_secs: Option<u64>,
}

async fn handle_rest_invoke(
    req: &HttpRequest,
    ctx: &Arc<ApiContext>,
    path_tool: Option<&str>,
) -> HttpResponse {
    let raw_val: Value = if req.body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return HttpResponse::error(400, "invalid JSON payload"),
        }
    };
    let (tool_name, args, dry_run, reason, auto_rollback_secs, caller) =
        if let Some(name) = path_tool {
            // Support both `{ "arguments": { ... }, "dryRun": true }` and direct `{ ...args, "dryRun": true }`
            let has_envelope = raw_val.get("arguments").is_some();
            let dry = raw_val
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let rsn = raw_val
                .get("reason")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let arb = raw_val.get("autoRollbackSecs").and_then(Value::as_u64);
            let clr = caller_from_req(req, &raw_val);
            let arguments = if has_envelope {
                raw_val
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}))
            } else {
                raw_val
            };
            (name.to_owned(), arguments, dry, rsn, arb, clr)
        } else {
            let Ok(parsed) = serde_json::from_value::<RestInvokeReq>(raw_val.clone()) else {
                return HttpResponse::error(400, "invalid invoke payload");
            };
            let Some(name) = parsed.tool else {
                return HttpResponse::error(400, "missing `tool` field");
            };
            let clr = parsed
                .caller
                .unwrap_or_else(|| caller_from_req(req, &raw_val));
            (
                name,
                if parsed.arguments.is_null() {
                    json!({})
                } else {
                    parsed.arguments
                },
                parsed.dry_run,
                parsed.reason,
                parsed.auto_rollback_secs,
                clr,
            )
        };

    let outcome = invoke_tool_audited(
        ctx,
        &tool_name,
        args,
        InvokeOpts {
            dry_run,
            caller,
            protocol: "rest",
            reason,
            auto_rollback_secs,
        },
    )
    .await;
    tool_result_to_http(outcome)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BatchCallItem {
    tool: String,
    #[serde(default)]
    arguments: Value,
    #[serde(default)]
    dry_run: bool,
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BatchReq {
    calls: Vec<BatchCallItem>,
    #[serde(default)]
    stop_on_error: bool,
    caller: Option<String>,
}

async fn handle_rest_batch(req: &HttpRequest, ctx: &Arc<ApiContext>) -> HttpResponse {
    let Ok(payload) = serde_json::from_slice::<BatchReq>(&req.body) else {
        return HttpResponse::error(400, "invalid batch JSON payload");
    };
    if payload.calls.is_empty() || payload.calls.len() > MAX_BATCH_CALLS {
        return HttpResponse::error(
            400,
            format!("batch calls must contain 1..={MAX_BATCH_CALLS} items"),
        );
    }
    let caller = payload
        .caller
        .unwrap_or_else(|| caller_from_req(req, &json!({})));
    let mut results = Vec::with_capacity(payload.calls.len());
    let mut all_ok = true;

    for (idx, call) in payload.calls.into_iter().enumerate() {
        let args = if call.arguments.is_null() {
            json!({})
        } else {
            call.arguments
        };
        let outcome = invoke_tool_audited(
            ctx,
            &call.tool,
            args,
            InvokeOpts {
                dry_run: call.dry_run,
                caller: caller.clone(),
                protocol: "batch",
                reason: call.reason,
                auto_rollback_secs: None,
            },
        )
        .await;
        let ok = outcome.ok;
        results.push(json!({
            "index": idx,
            "tool": call.tool,
            "ok": ok,
            "status": outcome.status,
            "result": if ok { outcome.data } else { Value::Null },
            "error": outcome.error,
            "snapshotId": outcome.snapshot_id,
        }));
        if !ok {
            all_ok = false;
            if payload.stop_on_error {
                break;
            }
        }
    }

    HttpResponse::json(
        200,
        &json!({
            "ok": all_ok,
            "count": results.len(),
            "results": results,
        }),
    )
}

// ───────────────────────── MCP Streamable HTTP (JSON-RPC 2.0) ─────────────────────────

#[derive(Deserialize)]
struct JsonRpcReq {
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[allow(clippy::too_many_lines)]
async fn handle_mcp_jsonrpc(req: &HttpRequest, ctx: &Arc<ApiContext>) -> HttpResponse {
    let Ok(rpc) = serde_json::from_slice::<JsonRpcReq>(&req.body) else {
        return HttpResponse::json(
            400,
            &json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "Parse error: invalid JSON" }
            }),
        );
    };
    if rpc.jsonrpc.as_deref().is_some_and(|v| v != "2.0") {
        return HttpResponse::json(
            400,
            &json!({
                "jsonrpc": "2.0",
                "id": rpc.id.unwrap_or(Value::Null),
                "error": { "code": -32600, "message": "Invalid Request: jsonrpc must be 2.0" }
            }),
        );
    }

    // Notifications carry no `id` and expect HTTP 202 / 204 or empty ack.
    if rpc.method.starts_with("notifications/") && rpc.id.is_none() {
        return HttpResponse::json(200, &json!({ "ok": true }));
    }
    let id = rpc.id.unwrap_or(Value::Null);

    let result: Result<Value, (i32, String)> = match rpc.method.as_str() {
        "initialize" => Ok(json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {
                "tools": { "listChanged": false },
                "resources": { "subscribe": false, "listChanged": false },
                "prompts": { "listChanged": false },
            },
            "serverInfo": {
                "name": "lave-openwrt",
                "title": "Lave Switchyard Soft-Router AI Server",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "instructions": "Lave is the L7 transparent proxy, DNS, WRL v1 rule engine, and WanFuse DSCP bridge running on the OpenWrt router. Call lave_get_context_digest first for a compact overview, use dryRun=true before mutating settings/rules, and arm autoRollbackSecs on risky changes."
        })),
        "ping" => Ok(json!({})),
        "tools/list" => {
            let tools: Vec<Value> = tool_catalog()
                .iter()
                .map(ToolSpec::to_mcp_tool_json)
                .collect();
            Ok(json!({ "tools": tools }))
        }
        "tools/call" => {
            let Some(name) = rpc.params.get("name").and_then(Value::as_str) else {
                return mcp_error(id, -32602, "missing params.name");
            };
            let mut args = rpc
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let dry_run = args.get("dryRun").and_then(Value::as_bool).unwrap_or(false);
            let auto_rollback_secs = args.get("autoRollbackSecs").and_then(Value::as_u64);
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            if let Some(obj) = args.as_object_mut() {
                obj.remove("dryRun");
                obj.remove("autoRollbackSecs");
                obj.remove("reason");
            }
            let caller = caller_from_req(req, &rpc.params);
            let outcome = invoke_tool_audited(
                ctx,
                name,
                args,
                InvokeOpts {
                    dry_run,
                    caller,
                    protocol: "mcp",
                    reason,
                    auto_rollback_secs,
                },
            )
            .await;
            let structured = if outcome.ok {
                let mut m = json!({ "ok": true, "result": outcome.data });
                if let Some(obj) = m.as_object_mut() {
                    if let Some(sid) = outcome.snapshot_id {
                        obj.insert("snapshotId".to_owned(), Value::String(sid));
                    }
                    if let Some(t) = outcome.rollback_timer {
                        obj.insert("autoRollback".to_owned(), t);
                    }
                }
                m
            } else {
                json!({
                    "ok": false,
                    "error": outcome.error.unwrap_or_else(|| "tool failed".to_owned()),
                    "detail": outcome.data,
                })
            };
            let text =
                serde_json::to_string_pretty(&structured).unwrap_or_else(|_| "{}".to_owned());
            Ok(json!({
                "content": [{ "type": "text", "text": text }],
                "structuredContent": structured,
                "isError": !outcome.ok,
            }))
        }
        "resources/list" => Ok(json!({ "resources": mcp_resources_list() })),
        "resources/read" => {
            let Some(uri) = rpc.params.get("uri").and_then(Value::as_str) else {
                return mcp_error(id, -32602, "missing params.uri");
            };
            match read_mcp_resource(ctx, uri) {
                Ok((mime, text)) => Ok(json!({
                    "contents": [{ "uri": uri, "mimeType": mime, "text": text }]
                })),
                Err(e) => Err((-32602, e)),
            }
        }
        "prompts/list" => Ok(json!({ "prompts": mcp_prompts_list() })),
        "prompts/get" => {
            let Some(name) = rpc.params.get("name").and_then(Value::as_str) else {
                return mcp_error(id, -32602, "missing params.name");
            };
            let args = rpc
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match render_mcp_prompt(ctx, name, &args) {
                Ok(val) => Ok(val),
                Err(e) => Err((-32602, e)),
            }
        }
        other => Err((-32601, format!("Method not found: {other}"))),
    };

    match result {
        Ok(val) => HttpResponse::json(
            200,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": val,
            }),
        ),
        Err((code, msg)) => mcp_error(id, code, msg),
    }
}

#[allow(clippy::needless_pass_by_value)]
fn mcp_error(id: Value, code: i32, message: impl Into<String>) -> HttpResponse {
    HttpResponse::json(
        200,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message.into() }
        }),
    )
}

fn mcp_resources_list() -> Value {
    json!([
        {
            "uri": "lave://context/digest",
            "name": "Lave AI Context Digest",
            "description": "Compact token-budgeted router proxy health, topology, DNS, and anomaly summary",
            "mimeType": "application/json"
        },
        {
            "uri": "lave://telemetry/live",
            "name": "Lave Live Telemetry",
            "description": "Current traffic counters, DNS, warmPool, geoAccel, smartRoute, and choices",
            "mimeType": "application/json"
        },
        {
            "uri": "lave://config/sanitized",
            "name": "Lave Sanitized Config",
            "description": "Router configuration, ACL, Tide flags, and WanFuse DSCP bridge settings (secrets redacted)",
            "mimeType": "application/json"
        },
        {
            "uri": "lave://rules/wrl",
            "name": "Lave WRL v1 Overlay Rules",
            "description": "Active custom WRL v1 routing rules and inline expect assertions",
            "mimeType": "text/plain"
        },
        {
            "uri": "lave://firewall/nftables",
            "name": "Lave Isolated nftables Ruleset",
            "description": "Rendered `table inet lave` nftables firewall ruleset",
            "mimeType": "text/plain"
        },
        {
            "uri": "lave://audit/recent",
            "name": "Lave AI Audit Log",
            "description": "Recent AI tool calls, dry-runs, snapshots, and rollbacks",
            "mimeType": "application/json"
        }
    ])
}

fn read_mcp_resource(ctx: &ApiContext, uri: &str) -> Result<(&'static str, String), String> {
    match uri {
        "lave://context/digest" => Ok((
            "application/json",
            serde_json::to_string_pretty(&build_context_digest(ctx)).unwrap_or_default(),
        )),
        "lave://telemetry/live" => Ok((
            "application/json",
            serde_json::to_string_pretty(&build_telemetry_json(ctx)).unwrap_or_default(),
        )),
        "lave://config/sanitized" => Ok((
            "application/json",
            serde_json::to_string_pretty(&build_sanitized_config_json(ctx)).unwrap_or_default(),
        )),
        "lave://rules/wrl" => Ok(("text/plain", locked(&ctx.wrl_source).clone())),
        "lave://firewall/nftables" => {
            let cfg = locked(&ctx.config).clone();
            let cn = load_cn_sets_for_preview(&cfg, ctx.demo.is_some());
            Ok(("text/plain", generate_nftables_ruleset(&cfg, &cn)))
        }
        "lave://audit/recent" => Ok((
            "application/json",
            serde_json::to_string_pretty(&ctx.ai.list_audit(50)).unwrap_or_default(),
        )),
        other => Err(format!("unknown resource URI: {other}")),
    }
}

fn mcp_prompts_list() -> Value {
    json!([
        {
            "name": "diagnose_domain",
            "description": "Diagnose routing, DNS Fake-IP/real-IP, QUIC, and WanFuse intent for a specific domain",
            "arguments": [
                { "name": "domain", "description": "Target domain or host:port", "required": true }
            ]
        },
        {
            "name": "audit_household_proxy",
            "description": "Perform a comprehensive Lave health, DNS, ACL, and WanFuse DSCP bridge audit",
            "arguments": []
        },
        {
            "name": "optimize_exit_selection",
            "description": "Analyze node latencies and waterfall P90 metrics to recommend optimal exits for a region",
            "arguments": [
                { "name": "region", "description": "Optional region keyword (e.g. 美国, 新加坡, 日本, 台湾)", "required": false }
            ]
        },
        {
            "name": "verify_wanfuse_bridge",
            "description": "Verify Lave side-router DSCP intent bridge alignment with main-router WanFuse Schema v1",
            "arguments": []
        }
    ])
}

fn render_mcp_prompt(ctx: &ApiContext, name: &str, args: &Value) -> Result<Value, String> {
    let digest = serde_json::to_string_pretty(&build_context_digest(ctx)).unwrap_or_default();
    match name {
        "diagnose_domain" => {
            let domain = args
                .get("domain")
                .and_then(Value::as_str)
                .unwrap_or("www.google.com");
            Ok(json!({
                "description": format!("Diagnose routing & DNS path for {domain}"),
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!(
                            "Diagnose why `{domain}` behaves the way it does on Lave.\n\
                             1. Call `lave_trace_route` for `{domain}:443/tcp` and `{domain}:443/udp`.\n\
                             2. Call `lave_dns_inspect_domain` for `{domain}`.\n\
                             3. Call `lave_get_recent_flows` filtered by `host=\"{domain}\"`.\n\
                             4. Summarize matched rule, exit node, DNS Fake-IP/real-IP behavior, WanFuse DSCP intent, and any anomalies.\n\n\
                             Current context digest:\n```json\n{digest}\n```"
                        )
                    }
                }]
            }))
        }
        "audit_household_proxy" => Ok(json!({
            "description": "Full household Lave health & configuration audit",
            "messages": [{
                "role": "user",
                "content": {
                    "type": "text",
                    "text": format!(
                        "Audit the household Lave side-router deployment.\n\
                         1. Call `lave_diagnose_household`.\n\
                         2. Call `lave_get_waterfall_summary` and `lave_get_subscriptions`.\n\
                         3. Verify NAS/Media/Jellyfin ACL bypass, CN GeoIP kernel sets, Fake-IP pool, and WanFuse DSCP bridge.\n\n\
                         Current context digest:\n```json\n{digest}\n```"
                    )
                }
            }]
        })),
        "optimize_exit_selection" => {
            let region = args.get("region").and_then(Value::as_str).unwrap_or("美国");
            Ok(json!({
                "description": format!("Analyze exits for region {region}"),
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!(
                            "Evaluate exit performance for region `{region}`.\n\
                             1. Call `lave_list_nodes` with `query=\"{region}\"` and `sortBy=\"latency\"`.\n\
                             2. Call `lave_get_waterfall_summary` and `lave_get_smart_route_heatmap`.\n\
                             3. Recommend whether to switch group choice (use dryRun=true before applying).\n\n\
                             Current context digest:\n```json\n{digest}\n```"
                        )
                    }
                }]
            }))
        }
        "verify_wanfuse_bridge" => Ok(json!({
            "description": "Verify Lave <-> WanFuse Schema v1 DSCP bridge",
            "messages": [{
                "role": "user",
                "content": {
                    "type": "text",
                    "text": format!(
                        "Verify Lave <-> WanFuse Schema v1 cross-router linkage.\n\
                         1. Check `lave_get_config` (`wanfuseDscpBridge`, `topology`, `routingMark`, `tproxyMark`).\n\
                         2. Trace representative domains (`api-v3.speedtest.cn`, `mirrors.aliyun.com`, `ys-api.mihoyo.com`, `claude.ai`, `api.tailscale.com`).\n\
                         3. Verify DSCP AF31 (26) / AF12 (12) intents align with main-router WanFuse.\n\n\
                         Current context digest:\n```json\n{digest}\n```"
                    )
                }
            }]
        })),
        other => Err(format!("unknown prompt: {other}")),
    }
}

// ───────────────────────── Discovery / Manifest / llms.txt / OpenAPI ─────────────────────────

fn build_manifest_json(ctx: &ApiContext) -> Value {
    let cfg = locked(&ctx.config).clone();
    let tools = tool_catalog();
    let read_tools = tools.iter().filter(|t| t.read_only).count();
    let write_tools = tools.len().saturating_sub(read_tools);
    json!({
        "ok": true,
        "schemaVersion": AI_PROTOCOL_VERSION,
        "mcpProtocolVersion": MCP_PROTOCOL_VERSION,
        "plugin": {
            "id": "lave",
            "name": "Lave Switchyard",
            "role": "L7 Transparent Proxy, DNS, WRL v1 Rule Engine & WanFuse DSCP Bridge",
            "version": env!("CARGO_PKG_VERSION"),
            "controlApiVersion": CONTROL_API_VERSION,
            "hostname": router_hostname(),
            "topology": cfg.topology.as_str(),
            "proxyMode": cfg.proxy_mode.as_str(),
            "wanfuseDscpBridge": cfg.wanfuse_dscp_bridge,
        },
        "endpoints": {
            "agentCard": "/.well-known/agent.json",
            "manifest": "/ai/v1/manifest",
            "llmsTxt": "/ai/v1/llms.txt",
            "openApi": "/ai/v1/openapi.json",
            "context": "/ai/v1/context",
            "tools": "/ai/v1/tools",
            "invoke": "/ai/v1/invoke",
            "toolCallTemplate": "/ai/v1/tools/{name}",
            "batch": "/ai/v1/batch",
            "mcp": "/ai/v1/mcp",
            "snapshots": "/ai/v1/snapshots",
            "rollback": "/ai/v1/rollback",
            "confirm": "/ai/v1/confirm",
            "audit": "/ai/v1/audit",
        },
        "capabilities": {
            "mcpStreamableHttp": true,
            "mcpTools": true,
            "mcpResources": true,
            "mcpPrompts": true,
            "openaiFunctionSchemas": true,
            "batchInvoke": true,
            "dryRun": true,
            "snapshots": true,
            "deadMansSwitchRollback": true,
            "auditLog": true,
            "secretRedaction": true,
        },
        "auth": {
            "bearerRequired": !cfg.api_secret.is_empty(),
            "privateHostGuard": cfg.api_secret.is_empty(),
            "sameOriginMutationGuard": true,
        },
        "toolSummary": {
            "total": tools.len(),
            "readOnly": read_tools,
            "mutating": write_tools,
            "categories": ["observability", "diagnostics", "mutation", "safety"],
        }
    })
}

fn build_llms_txt(ctx: &ApiContext) -> String {
    let cfg = locked(&ctx.config).clone();
    let tools = tool_catalog();
    let mut out = format!(
        "# Lave Switchyard — Native Router AI Interface\n\n\
         - Service: `laved` v{} (Control API v{}, AI Protocol v{}, MCP `{}`)\n\
         - Hostname: `{}` | Topology: `{}` | ProxyMode: `{}` | WanFuse DSCP Bridge: `{}`\n\
         - Protocols: MCP Streamable HTTP (`POST /ai/v1/mcp`), REST Tool Calls (`POST /ai/v1/tools/{{name}}`), Batch (`POST /ai/v1/batch`), OpenAPI (`GET /ai/v1/openapi.json`)\n\
         - Safety: Call `GET /ai/v1/context` first. Mutating tools support `dryRun: true`, auto-capture rollback snapshots (`GET /ai/v1/snapshots`, `POST /ai/v1/rollback`), and accept `autoRollbackSecs` (5..600s, confirm via `POST /ai/v1/confirm`).\n\n\
         ## Available Tools ({})\n\n",
        env!("CARGO_PKG_VERSION"),
        CONTROL_API_VERSION,
        AI_PROTOCOL_VERSION,
        MCP_PROTOCOL_VERSION,
        router_hostname(),
        cfg.topology.as_str(),
        cfg.proxy_mode.as_str(),
        cfg.wanfuse_dscp_bridge,
        tools.len()
    );
    for t in &tools {
        use std::fmt::Write as _;
        let _ = writeln!(
            &mut out,
            "- `{}` [{} | risk={} | dryRun={}]: {}",
            t.name, t.category, t.risk_level, t.supports_dry_run, t.description
        );
    }
    out
}

fn build_openapi_json() -> Value {
    let mut paths = serde_json::Map::new();
    paths.insert(
        "/ai/v1/manifest".to_owned(),
        json!({ "get": { "summary": "AI capability manifest & Agent Card", "responses": { "200": { "description": "OK" } } } }),
    );
    paths.insert(
        "/ai/v1/context".to_owned(),
        json!({ "get": { "summary": "Compact token-budgeted AI context digest", "responses": { "200": { "description": "OK" } } } }),
    );
    paths.insert(
        "/ai/v1/tools".to_owned(),
        json!({ "get": { "summary": "List all callable AI tools with JSON Schemas", "responses": { "200": { "description": "OK" } } } }),
    );
    paths.insert(
        "/ai/v1/mcp".to_owned(),
        json!({ "post": { "summary": "MCP Streamable HTTP JSON-RPC 2.0 endpoint", "responses": { "200": { "description": "JSON-RPC response" } } } }),
    );
    paths.insert(
        "/ai/v1/batch".to_owned(),
        json!({ "post": { "summary": "Execute up to 32 AI tools sequentially in one request", "responses": { "200": { "description": "Batch results" } } } }),
    );
    paths.insert(
        "/ai/v1/snapshots".to_owned(),
        json!({
            "get": { "summary": "List rollback snapshots & active dead-man's-switch timer", "responses": { "200": { "description": "OK" } } },
            "post": { "summary": "Create manual config snapshot", "responses": { "200": { "description": "Created" } } }
        }),
    );
    paths.insert(
        "/ai/v1/rollback".to_owned(),
        json!({ "post": { "summary": "Roll back to a saved snapshot", "responses": { "200": { "description": "Rolled back" } } } }),
    );
    paths.insert(
        "/ai/v1/confirm".to_owned(),
        json!({ "post": { "summary": "Confirm pending auto-rollback change", "responses": { "200": { "description": "Confirmed" } } } }),
    );
    paths.insert(
        "/ai/v1/audit".to_owned(),
        json!({ "get": { "summary": "Read structured AI tool audit log", "responses": { "200": { "description": "OK" } } } }),
    );
    for t in tool_catalog() {
        paths.insert(
            format!("/ai/v1/tools/{}", t.name),
            json!({
                "post": {
                    "operationId": t.name,
                    "summary": t.title,
                    "description": t.description,
                    "tags": [t.category],
                    "requestBody": {
                        "required": false,
                        "content": {
                            "application/json": {
                                "schema": t.input_schema
                            }
                        }
                    },
                    "responses": { "200": { "description": "Tool execution result" } }
                }
            }),
        );
    }
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Lave Switchyard Router AI API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Native AI-first control, diagnostics, simulation, and MCP API for Lave OpenWrt."
        },
        "paths": paths,
    })
}

// ───────────────────────── Context Digest & Sanitized Views ─────────────────────────

#[allow(clippy::too_many_lines)]
pub fn build_context_digest(ctx: &ApiContext) -> Value {
    let router = ctx.router.load_full();
    let cfg = locked(&ctx.config).clone();
    let counters = router.counters_snapshot();
    let dns = (ctx.dns_counters)();
    let summary = ctx.cached_summary.load();
    let cake = (ctx.cake_status)();
    let warm = router.warm_pool_snapshot();
    let geo = router.geo_accel_snapshot();
    let smart = router.smart_route_snapshot();
    let intercept_desired = ctx.intercept.load(Ordering::Relaxed);
    let dataplane_active = if ctx.demo.is_some() {
        intercept_desired
    } else {
        read_dataplane_active_state().unwrap_or(intercept_desired)
    };
    let (active_exit, active_exit_path) = if router.current_mode() == "direct" {
        ("DIRECT".to_owned(), Vec::new())
    } else if let Some(forced) = router.current_forced_node() {
        (forced, Vec::new())
    } else {
        let (exit, path) = router.active_primary_exit();
        (exit.unwrap_or_else(|| "DIRECT".to_owned()), path)
    };
    let rss_bytes = read_process_rss_bytes();
    let fd_count = read_process_fd_count();

    let mut anomalies: Vec<String> = Vec::new();
    if intercept_desired != dataplane_active {
        anomalies.push(format!(
            "intercept_mismatch: desired={intercept_desired} dataplaneActive={dataplane_active}"
        ));
    }
    if !counters.config_warnings.is_empty() {
        anomalies.push(format!(
            "config_warnings: {} warning(s)",
            counters.config_warnings.len()
        ));
    }
    let dns_health = ctx.ai.dns_health();
    if dns_health
        .as_ref()
        .and_then(|h| h["active"].as_bool())
        .unwrap_or(dns.errors > 0)
    {
        anomalies.push(format!("dns_errors: {}", dns.errors));
    }
    if cake.flow_offloading_conflict {
        anomalies.push("cake_flow_offloading_conflict".to_owned());
    }
    if let Some(ref w) = *locked(&ctx.startup_warning) {
        anomalies.push(format!("startup_warning: {w}"));
    }
    if rss_bytes > 256 * 1024 * 1024 {
        anomalies.push(format!("high_rss_mb: {}", rss_bytes / (1024 * 1024)));
    }
    if let Some(err) = ctx.subs.slot(SubKind::Nodes).meta.last_error.as_deref() {
        anomalies.push(format!("nodes_sub_error: {err}"));
    }

    let total_pool = counters.pool_hits.saturating_add(counters.pool_misses);
    #[allow(clippy::cast_precision_loss)]
    let pool_hit_pct = if total_pool > 0 {
        (counters.pool_hits as f64 * 100.0) / total_pool as f64
    } else {
        0.0
    };

    json!({
        "ok": true,
        "service": "laved",
        "version": env!("CARGO_PKG_VERSION"),
        "hostname": router_hostname(),
        "uptimeSecs": ctx.started_at.elapsed().as_secs(),
        "health": if anomalies.is_empty() { "healthy" } else { "attention" },
        "anomalies": anomalies,
        "mode": {
            "topology": cfg.topology.as_str(),
            "proxyMode": cfg.proxy_mode.as_str(),
            "routingMode": router.current_mode(),
            "forcedNode": router.current_forced_node(),
            "dnsMode": cfg.dns_mode.as_str(),
            "ipv6Mode": cfg.ipv6_mode.as_str(),
            "intercept": dataplane_active,
            "interceptDesired": intercept_desired,
            "wanfuseDscpBridge": cfg.wanfuse_dscp_bridge,
        },
        "egress": {
            "activeExit": active_exit,
            "activeExitPath": active_exit_path,
            "choices": router.current_choices(),
            "nodeCount": summary.node_count,
            "groupCount": summary.groups.len(),
            "ruleCount": summary.rule_count,
            "zhiduCollection": summary.zhidu.as_ref().and_then(|z| z.collection_name.clone()),
            "zhiduReleaseId": summary.zhidu.as_ref().and_then(|z| z.release_id.clone()),
        },
        "traffic": {
            "activeTcp": ctx.stats.active_tcp.load(Ordering::Relaxed),
            "activeUdp": ctx.stats.active_udp.load(Ordering::Relaxed),
            "bytesDown": ctx.stats.bytes_down.load(Ordering::Relaxed),
            "bytesUp": ctx.stats.bytes_up.load(Ordering::Relaxed),
            "forwarded": counters.forwarded,
            "direct": counters.direct,
            "rejected": counters.rejected,
            "failed": counters.failed,
            "ewmaTtfbMs": counters.ewma_ttfb_ms,
        },
        "subsystems": {
            "dns": {
                "queries": dns.queries,
                "fakeIpHits": dns.fake_ip_hits,
                "realReplies": dns.real_replies,
                "aaaaFiltered": dns.aaaa_filtered,
                "errors": dns.errors,
                "health": dns_health,
                "errorBreakdown": ctx.ai.dns_error_breakdown(),
                "encryptedReplyErrors": router.dns.encrypted_reply_errors(),
                "upstreamRecovery": router.dns.upstream_recovery(),
            },
            "ssPreconnect": router.ss_preconnect_snapshot(),
            "warmPool": {
                "enabled": warm.enabled,
                "activeState": warm.active_state,
                "totalWarmCount": warm.total_warm_count,
                "hitPct": (pool_hit_pct * 10.0).round() / 10.0,
            },
            "geoAccel": {
                "enabled": geo.enabled,
                "cnRealIpEnabled": geo.cn_real_ip_enabled,
                "directPromotions": geo.direct_promotions,
                "dotP95Ms": geo.dot_p95_ms,
            },
            "smartRoute": {
                "enabled": smart.enabled,
                "trackedNodes": smart.tracked_nodes,
                "decisionsTotal": smart.decisions_total,
            },
            "cake": {
                "enabled": cake.enabled,
                "egressActive": cake.egress_active,
                "ingressActive": cake.ingress_active,
            },
            "acl": {
                "mode": cfg.acl_mode.as_str(),
                "ipCount": cfg.acl_ips.len(),
                "macCount": cfg.acl_macs.len(),
            },
            "resources": {
                "rssBytes": rss_bytes,
                "fdCount": fd_count,
            }
        },
        "epochs": {
            "configEpoch": router.config_epoch(),
            "networkEpoch": router.network_epoch(),
            "wrlLines": locked(&ctx.wrl_source).lines().count(),
        },
        "safety": {
            "snapshotCount": locked(&ctx.ai.snapshots).len(),
            "pendingRollback": ctx.ai.pending_rollback_json(),
        }
    })
}

fn build_sanitized_config_json(ctx: &ApiContext) -> Value {
    let router = ctx.router.load_full();
    let cfg = locked(&ctx.config).clone();
    let mut rc = serde_json::Map::new();
    rc.insert("proxyMode".to_owned(), json!(cfg.proxy_mode.as_str()));
    rc.insert("topology".to_owned(), json!(cfg.topology.as_str()));
    rc.insert("ipv6Mode".to_owned(), json!(cfg.ipv6_mode.as_str()));
    rc.insert("dnsMode".to_owned(), json!(cfg.dns_mode.as_str()));
    rc.insert("mixedListen".to_owned(), json!(cfg.mixed_listen));
    rc.insert("tproxyPort".to_owned(), json!(cfg.tproxy_port));
    rc.insert("redirPort".to_owned(), json!(cfg.redir_port));
    rc.insert("dnsListen".to_owned(), json!(cfg.dns_listen));
    rc.insert("apiListen".to_owned(), json!(cfg.api_listen));
    rc.insert("hasApiSecret".to_owned(), json!(!cfg.api_secret.is_empty()));
    rc.insert("tunName".to_owned(), json!(cfg.tun_name));
    rc.insert("tunMtu".to_owned(), json!(cfg.tun_mtu));
    rc.insert("routingMark".to_owned(), json!(cfg.routing_mark));
    rc.insert("tproxyMark".to_owned(), json!(cfg.tproxy_mark));
    rc.insert("routeTable".to_owned(), json!(cfg.route_table));
    rc.insert("lanInterfaces".to_owned(), json!(cfg.lan_interfaces));
    rc.insert("proxyRouterSelf".to_owned(), json!(cfg.proxy_router_self));
    rc.insert("blockDot853".to_owned(), json!(cfg.block_dot_853));
    rc.insert("blockQuicUdp443".to_owned(), json!(cfg.block_quic_udp_443));
    rc.insert("tideQuicReject".to_owned(), json!(cfg.tide_quic_reject));
    rc.insert("tideZeroAlloc".to_owned(), json!(cfg.tide_zero_alloc));
    rc.insert("tideBbr".to_owned(), json!(cfg.tide_bbr));
    rc.insert("tideWarmPool".to_owned(), json!(cfg.tide_warm_pool));
    rc.insert("tideTfo".to_owned(), json!(cfg.tide_tfo));
    rc.insert("tideGeoipAccel".to_owned(), json!(cfg.tide_geoip_accel));
    rc.insert("tideCnRealIp".to_owned(), json!(cfg.tide_cn_real_ip));
    rc.insert("tideCake".to_owned(), json!(cfg.tide_cake));
    rc.insert("tideCakeIngress".to_owned(), json!(cfg.tide_cake_ingress));
    rc.insert("tideCakeUpMbps".to_owned(), json!(cfg.tide_cake_up_mbps));
    rc.insert(
        "tideCakeDownMbps".to_owned(),
        json!(cfg.tide_cake_down_mbps),
    );
    rc.insert(
        "wanfuseDscpBridge".to_owned(),
        json!(cfg.wanfuse_dscp_bridge),
    );
    rc.insert("tideSmartRoute".to_owned(), json!(cfg.tide_smart_route));
    rc.insert("bypassPrivateLan".to_owned(), json!(cfg.bypass_private_lan));
    rc.insert(
        "bypassDockerTailscale".to_owned(),
        json!(cfg.bypass_docker_tailscale),
    );
    rc.insert("bypassCnIp".to_owned(), json!(cfg.bypass_cn_ip));
    rc.insert("commonPortsOnly".to_owned(), json!(cfg.common_ports_only));
    rc.insert("aclMode".to_owned(), json!(cfg.acl_mode.as_str()));
    rc.insert("aclIps".to_owned(), json!(cfg.acl_ips));
    rc.insert("aclMacs".to_owned(), json!(cfg.acl_macs));
    rc.insert("lowMemory".to_owned(), json!(cfg.low_memory));
    rc.insert(
        "intercept".to_owned(),
        json!(ctx.intercept.load(Ordering::Relaxed)),
    );
    json!({
        "routingMode": router.current_mode(),
        "forcedNode": router.current_forced_node(),
        "choices": router.current_choices(),
        "preferReliableGoogle": router.prefer_reliable_google(),
        "wrlLineCount": locked(&ctx.wrl_source).lines().count(),
        "wrlLayerLineCount": locked(&ctx.wrl_layer).lines().count(),
        "routerConfig": Value::Object(rc),
    })
}

fn sanitize_sub_status(mut val: Value) -> Value {
    if let Some(obj) = val.as_object_mut() {
        obj.remove("url");
    }
    val
}

// ───────────────────────── Audited Tool Execution Engine ─────────────────────────

async fn invoke_tool_audited(
    ctx: &Arc<ApiContext>,
    tool_name: &str,
    args: Value,
    opts: InvokeOpts,
) -> ToolOutcome {
    let started = Instant::now();
    let Some(spec) = find_tool_spec(tool_name) else {
        return ToolOutcome {
            status: 404,
            ok: false,
            data: Value::Null,
            error: Some(format!("unknown AI tool: {tool_name}")),
            snapshot_id: None,
            rollback_timer: None,
        };
    };

    let outcome = execute_tool(ctx, &spec, args, &opts).await;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let change_id = outcome
        .rollback_timer
        .as_ref()
        .and_then(|v| v.get("changeId"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let summary = if outcome.ok {
        if opts.dry_run {
            format!("{} (dry-run)", spec.title)
        } else {
            spec.title.to_owned()
        }
    } else {
        format!("{} failed", spec.title)
    };

    ctx.ai.record_audit(AuditEntry {
        id: ctx.ai.next_seq(),
        timestamp_ms: now_ms(),
        caller: opts.caller,
        protocol: opts.protocol.to_owned(),
        tool: tool_name.to_owned(),
        risk_level: spec.risk_level,
        dry_run: opts.dry_run,
        ok: outcome.ok,
        duration_ms,
        snapshot_id: outcome.snapshot_id.clone(),
        change_id,
        reason: opts.reason,
        summary,
        error: outcome.error.clone(),
    });
    outcome
}

fn ok_outcome(data: Value) -> ToolOutcome {
    ToolOutcome {
        status: 200,
        ok: true,
        data,
        error: None,
        snapshot_id: None,
        rollback_timer: None,
    }
}

fn plugin_err_outcome(e: crate::plugins::PluginApplyError, change_status: u16) -> ToolOutcome {
    match e {
        crate::plugins::PluginApplyError::Change(msg) => err_outcome(change_status, msg),
        crate::plugins::PluginApplyError::Rules(msg) => {
            err_outcome(422, crate::plugins::rules_rollback_message(&msg))
        }
    }
}

fn err_outcome(status: u16, msg: impl Into<String>) -> ToolOutcome {
    ToolOutcome {
        status,
        ok: false,
        data: Value::Null,
        error: Some(msg.into()),
        snapshot_id: None,
        rollback_timer: None,
    }
}

#[allow(clippy::too_many_lines)]
async fn execute_tool(
    ctx: &Arc<ApiContext>,
    spec: &ToolSpec,
    args: Value,
    opts: &InvokeOpts,
) -> ToolOutcome {
    match spec.name {
        // ── Observability ──
        "lave_get_context_digest" => ok_outcome(build_context_digest(ctx)),
        "lave_get_health" => {
            let intercept_desired = ctx.intercept.load(Ordering::Relaxed);
            let dataplane_active = if ctx.demo.is_some() {
                intercept_desired
            } else {
                read_dataplane_active_state().unwrap_or(intercept_desired)
            };
            ok_outcome(json!({
                "service": "laved",
                "version": env!("CARGO_PKG_VERSION"),
                "apiVersion": CONTROL_API_VERSION,
                "aiProtocolVersion": AI_PROTOCOL_VERSION,
                "hostname": router_hostname(),
                "uptimeSecs": ctx.started_at.elapsed().as_secs(),
                "rssBytes": read_process_rss_bytes(),
                "fdCount": read_process_fd_count(),
                "interceptDesired": intercept_desired,
                "dataplaneActive": dataplane_active,
            }))
        }
        "lave_get_telemetry" => {
            let mut val = build_telemetry_json(ctx);
            let include_flows = args
                .get("includeFlows")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let include_summary = args
                .get("includeSummary")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if let Some(obj) = val.as_object_mut() {
                if !include_flows {
                    obj.remove("recentFlows");
                }
                if !include_summary {
                    obj.remove("summary");
                }
            }
            ok_outcome(val)
        }
        "lave_get_doctor" => ok_outcome(build_doctor_json(ctx)),
        "lave_list_groups" => {
            let router = ctx.router.load_full();
            let choices = router.current_choices();
            let query = args
                .get("query")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let kind_filter = args
                .get("kind")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let include_members = args
                .get("includeMembers")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let summary = ctx.cached_summary.load();
            let mut rows = Vec::new();
            for name in &summary.group_order {
                let Some(def) = router.profile.groups.get(name) else {
                    continue;
                };
                if let Some(ref q) = query
                    && !name.to_ascii_lowercase().contains(q)
                {
                    continue;
                }
                if let Some(ref k) = kind_filter
                    && !def.kind.eq_ignore_ascii_case(k)
                {
                    continue;
                }
                let mut item = json!({
                    "name": def.name,
                    "kind": def.kind,
                    "selected": choices.get(&def.name).cloned().or_else(|| def.proxies.first().cloned()),
                    "memberCount": def.proxies.len(),
                });
                if include_members && let Some(obj) = item.as_object_mut() {
                    obj.insert("members".to_owned(), json!(def.proxies));
                }
                rows.push(item);
            }
            ok_outcome(json!({ "count": rows.len(), "groups": rows }))
        }
        "lave_list_nodes" => {
            let router = ctx.router.load_full();
            let latencies = router.node_latencies_snapshot();
            let summary = ctx.cached_summary.load();
            let query = args
                .get("query")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let kind_filter = args
                .get("kind")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let max_lat = args.get("maxLatencyMs").and_then(Value::as_u64);
            let sort_by = args
                .get("sortBy")
                .and_then(Value::as_str)
                .unwrap_or("order");
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(500)
                .clamp(1, 500);

            let mut nodes = Vec::new();
            for (idx, name) in summary.node_order.iter().enumerate() {
                let Some(node) = router.profile.nodes.get(name) else {
                    continue;
                };
                if let Some(ref q) = query
                    && !node.name.to_ascii_lowercase().contains(q)
                {
                    continue;
                }
                if let Some(ref k) = kind_filter
                    && !node.kind.eq_ignore_ascii_case(k)
                {
                    continue;
                }
                let lat = latencies.get(&node.name).copied();
                if let Some(cap) = max_lat
                    && lat.is_none_or(|l| u64::from(l) > cap)
                {
                    continue;
                }
                nodes.push((
                    idx,
                    lat,
                    node.name.clone(),
                    json!({
                        "name": node.name,
                        "kind": node.kind,
                        "udp": node.udp.unwrap_or(true),
                        "udpRelayAllowed": router.udp_relay_allowed(&node.name),
                        "dialerProxy": node.dialer_proxy,
                        "wanfuseEgress": node.wanfuse_egress,
                        "latencyMs": lat,
                    }),
                ));
            }
            match sort_by {
                "latency" => nodes.sort_by_key(|(idx, lat, _, _)| (lat.unwrap_or(u32::MAX), *idx)),
                "name" => nodes.sort_by(|a, b| a.2.cmp(&b.2)),
                _ => {}
            }
            let total_matched = nodes.len();
            let list: Vec<Value> = nodes
                .into_iter()
                .take(limit)
                .map(|(_, _, _, v)| v)
                .collect();
            ok_outcome(json!({
                "totalMatched": total_matched,
                "returned": list.len(),
                "nodes": list,
            }))
        }
        "lave_get_recent_flows" => {
            let router = ctx.router.load_full();
            let host_q = args
                .get("host")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let action_q = args
                .get("action")
                .and_then(Value::as_str)
                .map(str::to_ascii_uppercase);
            let group_q = args
                .get("group")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let exit_q = args
                .get("exit")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let net_q = args
                .get("network")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let failed_only = args
                .get("failedOnly")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(50)
                .clamp(1, 200);

            let flows = router.recent_flows_snapshot();
            let mut matched = Vec::new();
            for f in flows {
                if failed_only && !f.failed {
                    continue;
                }
                if let Some(ref h) = host_q
                    && !f.host.to_ascii_lowercase().contains(h)
                {
                    continue;
                }
                if let Some(ref a) = action_q
                    && !f.action.to_ascii_uppercase().contains(a)
                {
                    continue;
                }
                if let Some(ref g) = group_q
                    && !f
                        .rule_group
                        .as_deref()
                        .is_some_and(|rg| rg.to_ascii_lowercase().contains(g))
                {
                    continue;
                }
                if let Some(ref e) = exit_q
                    && !f.exit.to_ascii_lowercase().contains(e)
                {
                    continue;
                }
                if let Some(ref n) = net_q
                    && !f.network.eq_ignore_ascii_case(n)
                {
                    continue;
                }
                matched.push(f);
                if matched.len() >= limit {
                    break;
                }
            }
            ok_outcome(json!({ "count": matched.len(), "flows": matched }))
        }
        "lave_get_waterfall" => {
            let router = ctx.router.load_full();
            let exit_q = args
                .get("exit")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let host_q = args
                .get("host")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(50)
                .clamp(1, router.waterfall_capacity().min(500));
            let fetch_n = if exit_q.is_some() || host_q.is_some() {
                router.waterfall_capacity().min(1024)
            } else {
                limit
            };
            let mut records = Vec::new();
            for rec in router.recent_detailed_waterfall(fetch_n) {
                if exit_q
                    .as_ref()
                    .is_some_and(|q| !rec.flow.exit.to_ascii_lowercase().contains(q))
                    || host_q
                        .as_ref()
                        .is_some_and(|q| !rec.flow.host.to_ascii_lowercase().contains(q))
                {
                    continue;
                }
                records.push(rec);
                if records.len() >= limit {
                    break;
                }
            }
            ok_outcome(json!({
                "capacity": router.waterfall_capacity(),
                "count": records.len(),
                "records": records,
            }))
        }
        "lave_get_waterfall_summary" => {
            let router = ctx.router.load_full();
            ok_outcome(json!({ "summary": router.waterfall_summary() }))
        }
        "lave_get_smart_route_heatmap" => {
            let router = ctx.router.load_full();
            ok_outcome(json!({ "smartRoute": router.smart_route_snapshot() }))
        }
        "lave_get_warm_pool" => {
            let router = ctx.router.load_full();
            let counters = router.counters_snapshot();
            ok_outcome(json!({
                "warmPool": router.warm_pool_snapshot(),
                "ssPreconnect": router.ss_preconnect_snapshot(),
                "poolHits": counters.pool_hits,
                "poolMisses": counters.pool_misses,
                "poolPrewarmed": counters.pool_prewarmed,
                "poolRecycled": counters.pool_recycled,
                "stalePoolRedials": counters.stale_pool_redials,
            }))
        }
        "lave_get_geo_accel" => {
            let router = ctx.router.load_full();
            let cfg = locked(&ctx.config).clone();
            let cn = load_cn_sets_for_preview(&cfg, ctx.demo.is_some());
            ok_outcome(json!({
                "geoAccel": router.geo_accel_snapshot(),
                "kernelBypassCnIp": cfg.bypass_cn_ip,
                "kernelCnIpv4Count": cn.ipv4.len(),
                "kernelCnIpv6Count": cn.ipv6.len(),
            }))
        }
        "lave_get_cake_status" => ok_outcome(json!({ "cake": (ctx.cake_status)() })),
        "lave_get_dns_status" => {
            let router = ctx.router.load_full();
            let cfg = locked(&ctx.config).clone();
            let dns_snap = router.dns.config_snapshot();
            ok_outcome(json!({
                "counters": (ctx.dns_counters)(),
                "health": ctx.ai.dns_health(),
                "errorBreakdown": ctx.ai.dns_error_breakdown(),
                "encryptedReplyErrors": router.dns.encrypted_reply_errors(),
                "upstreamRecovery": router.dns.upstream_recovery(),
                "dnsMode": cfg.dns_mode.as_str(),
                "dnsListen": cfg.dns_listen,
                "ipv6Mode": cfg.ipv6_mode.as_str(),
                "fakeIpCidr": cfg.fake_ip_cidr,
                "blockDot853": cfg.block_dot_853,
                "mapAFakeIp": dns_snap.map_a_fake_ip,
                "ipv6Enabled": router.dns.ipv6_enabled(),
            }))
        }
        "lave_dns_inspect_domain" => {
            let mut domains: Vec<String> = Vec::new();
            if let Some(d) = args.get("domain").and_then(Value::as_str)
                && !d.trim().is_empty()
            {
                domains.push(d.trim().to_owned());
            }
            if let Some(arr) = args.get("domains").and_then(Value::as_array) {
                for item in arr.iter().take(MAX_BATCH_TARGETS) {
                    if let Some(s) = item.as_str()
                        && !s.trim().is_empty()
                    {
                        domains.push(s.trim().to_owned());
                    }
                }
            }
            if domains.is_empty() {
                return err_outcome(400, "provide `domain` or non-empty `domains` array");
            }
            domains.truncate(MAX_BATCH_TARGETS);
            let router = ctx.router.load_full();
            let items: Vec<Value> = domains
                .into_iter()
                .map(|domain| {
                    let should_fake = router.should_fake_ip(&domain, 1);
                    let fake_zone = format!("{:?}", router.fake_ip_zone_for_domain(&domain));
                    let fake_ip = if should_fake {
                        Some(router.allocate_fake_ip(&domain).to_string())
                    } else {
                        None
                    };
                    json!({
                        "domain": domain,
                        "shouldFakeIp": should_fake,
                        "fakeIpZone": fake_zone,
                        "allocatedFakeIp": fake_ip,
                        "shouldNxdomain": router.should_nxdomain_dns(&domain),
                        "isCnRealIp": router.is_cn_real_ip_domain(&domain),
                        "dnsNeedsGeoip": router.dns_needs_geoip(&domain),
                        "prefersReliableHttps": router.prefers_reliable_https(&domain),
                    })
                })
                .collect();
            ok_outcome(json!({ "count": items.len(), "inspections": items }))
        }
        "lave_get_config" => ok_outcome(build_sanitized_config_json(ctx)),
        "lave_get_wrl_rules" => {
            let source = locked(&ctx.wrl_source).clone();
            let numbered = args
                .get("numbered")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let display = if numbered {
                source
                    .lines()
                    .enumerate()
                    .map(|(i, l)| format!("{:>4}: {l}", i + 1))
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                source.clone()
            };
            ok_outcome(json!({
                "wrlRules": display,
                "lineCount": source.lines().count(),
                "wrlLayerOffset": ctx.wrl_layer_offset(),
                "wrlLayerLineCount": locked(&ctx.wrl_layer).lines().count(),
                "wrlPluginOffset": ctx.wrl_offsets().plugins,
            }))
        }
        "lave_get_subscriptions" => ok_outcome(json!({
            "nodes": sanitize_sub_status(ctx.subs.status_json(SubKind::Nodes)),
            "rules": sanitize_sub_status(ctx.subs.status_json(SubKind::Rules)),
        })),
        "lave_preview_nftables" => {
            let cfg = locked(&ctx.config).clone();
            let cn = load_cn_sets_for_preview(&cfg, ctx.demo.is_some());
            ok_outcome(json!({
                "cnIpv4Count": cn.ipv4.len(),
                "cnIpv6Count": cn.ipv6.len(),
                "ipRouteCommands": render_ip_route_commands(&cfg),
                "ruleset": generate_nftables_ruleset(&cfg, &cn),
            }))
        }
        // ── Diagnostics & Simulation ──
        "lave_trace_route" => {
            let Some(target) = args.get("target").and_then(Value::as_str) else {
                return err_outcome(400, "missing required `target`");
            };
            let (host, port, network) = parse_trace_spec(target);
            if host.is_empty() {
                return err_outcome(400, "empty target host");
            }
            let resolved_ip = args
                .get("resolvedIp")
                .and_then(Value::as_str)
                .and_then(|s| s.trim().parse::<IpAddr>().ok());
            let router = ctx.router.load_full();
            let explanation = router.explain_route(&host, port, network, resolved_ip);
            ok_outcome(json!({
                "target": target,
                "explanation": explanation,
            }))
        }
        "lave_batch_trace" => {
            let Some(arr) = args.get("targets").and_then(Value::as_array) else {
                return err_outcome(400, "missing required `targets` array");
            };
            if arr.is_empty() || arr.len() > MAX_BATCH_TARGETS {
                return err_outcome(
                    400,
                    format!("`targets` must contain 1..={MAX_BATCH_TARGETS} entries"),
                );
            }
            let router = ctx.router.load_full();
            let mut traces = Vec::with_capacity(arr.len());
            for item in arr {
                let (target, resolved_ip) = if let Some(s) = item.as_str() {
                    (s, None)
                } else if let Some(obj) = item.as_object() {
                    let t = obj.get("target").and_then(Value::as_str).unwrap_or("");
                    let ip = obj
                        .get("resolvedIp")
                        .and_then(Value::as_str)
                        .and_then(|s| s.trim().parse::<IpAddr>().ok());
                    (t, ip)
                } else {
                    continue;
                };
                let (host, port, network) = parse_trace_spec(target);
                if host.is_empty() {
                    traces.push(json!({ "target": target, "ok": false, "error": "empty host" }));
                    continue;
                }
                let explanation = router.explain_route(&host, port, network, resolved_ip);
                traces.push(json!({
                    "target": target,
                    "ok": true,
                    "explanation": explanation,
                }));
            }
            ok_outcome(json!({ "count": traces.len(), "traces": traces }))
        }
        "lave_check_wrl" => {
            let Some(source) = args.get("source").and_then(Value::as_str) else {
                return err_outcome(400, "missing required `source`");
            };
            let router = ctx.router.load_full();
            let is_known = |name: &str| {
                router.profile.groups.contains_key(name) || router.profile.nodes.contains_key(name)
            };
            match WrlEngine::compile_with_targets(source, is_known) {
                Ok(engine) => ok_outcome(json!({ "valid": true, "report": engine.report() })),
                Err(err) => ok_outcome(json!({
                    "valid": false,
                    "line": err.line,
                    "error": err.message,
                })),
            }
        }
        "lave_import_foreign_rules" => {
            let Some(content) = args.get("content").and_then(Value::as_str) else {
                return err_outcome(400, "missing required `content`");
            };
            let def = args
                .get("defaultAction")
                .and_then(Value::as_str)
                .unwrap_or("Proxy");
            ok_outcome(json!({ "result": import_foreign_rules(content, def) }))
        }
        "lave_inspect_external_resource" => {
            let Some(kind) = args.get("kind").and_then(Value::as_str) else {
                return err_outcome(400, "missing required `kind`");
            };
            let Some(content) = args.get("content").and_then(Value::as_str) else {
                return err_outcome(400, "missing required `content`");
            };
            ok_outcome(json!({ "report": inspect_external_resource(kind, content.as_bytes()) }))
        }
        "lave_probe_nodes" => {
            let wait_ms = args
                .get("waitMs")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(8000);
            let router = ctx.router.load_full();
            let job_id = if let Some(ref sim) = ctx.demo {
                let names = router.profile.summary().anytls_nodes;
                sim.start_demo_probe(&names)
            } else {
                router.start_probe_all_nodes(
                    "http://www.gstatic.com/generate_204",
                    Duration::from_millis(3500),
                    12,
                    true,
                )
            };
            if wait_ms > 0 {
                let deadline = Instant::now() + Duration::from_millis(wait_ms);
                loop {
                    let snap = if let Some(ref sim) = ctx.demo {
                        sim.poll_demo_probe(job_id)
                            .and_then(|s| serde_json::to_value(s).ok())
                    } else {
                        router
                            .poll_probe_state(job_id)
                            .and_then(|s| serde_json::to_value(s).ok())
                    };
                    let done = snap
                        .as_ref()
                        .and_then(|s| s.get("done"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if done || Instant::now() >= deadline {
                        return ok_outcome(json!({
                            "jobId": job_id,
                            "done": done,
                            "snapshot": snap,
                        }));
                    }
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
            }
            ok_outcome(json!({ "jobId": job_id, "done": false }))
        }
        "lave_poll_probe" => {
            let Some(job_id) = args.get("jobId").and_then(Value::as_u64) else {
                return err_outcome(400, "missing required `jobId`");
            };
            if let Some(ref sim) = ctx.demo
                && let Some(snap) = sim.poll_demo_probe(job_id)
            {
                return ok_outcome(serde_json::to_value(snap).unwrap_or(Value::Null));
            }
            let router = ctx.router.load_full();
            match router.poll_probe_state(job_id) {
                Some(snap) => ok_outcome(serde_json::to_value(snap).unwrap_or(Value::Null)),
                None => err_outcome(404, format!("probe job {job_id} not found")),
            }
        }
        "lave_diagnose_household" => ok_outcome(run_household_diagnosis(ctx, &args)),
        // ── Controlled Mutations ──
        "lave_select_group_choice" => handle_ai_select_group(ctx, &args, opts).await,
        "lave_set_routing_mode" => handle_ai_set_routing_mode(ctx, &args, opts).await,
        "lave_update_wrl_rules" => handle_ai_update_wrl(ctx, &args, opts).await,
        "lave_manage_device_acl" => handle_ai_manage_acl(ctx, &args, opts).await,
        "lave_update_router_settings" => handle_ai_update_router_settings(ctx, &args, opts).await,
        "lave_set_smart_route" => {
            let enabled = args.get("enabled").and_then(Value::as_bool);
            let reset = args.get("reset").and_then(Value::as_bool).unwrap_or(false);
            let router = ctx.router.load_full();
            if opts.dry_run {
                return ok_outcome(json!({
                    "dryRun": true,
                    "currentEnabled": router.tide_smart_route(),
                    "proposedEnabled": enabled.unwrap_or_else(|| router.tide_smart_route()),
                    "wouldReset": reset,
                }));
            }
            let snap = ctx
                .ai
                .capture_snapshot(ctx, "pre-smart-route", opts.reason.clone());
            if reset {
                router.reset_smart_route();
            }
            if let Some(e) = enabled {
                router.set_tide_smart_route(e);
                locked(&ctx.config).tide_smart_route = e;
            }
            let mut out = ok_outcome(json!({
                "enabled": router.tide_smart_route(),
                "resetApplied": reset,
                "smartRoute": router.smart_route_snapshot(),
            }));
            out.snapshot_id = Some(snap.id);
            out
        }
        "lave_set_intercept" => handle_ai_set_intercept(ctx, &args, opts).await,
        "lave_trigger_subscription_update" => {
            let Some(kind_str) = args.get("kind").and_then(Value::as_str) else {
                return err_outcome(400, "missing required `kind` (`nodes` or `rules`)");
            };
            let Some(kind) = SubKind::parse(kind_str) else {
                return err_outcome(400, "kind must be `nodes` or `rules`");
            };
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            if ctx.subs.slot(kind).url.is_empty() {
                return err_outcome(
                    400,
                    format!("no subscription URL configured for `{kind_str}`"),
                );
            }
            if opts.dry_run {
                return ok_outcome(json!({
                    "dryRun": true,
                    "kind": kind_str,
                    "force": force,
                    "status": sanitize_sub_status(ctx.subs.status_json(kind)),
                }));
            }
            trigger_subscription_opts(ctx, kind, force);
            ok_outcome(json!({
                "triggered": true,
                "kind": kind_str,
                "force": force,
                "status": sanitize_sub_status(ctx.subs.status_json(kind)),
            }))
        }
        "lave_network_reset" => {
            if opts.dry_run {
                return ok_outcome(json!({
                    "dryRun": true,
                    "currentNetworkEpoch": ctx.router.load().network_epoch(),
                    "wouldFlushDnsAndPools": true,
                }));
            }
            let epoch = handle_network_reset_inner(ctx).await;
            ok_outcome(json!({ "reset": true, "networkEpoch": epoch }))
        }
        // ── Safety & Audit ──
        "lave_create_snapshot" => {
            let label = args
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("ai-checkpoint");
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| opts.reason.clone());
            let snap = ctx.ai.capture_snapshot(ctx, label, reason);
            let mut out = ok_outcome(json!({ "snapshot": snap.summary_json() }));
            out.snapshot_id = Some(snap.id);
            out
        }
        "lave_list_snapshots" => ok_outcome(json!({
            "snapshots": ctx.ai.list_snapshots_json(),
            "pendingRollback": ctx.ai.pending_rollback_json(),
        })),
        "lave_rollback_snapshot" => {
            let sid = args.get("snapshotId").and_then(Value::as_str);
            if opts.dry_run {
                let Some(snap) = ctx.ai.get_snapshot(sid) else {
                    return err_outcome(404, "requested snapshot not found");
                };
                return ok_outcome(json!({
                    "dryRun": true,
                    "targetSnapshot": snap.summary_json(),
                }));
            }
            match rollback_to_snapshot(ctx, sid).await {
                Ok(val) => ok_outcome(val),
                Err(e) => err_outcome(404, e),
            }
        }
        "lave_confirm_change" => {
            let cid = args.get("changeId").and_then(Value::as_str);
            match ctx.ai.confirm_change(cid) {
                Ok(val) => ok_outcome(val),
                Err(e) => err_outcome(409, e),
            }
        }
        "lave_get_audit_log" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(50);
            let entries = ctx.ai.list_audit(limit);
            ok_outcome(json!({ "count": entries.len(), "entries": entries }))
        }
        "lave_list_plugins" => ok_outcome(ctx.plugins.list_summary_json()),
        "lave_import_plugin" => {
            let Some(source) = args.get("source").and_then(Value::as_str) else {
                return err_outcome(400, "missing required string 'source'");
            };
            let source_url = args.get("url").and_then(Value::as_str);
            let fmt = args
                .get("format")
                .and_then(Value::as_str)
                .and_then(lave_core::PluginFormat::from_str_loose);
            let placement = args
                .get("placement")
                .and_then(Value::as_str)
                .and_then(lave_core::PluginPlacement::from_str_loose);
            let enabled = args.get("enabled").and_then(Value::as_bool);
            if opts.dry_run {
                match lave_core::parse_plugin(source, source_url, fmt) {
                    Ok(m) => ok_outcome(json!({
                        "dryRun": true,
                        "id": m.id,
                        "name": m.name,
                        "format": m.format.as_str(),
                        "ruleCount": m.rules.len(),
                        "rewriteCount": m.rewrites.len(),
                        "scriptCount": m.scripts.len(),
                        "mitmHostCount": m.mitm_hostnames.len(),
                        "warnings": m.warnings,
                    })),
                    Err(e) => err_outcome(400, e.to_string()),
                }
            } else {
                let mut user_args = std::collections::BTreeMap::new();
                if let Some(obj) = args.get("args").and_then(Value::as_object) {
                    for (k, v) in obj {
                        if let Some(s) = v.as_str() {
                            user_args.insert(k.clone(), s.to_owned());
                        }
                    }
                }
                let mut scripts = std::collections::BTreeMap::new();
                if let Some(obj) = args.get("scripts").and_then(Value::as_object) {
                    for (k, v) in obj {
                        if let Some(s) = v.as_str() {
                            scripts.insert(k.clone(), s.to_owned());
                        }
                    }
                }
                let applied = crate::plugins::change_plugins_and_apply(ctx, |hub| {
                    hub.import_plugin_source(
                        source, source_url, fmt, placement, enabled, user_args, scripts,
                    )
                })
                .await;
                match applied {
                    Ok(mut val) => {
                        crate::plugins::annotate_rule_report(ctx, &mut val);
                        ok_outcome(val)
                    }
                    Err(e) => plugin_err_outcome(e, 400),
                }
            }
        }
        "lave_configure_plugin" => {
            let Some(id) = args.get("id").and_then(Value::as_str) else {
                return err_outcome(400, "missing required string 'id'");
            };
            let enabled = args.get("enabled").and_then(Value::as_bool);
            let placement = args
                .get("placement")
                .and_then(Value::as_str)
                .and_then(lave_core::PluginPlacement::from_str_loose);
            let user_args = args.get("args").and_then(Value::as_object).map(|obj| {
                obj.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                    .collect()
            });
            if opts.dry_run {
                ok_outcome(json!({
                    "dryRun": true,
                    "id": id,
                    "enabled": enabled,
                    "placement": placement.map(lave_core::PluginPlacement::as_str),
                    "args": user_args,
                }))
            } else {
                match crate::plugins::change_plugins_and_apply(ctx, |hub| {
                    hub.configure_plugin(id, enabled, placement, user_args, None)
                })
                .await
                {
                    Ok(val) => ok_outcome(val),
                    Err(e) => plugin_err_outcome(e, 404),
                }
            }
        }
        "lave_delete_plugin" => {
            let Some(id) = args.get("id").and_then(Value::as_str) else {
                return err_outcome(400, "missing required string 'id'");
            };
            if opts.dry_run {
                ok_outcome(json!({ "dryRun": true, "wouldDeleteId": id }))
            } else {
                match crate::plugins::change_plugins_and_apply(ctx, |hub| hub.delete_plugin(id))
                    .await
                {
                    Ok(val) => ok_outcome(val),
                    Err(e) => plugin_err_outcome(e, 404),
                }
            }
        }
        "lave_sync_plugins" => {
            if let Some(bundle_val) = args.get("bundle").filter(|v| !v.is_null()) {
                let Ok(remote) =
                    serde_json::from_value::<lave_core::PluginSyncBundle>(bundle_val.clone())
                else {
                    return err_outcome(400, "invalid PluginSyncBundle in 'bundle'");
                };
                let strategy = match args.get("strategy").and_then(Value::as_str) {
                    Some("replace") => lave_core::PluginSyncStrategy::Replace,
                    _ => lave_core::PluginSyncStrategy::MergeLatest,
                };
                if opts.dry_run {
                    let local = ctx.plugins.bundle_snapshot();
                    match lave_core::merge_sync_bundles(&local, &remote, strategy, 0) {
                        Ok((_, diff)) => ok_outcome(json!({ "dryRun": true, "diff": diff })),
                        Err(e) => err_outcome(400, e.to_string()),
                    }
                } else {
                    match crate::plugins::change_plugins_and_apply(ctx, |hub| {
                        hub.merge_remote_bundle(&remote, strategy)
                    })
                    .await
                    {
                        Ok((bundle, diff)) => {
                            ok_outcome(json!({ "ok": true, "diff": diff, "bundle": bundle }))
                        }
                        Err(e) => plugin_err_outcome(e, 400),
                    }
                }
            } else {
                ok_outcome(json!({
                    "ok": true,
                    "bundle": ctx.plugins.bundle_snapshot(),
                    "stats": ctx.plugins.engine().stats(),
                }))
            }
        }
        "lave_test_plugin_http" => {
            let Some(url) = args.get("url").and_then(Value::as_str) else {
                return err_outcome(400, "missing required string 'url'");
            };
            let method = args
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .to_owned();
            let mut headers = std::collections::BTreeMap::new();
            if let Some(obj) = args.get("headers").and_then(Value::as_object) {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        headers.insert(k.clone(), s.to_owned());
                    }
                }
            }
            let body = args
                .get("body")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let response = args.get("response").filter(|v| !v.is_null()).and_then(|v| {
                serde_json::from_value::<lave_runtime::HttpResponseEnvelope>(v.clone()).ok()
            });
            match ctx
                .plugins
                .test_http_async(
                    lave_runtime::HttpRequestEnvelope {
                        method,
                        url: url.to_owned(),
                        headers,
                        body,
                    },
                    response,
                )
                .await
            {
                Ok(v) => ok_outcome(v),
                Err(e) => err_outcome(504, e),
            }
        }
        "lave_manage_mitm_ca" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("status");
            match action {
                "status" => ok_outcome(ctx.plugins.ca_info_json()),
                "generate" => {
                    if opts.dry_run {
                        ok_outcome(json!({ "dryRun": true, "action": "generate" }))
                    } else {
                        let cn = args.get("commonName").and_then(Value::as_str);
                        match ctx.plugins.generate_mitm_ca(cn) {
                            Ok(v) => ok_outcome(v),
                            Err(e) => err_outcome(500, e),
                        }
                    }
                }
                "enable" | "disable" => {
                    let en = action == "enable";
                    if opts.dry_run {
                        ok_outcome(json!({ "dryRun": true, "mitmEnabled": en }))
                    } else {
                        match ctx.plugins.set_mitm_enabled(en) {
                            Ok(v) => ok_outcome(v),
                            Err(e) => err_outcome(500, e),
                        }
                    }
                }
                other => err_outcome(400, format!("unknown action '{other}'")),
            }
        }
        other => err_outcome(404, format!("unimplemented tool: {other}")),
    }
}

fn run_household_diagnosis(ctx: &ApiContext, args: &Value) -> Value {
    let router = ctx.router.load_full();
    let cfg = locked(&ctx.config).clone();
    let doctor = build_doctor_json(ctx);
    let digest = build_context_digest(ctx);

    let mut targets: Vec<String> = vec![
        "claude.ai:443/tcp".to_owned(),
        "api.openai.com:443/tcp".to_owned(),
        "www.google.com:443/tcp".to_owned(),
        "www.baidu.com:443/tcp".to_owned(),
        "home.example.com:443/tcp".to_owned(),
        "192.168.1.10:443/tcp".to_owned(),
        "api.tailscale.com:443/tcp".to_owned(),
        "mirrors.aliyun.com:443/tcp".to_owned(),
        "r1.googlevideo.com:443/udp".to_owned(),
    ];
    if let Some(extra) = args.get("extraTargets").and_then(Value::as_array) {
        for item in extra.iter().take(20) {
            if let Some(s) = item.as_str()
                && !s.trim().is_empty()
            {
                targets.push(s.trim().to_owned());
            }
        }
    }

    let traces: Vec<Value> = targets
        .into_iter()
        .map(|spec| {
            let (host, port, net) = parse_trace_spec(&spec);
            let exp = router.explain_route(&host, port, net, None);
            json!({
                "target": spec,
                "explanation": exp,
            })
        })
        .collect();

    let mut findings: Vec<Value> = Vec::new();
    if cfg.topology == crate::config::RouterTopology::SideRouter && !cfg.wanfuse_dscp_bridge {
        findings.push(json!({
            "severity": "info",
            "code": "wanfuse_dscp_bridge_disabled",
            "detail": "Running in side_router topology with wanfuseDscpBridge=false; cross-router WanFuse DSCP intent bridge is inactive."
        }));
    }
    if cfg.wanfuse_dscp_bridge && (cfg.tide_cake || cfg.tide_cake_ingress) {
        findings.push(json!({
            "severity": "info",
            "code": "cake_wanfuse_dual_router_coexistence",
            "detail": "wanfuseDscpBridge and WP6 CAKE DSCP coexist: pre-connect SYN carries WanFuse intent DSCP while established flows use CS4/CS0/CS1 for main-router CAKE diffserv4 wash (enable cake_qos_bridge on main-router WanFuse)."
        }));
    }
    if cfg.acl_mode == AclMode::Blocklist && cfg.acl_ips.is_empty() && cfg.acl_macs.is_empty() {
        findings.push(json!({
            "severity": "info",
            "code": "empty_acl_blocklist",
            "detail": "ACL mode is blocklist with 0 bypassed IPs/MACs."
        }));
    }

    json!({
        "digest": digest,
        "doctor": doctor,
        "wanfuseBridge": {
            "topology": cfg.topology.as_str(),
            "dscpBridgeEnabled": cfg.wanfuse_dscp_bridge,
            "routingMark": format!("{:#x}", cfg.routing_mark),
            "tproxyMark": format!("{:#x}", cfg.tproxy_mark),
            "routeTable": cfg.route_table,
            "dscpMapping": {
                "proxyTunnel": "AF31 (26) -> wan(primary)",
                "bulkBalance": "AF12 (12) -> wan(balance)",
                "gamingLowLatency": "AF41 (34) -> wan(lowest_latency)",
                "ispAuto": "AF11 (10) -> wan(isp_auto)",
                "bondDwb": "AF21 (18) -> bond(dwb)",
                "bondSmoothing": "EF (46) -> bond(smoothing)"
            }
        },
        "aclBypass": {
            "mode": cfg.acl_mode.as_str(),
            "ips": cfg.acl_ips,
            "macs": cfg.acl_macs,
        },
        "traces": traces,
        "findings": findings,
    })
}

async fn apply_live_router_choices(
    ctx: &Arc<ApiContext>,
    mode: String,
    forced_node: Option<String>,
    choices: HashMap<String, String>,
    prefer_reliable_google: bool,
    wrl_source: String,
) -> Result<u64, String> {
    let _serial = ctx.apply_lock.lock().await;
    let router = ctx.router.load_full();
    let layer = locked(&ctx.wrl_layer).clone();
    let ext_json = locked(&ctx.external_resources_json).clone();
    let opts = TunnelRouterOptions {
        mode: mode.clone(),
        forced_node: forced_node.clone(),
        choices: choices.clone(),
        prefer_reliable_google,
        tide_quic_reject: router.tide_quic_reject(),
        tide_zero_alloc: router.tide_zero_alloc(),
        tide_warm_pool: router.tide_warm_pool(),
        tide_geoip_accel: router.tide_geoip_accel(),
        tide_cn_real_ip: router.tide_cn_real_ip(),
        tide_smart_route: router.tide_smart_route(),
        pool_policy: router.anytls_pool.policy(),
        geo_policy: router.geo_classifier.policy(),
        wrl_rules: ctx.effective_wrl(&wrl_source, &layer),
        external_resources_json: ext_json,
        has_probe_memory_headroom: None,
    };
    let r = Arc::clone(&router);
    tokio::task::spawn_blocking(move || r.update_live_config(opts))
        .await
        .map_err(|e| format!("compile task error: {e}"))?
        .map_err(|e| e.to_string())?;

    // Persist WRL if changed
    if *locked(&ctx.wrl_source) != wrl_source {
        let wrl_path = locked(&ctx.config).wrl_path.clone();
        if let Some(p) = wrl_path {
            crate::api::write_atomic(&p, wrl_source.as_bytes())
                .map_err(|e| format!("failed to persist WRL: {e}"))?;
        }
        *locked(&ctx.wrl_source) = wrl_source;
    }

    let (choices_path, mode_uci, forced_uci) = {
        let mut cfg = locked(&ctx.config);
        cfg.routing_mode.clone_from(&mode);
        cfg.forced_node.clone_from(&forced_node);
        cfg.block_quic_udp_443 = prefer_reliable_google;
        cfg.choices.clone_from(&choices);
        (
            cfg.choices_path.clone(),
            cfg.routing_mode.clone(),
            cfg.forced_node.clone().unwrap_or_default(),
        )
    };
    save_persisted_choices(choices_path.as_deref(), &choices)
        .map_err(|e| format!("failed to persist group choices: {e}"))?;

    if ctx.demo.is_none() {
        let quic_uci = if prefer_reliable_google { "1" } else { "0" }.to_owned();
        let _ = tokio::task::spawn_blocking(move || {
            let pairs = [
                ("routing_mode", mode_uci),
                ("forced_node", forced_uci),
                ("block_quic_udp_443", quic_uci),
            ];
            let _ = crate::linux_sys::persist_uci_options(&pairs);
            crate::linux_sys::flush_dnsmasq_cache();
        })
        .await;
    }
    Ok(router.config_epoch())
}

async fn handle_ai_select_group(
    ctx: &Arc<ApiContext>,
    args: &Value,
    opts: &InvokeOpts,
) -> ToolOutcome {
    let mut updates: HashMap<String, String> = HashMap::new();
    if let (Some(g), Some(c)) = (
        args.get("group").and_then(Value::as_str),
        args.get("choice").and_then(Value::as_str),
    ) {
        updates.insert(g.to_owned(), c.to_owned());
    }
    if let Some(map) = args.get("choices").and_then(Value::as_object) {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                updates.insert(k.clone(), s.to_owned());
            }
        }
    }
    if updates.is_empty() {
        return err_outcome(400, "provide `group` + `choice` or non-empty `choices` map");
    }

    let router = ctx.router.load_full();
    let mut diff = Vec::new();
    let mut next_choices = router.current_choices();
    for (group, member) in &updates {
        let Some(def) = router.profile.groups.get(group) else {
            return err_outcome(400, format!("unknown strategy group: '{group}'"));
        };
        if !def.proxies.iter().any(|p| p == member) {
            return err_outcome(
                400,
                format!("'{member}' is not a valid member of group '{group}'"),
            );
        }
        let prev = next_choices.get(group).cloned();
        diff.push(json!({ "group": group, "before": prev, "after": member }));
        next_choices.insert(group.clone(), member.clone());
    }

    if opts.dry_run {
        return ok_outcome(json!({ "dryRun": true, "changes": diff }));
    }

    let snap = ctx
        .ai
        .capture_snapshot(ctx, "pre-select-group", opts.reason.clone());
    let wrl = locked(&ctx.wrl_source).clone();
    match apply_live_router_choices(
        ctx,
        router.current_mode().to_owned(),
        router.current_forced_node(),
        next_choices.clone(),
        router.prefer_reliable_google(),
        wrl,
    )
    .await
    {
        Ok(epoch) => {
            let mut out = ok_outcome(json!({
                "applied": true,
                "configEpoch": epoch,
                "changes": diff,
                "choices": next_choices,
            }));
            out.snapshot_id = Some(snap.id.clone());
            if let Some(secs) = opts.auto_rollback_secs {
                out.rollback_timer = Some(ctx.ai.arm_auto_rollback(
                    ctx,
                    snap.id,
                    "lave_select_group_choice".to_owned(),
                    secs,
                ));
            }
            out
        }
        Err(e) => err_outcome(400, e),
    }
}

async fn handle_ai_set_routing_mode(
    ctx: &Arc<ApiContext>,
    args: &Value,
    opts: &InvokeOpts,
) -> ToolOutcome {
    let Some(mode) = args.get("routingMode").and_then(Value::as_str) else {
        return err_outcome(400, "missing required `routingMode`");
    };
    if !matches!(mode, "rules" | "proxy" | "direct" | "node") {
        return err_outcome(
            400,
            "routingMode must be one of: rules, proxy, direct, node",
        );
    }
    let router = ctx.router.load_full();
    let forced_node = match args.get("forcedNode") {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        None if mode == "node" => router.current_forced_node(),
        _ => None,
    };
    if mode == "node" {
        let Some(ref node_name) = forced_node else {
            return err_outcome(400, "`forcedNode` is required when routingMode is `node`");
        };
        if !router.profile.nodes.contains_key(node_name) {
            return err_outcome(400, format!("unknown forcedNode: '{node_name}'"));
        }
    }

    if opts.dry_run {
        return ok_outcome(json!({
            "dryRun": true,
            "before": { "routingMode": router.current_mode(), "forcedNode": router.current_forced_node() },
            "after": { "routingMode": mode, "forcedNode": forced_node },
        }));
    }

    let snap = ctx
        .ai
        .capture_snapshot(ctx, "pre-routing-mode", opts.reason.clone());
    let wrl = locked(&ctx.wrl_source).clone();
    match apply_live_router_choices(
        ctx,
        mode.to_owned(),
        forced_node.clone(),
        router.current_choices(),
        router.prefer_reliable_google(),
        wrl,
    )
    .await
    {
        Ok(epoch) => {
            let mut out = ok_outcome(json!({
                "applied": true,
                "configEpoch": epoch,
                "routingMode": mode,
                "forcedNode": forced_node,
            }));
            out.snapshot_id = Some(snap.id.clone());
            if let Some(secs) = opts.auto_rollback_secs {
                out.rollback_timer = Some(ctx.ai.arm_auto_rollback(
                    ctx,
                    snap.id,
                    "lave_set_routing_mode".to_owned(),
                    secs,
                ));
            }
            out
        }
        Err(e) => err_outcome(400, e),
    }
}

async fn handle_ai_update_wrl(
    ctx: &Arc<ApiContext>,
    args: &Value,
    opts: &InvokeOpts,
) -> ToolOutcome {
    let Some(incoming) = args.get("source").and_then(Value::as_str) else {
        return err_outcome(400, "missing required `source`");
    };
    let mode = args
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("replace");
    let current_wrl = locked(&ctx.wrl_source).clone();
    let candidate = match mode {
        "replace" => incoming.to_owned(),
        "append" => {
            if current_wrl.trim().is_empty() {
                incoming.to_owned()
            } else {
                format!("{}\n\n{}\n", current_wrl.trim_end(), incoming.trim())
            }
        }
        other => {
            return err_outcome(
                400,
                format!("unsupported mode '{other}' (use replace|append)"),
            );
        }
    };

    let router = ctx.router.load_full();
    let is_known = |name: &str| {
        router.profile.groups.contains_key(name) || router.profile.nodes.contains_key(name)
    };
    let report = match WrlEngine::compile_with_targets(&candidate, is_known) {
        Ok(engine) => engine.report(),
        Err(err) => {
            return ToolOutcome {
                status: 400,
                ok: false,
                data: json!({ "line": err.line, "compileError": err.message }),
                error: Some(format!(
                    "WRL validation failed at line {}: {}",
                    err.line, err.message
                )),
                snapshot_id: None,
                rollback_timer: None,
            };
        }
    };

    let before_lines = current_wrl.lines().count();
    let after_lines = candidate.lines().count();
    if opts.dry_run {
        return ok_outcome(json!({
            "dryRun": true,
            "valid": true,
            "mode": mode,
            "beforeLines": before_lines,
            "afterLines": after_lines,
            "report": report,
        }));
    }

    let snap = ctx
        .ai
        .capture_snapshot(ctx, "pre-wrl-update", opts.reason.clone());
    match apply_live_router_choices(
        ctx,
        router.current_mode().to_owned(),
        router.current_forced_node(),
        router.current_choices(),
        router.prefer_reliable_google(),
        candidate,
    )
    .await
    {
        Ok(epoch) => {
            let mut out = ok_outcome(json!({
                "applied": true,
                "configEpoch": epoch,
                "beforeLines": before_lines,
                "afterLines": after_lines,
                "report": report,
            }));
            out.snapshot_id = Some(snap.id.clone());
            if let Some(secs) = opts.auto_rollback_secs {
                out.rollback_timer = Some(ctx.ai.arm_auto_rollback(
                    ctx,
                    snap.id,
                    "lave_update_wrl_rules".to_owned(),
                    secs,
                ));
            }
            out
        }
        Err(e) => err_outcome(400, e),
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_ai_manage_acl(
    ctx: &Arc<ApiContext>,
    args: &Value,
    opts: &InvokeOpts,
) -> ToolOutcome {
    let before = {
        let cfg = locked(&ctx.config);
        (cfg.acl_mode, cfg.acl_ips.clone(), cfg.acl_macs.clone())
    };
    let next_mode = match args.get("aclMode").and_then(Value::as_str) {
        Some("all") => AclMode::All,
        Some("allowlist") => AclMode::Allowlist,
        Some("blocklist") => AclMode::Blocklist,
        Some(other) => return err_outcome(400, format!("invalid aclMode: '{other}'")),
        None => before.0,
    };

    let mut next_ips = if let Some(arr) = args.get("setIps").and_then(Value::as_array) {
        arr.iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
    } else {
        before.1.clone()
    };
    if let Some(arr) = args.get("addIps").and_then(Value::as_array) {
        for item in arr.iter().filter_map(Value::as_str) {
            let t = item.trim();
            if !t.is_empty() && !next_ips.iter().any(|x| x == t) {
                next_ips.push(t.to_owned());
            }
        }
    }
    if let Some(arr) = args.get("removeIps").and_then(Value::as_array) {
        let rm: HashSet<&str> = arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .collect();
        next_ips.retain(|x| !rm.contains(x.as_str()));
    }

    let mut next_macs = if let Some(arr) = args.get("setMacs").and_then(Value::as_array) {
        arr.iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
    } else {
        before.2.clone()
    };
    if let Some(arr) = args.get("addMacs").and_then(Value::as_array) {
        for item in arr.iter().filter_map(Value::as_str) {
            let t = item.trim();
            if !t.is_empty() && !next_macs.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                next_macs.push(t.to_owned());
            }
        }
    }
    if let Some(arr) = args.get("removeMacs").and_then(Value::as_array) {
        let rm: Vec<String> = arr
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        next_macs.retain(|x| !rm.contains(&x.to_ascii_lowercase()));
    }

    let mut preview_cfg = locked(&ctx.config).clone();
    preview_cfg.acl_mode = next_mode;
    preview_cfg.acl_ips.clone_from(&next_ips);
    preview_cfg.acl_macs.clone_from(&next_macs);
    let cn = load_cn_sets_for_preview(&preview_cfg, ctx.demo.is_some());
    let ruleset = generate_nftables_ruleset(&preview_cfg, &cn);

    if opts.dry_run {
        return ok_outcome(json!({
            "dryRun": true,
            "before": { "aclMode": before.0.as_str(), "aclIps": before.1, "aclMacs": before.2 },
            "after": { "aclMode": next_mode.as_str(), "aclIps": next_ips, "aclMacs": next_macs },
            "rulesetPreview": ruleset,
        }));
    }

    let snap = ctx
        .ai
        .capture_snapshot(ctx, "pre-acl-change", opts.reason.clone());
    let patch = UpdateRouterCfgReq {
        acl_mode: Some(next_mode),
        acl_ips: Some(next_ips.clone()),
        acl_macs: Some(next_macs.clone()),
        ..Default::default()
    };
    let applied = apply_router_cfg_patch(patch, ctx);
    let persisted = persist_router_cfg_if_live(ctx, &applied).await;
    let mut out = ok_outcome(json!({
        "applied": true,
        "persisted": persisted,
        "aclMode": applied.acl_mode.as_str(),
        "aclIps": applied.acl_ips,
        "aclMacs": applied.acl_macs,
    }));
    out.snapshot_id = Some(snap.id.clone());
    if let Some(secs) = opts.auto_rollback_secs {
        out.rollback_timer =
            Some(
                ctx.ai
                    .arm_auto_rollback(ctx, snap.id, "lave_manage_device_acl".to_owned(), secs),
            );
    }
    out
}

async fn handle_ai_update_router_settings(
    ctx: &Arc<ApiContext>,
    args: &Value,
    opts: &InvokeOpts,
) -> ToolOutcome {
    let Ok(patch) = serde_json::from_value::<UpdateRouterCfgReq>(args.clone()) else {
        return err_outcome(400, "invalid router settings JSON");
    };
    if opts.dry_run {
        let mut preview = locked(&ctx.config).clone();
        if let Some(v) = patch.proxy_mode {
            preview.proxy_mode = v;
        }
        if let Some(v) = patch.topology {
            preview.topology = v;
        }
        if let Some(v) = patch.ipv6_mode {
            preview.ipv6_mode = v;
        }
        if let Some(v) = patch.dns_mode {
            preview.dns_mode = v;
        }
        if let Some(v) = patch.wanfuse_dscp_bridge {
            preview.wanfuse_dscp_bridge = v;
        }
        if let Some(v) = patch.block_dot_853 {
            preview.block_dot_853 = v;
        }
        if let Some(v) = patch.block_quic_udp_443 {
            preview.block_quic_udp_443 = v;
        }
        if let Some(v) = patch.bypass_cn_ip {
            preview.bypass_cn_ip = v;
        }
        if let Some(v) = patch.bypass_private_lan {
            preview.bypass_private_lan = v;
        }
        if let Some(v) = patch.bypass_docker_tailscale {
            preview.bypass_docker_tailscale = v;
        }
        if let Some(v) = patch.common_ports_only {
            preview.common_ports_only = v;
        }
        if let Some(ref v) = patch.lan_interfaces
            && !v.is_empty()
        {
            preview.lan_interfaces.clone_from(v);
        }
        let cn = load_cn_sets_for_preview(&preview, ctx.demo.is_some());
        return ok_outcome(json!({
            "dryRun": true,
            "proposedPatch": args,
            "ipRouteCommands": render_ip_route_commands(&preview),
            "rulesetPreview": generate_nftables_ruleset(&preview, &cn),
        }));
    }

    let snap = ctx
        .ai
        .capture_snapshot(ctx, "pre-router-settings", opts.reason.clone());
    let applied = apply_router_cfg_patch(patch, ctx);
    let persisted = persist_router_cfg_if_live(ctx, &applied).await;
    let cn = load_cn_sets_for_preview(&applied, ctx.demo.is_some());
    let mut out = ok_outcome(json!({
        "applied": true,
        "persisted": persisted,
        "restarting": persisted,
        "ipRouteCommands": render_ip_route_commands(&applied),
        "cnIpv4Count": cn.ipv4.len(),
        "cnIpv6Count": cn.ipv6.len(),
        "config": build_sanitized_config_json(ctx),
    }));
    out.snapshot_id = Some(snap.id.clone());
    if let Some(secs) = opts.auto_rollback_secs {
        out.rollback_timer = Some(ctx.ai.arm_auto_rollback(
            ctx,
            snap.id,
            "lave_update_router_settings".to_owned(),
            secs,
        ));
    }
    out
}

async fn handle_ai_set_intercept(
    ctx: &Arc<ApiContext>,
    args: &Value,
    opts: &InvokeOpts,
) -> ToolOutcome {
    let Some(on) = args.get("on").and_then(Value::as_bool) else {
        return err_outcome(400, "missing required boolean `on`");
    };
    let current = ctx.intercept.load(Ordering::Relaxed);
    if opts.dry_run {
        return ok_outcome(json!({
            "dryRun": true,
            "before": current,
            "after": on,
        }));
    }
    let snap = ctx
        .ai
        .capture_snapshot(ctx, "pre-intercept", opts.reason.clone());
    if let Some(ref sim) = ctx.demo {
        sim.active.store(on, Ordering::Relaxed);
    } else {
        let action = if on { "on" } else { "off" };
        let res = tokio::task::spawn_blocking(move || {
            crate::linux_sys::run_service_action("intercept", action)
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        if let Err(e) = res {
            return err_outcome(500, format!("intercept toggle failed: {e}"));
        }
    }
    ctx.intercept.store(on, Ordering::Relaxed);
    locked(&ctx.config).intercept = on;
    let mut out = ok_outcome(json!({ "applied": true, "intercept": on }));
    out.snapshot_id = Some(snap.id.clone());
    if let Some(secs) = opts.auto_rollback_secs {
        out.rollback_timer =
            Some(
                ctx.ai
                    .arm_auto_rollback(ctx, snap.id, "lave_set_intercept".to_owned(), secs),
            );
    }
    out
}

async fn persist_router_cfg_if_live(ctx: &ApiContext, snapshot: &RouterConfig) -> bool {
    if ctx.demo.is_some() {
        return false;
    }
    let cfg_for_uci = snapshot.clone();
    tokio::task::spawn_blocking(move || crate::linux_sys::persist_router_config_uci(&cfg_for_uci))
        .await
        .unwrap_or(false)
}

async fn rollback_to_snapshot(
    ctx: &Arc<ApiContext>,
    snapshot_id: Option<&str>,
) -> Result<Value, String> {
    let Some(snap) = ctx.ai.get_snapshot(snapshot_id) else {
        return Err("requested snapshot not found".to_owned());
    };
    // Cancel any armed rollback timer since we are explicitly restoring.
    if let Some(mut pending) = locked(&ctx.ai.pending_rollback).take()
        && let Some(tx) = pending.cancel_tx.take()
    {
        let _ = tx.send(());
    }

    let epoch = apply_live_router_choices(
        ctx,
        snap.routing_mode.clone(),
        snap.forced_node.clone(),
        snap.choices.clone(),
        snap.prefer_reliable_google,
        snap.wrl_source.clone(),
    )
    .await?;

    // Restore router-level settings
    let restored_cfg = snap.router_config.clone();
    {
        let mut cfg = locked(&ctx.config);
        *cfg = restored_cfg.clone();
    }
    lave_runtime::set_tide_bbr_enabled(restored_cfg.tide_bbr);
    lave_runtime::set_tide_tfo_enabled(restored_cfg.tide_tfo);
    lave_runtime::set_wanfuse_tunnel_dscp(if restored_cfg.wanfuse_dscp_bridge {
        26
    } else {
        0
    });
    lave_runtime::set_tide_cake_dscp_enabled(
        restored_cfg.tide_cake || restored_cfg.tide_cake_ingress,
    );
    ctx.router
        .load()
        .set_tide_smart_route(restored_cfg.tide_smart_route);
    if let Some(ref hook) = ctx.on_ipv6_mode_change {
        hook(restored_cfg.ipv6_mode);
    }
    if ctx.intercept.load(Ordering::Relaxed) != snap.intercept {
        if let Some(ref sim) = ctx.demo {
            sim.active.store(snap.intercept, Ordering::Relaxed);
        } else {
            let action = if snap.intercept { "on" } else { "off" };
            let _ = tokio::task::spawn_blocking(move || {
                crate::linux_sys::run_service_action("intercept", action)
            })
            .await;
        }
        ctx.intercept.store(snap.intercept, Ordering::Relaxed);
    }
    let persisted = persist_router_cfg_if_live(ctx, &restored_cfg).await;

    Ok(json!({
        "rolledBack": true,
        "snapshot": snap.summary_json(),
        "configEpoch": epoch,
        "persisted": persisted,
    }))
}
