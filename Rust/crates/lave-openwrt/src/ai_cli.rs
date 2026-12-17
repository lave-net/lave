//! Standardized Agent-Native CLI (`v1`) wrapping all 48 Lave AI & Plugin tools.
//!
//! Shared by both `laved ai ...` (`OpenWrt` single-binary daemon) and the `lave` CLI binary.
//! Guarantees a uniform JSON envelope (`schemaVersion: "1.0.0"`), deterministic exit codes,
//! offline schema introspection (`catalog` / `describe`), `--dry-run` / `--auto-rollback`,
//! semantic shortcuts, and an MCP JSON-RPC `stdio` bridge (`mcp-stdio`).

use std::fmt::Write as _;
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Standardized CLI response schema version shared across Lave and `WanFuse`.
pub const CLI_SCHEMA_VERSION: &str = "1.0.0";

/// Deterministic CLI exit codes for automation & AI agents.
pub mod exit_code {
    pub const OK: u8 = 0;
    pub const RUNTIME_ERROR: u8 = 1;
    pub const USAGE_OR_VALIDATION: u8 = 2;
    pub const AUTH_DENIED: u8 = 3;
    pub const UNREACHABLE: u8 = 4;
    pub const TOOL_REJECTED: u8 = 5;
    pub const PENDING_CONFIRM: u8 = 10;
}

/// Output rendering mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Json,
    Compact,
}

/// Parsed global flags shared across every `ai` subcommand.
#[derive(Debug, Clone)]
pub struct GlobalCliOpts {
    pub url: String,
    pub token: Option<String>,
    pub timeout_secs: u64,
    pub format: OutputFormat,
    pub dry_run: bool,
    pub reason: Option<String>,
    pub caller: String,
    pub auto_rollback_secs: Option<u64>,
}

impl Default for GlobalCliOpts {
    fn default() -> Self {
        Self {
            url: std::env::var("LAVE_API_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "http://127.0.0.1:9090".to_owned()),
            token: std::env::var("LAVE_API_TOKEN")
                .or_else(|_| std::env::var("LAVE_API_SECRET"))
                .ok()
                .filter(|s| !s.trim().is_empty()),
            timeout_secs: 15,
            format: OutputFormat::Json,
            dry_run: false,
            reason: None,
            caller: std::env::var("LAVE_CALLER")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "lave-cli".to_owned()),
            auto_rollback_secs: None,
        }
    }
}

/// Standardized v1 CLI response envelope.
#[derive(Debug, Clone)]
pub struct CliEnvelope {
    pub command: String,
    pub tool: Option<String>,
    pub ok: bool,
    pub dry_run: bool,
    pub exit_code: u8,
    pub duration_ms: u64,
    pub data: Value,
    pub error: Option<String>,
    pub snapshot_id: Option<String>,
    pub change_id: Option<String>,
    pub next_actions: Vec<String>,
}

impl CliEnvelope {
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "schemaVersion": CLI_SCHEMA_VERSION,
            "product": "lave",
            "command": self.command,
            "tool": self.tool,
            "ok": self.ok,
            "dryRun": self.dry_run,
            "exitCode": self.exit_code,
            "durationMs": self.duration_ms,
            "data": self.data,
            "error": self.error,
            "snapshotId": self.snapshot_id,
            "changeId": self.change_id,
            "nextActions": self.next_actions,
        })
    }

    pub fn print_and_exit(&self, format: OutputFormat) -> ExitCode {
        let val = self.to_json();
        let text = match format {
            OutputFormat::Json => {
                serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".to_owned())
            }
            OutputFormat::Compact => {
                serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_owned())
            }
        };
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{text}");
        let _ = out.flush();
        ExitCode::from(self.exit_code)
    }
}

/// Prints usage for `lave ai` / `laved ai`.
pub fn print_ai_usage(bin: &str) {
    println!(
        "{bin} ai — Lave Standardized AI Control CLI (schema v{CLI_SCHEMA_VERSION})\n\n\
         GLOBAL FLAGS:\n  \
           --url <http://host:port>    Target Lave daemon URL (env: LAVE_API_URL, default http://127.0.0.1:9090)\n  \
           --token <secret>            Bearer API secret (env: LAVE_API_TOKEN)\n  \
           --timeout <secs>            HTTP timeout in seconds (default 15)\n  \
           --compact                   Single-line compact JSON output\n  \
           --dry-run                   Preview mutations without applying\n  \
           --reason <text>             Audit log reason\n  \
           --caller <name>             Caller/agent identifier (default lave-cli)\n  \
           --auto-rollback <secs>      Arm dead-man's-switch auto-rollback\n\n\
         CORE COMMANDS:\n  \
           {bin} ai catalog [--category <cat>] [--remote]\n  \
           {bin} ai describe <tool_name>\n  \
           {bin} ai call <tool_name> [--args '{{...}}' | --args-file <path> | --arg k=v ...]\n  \
           {bin} ai batch <steps.json>\n  \
           {bin} ai mcp-stdio\n\n\
         SEMANTIC SHORTCUTS:\n  \
           {bin} ai status | health | digest | doctor | diagnose\n  \
           {bin} ai flows [--limit N] | waterfall [--summary]\n  \
           {bin} ai trace <host[:port]>\n  \
           {bin} ai mode <rules|global|direct>\n  \
           {bin} ai exits | select <group> <node> | probe\n  \
           {bin} ai plugins list | import <file> | toggle <id> <on|off> | placement <id> <mode> | delete <id> | test <url> | sync [--file <bundle.json>] | ca [status|generate|enable|disable]\n  \
           {bin} ai snapshots | snapshot <label> | rollback [snapshot_id] | confirm [change_id] | audit [--limit N]\n\n\
         EXIT CODES:\n  \
           0 ok | 2 usage/validation | 3 auth denied | 4 unreachable | 5 tool rejected | 10 pending confirm | 1 error"
    );
}

/// Entrypoint for `lave ai <args...>` or `laved ai <args...>`.
#[allow(clippy::too_many_lines)]
pub fn run_ai_cli(bin: &str, raw_args: &[String]) -> ExitCode {
    let started = Instant::now();
    let (mut opts, rest) = match parse_global_flags(raw_args) {
        Ok(pair) => pair,
        Err(msg) => {
            return error_envelope("ai", None, exit_code::USAGE_OR_VALIDATION, msg, started)
                .print_and_exit(OutputFormat::Json);
        }
    };
    fill_local_token(
        &mut opts,
        std::path::Path::new(crate::config::RUNTIME_CONFIG_PATH),
    );

    let Some(sub) = rest.first().map(String::as_str) else {
        print_ai_usage(bin);
        return ExitCode::SUCCESS;
    };
    if matches!(sub, "-h" | "--help" | "help") {
        print_ai_usage(bin);
        return ExitCode::SUCCESS;
    }

    let sub_args = &rest[1..];
    match sub {
        "catalog" => cmd_catalog(&opts, sub_args, started),
        "describe" => cmd_describe(&opts, sub_args, started),
        "call" => cmd_call(&opts, sub_args, started),
        "batch" => cmd_batch(&opts, sub_args, started),
        "mcp-stdio" => cmd_mcp_stdio(&opts),
        // Semantic shortcuts mapped onto canonical AI tools
        "status" | "health" => {
            invoke_single(&opts, "ai.health", "lave_get_health", json!({}), started)
        }
        "digest" => invoke_single(
            &opts,
            "ai.digest",
            "lave_get_context_digest",
            json!({}),
            started,
        ),
        "doctor" => invoke_single(&opts, "ai.doctor", "lave_get_doctor", json!({}), started),
        "diagnose" => invoke_single(
            &opts,
            "ai.diagnose",
            "lave_diagnose_household",
            json!({}),
            started,
        ),
        "flows" => {
            let limit = parse_opt_u64(sub_args, "--limit").unwrap_or(50);
            invoke_single(
                &opts,
                "ai.flows",
                "lave_get_recent_flows",
                json!({ "limit": limit }),
                started,
            )
        }
        "waterfall" => {
            if sub_args.iter().any(|a| a == "--summary") {
                invoke_single(
                    &opts,
                    "ai.waterfall",
                    "lave_get_waterfall_summary",
                    json!({}),
                    started,
                )
            } else {
                let limit = parse_opt_u64(sub_args, "--limit").unwrap_or(50);
                invoke_single(
                    &opts,
                    "ai.waterfall",
                    "lave_get_waterfall",
                    json!({ "limit": limit }),
                    started,
                )
            }
        }
        "trace" => {
            let Some(target) = sub_args.first() else {
                return error_envelope(
                    "ai.trace",
                    Some("lave_trace_route"),
                    exit_code::USAGE_OR_VALIDATION,
                    "usage: ai trace <host[:port]>",
                    started,
                )
                .print_and_exit(opts.format);
            };
            invoke_single(
                &opts,
                "ai.trace",
                "lave_trace_route",
                json!({ "target": target }),
                started,
            )
        }
        "mode" => {
            let Some(mode) = sub_args.first() else {
                return error_envelope(
                    "ai.mode",
                    Some("lave_set_routing_mode"),
                    exit_code::USAGE_OR_VALIDATION,
                    "usage: ai mode <rules|global|direct>",
                    started,
                )
                .print_and_exit(opts.format);
            };
            invoke_single(
                &opts,
                "ai.mode",
                "lave_set_routing_mode",
                json!({ "mode": mode }),
                started,
            )
        }
        "exits" => invoke_single(&opts, "ai.exits", "lave_list_groups", json!({}), started),
        "select" => {
            if sub_args.len() < 2 {
                return error_envelope(
                    "ai.select",
                    Some("lave_select_group_choice"),
                    exit_code::USAGE_OR_VALIDATION,
                    "usage: ai select <group> <node>",
                    started,
                )
                .print_and_exit(opts.format);
            }
            invoke_single(
                &opts,
                "ai.select",
                "lave_select_group_choice",
                json!({ "group": sub_args[0], "choice": sub_args[1] }),
                started,
            )
        }
        "probe" => invoke_single(&opts, "ai.probe", "lave_probe_nodes", json!({}), started),
        "plugins" => cmd_plugins(&opts, sub_args, started),
        "snapshots" => invoke_single(
            &opts,
            "ai.snapshots",
            "lave_list_snapshots",
            json!({}),
            started,
        ),
        "snapshot" => {
            let label = sub_args.first().map_or("cli-snapshot", String::as_str);
            invoke_single(
                &opts,
                "ai.snapshot",
                "lave_create_snapshot",
                json!({ "label": label }),
                started,
            )
        }
        "rollback" => {
            let mut body = Map::new();
            if let Some(id) = sub_args.first() {
                body.insert("snapshotId".to_owned(), json!(id));
            }
            invoke_single(
                &opts,
                "ai.rollback",
                "lave_rollback_snapshot",
                Value::Object(body),
                started,
            )
        }
        "confirm" => {
            let mut body = Map::new();
            if let Some(id) = sub_args.first() {
                body.insert("changeId".to_owned(), json!(id));
            }
            invoke_single(
                &opts,
                "ai.confirm",
                "lave_confirm_change",
                Value::Object(body),
                started,
            )
        }
        "audit" => {
            let limit = parse_opt_u64(sub_args, "--limit").unwrap_or(50);
            invoke_single(
                &opts,
                "ai.audit",
                "lave_get_audit_log",
                json!({ "limit": limit }),
                started,
            )
        }
        other => error_envelope(
            "ai",
            None,
            exit_code::USAGE_OR_VALIDATION,
            format!("unknown ai subcommand '{other}' (run `{bin} ai --help`)"),
            started,
        )
        .print_and_exit(opts.format),
    }
}

fn cmd_catalog(opts: &GlobalCliOpts, args: &[String], started: Instant) -> ExitCode {
    let category = parse_opt_str(args, "--category");
    let remote = args.iter().any(|a| a == "--remote");
    if remote {
        match http_json_call(opts, "GET", "/ai/v1/tools", None) {
            Ok((status, body)) if (200..300).contains(&status) => CliEnvelope {
                command: "ai.catalog".to_owned(),
                tool: None,
                ok: true,
                dry_run: opts.dry_run,
                exit_code: exit_code::OK,
                duration_ms: elapsed_ms(started),
                data: body,
                error: None,
                snapshot_id: None,
                change_id: None,
                next_actions: Vec::new(),
            }
            .print_and_exit(opts.format),
            Ok((status, body)) => http_error_envelope("ai.catalog", None, status, &body, started)
                .print_and_exit(opts.format),
            Err(e) => error_envelope("ai.catalog", None, exit_code::UNREACHABLE, e, started)
                .print_and_exit(opts.format),
        }
    } else {
        let data = crate::ai::catalog_json(category.as_deref());
        CliEnvelope {
            command: "ai.catalog".to_owned(),
            tool: None,
            ok: true,
            dry_run: opts.dry_run,
            exit_code: exit_code::OK,
            duration_ms: elapsed_ms(started),
            data,
            error: None,
            snapshot_id: None,
            change_id: None,
            next_actions: Vec::new(),
        }
        .print_and_exit(opts.format)
    }
}

fn cmd_describe(opts: &GlobalCliOpts, args: &[String], started: Instant) -> ExitCode {
    let Some(name) = args.first() else {
        return error_envelope(
            "ai.describe",
            None,
            exit_code::USAGE_OR_VALIDATION,
            "usage: ai describe <tool_name>",
            started,
        )
        .print_and_exit(opts.format);
    };
    match crate::ai::describe_tool_json(name) {
        Some(spec) => CliEnvelope {
            command: "ai.describe".to_owned(),
            tool: Some(name.clone()),
            ok: true,
            dry_run: opts.dry_run,
            exit_code: exit_code::OK,
            duration_ms: elapsed_ms(started),
            data: spec,
            error: None,
            snapshot_id: None,
            change_id: None,
            next_actions: vec![format!("lave ai call {name} --args '{{}}'")],
        }
        .print_and_exit(opts.format),
        None => error_envelope(
            "ai.describe",
            Some(name),
            exit_code::TOOL_REJECTED,
            format!("unknown tool '{name}' (run `lave ai catalog` to list all tools)"),
            started,
        )
        .print_and_exit(opts.format),
    }
}

fn cmd_call(opts: &GlobalCliOpts, args: &[String], started: Instant) -> ExitCode {
    let Some(tool) = args.first() else {
        return error_envelope(
            "ai.call",
            None,
            exit_code::USAGE_OR_VALIDATION,
            "usage: ai call <tool_name> [--args '{...}' | --args-file <path> | --arg k=v ...]",
            started,
        )
        .print_and_exit(opts.format);
    };
    let tool_args = match parse_tool_args(&args[1..]) {
        Ok(v) => v,
        Err(msg) => {
            return error_envelope(
                "ai.call",
                Some(tool),
                exit_code::USAGE_OR_VALIDATION,
                msg,
                started,
            )
            .print_and_exit(opts.format);
        }
    };
    invoke_single(opts, "ai.call", tool, tool_args, started)
}

fn cmd_batch(opts: &GlobalCliOpts, args: &[String], started: Instant) -> ExitCode {
    let Some(path) = args.first() else {
        return error_envelope(
            "ai.batch",
            None,
            exit_code::USAGE_OR_VALIDATION,
            "usage: ai batch <steps.json | ->",
            started,
        )
        .print_and_exit(opts.format);
    };
    let raw = if path == "-" {
        let mut buf = String::new();
        if let Err(e) = io::stdin().read_to_string(&mut buf) {
            return error_envelope(
                "ai.batch",
                None,
                exit_code::USAGE_OR_VALIDATION,
                e.to_string(),
                started,
            )
            .print_and_exit(opts.format);
        }
        buf
    } else {
        match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                return error_envelope(
                    "ai.batch",
                    None,
                    exit_code::USAGE_OR_VALIDATION,
                    format!("read {path}: {e}"),
                    started,
                )
                .print_and_exit(opts.format);
            }
        }
    };
    let Ok(parsed) = serde_json::from_str::<Value>(&raw) else {
        return error_envelope(
            "ai.batch",
            None,
            exit_code::USAGE_OR_VALIDATION,
            "batch file must be valid JSON",
            started,
        )
        .print_and_exit(opts.format);
    };
    let payload = if parsed.is_array() {
        json!({
            "steps": parsed,
            "dryRun": opts.dry_run,
            "caller": opts.caller,
            "reason": opts.reason,
        })
    } else {
        parsed
    };
    match http_json_call(opts, "POST", "/ai/v1/batch", Some(&payload)) {
        Ok((status, body)) if (200..300).contains(&status) => {
            let ok = body.get("ok").and_then(Value::as_bool).unwrap_or(true);
            CliEnvelope {
                command: "ai.batch".to_owned(),
                tool: None,
                ok,
                dry_run: opts.dry_run,
                exit_code: if ok {
                    exit_code::OK
                } else {
                    exit_code::TOOL_REJECTED
                },
                duration_ms: elapsed_ms(started),
                data: body,
                error: None,
                snapshot_id: None,
                change_id: None,
                next_actions: Vec::new(),
            }
            .print_and_exit(opts.format)
        }
        Ok((status, body)) => http_error_envelope("ai.batch", None, status, &body, started)
            .print_and_exit(opts.format),
        Err(e) => error_envelope("ai.batch", None, exit_code::UNREACHABLE, e, started)
            .print_and_exit(opts.format),
    }
}

#[allow(clippy::too_many_lines)]
fn cmd_plugins(opts: &GlobalCliOpts, args: &[String], started: Instant) -> ExitCode {
    let sub = args.first().map_or("list", String::as_str);
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };
    match sub {
        "list" => invoke_single(
            opts,
            "ai.plugins.list",
            "lave_list_plugins",
            json!({}),
            started,
        ),
        "import" => {
            let Some(file_or_src) = rest.first() else {
                return error_envelope("ai.plugins.import", Some("lave_import_plugin"), exit_code::USAGE_OR_VALIDATION, "usage: ai plugins import <file> [--placement auto|both|client-only|router-only]", started)
                    .print_and_exit(opts.format);
            };
            let source = match std::fs::read_to_string(file_or_src) {
                Ok(s) => s,
                Err(e) => {
                    return error_envelope(
                        "ai.plugins.import",
                        Some("lave_import_plugin"),
                        exit_code::USAGE_OR_VALIDATION,
                        format!("failed to read '{file_or_src}': {e}"),
                        started,
                    )
                    .print_and_exit(opts.format);
                }
            };
            let mut body = Map::new();
            body.insert("source".to_owned(), json!(source));
            if let Some(pl) = parse_opt_str(rest, "--placement") {
                body.insert("placement".to_owned(), json!(pl));
            }
            if let Some(fmt) = parse_opt_str(rest, "--format") {
                body.insert("format".to_owned(), json!(fmt));
            }
            invoke_single(
                opts,
                "ai.plugins.import",
                "lave_import_plugin",
                Value::Object(body),
                started,
            )
        }
        "toggle" => {
            if rest.len() < 2 {
                return error_envelope(
                    "ai.plugins.toggle",
                    Some("lave_configure_plugin"),
                    exit_code::USAGE_OR_VALIDATION,
                    "usage: ai plugins toggle <id> <on|off>",
                    started,
                )
                .print_and_exit(opts.format);
            }
            let enabled = matches!(
                rest[1].to_ascii_lowercase().as_str(),
                "on" | "true" | "1" | "enable"
            );
            invoke_single(
                opts,
                "ai.plugins.toggle",
                "lave_configure_plugin",
                json!({ "id": rest[0], "enabled": enabled }),
                started,
            )
        }
        "placement" => {
            if rest.len() < 2 {
                return error_envelope(
                    "ai.plugins.placement",
                    Some("lave_configure_plugin"),
                    exit_code::USAGE_OR_VALIDATION,
                    "usage: ai plugins placement <id> <auto|both|client-only|router-only>",
                    started,
                )
                .print_and_exit(opts.format);
            }
            invoke_single(
                opts,
                "ai.plugins.placement",
                "lave_configure_plugin",
                json!({ "id": rest[0], "placement": rest[1] }),
                started,
            )
        }
        "delete" => {
            let Some(id) = rest.first() else {
                return error_envelope(
                    "ai.plugins.delete",
                    Some("lave_delete_plugin"),
                    exit_code::USAGE_OR_VALIDATION,
                    "usage: ai plugins delete <id>",
                    started,
                )
                .print_and_exit(opts.format);
            };
            invoke_single(
                opts,
                "ai.plugins.delete",
                "lave_delete_plugin",
                json!({ "id": id }),
                started,
            )
        }
        "test" => {
            let Some(url) = rest.first() else {
                return error_envelope(
                    "ai.plugins.test",
                    Some("lave_test_plugin_http"),
                    exit_code::USAGE_OR_VALIDATION,
                    "usage: ai plugins test <url> [--method GET] [--response-body '...']",
                    started,
                )
                .print_and_exit(opts.format);
            };
            let mut body = Map::new();
            body.insert("url".to_owned(), json!(url));
            if let Some(m) = parse_opt_str(rest, "--method") {
                body.insert("method".to_owned(), json!(m));
            }
            if let Some(rb) = parse_opt_str(rest, "--response-body") {
                body.insert(
                    "response".to_owned(),
                    json!({ "status": 200, "headers": {}, "body": rb }),
                );
            }
            invoke_single(
                opts,
                "ai.plugins.test",
                "lave_test_plugin_http",
                Value::Object(body),
                started,
            )
        }
        "sync" => {
            let mut body = Map::new();
            if let Some(file) = parse_opt_str(rest, "--file") {
                let raw = match std::fs::read_to_string(&file) {
                    Ok(s) => s,
                    Err(e) => {
                        return error_envelope(
                            "ai.plugins.sync",
                            Some("lave_sync_plugins"),
                            exit_code::USAGE_OR_VALIDATION,
                            format!("failed to read '{file}': {e}"),
                            started,
                        )
                        .print_and_exit(opts.format);
                    }
                };
                let Ok(val) = serde_json::from_str::<Value>(&raw) else {
                    return error_envelope(
                        "ai.plugins.sync",
                        Some("lave_sync_plugins"),
                        exit_code::USAGE_OR_VALIDATION,
                        "sync bundle must be valid JSON",
                        started,
                    )
                    .print_and_exit(opts.format);
                };
                body.insert("bundle".to_owned(), val);
            }
            if let Some(strat) = parse_opt_str(rest, "--strategy") {
                body.insert("strategy".to_owned(), json!(strat));
            }
            invoke_single(
                opts,
                "ai.plugins.sync",
                "lave_sync_plugins",
                Value::Object(body),
                started,
            )
        }
        "ca" => {
            let action = rest.first().map_or("status", String::as_str);
            let mut body = Map::new();
            body.insert("action".to_owned(), json!(action));
            if let Some(cn) = parse_opt_str(rest, "--cn") {
                body.insert("commonName".to_owned(), json!(cn));
            }
            invoke_single(
                opts,
                "ai.plugins.ca",
                "lave_manage_mitm_ca",
                Value::Object(body),
                started,
            )
        }
        other => error_envelope(
            "ai.plugins",
            None,
            exit_code::USAGE_OR_VALIDATION,
            format!("unknown plugins action '{other}'"),
            started,
        )
        .print_and_exit(opts.format),
    }
}

/// Bridges MCP JSON-RPC 2.0 over stdin/stdout lines directly to the daemon's `/ai/v1/mcp` endpoint.
fn cmd_mcp_stdio(opts: &GlobalCliOpts) -> ExitCode {
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req_json) = serde_json::from_str::<Value>(trimmed) else {
            let err = json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": "Parse error" }
            });
            let _ = writeln!(stdout, "{err}");
            let _ = stdout.flush();
            continue;
        };
        let id = req_json.get("id").cloned().unwrap_or(Value::Null);
        match http_json_call(opts, "POST", "/ai/v1/mcp", Some(&req_json)) {
            Ok((_, resp)) => {
                let _ = writeln!(stdout, "{resp}");
                let _ = stdout.flush();
            }
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32000, "message": format!("Lave daemon unreachable: {e}") }
                });
                let _ = writeln!(stdout, "{err}");
                let _ = stdout.flush();
            }
        }
    }
    ExitCode::SUCCESS
}

fn invoke_single(
    opts: &GlobalCliOpts,
    command: &str,
    tool: &str,
    args: Value,
    started: Instant,
) -> ExitCode {
    let mut payload = Map::new();
    payload.insert("tool".to_owned(), json!(tool));
    payload.insert("arguments".to_owned(), args);
    payload.insert("dryRun".to_owned(), json!(opts.dry_run));
    payload.insert("caller".to_owned(), json!(opts.caller));
    if let Some(reason) = &opts.reason {
        payload.insert("reason".to_owned(), json!(reason));
    }
    if let Some(secs) = opts.auto_rollback_secs {
        payload.insert("autoRollbackSecs".to_owned(), json!(secs));
    }

    match http_json_call(opts, "POST", "/ai/v1/invoke", Some(&Value::Object(payload))) {
        Ok((status, body)) if (200..300).contains(&status) => {
            let ok = body.get("ok").and_then(Value::as_bool).unwrap_or(true);
            let snapshot_id = body
                .get("snapshotId")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let change_id = body
                .get("changeId")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let pending = change_id.is_some() && !opts.dry_run;
            let mut next_actions = Vec::new();
            if let Some(cid) = &change_id {
                next_actions.push(format!("lave ai confirm {cid}"));
            }
            let code = if !ok {
                exit_code::TOOL_REJECTED
            } else if pending {
                exit_code::PENDING_CONFIRM
            } else {
                exit_code::OK
            };
            let data = body.get("result").cloned().unwrap_or(body.clone());
            let err = body.get("error").and_then(Value::as_str).map(str::to_owned);
            CliEnvelope {
                command: command.to_owned(),
                tool: Some(tool.to_owned()),
                ok,
                dry_run: opts.dry_run,
                exit_code: code,
                duration_ms: elapsed_ms(started),
                data,
                error: err,
                snapshot_id,
                change_id,
                next_actions,
            }
            .print_and_exit(opts.format)
        }
        Ok((status, body)) => http_error_envelope(command, Some(tool), status, &body, started)
            .print_and_exit(opts.format),
        Err(e) => error_envelope(command, Some(tool), exit_code::UNREACHABLE, e, started)
            .print_and_exit(opts.format),
    }
}

fn http_error_envelope(
    command: &str,
    tool: Option<&str>,
    status: u16,
    body: &Value,
    started: Instant,
) -> CliEnvelope {
    let code = match status {
        401 | 403 => exit_code::AUTH_DENIED,
        400 | 404 | 409 | 422 => exit_code::TOOL_REJECTED,
        _ => exit_code::RUNTIME_ERROR,
    };
    let msg = body
        .get("error")
        .and_then(|v| {
            v.as_str()
                .or_else(|| v.get("message").and_then(Value::as_str))
        })
        .map_or_else(|| format!("HTTP {status}"), str::to_owned);
    CliEnvelope {
        command: command.to_owned(),
        tool: tool.map(str::to_owned),
        ok: false,
        dry_run: false,
        exit_code: code,
        duration_ms: elapsed_ms(started),
        data: body.clone(),
        error: Some(msg),
        snapshot_id: None,
        change_id: None,
        next_actions: Vec::new(),
    }
}

fn error_envelope(
    command: &str,
    tool: Option<&str>,
    code: u8,
    msg: impl Into<String>,
    started: Instant,
) -> CliEnvelope {
    CliEnvelope {
        command: command.to_owned(),
        tool: tool.map(str::to_owned),
        ok: false,
        dry_run: false,
        exit_code: code,
        duration_ms: elapsed_ms(started),
        data: Value::Null,
        error: Some(msg.into()),
        snapshot_id: None,
        change_id: None,
        next_actions: Vec::new(),
    }
}

/// On the router itself, calls without `--token` / `LAVE_API_TOKEN` reuse the running daemon's
/// secret from `runtime_config`, but only when `--url` points at loopback (never sent elsewhere).
pub fn fill_local_token(opts: &mut GlobalCliOpts, runtime_config: &std::path::Path) {
    if opts.token.is_some() {
        return;
    }
    let loopback = crate::fetch::parse_url(&opts.url).is_ok_and(|u| {
        u.host.eq_ignore_ascii_case("localhost")
            || u.host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    if loopback {
        opts.token = crate::config::local_api_secret(runtime_config);
    }
}

/// Parses global flags anywhere before or after the subcommand, returning `(opts, remaining)`.
pub fn parse_global_flags(raw_args: &[String]) -> Result<(GlobalCliOpts, Vec<String>), String> {
    let mut opts = GlobalCliOpts::default();
    let mut rest = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "--url" => {
                let v = raw_args.get(i + 1).ok_or("--url requires a value")?;
                v.trim_end_matches('/').clone_into(&mut opts.url);
                i += 2;
            }
            "--token" => {
                let v = raw_args.get(i + 1).ok_or("--token requires a value")?;
                if v.bytes()
                    .any(|b| b == b'\r' || b == b'\n' || b < 0x20 || b == 0x7f)
                {
                    return Err("--token must not contain CR/LF or control characters".to_owned());
                }
                opts.token = Some(v.clone());
                i += 2;
            }
            "--timeout" => {
                let v = raw_args.get(i + 1).ok_or("--timeout requires seconds")?;
                opts.timeout_secs = v.parse::<u64>().map_err(|_| "invalid --timeout value")?;
                i += 2;
            }
            "--compact" => {
                opts.format = OutputFormat::Compact;
                i += 1;
            }
            "--json" | "--pretty" => {
                opts.format = OutputFormat::Json;
                i += 1;
            }
            "--dry-run" => {
                opts.dry_run = true;
                i += 1;
            }
            "--reason" => {
                let v = raw_args.get(i + 1).ok_or("--reason requires text")?;
                opts.reason = Some(v.clone());
                i += 2;
            }
            "--caller" => {
                let v = raw_args.get(i + 1).ok_or("--caller requires a name")?;
                opts.caller.clone_from(v);
                i += 2;
            }
            "--auto-rollback" => {
                let v = raw_args
                    .get(i + 1)
                    .ok_or("--auto-rollback requires seconds")?;
                opts.auto_rollback_secs = Some(
                    v.parse::<u64>()
                        .map_err(|_| "invalid --auto-rollback value")?,
                );
                i += 2;
            }
            _ => {
                rest.push(raw_args[i].clone());
                i += 1;
            }
        }
    }
    Ok((opts, rest))
}

/// Parses `--args '{...}'`, `--args-file <path>`, and repeatable `--arg key=val` pairs.
pub fn parse_tool_args(args: &[String]) -> Result<Value, String> {
    let mut map = Map::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--args" => {
                let raw = args.get(i + 1).ok_or("--args requires JSON")?;
                let val: Value =
                    serde_json::from_str(raw).map_err(|e| format!("invalid --args JSON: {e}"))?;
                let obj = val.as_object().ok_or("--args must be a JSON object")?;
                for (k, v) in obj {
                    map.insert(k.clone(), v.clone());
                }
                i += 2;
            }
            "--args-file" => {
                let path = PathBuf::from(args.get(i + 1).ok_or("--args-file requires a path")?);
                let raw = std::fs::read_to_string(&path)
                    .map_err(|e| format!("read {}: {e}", path.display()))?;
                let val: Value = serde_json::from_str(&raw)
                    .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
                let obj = val
                    .as_object()
                    .ok_or("--args-file must contain a JSON object")?;
                for (k, v) in obj {
                    map.insert(k.clone(), v.clone());
                }
                i += 2;
            }
            "--arg" => {
                let kv = args.get(i + 1).ok_or("--arg requires key=value")?;
                let (k, v) = kv
                    .split_once('=')
                    .ok_or("--arg must be formatted as key=value")?;
                map.insert(k.trim().to_owned(), infer_scalar_json(v));
                i += 2;
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }
    Ok(Value::Object(map))
}

fn infer_scalar_json(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed == "true" {
        return Value::Bool(true);
    }
    if trimmed == "false" {
        return Value::Bool(false);
    }
    if trimmed == "null" {
        return Value::Null;
    }
    if let Ok(n) = trimmed.parse::<i64>() {
        return Value::Number(n.into());
    }
    let looks_composite = (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'));
    if looks_composite && let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return v;
    }
    Value::String(raw.to_owned())
}

fn parse_opt_str(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find_map(|w| (w[0] == flag).then(|| w[1].clone()))
}

fn parse_opt_u64(args: &[String], flag: &str) -> Option<u64> {
    parse_opt_str(args, flag).and_then(|s| s.parse::<u64>().ok())
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Minimal zero-dependency HTTP/1.1 JSON client targeting `opts.url` (`http://host:port`).
fn http_json_call(
    opts: &GlobalCliOpts,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(u16, Value), String> {
    let full_url = format!("{}{path}", opts.url.trim_end_matches('/'));
    let parsed = crate::fetch::parse_url(&full_url)?;
    if parsed.https {
        return Err("HTTPS remote CLI targets should be accessed over loopback/WireGuard/Tailscale HTTP control port".to_owned());
    }
    let body_bytes = match body {
        Some(v) => serde_json::to_vec(v).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    let host_header = format!("{}:{}", parsed.host, parsed.port);
    let mut req_str = format!(
        "{method} {} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept: application/json\r\n",
        parsed.path
    );
    if let Some(tok) = &opts.token
        && !tok.is_empty()
    {
        if tok
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b < 0x20 || b == 0x7f)
        {
            return Err("invalid token: must not contain CR/LF or control characters".to_owned());
        }
        let _ = write!(req_str, "Authorization: Bearer {tok}\r\n");
    }
    if !body_bytes.is_empty() {
        req_str.push_str("Content-Type: application/json\r\n");
        let _ = write!(req_str, "Content-Length: {}\r\n", body_bytes.len());
    }
    req_str.push_str("\r\n");

    let addr = format!("{}:{}", parsed.host, parsed.port);
    let dur = Duration::from_secs(opts.timeout_secs.clamp(1, 120));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async move {
        let mut stream = timeout(dur, TcpStream::connect(&addr))
            .await
            .map_err(|_| format!("connect to {addr} timed out"))?
            .map_err(|e| format!("connect to {addr}: {e}"))?;
        stream
            .write_all(req_str.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        if !body_bytes.is_empty() {
            stream
                .write_all(&body_bytes)
                .await
                .map_err(|e| e.to_string())?;
        }
        let mut raw = Vec::new();
        timeout(dur, stream.read_to_end(&mut raw))
            .await
            .map_err(|_| "read response timed out".to_owned())?
            .map_err(|e| e.to_string())?;

        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response".to_owned())?;
        let head = String::from_utf8_lossy(&raw[..split]);
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| "missing HTTP status code".to_owned())?;
        let body_slice = &raw[split + 4..];
        let json_val = serde_json::from_slice::<Value>(body_slice)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(body_slice) }));
        Ok((status, json_val))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_global_flags_and_typed_tool_args() {
        let raw: Vec<String> = [
            "--url",
            "http://192.168.1.1:9090/",
            "--token",
            "sec123",
            "--dry-run",
            "--auto-rollback",
            "45",
            "call",
            "lave_set_routing_mode",
            "--arg",
            "mode=rules",
            "--arg",
            "limit=20",
            "--arg",
            "enabled=true",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let (opts, rest) = parse_global_flags(&raw).unwrap();
        assert_eq!(opts.url, "http://192.168.1.1:9090");
        assert_eq!(opts.token.as_deref(), Some("sec123"));
        assert!(opts.dry_run);
        assert_eq!(opts.auto_rollback_secs, Some(45));
        assert_eq!(rest[0], "call");
        assert_eq!(rest[1], "lave_set_routing_mode");

        let parsed_args = parse_tool_args(&rest[2..]).unwrap();
        assert_eq!(parsed_args["mode"], "rules");
        assert_eq!(parsed_args["limit"], 20);
        assert_eq!(parsed_args["enabled"], true);
    }

    #[test]
    fn offline_catalog_includes_all_core_and_plugin_tools() {
        let cat = crate::ai::catalog_json(None);
        let count = cat["count"].as_u64().unwrap();
        assert!(count >= 48, "expected >=48 AI tools, got {count}");
        assert!(crate::ai::describe_tool_json("lave_import_plugin").is_some());
        assert!(crate::ai::describe_tool_json("lave_sync_plugins").is_some());
        assert!(crate::ai::describe_tool_json("lave_manage_mitm_ca").is_some());
    }

    #[test]
    fn local_token_fallback_only_targets_loopback() {
        let dir = std::env::temp_dir().join(format!(
            "lave-cli-token-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let runtime = dir.join("runtime.json");
        let hex = crate::api::generate_pair_secret().unwrap();
        std::fs::write(&runtime, json!({ "apiSecret": hex }).to_string()).unwrap();
        let opts_for = |url: &str, token: Option<String>| GlobalCliOpts {
            url: url.to_owned(),
            token,
            ..GlobalCliOpts::default()
        };

        for url in [
            "http://127.0.0.1:9090",
            "http://localhost:9091",
            "http://[::1]:9090",
        ] {
            let mut opts = opts_for(url, None);
            fill_local_token(&mut opts, &runtime);
            assert_eq!(opts.token.as_deref(), Some(hex.as_str()), "{url}");
        }
        // The router's own secret is never sent to another host.
        let mut lan = opts_for("http://192.168.1.1:9090", None);
        fill_local_token(&mut lan, &runtime);
        assert_eq!(lan.token, None);
        // An explicit --token / LAVE_API_TOKEN always wins.
        let mut explicit = opts_for("http://127.0.0.1:9090", Some("given".to_owned()));
        fill_local_token(&mut explicit, &runtime);
        assert_eq!(explicit.token.as_deref(), Some("given"));
        // No runtime config (off-router, or not root): stays tokenless, as before.
        let mut missing = opts_for("http://127.0.0.1:9090", None);
        fill_local_token(&mut missing, &dir.join("absent.json"));
        assert_eq!(missing.token, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_crlf_in_cli_token() {
        for bad in ["abc\r\nX-Injected: 1", "abc\ndef", "abc\rdef"] {
            let raw = vec!["--token".to_owned(), bad.to_owned(), "status".to_owned()];
            let err = parse_global_flags(&raw).unwrap_err();
            assert!(
                err.contains("CR/LF"),
                "expected CR/LF rejection, got: {err}"
            );
        }
    }
}
