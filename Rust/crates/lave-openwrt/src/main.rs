//! `laved` — Unified `OpenWrt` soft-router proxy daemon & zero-dependency operational CLI.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use lave_core::import_subscription;
use lave_core::profile::CompiledRoutingProfile;
use lave_core::resources::{compile_geo_index, inspect_external_resource};
use lave_core::sub_import::inspect_subscription_with_report;
use lave_core::wrl::{WrlEngine, WrlQuery, import_foreign_rules};
use lave_openwrt::LaveDaemon;
use lave_openwrt::api::parse_trace_spec;
use lave_openwrt::config::RouterConfig;
use lave_openwrt::nftables::{CnIpSets, generate_nftables_ruleset, render_ip_route_commands};
use tokio::runtime::Builder;
use tokio::signal::unix::{SignalKind, signal};

fn print_usage() {
    println!(
        "laved {} — Lave OpenWrt Soft-Router Proxy Daemon\n\n\
         USAGE:\n  \
           laved run [--config <runtime.json>]\n  \
           laved demo [--api 127.0.0.1:9090] [--mixed 127.0.0.1:7890] [--dns 127.0.0.1:7853]\n  \
           laved render-nft --config <runtime.json> [--out <lave.nft>]\n  \
           laved render-routes --config <runtime.json>\n  \
           laved check-config [--config <runtime.json>]\n  \
           laved check-wrl <rules.wrl> [--profile <routing.json>]\n  \
           laved explain-wrl <rules.wrl> <host[:port][/tcp|udp]>\n  \
           laved convert-rules <foreign-rules> [default_action] [--strict]\n  \
           laved convert-sub <input-file> <output.json> [--base <existing.json>]\n  \
           laved compile-geo <input.mmdb|metadb|list> <output-geo.json> [--cn-v4 <out.txt>] [--cn-v6 <out.txt>]\n  \
           laved inspect-resource <kind> <file>\n  \
           laved ctl <GET|POST|PUT> <path> [--port 9090] [--token <secret>] [--timeout 10]\n  \
           laved ai <catalog|describe|call|batch|mcp-stdio|status|plugins|...> [flags]\n  \
           laved health [--port 9090] [--timeout 3]\n  \
           laved gen-secret\n  \
           laved tune check | status | apply [--detach] [ID…] | undo [--detach]\n  \
           laved fetch <url> <out-file> [--max-mb 32] [--ua <user-agent>] [--proxy <ip:port>] [--zhidu-lave]\n  \
           laved default-config\n  \
           laved version",
        env!("CARGO_PKG_VERSION")
    );
}

fn cmd_render_nft(args: &[String]) -> ExitCode {
    let mut cfg_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" => {
                cfg_path = args.get(i + 1).map(PathBuf::from);
                i += 2;
            }
            "--out" | "-o" => {
                out_path = args.get(i + 1).map(PathBuf::from);
                i += 2;
            }
            _ => i += 1,
        }
    }
    let cfg = match cfg_path {
        Some(p) => match RouterConfig::from_file(&p) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        },
        None => RouterConfig::default(),
    };
    let cn = CnIpSets::load(cfg.cn_ipv4_path.as_deref(), cfg.cn_ipv6_path.as_deref());
    let ruleset = generate_nftables_ruleset(&cfg, &cn);
    if let Some(out) = out_path {
        if let Err(e) = lave_openwrt::api::write_atomic(&out, ruleset.as_bytes()) {
            eprintln!("failed to write {}: {e}", out.display());
            return ExitCode::FAILURE;
        }
    } else {
        print!("{ruleset}");
    }
    ExitCode::SUCCESS
}

fn cmd_render_routes(args: &[String]) -> ExitCode {
    let cfg_path = args
        .iter()
        .position(|a| a == "--config" || a == "-c")
        .and_then(|idx| args.get(idx + 1))
        .map(PathBuf::from);
    let cfg = match cfg_path {
        Some(p) => match RouterConfig::from_file(&p) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        },
        None => RouterConfig::default(),
    };
    for line in render_ip_route_commands(&cfg) {
        println!("{line}");
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)]
fn cmd_check_config(args: &[String]) -> ExitCode {
    let cfg_path = args
        .iter()
        .position(|a| a == "--config" || a == "-c")
        .and_then(|idx| args.get(idx + 1))
        .map(PathBuf::from);
    let cfg = match cfg_path {
        Some(ref p) => match RouterConfig::from_file(p) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        },
        None => RouterConfig::default(),
    };

    let mut errors = cfg.routing_mark_errors();
    let mut warnings: Vec<String> = Vec::new();

    if cfg.routing_mark == 0 && errors.is_empty() {
        warnings.push(
            "Explicit proxy without SO_MARK. Verify external policy routing before enabling interception.".to_owned(),
        );
    }
    if cfg.wanfuse_dscp_bridge && (cfg.tide_cake || cfg.tide_cake_ingress) {
        warnings.push(
            "wanfuse_dscp_bridge + tide_cake dual-router coexistence active: ensure main-router WanFuse enables cake_qos_bridge and WAN CAKE uses `diffserv4 wash`".to_owned(),
        );
    }
    if cfg.home_gate_enabled {
        if cfg.home_gate_cert_path.is_none() || cfg.home_gate_key_path.is_none() {
            errors.push(
                "home_gate_enabled requires both home_gate_cert_path and home_gate_key_path"
                    .to_owned(),
            );
        }
        if !cfg.has_home_gate_password() {
            errors.push(
                "home_gate_enabled requires home_gate_password or home_gate_password_file"
                    .to_owned(),
            );
        }
        if cfg.home_gate_allow_all_targets {
            warnings.push(
                "home_gate_allow_all_targets is enabled: Home Gate permits dialing public internet targets (ensure strong password & firewall)".to_owned(),
            );
        }
    }
    let listen_is_loopback = cfg.api_listen.starts_with("127.")
        || cfg.api_listen.starts_with("[::1]:")
        || cfg.api_listen.starts_with("localhost:");
    if !listen_is_loopback && cfg.api_secret.trim().is_empty() {
        warnings.push(format!(
            "api_listen '{}' exposes the control API beyond loopback without an api_secret",
            cfg.api_listen
        ));
    }

    let ok = errors.is_empty();
    let home_gate_auth_ready = cfg.has_home_gate_password();
    let mut report = serde_json::json!({
        "ok": ok,
        "proxyMode": cfg.proxy_mode.as_str(),
        "topology": cfg.topology.as_str(),
        "dnsMode": cfg.dns_mode.as_str(),
        "ipv6Mode": cfg.ipv6_mode.as_str(),
        "routingMark": format!("{:#x}", cfg.routing_mark),
        "tproxyMark": format!("{:#x}", cfg.tproxy_mark),
        "markMask": "0x0000ffff",
        "routeTable": cfg.route_table,
        "wanfuseDscpBridge": cfg.wanfuse_dscp_bridge,
        "homeGateEnabled": cfg.home_gate_enabled,
        "homeGateListen": cfg.home_gate_listen,
        "apiListen": cfg.api_listen,
        "apiLoopback": listen_is_loopback,
        "warnings": warnings,
        "errors": errors,
    });
    if let Some(obj) = report.as_object_mut() {
        obj.insert(
            "homeGatePasswordConfigured".to_owned(),
            serde_json::json!(home_gate_auth_ready),
        );
    }
    if let Ok(json) = serde_json::to_string_pretty(&report) {
        println!("{json}");
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_check_wrl(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else {
        eprintln!("Usage: laved check-wrl <rules.wrl> [--profile <routing.json>]");
        return ExitCode::from(64);
    };
    let Ok(src) = std::fs::read_to_string(path) else {
        eprintln!("failed to read {path}");
        return ExitCode::FAILURE;
    };
    let profile_path = args
        .iter()
        .position(|a| a == "--profile")
        .and_then(|idx| args.get(idx + 1));
    let profile = if let Some(p) = profile_path {
        let Ok(bytes) = std::fs::read(p) else {
            eprintln!("failed to read profile {p}");
            return ExitCode::FAILURE;
        };
        match CompiledRoutingProfile::from_json_bytes(&bytes) {
            Ok(prof) => Some(prof),
            Err(e) => {
                eprintln!("failed to parse profile {p}: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let res = if let Some(ref prof) = profile {
        let is_known = |name: &str| prof.groups.contains_key(name) || prof.nodes.contains_key(name);
        WrlEngine::compile_with_targets(&src, is_known)
    } else {
        WrlEngine::compile(&src)
    };

    match res {
        Ok(engine) => {
            if let Ok(json) = serde_json::to_string_pretty(&engine.report()) {
                println!("{json}");
            }
            // Error-severity diagnostics (an unknown target with --profile) fail the check.
            if engine
                .diagnostics()
                .iter()
                .any(|d| d.severity == lave_core::wrl::DiagnosticSeverity::Error)
            {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("WRL error at line {}: {}", err.line, err.message);
            ExitCode::FAILURE
        }
    }
}

fn cmd_explain_wrl(args: &[String]) -> ExitCode {
    let (Some(path), Some(spec)) = (args.first(), args.get(1)) else {
        eprintln!("Usage: laved explain-wrl <rules.wrl> <host[:port][/tcp|udp]>");
        return ExitCode::from(64);
    };
    let Ok(src) = std::fs::read_to_string(path) else {
        eprintln!("failed to read {path}");
        return ExitCode::FAILURE;
    };
    let engine = match WrlEngine::compile(&src) {
        Ok(engine) => engine,
        Err(err) => {
            eprintln!("WRL error at line {}: {}", err.line, err.message);
            return ExitCode::FAILURE;
        }
    };
    let (host, port, network) = parse_trace_spec(spec);
    let q = WrlQuery::simple(&host, port, network);
    let exp = engine.explain(&q);
    if let Ok(json) = serde_json::to_string_pretty(&exp) {
        println!("{json}");
    }
    ExitCode::SUCCESS
}

fn cmd_convert_rules(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else {
        eprintln!("Usage: laved convert-rules <foreign-rules> [default_action] [--strict]");
        return ExitCode::from(64);
    };
    let Ok(raw) = std::fs::read_to_string(path) else {
        eprintln!("failed to read {path}");
        return ExitCode::FAILURE;
    };
    let strict = args[1..].last().is_some_and(|s| s == "--strict");
    let rest = &args[1..args.len() - usize::from(strict)];
    if rest.len() > 1 || rest.first().is_some_and(|s| s.starts_with("--")) {
        eprintln!("Expected [default_action] [--strict]");
        return ExitCode::from(64);
    }
    let res = import_foreign_rules(&raw, rest.first().map_or("Proxy", String::as_str));
    eprintln!("{}", import_summary(&res));
    if strict && let Err(reason) = res.validate_strict() {
        eprintln!("Strict conversion failed: {reason}");
        return ExitCode::FAILURE;
    }
    print!("{}", res.wrl);
    ExitCode::SUCCESS
}

/// One-line stats for `convert-rules` (stderr, so stdout stays pure WRL).
fn import_summary(res: &lave_core::wrl::ForeignImportResult) -> String {
    let kinds: Vec<String> = res
        .skipped_types
        .iter()
        .map(|(k, n)| format!("{k} {n}"))
        .collect();
    format!(
        "# Imported {} entries/rules from {} into {} set(s); skipped {} line(s){}{}",
        res.imported_rules,
        res.detected_format,
        res.set_count,
        res.skipped_lines,
        if kinds.is_empty() { "" } else { ": " },
        kinds.join(", ")
    )
}

fn cmd_convert_sub(args: &[String]) -> ExitCode {
    let (Some(input), Some(output)) = (args.first(), args.get(1)) else {
        eprintln!("Usage: laved convert-sub <input-file> <output.json> [--base <existing.json>]");
        return ExitCode::from(64);
    };
    let Ok(raw) = std::fs::read(input) else {
        eprintln!("failed to read {input}");
        return ExitCode::FAILURE;
    };
    let base = args
        .iter()
        .position(|a| a == "--base")
        .and_then(|idx| args.get(idx + 1))
        .and_then(|p| std::fs::read(p).ok());

    match import_subscription(&raw, base.as_deref()) {
        Ok(import) => {
            if let Err(e) =
                lave_openwrt::api::write_atomic(std::path::Path::new(output), &import.profile)
            {
                eprintln!("failed to write {output}: {e}");
                return ExitCode::FAILURE;
            }
            let report = &import.report;
            println!(
                "{}",
                serde_json::json!({
                    "ok": true,
                    "nodes": report.node_count,
                    "groups": report.groups_out,
                    "rules": report.rules_out,
                    "report": report
                })
            );
            // Human-readable trail for logread: what was converted and what was left out.
            eprintln!("{}", report.summary);
            for warning in &report.warnings {
                eprintln!("warning: {warning}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("subscription conversion failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_compile_geo(args: &[String]) -> ExitCode {
    let (Some(input), Some(output)) = (args.first(), args.get(1)) else {
        eprintln!(
            "Usage: laved compile-geo <input.mmdb|metadb|list> <output.json> [--cn-v4 <out>] [--cn-v6 <out>]"
        );
        return ExitCode::from(64);
    };
    let Ok(raw) = std::fs::read(input) else {
        eprintln!("failed to read {input}");
        return ExitCode::FAILURE;
    };
    let kind = if input.to_ascii_lowercase().contains("asn") {
        "asn"
    } else {
        "geoip"
    };
    let compiled = match compile_geo_index(kind, &raw, &[], &[]) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("geo compile failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Ok(bytes) = serde_json::to_vec(&compiled)
        && let Err(e) = lave_openwrt::api::write_atomic(std::path::Path::new(output), &bytes)
    {
        eprintln!("failed to write {output}: {e}");
        return ExitCode::FAILURE;
    }

    let cn_v4_out = args
        .iter()
        .position(|a| a == "--cn-v4")
        .and_then(|idx| args.get(idx + 1));
    let cn_v6_out = args
        .iter()
        .position(|a| a == "--cn-v6")
        .and_then(|idx| args.get(idx + 1));
    if let Some(cn_list) = compiled.countries.get("CN") {
        let mut v4 = String::new();
        let mut v6 = String::new();
        for cidr in cn_list {
            if cidr.contains(':') {
                v6.push_str(cidr);
                v6.push('\n');
            } else {
                v4.push_str(cidr);
                v4.push('\n');
            }
        }
        if let Some(p) = cn_v4_out
            && let Err(e) = lave_openwrt::api::write_atomic(std::path::Path::new(p), v4.as_bytes())
        {
            eprintln!("failed to write {p}: {e}");
            return ExitCode::FAILURE;
        }
        if let Some(p) = cn_v6_out
            && let Err(e) = lave_openwrt::api::write_atomic(std::path::Path::new(p), v6.as_bytes())
        {
            eprintln!("failed to write {p}: {e}");
            return ExitCode::FAILURE;
        }
    }
    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "format": compiled.format,
            "entries": compiled.entry_count,
            "countries": compiled.countries.len(),
            "asns": compiled.asns.len(),
        })
    );
    ExitCode::SUCCESS
}

fn cmd_inspect_resource(args: &[String]) -> ExitCode {
    let (Some(kind), Some(path)) = (args.first(), args.get(1)) else {
        eprintln!("Usage: laved inspect-resource <ruleset|geo|subscription> <file>");
        return ExitCode::from(64);
    };
    let Ok(bytes) = std::fs::read(path) else {
        eprintln!("failed to read {path}");
        return ExitCode::FAILURE;
    };
    let (report, import_report) = if kind == "subscription" {
        inspect_subscription_with_report(&bytes)
    } else {
        (inspect_external_resource(kind, &bytes), None)
    };
    let mut out = serde_json::to_value(&report).unwrap_or_default();
    if let (Some(import_report), Some(map)) = (import_report, out.as_object_mut()) {
        map.insert(
            "importReport".to_owned(),
            serde_json::to_value(import_report).unwrap_or_default(),
        );
    }
    if let Ok(json) = serde_json::to_string_pretty(&out) {
        println!("{json}");
    }
    if report.valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[allow(clippy::too_many_lines)]
fn cmd_run(args: &[String]) -> ExitCode {
    let cfg_path = args
        .iter()
        .position(|a| a == "--config" || a == "-c")
        .and_then(|idx| args.get(idx + 1))
        .map(PathBuf::from);
    let cfg = match cfg_path.as_ref() {
        Some(p) => match RouterConfig::from_file(p) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("laved: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => RouterConfig::default(),
    };

    let rt = if cfg.low_memory {
        Builder::new_multi_thread()
            .worker_threads(2)
            .thread_stack_size(512 * 1024)
            .enable_all()
            .build()
    } else {
        Builder::new_multi_thread().enable_all().build()
    };
    let Ok(runtime) = rt else {
        eprintln!("laved: failed to create Tokio runtime");
        return ExitCode::FAILURE;
    };

    runtime.block_on(async move {
        // Install handlers before the (multi-second) startup: an early SIGUSR1 from the WAN
        // hotplug or SIGHUP from a reload would otherwise take the default action and kill us.
        let Ok(mut sigint) = signal(SignalKind::interrupt()) else {
            return ExitCode::FAILURE;
        };
        let Ok(mut sigterm) = signal(SignalKind::terminate()) else {
            return ExitCode::FAILURE;
        };
        let Ok(mut sighup) = signal(SignalKind::hangup()) else {
            return ExitCode::FAILURE;
        };
        let Ok(mut sigusr1) = signal(SignalKind::user_defined1()) else {
            return ExitCode::FAILURE;
        };

        let daemon = match LaveDaemon::start(cfg).await {
            Ok(d) => d,
            Err(e) => {
                eprintln!("laved: startup failed: {e}");
                return ExitCode::FAILURE;
            }
        };

        println!(
            "LAVE READY api={} mixed={} dns={}",
            daemon.api_server.local_addr(),
            daemon
                .mixed_server
                .as_ref()
                .map_or_else(|| "off".to_owned(), |s| s.local_addr().to_string()),
            daemon
                .dns_server
                .as_ref()
                .map_or_else(|| "off".to_owned(), |s| s.local_addr().to_string()),
        );

        loop {
            tokio::select! {
                _ = sigint.recv() => break,
                _ = sigterm.recv() => break,
                _ = sigusr1.recv() => {
                    // Triggered by OpenWrt `/etc/hotplug.d/iface/99-lave` on WAN/PPPoE reconnect!
                    let epoch = daemon.reset_network().await;
                    // stdout: procd logs it as daemon.info; stderr is reserved for real errors (daemon.err).
                    println!("laved: network change reset applied (epoch={epoch})");
                }
                _ = sighup.recv() => {
                    // Hot-reload WRL / external resources and sync `intercept` state without dropping connections!
                    if let Some(ref p) = cfg_path
                        && let Ok(reloaded) = RouterConfig::from_file(p)
                    {
                        daemon
                            .ctx
                            .intercept
                            .store(reloaded.intercept, std::sync::atomic::Ordering::Relaxed);
                        lave_openwrt::api::locked(&daemon.ctx.config).intercept =
                            reloaded.intercept;
                    }
                    let (wrl_path, ext_path) = {
                        let cfg = lave_openwrt::api::locked(&daemon.ctx.config);
                        (cfg.wrl_path.clone(), cfg.external_resources_path.clone())
                    };
                    // `update-geo` rewrites the GeoIP index on disk: pick it up for GEOIP rules.
                    if let Some(ep) = ext_path {
                        let ext = std::fs::read_to_string(&ep).ok().filter(|s| !s.trim().is_empty());
                        *lave_openwrt::api::locked(&daemon.ctx.external_resources_json) = ext;
                    }
                    if let Some(wp) = wrl_path
                        && let Ok(src) = std::fs::read_to_string(&wp)
                    {
                        // Keeps the rule-subscription layer stacked after the reloaded user rules.
                        match daemon.ctx.apply_rules(Some(src), None).await {
                            Ok(epoch) => println!("laved: SIGHUP hot-reload applied (epoch={epoch})"),
                            Err(e) => eprintln!("laved: SIGHUP hot-reload rejected: {e}"),
                        }
                    }
                }
            }
        }

        daemon.stop().await;
        ExitCode::SUCCESS
    })
}

fn cmd_demo(args: &[String]) -> ExitCode {
    let mut api = "127.0.0.1:9090".to_owned();
    let mut mixed = "127.0.0.1:7890".to_owned();
    let mut dns = "127.0.0.1:7853".to_owned();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--api" if i + 1 < args.len() => {
                api.clone_from(&args[i + 1]);
                i += 2;
            }
            "--mixed" if i + 1 < args.len() => {
                mixed.clone_from(&args[i + 1]);
                i += 2;
            }
            "--dns" if i + 1 < args.len() => {
                dns.clone_from(&args[i + 1]);
                i += 2;
            }
            _ => i += 1,
        }
    }
    let Ok(runtime) = Builder::new_multi_thread().enable_all().build() else {
        eprintln!("laved: failed to create Tokio runtime");
        return ExitCode::FAILURE;
    };
    runtime.block_on(async move {
        let daemon = match LaveDaemon::start_demo(&api, &mixed, &dns).await {
            Ok(d) => d,
            Err(e) => {
                eprintln!("laved demo failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        println!(
            "LAVE DEMO READY webui=http://{} mixed={} dns={}",
            daemon.api_server.local_addr(),
            daemon
                .mixed_server
                .as_ref()
                .map_or_else(|| "off".to_owned(), |s| s.local_addr().to_string()),
            daemon
                .dns_server
                .as_ref()
                .map_or_else(|| "off".to_owned(), |s| s.local_addr().to_string()),
        );
        let Ok(mut sigint) = signal(SignalKind::interrupt()) else {
            return ExitCode::FAILURE;
        };
        let Ok(mut sigterm) = signal(SignalKind::terminate()) else {
            return ExitCode::FAILURE;
        };
        tokio::select! {
            _ = sigint.recv() => {}
            _ = sigterm.recv() => {}
        }
        daemon.stop().await;
        ExitCode::SUCCESS
    })
}

/// Zero-dependency pure-Rust loopback HTTP/1.1 client replacing `curl` in `LuCI` rpcd,
/// watchdog health probes, and subscription scripts (`< 1 ms`, zero Tokio init overhead).
fn loopback_http_call(
    method: &str,
    path: &str,
    port: u16,
    token: Option<&str>,
    body: &[u8],
    timeout_secs: u64,
) -> Result<(u16, Vec<u8>), String> {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};
    use std::time::Duration;

    if !path.starts_with('/') || path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err("invalid api path".to_owned());
    }
    let dur = Duration::from_secs(timeout_secs.clamp(1, 60));
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream =
        TcpStream::connect_timeout(&addr, dur).map_err(|e| format!("connect failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(dur));
    let _ = stream.set_write_timeout(Some(dur));
    let _ = stream.set_nodelay(true);

    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    if let Some(sec) = token.filter(|s| !s.is_empty()) {
        if sec.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err("invalid api token".to_owned());
        }
        req.push_str("Authorization: Bearer ");
        req.push_str(sec);
        req.push_str("\r\n");
    }
    if method != "GET" {
        use std::fmt::Write as _;
        let _ = write!(
            req,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write header failed: {e}"))?;
    if method != "GET" && !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| format!("write body failed: {e}"))?;
    }
    let _ = stream.flush();

    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > 8 * 1024 * 1024 {
                    return Err("response too large".to_owned());
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("read failed: {e}")),
        }
    }
    let Some(border) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("malformed HTTP response".to_owned());
    };
    let head = std::str::from_utf8(&raw[..border]).map_err(|_| "invalid HTTP headers")?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_ascii_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("missing HTTP status")?;
    Ok((status, raw[border + 4..].to_vec()))
}

fn cmd_ctl(args: &[String]) -> ExitCode {
    use std::io::{Read, Write};
    const MAX_CTL_BODY_BYTES: usize = 8 * 1024 * 1024;
    let (Some(method), Some(path)) = (args.first(), args.get(1)) else {
        eprintln!(
            "Usage: laved ctl <GET|POST|PUT> <path> [--port 9090] [--token <secret>] [--timeout 10]"
        );
        return ExitCode::from(64);
    };
    let method_up = method.to_ascii_uppercase();
    if !matches!(method_up.as_str(), "GET" | "POST" | "PUT") {
        eprintln!("unsupported method: {method}");
        return ExitCode::from(64);
    }
    let mut port: u16 = 9090;
    let mut token: Option<String> = std::env::var("LAVE_API_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());
    let mut timeout_secs: u64 = 10;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--port" if i + 1 < args.len() => {
                port = args[i + 1].parse().unwrap_or(9090);
                i += 2;
            }
            "--token" if i + 1 < args.len() => {
                token = Some(args[i + 1].clone());
                i += 2;
            }
            "--timeout" if i + 1 < args.len() => {
                timeout_secs = args[i + 1].parse().unwrap_or(10);
                i += 2;
            }
            _ => i += 1,
        }
    }
    // On the router, root may omit the token: use the running daemon's own secret (loopback only).
    if token.is_none() {
        token = lave_openwrt::config::local_api_secret(std::path::Path::new(
            lave_openwrt::config::RUNTIME_CONFIG_PATH,
        ));
    }
    let mut body = Vec::new();
    if method_up != "GET" {
        let mut limited = std::io::stdin().take((MAX_CTL_BODY_BYTES + 1) as u64);
        let _ = limited.read_to_end(&mut body);
        if body.len() > MAX_CTL_BODY_BYTES {
            println!(r#"{{"ok":false,"error":"request body exceeds 8 MiB limit"}}"#);
            return ExitCode::FAILURE;
        }
        if body.is_empty() {
            body.extend_from_slice(b"{}");
        }
    }
    if let Ok((status, resp_body)) = loopback_http_call(
        &method_up,
        path,
        port,
        token.as_deref(),
        &body,
        timeout_secs,
    ) {
        let _ = std::io::stdout().write_all(&resp_body);
        if !resp_body.ends_with(b"\n") {
            println!();
        }
        if (200..300).contains(&status) {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    } else {
        println!(r#"{{"ok":false,"error":"daemon unreachable"}}"#);
        ExitCode::FAILURE
    }
}

fn cmd_health(args: &[String]) -> ExitCode {
    let mut port: u16 = 9090;
    let mut timeout_secs: u64 = 3;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" if i + 1 < args.len() => {
                port = args[i + 1].parse().unwrap_or(9090);
                i += 2;
            }
            "--timeout" if i + 1 < args.len() => {
                timeout_secs = args[i + 1].parse().unwrap_or(3);
                i += 2;
            }
            _ => i += 1,
        }
    }
    match loopback_http_call("GET", "/api/v1/health", port, None, &[], timeout_secs) {
        Ok((200, _)) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

fn cmd_fetch(args: &[String]) -> ExitCode {
    let (Some(url), Some(out_path)) = (args.first(), args.get(1)) else {
        eprintln!(
            "Usage: laved fetch <url> <out-file> [--max-mb 32] [--ua <user-agent>] [--proxy <ip:port>]"
        );
        return ExitCode::from(64);
    };
    let mut max_mb: usize = 32;
    let mut user_agent: Option<String> = None;
    let mut proxy: Option<std::net::SocketAddr> = None;
    let mut zhidu_lave = false;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--max-mb" if i + 1 < args.len() => {
                max_mb = args[i + 1].parse().unwrap_or(32).clamp(1, 128);
                i += 2;
            }
            "--ua" | "--user-agent" if i + 1 < args.len() => {
                let ua = args[i + 1].trim();
                if !ua.is_empty() {
                    user_agent = Some(ua.to_owned());
                }
                i += 2;
            }
            "--proxy" if i + 1 < args.len() => {
                if let Ok(addr) = args[i + 1].trim().parse::<std::net::SocketAddr>() {
                    proxy = Some(addr);
                }
                i += 2;
            }
            "--zhidu-lave" => {
                zhidu_lave = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    let effective_url: String = if zhidu_lave {
        match lave_core::inspect_zhidu_delivery_url(url) {
            lave_core::ZhiduUrlResolution::LaveNative { url: u, .. }
            | lave_core::ZhiduUrlResolution::UpgradedToLave { url: u, .. } => u,
            lave_core::ZhiduUrlResolution::DifferentTokenArtifact { artifact, .. } => {
                eprintln!(
                    "laved fetch: 检测到织渡 {artifact} 独立令牌链接，请改用 Lave (lave.json) 或 Mihomo 链接"
                );
                return ExitCode::from(65);
            }
            lave_core::ZhiduUrlResolution::NonZhidu => url.clone(),
        }
    } else {
        url.clone()
    };
    if let Ok(cfg) = RouterConfig::from_file(Path::new("/var/run/lave/runtime.json")) {
        lave_runtime::set_outbound_socket_mark(cfg.routing_mark);
        lave_runtime::set_outbound_bind_device(cfg.outbound_interface);
    }
    let Ok(rt) = Builder::new_current_thread().enable_all().build() else {
        eprintln!("laved fetch: failed to create runtime");
        return ExitCode::FAILURE;
    };
    let res = rt.block_on(async {
        let dns = CompiledRoutingProfile::from_json_bytes(
            &lave_openwrt::config::default_empty_profile_json(false),
        )
        .ok()
        .and_then(|profile| {
            lave_runtime::RuntimeDns::from_settings(profile.dns_settings.as_ref()).ok()
        })
        .map(Arc::new);
        let route = lave_openwrt::fetch::Route {
            proxy,
            dns,
            user_agent,
            send_lave_capabilities: zhidu_lave,
            ..lave_openwrt::fetch::Route::default()
        };
        lave_openwrt::fetch::fetch(&effective_url, &route, max_mb * 1024 * 1024).await
    });
    match res {
        Ok(fetched) => {
            if let Err(e) =
                lave_openwrt::api::write_atomic(std::path::Path::new(out_path), &fetched.body)
            {
                eprintln!("laved fetch: write failed: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("laved fetch failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn is_lave_cli_invocation(arg0: Option<&str>) -> bool {
    arg0.and_then(|raw| Path::new(raw).file_name())
        .and_then(|name| name.to_str())
        == Some("lave")
}

fn run_as_lave_cli(args: &[String]) -> ExitCode {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        lave_openwrt::ai_cli::print_ai_usage("lave");
        return ExitCode::SUCCESS;
    }
    if matches!(args[0].as_str(), "-V" | "--version" | "version") {
        println!(
            "lave {} (schema v{})",
            env!("CARGO_PKG_VERSION"),
            lave_openwrt::ai_cli::CLI_SCHEMA_VERSION
        );
        return ExitCode::SUCCESS;
    }
    if args[0] == "ai" {
        return lave_openwrt::ai_cli::run_ai_cli("lave", &args[1..]);
    }
    lave_openwrt::ai_cli::run_ai_cli("lave", args)
}

fn main() -> ExitCode {
    let mut raw_args = std::env::args();
    let program_name = raw_args.next();
    let args: Vec<String> = raw_args.collect();
    if is_lave_cli_invocation(program_name.as_deref()) {
        return run_as_lave_cli(&args);
    }
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::SUCCESS;
    };
    match cmd {
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        "version" | "--version" | "-V" => {
            println!(
                "laved {} (Rust 2024 Lave OpenWrt Core)",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        "default-config" => {
            if let Ok(json) = serde_json::to_string_pretty(&RouterConfig::default()) {
                println!("{json}");
            }
            ExitCode::SUCCESS
        }
        "run" => cmd_run(&args[1..]),
        "demo" => cmd_demo(&args[1..]),
        "render-nft" => cmd_render_nft(&args[1..]),
        "render-routes" => cmd_render_routes(&args[1..]),
        "check-config" => cmd_check_config(&args[1..]),
        "check-wrl" => cmd_check_wrl(&args[1..]),
        "explain-wrl" => cmd_explain_wrl(&args[1..]),
        "convert-rules" => cmd_convert_rules(&args[1..]),
        "convert-sub" => cmd_convert_sub(&args[1..]),
        "compile-geo" => cmd_compile_geo(&args[1..]),
        "inspect-resource" => cmd_inspect_resource(&args[1..]),
        "ctl" => cmd_ctl(&args[1..]),
        "gen-secret" => match lave_openwrt::api::generate_pair_secret() {
            Ok(secret) => {
                println!("{secret}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        "ai" => lave_openwrt::ai_cli::run_ai_cli("laved", &args[1..]),
        "health" => cmd_health(&args[1..]),
        "tune" => lave_openwrt::tune::run_cli(&args[1..]),
        "fetch" => cmd_fetch(&args[1..]),
        _ => {
            eprintln!("Unknown command: {cmd}");
            print_usage();
            ExitCode::from(64)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_lave_cli_invocation;

    #[test]
    fn detects_lave_symlink_argv0() {
        assert!(is_lave_cli_invocation(Some("lave")));
        assert!(is_lave_cli_invocation(Some("/usr/bin/lave")));
        assert!(!is_lave_cli_invocation(Some("laved")));
        assert!(!is_lave_cli_invocation(Some("/usr/bin/laved")));
        assert!(!is_lave_cli_invocation(None));
    }
}
