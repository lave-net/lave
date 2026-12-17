use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use lave_core::domain::Domain;
use lave_core::policy::{Policy, Route};
use lave_core::profile::NetworkKind;
use lave_core::wrl::{WrlDecisionOutcome, WrlEngine, WrlQuery, import_foreign_rules};
use lave_runtime::{
    DEFAULT_WANFUSE_STATE_PATH, ProxyServer, RuntimeConfig, SocketEgressTag, WanFuseBridge,
    WanFuseMode, WanFuseSnapshot, bind_udp_with_tag, connect_tcp_with_tag,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Builder;
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::timeout;

const MAX_READ_BYTES: u64 = 1_048_577;

fn load_policy(path: &PathBuf) -> Result<Policy, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    file.take(MAX_READ_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    Policy::from_json_bytes(&bytes).map_err(|e| e.to_string())
}

fn write_stdout(line: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn run_microbench() {
    let tlds = ["com", "net", "org", "io", "dev", "app", "cloud", "example"];
    let rules: Vec<(Domain, Route)> = (0..4096)
        .map(|i| {
            let tld = tlds[i % tlds.len()];
            let host = if i % 5 == 0 {
                format!("svc{i}.region{}.vendor{}.{tld}", i % 17, i % 64)
            } else {
                format!("domain{i}.{tld}")
            };
            let action = if i % 3 == 0 {
                Route::Direct
            } else {
                Route::Reject
            };
            (Domain::parse(&host).unwrap(), action)
        })
        .collect();

    let policy = Policy::new(Route::Direct, &rules, None).unwrap();
    let queries: Vec<Domain> = [
        "a.b.c.svc0.region0.vendor0.com",
        "deep.api.v2.svc2045.region5.vendor61.app",
        "edge.prod.domain4095.example",
        "unmatched.deep.subdomain.something-long-hostname.com",
        "sub.unmatched.unknown-tld-service.xyz",
        "metrics.telemetry.domain1234.org",
    ]
    .iter()
    .map(|h| Domain::parse(h).unwrap())
    .collect();

    let iterations = 200_000u32;
    let mut warmup = 0i64;
    for q in &queries {
        warmup = warmup.wrapping_add(policy.decide(Some(q)).rule.map_or(-1, i64::from));
    }
    std::hint::black_box(warmup);

    let start = Instant::now();
    let mut acc = 0i64;
    for _ in 0..iterations {
        for q in &queries {
            acc = acc.wrapping_add(policy.decide(Some(q)).rule.map_or(-1, i64::from));
        }
    }
    let elapsed = start.elapsed();
    let total_lookups =
        f64::from(iterations) * f64::from(u32::try_from(queries.len()).unwrap_or(1));
    println!(
        "Rust SuffixTrie (4096 rules): total={:.2} ms, {:.1} ns/lookup (checksum={})",
        elapsed.as_secs_f64() * 1e3,
        elapsed.as_secs_f64() * 1e9 / total_lookups,
        std::hint::black_box(acc)
    );

    let raw_hosts = [
        "API.Figma.COM.",
        "deep.sub.example.org",
        "XN--NXASMQ6B.Example.NET.",
        "svc1024.region4.vendor0.com",
    ];
    let domain_iters = 250_000u32;
    let d_start = Instant::now();
    let mut char_sum = 0usize;
    for _ in 0..domain_iters {
        for h in &raw_hosts {
            char_sum = char_sum.wrapping_add(Domain::parse(h).unwrap().as_bytes().len());
        }
    }
    let d_elapsed = d_start.elapsed();
    let total_parses =
        f64::from(domain_iters) * f64::from(u32::try_from(raw_hosts.len()).unwrap_or(1));
    println!(
        "Rust Domain::parse: total={:.2} ms, {:.1} ns/parse (checksum={})",
        d_elapsed.as_secs_f64() * 1e3,
        d_elapsed.as_secs_f64() * 1e9 / total_parses,
        std::hint::black_box(char_sum)
    );
}

fn run_wrl_bench() {
    use std::fmt::Write as _;

    let tlds = ["com", "net", "org", "io", "dev", "app", "cloud", "example"];
    let mut script = String::with_capacity(200_000);
    script.push_str("version 1\n");
    script.push_str("set private_net = [ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 ]\n");
    script.push_str("rule ip(private_net) @no-resolve -> direct\n");
    script.push_str("rule domain(www.google.com) && udp:443 -> reject(quic)\n");
    for i in 0..4092usize {
        let tld = tlds[i % tlds.len()];
        let action = if i % 3 == 0 { "direct" } else { "Proxy" };
        if i % 5 == 0 {
            let _ = writeln!(
                script,
                "rule suffix(svc{i}.region{}.vendor{}.{tld}) -> {action}",
                i % 17,
                i % 64
            );
        } else if i % 4 == 0 {
            let _ = writeln!(script, "rule domain(exact{i}.{tld}) -> {action}");
        } else {
            let _ = writeln!(script, "rule suffix(domain{i}.{tld}) -> {action}");
        }
    }
    script.push_str("rule default -> Proxy\n");

    let compile_start = Instant::now();
    let engine = WrlEngine::compile(&script).expect("benchmark WRL script should compile");
    let compile_ms = compile_start.elapsed().as_secs_f64() * 1e3;
    let rep = engine.report();

    let queries = [
        WrlQuery::simple("a.b.c.svc0.region0.vendor0.com", 443, NetworkKind::Tcp),
        WrlQuery::simple("exact400.com", 443, NetworkKind::Tcp),
        WrlQuery::simple("www.google.com", 443, NetworkKind::Udp),
        WrlQuery::simple("192.168.1.5", 80, NetworkKind::Tcp),
        WrlQuery::simple(
            "unmatched.deep.subdomain.example.xyz",
            443,
            NetworkKind::Tcp,
        ),
        WrlQuery::simple("edge.prod.domain4091.io", 443, NetworkKind::Tcp),
    ];

    let iterations = 100_000u32;
    let start = Instant::now();
    let mut acc = 0usize;
    for _ in 0..iterations {
        for q in &queries {
            if let WrlDecisionOutcome::Matched(m) = engine.decide(q) {
                acc = acc.wrapping_add(m.rule_index);
            }
        }
    }
    let elapsed = start.elapsed();
    let total_lookups =
        f64::from(iterations) * f64::from(u32::try_from(queries.len()).unwrap_or(1));
    println!(
        "WRL v1 ({} rules: {} exact, {} suffix, {} general; compile={compile_ms:.2} ms): total={:.2} ms, {:.1} ns/lookup (checksum={})",
        rep.rule_count,
        rep.indexed_exact_rules,
        rep.indexed_suffix_rules,
        rep.general_rules,
        elapsed.as_secs_f64() * 1e3,
        elapsed.as_secs_f64() * 1e9 / total_lookups,
        std::hint::black_box(acc)
    );

    // 40,000 hand-written `ip(...)` rules benchmark (verifying FirstMatchIpMap O(log N) + octet jump table).
    let mut ip_script = String::with_capacity(1_400_000);
    ip_script.push_str("version 1\n");
    for i in 0..40_000u32 {
        let a = ((i >> 8) % 200) + 11;
        let b = i & 0xFF;
        let _ = writeln!(ip_script, "rule ip({a}.{b}.0.0/16) @no-resolve -> direct");
    }
    ip_script.push_str("rule default -> Proxy\n");
    let ip_compile_start = Instant::now();
    let ip_engine = WrlEngine::compile(&ip_script).expect("40k IP WRL should compile");
    let ip_compile_ms = ip_compile_start.elapsed().as_secs_f64() * 1e3;
    let ip_queries = [
        WrlQuery::simple("203.0.113.5", 443, NetworkKind::Tcp),
        WrlQuery::simple("11.0.1.1", 443, NetworkKind::Tcp),
        WrlQuery::simple("150.200.9.9", 443, NetworkKind::Tcp),
        WrlQuery::simple("1.1.1.1", 443, NetworkKind::Tcp),
    ];
    let ip_start = Instant::now();
    let mut ip_acc = 0usize;
    for _ in 0..100_000u32 {
        for q in &ip_queries {
            if let WrlDecisionOutcome::Matched(m) = ip_engine.decide(q) {
                ip_acc = ip_acc.wrapping_add(m.rule_index);
            }
        }
    }
    let ip_elapsed = ip_start.elapsed();
    let ip_lookups = 400_000.0;
    println!(
        "WRL v1 40k ip() rules (compile={ip_compile_ms:.2} ms): total={:.2} ms, {:.1} ns/lookup (checksum={})",
        ip_elapsed.as_secs_f64() * 1e3,
        ip_elapsed.as_secs_f64() * 1e9 / ip_lookups,
        std::hint::black_box(ip_acc)
    );
}

fn parse_explain_spec(spec: &str) -> (&str, u16, NetworkKind) {
    let (host_port, network) = if let Some((hp, proto)) = spec.rsplit_once('/') {
        let net = if proto.eq_ignore_ascii_case("udp") {
            NetworkKind::Udp
        } else {
            NetworkKind::Tcp
        };
        (hp, net)
    } else {
        (spec, NetworkKind::Tcp)
    };
    // `[2001:db8::1]:8443` and `[2001:db8::1]` carry IPv6 in brackets.
    if let Some(rest) = host_port.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(443);
        return (host, port, network);
    }
    if let Some((host, port_str)) = host_port.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
        && !host.contains(':')
    {
        return (host, port, network);
    }
    (host_port, 443, network)
}

fn cmd_check_wrl(path: &str) -> ExitCode {
    let src = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to read {path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    match WrlEngine::compile(&src) {
        Ok(engine) => {
            let pretty = serde_json::to_string_pretty(&engine.report()).unwrap_or_default();
            write_stdout(&pretty);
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
            eprintln!("WRL compile error at line {}: {}", err.line, err.message);
            ExitCode::FAILURE
        }
    }
}

fn parse_u32_hex_or_dec(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

fn build_cli_wanfuse_bridge(
    wanfuse_state: Option<&str>,
    wanfuse_mode: WanFuseMode,
    base_mark: u32,
) -> Result<Option<WanFuseBridge>, String> {
    if let Some(state_path) = wanfuse_state {
        let snap = WanFuseSnapshot::from_file(std::path::Path::new(state_path))
            .map_err(|e| format!("Failed to read WanFuse state {state_path}: {e}"))?;
        Ok(Some(
            WanFuseBridge::from_snapshot(snap, wanfuse_mode).with_base_mark(base_mark),
        ))
    } else if wanfuse_mode == WanFuseMode::SideRouterDscp {
        Ok(Some(
            WanFuseBridge::new(DEFAULT_WANFUSE_STATE_PATH, WanFuseMode::SideRouterDscp)
                .with_base_mark(base_mark),
        ))
    } else if std::path::Path::new(DEFAULT_WANFUSE_STATE_PATH).exists() || base_mark != 0 {
        Ok(Some(
            WanFuseBridge::new(DEFAULT_WANFUSE_STATE_PATH, wanfuse_mode).with_base_mark(base_mark),
        ))
    } else {
        Ok(None)
    }
}

fn cmd_explain_wrl(
    path: &str,
    target_spec: &str,
    wanfuse_state: Option<&str>,
    wanfuse_mode: WanFuseMode,
    base_mark: u32,
) -> ExitCode {
    let src = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to read {path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let engine = match WrlEngine::compile(&src) {
        Ok(e) => e,
        Err(err) => {
            eprintln!("WRL compile error at line {}: {}", err.line, err.message);
            return ExitCode::FAILURE;
        }
    };
    let (host, port, network) = parse_explain_spec(target_spec);
    let q = WrlQuery::simple(host, port, network);
    let t0 = Instant::now();
    let expl = engine.explain(&q);
    let elapsed_ns = t0.elapsed().as_nanos();

    let bridge = match build_cli_wanfuse_bridge(wanfuse_state, wanfuse_mode, base_mark) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let resolved_wanfuse = if let WrlDecisionOutcome::Matched(ref m) = expl.outcome
        && let Some(ref intent) = m.modifiers.egress
    {
        bridge.as_ref().map(|b| b.resolve(intent))
    } else {
        None
    };

    let output = if let Some(wf) = resolved_wanfuse {
        serde_json::json!({
            "explanation": expl,
            "wanfuse": wf,
        })
    } else {
        serde_json::to_value(&expl).unwrap_or_default()
    };
    let pretty = serde_json::to_string_pretty(&output).unwrap_or_default();
    write_stdout(&pretty);
    eprintln!("(evaluated in {elapsed_ns} ns)");
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn cmd_dial_wrl(
    path: &str,
    target_spec: &str,
    wanfuse_state: Option<&str>,
    wanfuse_mode: WanFuseMode,
    base_mark: u32,
    connect_override: Option<&str>,
    send_payload: Option<&str>,
) -> ExitCode {
    let src = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to read {path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let engine = match WrlEngine::compile(&src) {
        Ok(e) => e,
        Err(err) => {
            eprintln!("WRL compile error at line {}: {}", err.line, err.message);
            return ExitCode::FAILURE;
        }
    };
    let (host, port, network) = parse_explain_spec(target_spec);
    let q = WrlQuery::simple(host, port, network);
    let expl = engine.explain(&q);

    let bridge = match build_cli_wanfuse_bridge(wanfuse_state, wanfuse_mode, base_mark) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let (resolved_wanfuse, tag) = if let WrlDecisionOutcome::Matched(ref m) = expl.outcome
        && let Some(ref intent) = m.modifiers.egress
    {
        bridge
            .as_ref()
            .map_or((None, SocketEgressTag::default()), |b| {
                let r = b.resolve(intent);
                let t = r.tag;
                (Some(r), t)
            })
    } else {
        let base_tag = bridge
            .as_ref()
            .map_or_else(SocketEgressTag::default, WanFuseBridge::base_tag);
        (None, base_tag)
    };

    let Ok(rt) = Builder::new_current_thread().enable_all().build() else {
        eprintln!("Failed to build tokio runtime");
        return ExitCode::FAILURE;
    };

    let dial_target = connect_override.map_or_else(|| format!("{host}:{port}"), ToOwned::to_owned);
    let payload_owned = send_payload.map(ToOwned::to_owned);

    rt.block_on(async move {
        let addr: SocketAddr = match dial_target.parse::<SocketAddr>() {
            Ok(sa) => sa,
            Err(_) => match tokio::net::lookup_host(&dial_target).await {
                Ok(mut it) => {
                    let Some(first) = it.next() else {
                        eprintln!("No IP resolved for '{dial_target}'");
                        return ExitCode::FAILURE;
                    };
                    first
                }
                Err(e) => {
                    eprintln!("Failed to resolve '{dial_target}': {e}");
                    return ExitCode::FAILURE;
                }
            },
        };

        let dial_dur = Duration::from_secs(6);
        let t0 = Instant::now();
        let (local_addr, response_text) = match network {
            NetworkKind::Tcp => {
                let Ok(Ok(mut stream)) = timeout(dial_dur, connect_tcp_with_tag(addr, tag)).await
                else {
                    eprintln!("TCP dial to {addr} failed or timed out (tag={tag:?})");
                    return ExitCode::FAILURE;
                };
                let local = stream.local_addr().ok().map(|a| a.to_string());
                if let Some(ref msg) = payload_owned {
                    let _ = stream.write_all(msg.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
                let mut buf = [0u8; 2048];
                let resp = match timeout(Duration::from_secs(3), stream.read(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => Some(String::from_utf8_lossy(&buf[..n]).into_owned()),
                    _ => None,
                };
                (local, resp)
            }
            NetworkKind::Udp => {
                let bind_addr = match addr {
                    SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                };
                let Ok(sock) = bind_udp_with_tag(bind_addr, tag) else {
                    eprintln!("UDP bind failed (tag={tag:?})");
                    return ExitCode::FAILURE;
                };
                if let Err(e) = sock.connect(addr).await {
                    eprintln!("UDP connect to {addr} failed: {e}");
                    return ExitCode::FAILURE;
                }
                let local = sock.local_addr().ok().map(|a| a.to_string());
                let send_bytes = payload_owned
                    .as_deref()
                    .map_or(b"LAVE-WANFUSE-UDP-PROBE\n".as_slice(), str::as_bytes);
                if let Err(e) = sock.send(send_bytes).await {
                    eprintln!("UDP send to {addr} failed: {e}");
                    return ExitCode::FAILURE;
                }
                let mut buf = [0u8; 2048];
                let resp = match timeout(Duration::from_secs(3), sock.recv(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => Some(String::from_utf8_lossy(&buf[..n]).into_owned()),
                    _ => None,
                };
                (local, resp)
            }
        };

        let out = serde_json::json!({
            "target": target_spec,
            "connectedPeer": addr.to_string(),
            "localAddr": local_addr,
            "elapsedMs": t0.elapsed().as_secs_f64() * 1e3,
            "appliedTag": tag,
            "wanfuse": resolved_wanfuse,
            "explanation": expl,
            "response": response_text,
        });
        write_stdout(&serde_json::to_string_pretty(&out).unwrap_or_default());
        ExitCode::SUCCESS
    })
}

fn cmd_wanfuse_status(state_path: &str) -> ExitCode {
    let path = std::path::Path::new(state_path);
    match WanFuseSnapshot::from_file(path) {
        Ok(snap) => {
            let marks = snap.marks();
            let summary = serde_json::json!({
                "statePath": state_path,
                "version": snap.version,
                "pid": snap.pid,
                "timestampUnix": snap.timestamp_unix,
                "activeWans": snap.active_wans,
                "totalWans": snap.total_wans,
                "primaryWan": snap.primary_wan,
                "lowestLatencyWan": snap.lowest_latency_wan,
                "bonding": snap.bonding,
                "intentMarks": {
                    "schemaVersion": marks.schema_version,
                    "markMask": format!("0x{:08x}", marks.mark_mask),
                    "ispAuto": format!("0x{:08x}", marks.isp_auto),
                    "lowestLatency": format!("0x{:08x}", marks.lowest_latency),
                    "primary": format!("0x{:08x}", marks.primary),
                    "balance": format!("0x{:08x}", marks.balance),
                    "bondDwb": format!("0x{:08x}", marks.bond_dwb),
                    "bondSmoothing": format!("0x{:08x}", marks.bond_smoothing),
                    "bondDefault": format!("0x{:08x}", marks.bond_default),
                    "dscpBridgeEnabled": marks.dscp_bridge_enabled,
                },
                "wans": snap.wans,
            });
            let pretty = serde_json::to_string_pretty(&summary).unwrap_or_default();
            write_stdout(&pretty);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Unable to read WanFuse state at {state_path}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_convert_rules(path: &str, default_action: &str, strict: bool) -> ExitCode {
    let src = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to read {path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = import_foreign_rules(&src, default_action);
    let skipped: Vec<String> = result
        .skipped_types
        .iter()
        .map(|(k, n)| format!("{k} {n}"))
        .collect();
    eprintln!(
        "# Imported {} entries/rules from {} into {} set(s) (skipped {} lines{}{})",
        result.imported_rules,
        result.detected_format,
        result.set_count,
        result.skipped_lines,
        if skipped.is_empty() { "" } else { ": " },
        skipped.join(", ")
    );
    if strict && let Err(reason) = result.validate_strict() {
        eprintln!("Strict conversion failed: {reason}");
        return ExitCode::FAILURE;
    }
    write_stdout(result.wrl.trim_end_matches('\n'));
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)]
fn dispatch_tool_command(raw_args: &[String]) -> Option<ExitCode> {
    match raw_args.first().map(String::as_str)? {
        "--bench-core" => {
            run_microbench();
            Some(ExitCode::SUCCESS)
        }
        "--bench-wrl" => {
            run_wrl_bench();
            Some(ExitCode::SUCCESS)
        }
        "--check-wrl" => {
            let Some(path) = raw_args.get(1) else {
                eprintln!("Usage: lave-proxy --check-wrl <rules.wrl>");
                return Some(ExitCode::from(64));
            };
            Some(cmd_check_wrl(path))
        }
        "--explain-wrl" => {
            let (Some(path), Some(spec)) = (raw_args.get(1), raw_args.get(2)) else {
                eprintln!(
                    "Usage: lave-proxy --explain-wrl <rules.wrl> <host[:port][/tcp|udp]> [--wanfuse-state <state.json>] [--wanfuse-mode auto|mark|dscp] [--wanfuse-base-mark <hex>]"
                );
                return Some(ExitCode::from(64));
            };
            let mut wf_state: Option<&str> = None;
            let mut wf_mode = WanFuseMode::Auto;
            let mut base_mark = 0u32;
            let mut idx = 3usize;
            while idx < raw_args.len() {
                match raw_args[idx].as_str() {
                    "--wanfuse-state" => {
                        let Some(p) = raw_args.get(idx + 1) else {
                            eprintln!("Missing path after --wanfuse-state");
                            return Some(ExitCode::from(64));
                        };
                        wf_state = Some(p.as_str());
                        idx += 2;
                    }
                    "--wanfuse-mode" => {
                        let Some(m) = raw_args
                            .get(idx + 1)
                            .and_then(|s| WanFuseMode::parse_str(s))
                        else {
                            eprintln!("Invalid --wanfuse-mode (expected auto|mark|dscp)");
                            return Some(ExitCode::from(64));
                        };
                        wf_mode = m;
                        idx += 2;
                    }
                    "--wanfuse-base-mark" => {
                        let Some(v) = raw_args.get(idx + 1).and_then(|s| parse_u32_hex_or_dec(s))
                        else {
                            eprintln!("Invalid --wanfuse-base-mark (expected hex or decimal u32)");
                            return Some(ExitCode::from(64));
                        };
                        base_mark = v;
                        idx += 2;
                    }
                    other => {
                        eprintln!("Unknown --explain-wrl flag '{other}'");
                        return Some(ExitCode::from(64));
                    }
                }
            }
            Some(cmd_explain_wrl(path, spec, wf_state, wf_mode, base_mark))
        }
        "--dial-wrl" => {
            let (Some(path), Some(spec)) = (raw_args.get(1), raw_args.get(2)) else {
                eprintln!(
                    "Usage: lave-proxy --dial-wrl <rules.wrl> <host[:port][/tcp|udp]> [--wanfuse-state <state.json>] [--wanfuse-mode auto|mark|dscp] [--wanfuse-base-mark <hex>] [--connect-ip <ip:port>] [--send <text>]"
                );
                return Some(ExitCode::from(64));
            };
            let mut wf_state: Option<&str> = None;
            let mut wf_mode = WanFuseMode::Auto;
            let mut base_mark = 0u32;
            let mut connect_ip: Option<&str> = None;
            let mut send_text: Option<&str> = None;
            let mut idx = 3usize;
            while idx < raw_args.len() {
                match raw_args[idx].as_str() {
                    "--wanfuse-state" => {
                        let Some(p) = raw_args.get(idx + 1) else {
                            eprintln!("Missing path after --wanfuse-state");
                            return Some(ExitCode::from(64));
                        };
                        wf_state = Some(p.as_str());
                        idx += 2;
                    }
                    "--wanfuse-mode" => {
                        let Some(m) = raw_args
                            .get(idx + 1)
                            .and_then(|s| WanFuseMode::parse_str(s))
                        else {
                            eprintln!("Invalid --wanfuse-mode (expected auto|mark|dscp)");
                            return Some(ExitCode::from(64));
                        };
                        wf_mode = m;
                        idx += 2;
                    }
                    "--wanfuse-base-mark" => {
                        let Some(v) = raw_args.get(idx + 1).and_then(|s| parse_u32_hex_or_dec(s))
                        else {
                            eprintln!("Invalid --wanfuse-base-mark (expected hex or decimal u32)");
                            return Some(ExitCode::from(64));
                        };
                        base_mark = v;
                        idx += 2;
                    }
                    "--connect-ip" => {
                        let Some(v) = raw_args.get(idx + 1) else {
                            eprintln!("Missing address after --connect-ip");
                            return Some(ExitCode::from(64));
                        };
                        connect_ip = Some(v.as_str());
                        idx += 2;
                    }
                    "--send" => {
                        let Some(v) = raw_args.get(idx + 1) else {
                            eprintln!("Missing payload after --send");
                            return Some(ExitCode::from(64));
                        };
                        send_text = Some(v.as_str());
                        idx += 2;
                    }
                    other => {
                        eprintln!("Unknown --dial-wrl flag '{other}'");
                        return Some(ExitCode::from(64));
                    }
                }
            }
            Some(cmd_dial_wrl(
                path, spec, wf_state, wf_mode, base_mark, connect_ip, send_text,
            ))
        }
        "--wanfuse-status" => {
            let path = raw_args
                .get(1)
                .map_or(DEFAULT_WANFUSE_STATE_PATH, String::as_str);
            Some(cmd_wanfuse_status(path))
        }
        "--convert-rules" => {
            let Some(path) = raw_args.get(1) else {
                eprintln!(
                    "Usage: lave-proxy --convert-rules <foreign-rules> [default_action] [--strict]"
                );
                return Some(ExitCode::from(64));
            };
            let strict = raw_args[2..].last().is_some_and(|s| s == "--strict");
            let rest = &raw_args[2..raw_args.len() - usize::from(strict)];
            if rest.len() > 1 || rest.first().is_some_and(|s| s.starts_with("--")) {
                eprintln!("Expected [default_action] [--strict]");
                return Some(ExitCode::from(64));
            }
            Some(cmd_convert_rules(
                path,
                rest.first().map_or("Proxy", String::as_str),
                strict,
            ))
        }
        _ => None,
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = dispatch_tool_command(&raw_args) {
        return code;
    }

    let mut low_memory = false;
    let mut positional = Vec::new();

    for arg in raw_args {
        match arg.as_str() {
            "-h" | "--help" => {
                write_stdout(
                    "Usage:\n  lave-proxy [--low-memory] [port [policy.json]]\n  lave-proxy --bench-core | --bench-wrl\n  lave-proxy --check-wrl <rules.wrl>\n  lave-proxy --explain-wrl <rules.wrl> <host[:port][/tcp|udp]> [--wanfuse-state <state.json>] [--wanfuse-mode auto|mark|dscp] [--wanfuse-base-mark <hex>]\n  lave-proxy --dial-wrl <rules.wrl> <host[:port][/tcp|udp]> [--wanfuse-state <state.json>] [--wanfuse-mode auto|mark|dscp] [--wanfuse-base-mark <hex>] [--connect-ip <ip:port>] [--send <text>]\n  lave-proxy --wanfuse-status [state.json]\n  lave-proxy --convert-rules <foreign-rules> [default_action] [--strict]",
                );
                return ExitCode::SUCCESS;
            }
            "--low-memory" => low_memory = true,
            _ => positional.push(arg),
        }
    }

    if positional.len() > 2 {
        eprintln!("Usage: lave-proxy [--low-memory] [port [policy.json]]");
        return ExitCode::from(64);
    }

    let port: u16 = if let Some(raw) = positional.first() {
        let Ok(p) = raw.parse() else {
            eprintln!("Usage: lave-proxy [--low-memory] [port [policy.json]]");
            return ExitCode::from(64);
        };
        p
    } else {
        1080
    };

    let config_path = positional.get(1).map(PathBuf::from);
    let initial_policy = match config_path.as_ref() {
        Some(path) => match load_policy(path) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("Unable to start: {err}");
                return ExitCode::FAILURE;
            }
        },
        None => Policy::direct(),
    };

    let runtime = if low_memory {
        Builder::new_current_thread().enable_all().build()
    } else {
        Builder::new_multi_thread().enable_all().build()
    };
    let runtime = match runtime {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Unable to start runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(async move {
        let server = match ProxyServer::start(port, initial_policy, RuntimeConfig::default(), None)
            .await
        {
            Ok(srv) => srv,
            Err(err) => {
                eprintln!("Unable to start: {err}");
                return ExitCode::FAILURE;
            }
        };

        write_stdout(&format!("LISTEN 127.0.0.1 {}", server.port()));

        let Ok(mut sigint) = signal(SignalKind::interrupt()) else {
            return ExitCode::FAILURE;
        };
        let Ok(mut sigterm) = signal(SignalKind::terminate()) else {
            return ExitCode::FAILURE;
        };
        let Ok(mut sighup) = signal(SignalKind::hangup()) else {
            return ExitCode::FAILURE;
        };

        loop {
            tokio::select! {
                _ = sigint.recv() => break,
                _ = sigterm.recv() => break,
                _ = sighup.recv() => {
                    if let Some(ref path) = config_path {
                        match load_policy(path) {
                            Ok(replacement) => {
                                let active = server.replace_policy(replacement);
                                write_stdout(if active { "RELOAD active" } else { "RELOAD stopped" });
                            }
                            Err(err) => {
                                eprintln!("Policy reload failed: {err}");
                                write_stdout("RELOAD rejected");
                            }
                        }
                    }
                }
            }
        }

        server.stop().await;
        ExitCode::SUCCESS
    })
}
