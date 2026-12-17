//! `lave` — Standardized Agent-Native CLI for Lave (core, plugins, MITM, and router control).

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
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
    // Allow direct top-level shortcuts (`lave status`, `lave plugins list`, `lave catalog`, `lave call ...`)
    lave_openwrt::ai_cli::run_ai_cli("lave", &args)
}
