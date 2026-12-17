//! 系统体检与一键优化（`laved tune`）。
//!
//! 新装的 `OpenWrt` 往往缺透明代理要用的内核模块、时区是 UTC、连接跟踪上限只有 16384、校时走
//! 境外服务器池……这些都不归 Lave 自己的设置页管，新手也不知道要改。本模块把它们收成一张清单：
//!
//! - [`check`]：只读，逐项给出当前状态和“修复会改什么”。
//! - [`apply`]：执行选中项的修复。每改一处之前先把原值记进 [`UNDO_PATH`]，可以整体撤销。
//! - [`undo`]：按记录逆序恢复原值（已经装上的软件包不卸载）。
//!
//! 原则是不推翻用户刻意做过的设置：数值只往上调、已设过的时区不动、其他代理插件只在 Lave
//! 已启用时才进一键；会改变用户既有行为的项（删除 dnsmasq 自定义上游）不进一键，须单独确认。
//!
//! 这条命令不经过守护进程：Lave 还没启动、缺组件起不来时，LuCI 照样能体检和修复。
//! 所有系统访问都经过 [`TuneHost`]：路由器上用 [`SystemHost`]，单元测试与演示模式用 [`MemoryHost`]。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// Original values of everything a fix changed (survives reboots and sysupgrade via `/etc/lave/`).
pub const UNDO_PATH: &str = "/etc/lave/tune-undo.json";
/// Progress of the running / last background job (tmpfs).
pub const JOB_PATH: &str = "/var/run/lave/tune-job.json";
/// Persistent sysctl overrides written by the `sysctl` fix (kept across sysupgrade by keep.d).
pub const SYSCTL_PATH: &str = "/etc/sysctl.d/90-lave.conf";

/// Any wall clock before this is certainly wrong (no RTC and NTP never succeeded): TLS fails.
const MIN_SANE_UNIX: i64 = 1_767_225_600; // 2026-01-01 00:00:00 UTC
const CN_NTP: [&str; 4] = [
    "ntp.aliyun.com",
    "ntp.tencent.com",
    "ntp.ntsc.ac.cn",
    "cn.pool.ntp.org",
];
const TZ_NAME: &str = "Asia/Shanghai";
const TZ_POSIX: &str = "CST-8";

/// Proxy plugins that install their own TPROXY rules and dnsmasq takeover.
/// Keep in sync with `lave-firewall.sh check-conflicts`.
const CONFLICTING: [(&str, &str); 10] = [
    ("openclash", "OpenClash"),
    ("nikki", "Nikki"),
    ("homeproxy", "HomeProxy"),
    ("passwall", "PassWall"),
    ("passwall2", "PassWall2"),
    ("shadowsocksr", "SSR Plus+"),
    ("bypass", "Bypass"),
    ("dae", "dae"),
    ("daed", "daed"),
    ("v2raya", "v2rayA"),
];

/// Every item id, in display and execution order (dependencies first).
pub const ITEM_IDS: [&str; 10] = [
    "deps",
    "conflicts",
    "autostart",
    "clock",
    "timezone",
    "sysctl",
    "bbr",
    "capacity",
    "flow_offload",
    "dns_upstream",
];

fn title_of(id: &str) -> &'static str {
    match id {
        "deps" => "透明代理组件",
        "conflicts" => "其他代理插件",
        "autostart" => "开机自启",
        "clock" => "系统时间与校时",
        "timezone" => "时区",
        "sysctl" => "内核网络参数",
        "bbr" => "代理出站 BBR",
        "capacity" => "连接容量与内存档位",
        "flow_offload" => "流量分载与 CAKE",
        "dns_upstream" => "dnsmasq 上游",
        _ => "其他",
    }
}

// ───────────────────────── Host abstraction ─────────────────────────

/// Everything the tuner reads or changes on the router goes through this trait.
pub trait TuneHost {
    fn read(&self, path: &str) -> Option<String>;
    fn exists(&self, path: &str) -> bool;
    fn list_dir(&self, dir: &str) -> Vec<String>;
    /// Runs a command; `Ok(stdout)` on exit status 0, otherwise `Err` with the tail of its output.
    fn run(&self, argv: &[&str], stdin: Option<&str>, timeout_secs: u64) -> Result<String, String>;
    fn write(&self, path: &str, contents: &str) -> Result<(), String>;
    fn remove(&self, path: &str) -> Result<(), String>;
    fn now(&self) -> i64;
}

/// The real router.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemHost;

impl TuneHost for SystemHost {
    fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    fn exists(&self, path: &str) -> bool {
        std::path::Path::new(path).exists()
    }

    fn list_dir(&self, dir: &str) -> Vec<String> {
        std::fs::read_dir(dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok()?.file_name().into_string().ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn run(&self, argv: &[&str], stdin: Option<&str>, timeout_secs: u64) -> Result<String, String> {
        run_with_timeout(argv, stdin, timeout_secs)
    }

    fn write(&self, path: &str, contents: &str) -> Result<(), String> {
        // procfs files must be written in place; everything else atomically.
        if path.starts_with("/proc/") {
            return std::fs::write(path, contents).map_err(|e| e.to_string());
        }
        let p = std::path::Path::new(path);
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        crate::api::write_atomic(p, contents.as_bytes()).map_err(|e| e.to_string())
    }

    fn remove(&self, path: &str) -> Result<(), String> {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        }
    }

    fn now(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    }
}

/// Runs a command with a deadline. Output is drained on helper threads so a chatty child
/// (`apk add`) can never block on a full pipe, and a daemon that inherits the pipes cannot
/// hang us after the command itself exited.
fn run_with_timeout(
    argv: &[&str],
    stdin: Option<&str>,
    timeout_secs: u64,
) -> Result<String, String> {
    use std::io::{Read as _, Write as _};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let (prog, rest) = argv.split_first().ok_or("empty command")?;
    let mut child = Command::new(prog)
        .args(rest)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{prog}: {e}"))?;
    if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
        let _ = pipe.write_all(input.as_bytes());
    }
    let (tx, rx) = mpsc::channel::<(bool, String)>();
    for (is_err, stream) in [
        (
            false,
            child
                .stdout
                .take()
                .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
        ),
        (
            true,
            child
                .stderr
                .take()
                .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
        ),
    ] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut s) = stream {
                let _ = s.read_to_end(&mut buf);
            }
            let _ = tx.send((is_err, String::from_utf8_lossy(&buf).into_owned()));
        });
    }
    drop(tx);
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(format!("{prog}: {e}")),
        }
    };
    let (mut out, mut err) = (String::new(), String::new());
    for _ in 0..2 {
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok((true, s)) => err = s,
            Ok((false, s)) => out = s,
            Err(_) => break,
        }
    }
    match status {
        None => Err(format!("{prog} 超时（{timeout_secs} 秒）")),
        Some(st) if st.success() => Ok(out),
        Some(st) => {
            let msg = tail_lines(if err.trim().is_empty() { &out } else { &err }, 3);
            Err(if msg.is_empty() {
                format!("{prog} 退出码 {}", st.code().unwrap_or(-1))
            } else {
                msg
            })
        }
    }
}

fn tail_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    lines[lines.len().saturating_sub(n)..].join(" / ")
}

// ───────────────────────── UCI ─────────────────────────

/// A UCI option value as the undo log stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "lowercase")]
pub enum UciValue {
    Absent,
    Option(String),
    List(Vec<String>),
}

/// Parsed `uci -q show <config>` output. Section declarations (`dhcp.@dnsmasq[0]=dnsmasq`) are
/// stored like options with the section type as their single value.
#[derive(Debug, Default, Clone)]
struct Uci {
    values: BTreeMap<String, Vec<String>>,
    sections: Vec<(String, String)>,
}

impl Uci {
    fn parse(text: &str) -> Self {
        let mut uci = Self::default();
        for line in text.lines() {
            let Some((key, rest)) = line.split_once('=') else {
                continue;
            };
            if rest.starts_with('\'') {
                uci.values.insert(key.to_owned(), parse_uci_tokens(rest));
            } else {
                uci.sections.push((key.to_owned(), rest.to_owned()));
                uci.values.insert(key.to_owned(), vec![rest.to_owned()]);
            }
        }
        uci
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.values
            .get(key)
            .and_then(|v| v.first())
            .map(String::as_str)
    }

    fn list(&self, key: &str) -> &[String] {
        self.values.get(key).map_or(&[], Vec::as_slice)
    }

    /// Full section references (`system.@system[0]`, `dhcp.lan`) of the given type.
    fn sections_of<'a>(&'a self, ty: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.sections
            .iter()
            .filter(move |(_, t)| t == ty)
            .map(|(k, _)| k.as_str())
    }

    fn value(&self, key: &str, list: bool) -> UciValue {
        match self.values.get(key) {
            None => UciValue::Absent,
            Some(v) if list => UciValue::List(v.clone()),
            Some(v) => UciValue::Option(v.first().cloned().unwrap_or_default()),
        }
    }
}

/// `'a' 'b'` → `[a, b]`; uci renders an embedded `'` as `'\''`.
fn parse_uci_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s.trim_start();
    while let Some(after_open) = rest.strip_prefix('\'') {
        let mut tok = String::new();
        let mut cur = after_open;
        loop {
            let end = cur.find('\'').unwrap_or(cur.len());
            tok.push_str(&cur[..end]);
            cur = cur.get(end + 1..).unwrap_or("");
            if let Some(next) = cur.strip_prefix("\\''") {
                tok.push('\'');
                cur = next;
            } else {
                break;
            }
        }
        out.push(tok);
        rest = cur.trim_start();
    }
    out
}

fn valid_uci_token(v: &str) -> bool {
    !v.contains(['\'', '\n', '\r', '\\'])
}

// ───────────────────────── Report types ─────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Already optimal, or not applicable.
    Ok,
    /// Works, but a better setting exists.
    Suggest,
    /// Broken now, or will break (e.g. after a reboot).
    Problem,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Item {
    pub id: &'static str,
    pub title: &'static str,
    pub status: Status,
    /// Current state in plain words.
    pub detail: String,
    /// What the fix changes; `None` when there is nothing to do or it cannot be fixed here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    /// Included in the one-click batch.
    pub auto: bool,
    /// The fix restarts Lave (connections through the proxy reconnect once).
    pub restarts_lave: bool,
    /// The fix downloads packages.
    pub needs_network: bool,
    #[serde(skip)]
    plan: Vec<Step>,
}

impl Item {
    fn ok(id: &'static str, detail: impl Into<String>) -> Self {
        Self {
            id,
            title: title_of(id),
            status: Status::Ok,
            detail: detail.into(),
            fix: None,
            auto: false,
            restarts_lave: false,
            needs_network: false,
            plan: Vec::new(),
        }
    }

    fn issue(id: &'static str, status: Status, detail: impl Into<String>) -> Self {
        Self {
            status,
            ..Self::ok(id, detail)
        }
    }

    fn with_fix(mut self, fix: impl Into<String>, plan: Vec<Step>, auto: bool) -> Self {
        self.restarts_lave = plan.iter().any(|s| {
            matches!(s, Step::Uci(k, _) if k.starts_with("lave."))
                || matches!(s, Step::StopDisable(..))
                || matches!(s, Step::Install(p) if p.iter().any(|x| DATAPLANE_PKGS.contains(x)))
        });
        self.needs_network = plan.iter().any(|s| matches!(s, Step::Install(_)));
        self.fix = Some(fix.into());
        self.plan = plan;
        self.auto = auto;
        self
    }

    pub fn fixable(&self) -> bool {
        self.status != Status::Ok && self.fix.is_some()
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostInfo {
    pub mem_mib: u64,
    pub kernel: String,
    pub package_manager: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UndoSummary {
    pub at: i64,
    pub items: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub ok: bool,
    pub items: Vec<Item>,
    /// Items the one-click button would fix.
    pub one_click: Vec<&'static str>,
    pub problems: usize,
    pub suggestions: usize,
    pub undo: Option<UndoSummary>,
    pub job: Option<Job>,
    pub host: HostInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ItemResult {
    pub id: String,
    pub title: String,
    pub ok: bool,
    pub message: String,
}

/// Background job progress (`JOB_PATH`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Job {
    /// `running` | `done` | `failed`
    pub state: String,
    /// `apply` | `undo`
    pub kind: String,
    pub pid: u32,
    pub started_at: i64,
    #[serde(default)]
    pub finished_at: Option<i64>,
    pub step: String,
    #[serde(default)]
    pub results: Vec<ItemResult>,
}

impl Job {
    fn start(kind: &str, now: i64) -> Self {
        Self {
            state: "running".to_owned(),
            kind: kind.to_owned(),
            pid: 0,
            started_at: now,
            finished_at: None,
            step: "准备中…".to_owned(),
            results: Vec::new(),
        }
    }

    fn finish(&mut self, now: i64, step: impl Into<String>) {
        "done".clone_into(&mut self.state);
        self.finished_at = Some(now);
        self.step = step.into();
    }

    fn fail(mut self, now: i64, why: impl Into<String>) -> Self {
        "failed".clone_into(&mut self.state);
        self.finished_at = Some(now);
        self.step = why.into();
        self
    }

    pub fn all_ok(&self) -> bool {
        self.state == "done" && self.results.iter().all(|r| r.ok)
    }
}

// ───────────────────────── Probe ─────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pkg {
    Apk,
    Opkg,
}

impl Pkg {
    fn name(self) -> &'static str {
        match self {
            Self::Apk => "apk",
            Self::Opkg => "opkg",
        }
    }

    fn update(self) -> [&'static str; 2] {
        [self.name(), "update"]
    }

    fn install(self) -> [&'static str; 2] {
        match self {
            Self::Apk => ["apk", "add"],
            Self::Opkg => ["opkg", "install"],
        }
    }
}

/// Packages whose arrival changes what the data plane can do (Lave restarts to pick them up).
const DATAPLANE_PKGS: [&str; 4] = ["kmod-nft-tproxy", "kmod-nft-socket", "kmod-tun", "ip-full"];

/// Snapshot of the router taken once per check / apply.
struct Probe<'h, H: TuneHost + ?Sized> {
    host: &'h H,
    configs: BTreeMap<&'static str, Uci>,
    kernel: String,
    mem_mib: u64,
    pkg: Option<Pkg>,
}

impl<'h, H: TuneHost + ?Sized> Probe<'h, H> {
    fn new(host: &'h H) -> Self {
        let configs = ["system", "firewall", "dhcp", "lave"]
            .into_iter()
            .map(|c| {
                let text = host
                    .run(&["uci", "-q", "show", c], None, 10)
                    .unwrap_or_default();
                (c, Uci::parse(&text))
            })
            .collect();
        let mem_mib = host
            .read("/proc/meminfo")
            .and_then(|m| {
                m.lines()
                    .find_map(|l| l.strip_prefix("MemTotal:"))
                    .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
            })
            .map_or(0, |kib| kib / 1024);
        let pkg = if host.exists("/usr/bin/apk") {
            Some(Pkg::Apk)
        } else if host.exists("/bin/opkg") || host.exists("/usr/bin/opkg") {
            Some(Pkg::Opkg)
        } else {
            None
        };
        Self {
            host,
            configs,
            kernel: host
                .read("/proc/sys/kernel/osrelease")
                .map(|s| s.trim().to_owned())
                .unwrap_or_default(),
            mem_mib,
            pkg,
        }
    }

    fn uci(&self, config: &str) -> &Uci {
        static EMPTY: std::sync::OnceLock<Uci> = std::sync::OnceLock::new();
        self.configs
            .get(config)
            .unwrap_or_else(|| EMPTY.get_or_init(Uci::default))
    }

    fn uci_value(&self, key: &str, list: bool) -> UciValue {
        let config = key.split('.').next().unwrap_or("");
        self.uci(config).value(key, list)
    }

    fn lave_opt(&self, opt: &str, default: &str) -> String {
        self.uci("lave")
            .get(&format!("lave.main.{opt}"))
            .filter(|v| !v.is_empty())
            .unwrap_or(default)
            .to_owned()
    }

    fn lave_flag(&self, opt: &str) -> bool {
        self.lave_opt(opt, "0") == "1"
    }

    fn lave_num(&self, opt: &str, default: u64) -> u64 {
        self.lave_opt(opt, "").parse().unwrap_or(default)
    }

    fn kmod(&self, name: &str) -> bool {
        self.host.exists(&format!("/sys/module/{name}"))
            || self
                .host
                .exists(&format!("/lib/modules/{}/{name}.ko", self.kernel))
    }

    fn sysctl(&self, key: &str) -> Option<String> {
        self.host
            .read(&proc_sys_path(key))
            .map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
    }

    fn service_enabled(&self, name: &str) -> bool {
        service_enabled(self.host, name)
    }

    fn service_running(&self, name: &str) -> bool {
        service_running(self.host, name)
    }

    fn items(&self) -> Vec<Item> {
        vec![
            self.check_deps(),
            self.check_conflicts(),
            self.check_autostart(),
            self.check_clock(),
            self.check_timezone(),
            self.check_sysctl(),
            self.check_bbr(),
            self.check_capacity(),
            self.check_flow_offload(),
            self.check_dns_upstream(),
        ]
    }

    // ── items ──

    fn check_deps(&self) -> Item {
        let mode = self.lave_opt("proxy_mode", "tproxy");
        // (package, present, needed by the current proxy mode)
        let wants = [
            ("kmod-nft-tproxy", self.kmod("nft_tproxy"), mode == "tproxy"),
            ("kmod-nft-socket", self.kmod("nft_socket"), mode == "tproxy"),
            (
                "kmod-tun",
                self.kmod("tun") || self.host.exists("/dev/net/tun"),
                mode == "tun",
            ),
            (
                "ip-full",
                self.host.exists("/usr/libexec/ip-full")
                    || self
                        .host
                        .run(&["ip", "-V"], None, 5)
                        .is_ok_and(|v| v.contains("iproute2")),
                mode == "tproxy" || mode == "tun",
            ),
            (
                "ca-bundle",
                self.host
                    .read("/etc/ssl/certs/ca-certificates.crt")
                    .is_some_and(|c| !c.trim().is_empty()),
                true,
            ),
        ];
        let missing: Vec<&'static str> = wants.iter().filter(|w| !w.1).map(|w| w.0).collect();
        if missing.is_empty() {
            return Item::ok("deps", "TPROXY、socket、TUN 模块与 ip-full、CA 证书齐全");
        }
        let critical = wants.iter().any(|w| !w.1 && w.2);
        let mut detail = format!("缺少 {}", missing.join("、"));
        detail.push_str(if critical {
            "：当前模式下 Lave 接管不了流量"
        } else {
            "：切换到其他代理模式时会用到"
        });
        let status = if critical {
            Status::Problem
        } else {
            Status::Suggest
        };
        let Some(pkg) = self.pkg else {
            detail.push_str("；没有找到 apk / opkg，请换用自带这些组件的固件");
            return Item::issue("deps", status, detail);
        };
        Item::issue("deps", status, detail).with_fix(
            format!("用 {} 安装 {}（需联网）", pkg.name(), missing.join(" ")),
            vec![Step::Install(missing)],
            true,
        )
    }

    fn check_conflicts(&self) -> Item {
        let mut running = Vec::new();
        let mut boot = Vec::new();
        let mut plan = Vec::new();
        for (svc, label) in CONFLICTING {
            if !self.host.exists(&format!("/etc/init.d/{svc}")) {
                continue;
            }
            let r = self.service_running(svc);
            let e = self.service_enabled(svc);
            if r {
                running.push(label);
            } else if e {
                boot.push(label);
            }
            if r || e {
                plan.push(Step::StopDisable(svc));
            }
        }
        if plan.is_empty() {
            return Item::ok(
                "conflicts",
                "没有 OpenClash、PassWall 等同类插件在运行或开机自启",
            );
        }
        let lave_on = self.lave_flag("enabled");
        let mut parts = Vec::new();
        if !running.is_empty() {
            parts.push(format!("{} 正在运行", running.join("、")));
        }
        if !boot.is_empty() {
            parts.push(format!("{} 会开机自启", boot.join("、")));
        }
        let detail = format!("{}：会和 Lave 抢防火墙与 DNS 接管", parts.join("，"));
        let status = if lave_on && !running.is_empty() {
            Status::Problem
        } else {
            Status::Suggest
        };
        let names: Vec<&str> = running.iter().chain(boot.iter()).copied().collect();
        // Stopping another proxy while Lave is off would leave the LAN without any proxy, so the
        // one-click batch only takes this item once Lave is enabled.
        Item::issue("conflicts", status, detail).with_fix(
            format!("停止并取消开机自启：{}", names.join("、")),
            plan,
            lave_on,
        )
    }

    fn check_autostart(&self) -> Item {
        if self.service_enabled("lave") {
            return Item::ok("autostart", "路由器重启后 Lave 会自动运行");
        }
        let status = if self.lave_flag("enabled") {
            Status::Problem
        } else {
            Status::Suggest
        };
        Item::issue(
            "autostart",
            status,
            "没有设置开机自启：路由器重启后 Lave 不会运行",
        )
        .with_fix("开启开机自启", vec![Step::Enable("lave")], true)
    }

    fn check_clock(&self) -> Item {
        let sys = self.uci("system");
        let now = self.host.now();
        let clock_wrong = now < MIN_SANE_UNIX;
        let has_section = sys.get("system.ntp").is_some();
        let enabled = sys.get("system.ntp.enabled") != Some("0") && has_section;
        let servers = sys.list("system.ntp.server");
        let default_pool = servers.is_empty()
            || servers
                .iter()
                .all(|s| s.ends_with(".openwrt.pool.ntp.org") || s.ends_with(".lede.pool.ntp.org"));

        let mut plan = Vec::new();
        let mut fixes = Vec::new();
        let mut issues = Vec::new();
        if clock_wrong {
            issues.push(format!(
                "系统时间是 {}，证书校验会全部失败",
                format_utc8(now)
            ));
        }
        if !has_section {
            plan.push(Step::Uci(
                "system.ntp".to_owned(),
                UciValue::Option("timeserver".to_owned()),
            ));
        }
        if !enabled {
            issues.push("自动校时没开（路由器大多没有电池时钟，断电后时间会错）".to_owned());
            plan.push(Step::Uci(
                "system.ntp.enabled".to_owned(),
                UciValue::Option("1".to_owned()),
            ));
            fixes.push("开启自动校时");
        }
        if default_pool {
            issues.push(if servers.is_empty() {
                "没有配置校时服务器".to_owned()
            } else {
                "校时服务器是默认的境外服务器池（*.openwrt.pool.ntp.org）".to_owned()
            });
            plan.push(Step::Uci(
                "system.ntp.server".to_owned(),
                UciValue::List(CN_NTP.iter().map(|s| (*s).to_owned()).collect()),
            ));
            fixes.push("校时服务器改为阿里云、腾讯云、国家授时中心");
        }
        if issues.is_empty() {
            return Item::ok(
                "clock",
                format!(
                    "{} · 自动校时 · {} 个校时服务器",
                    format_utc8(now),
                    servers.len()
                ),
            );
        }
        if clock_wrong && plan.is_empty() {
            fixes.push("立即重新校时");
            plan.push(Step::Post(Post::Sysntpd));
        }
        let status = if clock_wrong || !enabled {
            Status::Problem
        } else {
            Status::Suggest
        };
        Item::issue("clock", status, issues.join("；")).with_fix(fixes.join("，"), plan, true)
    }

    fn check_timezone(&self) -> Item {
        let sys = self.uci("system");
        let Some(sec) = sys.sections_of("system").next() else {
            return Item::ok("timezone", "未找到 system 配置节，跳过");
        };
        let zonename = sys.get(&format!("{sec}.zonename")).unwrap_or("");
        let tz = sys.get(&format!("{sec}.timezone")).unwrap_or("");
        let is_utc = matches!(zonename, "" | "UTC" | "Etc/UTC" | "GMT")
            && matches!(tz, "" | "UTC" | "UTC0" | "GMT0");
        if !is_utc {
            let shown = if zonename.is_empty() { tz } else { zonename };
            return Item::ok("timezone", shown.to_owned());
        }
        Item::issue(
            "timezone",
            Status::Suggest,
            "时区是 UTC：日志时间比北京时间慢 8 小时，每天的 GeoIP 自动更新会挪到中午 12:30",
        )
        .with_fix(
            "设为北京时间（Asia/Shanghai）",
            vec![
                Step::Uci(
                    format!("{sec}.zonename"),
                    UciValue::Option(TZ_NAME.to_owned()),
                ),
                Step::Uci(
                    format!("{sec}.timezone"),
                    UciValue::Option(TZ_POSIX.to_owned()),
                ),
            ],
            true,
        )
    }

    fn check_sysctl(&self) -> Item {
        let mib = self.mem_mib;
        // Conntrack entries are ~320 B; buffers are per-socket ceilings that autotuning only
        // grows into on fast, long-RTT paths (the proxy's own upstream connections).
        let (conntrack, buf): (u64, Option<u64>) = if mib >= 900 {
            (131_072, Some(16 << 20))
        } else if mib >= 450 {
            (65_536, Some(8 << 20))
        } else if mib >= 200 {
            (32_768, Some(4 << 20))
        } else {
            (16_384, None)
        };

        let num = |k: &str| self.sysctl(k).and_then(|v| v.parse::<u64>().ok());
        let mut pairs: Vec<(&'static str, String)> = Vec::new();
        let mut fixes = Vec::new();
        let mut now_parts = Vec::new();
        let mut problem = None;

        if let Some(cur) = num("net.netfilter.nf_conntrack_max") {
            let used = num("net.netfilter.nf_conntrack_count").unwrap_or(0);
            let pct = used.saturating_mul(100) / cur.max(1);
            now_parts.push(format!("连接跟踪上限 {cur}（已用 {pct}%）"));
            if pct >= 80 {
                problem = Some(format!(
                    "连接跟踪表已用 {pct}%（{used}/{cur}），满了会随机丢新连接"
                ));
            }
            if cur < conntrack {
                pairs.push(("net.netfilter.nf_conntrack_max", conntrack.to_string()));
                fixes.push(format!("连接跟踪上限 {cur} → {conntrack}"));
            }
        }
        if let Some(buf) = buf {
            let tcp_max = self
                .sysctl("net.ipv4.tcp_rmem")
                .and_then(|v| v.split(' ').nth(2)?.parse::<u64>().ok())
                .unwrap_or(0);
            now_parts.push(format!("TCP 缓冲上限 {}", fmt_mib(tcp_max)));
            let mut raised = false;
            for key in ["net.core.rmem_max", "net.core.wmem_max"] {
                if num(key).is_some_and(|v| v < buf) {
                    pairs.push((key, buf.to_string()));
                    raised = true;
                }
            }
            for key in ["net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem"] {
                let Some(cur) = self.sysctl(key) else {
                    continue;
                };
                let f: Vec<&str> = cur.split(' ').collect();
                if f.len() == 3 && f[2].parse::<u64>().is_ok_and(|v| v < buf) {
                    pairs.push((key, format!("{} {} {buf}", f[0], f[1])));
                    raised = true;
                }
            }
            if raised {
                fixes.push(format!(
                    "TCP 缓冲上限 {} → {}",
                    fmt_mib(tcp_max),
                    fmt_mib(buf)
                ));
            }
        }
        if self
            .sysctl("net.ipv4.tcp_slow_start_after_idle")
            .is_some_and(|v| v != "0")
        {
            pairs.push(("net.ipv4.tcp_slow_start_after_idle", "0".to_owned()));
            fixes.push("长连接空闲后不降速".to_owned());
            now_parts.push("空闲后降速".to_owned());
        }
        if self
            .sysctl("net.ipv4.tcp_mtu_probing")
            .is_some_and(|v| v == "0")
        {
            pairs.push(("net.ipv4.tcp_mtu_probing", "1".to_owned()));
            fixes.push("开启 MTU 探测（PPPoE 等线路卡顿自愈）".to_owned());
        }

        let now_text = now_parts.join(" · ");
        if pairs.is_empty() {
            return match problem {
                Some(p) => Item::issue("sysctl", Status::Problem, p),
                None => Item::ok("sysctl", now_text),
            };
        }
        let (status, detail) = match problem {
            Some(p) => (Status::Problem, p),
            None => (Status::Suggest, now_text),
        };
        Item::issue("sysctl", status, detail).with_fix(
            format!("{}（写入 {SYSCTL_PATH}，重启后仍生效）", fixes.join("；")),
            vec![Step::Sysctl(pairs)],
            true,
        )
    }

    fn check_bbr(&self) -> Item {
        let cc = self
            .sysctl("net.ipv4.tcp_congestion_control")
            .unwrap_or_default();
        if cc == "bbr" {
            return Item::ok("bbr", "系统默认拥塞控制已是 BBR");
        }
        let available = self
            .sysctl("net.ipv4.tcp_available_congestion_control")
            .is_some_and(|v| v.split(' ').any(|a| a == "bbr"))
            || self.kmod("tcp_bbr");
        let tide = self.lave_flag("tide_bbr");
        if tide && available {
            return Item::ok("bbr", "代理出站连接已用 BBR");
        }
        if !available {
            let status = if tide {
                Status::Problem
            } else {
                Status::Suggest
            };
            let detail = if tide {
                "已开启，但内核没有 BBR 模块，实际仍是 cubic".to_owned()
            } else {
                format!(
                    "内核没有 BBR 模块，代理出站连接用的是 {}；BBR 在丢包多、跨境的线路上更稳",
                    or_cubic(&cc)
                )
            };
            if self.pkg.is_none() {
                return Item::issue("bbr", status, format!("{detail}；没有 apk / opkg 可以安装"));
            }
            // kmod-tcp-bbr ships /etc/sysctl.d/12-tcp-bbr.conf, so installing it is enough: the
            // system default (and with it every proxy connection) switches to BBR, no restart.
            return Item::issue("bbr", status, detail).with_fix(
                "安装 kmod-tcp-bbr（装好后系统默认改用 BBR）",
                vec![Step::Install(vec!["kmod-tcp-bbr"])],
                true,
            );
        }
        // Module present but the system default stays on cubic (deliberately, or a custom build):
        // use BBR only on Lave's own upstream sockets.
        Item::issue(
            "bbr",
            Status::Suggest,
            format!(
                "代理出站连接用的是 {}；BBR 在丢包多、跨境的线路上更稳",
                or_cubic(&cc)
            ),
        )
        .with_fix(
            "只让代理出站连接改用 BBR（不改系统默认）",
            vec![Step::Uci(
                "lave.main.tide_bbr".to_owned(),
                UciValue::Option("1".to_owned()),
            )],
            true,
        )
    }

    fn check_capacity(&self) -> Item {
        let mib = self.mem_mib;
        let low = self.lave_flag("low_memory");
        let conns = self.lave_num("max_connections", 2048);
        let udp = self.lave_num("max_udp_sessions", 1024);
        let now = format!(
            "内存 {} · 并发连接上限 {conns} · UDP 会话上限 {udp}{}",
            fmt_mem(mib),
            if low { " · 低内存模式" } else { "" }
        );
        if mib == 0 {
            return Item::ok("capacity", now);
        }
        let mut plan = Vec::new();
        let mut fixes = Vec::new();
        let set = |plan: &mut Vec<Step>, opt: &str, v: String| {
            plan.push(Step::Uci(format!("lave.main.{opt}"), UciValue::Option(v)));
        };
        if mib < 300 {
            // 256 MiB class: protect memory first.
            if !low {
                set(&mut plan, "low_memory", "1".to_owned());
                fixes.push("开启低内存模式".to_owned());
            }
            if conns > 1024 {
                set(&mut plan, "max_connections", "1024".to_owned());
                fixes.push(format!("并发连接上限 {conns} → 1024"));
            }
            if udp > 512 {
                set(&mut plan, "max_udp_sessions", "512".to_owned());
                fixes.push(format!("UDP 会话上限 {udp} → 512"));
            }
        } else {
            let (want_conns, want_udp) = if mib >= 900 {
                (4096, 2048)
            } else {
                (2048, 1024)
            };
            if low && mib >= 450 {
                set(&mut plan, "low_memory", "0".to_owned());
                fixes.push("关闭低内存模式（它会限制并发和线程数）".to_owned());
            }
            if conns < want_conns {
                set(&mut plan, "max_connections", want_conns.to_string());
                fixes.push(format!("并发连接上限 {conns} → {want_conns}"));
            }
            if udp < want_udp {
                set(&mut plan, "max_udp_sessions", want_udp.to_string());
                fixes.push(format!("UDP 会话上限 {udp} → {want_udp}"));
            }
        }
        if plan.is_empty() {
            return Item::ok("capacity", now);
        }
        Item::issue("capacity", Status::Suggest, now).with_fix(fixes.join("；"), plan, true)
    }

    fn check_flow_offload(&self) -> Item {
        let fw = self.uci("firewall");
        let cake = self.lave_flag("tide_cake") || self.lave_flag("tide_cake_ingress");
        let sec = fw.sections_of("defaults").next().map(str::to_owned);
        let flag = |opt: &str| {
            sec.as_deref()
                .is_some_and(|s| fw.get(&format!("{s}.{opt}")) == Some("1"))
        };
        let (sw, hw) = (flag("flow_offloading"), flag("flow_offloading_hw"));
        if !cake {
            return Item::ok(
                "flow_offload",
                if sw || hw {
                    "未开启 CAKE 负载守护，流量分载可以保留（直连更省 CPU）"
                } else {
                    "未开启 CAKE 负载守护"
                },
            );
        }
        let Some(sec) = sec.filter(|_| sw || hw) else {
            return Item::ok("flow_offload", "流量分载已关闭，CAKE 可以正常整形");
        };
        let mut plan = vec![Step::Uci(
            format!("{sec}.flow_offloading"),
            UciValue::Option("0".to_owned()),
        )];
        if hw {
            plan.push(Step::Uci(
                format!("{sec}.flow_offloading_hw"),
                UciValue::Option("0".to_owned()),
            ));
        }
        Item::issue(
            "flow_offload",
            Status::Problem,
            format!(
                "已开启{}流量分载：会绕过 CAKE 整形与 DSCP 分级",
                if hw { "硬件" } else { "软件" }
            ),
        )
        .with_fix("关闭流量分载", plan, true)
    }

    fn check_dns_upstream(&self) -> Item {
        let mode = self.lave_opt("dns_mode", "dnsmasq");
        if mode != "dnsmasq" {
            return Item::ok("dns_upstream", "DNS 协同不是 dnsmasq 接管，此项不适用");
        }
        let lave_port = self
            .lave_opt("dns_listen", "0.0.0.0:7853")
            .rsplit(':')
            .next()
            .unwrap_or("7853")
            .to_owned();
        let dhcp = self.uci("dhcp");
        let mut plan = Vec::new();
        let mut generic = Vec::new();
        for sec in dhcp.sections_of("dnsmasq") {
            let key = format!("{sec}.server");
            let servers = dhcp.list(&key);
            let (keep, drop): (Vec<String>, Vec<String>) = servers
                .iter()
                .cloned()
                .partition(|s| s.starts_with('/') || s.ends_with(&format!("#{lave_port}")));
            if !drop.is_empty() {
                generic.extend(drop);
                plan.push(Step::Uci(key, UciValue::List(keep)));
            }
        }
        if plan.is_empty() {
            return Item::ok("dns_upstream", "dnsmasq 只把查询交给 Lave");
        }
        // Not in the one-click batch: the servers may be a deliberate AdGuard Home / Pi-hole.
        Item::issue(
            "dns_upstream",
            Status::Suggest,
            format!(
                "dnsmasq 还配了上游 {}：部分查询会绕开 Lave，分流和防污染对这些查询无效",
                generic.join("、")
            ),
        )
        .with_fix("删除这些通用上游（保留 /域名/ 定向转发）", plan, false)
    }
}

fn or_cubic(cc: &str) -> &str {
    if cc.is_empty() { "cubic" } else { cc }
}

fn service_enabled<H: TuneHost + ?Sized>(host: &H, name: &str) -> bool {
    host.list_dir("/etc/rc.d").iter().any(|e| {
        e.strip_prefix('S')
            .map(|r| r.trim_start_matches(|c: char| c.is_ascii_digit()))
            == Some(name)
    })
}

fn service_running<H: TuneHost + ?Sized>(host: &H, name: &str) -> bool {
    let script = format!("/etc/init.d/{name}");
    host.exists(&script) && host.run(&[&script, "running"], None, 10).is_ok()
}

fn proc_sys_path(key: &str) -> String {
    format!("/proc/sys/{}", key.replace('.', "/"))
}

fn fmt_mib(bytes: u64) -> String {
    if bytes >= 1 << 20 {
        format!("{} MiB", bytes >> 20)
    } else {
        format!("{} KiB", bytes >> 10)
    }
}

#[allow(clippy::cast_precision_loss)]
fn fmt_mem(mib: u64) -> String {
    if mib >= 1024 {
        format!("{:.1} GiB", mib as f64 / 1024.0)
    } else {
        format!("{mib} MiB")
    }
}

/// `YYYY-MM-DD HH:MM`（北京时间）without a date library.
#[allow(clippy::many_single_char_names)]
fn format_utc8(unix: i64) -> String {
    let t = unix + 8 * 3600;
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        secs / 3600,
        secs % 3600 / 60
    )
}

// ───────────────────────── Plan & execution ─────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Post {
    SystemReload,
    Sysntpd,
    Cron,
    Dnsmasq,
    Firewall,
    LaveReload,
    LaveRestart,
}

#[derive(Debug, Clone)]
enum Step {
    Install(Vec<&'static str>),
    StopDisable(&'static str),
    Enable(&'static str),
    Uci(String, UciValue),
    Sysctl(Vec<(&'static str, String)>),
    Post(Post),
}

impl Step {
    fn describe(&self) -> String {
        match self {
            Self::Install(p) => format!("安装 {}（下载中，可能要一两分钟）…", p.join(" ")),
            Self::StopDisable(s) => format!("停用 {s}…"),
            Self::Enable(s) => format!("设置 {s} 开机自启…"),
            Self::Uci(k, _) => format!("修改 {k}…"),
            Self::Sysctl(_) => "调整内核网络参数…".to_owned(),
            Self::Post(_) => "重新校时…".to_owned(),
        }
    }
}

fn posts_for_uci(key: &str) -> &'static [Post] {
    if key.starts_with("system.ntp") {
        &[Post::Sysntpd]
    } else if key.starts_with("system.") {
        &[Post::SystemReload, Post::Cron]
    } else if key.starts_with("dhcp.") {
        &[Post::Dnsmasq]
    } else if key.starts_with("firewall.") {
        &[Post::Firewall]
    } else if key.starts_with("lave.") {
        &[Post::LaveReload]
    } else {
        &[]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum UndoEntry {
    Uci {
        key: String,
        prev: UciValue,
    },
    Sysctl {
        key: String,
        prev: String,
    },
    File {
        path: String,
        prev: Option<String>,
    },
    Service {
        name: String,
        enabled: bool,
        running: bool,
    },
}

impl UndoEntry {
    fn same_target(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Uci { key: a, .. }, Self::Uci { key: b, .. })
            | (Self::Sysctl { key: a, .. }, Self::Sysctl { key: b, .. })
            | (Self::File { path: a, .. }, Self::File { path: b, .. })
            | (Self::Service { name: a, .. }, Self::Service { name: b, .. }) => a == b,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct UndoRecord {
    item: String,
    #[serde(flatten)]
    entry: UndoEntry,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UndoLog {
    version: u32,
    at: i64,
    records: Vec<UndoRecord>,
}

impl UndoLog {
    fn item_ids(&self) -> Vec<&str> {
        let mut seen = Vec::new();
        for r in &self.records {
            if !seen.contains(&r.item.as_str()) {
                seen.push(r.item.as_str());
            }
        }
        seen
    }
}

fn read_undo<H: TuneHost + ?Sized>(host: &H) -> Option<UndoLog> {
    let log: UndoLog = serde_json::from_str(&host.read(UNDO_PATH)?).ok()?;
    (!log.records.is_empty()).then_some(log)
}

struct Exec<'h, H: TuneHost + ?Sized> {
    host: &'h H,
    pkg: Option<Pkg>,
    pkg_updated: bool,
    undo: UndoLog,
    posts: BTreeSet<Post>,
}

impl<H: TuneHost + ?Sized> Exec<'_, H> {
    /// Records the original value before anything changes. A target already in the log keeps
    /// its older value, so undo always returns to the state before the first optimisation.
    fn record(&mut self, item: &str, entry: UndoEntry) -> Result<(), String> {
        if self
            .undo
            .records
            .iter()
            .any(|r| r.entry.same_target(&entry))
        {
            return Ok(());
        }
        self.undo.records.push(UndoRecord {
            item: item.to_owned(),
            entry,
        });
        self.undo.version = 1;
        self.undo.at = self.host.now();
        let json = serde_json::to_string_pretty(&self.undo).map_err(|e| e.to_string())?;
        self.host
            .write(UNDO_PATH, &json)
            .map_err(|e| format!("无法保存撤销记录，未做任何修改：{e}"))
    }

    fn step(&mut self, item: &str, probe: &Probe<'_, H>, step: &Step) -> Result<(), String> {
        match step {
            Step::Install(pkgs) => {
                let pkg = self.pkg.ok_or("没有找到 apk / opkg")?;
                if !self.pkg_updated {
                    self.host
                        .run(&pkg.update(), None, 180)
                        .map_err(|e| format!("更新软件源失败：{e}"))?;
                    self.pkg_updated = true;
                }
                let mut argv: Vec<&str> = pkg.install().to_vec();
                argv.extend(pkgs.iter().copied());
                self.host
                    .run(&argv, None, 300)
                    .map_err(|e| format!("安装失败（固件内核与软件源版本不一致时装不上）：{e}"))?;
                if pkgs.iter().any(|p| DATAPLANE_PKGS.contains(p)) {
                    self.posts.insert(Post::LaveRestart);
                }
            }
            Step::StopDisable(svc) => {
                let (enabled, running) = (probe.service_enabled(svc), probe.service_running(svc));
                self.record(
                    item,
                    UndoEntry::Service {
                        name: (*svc).to_owned(),
                        enabled,
                        running,
                    },
                )?;
                let script = format!("/etc/init.d/{svc}");
                if running {
                    self.host.run(&[&script, "stop"], None, 90)?;
                }
                if enabled {
                    self.host.run(&[&script, "disable"], None, 15)?;
                }
                self.posts.insert(Post::LaveRestart);
            }
            Step::Enable(svc) => {
                self.record(
                    item,
                    UndoEntry::Service {
                        name: (*svc).to_owned(),
                        enabled: false,
                        running: probe.service_running(svc),
                    },
                )?;
                self.host
                    .run(&[&format!("/etc/init.d/{svc}"), "enable"], None, 15)?;
            }
            Step::Uci(key, value) => {
                let prev = probe.uci_value(key, matches!(value, UciValue::List(_)));
                self.record(
                    item,
                    UndoEntry::Uci {
                        key: key.clone(),
                        prev,
                    },
                )?;
                write_uci(self.host, key, value)?;
                self.posts.extend(posts_for_uci(key));
            }
            Step::Sysctl(pairs) => {
                self.record(
                    item,
                    UndoEntry::File {
                        path: SYSCTL_PATH.to_owned(),
                        prev: self.host.read(SYSCTL_PATH),
                    },
                )?;
                for (key, _) in pairs {
                    let prev = probe.sysctl(key).unwrap_or_default();
                    self.record(
                        item,
                        UndoEntry::Sysctl {
                            key: (*key).to_owned(),
                            prev,
                        },
                    )?;
                }
                let merged = merge_sysctl_conf(self.host.read(SYSCTL_PATH).as_deref(), pairs);
                self.host.write(SYSCTL_PATH, &merged)?;
                for (key, value) in pairs {
                    self.host
                        .write(&proc_sys_path(key), value)
                        .map_err(|e| format!("{key}: {e}"))?;
                }
            }
            Step::Post(p) => {
                self.posts.insert(*p);
            }
        }
        Ok(())
    }

    /// Restarts what the changes touched, in dependency order. Returns failures.
    fn run_posts(&mut self) -> Vec<String> {
        let lave_on = self
            .host
            .run(&["uci", "-q", "get", "lave.main.enabled"], None, 10)
            .is_ok_and(|v| v.trim() == "1");
        let restart = self.posts.contains(&Post::LaveRestart);
        let mut failures = Vec::new();
        for post in std::mem::take(&mut self.posts) {
            let (argv, timeout): (&[&str], u64) = match post {
                Post::SystemReload => (&["/etc/init.d/system", "reload"], 30),
                Post::Sysntpd => (&["/etc/init.d/sysntpd", "restart"], 30),
                Post::Cron if self.host.exists("/etc/init.d/cron") => {
                    (&["/etc/init.d/cron", "restart"], 30)
                }
                Post::Dnsmasq => (&["/etc/init.d/dnsmasq", "restart"], 60),
                Post::Firewall => (&["fw4", "-q", "reload"], 60),
                Post::LaveReload if lave_on && !restart => (&["/etc/init.d/lave", "reload"], 120),
                Post::LaveRestart if lave_on => (&["/etc/init.d/lave", "restart"], 120),
                _ => continue,
            };
            if let Err(e) = self.host.run(argv, None, timeout) {
                failures.push(format!("{}：{e}", argv.join(" ")));
            }
        }
        failures
    }
}

fn write_uci<H: TuneHost + ?Sized>(host: &H, key: &str, value: &UciValue) -> Result<(), String> {
    let config = key.split('.').next().unwrap_or("");
    let tokens: Vec<&String> = match value {
        UciValue::Absent => Vec::new(),
        UciValue::Option(v) => vec![v],
        UciValue::List(v) => v.iter().collect(),
    };
    if config.is_empty() || !valid_uci_token(key) || !tokens.iter().all(|t| valid_uci_token(t)) {
        return Err(format!("拒绝写入非法的 UCI 值：{key}"));
    }
    let exists = host.run(&["uci", "-q", "get", key], None, 10).is_ok();
    let mut script = String::new();
    match value {
        UciValue::Option(v) => {
            let _ = writeln!(script, "set {key}='{v}'");
        }
        UciValue::Absent | UciValue::List(_) => {
            if exists {
                let _ = writeln!(script, "delete {key}");
            }
            if let UciValue::List(items) = value {
                for v in items {
                    let _ = writeln!(script, "add_list {key}='{v}'");
                }
            }
        }
    }
    if !script.is_empty() {
        host.run(&["uci", "batch"], Some(&script), 15)?;
    }
    host.run(&["uci", "commit", config], None, 15).map(|_| ())
}

fn merge_sysctl_conf(existing: Option<&str>, pairs: &[(&str, String)]) -> String {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for line in existing.unwrap_or("").lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }
    for (k, v) in pairs {
        map.insert((*k).to_owned(), v.clone());
    }
    let mut out = String::from(
        "# Lave 一键优化写入；在 LuCI「设置 → 系统体检」撤销，或删除本文件后重启恢复默认\n",
    );
    for (k, v) in map {
        let _ = writeln!(out, "{k}={v}");
    }
    out
}

// ───────────────────────── Public operations ─────────────────────────

/// Read-only report. Errors only when this is not an `OpenWrt` with Lave installed.
pub fn check<H: TuneHost + ?Sized>(host: &H) -> Result<Report, String> {
    if !host.exists("/etc/config/lave") {
        return Err("系统体检只能在装了 Lave 的 OpenWrt 上运行".to_owned());
    }
    let probe = Probe::new(host);
    let items = probe.items();
    let one_click = items
        .iter()
        .filter(|i| i.fixable() && i.auto)
        .map(|i| i.id)
        .collect();
    Ok(Report {
        ok: true,
        problems: items.iter().filter(|i| i.status == Status::Problem).count(),
        suggestions: items.iter().filter(|i| i.status == Status::Suggest).count(),
        one_click,
        undo: read_undo(host).map(|log| UndoSummary {
            at: log.at,
            items: log.item_ids().into_iter().map(title_of).collect(),
        }),
        job: live_job(host),
        host: HostInfo {
            mem_mib: probe.mem_mib,
            kernel: probe.kernel.clone(),
            package_manager: probe.pkg.map(Pkg::name),
        },
        items,
    })
}

/// Applies the fixes of `ids` (empty = the one-click set). `progress` sees every step.
pub fn apply<H: TuneHost + ?Sized>(
    host: &H,
    ids: &[String],
    progress: &mut dyn FnMut(&Job),
) -> Job {
    let mut job = Job::start("apply", host.now());
    progress(&job);
    if !host.exists("/etc/config/lave") {
        return job.fail(host.now(), "系统体检只能在装了 Lave 的 OpenWrt 上运行");
    }
    let probe = Probe::new(host);
    let items = probe.items();
    let selected: Vec<&Item> = items
        .iter()
        .filter(|i| {
            i.fixable()
                && if ids.is_empty() {
                    i.auto
                } else {
                    ids.iter().any(|id| id == i.id)
                }
        })
        .collect();
    if selected.is_empty() {
        job.finish(host.now(), "已经是最优，没有需要改的");
        return job;
    }
    let mut exec = Exec {
        host,
        pkg: probe.pkg,
        pkg_updated: false,
        undo: read_undo(host).unwrap_or_default(),
        posts: BTreeSet::new(),
    };
    for item in selected {
        let mut outcome = Ok(());
        for step in &item.plan {
            job.step = format!("{}：{}", item.title, step.describe());
            progress(&job);
            outcome = exec.step(item.id, &probe, step);
            if outcome.is_err() {
                break;
            }
        }
        job.results.push(ItemResult {
            id: item.id.to_owned(),
            title: item.title.to_owned(),
            ok: outcome.is_ok(),
            message: outcome.map_or_else(|e| e, |()| item.fix.clone().unwrap_or_default()),
        });
    }
    finish_with_posts(host, &mut exec, &mut job, progress);
    job
}

/// Restores every value recorded by earlier fixes.
pub fn undo<H: TuneHost + ?Sized>(host: &H, progress: &mut dyn FnMut(&Job)) -> Job {
    let mut job = Job::start("undo", host.now());
    progress(&job);
    let Some(log) = read_undo(host) else {
        return job.fail(host.now(), "没有可以撤销的优化记录");
    };
    let mut exec = Exec {
        host,
        pkg: None,
        pkg_updated: false,
        undo: UndoLog::default(),
        posts: BTreeSet::new(),
    };
    let mut errors: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rec in log.records.iter().rev() {
        job.step = format!("恢复{}…", title_of(&rec.item));
        progress(&job);
        if let Err(e) = restore(host, &rec.entry, &mut exec.posts) {
            errors.entry(rec.item.clone()).or_default().push(e);
        }
    }
    for id in log.item_ids() {
        let errs = errors.remove(id).unwrap_or_default();
        job.results.push(ItemResult {
            id: id.to_owned(),
            title: title_of(id).to_owned(),
            ok: errs.is_empty(),
            message: if errs.is_empty() {
                "已恢复原值".to_owned()
            } else {
                errs.join("；")
            },
        });
    }
    if job.results.iter().all(|r| r.ok) {
        let _ = host.remove(UNDO_PATH);
    }
    finish_with_posts(host, &mut exec, &mut job, progress);
    job
}

fn finish_with_posts<H: TuneHost + ?Sized>(
    host: &H,
    exec: &mut Exec<'_, H>,
    job: &mut Job,
    progress: &mut dyn FnMut(&Job),
) {
    if !exec.posts.is_empty() {
        "让改动生效（重启相关服务）…".clone_into(&mut job.step);
        progress(job);
    }
    let failures = exec.run_posts();
    if !failures.is_empty() {
        job.results.push(ItemResult {
            id: "services".to_owned(),
            title: "重启相关服务".to_owned(),
            ok: false,
            message: failures.join("；"),
        });
    }
    let failed = job.results.iter().filter(|r| !r.ok).count();
    job.finish(
        host.now(),
        if failed == 0 {
            "完成".to_owned()
        } else {
            format!("完成，{failed} 项没有成功")
        },
    );
}

fn restore<H: TuneHost + ?Sized>(
    host: &H,
    entry: &UndoEntry,
    posts: &mut BTreeSet<Post>,
) -> Result<(), String> {
    match entry {
        UndoEntry::Uci { key, prev } => {
            write_uci(host, key, prev)?;
            posts.extend(posts_for_uci(key));
        }
        UndoEntry::Sysctl { key, prev } => {
            if !prev.is_empty() {
                host.write(&proc_sys_path(key), prev)
                    .map_err(|e| format!("{key}: {e}"))?;
            }
        }
        UndoEntry::File { path, prev } => match prev {
            Some(text) => host.write(path, text)?,
            None => host.remove(path)?,
        },
        UndoEntry::Service {
            name,
            enabled,
            running,
        } => {
            let script = format!("/etc/init.d/{name}");
            if !host.exists(&script) {
                return Ok(());
            }
            let now_enabled = service_enabled(host, name);
            if *enabled && !now_enabled {
                host.run(&[&script, "enable"], None, 15)?;
            } else if !*enabled && now_enabled {
                host.run(&[&script, "disable"], None, 15)?;
            }
            if *running && !service_running(host, name) {
                host.run(&[&script, "start"], None, 90)?;
            }
            if CONFLICTING.iter().any(|(s, _)| s == name) {
                posts.insert(Post::LaveRestart);
            }
        }
    }
    Ok(())
}

/// The job file, with a `running` job whose process vanished reported as failed.
pub fn live_job<H: TuneHost + ?Sized>(host: &H) -> Option<Job> {
    let job: Job = serde_json::from_str(&host.read(JOB_PATH)?).ok()?;
    if job.state == "running" && job.pid != 0 && !host.exists(&format!("/proc/{}", job.pid)) {
        let at = job.started_at;
        return Some(job.fail(at, "任务意外中止（进程已退出），请重新体检"));
    }
    Some(job)
}

pub fn write_job<H: TuneHost + ?Sized>(host: &H, job: &Job) {
    if let Ok(json) = serde_json::to_string(job) {
        let _ = host.write(JOB_PATH, &json);
    }
}

// ───────────────────────── CLI (`laved tune …`) ─────────────────────────

fn print_json(v: &impl Serialize) {
    use std::io::Write as _;
    if let Ok(s) = serde_json::to_string(v) {
        // A closed pipe (`| head`) is not worth a panic.
        let _ = writeln!(std::io::stdout().lock(), "{s}");
    }
}

fn print_err(msg: &str) {
    print_json(&serde_json::json!({ "ok": false, "error": msg }));
}

/// `laved tune check | status | apply [--detach] [ID…] | undo [--detach]`
pub fn run_cli(args: &[String]) -> std::process::ExitCode {
    use std::process::ExitCode;
    let host = SystemHost;
    let sub = args.first().map_or("check", String::as_str);
    match sub {
        "check" => match check(&host) {
            Ok(r) => {
                print_json(&r);
                ExitCode::SUCCESS
            }
            Err(e) => {
                print_err(&e);
                ExitCode::FAILURE
            }
        },
        "status" => {
            match live_job(&host) {
                Some(j) => print_json(&j),
                None => print_json(&serde_json::json!({ "state": "idle" })),
            }
            ExitCode::SUCCESS
        }
        "apply" | "undo" => {
            let detach = args.iter().any(|a| a == "--detach");
            let ids: Vec<String> = args[1..]
                .iter()
                .filter(|a| !a.starts_with("--"))
                .flat_map(|a| a.split(','))
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if let Some(bad) = ids.iter().find(|i| !ITEM_IDS.contains(&i.as_str())) {
                print_err(&format!("未知的优化项：{bad}"));
                return ExitCode::from(64);
            }
            if detach {
                // The worker itself only trusts the lock: the "running" marker below is ours.
                if live_job(&host).is_some_and(|j| j.state == "running") {
                    print_err("已有优化任务在进行，请稍候");
                    return ExitCode::from(75);
                }
                return match spawn_detached(&host, sub, &ids) {
                    Ok(()) => {
                        print_json(&serde_json::json!({ "ok": true, "started": true }));
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        print_err(&e);
                        ExitCode::FAILURE
                    }
                };
            }
            // Started from the daemon (standalone WebUI) we sit in Lave's procd cgroup; leave it
            // so stopping the service during `lave restart` cannot kill the job half-way.
            #[cfg(target_os = "linux")]
            let _ = std::fs::write(
                "/sys/fs/cgroup/cgroup.procs",
                std::process::id().to_string(),
            );
            let Some(_lock) = JobLock::acquire() else {
                print_err("已有优化任务在进行，请稍候");
                return ExitCode::from(75);
            };
            let pid = std::process::id();
            let mut report = |job: &Job| {
                let mut j = job.clone();
                j.pid = pid;
                write_job(&host, &j);
            };
            let mut job = if sub == "apply" {
                apply(&host, &ids, &mut report)
            } else {
                undo(&host, &mut report)
            };
            job.pid = pid;
            write_job(&host, &job);
            print_json(&job);
            if job.all_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        _ => {
            eprintln!(
                "usage: laved tune check | status | apply [--detach] [{}] | undo [--detach]",
                ITEM_IDS.join(",")
            );
            ExitCode::from(64)
        }
    }
}

/// Starts `laved tune <sub> <ids>` in its own process group with no inherited stdio, so the
/// caller (rpcd, the HTTP API) returns at once and a Lave restart cannot take the job down.
pub fn spawn_detached<H: TuneHost + ?Sized>(
    host: &H,
    sub: &str,
    ids: &[String],
) -> Result<(), String> {
    use std::process::{Command, Stdio};
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut job = Job::start(sub, host.now());
    job.pid = std::process::id();
    let mut cmd = Command::new(exe);
    cmd.arg("tune")
        .arg(sub)
        .args(ids)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    // Publish "running" before the child exists so an immediate status poll never shows the
    // previous job; the child overwrites it with its own pid on its first progress write.
    write_job(host, &job);
    match cmd.spawn() {
        Ok(mut child) => {
            job.pid = child.id();
            write_job(host, &job);
            // Reap it when the caller is the long-running daemon (a CLI parent just exits and
            // init adopts the worker), so finished jobs never linger as zombies.
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            Ok(())
        }
        Err(e) => {
            write_job(
                host,
                &job.clone().fail(host.now(), format!("无法启动：{e}")),
            );
            Err(e.to_string())
        }
    }
}

/// Exclusive job lock (`O_EXCL` pid file); a lock left by a dead process is taken over.
struct JobLock(std::path::PathBuf);

impl JobLock {
    fn acquire() -> Option<Self> {
        let path = std::path::PathBuf::from("/var/run/lave/tune.lock");
        let _ = std::fs::create_dir_all("/var/run/lave");
        for _ in 0..2 {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                use std::io::Write as _;
                let _ = write!(f, "{}", std::process::id());
                return Some(Self(path));
            }
            let holder = std::fs::read_to_string(&path).unwrap_or_default();
            let alive = holder
                .trim()
                .parse::<u32>()
                .is_ok_and(|pid| std::path::Path::new(&format!("/proc/{pid}")).exists());
            if alive {
                return None;
            }
            let _ = std::fs::remove_file(&path);
        }
        None
    }
}

impl Drop for JobLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

// ───────────────────────── In-memory host (tests, demo) ─────────────────────────

/// Simulated router used by the unit tests and by the standalone `WebUI` demo mode.
#[derive(Debug, Default)]
pub struct MemoryHost {
    state: Mutex<MemState>,
}

#[derive(Debug, Default, Clone)]
struct MemState {
    files: BTreeMap<String, String>,
    /// full key → (is section, tokens)
    uci: BTreeMap<String, (bool, Vec<String>)>,
    enabled: BTreeSet<String>,
    running: BTreeSet<String>,
    offline: bool,
    now: i64,
    commands: Vec<String>,
}

const PKG_MODULES: [(&str, &str); 4] = [
    ("kmod-nft-tproxy", "nft_tproxy"),
    ("kmod-nft-socket", "nft_socket"),
    ("kmod-tun", "tun"),
    ("kmod-tcp-bbr", "tcp_bbr"),
];

impl MemoryHost {
    fn with<R>(&self, f: impl FnOnce(&mut MemState) -> R) -> R {
        f(&mut self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    fn file(self, path: &str, contents: &str) -> Self {
        self.with(|s| s.files.insert(path.to_owned(), contents.to_owned()));
        self
    }

    fn uci(self, key: &str, tokens: &[&str]) -> Self {
        let section = uci_key_depth(key) == 2;
        self.with(|s| {
            s.uci.insert(
                key.to_owned(),
                (section, tokens.iter().map(|t| (*t).to_owned()).collect()),
            )
        });
        self
    }

    fn service(self, name: &str, enabled: bool, running: bool) -> Self {
        self.with(|s| {
            s.files.insert(format!("/etc/init.d/{name}"), String::new());
            if enabled {
                s.enabled.insert(name.to_owned());
            }
            if running {
                s.running.insert(name.to_owned());
            }
        });
        self
    }

    /// A fresh official `OpenWrt` 25.12 x86-64 (1 GiB) with Lave just installed.
    pub fn fresh_openwrt() -> Self {
        let k = "6.12.60";
        Self::default()
            .file("/proc/sys/kernel/osrelease", k)
            .file(
                "/proc/meminfo",
                "MemTotal:        1012340 kB\nMemFree: 1 kB\n",
            )
            .file("/usr/bin/apk", "")
            .file("/etc/config/lave", "")
            .file("/etc/ssl/certs/ca-certificates.crt", "pem")
            .file("/proc/sys/net/netfilter/nf_conntrack_max", "16384\n")
            .file("/proc/sys/net/netfilter/nf_conntrack_count", "212\n")
            .file("/proc/sys/net/core/rmem_max", "212992\n")
            .file("/proc/sys/net/core/wmem_max", "212992\n")
            .file("/proc/sys/net/ipv4/tcp_rmem", "4096\t131072\t6291456\n")
            .file("/proc/sys/net/ipv4/tcp_wmem", "4096\t16384\t4194304\n")
            .file("/proc/sys/net/ipv4/tcp_slow_start_after_idle", "1\n")
            .file("/proc/sys/net/ipv4/tcp_mtu_probing", "0\n")
            .file("/proc/sys/net/ipv4/tcp_congestion_control", "cubic\n")
            .file(
                "/proc/sys/net/ipv4/tcp_available_congestion_control",
                "reno cubic\n",
            )
            .service("lave", true, true)
            .service("dnsmasq", true, true)
            .service("sysntpd", true, true)
            .service("cron", true, true)
            .service("system", true, false)
            .uci("system.@system[0]", &["system"])
            .uci("system.@system[0].hostname", &["OpenWrt"])
            .uci("system.@system[0].timezone", &["UTC"])
            .uci("system.@system[0].zonename", &["UTC"])
            .uci("system.ntp", &["timeserver"])
            .uci(
                "system.ntp.server",
                &[
                    "0.openwrt.pool.ntp.org",
                    "1.openwrt.pool.ntp.org",
                    "2.openwrt.pool.ntp.org",
                    "3.openwrt.pool.ntp.org",
                ],
            )
            .uci("firewall.@defaults[0]", &["defaults"])
            .uci("firewall.@defaults[0].input", &["REJECT"])
            .uci("dhcp.@dnsmasq[0]", &["dnsmasq"])
            .uci("dhcp.@dnsmasq[0].domain", &["lan"])
            .uci("dhcp.@dnsmasq[0].server", &["/lan/192.168.1.2"])
            .uci("lave.main", &["lave"])
            .uci("lave.main.enabled", &["1"])
            .uci("lave.main.proxy_mode", &["tproxy"])
            .uci("lave.main.tide_bbr", &["0"])
            .uci("lave.main.max_connections", &["2048"])
            .uci("lave.main.max_udp_sessions", &["1024"])
            .with_now(1_796_000_000)
    }

    fn with_now(self, now: i64) -> Self {
        self.with(|s| s.now = now);
        self
    }

    fn render_uci(s: &MemState, config: &str) -> String {
        let mut out = String::new();
        for (k, (section, toks)) in &s.uci {
            if k.split('.').next() != Some(config) {
                continue;
            }
            if *section {
                let _ = writeln!(out, "{k}={}", toks.first().map_or("", String::as_str));
            } else {
                let q: Vec<String> = toks
                    .iter()
                    .map(|t| format!("'{}'", t.replace('\'', "'\\''")))
                    .collect();
                let _ = writeln!(out, "{k}={}", q.join(" "));
            }
        }
        out
    }

    fn apply_batch(s: &mut MemState, script: &str) -> Result<(), String> {
        for line in script.lines() {
            let (verb, rest) = line.split_once(' ').unwrap_or((line, ""));
            let (key, val) = match rest.split_once('=') {
                Some((k, v)) => (k.to_owned(), v.trim_matches('\'').to_owned()),
                None => (rest.to_owned(), String::new()),
            };
            match verb {
                "set" => {
                    let section = uci_key_depth(&key) == 2;
                    s.uci.insert(key, (section, vec![val]));
                }
                "add_list" => s.uci.entry(key).or_insert((false, Vec::new())).1.push(val),
                "delete" => {
                    let prefix = format!("{key}.");
                    s.uci.retain(|k, _| k != &key && !k.starts_with(&prefix));
                }
                "commit" | "" => {}
                other => return Err(format!("uci batch: unknown verb {other}")),
            }
        }
        Ok(())
    }

    fn exec(s: &mut MemState, argv: &[&str], stdin: Option<&str>) -> Result<String, String> {
        match argv {
            ["uci", "-q", "show", cfg] => Ok(Self::render_uci(s, cfg)),
            ["uci", "-q", "get", key] => s
                .uci
                .get(*key)
                .map(|(_, t)| t.join(" "))
                .ok_or_else(|| "not found".to_owned()),
            ["uci", "batch"] => Self::apply_batch(s, stdin.unwrap_or("")).map(|()| String::new()),
            ["uci", "commit", _] | ["fw4", ..] => Ok(String::new()),
            ["ip", "-V"] => s
                .files
                .contains_key("/usr/libexec/ip-full")
                .then(|| "ip utility, iproute2-6.11.0".to_owned())
                .ok_or_else(|| "BusyBox".to_owned()),
            ["apk" | "opkg", "update"] => {
                if s.offline {
                    Err("network unreachable".to_owned())
                } else {
                    Ok(String::new())
                }
            }
            ["apk", "add", pkgs @ ..] | ["opkg", "install", pkgs @ ..] => {
                if s.offline {
                    return Err("network unreachable".to_owned());
                }
                let kernel = s
                    .files
                    .get("/proc/sys/kernel/osrelease")
                    .cloned()
                    .unwrap_or_default();
                for p in pkgs {
                    if let Some((_, m)) = PKG_MODULES.iter().find(|(name, _)| name == p) {
                        s.files.insert(
                            format!("/lib/modules/{}/{m}.ko", kernel.trim()),
                            String::new(),
                        );
                        if *m == "tcp_bbr" {
                            // Like the real package: ships 12-tcp-bbr.conf and applies it.
                            s.files.insert(
                                "/proc/sys/net/ipv4/tcp_congestion_control".to_owned(),
                                "bbr\n".to_owned(),
                            );
                        }
                    } else if *p == "ip-full" {
                        s.files
                            .insert("/usr/libexec/ip-full".to_owned(), String::new());
                    }
                }
                Ok(String::new())
            }
            [script, action] if script.starts_with("/etc/init.d/") => {
                let name = script.trim_start_matches("/etc/init.d/").to_owned();
                if !s.files.contains_key(*script) {
                    return Err(format!("{script}: not found"));
                }
                match *action {
                    "running" => s.running.contains(&name).then(String::new).ok_or_default(),
                    "enable" => {
                        s.enabled.insert(name);
                        Ok(String::new())
                    }
                    "disable" => {
                        s.enabled.remove(&name);
                        Ok(String::new())
                    }
                    "stop" => {
                        s.running.remove(&name);
                        Ok(String::new())
                    }
                    "start" | "restart" => {
                        s.running.insert(name);
                        Ok(String::new())
                    }
                    _ => Ok(String::new()),
                }
            }
            _ => Err(format!("unsupported: {}", argv.join(" "))),
        }
    }

    /// Commands run so far (test assertions).
    pub fn commands(&self) -> Vec<String> {
        self.with(|s| s.commands.clone())
    }
}

trait OkOrDefault {
    fn ok_or_default(self) -> Result<String, String>;
}

impl OkOrDefault for Option<String> {
    fn ok_or_default(self) -> Result<String, String> {
        self.ok_or_else(|| "not running".to_owned())
    }
}

/// `system.ntp` → 2, `system.@system[0].zonename` → 3 (dots inside `[…]` never occur).
fn uci_key_depth(key: &str) -> usize {
    key.split('.').count()
}

impl TuneHost for MemoryHost {
    fn read(&self, path: &str) -> Option<String> {
        self.with(|s| s.files.get(path).cloned())
    }

    fn exists(&self, path: &str) -> bool {
        self.with(|s| {
            s.files.contains_key(path) || s.files.keys().any(|k| k.starts_with(&format!("{path}/")))
        })
    }

    fn list_dir(&self, dir: &str) -> Vec<String> {
        self.with(|s| {
            if dir == "/etc/rc.d" {
                return s.enabled.iter().map(|n| format!("S90{n}")).collect();
            }
            let prefix = format!("{dir}/");
            s.files
                .keys()
                .filter_map(|k| k.strip_prefix(&prefix))
                .filter(|r| !r.contains('/'))
                .map(str::to_owned)
                .collect()
        })
    }

    fn run(
        &self,
        argv: &[&str],
        stdin: Option<&str>,
        _timeout_secs: u64,
    ) -> Result<String, String> {
        self.with(|s| {
            s.commands.push(argv.join(" "));
            Self::exec(s, argv, stdin)
        })
    }

    fn write(&self, path: &str, contents: &str) -> Result<(), String> {
        self.with(|s| s.files.insert(path.to_owned(), contents.to_owned()));
        Ok(())
    }

    fn remove(&self, path: &str) -> Result<(), String> {
        self.with(|s| s.files.remove(path));
        Ok(())
    }

    fn now(&self) -> i64 {
        self.with(|s| s.now)
    }
}

/// Process-wide simulated router for the `WebUI` demo (`laved demo`).
pub fn demo_host() -> &'static MemoryHost {
    static DEMO: std::sync::OnceLock<MemoryHost> = std::sync::OnceLock::new();
    DEMO.get_or_init(MemoryHost::fresh_openwrt)
}

#[cfg(test)]
mod tests;
