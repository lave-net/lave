//! New installs are secure by default (random `api_secret`, LAN-only service ports) while
//! upgrades leave every existing UCI value untouched.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use lave_openwrt::config::{ProxyMode, RouterConfig, local_api_secret};
use lave_openwrt::nftables::{CnIpSets, generate_nftables_ruleset};

fn repo_file(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(rel)
}

fn read_repo(rel: &str) -> String {
    std::fs::read_to_string(repo_file(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn scratch(tag: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "lave-secure-defaults-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn chain<'a>(nft: &'a str, name: &str) -> Option<&'a str> {
    nft.split(&format!("chain {name} {{"))
        .nth(1)
        .and_then(|c| c.split("\n    }").next())
}

#[test]
fn lan_only_ports_guard_is_rendered_only_when_enabled() {
    let off = generate_nftables_ruleset(&RouterConfig::default(), &CnIpSets::default());
    assert!(
        !off.contains("lan_only_ports"),
        "configs without the option keep today's ruleset"
    );

    for proxy_mode in [
        ProxyMode::Tproxy,
        ProxyMode::Tun,
        ProxyMode::Redirect,
        ProxyMode::Mixed,
    ] {
        let cfg = RouterConfig {
            proxy_mode,
            lan_only_ports: true,
            mixed_listen: "0.0.0.0:7898".to_owned(),
            api_listen: "0.0.0.0:9091".to_owned(),
            lan_interfaces: vec!["br-lan".to_owned(), "lo".to_owned(), "br-guest".to_owned()],
            ..RouterConfig::default()
        };
        let nft = generate_nftables_ruleset(&cfg, &CnIpSets::default());
        let guard = chain(&nft, "lan_only_ports").expect("guard chain rendered");
        assert!(guard.contains("type filter hook input priority filter - 5; policy accept;"));
        assert!(
            guard.contains("iifname { \"lo\", \"br-lan\", \"br-guest\" } return"),
            "{proxy_mode:?}: loopback and every LAN pass, `lo` listed once:\n{guard}"
        );
        assert!(guard.contains("meta l4proto { tcp, udp } th dport @local_service_ports drop"));
        assert!(
            !guard.contains("accept\n") && !guard.trim_end().ends_with("accept"),
            "the guard only drops; fw4 keeps deciding everything else"
        );
        // Mixed, API, DNS, TPROXY and redirect ports are all covered, set declared first.
        let ports = nft
            .split("set local_service_ports {")
            .nth(1)
            .and_then(|s| s.split('}').next())
            .expect("local_service_ports set");
        for port in ["7898", "9091", "7853", "7895", "7896"] {
            assert!(ports.contains(port), "{port} missing from {ports}");
        }
        assert!(
            nft.find("set local_service_ports {") < nft.find("chain lan_only_ports {"),
            "set must be declared before the chain uses it"
        );
    }

    // No valid LAN interface: nothing to anchor the guard on, so it is not emitted.
    let bare = RouterConfig {
        lan_only_ports: true,
        lan_interfaces: vec!["bad name".to_owned()],
        ..RouterConfig::default()
    };
    assert!(!generate_nftables_ruleset(&bare, &CnIpSets::default()).contains("lan_only_ports"));
}

#[test]
fn runtime_json_without_the_option_keeps_the_guard_off() {
    // runtime.json rendered for an upgraded install whose UCI lacks the option (or by an older
    // init script) must behave exactly as before.
    let cfg: RouterConfig =
        serde_json::from_str(r#"{"mixedListen":"0.0.0.0:7898","apiListen":"0.0.0.0:9091"}"#)
            .unwrap();
    assert!(!cfg.lan_only_ports);
    assert!(!RouterConfig::default().lan_only_ports);
    let on: RouterConfig = serde_json::from_str(r#"{"lanOnlyPorts":true}"#).unwrap();
    assert!(on.lan_only_ports);
}

#[test]
fn shipped_files_make_only_new_installs_secure() {
    let uci = read_repo("OpenWrt/lave/files/etc/config/lave");
    assert!(
        !uci.contains("option api_secret"),
        "a fresh config must leave api_secret absent so first-install defaults fill it"
    );
    assert!(uci.contains("option lan_only_ports '1'"));
    assert!(
        uci.contains("option api_listen '127.0.0.1:9090'"),
        "API stays loopback-only"
    );

    let init = read_repo("OpenWrt/lave/files/etc/init.d/lave");
    assert!(init.contains("config_get lan_only_ports main lan_only_ports \"0\""));
    assert!(init.contains("\"lanOnlyPorts\": $(bool_json \"$lan_only_ports\")"));
    assert!(
        init.contains("$api_secret|$lan_only_ports|"),
        "toggling the guard must respawn (and re-apply the firewall)"
    );
    assert!(init.contains("config_get api_listen main api_listen \"127.0.0.1:9090\""));

    let makefile = read_repo("OpenWrt/lave/Makefile");
    assert!(makefile.contains("./files/etc/uci-defaults/99-lave $(1)/etc/uci-defaults/99-lave"));

    let installer = read_repo("OpenWrt/scripts/install-to-router.sh");
    assert!(installer.contains("PKG_UPGRADE=\"$UPGRADE\" sh /etc/uci-defaults/99-lave"));
}

#[test]
fn local_api_secret_reads_the_runtime_config_only() {
    let dir = scratch("runtime");
    let path = dir.join("runtime.json");
    assert_eq!(local_api_secret(&path), None, "missing file");
    std::fs::write(&path, r#"{"apiSecret":""}"#).unwrap();
    assert_eq!(local_api_secret(&path), None, "empty secret");
    let hex = lave_openwrt::api::generate_pair_secret().unwrap();
    std::fs::write(&path, serde_json::json!({ "apiSecret": hex }).to_string()).unwrap();
    assert_eq!(local_api_secret(&path).as_deref(), Some(hex.as_str()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gen_secret_prints_64_lowercase_hex_and_never_repeats() {
    let run = || {
        let out = Command::new(env!("CARGO_BIN_EXE_laved"))
            .arg("gen-secret")
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let (a, b) = (run(), run());
    for s in [&a, &b] {
        assert_eq!(s.len(), 64);
        assert!(
            s.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        );
    }
    assert_ne!(a, b);
}

// ---- /etc/uci-defaults/99-lave against a minimal `uci` stand-in ----

/// Enough of the `OpenWrt` `uci` tool (`-c dir`, `-q get`, `batch` set/commit) to drive the script;
/// every invocation is logged so tests can prove an upgrade never writes.
const FAKE_UCI: &str = r#"#!/bin/sh
dir=/etc/config
[ "$1" = -c ] && { dir="$2"; shift 2; }
[ "$1" = -q ] && shift
printf '%s\n' "$1" >> "$dir/uci.log"
conf="$dir/lave"
case "$1" in
get)
	[ -f "$conf" ] || exit 1
	case "$2" in
	lave.main) grep -q "^config lave 'main'" "$conf" ;;
	lave.main.*)
		opt="${2#lave.main.}"
		line="$(grep "^[[:space:]]*option $opt " "$conf")" || exit 1
		val="${line#*option $opt }"; val="${val#\'}"; val="${val%\'}"
		printf '%s\n' "$val" ;;
	*) exit 1 ;;
	esac ;;
batch)
	while IFS= read -r cmd; do
		case "$cmd" in
		"set lave.main."*)
			kv="${cmd#set lave.main.}"
			printf '\toption %s %s\n' "${kv%%=*}" "${kv#*=}" >> "$conf" ;;
		"commit lave") ;;
		*) exit 1 ;;
		esac
	done ;;
*) exit 1 ;;
esac
"#;

struct Sandbox {
    root: PathBuf,
    conf_dir: PathBuf,
    bin_dir: PathBuf,
}

impl Sandbox {
    fn new(tag: &str, config: &str, mode: u32) -> Self {
        let root = scratch(tag);
        let conf_dir = root.join("config");
        let bin_dir = root.join("bin");
        std::fs::create_dir_all(&conf_dir).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();
        let conf = conf_dir.join("lave");
        std::fs::write(&conf, config).unwrap();
        std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(mode)).unwrap();
        let uci = bin_dir.join("uci");
        std::fs::write(&uci, FAKE_UCI).unwrap();
        std::fs::set_permissions(&uci, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_laved"), bin_dir.join("laved")).unwrap();
        Self {
            root,
            conf_dir,
            bin_dir,
        }
    }

    fn run(&self, pkg_upgrade: Option<&str>) -> Output {
        let path = format!(
            "{}:{}",
            self.bin_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut cmd = Command::new("sh");
        cmd.arg(repo_file("OpenWrt/lave/files/etc/uci-defaults/99-lave"))
            .env("PATH", path)
            .env("UCI_CONFIG_DIR", &self.conf_dir)
            .env_remove("PKG_UPGRADE");
        if let Some(v) = pkg_upgrade {
            cmd.env("PKG_UPGRADE", v);
        }
        cmd.output().unwrap()
    }

    fn config(&self) -> String {
        std::fs::read_to_string(self.conf_dir.join("lave")).unwrap()
    }

    fn mode(&self) -> u32 {
        std::fs::metadata(self.conf_dir.join("lave"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    fn uci_writes(&self) -> usize {
        std::fs::read_to_string(self.conf_dir.join("uci.log"))
            .unwrap_or_default()
            .lines()
            .filter(|l| *l != "get")
            .count()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn first_install_generates_a_private_random_api_secret_once() {
    let shipped = read_repo("OpenWrt/lave/files/etc/config/lave");
    let sb = Sandbox::new("fresh", &shipped, 0o644);
    let out = sb.run(None);
    assert!(out.status.success(), "{out:?}");
    assert!(
        out.stdout.is_empty() && out.stderr.is_empty(),
        "the generated secret must never be printed"
    );

    let after = sb.config();
    let added = after
        .strip_prefix(shipped.as_str())
        .expect("other options untouched");
    let hex = added
        .strip_prefix("\toption api_secret '")
        .and_then(|s| s.strip_suffix("'\n"))
        .unwrap_or_else(|| panic!("unexpected addition {added:?}"));
    assert_eq!(hex.len(), 64);
    assert!(
        hex.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    );
    assert_eq!(
        sb.mode(),
        0o600,
        "the config holding the secret is root-only"
    );

    // Running again (e.g. a later boot) never rotates it.
    assert!(sb.run(None).status.success());
    assert_eq!(sb.config(), after);
}

#[test]
fn existing_values_are_never_overwritten() {
    // Configs from earlier releases carry `option api_secret ''`.
    let legacy = read_repo("OpenWrt/lave/files/etc/config/lave")
        .replace("\toption lan_only_ports '1'\n", "\toption api_secret ''\n");
    let sb = Sandbox::new("legacy-empty", &legacy, 0o644);
    assert!(sb.run(None).status.success());
    assert_eq!(sb.config(), legacy, "an empty secret is an existing value");
    assert_eq!(sb.mode(), 0o644);
    assert_eq!(sb.uci_writes(), 0);
}

#[test]
fn upgrade_keeps_production_values_exactly() {
    let hex = lave_openwrt::api::generate_pair_secret().unwrap();
    let production = format!(
        "\nconfig lave 'main'\n\toption enabled '1'\n\toption topology 'side_router'\n\
         \toption mixed_listen '0.0.0.0:7898'\n\toption api_listen '0.0.0.0:9091'\n\
         \toption api_secret '{hex}'\n\tlist lan_interface 'br-lan'\n"
    );
    let sb = Sandbox::new("upgrade", &production, 0o600);
    for pkg_upgrade in [Some("1"), None] {
        let out = sb.run(pkg_upgrade);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(sb.config(), production);
    }
    assert_eq!(sb.uci_writes(), 0);

    // Even a secret cleared through LuCI (option removed) stays cleared on an upgrade.
    let cleared = production.replace(&format!("\toption api_secret '{hex}'\n"), "");
    let sb = Sandbox::new("upgrade-cleared", &cleared, 0o600);
    assert!(sb.run(Some("1")).status.success());
    assert_eq!(sb.config(), cleared);
    assert_eq!(sb.uci_writes(), 0);
}

#[test]
fn a_bad_generator_leaves_the_config_alone_for_a_retry() {
    let shipped = read_repo("OpenWrt/lave/files/etc/config/lave");
    let sb = Sandbox::new("bad-gen", &shipped, 0o644);
    let fake = sb.bin_dir.join("laved");
    std::fs::remove_file(&fake).unwrap();
    std::fs::write(&fake, "#!/bin/sh\necho not-hex\n").unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = sb.run(None);
    assert!(
        !out.status.success(),
        "non-zero keeps the script queued for the next boot"
    );
    assert_eq!(sb.config(), shipped);
    assert_eq!(sb.uci_writes(), 0);
}

#[test]
fn check_config_tolerates_no_socket_mark_only_for_a_standalone_mixed_listener() {
    let dir = scratch("mixed-check");
    let path = dir.join("runtime.json");
    let base = serde_json::json!({
        "proxyMode": "mixed", "intercept": false, "proxyRouterSelf": false,
        "dnsMode": "disabled", "routingMark": 0
    });
    for (key, value, valid) in [
        ("routingMark", serde_json::json!(0), true),
        ("routingMark", serde_json::json!(0x162), true),
        ("routingMark", serde_json::json!(0x161), false),
        ("routingMark", serde_json::json!(0x10000), false),
        ("tproxyMark", serde_json::json!(0), false),
        ("tproxyMark", serde_json::json!(0x10001), false),
        ("routeTable", serde_json::json!(0), false),
        ("dnsMode", serde_json::json!("dnsmasq"), false),
        ("dnsMode", serde_json::json!("nft_hijack"), false),
        ("dnsMode", serde_json::json!("mosdns_coop"), false),
        ("intercept", serde_json::json!(true), false),
        ("proxyRouterSelf", serde_json::json!(true), false),
        ("tideCake", serde_json::json!(true), false),
        ("tideCakeIngress", serde_json::json!(true), false),
        ("proxyMode", serde_json::json!("redirect"), false),
        ("proxyMode", serde_json::json!("tproxy"), false),
        ("proxyMode", serde_json::json!("tun"), false),
    ] {
        let mut cfg = base.clone();
        cfg[key] = value;
        std::fs::write(&path, cfg.to_string()).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_laved"))
            .arg("check-config")
            .arg("--config")
            .arg(&path)
            .output()
            .unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(out.status.success(), valid, "{cfg} {doc}");
        assert_eq!(doc["ok"], valid);
        assert_eq!(doc["errors"].as_array().unwrap().is_empty(), valid);
        if valid && cfg["routingMark"] == 0 {
            assert!(
                doc["warnings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|w| w.as_str().is_some_and(|s| s.contains("SO_MARK")))
            );
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}
