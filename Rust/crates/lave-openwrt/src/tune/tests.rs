#![allow(clippy::assert_is_empty)]

use super::*;

fn item<'a>(r: &'a Report, id: &str) -> &'a Item {
    r.items.iter().find(|i| i.id == id).expect(id)
}

fn status(r: &Report, id: &str) -> Status {
    item(r, id).status
}

fn results(job: &Job) -> BTreeMap<String, bool> {
    job.results.iter().map(|r| (r.id.clone(), r.ok)).collect()
}

fn s(v: &str) -> String {
    v.to_owned()
}

/// A router that someone already tuned by hand (like the user's side router).
fn tuned() -> MemoryHost {
    MemoryHost::fresh_openwrt()
        .file("/lib/modules/6.12.60/nft_tproxy.ko", "")
        .file("/lib/modules/6.12.60/nft_socket.ko", "")
        .file("/lib/modules/6.12.60/tun.ko", "")
        .file("/usr/libexec/ip-full", "")
        .file("/proc/sys/net/netfilter/nf_conntrack_max", "131072\n")
        .file("/proc/sys/net/core/rmem_max", "16777216\n")
        .file("/proc/sys/net/core/wmem_max", "16777216\n")
        .file("/proc/sys/net/ipv4/tcp_rmem", "4096\t131072\t16777216\n")
        .file("/proc/sys/net/ipv4/tcp_wmem", "4096\t65536\t16777216\n")
        .file("/proc/sys/net/ipv4/tcp_slow_start_after_idle", "0\n")
        .file("/proc/sys/net/ipv4/tcp_mtu_probing", "1\n")
        .file("/proc/sys/net/ipv4/tcp_congestion_control", "bbr\n")
        .uci("system.@system[0].zonename", &["Asia/Shanghai"])
        .uci("system.@system[0].timezone", &["CST-8"])
        .uci("system.ntp.server", &["10.0.0.1", "ntp.aliyun.com"])
        .uci("lave.main.max_connections", &["4096"])
        .uci("lave.main.max_udp_sessions", &["2048"])
        .service("openclash", false, false)
}

#[test]
fn parses_uci_show_quoting_lists_and_sections() {
    let u = Uci::parse(
        "system.ntp=timeserver\nsystem.ntp.server='a' 'b c'\nx.@y[0].z='it'\\''s'\nx.@y[0]=y\n",
    );
    assert_eq!(u.list("system.ntp.server"), ["a", "b c"]);
    assert_eq!(u.get("x.@y[0].z"), Some("it's"));
    assert_eq!(
        u.sections_of("timeserver").collect::<Vec<_>>(),
        ["system.ntp"]
    );
    assert_eq!(u.value("missing.k.v", false), UciValue::Absent);
    assert_eq!(
        u.value("system.ntp.server", false),
        UciValue::Option(s("a"))
    );
}

#[test]
fn fresh_openwrt_report_is_read_only_and_lists_the_usual_defaults() {
    let host = MemoryHost::fresh_openwrt();
    let r = check(&host).unwrap();
    assert_eq!(status(&r, "deps"), Status::Problem);
    assert!(
        item(&r, "deps")
            .fix
            .as_deref()
            .unwrap()
            .contains("kmod-nft-tproxy kmod-nft-socket kmod-tun ip-full"),
        "{:?}",
        item(&r, "deps")
    );
    assert_eq!(status(&r, "conflicts"), Status::Ok);
    assert_eq!(status(&r, "autostart"), Status::Ok);
    assert_eq!(status(&r, "clock"), Status::Suggest);
    assert_eq!(status(&r, "timezone"), Status::Suggest);
    assert_eq!(status(&r, "sysctl"), Status::Suggest);
    assert_eq!(status(&r, "bbr"), Status::Suggest);
    assert_eq!(status(&r, "capacity"), Status::Suggest);
    assert_eq!(status(&r, "flow_offload"), Status::Ok);
    assert_eq!(status(&r, "dns_upstream"), Status::Ok);
    assert_eq!(
        r.one_click,
        ["deps", "clock", "timezone", "sysctl", "bbr", "capacity"]
    );
    assert_eq!((r.problems, r.suggestions), (1, 5));
    assert!(item(&r, "deps").restarts_lave && item(&r, "deps").needs_network);
    let sysctl_fix = item(&r, "sysctl").fix.clone().unwrap();
    assert!(
        sysctl_fix.contains("连接跟踪上限 16384 → 131072"),
        "{sysctl_fix}"
    );
    assert!(
        sysctl_fix.contains("TCP 缓冲上限 6 MiB → 16 MiB"),
        "{sysctl_fix}"
    );
    // Nothing but reads.
    for c in host.commands() {
        assert!(
            c.starts_with("uci -q show") || c.ends_with(" running") || c == "ip -V",
            "unexpected command during check: {c}"
        );
    }
}

#[test]
fn one_click_makes_everything_optimal_and_undo_restores_the_original() {
    let host = MemoryHost::fresh_openwrt();
    let before = host.with(|s| s.clone());
    let mut steps = Vec::new();
    let job = apply(&host, &[], &mut |j| steps.push(j.step.clone()));
    assert!(job.all_ok(), "{job:#?}");
    assert_eq!(job.results.len(), 6);
    assert!(steps.iter().any(|s| s.contains("安装 kmod-nft-tproxy")));

    let r = check(&host).unwrap();
    for i in &r.items {
        assert_eq!(
            i.status,
            Status::Ok,
            "{} still {:?}: {}",
            i.id,
            i.status,
            i.detail
        );
    }
    let conf = host.read(SYSCTL_PATH).unwrap();
    assert!(
        conf.contains("net.netfilter.nf_conntrack_max=131072"),
        "{conf}"
    );
    assert!(
        conf.contains("net.ipv4.tcp_rmem=4096 131072 16777216"),
        "{conf}"
    );
    assert!(
        conf.contains("net.ipv4.tcp_wmem=4096 16384 16777216"),
        "{conf}"
    );
    assert_eq!(
        host.read("/proc/sys/net/netfilter/nf_conntrack_max")
            .unwrap(),
        "131072"
    );

    let cmds = host.commands();
    assert_eq!(cmds.iter().filter(|c| *c == "apk update").count(), 1);
    assert_eq!(cmds.iter().filter(|c| c.starts_with("apk add")).count(), 2);
    // Modules arrived → a full restart (reload would only SIGHUP and keep the old firewall).
    assert!(cmds.contains(&s("/etc/init.d/lave restart")));
    assert!(!cmds.contains(&s("/etc/init.d/lave reload")));
    let pos = |c: &str| cmds.iter().position(|x| x == c).unwrap_or(usize::MAX);
    assert!(pos("/etc/init.d/system reload") < pos("/etc/init.d/sysntpd restart"));
    assert!(pos("/etc/init.d/sysntpd restart") < pos("/etc/init.d/cron restart"));
    assert!(pos("/etc/init.d/cron restart") < pos("/etc/init.d/lave restart"));
    // Installs are not undoable, so `deps` is not listed; the rest in execution order.
    assert_eq!(
        r.undo.unwrap().items,
        [
            "系统时间与校时",
            "时区",
            "内核网络参数",
            "连接容量与内存档位"
        ]
    );

    let job = undo(&host, &mut |_| {});
    assert!(job.all_ok(), "{job:#?}");
    let after = host.with(|s| s.clone());
    assert_eq!(after.uci, before.uci);
    assert_eq!(after.enabled, before.enabled);
    for (path, original) in &before.files {
        // kmod-tcp-bbr stays installed and keeps BBR as the system default — packages are
        // never removed by undo.
        if path.starts_with("/proc/sys/net/") && !path.ends_with("tcp_congestion_control") {
            let norm = |v: &str| v.split_whitespace().collect::<Vec<_>>().join(" ");
            assert_eq!(norm(&after.files[path]), norm(original), "{path}");
        }
    }
    assert!(host.read(SYSCTL_PATH).is_none());
    assert!(host.read(UNDO_PATH).is_none());
    // Packages stay installed; everything else is back to a suggestion.
    let r = check(&host).unwrap();
    assert_eq!(status(&r, "deps"), Status::Ok);
    assert_eq!(status(&r, "timezone"), Status::Suggest);
    assert!(r.undo.is_none());
}

#[test]
fn an_already_tuned_router_gets_no_changes() {
    let host = tuned();
    let r = check(&host).unwrap();
    for i in &r.items {
        assert_eq!(i.status, Status::Ok, "{}: {}", i.id, i.detail);
    }
    assert!(r.one_click.is_empty());
    let job = apply(&host, &[], &mut |_| {});
    assert_eq!(job.step, "已经是最优，没有需要改的");
    assert!(job.results.is_empty());
    assert!(host.read(UNDO_PATH).is_none());
    assert!(
        host.commands()
            .iter()
            .all(|c| c.starts_with("uci -q show") || c.ends_with(" running") || c == "ip -V")
    );
}

#[test]
fn other_proxy_plugins_are_stopped_only_when_lave_is_on_and_undo_brings_them_back() {
    let host = tuned()
        .service("openclash", true, true)
        .service("passwall", true, false);
    let r = check(&host).unwrap();
    let it = item(&r, "conflicts");
    assert_eq!(it.status, Status::Problem);
    assert!(it.auto && it.restarts_lave);
    assert!(it.detail.contains("OpenClash 正在运行") && it.detail.contains("PassWall 会开机自启"));

    let job = apply(&host, &[], &mut |_| {});
    assert!(job.all_ok(), "{job:#?}");
    host.with(|s| {
        assert!(!s.running.contains("openclash") && !s.enabled.contains("openclash"));
        assert!(!s.enabled.contains("passwall"));
    });
    assert!(host.commands().contains(&s("/etc/init.d/lave restart")));

    assert!(undo(&host, &mut |_| {}).all_ok());
    host.with(|s| {
        assert!(s.running.contains("openclash") && s.enabled.contains("openclash"));
        assert!(s.enabled.contains("passwall") && !s.running.contains("passwall"));
    });

    // Lave still off: stopping OpenClash would leave the LAN without a proxy → manual only.
    let off = tuned()
        .service("openclash", true, true)
        .uci("lave.main.enabled", &["0"]);
    let r = check(&off).unwrap();
    assert_eq!(status(&r, "conflicts"), Status::Suggest);
    assert!(!item(&r, "conflicts").auto);
    assert!(r.one_click.is_empty());
}

#[test]
fn offline_install_fails_cleanly_while_other_items_still_apply() {
    let host = MemoryHost::fresh_openwrt();
    host.with(|s| s.offline = true);
    let job = apply(&host, &[], &mut |_| {});
    assert_eq!(job.state, "done");
    assert!(!job.all_ok());
    let res = results(&job);
    assert!(!res["deps"] && !res["bbr"]);
    assert!(res["timezone"] && res["sysctl"] && res["capacity"] && res["clock"]);
    let deps = job.results.iter().find(|r| r.id == "deps").unwrap();
    assert!(deps.message.contains("更新软件源失败"), "{}", deps.message);
    let cmds = host.commands();
    // Nothing new to load → Lave only needs the seamless reload for its own options.
    assert!(cmds.contains(&s("/etc/init.d/lave reload")));
    assert!(!cmds.contains(&s("/etc/init.d/lave restart")));
    assert_eq!(
        host.read("/proc/sys/net/ipv4/tcp_congestion_control")
            .unwrap(),
        "cubic\n"
    );
}

#[test]
fn dns_upstreams_are_a_manual_fix_that_keeps_domain_forwards() {
    let host = tuned().uci(
        "dhcp.@dnsmasq[0].server",
        &["/lan/192.168.1.2", "8.8.8.8", "127.0.0.1#7853"],
    );
    let r = check(&host).unwrap();
    let it = item(&r, "dns_upstream");
    assert_eq!(it.status, Status::Suggest);
    assert!(!it.auto);
    assert!(it.detail.contains("8.8.8.8") && !it.detail.contains("#7853"));
    assert!(r.one_click.is_empty());

    let job = apply(&host, &[s("dns_upstream")], &mut |_| {});
    assert!(job.all_ok(), "{job:#?}");
    assert_eq!(
        host.with(|s| s.uci["dhcp.@dnsmasq[0].server"].1.clone()),
        ["/lan/192.168.1.2", "127.0.0.1#7853"]
    );
    assert!(host.commands().contains(&s("/etc/init.d/dnsmasq restart")));
    assert!(undo(&host, &mut |_| {}).all_ok());
    assert_eq!(
        host.with(|s| s.uci["dhcp.@dnsmasq[0].server"].1.clone()),
        ["/lan/192.168.1.2", "8.8.8.8", "127.0.0.1#7853"]
    );
}

#[test]
fn sysctl_never_lowers_a_bigger_value() {
    let host = tuned()
        .file("/proc/sys/net/netfilter/nf_conntrack_max", "262144\n")
        .file("/proc/sys/net/ipv4/tcp_rmem", "4096\t131072\t33554432\n")
        .file("/proc/sys/net/ipv4/tcp_wmem", "4096\t65536\t4194304\n");
    let r = check(&host).unwrap();
    let it = item(&r, "sysctl");
    assert_eq!(it.status, Status::Suggest);
    let Step::Sysctl(pairs) = &it.plan[0] else {
        panic!()
    };
    assert_eq!(pairs.len(), 1, "{pairs:?}");
    assert_eq!(pairs[0], ("net.ipv4.tcp_wmem", s("4096 65536 16777216")));
}

#[test]
fn conntrack_nearly_full_is_a_problem() {
    let host = tuned().file("/proc/sys/net/netfilter/nf_conntrack_count", "120000\n");
    let r = check(&host).unwrap();
    assert_eq!(status(&r, "sysctl"), Status::Problem);
    assert!(item(&r, "sysctl").detail.contains("91%"));
}

#[test]
fn capacity_follows_memory_size() {
    let small = MemoryHost::fresh_openwrt().file("/proc/meminfo", "MemTotal: 245000 kB\n");
    let r = check(&small).unwrap();
    let fix = item(&r, "capacity").fix.clone().unwrap();
    assert!(fix.contains("开启低内存模式"), "{fix}");
    assert!(
        fix.contains("2048 → 1024") && fix.contains("1024 → 512"),
        "{fix}"
    );
    // A 256 MiB router keeps the kernel's own buffer ceilings.
    let Step::Sysctl(pairs) = &item(&r, "sysctl").plan[0] else {
        panic!()
    };
    assert!(
        pairs
            .iter()
            .any(|p| p == &("net.netfilter.nf_conntrack_max", s("32768")))
    );
    assert!(pairs.iter().any(|p| p.0 == "net.core.rmem_max"));

    let big_but_low = tuned().uci("lave.main.low_memory", &["1"]);
    let r = check(&big_but_low).unwrap();
    assert!(
        item(&r, "capacity")
            .fix
            .as_deref()
            .unwrap()
            .contains("关闭低内存模式")
    );
}

#[test]
fn a_clock_in_the_past_is_a_problem_and_triggers_a_resync() {
    let host = tuned().with_now(0);
    let r = check(&host).unwrap();
    let it = item(&r, "clock");
    assert_eq!(it.status, Status::Problem);
    assert!(it.detail.contains("1970-01-01 08:00"), "{}", it.detail);
    assert_eq!(it.fix.as_deref(), Some("立即重新校时"));
    assert!(apply(&host, &[s("clock")], &mut |_| {}).all_ok());
    assert!(host.commands().contains(&s("/etc/init.d/sysntpd restart")));
    // Nothing was changed, so there is nothing to undo.
    assert!(host.read(UNDO_PATH).is_none());
}

#[test]
fn missing_ntp_section_is_created_and_removed_again_on_undo() {
    let host = tuned();
    host.with(|s| s.uci.retain(|k, _| !k.starts_with("system.ntp")));
    let r = check(&host).unwrap();
    assert_eq!(status(&r, "clock"), Status::Problem);
    assert!(apply(&host, &[s("clock")], &mut |_| {}).all_ok());
    host.with(|s| {
        assert_eq!(s.uci["system.ntp"], (true, vec![s_("timeserver")]));
        assert_eq!(s.uci["system.ntp.enabled"].1, ["1"]);
        assert_eq!(s.uci["system.ntp.server"].1.len(), 4);
    });
    assert!(undo(&host, &mut |_| {}).all_ok());
    host.with(|s| assert!(!s.uci.keys().any(|k| k.starts_with("system.ntp"))));
}

fn s_(v: &str) -> String {
    v.to_owned()
}

#[test]
fn flow_offloading_only_matters_with_cake() {
    let host = tuned().uci("firewall.@defaults[0].flow_offloading", &["1"]);
    assert_eq!(status(&check(&host).unwrap(), "flow_offload"), Status::Ok);
    let host = host.uci("lave.main.tide_cake", &["1"]);
    let r = check(&host).unwrap();
    assert_eq!(status(&r, "flow_offload"), Status::Problem);
    assert!(apply(&host, &[], &mut |_| {}).all_ok());
    assert_eq!(
        host.with(|s| s.uci["firewall.@defaults[0].flow_offloading"].1.clone()),
        ["0"]
    );
    assert!(host.commands().contains(&s("fw4 -q reload")));
}

#[test]
fn undo_keeps_the_value_from_before_the_first_optimisation() {
    let host = tuned().uci("lave.main.max_connections", &["2048"]);
    assert!(apply(&host, &[s("capacity")], &mut |_| {}).all_ok());
    // The user lowers it again by hand and optimises once more.
    let host = host.uci("lave.main.max_connections", &["1000"]);
    assert!(apply(&host, &[s("capacity")], &mut |_| {}).all_ok());
    assert!(undo(&host, &mut |_| {}).all_ok());
    assert_eq!(
        host.with(|s| s.uci["lave.main.max_connections"].1.clone()),
        ["2048"]
    );
}

#[test]
fn undo_without_a_log_fails_politely() {
    let job = undo(&MemoryHost::fresh_openwrt(), &mut |_| {});
    assert_eq!(job.state, "failed");
    assert_eq!(job.step, "没有可以撤销的优化记录");
}

#[test]
fn not_openwrt_is_reported_not_guessed() {
    let host = MemoryHost::default();
    assert!(check(&host).is_err());
    assert_eq!(apply(&host, &[], &mut |_| {}).state, "failed");
}

#[test]
fn uci_writes_refuse_quotes_and_newlines() {
    let host = MemoryHost::fresh_openwrt();
    assert!(write_uci(&host, "lave.main.x", &UciValue::Option(s("a'b"))).is_err());
    assert!(
        write_uci(
            &host,
            "lave.main.x",
            &UciValue::List(vec![s("ok"), s("a\nb")])
        )
        .is_err()
    );
}

#[test]
fn a_vanished_worker_is_reported_as_failed() {
    let host = MemoryHost::fresh_openwrt();
    let mut job = Job::start("apply", 1);
    job.pid = 424_242;
    write_job(&host, &job);
    let live = live_job(&host).unwrap();
    assert_eq!(live.state, "failed");
    assert!(live.step.contains("意外中止"));
}

#[test]
fn sysctl_conf_merge_keeps_other_keys() {
    let merged = merge_sysctl_conf(
        Some("# old\nnet.core.rmem_max=1\nvm.swappiness = 10\n"),
        &[("net.core.rmem_max", s("16777216"))],
    );
    assert!(merged.contains("net.core.rmem_max=16777216"));
    assert!(merged.contains("vm.swappiness=10"));
    assert!(!merged.contains("# old"));
}

#[test]
fn beijing_time_formatting() {
    assert_eq!(format_utc8(0), "1970-01-01 08:00");
    assert_eq!(format_utc8(MIN_SANE_UNIX), "2026-01-01 08:00");
    assert_eq!(format_utc8(1_796_000_000), "2026-11-30 08:53");
}

#[test]
fn report_json_shape_matches_the_ui() {
    let v = serde_json::to_value(check(&MemoryHost::fresh_openwrt()).unwrap()).unwrap();
    assert_eq!(v["items"][0]["id"], "deps");
    assert_eq!(v["items"][0]["status"], "problem");
    assert_eq!(v["items"][0]["restartsLave"], true);
    assert!(v["items"][9].get("fix").is_none());
    assert_eq!(v["oneClick"][0], "deps");
    assert_eq!(v["host"]["memMib"], 988);
    assert_eq!(v["host"]["packageManager"], "apk");
    assert!(v.get("undo").is_some());
}

#[test]
fn bbr_installs_the_module_or_scopes_it_to_lave() {
    // No module: installing kmod-tcp-bbr switches the system default, no Lave restart.
    let r = check(&MemoryHost::fresh_openwrt()).unwrap();
    let it = item(&r, "bbr");
    assert!(it.fix.as_deref().unwrap().contains("安装 kmod-tcp-bbr"));
    assert!(it.needs_network && !it.restarts_lave);
    // Module present, system default kept on cubic: only Lave's upstream sockets.
    let host = tuned()
        .file("/proc/sys/net/ipv4/tcp_congestion_control", "cubic\n")
        .file(
            "/proc/sys/net/ipv4/tcp_available_congestion_control",
            "reno cubic bbr\n",
        );
    let r = check(&host).unwrap();
    let it = item(&r, "bbr");
    assert_eq!(
        it.fix.as_deref(),
        Some("只让代理出站连接改用 BBR（不改系统默认）")
    );
    assert!(it.restarts_lave && !it.needs_network);
    assert!(apply(&host, &[s("bbr")], &mut |_| {}).all_ok());
    assert_eq!(host.with(|s| s.uci["lave.main.tide_bbr"].1.clone()), ["1"]);
    assert_eq!(status(&check(&host).unwrap(), "bbr"), Status::Ok);
}
