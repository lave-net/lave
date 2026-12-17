'use strict';
'require view';
'require form';
'require ui';
'require tools.widgets as widgets';
'require lave.api as wl';

return view.extend({
	load: function() {
		wl.ensureStylesheet();
		return Promise.all([
			wl.status().catch(function() { return {}; }),
			wl.get('/api/v1/telemetry').catch(function() { return null; })
		]);
	},

	render: function(loaded) {
		var self = this, st = (loaded && loaded[0]) || {}, tel = (loaded && loaded[1]) || null, m, s, o;

		m = new form.Map('lave', '设置',
			'仅保留常用选项；私网、Docker / Tailscale 绕过与独立防火墙表（table inet lave）由服务自动托管，绝不改动系统 fw4 链。');

		s = m.section(form.NamedSection, 'main', 'lave');
		s.anonymous = true;
		s.addremove = false;

		s.tab('general', '基本');
		s.tab('acl', '设备分流');
		s.tab('qos', '负载守护');
		s.tab('advanced', '高级');

		o = s.taboption('general', form.Flag, 'enabled', '启用 Lave');
		o.rmempty = false;

		o = s.taboption('general', form.ListValue, 'proxy_mode', '透明代理模式');
		o.value('tproxy', 'TPROXY（推荐 · TCP + UDP）');
		o.value('tun', 'TUN（smoltcp 虚拟网卡）');
		o.value('redirect', 'Redirect（兼容旧内核 · 仅 TCP）');
		o.value('mixed', 'Mixed（仅显式代理端口，不接管防火墙）');
		o.default = 'tproxy';

		o = s.taboption('general', form.ListValue, 'topology', '路由拓扑');
		o.value('main_router', '主路由');
		o.value('side_router', '旁路由（自动 LAN 伪装消除断流）');
		o.default = 'main_router';

		o = s.taboption('general', form.ListValue, 'dns_mode', 'DNS 协同');
		o.value('dnsmasq', 'dnsmasq 自动接管与还原（推荐）');
		o.value('nft_hijack', 'nftables 劫持 53 端口');
		o.value('mosdns_coop', 'MosDNS 协同（零环路）');
		o.value('disabled', '关闭内置 DNS');
		o.default = 'dnsmasq';

		o = s.taboption('general', form.ListValue, 'ipv6_mode', 'IPv6 策略');
		o.value('filter_aaaa', '过滤 AAAA（防泄漏推荐）');
		o.value('dual_stack', 'IPv4 + IPv6 双栈代理');
		o.value('off', '仅 IPv4');
		o.default = 'filter_aaaa';

		o = s.taboption('general', form.Flag, 'tide_smart_route', '启用静默智能选路（url-test 组）',
			'仅接管 url-test 自动测速组（绝不改动 select 手选组）：以无握手首字节时延与 >1 MiB 吞吐持续学习 24 小时规律，保持 (设备, 站点) 10 分钟粘性、AI/@sticky 零探索，满载时跨设备自动分流。');
		o.default = '0';

		o = s.taboption('acl', form.ListValue, 'acl_mode', '局域网设备分流');
		o.value('all', '代理全部局域网设备');
		o.value('blocklist', '黑名单：列表内设备直连（如 NAS / 游戏主机）');
		o.value('allowlist', '白名单：仅列表内设备走代理');
		o.default = 'all';

		o = s.taboption('acl', form.DynamicList, 'acl_ip', '设备 IP / CIDR');
		o.datatype = 'cidr';
		o.placeholder = '例如 192.168.1.50';
		o.depends('acl_mode', 'blocklist');
		o.depends('acl_mode', 'allowlist');

		o = s.taboption('acl', form.DynamicList, 'acl_mac', '设备 MAC 地址');
		o.datatype = 'macaddr';
		o.placeholder = '例如 aa:bb:cc:dd:ee:ff';
		o.depends('acl_mode', 'blocklist');
		o.depends('acl_mode', 'allowlist');

		o = s.taboption('acl', widgets.DeviceSelect, 'lan_interface', '接管的局域网接口',
			'仅拦截从这些接口进入的流量（默认 br-lan）；访客网络等其他局域网需在此添加。');
		o.multiple = true;
		o.noaliases = true;
		o.default = 'br-lan';

		o = s.taboption('acl', form.Flag, 'common_ports_only', '仅代理常用端口', '防 BT / PT 高位端口洪泛');
		o.default = '0';

		o = s.taboption('qos', form.Flag, 'tide_cake', '启用上行 CAKE 负载守护',
			'在 WAN 出口挂载 CAKE（diffserv4 nat ack-filter），结合代理 DSCP 分级与国内 DoT RTT 自适应控速，消除上行打满时的缓冲膨胀。');
		o.default = '0';

		o = s.taboption('qos', form.Value, 'tide_cake_up_mbps', '上行带宽容量（Mbps）',
			'留空表示自动取 7 天内持续 5 秒的最大上行速率；容量未知时不会猜值限速。');
		o.datatype = 'ufloat';
		o.placeholder = '留空自动（例如 50）';
		o.rmempty = true;
		o.depends('tide_cake', '1');

		o = s.taboption('qos', form.Flag, 'tide_cake_ingress', '启用下行 CAKE 整形（IFB + act_ctinfo）',
			'经 ifb4lave 从 conntrack 标记还原 DSCP 并执行下行整形。注意：与防火墙 fw4 flow offloading 互斥。');
		o.default = '0';

		o = s.taboption('qos', form.Value, 'tide_cake_down_mbps', '下行带宽容量（Mbps）',
			'留空表示自动取 7 天内持续 5 秒的最大下行速率；容量未知时不会猜值限速。');
		o.datatype = 'ufloat';
		o.placeholder = '留空自动（例如 300）';
		o.rmempty = true;
		o.depends('tide_cake_ingress', '1');

		o = s.taboption('advanced', form.Flag, 'proxy_router_self', '代理路由器自身流量');
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'bypass_cn_ip', '内核态绕过大陆 IP');
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'block_dot_853', '拦截 DoT（TCP 853）', '防止 Android 私人 DNS 绕过路由器');
		o.default = '1';

		o = s.taboption('advanced', form.Flag, 'wanfuse_dscp_bridge', '启用 WanFuse 旁路由 DSCP 联动',
			'新建代理连接默认使用主线路标记 AF31。主路由需开启 WanFuse DSCP 桥接。已建立的连接仍可由 CAKE 分级。');
		o.default = '0';

		o = s.taboption('advanced', form.Flag, 'low_memory', '低内存模式', '适合 256 MiB 及以下内存的路由器');
		o.default = '0';

		o = s.taboption('advanced', widgets.DeviceSelect, 'outbound_interface', '绑定出站 WAN 接口（可选）');
		o.noaliases = true;
		o.rmempty = true;

		o = s.taboption('advanced', form.Value, 'api_listen', '独立道岔面板监听',
			'默认 127.0.0.1:9090 仅经 LuCI 本机回环代理（推荐）；如需直连独立面板再改为 0.0.0.0:9090 并配置密钥。');
		o.default = '127.0.0.1:9090';

		o = s.taboption('advanced', form.Value, 'api_secret', 'API 访问密钥', '留空时仅允许通过局域网地址访问独立面板');
		o.password = true;

		o = s.taboption('advanced', form.Value, 'geoip_url', 'GeoIP 数据库地址', '用于大陆 IP 绕过与 GEOIP 规则；首次启动自动下载，之后每天 04:30 更新');
		o.placeholder = '.mmdb / .metadb / CIDR 列表';

		return m.render().then(function(mapEl) {
			var diag = self.renderDiagnostics(st || {});
			// Overview's "可优化" banner links here.
			if (window.location.hash === '#lave-tune')
				window.requestAnimationFrame(function() { diag.scrollIntoView({ block: 'start' }); });
			return E('div', {}, [ E('div', { 'class': 'wl-root' }, [ wl.tabBar('settings') ]), self.renderCakeStatus(tel), mapEl, diag ]);
		});
	},

	renderCakeStatus: function(tel) {
		var cake = tel && tel.ok ? tel.cake : null;
		if (!cake)
			return E('div');
		var fmtMbps = function(kbps) {
			return kbps == null ? '未整形' : ((Number(kbps) / 1000).toFixed(1) + ' Mbps');
		};
		var srcLabel = function(src) {
			return src === 'manual' ? '手填' : (src === 'auto_7d' ? '7 天自动观测' : '未知（暂不整形）');
		};
		var reasonLabel = function(active, enabled, reason) {
			if (!enabled) return '未启用';
			if (active) return '生效中';
			if (reason === 'capacity_unknown') return '容量未知 · 未整形';
			if (reason === 'missing_deps') return '缺少依赖包';
			if (reason === 'intercept_off') return '总开关已暂停';
			return reason || '待就绪';
		};
		var activeAny = !!(cake.egressActive || cake.ingressActive);
		var badgeCls = cake.flowOffloadingConflict || cake.warning ? 'reject' : (activeAny ? 'direct' : 'muted');
		var badgeText = activeAny ? '整形生效中' : ((cake.enabled || cake.ingressEnabled) ? '已开启 · 待容量' : '未启用');

		var nodes = [];
		if (cake.flowOffloadingConflict) {
			nodes.push(E('div', { 'class': 'wl-banner warn' },
				'互斥告警：检测到系统防火墙 fw4 已启用 ' + (cake.flowOffloadingMode || 'flow') +
				' flow offloading，与 CAKE 负载守护 / 下行 act_ctinfo 冲突，请到「网络 → 防火墙」关闭流量分载后再启用。'));
		} else if (cake.warning) {
			nodes.push(E('div', { 'class': 'wl-banner warn' }, [ cake.warning ]));
		}

		var items = [
			[ '上行 CAKE（' + (cake.wanIface || 'WAN') + '）',
				reasonLabel(cake.egressActive, cake.enabled, cake.egressReason) + ' · 当前 ' + fmtMbps(cake.egressRateKbps) +
				' · 容量 ' + (cake.upCapacityKbps ? fmtMbps(cake.upCapacityKbps) : '未知') + '（' + srcLabel(cake.upCapacitySource) + '）',
				!cake.enabled || cake.egressActive || cake.egressReason === 'capacity_unknown' ],
			[ '下行 CAKE（' + (cake.ifbIface || 'ifb4lave') + '）',
				reasonLabel(cake.ingressActive, cake.ingressEnabled, cake.ingressReason) + ' · 当前 ' + fmtMbps(cake.ingressRateKbps) +
				' · 容量 ' + (cake.downCapacityKbps ? fmtMbps(cake.downCapacityKbps) : '未知') + '（' + srcLabel(cake.downCapacitySource) + '）',
				!cake.ingressEnabled || cake.ingressActive || cake.ingressReason === 'capacity_unknown' ],
			[ 'DoT RTT 与自适应控速',
				'基准 ' + (cake.dotBaselineRttMs != null ? cake.dotBaselineRttMs + ' ms' : '—') +
				' · 膨胀 ' + (cake.dotInflationMs != null ? '+' + cake.dotInflationMs + ' ms' : '—') +
				' · 下调 ' + (cake.egressCuts || 0) + ' 次 · 门控拦截 ' + (cake.gateBlocked || 0) + ' 次',
				!cake.flowOffloadingConflict ],
			[ '代理流 DSCP 分级',
				'CS4 交互 ' + (cake.proxyCs4Marked || 0) + ' 次 · CS1 降级 ' + (cake.proxyCs1Demoted || 0) + ' 次',
				true ]
		];

		nodes.push(E('div', { 'class': 'wl-panel' }, [
			E('div', { 'class': 'wl-head' }, [
				E('div', {}, [
					E('div', { 'class': 'wl-title' }, [ '负载延迟守护（CAKE）状态', E('span', { 'class': 'wl-pill ' + badgeCls }, badgeText) ]),
					E('div', { 'class': 'wl-sub' }, '实时 WAN ' + fmtMbps(cake.txRateKbps) + ' ↑ / ' + fmtMbps(cake.rxRateKbps) + ' ↓ · 调速标准差 ' + Number(cake.rateStddevPct || 0).toFixed(2) + '%')
				])
			]),
			E('div', { 'class': 'wl-doc-list' }, items.map(function(c) {
				return E('div', { 'class': 'wl-doc' + (c[2] ? '' : ' bad') }, [ E('i'), E('div', {}, [ E('strong', {}, c[0]), E('div', { 'class': 'wl-sub' }, c[1]) ]) ]);
			}))
		]));

		return E('div', { 'class': 'wl-root' }, nodes);
	},

	renderDiagnostics: function(st) {
		var self = this;
		var envItems = [
			[ '守护进程', st.running ? ('运行中 · PID ' + st.pid) : '已停止', !!st.running ],
			[ 'nftables', st.hasNft ? (st.nftActive ? 'table inet lave 已生效' : '已安装 · 未加载') : '缺少 nft', !!st.hasNft ]
		];
		var docList = E('div', { 'class': 'wl-doc-list' });
		var summary = E('span', { 'class': 'wl-pill muted' }, '…');
		var report = null;
		var oneClick = E('button', { 'class': 'cbi-button cbi-button-action', 'hidden': '', 'click': function() {
			var items = report.items.filter(function(i) { return report.oneClick.indexOf(i.id) >= 0; });
			self.confirmTune(items, loadDoctor);
		} }, '一键优化');
		var undoLine = E('div', { 'class': 'wl-sub wl-tune-undo', 'hidden': '' });
		var RANK = { problem: 0, suggest: 1, ok: 2 };

		var loadDoctor = function() {
			summary.className = 'wl-pill muted';
			summary.textContent = '体检中…';
			return Promise.all([
				wl.tuneCheck().catch(function() { return null; }),
				wl.post('/api/v1/doctor', {}).catch(function() { return null; })
			]).then(function(res) {
				report = res[0] && res[0].ok ? res[0] : null;
				var rows = envItems.map(function(c) { return { state: c[2] ? 'ok' : 'problem', title: c[0], detail: c[1] }; });
				(report ? report.items : []).forEach(function(it) {
					var extra = [];
					if (it.status !== 'ok' && it.fix) {
						extra.push(E('div', { 'class': 'wl-doc-fix' }, '修复：' + it.fix));
						// One-click items are applied together; the rest need their own confirmation.
						if (!it.auto)
							extra.push(E('button', { 'class': 'cbi-button wl-doc-btn', 'click': function() { self.confirmTune([ it ], loadDoctor); } }, '单独修复'));
					}
					rows.push({ state: it.status, title: it.title, detail: it.detail, extra: extra, wrap: true });
				});
				((res[1] && res[1].checks) || []).forEach(function(c) {
					rows.push({ state: c.ok ? 'ok' : 'problem', title: c.title, detail: c.detail });
				});
				rows.sort(function(a, b) { return RANK[a.state] - RANK[b.state]; });
				docList.textContent = '';
				rows.forEach(function(r) {
					var cls = 'wl-doc' + (r.state === 'problem' ? ' bad' : (r.state === 'suggest' ? ' warn' : '')) + (r.wrap ? ' multi' : '');
					docList.appendChild(E('div', { 'class': cls, 'title': r.detail }, [
						E('i'), E('div', {}, [ E('strong', {}, r.title), E('div', { 'class': 'wl-sub' }, r.detail) ].concat(r.extra || []))
					]));
				});
				var bad = rows.filter(function(r) { return r.state === 'problem'; }).length;
				var opt = rows.filter(function(r) { return r.state === 'suggest'; }).length;
				summary.className = 'wl-pill ' + (bad ? 'reject' : (opt ? 'warn' : 'direct'));
				summary.textContent = bad ? (bad + ' 项有问题') : (opt ? (opt + ' 项可优化') : '全部正常');
				if (!res[1])
					summary.textContent += ' · 守护进程未响应';

				var n = report ? report.oneClick.length : 0;
				oneClick.hidden = !n;
				oneClick.textContent = '一键优化（' + n + ' 项）';
				undoLine.hidden = !(report && report.undo);
				undoLine.textContent = '';
				if (report && report.undo)
					undoLine.append('已优化：' + report.undo.items.join('、') + ' · ', E('a', { 'click': function(ev) {
						ev.preventDefault();
						self.confirmUndo(report.undo, loadDoctor);
					} }, '撤销，恢复原值'));
				// Page reloaded while a job runs: reattach to its progress.
				if (report && report.job && report.job.state === 'running')
					self.followTune(report.job.kind === 'undo' ? '撤销优化' : '一键优化', loadDoctor);
			});
		};
		loadDoctor();

		var nftPre = E('pre', { 'class': 'wl-code' }, '展开后自动加载…');
		var showLive = function() {
			return wl.nftLive().then(function(r) { nftPre.textContent = (r && r.ruleset) || '# table inet lave 未加载'; });
		};
		var showPreview = function() {
			return wl.get('/api/v1/nftables/preview').then(function(r) {
				var routes = (r.ipRouteCommands || []).length ? ('\n# 配套策略路由:\n# ' + r.ipRouteCommands.join('\n# ')) : '';
				nftPre.textContent = (r.ruleset || '') + routes;
			}).catch(function(err) { nftPre.textContent = '# 生成失败：' + err.message; });
		};
		var logPre = E('pre', { 'class': 'wl-code' }, '展开后自动加载…');
		var loadLogs = function() {
			return wl.logs(200).then(function(r) { logPre.textContent = (r && r.logs) || '# 暂无 Lave 日志'; });
		};
		var lazy = function(loader) {
			var loaded = false;
			return function(ev) { if (ev.target.open && !loaded) { loaded = true; loader(); } };
		};

		return E('div', { 'class': 'wl-root', 'id': 'lave-tune', 'style': 'margin-top:16px' }, [
			E('div', { 'class': 'wl-panel' }, [
				E('div', { 'class': 'wl-head' }, [
					E('div', {}, [
						E('div', { 'class': 'wl-title' }, [ '系统体检', summary ]),
						E('div', { 'class': 'wl-sub' }, '透明代理组件 · 其他插件 · 时间时区 · 内核网络参数 · 连接容量 · Fake-IP 池 · 防自环')
					]),
					E('div', { 'class': 'wl-row' }, [
						E('button', { 'class': 'cbi-button', 'title': '清空连接热池与 DNS 缓存，现有连接不中断', 'click': function(ev) {
							ev.target.disabled = true;
							wl.post('/api/v1/network/reset', {}).then(function(r) {
								wl.notify('已重置连接池与 DNS（纪元 #' + r.networkEpoch + '）');
							}).catch(function(err) { wl.notify('重置失败：' + err.message, true); }).finally(function() { ev.target.disabled = false; });
						} }, '重置网络'),
						E('button', { 'class': 'cbi-button', 'click': function(ev) {
							ev.target.disabled = true;
							wl.serviceCtl('restart').then(function() { wl.notify('已触发服务重启'); }).finally(function() { ev.target.disabled = false; });
						} }, '重启服务'),
						E('button', { 'class': 'cbi-button', 'click': loadDoctor }, '重新体检'),
						oneClick
					])
				]),
				docList,
				undoLine
			]),
			E('details', { 'class': 'wl-drawer', 'toggle': lazy(showLive) }, [
				E('summary', {}, [ '防火墙规则', E('span', { 'class': 'wl-sub' }, 'table inet lave') ]),
				E('div', { 'class': 'wl-drawer-body' }, [
					E('div', { 'class': 'wl-row', 'style': 'justify-content:flex-end;margin-bottom:8px' }, [
						E('button', { 'class': 'cbi-button', 'click': showLive }, '内核实况'),
						E('button', { 'class': 'cbi-button', 'click': showPreview }, '按当前配置生成')
					]),
					nftPre
				])
			]),
			E('details', { 'class': 'wl-drawer', 'toggle': lazy(loadLogs) }, [
				E('summary', {}, [ '运行日志', E('span', { 'class': 'wl-sub' }, 'laved · lave-fw · lave-dns · lave-sub') ]),
				E('div', { 'class': 'wl-drawer-body' }, [
					E('div', { 'class': 'wl-row', 'style': 'justify-content:flex-end;margin-bottom:8px' }, [
						E('button', { 'class': 'cbi-button', 'click': loadLogs }, '刷新')
					]),
					logPre
				])
			])
		]);
	},

	confirmTune: function(items, done) {
		var self = this, notes = [];
		if (items.some(function(i) { return i.needsNetwork; }))
			notes.push('需要联网下载软件包，可能要一两分钟。');
		if (items.some(function(i) { return i.restartsLave; }))
			notes.push('完成后 Lave 会重启一次，正在进行的代理连接会断开重连。');
		notes.push('每一处改动都会先记下原值，随时可以在这里撤销。');
		ui.showModal(items.length > 1 ? '一键优化' : items[0].title, [
			E('ul', { 'class': 'wl-tune-list' }, items.map(function(i) {
				return E('li', {}, [ E('strong', {}, i.title), '：' + i.fix ]);
			})),
			E('p', { 'class': 'wl-sub' }, notes.join('')),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, '取消'), ' ',
				E('button', { 'class': 'cbi-button cbi-button-action', 'click': function() {
					self.startTune(wl.tuneApply(items.map(function(i) { return i.id; })), '一键优化', done);
				} }, '开始')
			])
		]);
	},

	confirmUndo: function(undo, done) {
		var self = this;
		ui.showModal('撤销优化', [
			E('p', {}, '把这些设置恢复成优化前的值：' + undo.items.join('、') + '。已经装上的软件包会保留。'),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, '取消'), ' ',
				E('button', { 'class': 'cbi-button cbi-button-negative', 'click': function() {
					self.startTune(wl.tuneUndo(), '撤销优化', done);
				} }, '撤销')
			])
		]);
	},

	startTune: function(started, title, done) {
		var self = this;
		ui.showModal(title, [ E('p', { 'class': 'spinning' }, '准备中…') ]);
		started.then(function(r) {
			if (r && r.ok === false)
				return self.showTuneResult(title, { state: 'failed', step: r.error || '没能启动' }, done);
			self.followTune(title, done);
		}).catch(function(err) {
			self.showTuneResult(title, { state: 'failed', step: err.message }, done);
		});
	},

	/* The job runs detached on the router (`laved tune … --detach`), so Lave restarting
	 * mid-way never interrupts it; LuCI just polls its progress file through rpcd. */
	followTune: function(title, done) {
		var self = this, idle = 0;
		var step = E('p', { 'class': 'spinning' }, '准备中…');
		ui.showModal(title, [ step ]);
		var poll = function() {
			wl.tuneStatus().then(function(job) {
				if (!job || !job.state || job.state === 'idle') {
					if (++idle > 8)
						return self.showTuneResult(title, { state: 'failed', step: '任务没有启动，请重新体检后再试' }, done);
					return window.setTimeout(poll, 1000);
				}
				if (job.state === 'running') {
					step.textContent = job.step || '处理中…';
					return window.setTimeout(poll, 1000);
				}
				self.showTuneResult(title, job, done);
			}).catch(function() { window.setTimeout(poll, 2000); });
		};
		window.setTimeout(poll, 600);
	},

	showTuneResult: function(title, job, done) {
		var results = job.results || [];
		var ok = job.state === 'done' && results.every(function(r) { return r.ok; });
		ui.showModal(title + (ok ? '完成' : '结束'), [
			results.length ? E('ul', { 'class': 'wl-tune-list' }, results.map(function(r) {
				return E('li', { 'class': r.ok ? '' : 'bad' }, [ E('strong', {}, (r.ok ? '✓ ' : '✗ ') + r.title), '：' + r.message ]);
			})) : E('p', {}, job.step || ''),
			E('div', { 'class': 'right' }, E('button', { 'class': 'cbi-button cbi-button-action', 'click': function() {
				ui.hideModal();
				if (done) done();
			} }, '好'))
		]);
	}
});
