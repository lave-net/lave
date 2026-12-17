'use strict';
'require view';
'require poll';
'require rpc';
'require ui';
'require lave.api as wl';

var EXPECTED_API_VERSION = 2;

// These two optional read-only RPCs use the current LuCI user's existing permissions.
// Never guess the address of a separate upstream router or pass the session across hosts.
var readHosts = rpc.declare({ object: 'luci-rpc', method: 'getHostHints', expect: {} });
var readWAN = rpc.declare({ object: 'wanfuse', method: 'status', expect: {} });

function routeDiagram() {
	var svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
	svg.setAttribute('viewBox', '0 0 500 150');
	svg.setAttribute('preserveAspectRatio', 'none');
	svg.setAttribute('aria-hidden', 'true');
	function path(d, color, kind) {
		var p = document.createElementNS(svg.namespaceURI, 'path');
		p.setAttribute('d', d);
		p.setAttribute('stroke', color);
		p.setAttribute('class', kind);
		p.setAttribute('vector-effect', 'non-scaling-stroke');
		svg.appendChild(p);
	}
	path('M5 38H70C150 38 125 75 205 75H250', '#0096A8', 'la-dual');
	path('M5 112H70C150 112 125 75 205 75H250', '#9160D3', 'la-dual');
	path('M5 75H250', 'var(--wl-muted)', 'la-single');
	path('M250 75H310C375 75 370 25 430 25H495', 'var(--wl-proxy)', 'proxy');
	path('M250 75H495', 'var(--wl-direct)', 'direct');
	path('M250 75H310C375 75 370 125 430 125H495M495 119V131', 'var(--wl-reject)', 'reject');
	return E('div', { 'class': 'la-path' }, [ svg, E('span', { 'class': 'la-core' }, wl.brand()) ]);
}

function fetchState() {
	return Promise.all([
		wl.status().catch(function() { return {}; }),
		wl.get('/api/v1/telemetry').catch(function() { return null; }),
		wl.get('/api/v1/health').catch(function() { return null; })
	]);
}

function fetchTelemetry() {
	return wl.get('/api/v1/telemetry').catch(function() { return null; });
}

function fetchWaterfall() {
	return Promise.all([
		wl.get('/api/v1/waterfall/summary').catch(function() { return null; }),
		wl.get('/api/v1/waterfall?limit=24').catch(function() { return null; })
	]);
}

return view.extend({
	load: function() {
		wl.ensureStylesheet();
		return fetchState();
	},

	render: function(data) {
		var self = this;
		this._paused = false;
		this._filter = 'all';
		this._shown = [];
		this._rows = [];
		this._prevIds = null;
		this._sig = '';
		this._lastBytes = null;
		this._traceHost = '';

		var el = this._el = {}, J = wl.J;
		var seg = function(items, onPick) {
			var box = E('div', { 'class': 'wl-seg', 'role': 'group' });
			items.forEach(function(it, i) {
				box.appendChild(E('button', {
					'class': (i === 0 ? 'active ' : '') + it[0],
					'data-v': it[0],
					'click': function(ev) { ev.preventDefault(); onPick(it[0]); }
				}, it[1]));
			});
			return box;
		};
		var metric = function(key, label) {
			el[key + 'V'] = E('div', { 'class': 'wl-metric-v' }, '—');
			el[key + 'S'] = E('div', { 'class': 'wl-sub' }, '—');
			return E('div', { 'class': 'wl-metric' }, [ E('div', { 'class': 'wl-metric-k' }, label), el[key + 'V'], el[key + 'S'] ]);
		};

		el.tune = E('div', { 'class': 'wl-banner warn', 'hidden': '' });
		el.apiWarn = E('div', { 'class': 'wl-banner warn', 'hidden': '' });
		el.warn = E('div', { 'class': 'wl-banner warn', 'hidden': '' });

		el.status = E('strong', { 'role': 'status' });
		el.uptime = E('span', { 'class': 'wl-sub' });
		el.powerLabel = E('span');
		el.power = E('button', { 'class': 'la-switch', 'click': function() { self.togglePower(); } },
			[ wl.svgIcon([ 'M12 3v8', 'M6.3 6.8a8 8 0 1 0 11.4 0' ]), el.powerLabel ]);
		el.dash = E('a', { 'class': 'cbi-button', 'target': '_blank', 'rel': 'noopener' }, '独立面板 ↗');
		el.hosts = E('div', { 'class': 'la-hosts' });
		el.wans = E('div', { 'class': 'la-in' });
		el.exit = E('strong');
		el.exitPath = E('span', { 'class': 'wl-sub' });
		el.city = E('i', { 'class': 'la-city', 'aria-hidden': 'true' });
		el.rules = E('span');
		el.source = E('span');
		el.topology = E('span', { 'class': 'wl-sub' });
		el.network = E('span');
		el.hostNote = E('span', { 'class': 'wl-sub' });
		el.hostPanel = E('div', { 'class': 'wl-panel', 'id': 'lave-devices' }, [
			E('div', { 'class': 'wl-head' }, [ E('div', { 'class': 'wl-title' }, '局域网设备'), el.hostNote ]),
			el.hosts
		]);
		el.unpin = E('button', { 'class': 'wl-pill proxy', 'hidden': '', 'style': 'border:0;cursor:pointer', 'title': '取消锁定，回到按规则分流', 'click': function() { self.setMode('rules'); } }, '已锁定 ×');
		el.modeSeg = seg([ [ 'rules', '规则' ], [ 'proxy', '全局' ], [ 'direct', '直连' ] ], function(m) { self.setMode(m); });
		el.pairBtn = E('button', { 'class': 'cbi-button', 'hidden': '', 'title': '扫码配对 iPhone / Mac 版 Lave', 'click': function() { self.openPairModal(); } }, '配对手机 App');
		el.destinations = E('div', { 'class': 'la-out' }, [ ['proxy','代理'], ['direct','直连'], ['reject','拒绝'] ].map(function(it) {
			var key = it[0];
			el[key] = E('strong', {}, '—');
			el[key + 'Name'] = E('span', { 'class': 'wl-sub' });
			return E('button', { 'class': key, 'click': function() {
				el.filterSeg.querySelector('[data-v="' + key + '"]').click();
				el.search.focus({preventScroll:true});
				el.requests.scrollIntoView({block:'start'});
			} }, [ E('b', {}, it[1]), el[key + 'Name'], el[key], '›' ]);
		}));
		el.flow = E('div', { 'class': 'la-flow' }, [ el.wans, routeDiagram(), el.destinations ]);

		// Live traffic + route trace
		el.filterSeg = seg([ [ 'all', '全部' ], [ 'proxy', '代理' ], [ 'direct', '直连' ], [ 'reject', '拒绝' ] ], function(f) {
			self._filter = f;
			self.syncSeg(el.filterSeg, f);
			el.body.textContent = '';
			self.renderFlows(true);
		});
		el.search = E('input', {
			'class': 'cbi-input-text',
			'style': 'width:220px',
			'placeholder': '筛选域名 · 回车追踪路线',
			'spellcheck': 'false',
			'input': function() { self.renderFlows(true); },
			'keydown': function(ev) {
				if (ev.key === 'Enter') self.trace(el.search.value);
				else if (ev.key === 'Escape') { el.search.value = ''; self.renderFlows(true); }
			}
		});
		el.pause = E('button', { 'class': 'cbi-button', 'click': function() { self.setPaused(!self._paused); } }, '暂停');
		el.newer = E('button', { 'class': 'cbi-button cbi-button-action', 'hidden': '', 'click': function() { self.setPaused(false); } }, '0 条新请求');
		el.trace = E('div', { 'class': 'wl-trace', 'hidden': '' });
		el.body = E('tbody', {}, E('tr', {}, E('td', { 'colspan': 5, 'class': 'wl-empty' }, '等待流量…')));
		el.table = E('table', { 'class': 'wl-table' }, [
			E('thead', {}, E('tr', {}, [
				E('th', {}, '目标'), E('th', {}, '路线'), E('th', { 'class': 'wl-col-src' }, '依据'),
				E('th', { 'class': 'num' }, '时延'), E('th', { 'class': 'wl-col-acts' })
			])),
			el.body
		]);
		el.wfKpis = E('div', { 'class': 'wl-wf-kpis' }, '等待瀑布数据…');
		el.wfBody = E('tbody', {}, E('tr', {}, E('td', { 'colspan': 5, 'class': 'wl-empty' }, '暂无完成流')));
		el.wfDrawer = E('details', { 'class': 'wl-drawer', 'toggle': function() { if (el.wfDrawer.open) self.refreshWaterfall(); } }, [
			E('summary', {}, [
				'TCP 流瀑布图',
				E('span', { 'class': 'wl-sub' }, '判定 / 建连 / 源站耗时 · TCP_INFO')
			]),
			E('div', { 'class': 'wl-drawer-body' }, [
				E('div', { 'class': 'wl-head', 'style': 'margin-bottom:10px' }, [
					E('div', { 'class': 'wl-wf-legend' }, [
						E('span', { 'class': 'l-dec' }, '判定/DNS'),
						E('span', { 'class': 'l-dial' }, '建连/TLS'),
						E('span', { 'class': 'l-orig' }, '源站首字节')
					]),
					E('button', { 'class': 'cbi-button', 'click': function() { self.refreshWaterfall(); } }, '刷新')
				]),
				el.wfKpis,
				E('div', { 'class': 'wl-table-scroll' }, E('table', { 'class': 'wl-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, '目标'), E('th', {}, '来源 / 出口'), E('th', {}, '阶段分布'),
						E('th', { 'class': 'num' }, '首字节'), E('th', { 'class': 'num' }, 'TCP RTT / 重传')
					])),
					el.wfBody
				]))
			])
		]);

		var root = E('div', { 'class': 'wl-root' }, [
			wl.tabBar('overview'),
			el.tune,
			el.apiWarn,
			el.warn,
			E('div', { 'class': 'wl-head la-home' }, [
				E('div', { 'class': 'wl-row' }, [ E('strong', {}, '家庭网络'), el.status, el.topology, el.uptime ]),
				el.power
			]),
			E('div', { 'class': 'wl-panel la-board' }, [
				E('div', { 'class': 'wl-head' }, [
					E('div', { 'class': 'wl-title' }, [ '流量路径', el.source ]),
					E('div', { 'class': 'wl-row' }, [ el.unpin, el.modeSeg ])
				]),
				el.flow,
				E('div', { 'class': 'la-metrics' }, [
					metric('device', '局域网设备'), metric('delay', '首字节'), metric('down', '下载'),
					metric('up', '上传'), metric('conn', '活动连接')
				])
			]),
			E('div', { 'class': 'la-columns' }, [
				el.hostPanel,
				E('div', { 'class': 'wl-panel' }, [
					E('div', { 'class': 'wl-head' }, [
						E('div', { 'class': 'wl-title' }, '网络状态'),
						E('a', { 'href': L.url('admin/services/lave/settings') + '#lave-tune' }, '运行诊断 ›')
					]),
					E('div', { 'class': 'la-row' }, [ E('b', {}, '上游网络'), el.network ]),
					E('div', { 'class': 'la-row' }, [
						E('b', {}, 'DNS 查询'), el.dnsS = E('span', { 'class': 'wl-sub' }), el.dnsV = E('b')
					]),
					E('div', { 'class': 'la-row' }, [
						E('b', {}, '连接池命中'), el.poolS = E('span', { 'class': 'wl-sub' }), el.poolV = E('b')
					]),
					E('a', { 'class': 'la-row', 'href': L.url('admin/services/lave/rules') }, [ E('b', {}, '分流规则'), el.rules ]),
					E('a', { 'class': 'la-row la-exit', 'href': L.url('admin/services/lave/exits') }, [
						el.city, E('div', {}, [ el.exit, el.exitPath ]), '›'
					])
				])
			]),
			el.requests = E('div', { 'class': 'wl-panel', 'id': 'lave-requests' }, [
				E('div', { 'class': 'wl-head' }, [
					E('div', { 'class': 'wl-row', 'style': 'gap:12px' }, [ E('div', { 'class': 'wl-title' }, '请求记录'), el.filterSeg ]),
					E('div', { 'class': 'wl-row wl-flow-tools' }, [ el.search, el.pause, el.newer ])
				]),
				el.trace,
				E('div', { 'class': 'wl-table-scroll' }, el.table)
			]),
			el.wfDrawer,
			E('div', { 'class': 'wl-row' }, [ el.pairBtn, el.dash ])
		]);

		this._st = data[0];
		this._health = data[2];
		this.update(data[0], data[1], data[2]);
		this.loadTune();
		this.loadNetwork();
		var tick = 0;
		wl.every(1, L.bind(function() {
			var slow = ++tick % 5 === 0;
			if (tick % 15 === 0) this.loadNetwork();
			return Promise.all([
				slow ? wl.status().catch(function() { return {}; }) : this._st,
				fetchTelemetry(),
				slow ? wl.get('/api/v1/health').catch(function() { return null; }) : this._health
			]).then(L.bind(function(res) {
				this._st = res[0];
				this._health = res[2];
				this.update(res[0], res[1], res[2]);
				if (el.wfDrawer.open && slow) this.refreshWaterfall();
			}, this));
		}, this));
		return root;
	},

	loadNetwork: function() {
		var el = this._el, self = this;
		if (this._readingNetwork) return;
		this._readingNetwork = true;
		Promise.all([readHosts().catch(function() { return null; }), readWAN().catch(function() { return null; })]).then(function(res) {
			var hints = res[0], data = res[1], wans = data && Array.isArray(data.wans) ? data.wans : [];
			var devices = Object.values(hints || {}).filter(function(h) { return (h.ipaddrs || []).length || (h.ip6addrs || []).length; });
			el.deviceV.textContent = hints ? String(devices.length) : '—';
			el.deviceS.textContent = '主机记录';
			el.hostNote.textContent = hints ? devices.length + ' 台 · 含近期发现' : '未提供';
			el.hosts.textContent = '';
			devices.forEach(function(h) {
				var addr = (h.ipaddrs || []).concat(h.ip6addrs || [])[0];
				el.hosts.appendChild(E('div', { 'class': 'la-device' }, [
					wl.svgIcon([ 'M3 4h18v13H3z', 'M12 17v3m-4 0h8' ]),
					E('div', {}, [ E('b', {}, [ h.name || '局域网设备' ]), E('span', { 'class': 'wl-sub' }, [ addr ]) ])
				]));
			});
			if (!devices.length) el.hosts.textContent = hints ? '暂未发现设备' : '当前 LuCI 未提供主机列表';
			el.wans.textContent = '';
			el.flow.classList.toggle('dual', wans.length > 1);
			el.source.textContent = wans.length ? 'WanFuse' : '';
			if (!wans.length) {
				el.wans.appendChild(E('div', {}, [ E('b', {}, '局域网'), E('span', { 'class': 'wl-sub' }, '设备请求') ]));
				el.network.textContent = '由路由器管理';
			} else {
				el.network.textContent = 'WanFuse · ' + (data.active_wans == null ? '—' : data.active_wans) + ' / ' + wans.length;
				wans.slice(0, 2).forEach(function(w) {
					var up = w.enabled !== false && (w.state === 'up' || w.state === 'degraded');
					var detail = up && w.rtt_ms != null ? Number(w.rtt_ms).toFixed(1) + ' ms' : (up ? '在线' : '未上线');
					if (up && w.loss_pct != null) detail += ' · ' + Number(w.loss_pct).toFixed(1) + '% 丢包';
					el.wans.appendChild(E('div', {}, [ E('b', {}, [ w.name ]), E('span', { 'class': 'wl-sub' }, detail) ]));
				});
			}
		}).finally(function() { self._readingNetwork = false; });
	},

	/* One-shot system check: problems (other proxy plugins, missing TPROXY modules…) always show;
	 * plain suggestions can be dismissed until the set of suggestions changes. */
	loadTune: function() {
		var banner = this._el.tune, KEY = 'lave_tune_dismissed';
		wl.tuneCheck().then(function(r) {
			if (!r || !r.ok) return;
			var bad = r.items.filter(function(i) { return i.status === 'problem'; });
			var opt = r.items.filter(function(i) { return i.status === 'suggest' && i.fix; });
			var sig = opt.map(function(i) { return i.id; }).join(','), dismissed = null;
			try { dismissed = window.localStorage.getItem(KEY); } catch (e) {}
			if (!bad.length && (!opt.length || dismissed === sig)) return;
			var names = (bad.length ? bad : opt).map(function(i) { return i.title; }).join('、');
			banner.className = 'wl-banner ' + (bad.length ? 'err' : 'warn');
			banner.textContent = '';
			banner.append(bad.length
				? '系统体检发现 ' + bad.length + ' 项会影响上网：' + names + '。 '
				: '系统设置还有 ' + opt.length + ' 项可以优化：' + names + '。 ',
				E('a', { 'href': L.url('admin/services/lave/settings') + '#lave-tune' }, bad.length ? '去修复 →' : '去优化 →'));
			if (!bad.length)
				banner.append(' · ', E('a', { 'href': '#', 'click': function(ev) {
					ev.preventDefault();
					try { window.localStorage.setItem(KEY, sig); } catch (e) {}
					banner.hidden = true;
				} }, '不再提示'));
			banner.hidden = false;
		}).catch(function() {});
	},

	syncSeg: function(box, value) {
		box.querySelectorAll('button').forEach(function(b) { b.classList.toggle('active', b.getAttribute('data-v') === value); });
		wl.J.seg(box, !this._seen);
	},

	update: function(st, tel, health) {
		var el = this._el, running = !!(st && st.running), ok = running && tel && tel.ok;
		var cnt = (ok && tel.counters) || {}, sum = (ok && tel.summary) || {};
		this._tel = ok ? tel : null;
		this._running = running;

		var apiMismatch = ok && health && health.ok && Number(health.apiVersion || 0) !== EXPECTED_API_VERSION;
		el.apiWarn.hidden = !apiMismatch;
		if (apiMismatch)
			el.apiWarn.textContent = '守护进程 API 版本（v' + (health.apiVersion || 1) + '）与 LuCI 插件（v' + EXPECTED_API_VERSION + '）不一致，请同时升级守护进程。';
		var warnings = [];
		if (ok && tel.startupWarning) warnings.push(tel.startupWarning);
		if (cnt.configWarnings) warnings = warnings.concat(cnt.configWarnings);
		el.warn.hidden = !warnings.length;
		if (warnings.length) el.warn.textContent = '规则告警 ' + warnings.length + ' 条：' + warnings.slice(0, 2).join('；');

		var on = !!ok && tel.intercept !== false, J = wl.J;
		this._on = on;
		el.power.disabled = !!this._busy || (running && !ok);
		el.power.setAttribute('aria-pressed', String(!!on));
		el.powerLabel.textContent = !running ? '启动服务' : (on ? '暂停接管' : '恢复接管');
		if (!this._busy) el.status.textContent = on ? '正在接管' : (!running ? '服务未运行' : (ok ? '已暂停' : '遥测不可用'));
		el.status.classList.toggle('live', !!on);
		el.flow.classList.toggle('offline', !on);
		el.topology.textContent = ok ? 'OpenWrt · ' + (tel.topology === 'side_router' ? '旁路由' : '主路由') : '';
		el.uptime.textContent = ok && tel.uptimeSecs != null ? wl.fmtUptime(tel.uptimeSecs) : '';
		var label = !ok ? '—' : (tel.routingMode === 'direct' ? '本机直连' : tel.activeExit || '—');
		if (el.exit.textContent !== label) {
			el.exit.textContent = label;
			wl.paintCity(el.city, label);
		}
		el.exitPath.textContent = ok ? ((tel.activeExitPath || []).join(' › ') || '当前主出口') : '未连接';
		el.proxyName.textContent = ok && tel.routingMode !== 'direct' ? label : '';
		el.directName.textContent = '本地';
		el.rejectName.textContent = '拦截';
		el.rules.textContent = ok ? (sum.ruleCount || 0).toLocaleString() + ' 条 · ' + (sum.nodeCount || 0) + ' 个节点 ›' : '—';
		el.delayV.textContent = cnt.ewmaTtfbMs ? cnt.ewmaTtfbMs + ' ms' : '—';
		el.delayS.textContent = '平滑均值';
		el.proxy.textContent = ok ? (cnt.forwarded || 0).toLocaleString() : '—';
		el.direct.textContent = ok ? (cnt.direct || 0).toLocaleString() : '—';
		el.reject.textContent = ok ? (cnt.rejected || 0).toLocaleString() : '—';
		var hostRaw = window.location.hostname || '';
		var isLoopbackBrowser = hostRaw === '127.0.0.1' || hostRaw === 'localhost' || hostRaw === '::1' || hostRaw === '[::1]';
		var hostForUrl = (hostRaw.indexOf(':') !== -1 && hostRaw.charAt(0) !== '[') ? ('[' + hostRaw + ']') : hostRaw;
		el.dash.hidden = !ok || (!!(st && st.apiLoopback) && !isLoopbackBrowser);
		el.dash.href = 'http://' + hostForUrl + ':' + ((st && st.apiPort) || 9090) + '/';
		if (el.pairBtn) el.pairBtn.hidden = !ok;

		this.syncSeg(el.modeSeg, ok ? tel.routingMode : '');
		el.modeSeg.querySelectorAll('button').forEach(function(btn) { btn.disabled = !ok; });
		el.unpin.hidden = !(ok && tel.routingMode === 'node');
		if (ok) {
			var now = Date.now(), previous = this._lastBytes;
			var current = { up: tel.bytesUp, down: tel.bytesDown };
			var elapsed = (now - this._lastTs) / 1000;
			if (!previous || elapsed >= 0.9) {
				['down', 'up'].forEach(function(k) {
					var delta = previous && current[k] - previous[k];
					el[k + 'V'].textContent = previous && delta >= 0 && elapsed <= 10 ? wl.fmtBytes(delta / elapsed) + '/s' : '—';
					el[k + 'S'].textContent = current[k] == null ? '' : '累计 ' + wl.fmtBytes(current[k]);
				});
				this._lastBytes = current;
				this._lastTs = now;
			}
			var dns = tel.dns || {}, poolTot = (cnt.poolHits || 0) + (cnt.poolMisses || 0);
			J.rollNumber(el.poolV, poolTot ? Math.round((cnt.poolHits / poolTot) * 100) + '%' : '—');
			el.poolS.textContent = '预热 ' + (cnt.poolPrewarmed || 0) + ' · 回收 ' + (cnt.poolRecycled || 0);
			J.rollNumber(el.dnsV, Number(dns.queries || 0).toLocaleString());
			el.dnsS.textContent = 'Fake-IP ' + (dns.fakeIpHits || 0) + ' · 防泄漏 ' + ((dns.aaaaFiltered || 0) + (dns.httpsFiltered || 0));
			J.rollNumber(el.connV, String((tel.activeTcp || 0) + (tel.activeUdp || 0)));
			el.connS.textContent = 'TCP ' + (tel.activeTcp || 0) + ' · UDP ' + (tel.activeUdp || 0) + (tel.rssBytes ? ' · 内存 ' + wl.fmtBytes(tel.rssBytes) : '');
		} else {
			this._lastBytes = null;
			['up', 'down', 'dns', 'pool', 'conn'].forEach(function(key) {
				el[key + 'V'].textContent = '—';
				el[key + 'S'].textContent = '';
			});
		}
		this._seen = true;
		this.renderFlows(false);
	},

	setPaused: function(p) {
		this._paused = p;
		this._el.pause.textContent = p ? '继续' : '暂停';
		if (!p) this.renderFlows(true);
	},

	openPairModal: function() {
		var self = this;
		var showInfo = function(p) {
			var body = [
				E('p', { 'class': 'wl-sub', 'style': 'margin-top:0' }, p.lanReachable
					? '在 iPhone / Mac 版 Lave「设置 → 软路由」点击「扫码配对」扫描下方二维码，即可一键连接、同步织渡订阅并遥控软路由。'
					: '当前 API 仅监听本机 127.0.0.1，手机无法直连。点击下方按钮将自动开放局域网监听并生成随机安全密钥。')
			];
			if (p.lanReachable && p.pairUri) {
				body.push(E('div', { 'style': 'text-align:center;margin:12px 0' }, wl.qrSvgNode(p.pairUri)));
			}
			body.push(E('div', { 'class': 'wl-sub', 'style': 'margin:8px 0' }, '局域网地址：' + ((p.lanIps && p.lanIps.length) ? p.lanIps.join(' · ') : p.preferredHost) + ':' + p.port + (p.hasSecret ? '（已启用 API 密钥）' : '')));
			if (p.lanReachable && p.hasSecret) {
				body.push(E('div', { 'class': 'wl-sub-note mid' }, '二维码包含本机 API 密钥，请勿截图转发给他人。'));
			}
			var buttons = [];
			if (!p.lanReachable) {
				buttons.push(E('button', { 'class': 'cbi-button cbi-button-action', 'click': function(ev) {
					ev.target.disabled = true;
					wl.post('/api/v1/pair/enable-lan', {}).then(function(res) {
						wl.notify(res.restarting ? '已开启局域网协同并生成安全密钥，服务正在热重载…' : '已开启局域网协同并生成安全密钥');
						showInfo(res);
					}).catch(function(err) { wl.notify(err.message, true); ev.target.disabled = false; });
				} }, '一键开启局域网协同并生成密钥'));
			}
			if (p.pairUri) {
				buttons.push(E('button', { 'class': 'cbi-button', 'click': function() {
					var copyFallback = function() {
						try {
							var ta = document.createElement('textarea');
							ta.value = p.pairUri;
							ta.setAttribute('readonly', '');
							ta.style.cssText = 'position:fixed;top:-9999px;left:-9999px;opacity:0';
							document.body.appendChild(ta);
							ta.select();
							var ok = document.execCommand('copy');
							ta.remove();
							wl.notify(ok ? '已复制配对链接' : '复制失败', !ok);
						} catch (_) { wl.notify('复制失败', true); }
					};
					if (navigator.clipboard && window.isSecureContext) {
						navigator.clipboard.writeText(p.pairUri).then(function() { wl.notify('已复制配对链接'); }, copyFallback);
					} else {
						copyFallback();
					}
				} }, '复制配对链接'));
			}
			buttons.push(E('button', { 'class': 'cbi-button', 'click': function() { ui.hideModal(); } }, '关闭'));
			body.push(E('div', { 'class': 'right', 'style': 'margin-top:12px;display:flex;gap:8px;justify-content:flex-end;flex-wrap:wrap' }, buttons));
			ui.showModal('配对手机 / Mac 版 Lave', body);
		};
		wl.pairInfo().then(showInfo).catch(function(err) { wl.notify(err.message, true); });
	},

	renderFlows: function(force) {
		var self = this, el = this._el, incoming = (this._tel && this._tel.recentFlows) || [];
		if (!this._paused) {
			this._shown = incoming;
			el.newer.hidden = true;
		} else {
			var firstId = this._shown[0] && this._shown[0].id;
			var idx = firstId ? incoming.findIndex(function(x) { return x.id === firstId; }) : incoming.length;
			var n = idx < 0 ? incoming.length : idx;
			el.newer.hidden = n <= 0;
			el.newer.textContent = n + ' 条新请求';
		}
		var q = el.search.value.trim().toLowerCase(), filt = this._filter;
		var rows = this._shown.filter(function(f) {
			return (!q || String(f.host).toLowerCase().indexOf(q) !== -1) && (filt === 'all' || wl.classifyFlow(f) === filt);
		}).slice(0, 40);
		var sig = filt + '|' + q + '|' + rows.map(function(r) { return r.id; }).join(',');
		if (!force && sig === this._sig) return;
		this._sig = sig;
		var prev = this._prevIds;
		this._prevIds = new Set(rows.map(function(r) { return r.id; }));

		var body = el.body;
		if (!rows.length) {
			body.textContent = '';
			body.appendChild(E('tr', {}, E('td', { 'colspan': 5, 'class': 'wl-empty' },
				!this._running ? '服务未启动' : (q || filt !== 'all' ? '没有匹配的流量 · 按回车可直接追踪该域名' : '暂无流量经过'))));
			return;
		}
		// Keyed rows: survivors glide to their new place, newcomers stagger in (once per id).
		wl.J.keyed(body, rows, function(f) { return f.id; }, function(f) {
			var r = wl.routeOf(f);
			var ms = r.dec === 'reject' ? null : (f.ttfbMs != null ? f.ttfbMs : (f.dialMs != null ? f.dialMs : null));
			var route = E('div', { 'class': 'wl-route' }, [
				r.via ? E('span', { 'class': 'wl-via' }, [ r.via ]) : '',
				E('span', { 'class': 'wl-pill ' + r.dec }, [ r.label ]),
				f.poolHit ? E('span', { 'class': 'wl-tag proxy' }, '连接复用') : '',
				f.hedged ? E('span', { 'class': 'wl-tag' }, '对冲') : '',
				f.failed ? E('span', { 'class': 'wl-tag reject' }, '失败') : ''
			]);
			var src = self.generatedRuleLabel(f.ruleSource, f.ruleLine, false)
				|| (wl.SRC_LABEL[f.ruleSource] || f.ruleSource) + (f.ruleLine ? ' #' + f.ruleLine : '');
			var rule = function(label, action) {
				return E('button', { 'class': 'cbi-button', 'click': function() { self.quickRule(f.host, action); } }, label);
			};
			return E('tr', {}, [
				E('td', { 'class': 'wl-tgt', 'title': '追踪路线', 'click': function() { self.trace(f.host + ':' + f.port + '/' + f.network); } }, [
					E('span', { 'class': 'wl-host' }, [ f.host ]), ':' + f.port, E('span', { 'class': 'wl-net' }, [ f.network ])
				]),
				E('td', {}, route),
				E('td', { 'class': 'wl-col-src wl-sub', 'style': 'margin:0' }, [ src ]),
				E('td', { 'class': 'num wl-mono ' + (ms == null ? '' : wl.tone(ms)) }, wl.msText(ms)),
				E('td', { 'class': 'wl-col-acts' }, E('div', { 'class': 'wl-acts' }, [ rule('直连', 'direct'), rule('代理', 'Proxy'), rule('拦截', 'reject(drop)') ]))
			]);
		}, !!prev && !force);
	},

	/* Label for a WRL line the router generated (plugin rules / rule subscription), or '' for the user's own rules. */
	generatedRuleLabel: function(source, line, long) {
		if (source !== 'wrl' || !line) return '';
		var lay = (this._tel && this._tel.wrlLayerOffset) || 0, plug = (this._tel && this._tel.wrlPluginOffset) || 0;
		if (lay && line > lay) return long ? ('规则订阅第 ' + (line - lay) + ' 条') : ('规则订阅 #' + (line - lay));
		return (plug && line > plug) ? '插件规则' : '';
	},

	trace: function(target) {
		var self = this, el = this._el;
		target = String(target || '').trim();
		if (!target) return;
		wl.post('/api/v1/trace', { target: target }).then(function(res) {
			var e = res.explanation, rule = function(label, action) {
				return E('button', { 'class': 'cbi-button', 'click': function() { self.quickRule(self._traceHost, action); } }, label);
			};
			self._traceHost = e.host;
			var chain = (e.groupChain && e.groupChain.length) ? (e.groupChain.join(' › ') + ' › ' + e.exit) : e.exit;
			var src = self.generatedRuleLabel(e.ruleSource, e.ruleLine, true)
				|| (wl.SRC_LABEL[e.ruleSource] || e.ruleSource) + (e.ruleLine ? ' 第 ' + e.ruleLine + ' 行' : '');
			el.trace.innerHTML = '';
			el.trace.appendChild(E('div', { 'class': 'wl-head', 'style': 'margin:0' }, [
				E('strong', {}, [ '道岔行程 · ', E('span', { 'class': 'wl-mono' }, e.host + ':' + e.port + '/' + e.network) ]),
				E('div', { 'class': 'wl-row' }, [
					E('span', { 'class': 'wl-sub', 'style': 'margin:0' }, '加规则'),
					rule('直连', 'direct'), rule('代理', 'Proxy'), rule('拦截', 'reject(drop)'),
					E('a', {
						'class': 'cbi-button',
						'href': wl.zhiduRuleUrl(
							self._tel && self._tel.zhiduWorkbenchOrigin,
							e.host,
							e.decision,
							self._tel && self._tel.summary && self._tel.summary.zhidu && self._tel.summary.zhidu.collectionName
						),
						'target': '_blank',
						'rel': 'noopener noreferrer',
						'title': '在织渡工作台创建可持久发布的分流规则',
						'style': 'text-decoration:none'
					}, '同步到织渡 ↗'),
					E('button', { 'class': 'cbi-button', 'click': function() { el.trace.hidden = true; } }, '✕')
				])
			]));
			// ⑤ Itinerary: request → rules passed over → hit rule (snap + dwell) → exit → the rest.
			var dec = e.decision, srcKey = e.ruleSource, line = Number(e.ruleLine) || 0, total = (self._tel && self._tel.summary && self._tel.summary.ruleCount) || 0;
			var ordered = [ 'forced', 'global_proxy', 'direct_mode' ].indexOf(srcKey) < 0, unit = srcKey === 'wrl' ? ' 行' : ' 条';
			var stops = [ { k: 'origin', body: E('div', {}, [ E('strong', {}, '请求 · 路由器接入'),
				E('div', { 'class': 'wl-sub' }, 'DNS 策略 ' + e.dnsMode + ' · 判定耗时 ' + (e.elapsedNs / 1000).toFixed(1) + ' µs') ]) } ];
			if (ordered && line > 1) stops.push({ k: 'miss', body: E('span', { 'class': 'wl-sub' }, '前 ' + (line - 1) + unit + '规则未命中') });
			stops.push({ k: 'hit', dec: dec, body: E('div', {}, [ E('strong', { 'class': 'wl-mono' }, e.ruleText || e.ruleSource),
				E('div', { 'class': 'wl-sub' }, src + ' · ' + e.fastPath) ]) });
			stops.push({ k: 'exit', dec: dec, body: E('div', {}, [ E('strong', {}, chain), ' ',
				E('span', { 'class': 'wl-pill ' + dec }, { proxy: '代理', direct: '直连', reject: '拒绝' }[dec] || e.action),
				e.note ? E('div', { 'class': 'wl-sub' }, e.note) : '' ]) });
			if (ordered) stops.push({ k: 'rest', body: E('span', { 'class': 'wl-sub' }, srcKey === 'profile' && total > line ? '其后 ' + (total - line) + ' 条规则未参与判定' : '其后规则未参与判定') });
			el.trace.hidden = false;
			wl.J.itinerary(el.trace, stops);
			el.trace.hidden = false;
		}).catch(function(err) { wl.notify('追踪失败：' + err.message, true); });
	},

	quickRule: function(host, action) {
		if (!host) return;
		return wl.addQuickRule(host, action).catch(function(err) { wl.notify('添加失败：' + err.message, true); });
	},

	setMode: function(mode) {
		var self = this;
		if (!this._tel || this._tel.routingMode === mode) return;
		wl.post('/api/v1/config', { routingMode: mode, forcedNode: null }, 'PUT').then(function() {
			wl.notify({ rules: '已切至按规则分流', proxy: '已切至全局代理', direct: '已切至全局直连' }[mode]);
			return fetchState().then(function(res) { self._st = res[0]; self.update(res[0], res[1], res[2]); });
		}).catch(function(err) { wl.notify('切换失败：' + err.message, true); });
	},

	/* Master switch: starts the service when it is stopped, otherwise toggles LAN takeover
	 * (firewall + DNS) while laved keeps running. */
	togglePower: function() {
		var self = this, el = this._el, next = !this._on;
		this._busy = true;
		el.power.disabled = true;
		el.power.classList.add('busy');
		el.status.textContent = next ? '正在接管…' : '正在暂停…';
		var job = !this._running ? wl.serviceCtl('start') : wl.switchIntercept(next);
		job.then(function() {
			wl.notify(next ? '已接通：局域网流量按道岔表分流' : '已断开：局域网流量恢复直连，服务保持运行');
		}).catch(function(err) {
			wl.notify('切换失败：' + err.message, true);
		}).finally(function() {
			self._busy = false;
			el.power.classList.remove('busy');
			return fetchState().then(function(res) { self._st = res[0]; self.update(res[0], res[1], res[2]); });
		});
	},

	refreshWaterfall: function() {
		var self = this, el = this._el;
		if (!this._running) return;
		fetchWaterfall().then(function(res) {
			var sum = res[0] && res[0].summary, list = (res[1] && res[1].records) || [];
			if (sum && sum.overall) {
				var o = sum.overall, p = function(s) { return s && s.p50Ms != null ? (s.p50Ms + ' / ' + s.p90Ms + ' ms') : '—'; };
				el.wfKpis.innerHTML = '';
				[
					[ '总流数', String(sum.totalFlows || 0) + ' / ' + String(sum.capacity || 4096) ],
					[ '判定 p50/p90', p(o.decision) ],
					[ 'GeoIP DNS', p(o.geoipDnsWaitTriggered) ],
					[ '建连/流开', p(o.streamOpen) ],
					[ '源站首字节', p(o.originTtfb) ],
					[ '总首字节', p(o.totalTtfb) ],
					[ 'TCP RTT', p(o.tcpRtt) ]
				].forEach(function(kv) {
					el.wfKpis.appendChild(E('span', {}, [ kv[0], E('strong', {}, kv[1]) ]));
				});
			}
			var body = E('tbody');
			if (!list.length) {
				body.appendChild(E('tr', {}, E('td', { 'colspan': 5, 'class': 'wl-empty' }, '暂无完成 TCP 流')));
			}
			list.forEach(function(r) {
				var decUs = (r.decisionStartUs != null && r.decisionEndUs != null) ? Math.max(0, r.decisionEndUs - r.decisionStartUs) : 0;
				var openUs = (r.decisionEndUs != null && r.streamOpenSentUs != null) ? Math.max(0, r.streamOpenSentUs - r.decisionEndUs)
					: ((r.decisionEndUs != null && r.tcpConnectedUs != null) ? Math.max(0, r.tcpConnectedUs - r.decisionEndUs) : 0);
				var origUs = r.firstDownByteUs != null ? Math.max(0, r.firstDownByteUs - (r.streamOpenSentUs != null ? r.streamOpenSentUs : (r.tcpConnectedUs || 0))) : 0;
				var totUs = Math.max(1, r.firstDownByteUs || r.closedUs || 1);
				var pct = function(u) { return Math.min(100, (u / totUs) * 100).toFixed(1) + '%'; };
				var ttfbMs = r.firstDownByteUs != null ? Math.round(r.firstDownByteUs / 1000) : null;
				var ti = r.tcpInfo ? ((r.tcpInfo.tcpiRtt / 1000).toFixed(1) + ' ms · R' + r.tcpInfo.tcpiTotalRetrans) : '—';
				body.appendChild(E('tr', {}, [
					E('td', { 'class': 'wl-tgt' }, [ E('span', { 'class': 'wl-host' }, r.host || '—'), ':' + r.port ]),
					E('td', {}, E('div', { 'class': 'wl-route' }, [
						E('span', { 'class': 'wl-pill ' + r.decision }, r.exit || r.decision),
						E('span', { 'class': 'wl-tag' }, r.sessionSource || 'none')
					])),
					E('td', { 'title': '判定 ' + (decUs / 1000).toFixed(1) + 'ms (GeoIP ' + ((r.geoipDnsWaitUs || 0) / 1000).toFixed(1) + 'ms) · 建连 ' + (openUs / 1000).toFixed(1) + 'ms · 源站 ' + (origUs / 1000).toFixed(1) + 'ms' },
						E('div', { 'class': 'wl-wf-bar' }, [
							E('i', { 'class': 's-dec', 'style': 'width:' + pct(decUs) }),
							E('i', { 'class': 's-dial', 'style': 'width:' + pct(openUs) }),
							E('i', { 'class': r.decision === 'direct' ? 's-dir' : 's-orig', 'style': 'width:' + pct(origUs) })
						])),
					E('td', { 'class': 'num wl-mono ' + (ttfbMs == null ? '' : wl.tone(ttfbMs)) }, wl.msText(ttfbMs)),
					E('td', { 'class': 'num wl-mono wl-sub' }, ti)
				]));
			});
			el.wfBody.parentNode.replaceChild(body, el.wfBody);
			el.wfBody = body;
		}).catch(function() {});
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
