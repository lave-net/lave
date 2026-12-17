'use strict';
'require view';
'require poll';
'require lave.api as wl';

return view.extend({
	load: function() {
		wl.ensureStylesheet();
		return wl.get('/api/v1/telemetry').catch(function() { return null; });
	},

	render: function(tel) {
		var self = this;
		this._tel = tel;
		this._probe = {};
		this._sigExits = '';
		this._sigGroups = '';
		this._sigHeat = '';
		this._groupQuery = '';
		this._expanded = {};
		try {
			var saved = window.sessionStorage && window.sessionStorage.getItem('wl_expanded_groups');
			if (saved) this._expanded = JSON.parse(saved) || {};
		} catch (e) {}

		var el = this._el = {};
		el.probeSub = E('div', { 'class': 'wl-sub' }, '间距即时延 · 点按节点单点锁定');
		el.probeFill = E('div');
		el.probeBar = E('div', { 'class': 'wl-probe' }, el.probeFill);
		el.track = E('div', { 'class': 'wl-line' });
		this._line = new wl.J.ExitLine(el.track, { pick: function(name) { self.pinNode(name); }, tone: wl.tone, ms: wl.msText });
		el.groupSub = E('div', { 'class': 'wl-sub' }, '点击卡片展开切换 · 即时生效并持久化');
		el.groupToggleAll = E('button', {
			'class': 'cbi-button',
			'click': function() { self.toggleAllGroups(); }
		}, '展开全部');
		el.groupSearch = E('input', {
			'type': 'search',
			'class': 'wl-group-search',
			'placeholder': '筛选策略组或节点…',
			'input': function(ev) {
				self._groupQuery = (ev.target.value || '').trim().toLowerCase();
				self._sigGroups = '';
				self.redraw();
			}
		});
		el.groups = E('div', { 'class': 'wl-groups' });
		el.heatBadge = E('span', { 'class': 'wl-pill' }, '—');
		el.heatSub = E('div', { 'class': 'wl-sub' }, '仅作用于 url-test 策略组 · 00–23 时无握手首字节热力图');
		el.heatBody = E('div', { 'class': 'wl-heat' });

		this._sub = new wl.SubCard('nodes', function() {
			self._sigExits = self._sigGroups = self._sigHeat = '';
			self.refresh();
			if (self._acct) self._acct.load();
		});
		this._sub.load();
		// 织渡 account: every airport / rule scheme of the account; a switch reloads the node card.
		this._acct = new wl.ZhiduAccountCard(function() { self._sub.load(); });
		this._acct.load();

		this.redraw();
		wl.every(4, L.bind(function() {
			return wl.get('/api/v1/telemetry').then(L.bind(function(t) { this._tel = t; this.redraw(); }, this)).catch(function() {});
		}, this));

		return E('div', { 'class': 'wl-root' }, [
			wl.tabBar('exits'),
			this._acct.node,
			this._sub.node,
			E('div', { 'class': 'wl-grid-2' }, [
				E('div', { 'class': 'wl-panel' }, [
					E('div', { 'class': 'wl-head' }, [
						E('div', {}, [ E('div', { 'class': 'wl-title' }, '出口线'), el.probeSub ]),
						E('div', { 'class': 'wl-row' }, [
							E('button', { 'class': 'cbi-button', 'title': '锁定当前时延最低的节点', 'click': function() { self.pickFastest(); } }, '优选'),
							E('button', { 'class': 'cbi-button cbi-button-action', 'title': '经物理网卡直出并发测速', 'click': function(ev) { self.startProbe(ev.target); } }, '测速')
						])
					]),
					el.probeBar,
					el.track
				]),
				E('div', { 'class': 'wl-panel' }, [
					E('div', { 'class': 'wl-head' }, [
						E('div', {}, [ E('div', { 'class': 'wl-title' }, '策略组'), el.groupSub ]),
						E('div', { 'class': 'wl-row' }, [ el.groupToggleAll ])
					]),
					E('div', { 'class': 'wl-groups-tools' }, [ el.groupSearch ]),
					el.groups
				])
			]),
			E('div', { 'class': 'wl-panel' }, [
				E('div', { 'class': 'wl-head' }, [
					E('div', {}, [
						E('div', { 'class': 'wl-title' }, [ '智能选路 · 24h × 节点热力图', el.heatBadge ]),
						el.heatSub
					])
				]),
				el.heatBody
			])
		]);
	},

	latency: function(name) {
		var t = this._tel || {};
		if (this._probe[name] != null) return this._probe[name];
		return (t.latencies && t.latencies[name] != null) ? t.latencies[name] : null;
	},

	refresh: function() {
		var self = this;
		return wl.get('/api/v1/telemetry').then(function(t) { self._tel = t; self.redraw(); }).catch(function() {});
	},

	pinNode: function(name) {
		var self = this;
		wl.post('/api/v1/config', { routingMode: 'node', forcedNode: name }, 'PUT').then(function() {
			wl.notify('已锁定节点：' + name);
			return self.refresh();
		}).catch(function(err) { wl.notify('切换失败：' + err.message, true); });
	},

	pickFastest: function() {
		var self = this, t = this._tel || {}, s = t.summary || {};
		var best = (s.anytlsNodes || s.nodeOrder || []).map(function(n) { return [ n, self.latency(n) ]; })
			.filter(function(p) { return p[1] != null && p[1] < 99999; })
			.sort(function(a, b) { return a[1] - b[1]; })[0];
		if (!best) { wl.notify('暂无时延数据，请先点击「测速」'); return; }
		this.pinNode(best[0]);
	},

	saveExpanded: function() {
		try {
			if (window.sessionStorage)
				window.sessionStorage.setItem('wl_expanded_groups', JSON.stringify(this._expanded));
		} catch (e) {}
	},

	resolveLeaf: function(groupMap, choices, name) {
		var seen = {}, cur = name;
		for (var depth = 0; depth < 8; depth++) {
			if (!cur || seen[cur] || !groupMap[cur]) break;
			seen[cur] = true;
			var g = groupMap[cur];
			cur = (choices && choices[cur]) || (g.proxies && g.proxies[0]) || '';
		}
		return cur || '';
	},

	toggleAllGroups: function() {
		var t = this._tel || {}, s = t.summary || {}, groupMap = s.groups || {};
		var order = s.groupOrder || Object.keys(groupMap);
		var anyClosed = order.some(L.bind(function(n) { return !this._expanded[n]; }, this));
		var next = {};
		if (anyClosed) order.forEach(function(n) { next[n] = true; });
		this._expanded = next;
		this.saveExpanded();
		this._sigGroups = '';
		this.redraw();
	},

	selectChoice: function(group, choice) {
		var self = this, choices = {};
		choices[group] = choice;
		wl.post('/api/v1/config', { choices: choices }, 'PUT').then(function() {
			wl.notify(group + ' → ' + choice);
			return self.refresh();
		}).catch(function(err) { wl.notify('切换失败：' + err.message, true); });
	},

	startProbe: function(btn) {
		var self = this, el = this._el;
		btn.disabled = true;
		el.probeSub.textContent = '并发测速中…';
		el.probeBar.classList.add('show');
		el.probeFill.style.transform = 'scaleX(.1)';
		// ④ The probe light walks the line in display order; each station waits for its own result.
		var job = { res: {}, done: false };
		var done = function(msg) {
			job.done = true;
			btn.disabled = false;
			window.setTimeout(function() { el.probeBar.classList.remove('show'); }, 500);
			if (msg) el.probeSub.textContent = msg;
		};
		wl.post('/api/v1/probe/start', {}).then(function(res) {
			self._line.probe(job);
			var tick = function() {
				if (!el.track.isConnected) return done();
				wl.get('/api/v1/probe/' + res.jobId).then(function(p) {
					(p.results || []).forEach(function(r) { job.res[r.name] = self._probe[r.name] = r.ok ? r.latencyMs : 99999; });
					el.probeFill.style.transform = 'scaleX(' + Math.max(0.1, p.completed / Math.max(1, p.total)) + ')';
					self.redraw();
					if (p.done) {
						done('测速完成 · ' + p.completed + '/' + p.total + ' · ' + p.elapsedMs + ' ms');
						self.refresh();
					} else {
						el.probeSub.textContent = '测速中 ' + p.completed + '/' + p.total + '…';
						window.setTimeout(tick, 250);
					}
				}).catch(function(err) { done('测速失败：' + err.message); });
			};
			tick();
		}).catch(function(err) { done('测速启动失败：' + err.message); });
	},

	redraw: function() {
		var self = this, t = this._tel, el = this._el;
		if (!t || !t.ok) {
			if (this._sigExits !== 'down') {
				this._sigExits = 'down';
				this._sigGroups = '';
				this._line.empty.textContent = '请先在「总览」启动 Lave 服务';
				this._line.set([], null);
				el.groups.innerHTML = '';
			}
			return;
		}
		var s = t.summary || {};
		var nodes = (s.anytlsNodes || s.nodeOrder || []).map(function(name) { return { name: name, ms: self.latency(name) }; });
		nodes.sort(function(a, b) { return (a.ms != null ? a.ms : 99998) - (b.ms != null ? b.ms : 99998); });

		var exitSig = t.activeExit + '|' + nodes.map(function(n) { return n.name + ':' + n.ms; }).join(',');
		if (exitSig !== this._sigExits) {
			this._sigExits = exitSig;
			this._line.empty.textContent = '尚未导入节点 · 在上方接入节点订阅';
			this._line.set(nodes, t.activeExit);
			this._line.map.forEach(function(row, name) {
				if (row.querySelector('.la-city')) return;
				var image = E('i', { 'class': 'la-city', 'aria-hidden': 'true' });
				row.firstChild.insertBefore(image, row.firstChild.firstChild);
				wl.paintCity(image, name);
			});
		}

		var groupMap = s.groups || {}, order = s.groupOrder || Object.keys(groupMap);
		var q = this._groupQuery || '';
		var expSig = Object.keys(this._expanded).filter(function(k) { return self._expanded[k]; }).sort().join(',');
		var groupSig = JSON.stringify(t.choices || {}) + '|' + order.join(',') + '|' + q + '|' + expSig + '|' + nodes.map(function(n) { return n.ms; }).join(',');
		if (groupSig !== this._sigGroups) {
			this._sigGroups = groupSig;
			el.groups.innerHTML = '';
			var allGroups = order.map(function(n) { return groupMap[n]; }).filter(Boolean);
			var anyClosed = allGroups.some(function(g) { return !self._expanded[g.name]; });
			el.groupToggleAll.textContent = anyClosed ? '展开全部' : '收起全部';
			el.groupSub.textContent = '共 ' + allGroups.length + ' 个策略组 · 点击卡片展开切换';

			var groups = !q ? allGroups : allGroups.filter(function(g) {
				if (g.name.toLowerCase().indexOf(q) >= 0) return true;
				return (g.proxies || []).some(function(p) { return p.toLowerCase().indexOf(q) >= 0; });
			});
			if (!groups.length) {
				el.groups.appendChild(E('div', { 'class': 'wl-empty' }, q ? '没有匹配的策略组或节点' : '暂无策略组'));
			}
			groups.forEach(function(g) {
				var cur = (t.choices && t.choices[g.name]) || (g.proxies && g.proxies[0]) || '';
				var leaf = groupMap[cur] ? self.resolveLeaf(groupMap, t.choices, cur) : cur;
				var leafMs = leaf ? self.latency(leaf) : null;
				var kind = g.type || g.kind || 'select';
				var isOpen = !!self._expanded[g.name] || !!q;
				var proxies = g.proxies || [];
				var card;
				card = E('div', { 'class': 'wl-group' + (isOpen ? ' open' : '') }, [
					E('button', {
						'type': 'button',
						'class': 'wl-group-head',
						'aria-expanded': String(isOpen),
						'click': function() {
							var nowOpen = !card.classList.contains('open');
							card.classList.toggle('open', nowOpen);
							this.setAttribute('aria-expanded', String(nowOpen));
							if (nowOpen) { self._expanded[g.name] = true; wl.J.enter(card.querySelectorAll('.wl-chip')); }
							else delete self._expanded[g.name];
							self.saveExpanded();
							var stillClosed = allGroups.some(function(x) { return !self._expanded[x.name]; });
							el.groupToggleAll.textContent = stillClosed ? '展开全部' : '收起全部';
						}
					}, [
						E('div', { 'class': 'wl-group-top' }, [
							E('span', { 'class': 'wl-group-title' }, [ E('span', {}, [ g.name ]) ]),
							E('span', { 'class': 'wl-group-meta' }, [
								E('span', { 'class': 'wl-group-cnt' }, proxies.length + ' 项'),
								E('span', { 'class': 'wl-pill muted' }, wl.GROUP_KIND[kind] || kind),
								E('span', { 'class': 'wl-group-chev', 'aria-hidden': 'true' })
							])
						]),
						E('div', { 'class': 'wl-group-cur' }, [
							E('span', { 'class': 'wl-group-cur-main' }, [ cur || '—' ]),
							(leaf && leaf !== cur) ? E('span', { 'class': 'wl-group-cur-leaf' }, '› ' + leaf) : '',
							leafMs != null ? E('span', { 'class': 'wl-group-cur-ms ' + wl.tone(leafMs) }, wl.msText(leafMs)) : ''
						])
					]),
					E('div', { 'class': 'wl-group-body' }, [
						E('div', { 'class': 'wl-chips' }, proxies.map(function(p) {
							var ms = self.latency(p), active = p === cur;
							return E('button', {
								'type': 'button',
								'class': 'wl-chip' + (active ? ' active' : ''),
								'click': function() { if (!active) self.selectChoice(g.name, p); }
							}, [ p, ms != null ? E('span', { 'class': 'wl-chip-ms ' + (active ? '' : wl.tone(ms)) }, ms >= 99999 ? '×' : String(ms)) : '' ]);
						}))
					])
				]);
				el.groups.appendChild(card);
			});
		}

		this.redrawHeatmap(t.smartRoute);
	},

	redrawHeatmap: function(sr) {
		var el = this._el;
		if (!sr) return;
		var sig = JSON.stringify([sr.enabled, sr.decisionsTotal, sr.explorationsTotal, sr.offloadsTotal, sr.stickyHitsTotal, sr.currentHour, (sr.heatmap || []).length, (sr.heatmap || []).map(function(r) { return r.name + ':' + r.samples + ':' + r.fastRttMs; }).join(',')]);
		if (sig === this._sigHeat) return;
		this._sigHeat = sig;

		el.heatBadge.className = 'wl-pill' + (sr.enabled ? ' direct' : '');
		el.heatBadge.textContent = sr.enabled ? '已启用' : '静默观测';
		var memKb = ((sr.memoryBytes || 0) / 1024).toFixed(1);
		el.heatSub.textContent = '决策 ' + (sr.decisionsTotal || 0) +
			' · 探索率 ' + Number(sr.exploreRatePct || 0).toFixed(2) + '%' +
			' · 粘性命中 ' + (sr.stickyHitsTotal || 0) +
			' · 跨设备分流 ' + (sr.offloadsTotal || 0) +
			' · 内存 ' + memKb + ' / 256 KiB';

		el.heatBody.innerHTML = '';
		var rows = sr.heatmap || [];
		if (!rows.length) {
			el.heatBody.appendChild(E('div', { 'class': 'wl-empty' }, '暂无节点流量观测数据（仅在真实代理流完成后自动累积）'));
			return;
		}
		var curH = Number(sr.currentHour || 0);
		// Cell tint by predicted first-byte latency: g ≤60 · m ≤120 · s ≤220 · b slower.
		var cellCls = function(ms) {
			return ms == null ? '' : (ms <= 60 ? ' g' : (ms <= 120 ? ' m' : (ms <= 220 ? ' s' : ' b')));
		};
		var headCells = [ E('th', { 'class': 'k' }, '节点'), E('th', { 'class': 'n' }, 'RTT'), E('th', { 'class': 'n' }, '吞吐') ];
		for (var h = 0; h < 24; h++)
			headCells.push(E('th', { 'class': 'h' + (h === curH ? ' now' : '') }, (h < 10 ? '0' : '') + h));
		var bodyRows = rows.slice(0, 24).map(function(r) {
			var tds = [
				E('td', { 'class': 'k' }, [ r.name ]),
				E('td', { 'class': 'n' }, r.fastRttMs != null ? (Math.round(r.fastRttMs) + 'ms') : '—'),
				E('td', { 'class': 'n' }, r.throughputMbps != null ? (r.throughputMbps.toFixed(1) + 'M') : '—')
			];
			for (var h = 0; h < 24; h++) {
				var v = r.hoursMs && r.hoursMs[h];
				var cnt = (r.hourCounts && r.hourCounts[h]) || 0;
				var bias = (r.hourBiasMs && r.hourBiasMs[h]) || 0;
				var tip = (h < 10 ? '0' : '') + h + ':00 · ' + (v != null ? ('预测 ' + v + ' ms · 偏置 ' + (bias >= 0 ? '+' : '') + bias + ' ms · ' + cnt + ' 样本') : '暂无样本');
				tds.push(E('td', { 'class': 'h' + cellCls(v) + (h === curH ? ' now' : ''), 'title': tip }, v != null ? String(Math.round(v)) : '·'));
			}
			return E('tr', {}, tds);
		});
		el.heatBody.appendChild(E('table', {}, [
			E('thead', {}, E('tr', {}, headCells)),
			E('tbody', {}, bodyRows)
		]));
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
