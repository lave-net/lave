'use strict';
'require view';
'require lave.api as wl';

/* Proxy plugins (Loon / Surge / Stash / Quantumult X): installed list, import, MITM root CA and
 * a Rewrite + JS sandbox. Plugin names, descriptions, options and script output come from third
 * party sources, so they are always passed to E() inside an array (text node, never innerHTML). */

var PLACEMENTS = [
	[ 'auto', '自动（防双重 MITM）' ],
	[ 'both', '双端执行（手机 + 路由）' ],
	[ 'router-only', '仅软路由执行' ],
	[ 'client-only', '仅 iOS / macOS 执行' ]
];
var FORMAT_LABEL = { 'loon': 'Loon', 'surge': 'Surge', 'stash': 'Stash', 'quantumult-x': 'QX', 'lave': 'Lave' };
var METHODS = [ 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD' ];
var PASTE_LABEL = '没有链接？粘贴插件源码';

/* Untrusted text: always a text node. */
function T(tag, attrs, s) {
	return E(tag, attrs || {}, [ s == null ? '' : String(s) ]);
}

function num(n) {
	return Number(n || 0).toLocaleString();
}

function fmtName(f) {
	return FORMAT_LABEL[f] || String(f || '');
}

function hostOf(u) {
	var m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]+)/i.exec(String(u || ''));
	return m ? m[1].replace(/^.*@/, '') : '';
}

/* First 8 bytes of a hex SHA-256 as AB:CD:…, enough to compare against the iPhone. */
function fingerprint(sha) {
	var hex = String(sha || '').replace(/[^0-9a-f]/gi, '').toUpperCase();
	if (!hex) return '—';
	var pairs = hex.slice(0, 16).match(/../g) || [];
	return pairs.join(':') + (hex.length > 16 ? ' …' : '');
}

function countParts(o) {
	return [
		o.ruleCount ? '规则 ' + num(o.ruleCount) : '',
		o.rewriteCount ? '重写 ' + num(o.rewriteCount) : '',
		o.scriptCount ? '脚本 ' + num(o.scriptCount) + (o.cachedScriptCount != null && o.cachedScriptCount < o.scriptCount ? '，已缓存 ' + num(o.cachedScriptCount) : '') : '',
		o.mitmHostCount ? 'MITM 主机 ' + num(o.mitmHostCount) : ''
	].filter(Boolean);
}

function countsText(o) {
	return countParts(o).join(' · ');
}

/* Meta line whose items only wrap at the separators. */
function metaLine(parts) {
	var kids = [];
	parts.forEach(function(p, i) {
		if (i) kids.push(' · ');
		kids.push(T('span', { 'title': p }, p));
	});
	return E('div', { 'class': 'wl-acct-meta wl-plg-meta' }, kids);
}

function byteLen(s) {
	try { return new Blob([ String(s || '') ]).size; } catch (e) { return String(s || '').length; }
}

function downloadTextFile(filename, content, mime) {
	var blob = new Blob([ content ], { type: mime || 'text/plain;charset=utf-8' });
	var url = URL.createObjectURL(blob);
	var a = E('a', { 'href': url, 'download': filename, 'hidden': '' });
	document.body.appendChild(a);
	a.click();
	document.body.removeChild(a);
	window.setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
}

function placementSelect(value, label, onChange) {
	return E('select', { 'class': 'cbi-input-select wl-plg-place', 'aria-label': label, 'title': label, 'change': onChange }, PLACEMENTS.map(function(p) {
		return E('option', { 'value': p[0], 'selected': p[0] === value ? 'selected' : null }, p[1]);
	}));
}

/* Switch-like button (role=switch). The caller flips aria-checked; the thumb slides with `tap`. */
function switchEl(on, label, onToggle, key) {
	var b = E('button', {
		'type': 'button', 'class': 'wl-plg-switch', 'role': 'switch', 'aria-checked': String(!!on),
		'aria-label': label, 'title': label, 'data-k': key || null,
		'click': function(ev) { ev.preventDefault(); onToggle(b, b.getAttribute('aria-checked') !== 'true'); }
	});
	return b;
}

function kvList(rows) {
	var items = [];
	rows.forEach(function(r) {
		items.push(E('dt', {}, r[0]));
		items.push(E('dd', {}, [ r[1] ]));
	});
	return E('dl', { 'class': 'wl-plg-kv' }, items);
}

return view.extend({
	load: function() {
		wl.ensureStylesheet();
		return Promise.all([
			wl.get('/api/v1/plugins').catch(function(err) { return { ok: false, error: err.message }; }),
			wl.get('/api/v1/plugins/ca').catch(function() { return null; })
		]);
	},

	render: function(data) {
		var self = this;
		this._st = (data[0] && data[0].ok !== false) ? data[0] : null;
		this._err = this._st ? '' : ((data[0] && data[0].error) || '守护进程未响应');
		this._ca = data[1] || null;
		this._open = {};
		this._rows = {};
		this._busy = 0;
		this._sigMitm = '';

		var el = this._el = {};
		var metric = function(key, label) {
			el[key + 'V'] = E('div', { 'class': 'wl-metric-v' }, '—');
			el[key + 'S'] = E('div', { 'class': 'wl-sub' }, '—');
			return E('div', { 'class': 'wl-metric' }, [ E('div', { 'class': 'wl-metric-k' }, label), el[key + 'V'], el[key + 'S'] ]);
		};

		el.metrics = E('div', { 'class': 'wl-metrics' }, [
			metric('enabled', '已启用插件'), metric('rewrite', '重写'), metric('script', '脚本'), metric('mitm', 'MITM 主机')
		]);
		el.navSub = E('span', {}, '—');
		el.banner = E('div', { 'class': 'wl-banner', 'hidden': '' });
		el.count = E('span', { 'class': 'wl-pill' }, '0');
		el.list = E('div', { 'class': 'wl-plg-list' });
		el.mitm = E('div', { 'class': 'wl-panel' });

		// Import
		el.url = E('input', { 'class': 'cbi-input-text', 'type': 'text', 'inputmode': 'url', 'spellcheck': 'false', 'autocomplete': 'off', 'placeholder': 'https://example.com/foo.plugin', 'aria-label': '插件链接' });
		el.src = E('textarea', { 'class': 'wl-code', 'rows': 7, 'wrap': 'off', 'spellcheck': 'false', 'hidden': '', 'aria-label': '插件源码',
			'placeholder': '#!name = 示例插件\n[Rule]\nDOMAIN-SUFFIX,ad.example.com,REJECT\n[Rewrite]\n^https?://api\\.example\\.com/ad reject' });
		el.srcToggle = E('button', { 'class': 'wl-link wl-sub', 'type': 'button', 'aria-expanded': 'false', 'click': function() { self.setPaste(el.src.hidden); } }, PASTE_LABEL);
		el.place = placementSelect('auto', '导入后的执行位置', null);
		el.fetch = E('input', { 'type': 'checkbox', 'checked': 'checked' });
		el.importBtn = E('button', { 'class': 'cbi-button cbi-button-action', 'type': 'submit' }, '导入并热生效');

		// Sandbox
		el.tMethod = E('select', { 'class': 'cbi-input-select wl-plg-method', 'aria-label': '请求方法' }, METHODS.map(function(m) { return E('option', { 'value': m }, m); }));
		el.tUrl = E('input', { 'class': 'cbi-input-text', 'type': 'text', 'inputmode': 'url', 'spellcheck': 'false', 'autocomplete': 'off', 'placeholder': 'https://api.example.com/v1/feed', 'aria-label': '请求 URL' });
		el.tBody = E('textarea', { 'class': 'wl-code', 'rows': 4, 'spellcheck': 'false', 'placeholder': '{"data":{"ads":[{"id":1}]}}', 'aria-label': '模拟响应体' });
		el.tBtn = E('button', { 'class': 'cbi-button cbi-button-action', 'type': 'submit' }, '演练');
		el.tOut = E('div', { 'class': 'wl-plg-result', 'hidden': '' });

		this.paint();
		wl.every(5, L.bind(this.poll, this));

		return E('div', { 'class': 'wl-root' }, [
			wl.tabBar('plugins', el.navSub),
			el.banner,
			el.metrics,
			E('div', { 'class': 'wl-panel' }, [
				E('div', { 'class': 'wl-head' }, [
					E('div', {}, [
						E('div', { 'class': 'wl-title' }, [ '已安装插件', el.count ]),
						E('div', { 'class': 'wl-sub' }, '执行位置决定插件在软路由还是 iPhone / Mac 上运行，改动立即热生效')
					])
				]),
				el.list
			]),
			E('div', { 'class': 'wl-grid-2' }, [
				E('div', { 'class': 'wl-panel' }, [
					E('div', { 'class': 'wl-head' }, [
						E('div', {}, [
							E('div', { 'class': 'wl-title' }, '导入插件'),
							E('div', { 'class': 'wl-sub' }, 'Loon .plugin · Surge .sgmodule · Stash .stoverride · Quantumult X')
						])
					]),
					E('form', { 'class': 'wl-plg-form', 'submit': function(ev) { ev.preventDefault(); self.doImport(); } }, [
						el.url,
						el.srcToggle,
						el.src,
						E('div', { 'class': 'wl-plg-foot' }, [
							E('label', { 'class': 'wl-plg-field' }, [ '执行位置', el.place ]),
							E('label', { 'class': 'wl-plg-check', 'title': '把插件引用的远程 JS 脚本下载到路由器，断网或源站失效时仍可执行' }, [ el.fetch, '预拉取远程脚本' ]),
							el.importBtn
						])
					]),
					E('div', { 'class': 'wl-hint' }, '自动模式下规则两端都生效，MITM、重写与脚本只在一端执行，避免双重解密。导入后会同步到 iPhone / Mac 版 Lave。')
				]),
				el.mitm
			]),
			E('details', { 'class': 'wl-drawer' }, [
				E('summary', {}, [ 'Rewrite 与脚本沙箱', E('span', { 'class': 'wl-sub' }, '模拟一次请求 · 不产生真实流量') ]),
				E('div', { 'class': 'wl-drawer-body' }, [
					E('form', { 'class': 'wl-plg-test', 'submit': function(ev) { ev.preventDefault(); self.runTest(); } }, [
						E('div', { 'class': 'wl-sub-form' }, [ el.tMethod, el.tUrl, el.tBtn ]),
						E('label', { 'class': 'wl-acct-field' }, [
							E('span', {}, '模拟响应体（可选）'),
							el.tBody,
							E('span', { 'class': 'wl-sub' }, '填写后会继续演练 http-response 阶段的重写与脚本')
						])
					]),
					el.tOut
				])
			])
		]);
	},

	poll: function() {
		var self = this;
		if (this._busy) return Promise.resolve();
		return wl.get('/api/v1/plugins').then(function(st) {
			if (self._busy) return;
			self._st = st;
			self._err = '';
			self.paint();
		}).catch(function(err) {
			if (self._st) return;
			self._err = err.message;
			self.paint();
		});
	},

	reload: function() {
		var self = this;
		return Promise.all([
			wl.get('/api/v1/plugins'),
			wl.get('/api/v1/plugins/ca').catch(function() { return self._ca; })
		]).then(function(res) {
			self._st = res[0];
			self._ca = res[1];
			self._err = '';
		}).catch(function(err) {
			self._err = err.message;
		}).then(function() { self.paint(); });
	},

	/* Runs one mutation: `ctrl` stays disabled while it runs, the outcome is reported and the page
	 * reloads. Resolves to the reply, or null after a failure (already reported). */
	act: function(ctrl, job, ok, failPrefix, onFail) {
		var self = this, key = ctrl && ctrl.getAttribute('data-k');
		this._busy++;
		if (ctrl) ctrl.disabled = true;
		return job.then(function(res) {
			var msg = typeof ok === 'function' ? ok(res) : ok;
			if (msg) wl.notify(msg);
			self._busy--;
			return self.reload().then(function() {
				// A disabled control drops focus; hand it back to the same control in the rebuilt row.
				var ae = document.activeElement;
				if (key && (!ae || ae === document.body)) self.refocus(key);
				return res;
			});
		}, function(err) {
			self._busy--;
			wl.notify(failPrefix + '：' + err.message, true);
			if (onFail) onFail(err);
			return null;
		}).finally(function() { if (ctrl) ctrl.disabled = false; });
	},

	paint: function() {
		var st = this._st, el = this._el, J = wl.J;
		var s = (st && st.stats) || {}, plugins = (st && st.plugins) || [];
		var enabled = plugins.filter(function(p) { return p.enabled; }).length;

		el.navSub.textContent = st ? ('与 iPhone / Mac 同步 · 版本 r' + (st.revision || 0)) : '守护进程未响应';
		J.rollNumber(el.enabledV, st ? String(enabled) : '—');
		el.enabledS.textContent = !st ? '—' : (plugins.length ? ('已安装 ' + plugins.length + ' · 本机执行 ' + (s.activePlugins || 0)) : '尚未安装');
		J.rollNumber(el.rewriteV, st ? num(s.activeRewrites) : '—');
		el.rewriteS.textContent = st ? ('请求命中 ' + num(s.requestHits) + ' 次') : '—';
		J.rollNumber(el.scriptV, st ? num(s.activeScripts) : '—');
		el.scriptS.textContent = !st ? '—' : (s.jsEngineEnabled === false ? 'JS 引擎未启用' : ('运行 ' + num(s.scriptRuns) + ' · 出错 ' + num(s.scriptErrors)));
		J.rollNumber(el.mitmV, st ? num(s.mitmHostPatterns) : '—');
		el.mitmS.textContent = !st ? '—' : (st.mitmEnabled ? 'MITM 已开启' : 'MITM 未开启');

		var warns = (st && st.compileWarnings) || [];
		el.banner.hidden = !!st && !warns.length;
		el.banner.className = 'wl-banner ' + (st ? 'warn' : 'err');
		el.banner.textContent = !st
			? ('无法读取插件状态（' + this._err + '）。请先在「总览」启动 Lave 服务。')
			: ('插件编译提示 ' + warns.length + ' 条：' + warns.slice(0, 2).join('；') + (warns.length > 2 ? ' …' : ''));

		this.paintList();
		this.paintMitm();
	},

	/* Keyed rows: unchanged plugins keep their node (and any open argument editor with unsaved input);
	 * a rebuilt row gets keyboard focus back on the same control. */
	paintList: function() {
		var self = this, st = this._st, el = this._el, list = el.list, plugins = (st && st.plugins) || [];
		el.count.textContent = String(plugins.length);
		el.count.hidden = !st;
		if (!plugins.length) {
			this._rows = {};
			list.textContent = '';
			list.appendChild(!st ? E('div', { 'class': 'wl-empty' }, '启动 Lave 后即可在这里管理插件') : E('div', { 'class': 'wl-empty wl-plg-empty' }, [
				E('strong', {}, '还没有安装插件'),
				E('p', {}, '粘贴 Loon、Surge、Stash 或 Quantumult X 插件链接即可导入；在 iPhone 或 Mac 版 Lave 中安装的插件也会自动同步过来。'),
				E('button', { 'class': 'wl-link', 'type': 'button', 'click': function() { el.url.focus(); } }, '去导入')
			]));
			return;
		}
		var ae = document.activeElement, focusKey = (ae && list.contains(ae)) ? ae.getAttribute('data-k') : null;
		var rows = {}, nodes = plugins.map(function(p) {
			var sig = JSON.stringify(p) + (self._open[p.id] ? '|open' : '');
			var old = self._rows[p.id];
			var node = (old && old.sig === sig) ? old.node : self.row(p);
			rows[p.id] = { node: node, sig: sig };
			return node;
		});
		this._rows = rows;
		nodes.forEach(function(n, i) { if (list.children[i] !== n) list.insertBefore(n, list.children[i] || null); });
		while (list.children.length > nodes.length) list.removeChild(list.lastChild);
		if (focusKey && !list.contains(ae)) this.refocus(focusKey);
	},

	refocus: function(key) {
		Array.prototype.some.call(this._el.list.querySelectorAll('[data-k]'), function(n) {
			if (n.getAttribute('data-k') !== key) return false;
			n.focus();
			return true;
		});
	},

	row: function(p) {
		var self = this, open = !!this._open[p.id], args = p.arguments || [], name = p.name || p.id;
		var state = !p.enabled ? [ '', '已停用' ] : (p.active ? [ 'direct', '运行中' ] : [ '', '由 iPhone / Mac 执行' ]);
		var src = hostOf(p.sourceUrl);
		var meta = countParts(p);
		if (!meta.length) meta.push('没有规则或重写');
		if (src) meta.push('来源 ' + src);
		var warns = p.warnings || [];

		var place = placementSelect(p.placement, '执行位置', function(ev) {
			var sel = ev.target, prev = p.placement, label = sel.options[sel.selectedIndex].text;
			self.act(sel, wl.post('/api/v1/plugins/config', { id: p.id, placement: sel.value }), '「' + name + '」改为' + label, '修改失败', function() { sel.value = prev; });
		});
		place.setAttribute('data-k', p.id + ':place');

		var acts = [ place ];
		if (args.length) {
			acts.push(E('button', { 'class': 'cbi-button', 'type': 'button', 'aria-expanded': String(open), 'data-k': p.id + ':args', 'click': function() {
				self._open[p.id] = !open;
				self.paintList();
				var ed = !open && self._rows[p.id] && self._rows[p.id].node.querySelector('.wl-plg-args');
				if (ed) wl.J.enter(ed.children);
			} }, open ? '收起参数' : '参数 ' + args.length));
		}
		acts.push(E('button', { 'class': 'cbi-button cbi-button-negative', 'type': 'button', 'data-k': p.id + ':del', 'click': function(ev) {
			if (!window.confirm('删除插件「' + name + '」？它的规则、重写与脚本会立即停止生效。')) return;
			self.act(ev.currentTarget, wl.post('/api/v1/plugins/delete', { id: p.id }), '已删除「' + name + '」', '删除失败');
		} }, '删除'));
		acts.push(switchEl(p.enabled, (p.enabled ? '停用' : '启用') + '「' + name + '」', function(btn, next) {
			btn.setAttribute('aria-checked', String(next));
			self.act(btn, wl.post('/api/v1/plugins/toggle', { id: p.id, enabled: next }), (next ? '已启用「' : '已停用「') + name + '」', '切换失败', function() {
				btn.setAttribute('aria-checked', String(!next));
			});
		}, p.id + ':switch'));

		return E('div', { 'class': 'wl-acct-item wl-plg-item' + (p.enabled ? '' : ' wl-plg-off') }, [
			E('div', { 'class': 'wl-acct-main' }, [
				E('div', { 'class': 'wl-acct-name' }, [
					T('span', { 'title': name }, name),
					T('span', { 'class': 'wl-pill' }, fmtName(p.format)),
					E('span', { 'class': 'wl-pill ' + state[0] }, state[1])
				]),
				p.description ? T('div', { 'class': 'wl-plg-desc' }, p.description) : '',
				metaLine(meta),
				warns.length ? E('details', { 'class': 'wl-plg-warn' }, [
					E('summary', {}, warns.length + ' 条兼容提示'),
					E('ul', {}, warns.map(function(w) { return T('li', {}, w); }))
				]) : ''
			]),
			E('div', { 'class': 'wl-acct-acts' }, acts),
			open ? this.argsEditor(p) : ''
		]);
	},

	/* Inline editor for declared plugin arguments; only changed values are sent (the daemon merges). */
	argsEditor: function(p) {
		var self = this, resolved = p.resolvedArgs || {}, cur = {}, vals = {}, name = p.name || p.id;
		var fields = (p.arguments || []).map(function(a) {
			var v = resolved[a.name] != null ? String(resolved[a.name]) : String(a.defaultValue || '');
			var label = a.description || a.name, ctl;
			cur[a.name] = vals[a.name] = v;
			if (a.kind === 'switch') {
				ctl = switchEl(v === 'true', label, function(btn, next) {
					btn.setAttribute('aria-checked', String(next));
					vals[a.name] = next ? 'true' : 'false';
				});
			} else if (a.kind === 'select' && (a.options || []).length) {
				var opts = a.options.indexOf(v) < 0 ? a.options.concat([ v ]) : a.options;
				ctl = E('select', { 'class': 'cbi-input-select', 'aria-label': label, 'change': function(ev) { vals[a.name] = ev.target.value; } }, opts.map(function(o) {
					return T('option', { 'value': o, 'selected': o === v ? 'selected' : null }, o === '' ? '（空）' : o);
				}));
			} else {
				ctl = E('input', { 'class': 'cbi-input-text', 'type': a.kind === 'number' ? 'number' : 'text', 'value': v, 'spellcheck': 'false', 'aria-label': label,
					'input': function(ev) { vals[a.name] = ev.target.value; } });
			}
			var sub = [ a.description || '', a.defaultValue !== '' && a.defaultValue != null ? '默认 ' + a.defaultValue : '' ].filter(Boolean).join(' · ');
			return E('div', { 'class': 'wl-plg-arg' }, [
				E('div', { 'class': 'wl-plg-arg-k' }, [ T('span', { 'class': 'wl-mono' }, a.name), sub ? T('div', { 'class': 'wl-sub' }, sub) : '' ]),
				ctl
			]);
		});
		var save = E('button', { 'class': 'cbi-button cbi-button-action', 'type': 'submit' }, '保存参数');
		return E('form', { 'class': 'wl-plg-args', 'submit': function(ev) {
			ev.preventDefault();
			var patch = {}, changed = 0;
			Object.keys(vals).forEach(function(k) { if (vals[k] !== cur[k]) { patch[k] = vals[k]; changed++; } });
			if (!changed) { wl.notify('参数没有改动'); return; }
			self.act(save, wl.post('/api/v1/plugins/config', { id: p.id, args: patch }), '「' + name + '」的 ' + changed + ' 项参数已保存并热生效', '保存失败');
		} }, fields.concat([
			E('div', { 'class': 'wl-row' }, [ save, E('span', { 'class': 'wl-sub' }, '保存后插件立即重新编译') ])
		]));
	},

	paintMitm: function() {
		var self = this, st = this._st, n = this._el.mitm, on = !!(st && st.mitmEnabled);
		var ca = (st && st.mitmCa) || (!st && this._ca && this._ca.ca) || null;
		var hosts = (st && st.mitmInclude) || [];
		var sig = JSON.stringify([ !!st, on, ca && ca.sha256, hosts ]);
		if (sig === this._sigMitm) return;
		this._sigMitm = sig;
		n.textContent = '';
		n.appendChild(E('div', { 'class': 'wl-head' }, [
			E('div', {}, [
				E('div', { 'class': 'wl-title' }, [ 'MITM 与根证书', st ? E('span', { 'class': 'wl-pill ' + (on ? 'direct' : '') }, on ? '已开启' : '未开启') : '' ]),
				E('div', { 'class': 'wl-sub' }, '只解密插件声明的主机，用于执行重写与脚本')
			])
		]));
		if (!st) {
			n.appendChild(E('div', { 'class': 'wl-empty' }, '启动 Lave 后即可管理 MITM 根证书'));
			return;
		}
		var rows = ca ? [
			[ '根证书', T('span', {}, ca.commonName) ],
			[ 'SHA-256', T('span', { 'class': 'wl-mono', 'title': ca.sha256 }, fingerprint(ca.sha256)) ],
			[ '生成于', ca.createdAtMs ? new Date(ca.createdAtMs).toLocaleString('zh-CN', { year: 'numeric', month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—' ]
		] : [ [ '根证书', E('span', { 'class': 'wl-plg-none' }, '尚未生成（开启 MITM 时自动生成）') ] ];
		rows.push([ '解密主机', hosts.length
			? T('span', { 'class': 'wl-mono', 'title': hosts.join('\n') }, hosts.slice(0, 3).join('  ') + (hosts.length > 3 ? '  等 ' + hosts.length + ' 个' : ''))
			: E('span', { 'class': 'wl-plg-none' }, '无（插件未声明 MITM 主机）') ]);
		n.appendChild(kvList(rows));

		var dl = E('button', { 'class': 'cbi-button', 'type': 'button', 'title': '在 iPhone / Mac 上安装并信任此根证书', 'click': function(ev) { self.downloadProfile(ev.currentTarget); } }, '下载 .mobileconfig');
		dl.disabled = !ca;
		n.appendChild(E('div', { 'class': 'wl-row' }, [
			E('button', { 'class': 'cbi-button' + (on ? '' : ' cbi-button-action'), 'type': 'button', 'click': function(ev) {
				self.act(ev.currentTarget, wl.post('/api/v1/plugins/mitm', { enabled: !on }), on ? 'MITM 已关闭' : (ca ? 'MITM 已开启' : 'MITM 已开启，并生成了新的根证书'), '切换失败');
			} }, on ? '关闭 MITM' : '开启 MITM'),
			E('button', { 'class': 'cbi-button', 'type': 'button', 'click': function(ev) {
				if (ca && !window.confirm('轮换根证书？旧证书会立即失效，所有设备都要重新安装并信任新的描述文件。')) return;
				self.act(ev.currentTarget, wl.post('/api/v1/plugins/ca/generate', {}), ca ? '已轮换根证书，请在各设备重新安装描述文件' : '已生成根证书', '生成失败');
			} }, ca ? '轮换根证书' : '生成根证书'),
			dl
		]));
		n.appendChild(E('div', { 'class': 'wl-hint' }, 'iPhone 安装描述文件后，还需在「设置 › 通用 › 关于本机 › 证书信任设置」中开启完全信任。'));
	},

	downloadProfile: function(btn) {
		var self = this, want = this._st && this._st.mitmCa && this._st.mitmCa.sha256, have = this._ca;
		var job = (have && have.mobileconfig && have.ca && have.ca.sha256 === want)
			? Promise.resolve(have)
			: wl.get('/api/v1/plugins/ca').then(function(r) { self._ca = r; return r; });
		btn.disabled = true;
		job.then(function(r) {
			if (!r || !r.mobileconfig) throw new Error('尚未生成根证书');
			downloadTextFile('Lave-MITM-CA.mobileconfig', r.mobileconfig, 'application/x-apple-aspen-config');
		}).catch(function(err) {
			wl.notify('下载失败：' + err.message, true);
		}).finally(function() { btn.disabled = false; });
	},

	setPaste: function(on) {
		var el = this._el;
		el.src.hidden = !on;
		el.srcToggle.textContent = on ? '收起源码' : PASTE_LABEL;
		el.srcToggle.setAttribute('aria-expanded', String(on));
		if (on) el.src.focus();
	},

	doImport: function() {
		var self = this, el = this._el;
		var url = el.url.value.trim(), src = el.src.hidden ? '' : el.src.value.trim();
		if (!url && !src) {
			wl.notify('请填写插件链接，或展开「粘贴插件源码」', true);
			el.url.focus();
			return;
		}
		el.importBtn.textContent = '导入中…';
		this.act(el.importBtn, wl.post('/api/v1/plugins/import', {
			url: url || undefined,
			source: src || undefined,
			placement: el.place.value,
			fetchScripts: !!el.fetch.checked
		}), function(res) {
			var parts = countsText(res), w = (res.warnings || []).length;
			return '已导入「' + res.name + '」（' + fmtName(res.format) + '）' + (parts ? ' · ' + parts : '') + (w ? ' · ' + w + ' 条兼容提示' : '');
		}, '导入失败').then(function(res) {
			el.importBtn.textContent = '导入并热生效';
			if (!res) return;
			el.url.value = '';
			el.src.value = '';
			self.setPaste(false);
		});
	},

	runTest: function() {
		var self = this, el = this._el, url = el.tUrl.value.trim(), body = el.tBody.value;
		if (!url) { el.tUrl.focus(); return; }
		var payload = { method: el.tMethod.value, url: url };
		if (body.trim())
			payload.response = { status: 200, headers: { 'Content-Type': /^\s*[\[{]/.test(body) ? 'application/json' : 'text/plain; charset=utf-8' }, body: body };
		el.tBtn.disabled = true;
		el.tBtn.textContent = '演练中…';
		wl.post('/api/v1/plugins/test', payload).then(function(res) {
			self.showTest(res, payload);
		}).catch(function(err) {
			el.tOut.textContent = '';
			el.tOut.appendChild(T('div', { 'class': 'wl-banner err' }, '演练失败：' + err.message));
			el.tOut.hidden = false;
		}).finally(function() {
			el.tBtn.disabled = false;
			el.tBtn.textContent = '演练';
		});
	},

	/* Readable verdict of a sandbox run, with the raw reply underneath. */
	showTest: function(res, payload) {
		var out = this._el.tOut, st = this._st;
		var rq = res.requestResult || {}, act = rq.action || {}, rs = res.responseResult || null;
		var matched = (rq.matchedPlugins || []).concat(rs ? (rs.matchedPlugins || []) : []).filter(function(x, i, a) { return a.indexOf(x) === i; });
		var verdict, rows = [];

		rows.push([ '主机', T('span', { 'class': 'wl-mono' }, res.host || '—') ]);
		var https = /^https:/i.test(payload.url);
		rows.push([ 'MITM', !res.mitmHostMatched
			? (https ? '未命中 · 真实 HTTPS 流量不会经过重写与脚本' : '未命中')
			: (!res.mitmReady ? '命中，但尚未生成根证书' : (st && !st.mitmEnabled ? '命中，但 MITM 未开启' : '命中 · 真实流量会被解密')) ]);
		rows.push([ '命中插件', matched.length ? T('span', {}, matched.join('、')) : '无' ]);

		if (act.outcome === 'reject-connection') {
			verdict = [ 'reject', '拒绝连接', '插件在请求阶段直接断开了连接' ];
		} else if (act.outcome === 'short-circuit') {
			var r = act.response || {}, hd = r.headers || {}, loc = hd.Location || hd.location || '';
			verdict = [ 'warn', '插件直接响应 ' + (r.status || ''), '请求没有发往源站' ];
			rows.push([ '直接响应', T('span', { 'class': 'wl-mono' }, 'HTTP ' + r.status + (loc ? ' → ' + loc : '') + ' · ' + wl.fmtBytes(byteLen(r.body))) ]);
		} else {
			var nr = act.request || {}, rewritten = (nr.url && nr.url !== payload.url) || (nr.method && nr.method !== payload.method);
			verdict = rewritten ? [ 'direct', '改写后放行', '请求被插件改写后发往源站' ]
				: (matched.length ? [ 'direct', '放行', '请求原样发往源站' ] : [ '', '未命中', '没有插件处理这个请求' ]);
			rows.push([ rewritten ? '改写后请求' : '最终请求', T('span', { 'class': 'wl-mono' }, (nr.method || payload.method) + ' ' + (nr.url || payload.url)) ]);
		}
		if (rs && rs.response) {
			var changed = rs.response.body !== (payload.response && payload.response.body);
			rows.push([ '响应', 'HTTP ' + rs.response.status + ' · ' + wl.fmtBytes(byteLen(rs.response.body)) + (changed ? ' · 已被脚本修改' : ' · 未改动') ]);
		}
		var notes = (rq.notifications || []).concat(rs ? (rs.notifications || []) : []);
		if (notes.length) rows.push([ '通知', E('div', {}, notes.map(function(x) {
			return T('div', {}, [ x.title, x.subtitle, x.body ].filter(Boolean).join(' · ') + (x.pluginName ? '（' + x.pluginName + '）' : ''));
		})) ]);

		var logs = (rq.logs || []).concat(rs ? (rs.logs || []) : []);
		out.textContent = '';
		out.appendChild(E('div', { 'class': 'wl-plg-verdict' }, [ T('span', { 'class': 'wl-pill ' + verdict[0] }, verdict[1]), E('span', { 'class': 'wl-sub' }, verdict[2]) ]));
		out.appendChild(kvList(rows));
		if (logs.length) out.appendChild(T('pre', { 'class': 'wl-code wl-plg-log', 'aria-label': '脚本日志' }, logs.join('\n')));
		out.appendChild(E('details', { 'class': 'wl-plg-raw' }, [ E('summary', {}, '原始结果 JSON'), T('pre', { 'class': 'wl-code' }, JSON.stringify(res, null, 2)) ]));
		out.hidden = false;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
