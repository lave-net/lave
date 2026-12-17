'use strict';
'require view';
'require lave.api as wl';

return view.extend({
	load: function() {
		wl.ensureStylesheet();
		return wl.get('/api/v1/config').catch(function() { return null; });
	},

	render: function(cfg) {
		var self = this;
		this._applied = (cfg && cfg.wrlRules) || '';

		var el = this._el = {};
		el.dirty = E('span', { 'class': 'wl-dirty', 'hidden': '' }, '未应用');
		el.diag = E('div', { 'style': 'margin-top:10px' });
		el.editor = E('textarea', {
			'class': 'wl-code wl-editor',
			'wrap': 'off',
			'spellcheck': 'false',
			'placeholder': 'version 1\nrule suffix(openai.com) -> Proxy @dns(fake)\nexpect api.openai.com:443/tcp -> Proxy',
			'input': function() { self.syncDirty(); },
			'keydown': function(ev) {
				var mod = ev.metaKey || ev.ctrlKey;
				if (mod && ev.key === 'Enter') { ev.preventDefault(); self.check(); }
				else if (mod && ev.key.toLowerCase() === 's') { ev.preventDefault(); self.apply(); }
			}
		}, this._applied);
		el.quic = E('input', {
			'type': 'checkbox',
			'checked': cfg && cfg.preferReliableGoogle ? 'checked' : null,
			'change': function(ev) {
				wl.post('/api/v1/config', { preferReliableGoogle: ev.target.checked }, 'PUT').then(function() {
					wl.notify(ev.target.checked ? 'QUIC 秒退 H2 已开启' : 'QUIC 秒退 H2 已关闭');
				}).catch(function(err) {
					ev.target.checked = !ev.target.checked;
					wl.notify('设置失败：' + err.message, true);
				});
			}
		});
		this._sub = new wl.SubCard('rules', null, L.bind(this.importForeign, this));
		this._sub.load();

		return E('div', { 'class': 'wl-root' }, [
			wl.tabBar('rules'),
			this._sub.node,
			E('div', { 'class': 'wl-panel' }, [
				E('div', { 'class': 'wl-head' }, [
					E('div', {}, [
						E('div', { 'class': 'wl-title' }, [ '自定义规则', el.dirty ]),
						E('div', { 'class': 'wl-sub' }, 'WRL v1 · 优先于订阅规则 · 编译期验错 · 原子热重载')
					]),
					E('div', { 'class': 'wl-row' }, [
						E('label', { 'class': 'wl-row', 'style': 'font-size:13px;cursor:pointer;gap:6px', 'title': '自动拒绝代理域名的 UDP/443，让 YouTube / Chrome 立即回落 HTTP/2' }, [ el.quic, 'QUIC 秒退 H2' ]),
						E('button', { 'class': 'cbi-button', 'click': function() { self.check(); } }, '验错'),
						E('button', { 'class': 'cbi-button cbi-button-apply', 'click': function() { self.apply(); } }, '热应用')
					])
				]),
				el.editor,
				el.diag,
				E('div', { 'class': 'wl-hint' }, '⌘/Ctrl + Enter 验错 · ⌘/Ctrl + S 热应用')
			])
		]);
	},

	syncDirty: function() {
		this._el.dirty.hidden = this._el.editor.value === this._applied;
	},

	gotoLine: function(line) {
		var ed = this._el.editor, lines = ed.value.split('\n');
		if (!line || line > lines.length) return;
		var pos = 0;
		for (var i = 0; i < line - 1; i++) pos += lines[i].length + 1;
		ed.focus();
		ed.setSelectionRange(pos, pos + lines[line - 1].length);
		var lh = parseFloat(window.getComputedStyle(ed).lineHeight) || 19;
		ed.scrollTop = Math.max(0, (line - 1) * lh - ed.clientHeight / 3);
	},

	lineLink: function(line, text) {
		var self = this;
		return E('button', { 'class': 'wl-link', 'click': function() { self.gotoLine(line); } }, text || ('第 ' + line + ' 行'));
	},

	check: function() {
		var self = this, el = this._el;
		wl.post('/api/v1/wrl/check', { source: el.editor.value }).then(function(res) {
			var r = res.report || {}, diags = r.diagnostics || [];
			var box = E('div', { 'class': 'wl-banner ' + (diags.length ? 'warn' : 'ok') }, [
				E('strong', {}, '编译通过'),
				' · ' + r.ruleCount + ' 条规则 · ' + r.setCount + ' 个集合 · ' + r.passedExpectations + ' 条断言通过' + (diags.length ? '' : ' · 0 告警')
			]);
			if (diags.length)
				box.appendChild(E('ul', {}, diags.map(function(d) {
					return E('li', {}, [ self.lineLink(d.line), ' [' + d.code + '] ' + d.message ]);
				})));
			el.diag.innerHTML = '';
			el.diag.appendChild(box);
		}).catch(function(err) {
			var line = err.data && err.data.line;
			el.diag.innerHTML = '';
			el.diag.appendChild(E('div', { 'class': 'wl-banner err' }, [ line ? self.lineLink(line) : '编译失败', '：' + err.message ]));
			if (line) self.gotoLine(line);
		});
	},

	apply: function() {
		var self = this, el = this._el, source = el.editor.value;
		wl.post('/api/v1/config', { wrlRules: source }, 'PUT').then(function(r) {
			self._applied = source;
			self.syncDirty();
			el.diag.innerHTML = '';
			wl.notify('规则已原子热生效（纪元 #' + r.configEpoch + '）');
		}).catch(function(err) {
			wl.notify('未应用，旧规则仍在运行：' + err.message, true);
		});
	},

	/* Converts pasted Clash / Surge / sing-box / AdGuard text and appends it to the editor. */
	importForeign: function(content) {
		var self = this, el = this._el;
		return wl.post('/api/v1/wrl/import', { content: content, defaultAction: 'Proxy' }).then(function(res) {
			var r = res.result || {};
			// Drop `version` and the importer's catch-all `rule default`: in the custom rules it
			// would match everything and the subscription rules behind it could never apply.
			var body = String(r.wrl || '').split('\n').filter(function(l) { return !/^\s*(version\b|rule default\b)/.test(l); }).join('\n').trim();
			var cur = el.editor.value.trim();
			el.editor.value = cur ? (cur + '\n\n# 导入自 ' + r.detectedFormat + '\n' + body + '\n') : ('version 1\n' + body + '\n');
			self.syncDirty();
			wl.notify('已识别 ' + r.detectedFormat + '，追加 ' + r.importedRules + ' 条到自定义规则；验错后点「热应用」生效');
		});
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
