'use strict';
'require baseclass';
'require rpc';
'require ui';
'require poll';
'require lave.junction as junction';

var callStatus = rpc.declare({ object: 'luci.lave', method: 'status', expect: {} });
var callServiceCtl = rpc.declare({ object: 'luci.lave', method: 'service_ctl', params: [ 'action' ], expect: {} });
var callApiGet = rpc.declare({ object: 'luci.lave', method: 'api_get', params: [ 'path' ], expect: {} });
var callApiPost = rpc.declare({ object: 'luci.lave', method: 'api_post', params: [ 'path', 'method', 'body' ], expect: {} });
var callPairInfo = rpc.declare({ object: 'luci.lave', method: 'pair_info', expect: {} });
var callUpdateSub = rpc.declare({ object: 'luci.lave', method: 'update_sub', params: [ 'kind' ], expect: {} });
var callLogs = rpc.declare({ object: 'luci.lave', method: 'logs', params: [ 'lines' ], expect: {} });
var callNftLive = rpc.declare({ object: 'luci.lave', method: 'nft_live', expect: {} });
var callTuneCheck = rpc.declare({ object: 'luci.lave', method: 'tune_check', expect: {} });
var callTuneStatus = rpc.declare({ object: 'luci.lave', method: 'tune_status', expect: {} });
var callTuneApply = rpc.declare({ object: 'luci.lave', method: 'tune_apply', params: [ 'ids' ], expect: {} });
var callTuneUndo = rpc.declare({ object: 'luci.lave', method: 'tune_undo', expect: {} });

var SRC_LABEL = { profile: '订阅', wrl: 'WRL', module: '模块', resource: '规则集', forced: '锁定', global_proxy: '全局', direct_mode: '直连模式' };
var GROUP_KIND = { 'select': '手选', 'url-test': '自动测速', 'fallback': '故障转移', 'load-balance': '负载均衡' };
function ensureStylesheet() {
	if (document.getElementById('lave-switchyard-css'))
		return;
	document.head.appendChild(E('link', {
		'id': 'lave-switchyard-css',
		'rel': 'stylesheet',
		'href': L.resource('lave/switchyard.css') + '?v=20261212atlas1'
	}));
}

function cityIndex(atlas, name) {
	var text = name.toUpperCase(), tokens = text.split(/[^A-Z]+/), i = 64;
	atlas.some(function(group) {
		var best = 0;
		group.forEach(function(list, j) {
			list.forEach(function(v) {
				var k = v.toUpperCase();
				if (k.length > best && (/^[A-Z]+$/.test(k) ? tokens.includes(k) : text.includes(k))) {
					best = k.length;
					i = j;
				}
			});
		});
		return best > 0;
	});
	return i;
}

var atlasLoad;
function paintCity(icon, name) {
	if (icon._cityName === name) return;
	icon._cityName = name;
	if (!atlasLoad) atlasLoad = fetch(L.resource('lave/atlas.json') + '?v=1').then(function(r) {
		if (!r.ok) throw new Error('atlas');
		return r.json();
	});
	atlasLoad.then(function(atlas) {
		if (icon._cityName !== name) return;
		var i = cityIndex(atlas, name);
		icon.style.setProperty('--x', i % 8 * 100 / 7 + '%');
		icon.style.setProperty('--y', Math.floor(i / 8) * 100 / 17 + '%');
	}).catch(function() { atlasLoad = null; });
}

function brand() {
	var svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
	svg.setAttribute('viewBox', '152 152 720 720');
	svg.setAttribute('aria-hidden', 'true');
	['M154.23 472 L300.59 472 A200 200 0 0 0 442.01 413.42 L501.42 354.01 A280 280 0 0 1 699.41 272 L780.33 272 A360 360 0 0 0 154.23 472 Z', 'M444.81 512 A280 280 0 0 0 498.58 469.99 L557.99 410.58 A200 200 0 0 1 699.41 352 L834.49 352 A360 360 0 0 1 834.49 672 L699.41 672 A200 200 0 0 1 557.99 613.42 L498.58 554.01 A280 280 0 0 0 444.81 512 Z', 'M154.23 552 L300.59 552 A200 200 0 0 1 442.01 610.58 L501.42 669.99 A280 280 0 0 0 699.41 752 L780.33 752 A360 360 0 0 1 154.23 552 Z'].forEach(function(d) {
		var path = document.createElementNS(svg.namespaceURI, 'path');
		path.setAttribute('d', d);
		path.setAttribute('fill', 'currentColor');
		svg.appendChild(path);
	});
	return svg;
}

var TABS = [ [ 'overview', '总览' ], [ 'exits', '出口' ], [ 'rules', '规则' ], [ 'plugins', '插件' ], [ 'settings', '设置' ] ];
function tabBar(active, sub) {
	var bar = E('nav', { 'class': 'la-tabs', 'aria-label': 'Lave' }, TABS.map(function(t) {
		return E('a', { 'href': L.url('admin/services/lave', t[0]), 'aria-current': t[0] === active ? 'page' : null }, t[1]);
	}));
	if (active === 'overview') {
		bar.insertBefore(E('a', { 'href': '#lave-devices' }, '设备'), bar.children[1]);
		bar.insertBefore(E('a', { 'href': '#lave-requests' }, '请求记录'), bar.children[4]);
	}
	return E('div', { 'class': 'wl-nav' }, [
		E('div', { 'class': 'la-brand' }, [ brand(), 'Lave', E('small', {}, '软路由') ]),
		bar, sub ? E('div', { 'class': 'wl-sub' }, sub) : ''
	]);
}

/* Polls fn every `sec` seconds while the tab is visible; returns the poll function. */
function every(sec, fn) {
	var f = function() { return document.hidden ? Promise.resolve() : fn(); };
	poll.add(f, sec);
	document.addEventListener('visibilitychange', function() { if (!document.hidden) fn(); });
	return f;
}

function fmtBytes(n) {
	n = Number(n || 0);
	var units = [ 'B', 'KB', 'MB', 'GB', 'TB' ], i = 0;
	while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
	return (i === 0 ? n.toFixed(0) : n.toFixed(1)) + ' ' + units[i];
}

function fmtUptime(s) {
	s = Number(s || 0);
	var d = Math.floor(s / 86400);
	var hms = [ Math.floor((s % 86400) / 3600), Math.floor((s % 3600) / 60), s % 60 ].map(function(x) {
		return String(x).padStart(2, '0');
	}).join(':');
	return d ? (d + ' 天 ' + hms) : hms;
}

function tone(ms) {
	if (ms == null || ms >= 99999) return 'bad';
	return ms <= 80 ? 'good' : (ms <= 200 ? 'mid' : 'bad');
}

function msText(ms) {
	return ms == null ? '—' : (ms >= 99999 ? '超时' : ms + ' ms');
}

/* Classifies by the final exit: a policy group may still resolve to DIRECT. */
function classifyFlow(f) {
	var exit = String(f.exit || '').toUpperCase(), act = String(f.action || '').toUpperCase();
	if (exit === 'DIRECT' || act === 'DIRECT') return 'direct';
	if (exit.indexOf('REJECT') === 0 || act.indexOf('REJECT') === 0) return 'reject';
	return 'proxy';
}

function routeOf(f) {
	var dec = classifyFlow(f), act = String(f.action || ''), label = f.exit;
	if (dec === 'direct') label = '直连';
	else if (dec === 'reject') label = /quic/i.test(act) ? 'QUIC 回落' : (/drop/i.test(act + f.exit) ? '丢弃' : '拒绝');
	return { dec: dec, label: label, via: (!/^(direct|reject|failed)/i.test(act) && act !== f.exit) ? act : '' };
}

/* Messages often carry node, group or plugin names from remote sources: keep them as a text node
 * (a bare string child would be assigned as innerHTML by LuCI's E()). */
function notify(msg, isErr) {
	var node = E('p', {}, [ String(msg) ]);
	if (ui.addTimeLimitedNotification)
		ui.addTimeLimitedNotification(null, node, isErr ? 6000 : 3000, isErr ? 'danger' : 'info');
	else
		ui.addNotification(null, node, isErr ? 'danger' : 'info');
}

/* Rejects daemon `{ ok: false, error }` replies so callers can use a single catch. */
function unwrap(res) {
	if (!res || res.ok === false) {
		var err = new Error((res && res.error) || '请求失败');
		err.data = res || {};
		throw err;
	}
	return res;
}

function apiGet(path) {
	return callApiGet(path).then(unwrap);
}

function apiPost(path, payload, method) {
	return callApiPost(path, method || 'POST', JSON.stringify(payload || {})).then(unwrap);
}

/* Appends a one-line WRL rule to the live rule set and hot-applies it. */
function addQuickRule(host, action) {
	return apiGet('/api/v1/config').then(function(cfg) {
		var cur = String(cfg.wrlRules || '').trim();
		if (cur.indexOf('version') !== 0) cur = 'version 1\n' + cur;
		var isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.indexOf(':') !== -1;
		var rule = isIp ? ('rule ip(' + host + ') @no-resolve -> ' + action) : ('rule domain(' + host + ') -> ' + action);
		return apiPost('/api/v1/config', { wrlRules: cur + '\n' + rule + '\n' }, 'PUT').then(function() {
			notify('已热添加：' + rule);
			return rule;
		});
	});
}

var MULTI_TLD = { 'com.cn':1,'net.cn':1,'org.cn':1,'gov.cn':1,'edu.cn':1,'ac.cn':1,'co.uk':1,'org.uk':1,'ac.uk':1,'gov.uk':1,'co.jp':1,'ne.jp':1,'or.jp':1,'com.hk':1,'com.tw':1,'org.tw':1,'com.au':1,'com.sg':1,'co.kr':1 };

function suggestDomainSuffix(host) {
	var clean = String(host || '').trim().toLowerCase().replace(/^\+\.|^\*\.|^\./, '').replace(/\.$/, '');
	if (!clean || /^(\d{1,3}\.){3}\d{1,3}(\/\d+)?$/.test(clean) || clean.indexOf(':') !== -1) return clean;
	var parts = clean.split('.').filter(Boolean);
	if (parts.length <= 2) return clean;
	var last2 = parts.slice(-2).join('.');
	if (MULTI_TLD[last2] && parts.length >= 3) return parts.slice(-3).join('.');
	return last2;
}

function safeZhiduOrigin(origin) {
	var s = String(origin || '').trim().replace(/\/+$/, '');
	if (!s || /[@"'<>\\\s]/.test(s)) return 'https://app.zhidu.app';
	if (/^https:\/\/[^/\s@]+$/.test(s) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(s)) return s;
	return 'https://app.zhidu.app';
}

function zhiduRuleUrl(origin, host, currentDecision, collectionName) {
	var base = safeZhiduOrigin(origin);
	var raw = String(host || '').trim().replace(/^\[|\]$/g, '');
	var isIp = /^(\d{1,3}\.){3}\d{1,3}(\/\d+)?$/.test(raw) || raw.indexOf(':') !== -1;
	var kind = isIp ? 'ip-cidr' : 'domain-suffix';
	var act = currentDecision === 'direct' ? 'proxy' : 'direct';
	var val = isIp ? (raw.indexOf('/') === -1 ? (raw + (raw.indexOf(':') !== -1 ? '/128' : '/32')) : raw) : suggestDomainSuffix(raw);
	return base + '/?laveRule=1&domain=' + encodeURIComponent(val || '') + '&action=' + act + '&kind=' + kind + (collectionName ? ('&collectionName=' + encodeURIComponent(collectionName)) : '');
}

var QR_V_M = [[26,10,1,16,0,0],[44,16,1,28,0,0],[70,26,1,44,0,0],[100,18,2,32,0,0],[134,24,2,43,0,0],[172,16,4,27,0,0],[196,18,4,31,0,0],[242,22,2,38,2,39],[292,22,3,36,2,37],[346,26,4,43,1,44]];
var QR_ALIGN = [[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50]];
var QR_EXP = new Uint8Array(512), QR_LOG = new Uint8Array(256);
(function() {
	for (var x = 1, i = 0; i < 255; i++) { QR_EXP[i] = x; QR_LOG[x] = i; x <<= 1; if (x & 256) x ^= 0x11d; }
	for (var j = 255; j < 512; j++) QR_EXP[j] = QR_EXP[j - 255];
})();

function qrSvgNode(text) {
	var bytes = new TextEncoder().encode(String(text || ''));
	var ver = 0;
	for (var v = 1; v <= QR_V_M.length; v++) {
		var sp = QR_V_M[v - 1];
		if (4 + (v < 10 ? 8 : 16) + bytes.length * 8 <= (sp[2] * sp[3] + sp[4] * sp[5]) * 8) { ver = v; break; }
	}
	if (!ver) return E('div', { 'class': 'wl-sub' }, '配对链接较长，请使用下方复制按钮。');
	var spec = QR_V_M[ver - 1], ec = spec[1], g1 = spec[2], d1 = spec[3], g2 = spec[4], d2 = spec[5];
	var cap = g1 * d1 + g2 * d2, bits = [];
	var push = function(val, w) { for (var k = w - 1; k >= 0; k--) bits.push((val >>> k) & 1); };
	push(4, 4); push(bytes.length, ver < 10 ? 8 : 16);
	for (var bi = 0; bi < bytes.length; bi++) push(bytes[bi], 8);
	for (var t = 0; t < Math.min(4, cap * 8 - bits.length); t++) bits.push(0);
	while (bits.length % 8) bits.push(0);
	var data = new Uint8Array(cap), di = 0;
	for (var p = 0; p < bits.length; p += 8) { var acc = 0; for (var b = 0; b < 8; b++) acc = (acc << 1) | bits[p + b]; data[di++] = acc; }
	for (var pad = 0; di < cap; pad++) data[di++] = pad & 1 ? 0x11 : 0xec;
	var gf = function(a, b) { return a && b ? QR_EXP[QR_LOG[a] + QR_LOG[b]] : 0; };
	var gen = new Uint8Array([1]);
	for (var gi = 0; gi < ec; gi++) {
		var nx = new Uint8Array(gen.length + 1);
		for (var gj = 0; gj < gen.length; gj++) { nx[gj] ^= gen[gj]; nx[gj + 1] ^= gf(gen[gj], QR_EXP[gi]); }
		gen = nx;
	}
	var rs = function(blk) {
		var r = new Uint8Array(ec);
		for (var k = 0; k < blk.length; k++) {
			var f = blk[k] ^ r[0]; r.copyWithin(0, 1); r[ec - 1] = 0;
			if (f) for (var j = 0; j < ec; j++) r[j] ^= gf(gen[j + 1], f);
		}
		return r;
	};
	var dbs = [], ebs = [], off = 0;
	for (var i1 = 0; i1 < g1; i1++) { var s1 = data.subarray(off, off + d1); off += d1; dbs.push(s1); ebs.push(rs(s1)); }
	for (var i2 = 0; i2 < g2; i2++) { var s2 = data.subarray(off, off + d2); off += d2; dbs.push(s2); ebs.push(rs(s2)); }
	var cw = [];
	for (var ic = 0; ic < Math.max(d1, d2); ic++) dbs.forEach(function(blk) { if (ic < blk.length) cw.push(blk[ic]); });
	for (var ie = 0; ie < ec; ie++) ebs.forEach(function(blk) { cw.push(blk[ie]); });
	var sz = ver * 4 + 17, fn = new Uint8Array(sz * sz), m = new Uint8Array(sz * sz);
	var sf = function(r, c, d) { if (r >= 0 && r < sz && c >= 0 && c < sz) { fn[r * sz + c] = 1; m[r * sz + c] = d ? 1 : 0; } };
	var finder = function(top, left) { for (var y = -1; y <= 7; y++) for (var x = -1; x <= 7; x++) { var dist = Math.max(Math.abs(y - 3), Math.abs(x - 3)); sf(top + y, left + x, dist !== 2 && dist !== 4); } };
	finder(0, 0); finder(0, sz - 7); finder(sz - 7, 0);
	for (var ti = 8; ti < sz - 8; ti++) { sf(6, ti, ti % 2 === 0); sf(ti, 6, ti % 2 === 0); }
	QR_ALIGN[ver - 1].forEach(function(ry) { QR_ALIGN[ver - 1].forEach(function(rx) {
		if ((ry <= 8 && rx <= 8) || (ry <= 8 && rx >= sz - 9) || (ry >= sz - 9 && rx <= 8)) return;
		for (var y = -2; y <= 2; y++) for (var x = -2; x <= 2; x++) sf(ry + y, rx + x, Math.max(Math.abs(y), Math.abs(x)) !== 1);
	}); });
	for (var fi = 0; fi <= 8; fi++) if (fi !== 6) { sf(8, fi, 0); sf(fi, 8, 0); }
	for (var f2 = 0; f2 < 8; f2++) sf(8, sz - 1 - f2, 0);
	for (var f3 = 0; f3 < 7; f3++) sf(sz - 1 - f3, 8, 0);
	sf(sz - 8, 8, 1);
	if (ver >= 7) {
		var vrem = ver << 12; for (var vi = 17; vi >= 12; vi--) if (vrem & (1 << vi)) vrem ^= 0x1f25 << (vi - 12);
		var vb = (ver << 12) | vrem;
		for (var vbi = 0; vbi < 18; vbi++) { var vd = (vb >>> vbi) & 1, va = Math.floor(vbi / 3), vbb = (vbi % 3) + sz - 11; sf(va, vbb, vd); sf(vbb, va, vd); }
	}
	var idx = 0, tot = cw.length * 8;
	for (var rt = sz - 1; rt >= 1; rt -= 2) {
		if (rt === 6) rt = 5;
		var up = ((rt + 1) & 2) === 0;
		for (var stp = 0; stp < sz; stp++) {
			var r = up ? sz - 1 - stp : stp;
			for (var dx = 0; dx < 2; dx++) {
				var c = rt - dx;
				if (fn[r * sz + c]) continue;
				m[r * sz + c] = idx < tot ? ((cw[idx >>> 3] >>> (7 - (idx & 7))) & 1) : 0;
				idx++;
			}
		}
	}
	for (var mr = 0; mr < sz; mr++) for (var mc = 0; mc < sz; mc++) if (!fn[mr * sz + mc] && (mr + mc) % 2 === 0) m[mr * sz + mc] ^= 1;
	var fmt = 0x5412;
	var tl = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
	for (var k1 = 0; k1 < 15; k1++) m[tl[k1][0] * sz + tl[k1][1]] = (fmt >>> (14 - k1)) & 1;
	for (var k2 = 0; k2 < 7; k2++) m[(sz - 1 - k2) * sz + 8] = (fmt >>> (14 - k2)) & 1;
	for (var k3 = 0; k3 < 8; k3++) m[8 * sz + (sz - 8 + k3)] = (fmt >>> (7 - k3)) & 1;
	var q = 4, vbSz = sz + q * 2, path = [];
	for (var pr = 0; pr < sz; pr++) for (var pc = 0; pc < sz; ) {
		if (!m[pr * sz + pc]) { pc++; continue; }
		var start = pc; while (pc < sz && m[pr * sz + pc]) pc++;
		path.push('M' + (start + q) + ',' + (pr + q) + 'h' + (pc - start) + 'v1h-' + (pc - start) + 'z');
	}
	var wrap = E('div', { 'style': 'background:#fff;padding:10px;border-radius:10px;border:1px solid #e1e4ea;display:inline-block' });
	wrap.innerHTML = '<svg viewBox="0 0 ' + vbSz + ' ' + vbSz + '" width="180" height="180" style="display:block;shape-rendering:crispEdges;stroke:none;stroke-width:0" role="img" aria-label="Lave 软路由配对二维码"><rect width="' + vbSz + '" height="' + vbSz + '" fill="#fff" stroke="none"/><path d="' + path.join('') + '" fill="#000" stroke="none"/></svg>';
	return wrap;
}

function relTime(ms) {
	if (!ms) return '尚未更新';
	var d = Math.max(0, (Date.now() - ms) / 1000);
	return d < 60 ? '刚刚更新' : (d < 3600 ? Math.floor(d / 60) + ' 分钟前更新' : (d < 86400 ? Math.floor(d / 3600) + ' 小时前更新' : Math.floor(d / 86400) + ' 天前更新'));
}

function clockText(ms) {
	if (!ms) return '';
	var t = new Date(ms), now = new Date();
	var hm = String(t.getHours()).padStart(2, '0') + ':' + String(t.getMinutes()).padStart(2, '0');
	var day = Math.round((new Date(t.toDateString()) - new Date(now.toDateString())) / 86400000);
	return day <= 0 ? '今天 ' + hm : (day === 1 ? '明天 ' + hm : (t.getMonth() + 1) + ' 月 ' + t.getDate() + ' 日 ' + hm);
}

var SVG_NS = 'http://www.w3.org/2000/svg';
function svgIcon(paths) {
	var svg = document.createElementNS(SVG_NS, 'svg');
	svg.setAttribute('viewBox', '0 0 24 24');
	svg.setAttribute('fill', 'none');
	svg.setAttribute('stroke', 'currentColor');
	svg.setAttribute('stroke-width', '2.2');
	svg.setAttribute('stroke-linecap', 'round');
	svg.setAttribute('stroke-linejoin', 'round');
	paths.forEach(function(d) {
		var p = document.createElementNS(SVG_NS, d.charAt(0) === 'c' ? 'circle' : 'path');
		if (d.charAt(0) === 'c') {
			var a = d.slice(1).split(',');
			p.setAttribute('cx', a[0]); p.setAttribute('cy', a[1]); p.setAttribute('r', a[2]);
		} else p.setAttribute('d', d);
		svg.appendChild(p);
	});
	return svg;
}

var SUB_TEXT = {
	rules: {
		title: '规则订阅', invite: '接入规则订阅', idle: '当前只使用你的自定义规则',
		icon: [ 'M5 21V11a6 6 0 0 1 6-6h8', 'M16 2l3 3-3 3', 'M5 15a4 4 0 0 0 4 4h6' ],
		desc: '粘贴织渡「发布」页的订阅地址，或任意 Clash / Mihomo、Surge、Loon 配置链接。路由器会在本机解析、展开其中的远程规则列表并定时更新；你写的自定义规则始终优先。',
		placeholder: 'https://sub.zhidu.app/s/…/loon.conf',
		paste: [ '粘贴规则文本，转换后追加到自定义规则', '粘贴 Clash / Surge / sing-box 规则或 AdGuard 列表，如 DOMAIN-SUFFIX,github.com,Proxy', '转换并追加' ],
		stats: function(st) { return [ [ '规则', st.mainRuleCount != null ? st.mainRuleCount : st.ruleCount ], [ '外部列表', st.listCount ], [ '列表条目', st.listRuleCount ] ]; }
	},
	nodes: {
		title: '织渡 / 节点订阅', invite: '接入织渡或机场订阅', idle: '尚未接入织渡或机场订阅',
		icon: [ 'c12,12,3', 'c5,6,2', 'c19,6,2', 'c12,20,2', 'M7 7l3 3M17 7l-3 3M12 15v3' ],
		desc: '粘贴织渡「订阅交付」的 Lave 专属链接（lave.json）或 Mihomo 链接（将自动升级为原生 Lave 完整配置），也支持任意 Clash / Base64 / anytls:// · trojan:// · ss:// 订阅。支持 ETag/304 轻量检测，TPROXY 与 TUN 均零断网热切换。',
		placeholder: 'https://sub.zhidu.app/s/…/lave.json',
		paste: [ '没有链接？粘贴订阅内容一次性导入', '粘贴 Lave routing.json / Mihomo YAML / Base64 / anytls:// · trojan:// · ss:// 链接', '解析并切换' ],
		stats: function(st) { return [ [ '节点', st.nodeCount ], [ '策略组', st.groupCount ], [ '规则', st.ruleCount ] ]; }
	}
};
var INTERVALS = [ [ 6, '每 6 小时' ], [ 12, '每 12 小时' ], [ 24, '每天' ], [ 72, '每 3 天' ], [ 168, '每周' ] ];

/* Subscription source card shared by the Rules (rule link) and Exits (node link) views.
 * `onPaste(text)` handles the one-off paste (rules: append to the custom WRL editor); without
 * it pasted node content replaces the routing profile. */
var SubCard = baseclass.extend({
	__init__: function(kind, onUpdated, onPaste) {
		this.kind = kind;
		this.T = SUB_TEXT[kind];
		this.onUpdated = onUpdated;
		this.onPaste = onPaste;
		this.st = null;
		this.editing = false;
		this.paste = false;
		this.timer = null;
		this.node = E('div', { 'class': 'wl-panel' }, E('div', { 'class': 'wl-empty' }, '正在读取订阅状态…'));
	},

	load: function() {
		var self = this;
		if (this.st && !this.node.isConnected) return Promise.resolve();
		return apiGet('/api/v1/subscriptions').then(function(r) { self.apply(r[self.kind]); }).catch(function() {
			if (self.st) {
				if (self.st.updating) self.timer = window.setTimeout(L.bind(self.load, self), 1500);
				return;
			}
			self.node.innerHTML = '';
			self.node.appendChild(E('div', { 'class': 'wl-empty' }, '启动 Lave 后即可在这里管理' + self.T.title));
		});
	},

	apply: function(st) {
		var prev = this.st;
		this.st = st;
		if (prev && prev.updating && !st.updating) {
			notify(st.lastError ? (this.T.title + '更新失败：' + st.lastError) : (st.notModified ? (this.T.title + '已是最新（304）') : (this.T.title + '已更新')), !!st.lastError);
			if (this.onUpdated) this.onUpdated();
		}
		if (!this.editing && !this.paste) this.render();
		window.clearTimeout(this.timer);
		if (st.updating) this.timer = window.setTimeout(L.bind(this.load, this), 1200);
	},

	save: function(body) {
		var self = this;
		return apiPost('/api/v1/subscriptions/' + this.kind, body, 'PUT').then(function(r) { self.apply(r.status); return r; });
	},

	act: function(btn, promise) {
		if (btn) btn.disabled = true;
		return promise.catch(function(err) { notify(err.message, true); }).finally(function() { if (btn) btn.disabled = false; });
	},

	render: function() {
		var self = this, st = this.st, T = this.T, n = this.node;
		n.innerHTML = '';
		var head = function(title, sub, right) {
			return E('div', { 'class': 'wl-sub-head' }, [
				E('span', { 'class': 'wl-sub-icon' }, svgIcon(T.icon)),
				E('div', { 'class': 'wl-sub-titles' }, [ E('div', { 'class': 'wl-title' }, title), E('div', { 'class': 'wl-sub' }, sub) ]),
				right || ''
			]);
		};
		if (!st.linked || this.editing) {
			var input = E('input', { 'class': 'cbi-input-text', 'type': 'url', 'required': '', 'spellcheck': 'false', 'placeholder': T.placeholder, 'aria-label': '订阅地址' });
			n.appendChild(head(this.editing ? '更换订阅地址' : T.invite, this.editing ? ('当前：' + st.urlHint) : T.idle));
			n.appendChild(E('p', { 'class': 'wl-sub-desc' }, T.desc));
			n.appendChild(E('form', { 'class': 'wl-sub-form', 'submit': function(ev) {
				ev.preventDefault();
				var btn = ev.target.querySelector('button[type=submit]');
				var url = input.value.trim();
				var isZhiduLink = /\/s\/[^/\s]+\/(lave\.json|mihomo\.yaml|shadowrocket\.yaml)(\?|$)/i.test(url);
				self.act(btn, self.save({
					url: url,
					applyNow: true,
					clearRulesSub: self.kind === 'nodes' && isZhiduLink
				}).then(function(res) {
					self.editing = false;
					self.render();
					notify(res && res.clearedRulesSub ? '已接入织渡并自动停用旧版规则订阅，正在同步…' : '已接入，正在读取订阅…');
				}));
			} }, [
				input,
				E('button', { 'class': 'cbi-button cbi-button-action', 'type': 'submit' }, this.editing ? '保存并更新' : '接入'),
				this.editing ? E('button', { 'class': 'cbi-button', 'type': 'button', 'click': function() { self.editing = false; self.render(); } }, '取消') : ''
			]));
			if (st.lastError && !this.editing) n.appendChild(E('div', { 'class': 'wl-sub-note bad' }, [ st.lastError ]));
			if (!this.editing) this.renderPaste(n);
			return;
		}
		var stats = st.stats || {}, z = st.zhidu || null;
		var updateBtn = E('button', { 'class': 'cbi-button', 'click': function(ev) {
			self.act(ev.target, apiPost('/api/v1/subscriptions/' + self.kind + '/update', {}).then(function(r) { self.apply(r.status); }));
		} }, st.updating ? '更新中…' : '立即更新');
		if (st.updating) updateBtn.disabled = true;
		var titleText = (z && z.collectionName) ? z.collectionName : T.title;
		var subParts = [ st.host || '已接入' ];
		if (z && z.releaseId) subParts.push('版本 ' + String(z.releaseId).slice(0, 8));
		subParts.push(st.updating ? '正在更新…' : (st.notModified ? '已是最新（304）· ' + relTime(st.lastCheckedMs || st.lastOkMs) : relTime(st.lastOkMs)));
		var actions = [ updateBtn ];
		if (!st.updating) {
			actions.push(E('button', { 'class': 'cbi-button', 'title': '忽略 ETag 强制重新拉取', 'click': function(ev) {
				self.act(ev.target, apiPost('/api/v1/subscriptions/' + self.kind + '/update', { force: true }).then(function(r) { self.apply(r.status); }));
			} }, '强制刷新'));
		}
		if (st.workbenchUrl) {
			actions.push(E('a', {
				'class': 'cbi-button',
				'href': safeZhiduOrigin(st.workbenchUrl),
				'target': '_blank',
				'rel': 'noopener noreferrer',
				'style': 'text-decoration:none'
			}, '打开织渡 ↗'));
		}
		actions.push(
			E('button', { 'class': 'cbi-button', 'click': function() { self.editing = true; self.render(); } }, '更换'),
			E('button', { 'class': 'cbi-button cbi-button-negative', 'click': function() {
				var msg = self.kind === 'rules' ? '断开规则订阅？订阅生成的规则会被移除，你的自定义规则保留。' : '断开节点订阅？当前节点会保留，但不再自动更新。';
				if (window.confirm(msg)) self.act(null, self.save({ url: '' }).then(function() { notify('已断开订阅'); if (self.onUpdated) self.onUpdated(); }));
			} }, '断开')
		);
		n.appendChild(head([
			titleText,
			st.isZhidu ? E('span', { 'class': 'wl-pill proxy' }, '织渡') : '',
			st.format ? E('span', { 'class': 'wl-pill' }, [ st.format ]) : ''
		], subParts.join(' · '), E('div', { 'class': 'wl-row' }, actions)));
		if (st.updating) n.appendChild(E('div', { 'class': 'wl-progress' }, E('i')));
		if (st.updating && !st.lastOkMs) n.appendChild(E('div', { 'class': 'wl-sub-note' }, '正在读取订阅，第一次可能需要十几秒…'));
		else n.appendChild(E('div', { 'class': 'wl-sub-stats' }, T.stats(stats).map(function(kv) {
			return E('div', { 'class': 'wl-sub-stat' }, [ E('b', {}, kv[1] == null ? '—' : Number(kv[1]).toLocaleString()), E('span', {}, kv[0]) ]);
		})));
		var u = st.usage;
		if (this.kind === 'nodes' && u && (u.total || u.expire)) {
			var used = (u.upload || 0) + (u.download || 0), pct = u.total ? Math.min(100, used / u.total * 100) : 0;
			var exp = u.expire ? (new Date(u.expire * 1000).toLocaleDateString('zh-CN') + ' 到期') : '';
			n.appendChild(E('div', { 'class': 'wl-sub-usage' }, [
				(u.total ? ('已用 ' + fmtBytes(used) + ' / ' + fmtBytes(u.total)) : '') + (u.total && exp ? ' · ' : '') + exp,
				u.total ? E('div', { 'class': 'bar' }, E('i', { 'class': pct > 90 ? 'hot' : '', 'style': 'width:' + pct.toFixed(1) + '%' })) : ''
			]));
		}
		if (st.autoUpgradedFrom) n.appendChild(E('div', { 'class': 'wl-sub-note' }, '已自动将织渡 ' + st.autoUpgradedFrom + ' 升级为原生 Lave 配置（lave.json）。'));
		if (z && z.omittedNodes && z.omittedNodes.length) {
			n.appendChild(E('details', { 'class': 'wl-sub-note mid' }, [
				E('summary', { 'style': 'cursor:pointer' }, '织渡已略过 ' + z.omittedNodes.length + ' 个 Lave 暂不支持的协议节点（点击展开明细）'),
				E('ul', { 'style': 'margin:6px 0 0 18px;padding:0' }, z.omittedNodes.map(function(x) {
					return E('li', {}, [ E('span', { 'class': 'wl-mono' }, [ x.name ]), ' (' + x.type + ')' + (x.reason ? ' — ' + x.reason : '') ]);
				}))
			]));
		}
		if (z && z.ruleOverlay) n.appendChild(E('div', { 'class': 'wl-sub-note' }, '规则混搭：节点来自本订阅，分流规则来自「' + z.ruleOverlay.sourceName + (z.ruleOverlay.version ? ' v' + z.ruleOverlay.version : '') + '」' + (stats.overlaySynthesizedGroups ? '（已补齐 ' + stats.overlaySynthesizedGroups + ' 个缺失策略组）' : '') + '。在上方「织渡账号」中可取消。'));
		if (z && z.droppedRules) n.appendChild(E('div', { 'class': 'wl-sub-note' }, '已自动忽略 ' + Number(z.droppedRules).toLocaleString() + ' 条桌面进程规则（路由器端不适用）。'));
		if (stats.geoCnAutoSynced) n.appendChild(E('div', { 'class': 'wl-sub-note' }, '已自动从织渡同步大陆 IP 库（用户态 ' + Number(stats.geoCnCount || 0).toLocaleString() + ' 段 · 内核 IPv4 ' + Number(stats.geoCnV4Count || 0).toLocaleString() + ' 段），GEOIP,CN 与内核绕过均已就绪。'));
		if (stats.geoCnSyncError) n.appendChild(E('div', { 'class': 'wl-sub-note mid' }, '大陆 IP 库自动补齐失败（' + stats.geoCnSyncError + '），下次刷新将自动重试。'));
		if (st.lastError) n.appendChild(E('div', { 'class': 'wl-sub-note bad' }, '更新失败：' + st.lastError + (st.lastOkMs ? '。仍在使用上次的' + (this.kind === 'rules' ? '规则' : '节点') : '')));
		if ((stats.failedLists || []).length) n.appendChild(E('div', { 'class': 'wl-sub-note mid' }, stats.failedLists.length + ' 份外部列表未能下载：' + stats.failedLists.slice(0, 3).join('、')));
		if (stats.shadowedByDefault) n.appendChild(E('div', { 'class': 'wl-sub-note mid' }, '自定义规则里有 rule default，它会先匹配所有流量，订阅规则不会生效'));
		if (stats.remapped) n.appendChild(E('div', { 'class': 'wl-sub-note mid' }, stats.remapped + ' 条规则指向本机不存在的策略组，已改走默认代理'));
		if (this.kind === 'rules') this.renderPaste(n);
		var auto = E('input', { 'type': 'checkbox', 'checked': st.autoUpdate ? 'checked' : null, 'change': function(ev) { self.act(null, self.save({ autoUpdate: ev.target.checked })); } });
		var opts = INTERVALS.some(function(o) { return o[0] === st.intervalHours; })
			? INTERVALS
			: INTERVALS.concat([ [ st.intervalHours, '每 ' + st.intervalHours + ' 小时' ] ]).sort(function(a, b) { return a[0] - b[0]; });
		var sel = E('select', { 'class': 'cbi-input-select', 'change': function(ev) { self.act(null, self.save({ intervalHours: Number(ev.target.value) })); } },
			opts.map(function(o) { return E('option', { 'value': o[0], 'selected': o[0] === st.intervalHours ? 'selected' : null }, o[1] + (st.suggestedIntervalHours === o[0] ? '（织渡建议）' : '')); }));
		sel.disabled = !st.autoUpdate;
		n.appendChild(E('div', { 'class': 'wl-sub-auto' }, [
			E('label', { 'class': 'wl-row', 'style': 'gap:6px;cursor:pointer' }, [ auto, '自动更新' ]),
			sel,
			E('span', { 'class': 'wl-sub', 'style': 'margin:0' }, st.autoUpdate && st.nextUpdateMs ? ('下次 ' + clockText(st.nextUpdateMs)) : '仅手动更新')
		]));
	},

	renderPaste: function(n) {
		var self = this, labels = this.T.paste;
		n.appendChild(E('div', { 'style': 'margin-top:12px' }, E('button', { 'class': 'wl-link wl-sub', 'type': 'button', 'click': function() { self.paste = !self.paste; self.render(); } },
			this.paste ? '收起' : labels[0])));
		if (!this.paste) return;
		var ta = E('textarea', { 'class': 'wl-code', 'rows': 5, 'spellcheck': 'false', 'style': 'margin-top:10px', 'placeholder': labels[1] });
		n.appendChild(ta);
		n.appendChild(E('div', { 'class': 'wl-row', 'style': 'justify-content:flex-end;margin-top:8px' }, E('button', { 'class': 'cbi-button cbi-button-action', 'click': function(ev) {
			if (!ta.value.trim()) return;
			var job = self.onPaste ? self.onPaste(ta.value) : apiPost('/api/v1/subscription/convert', { content: ta.value, applyLive: true }).then(function(r) {
				notify(r.restarting ? 'TUN 模式：已保存，服务正在重启以载入新节点…' : ('已切换：' + r.summary.nodeCount + ' 个节点'));
				if (self.onUpdated) self.onUpdated();
			});
			self.act(ev.target, job.then(function() {
				self.paste = false;
				self.render();
			}));
		} }, labels[2])));
	}
});

/* Places a segmented control's indicator once the box has a layout (it is built detached). */
function placeSeg(box, instant, tries) {
	tries = tries || 0;
	if ((!box.isConnected || !box.offsetWidth) && tries < 90)
		return window.requestAnimationFrame(function() { placeSeg(box, instant, tries + 1); });
	junction.seg(box, instant);
}

var ACCT_ICON = [ 'c12,8,4', 'M4 21a8 8 0 0 1 16 0' ];

function remainText(u) {
	if (!u || !(u.total || u.expire)) return '';
	var used = (u.upload || 0) + (u.download || 0), parts = [];
	if (u.total) parts.push('余 ' + fmtBytes(Math.max(0, u.total - used)));
	if (u.expire) parts.push(new Date(u.expire * 1000).toLocaleDateString('zh-CN') + ' 到期');
	return parts.join(' · ');
}

function countText(parts) {
	return parts.filter(function(p) { return p[0] != null && p[0] !== 0; }).map(function(p) { return Number(p[0]).toLocaleString() + ' ' + p[1]; }).join(' · ');
}

/* 织渡 account binding on the router: one sign-in lists every airport and rule scheme of the
 * account, like the Lave app. Choosing an airport makes it the node source (with its own
 * rules); a rule scheme or another airport's rules can then be mixed onto those nodes.
 * `onChanged()` lets the host view reload its subscription card after a switch. */
var ZhiduAccountCard = baseclass.extend({
	__init__: function(onChanged) {
		this.onChanged = onChanged;
		this.st = null;
		this.busy = '';
		this.tab = 'airports';
		this.form = false;
		this.mode = 'password';
		this.timer = null;
		this.node = E('div', { 'class': 'wl-panel wl-acct' }, E('div', { 'class': 'wl-empty' }, '正在读取织渡账号…'));
	},

	load: function() {
		var self = this;
		window.clearTimeout(this.timer);
		return apiGet('/api/v1/zhidu/account').then(function(st) { self.apply(st); }).catch(function() {
			if (self.st) return;
			self.node.innerHTML = '';
			self.node.appendChild(E('div', { 'class': 'wl-empty' }, '启动 Lave 后即可在这里绑定织渡账号'));
		});
	},

	apply: function(st) {
		this.st = st;
		if (!this.form) this.render();
		window.clearTimeout(this.timer);
		// Follow a switch until the node refresh lands, so the badges and progress stay honest.
		if (st.connected && st.nodesUpdating && this.node.isConnected)
			this.timer = window.setTimeout(L.bind(this.load, this), 1500);
	},

	/* Runs one account action; the daemon answers with the fresh status plus a `note`. */
	run: function(key, action, body, btn) {
		var self = this;
		this.busy = key;
		if (btn) btn.disabled = true;
		if (!this.form) this.render();
		return apiPost('/api/v1/zhidu/account/' + action, body || {}).then(function(r) {
			self.busy = '';
			if (action === 'connect' || action === 'disconnect') self.form = false;
			if (r.note) notify(r.note);
			self.apply(r);
			if (action !== 'refresh' && self.onChanged) self.onChanged();
			return r;
		}).catch(function(err) {
			self.busy = '';
			if (btn) btn.disabled = false;
			notify(err.message, true);
			if (!self.form) self.render();
		});
	},

	head: function(title, sub, right) {
		return E('div', { 'class': 'wl-sub-head' }, [
			E('span', { 'class': 'wl-sub-icon' }, svgIcon(ACCT_ICON)),
			E('div', { 'class': 'wl-sub-titles' }, [ E('div', { 'class': 'wl-title' }, title), E('div', { 'class': 'wl-sub' }, sub) ]),
			right || ''
		]);
	},

	render: function() {
		var st = this.st, n = this.node;
		n.innerHTML = '';
		if (!st) return;
		if (!st.connected || this.form) return this.renderConnect(n);
		this.renderAccount(n);
	},

	renderConnect: function(n) {
		var self = this, st = this.st, re = !!st.connected;
		var close = function() { self.form = false; self.render(); };
		if (!this.form) {
			n.appendChild(this.head('织渡账号', '绑定后即可直接选用账号下全部机场与规则方案，与 Lave App 一致',
				E('button', { 'class': 'cbi-button cbi-button-action', 'click': function() { self.form = true; self.render(); } }, '绑定账号')));
			return;
		}
		n.appendChild(this.head(re ? '重新连接织渡账号' : '绑定织渡账号', re ? ('当前：' + st.accountName) : '账号密码或授权链接，二选一'));
		var modes = [ [ 'password', '账号密码' ], [ 'link', '授权链接' ] ];
		var tabs = E('div', { 'class': 'wl-seg wl-acct-seg', 'role': 'tablist', 'aria-label': '连接方式' });
		var panes = {};
		var pick = function(m) {
			self.mode = m;
			tabs.querySelectorAll('button').forEach(function(b) { b.setAttribute('aria-selected', String(b.getAttribute('data-v') === m)); });
			Object.keys(panes).forEach(function(k) { panes[k].hidden = k !== m; });
			junction.seg(tabs);
			var first = panes[m].querySelector('input:not([type=url]),textarea');
			if (first) first.focus();
		};
		modes.forEach(function(m) {
			tabs.appendChild(E('button', { 'type': 'button', 'role': 'tab', 'data-v': m[0], 'aria-selected': String(self.mode === m[0]), 'click': function() { pick(m[0]); } }, m[1]));
		});
		var foot = function(label) {
			return E('div', { 'class': 'wl-row' }, [
				E('button', { 'class': 'cbi-button cbi-button-action', 'type': 'submit' }, label),
				E('button', { 'class': 'cbi-button', 'type': 'button', 'click': close }, '取消')
			]);
		};
		var fOrigin = E('input', { 'class': 'cbi-input-text', 'type': 'url', 'value': re ? st.origin : (st.defaultOrigin || 'https://app.zhidu.app'), 'spellcheck': 'false', 'placeholder': 'https://app.zhidu.app', 'aria-label': '织渡地址' });
		var fUser = E('input', { 'class': 'cbi-input-text', 'type': 'text', 'autocomplete': 'username', 'spellcheck': 'false', 'placeholder': '邮箱或用户名（管理员可留空）', 'aria-label': '用户名' });
		var fPass = E('input', { 'class': 'cbi-input-password', 'type': 'password', 'autocomplete': 'current-password', 'required': '', 'placeholder': '织渡登录密码', 'aria-label': '密码' });
		panes.password = E('form', { 'class': 'wl-acct-form', 'submit': function(ev) {
			ev.preventDefault();
			self.run('connect', 'connect', { origin: fOrigin.value.trim(), username: fUser.value.trim(), password: fPass.value }, ev.target.querySelector('button[type=submit]'));
		} }, [
			E('label', { 'class': 'wl-acct-field' }, [ E('span', {}, '织渡地址'), fOrigin ]),
			E('label', { 'class': 'wl-acct-field' }, [ E('span', {}, '用户名'), fUser ]),
			E('label', { 'class': 'wl-acct-field' }, [ E('span', {}, '密码'), fPass ]),
			E('p', { 'class': 'wl-sub' }, '路由器只换取账号的只读同步令牌（90 天有效），不保存明文密码；在织渡改密码后令牌自动失效。'),
			foot('登录并绑定')
		]);
		var fLink = E('textarea', { 'class': 'wl-code', 'rows': 3, 'spellcheck': 'false', 'required': '', 'placeholder': 'lave://account?origin=…&token=…', 'aria-label': '授权链接' });
		panes.link = E('form', { 'class': 'wl-acct-form', 'submit': function(ev) {
			ev.preventDefault();
			self.run('connect', 'connect', { link: fLink.value.trim() }, ev.target.querySelector('button[type=submit]'));
		} }, [
			fLink,
			E('p', { 'class': 'wl-sub' }, '在织渡「连接织渡账号到 Lave」对话框中点「复制授权链接」，粘贴到这里。'),
			foot('连接')
		]);
		n.appendChild(tabs);
		n.appendChild(panes.password);
		n.appendChild(panes.link);
		Object.keys(panes).forEach(function(k) { panes[k].hidden = k !== self.mode; });
		placeSeg(tabs, true);
	},

	renderAccount: function(n) {
		var self = this, st = this.st, busy = !!this.busy;
		var cols = st.collections || [], schemes = st.ruleSchemes || [], ov = st.overlay || null;
		var host = String(st.origin || '').replace(/^https?:\/\//, '');
		var published = cols.filter(function(c) { return c.published; }).length;
		var syncBtn = E('button', { 'class': 'cbi-button', 'click': function(ev) { self.run('refresh', 'refresh', {}, ev.target); } }, this.busy === 'refresh' ? '同步中…' : '同步');
		var outBtn = E('button', { 'class': 'cbi-button cbi-button-negative', 'click': function(ev) {
			if (window.confirm('退出织渡账号？软路由会保留当前节点与规则；只能经账号读取的机场将停止自动更新。'))
				self.run('disconnect', 'disconnect', {}, ev.target);
		} }, '退出');
		syncBtn.disabled = outBtn.disabled = busy;
		n.appendChild(this.head([ st.accountName || '织渡账号', E('span', { 'class': 'wl-pill proxy' }, '织渡') ],
			host + ' · ' + published + '/' + cols.length + ' 个机场可切换 · ' + schemes.length + ' 套规则方案 · ' + relTime(st.catalogOkMs).replace('更新', '同步'),
			E('div', { 'class': 'wl-row' }, [ syncBtn, outBtn ])));
		if (st.authExpired) {
			n.appendChild(E('div', { 'class': 'wl-banner err wl-acct-gap' }, [
				'织渡账号授权已失效（令牌过期或密码已修改），需要重新连接。 ',
				E('button', { 'class': 'wl-link', 'type': 'button', 'click': function() { self.form = true; self.render(); } }, '重新连接')
			]));
		} else if (st.lastError) {
			n.appendChild(E('div', { 'class': 'wl-sub-note mid' }, '上次同步失败：' + st.lastError + '（显示的是上次成功同步的列表）'));
		}
		var activeCol = cols.filter(function(c) { return c.active; })[0];
		if (ov) {
			n.appendChild(E('div', { 'class': 'wl-acct-mix' }, [
				E('div', { 'style': 'min-width:0' }, [
					E('b', {}, '规则混搭'),
					' · 节点来自「' + (activeCol ? activeCol.name : '当前订阅') + '」，规则来自「' + ov.sourceName + (ov.version ? ' v' + ov.version : '') + '」'
				]),
				E('button', { 'class': 'cbi-button', 'disabled': busy ? '' : null, 'click': function(ev) { self.run('overlay', 'overlay', { clear: true }, ev.target); } }, '取消混搭')
			]));
		}
		if (st.nodesUpdating) n.appendChild(E('div', { 'class': 'wl-progress' }, E('i')));
		if (st.nodesLastError && !st.nodesUpdating && activeCol) n.appendChild(E('div', { 'class': 'wl-sub-note bad' }, '最近一次切换/更新失败：' + st.nodesLastError));

		var tabs = E('div', { 'class': 'wl-seg wl-acct-seg', 'role': 'tablist', 'aria-label': '织渡账号内容' });
		var list = E('div', { 'class': 'wl-acct-list', 'role': 'tabpanel' });
		var show = function(tab, animate) {
			self.tab = tab;
			tabs.querySelectorAll('button').forEach(function(b) { b.setAttribute('aria-selected', String(b.getAttribute('data-v') === tab)); });
			list.innerHTML = '';
			var items = tab === 'airports' ? self.airportRows(cols, ov) : self.schemeRows(schemes, ov);
			items.forEach(function(it) { list.appendChild(it); });
			if (animate) { junction.seg(tabs); junction.enter(list.children); }
		};
		[ [ 'airports', '机场 ' + cols.length ], [ 'schemes', '规则方案 ' + schemes.length ] ].forEach(function(t) {
			tabs.appendChild(E('button', { 'type': 'button', 'role': 'tab', 'data-v': t[0], 'click': function() { if (self.tab !== t[0]) show(t[0], true); } }, t[1]));
		});
		n.appendChild(tabs);
		n.appendChild(list);
		show(this.tab, false);
		placeSeg(tabs, true);
	},

	airportRows: function(cols, ov) {
		var self = this, st = this.st, busy = !!this.busy;
		if (!cols.length) return [ E('div', { 'class': 'wl-empty' }, '这个织渡账号下还没有机场。先在织渡导入机场订阅并发布。') ];
		return cols.map(function(c) {
			var ruleHere = ov && ov.sourceType === 'collection' && ov.sourceId === c.id;
			var pills = [];
			if (c.active) pills.push(E('span', { 'class': 'wl-pill proxy' }, ov ? '当前节点' : '使用中'));
			if (ruleHere) pills.push(E('span', { 'class': 'wl-pill direct' }, '当前规则'));
			if (!c.published) pills.push(E('span', { 'class': 'wl-pill muted' }, '未发布'));
			else if (c.hasUnpublishedChanges) pills.push(E('span', { 'class': 'wl-pill warn' }, '有待发布更新'));
			if (/fail|error|unhealthy|degraded|critical/i.test(c.healthStatus || '')) pills.push(E('span', { 'class': 'wl-pill reject' }, '体检异常'));
			var meta = countText([ [ c.nodeCount, '节点' ], [ c.policyCount, '策略组' ], [ c.serviceRuleSetCount, '服务规则' ] ]);
			var rem = remainText(c.usage);
			var acts = [];
			if (!c.published) {
				acts.push(E('span', { 'class': 'wl-sub', 'style': 'margin:0' }, '在织渡发布后可用'));
			} else {
				var mine = self.busy === 'select:' + c.id;
				var selBtn = E('button', {
					'class': 'cbi-button ' + (c.active && !ov ? '' : 'cbi-button-action'),
					'title': c.active && !ov ? '重新拉取这个机场的最新配置' : '节点与规则都改用这个机场（与 App「选用此机场」一致）',
					'click': function(ev) { self.run('select:' + c.id, 'select', { collectionId: c.id }, ev.target); }
				}, mine ? '切换中…' : (c.active ? (ov ? '恢复原配' : '重新拉取') : '选用此机场'));
				selBtn.disabled = busy;
				acts.push(selBtn);
				if (!c.active && st.nodesLinked) {
					var mixBtn = E('button', {
						'class': 'cbi-button',
						'title': '保留当前节点，只借用这个机场的分流规则',
						'click': function(ev) { self.run('mix:' + c.id, 'overlay', { sourceType: 'collection', sourceId: c.id }, ev.target); }
					}, self.busy === 'mix:' + c.id ? '套用中…' : (ruleHere ? '重新套用' : '仅用规则'));
					mixBtn.disabled = busy;
					acts.push(mixBtn);
				}
			}
			return E('div', { 'class': 'wl-acct-item' + (c.active ? ' active' : '') }, [
				E('div', { 'class': 'wl-acct-main' }, [
					E('div', { 'class': 'wl-acct-name' }, [ E('span', {}, [ c.name ]) ].concat(pills)),
					E('div', { 'class': 'wl-acct-meta' }, [ meta, meta && rem ? ' · ' : '', rem ].join('') || '—')
				]),
				E('div', { 'class': 'wl-acct-acts' }, acts)
			]);
		});
	},

	schemeRows: function(schemes, ov) {
		var self = this, st = this.st, busy = !!this.busy;
		var rows = [];
		if (!st.nodesLinked) rows.push(E('div', { 'class': 'wl-sub-note mid' }, '请先在「机场」里选用一个机场作为节点来源，再套用规则方案。'));
		if (!schemes.length) {
			rows.push(E('div', { 'class': 'wl-empty' }, '账号规则库还没有方案。也可以在「机场」里对任意已发布机场选「仅用规则」。'));
			return rows;
		}
		return rows.concat(schemes.map(function(r) {
			var on = ov && ov.sourceType === 'ruleScheme' && ov.sourceId === r.id;
			var stale = on && ov.version != null && r.latestVersion > ov.version;
			var pills = [ E('span', { 'class': 'wl-pill muted' }, 'v' + r.latestVersion) ];
			if (on) pills.push(E('span', { 'class': 'wl-pill direct' }, '已套用'));
			if (stale) pills.push(E('span', { 'class': 'wl-pill warn' }, '有新版本'));
			var btn = E('button', {
				'class': 'cbi-button ' + (on && !stale ? '' : 'cbi-button-action'),
				'title': '保留当前节点，改用这套规则方案分流',
				'click': function(ev) { self.run('scheme:' + r.id, 'overlay', { sourceType: 'ruleScheme', sourceId: r.id }, ev.target); }
			}, self.busy === 'scheme:' + r.id ? '套用中…' : (on ? (stale ? '更新到 v' + r.latestVersion : '重新套用') : '套用规则'));
			btn.disabled = busy || !st.nodesLinked;
			var acts = [ btn ];
			if (on) {
				var clr = E('button', { 'class': 'cbi-button', 'click': function(ev) { self.run('overlay', 'overlay', { clear: true }, ev.target); } }, '取消');
				clr.disabled = busy;
				acts.push(clr);
			}
			var when = r.updatedAt ? new Date(r.updatedAt) : null;
			var meta = countText([ [ r.ruleCount, '规则' ], [ r.serviceCount, '服务' ], [ r.groupCount, '策略组' ] ]);
			if (when && !isNaN(when)) meta += (meta ? ' · ' : '') + when.toLocaleDateString('zh-CN') + ' 更新';
			return E('div', { 'class': 'wl-acct-item' + (on ? ' active' : '') }, [
				E('div', { 'class': 'wl-acct-main' }, [
					E('div', { 'class': 'wl-acct-name' }, [ E('span', {}, [ r.name ]) ].concat(pills)),
					E('div', { 'class': 'wl-acct-meta' }, meta || '—')
				]),
				E('div', { 'class': 'wl-acct-acts' }, acts)
			]);
		}));
	}
});

return baseclass.extend({
	SubCard: SubCard,
	ZhiduAccountCard: ZhiduAccountCard,
	svgIcon: svgIcon,
	switchIntercept: function(on) { return apiPost('/api/v1/switch', { on: !!on }); },
	SRC_LABEL: SRC_LABEL,
	GROUP_KIND: GROUP_KIND,
	ensureStylesheet: ensureStylesheet,
	paintCity: paintCity,
	brand: brand,
	tabBar: tabBar,
	every: every,
	J: junction,
	fmtBytes: fmtBytes,
	fmtUptime: fmtUptime,
	tone: tone,
	msText: msText,
	classifyFlow: classifyFlow,
	routeOf: routeOf,
	notify: notify,
	addQuickRule: addQuickRule,
	zhiduRuleUrl: zhiduRuleUrl,
	qrSvgNode: qrSvgNode,
	safeZhiduOrigin: safeZhiduOrigin,
	status: function() { return callStatus(); },
	serviceCtl: function(action) { return callServiceCtl(action); },
	get: apiGet,
	post: apiPost,
	pairInfo: function() { return callPairInfo().then(unwrap); },
	updateSub: function(kind) { return callUpdateSub(kind || 'all'); },
	logs: function(lines) { return callLogs(lines || 120); },
	nftLive: function() { return callNftLive(); },
	/* System check + one-click tuning (`laved tune`, works even while the daemon is down). */
	tuneCheck: function() { return callTuneCheck(); },
	tuneStatus: function() { return callTuneStatus(); },
	tuneApply: function(ids) { return callTuneApply((ids || []).join(',')); },
	tuneUndo: function() { return callTuneUndo(); }
});
