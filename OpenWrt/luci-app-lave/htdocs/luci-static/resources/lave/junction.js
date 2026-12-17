'use strict';
'require baseclass';

/*
 * Junction (枢纽) motion core for luci-app-lave — docs/design/junction.md §3, built on
 * docs/design/junction-motion.js. Everything between the junction:core markers is canonical:
 * laved's embedded webui.html carries a byte-identical copy, so edit both together.
 */
/* ==== junction:core begin ==== */
var Junction = (function (root) {
	var doc = root.document;
	/* Vocabulary (§3.1). ms = settle time used as transition-duration; css = the matching curve. */
	var M = {
		tap:   { ms: 270, css: 'linear(0, 0.082, 0.243, 0.413, 0.562, 0.682, 0.774, 0.841, 0.89, 0.925, 0.949, 0.965, 0.977, 0.984, 0.99, 0.993, 0.995, 0.997, 1)' },
		snap:  { ms: 480, css: 'linear(0, 0.035, 0.119, 0.23, 0.351, 0.471, 0.582, 0.68, 0.764, 0.833, 0.888, 0.931, 0.963, 0.986, 1.001, 1.011, 1.017, 1.019, 1.02, 1.019, 1.017, 1.015, 1.012, 1.01, 1.008, 1.006, 1.004, 1.003, 1)' },
		glide: { ms: 680, css: 'linear(0, 0.083, 0.246, 0.416, 0.566, 0.686, 0.777, 0.844, 0.892, 0.926, 0.95, 0.966, 0.978, 0.985, 0.99, 0.993, 0.996, 0.997, 1)' },
		lift:  { ms: 560, css: 'linear(0, 0.033, 0.113, 0.215, 0.326, 0.436, 0.537, 0.627, 0.705, 0.771, 0.825, 0.869, 0.904, 0.931, 0.952, 0.968, 0.979, 0.988, 0.994, 0.998, 1, 1.002, 1.003, 1.003, 1.003, 1.003, 1.003, 1.002, 1)' },
		roll:  { ms: 430, css: 'linear(0, 0.023, 0.08, 0.157, 0.243, 0.332, 0.419, 0.501, 0.576, 0.643, 0.703, 0.754, 0.799, 0.837, 0.868, 0.895, 0.916, 0.934, 0.949, 0.961, 0.97, 0.977, 0.983, 0.988, 0.991, 0.994, 0.996, 0.997, 1)' },
		flood: { ms: 850, css: 'cubic-bezier(.6,0,.15,1)' },
		drain: { ms: 550, css: 'cubic-bezier(.5,0,.3,1)' },
		fade:  { ms: 150, css: 'ease-out' },
		stagger: 28,
		staggerMax: 10
	};
	var SPRING = { tap: [0.2, 0], snap: [0.38, 0.22], glide: [0.5, 0], lift: [0.45, 0.12], roll: [0.42, 0.08] };

	/* Apple's (duration, bounce) spring: x(t) and its settle time (to 0.2%). */
	function spring(duration, bounce) {
		var k = Math.pow(2 * Math.PI / duration, 2);
		var c = bounce >= 0 ? 4 * Math.PI * (1 - bounce) / duration : 4 * Math.PI / (duration * (1 + bounce));
		var w0 = Math.sqrt(k), z = c / (2 * w0);
		function x(t) {
			if (z < 1) {
				var wd = w0 * Math.sqrt(1 - z * z);
				return 1 - Math.exp(-z * w0 * t) * (Math.cos(wd * t) + z * w0 / wd * Math.sin(wd * t));
			}
			if (z === 1) return 1 - Math.exp(-w0 * t) * (1 + w0 * t);
			var r1 = -w0 * (z - Math.sqrt(z * z - 1)), r2 = -w0 * (z + Math.sqrt(z * z - 1));
			return 1 - (r2 * Math.exp(r1 * t) - r1 * Math.exp(r2 * t)) / (r2 - r1);
		}
		var settle = 0;
		for (var t = 0; t < 5; t += 0.002) if (Math.abs(1 - x(t)) > 0.002) settle = t;
		return { ms: Math.ceil(settle * 100) * 10, at: x };
	}
	var springFns = {};
	function cubic(x1, y1, x2, y2, x) {
		var t = x;
		for (var i = 0; i < 6; i++) {
			var cx = 3 * x1 * t * (1 - t) * (1 - t) + 3 * x2 * t * t * (1 - t) + t * t * t - x;
			var d = 3 * x1 * (1 - t) * (1 - 3 * t) + 3 * x2 * t * (2 - 3 * t) + 3 * t * t;
			if (Math.abs(d) < 1e-6) break;
			t -= cx / d;
		}
		t = Math.min(1, Math.max(0, t));
		return 3 * y1 * t * (1 - t) * (1 - t) + 3 * y2 * t * t * (1 - t) + t * t * t;
	}
	/* Numeric easings for canvas, matching the CSS ones. */
	function ease(name, t) {
		if (t <= 0) return 0;
		if (t >= 1) return 1;
		if (name === 'smooth') return t * t * (3 - 2 * t);
		if (name === 'out') return 1 - Math.pow(1 - t, 3);
		if (name === 'flood') return cubic(0.6, 0, 0.15, 1, t);
		if (name === 'drain') return cubic(0.5, 0, 0.3, 1, t);
		var p = SPRING[name];
		if (!p) return t;
		var s = springFns[name] || (springFns[name] = spring(p[0], p[1]));
		return s.at(t * s.ms / 1000);
	}

	/* A canvas value that moves like a SwiftUI spring; retargeting keeps velocity. */
	function SpringValue(value, duration, bounce) {
		this.value = value; this.target = value; this.v = 0;
		this.k = Math.pow(2 * Math.PI / duration, 2);
		this.c = (bounce || 0) >= 0 ? 4 * Math.PI * (1 - (bounce || 0)) / duration : 4 * Math.PI / (duration * (1 + bounce));
	}
	SpringValue.prototype.to = function (t) { this.target = t; return this; };
	SpringValue.prototype.jump = function (t) { this.value = this.target = t; this.v = 0; return this; };
	SpringValue.prototype.step = function (dt) {
		dt = Math.min(dt, 0.064);
		for (var n = Math.ceil(dt / 0.004), h = dt / n, i = 0; i < n; i++) {
			var a = -this.k * (this.value - this.target) - this.c * this.v;
			this.v += a * h; this.value += this.v * h;
		}
		if (Math.abs(this.value - this.target) < 1e-3 && Math.abs(this.v) < 1e-3) { this.value = this.target; this.v = 0; return false; }
		return true;
	};

	function install(el) {
		/* Custom properties are not validated, so an unsupported linear() would win over a
		 * cubic-bezier written before it. Check support and write one or the other. */
		var linear = !!(root.CSS && CSS.supports && CSS.supports('transition-timing-function', 'linear(0, 1)'));
		['tap', 'snap', 'glide', 'lift', 'roll', 'flood', 'drain'].forEach(function (k) {
			var css = M[k].css;
			if (!linear && css.indexOf('linear(') === 0) css = 'cubic-bezier(.22,1,.36,1)';
			el.style.setProperty('--jn-' + k, css);
			el.style.setProperty('--jn-' + k + '-ms', M[k].ms + 'ms');
		});
	}

	function reduced() {
		return !!(root.matchMedia && root.matchMedia('(prefers-reduced-motion: reduce)').matches);
	}

	/* Spark travel time grows with the exit's real latency, log-compressed (§3.3 ②). */
	function travelMs(latencyMs) {
		var l = Math.max(10, Number(latencyMs) || 60);
		return Math.min(2400, Math.max(800, 1100 + 350 * Math.log2(l / 40)));
	}

	/* Octilinear route (0°/±45° segments), corners rounded with radius r and flattened so
	 * canvas code can sample any fraction and stroke any sub-range. */
	function Route(points, r) {
		r = r == null ? 14 : r;
		points = points.filter(function (p, i, a) {
			if (i === 0) return true;
			var q = a[i - 1];
			return Math.abs(p[0] - q[0]) > 0.01 || Math.abs(p[1] - q[1]) > 0.01;
		});
		points = points.filter(function (p, i, a) {
			if (i === 0 || i === a.length - 1) return true;
			var q = a[i - 1], n = a[i + 1];
			return Math.abs((p[0] - q[0]) * (n[1] - p[1]) - (p[1] - q[1]) * (n[0] - p[0])) > 0.01;
		});
		var pts = [points[0]];
		for (var i = 1; i < points.length - 1; i++) {
			var a = points[i - 1], b = points[i], c = points[i + 1];
			var l1 = Math.hypot(b[0] - a[0], b[1] - a[1]), l2 = Math.hypot(c[0] - b[0], c[1] - b[1]);
			var rr = Math.min(r, l1 / 2, l2 / 2);
			var p0 = [b[0] - (b[0] - a[0]) / l1 * rr, b[1] - (b[1] - a[1]) / l1 * rr];
			var p2 = [b[0] + (c[0] - b[0]) / l2 * rr, b[1] + (c[1] - b[1]) / l2 * rr];
			for (var s = 0; s <= 8; s++) {
				var t = s / 8, u = 1 - t;
				pts.push([u * u * p0[0] + 2 * u * t * b[0] + t * t * p2[0], u * u * p0[1] + 2 * u * t * b[1] + t * t * p2[1]]);
			}
		}
		pts.push(points[points.length - 1]);
		var acc = [0];
		for (var j = 1; j < pts.length; j++) acc.push(acc[j - 1] + Math.hypot(pts[j][0] - pts[j - 1][0], pts[j][1] - pts[j - 1][1]));
		this.pts = pts;
		this.acc = acc;
		this.length = acc[acc.length - 1] || 1;
	}
	Route.prototype.at = function (f) {
		var d = Math.min(1, Math.max(0, f)) * this.length, acc = this.acc, pts = this.pts;
		var lo = 0, hi = acc.length - 1;
		while (hi - lo > 1) { var mid = (lo + hi) >> 1; if (acc[mid] < d) lo = mid; else hi = mid; }
		var seg = acc[hi] - acc[lo] || 1, k = (d - acc[lo]) / seg;
		return [pts[lo][0] + (pts[hi][0] - pts[lo][0]) * k, pts[lo][1] + (pts[hi][1] - pts[lo][1]) * k];
	};
	/* Adds the sub-path between fractions a..b to ctx (call ctx.beginPath() first). */
	Route.prototype.trace = function (ctx, a, b) {
		a = Math.max(0, a == null ? 0 : a);
		b = Math.min(1, b == null ? 1 : b);
		if (b <= a) return;
		var start = this.at(a), da = a * this.length, db = b * this.length;
		ctx.moveTo(start[0], start[1]);
		for (var i = 1; i < this.pts.length; i++) {
			if (this.acc[i] <= da) continue;
			if (this.acc[i] >= db) break;
			ctx.lineTo(this.pts[i][0], this.pts[i][1]);
		}
		var end = this.at(b);
		ctx.lineTo(end[0], end[1]);
	};
	Route.prototype.d = function () {
		return this.pts.map(function (p, i) { return (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1); }).join('');
	};
	/* Fraction at which the route first reaches x (used for the junction point). */
	Route.prototype.fx = function (x) {
		var p = this.pts;
		for (var i = 1; i < p.length; i++) if (p[i][0] >= x) {
			var k = Math.max(0, Math.min(1, (x - p[i - 1][0]) / ((p[i][0] - p[i - 1][0]) || 1)));
			return (this.acc[i - 1] + (this.acc[i] - this.acc[i - 1]) * k) / this.length;
		}
		return 1;
	};

	function fitCanvas(canvas) {
		var dpr = Math.min(2, root.devicePixelRatio || 1), w = canvas.clientWidth, hh = canvas.clientHeight;
		if (!w || !hh) return null;
		if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(hh * dpr)) {
			canvas.width = Math.round(w * dpr);
			canvas.height = Math.round(hh * dpr);
		}
		var ctx = canvas.getContext('2d');
		ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
		ctx.clearRect(0, 0, w, hh);
		return { ctx: ctx, w: w, h: hh };
	}
	/* Calls fn whenever el changes size (and once it is first laid out). */
	function watch(el, fn) {
		if (root.ResizeObserver) new root.ResizeObserver(function () { fn(); }).observe(el);
		else root.addEventListener('resize', fn);
	}
	function tokens(el) {
		var cs = root.getComputedStyle(el), o = {};
		['rail', 'trunk', 'panel', 'spark', 'proxy', 'direct', 'reject', 'night'].forEach(function (n) { o[n] = cs.getPropertyValue('--wl-' + n).trim(); });
		o.night = o.night === '1';
		return o;
	}
	/* Strokes a lit line; at night adds the glow: 3× width at 12% under the line (§2.1). */
	function strokeLine(ctx, route, color, width, a, b, night) {
		if (night) {
			ctx.save();
			ctx.globalAlpha *= 0.12;
			ctx.strokeStyle = color;
			ctx.lineWidth = width * 3;
			ctx.beginPath(); route.trace(ctx, a, b); ctx.stroke();
			ctx.restore();
		}
		ctx.strokeStyle = color;
		ctx.lineWidth = width;
		ctx.beginPath(); route.trace(ctx, a, b); ctx.stroke();
	}

	/* requestAnimationFrame loop that sleeps when idle: draw(now) returns true while moving. */
	function Ticker(draw) {
		var raf = 0, self = this;
		function frame(now) {
			raf = 0;
			if (doc.hidden) return;
			if (draw(now)) raf = root.requestAnimationFrame(frame);
		}
		this.wake = function () { if (!raf && !doc.hidden) raf = root.requestAnimationFrame(frame); };
		this.stop = function () { if (raf) root.cancelAnimationFrame(raf); raf = 0; };
		doc.addEventListener('visibilitychange', function () { if (!doc.hidden) self.wake(); });
	}

	/* Solari digits: each changed digit rolls on a reel, up when the value grows. */
	function rollNumber(el, text) {
		text = String(text);
		if (el._jnText === text) return;
		var prev = el._jnText;
		el._jnText = text;
		if (reduced() || prev == null) { el.textContent = text; el.setAttribute('aria-label', text); return; }
		var up = parseFloat(text.replace(/[^\d.]/g, '')) >= parseFloat(prev.replace(/[^\d.]/g, ''));
		el.setAttribute('aria-label', text);
		el.textContent = '';
		var pad = prev.length - text.length;
		for (var i = 0; i < text.length; i++) {
			var ch = text[i], old = prev[i + pad];
			if (!/\d/.test(ch)) { el.appendChild(h('span', 'jn-ch')).textContent = ch; continue; }
			var reel = h('span', 'jn-reel'), inner = h('span', 'jn-reel-in');
			reel.setAttribute('aria-hidden', 'true');
			reel.appendChild(inner);
			el.appendChild(reel);
			if (old !== ch && /\d/.test(old || '')) {
				inner.innerHTML = up ? '<span>' + old + '</span><span>' + ch + '</span>' : '<span>' + ch + '</span><span>' + old + '</span>';
				inner.style.transform = up ? 'translateY(0)' : 'translateY(-50%)';
				(function (n, u) {
					root.requestAnimationFrame(function () {
						n.style.transition = 'transform var(--jn-roll-ms,430ms) var(--jn-roll,ease-out)';
						n.style.transform = u ? 'translateY(-50%)' : 'translateY(0)';
					});
				})(inner, up);
			} else inner.innerHTML = '<span>' + ch + '</span>';
		}
	}

	/* Applies the next style change without transitions (first paint, resize). */
	function still(el) {
		el.classList.add('jn-still');
		void el.offsetWidth;
		root.requestAnimationFrame(function () { root.requestAnimationFrame(function () { el.classList.remove('jn-still'); }); });
	}
	function settle(n) {
		n.addEventListener('transitionend', function f(e) {
			if (e.target !== n || e.propertyName !== 'transform') return;
			n.style.transition = '';
			n.removeEventListener('transitionend', f);
		});
	}
	/* FLIP: records positions, runs mutate(), then glides each node from old to new place. */
	function flip(nodes, mutate) {
		var first = nodes.map(function (n) { return n.getBoundingClientRect(); });
		mutate();
		if (reduced()) return;
		nodes.forEach(function (n, i) {
			var a = first[i], b = n.getBoundingClientRect(), dx = a.left - b.left, dy = a.top - b.top;
			if (!n.isConnected || !b.height || (Math.abs(dx) < 0.5 && Math.abs(dy) < 0.5)) return;
			n.style.transition = 'none';
			n.style.transform = 'translate(' + dx + 'px,' + dy + 'px)';
			void n.offsetWidth;
			n.style.transition = 'transform var(--jn-glide-ms,680ms) var(--jn-glide,ease-out) ' + Math.min(i, M.staggerMax) * M.stagger + 'ms';
			n.style.transform = '';
			settle(n);
		});
	}
	/* Staggered entrance: opacity 0→1, 8px→0, 28ms apart (max 10). */
	function enter(nodes, delay) {
		if (reduced()) return;
		Array.prototype.forEach.call(nodes, function (n, i) {
			var d = (delay || 0) + Math.min(i, M.staggerMax) * M.stagger + 'ms';
			n.style.transition = 'none';
			n.style.opacity = '0';
			n.style.transform = 'translateY(8px)';
			void n.offsetWidth;
			n.style.transition = 'opacity var(--jn-glide-ms,680ms) var(--jn-glide,ease-out) ' + d + ',transform var(--jn-glide-ms,680ms) var(--jn-glide,ease-out) ' + d;
			n.style.opacity = n.style.transform = '';
			settle(n);
		});
	}
	/* Same-document view transition with graceful fallback. */
	function transition(update) {
		if (doc.startViewTransition && !reduced()) return doc.startViewTransition(update);
		update();
		return null;
	}
	function h(tag, cls, html) {
		var n = doc.createElement(tag);
		if (cls) n.className = cls;
		if (html != null) n.innerHTML = html;
		return n;
	}
	/* Classifies a flow by its final exit (a policy group may still resolve to DIRECT). */
	function decide(f) {
		var e = String(f.exit || '').toUpperCase(), a = String(f.action || '').toUpperCase();
		return e === 'DIRECT' || a === 'DIRECT' ? 'direct' : (e.indexOf('REJECT') === 0 || a.indexOf('REJECT') === 0 ? 'reject' : 'proxy');
	}

	/* Segmented control / tab bar: the indicator slides under the active item (snap). */
	function seg(box, instant) {
		if (!box) return;
		var ind = box.querySelector('.wl-seg-ind');
		if (!ind) {
			ind = h('i', 'wl-seg-ind');
			ind.setAttribute('aria-hidden', 'true');
			box.insertBefore(ind, box.firstChild);
			instant = true;
		}
		var a = box.querySelector('.active,[aria-selected="true"],[aria-current="page"]');
		if (instant) still(ind);
		ind.style.opacity = a ? '' : '0';
		if (a && a.offsetWidth) {
			ind.style.width = a.offsetWidth + 'px';
			ind.style.transform = 'translateX(' + a.offsetLeft + 'px)';
		}
	}

	/* Keyed list: reuses nodes by key, glides survivors (FLIP) and staggers newcomers in. */
	function keyed(box, items, key, make, animate) {
		var old = new Map(), kept = [], fresh = [];
		Array.prototype.forEach.call(box.children, function (c) { if (c._jk != null) old.set(c._jk, c); });
		var nodes = items.map(function (it, i) {
			var k = key(it), n = old.get(k);
			if (n) { old.delete(k); kept.push(n); } else { n = make(it, i); n._jk = k; fresh.push(n); }
			return n;
		});
		function put() {
			Array.prototype.slice.call(box.children).forEach(function (c) { if (c._jk == null || old.has(c._jk)) c.remove(); });
			nodes.forEach(function (n) { box.appendChild(n); });
		}
		if (animate && kept.length) flip(kept, put); else put();
		if (animate) enter(fresh);
		return nodes;
	}

	/* ── Signal board (§3.3 ①) ──────────────────────────────────────────────
	 * Two identical faces; the signal face is revealed by a circle centred on the power
	 * button whose radius exactly reaches the farthest corner. Latency bars rise in. */
	function Board(el) {
		var self = this;
		this.el = el;
		this.cvs = el.querySelectorAll('.wl-bars');
		this.v = []; this.f = []; this.t0 = 0; this.m0 = this.m1 = 120; this.sh = 0; this.rise = false;
		this.tk = new Ticker(function (now) { return self.bars(now); });
		watch(el, function () { self.layout(); });
	}
	Board.prototype.layout = function () {
		var el = this.el, p = el.querySelector('.wl-power'), w = el.clientWidth, hh = el.clientHeight;
		if (!w || !p) return;
		var cx = p.offsetLeft + p.offsetWidth / 2, cy = p.offsetTop + p.offsetHeight / 2;
		el.style.setProperty('--jn-cx', cx + 'px');
		el.style.setProperty('--jn-cy', cy + 'px');
		el.style.setProperty('--jn-r', Math.ceil(Math.hypot(Math.max(cx, w - cx), Math.max(cy, hh - cy)) + 1) + 'px');
		var svg = el.querySelector('.wl-board-lines'), ps = svg ? svg.querySelectorAll('path') : [];
		if (svg) svg.setAttribute('viewBox', '0 0 ' + w + ' ' + hh);
		for (var k = 0; k < ps.length; k++) {
			var y = Math.round(hh * 0.3) + k * 7, x = w * 0.14 + k * 2.9 - (hh + 8 - y);
			ps[k].setAttribute('d', new Route([[x, hh + 8], [x + hh + 8 - y, y], [w + 8, y]], 28 - k * 7).d());
		}
		this.col = tokens(el).proxy;
		this.tk.wake();
	};
	/* Only a real state change touches the board, so a poll landing mid-flood cannot cut it short. */
	Board.prototype.set = function (on, animate) {
		on = !!on;
		if (this.on === on) return;
		if (!animate) still(this.el);
		this.on = on;
		this.el.classList.toggle('on', on);
	};
	Board.prototype.text = function (k, v) {
		this.el.querySelectorAll('[data-k="' + k + '"]').forEach(function (n) { if (n.textContent !== v) n.textContent = v; });
	};
	Board.prototype.roll = function (k, v) {
		this.el.querySelectorAll('[data-k="' + k + '"]').forEach(function (n) { rollNumber(n, v); });
	};
	Board.prototype.cur = function (now) {
		var self = this;
		return this.v.map(function (v, i) { return self.f[i] + (v - self.f[i]) * self.e(now, i); });
	};
	Board.prototype.e = function (now, i) {
		return ease('glide', (now - this.t0 - (this.rise ? i * 12 : 0)) / M.glide.ms);
	};
	/* mode: 0 = draw immediately, 1 = new samples slide in, 2 = rise from the baseline. */
	Board.prototype.samples = function (arr, mode) {
		arr = (arr || []).slice(-48);
		if (mode !== 2 && arr.length === this.v.length && arr.every(function (x, i) { return x === this.v[i]; }, this)) return;
		var now = root.performance.now(), old = this.v, cur = this.cur(now), k = 0, n = arr.length, m = this.m0 + (this.m1 - this.m0) * this.e(now, 0);
		if (mode === 1) {
			for (k = 0; k <= 4 && k <= old.length; k++) {
				var ok = old.length - k <= n;
				for (var j = 0; ok && j < old.length - k; j++) ok = old[j + k] === arr[j];
				if (ok) break;
			}
			if (k > 4 || k > old.length) { k = 0; cur = []; }
		}
		this.f = arr.map(function (_, i) { return mode === 1 ? (cur[i + k] != null ? cur[i + k] : 0) : (mode ? 0 : arr[i]); });
		this.sh = mode === 1 ? n - old.length + k : 0;
		this.v = arr;
		this.m0 = mode === 1 ? m : Math.max.apply(null, [120].concat(arr));
		this.m1 = Math.max.apply(null, [120].concat(arr));
		this.rise = mode === 2;
		this.t0 = mode && !reduced() ? now : -1e9;
		this.col = tokens(this.el).proxy;
		this.tk.wake();
	};
	Board.prototype.bars = function (now) {
		var self = this, v = this.v, n = v.length, e0 = this.e(now, 0), m = this.m0 + (this.m1 - this.m0) * e0;
		Array.prototype.forEach.call(this.cvs, function (c, face) {
			var fc = fitCanvas(c);
			if (!fc || !n) return;
			var ctx = fc.ctx, step = fc.w / 48, bw = Math.max(2, step - 2.2), sh = self.sh * (1 - e0);
			ctx.fillStyle = face ? '#fff' : self.col;
			for (var i = 0; i < n; i++) {
				var val = self.f[i] + (v[i] - self.f[i]) * self.e(now, i), bh = Math.max(2, val / m * (fc.h - 2));
				ctx.globalAlpha = i === n - 1 ? 1 : 0.3 + 0.35 * i / n;
				ctx.beginPath();
				if (ctx.roundRect) ctx.roundRect(fc.w - (n - i - sh) * step, fc.h - bh, bw, bh, bw / 2); else ctx.rect(fc.w - (n - i - sh) * step, fc.h - bh, bw, bh);
				ctx.fill();
			}
		});
		return now - this.t0 < M.glide.ms + (this.rise ? n * 12 : 0);
	};

	/* ── Switchyard (§3.3 ②③) ──────────────────────────────────────────────
	 * Octilinear three-way yard: a shared 7px corridor from 请求 to the rule junction, then
	 * proxy (−45°), direct (0°) and reject (+45°, buffer stop). Light travels as "fronts":
	 * colour flows out of the junction on a mode change, along the whole line on connect,
	 * and back toward 请求 on disconnect. One spark = one request; travel time ∝ latency. */
	var LANES = [['proxy', '代理', -1], ['direct', '直连', 0], ['reject', '拒绝', 1]];
	function allowed(mode, key) {
		return key === 'proxy' ? mode !== 'direct' : (key === 'direct' ? mode !== 'proxy' && mode !== 'node' : mode === 'rules');
	}
	function Yard(box) {
		var self = this;
		this.box = box;
		this.cv = box.querySelector('canvas');
		this.L = {};
		LANES.forEach(function (d) {
			var lab = h('div', 'wl-yard-lab ' + d[0], '<b></b><span class="c"></span><span class="s"></span><span class="p"></span>');
			lab.firstChild.textContent = d[1];
			box.appendChild(lab);
			self.L[d[0]] = { key: d[0], lane: d[2], lab: lab, b0: false, b1: false, fr: [], pend: 0, target: 0 };
		});
		this.cap = [h('span', 'wl-yard-cap', '请求'), h('span', 'wl-yard-cap')];
		this.cap.forEach(function (c) { box.appendChild(c); });
		this.sparks = []; this.rip = []; this.seen = new Set(); this.s = null; this.last = 0; this.tot = 0;
		this.ang = new SpringValue(0, 0.38, 0.22);
		this.len = new SpringValue(0, 0.38, 0.22);
		this.tk = new Ticker(function (now) { return self.draw(now); });
		watch(box, function () { self.layout(); });
		if (root.matchMedia) root.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', function () { self.layout(); });
	}
	Yard.prototype.layout = function () {
		var self = this, W = this.cv.clientWidth, H = this.cv.clientHeight;
		if (!W || !H) return;
		this.C = tokens(this.box);
		var lw = Math.round(Math.min(188, Math.max(112, W * 0.34))), ex = W - lw - 14, sx = 12, mid = Math.round(H / 2) - 6;
		/* The lines share the corridor ~32px past the junction capsule before forking, so its
		 * caption never meets a diagonal and the switch blade lies on straight track (§2 折线). */
		var jx = Math.round(sx + (ex - sx) * 0.3), fk = jx + 32, px = fk - 16, S = Math.max(14, Math.min(Math.round(H * 0.32), 64, (ex - fk - 14) * 0.55));
		this.g = { sx: sx, jx: jx, fk: fk, px: px, mid: mid, ex: ex };
		LANES.forEach(function (d) {
			var l = self.L[d[0]], o = d[2], y0 = mid + o * 7, y1 = mid + o * S, end = o > 0 ? ex - 5 : ex;
			l.route = new Route(o ? [[sx, y0], [fk, y0], [fk + Math.abs(y1 - y0), y1], [end, y1]] : [[sx, y0], [end, y1]], 13.5);
			l.jf = l.route.fx(px);
			l.lab.style.left = (ex + 14) + 'px';
			l.lab.style.top = (y1 - 17) + 'px';
			l.lab.style.width = lw + 'px';
		});
		this.cap[0].style.left = sx + 'px';
		this.cap[1].style.left = jx + 'px';
		this.cap[0].style.top = this.cap[1].style.top = (mid + 20) + 'px';
		this.tk.wake();
	};
	/* s = { live, mode, exit, rules, counts: {proxy, direct, reject}, flows, lat } */
	Yard.prototype.update = function (s, animate) {
		var self = this, prev = this.s, now = root.performance.now(), mode = s.mode || 'rules', pm = prev && (prev.mode || 'rules');
		animate = !!(animate && prev && !reduced() && !doc.hidden);
		this.s = s;
		LANES.forEach(function (d) {
			var l = self.L[d[0]], on = allowed(mode, d[0]);
			if (!animate) { l.fr = []; l.b0 = !!s.live; l.b1 = !!s.live && on; }
			else if (!!s.live !== !!prev.live) l.fr.push(s.live ? { t: now + M.flood.ms, d: 900 * (on ? 1 : l.jf), a: 0, b: on ? 1 : l.jf, lit: true } : { t: now, d: 420, a: 0, b: 1, lit: false, inw: true });
			else if (s.live && on !== allowed(pm, d[0])) l.fr.push({ t: now, d: 450, a: l.jf, b: 1, lit: on });
			l.target = Number(s.counts && s.counts[d[0]]) || 0;
		});
		var ang = mode === 'direct' ? 0 : -Math.PI / 4, len = mode === 'rules' ? 0 : 17;
		if (!animate) { this.ang.jump(ang); this.len.jump(len); } else { if (len) this.ang.to(ang); this.len.to(len); }
		var fresh = [];
		(s.flows || []).forEach(function (f) {
			if (self.seen.has(f.id)) return;
			self.seen.add(f.id);
			if (prev) fresh.push(f);
		});
		if (this.seen.size > 400) for (var it = this.seen.values(); this.seen.size > 300;) this.seen.delete(it.next().value);
		if (animate && s.live && fresh.length) this.launch(fresh, now);
		if (!animate) { this.sparks = []; this.rip = []; LANES.forEach(function (d) { self.L[d[0]].pend = 0; }); }
		this.tot = 0;
		LANES.forEach(function (d) { self.tot += self.L[d[0]].target; });
		LANES.forEach(function (d) { self.label(self.L[d[0]], !animate); });
		this.cap[1].textContent = mode === 'rules' ? (s.rules || 0) + ' 条规则' : ({ direct: '全局直连', node: '锁定节点' }[mode] || '全局代理');
		this.tk.wake();
	};
	Yard.prototype.launch = function (flows, now) {
		var self = this, lat = this.s.lat || {}, by = {};
		flows.sort(function (a, b) { return (a.timestampMs || 0) - (b.timestampMs || 0); });
		var t0 = flows[0].timestampMs || 0, span = (flows[flows.length - 1].timestampMs || 0) - t0, k = span > 900 ? 900 / span : 1;
		flows.forEach(function (f, i) {
			var key = decide(f);
			(by[key] = by[key] || []).push({
				off: f.timestampMs ? (f.timestampMs - t0) * k : i * 110,
				ms: key === 'proxy' ? (lat[f.exit] != null ? lat[f.exit] : f.ttfbMs) : (key === 'direct' ? (f.ttfbMs != null ? f.ttfbMs : f.dialMs) : 10)
			});
		});
		Object.keys(by).forEach(function (key) {
			var q = by[key], l = self.L[key];
			for (var i = 0; i < q.length;) {
				var j = i;
				while (j < q.length && q[j].off - q[i].off < 200) j++;
				var n = j - i > 3 ? j - i : 1;
				self.sparks.push({ l: l, t: now + 40 + q[i].off, d: travelMs(q[i].ms), n: n });
				l.pend += n;
				i += n;
			}
		});
		while (this.sparks.length > 48) { var x = this.sparks.shift(); x.l.pend -= x.n; }
	};
	Yard.prototype.label = function (l, instant) {
		var s = this.s || {}, lab = l.lab, c = lab.children[1];
		lab.classList.toggle('off', !(s.live && allowed(s.mode || 'rules', l.key)));
		lab.children[2].textContent = l.key === 'proxy' ? (s.mode === 'direct' ? '未启用' : (s.exit || '出口')) : (l.key === 'direct' ? '本地宽带' : '就地拦截');
		if (instant) c._jnText = null;
		rollNumber(c, Math.max(0, l.target - l.pend).toLocaleString());
		lab.children[3].textContent = this.tot ? Math.round(l.target / this.tot * 100) + '%' : '';
	};
	function cover(fr, now) {
		var p = fr.d ? Math.max(0, Math.min(1, (now - fr.t) / fr.d)) : (now >= fr.t ? 1 : 0);
		return { p: p, a: fr.inw ? fr.b - p * (fr.b - fr.a) : fr.a, b: fr.inw ? fr.b : fr.a + p * (fr.b - fr.a) };
	}
	function litAt(l, x, cs) {
		for (var i = cs.length - 1; i >= 0; i--) if (cs[i].p && x >= cs[i].a && x <= cs[i].b) return l.fr[i].lit;
		return x < l.jf ? l.b0 : l.b1;
	}
	Yard.prototype.draw = function (now) {
		var fc = fitCanvas(this.cv);
		if (!fc || !this.g) return false;
		var self = this, ctx = fc.ctx, g = this.g, C = this.C, busy = false;
		var dt = this.last ? (now - this.last) / 1000 : 0.016;
		this.last = now;
		ctx.lineCap = 'round';
		ctx.lineJoin = 'round';
		LANES.forEach(function (d) {
			var l = self.L[d[0]], col = C[d[0]], cs;
			while (l.fr.length && cover(l.fr[0], now).p >= 1) {
				var f = l.fr.shift();
				if (f.a < l.jf) l.b0 = f.lit;
				if (f.b > l.jf) l.b1 = f.lit;
			}
			cs = l.fr.map(function (f) { if (cover(f, now).p < 1) busy = true; return cover(f, now); });
			strokeLine(ctx, l.route, C.rail, 4.5, 0, 1, false);
			var cut = [0, l.jf, 1];
			cs.forEach(function (c) { cut.push(c.a, c.b); });
			cut.sort(function (a, b) { return a - b; });
			for (var i = 0, a = null; i < cut.length; i++) {
				var on = i < cut.length - 1 && cut[i + 1] - cut[i] > 1e-4 && litAt(l, (cut[i] + cut[i + 1]) / 2, cs);
				if (on && a === null) a = cut[i];
				if (!on && a !== null && (i === cut.length - 1 || cut[i + 1] - cut[i] > 1e-4)) { strokeLine(ctx, l.route, col, 4.5, a, cut[i], C.night); a = null; }
			}
			var end = l.route.at(1);
			ctx.strokeStyle = litAt(l, 1, cs) ? col : C.rail;
			ctx.beginPath();
			if (l.lane > 0) { ctx.lineWidth = 4.5; ctx.moveTo(g.ex, end[1] - 9); ctx.lineTo(g.ex, end[1] + 9); }
			else { ctx.lineWidth = 3.5; ctx.fillStyle = C.panel; ctx.arc(end[0], end[1], 4.75, 0, 7); ctx.fill(); }
			ctx.stroke();
		});
		ctx.lineWidth = 2.5;
		ctx.strokeStyle = C.trunk;
		ctx.fillStyle = C.panel;
		[g.sx, g.jx].forEach(function (x) {
			ctx.beginPath();
			ctx.arc(x, g.mid - 7, 7, Math.PI, 0);
			ctx.arc(x, g.mid + 7, 7, 0, Math.PI);
			ctx.closePath();
			ctx.fill();
			ctx.stroke();
		});
		var moving = this.ang.step(dt);
		moving = this.len.step(dt) || moving;
		if (this.len.value > 0.5) {
			var an = this.ang.value, bl = this.len.value;
			ctx.lineWidth = 3;
			ctx.beginPath(); ctx.moveTo(g.px, g.mid); ctx.lineTo(g.px + Math.cos(an) * bl, g.mid + Math.sin(an) * bl); ctx.stroke();
			ctx.fillStyle = C.trunk;
			ctx.beginPath(); ctx.arc(g.px, g.mid, 3, 0, 7); ctx.fill();
		}
		this.sparks = this.sparks.filter(function (sp) {
			var u = (now - sp.t) / sp.d, l = sp.l, col = C[l.key];
			if (u < 0) return true;
			if (!sp.hit && u >= 1) {
				sp.hit = now;
				l.pend -= sp.n;
				self.label(l);
				self.rip.push({ l: l, t: now });
			}
			if (!sp.hit) { self.spark(ctx, l.route, ease('smooth', u), col, sp.n, 1); return true; }
			var q = (now - sp.hit) / 180;
			if (l.lane <= 0 || q >= 1) return false;
			self.spark(ctx, l.route, 1 - 5 / l.route.length * ease('out', q), col, sp.n, 1 - q);
			return true;
		});
		this.rip = this.rip.filter(function (r) {
			var q = (now - r.t) / 300, e = ease('out', q), p = r.l.route.at(1);
			if (q >= 1) return false;
			ctx.globalAlpha = 0.55 * (1 - e);
			ctx.strokeStyle = C[r.l.key];
			ctx.lineWidth = 2;
			ctx.beginPath();
			if (r.l.lane > 0) { ctx.moveTo(g.ex + 5 + 4 * e, p[1] - 9 - 4 * e); ctx.lineTo(g.ex + 5 + 4 * e, p[1] + 9 + 4 * e); }
			else ctx.arc(p[0], p[1], 7 + 12 * e, 0, 7);
			ctx.stroke();
			ctx.globalAlpha = 1;
			return true;
		});
		return busy || moving || this.sparks.length > 0 || this.rip.length > 0;
	};
	/* 6.8 core + 16 halo at 25% + a tail 11% of the route (longer for a merged burst). */
	Yard.prototype.spark = function (ctx, r, f, col, n, al) {
		var tail = Math.min(0.4, 0.11 + 0.05 * (n - 1)), p = r.at(f), C = this.C;
		ctx.save();
		ctx.lineCap = 'butt';
		ctx.lineWidth = 2.6;
		ctx.strokeStyle = C.spark;
		for (var k = 0; k < 6; k++) {
			var b = f - tail * k / 6;
			if (b <= 0) break;
			ctx.globalAlpha = al * 0.7 * (1 - k / 6);
			ctx.beginPath(); r.trace(ctx, Math.max(0, f - tail * (k + 1) / 6), b); ctx.stroke();
		}
		ctx.globalAlpha = al * 0.25;
		ctx.fillStyle = col;
		ctx.beginPath(); ctx.arc(p[0], p[1], 8, 0, 7); ctx.fill();
		ctx.globalAlpha = al;
		ctx.fillStyle = C.spark;
		ctx.beginPath(); ctx.arc(p[0], p[1], 3.4, 0, 7); ctx.fill();
		ctx.restore();
	};

	/* ── Exit line (§3.3 ④) ────────────────────────────────────────────────
	 * Stations keyed by node name; spacing follows latency. probe() walks a light from
	 * 本机 station to station (pulse, roll the latency, 90ms dwell), then re-sorts (FLIP). */
	function ExitLine(track, fmt) {
		this.t = track; this.fmt = fmt; this.map = new Map(); this.order = []; this.sig = ''; this.job = null;
		track.textContent = '';
		this.origin = h('div', 'wl-stop origin', '<span class="wl-stop-name"><span>本机路由器</span><span class="wl-sub">起点</span></span><span class="wl-stop-ms">0 ms</span>');
		this.empty = h('div', 'wl-empty', '尚未导入节点 · 在上方接入节点订阅');
		this.dot = h('i', 'wl-probe-dot');
		track.appendChild(this.origin);
		track.appendChild(this.empty);
		track.appendChild(this.dot);
	}
	ExitLine.prototype.make = function (name) {
		var self = this, el = h('button', 'wl-stop', '<span class="wl-stop-name"><span></span><span class="wl-pill proxy" hidden>当前</span></span><span class="wl-stop-ms"></span>');
		el.type = 'button';
		el.firstChild.firstChild.textContent = name;
		el.addEventListener('click', function () { if (!el.classList.contains('current')) self.fmt.pick(name); });
		this.map.set(name, el);
		return el;
	};
	ExitLine.prototype.fill = function (el, ms, cur, instant) {
		var m = el.lastChild;
		el.classList.toggle('current', cur);
		el.classList.toggle('timeout', ms != null && ms >= 99999);
		el.title = cur ? '当前出口' : '锁定此节点';
		el.querySelector('.wl-pill').hidden = !cur;
		m.className = 'wl-stop-ms ' + (ms == null ? '' : this.fmt.tone(ms));
		if (instant) m._jnText = null;
		rollNumber(m, this.fmt.ms(ms));
	};
	ExitLine.prototype.set = function (nodes, cur) {
		this.last = [nodes, cur];
		if (this.job) return;
		var self = this, first = !this.sig, prev = 0;
		nodes.forEach(function (n) {
			var el = self.map.get(n.name) || self.make(n.name);
			self.fill(el, n.ms, cur === n.name, first || !el.isConnected);
		});
		var names = nodes.map(function (n) { return n.name; });
		this.map.forEach(function (el, k) { if (names.indexOf(k) < 0) { el.remove(); self.map.delete(k); } });
		this.empty.hidden = nodes.length > 0;
		var gaps = nodes.map(function (n) {
			var ok = n.ms != null && n.ms < 99999, gp = ok ? Math.min(30, Math.max(0, (n.ms - prev) * 0.18)) : 6;
			if (ok) prev = n.ms;
			return Math.round(gp);
		});
		var sig = names.join('\n') + '|' + gaps.join(',');
		if (sig === this.sig) return;
		this.sig = sig;
		this.order = names;
		var els = names.map(function (k) { return self.map.get(k); });
		flip(els.filter(function (e) { return e.isConnected; }), function () {
			els.forEach(function (e, i) { e.style.marginTop = gaps[i] + 'px'; self.t.insertBefore(e, self.dot); });
		});
	};
	/* job = { res: {name: ms}, done: bool }, filled in by the caller's polling. */
	ExitLine.prototype.probe = function (job) {
		var self = this, dot = this.dot, names = this.order.slice(), i = -1;
		if (reduced() || !names.length || this.job) return;
		this.job = job;
		function y(el) { return el.offsetTop + el.offsetHeight / 2 - 4; }
		dot.style.transition = 'none';
		dot.style.transform = 'translateY(' + y(this.origin) + 'px)';
		void dot.offsetWidth;
		dot.classList.add('on');
		var cy = y(this.origin);
		function next() {
			var el = self.map.get(names[++i]);
			if (!self.t.isConnected) { self.job = null; return; }
			if (i >= names.length) {
				dot.classList.remove('on');
				self.job = null;
				if (self.last) self.set(self.last[0], self.last[1]);
				return;
			}
			if (!el) return next();
			var ms = Math.round(Math.max(140, Math.min(320, Math.abs(y(el) - cy) * 3)));
			cy = y(el);
			dot.style.transition = 'transform ' + ms + 'ms cubic-bezier(.45,0,.55,1),opacity .15s ease-out';
			dot.style.transform = 'translateY(' + cy + 'px)';
			root.setTimeout(function () {
				el.classList.add('ping');
				root.setTimeout(function () { el.classList.remove('ping'); }, 140);
				wait(el, names[i]);
			}, ms);
		}
		function wait(el, name) {
			var v = job.res[name];
			if (v == null && !job.done) return root.setTimeout(function () { wait(el, name); }, 60);
			if (v != null) self.fill(el, v, !!self.last && self.last[1] === name, false);
			root.setTimeout(next, 90);
		}
		next();
	};

	/* ── Trace itinerary (§3.3 ⑤) ──────────────────────────────────────────
	 * stops: [{ k: 'origin'|'miss'|'hit'|'exit'|'rest', dec, body: html|Node }]. Stations
	 * appear 45ms apart, the hit station snaps in and dwells 120ms, then the segment to the
	 * exit draws (glide) and the exit station lands. */
	function itinerary(box, stops) {
		var list = h('div', 'wl-itin'), run = h('i', 'wl-it-run'), hi = 0, rm = reduced();
		stops.forEach(function (s, i) {
			var st = h('div', 'wl-it-stop ' + s.k + (s.dec ? ' ' + s.dec : '')), b = h('div', 'wl-it-body');
			st.appendChild(h('span', 'wl-it-dot'));
			if (typeof s.body === 'string') b.innerHTML = s.body; else b.appendChild(s.body);
			st.appendChild(b);
			list.appendChild(st);
			if (s.k === 'hit') { hi = i; run.className = 'wl-it-run ' + (s.dec || ''); }
		});
		list.appendChild(run);
		var kids = list.querySelectorAll('.wl-it-stop'), tRun = hi * 45 + 120;
		Array.prototype.forEach.call(kids, function (st, i) {
			var k = stops[i].k, d = (k === 'exit' ? tRun + 260 : (k === 'rest' ? tRun + 420 : i * 45)) + 'ms';
			st.style.transitionDelay = d;
			st.firstChild.style.transitionDelay = d;
		});
		list.style.setProperty('--d0', (hi * 45 + 45) + 'ms');
		run.style.transitionDelay = tRun + 'ms';
		box.appendChild(list);
		function c(el) { return el ? el.offsetTop + el.offsetHeight / 2 : 0; }
		function measure() {
			var y0 = c(kids[0]), yh = c(kids[hi]), ye = c(list.querySelector('.exit')) || yh, yr = c(list.querySelector('.rest')) || ye;
			[['y0', y0], ['h0', yh - y0], ['y1', yh], ['h1', ye - yh], ['y2', ye], ['h2', yr - ye]].forEach(function (p) { list.style.setProperty('--' + p[0], p[1] + 'px'); });
		}
		if (!rm) list.classList.add('pre');
		measure();
		if (root.ResizeObserver) new root.ResizeObserver(measure).observe(list);
		if (!rm) {
			void list.offsetWidth;
			root.requestAnimationFrame(function () { list.classList.remove('pre'); });
		}
		return list;
	}

	return {
		motion: M, install: install, spring: spring, ease: ease, SpringValue: SpringValue, reduced: reduced, travelMs: travelMs,
		Route: Route, fitCanvas: fitCanvas, strokeLine: strokeLine, Ticker: Ticker, rollNumber: rollNumber,
		still: still, flip: flip, enter: enter, transition: transition, decide: decide, seg: seg, keyed: keyed,
		watch: watch, Board: Board, Yard: Yard, ExitLine: ExitLine, itinerary: itinerary
	};
})(window);
/* ==== junction:core end ==== */

return baseclass.extend(Junction);
