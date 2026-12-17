/*
 * Junction motion — reference implementation for the web surfaces
 * (luci-app-lave, laved WebUI, luci-app-wanfuse). See junction.md §3.
 *
 * Dependency-free ES2017. Each surface inlines its own copy (LuCI: as a baseclass
 * module or inside api.js; WebUI: inside the single HTML file). Keep the token
 * values identical across copies.
 */
(function (root) {
	'use strict';

	/* ── Springs ────────────────────────────────────────────────────────────
	 * Apple's (duration, bounce) parametrisation, so the web moves exactly like
	 * SwiftUI's .spring(duration:bounce:). Returns the settle time (to 0.2%) and a
	 * CSS linear() easing that reproduces the curve. */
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
		settle = Math.ceil(settle * 100) / 100;
		var n = bounce > 0 ? 28 : 18, stops = [];
		for (var i = 0; i <= n; i++) stops.push(i === n ? 1 : +x(settle * i / n).toFixed(3));
		return { ms: Math.round(settle * 1000), css: 'linear(' + stops.join(', ') + ')', at: x };
	}

	/* The vocabulary (junction.md §3.1). ms = settle time to use as transition-duration. */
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

	/* Numeric easings for canvas, matching the CSS ones. */
	var springFns = {};
	function ease(name, t) {
		if (t <= 0) return 0;
		if (t >= 1) return 1;
		if (name === 'smooth') return t * t * (3 - 2 * t);
		if (name === 'out') return 1 - Math.pow(1 - t, 3);
		if (name === 'flood') return cubic(0.6, 0, 0.15, 1, t);
		if (name === 'drain') return cubic(0.5, 0, 0.3, 1, t);
		var p = { tap: [0.2, 0], snap: [0.38, 0.22], glide: [0.5, 0], lift: [0.45, 0.12], roll: [0.42, 0.08] }[name];
		if (!p) return t;
		var s = springFns[name] || (springFns[name] = spring(p[0], p[1]));
		return s.at(t * s.ms / 1000);
	}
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

	/* ── SpringValue: a canvas value that moves like SwiftUI's springs ─────
	 * Physically integrated, so retargeting mid-flight keeps the current
	 * velocity (no restart, no kink). step(dt) returns true while moving. */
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

	/* Writes the --jn-* custom properties onto an element (scope root). */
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

	/* ── Spark kinetics (junction.md ③②) ───────────────────────────────── */
	function travelMs(latencyMs) {
		var l = Math.max(10, Number(latencyMs) || 60);
		return Math.min(2400, Math.max(800, 1100 + 350 * Math.log2(l / 40)));
	}

	/* ── Octilinear routes ─────────────────────────────────────────────────
	 * Waypoints must already be on 0°/±45°/90° segments. Corners are rounded
	 * with radius r and the route is flattened, so canvas code can ask for the
	 * point at any fraction and stroke any sub-range cheaply. */
	function Route(points, r) {
		r = r == null ? 14 : r;
		/* Drop repeated waypoints and straight-through points: a zero-length or
		 * collinear corner would otherwise divide by zero (e.g. a lane with no bend). */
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
		this.length = acc[acc.length - 1];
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
	/* SVG path data for the whole route (for static SVG drawings). */
	Route.prototype.d = function () {
		return this.pts.map(function (p, i) { return (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1); }).join('');
	};

	/* ── Canvas helpers ────────────────────────────────────────────────── */
	function fitCanvas(canvas) {
		var dpr = Math.min(2, root.devicePixelRatio || 1);
		var w = canvas.clientWidth, h = canvas.clientHeight;
		if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
			canvas.width = Math.round(w * dpr);
			canvas.height = Math.round(h * dpr);
		}
		var ctx = canvas.getContext('2d');
		ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
		return { ctx: ctx, w: w, h: h };
	}

	/* Resolves a CSS custom property to a concrete colour for canvas. */
	function cssColor(el, name) {
		return getComputedStyle(el).getPropertyValue(name).trim() || '#888';
	}

	/* Strokes a lit line; in dark mode adds the night glow (junction.md §2.1). */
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

	/* ── Ticker: a requestAnimationFrame loop that sleeps when idle ───────
	 * draw(now) returns true while something is still moving. Call wake()
	 * whenever state changes; the loop also pauses while the tab is hidden. */
	function Ticker(draw) {
		var raf = 0, self = this;
		function frame(now) {
			raf = 0;
			if (document.hidden) return;
			if (draw(now)) raf = root.requestAnimationFrame(frame);
		}
		this.wake = function () { if (!raf && !document.hidden) raf = root.requestAnimationFrame(frame); };
		this.stop = function () { if (raf) root.cancelAnimationFrame(raf); raf = 0; };
		document.addEventListener('visibilitychange', function () { if (!document.hidden) self.wake(); });
	}

	/* ── Solari digits ─────────────────────────────────────────────────────
	 * rollNumber(el, '1,284') renders each digit as a vertical reel and rolls
	 * changed digits with the roll spring: up when the value grows, down when
	 * it shrinks. Non-digits are static. Falls back to plain text when reduced. */
	function rollNumber(el, text) {
		text = String(text);
		if (el._jnText === text) return;
		var prev = el._jnText;
		el._jnText = text;
		if (reduced() || prev == null) { el.textContent = text; el.setAttribute('aria-label', text); return; }
		var up = parseFloat(String(text).replace(/[^\d.]/g, '')) >= parseFloat(String(prev).replace(/[^\d.]/g, ''));
		el.setAttribute('aria-label', text);
		el.textContent = '';
		var pad = prev.length - text.length;
		for (var i = 0; i < text.length; i++) {
			var ch = text[i], old = prev[i + pad];
			if (!/\d/.test(ch)) { el.appendChild(document.createTextNode(ch)); continue; }
			var reel = document.createElement('span');
			reel.className = 'jn-reel';
			reel.setAttribute('aria-hidden', 'true');
			var inner = document.createElement('span');
			inner.className = 'jn-reel-in';
			if (old !== ch && /\d/.test(old || '')) {
				inner.innerHTML = up ? '<span>' + old + '</span><span>' + ch + '</span>' : '<span>' + ch + '</span><span>' + old + '</span>';
				inner.style.transform = up ? 'translateY(0)' : 'translateY(-50%)';
				reel.appendChild(inner);
				el.appendChild(reel);
				(function (n, u) {
					root.requestAnimationFrame(function () {
						n.style.transition = 'transform var(--jn-roll-ms, 430ms) var(--jn-roll, ease-out)';
						n.style.transform = u ? 'translateY(-50%)' : 'translateY(0)';
					});
				})(inner, up);
			} else {
				inner.innerHTML = '<span>' + ch + '</span>';
				reel.appendChild(inner);
				el.appendChild(reel);
			}
		}
	}
	/* Required CSS for rollNumber:
	 * .jn-reel{display:inline-block;height:1.15em;overflow:hidden;vertical-align:bottom;line-height:1.15em}
	 * .jn-reel-in{display:flex;flex-direction:column}
	 * .jn-reel-in>span{height:1.15em} */

	/* ── FLIP reorder ──────────────────────────────────────────────────────
	 * flip(children, mutate): records positions, runs mutate() (which reorders
	 * the DOM), then glides each child from its old place to the new one. */
	function flip(children, mutate) {
		var first = new Map();
		children.forEach(function (n) { first.set(n, n.getBoundingClientRect()); });
		mutate();
		if (reduced()) return;
		children.forEach(function (n, i) {
			var a = first.get(n), b = n.getBoundingClientRect();
			if (!a) return;
			var dx = a.left - b.left, dy = a.top - b.top;
			if (!dx && !dy) return;
			n.style.transition = 'none';
			n.style.transform = 'translate(' + dx + 'px,' + dy + 'px)';
			n.getBoundingClientRect();
			n.style.transition = 'transform var(--jn-glide-ms,680ms) var(--jn-glide,ease-out) ' + Math.min(i, M.staggerMax) * M.stagger + 'ms';
			n.style.transform = '';
		});
	}

	/* Staggered entrance for a group (first appearance only). */
	function enter(nodes) {
		if (reduced()) return;
		Array.prototype.forEach.call(nodes, function (n, i) {
			n.style.opacity = '0';
			n.style.transform = 'translateY(8px)';
			n.getBoundingClientRect();
			var delay = Math.min(i, M.staggerMax) * M.stagger;
			n.style.transition = 'opacity var(--jn-glide-ms,680ms) var(--jn-glide,ease-out) ' + delay + 'ms, transform var(--jn-glide-ms,680ms) var(--jn-glide,ease-out) ' + delay + 'ms';
			n.style.opacity = '';
			n.style.transform = '';
		});
	}

	/* Same-document view transition with graceful fallback. */
	function transition(update) {
		if (document.startViewTransition && !reduced()) return document.startViewTransition(update);
		update();
		return null;
	}

	root.Junction = {
		motion: M, spring: spring, ease: ease, SpringValue: SpringValue, install: install, reduced: reduced,
		travelMs: travelMs, Route: Route, fitCanvas: fitCanvas, cssColor: cssColor,
		strokeLine: strokeLine, Ticker: Ticker, rollNumber: rollNumber, flip: flip,
		enter: enter, transition: transition
	};
})(typeof window !== 'undefined' ? window : this);
