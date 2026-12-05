// Small, dependency-free SVG chart toolkit for the dashboard and settings page.
// Why hand-made: extension pages may not load scripts from the internet, and the charts must
// follow JackTrap's theme (colors come from the CSS variables in theme.css, so dark mode works).
// Every label is added with textContent, never innerHTML, because host names come from websites.
//
// Charts: lineChart, donut, hbars, stackedBar, gauge, sparkline, timeline.
// Interactive: hover tooltips, hover crosshair on line charts, click callbacks on bars/slices.

const Charts = (() => {
  const NS = 'http://www.w3.org/2000/svg';

  // colors are CSS variables, so light and dark mode both work
  const C = {
    ok: 'var(--ok)', watch: 'var(--watch-fill)', alert: 'var(--alert)', accent: 'var(--accent)',
    brand: 'var(--brand)', muted: 'var(--muted)', line: 'var(--line)', idle: 'var(--idle)', ink: 'var(--ink)',
    blue: '#3B82C4', purple: '#8A63C9'
  };

  function el(tag, attrs, parent) {
    const node = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === 'style') Object.assign(node.style, v);
      else if (k === 'text') node.textContent = v;
      else node.setAttribute(k, v);
    }
    if (parent) parent.appendChild(node);
    return node;
  }

  function mount(host, w, h, label) {
    host.replaceChildren();
    const svg = el('svg', { viewBox: `0 0 ${w} ${h}`, width: '100%', role: 'img', 'aria-label': label || 'chart', preserveAspectRatio: 'xMidYMid meet' });
    svg.style.display = 'block';
    svg.style.overflow = 'visible';
    host.appendChild(svg);
    return svg;
  }

  // ---------- tooltip (one shared box) ----------
  let tip = null;
  function ensureTip() {
    if (tip) return tip;
    tip = document.createElement('div');
    tip.className = 'chart-tip';
    tip.setAttribute('role', 'tooltip');
    document.body.appendChild(tip);
    return tip;
  }
  // lines = array of strings (first one is bold)
  function showTip(evt, lines) {
    const t = ensureTip();
    t.replaceChildren();
    lines.forEach((line, i) => {
      const d = document.createElement('div');
      if (i === 0) d.className = 'chart-tip-title';
      d.textContent = line;
      t.appendChild(d);
    });
    t.style.display = 'block';
    const pad = 14;
    const x = Math.min(evt.clientX + pad, window.innerWidth - t.offsetWidth - 8);
    const y = Math.min(evt.clientY + pad, window.innerHeight - t.offsetHeight - 8);
    t.style.left = Math.max(4, x) + 'px';
    t.style.top = Math.max(4, y) + 'px';
  }
  function hideTip() { if (tip) tip.style.display = 'none'; }
  function hover(node, linesFn) {
    node.addEventListener('mousemove', (e) => showTip(e, linesFn()));
    node.addEventListener('mouseleave', hideTip);
  }

  // ---------- helpers ----------
  const clamp = (n, a, b) => Math.max(a, Math.min(b, n));
  function niceMax(v) {
    if (!(v > 0)) return 1;
    const p = Math.pow(10, Math.floor(Math.log10(v)));
    const n = v / p;
    return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
  }
  function ago(ms) {
    const s = Math.round(ms / 1000);
    return s < 90 ? s + ' s ago' : Math.round(s / 60) + ' min ago';
  }
  function shorten(text, n) {
    text = String(text == null ? '' : text);
    return text.length > n ? text.slice(0, n - 1) + '…' : text;
  }

  // ---------- line chart ----------
  // series: [{ name, color, points: [{ t, v }], area?: bool, dashed?: bool }]
  // opts: { height, yMax, unit, thresholds: [{ v, label, color }], empty, spanMs }
  function lineChart(host, series, opts) {
    opts = opts || {};
    const W = opts.width || 520, H = opts.height || 170;
    const m = { l: 36, r: 10, t: 10, b: 22 };
    const svg = mount(host, W, H, opts.title || 'line chart');
    const all = series.flatMap((s) => s.points.filter((p) => p.v != null));
    if (!all.length) {
      el('text', { x: W / 2, y: H / 2, 'text-anchor': 'middle', text: opts.empty || 'Waiting for data…', style: { fill: C.muted, fontSize: '12px' } }, svg);
      return;
    }
    const t1 = Math.max(...all.map((p) => p.t));
    let t0 = opts.spanMs ? t1 - opts.spanMs : Math.min(...all.map((p) => p.t));
    if (t0 >= t1) t0 = t1 - 60000; // a single moment: give the axis some width so the dot sits at "now"
    const yMax = opts.yMax || niceMax(Math.max(...all.map((p) => p.v)) * 1.1);
    const x = (t) => m.l + ((t - t0) / Math.max(1, t1 - t0)) * (W - m.l - m.r);
    const y = (v) => H - m.b - (clamp(v, 0, yMax) / yMax) * (H - m.t - m.b);

    for (let i = 0; i <= 4; i++) {            // grid + y labels
      const v = (yMax / 4) * i;
      el('line', { x1: m.l, x2: W - m.r, y1: y(v), y2: y(v), style: { stroke: C.line, strokeWidth: 1 } }, svg);
      el('text', { x: m.l - 6, y: y(v) + 4, 'text-anchor': 'end', text: Math.round(v * 10) / 10, style: { fill: C.muted, fontSize: '10px' } }, svg);
    }
    el('text', { x: m.l, y: H - 6, text: ago(t1 - t0).replace(' ago', '') + ' ago', style: { fill: C.muted, fontSize: '10px' } }, svg);
    el('text', { x: W - m.r, y: H - 6, 'text-anchor': 'end', text: 'now', style: { fill: C.muted, fontSize: '10px' } }, svg);
    if (opts.unit) el('text', { x: m.l, y: m.t - 1, text: opts.unit, style: { fill: C.muted, fontSize: '10px' } }, svg);

    for (const th of opts.thresholds || []) {   // threshold lines (for example 30 / 60)
      el('line', { x1: m.l, x2: W - m.r, y1: y(th.v), y2: y(th.v), 'stroke-dasharray': '4 3', style: { stroke: th.color || C.alert, strokeWidth: 1, opacity: 0.7 } }, svg);
      el('text', { x: W - m.r - 2, y: y(th.v) - 3, 'text-anchor': 'end', text: th.label || String(th.v), style: { fill: th.color || C.alert, fontSize: '10px' } }, svg);
    }

    for (const s of series) {
      const pts = s.points.filter((p) => p.v != null && p.t >= t0);
      if (!pts.length) continue;
      const d = pts.map((p, i) => (i ? 'L' : 'M') + x(p.t).toFixed(1) + ' ' + y(p.v).toFixed(1)).join(' ');
      if (s.area && pts.length > 1) {
        el('path', { d: d + ` L${x(pts[pts.length - 1].t).toFixed(1)} ${y(0)} L${x(pts[0].t).toFixed(1)} ${y(0)} Z`, style: { fill: s.color, opacity: 0.12 } }, svg);
      }
      el('path', { d, fill: 'none', 'stroke-linejoin': 'round', style: { stroke: s.color, strokeWidth: 2, strokeDasharray: s.dashed ? '5 3' : 'none' } }, svg);
      if (pts.length === 1) el('circle', { cx: x(pts[0].t), cy: y(pts[0].v), r: 3, style: { fill: s.color } }, svg);
    }

    // hover crosshair: finds the nearest time and lists every series' value there
    const cross = el('line', { y1: m.t, y2: H - m.b, style: { stroke: C.muted, strokeWidth: 1, opacity: 0 } }, svg);
    const dots = series.map((s) => el('circle', { r: 4, style: { fill: s.color, stroke: 'var(--card)', strokeWidth: 2, opacity: 0 } }, svg));
    const hit = el('rect', { x: m.l, y: m.t, width: W - m.l - m.r, height: H - m.t - m.b, style: { fill: 'transparent' } }, svg);
    hit.addEventListener('mousemove', (e) => {
      const box = svg.getBoundingClientRect();
      const px = ((e.clientX - box.left) / box.width) * W;
      const t = t0 + ((px - m.l) / (W - m.l - m.r)) * (t1 - t0);
      const lines = [];
      let snap = null;
      series.forEach((s, i) => {
        const pts = s.points.filter((p) => p.v != null && p.t >= t0);
        if (!pts.length) { dots[i].style.opacity = 0; return; }
        const p = pts.reduce((a, b) => (Math.abs(b.t - t) < Math.abs(a.t - t) ? b : a));
        if (!snap) snap = p.t;
        dots[i].setAttribute('cx', x(p.t)); dots[i].setAttribute('cy', y(p.v)); dots[i].style.opacity = 1;
        lines.push(s.name + ': ' + p.v + (opts.unit ? ' ' + opts.unit : ''));
      });
      if (snap != null) { cross.setAttribute('x1', x(snap)); cross.setAttribute('x2', x(snap)); cross.style.opacity = 1; }
      showTip(e, [snap != null ? ago(t1 - snap) : '', ...lines]);
    });
    hit.addEventListener('mouseleave', () => { cross.style.opacity = 0; dots.forEach((d) => { d.style.opacity = 0; }); hideTip(); });

    if (series.length > 1) {                       // legend, top right
      let lx = W - m.r;
      for (const s of series.slice().reverse()) {
        const w = s.name.length * 6 + 18;
        lx -= w;
        el('rect', { x: lx, y: 3, width: 10, height: 3, rx: 1.5, style: { fill: s.color } }, svg);
        el('text', { x: lx + 14, y: 8, text: s.name, style: { fill: C.muted, fontSize: '10px' } }, svg);
      }
    }
  }

  // ---------- donut ----------
  // slices: [{ label, value, color, id }], opts: { center, sub, onClick }
  function donut(host, slices, opts) {
    opts = opts || {};
    const S = 150, cx = S / 2, cy = S / 2, r = 54, sw = 20;
    const svg = mount(host, S, S, opts.title || 'donut chart');
    const total = slices.reduce((a, s) => a + s.value, 0);
    el('circle', { cx, cy, r, fill: 'none', style: { stroke: C.line, strokeWidth: sw } }, svg);
    if (total > 0) {
      const circ = 2 * Math.PI * r;
      let offset = 0;
      for (const s of slices) {
        if (s.value <= 0) continue;
        const len = (s.value / total) * circ;
        const seg = el('circle', { cx, cy, r, fill: 'none', 'stroke-dasharray': `${Math.max(0, len - 1.5)} ${circ}`, 'stroke-dashoffset': -offset,
          transform: `rotate(-90 ${cx} ${cy})`, style: { stroke: s.color, strokeWidth: sw, cursor: opts.onClick ? 'pointer' : 'default', transition: 'stroke-width .15s' } }, svg);
        seg.addEventListener('mouseenter', () => { seg.style.strokeWidth = sw + 4; });
        seg.addEventListener('mouseleave', () => { seg.style.strokeWidth = sw; });
        hover(seg, () => [s.label, s.value + ' (' + Math.round((s.value / total) * 100) + '%)']);
        if (opts.onClick) seg.addEventListener('click', () => opts.onClick(s));
        offset += len;
      }
    }
    el('text', { x: cx, y: cy + 4, 'text-anchor': 'middle', text: opts.center != null ? opts.center : total, style: { fill: C.ink, fontSize: '22px', fontWeight: 700 } }, svg);
    if (opts.sub) el('text', { x: cx, y: cy + 20, 'text-anchor': 'middle', text: opts.sub, style: { fill: C.muted, fontSize: '10px' } }, svg);
  }

  // ---------- horizontal bars ----------
  // rows: [{ label, value, color, tip?: [..], id?, mark?: string }], opts: { max, onClick, selectedId, unit }
  function hbars(host, rows, opts) {
    opts = opts || {};
    host.replaceChildren();
    if (!rows.length) { const p = document.createElement('p'); p.className = 'empty'; p.textContent = opts.empty || 'No data yet.'; host.appendChild(p); return; }
    const max = opts.max || Math.max(1, ...rows.map((r) => r.value));
    const list = document.createElement('div');
    list.className = 'hbars';
    for (const r of rows) {
      const row = document.createElement('div');
      row.className = 'hbar-row' + (opts.selectedId != null && r.id === opts.selectedId ? ' selected' : '') + (opts.onClick ? ' clickable' : '');
      const label = document.createElement('span'); label.className = 'hbar-label'; label.textContent = shorten(r.label, 30); label.title = r.label;
      const track = document.createElement('span'); track.className = 'hbar-track';
      const fill = document.createElement('span'); fill.className = 'hbar-fill';
      fill.style.width = clamp((r.value / max) * 100, r.value > 0 ? 2 : 0, 100) + '%';
      fill.style.background = r.color || C.accent;
      track.appendChild(fill);
      const val = document.createElement('span'); val.className = 'hbar-val'; val.textContent = (r.text != null ? r.text : r.value) + (opts.unit || '');
      row.append(label, track, val);
      if (r.tip) hover(row, () => r.tip);
      if (opts.onClick) row.addEventListener('click', () => opts.onClick(r));
      list.appendChild(row);
    }
    host.appendChild(list);
  }

  // ---------- stacked bar (score breakdown) ----------
  // parts: [{ label, value, color, note }]
  function stackedBar(host, parts, opts) {
    opts = opts || {};
    host.replaceChildren();
    const total = parts.reduce((a, p) => a + p.value, 0);
    const bar = document.createElement('div'); bar.className = 'stack';
    if (total <= 0) {
      const p = document.createElement('p'); p.className = 'empty'; p.textContent = opts.empty || 'Nothing has added to the score.';
      host.appendChild(p);
      return;
    }
    for (const p of parts) {
      if (p.value <= 0) continue;
      const seg = document.createElement('span'); seg.className = 'stack-seg';
      seg.style.flexGrow = p.value; seg.style.background = p.color;
      seg.textContent = p.value >= total * 0.12 ? '+' + p.value : '';
      hover(seg, () => [p.label + ': +' + p.value, p.note || '']);
      bar.appendChild(seg);
    }
    host.appendChild(bar);
    const legend = document.createElement('div'); legend.className = 'legend';
    for (const p of parts) {
      const item = document.createElement('span'); item.className = 'legend-item';
      const dot = document.createElement('i'); dot.style.background = p.color;
      item.append(dot, document.createTextNode(p.label + ' ' + p.value));
      legend.appendChild(item);
    }
    host.appendChild(legend);
  }

  // ---------- gauge (half circle) ----------
  // zones: [{ upTo, color }]; value 0..max
  function gauge(host, value, max, zones, opts) {
    opts = opts || {};
    const W = 180, H = 104, cx = 90, cy = 90, r = 70, sw = 14;
    const svg = mount(host, W, H, opts.title || 'gauge');
    const pt = (f) => { const a = Math.PI * (1 - f); return [cx + r * Math.cos(a), cy - r * Math.sin(a)]; };
    const arc = (f0, f1) => { const [x0, y0] = pt(f0), [x1, y1] = pt(f1); return `M${x0} ${y0} A${r} ${r} 0 0 1 ${x1} ${y1}`; };
    let from = 0;
    for (const z of zones) {
      const to = clamp(z.upTo / max, 0, 1);
      el('path', { d: arc(from, to), fill: 'none', style: { stroke: z.color, strokeWidth: sw, opacity: 0.35 } }, svg);
      from = to;
    }
    const f = clamp(value / max, 0, 1);
    const color = (zones.find((z) => value <= z.upTo) || zones[zones.length - 1]).color;
    if (f > 0) el('path', { d: arc(0, f), fill: 'none', 'stroke-linecap': 'round', style: { stroke: color, strokeWidth: sw } }, svg);
    el('text', { x: cx, y: cy - 8, 'text-anchor': 'middle', text: opts.text != null ? opts.text : Math.round(value), style: { fill: C.ink, fontSize: '28px', fontWeight: 700 } }, svg);
    if (opts.sub) el('text', { x: cx, y: cy + 10, 'text-anchor': 'middle', text: shorten(opts.sub, 26), style: { fill: C.muted, fontSize: '10px' } }, svg);
  }

  // ---------- sparkline ----------
  function sparkline(host, values, color, opts) {
    opts = opts || {};
    const W = 120, H = 34;
    const svg = mount(host, W, H, 'trend');
    const v = values.filter((n) => n != null);
    if (v.length < 2) return;
    const max = opts.max || Math.max(1, ...v), min = opts.min != null ? opts.min : 0;
    const x = (i) => (i / (v.length - 1)) * (W - 4) + 2;
    const y = (n) => H - 3 - ((n - min) / Math.max(1e-9, max - min)) * (H - 6);
    const d = v.map((n, i) => (i ? 'L' : 'M') + x(i).toFixed(1) + ' ' + y(n).toFixed(1)).join(' ');
    el('path', { d: d + ` L${x(v.length - 1)} ${H} L${x(0)} ${H} Z`, style: { fill: color, opacity: 0.14 } }, svg);
    el('path', { d, fill: 'none', style: { stroke: color, strokeWidth: 1.6 } }, svg);
  }

  // ---------- timeline (events on lanes) ----------
  // events: [{ t, lane, color, tip: [..] }], lanes: ['label', ...]
  function timeline(host, events, lanes, opts) {
    opts = opts || {};
    const W = 700, laneH = 24, m = { l: 96, r: 12, t: 6, b: 20 };
    const H = m.t + m.b + lanes.length * laneH;
    const svg = mount(host, W, H, 'event timeline');
    if (!events.length) {
      el('text', { x: W / 2, y: H / 2, 'text-anchor': 'middle', text: 'No events yet.', style: { fill: C.muted, fontSize: '12px' } }, svg);
      return;
    }
    const t1 = Math.max(Date.now(), ...events.map((e) => e.t));
    const t0 = Math.min(...events.map((e) => e.t), t1 - 60000);
    const x = (t) => m.l + ((t - t0) / Math.max(1, t1 - t0)) * (W - m.l - m.r);
    lanes.forEach((name, i) => {
      const yy = m.t + i * laneH + laneH / 2;
      el('line', { x1: m.l, x2: W - m.r, y1: yy, y2: yy, style: { stroke: C.line, strokeWidth: 1 } }, svg);
      el('text', { x: m.l - 8, y: yy + 4, 'text-anchor': 'end', text: name, style: { fill: C.muted, fontSize: '11px' } }, svg);
    });
    el('text', { x: m.l, y: H - 5, text: ago(t1 - t0).replace(' ago', '') + ' ago', style: { fill: C.muted, fontSize: '10px' } }, svg);
    el('text', { x: W - m.r, y: H - 5, 'text-anchor': 'end', text: 'now', style: { fill: C.muted, fontSize: '10px' } }, svg);
    for (const e of events) {
      const i = lanes.indexOf(e.lane);
      if (i < 0) continue;
      const dot = el('circle', { cx: x(e.t), cy: m.t + i * laneH + laneH / 2, r: 5.5, style: { fill: e.color, stroke: 'var(--card)', strokeWidth: 2, cursor: 'default' } }, svg);
      hover(dot, () => e.tip);
    }
  }

  return { lineChart, donut, hbars, stackedBar, gauge, sparkline, timeline, colors: C, shorten, ago, hideTip };
})();

if (typeof module !== 'undefined') module.exports = Charts;
