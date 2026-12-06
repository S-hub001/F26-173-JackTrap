/* global Charts, KIND_LABEL, TAB_COLUMNS, FINDING_COLUMNS, EVENT_COLUMNS, VT_COLUMNS, tabRow, findingRows, eventRows, vtRows, toCsv, buildJson, timestampForFilename */
// JackTrap dashboard. Everything on this page is read from the background worker (nothing leaves
// the computer). Text that comes from websites is only ever added with textContent, never innerHTML.

const $ = (id) => document.getElementById(id);
const C = Charts.colors;

function h(tag, props, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'style') Object.assign(node.style, v);
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    node.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return node;
}

// ---------- data ----------
const data = { states: [], sys: { usage: null, history: [] }, log: [], vt: [], diag: null };
let selectedId = null;       // tab shown in the detail card
let manualSelect = false;    // true once the user picked one (so it does not jump around)
let sortKey = 'score', sortDir = -1;
let tierFilter = null;
let logFilter = 'all';
let lastOkAt = 0;

async function ask(type, extra) {
  try { return await chrome.runtime.sendMessage(Object.assign({ type }, extra || {})); } catch (e) { return null; }
}

// ---------- small helpers ----------
const tierOf = (score) => (score >= 60 ? 'high' : score >= 30 ? 'elevated' : score > 0 ? 'low' : 'none');
const TIER = {
  high: { label: 'High', color: C.alert }, elevated: { label: 'Elevated', color: C.watch },
  low: { label: 'Low', color: C.ok }, none: { label: 'Nothing found', color: C.idle }
};
const SEV_RANK = { strong: 0, possible: 1, weak: 2 };
const SEV_COLOR = { strong: C.alert, possible: C.watch, weak: C.idle };
const SEV_WORD = { strong: 'Strong', possible: 'Possible', weak: 'Weak' };

function timeAgo(ts) {
  if (!ts) return '—';
  const s = Math.max(0, Math.round((Date.now() - ts) / 1000));
  if (s < 5) return 'just now';
  if (s < 90) return s + ' s ago';
  if (s < 5400) return Math.round(s / 60) + ' min ago';
  return Math.round(s / 3600) + ' h ago';
}
const pct = (n) => (n == null ? '—' : Math.round(n) + '%');
const selected = () => data.states.find((s) => s.tabId === selectedId) || null;
const hostOf = (s) => s.hostname || '(unknown)';
// Several tabs on localhost (or on one site) would all read the same, so add the page name when it helps.
function tabLabel(s) {
  const host = hostOf(s);
  let path = '';
  try { path = new URL(s.url).pathname.replace(/\/$/, ''); } catch (e) { /* no url yet */ }
  const same = data.states.filter((x) => hostOf(x) === host).length > 1;
  const local = /^(localhost|\d+\.\d+\.\d+\.\d+)$/.test(host);
  return (same || local) && path ? host + path : host;
}

function chip(text, kind) { return h('span', { class: 'pill ' + (kind || 'idle') }, text); }

function ensureSelection() {
  if (data.states.some((s) => s.tabId === selectedId)) return;
  manualSelect = false;
  const top = data.states.slice().sort((a, b) => (b.score || 0) - (a.score || 0))[0];
  selectedId = top ? top.tabId : null;
}

function selectTab(id, scroll) {
  selectedId = id; manualSelect = true;
  renderSelected(); renderTabsTable(); renderScoreBars(); renderNetwork(); renderIoc();
  if (scroll) $('selected').scrollIntoView({ behavior: 'smooth' });
}

// ---------- overview ----------
function renderKpis() {
  const st = data.states;
  const top = st.slice().sort((a, b) => (b.score || 0) - (a.score || 0))[0];
  $('kpiTabs').textContent = st.length;
  $('kpiTabsSub').textContent = st.length ? 'being watched right now' : 'browse a site to start';

  const score = top ? top.score || 0 : 0;
  Charts.gauge($('kpiGauge'), score, 100, [{ upTo: 29, color: C.ok }, { upTo: 59, color: C.watch }, { upTo: 100, color: C.alert }],
    { text: top ? score : '—', sub: top ? tabLabel(top) : 'no tabs yet', title: 'Highest risk score' });

  const flagged = st.filter((s) => (s.score || 0) >= 30).length;
  $('kpiFlagged').textContent = flagged;
  $('kpiFlaggedSub').textContent = flagged ? 'worth a look' : 'all quiet';

  const strong = st.reduce((n, s) => n + (((s.layer3 && s.layer3.findings) || []).filter((f) => f.severity === 'strong').length), 0);
  $('kpiNet').textContent = strong;
  $('kpiNetSub').textContent = strong ? 'pools, Stratum, miner traffic' : 'none seen';

  const u = data.sys.usage;
  $('kpiCpu').textContent = u && u.cpuPercent != null ? u.cpuPercent + '%' : '—';
  Charts.sparkline($('kpiCpuSpark'), data.sys.history.map((p) => p.cpu), C.accent, { max: 100 });
}

function renderTierDonut() {
  const counts = { high: 0, elevated: 0, low: 0, none: 0 };
  data.states.forEach((s) => { counts[tierOf(s.score || 0)]++; });
  const slices = Object.keys(counts).map((k) => ({ id: k, label: k === 'none' ? 'No signs' : TIER[k].label + ' risk', value: counts[k], color: TIER[k].color }));
  Charts.donut($('tierDonut'), slices, {
    center: data.states.length, sub: 'tabs', title: 'Tabs by risk',
    onClick: (s) => { tierFilter = tierFilter === s.id ? null : s.id; renderTabsTable(); $('tabs').scrollIntoView({ behavior: 'smooth' }); }
  });
  $('tierLegend').replaceChildren(...slices.map((s) =>
    h('span', { class: 'legend-item' }, h('i', { style: { background: s.color } }), s.label + ': ' + s.value)));
}

function renderScoreBars() {
  const rows = data.states.slice().sort((a, b) => (b.score || 0) - (a.score || 0)).slice(0, 8).map((s) => ({
    id: s.tabId, label: tabLabel(s), value: s.score || 0, color: TIER[tierOf(s.score || 0)].color,
    tip: [tabLabel(s), 'Score ' + (s.score || 0) + ' (' + TIER[tierOf(s.score || 0)].label + ')', 'Click to open']
  }));
  Charts.hbars($('scoreBars'), rows, { max: 100, selectedId, onClick: (r) => selectTab(r.id, true), empty: 'No tabs tracked yet. Browse to a site.' });
}

// ---------- selected tab ----------
const PART_COLORS = { static: C.accent, dynamic: C.watch, network: C.alert, intel: C.purple, behavior: C.blue, ioc: '#D9528E' };

function layerPill(code, name, text, status) {
  return h('div', { class: 'layer-pill', 'data-status': status }, h('b', null, code + ' · ' + name), h('span', null, text));
}

function layerStrip(s) {
  const u = data.sys.usage;
  const cpu = u && u.cpuPercent;
  const l1 = s.layer1 || {}, l2 = s.layer2 || {}, l3 = s.layer3 || {}, vt = s.vt || {};
  const local = (l3.findings || []).some((f) => f.kind === 'pool_domain' || f.kind === 'miner_service');
  const st = (cond, a, b, c) => (cond === 'a' ? a : cond === 'b' ? b : c);
  return [
    layerPill('L0', 'Machine', cpu == null ? 'No reading' : cpu + '% CPU', cpu == null ? 'idle' : cpu >= 85 ? 'alert' : cpu >= 60 ? 'watch' : 'ok'),
    layerPill('L1', 'Static scan', l1.disabled ? 'Off' : !l1.scannedAt ? 'Waiting' : l1.level === 'strong' ? 'Strong signs' : l1.level === 'possible' ? 'Possible signs' : 'Clean',
      l1.disabled || !l1.scannedAt ? 'idle' : st(l1.level === 'strong' ? 'a' : l1.level === 'possible' ? 'b' : 'c', 'alert', 'watch', 'ok')),
    layerPill('L2', 'Dynamic', (l2.level === 'heavy' ? 'Heavy' : l2.level === 'busy' ? 'Busy' : 'Calm') + (l2.process ? ' · measured' : ' · in-page'),
      l2.level === 'heavy' ? 'alert' : l2.level === 'busy' ? 'watch' : 'ok'),
    layerPill('L3', 'Network', l3.level === 'flagged' ? 'Flagged' : l3.level === 'watch' ? 'Worth a look' : 'Clear',
      l3.level === 'flagged' ? 'alert' : l3.level === 'watch' ? 'watch' : 'ok'),
    layerPill('L4', 'Threat intel', vt.malicious > 0 ? 'Malicious' : local ? 'Known miner host' : vt.suspicious > 0 ? 'Suspicious' : vt.checked ? 'Clear' : 'Not checked',
      vt.malicious > 0 || local ? 'alert' : vt.suspicious > 0 ? 'watch' : vt.checked ? 'ok' : 'idle')
  ].concat(typeof IocUI !== 'undefined' ? [IocUI.layerPill(s, h)] : []); // IOC list (ioc_ui.js)
}

function renderSelected() {
  const s = selected();
  if (!s) {
    $('selHost').textContent = 'No tab selected';
    $('selUrl').textContent = 'Browse to a normal website and it will appear here.';
    $('selScore').textContent = '—'; $('selScore').style.background = '';
    $('layerStrip').replaceChildren();
    ['breakdown', 'procBars', 'selFindings', 'chScore', 'chLag', 'chBusy', 'chWorkers'].forEach((id) => $(id).replaceChildren());
    $('reasons').replaceChildren();
    $('selMeasure').disabled = true; $('selTrust').disabled = true;
    return;
  }
  $('selMeasure').disabled = false; $('selTrust').disabled = false;
  const host = $('selHost');
  host.replaceChildren(...[tabLabel(s), s.trusted ? h('span', { class: 'trusted-tag' }, 'Trusted by you') : null].filter(Boolean));
  $('selUrl').textContent = (s.url || '').split('?')[0];
  const score = s.score || 0;
  $('selScore').textContent = s.trusted ? '✓' : score;
  $('selScore').style.background = s.trusted ? C.ok : TIER[tierOf(score)].color;
  $('selTrust').textContent = s.trusted ? 'Stop trusting this site' : 'Trust this site';
  $('layerStrip').replaceChildren(...layerStrip(s));

  // why this score
  const b = s.breakdown || {};
  const parts = [
    { label: 'Page behavior', value: b.behavior || 0, color: PART_COLORS.behavior, note: 'WebAssembly, workers, long tasks, memory growth' },
    { label: 'Network (L3)', value: b.network || 0, color: PART_COLORS.network, note: 'Pools, Stratum, miner traffic, wallets, odd hosts/ports' },
    { label: 'Threat intel (L4)', value: b.intel || 0, color: PART_COLORS.intel, note: 'VirusTotal verdict' },
    { label: 'Static scan (L1)', value: b.static || 0, color: PART_COLORS.static, note: 'Miner words in page scripts' },
    { label: 'Dynamic (L2)', value: b.dynamic || 0, color: PART_COLORS.dynamic, note: 'Event loop delay, workers, measured CPU' },
    { label: 'IOC list', value: b.ioc || 0, color: PART_COLORS.ioc, note: 'Known mining domains and addresses' }
  ];
  Charts.stackedBar($('breakdown'), s.trusted ? [] : parts, { empty: s.trusted ? 'This site is trusted, so it is not scored.' : 'Nothing has added to the score. This tab looks quiet.' });
  const sum = parts.reduce((n, p) => n + p.value, 0);
  $('breakNote').textContent = !s.trusted && sum > 100 ? 'The parts add up to ' + sum + ', but a tab’s score is capped at 100.' : '';
  const reasons = [...((s.layer3 && s.layer3.reasons) || []), ...((s.layer2 && s.layer2.reasons) || [])].slice(0, 8);
  $('reasons').replaceChildren(...reasons.map((r) => h('li', null, r)));

  renderProc(s);

  // history charts
  const pts = (key) => (s.history || []).map((p) => ({ t: p.t, v: p[key] }));
  Charts.lineChart($('chScore'), [{ name: 'Score', color: TIER[tierOf(score)].color, points: pts('score'), area: true }],
    { width: 270, height: 150, yMax: 100, thresholds: [{ v: 30, label: '30', color: C.watch }, { v: 60, label: '60', color: C.alert }], title: 'Risk score over time' });
  Charts.lineChart($('chLag'), [{ name: 'p95 delay', color: C.watch, points: pts('lag'), area: true }],
    { width: 270, height: 150, unit: 'ms', empty: 'Needs the tab to be in view', title: 'Event-loop delay' });
  Charts.lineChart($('chBusy'), [{ name: 'blocked', color: C.alert, points: pts('busy'), area: true }],
    { width: 270, height: 150, yMax: 100, unit: '%', empty: 'Needs the tab to be in view', title: 'Main thread blocked' });
  Charts.lineChart($('chWorkers'), [{ name: 'live', color: C.blue, points: pts('workers'), area: true }],
    { width: 270, height: 150, title: 'Live workers' });
  const ms = s.measurements || [];
  $('cpuMiniWrap').hidden = !ms.length;
  if (ms.length) {
    const mp = (key) => ms.map((m) => ({ t: m.t, v: m[key] }));
    Charts.lineChart($('chCpu'), [
      { name: 'whole tab', color: C.accent, points: mp('cpu'), area: true },
      { name: 'main thread', color: C.blue, points: mp('main') },
      { name: 'workers', color: C.purple, points: mp('other') }
    ], { width: 900, height: 150, unit: '%', title: 'Measured tab CPU' });
  }

  // findings
  const fs = ((s.layer3 && s.layer3.findings) || []).slice().sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity]);
  $('selFindings').replaceChildren(fs.length
    ? h('div', { class: 'table-wrap' }, h('table', null, h('tbody', null, fs.map((f) => h('tr', null,
        h('td', null, h('span', { class: 'sev ' + f.severity }, SEV_WORD[f.severity])),
        h('td', null, KIND_LABEL[f.kind] || f.kind),
        h('td', null, f.detail))))))
    : h('p', { class: 'empty' }, 'No network findings on this tab.'));
}

function renderProc(s) {
  const proc = s.layer2 && s.layer2.process;
  const box = $('procBars');
  if (!proc || proc.cpuPct == null) {
    $('procWhen').textContent = '';
    box.replaceChildren(h('p', { class: 'empty' }, 'Not measured yet. Press “Measure this tab”: about 8 seconds, just this tab.'));
    return;
  }
  $('procWhen').textContent = '· measured ' + timeAgo(proc.measuredAt) + ' over ' + (proc.seconds != null ? proc.seconds + ' s' : 'one reading');
  const max = Math.max(100, proc.cpuPct);
  const level = proc.cpuPct >= 150 ? C.alert : proc.cpuPct >= 80 ? C.watch : C.ok;
  const rows = [
    { label: 'Whole tab process', value: proc.cpuPct, color: level, text: Math.round(proc.cpuPct) + '%', tip: ['Tab process CPU', '100% = one core fully busy'] },
    { label: 'Main thread', value: proc.mainThreadPct || 0, color: C.blue, text: pct(proc.mainThreadPct), tip: ['Main thread of this tab'] },
    { label: 'Workers / other threads', value: proc.otherThreadsPct || 0, color: C.purple, text: pct(proc.otherThreadsPct), tip: ['Everything except the main thread', 'High here with a quiet main thread is a common miner pattern'] },
    { label: 'Share of the machine', value: (proc.cpuMachinePct || 0) * (max / 100), color: C.accent, text: pct(proc.cpuMachinePct), tip: ['This tab as a share of ALL cores'] }
  ];
  Charts.hbars(box, rows, { max });
  const mb = (n) => (n ? Math.round(n / 1048576) + ' MB' : '—');
  box.append(h('p', { class: 'muted small', style: { marginTop: '8px' } },
    'JS memory ' + mb(proc.jsHeapUsed) + ' · Chrome worker scopes ' + (proc.workers == null ? '—' : proc.workers) + ' · DOM nodes ' + (proc.nodes == null ? '—' : proc.nodes) +
    '. Tabs of the same site can share one process, so this can include them.'));
}

async function measure(tabId, btn) {
  const old = btn.textContent;
  btn.disabled = true; btn.textContent = 'Measuring… (8 s)';
  const r = await ask('LAYER2_MEASURE_NOW', { tabId, seconds: 8 });
  btn.disabled = false;
  if (r && r.ok) btn.textContent = old;
  else {
    btn.textContent = 'Could not measure';
    btn.title = (r && (r.detail || r.error)) || 'no answer from the background worker';
    setTimeout(() => { btn.textContent = old; btn.title = ''; }, 4000);
  }
  await loadStates();
}
$('selMeasure').addEventListener('click', (e) => { if (selectedId != null) measure(selectedId, e.currentTarget); });
$('selTrust').addEventListener('click', async () => {
  const s = selected();
  if (!s || !s.hostname) return;
  await ask('TRUST_HOST', { host: s.hostname, trusted: !s.trusted });
  await loadStates();
});

// ---------- all tabs table ----------
const SORTERS = {
  score: (s) => s.score || 0, host: (s) => hostOf(s).toLowerCase(),
  cpu: (s) => (s.layer2 && s.layer2.process && s.layer2.process.cpuPct) || -1,
  lag: (s) => { const p = s.layer2 && s.layer2.page; return p && p.loopSamples >= 5 ? p.loopLagP95Ms : -1; },
  workers: (s) => (s.telemetry && s.telemetry.workersCreated) || 0,
  static: (s) => ({ strong: 2, possible: 1 }[s.layer1 && s.layer1.level] || 0),
  net: (s) => ({ flagged: 2, watch: 1 }[s.layer3 && s.layer3.level] || 0),
  updated: (s) => s.lastUpdated || 0
};

function renderTabsTable() {
  let rows = data.states.slice();
  $('tabFilterNote').replaceChildren();
  if (tierFilter) {
    rows = rows.filter((s) => tierOf(s.score || 0) === tierFilter);
    $('tabFilterNote').append('Showing ' + TIER[tierFilter].label.toLowerCase() + ' risk only ', h('button', { class: 'chipbtn', onclick: () => { tierFilter = null; renderTabsTable(); } }, 'Show all ✕'));
  }
  const get = SORTERS[sortKey];
  rows.sort((a, b) => { const x = get(a), y = get(b); return (x < y ? -1 : x > y ? 1 : 0) * sortDir; });
  document.querySelectorAll('#tabsTable th[data-sort]').forEach((th) => {
    const on = th.dataset.sort === sortKey;
    th.classList.toggle('sorted', on);
    th.dataset.dir = on ? (sortDir > 0 ? '▲' : '▼') : '';
  });
  const body = $('tabsBody');
  if (!rows.length) { body.replaceChildren(h('tr', null, h('td', { colspan: 9, class: 'empty' }, data.states.length ? 'No tabs at this risk level.' : 'No tabs tracked yet — browse to a site to start collecting signals.'))); return; }
  body.replaceChildren(...rows.map((s) => {
    const p = s.layer2 && s.layer2.page, proc = s.layer2 && s.layer2.process;
    const score = s.score || 0;
    const l1 = s.layer1 || {}, l3 = s.layer3 || {};
    const btn = h('button', { class: 'btn quiet', style: { padding: '4px 10px' }, title: 'Measure just this tab for about 8 seconds', onclick: (e) => { e.stopPropagation(); measure(s.tabId, e.currentTarget); } }, 'Measure');
    return h('tr', { class: s.tabId === selectedId ? 'selected' : '', onclick: () => selectTab(s.tabId, true) },
      h('td', null, h('span', { class: 'mini-score' }, h('i', { style: { width: Math.max(3, score * 0.7) + 'px', background: TIER[tierOf(score)].color } }), h('b', null, s.trusted ? '✓' : score))),
      h('td', { class: 'host-cell' }, tabLabel(s)),
      h('td', null, proc && proc.cpuPct != null ? Math.round(proc.cpuPct) + '%' : h('span', { class: 'muted' }, 'not measured')),
      h('td', null, p && p.loopSamples >= 5 ? Math.round(p.loopLagP95Ms) + ' ms' : '—'),
      h('td', null, ((s.telemetry && s.telemetry.workersCreated) || 0) + (p ? ' (' + p.workersLive + ' live)' : '')),
      h('td', null, l1.disabled ? chip('off') : !l1.scannedAt ? chip('waiting') : l1.level === 'strong' ? chip('strong', 'alert') : l1.level === 'possible' ? chip('possible', 'watch') : chip('clean', 'ok')),
      h('td', null, l3.level === 'flagged' ? chip('flagged', 'alert') : l3.level === 'watch' ? chip('worth a look', 'watch') : chip('clear', 'ok')),
      h('td', { class: 'muted' }, timeAgo(s.lastUpdated)),
      h('td', null, btn));
  }));
}
document.querySelectorAll('#tabsTable th[data-sort]').forEach((th) => th.addEventListener('click', () => {
  if (sortKey === th.dataset.sort) sortDir = -sortDir; else { sortKey = th.dataset.sort; sortDir = th.dataset.sort === 'host' ? 1 : -1; }
  renderTabsTable();
}));

// ---------- network ----------
function renderNetwork() {
  const all = data.states.flatMap((s) => ((s.layer3 && s.layer3.findings) || []).map((f) => ({ s, f })));

  // by kind (all tabs)
  const byKind = {};
  for (const { f } of all) {
    const k = byKind[f.kind] || (byKind[f.kind] = { kind: f.kind, count: 0, sev: 'weak' });
    k.count++;
    if (SEV_RANK[f.severity] < SEV_RANK[k.sev]) k.sev = f.severity;
  }
  Charts.hbars($('netKinds'), Object.values(byKind).sort((a, b) => SEV_RANK[a.sev] - SEV_RANK[b.sev] || b.count - a.count).map((k) => ({
    label: KIND_LABEL[k.kind] || k.kind, value: k.count, color: SEV_COLOR[k.sev], tip: [KIND_LABEL[k.kind] || k.kind, k.count + ' finding(s)', SEV_WORD[k.sev] + ' sign']
  })), { empty: 'Nothing suspicious on the network so far. Mining pools, Stratum traffic, wallet addresses and odd hosts would show here.' });

  // busiest hosts of the selected tab
  const s = selected();
  const flaggedHosts = new Set(((s && s.layer3 && s.layer3.findings) || []).filter((f) => f.severity !== 'weak' && f.host).map((f) => f.host));
  const hosts = s ? Object.entries(s.requestsByHost || {}).sort((a, b) => b[1].count - a[1].count).slice(0, 10) : [];
  Charts.hbars($('netHosts'), hosts.map(([host, rec]) => ({
    label: host, value: rec.count, color: flaggedHosts.has(host) ? C.alert : C.accent,
    tip: [host, rec.count + ' request(s)', rec.ips.length ? 'IP ' + rec.ips.join(', ') : 'IP not seen yet']
  })), { empty: 'No requests captured yet for the selected tab.' });

  // table
  const showAll = $('netAllTabs').checked;
  const rows = all.filter(({ s: st }) => showAll || st.tabId === selectedId)
    .sort((a, b) => SEV_RANK[a.f.severity] - SEV_RANK[b.f.severity] || b.f.ts - a.f.ts).slice(0, 80);
  $('netBody').replaceChildren(...(rows.length ? rows.map(({ s: st, f }) => h('tr', null,
    h('td', null, h('span', { class: 'sev ' + f.severity }, SEV_WORD[f.severity])),
    h('td', null, KIND_LABEL[f.kind] || f.kind),
    h('td', { class: 'host-cell' }, f.host ? f.host + (typeof f.port === 'number' ? ':' + f.port : '') : '—'),
    h('td', null, f.detail),
    h('td', { class: 'muted' }, tabLabel(st))))
    : [h('tr', null, h('td', { colspan: 5, class: 'empty' }, showAll ? 'No network findings on any tab.' : 'No network findings on the selected tab.'))]));
}
$('netAllTabs').addEventListener('change', renderNetwork);

// ---------- threat intel ----------
function renderIntel() {
  const local = [];
  data.states.forEach((s) => ((s.layer3 && s.layer3.findings) || []).forEach((f) => {
    if (f.kind === 'pool_domain' || f.kind === 'miner_service') local.push({ host: f.host, kind: f.kind, tab: hostOf(s) });
  }));
  $('intelLocal').replaceChildren(local.length
    ? h('div', null, h('b', null, 'Local blocklist: '), ...local.slice(0, 8).map((l) => chip(l.host + ' · ' + (l.kind === 'pool_domain' ? 'mining pool' : 'miner service'), 'alert')))
    : h('p', { class: 'muted small' }, 'Local blocklist: no known mining pool or miner service was contacted.'));
  $('intelNote').textContent = data.vt.length + ' cached VirusTotal result(s)';

  const rows = data.vt.map((r) => {
    if (r.notFound) return h('div', { class: 'vt-row' }, h('span', { class: 'host' }, r.indicator), h('span', { class: 'muted small' }, 'not in VirusTotal'), chip('unknown'));
    const st = r.stats || {};
    const total = (st.malicious || 0) + (st.suspicious || 0) + (st.harmless || 0) + (st.undetected || 0) || 1;
    const seg = (n, color, name) => h('span', { style: { width: (n / total) * 100 + '%', background: color }, title: name + ': ' + n });
    const verdict = (st.malicious || 0) > 0 ? chip(st.malicious + ' malicious', 'alert') : (st.suspicious || 0) > 0 ? chip(st.suspicious + ' suspicious', 'watch') : chip('clean', 'ok');
    return h('div', { class: 'vt-row' }, h('span', { class: 'host' }, r.indicator, h('span', { class: 'muted small' }, '  ' + r.type)),
      h('span', { class: 'vt-stack' }, seg(st.malicious || 0, C.alert, 'malicious'), seg(st.suspicious || 0, C.watch, 'suspicious'), seg(st.harmless || 0, C.ok, 'harmless'), seg(st.undetected || 0, C.idle, 'undetected')),
      verdict);
  });
  $('vtRows').replaceChildren(...(rows.length ? rows : [h('p', { class: 'empty' }, 'No VirusTotal checks yet. Press “Check with VirusTotal” in the popup (or save a key in Settings: flagged hosts are looked up automatically).')]));
}

// ---------- system ----------
function renderSystem() {
  const hist = data.sys.history;
  const total = data.sys.usage && data.sys.usage.memTotalBytes;
  Charts.lineChart($('chSystem'), [
    { name: 'CPU %', color: C.accent, points: hist.map((p) => ({ t: p.t, v: p.cpu })), area: true },
    { name: 'Memory %', color: C.purple, points: hist.map((p) => ({ t: p.t, v: total && p.mem != null ? Math.round((p.mem / total) * 100) : null })) }
  ], { height: 190, yMax: 100, unit: '%', thresholds: [{ v: 85, label: 'busy 85%', color: C.alert }], empty: 'Waiting for the first reading…', title: 'Machine CPU and memory' });
}

// ---------- events ----------
const LANES = { suspicious_connection: 'Network', ioc_match: 'IOC list', score_threshold: 'Score', static_scan: 'Static', dynamic_behavior: 'Dynamic', vt_scan: 'VirusTotal', system_cpu_high: 'System' };
function renderLog() {
  const items = data.log.filter((e) => logFilter === 'all' || e.type === logFilter);
  const dotColor = (e) => (e.severity === 'critical' ? C.alert : e.severity === 'elevated' ? C.watch : C.accent);
  Charts.timeline($('chTimeline'), items.map((e) => ({
    t: e.ts, lane: LANES[e.type], color: dotColor(e), tip: [LANES[e.type] || e.type, e.hostname || '', e.detail || '']
  })), Object.values(LANES));
  $('logList').replaceChildren(...(items.length ? items.slice(0, 120).map((e) => h('div', { class: 'log-row' + (e.severity === 'critical' ? ' critical' : '') },
    h('span', { class: 'log-ts', title: new Date(e.ts).toLocaleString() }, timeAgo(e.ts)),
    h('span', { class: 'log-type' }, LANES[e.type] || e.type),
    h('span', { class: 'log-host' }, e.hostname || '(unknown)'),
    h('span', null, e.detail || '')))
    : [h('p', { class: 'empty' }, 'No events yet.')]));
}
$('logFilters').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-filter]');
  if (!b) return;
  logFilter = b.dataset.filter;
  document.querySelectorAll('#logFilters button').forEach((x) => x.classList.toggle('active', x === b));
  renderLog();
});
$('clearLogBtn').addEventListener('click', async () => { await ask('CLEAR_EVENT_LOG'); await loadLog(); });

// ---------- health ----------
function renderHealth() {
  const d = data.diag;
  const list = $('healthList');
  if (!d) { list.replaceChildren(h('li', { class: 'bad' }, h('span', { class: 'mark' }, '!'), h('span', null, 'Background worker'), h('span', null, 'JackTrap did not answer. Reload the extension on chrome://extensions.'))); return; }
  const recent = (t, ms) => t && Date.now() - t < ms;
  const rows = [
    ['ok', 'Version', 'JackTrap ' + d.version + ' is running (worker started ' + timeAgo(d.workerStartedAt) + ').'],
    d.requestsSeen > 0 ? ['ok', 'Network monitor (L3)', d.requestsSeen + ' requests checked, last ' + timeAgo(d.lastRequestAt) + '.'] : ['warn', 'Network monitor (L3)', 'No requests seen yet. Open any website in a tab.'],
    recent(d.lastTelemetryAt, 30000) ? ['ok', 'Page sensors (L2)', d.telemetryMessages + ' readings received, last ' + timeAgo(d.lastTelemetryAt) + '.']
      : d.telemetryMessages > 0 ? ['warn', 'Page sensors (L2)', 'No reading in the last 30 s. Open tabs may be hidden or asleep.']
      : ['warn', 'Page sensors (L2)', 'No readings yet. Reload your open tabs: tabs opened before JackTrap was installed or updated have no sensor.'],
    d.debuggerAvailable ? ['ok', 'Per-tab measuring', 'The debugger permission is available, so “Measure this tab” can work.'] : ['bad', 'Per-tab measuring', 'The debugger permission is missing. Reload the extension.'],
    d.systemCpuApi ? ['ok', 'Machine CPU (L0)', d.lastSystemSampleAt ? 'Last reading ' + timeAgo(d.lastSystemSampleAt) + '.' : 'Waiting for the first reading.'] : ['warn', 'Machine CPU (L0)', 'chrome.system.cpu is not available on this system.'],
    d.vtKeySaved ? ['ok', 'Threat intel (L4)', 'A VirusTotal key is saved' + (d.settings.autoIntel ? '; flagged hosts are looked up automatically.' : '; automatic lookups are off.')] : ['warn', 'Threat intel (L4)', 'No VirusTotal key. The local blocklist still works. Add a key in Settings for reputation lookups.'],
    ['ok', 'Check interval', 'Machine CPU is checked every ' + (d.alarmMinutes || d.settings.sampleMinutes) + ' min (longer = lighter on the browser).'],
    d.eventLogEntries >= d.eventLogMax * 0.9 ? ['warn', 'Event log', d.eventLogEntries + ' of ' + d.eventLogMax + ' entries. Old ones are dropped automatically; export first if you need them.'] : ['ok', 'Event log', d.eventLogEntries + ' of ' + d.eventLogMax + ' entries used.'],
    d.settings.trustedHosts && d.settings.trustedHosts.length ? ['warn', 'Trusted sites', d.settings.trustedHosts.length + ' site(s) are not scored or alerted: ' + d.settings.trustedHosts.slice(0, 4).join(', ') + '.'] : ['ok', 'Trusted sites', 'None. Every site is scored.']
  ];
  list.replaceChildren(...rows.map(([kind, name, text]) => h('li', { class: kind },
    h('span', { class: 'mark' }, kind === 'ok' ? '✓' : kind === 'warn' ? 'check' : '!'), h('span', { style: { fontWeight: 600 } }, name), h('span', null, text))));
}
$('healthBtn').addEventListener('click', loadDiag);

// ---------- loading ----------
function renderAll() {
  renderKpis(); renderTierDonut(); renderScoreBars(); renderSelected(); renderTabsTable(); renderNetwork(); renderIntel(); renderIoc();
}

// IOC list section (ioc_ui.js). The dashboard still works if that file is missing.
function renderIoc() { if (typeof IocUI !== 'undefined') IocUI.renderDashboard(); }
if (typeof IocUI !== 'undefined') {
  IocUI.initDashboard({ h, Charts, C, ask, tabLabel, selectTab, reload: () => loadStates(), getStates: () => data.states, getSelectedId: () => selectedId });
}
async function loadStates() {
  const r = await ask('GET_ALL_STATES');
  if (!r) return;
  data.states = r.states || [];
  lastOkAt = Date.now();
  ensureSelection();
  renderAll();
}
async function loadSystem() {
  const r = await ask('SAMPLE_SYSTEM_NOW');
  if (!r) return;
  data.sys = { usage: r.usage, history: r.history || [] };
  renderKpis(); renderSystem(); renderSelected();
}
async function loadLog() { const r = await ask('GET_EVENT_LOG'); data.log = (r && r.log) || []; renderLog(); }
async function loadVt() { const r = await ask('GET_VT_RESULTS'); data.vt = (r && r.results) || []; renderIntel(); }
async function loadDiag() { data.diag = await ask('GET_DIAGNOSTICS'); renderHealth(); }

const loadIoc = () => (typeof IocUI !== 'undefined' ? IocUI.loadDashboardInfo() : null);
function refreshAll() { return Promise.all([loadStates(), loadSystem(), loadLog(), loadVt(), loadDiag(), loadIoc()]); }
$('refreshAllBtn').addEventListener('click', refreshAll);

function updateLive() {
  const live = $('live');
  const stale = !lastOkAt || Date.now() - lastOkAt > 12000;
  live.classList.toggle('stale', stale);
  $('liveText').textContent = stale ? 'Not updating' : 'Live · updated ' + timeAgo(lastOkAt);
}

// ---------- export (CSV / JSON) ----------
async function collectExportData() {
  const [all, log, vt, sys] = await Promise.all([ask('GET_ALL_STATES'), ask('GET_EVENT_LOG'), ask('GET_VT_RESULTS'), ask('GET_SYSTEM_USAGE')]);
  const usage = sys && sys.usage;
  return {
    states: (all && all.states) || [], log: (log && log.log) || [], vt: (vt && vt.results) || [],
    system: usage ? { cpu_percent: usage.cpuPercent, memory_used_bytes: usage.memUsedBytes, memory_total_bytes: usage.memTotalBytes, sampled_at: usage.ts ? new Date(usage.ts).toISOString() : null } : null
  };
}
function saveTextFile(name, text, mime) {
  // the BOM makes Excel read the CSV as UTF-8
  const blob = new Blob([mime.startsWith('text/csv') ? '\uFEFF' + text : text], { type: mime + ';charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
async function runExport(kind) {
  const status = $('exportStatus');
  status.textContent = 'Preparing…';
  try {
    const now = Date.now();
    const exp = await collectExportData();
    const stamp = timestampForFilename(now);
    if (kind === 'json') {
      saveTextFile(`jacktrap_${stamp}.json`, JSON.stringify(buildJson(exp, now, chrome.runtime.getManifest().version), null, 2), 'application/json');
      status.textContent = `Saved ${exp.states.length} tab(s), ${exp.log.length} event(s), ${exp.vt.length} VirusTotal result(s).`;
      return;
    }
    const tables = {
      tabs: [TAB_COLUMNS, exp.states.map((s) => tabRow(s, now))],
      findings: [FINDING_COLUMNS, findingRows(exp.states, now)],
      events: [EVENT_COLUMNS, eventRows(exp.log)],
      vt: [VT_COLUMNS, vtRows(exp.vt)]
    };
    const [columns, rows] = tables[kind];
    saveTextFile(`jacktrap_${kind}_${stamp}.csv`, toCsv(columns, rows), 'text/csv');
    status.textContent = rows.length ? `Saved ${rows.length} row(s).` : 'Saved the file, but there were no rows yet.';
  } catch (e) {
    status.textContent = 'Export failed: ' + e;
  }
}
$('exportJsonBtn').addEventListener('click', () => runExport('json'));
document.querySelectorAll('button[data-csv]').forEach((b) => b.addEventListener('click', () => runExport(b.dataset.csv)));

// ---------- section highlight in the sub-navigation ----------
if ('IntersectionObserver' in window) {
  const links = [...document.querySelectorAll('.subnav a')];
  const io = new IntersectionObserver((entries) => {
    for (const en of entries) {
      if (en.isIntersecting) links.forEach((a) => a.classList.toggle('on', a.getAttribute('href') === '#' + en.target.id));
    }
  }, { rootMargin: '-40% 0px -55% 0px' });
  document.querySelectorAll('main section').forEach((sec) => io.observe(sec));
}

refreshAll();
setInterval(loadStates, 3000);
setInterval(loadSystem, 6000);
setInterval(loadLog, 6000);
setInterval(loadVt, 9000);
setInterval(loadDiag, 15000);
setInterval(loadIoc, 15000);
setInterval(updateLive, 1000);
