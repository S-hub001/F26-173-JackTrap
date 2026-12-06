// Run: node tests/ioc-ui.smoke.js   (needs jsdom)
// Draws the REAL popup.html and dashboard.html (with ioc_ui.js) in jsdom and clicks the IOC parts.
const { JSDOM } = require('jsdom'); const fs = require('fs'); const path = require('path'); const assert = require('assert');
const root = path.join(__dirname, '..', 'extension');
const L3 = require('../extension/layer3_network.js');
const IOC = require('../extension/ioc.js');
const IocUI = require('../extension/ioc_ui.js');
const settle = (ms) => new Promise((r) => setTimeout(r, ms || 150));

const seed = JSON.parse(fs.readFileSync(path.join(root, 'ioc-seed.json'), 'utf8'));
const index = IOC.buildIndex([{ name: 'seed', data: seed }]);

function buildState(withHits) {
  const l3 = L3.emptyLayer3(); L3.refreshLayer3(l3);
  const hits = withHits ? [
    { indicator: 'lasimakiz.xyz', host: 'cdn.lasimakiz.xyz', via: 'request', category: 'browser-miner', source: 'bundled seed', counted: true, ts: Date.now() },
    { indicator: 'minexmr.com', host: '<img src=x onerror=alert(1)>', via: 'websocket', category: 'pool', source: 'bundled seed', counted: false, ts: Date.now() - 5000 },
    { indicator: 'wasm.stream', host: 'wasm.stream', via: 'script', category: 'listed', source: 'bundled seed', counted: true, ts: Date.now() - 9000 }
  ] : [];
  return { tabId: 1, hostname: 'shop.example', url: 'https://shop.example/', score: withHits ? 65 : 0, lastUpdated: Date.now(),
    requestsByHost: { 'shop.example': { count: 3, ips: [], ports: [], types: [] } }, suspiciousConnections: [],
    telemetry: { wasmInstantiations: 0, workersCreated: 0, suspiciousWorkerNames: [], suspiciousWasm: [], websockets: [], longTaskTotalMs: 0 },
    vt: { checked: false, malicious: 0, suspicious: 0 }, layer1: { level: 'clean', hits: [], scannedAt: Date.now(), inlineScanned: 1, externalQueue: [] },
    layer2: { level: 'calm', points: 0, reasons: [] }, breakdown: { behavior: 0, network: 0, intel: 0, static: 0, dynamic: 0, ioc: withHits ? 60 : 0 },
    history: [], layer3: l3, ioc: { hits } };
}

function makeChrome(sent, state, allowed) {
  const info = () => ({ counts: index.counts, categories: IOC.iocCategoryCounts(index), updated: seed.updated, seedLoaded: true, allow: allowed.slice() });
  return {
    runtime: { lastError: null, openOptionsPage() {}, getURL: (p) => p, getManifest: () => ({ version: '1.5.0' }),
      sendMessage: (msg, cb) => {
        sent.push(msg);
        let resp = { ok: true };
        if (msg.type === 'GET_STATE') resp = { state };
        else if (msg.type === 'GET_ALL_STATES') resp = { states: [state] };
        else if (msg.type === 'GET_IOC_INFO') resp = { info: info() };
        else if (msg.type === 'IOC_LOOKUP') resp = IOC.lookupHost(index, msg.host);
        else if (msg.type === 'IOC_ALLOW') { allowed.push(msg.domain); state.ioc.hits = state.ioc.hits.filter((h) => h.indicator !== msg.domain); }
        else if (msg.type === 'IOC_UNALLOW') allowed.splice(allowed.indexOf(msg.domain), 1);
        else if (msg.type === 'GET_VT_RESULTS') resp = { results: [] };
        else if (msg.type === 'SAMPLE_SYSTEM_NOW' || msg.type === 'GET_SYSTEM_USAGE') resp = { usage: { cpuPercent: 10, memUsedBytes: 1e9, memTotalBytes: 8e9, ts: Date.now() }, history: [] };
        else if (msg.type === 'GET_DIAGNOSTICS') resp = { version: '1.5.0', workerStartedAt: Date.now(), requestsSeen: 1, lastRequestAt: Date.now(), telemetryMessages: 1, lastTelemetryAt: Date.now(), tabsTracked: 1, debuggerAvailable: true, systemCpuApi: true, vtKeySaved: false, alarmMinutes: 5, lastSystemSampleAt: Date.now(), eventLogEntries: 0, eventLogMax: 300, settings: { autoIntel: true, sampleMinutes: 5, trustedHosts: [] } };
        else if (msg.type === 'GET_EVENT_LOG') resp = { log: [{ ts: Date.now(), type: 'ioc_match', severity: 'critical', hostname: 'shop.example', detail: 'cdn.lasimakiz.xyz is on the local mining list' }] };
        return cb ? cb(resp) : Promise.resolve(resp);
      } },
    tabs: { query: async () => [{ id: 1 }], create() {} },
    system: { cpu: { getInfo: async () => ({ processors: [{ usage: { idle: 5, total: 10 } }] }) }, memory: { getInfo: async () => ({ capacity: 8e9, availableCapacity: 4e9 }) } }
  };
}

async function load(file, scripts, state, allowed) {
  const html = fs.readFileSync(path.join(root, file), 'utf8').replace(/<script src="[^"]+"><\/script>/g, '');
  const dom = new JSDOM(html, { runScripts: 'outside-only', pretendToBeVisual: true });
  const sent = []; const errors = [];
  dom.window.chrome = makeChrome(sent, state, allowed);
  dom.window.addEventListener('error', (e) => errors.push(e.message));
  dom.window.setInterval = () => 0;
  dom.window.eval(scripts.map((s) => fs.readFileSync(path.join(root, s), 'utf8').replace(/if \(typeof module[\s\S]*$/m, '')).join('\n;\n'));
  await settle();
  return { dom, d: dom.window.document, sent, errors };
}
const click = (el) => el.dispatchEvent(new el.ownerDocument.defaultView.MouseEvent('click', { bubbles: true }));
const layerByTitle = (d, t) => [...d.querySelectorAll('#layers .layer')].find((li) => li.textContent.includes(t));

(async () => {
  assert.strictEqual(['browser-miner', 'pool', 'other'].map((k) => IocUI.CAT[k].points).join(), [IOC.IOC_POINTS['browser-miner'], IOC.IOC_POINTS.pool, IOC.IOC_POINTS.other].join(), 'points shown match ioc.js');
  console.log('  ok  points shown in the UI match IOC_POINTS in ioc.js');

  // ---------------- popup with hits ----------------
  const allowed = [];
  const state = buildState(true);
  const p = await load('popup.html', ['layer3_network.js', 'ioc_ui.js', 'popup.js'], state, allowed);
  assert.deepStrictEqual(p.errors, []);
  const layer = layerByTitle(p.d, 'IOC · Local mining list');
  assert(layer, 'IOC layer is in the rail');
  assert.strictEqual(layer.dataset.status, 'alert');
  assert(layer.textContent.includes('Known miner host') && layer.textContent.includes('lasimakiz.xyz'));
  assert(layer.textContent.includes('+60') && layer.textContent.includes('Layer 3 already counted this host'));
  assert(layer.textContent.includes('381') && layer.textContent.includes('2026-12-04'), 'list size and date');
  assert(p.d.getElementById('verdictWhy').textContent.includes('lasimakiz.xyz'), 'top sentence names the listed host');
  assert(p.d.getElementById('breakdownBar').textContent.includes('IOC list +60'), 'breakdown bar includes IOC');
  assert(!p.d.getElementById('layers').innerHTML.includes('<img src=x'), 'host text is not HTML');
  console.log('  ok  popup: IOC layer shows hits, categories, points, list size, top sentence, breakdown; text is safe');

  // interactive: check a host
  const input = layer.querySelector('.ioc-input');
  input.value = 'https://WS1.coinhive.com:8080/x';
  click(layer.querySelector('.ioc-check .btn')); await settle();
  assert(p.sent.some((m) => m.type === 'IOC_LOOKUP' && m.host.includes('coinhive')));
  assert(layerByTitle(p.d, 'IOC · Local mining list').querySelector('.ioc-result').textContent.includes('matches coinhive.com'));
  const input2 = layerByTitle(p.d, 'IOC · Local mining list').querySelector('.ioc-input');
  assert.strictEqual(input2.value, 'https://WS1.coinhive.com:8080/x', 'typed text survives a redraw');
  input2.value = 'example.com'; click(layerByTitle(p.d, 'IOC · Local mining list').querySelector('.ioc-check .btn')); await settle();
  assert(layerByTitle(p.d, 'IOC · Local mining list').querySelector('.ioc-result').textContent.includes('not on the list'));
  console.log('  ok  popup: "Check a host" finds a match, reports a miss, keeps the typed text');

  // interactive: ignore
  const ignoreBtn = [...layerByTitle(p.d, 'IOC · Local mining list').querySelectorAll('.ioc-actions button')][0];
  click(ignoreBtn); await settle(400);
  assert(p.sent.some((m) => m.type === 'IOC_ALLOW' && m.domain === 'lasimakiz.xyz'));
  assert(!layerByTitle(p.d, 'IOC · Local mining list').textContent.includes('cdn.lasimakiz.xyz'), 'hit gone after ignoring');
  assert(layerByTitle(p.d, 'IOC · Local mining list').textContent.includes('Hosts you ignore'));
  console.log('  ok  popup: "Not mining? Ignore this host" sends IOC_ALLOW and the hit disappears');

  // ---------------- popup, clean page ----------------
  const clean = await load('popup.html', ['layer3_network.js', 'ioc_ui.js', 'popup.js'], buildState(false), []);
  const cl = layerByTitle(clean.d, 'IOC · Local mining list');
  assert.strictEqual(cl.dataset.status, 'ok');
  assert(cl.textContent.includes('No match in 381 listed domains') && cl.textContent.includes('Clear'));
  console.log('  ok  popup: a clean page shows "Clear" with the list size');

  // ---------------- dashboard ----------------
  const allowed2 = [];
  const dstate = buildState(true);
  const dash = await load('dashboard.html', ['layer3_network.js', 'ioc_ui.js', 'export.js', 'charts.js', 'dashboard.js'], dstate, allowed2);
  const d = dash.d;
  assert.deepStrictEqual(dash.errors, []);
  assert(d.querySelector('.subnav a[href="#ioc"]'), 'nav link');
  assert.strictEqual(d.getElementById('iocKpiDomains').textContent, '381');
  assert.strictEqual(d.getElementById('iocKpiTabs').textContent, '1');
  assert.strictEqual(d.getElementById('iocKpiHits').textContent, '3');
  assert.strictEqual(d.getElementById('iocKpiPoints').textContent, '+60');
  assert.strictEqual(d.querySelectorAll('#iocBody tr.ioc-row').length, 3);
  assert(d.querySelector('#iocDonut svg') && d.querySelectorAll('#iocDb .hbar-row').length === 3, 'donut and list bars drawn');
  assert(d.getElementById('iocDb').textContent.includes('Browser-miner service'));
  assert(d.querySelector('.layer-pill.ioc') && d.querySelector('.layer-pill.ioc').dataset.status === 'alert', 'layer pill');
  assert(d.getElementById('breakdown').textContent.includes('IOC list'), 'score breakdown has IOC');
  assert(d.getElementById('logFilters').textContent.includes('IOC list'), 'event filter');
  assert(!d.getElementById('iocBody').innerHTML.includes('<img src=x'), 'host text is not HTML');
  console.log('  ok  dashboard: IOC section, tiles, donut, list chart, table, layer pill, breakdown, event filter, safe text');

  click(d.querySelector('#iocFilters button[data-ioc-filter="pool"]')); await settle(50);
  assert.strictEqual(d.querySelectorAll('#iocBody tr.ioc-row').length, 1);
  assert(d.getElementById('iocBody').textContent.includes('minexmr.com') && d.getElementById('iocBody').textContent.includes('Layer 3 counted it'));
  click(d.querySelector('#iocFilters button[data-ioc-filter="all"]')); await settle(50);
  assert.strictEqual(d.querySelectorAll('#iocBody tr.ioc-row').length, 3);
  d.getElementById('iocLookupInput').value = 'xmr.2miners.com';
  click(d.getElementById('iocLookupBtn')); await settle();
  assert(d.getElementById('iocLookupResult').textContent.includes('matches xmr.2miners.com'));
  console.log('  ok  dashboard: filter chips and the host check work');

  click(d.querySelector('#iocBody tr.ioc-row button')); await settle(400);
  assert(dash.sent.some((m) => m.type === 'IOC_ALLOW'));
  assert.strictEqual(d.querySelectorAll('#iocBody tr.ioc-row').length, 2, 'ignored hit leaves the table');
  assert(d.getElementById('iocAllow').textContent.includes('lasimakiz.xyz'), 'it appears in the ignored list');
  click(d.querySelector('#iocAllow button')); await settle(400);
  assert(dash.sent.some((m) => m.type === 'IOC_UNALLOW'));
  assert(d.getElementById('iocAllow').textContent.includes('Nothing ignored'));
  console.log('  ok  dashboard: "Ignore" and undo (✕) work');
  process.exit(0);
})().catch((e) => { console.error('FAILED', e); process.exit(1); });
