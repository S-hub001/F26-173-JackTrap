// Run: NODE_PATH=/path/to/node_modules node tests/ui.smoke.js   (needs jsdom)
const { JSDOM } = require('jsdom'); const fs = require('fs'); const path = require('path'); const assert = require('assert');
const root = path.join(__dirname, '..', 'extension');
const L3 = require('../extension/layer3_network.js');

function buildState() {
  const l3 = L3.emptyLayer3();
  L3.addFinding(l3, L3.classifyRequest({ url: 'wss://xmr-eu1.nanopool.org:14433/', type: 'websocket' }, 'news.example.com')[0]);
  L3.addFinding(l3, L3.classifyRequest({ url: 'https://cdn.x.net:8080/a.js', type: 'script' }, 'news.example.com')[0]);
  L3.refreshLayer3(l3);
  return { tabId: 1, hostname: 'news.example.com', url: 'https://news.example.com/?<b>x</b>', score: 78, lastUpdated: Date.now(),
    requestsByHost: { 'xmr-eu1.nanopool.org': { count: 2, ips: [], ports: [], types: [] }, 'news.example.com': { count: 9, ips: [], ports: [], types: [] } },
    suspiciousConnections: [{ host: 'xmr-eu1.nanopool.org', port: 14433, reason: 'x' }],
    telemetry: { wasmInstantiations: 1, workersCreated: 7, suspiciousWorkerNames: [], suspiciousWasm: [], websockets: [], longTaskTotalMs: 800 },
    vt: { checked: true, malicious: 1, suspicious: 0 },
    layer1: { level: 'clean', hits: [], scannedAt: Date.now(), inlineScanned: 2, externalQueue: [] },
    layer2: { level: 'heavy', points: 20, reasons: ['7 workers alive'], page: { visible: true, loopSamples: 30, loopLagP95Ms: 120, loopLagMaxMs: 300, busyPct: 40, fps: 30, slowFrames: 1, frameSamples: 15, heapUsed: 5e7, heapLimit: 2e9, wasmMemories: 0, workersLive: 7, workersPeak: 7, gpu: { canvas2d: 0, webgl: 0, webgl2: 0, webgpu: 0, adapterRequests: 0 } },
      process: { source: 'debugger', seconds: 8, cpuPct: 240, cpuMachinePct: 30, mainThreadPct: 30, otherThreadsPct: 210, jsHeapUsed: 4e7, jsHeapTotal: 6e7, workers: 7, nodes: 900, missing: [], measuredAt: Date.now() - 20000 }, cores: 8 },
    breakdown: { behavior: 15, network: 40, intel: 70, static: 0, dynamic: 20 },
    history: Array.from({ length: 20 }, (_, i) => ({ t: Date.now() - (20 - i) * 4000, score: 30 + i * 2, lag: 40 + i * 5, busy: 10 + i, workers: i % 8, heapMb: 50, cpu: i > 14 ? 240 : null, l3: 40 })),
    layer3: l3 };
}

function makeChrome(sent) {
  const state = buildState();
  return {
    runtime: { lastError: null, openOptionsPage() {}, getURL: (p) => p,
      sendMessage: (msg, cb) => { sent.push(msg.type); const resp =
        msg.type === 'GET_STATE' ? { state } : msg.type === 'GET_ALL_STATES' ? { states: [state] } :
        msg.type === 'GET_VT_RESULTS' ? { results: [{ indicator: 'xmr-eu1.nanopool.org', type: 'domain', stats: { malicious: 6, suspicious: 0, harmless: 60, undetected: 9 }, checkedAt: Date.now() }] } :
        msg.type === 'SAMPLE_SYSTEM_NOW' || msg.type === 'GET_SYSTEM_USAGE' ? { usage: { cpuPercent: 42, memUsedBytes: 4e9, memTotalBytes: 8e9, ts: Date.now() }, history: Array.from({ length: 12 }, (_, i) => ({ t: Date.now() - (12 - i) * 5000, cpu: 20 + i * 3, mem: 3e9 + i * 1e8 })) } :
        msg.type === 'GET_DIAGNOSTICS' ? { version: '1.4.0', workerStartedAt: Date.now() - 60000, requestsSeen: 120, lastRequestAt: Date.now(), telemetryMessages: 30, lastTelemetryAt: Date.now(), tabsTracked: 1, debuggerAvailable: true, processesApi: false, systemCpuApi: true, vtKeySaved: false, alarmMinutes: 5, lastSystemSampleAt: Date.now(), eventLogEntries: 3, eventLogMax: 300, settings: { autoIntel: true, sampleMinutes: 5, trustedHosts: [] } } :
        msg.type === 'GET_EVENT_LOG' ? { log: [{ ts: Date.now(), type: 'suspicious_connection', severity: 'critical', hostname: '<img src=x>', detail: 'Mining pool: <script>alert(1)</script>' }] } :
        msg.type === 'LAYER2_MEASURE_NOW' ? { ok: false, error: 'restricted_page' } : { ok: true };
        return cb ? cb(resp) : Promise.resolve(resp); } },
    tabs: { query: async () => [{ id: 1 }], create() {} },
    system: { cpu: { getInfo: async () => ({ processors: [{ usage: { idle: 5, total: 10 } }] }) }, memory: { getInfo: async () => ({ capacity: 8e9, availableCapacity: 4e9 }) } }
  };
}

async function load(file, scripts) {
  const html = fs.readFileSync(path.join(root, file), 'utf8').replace(/<script src="[^"]+"><\/script>/g, '');
  const dom = new JSDOM(html, { runScripts: 'outside-only', pretendToBeVisual: true });
  const sent = []; const errors = [];
  dom.window.chrome = makeChrome(sent);
  dom.window.addEventListener('error', (e) => errors.push(e.message));
  dom.window.setInterval = () => 0;
  // <script> tags share one global scope in a browser, so run them as one program here
  dom.window.eval(scripts.map((s) => fs.readFileSync(path.join(root, s), 'utf8').replace(/if \(typeof module[\s\S]*$/m, (m) => m.startsWith('if (typeof module') ? '' : m)).join('\n;\n'));
  await new Promise((r) => setTimeout(r, 150));
  return { dom, sent, errors };
}

(async () => {
  const popup = await load('popup.html', ['layer3_network.js', 'popup.js']);
  const text = popup.dom.window.document.body.textContent;
  assert.deepStrictEqual(popup.errors, []);
  for (const t of ['Layer 3 · Network analysis', 'Layer 4 · Threat intelligence', 'Mining pools and miner services', 'Malicious', 'Local blocklist', 'Measured', 'for this tab only', '240%']) assert(text.includes(t), 'popup missing: ' + t);
  console.log('  ok  popup renders Layer 2 (per tab), Layer 3, Layer 4');
  popup.dom.window.document.getElementById('measureBtn').click();
  await new Promise((r) => setTimeout(r, 150));
  assert(popup.sent.includes('LAYER2_MEASURE_NOW'));
  assert(popup.dom.window.document.getElementById('notice').textContent.includes('does not allow measuring'));
  console.log('  ok  Measure button sends LAYER2_MEASURE_NOW and shows a specific reason');

  const dash = await load('dashboard.html', ['layer3_network.js', 'export.js', 'charts.js', 'dashboard.js']);
  const d = dash.dom.window.document;
  assert.deepStrictEqual(dash.errors, []);
  const dtext = d.body.textContent;
  for (const t of ['Tabs tracked', 'Why this score', 'Network (L3)', 'Threat intel (L4)', 'Mining pool', 'Layer 0', 'Health check', 'Network monitor (L3)', '240%']) assert(dtext.includes(t), 'dashboard missing: ' + t);
  assert(d.querySelectorAll('svg').length >= 8, 'charts drawn: ' + d.querySelectorAll('svg').length);
  assert(d.querySelector('#chScore svg path') && d.querySelector('#chSystem svg path'), 'line charts have lines');
  assert(d.querySelectorAll('#breakdown .stack-seg').length === 4, 'score breakdown segments');
  assert(!d.getElementById('logList').innerHTML.includes('<script>') && !d.getElementById('logList').innerHTML.includes('<img src=x>'), 'log text must not become HTML');
  assert(!d.getElementById('selUrl').innerHTML.includes('<b>x</b>') && d.getElementById('selUrl').textContent === 'https://news.example.com/', 'url shown without query');
  d.querySelector('#tabsBody button').click();
  await new Promise((r) => setTimeout(r, 100));
  assert(dash.sent.includes('LAYER2_MEASURE_NOW'), 'row Measure button works');
  console.log('  ok  dashboard: KPIs, charts, breakdown, tables, health, safe text');

  // export buttons: capture what would be downloaded
  const saved = [];
  dash.dom.window.Blob = function (parts, opts) { saved.push({ text: parts.join(''), type: opts.type }); };
  dash.dom.window.URL.createObjectURL = () => 'blob:x'; dash.dom.window.URL.revokeObjectURL = () => {};
  dash.dom.window.HTMLAnchorElement.prototype.click = function () { saved[saved.length - 1].name = this.download; };
  dash.dom.window.chrome.runtime.getManifest = () => ({ version: '1.4.0' });
  d.querySelector('button[data-csv="tabs"]').click(); await new Promise((r) => setTimeout(r, 150));
  d.getElementById('exportJsonBtn').click(); await new Promise((r) => setTimeout(r, 150));
  assert(/^jacktrap_tabs_.*\.csv$/.test(saved[0].name) && saved[0].text.startsWith('\uFEFFexported_at,tab_id,host'), 'csv download');
  assert(saved[0].text.includes('240'), 'tab CPU in the csv');
  const json = JSON.parse(saved[1].text);
  assert(/\.json$/.test(saved[1].name) && json.tabs.length === 1 && json.extensionVersion === '1.4.0');
  assert(!saved[0].text.includes('<b>x</b>') && json.tabs[0].url === 'https://news.example.com/');
  console.log('  ok  export buttons produce a CSV and a JSON download');
  process.exit(0);
})().catch((e) => { console.error('FAILED', e); process.exit(1); });
