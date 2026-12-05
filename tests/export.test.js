// Run: node dev/tests/export.test.js
const assert = require('assert');
const E = require('../extension/export.js');
const L3 = require('../extension/layer3_network.js');
let passed = 0; const test = (n, f) => { f(); passed++; console.log('  ok  ' + n); };

const l3 = L3.emptyLayer3();
L3.addFinding(l3, L3.classifyRequest({ url: 'wss://xmr-eu1.nanopool.org:14433/', type: 'websocket' }, 'news.example.com')[0]);
L3.refreshLayer3(l3);
const state = {
  tabId: 7, hostname: '=HYPERLINK("http://evil")', url: 'https://news.example.com/a/b?token=SECRET&u=4Axxx#frag', score: 61, lastUpdated: 1,
  requestsByHost: { a: {}, b: {} },
  telemetry: { workersCreated: 4, wasmInstantiations: 1, longTaskTotalMs: 812.6, websockets: [{}], suspiciousWorkerNames: [], suspiciousWasm: [] },
  vt: { checked: true, malicious: 1, suspicious: 0, flaggedIndicators: ['x.org'] },
  layer1: { level: 'possible', points: 8, strongCount: 0, possibleCount: 2 },
  layer2: { level: 'heavy', points: 20, reasons: ['r'], cores: 8,
    page: { loopSamples: 30, loopLagP95Ms: 120.46, loopLagMaxMs: 300, busyPct: 41.2, fps: 30, slowFrames: 2, frameSamples: 15, workersLive: 4, heapUsed: 52428800, wasmMemoryBytes: 0, gpu: { webgl: 1, webgl2: 1 } },
    process: { cpuPct: 243.7, cpuPeakPct: 260, cpuMachinePct: 30.5, mainThreadPct: 12, otherThreadsPct: 231.7, scriptPct: 5, workers: 4, jsHeapUsed: 4e7 } },
  layer3: l3
};

test('CSV cells: quotes, commas, newlines and formula defusing', () => {
  assert.strictEqual(E.csvCell('a,b'), '"a,b"');
  assert.strictEqual(E.csvCell('say "hi"'), '"say ""hi"""');
  assert.strictEqual(E.csvCell('line1\nline2'), '"line1\nline2"');
  assert.strictEqual(E.csvCell('=1+1'), "'=1+1");
  assert.strictEqual(E.csvCell('-5 apples'), "'-5 apples");
  assert.strictEqual(E.csvCell(-5), '-5');       // real numbers stay numbers
  assert.strictEqual(E.csvCell(null), '');
  assert.strictEqual(E.csvCell(true), 'true');
});
test('tab row: per-tab numbers, URL query/hash removed, label column empty', () => {
  const r = E.tabRow(state, Date.UTC(2026, 11, 2));
  assert.strictEqual(r.url, 'https://news.example.com/a/b');
  assert.strictEqual(r.tab_cpu_pct, 243.7);
  assert.strictEqual(r.main_thread_pct, 12);
  assert.strictEqual(r.js_heap_mb, 50);
  assert.strictEqual(r.webgl_contexts, 2);
  assert.strictEqual(r.l3_strong, 1);
  assert.strictEqual(r.label, '');
  assert.strictEqual(r.exported_at, '2026-12-02T00:00:00.000Z');
});
test('unmeasured tab exports empty (not 0) CPU cells', () => {
  const s = JSON.parse(JSON.stringify(state)); s.layer2.process = null;
  const r = E.tabRow(s, 0);
  assert.strictEqual(r.tab_cpu_pct, null); assert.strictEqual(r.l2_measured, false);
});
test('CSV has a header, one line per row, CRLF endings, same column count everywhere', () => {
  const csv = E.toCsv(E.TAB_COLUMNS, [E.tabRow(state, 0), E.tabRow(state, 0)]);
  const lines = csv.trim().split('\r\n');
  assert.strictEqual(lines.length, 3);
  assert(lines[1].includes("'=HYPERLINK"), 'host formula defused');
  assert(!csv.includes('SECRET'));
});
test('findings, events, VirusTotal tables', () => {
  assert.strictEqual(E.findingRows([state], 0)[0].kind, 'pool_domain');
  assert.strictEqual(E.eventRows([{ ts: 0, type: 'vt_scan', detail: 'd', tabId: 7 }])[0].tab_id, 7);
  const v = E.vtRows([{ indicator: 'a.org', type: 'domain', stats: { malicious: 2 }, checkedAt: 0 }, { indicator: 'b.org', type: 'domain', notFound: true }]);
  assert.strictEqual(v[0].malicious, 2); assert.strictEqual(v[1].not_in_virustotal, true); assert.strictEqual(v[1].malicious, null);
});
test('JSON export: complete, parseable, no secrets', () => {
  const j = E.buildJson({ states: [state], log: [], vt: [], system: { cpu_percent: 40 } }, 0, '1.4.0');
  const text = JSON.stringify(j);
  assert.strictEqual(JSON.parse(text).tabs[0].layer3_findings[0].kind, 'pool_domain');
  assert.strictEqual(j.extensionVersion, '1.4.0');
  assert(!/SECRET|apikey|vtApiKey/i.test(text));
});
test('filename stamp has no characters Windows rejects', () => {
  assert(!/[:*?"<>|]/.test(E.timestampForFilename(Date.now())));
});
console.log(passed + ' export tests passed');
