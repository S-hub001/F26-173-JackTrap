// Run: node tests/options.smoke.js   (needs jsdom)
const { JSDOM } = require('jsdom'); const fs = require('fs'); const path = require('path'); const assert = require('assert');
const root = path.join(__dirname, '..', 'extension');
const store = { vtApiKey: 'k' };
const chrome = {
  runtime: { lastError: null, sendMessage: async (m) => m.type === 'SAMPLE_SYSTEM_NOW' ? { usage: { cpuPercent: 37 }, history: [] }
    : m.type === 'GET_DIAGNOSTICS' ? { eventLogEntries: 120, eventLogMax: 300 } : m.type === 'GET_VT_RESULTS' ? { results: [{}, {}] } : { ok: true } },
  storage: { local: {
    async get(k) { if (k == null) return { ...store }; const out = {}; [].concat(k).forEach((x) => { if (x in store) out[x] = JSON.parse(JSON.stringify(store[x])); }); return out; },
    async set(o) { Object.assign(store, JSON.parse(JSON.stringify(o))); }, async remove(k) { [].concat(k).forEach((x) => delete store[x]); } } }
};
(async () => {
  const html = fs.readFileSync(path.join(root, 'options.html'), 'utf8').replace(/<script src="[^"]+"><\/script>/g, '');
  const dom = new JSDOM(html, { runScripts: 'outside-only', pretendToBeVisual: true });
  const errors = []; dom.window.addEventListener('error', (e) => errors.push(e.message));
  dom.window.chrome = chrome; dom.window.setInterval = () => 0;
  dom.window.eval(['layer1_signatures.js', 'charts.js', 'settings.js', 'options.js'].map((f) => fs.readFileSync(path.join(root, f), 'utf8').replace(/if \(typeof module[\s\S]*$/m, '')).join('\n;\n'));
  await new Promise((r) => setTimeout(r, 300));
  const d = dom.window.document;
  assert.deepStrictEqual(errors, []);
  assert.strictEqual(d.querySelectorAll('#pipeline .stage').length, 5, 'five layer cards');
  assert(d.getElementById('pipeline').textContent.includes('VirusTotal key saved'), 'reads the saved key');
  assert(d.querySelectorAll('#scoreBuild .hbar-row').length === 5, 'score build bars');
  assert(d.querySelectorAll('#zones span').length === 3, 'score zones');
  assert(d.querySelector('#sigDonut svg circle') && d.getElementById('sigLegend').textContent.includes('Strong'), 'signature donut');
  assert(d.getElementById('heroGauge').textContent.includes('37'), 'machine CPU gauge');
  assert(d.getElementById('meters').textContent.includes('120 / 300'), 'storage meters');
  assert(d.querySelectorAll('.seg').length === 2 && d.querySelector('.seg button[aria-pressed="true"]'), 'segmented controls');
  console.log('  ok  settings page: overview, score chart, donut, meters, segmented controls');

  d.getElementById('trustHost').value = 'https://Portal.Example.edu/login?x=1';
  d.getElementById('trustForm').dispatchEvent(new dom.window.Event('submit', { cancelable: true }));
  await new Promise((r) => setTimeout(r, 200));
  assert.deepStrictEqual(store.jacktrap_settings.trustedHosts, ['portal.example.edu']);
  assert(d.getElementById('trustedList').textContent.includes('portal.example.edu'));
  d.getElementById('trustHost').value = 'not a host';
  d.getElementById('trustForm').dispatchEvent(new dom.window.Event('submit', { cancelable: true }));
  await new Promise((r) => setTimeout(r, 100));
  assert(d.getElementById('trustError').textContent.length > 0, 'bad input explained');
  d.querySelector('#trustedList .chipx button').click();
  await new Promise((r) => setTimeout(r, 200));
  assert.deepStrictEqual(store.jacktrap_settings.trustedHosts, []);
  d.querySelector('.seg button[data-value="10"]').click();
  await new Promise((r) => setTimeout(r, 200));
  assert.strictEqual(store.jacktrap_settings.sampleMinutes, 10);
  console.log('  ok  trusted sites can be added (cleaned), refused when invalid, removed; segmented choice saves');
  process.exit(0);
})().catch((e) => { console.error('FAILED', e); process.exit(1); });
