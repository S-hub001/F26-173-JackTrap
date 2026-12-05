// Run: node tests/layer2.test.js
const assert = require('assert');
const L2 = require('../extension/layer2_dynamic.js');
let passed = 0;
const test = (name, fn) => { fn(); passed++; console.log('  ok  ' + name); };

test('CPU rates from a debugger series (per tab, % of one core)', () => {
  const series = [0, 2, 4, 6, 8].map((t) => ({
    Timestamp: 100 + t, ProcessTime: 1 + t * 1.5, ThreadTime: 0.5 + t * 0.4,
    JSHeapUsedSize: 5e6 + t * 1e6, JSHeapTotalSize: 2e7, Nodes: 1200, WorkerGlobalScopes: 6
  }));
  const p = L2.processFromSeries(series, 8);
  assert.strictEqual(p.cpuPct, 150);        // 12 s of CPU in 8 s = 150 % of one core
  assert.strictEqual(p.mainThreadPct, 40);
  assert.strictEqual(p.otherThreadsPct, 110);
  assert.strictEqual(p.workers, 6);
  assert.strictEqual(p.cpuMachinePct, 18.8);
});
test('a measured miner-like tab scores heavy; calm tab scores calm', () => {
  const l2 = L2.emptyLayer2();
  l2.cores = 8;
  l2.process = L2.processFromSeries([0, 2, 4, 6, 8].map((t) => ({ Timestamp: t, ProcessTime: t * 3, ThreadTime: t * 0.2, WorkerGlobalScopes: 7 })), 8);
  const r = L2.scoreLayer2(l2);
  assert.strictEqual(r.level, 'heavy', JSON.stringify(r));
  assert(r.reasons.some((x) => /off the main thread/.test(x)));
  const calm = L2.emptyLayer2();
  assert.strictEqual(L2.scoreLayer2(calm).level, 'calm');
});
test('an old measurement (> 5 min) is ignored', () => {
  const l2 = L2.emptyLayer2(); l2.cores = 8;
  l2.process = { cpuPct: 400, otherThreadsPct: 380, mainThreadPct: 20, measuredAt: Date.now() - 6 * 60 * 1000 };
  assert.strictEqual(L2.scoreLayer2(l2).points, 0);
});
test('hostile page numbers are cleaned', () => {
  const d = L2.cleanDynamic({ loopLagP95Ms: 'abc', busyPct: 5000, workersLive: -4, gpu: null });
  assert.strictEqual(d.loopLagP95Ms, 0); assert.strictEqual(d.busyPct, 100); assert.strictEqual(d.workersLive, 0);
});
console.log(passed + ' Layer 2 tests passed');
