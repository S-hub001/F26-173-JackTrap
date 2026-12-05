// Run: node tests/layer4.test.js
const assert = require('assert');
const L4 = require('../extension/layer4_intel.js');
let passed = 0; const test = (n, f) => { f(); passed++; console.log('  ok  ' + n); };
const now = Date.now();

test('cache entries become one verdict; stale entries are ignored', () => {
  const r = L4.summarizeVtCache([
    { ts: now - 1000, data: { indicator: 'bad.example', stats: { malicious: 5, suspicious: 0 } } },
    { ts: now - 1000, data: { indicator: 'odd.example', stats: { malicious: 0, suspicious: 2 } } },
    { ts: now - 1000, data: { indicator: 'fine.example', stats: { malicious: 0, suspicious: 0 } } },
    { ts: now - 2 * 3600 * 1000, data: { indicator: 'old.example', stats: { malicious: 9 } } },
    { ts: now, data: { indicator: 'unknown.example', notFound: true } }
  ], now);
  assert.deepStrictEqual(r.malicious, ['bad.example']);
  assert.deepStrictEqual(r.suspicious, ['odd.example']);
  assert.strictEqual(r.any, true);
});
test('empty cache means "not checked"', () => {
  assert.strictEqual(L4.summarizeVtCache([], now).any, false);
});
test('describeVt words: malicious > suspicious > clean', () => {
  assert.strictEqual(L4.describeVt([{ indicator: 'a', stats: { malicious: 1 } }]).severity, 'critical');
  assert.strictEqual(L4.describeVt([{ indicator: 'a', stats: { malicious: 0, suspicious: 1 } }]).severity, 'elevated');
  assert.strictEqual(L4.describeVt([{ indicator: 'a', stats: {} }]).severity, 'clean');
});
console.log(passed + ' Layer 4 tests passed');
