// Run: node tests/layer3.test.js
const assert = require('assert');
const L3 = require('../extension/layer3_network.js');
let passed = 0;
const test = (name, fn) => { fn(); passed++; console.log('  ok  ' + name); };

// a fake Monero-shaped address (95 chars, base58 alphabet, starts with 4)
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const fakeWallet = '4A' + Array.from({ length: 93 }, (_, i) => B58[(i * 7) % B58.length]).join('');
assert.strictEqual(fakeWallet.length, 95);

const kinds = (list) => list.map((f) => f.kind).sort();

test('known mining pool is strong (third-party request)', () => {
  const f = L3.classifyRequest({ url: 'wss://xmr-eu1.nanopool.org:14433/', type: 'websocket' }, 'news.example.com');
  assert(f.some((x) => x.kind === 'pool_domain' && x.severity === 'strong'), JSON.stringify(f));
});
test('browser-miner service (coinhive) is strong', () => {
  const f = L3.classifyRequest({ url: 'https://coinhive.com/lib/coinhive.min.js', type: 'script' }, 'blog.example.com');
  assert(kinds(f).includes('miner_service'));
  assert(kinds(f).includes('miner_resource'));
});
test('visiting a pool website itself is not flagged', () => {
  assert.deepStrictEqual(L3.classifyRequest({ url: 'https://nanopool.org/', type: 'main_frame' }, null), []);
});
test('first-party request to a pool-like host is not flagged unless WebSocket', () => {
  const f = L3.classifyRequest({ url: 'https://c3pool.com/style.css', type: 'stylesheet' }, 'c3pool.com');
  assert(!kinds(f).includes('pool_domain'));
});
test('stratum+tcp address is strong', () => {
  const f = L3.classifyRequest({ url: 'stratum+tcp://pool.example.net:3333', type: 'other' }, 'x.com');
  assert(kinds(f).includes('stratum_url'));
});
test('mining port alone is only "possible"; weak port never strong', () => {
  const a = L3.classifyRequest({ url: 'wss://relay.example.org:3333/', type: 'websocket' }, 'x.com');
  assert(a.some((x) => x.kind === 'mining_port' && x.severity === 'possible'));
  const b = L3.classifyRequest({ url: 'https://api.example.org:8080/data', type: 'xmlhttprequest' }, 'x.com');
  assert(b.every((x) => x.severity === 'weak'));
});
test('localhost / private hosts are ignored (dev servers)', () => {
  assert.deepStrictEqual(L3.classifyRequest({ url: 'http://localhost:3333/app.js', type: 'script' }, 'localhost'), []);
  assert.deepStrictEqual(L3.classifyRequest({ url: 'ws://192.168.1.20:8080/', type: 'websocket' }, 'x.com'), []);
});
test('mining.com / getmonero.org style honest hosts are not keyword-flagged', () => {
  assert(!kinds(L3.classifyRequest({ url: 'https://www.mining.com/a.js', type: 'script' }, 'x.com')).includes('keyword_host'));
  assert(!kinds(L3.classifyRequest({ url: 'https://www.getmonero.org/a.js', type: 'script' }, 'x.com')).includes('keyword_host'));
});
test('keyword sub-domain label is flagged as possible', () => {
  const f = L3.classifyRequest({ url: 'wss://xmr-eu.cheap-hosting.example/ws', type: 'websocket' }, 'x.com');
  assert(f.some((x) => x.kind === 'keyword_host'));
});
test('WebSocket straight to a bare IP on an odd port', () => {
  const f = L3.classifyRequest({ url: 'ws://203.0.113.9:9001/', type: 'websocket' }, 'x.com');
  assert(kinds(f).includes('ws_raw_ip'));
});
test('wallet regex finds a Monero-shaped address and ignores short strings', () => {
  assert.deepStrictEqual(L3.findWallets('var w="' + fakeWallet + '";'), [fakeWallet]);
  assert.deepStrictEqual(L3.findWallets('abcdef 1234567890'), []);
  assert.deepStrictEqual(L3.walletsInUrl('wss://x.test/?user=' + fakeWallet + '&pass=x'), [fakeWallet]);
});
test('scoring: pool + wallet adds combo bonus and caps at 60', () => {
  const l3 = L3.emptyLayer3();
  L3.addFinding(l3, L3.classifyRequest({ url: 'wss://xmr.nanopool.org:14433/', type: 'websocket' }, 'x.com')[0]);
  L3.addWallets(l3, [fakeWallet], 'a script');
  L3.refreshLayer3(l3);
  assert.strictEqual(l3.level, 'flagged');
  assert(l3.points >= 55 && l3.points <= 60, 'points ' + l3.points);
});
test('scoring: weak ports alone score 0 and stay clear', () => {
  const l3 = L3.emptyLayer3();
  for (const f of L3.classifyRequest({ url: 'https://api.example.org:8080/', type: 'xmlhttprequest' }, 'x.com')) L3.addFinding(l3, f);
  L3.refreshLayer3(l3);
  assert.strictEqual(l3.points, 0);
  assert.strictEqual(l3.level, 'clear');
});
test('page WebSocket frames: stratum + miner flags become strong findings, once', () => {
  const l3 = L3.emptyLayer3();
  const ws = [{ url: 'wss://relay.example.org/ws', host: 'relay.example.org', port: 443, suspicious: true,
    frames: { stratum: true, minerAuth: true, job: true }, wallets: [fakeWallet] }];
  const first = L3.mergePageWebSockets(l3, ws, 'x.com');
  const second = L3.mergePageWebSockets(l3, ws, 'x.com'); // same data re-sent 4 s later
  assert(first.some((f) => f.kind === 'stratum_traffic'));
  assert(first.some((f) => f.kind === 'miner_traffic'));
  assert.strictEqual(second.length, 0, 're-sent data must not create new findings');
  assert.strictEqual(l3.findings.find((f) => f.kind === 'stratum_traffic').count, 1);
  L3.refreshLayer3(l3);
  assert.strictEqual(l3.level, 'flagged');
});
test('page-flagged WebSocket still counts when host rules do not know the word', () => {
  const l3 = L3.emptyLayer3();
  L3.mergePageWebSockets(l3, [{ url: 'wss://minero-x.example/ws', host: 'minero-x.example', port: 443, suspicious: true, frames: {}, wallets: [] }], 'x.com');
  assert(l3.findings.some((f) => f.kind === 'keyword_host'));
});
test('miner messages do not ALSO produce a vague "page flagged" finding', () => {
  const l3 = L3.emptyLayer3();
  L3.mergePageWebSockets(l3, [{ url: 'ws://localhost:8892/', host: 'localhost', port: 8892, suspicious: true, frames: { stratum: true, job: true }, wallets: [] }], 'localhost');
  assert(!l3.findings.some((f) => f.kind === 'keyword_host'));
  assert(l3.findings.some((f) => f.kind === 'stratum_traffic'));
});
test('isCommonSafeHost / sameSite helpers', () => {
  assert(L3.isCommonSafeHost('fonts.gstatic.com'));
  assert(!L3.isCommonSafeHost('evil-gstatic.com.example.net'));
  assert(L3.sameSite('cdn.example.com', 'www.example.com'));
  assert(!L3.sameSite('example.com', 'example.org'));
});
console.log(passed + ' Layer 3 tests passed');
