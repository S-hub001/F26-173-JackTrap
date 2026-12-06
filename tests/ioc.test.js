// Run: node tests/ioc.test.js
// The IOC database module (extension/ioc.js): cleaning, list parsing, matching, scoring, lookups, downloads.
/* global TextEncoder */
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const IOC = require('../extension/ioc.js');
let passed = 0; const test = async (n, f) => { await f(); passed++; console.log('  ok  ' + n); };

const seed = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'extension', 'ioc-seed.json'), 'utf8'));
const index = IOC.buildIndex([{ name: 'seed', data: seed }]);

(async () => {
  await test('domains are lowercased and trimmed; junk and bare IPs are rejected', () => {
    assert.strictEqual(IOC.normalizeDomain('  CoinHive.COM. '), 'coinhive.com');
    assert.strictEqual(IOC.normalizeDomain('*.pool.example'), 'pool.example');
    for (const bad of ['localhost', 'not a domain', 42, '1.2.3.44']) assert.strictEqual(IOC.normalizeDomain(bad), null);
    assert.strictEqual(IOC.normalizeIp('1.2.3.44'), '1.2.3.44');
    assert.strictEqual(IOC.normalizeIp('999.1.1.1'), null);
  });

  await test('hosts files, plain lists and adblock rules are all understood; comments are skipped', () => {
    const r = IOC.parseFeedText(['# c', '! c', '[Adblock Plus 2.0]', '', '0.0.0.0 bad-one.example', '127.0.0.1   bad-two.example  # note',
      'bad-three.example', '||bad-four.example^$third-party', '203.0.113.9', '0.0.0.0 localhost', 'garbage line with spaces'].join('\r\n'));
    assert.deepStrictEqual(r.domains.sort(), ['bad-four.example', 'bad-one.example', 'bad-three.example', 'bad-two.example']);
    assert.deepStrictEqual(r.ips, ['203.0.113.9']);
    assert.deepStrictEqual(IOC.parseFeedText(null), { domains: [], ips: [] });
  });

  await test('exact and sub-domain matches are found; look-alikes and parents are not', () => {
    assert.strictEqual(IOC.matchDomain(index, 'coinhive.com').indicator, 'coinhive.com');
    const sub = IOC.matchDomain(index, 'WS001.Mining.Coin-Hive.com.');
    assert.strictEqual(sub.indicator, 'coin-hive.com');
    assert.strictEqual(sub.category, 'browser-miner');
    for (const miss of ['notcoinhive.com', 'coinhive.com.evil-site.org', 'com', 'example.com', '']) assert.strictEqual(IOC.matchDomain(index, miss), null, miss);
  });

  await test('IPs and hashes are matched exactly; the first source wins; the allowlist overrides a list', () => {
    const idx = IOC.buildIndex([
      { name: 'a', data: { domains: [{ d: 'dup.example', cat: 'pool' }, 'cdn.shared.example'], ips: ['203.0.113.9'], hashes: ['a'.repeat(64)] } },
      { name: 'b', data: { category: 'browser-miner', domains: ['dup.example'], allow: ['cdn.shared.example'] } }
    ]);
    assert.strictEqual(IOC.matchDomain(idx, '203.0.113.9').type, 'ip');
    assert.strictEqual(IOC.matchIp(idx, '203.0.113.10'), null);
    assert.strictEqual(IOC.matchHash(idx, 'A'.repeat(64)).type, 'hash');
    assert.deepStrictEqual([IOC.matchDomain(idx, 'dup.example').category, IOC.matchDomain(idx, 'dup.example').source], ['pool', 'a']);
    assert.strictEqual(IOC.matchDomain(idx, 'x.cdn.shared.example'), null);
    assert.doesNotThrow(() => IOC.buildIndex([null, {}, { data: { domains: 'nope', ips: 5 } }]));
  });

  await test('the shipped seed file loads cleanly and has the three categories', () => {
    assert.strictEqual(index.counts.domains, seed.domains.length);
    assert(index.counts.domains > 300);
    assert.deepStrictEqual(Object.keys(IOC.iocCategoryCounts(index)).sort(), ['browser-miner', 'listed', 'pool']);
  });

  await test('points: a browser-miner domain is near-conclusive, a pool smaller, extra hits add a little, capped', () => {
    assert.strictEqual(IOC.iocPoints([]), 0);
    assert.strictEqual(IOC.iocPoints([{ category: 'browser-miner' }]), 60);
    assert.strictEqual(IOC.iocPoints([{ category: 'pool' }]), 35);
    assert.strictEqual(IOC.iocPoints([{ category: 'pool' }, { category: 'pool' }]), 40);
    assert.strictEqual(IOC.iocPoints(Array(20).fill({ category: 'browser-miner' })), IOC.IOC_POINTS_CAP);
  });

  await test('lookupHost accepts URLs, ports and upper case, and tells list, allowlist and miss apart', () => {
    const r = IOC.lookupHost(index, 'https://WS1.CoinHive.com:8080/x?y=1');
    assert.strictEqual(r.host, 'ws1.coinhive.com');
    assert.strictEqual(r.match.indicator, 'coinhive.com');
    assert.strictEqual(IOC.lookupHost(index, 'example.com').match, null);
    assert.strictEqual(IOC.lookupHost(index, '   ').error, 'empty');
    assert.strictEqual(IOC.lookupHost(index, 'not a host!').error, 'invalid');
    const idx = IOC.buildIndex([{ name: 's', data: { domains: ['x.example'], allow: ['x.example'] } }]);
    assert.strictEqual(IOC.lookupHost(idx, 'x.example').allowed, true);
  });

  await test('SHA-256 matches the known test vector', async () => {
    assert.strictEqual(await IOC.sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });

  // ---- chrome.storage / fetch dependent parts ----
  const stream = (text) => { const bytes = new TextEncoder().encode(text); let done = false; return { getReader: () => ({ read: async () => (done ? { done: true } : ((done = true), { done: false, value: bytes })) }) }; };
  let store;
  const setup = () => { store = {}; global.chrome = { storage: { local: { set: async (o) => Object.assign(store, JSON.parse(JSON.stringify(o))), get: async () => JSON.parse(JSON.stringify(store)) } }, runtime: { getURL: (p) => p } }; IOC.resetIocIndex(); };
  const teardown = () => { delete global.chrome; delete global.fetch; };

  await test('the user allow list is saved, rebuilt into the index, and can be undone', async () => {
    setup();
    global.fetch = async () => ({ ok: true, json: async () => seed });
    assert((await IOC.getIocIndex()).meta.seedLoaded);
    assert(IOC.matchDomain(await IOC.getIocIndex(), 'a.coinhive.com'));
    assert.deepStrictEqual((await IOC.setIocAllowed('CoinHive.com', true)).allow, ['coinhive.com']);
    assert.strictEqual(IOC.matchDomain(await IOC.getIocIndex(), 'a.coinhive.com'), null);
    await IOC.setIocAllowed('coinhive.com', false);
    assert(IOC.matchDomain(await IOC.getIocIndex(), 'a.coinhive.com'));
    assert.strictEqual((await IOC.setIocAllowed('not a domain', true)).ok, false);
    teardown();
  });

  await test('if the seed cannot be read the index is just empty (monitoring must still work)', async () => {
    setup();
    global.fetch = async () => { throw new Error('offline'); };
    const idx = await IOC.getIocIndex();
    assert.strictEqual(idx.counts.domains, 0);
    assert.strictEqual(idx.meta.seedLoaded, false);
    teardown();
  });

  await test('downloaded lists: a good one is stored, a failed one keeps the old copy, an oversized one is refused', async () => {
    setup();
    assert.deepStrictEqual(await IOC.updateIocFeeds([]), { ok: false, reason: 'no_feeds' });
    global.fetch = async () => ({ ok: true, body: stream('0.0.0.0 miner-a.example\n0.0.0.0 miner-b.example\n') });
    const r = await IOC.updateIocFeeds([{ name: 'Test', url: 'https://x.test/hosts', category: 'browser-miner' }]);
    assert.strictEqual(r.ok, true); assert.strictEqual(r.domains, 2);
    global.fetch = async () => ({ ok: false });
    assert.deepStrictEqual(await IOC.updateIocFeeds([{ name: 'T', url: 'https://x.test/hosts' }]), { ok: false, reason: 'download_failed' });
    assert.strictEqual(store.jacktrap_ioc_feed.data.domains.length, 2);
    global.fetch = async () => ({ ok: true, body: stream('a'.repeat(IOC.IOC_LIMITS.maxFeedBytes + 10)) });
    assert.strictEqual(await IOC.fetchFeedText('https://x.test/huge'), null);
    teardown();
  });

  console.log(passed + ' IOC database tests passed');
})().catch((e) => { console.error('FAILED', e); process.exit(1); });
