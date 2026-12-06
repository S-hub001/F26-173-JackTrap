// Run: node tests/ioc-monitor.test.js
// Loads the REAL background.js (with ioc.js + ioc_monitor.js and the real seed list) in a sandbox
// with a fake `chrome` API, and checks how known mining hosts change a tab's state and score.
const vm = require('vm');
const fs = require('fs');
const path = require('path');
/* global TextEncoder */
const assert = require('assert');

const root = path.join(__dirname, '..', 'extension');
const seedText = fs.readFileSync(path.join(root, 'ioc-seed.json'), 'utf8');
let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log('  ok  ' + name); };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

function load({ seedFails, preset } = {}) {
  const store = Object.assign({}, preset || {});
  const listeners = {};
  const ev = (name) => ({ addListener: (fn) => { (listeners[name] = listeners[name] || []).push(fn); }, removeListener() {} });
  const clone = (o) => JSON.parse(JSON.stringify(o));
  const chrome = {
    runtime: { getManifest: () => ({ version: '1.5.0' }), getURL: (p) => p, lastError: null, onMessage: ev('onMessage'), onInstalled: ev('onInstalled') },
    storage: { onChanged: ev('storageChanged'), local: {
      async get(keys) { if (keys == null) return clone(store); const out = {}; [].concat(keys).forEach((k) => { if (k in store) out[k] = clone(store[k]); }); return out; },
      async set(o) { Object.assign(store, clone(o)); }, async remove(k) { [].concat(k).forEach((x) => delete store[x]); } } },
    webRequest: { onBeforeRequest: ev('onBeforeRequest'), onResponseStarted: ev('onResponseStarted') },
    webNavigation: { onCommitted: ev('onCommitted') },
    tabs: { onRemoved: ev('tabsRemoved'), async get() { throw new Error('No tab'); }, async query() { return []; }, async sendMessage() { return {}; } },
    action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
    alarms: { async get() { return null; }, async create() {}, onAlarm: ev('onAlarm') },
    system: { cpu: { async getInfo() { return { processors: [{ usage: { idle: 1, total: 2 } }] }; } }, memory: { async getInfo() { return { capacity: 1, availableCapacity: 1 }; } } },
    debugger: {}
  };
  const ctx = {
    chrome, console, URL, TextDecoder, TextEncoder, AbortController, Promise, Date, JSON, Math, Map, Set, WeakMap, Array, Object, String, Number, RegExp, Error,
    setTimeout: (fn, ms) => setTimeout(fn, Math.min(ms || 0, 5)), clearTimeout,
    fetch: async (url) => {
      if (url === 'ioc-seed.json') { if (seedFails) throw new Error('offline'); return { ok: true, json: async () => JSON.parse(seedText) }; }
      return { ok: false };
    },
    navigator: { hardwareConcurrency: 8 },
    importScripts: (...files) => files.forEach((f) => vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f }))
  };
  ctx.self = ctx;
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(root, 'background.js'), 'utf8'), ctx, { filename: 'background.js' });
  const send = (msg, sender) => new Promise((resolve) => {
    let answered = false;
    for (const fn of listeners.onMessage) fn(msg, sender || {}, (r) => { answered = true; resolve(r); });
    setTimeout(() => { if (!answered) resolve(undefined); }, 2000);
  });
  const fire = (name, ...args) => (listeners[name] || []).forEach((fn) => fn(...args));
  const state = async (tabId) => (await send({ type: 'GET_STATE', tabId: tabId || 1 })).state;
  return { store, send, fire, state };
}

const SENDER = { tab: { id: 1 } };
const open = (b, url) => b.fire('onCommitted', { tabId: 1, frameId: 0, url });
const req = (b, url, type, extra) => b.fire('onBeforeRequest', Object.assign({ tabId: 1, url, type: type || 'script' }, extra));

(async () => {
  await test('a request to a known browser-miner domain adds IOC points, is scored High-ish, and is logged once', async () => {
    const b = load(); open(b, 'https://shop.example/');
    req(b, 'https://ws1.lasimakiz.xyz/lib.js'); req(b, 'https://ws2.lasimakiz.xyz/other.js');
    await wait(60);
    const s = await b.state();
    assert.strictEqual(s.ioc.hits.length, 1, 'one indicator, one hit');
    const x = s.ioc.hits[0];
    assert.strictEqual([x.indicator, x.category, x.via, x.counted].join('|'), 'lasimakiz.xyz|browser-miner|request|true');
    assert.strictEqual(s.breakdown.ioc, 60);
    assert(s.score >= 60, 'score ' + s.score);
    const { log } = await b.send({ type: 'GET_EVENT_LOG' });
    const iocLog = log.filter((e) => e.type === 'ioc_match');
    assert.strictEqual(iocLog.length, 1); assert.strictEqual(iocLog[0].severity, 'critical');
  });

  await test('a listed (not browser-miner) domain scores 35 and is only "worth a look"', async () => {
    const b = load(); open(b, 'https://shop.example/');
    req(b, 'https://wasm.stream/x.js'); await wait(60);
    const s = await b.state();
    assert.strictEqual(s.ioc.hits[0].category, 'listed');
    assert.strictEqual(s.breakdown.ioc, 35);
  });

  await test('no double counting: a host Layer 3 already knows is shown but adds no IOC points', async () => {
    const b = load(); open(b, 'https://shop.example/');
    req(b, 'https://coinhive.com/lib.js'); await wait(60);
    const s = await b.state();
    assert.strictEqual(s.ioc.hits[0].indicator, 'coinhive.com');
    assert.strictEqual(s.ioc.hits[0].counted, false);
    assert.strictEqual(s.breakdown.ioc, 0);
    assert(s.breakdown.network >= 40, 'Layer 3 still scores it');
  });

  await test('ordinary hosts, look-alikes and the page\'s own main_frame request are not flagged', async () => {
    const b = load(); open(b, 'https://shop.example/');
    req(b, 'https://cdn.jsdelivr.net/npm/lib.js'); req(b, 'https://notlasimakiz.xyz/x.js'); req(b, 'https://lasimakiz.xyz/', 'main_frame');
    await wait(60);
    const s = await b.state();
    assert.strictEqual(s.ioc.hits.length, 0); assert.strictEqual(s.breakdown.ioc, 0);
  });

  await test('visiting a pool\'s own website is not flagged, but another page contacting it is', async () => {
    const own = load(); open(own, 'https://2miners.com/');
    req(own, 'https://static.2miners.com/app.js'); req(own, 'https://xmr.2miners.com/api'); await wait(60);
    assert.strictEqual((await own.state()).ioc.hits.length, 0);
    const other = load(); open(other, 'https://shop.example/');
    req(other, 'https://xmr.2miners.com/api', 'xmlhttprequest'); await wait(60);
    assert.strictEqual((await other.state()).ioc.hits.length, 1);
  });

  await test('a WebSocket host and a script address reported by the page are matched', async () => {
    const b = load(); open(b, 'https://shop.example/');
    await b.send({ type: 'TELEMETRY', payload: { websockets: [{ url: 'wss://lasimakiz.xyz:443/', host: 'lasimakiz.xyz', port: 443, suspicious: false }] } }, SENDER);
    await b.send({ type: 'LAYER1_PAGE_DATA', inline: [], urls: ['https://cdn.wasm.stream/m.js'] }, SENDER);
    await wait(60);
    const hits = (await b.state()).ioc.hits;
    assert.strictEqual(JSON.stringify(hits.map((h) => h.via).sort()), '["script","websocket"]'); // (JSON: arrays from the sandbox are another realm)
  });

  await test('a server IP from the user\'s own list is matched when the response arrives', async () => {
    const b = load({ preset: { jacktrap_ioc_custom: { ips: [{ ip: '203.0.113.9', cat: 'pool' }] } } }); open(b, 'https://shop.example/');
    req(b, 'https://relay.example.net/x', 'xmlhttprequest');
    b.fire('onResponseStarted', { tabId: 1, url: 'https://relay.example.net/x', ip: '203.0.113.9' });
    await wait(60);
    const h = (await b.state()).ioc.hits[0];
    assert.strictEqual([h.indicator, h.category, h.host].join('|'), '203.0.113.9|pool|203.0.113.9');
  });

  await test('a late lookup does not blame the page the tab has moved to', async () => {
    const b = load(); open(b, 'https://old.example/');
    req(b, 'https://lasimakiz.xyz/lib.js'); open(b, 'https://new.example/'); await wait(60);
    assert.strictEqual((await b.state()).ioc.hits.length, 0);
  });

  await test('if the seed file cannot be read, monitoring still works and the info says so', async () => {
    const b = load({ seedFails: true }); open(b, 'https://shop.example/');
    req(b, 'https://lasimakiz.xyz/lib.js'); await wait(60);
    const s = await b.state();
    assert.strictEqual(s.ioc.hits.length, 0); assert.strictEqual(s.requestsByHost['lasimakiz.xyz'].count, 1);
    assert.strictEqual((await b.send({ type: 'GET_IOC_INFO' })).info.seedLoaded, false);
  });

  await test('GET_IOC_INFO and IOC_LOOKUP answer the popup and dashboard', async () => {
    const b = load();
    const { info } = await b.send({ type: 'GET_IOC_INFO' });
    assert.strictEqual(info.counts.domains, 381); assert.strictEqual(info.updated, '2026-12-04'); assert.strictEqual(info.allow.length, 0);
    assert.strictEqual((await b.send({ type: 'IOC_LOOKUP', host: 'https://A.coinhive.com/x' })).match.indicator, 'coinhive.com');
    assert.strictEqual((await b.send({ type: 'IOC_LOOKUP', host: 'example.com' })).match, null);
    assert.strictEqual((await b.send({ type: 'IOC_LOOKUP', host: '' })).error, 'empty');
  });

  await test('"Ignore this host" removes its hits on every tab, rescoring them, and it lasts', async () => {
    const b = load(); open(b, 'https://shop.example/');
    req(b, 'https://lasimakiz.xyz/lib.js'); await wait(60);
    assert(((await b.state()).score) >= 60);
    assert.strictEqual((await b.send({ type: 'IOC_ALLOW', domain: 'lasimakiz.xyz' })).ok, true);
    let s = await b.state();
    assert.strictEqual(s.ioc.hits.length, 0); assert.strictEqual(s.breakdown.ioc, 0); assert(s.score < 60);
    assert.strictEqual((await b.send({ type: 'GET_IOC_INFO' })).info.allow.join(), 'lasimakiz.xyz');
    open(b, 'https://shop.example/two'); req(b, 'https://lasimakiz.xyz/lib.js'); await wait(60);
    assert.strictEqual((await b.state()).ioc.hits.length, 0, 'still ignored on the next page');
    await b.send({ type: 'IOC_UNALLOW', domain: 'lasimakiz.xyz' });
    open(b, 'https://shop.example/three'); req(b, 'https://lasimakiz.xyz/lib.js'); await wait(60);
    assert.strictEqual((await b.state()).ioc.hits.length, 1, 'counts again after undo');
    assert.strictEqual((await b.send({ type: 'IOC_ALLOW', domain: 'not a domain' })).ok, false);
  });

  await test('a trusted site is not scored by the list either', async () => {
    const b = load(); open(b, 'https://shop.example/');
    await b.send({ type: 'TRUST_HOST', host: 'shop.example', trusted: true });
    req(b, 'https://lasimakiz.xyz/lib.js'); await wait(60);
    const s = await b.state();
    assert.strictEqual(s.score, 0); assert.strictEqual(s.ioc.hits.length, 0);
  });

  console.log(passed + ' IOC monitor tests passed');
  process.exit(0);
})().catch((e) => { console.error('FAILED', e); process.exit(1); });
