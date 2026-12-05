// Run: node tests/background.harness.js
// Loads the REAL background.js in a sandbox with a fake `chrome` API and drives it.
const vm = require('vm');
const fs = require('fs');
const path = require('path');
const assert = require('assert');

const root = path.join(__dirname, '..', 'extension');
let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log('  ok  ' + name); };

let cpuTick = 0;
function makeChrome(opts) {
  const store = {};
  const listeners = {};
  const calls = { badge: 0, attach: 0, detach: 0, vtFetch: [] };
  const ev = (name) => ({ addListener: (fn) => { (listeners[name] = listeners[name] || []).push(fn); }, removeListener() {} });
  const tabs = { 1: { id: 1, url: 'https://news.example.com/' }, 2: { id: 2, url: 'chrome://extensions/' } };
  const chrome = {
    runtime: { getManifest: () => ({ version: '1.4.0' }), lastError: null, onMessage: ev('onMessage'), onInstalled: ev('onInstalled') },
    storage: {
      onChanged: ev('storageChanged'),
      local: {
        async get(keys) {
          if (keys == null) return JSON.parse(JSON.stringify(store));
          const list = Array.isArray(keys) ? keys : [keys];
          const out = {}; list.forEach((k) => { if (k in store) out[k] = JSON.parse(JSON.stringify(store[k])); });
          return out;
        },
        async set(obj) { Object.assign(store, JSON.parse(JSON.stringify(obj))); },
        async remove(keys) { [].concat(keys).forEach((k) => delete store[k]); }
      }
    },
    webRequest: {
      onBeforeRequest: { addListener(fn, f) { if (opts.rejectWsPatterns && f.urls.length > 1) throw new Error('bad pattern'); (listeners.onBeforeRequest = listeners.onBeforeRequest || []).push(fn); }, removeListener() {} },
      onResponseStarted: { addListener(fn) { (listeners.onResponseStarted = listeners.onResponseStarted || []).push(fn); }, removeListener() {} }
    },
    webNavigation: { onCommitted: ev('onCommitted') },
    tabs: {
      onRemoved: ev('tabsRemoved'),
      async get(id) { if (!tabs[id]) throw new Error('No tab'); return tabs[id]; },
      async query() { return [tabs[1]]; },
      async sendMessage() { return { inline: [], urls: [] }; }
    },
    action: { setBadgeText() { calls.badge++; }, setBadgeBackgroundColor() {} },
    alarms: { async get() { return null; }, async create() {}, onAlarm: ev('onAlarm') },
    system: {
      cpu: { async getInfo() { cpuTick++; return { processors: [{ usage: { idle: 50 * cpuTick, total: 100 * cpuTick } }] }; } },
      memory: { async getInfo() { return { capacity: 16e9, availableCapacity: 8e9 }; } }
    },
    debugger: {
      attach(target, v, cb) { calls.attach++; if (opts.attachError) { chrome.runtime.lastError = { message: opts.attachError }; cb(); chrome.runtime.lastError = null; } else cb(); },
      detach(target, cb) { calls.detach++; cb(); },
      sendCommand(target, method, params, cb) {
        if (method === 'Performance.getMetrics') {
          opts.t = (opts.t || 0) + 2;
          const t = opts.t;
          return cb({ metrics: [
            { name: 'Timestamp', value: 100 + t }, { name: 'ProcessTime', value: 1 + t * 2.4 },
            { name: 'ThreadTime', value: 0.5 + t * 0.3 }, { name: 'JSHeapUsedSize', value: 40e6 },
            { name: 'JSHeapTotalSize', value: 60e6 }, { name: 'Nodes', value: 900 }, { name: 'WorkerGlobalScopes', value: 7 }
          ] });
        }
        cb({});
      }
    }
  };
  return { chrome, store, listeners, calls, tabs };
}

function load(opts) {
  const env = makeChrome(opts || {});
  const ctx = {
    chrome: env.chrome, console, URL, TextDecoder, AbortController, Promise, Date, JSON, Math, Map, Set, WeakMap, Array, Object, String, Number, RegExp, Error,
    setTimeout: (fn, ms) => setTimeout(fn, Math.min(ms || 0, 5)), clearTimeout,
    fetch: async (url) => {
      env.calls.vtFetch.push(url);
      if (/virustotal/.test(url)) {
        const bad = /nanopool|coinhive/.test(url);
        return { status: 200, ok: true, json: async () => ({ data: { attributes: { last_analysis_stats: { malicious: bad ? 6 : 0, suspicious: 0, harmless: 70, undetected: 10 } } } }) };
      }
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
    const done = (r) => { answered = true; resolve(r); };
    for (const fn of env.listeners.onMessage) { fn(msg, sender || {}, done); }
    setTimeout(() => { if (!answered) resolve(undefined); }, 3000);
  });
  const fire = (name, ...args) => (env.listeners[name] || []).forEach((fn) => fn(...args));
  return { env, ctx, send, fire };
}
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const FAKE_WALLET = '4A' + Array.from({ length: 93 }, (_, i) => '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'[(i * 7) % 58]).join('');

(async () => {
  const sandbox = load({});
  const { env, send, fire } = sandbox;
  const sender = { tab: { id: 1 } };

  await test('worker loads and registers its listeners', async () => {
    assert(env.listeners.onMessage.length >= 1);
    assert(env.listeners.onBeforeRequest.length === 1);
  });

  await test('falls back when Chrome rejects ws:// filter patterns', async () => {
    const s2 = load({ rejectWsPatterns: true });
    assert(s2.env.listeners.onBeforeRequest.length === 1);
  });

  fire('onCommitted', { tabId: 1, frameId: 0, url: 'https://news.example.com/' });

  await test('network: pool WebSocket + miner file are flagged, logged once, score rises', async () => {
    fire('onBeforeRequest', { tabId: 1, url: 'https://news.example.com/', type: 'main_frame' });
    fire('onBeforeRequest', { tabId: 1, url: 'https://news.example.com/app.js', type: 'script' });
    fire('onBeforeRequest', { tabId: 1, url: 'https://coinhive.com/lib/coinhive.min.js', type: 'script' });
    fire('onBeforeRequest', { tabId: 1, url: 'wss://xmr-eu1.nanopool.org:14433/', type: 'websocket' });
    fire('onBeforeRequest', { tabId: 1, url: 'wss://xmr-eu1.nanopool.org:14433/', type: 'websocket' }); // duplicate
    fire('onResponseStarted', { tabId: 1, url: 'wss://xmr-eu1.nanopool.org:14433/', ip: '203.0.113.7' });
    await wait(60);
    const { state } = await send({ type: 'GET_STATE', tabId: 1 });
    assert.strictEqual(state.layer3.level, 'flagged');
    assert(state.layer3.points >= 40, 'points ' + state.layer3.points);
    assert(state.score >= 40);
    const pool = state.layer3.findings.filter((f) => f.kind === 'pool_domain');
    assert.strictEqual(pool.length, 1);
    assert.strictEqual(pool[0].count, 2);
    assert(state.suspiciousConnections.some((c) => c.host === 'xmr-eu1.nanopool.org' && c.ip === '203.0.113.7'));
    const { log } = await send({ type: 'GET_EVENT_LOG' });
    assert.strictEqual(log.filter((e) => /Mining pool/.test(e.detail || '')).length, 1, 'logged once');
  });

  await test('telemetry: cumulative counters are NOT added up again every push', async () => {
    const payload = { wasmInstantiations: 1, workersCreated: 3, suspiciousWorkerNames: [], websockets: [], longTaskTotalMs: 500, longTasks: 2, memorySamples: [{ t: 1000, used: 5e6 }, { t: 5000, used: 6e6 }] };
    for (let i = 0; i < 5; i++) await send({ type: 'TELEMETRY', payload: Object.assign({}, payload) }, sender);
    const { state } = await send({ type: 'GET_STATE', tabId: 1 });
    assert.strictEqual(state.telemetry.workersCreated, 3);
    assert.strictEqual(state.telemetry.wasmInstantiations, 1);
    assert.strictEqual(state.telemetry.longTaskTotalMs, 2500, 'per-window amounts do add up');
    assert.strictEqual(state.telemetry.memSamples.length, 2, 'memory samples not duplicated');
  });

  await test('telemetry: Layer 2 in-page numbers reach the tab state', async () => {
    const dynamic = { visible: true, windowMs: 4000, loopSamples: 38, loopLagAvgMs: 90, loopLagP95Ms: 220, loopLagMaxMs: 400, busyPct: 55, fps: 30, slowFrames: 3, frameSamples: 15,
      heapUsed: 5e7, heapTotal: 8e7, heapLimit: 2e9, wasmMemoryBytes: 0, wasmMemories: 0, workersLive: 7, workersPeak: 7, cores: 8, gpu: {} };
    for (let i = 0; i < 4; i++) await send({ type: 'TELEMETRY', payload: { dynamic } }, sender);
    const { state } = await send({ type: 'GET_STATE', tabId: 1 });
    assert(state.layer2.page && state.layer2.page.workersLive === 7);
    assert(state.layer2.points > 0 && state.layer2.level !== 'calm', JSON.stringify(state.layer2.reasons));
  });

  await test('telemetry: Stratum + miner frames over a WebSocket become strong findings', async () => {
    const ws = [{ url: 'wss://relay.example.org/ws', host: 'relay.example.org', port: 443, suspicious: true, frames: { stratum: true, job: true }, wallets: [FAKE_WALLET] }];
    await send({ type: 'TELEMETRY', payload: { websockets: ws } }, sender);
    await send({ type: 'TELEMETRY', payload: { websockets: ws } }, sender);
    const { state } = await send({ type: 'GET_STATE', tabId: 1 });
    const kinds = state.layer3.findings.map((f) => f.kind);
    assert(kinds.includes('stratum_traffic') && kinds.includes('miner_traffic') && kinds.includes('wallet'));
    assert.strictEqual(state.layer3.wallets.length, 1);
  });

  await test('badge API is not hammered (only called when the badge text changes)', async () => {
    const before = env.calls.badge;
    for (let i = 0; i < 30; i++) fire('onBeforeRequest', { tabId: 1, url: 'https://cdn.example.com/a' + i + '.png', type: 'image' });
    await wait(60);
    assert(env.calls.badge - before <= 2, 'badge calls ' + (env.calls.badge - before));
  });

  await test('Measure this tab: message is handled and returns per-tab numbers', async () => {
    const r = await send({ type: 'LAYER2_MEASURE_NOW', tabId: 1, seconds: 8 });
    assert(r && r.ok === true, JSON.stringify(r));
    assert.strictEqual(r.process.cpuPct, 240);
    assert.strictEqual(r.process.mainThreadPct, 30);
    assert.strictEqual(r.process.workers, 7);
    assert.strictEqual(env.calls.attach, 1);
    assert.strictEqual(env.calls.detach, 1, 'debugger always detached');
    const { state } = await send({ type: 'GET_STATE', tabId: 1 });
    assert.strictEqual(state.layer2.process.cpuPct, 240);
    assert.strictEqual(state.layer2.level, 'heavy');
  });

  await test('Measure on a chrome:// tab explains itself instead of failing blindly', async () => {
    const r = await send({ type: 'LAYER2_MEASURE_NOW', tabId: 2 });
    assert.strictEqual(r.ok, false); assert.strictEqual(r.error, 'restricted_page');
  });

  await test('Measure: another debugger attached -> clear error code, nothing left attached', async () => {
    const s3 = load({ attachError: 'Another debugger is already attached to the tab with id: 1.' });
    fire; const r = await s3.send({ type: 'LAYER2_MEASURE_NOW', tabId: 1 });
    assert.strictEqual(r.ok, false); assert.strictEqual(r.error, 'other_debugger');
  });

  await test('Measure: unknown tab id', async () => {
    const r = await send({ type: 'LAYER2_MEASURE_NOW', tabId: 99 });
    assert.strictEqual(r.error, 'no_tab');
  });

  await test('Threat intel: flagged host is looked up automatically and raises the VT verdict', async () => {
    await env.chrome.storage.local.set({ vtApiKey: 'test-key' });
    fire('onBeforeRequest', { tabId: 1, url: 'wss://xmr-eu2.nanopool.org:14433/', type: 'websocket' });
    await wait(250);
    const { state } = await send({ type: 'GET_STATE', tabId: 1 });
    assert(state.vt.checked && state.vt.malicious >= 1, JSON.stringify(state.vt));
    assert(state.score >= 70, 'score ' + state.score);
    assert(env.calls.vtFetch.every((u) => !/google|gstatic/.test(u)));
  });

  await test('Threat intel: manual scan skips big CDNs and respects the lookup cap', async () => {
    for (const h of ['fonts.gstatic.com', 'www.google.com', 'a.test', 'b.test', 'c.test', 'd.test', 'e.test']) {
      fire('onBeforeRequest', { tabId: 1, url: 'https://' + h + '/x.js', type: 'script' });
    }
    await wait(60);
    env.calls.vtFetch.length = 0;
    const r = await send({ type: 'SCAN_VT', tabId: 1 });
    assert(r.domainResults.length <= 4);
    assert(env.calls.vtFetch.every((u) => !/gstatic|www\.google/.test(u)), env.calls.vtFetch.join('\n'));
  });

  await test('Threat intel: no API key -> clear error for the popup', async () => {
    const s4 = load({});
    s4.fire('onCommitted', { tabId: 1, frameId: 0, url: 'https://news.example.com/' });
    s4.fire('onBeforeRequest', { tabId: 1, url: 'https://x.example.net/a.js', type: 'script' });
    const r = await s4.send({ type: 'SCAN_VT', tabId: 1 });
    assert([...r.domainResults, ...r.ipResults].some((x) => x.error === 'no_api_key'));
  });

  await test('Navigation resets the tab (Layer 2/3 start clean)', async () => {
    fire('onCommitted', { tabId: 1, frameId: 0, url: 'https://other.example.org/' });
    const { state } = await send({ type: 'GET_STATE', tabId: 1 });
    assert.strictEqual(state.hostname, 'other.example.org');
    assert.strictEqual(state.layer3.findings.length, 0);
    assert.strictEqual(state.layer2.process, null);
  });

  await test('Layer 1 wallets in inline scripts are picked up (Layer 3)', async () => {
    await send({ type: 'LAYER1_PAGE_DATA', inline: ['var pay="' + FAKE_WALLET + '";'], urls: [] }, sender);
    const { state } = await send({ type: 'GET_STATE', tabId: 1 });
    assert(state.layer3.findings.some((f) => f.kind === 'wallet'));
  });

  await test('score breakdown adds up to the score and names each layer', async () => {
    fire('onCommitted', { tabId: 1, frameId: 0, url: 'https://break.example.org/' });
    fire('onBeforeRequest', { tabId: 1, url: 'wss://xmr-eu1.nanopool.org:14433/', type: 'websocket' });
    await send({ type: 'TELEMETRY', payload: { wasmInstantiations: 1, workersCreated: 4 } }, sender);
    await wait(60);
    const { state } = await send({ type: 'GET_STATE', tabId: 1 });
    const b = state.breakdown;
    assert(b.network >= 40 && b.behavior > 0, JSON.stringify(b));
    assert.strictEqual(Math.min(100, b.behavior + b.network + b.intel + b.static + b.dynamic), state.score);
  });

  await test('history gets one chart point per telemetry push, capped at 90', async () => {
    for (let i = 0; i < 95; i++) await send({ type: 'TELEMETRY', payload: { dynamic: { visible: true, loopSamples: 30, loopLagP95Ms: 20 + i, busyPct: 5, workersLive: 2, heapUsed: 5e7 } } }, sender);
    const { state } = await send({ type: 'GET_STATE', tabId: 1 });
    assert.strictEqual(state.history.length, 90);
    const last = state.history[state.history.length - 1];
    assert(last.lag === 114 && last.workers === 2 && last.heapMb === 48, JSON.stringify(last));
  });

  await test('trusting a site: score 0, no alerts, badge check mark; untrusting restores it', async () => {
    const r = await send({ type: 'TRUST_HOST', host: 'break.example.org', trusted: true });
    assert.strictEqual(JSON.stringify(r.trustedHosts), '["break.example.org"]');
    let { state } = await send({ type: 'GET_STATE', tabId: 1 });
    assert.strictEqual(state.trusted, true); assert.strictEqual(state.score, 0);
    const logBefore = (await send({ type: 'GET_EVENT_LOG' })).log.length;
    fire('onBeforeRequest', { tabId: 1, url: 'wss://xmr-eu9.nanopool.org:14433/', type: 'websocket' });
    await wait(60);
    assert.strictEqual((await send({ type: 'GET_EVENT_LOG' })).log.length, logBefore, 'trusted sites raise no alerts');
    await send({ type: 'TRUST_HOST', host: 'break.example.org', trusted: false });
    state = (await send({ type: 'GET_STATE', tabId: 1 })).state;
    assert.strictEqual(state.trusted, false); assert(state.score > 0);
  });

  await test('system sample on demand returns CPU, memory and a growing history', async () => {
    const a = await send({ type: 'SAMPLE_SYSTEM_NOW' });
    const lenA = a.history.length; // (real Chrome copies messages; the mock shares the array)
    const b = await send({ type: 'SAMPLE_SYSTEM_NOW' });
    assert.strictEqual(a.usage.cpuPercent, 50);
    assert.strictEqual(b.usage.memUsedBytes, 8e9);
    assert(b.history.length >= lenA + 1);
  });

  await test('diagnostics report what is working', async () => {
    const d = await send({ type: 'GET_DIAGNOSTICS' });
    assert.strictEqual(d.version, '1.4.0');
    assert(d.requestsSeen > 0 && d.telemetryMessages > 0 && d.debuggerAvailable && d.systemCpuApi);
    assert.strictEqual(d.eventLogMax, 300);
    assert.strictEqual(d.vtKeySaved, true);
    assert(!('vtApiKey' in d) && !JSON.stringify(d).includes('test-key'), 'the key itself is never sent');
  });

  await test('JackTrap\'s own pages and chrome:// pages are not tracked as tabs', async () => {
    fire('onCommitted', { tabId: 5, frameId: 0, url: 'https://tracked.example.org/' });
    assert((await send({ type: 'GET_STATE', tabId: 5 })).state);
    fire('onCommitted', { tabId: 5, frameId: 0, url: 'chrome-extension://abcdef/dashboard.html' });
    assert.strictEqual((await send({ type: 'GET_STATE', tabId: 5 })).state, null);
    fire('onCommitted', { tabId: 6, frameId: 0, url: 'chrome://extensions/' });
    assert.strictEqual((await send({ type: 'GET_STATE', tabId: 6 })).state, null);
  });

  console.log(passed + ' background harness tests passed');
  process.exit(0);
})().catch((e) => { console.error('FAILED:', e); process.exit(1); });
