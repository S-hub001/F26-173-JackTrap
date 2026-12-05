// Run: node tests/pagehook.test.js
const vm = require('vm'); const fs = require('fs'); const path = require('path'); const assert = require('assert');
let passed = 0; const test = async (n, f) => { await f(); passed++; console.log('  ok  ' + n); };

class FakeWS {
  constructor(url) { this.url = url; this.readyState = 0; this.sent = []; this.l = {}; }
  addEventListener(t, f) { (this.l[t] = this.l[t] || []).push(f); }
  send(d) { this.sent.push(d); }
  emit(t, ev) { (this.l[t] || []).forEach((f) => f(ev)); }
}
FakeWS.CONNECTING = 0; FakeWS.OPEN = 1; FakeWS.CLOSING = 2; FakeWS.CLOSED = 3;
class FakeWorker { constructor(u) { this.u = u; } terminate() {} }

const posted = [];
const win = {
  WebSocket: FakeWS, Worker: FakeWorker, PerformanceObserver: undefined,
  postMessage: (m) => posted.push(m),
};
const ctx = Object.assign(win, {
  window: win, document: { visibilityState: 'hidden', addEventListener() {} },
  performance: { now: () => Date.now(), memory: { usedJSHeapSize: 1e6, totalJSHeapSize: 2e6, jsHeapSizeLimit: 4e9 } },
  navigator: { hardwareConcurrency: 8 }, location: { href: 'https://news.example.com/' },
  URL: Object.assign(function (...a) { return new URL(...a); }, { createObjectURL: (b) => 'blob:fake/' + Math.random() }),
  HTMLCanvasElement: { prototype: { getContext() {} } }, WebAssembly, Blob, Reflect, Proxy, WeakRef, WeakSet, Map, Set, JSON, Math, Date, Object, String, Number, Promise,
  setTimeout, setInterval: (f) => { ctx.__tick = f; return 1; }, clearTimeout, requestAnimationFrame: undefined, console
});
// real URL class for `new URL(...)`, keep createObjectURL stub
const RealURL = URL; ctx.URL = function (a, b) { return new RealURL(a, b); }; ctx.URL.createObjectURL = (b) => 'blob:fake/1';
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'extension', 'layer2_3_page_hook.js'), 'utf8'), ctx);

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const wallet = '4A' + Array.from({ length: 93 }, (_, i) => B58[(i * 7) % 58]).join('');

(async () => {
  await test('WebSocket keeps statics, instanceof and normal use', async () => {
    assert.strictEqual(win.WebSocket.OPEN, 1);
    const ws = new win.WebSocket('wss://chat.example.com/socket');
    assert(ws instanceof FakeWS);
    ws.send('hello'); assert.deepStrictEqual(ws.sent, ['hello']);
  });
  await test('Stratum login + job + wallet are detected, message text is not kept', async () => {
    const ws = new win.WebSocket('wss://relay.example.org/ws');
    ws.send(JSON.stringify({ id: 1, jsonrpc: '2.0', method: 'login', params: { login: wallet, pass: 'x', agent: 'xmrig/6' } }));
    ws.emit('message', { data: JSON.stringify({ type: 'job', params: { blob: 'a'.repeat(152), target: 'b88d0600' } }) });
    ctx.__tick();
    const p = posted[posted.length - 1].payload;
    const entry = p.websockets.find((w) => w.host === 'relay.example.org');
    assert(entry.frames.stratum && entry.frames.job && entry.suspicious);
    assert.deepStrictEqual(entry.wallets, [wallet]);
    assert(!JSON.stringify(p).includes('xmrig/6'), 'raw message text must not be sent on');
  });
  await test('ordinary chat/job-queue JSON is NOT flagged', async () => {
    const ws = new win.WebSocket('wss://app.example.com/live');
    ws.send(JSON.stringify({ type: 'job', id: 7, name: 'resize-image', status: 'queued' }));
    ws.send(JSON.stringify({ method: 'login', params: { user: 'sam' } }));
    ws.emit('message', { data: JSON.stringify({ type: 'auth', token: 'abc' }) });
    ctx.__tick();
    const entry = posted[posted.length - 1].payload.websockets.find((w) => w.host === 'app.example.com');
    assert(!entry.suspicious && !entry.frames.stratum && !entry.frames.job && !entry.frames.minerAuth);
  });
  await test('Worker proxy: instanceof works, counted once per worker, totals not reset', async () => {
    const w = new win.Worker('/app-worker.js');
    assert(w instanceof FakeWorker);
    new win.Worker('https://x.example/coinhive-worker.js');
    ctx.__tick();
    const p = posted[posted.length - 1].payload;
    assert.strictEqual(p.workersCreated, 2);
    assert(p.suspiciousWorkerNames.some((n) => /coinhive/.test(n)));
    assert.strictEqual(p.dynamic.workersLive, 2);
    ctx.__tick();
    assert.strictEqual(posted[posted.length - 1].payload.workersCreated, 2, 'running total, not a delta');
  });
  await test('hidden tab: event-loop timer is not running (no wake-ups)', async () => {
    ctx.__tick();
    assert.strictEqual(posted[posted.length - 1].payload.dynamic.loopSamples, 0);
  });
  await test('miner-style WebAssembly export is flagged (what the demo page does)', async () => {
    const name = Array.from('cryptonight_hash').map((c) => c.charCodeAt(0));
    const bytes = new Uint8Array([0,0x61,0x73,0x6d,1,0,0,0, 1,5,1,0x60,0,1,0x7f, 3,2,1,0, 7,0x14,1,16,...name,0,0, 10,6,1,4,0,0x41,1,0x0b]);
    await win.WebAssembly.instantiate(bytes);
    await new Promise((r) => setTimeout(r, 20));
    ctx.__tick();
    assert(posted[posted.length - 1].payload.suspiciousWasm.includes('cryptonight_hash'));
  });
  await test('blob worker whose source mentions a miner is flagged; a harmless one is not', async () => {
    const bad = win.URL.createObjectURL(new Blob(['/* cryptonight demo */ onmessage=function(){}'], { type: 'text/javascript' }));
    new win.Worker(bad);
    await new Promise((r) => setTimeout(r, 50));
    ctx.__tick();
    const names = posted[posted.length - 1].payload.suspiciousWorkerNames;
    assert(names.some((n) => /blob worker contains miner code/.test(n)), JSON.stringify(names));
    const before = names.length;
    const ok = win.URL.createObjectURL(new Blob(['onmessage=function(e){postMessage(e.data*2)}'], { type: 'text/javascript' }));
    new win.Worker(ok);
    await new Promise((r) => setTimeout(r, 50));
    ctx.__tick();
    assert.strictEqual(posted[posted.length - 1].payload.suspiciousWorkerNames.length, before);
  });
  console.log(passed + ' page-hook tests passed'); process.exit(0);
})().catch((e) => { console.error('FAILED', e); process.exit(1); });
