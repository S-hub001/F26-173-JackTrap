// Run: node tests/pool-simulation.test.js
// End to end: the REAL fake pool (test-pages/server.js) talks to a page whose WebSocket is wrapped by the REAL
// page hook. Also checks that the WebAssembly bytes used by the demo pages are valid and look the way we claim.
const assert = require('assert'); const vm = require('vm'); const fs = require('fs'); const path = require('path');
const { spawn } = require('child_process'); const WS = require('ws');
const L3 = require('../extension/layer3_network.js');
let passed = 0; const test = async (n, f) => { await f(); passed++; console.log('  ok  ' + n); };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const server = spawn(process.execPath, [path.join(__dirname, '..', 'test-pages', 'server.js')], { stdio: 'ignore' });
  await wait(900);
  try {
    await test('demo WebAssembly bytes are valid (memory import, miner-style export)', async () => {
      const mem = new WebAssembly.Memory({ initial: 16 });
      await WebAssembly.instantiate(new Uint8Array([0,0x61,0x73,0x6d,1,0,0,0, 2,0x0c,1,3,0x65,0x6e,0x76,3,0x6d,0x65,0x6d,2,0,1]), { env: { mem } });
      const name = Array.from('cryptonight_hash').map((c) => c.charCodeAt(0));
      const bytes = new Uint8Array([0,0x61,0x73,0x6d,1,0,0,0, 1,5,1,0x60,0,1,0x7f, 3,2,1,0, 7,0x14,1,16,...name,0,0, 10,6,1,4,0,0x41,1,0x0b]);
      const r = await WebAssembly.instantiate(bytes);
      assert.strictEqual(r.instance.exports.cryptonight_hash(), 1);
    });

    await test('static server serves the pages', async () => {
      const res = await fetch('http://localhost:8000/dynamic-demo.html');
      assert.strictEqual(res.status, 200);
      assert((await res.text()).includes('Guided tour'));
      assert.strictEqual((await fetch('http://localhost:8000/../package.json')).status === 200, false, 'no path escape');
    });

    await test('fake pool conversation is caught by the page hook and becomes strong Layer 3 findings', async () => {
      const posted = []; let tick;
      const win = { WebSocket: WS, Worker: function () {}, postMessage: (m) => posted.push(m) };
      const ctx = Object.assign(win, { window: win, document: { visibilityState: 'hidden', addEventListener() {} },
        performance: { now: () => Date.now() }, navigator: { hardwareConcurrency: 8 }, location: { href: 'http://localhost:8000/miner-simulation.html' },
        URL: Object.assign(function (a, b) { return new URL(a, b); }, { createObjectURL: () => 'blob:x' }), HTMLCanvasElement: { prototype: { getContext() {} } },
        WebAssembly, Blob, Reflect, Proxy, WeakRef, WeakSet, Map, Set, JSON, Math, Date, Object, String, Number, Promise, setTimeout, console,
        setInterval: (f) => { tick = f; return 1; } });
      vm.createContext(ctx);
      vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'extension', 'layer2_3_page_hook.js'), 'utf8'), ctx);
      const FAKE_WALLET = '4A' + 'FAKE'.repeat(23) + 'F';
      const ws = new win.WebSocket('ws://localhost:8892');
      await new Promise((res, rej) => { ws.addEventListener('open', res); ws.addEventListener('error', rej); });
      ws.send(JSON.stringify({ id: 1, jsonrpc: '2.0', method: 'login', params: { login: FAKE_WALLET, pass: 'x', agent: 'demo-miner/1.0' } }));
      await wait(500);
      tick();
      const entry = posted[posted.length - 1].payload.websockets[0];
      assert(entry.frames.stratum, 'login seen');
      assert(entry.frames.job, 'job from the pool seen');
      assert.deepStrictEqual(entry.wallets, [FAKE_WALLET]);
      const l3 = L3.emptyLayer3();
      const created = L3.mergePageWebSockets(l3, [entry], 'localhost');
      L3.refreshLayer3(l3);
      assert(created.some((f) => f.kind === 'stratum_traffic') && created.some((f) => f.kind === 'miner_traffic') && created.some((f) => f.kind === 'wallet'));
      assert.strictEqual(l3.level, 'flagged');
      ws.close();
    });
  } finally { server.kill(); }
  console.log(passed + ' pool-simulation tests passed');
  process.exit(0);
})().catch((e) => { console.error('FAILED', e); process.exit(1); });
