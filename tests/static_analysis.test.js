const SIGNATURES = require('../extension/layer1_signatures.js');
const L1 = require('../extension/layer1_static.js');
const SA = require('../extension/static_analysis.js');
const { makeWasm, ADD } = require('./wasm_builder.js');

const { buildSamples } = require('./samples.js');

const SAMPLES = buildSamples({ padding: false });
const sample = (n) => SAMPLES[n];
const haveObfuscator = Object.keys(SAMPLES).some((k) => k.startsWith('obf_'));
const ifObf = haveObfuscator ? test : test.skip; // real-obfuscator tests need: npm i --no-save javascript-obfuscator
const oldLevel = (text) => L1.summarize(L1.scanSources([{ label: 'x', kind: 'inline', text }], SIGNATURES)).level;
function run(text, ctx) {
  const out = L1.analyzeSources([{ label: 'page.js', kind: 'inline', text }], SIGNATURES, Object.assign({ pageHost: 'site.test' }, ctx));
  return Object.assign(out, L1.summarize(out.map));
}
const labels = (out) => out.findings.map((f) => f.label);

describe('Tier 0: indicators and the escalation rule', () => {
  test('ordinary code is not escalated to the AST pass', () => {
    const r = SA.analyzeScript('function add(a, b) { return a + b; }\nconsole.log(add(1, 2));', {});
    expect(r.tier).toBe(0);
  });
  test('every way of assembling a string triggers a closer look', () => {
    for (const code of ['var a = "co" + "in";', 'x = ["a","b"].join("");', 'String.fromCharCode(99)', 'atob("YQ==")', 'eval("1")', 'new Function("return 1")']) {
      expect(SA.analyzeScript(code, {}).tier).toBe(1);
    }
  });
  test('miner-related APIs trigger a closer look', () => {
    expect(SA.analyzeScript('new Worker("a.js")', {}).tier).toBe(1);
    expect(SA.analyzeScript('new WebSocket("wss://x")', {}).tier).toBe(1);
  });
  test('obfuscation indicators: hex identifiers, packer, decoder calls', () => {
    const m = SA.saMetrics('var _0xabc123=1;'.repeat(20));
    expect(SA.saObfuscation(m).flags).toContain('hex-identifiers');
    const p = SA.saMetrics('eval(function(p,a,c,k,e,d){return p}("x",1,1,"".split("|"),0,{}))');
    expect(SA.saObfuscation(p).flags).toContain('packer');
  });
  test('minified code is not called obfuscated', () => {
    const minified = ('function a(b){return b+1}'.repeat(400)) + '\n';
    const obf = SA.saObfuscation(SA.saMetrics(minified));
    expect(['plain', 'minified']).toContain(obf.level);
  });
});

describe('Tier 1: deobfuscation-lite (reading, never running)', () => {
  const hidden = ['named_split.js', 'named_charcode.js', 'named_atob.js', 'named_array_join.js', 'named_eval_atob.js', 'named_eval_nested.js'];
  test.each(hidden)('%s: the old scanner misses it, the new one finds the hidden word', (name) => {
    const text = sample(name);
    expect(oldLevel(text)).toBe('clean');
    const out = run(text);
    expect(out.level).toBe('strong');
    expect(labels(out).some((l) => l.startsWith('hidden word:'))).toBe(true);
  });
  test('follows two layers of eval(atob(...)) and reports the layers', () => {
    const out = run(sample('named_eval_nested.js'));
    expect(out.features.decodedLayers).toBeGreaterThanOrEqual(2);
  });
  test('stops at the decode depth limit instead of looping', () => {
    let code = 'var m = "coinhive";';
    for (let i = 0; i < 6; i++) code = 'eval(atob("' + Buffer.from(code).toString('base64') + '"));';
    expect(() => run(code)).not.toThrow();
  });
  test('resolves aliases and computed access: window["Web"+"Assembly"]', () => {
    const out = run('var W = window["Web" + "Assembly"]; W["inst" + "antiate"](b);');
    expect(labels(out).join(' ')).toMatch(/hidden word: webassembly\.instantiate/i);
  });
  test('unreadable eval is counted but does not crash', () => {
    const out = run('eval(someFunction());');
    expect(out.features.opaqueEval).toBe(1);
  });
  test('unparseable code is reported, and the text scan still applies', () => {
    const out = run('var = = coinhive {{{ eval(');
    expect(out.features.parseFailed).toBe(1);
    expect(out.level).toBe('strong'); // Tier 0 still saw the word
  });
  test('a word that is only a literal is not called "hidden"', () => {
    const out = run('var x = "coinhive"; eval("1");');
    expect(labels(out).some((l) => l.startsWith('hidden word:'))).toBe(false);
  });
  test('padding can no longer hide a miner', () => {
    const text = '/*' + 'x'.repeat(1200000) + '*/\nvar m = new CoinHive.Anonymous("k"); m.start();';
    expect(run(text).level).toBe('strong');
  });
});

describe('Tier 1: semantic rules (what the code does)', () => {
  test('a CPU-sized worker pool with a socket, pool fields and WASM is miner-shaped', () => {
    const out = run(sample('shape_plain.js'));
    expect(out.level).toBe('strong');
    expect(labels(out)).toContain('miner-shaped script (WebAssembly + Worker + remote socket)');
    expect(out.features.workerPool).toBe(1);
  });
  test('the old scanner only reaches "possible" on the same code', () => {
    expect(['clean', 'possible']).toContain(oldLevel(sample('shape_plain.js')));
  });
  test('API names hidden with bracket notation are still seen', () => {
    expect(run(sample('shape_bracket.js')).level).toBe('strong');
  });
  test('a worker pool alone is only a weak hint', () => {
    const out = run('for (var i = 0; i < navigator.hardwareConcurrency; i++) new Worker("w.js");');
    expect(out.features.workerPool).toBe(1);
    expect(out.level).toBe('clean');
  });
  test('WASM + worker + socket without pool fields is "possible", not "strong"', () => {
    const out = run('WebAssembly.instantiate(b); new Worker("w.js"); new WebSocket("wss://other.test/x");');
    expect(out.level).toBe('possible');
  });
  test('a same-origin socket does not count as a remote socket', () => {
    const out = run('WebAssembly.instantiate(b); new Worker("w.js"); new WebSocket("wss://site.test/x");');
    expect(out.features.wsThirdParty).toBe(0);
    expect(labels(out).join(' ')).not.toMatch(/miner-shaped|combines WebAssembly/);
  });
  test('Stratum v1 messages are strong', () => {
    const out = run('var a = ["mining.subscribe", "mining.authorize"]; send(a);');
    expect(labels(out)).toContain('mining protocol messages (Stratum)');
  });
  test('a Monero-style wallet address is strong', () => {
    const wallet = '49' + 'A'.repeat(93); // fake, 95 chars
    const out = run('var w = "' + wallet + '";');
    expect(labels(out)).toContain('Monero wallet address in the code');
  });
  test('a normal 95-character string is not a wallet', () => {
    expect(labels(run('var s = "' + 'z'.repeat(95) + '";')).join()).not.toMatch(/wallet/);
  });
  test('mining-pool hostnames count, more when used as a socket target', () => {
    const a = run('var u = "https://pool.supportxmr.com/stats";');
    expect(a.findings.find((f) => f.id === 'pool-host').weight).toBe(2);
    const b = run('new WebSocket("wss://pool.supportxmr.com:443");');
    expect(b.findings.find((f) => f.id === 'pool-host').weight).toBe(4);
  });
});

describe('obfuscation is a risk factor, not proof', () => {
  ifObf('real obfuscator output is recognised as obfuscated', () => {
    for (const n of ['obf_shape_medium.js', 'obf_named_high.js']) {
      expect(run(sample(n)).obfuscation.level).toMatch(/obfuscated|heavy/);
    }
  });
  ifObf('a hard obfuscation of miner-shaped code is still flagged (possible at least)', () => {
    const out = run(sample('obf_shape_high_keys.js'));
    expect(out.level).not.toBe('clean');
  });
  test('obfuscation alone does not raise a script above "clean"', () => {
    const text = 'var _0xabc123 = 1;\n'.repeat(60) + 'console.log(_0xabc123);';
    expect(run(text).level).toBe('clean');
  });
  test('every inert miner-like sample is flagged by the new scanner', () => {
    for (const f of Object.keys(SAMPLES)) {
      expect(run(sample(f)).level).not.toBe('clean');
    }
  });
});

describe('Tier 2 inside a script: embedded WebAssembly', () => {
  test('base64 WebAssembly with mining-algorithm names is found inside JS', () => {
    const bytes = makeWasm({ body: ADD, repeat: 5, exportName: '_cryptonight_hash' });
    const text = 'var m = "' + Buffer.from(bytes).toString('base64') + '"; init(m);';
    const out = run(text);
    expect(out.features.wasmModules).toBe(1);
    expect(labels(out)).toContain('WebAssembly with mining-algorithm names');
    expect(out.level).toBe('strong');
  });
});

describe('feature vector and budget', () => {
  test('feature vector is fixed-order numeric', () => {
    const out = run(sample('shape_plain.js'));
    const v = SA.featureVector(out.features);
    expect(v.length).toBe(SA.SA_FEATURE_KEYS.length);
    expect(v.every((x) => typeof x === 'number' && Number.isFinite(x))).toBe(true);
  });
  test('when the time budget is used up, remaining scripts are deferred and reported, not dropped silently', () => {
    const out = run('eval("1");', { budgetMs: 0 });
    expect(out.deferred).toBe(1);
    expect(out.tier1Scripts).toBe(0);
  });
  test('a manual scan ignores the budget', () => {
    const out = run('eval("1");', { budgetMs: 0, manual: true });
    expect(out.deferred).toBe(0);
  });
  test('the CPU gate (deep) forces the AST pass on ordinary-looking scripts', () => {
    const plain = 'function f(){return 1}'.repeat(5);
    expect(run(plain, { deep: false }).tier1Scripts).toBe(0);
    expect(run(plain, { deep: true }).tier1Scripts).toBe(1);
  });
});
