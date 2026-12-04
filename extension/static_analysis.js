// Layer 1: static analysis of one script (text in, findings out).
// Pure functions, no Chrome APIs, and page code is NEVER executed.
//
//   Tier 0  cheap indicators over every byte of the script (regex counts,
//           entropy). Decides whether the script needs a closer look.
//   Tier 1  parse to an AST (acorn), then
//             a) deobfuscation-lite: resolve string pieces, array joins,
//                String.fromCharCode, atob, hex/unicode escapes, aliases such
//                as window["Web"+"Assembly"], and decode eval/Function/Blob
//                payloads one or two layers deep (all by reading, not running);
//             b) semantic rules: what the code DOES (spawns CPU-sized worker
//                pools, opens a socket and speaks pool protocol, loads WASM...)
//                instead of which words it contains.
//   Tier 2  WebAssembly binaries (wasm_inspect.js), including ones embedded
//           as base64 inside the script.
//
// Everything is bounded (size, node count, decode depth) so the layer stays
// light, and every bound that is hit is reported as a feature instead of
// silently ignored.


// In the browser worker these come from importScripts("wasm_inspect.js");
// in Node (tests) they are required.
/* eslint-disable no-var */
var inspectWasm, findEmbeddedWasm, base64ToBytes;
if (typeof inspectWasm === 'undefined' && typeof require === 'function') {
  ({ inspectWasm, findEmbeddedWasm, base64ToBytes } = require('./wasm_inspect.js'));
}

const SA_LIMITS = {
  maxParseChars: 1500000,   // larger scripts are never parsed (reported as "too large")
  softParseChars: 600000,   // above this a script is parsed only if it already looks obfuscated (or on a manual scan):
                            // big unminified libraries cost ~0.6 ms/KB to parse and are almost always honest
  maxNodes: 600000,
  maxResolveDepth: 200,
  maxDecodeDepth: 2,        // eval(atob(eval(...))) layers followed
  maxDecodedChars: 300000,
  maxPoolStrings: 6000,
  maxBase64Probes: 300
};

const SA_UNRES = Symbol('unresolved');

// ---------- Tier 0: cheap indicators ----------
const SA_RE = {
  hexIdent: /\b_0x[0-9a-f]{3,6}\b/g,
  hexEsc: /\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}/g,
  evalCall: /\beval\s*\(/g,
  funcCtor: /\bFunction\s*\(/g,
  atob: /\batob\s*\(/g,
  fromCharCode: /fromCharCode\s*\(/g,
  packer: /eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)/,
  decoderCall: /\b_0x[0-9a-f]{3,6}\(\s*0x[0-9a-f]+\s*(?:,\s*['"][^'"]*['"]\s*)?\)/g,
  base64Long: /[A-Za-z0-9+/]{200,}={0,2}/g,
  // ways to ASSEMBLE a string at run time (the only ways to hide a word from a plain text search)
  shortConcat: /["'][^"'\\\n]{1,12}["']\s*\+\s*["']/g,
  joinEmpty: /\.join\(\s*(?:""|'')\s*\)/g,
  unescape: /\bunescape\s*\(/g,
  // plain-text miner evidence: cheap to look for, so it also decides escalation
  wasmB64: /AGFzbQ[A-Za-z0-9+/_-]{60,}/,
  moneroAddr: /(?:^|[^A-Za-z0-9])[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?![A-Za-z0-9])/,
  stratumHint: /mining\.(?:subscribe|authorize|submit|notify|set_difficulty)|\bjob_id\b|\bseed_hash\b/,
  poolHost: null, // built below from SA_POOL_HOSTS
  // words that mean "this script touches the APIs miners need" (or hides that it does)
  tokens: /WebAssembly|new\s+(?:Shared)?Worker|WebSocket|hardwareConcurrency|createObjectURL|(?:window|self|globalThis)\s*\[/
};

function saBuildPoolRe() {
  SA_RE.poolHost = new RegExp(SA_POOL_HOSTS.map((h) => h.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'i');
}

function saCount(text, re) {
  const m = text.match(re);
  return m ? m.length : 0;
}

function saBuildPoolReNow() {
  saBuildPoolRe();
  return SA_RE.poolHost;
}

function saEntropy(text) {
  const n = Math.min(text.length, 400000);
  if (!n) return 0;
  const counts = new Uint32Array(257);
  for (let i = 0; i < n; i++) {
    const c = text.charCodeAt(i);
    counts[c < 256 ? c : 256]++;
  }
  let e = 0;
  for (let i = 0; i < 257; i++) {
    if (counts[i]) { const p = counts[i] / n; e -= p * Math.log2(p); }
  }
  return e;
}

function saMetrics(text) {
  const len = text.length;
  const kb = Math.max(1, len / 1024);
  let maxLine = 0;
  let lines = 1;
  let cur = 0;
  const lim = Math.min(len, 2000000);
  for (let i = 0; i < lim; i++) {
    if (text.charCodeAt(i) === 10) { if (cur > maxLine) maxLine = cur; cur = 0; lines++; } else cur++;
  }
  if (cur > maxLine) maxLine = cur;

  const sym = text.length > 500 ? saCount(text.slice(0, 200000), /[[\]()!+]/g) / Math.min(len, 200000) : 0;
  const hexIdent = saCount(text, SA_RE.hexIdent);
  const hexEsc = saCount(text, SA_RE.hexEsc);
  return {
    len,
    lines,
    maxLine,
    entropy: saEntropy(text),
    hexIdent,
    hexEscPerKB: hexEsc / kb,
    evalCall: saCount(text, SA_RE.evalCall),
    funcCtor: saCount(text, SA_RE.funcCtor),
    atob: saCount(text, SA_RE.atob),
    fromCharCode: saCount(text, SA_RE.fromCharCode),
    packer: SA_RE.packer.test(text),
    jsfuck: len > 500 && sym > 0.9,
    decoderCalls: saCount(text, SA_RE.decoderCall),
    base64Long: saCount(text, SA_RE.base64Long),
    shortConcat: saCount(text, SA_RE.shortConcat),
    wasmB64: SA_RE.wasmB64.test(text),
    minerText: SA_RE.moneroAddr.test(text) || SA_RE.stratumHint.test(text) || (SA_RE.poolHost || saBuildPoolReNow()).test(text),
    joinEmpty: saCount(text, SA_RE.joinEmpty),
    unescape: saCount(text, SA_RE.unescape),
    tokens: SA_RE.tokens.test(text)
  };
}

// score -> level. "minified" is NOT suspicious by itself; obfuscation is only
// a risk factor (it counts for points only next to miner-like behaviour).
function saObfuscation(m) {
  const flags = [];
  let score = 0;
  if (m.packer) { flags.push('packer'); score += 4; }
  if (m.jsfuck) { flags.push('jsfuck-style'); score += 4; }
  if (m.hexIdent >= 15) { flags.push('hex-identifiers'); score += 3; }
  if (m.decoderCalls >= 8) { flags.push('string-array-decoder'); score += 3; }
  if (m.hexEscPerKB >= 15) { flags.push('escaped-strings'); score += 2; }
  if (m.evalCall + m.funcCtor > 0 && m.atob + m.fromCharCode > 0) { flags.push('runtime-decoded-code'); score += 3; }
  const level = score >= 6 ? 'heavy' : score >= 3 ? 'obfuscated'
    : (m.maxLine > 1500 && m.len > 3000 ? 'minified' : 'plain');
  return { score, level, flags };
}

// Tier 0 -> Tier 1 decision. Driven by what the script looks like, never by CPU.
// Rule: a script that hides a word MUST assemble it somehow, and every way of
// assembling leaves a trace here, so hiding cannot avoid the closer look.
function shouldEscalate(m, obf) {
  return obf.score >= 2 || m.tokens || m.base64Long > 0
    || m.shortConcat >= 1 || m.wasmB64 || m.minerText || m.joinEmpty > 0 || m.fromCharCode > 0 || m.atob > 0
    || m.unescape > 0 || m.evalCall > 0 || m.funcCtor > 0;
}

// ---------- small helpers ----------
function saB64ToString(str) {
  const bytes = typeof base64ToBytes === 'function' ? base64ToBytes(str, 400000) : null;
  if (!bytes) return null;
  let s = '';
  for (let i = 0; i < bytes.length; i += 8192) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
  return s;
}

function saIsFn(n) {
  return n && (n.type === 'FunctionDeclaration' || n.type === 'FunctionExpression' || n.type === 'ArrowFunctionExpression');
}

function saGetAcorn() {
  if (typeof acorn !== 'undefined') return acorn;
  if (typeof require === 'function') return require('./acorn.js');
  return null;
}

function saParse(text) {
  const ac = saGetAcorn();
  if (!ac) return { ast: null, error: 'parser missing' };
  const base = { ecmaVersion: 'latest', allowReturnOutsideFunction: true, allowHashBang: true, allowAwaitOutsideFunction: true };
  try {
    return { ast: ac.parse(text, Object.assign({ sourceType: 'script' }, base)) };
  } catch (e1) {
    try {
      return { ast: ac.parse(text, Object.assign({ sourceType: 'module' }, base)) };
    } catch (e2) {
      return { ast: null, error: String(e1 && e1.message || e1).slice(0, 80) };
    }
  }
}

// Iterative walk (obfuscated code can nest thousands of levels deep).
function saTraverse(root, visit) {
  const stack = [root];
  root.__p = null;
  root.__fn = null;
  let count = 0;
  while (stack.length) {
    const n = stack.pop();
    if (++count > SA_LIMITS.maxNodes) return false;
    visit(n);
    const fnForChildren = saIsFn(n) ? n : n.__fn;
    for (const k in n) {
      if (k === '__p' || k === '__fn') continue;
      const v = n[k];
      if (!v || typeof v !== 'object') continue;
      if (Array.isArray(v)) {
        for (let i = v.length - 1; i >= 0; i--) {
          const c = v[i];
          if (c && typeof c.type === 'string') { c.__p = n; c.__fn = fnForChildren; stack.push(c); }
        }
      } else if (typeof v.type === 'string') {
        v.__p = n; v.__fn = fnForChildren; stack.push(v);
      }
    }
  }
  return true;
}

// ---------- deobfuscation-lite: constant resolution ----------
const SA_STRING_METHODS = {
  toLowerCase: (s) => s.toLowerCase(),
  toUpperCase: (s) => s.toUpperCase(),
  trim: (s) => s.trim(),
  charAt: (s, i) => s.charAt(i),
  slice: (s, a, b) => s.slice(a, b),
  substring: (s, a, b) => s.substring(a, b),
  substr: (s, a, b) => s.substr(a, b),
  concat: (s, ...r) => s.concat(...r.map(String)),
  split: (s, sep) => s.split(sep),
  repeat: (s, n) => (n >= 0 && n * s.length < 100000 ? s.repeat(n) : SA_UNRES),
  replace: (s, a, b) => (typeof a === 'string' && typeof b === 'string' ? s.split(a).join(b) : SA_UNRES)
};

function saUnescape(s) {
  return s.replace(/%u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})/g, (_m, u, h) => String.fromCharCode(parseInt(u || h, 16)));
}

function saResolve(ctx, node, depth) {
  if (!node || depth > SA_LIMITS.maxResolveDepth) return SA_UNRES;
  if (ctx.memo.has(node)) return ctx.memo.get(node);
  ctx.memo.set(node, SA_UNRES); // cycle guard
  let v = SA_UNRES;
  const d = depth + 1;
  switch (node.type) {
    case 'Literal':
      if (!node.regex && (typeof node.value === 'string' || typeof node.value === 'number' || typeof node.value === 'boolean')) v = node.value;
      break;
    case 'TemplateLiteral': {
      let s = '';
      for (let i = 0; i < node.quasis.length; i++) {
        s += node.quasis[i].value.cooked;
        if (i < node.expressions.length) {
          const e = saResolve(ctx, node.expressions[i], d);
          if (e === SA_UNRES || typeof e === 'object') { s = SA_UNRES; break; }
          s += String(e);
        }
      }
      v = s;
      break;
    }
    case 'BinaryExpression': {
      const a = saResolve(ctx, node.left, d);
      const b = saResolve(ctx, node.right, d);
      if (a === SA_UNRES || b === SA_UNRES || typeof a === 'object' || typeof b === 'object') break;
      const op = node.operator;
      if (op === '+') v = a + b;
      else if (typeof a === 'number' && typeof b === 'number') {
        if (op === '-') v = a - b; else if (op === '*') v = a * b;
        else if (op === '/') v = a / b; else if (op === '%') v = a % b;
        else if (op === '|') v = a | b; else if (op === '&') v = a & b;
        else if (op === '^') v = a ^ b; else if (op === '<<') v = a << b;
        else if (op === '>>') v = a >> b; else if (op === '>>>') v = a >>> b;
      }
      break;
    }
    case 'UnaryExpression': {
      const a = saResolve(ctx, node.argument, d);
      if (a === SA_UNRES || typeof a === 'object') break;
      if (node.operator === '-' && typeof a === 'number') v = -a;
      else if (node.operator === '+' && typeof a === 'number') v = a;
      else if (node.operator === '!') v = !a;
      break;
    }
    case 'SequenceExpression':
      v = saResolve(ctx, node.expressions[node.expressions.length - 1], d);
      break;
    case 'ConditionalExpression': {
      const t = saResolve(ctx, node.test, d);
      if (t !== SA_UNRES && typeof t !== 'object') v = saResolve(ctx, t ? node.consequent : node.alternate, d);
      break;
    }
    case 'Identifier': {
      const init = ctx.consts.get(node.name);
      if (init) v = saResolve(ctx, init, d);
      break;
    }
    case 'ArrayExpression': {
      const arr = [];
      for (const el of node.elements) arr.push(el && el.type !== 'SpreadElement' ? saResolve(ctx, el, d) : SA_UNRES);
      v = arr;
      break;
    }
    case 'MemberExpression': {
      const obj = saResolve(ctx, node.object, d);
      if (obj === SA_UNRES || typeof obj !== 'object' && typeof obj !== 'string') break;
      const prop = node.computed ? saResolve(ctx, node.property, d) : node.property.name;
      if (prop === SA_UNRES) break;
      if (prop === 'length') v = obj.length;
      else if (typeof prop === 'number' && Number.isInteger(prop) && prop >= 0 && prop < obj.length) v = obj[prop];
      break;
    }
    case 'CallExpression':
      v = saResolveCall(ctx, node, d);
      break;
    default:
      break;
  }
  ctx.memo.set(node, v);
  return v;
}

function saResolveCall(ctx, node, d) {
  const callee = node.callee;
  const args = [];
  for (const a of node.arguments) {
    const r = a.type === 'SpreadElement' ? SA_UNRES : saResolve(ctx, a, d);
    args.push(r);
  }
  const path = saPath(ctx, callee, d);

  if (path === 'atob' && typeof args[0] === 'string') {
    const s = saB64ToString(args[0]);
    return s == null ? SA_UNRES : s;
  }
  if (path === 'unescape' && typeof args[0] === 'string') return saUnescape(args[0]);
  if (path === 'decodeURIComponent' && typeof args[0] === 'string') {
    try { return decodeURIComponent(args[0]); } catch (e) { return SA_UNRES; }
  }
  if ((path === 'String.fromCharCode' || path === 'String.fromCodePoint') && args.length && args.length < 5000
      && args.every((x) => typeof x === 'number' && x >= 0 && x <= 0x10ffff)) {
    try { return String[path.split('.')[1]](...args); } catch (e) { return SA_UNRES; }
  }
  if (callee.type !== 'MemberExpression') return SA_UNRES;
  const name = callee.computed ? saResolve(ctx, callee.property, d) : callee.property.name;
  if (typeof name !== 'string') return SA_UNRES;
  const obj = saResolve(ctx, callee.object, d);
  if (obj === SA_UNRES) return SA_UNRES;

  if (Array.isArray(obj)) {
    if (name === 'join') {
      const sep = args.length ? args[0] : ',';
      if (typeof sep !== 'string' && typeof sep !== 'number') return SA_UNRES;
      if (obj.some((x) => x === SA_UNRES || typeof x === 'object')) return SA_UNRES;
      return obj.join(sep);
    }
    if (name === 'reverse') return obj.slice().reverse();
    if (name === 'slice' && args.every((x) => typeof x === 'number')) return obj.slice(...args);
    if (name === 'concat') return args.every((x) => Array.isArray(x)) ? obj.concat(...args) : SA_UNRES;
    return SA_UNRES;
  }
  if (typeof obj === 'string') {
    const fn = SA_STRING_METHODS[name];
    if (!fn) return SA_UNRES;
    if (args.some((x) => x === SA_UNRES || typeof x === 'object')) return SA_UNRES;
    try { return fn(obj, ...args); } catch (e) { return SA_UNRES; }
  }
  return SA_UNRES;
}

// Dotted path of a member chain, resolving computed parts and simple aliases:
//   window["Web"+"Assembly"].instantiate   -> "WebAssembly.instantiate"
//   var w = WebAssembly; w.instantiate(..) -> "WebAssembly.instantiate"
function saPath(ctx, node, depth) {
  if (!node || depth > 60) return null;
  if (node.type === 'Identifier') {
    const init = ctx.consts.get(node.name);
    if (init && (init.type === 'Identifier' || init.type === 'MemberExpression')) {
      if (ctx.pathBusy.has(node.name)) return node.name;
      ctx.pathBusy.add(node.name);
      const p = saPath(ctx, init, depth + 1);
      ctx.pathBusy.delete(node.name);
      return p || node.name;
    }
    return node.name;
  }
  if (node.type === 'ThisExpression') return 'this';
  if (node.type === 'MemberExpression') {
    const base = saPath(ctx, node.object, depth + 1);
    if (base == null) return null;
    let prop;
    if (!node.computed) prop = node.property.name;
    else {
      const r = saResolve(ctx, node.property, depth + 1);
      if (typeof r !== 'string' && typeof r !== 'number') return null;
      prop = String(r);
    }
    return (base === 'window' || base === 'self' || base === 'globalThis') ? prop : base + '.' + prop;
  }
  return null;
}

// ---------- semantic rules data ----------
const SA_POOL_HOSTS = [
  'nanopool', 'minexmr', 'supportxmr', 'moneroocean', 'hashvault', 'xmrpool', '2miners', 'f2pool', 'minergate',
  'coinhive', 'coin-hive', 'cryptoloot', 'crypto-loot', 'webminepool', 'coinimp', 'jsecoin', 'minero.cc',
  'monerominer', 'herominers', 'dwarfpool', 'ppxxmr', 'c3pool', 'unmineable', 'zergpool', 'prohashing', 'miningpoolhub'
];
const SA_MONERO_ADDR = /(?:^|[^A-Za-z0-9])([48][0-9AB][1-9A-HJ-NP-Za-km-z]{93})(?![A-Za-z0-9])/;
const SA_STRATUM_V1 = ['mining.subscribe', 'mining.authorize', 'mining.submit', 'mining.notify', 'mining.set_difficulty'];
const SA_JOB_FIELDS = ['job_id', 'seed_hash', 'blob', 'target', 'nonce'];

function saHost(url) {
  const m = /^(?:wss?|https?|stratum\+tcp|stratum\+ssl):\/\/([^/:?#]+)/i.exec(url);
  return m ? m[1].toLowerCase() : '';
}

function saSnippet(s) {
  return String(s).replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 90);
}

function emptyFeatures() {
  return {
    scripts: 0, bytes: 0, tier1Scripts: 0, parseFailed: 0, tooLarge: 0,
    entropyMax: 0, hexIdent: 0, hexEscPerKBMax: 0, evalLike: 0, opaqueEval: 0, decoderCalls: 0,
    packer: 0, jsfuck: 0, stringArray: 0, dynGlobalAccess: 0, embeddedWasm: 0,
    obfuscatedScripts: 0, obfScoreMax: 0,
    wasmApi: 0, workers: 0, blobWorkers: 0, workerPool: 0, workerInLoop: 0, hwConcurrency: 0,
    websockets: 0, wsThirdParty: 0, wsDynamic: 0,
    stratumV1: 0, jobFields: 0, xmrStratum: 0, moneroAddr: 0, poolHosts: 0,
    concealedSigs: 0, decodedLayers: 0, bitwiseFnMax: 0, rotIdiomMax: 0,
    wasmModules: 0, wasmKernelScoreMax: 0, wasmMinerName: 0
  };
}
const SA_FEATURE_KEYS = Object.keys(emptyFeatures());
const SA_MAX_KEYS = new Set(['entropyMax', 'hexEscPerKBMax', 'obfScoreMax', 'bitwiseFnMax', 'rotIdiomMax', 'wasmKernelScoreMax']);

function mergeFeatures(target, extra) {
  for (const k of SA_FEATURE_KEYS) {
    if (SA_MAX_KEYS.has(k)) target[k] = Math.max(target[k] || 0, extra[k] || 0);
    else target[k] = (target[k] || 0) + (extra[k] || 0);
  }
  return target;
}

// Fixed-order numeric vector: the interface Layer 5 (feature fusion) will read.
function featureVector(f) {
  return SA_FEATURE_KEYS.map((k) => Number(f[k]) || 0);
}

// ---------- the analyzer ----------
// opts: { label, pageHost, force, depth, rawKeywords:Set, matchText(text)->[{keyword,weight,snippet}], via }
function analyzeScript(text, opts) {
  opts = opts || {};
  const started = Date.now();
  text = String(text || '');
  const depth = opts.depth || 0;
  const label = opts.label || 'script';
  const features = emptyFeatures();
  const findings = [];
  const wasm = [];
  const result = { label, tier: 0, parse: 'skipped', obf: null, features, findings, wasm, metrics: null, ms: 0 };

  const m = opts.pre ? opts.pre.m : saMetrics(text);
  const obf = opts.pre ? opts.pre.obf : saObfuscation(m);
  result.metrics = m;
  result.obf = obf;

  features.scripts = 1;
  features.bytes = m.len;
  features.entropyMax = m.entropy;
  features.hexIdent = m.hexIdent;
  features.hexEscPerKBMax = m.hexEscPerKB;
  features.evalLike = m.evalCall + m.funcCtor;
  features.decoderCalls = m.decoderCalls;
  features.packer = m.packer ? 1 : 0;
  features.jsfuck = m.jsfuck ? 1 : 0;
  features.obfuscatedScripts = obf.score >= 3 ? 1 : 0;
  features.obfScoreMax = obf.score;

  // Tier 2 on WASM embedded as base64 is cheap and independent of parsing.
  if (typeof findEmbeddedWasm === 'function' && (m.wasmB64 || m.base64Long > 0)) {
    for (const bytes of findEmbeddedWasm(text, 3)) {
      const r = inspectWasm(bytes);
      features.embeddedWasm++;
      saAddWasm(result, r, label + ' (embedded WebAssembly)');
    }
  }

  if (!opts.force && !shouldEscalate(m, obf)) {
    result.ms = Date.now() - started;
    return result;
  }
  if (opts.noTier1) { // needs a closer look but the time budget is used up
    result.deferred = true;
    result.ms = Date.now() - started;
    return result;
  }

  result.tier = 1;
  features.tier1Scripts = 1;
  if (text.length > SA_LIMITS.maxParseChars
      || (text.length > SA_LIMITS.softParseChars && obf.score < 3 && !opts.manual)) {
    features.tooLarge = 1;
    result.parse = 'too-large';
    result.ms = Date.now() - started;
    return result;
  }

  const parsed = saParse(text);
  if (!parsed.ast) {
    features.parseFailed = 1;
    result.parse = 'failed';
    // Unparseable AND obfuscated is itself informative; the text-level
    // signature scan (Tier 0, done by the caller) still applies.
    result.ms = Date.now() - started;
    return result;
  }
  result.parse = 'ok';

  saRunTier1(parsed.ast, text, result, opts, depth);
  result.ms = Date.now() - started;
  return result;
}

function saAddWasm(result, r, label) {
  result.features.wasmModules++;
  result.features.wasmKernelScoreMax = Math.max(result.features.wasmKernelScoreMax, r.kernelScore);
  if (r.minerNames.length) result.features.wasmMinerName++;
  result.wasm.push(Object.assign({ label }, r));
  if (r.weight >= 1) {
    const label2 = r.level === 'miner-name' ? 'WebAssembly with mining-algorithm names'
      : r.level === 'hash-kernel' ? 'WebAssembly that looks like a hash/mining loop'
        : 'WebAssembly with hash-like code';
    result.findings.push({
      id: 'wasm-' + r.level, category: 'wasm', weight: r.weight, label: label2,
      evidence: saSnippet(r.reasons.join('; ')), via: 'binary', script: label
    });
  }
}

function saRunTier1(ast, text, result, opts, depth) {
  const f = result.features;
  const label = result.label;
  const ctx = { memo: new Map(), consts: new Map(), pathBusy: new Set() };

  // ---- collect ----
  const declarators = [];
  const assignments = [];
  const updates = [];
  const params = [];
  const calls = [];
  const members = [];
  const exprs = [];
  const bitFns = new Map();
  const arrays = [];
  const literalStrings = [];

  const complete = saTraverse(ast, (n) => {
    switch (n.type) {
      case 'VariableDeclarator': declarators.push(n); break;
      case 'AssignmentExpression': assignments.push(n);
        if (['^=', '<<=', '>>=', '>>>=', '|=', '&='].includes(n.operator) && n.__fn) {
          const e = bitFns.get(n.__fn) || { bit: 0, rot: 0 }; e.bit++; bitFns.set(n.__fn, e);
        }
        break;
      case 'UpdateExpression': updates.push(n); break;
      case 'CallExpression': case 'NewExpression': calls.push(n); exprs.push(n); break;
      case 'MemberExpression': members.push(n); exprs.push(n); break;
      case 'TemplateLiteral': exprs.push(n); break;
      case 'ArrayExpression': arrays.push(n); break;
      case 'BinaryExpression': {
        exprs.push(n);
        if (['^', '<<', '>>', '>>>', '|', '&'].includes(n.operator) && n.__fn) {
          const e = bitFns.get(n.__fn) || { bit: 0, rot: 0 };
          e.bit++;
          if (n.operator === '|' && n.left.type === 'BinaryExpression' && n.right.type === 'BinaryExpression'
              && ['<<', '>>>', '>>'].includes(n.left.operator) && ['<<', '>>>', '>>'].includes(n.right.operator)) e.rot++;
          bitFns.set(n.__fn, e);
        }
        break;
      }
      case 'FunctionDeclaration': case 'FunctionExpression': case 'ArrowFunctionExpression':
        for (const p of n.params) if (p.type === 'Identifier') params.push(p.name);
        if (n.type === 'FunctionDeclaration' && n.id) params.push(n.id.name);
        break;
      case 'Literal': if (typeof n.value === 'string') literalStrings.push(n); break;
      default: break;
    }
  });
  if (!complete) f.tooLarge = 1;

  // ---- constants (variables set once and never changed) ----
  const declCount = new Map();
  const declInit = new Map();
  const assignCount = new Map();
  const assignRight = new Map();
  for (const d of declarators) {
    if (d.id.type !== 'Identifier') continue;
    declCount.set(d.id.name, (declCount.get(d.id.name) || 0) + 1);
    if (d.init) declInit.set(d.id.name, d.init);
  }
  for (const p of params) declCount.set(p, (declCount.get(p) || 0) + 1);
  for (const a of assignments) {
    if (a.left.type !== 'Identifier') continue;
    assignCount.set(a.left.name, (assignCount.get(a.left.name) || 0) + 1);
    if (a.operator === '=') assignRight.set(a.left.name, a.right);
  }
  for (const u of updates) {
    if (u.argument.type === 'Identifier') assignCount.set(u.argument.name, (assignCount.get(u.argument.name) || 0) + 2);
  }
  for (const [name, c] of declCount) {
    if (c !== 1) continue;
    const ac = assignCount.get(name) || 0;
    if (declInit.has(name) && ac === 0) ctx.consts.set(name, declInit.get(name));
    else if (!declInit.has(name) && ac === 1 && assignRight.has(name)) ctx.consts.set(name, assignRight.get(name));
  }

  // ---- resolved string pool (what the code builds, not just what it spells) ----
  const pool = []; // { s, via }
  const poolSeen = new Set();
  function addPool(s, via) {
    if (typeof s !== 'string' || !s || s.length > 5000 || pool.length >= SA_LIMITS.maxPoolStrings) return;
    const key = via + '\u0000' + s;
    if (poolSeen.has(key)) return;
    poolSeen.add(key);
    pool.push({ s, via });
  }
  for (const n of literalStrings) addPool(n.value, 'literal');
  for (const n of exprs) {
    if (n.type === 'MemberExpression' && !n.computed) continue;
    const v = saResolve(ctx, n, 0);
    if (typeof v === 'string' && v) {
      const parent = n.__p;
      if (parent && ctx.memo.get(parent) !== undefined && typeof ctx.memo.get(parent) === 'string') continue; // not maximal
      addPool(v, 'folded');
    }
  }

  // property / key names seen in code (JSON-RPC field names live here)
  const names = new Set();
  for (const n of members) if (!n.computed && n.property.name) names.add(n.property.name.toLowerCase());
  for (const p of pool) if (p.s.length <= 40) names.add(p.s.toLowerCase());

  // ---- rules over calls ----
  const decodedSources = [];
  let workerNodes = 0;
  const hwNodes = [];
  const workerFns = new Set();
  const loopCall = /(?:^|\.)(?:map|forEach|from|fill)$/;
  function inLoop(n) {
    for (let p = n.__p; p; p = p.__p) {
      if (['ForStatement', 'WhileStatement', 'DoWhileStatement', 'ForInStatement', 'ForOfStatement'].includes(p.type)) return true;
      if (p.type === 'CallExpression') {
        const cp = saPath(ctx, p.callee, 0);
        if (cp && loopCall.test(cp)) return true;
      }
      if (saIsFn(p) && p.type === 'FunctionDeclaration') return false;
    }
    return false;
  }
  const wsHostsThird = [];

  for (const n of calls) {
    const cp = saPath(ctx, n.callee, 0);
    if (!cp) continue;
    const arg0 = n.arguments[0];
    const v0 = arg0 && arg0.type !== 'SpreadElement' ? saResolve(ctx, arg0, 0) : SA_UNRES;

    if (cp === 'Worker' || cp === 'SharedWorker') {
      f.workers++; workerNodes++; if (n.__fn) workerFns.add(n.__fn); else workerFns.add(ast);
      if (inLoop(n)) f.workerInLoop++;
      if (arg0 && arg0.type === 'CallExpression' && saPath(ctx, arg0.callee, 0) === 'URL.createObjectURL') f.blobWorkers++;
      else if (typeof v0 === 'string' && /^blob:|^data:/i.test(v0)) f.blobWorkers++;
    } else if (cp === 'WebSocket') {
      f.websockets++;
      if (typeof v0 === 'string') {
        const host = saHost(v0);
        if (host && host !== (opts.pageHost || '').toLowerCase()) { f.wsThirdParty++; wsHostsThird.push(host); }
        if (host && SA_POOL_HOSTS.some((h) => host.includes(h))) f.poolHosts++;
      } else f.wsDynamic++;
    } else if (/^WebAssembly\.(?:instantiate|compile|instantiateStreaming|compileStreaming|Module|Instance)$/.test(cp)) {
      f.wasmApi++;
    } else if (cp === 'eval') {
      if (typeof v0 === 'string') decodedSources.push({ via: 'eval', text: v0 });
      else f.opaqueEval++;
    } else if (cp === 'Function') {
      const last = n.arguments[n.arguments.length - 1];
      const lv = last && last.type !== 'SpreadElement' ? saResolve(ctx, last, 0) : SA_UNRES;
      if (typeof lv === 'string') decodedSources.push({ via: 'Function', text: lv }); else f.opaqueEval++;
    } else if ((cp === 'setTimeout' || cp === 'setInterval') && typeof v0 === 'string') {
      decodedSources.push({ via: cp, text: v0 });
    } else if (cp === 'Blob' && arg0 && arg0.type === 'ArrayExpression') {
      const parts = saResolve(ctx, arg0, 0);
      if (Array.isArray(parts) && parts.every((x) => typeof x === 'string') && parts.length) decodedSources.push({ via: 'Blob', text: parts.join('') });
    } else if (cp === 'document.write' || cp === 'document.writeln') {
      if (typeof v0 === 'string') {
        const re = /<script[^>]*>([\s\S]*?)<\/script>/gi;
        let mm;
        while ((mm = re.exec(v0))) decodedSources.push({ via: 'document.write', text: mm[1] });
      }
    }
  }

  // hardwareConcurrency used next to Worker creation = pool sized to the CPU
  for (const n of members) {
    const p = saPath(ctx, n, 0);
    if (p === 'navigator.hardwareConcurrency') { f.hwConcurrency++; hwNodes.push(n); }
    if (n.computed) {
      const pr = saResolve(ctx, n.property, 0);
      if (typeof pr !== 'string' && typeof pr !== 'number') {
        const base = saPath(ctx, n.object, 0);
        if (base === 'window' || base === 'self' || base === 'globalThis') f.dynGlobalAccess++;
        // WebAssembly[<something unreadable>](...): the object is visible even if the method name is hidden
        else if (base === 'WebAssembly') f.wasmApi++;
      }
    }
  }
  if (f.hwConcurrency && f.workers && (f.workerInLoop || hwNodes.some((h) => workerFns.has(h.__fn || ast)))) f.workerPool = 1;

  // string table (obfuscator.io style): a big array of strings that is read back as table[i - OFFSET].
  // A plain big array (month names, keyword lists) is NOT counted, only one with that accessor.
  const offsetAccessed = new Set();
  for (const n of members) {
    if (n.computed && n.object.type === 'Identifier' && n.property.type === 'BinaryExpression'
        && n.property.operator === '-' && n.property.right.type === 'Literal' && typeof n.property.right.value === 'number') {
      offsetAccessed.add(n.object.name);
    }
  }
  for (const d of declarators) {
    if (d.id.type !== 'Identifier' || !d.init || d.init.type !== 'ArrayExpression') continue;
    const els = d.init.elements;
    if (els.length < 15 || !offsetAccessed.has(d.id.name)) continue;
    const strs = els.filter((e) => e && e.type === 'Literal' && typeof e.value === 'string').length;
    if (strs / els.length >= 0.9) { f.stringArray++; break; }
  }

  // protocol / address evidence in the string pool
  const poolStrings = pool.map((p) => p.s);
  f.stratumV1 = SA_STRATUM_V1.filter((s) => names.has(s)).length;
  f.jobFields = SA_JOB_FIELDS.filter((s) => names.has(s)).length;
  const xmrStratum = names.has('login') && names.has('submit') && names.has('job') && (names.has('jsonrpc') || names.has('keepalived'));
  f.xmrStratum = xmrStratum ? 1 : 0;
  let walletEvidence = '';
  for (const s of poolStrings) {
    if (s.length >= 95 && s.length < 400) {
      const mm = SA_MONERO_ADDR.exec(s);
      if (mm) { f.moneroAddr++; walletEvidence = mm[1].slice(0, 8) + '…' + mm[1].slice(-4); }
    }
  }
  let poolEvidence = '';
  for (const s of poolStrings) {
    if (s.length > 4 && s.length < 200 && s.indexOf('.') > 0) {
      const low = s.toLowerCase();
      const hit = SA_POOL_HOSTS.find((h) => low.includes(h));
      if (hit) { f.poolHosts++; if (!poolEvidence) poolEvidence = saSnippet(s); }
    }
  }

  // crypto-like bitwise code (hash-loop shape)
  for (const e of bitFns.values()) {
    f.bitwiseFnMax = Math.max(f.bitwiseFnMax, e.bit);
    f.rotIdiomMax = Math.max(f.rotIdiomMax, e.rot);
  }

  // ---- signatures against what the code builds (finds concealed words) ----
  const concealed = new Map(); // keyword -> {weight, snippet, via}
  const matcher = opts.matchText;
  const raw = opts.rawKeywords || new Set();
  function probe(textToScan, via) {
    if (!matcher) return;
    for (const h of matcher(textToScan)) {
      if (!raw.has(h.keyword) && !concealed.has(h.keyword)) concealed.set(h.keyword, { weight: h.weight, snippet: h.snippet, via });
    }
  }
  for (const p of pool) if (p.via === 'folded') probe(p.s, 'built from pieces');
  // call paths such as miner["st"+"art"]() or WebAssembly via an alias
  for (const n of calls) {
    const cp = saPath(ctx, n.callee, 0);
    if (cp && cp.indexOf('.') > 0) probe(cp + '(', 'computed/aliased call');
  }
  // base64 strings that are not passed to atob() right there
  let probes = 0;
  for (const p of pool) {
    if (probes >= SA_LIMITS.maxBase64Probes) break;
    if (p.via === 'literal' && p.s.length >= 8 && p.s.length <= 400 && /^[A-Za-z0-9+/]+={0,2}$/.test(p.s)) {
      probes++;
      const dec = saB64ToString(p.s);
      if (dec && /^[\x20-\x7e]+$/.test(dec)) probe(dec, 'base64 text');
    }
  }
  for (const [kw, c] of concealed) {
    if (c.weight < 2) continue; // weak words are not worth flagging when hidden
    f.concealedSigs++;
    result.findings.push({
      id: 'concealed-signature', category: 'signature', weight: c.weight >= 4 ? 4 : 2,
      label: 'hidden word: ' + kw, evidence: saSnippet(c.snippet), via: c.via, script: label
    });
  }

  // ---- decoded layers (eval / Function / Blob / document.write payloads) ----
  if (depth < SA_LIMITS.maxDecodeDepth) {
    for (const d of decodedSources.slice(0, 8)) {
      if (!d.text || d.text.length > SA_LIMITS.maxDecodedChars) continue;
      f.decodedLayers++;
      const sub = analyzeScript(d.text, Object.assign({}, opts, {
        label: label + ' > ' + d.via, depth: depth + 1, force: true, rawKeywords: raw
      }));
      // decoded text gets the full text-level signature scan too
      if (matcher) {
        for (const h of matcher(d.text)) {
          if (!raw.has(h.keyword)) {
            if (h.weight >= 2) {
              f.concealedSigs++;
              result.findings.push({
                id: 'concealed-signature', category: 'signature', weight: h.weight >= 4 ? 4 : 2,
                label: 'hidden word: ' + h.keyword, evidence: saSnippet(h.snippet), via: 'decoded from ' + d.via, script: label
              });
            }
          }
        }
      }
      mergeFeatures(f, sub.features);
      f.tier1Scripts = 1;
      for (const x of sub.findings) result.findings.push(x);
      for (const w of sub.wasm) result.wasm.push(w);
    }
  }

  // ---- semantic findings ----
  const A = f.wasmApi > 0;
  const B = f.workers > 0;
  const C = f.websockets > 0 && (f.wsThirdParty > 0 || f.wsDynamic > 0);
  const D = f.workerPool > 0;
  const E = f.jobFields >= 2 || f.xmrStratum > 0 || f.stratumV1 >= 2;

  if (f.moneroAddr > 0) {
    result.findings.push({ id: 'monero-address', category: 'semantic', weight: 4,
      label: 'Monero wallet address in the code', evidence: walletEvidence, via: 'string', script: label });
  }
  if (f.poolHosts > 0) {
    const inSocket = f.wsThirdParty > 0 && wsHostsThird.some((h) => SA_POOL_HOSTS.some((p) => h.includes(p)));
    result.findings.push({ id: 'pool-host', category: 'semantic', weight: inSocket ? 4 : 2,
      label: 'mining pool address', evidence: poolEvidence || wsHostsThird.join(', '), via: inSocket ? 'WebSocket target' : 'string', script: label });
  }
  if (f.stratumV1 >= 2) {
    result.findings.push({ id: 'stratum-v1', category: 'semantic', weight: 4,
      label: 'mining protocol messages (Stratum)', evidence: SA_STRATUM_V1.filter((s) => names.has(s)).join(', '), via: 'string', script: label });
  } else if (f.xmrStratum && f.jobFields >= 2) {
    result.findings.push({ id: 'stratum-json', category: 'semantic', weight: 4,
      label: 'mining protocol messages (login/submit/job)', evidence: 'job fields: ' + SA_JOB_FIELDS.filter((s) => names.has(s)).join(', '), via: 'string', script: label });
  } else if (f.xmrStratum) {
    result.findings.push({ id: 'stratum-json-weak', category: 'semantic', weight: 2,
      label: 'login/submit/job message pattern', evidence: 'JSON-RPC style names', via: 'string', script: label });
  }
  if (A && B && C && (D || E)) {
    result.findings.push({ id: 'miner-shape', category: 'semantic', weight: 4,
      label: 'miner-shaped script (WebAssembly + Worker + remote socket)',
      evidence: 'WASM calls ' + f.wasmApi + ', workers ' + f.workers + ', sockets ' + f.websockets + (D ? ', pool sized to CPU cores' : '') + (E ? ', pool-protocol names' : ''),
      via: 'code structure', script: label });
  } else if ((A && B && C) || (C && D && E) || (D && A && E)) {
    result.findings.push({ id: 'miner-shape-partial', category: 'semantic', weight: 2,
      label: 'script combines WebAssembly, workers and a remote socket',
      evidence: 'WASM ' + f.wasmApi + ', workers ' + f.workers + ', sockets ' + f.websockets, via: 'code structure', script: label });
  } else if (D) {
    result.findings.push({ id: 'worker-pool', category: 'semantic', weight: 1,
      label: 'worker pool sized to CPU cores', evidence: 'hardwareConcurrency drives Worker creation', via: 'code structure', script: label });
  }
  if (f.bitwiseFnMax >= 80 && f.rotIdiomMax >= 4) {
    result.findings.push({ id: 'bitwise-kernel', category: 'semantic', weight: 1,
      label: 'crypto-like bitwise code', evidence: f.bitwiseFnMax + ' bit operations and ' + f.rotIdiomMax + ' rotations in one function', via: 'code structure', script: label });
  }

  // obfuscation is a risk factor: weak alone, "possible" when it sits next to
  // the APIs a miner needs or an eval of something unreadable
  const dynamicApis = A || B || f.websockets > 0 || f.opaqueEval > 0;
  const obf = result.obf;
  let obfScore = obf.score + (f.stringArray ? 3 : 0) + (f.dynGlobalAccess >= 3 ? 2 : 0) + (f.opaqueEval ? 1 : 0);
  const flags = obf.flags.slice();
  if (f.stringArray) flags.push('string-table');
  if (f.dynGlobalAccess >= 3) flags.push('computed-global-access');
  if (f.opaqueEval) flags.push('unreadable-eval');
  if (f.decodedLayers) flags.push('decoded ' + f.decodedLayers + ' hidden layer' + (f.decodedLayers > 1 ? 's' : ''));
  obf.score = obfScore; obf.flags = flags;
  obf.level = obfScore >= 6 ? 'heavy' : obfScore >= 3 ? 'obfuscated' : obf.level;
  f.obfuscatedScripts = obfScore >= 3 ? 1 : 0;
  f.obfScoreMax = Math.max(f.obfScoreMax, obfScore);
  if (obfScore >= 3) {
    result.findings.push({ id: 'obfuscated', category: 'obfuscation', weight: dynamicApis || concealed.size ? 2 : 1,
      label: 'obfuscated code (' + flags.slice(0, 3).join(', ') + ')',
      evidence: 'obfuscation score ' + obfScore, via: 'code analysis', script: label });
  }
}

if (typeof module !== 'undefined') {
  module.exports = {
    SA_LIMITS, SA_FEATURE_KEYS, emptyFeatures, mergeFeatures, featureVector,
    saMetrics, saObfuscation, shouldEscalate, analyzeScript
  };
}
