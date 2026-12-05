// Layer 1: static JavaScript scanner (signature based).
// Everything here is a pure function (text in, result out) with no Chrome
// APIs, so it can be unit tested in Node and reused by the background worker.

const LAYER1_LIMITS = {
  maxChars: 8000000,       // safety ceiling per source. Far above real scripts, so padding a
                           // miner behind hundreds of KB of filler no longer hides it.
  maxExternalBytes: 2000000, // download at most this much of one script file (more = reported, not ignored)
  maxExternalFiles: 24,    // script files read per batch
  maxExternalPerPage: 120, // script files read per page, in total
  maxUrlsTracked: 300,     // script addresses remembered per page
  tier1BudgetMs: 3000,     // AST analysis time allowed per page (most urgent scripts first)
  fetchTimeoutMs: 6000,
  snippetRadius: 24,
  maxWhere: 3              // places remembered per found keyword
};

// ---------- matching ----------
const patternCache = new Map();

function escapeRegex(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Whole-word matching: "worker" matches "new Worker(" but not "coworker".
function buildPattern(keyword) {
  if (patternCache.has(keyword)) return patternCache.get(keyword);
  const start = /^\w/.test(keyword) ? '\\b' : '';
  const end = /\w$/.test(keyword) ? '\\b' : '';
  const pattern = new RegExp(start + escapeRegex(keyword) + end, 'i');
  patternCache.set(keyword, pattern);
  return pattern;
}

function levelOfWeight(weight) {
  if (weight >= 4) return 'strong';
  if (weight >= 2) return 'possible';
  return 'weak';
}

// Short, safe-to-display piece of text around a match.
function makeSnippet(text, index, length) {
  const r = LAYER1_LIMITS.snippetRadius;
  const raw = text.slice(Math.max(0, index - r), index + length + r);
  // the control characters in this pattern are intentional: they are stripped from page text
  // eslint-disable-next-line no-control-regex
  return raw.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 90);
}

// ---------- signature list (built-in + the user's changes) ----------
function sanitizeCustomSignatures(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  const seen = new Set();
  for (const item of list) {
    if (!item || typeof item.keyword !== 'string') continue;
    const keyword = item.keyword.trim().toLowerCase();
    if (keyword.length < 3 || keyword.length > 60 || seen.has(keyword)) continue;
    const weight = [1, 2, 4].includes(Number(item.weight)) ? Number(item.weight) : 2;
    seen.add(keyword);
    out.push({ keyword, weight, custom: true, note: 'Added by you.' });
    if (out.length >= 30) break;
  }
  return out;
}

function activeSignatures(base, settings) {
  const off = new Set((settings && settings.disabledKeywords) || []);
  const custom = sanitizeCustomSignatures(settings && settings.customSignatures);
  return base.concat(custom).filter((sig) => !off.has(sig.keyword));
}

// ---------- scanning ----------
// source = { label, kind: 'inline' | 'url' | 'external', text }
function scanSource(source, signatures) {
  const text = String((source && source.text) || '').slice(0, LAYER1_LIMITS.maxChars);
  const found = [];
  if (!text) return found;
  for (const sig of signatures) {
    const match = buildPattern(sig.keyword).exec(text);
    if (match) {
      found.push({
        keyword: sig.keyword,
        weight: sig.weight,
        label: source.label,
        kind: source.kind,
        snippet: makeSnippet(text, match.index, match[0].length)
      });
    }
  }
  return found;
}

// Returns { keyword: { keyword, weight, where: [{label, kind, snippet}] } }
function scanSources(sources, signatures) {
  const map = {};
  for (const source of sources) {
    for (const hit of scanSource(source, signatures)) {
      if (!map[hit.keyword]) map[hit.keyword] = { keyword: hit.keyword, weight: hit.weight, where: [] };
      const entry = map[hit.keyword];
      if (entry.where.length < LAYER1_LIMITS.maxWhere) {
        entry.where.push({ label: hit.label, kind: hit.kind, snippet: hit.snippet });
      }
    }
  }
  return map;
}

// Adds the hits in "extra" into "target" (used when more scripts arrive).
function mergeHitMaps(target, extra) {
  for (const [keyword, entry] of Object.entries(extra)) {
    if (!target[keyword]) {
      target[keyword] = { keyword, weight: entry.weight, where: entry.where.slice() };
      continue;
    }
    for (const place of entry.where) {
      const dupe = target[keyword].where.some((w) => w.label === place.label && w.kind === place.kind);
      if (!dupe && target[keyword].where.length < LAYER1_LIMITS.maxWhere) target[keyword].where.push(place);
    }
  }
  return target;
}

// ---------- deeper analysis (Tier 0 on everything, Tier 1 / Tier 2 when warranted) ----------
// In the browser worker the helpers are globals (importScripts); in Node they are required.
function l1Static() {
  if (typeof analyzeScript === 'function') {
    return { analyzeScript, saMetrics, saObfuscation, emptyFeatures, mergeFeatures, featureVector };
  }
  if (typeof require === 'function') return require('./static_analysis.js');
  return null;
}

const OBF_RANK = { plain: 0, minified: 0, obfuscated: 1, heavy: 2 };

function findingsToHitMap(findings) {
  const map = {};
  for (const f of findings) {
    const where = { label: f.script, kind: 'code', snippet: (f.evidence ? f.evidence + ' ' : '') + '[' + f.via + ']' };
    if (!map[f.label]) map[f.label] = { keyword: f.label, weight: f.weight, where: [where], category: f.category };
    else {
      const e = map[f.label];
      e.weight = Math.max(e.weight, f.weight);
      if (e.where.length < LAYER1_LIMITS.maxWhere) e.where.push(where);
    }
  }
  return map;
}

// Reads a set of sources. Returns { map, features, obfuscation, findings, wasm, tier1Ms, deferred }.
//  ctx: { pageHost, deep (analyze EVERY script closely, e.g. CPU is busy), manual, budgetMs }
// Order of work: Tier 0 text scan of every byte of every source; then the scripts that
// look the most suspicious get the AST treatment first, until the time budget is used.
function analyzeSources(sources, signatures, ctx) {
  ctx = ctx || {};
  const S = l1Static();
  const out = {
    map: {}, features: S ? S.emptyFeatures() : {}, obfuscation: { level: 'plain', score: 0, flags: [], scripts: 0 },
    findings: [], wasm: [], tier1Ms: 0, tier1Scripts: 0, deferred: 0
  };
  const rawByLabel = new Map();
  for (const source of sources) {
    const hits = scanSource(source, signatures);
    rawByLabel.set(source, hits);
    for (const hit of hits) {
      if (!out.map[hit.keyword]) out.map[hit.keyword] = { keyword: hit.keyword, weight: hit.weight, where: [] };
      const entry = out.map[hit.keyword];
      if (entry.where.length < LAYER1_LIMITS.maxWhere) entry.where.push({ label: hit.label, kind: hit.kind, snippet: hit.snippet });
    }
  }
  if (!S) return out;

  const prepared = [];
  for (const src of sources) {
    if (src.kind === 'url') continue;
    const text = String(src.text || '').slice(0, LAYER1_LIMITS.maxChars);
    if (!text) continue;
    const m = S.saMetrics(text);
    const obf = S.saObfuscation(m);
    const third = ctx.pageHost ? isThirdParty(src.label, ctx.pageHost) : false;
    prepared.push({ src, text, m, obf, prio: obf.score * 10 + (m.tokens ? 3 : 0) + (third ? 2 : 0) });
  }
  prepared.sort((a, b) => b.prio - a.prio);

  const budget = ctx.budgetMs == null ? LAYER1_LIMITS.tier1BudgetMs : ctx.budgetMs;
  let spent = 0;
  for (const p of prepared) {
    const allowed = ctx.manual || spent < budget;
    const rawKeywords = new Set(rawByLabel.get(p.src).map((h) => h.keyword));
    const r = S.analyzeScript(p.text, {
      label: p.src.label,
      pageHost: ctx.pageHost,
      force: !!ctx.deep && allowed,
      noTier1: !allowed,
      pre: { m: p.m, obf: p.obf },
      rawKeywords,
      matchText: (t) => scanSource({ text: t, label: p.src.label, kind: p.src.kind }, signatures)
    });
    if (r.deferred) out.deferred++;
    if (r.tier >= 1) { spent += r.ms; out.tier1Scripts++; }
    S.mergeFeatures(out.features, r.features);
    for (const f of r.findings) out.findings.push(f);
    for (const w of r.wasm) out.wasm.push(w);
    const level = r.obf.level;
    if (OBF_RANK[level] > OBF_RANK[out.obfuscation.level]) out.obfuscation.level = level;
    if (r.obf.score >= 3) {
      out.obfuscation.scripts++;
      out.obfuscation.score = Math.max(out.obfuscation.score, r.obf.score);
      for (const fl of r.obf.flags) if (!out.obfuscation.flags.includes(fl) && out.obfuscation.flags.length < 8) out.obfuscation.flags.push(fl);
    }
  }
  out.tier1Ms = spent;
  mergeHitMaps(out.map, findingsToHitMap(out.findings));
  return out;
}

// Folds one batch of analysis into a tab's layer-1 state.
function absorbAnalysis(l1, out) {
  const S = l1Static();
  mergeHitMaps(l1.hitMap, out.map);
  if (S) S.mergeFeatures(l1.features, out.features);
  l1.tier1Ms += out.tier1Ms;
  l1.tier1Scripts += out.tier1Scripts;
  l1.tier1Deferred = out.deferred;
  for (const f of out.findings) if (l1.findings.length < 60) l1.findings.push(f);
  for (const w of out.wasm) {
    if (l1.wasmModules.length < 8) {
      l1.wasmModules.push({ label: w.label, size: w.size, level: w.level, kernelScore: w.kernelScore, reasons: w.reasons.slice(0, 4), minerNames: w.minerNames });
    }
  }
  if (OBF_RANK[out.obfuscation.level] > OBF_RANK[l1.obfuscation.level]) l1.obfuscation.level = out.obfuscation.level;
  l1.obfuscation.scripts += out.obfuscation.scripts;
  l1.obfuscation.score = Math.max(l1.obfuscation.score, out.obfuscation.score);
  for (const fl of out.obfuscation.flags) if (!l1.obfuscation.flags.includes(fl) && l1.obfuscation.flags.length < 8) l1.obfuscation.flags.push(fl);
  return l1;
}

// Tier 2 for a .wasm file fetched by the page. bytes: Uint8Array
function wasmToFindings(bytes, label) {
  const W = (typeof inspectWasm === 'function') ? { inspectWasm } : (typeof require === 'function' ? require('./wasm_inspect.js') : null);
  if (!W) return { map: {}, features: null, wasm: null, findings: [] };
  const r = W.inspectWasm(bytes);
  const findings = [];
  if (r.valid && r.weight >= 1) {
    const text = r.level === 'miner-name' ? 'WebAssembly with mining-algorithm names'
      : r.level === 'hash-kernel' ? 'WebAssembly that looks like a hash/mining loop' : 'WebAssembly with hash-like code';
    findings.push({ id: 'wasm-' + r.level, category: 'wasm', weight: r.weight, label: text,
      evidence: r.reasons.join('; ').slice(0, 90), via: 'binary', script: label });
  }
  return { map: findingsToHitMap(findings), wasm: Object.assign({ label }, r), findings };
}

// ---------- scoring ----------
// Points added to the 0-100 suspicion score.
//  - any strong sign: 15 base + 7 per strong + 3 per possible + weak (max 2)
//  - only possible signs: small nudge, never more than 12
//  - weak words alone: 0
function layer1Points(level, strongN, possibleN, weakCounted) {
  if (level === 'strong') return Math.min(50, 15 + 7 * strongN + 3 * possibleN + weakCounted);
  if (level === 'possible') return Math.min(12, 4 * possibleN + weakCounted);
  return 0;
}

function summarize(hitMap) {
  const hits = Object.values(hitMap).sort((a, b) => b.weight - a.weight || a.keyword.localeCompare(b.keyword));
  const strong = hits.filter((h) => levelOfWeight(h.weight) === 'strong');
  const possible = hits.filter((h) => levelOfWeight(h.weight) === 'possible');
  const weak = hits.filter((h) => levelOfWeight(h.weight) === 'weak');

  const level = strong.length ? 'strong' : possible.length ? 'possible' : 'clean';
  const weakCounted = level === 'clean' ? 0 : Math.min(2, weak.length);

  return {
    hits,
    level,
    strongCount: strong.length,
    possibleCount: possible.length,
    weakCount: weak.length,
    weakCounted,
    points: layer1Points(level, strong.length, possible.length, weakCounted)
  };
}

function emptyLayer1() {
  const S = l1Static();
  return {
    features: S ? S.emptyFeatures() : {},
    obfuscation: { level: 'plain', score: 0, flags: [], scripts: 0 },
    findings: [],
    wasmModules: [],
    wasmSeen: {},
    tier1Ms: 0,
    tier1Scripts: 0,
    tier1Deferred: 0,
    externalTruncated: 0,
    disabled: false,
    level: 'clean',
    points: 0,
    strongCount: 0,
    possibleCount: 0,
    weakCount: 0,
    weakCounted: 0,
    hits: [],
    hitMap: {},
    inlineScanned: 0,
    urlsSeen: {},
    externalQueue: [],
    externalDone: 0,
    externalFailed: 0,
    externalTotal: 0,
    scannedAt: null,
    lastLoggedLevel: 'clean'
  };
}

// ---------- small helpers for script addresses ----------
function isFetchableUrl(url) {
  try {
    const u = new URL(url);
    return u.protocol === 'https:' || u.protocol === 'http:';
  } catch (e) {
    return false;
  }
}

function isThirdParty(url, pageHost) {
  try {
    return new URL(url).hostname !== pageHost;
  } catch (e) {
    return false;
  }
}

if (typeof module !== 'undefined') {
  module.exports = {
    LAYER1_LIMITS, buildPattern, levelOfWeight, sanitizeCustomSignatures, activeSignatures,
    scanSource, scanSources, mergeHitMaps, layer1Points, summarize, emptyLayer1,
    isFetchableUrl, isThirdParty, analyzeSources, absorbAnalysis, findingsToHitMap, wasmToFindings, l1Static
  };
}
