// Old keyword scanner vs the new layered static analysis.
//   node tests/eval_static.js [benignDir ...]
// Positives: inert miner-like samples built in memory by tests/samples.js. Negatives: every .js under the given dirs.
// Optional: npm i --no-save javascript-obfuscator   (adds real-obfuscator variants)
const fs = require('fs');
const path = require('path');
const SIGNATURES = require('../extension/layer1_signatures.js');
const L1 = require('../extension/layer1_static.js');

const { buildSamples } = require('./samples.js');
const positives = Object.entries(buildSamples()).map(([name, text]) => ({ name, text }));

function walk(dir, acc, limit) {
  let entries = [];
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return acc; }
  for (const e of entries) {
    if (acc.length >= limit) break;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, acc, limit);
    else if (/\.(js|mjs|cjs)$/.test(e.name)) {
      const size = fs.statSync(p).size;
      if (size > 200 && size <= 4000000) acc.push(p);
    }
  }
  return acc;
}
const negFiles = [];
for (const d of process.argv.slice(2)) walk(d, negFiles, 100000);

function oldScan(text) {
  const t = process.hrtime.bigint();
  const s = L1.summarize(L1.scanSources([{ label: 'x', kind: 'inline', text }], SIGNATURES));
  return { level: s.level, points: s.points, ms: Number(process.hrtime.bigint() - t) / 1e6 };
}
function newScan(text, deep) {
  const t = process.hrtime.bigint();
  const out = L1.analyzeSources([{ label: 'x', kind: 'inline', text }], SIGNATURES, { pageHost: 'site.test', deep: !!deep, manual: false });
  const s = L1.summarize(out.map);
  return { level: s.level, points: s.points, ms: Number(process.hrtime.bigint() - t) / 1e6, tier1: out.tier1Scripts, obf: out.obfuscation.level, findings: out.findings.map((f) => f.label) };
}

console.log('\n=== MINER-LIKE SAMPLES (inert): old scanner vs new ===');
console.log('sample'.padEnd(26) + 'old'.padEnd(18) + 'new');
let oldFlag = 0, newFlag = 0, oldStrong = 0, newStrong = 0;
for (const p of positives) {
  const o = oldScan(p.text);
  const n = newScan(p.text);
  if (o.level !== 'clean') oldFlag++;
  if (n.level !== 'clean') newFlag++;
  if (o.level === 'strong') oldStrong++;
  if (n.level === 'strong') newStrong++;
  console.log(p.name.padEnd(26) + (o.level + ' ' + o.points).padEnd(18) + n.level + ' ' + n.points + '  [' + n.obf + ']');
}
const P = positives.length;
console.log(`\nflagged (possible or strong): old ${oldFlag}/${P}  new ${newFlag}/${P}`);
console.log(`strong only:                  old ${oldStrong}/${P}  new ${newStrong}/${P}`);

if (negFiles.length) {
  console.log(`\n=== BENIGN FILES: ${negFiles.length} real-world .js files ===`);
  const stats = { old: { flag: 0, strong: 0, ms: [] }, neu: { flag: 0, strong: 0, ms: [], tier1: 0 } };
  const fpNew = [];
  let newOnly = 0;
  let bytes = 0;
  for (const f of negFiles) {
    const text = fs.readFileSync(f, 'utf8');
    bytes += text.length;
    const o = oldScan(text);
    const n = newScan(text);
    stats.old.ms.push(o.ms); stats.neu.ms.push(n.ms);
    if (o.level !== 'clean') stats.old.flag++;
    if (o.level === 'strong') stats.old.strong++;
    if (n.level !== 'clean') { stats.neu.flag++; if (o.level === 'clean') { newOnly++; fpNew.push({ f, level: n.level, findings: n.findings, size: text.length }); } }
    if (n.level === 'strong') stats.neu.strong++;
    if (n.tier1) stats.neu.tier1++;
  }
  const pct = (a, b) => (100 * a / b).toFixed(1) + '%';
  const q = (arr, p) => { const s = arr.slice().sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(p * s.length))]; };
  const N = negFiles.length;
  console.log(`false positives (flagged): old ${stats.old.flag}/${N} (${pct(stats.old.flag, N)})  new ${stats.neu.flag}/${N} (${pct(stats.neu.flag, N)})`);
  console.log(`false positives (strong):  old ${stats.old.strong}/${N}  new ${stats.neu.strong}/${N}`);
  console.log(`false positives only the NEW scanner raises: ${newOnly}/${N}`);
  console.log(`scripts that needed the AST pass (Tier 1): ${stats.neu.tier1}/${N} (${pct(stats.neu.tier1, N)})`);
  console.log(`time per script, ms  old: median ${q(stats.old.ms, 0.5).toFixed(2)} p95 ${q(stats.old.ms, 0.95).toFixed(2)} max ${Math.max(...stats.old.ms).toFixed(1)}`);
  console.log(`time per script, ms  new: median ${q(stats.neu.ms, 0.5).toFixed(2)} p95 ${q(stats.neu.ms, 0.95).toFixed(2)} max ${Math.max(...stats.neu.ms).toFixed(1)}`);
  console.log(`total: ${(bytes / 1e6).toFixed(1)} MB scanned; old ${stats.old.ms.reduce((a, b) => a + b, 0).toFixed(0)} ms, new ${stats.neu.ms.reduce((a, b) => a + b, 0).toFixed(0)} ms`);
  if (fpNew.length) {
    console.log('\nfalse positives raised only by the new scanner:');
    fpNew.slice(0, 25).forEach((x) => console.log(' ', x.level.padEnd(8), path.relative(process.cwd(), x.f).slice(-70), '|', x.findings.slice(0, 3).join('; ')));
  }
}
