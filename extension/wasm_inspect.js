// Layer 1, Tier 2: static inspection of WebAssembly binaries.
// Pure functions (bytes in, result out). Nothing is instantiated or run.
//
// Why: a miner's JavaScript can be a thin, innocent-looking loader while the
// real work sits in a .wasm file (fetched, or embedded as base64). Keywords in
// the JS say nothing about it, so the binary itself is read:
//   1. section layout, import/export names, memory size
//   2. every function body is decoded instruction by instruction and the
//      opcodes are counted (xor / shift / rotate / 64-bit multiply ...)
// Proof-of-work hash loops (CryptoNight, RandomX, ...) are dominated by those
// bit-mixing operations and ask for a large scratchpad memory, which gives a
// cheap, run-nothing fingerprint. It is a heuristic: legitimate hashing code
// (argon2, sha, blake) looks similar, so on its own it only earns weak points.

const WASM_LIMITS = {
  maxBytes: 4 * 1024 * 1024, // never decode more than this
  maxFunctions: 20000,
  maxInstructions: 3000000
};

// Names that are specific to proof-of-work mining algorithms / miners.
const WASM_NAME_MINER = /cryptonight|cryptonite|randomx|rx_slow_hash|cn_slow_hash|yespower|kawpow|ethash|equihash|verthash|x16r|lyra2|xmrig|stratum|monero/i;
// Names that merely look like hashing code (also used by honest libraries).
const WASM_NAME_HASHISH = /hash|keccak|blake|groestl|skein|scrypt|argon|sha[0-9_]|aes|md5/i;

const WASM_SECTION_NAMES = {
  0: 'custom', 1: 'type', 2: 'import', 3: 'function', 4: 'table', 5: 'memory', 6: 'global',
  7: 'export', 8: 'start', 9: 'element', 10: 'code', 11: 'data', 12: 'datacount', 13: 'tag'
};

function wasmU32(b, p) {
  let result = 0;
  let shift = 0;
  for (;;) {
    if (p >= b.length) throw new Error('eof');
    const byte = b[p++];
    result |= (byte & 0x7f) << shift;
    if (!(byte & 0x80)) break;
    shift += 7;
    if (shift > 35) throw new Error('leb');
  }
  return [result >>> 0, p];
}

function wasmSkipLeb(b, p) {
  for (let n = 0; n < 11; n++) {
    if (p >= b.length) throw new Error('eof');
    if (!(b[p++] & 0x80)) return p;
  }
  throw new Error('leb');
}

function wasmName(b, p) {
  const [len, q] = wasmU32(b, p);
  if (q + len > b.length) throw new Error('eof');
  let s = '';
  for (let i = 0; i < len && i < 200; i++) s += String.fromCharCode(b[q + i]);
  return [s, q + len];
}

// limits: flags byte, min, [max]. Returns { min, max, shared, next }.
function wasmLimits(b, p) {
  const flags = b[p++];
  let min;
  let max = null;
  [min, p] = wasmU32(b, p);
  if (flags & 1) [max, p] = wasmU32(b, p);
  return { min, max, shared: (flags & 2) !== 0, next: p };
}

// Skips the immediates of one instruction. Returns the next position, or -1
// when the opcode is not understood (decoding of that function then stops).
function wasmSkipImmediates(b, p, op, counters) {
  if (op >= 0x45 && op <= 0xc4) return p; // numeric ops, no immediates
  switch (op) {
    case 0x00: case 0x01: case 0x05: case 0x0b: case 0x0f: case 0x1a: case 0x1b: case 0xd1:
      return p;
    case 0x02: case 0x03: case 0x04: // block, loop, if: block type
    case 0x0c: case 0x0d: case 0x10: case 0x12: case 0x20: case 0x21: case 0x22: case 0x23: case 0x24:
    case 0x25: case 0x26: case 0x3f: case 0x40: case 0x41: case 0x42: case 0xd2:
      return wasmSkipLeb(b, p);
    case 0x0e: { // br_table
      let n;
      [n, p] = wasmU32(b, p);
      for (let i = 0; i <= n; i++) p = wasmSkipLeb(b, p);
      return p;
    }
    case 0x11: case 0x13: // call_indirect, return_call_indirect
      return wasmSkipLeb(b, wasmSkipLeb(b, p));
    case 0x1c: { // select t*
      let n;
      [n, p] = wasmU32(b, p);
      return p + n;
    }
    case 0x43: return p + 4;
    case 0x44: return p + 8;
    case 0xd0: return p + 1;
    case 0xfc: {
      let sub;
      [sub, p] = wasmU32(b, p);
      if (sub <= 7) return p;
      if (sub === 8 || sub === 10 || sub === 12 || sub === 14) return wasmSkipLeb(b, wasmSkipLeb(b, p));
      if (sub === 9 || sub === 11 || sub === 13 || (sub >= 15 && sub <= 17)) return wasmSkipLeb(b, p);
      return -1;
    }
    case 0xfd: {
      counters.simd++;
      let sub;
      [sub, p] = wasmU32(b, p);
      if (sub <= 11 || sub === 92 || sub === 93) return wasmSkipLeb(b, wasmSkipLeb(b, p));
      if (sub === 12 || sub === 13) return p + 16;
      if (sub >= 21 && sub <= 34) return p + 1;
      if (sub >= 84 && sub <= 91) return wasmSkipLeb(b, wasmSkipLeb(b, p)) + 1;
      return p;
    }
    case 0xfe: {
      counters.atomics++;
      let sub;
      [sub, p] = wasmU32(b, p);
      if (sub === 3) return p + 1;
      return wasmSkipLeb(b, wasmSkipLeb(b, p));
    }
    default:
      if (op >= 0x28 && op <= 0x3e) return wasmSkipLeb(b, wasmSkipLeb(b, p)); // memarg
      return -1;
  }
}

// opcode -> class, only for the operations that matter for the fingerprint
const WASM_BIT_OPS = new Set([
  0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, // i32 and or xor shl shr_s shr_u rotl rotr
  0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a  // i64 same
]);

function wasmCountBody(b, p, end, c) {
  while (p < end) {
    if (c.total > WASM_LIMITS.maxInstructions) return;
    const op = b[p++];
    c.total++;
    if (WASM_BIT_OPS.has(op)) {
      c.bit++;
      if (op === 0x73 || op === 0x85) c.xor++;
      if (op === 0x77 || op === 0x78 || op === 0x89 || op === 0x8a) c.rot++;
      if (op === 0x74 || op === 0x75 || op === 0x76 || op === 0x86 || op === 0x87 || op === 0x88) c.shift++;
    } else if (op === 0x7e) c.mul64++;
    else if (op >= 0x28 && op <= 0x35) c.load++;
    else if (op >= 0x36 && op <= 0x3e) c.store++;
    else if (op === 0x10 || op === 0x11) c.call++;
    const next = wasmSkipImmediates(b, p, op, c);
    if (next < 0 || next > end) { c.undecoded++; return; }
    p = next;
  }
}

function emptyWasmResult(size) {
  return {
    valid: false, size, version: 0, sections: [], imports: [], exports: [], funcCount: 0,
    memory: null, sharedMemory: false,
    ops: { total: 0, bit: 0, xor: 0, rot: 0, shift: 0, mul64: 0, load: 0, store: 0, call: 0, simd: 0, atomics: 0, undecoded: 0 },
    bitRatio: 0, minerNames: [], hashNames: [], kernelScore: 0, reasons: [], weight: 0, level: 'none', error: null
  };
}

// bytes: Uint8Array (or array-like of numbers)
function inspectWasm(bytes) {
  const b = bytes;
  const out = emptyWasmResult(b ? b.length : 0);
  if (!b || b.length < 8) { out.error = 'too short'; return out; }
  if (b.length > WASM_LIMITS.maxBytes) { out.error = 'too large'; return out; }
  if (b[0] !== 0x00 || b[1] !== 0x61 || b[2] !== 0x73 || b[3] !== 0x6d) { out.error = 'not wasm'; return out; }
  out.version = b[4] | (b[5] << 8) | (b[6] << 16) | (b[7] << 24);
  out.valid = true;

  const names = [];
  try {
    let p = 8;
    while (p < b.length) {
      const id = b[p++];
      let size;
      [size, p] = wasmU32(b, p);
      const end = p + size;
      if (end > b.length) throw new Error('section overruns file');
      out.sections.push({ id, name: WASM_SECTION_NAMES[id] || 'unknown', size });
      let q = p;

      if (id === 2) { // imports
        let n; [n, q] = wasmU32(b, q);
        for (let i = 0; i < n; i++) {
          let mod, field; [mod, q] = wasmName(b, q); [field, q] = wasmName(b, q);
          const kind = b[q++];
          names.push(field);
          if (out.imports.length < 100) out.imports.push(mod + '.' + field);
          if (kind === 0) q = wasmSkipLeb(b, q);
          else if (kind === 1) { q++; q = wasmLimits(b, q).next; }
          else if (kind === 2) { const l = wasmLimits(b, q); q = l.next; if (!out.memory) { out.memory = { min: l.min, max: l.max }; out.sharedMemory = l.shared; } }
          else if (kind === 3) q += 2;
          else if (kind === 4) { q++; q = wasmSkipLeb(b, q); }
          else break;
        }
      } else if (id === 3) { // function section: count
        let n; [n, q] = wasmU32(b, q);
        out.funcCount = n;
      } else if (id === 5) { // memory
        let n; [n, q] = wasmU32(b, q);
        if (n > 0) { const l = wasmLimits(b, q); out.memory = { min: l.min, max: l.max }; out.sharedMemory = out.sharedMemory || l.shared; }
      } else if (id === 7) { // exports
        let n; [n, q] = wasmU32(b, q);
        for (let i = 0; i < n; i++) {
          let nm; [nm, q] = wasmName(b, q);
          q++; q = wasmSkipLeb(b, q);
          names.push(nm);
          if (out.exports.length < 100) out.exports.push(nm);
        }
      } else if (id === 10) { // code
        let n; [n, q] = wasmU32(b, q);
        if (n > WASM_LIMITS.maxFunctions) n = WASM_LIMITS.maxFunctions;
        for (let i = 0; i < n && q < end; i++) {
          let bodySize; [bodySize, q] = wasmU32(b, q);
          const bodyEnd = q + bodySize;
          if (bodyEnd > end) break;
          let r = q;
          let groups; [groups, r] = wasmU32(b, r);
          for (let g = 0; g < groups && r < bodyEnd; g++) { r = wasmSkipLeb(b, r); r++; }
          wasmCountBody(b, r, bodyEnd, out.ops);
          q = bodyEnd;
          if (out.ops.total > WASM_LIMITS.maxInstructions) break;
        }
      }
      p = end;
    }
  } catch (e) {
    out.error = String(e && e.message || e);
  }

  out.minerNames = [...new Set(names.filter((n) => WASM_NAME_MINER.test(n)))].slice(0, 5);
  out.hashNames = [...new Set(names.filter((n) => WASM_NAME_HASHISH.test(n)))].slice(0, 5);
  scoreWasm(out);
  return out;
}

// Turns the counts into a small score. Thresholds are deliberately modest and
// documented here so they can be defended and tuned against the test corpus.
function scoreWasm(out) {
  const o = out.ops;
  out.bitRatio = o.total ? o.bit / o.total : 0;
  let score = 0;
  const why = [];
  if (o.total >= 500) {
    if (out.bitRatio >= 0.18) { score += 2; why.push('bit-mixing ops are ' + Math.round(out.bitRatio * 100) + '% of all instructions'); }
    else if (out.bitRatio >= 0.10) { score += 1; why.push('bit-mixing ops are ' + Math.round(out.bitRatio * 100) + '% of all instructions'); }
    if (o.rot >= 12) { score += 1; why.push(o.rot + ' rotate instructions'); }
    if (o.xor >= 40) { score += 1; why.push(o.xor + ' xor instructions'); }
    if (o.mul64 >= 8 && out.bitRatio >= 0.08) { score += 1; why.push('64-bit multiply mixed with bit ops'); }
  }
  if (out.memory && out.memory.min >= 32) { score += 1; why.push('asks for at least ' + Math.round(out.memory.min * 64 / 1024) + ' MB of memory up front'); }
  if (out.sharedMemory && o.atomics > 0) { score += 1; why.push('shared memory with atomics (multi-threaded)'); }
  if (out.hashNames.length) { score += 1; why.push('hash-like names: ' + out.hashNames.slice(0, 3).join(', ')); }
  out.kernelScore = score;
  out.reasons = why;

  if (out.minerNames.length) {
    out.weight = 4; out.level = 'miner-name';
    out.reasons.unshift('miner/algorithm names: ' + out.minerNames.slice(0, 3).join(', '));
  } else if (score >= 5) { out.weight = 2; out.level = 'hash-kernel'; }
  else if (score >= 3) { out.weight = 1; out.level = 'hash-like'; }
}

// ---------- WASM embedded as base64 inside JavaScript ----------
const WASM_B64_TABLE = (() => {
  const t = new Int16Array(256).fill(-1);
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  for (let i = 0; i < chars.length; i++) t[chars.charCodeAt(i)] = i;
  t['-'.charCodeAt(0)] = 62;
  t['_'.charCodeAt(0)] = 63;
  return t;
})();

function base64ToBytes(str, maxBytes) {
  const limit = maxBytes || WASM_LIMITS.maxBytes;
  const out = [];
  let buf = 0;
  let bits = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c === 61) break; // '='
    const v = c < 256 ? WASM_B64_TABLE[c] : -1;
    if (v < 0) continue;
    buf = (buf << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((buf >> bits) & 0xff);
      if (out.length > limit) return null;
    }
  }
  return Uint8Array.from(out);
}

// Finds base64 blobs that start with the WebAssembly magic number ("\0asm" = "AGFzbQ").
function findEmbeddedWasm(text, maxModules) {
  const found = [];
  const re = /AGFzbQ[A-Za-z0-9+/_-]{60,}={0,2}/g;
  let m;
  while ((m = re.exec(text)) && found.length < (maxModules || 3)) {
    const bytes = base64ToBytes(m[0]);
    if (bytes && bytes.length >= 8 && bytes[0] === 0 && bytes[1] === 0x61) found.push(bytes);
  }
  return found;
}

if (typeof module !== 'undefined') {
  module.exports = { WASM_LIMITS, inspectWasm, scoreWasm, findEmbeddedWasm, base64ToBytes };
}
