const { inspectWasm, findEmbeddedWasm, base64ToBytes } = require('../extension/wasm_inspect.js');

const { makeWasm, MIX, ADD } = require('./wasm_builder.js');

describe('wasm_inspect', () => {
  test('rejects things that are not WebAssembly', () => {
    expect(inspectWasm(Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8])).valid).toBe(false);
    expect(inspectWasm(Uint8Array.from([0, 97])).valid).toBe(false);
    expect(inspectWasm(null).valid).toBe(false);
  });
  test('truncated files do not throw', () => {
    const w = makeWasm({ body: MIX, repeat: 50 });
    expect(() => inspectWasm(w.subarray(0, 40))).not.toThrow();
  });
  test('reads sections, exports and memory', () => {
    const r = inspectWasm(makeWasm({ body: ADD, repeat: 10, memPages: 7 }));
    expect(r.valid).toBe(true);
    expect(r.sections.map((s) => s.name)).toEqual(['type', 'function', 'memory', 'export', 'code']);
    expect(r.exports).toContain('run');
    expect(r.memory.min).toBe(7);
    expect(r.funcCount).toBe(1);
  });
  test('counts instructions and bit operations', () => {
    const r = inspectWasm(makeWasm({ body: MIX, repeat: 100 }));
    expect(r.ops.total).toBeGreaterThan(500);
    expect(r.ops.xor).toBe(100);
    expect(r.ops.rot).toBe(100);
    expect(r.ops.undecoded).toBe(0);
    expect(r.bitRatio).toBeGreaterThan(0.2);
  });
  test('plain arithmetic scores nothing', () => {
    const r = inspectWasm(makeWasm({ body: ADD, repeat: 400 }));
    expect(r.weight).toBe(0);
    expect(r.level).toBe('none');
  });
  test('a hash-round loop with big memory looks like a hash kernel (possible)', () => {
    const r = inspectWasm(makeWasm({ body: MIX, repeat: 100, memPages: 40 }));
    expect(r.kernelScore).toBeGreaterThanOrEqual(5);
    expect(r.level).toBe('hash-kernel');
    expect(r.weight).toBe(2);
  });
  test('the same loop with a small memory is only a weak hint', () => {
    const r = inspectWasm(makeWasm({ body: MIX, repeat: 100, memPages: 1 }));
    expect(r.weight).toBeLessThanOrEqual(1);
  });
  test('mining-algorithm names alone are strong', () => {
    const r = inspectWasm(makeWasm({ body: ADD, repeat: 5, exportName: '_cryptonight_hash' }));
    expect(r.level).toBe('miner-name');
    expect(r.weight).toBe(4);
  });
  test('an honest hash name does not count as a miner name', () => {
    const r = inspectWasm(makeWasm({ body: ADD, repeat: 5, exportName: 'sha256_update' }));
    expect(r.minerNames).toEqual([]);
    expect(r.weight).toBeLessThanOrEqual(1);
  });
  test('finds WebAssembly embedded as base64 text inside a script', () => {
    const w = makeWasm({ body: MIX, repeat: 20 });
    const b64 = Buffer.from(w).toString('base64');
    expect(b64.startsWith('AGFzbQ')).toBe(true);
    const found = findEmbeddedWasm('var blob = "' + b64 + '"; load(blob);');
    expect(found.length).toBe(1);
    expect(Array.from(found[0])).toEqual(Array.from(w));
    expect(findEmbeddedWasm('var x = "AGFzbQ-not-really-wasm";').length).toBe(0);
  });
  test('base64 decoder matches Buffer and refuses oversized input', () => {
    const data = Buffer.from('hello wasm world');
    expect(Buffer.from(base64ToBytes(data.toString('base64'))).toString()).toBe('hello wasm world');
    expect(base64ToBytes('A'.repeat(1000), 100)).toBeNull();
  });
});
