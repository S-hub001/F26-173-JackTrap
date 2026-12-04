// ---- tiny WebAssembly assembler for the tests (no toolchain needed) ----
const leb = (n) => { const out = []; do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; out.push(b); } while (n); return out; };
const str = (s) => [...leb(s.length), ...[...s].map((c) => c.charCodeAt(0))];
const section = (id, bytes) => [id, ...leb(bytes.length), ...bytes];
function makeWasm({ body, exportName = 'run', memPages = 1, repeat = 1, shared = false }) {
  const instrs = [];
  for (let i = 0; i < repeat; i++) instrs.push(...body);
  const code = [0x00, ...instrs, 0x0b]; // no locals, instructions, end
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
    ...section(1, [1, 0x60, 0, 0]),                         // type: () -> ()
    ...section(3, [1, 0]),                                   // one function
    ...section(5, shared ? [1, 3, ...leb(memPages), ...leb(memPages + 1)] : [1, 0, ...leb(memPages)]),
    ...section(7, [1, ...str(exportName), 0, 0]),            // export func 0
    ...section(10, [1, ...leb(code.length), ...code])        // code
  ]);
}
// local.get 0; i32.const 5; i32.rotl; local.get 1; i32.xor; i32.const 13; i32.shl; local.set 0   (hash-round shape)
const MIX = [0x20, 0, 0x41, 5, 0x77, 0x20, 1, 0x73, 0x41, 13, 0x74, 0x21, 0];
// local.get 0; local.get 1; i32.add; local.set 0   (plain arithmetic)
const ADD = [0x20, 0, 0x20, 1, 0x6a, 0x21, 0];

module.exports = { makeWasm, MIX, ADD };
