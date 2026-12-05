// ESLint (flat config). Run: npm run lint
// The extension's files are plain <script>/importScripts files that share one global scope, so the
// names each file defines are collected here and treated as known globals for the others.
const fs = require('fs');
const path = require('path');
const js = require('@eslint/js');

const extDir = path.join(__dirname, 'extension');
const shared = {};
for (const file of fs.readdirSync(extDir).filter((f) => f.endsWith('.js'))) {
  const text = fs.readFileSync(path.join(extDir, file), 'utf8');
  for (const m of text.matchAll(/^(?:async\s+)?function\s+([A-Za-z_$][\w$]*)|^(const|let|var)\s+([A-Za-z_$][\w$]*)\s*[=;]/gm)) {
    // variables declared with let/var are changed by their own file, so they must be writable
    shared[m[1] || m[3]] = m[2] === 'let' || m[2] === 'var' ? 'writable' : 'readonly';
  }
}

const browserish = {
  window: 'readonly', document: 'readonly', navigator: 'readonly', location: 'readonly', console: 'readonly', performance: 'readonly',
  setTimeout: 'readonly', clearTimeout: 'readonly', setInterval: 'readonly', clearInterval: 'readonly', requestAnimationFrame: 'readonly',
  URL: 'readonly', Blob: 'readonly', Worker: 'readonly', WebSocket: 'readonly', WebAssembly: 'readonly', fetch: 'readonly', AbortController: 'readonly',
  TextDecoder: 'readonly', Event: 'readonly', MutationObserver: 'readonly', PerformanceObserver: 'readonly', IntersectionObserver: 'readonly',
  HTMLCanvasElement: 'readonly', WeakRef: 'readonly', module: 'writable', self: 'readonly', globalThis: 'readonly',
  chrome: 'readonly', importScripts: 'readonly'
};

module.exports = [
  { ignores: ['node_modules/**', 'extension/acorn.js'] }, // acorn.js is a third-party library (MIT), not our code
  js.configs.recommended,
  {
    files: ['extension/**/*.js'],
    languageOptions: { ecmaVersion: 2023, sourceType: 'script', globals: Object.assign({}, browserish, shared) },
    rules: {
      'no-redeclare': ['error', { builtinGlobals: false }],
      'no-unused-vars': ['warn', { vars: 'local', args: 'none', caughtErrors: 'none' }],
      'no-empty': ['error', { allowEmptyCatch: true }],
      'no-useless-escape': 'warn'
    }
  },
  {
    files: ['tests/**/*.js', 'test-pages/**/*.js', 'eslint.config.js'],
    languageOptions: { ecmaVersion: 2023, sourceType: 'commonjs', globals: Object.assign({}, browserish, { require: 'readonly', process: 'readonly', __dirname: 'readonly', Buffer: 'readonly', global: 'readonly' }) },
    rules: { 'no-unused-vars': ['warn', { args: 'none', caughtErrors: 'none' }], 'no-empty': ['error', { allowEmptyCatch: true }], 'no-useless-escape': 'warn', 'no-redeclare': 'off' }
  },
  // Layer 1 static analysis (v2): runs in the browser AND in Node tests, so it may use require/module.
  {
    files: ['extension/static_analysis.js', 'extension/wasm_inspect.js', 'extension/layer1_static.js'],
    languageOptions: { globals: { require: 'readonly', acorn: 'readonly' } },
    rules: { 'no-global-assign': 'off', 'no-unused-vars': 'off', 'no-control-regex': 'off' }
  },
  // Jest-style tests from static analysis v2 (describe / test / expect).
  {
    files: ['tests/static_analysis.test.js', 'tests/wasm_inspect.test.js'],
    languageOptions: { globals: { describe: 'readonly', test: 'readonly', it: 'readonly', expect: 'readonly', beforeAll: 'readonly', beforeEach: 'readonly', afterAll: 'readonly', afterEach: 'readonly', jest: 'readonly' } }
  }
];
