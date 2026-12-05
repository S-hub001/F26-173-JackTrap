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
  { ignores: ['node_modules/**'] },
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
  }
];
