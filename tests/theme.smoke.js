// Run: node tests/theme.smoke.js   (needs jsdom)
// theme.js: saved theme is applied at once, the button cycles Auto > Light > Dark, other pages follow,
// and every page links the skin. cyber.css must define both themes.
const { JSDOM } = require('jsdom'); const fs = require('fs'); const path = require('path'); const assert = require('assert');
const root = path.join(__dirname, '..', 'extension');
const code = fs.readFileSync(path.join(root, 'theme.js'), 'utf8');
let passed = 0; const test = async (n, f) => { await f(); passed++; console.log('  ok  ' + n); };

async function page(file, saved) {
  const html = fs.readFileSync(path.join(root, file), 'utf8').replace(/<script src="[^"]+"><\/script>/g, '');
  const dom = new JSDOM(html, { runScripts: 'outside-only', url: 'https://jacktrap.test/' + file });
  if (saved) dom.window.localStorage.setItem('jacktrap_theme', saved);
  dom.window.eval(code);
  await new Promise((r) => setTimeout(r, 30)); // the button is added once the page has loaded
  return dom;
}
const theme = (dom) => dom.window.document.documentElement.getAttribute('data-theme');
const press = (dom) => dom.window.document.getElementById('themeBtn').click();

(async () => {
  await test('default is auto (no attribute) and a saved choice is applied before the page is drawn', async () => {
    assert.strictEqual(theme(await page('popup.html')), null);
    assert.strictEqual(theme(await page('popup.html', 'dark')), 'dark');
    assert.strictEqual(theme(await page('popup.html', 'nonsense')), null);
  });

  await test('the button sits in each page header and cycles auto > light > dark > auto, saving the choice', async () => {
    for (const file of ['popup.html', 'dashboard.html', 'options.html']) {
      const dom = await page(file);
      const btn = dom.window.document.getElementById('themeBtn');
      assert(btn && btn.closest('header'), file + ' has the button in its header');
      assert(btn.getAttribute('aria-label').includes('Auto'));
      const seen = [];
      for (let i = 0; i < 3; i++) { press(dom); seen.push(theme(dom) + '/' + dom.window.localStorage.getItem('jacktrap_theme')); }
      assert.deepStrictEqual(seen, ['light/light', 'dark/dark', 'null/auto'], file);
    }
    assert((await page('popup.html')).window.document.getElementById('themeBtn').classList.contains('icon-btn'), 'popup uses the compact icon button');
  });

  await test('a change made on another open JackTrap page is followed', async () => {
    const dom = await page('dashboard.html');
    dom.window.localStorage.setItem('jacktrap_theme', 'light');
    dom.window.dispatchEvent(new dom.window.StorageEvent('storage', { key: 'jacktrap_theme', newValue: 'light' }));
    assert.strictEqual(theme(dom), 'light');
    assert(dom.window.document.getElementById('themeBtn').textContent.includes('Light'));
  });

  await test('if storage is blocked the toggle still works for this page', async () => {
    const dom = await page('popup.html');
    Object.defineProperty(dom.window, 'localStorage', { get() { throw new Error('blocked'); } });
    press(dom);
    assert.strictEqual(theme(dom), 'light');
  });

  await test('every page links cyber.css after its own styles and loads theme.js; the skin defines both themes', async () => {
    for (const file of ['popup.html', 'dashboard.html', 'options.html']) {
      const html = fs.readFileSync(path.join(root, file), 'utf8');
      const links = [...html.matchAll(/<link rel="stylesheet" href="([^"]+)"/g)].map((m) => m[1]);
      assert.strictEqual(links[links.length - 1], 'cyber.css', file + ' loads the skin last: ' + links);
      assert(html.includes('<script src="theme.js"></script>'), file);
    }
    const css = fs.readFileSync(path.join(root, 'cyber.css'), 'utf8');
    for (const needle of [':root[data-theme="light"]', ':root[data-theme="dark"]', ':root:not([data-theme="light"])', 'prefers-color-scheme: dark', '--accent2', '--btn-grad']) assert(css.includes(needle), needle);
  });

  console.log(passed + ' theme tests passed');
  process.exit(0);
})().catch((e) => { console.error('FAILED', e); process.exit(1); });
