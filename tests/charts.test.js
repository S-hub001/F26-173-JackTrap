// Run: node tests/charts.test.js   (needs jsdom)
const { JSDOM } = require('jsdom'); const fs = require('fs'); const path = require('path'); const assert = require('assert');
const dom = new JSDOM('<body><div id="a"></div><div id="b"></div><div id="c"></div><div id="d"></div><div id="e"></div></body>', { runScripts: 'outside-only' });
dom.window.eval(fs.readFileSync(path.join(__dirname, '..', 'extension', 'charts.js'), 'utf8').replace(/if \(typeof module[\s\S]*$/, '') + ';window.Charts = Charts;');
const { Charts } = dom.window; const d = dom.window.document;
let passed = 0; const test = (n, f) => { f(); passed++; console.log('  ok  ' + n); };
const now = Date.now();

test('line chart draws one path per series, a legend and threshold lines', () => {
  Charts.lineChart(d.getElementById('a'), [
    { name: 'A', color: 'red', points: [{ t: now - 8000, v: 10 }, { t: now - 4000, v: 50 }, { t: now, v: 30 }], area: true },
    { name: 'B', color: 'blue', points: [{ t: now - 8000, v: 5 }, { t: now, v: 7 }] }
  ], { thresholds: [{ v: 30, label: '30' }], yMax: 100 });
  const svg = d.querySelector('#a svg');
  assert(svg && svg.querySelectorAll('path').length >= 3, 'paths');
  assert(svg.textContent.includes('A') && svg.textContent.includes('30'));
});
test('line chart with no data says so (no crash, no NaN)', () => {
  Charts.lineChart(d.getElementById('a'), [{ name: 'A', color: 'red', points: [{ t: now, v: null }] }], { empty: 'Nothing yet' });
  assert(d.getElementById('a').textContent.includes('Nothing yet'));
  assert(!d.getElementById('a').innerHTML.includes('NaN'));
});
test('single point does not divide by zero', () => {
  Charts.lineChart(d.getElementById('a'), [{ name: 'A', color: 'red', points: [{ t: now, v: 12 }] }], {});
  assert(!d.getElementById('a').innerHTML.includes('NaN'));
});
test('donut: slices, centre number, click callback', () => {
  let clicked = null;
  Charts.donut(d.getElementById('b'), [{ label: 'x', value: 3, color: 'red', id: 'x' }, { label: 'y', value: 1, color: 'blue', id: 'y' }], { center: 4, onClick: (s) => { clicked = s.id; } });
  const circles = d.querySelectorAll('#b circle');
  assert.strictEqual(circles.length, 3); // track + 2 slices
  circles[1].dispatchEvent(new dom.window.Event('click'));
  assert.strictEqual(clicked, 'x');
  assert(d.getElementById('b').textContent.includes('4'));
});
test('hbars: host names are text, never markup', () => {
  Charts.hbars(d.getElementById('c'), [{ label: '<img src=x onerror=alert(1)>.evil', value: 5, color: 'red' }]);
  assert(!d.querySelector('#c img'));
  assert(d.getElementById('c').textContent.includes('<img'));
});
test('stacked bar: one segment per non-zero part, legend lists all', () => {
  Charts.stackedBar(d.getElementById('d'), [{ label: 'A', value: 30, color: 'red' }, { label: 'B', value: 0, color: 'blue' }, { label: 'C', value: 10, color: 'green' }]);
  assert.strictEqual(d.querySelectorAll('#d .stack-seg').length, 2);
  assert.strictEqual(d.querySelectorAll('#d .legend-item').length, 3);
});
test('gauge + timeline + sparkline render without errors', () => {
  Charts.gauge(d.getElementById('e'), 72, 100, [{ upTo: 29, color: 'g' }, { upTo: 59, color: 'y' }, { upTo: 100, color: 'r' }], { sub: 'news.example.com' });
  assert(d.getElementById('e').textContent.includes('72'));
  Charts.timeline(d.getElementById('e'), [{ t: now - 5000, lane: 'Network', color: 'red', tip: ['x'] }], ['Network', 'Score']);
  Charts.sparkline(d.getElementById('e'), [1, 5, 3, 9], 'red', {});
  assert(d.querySelector('#e svg'));
});
console.log(passed + ' chart tests passed');
