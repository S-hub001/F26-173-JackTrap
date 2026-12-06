// Runs every test file in this folder and prints one summary. Usage: npm test
const { spawnSync } = require('child_process');
const path = require('path');
const files = ['layer2.test.js', 'layer3.test.js', 'layer4.test.js', 'export.test.js', 'pagehook.test.js', 'charts.test.js', 'background.harness.js', 'pool-simulation.test.js', 'ui.smoke.js', 'options.smoke.js', 'ioc.test.js', 'ioc-monitor.test.js', 'ioc-ui.smoke.js', 'theme.smoke.js'];
let failed = 0;
for (const f of files) {
  const r = spawnSync(process.execPath, [path.join(__dirname, f)], { encoding: 'utf8' });
  const lines = (r.stdout || '').trim().split('\n');
  console.log((r.status === 0 ? 'PASS ' : 'FAIL ') + f + '  ' + (r.status === 0 ? lines[lines.length - 1].trim() : ''));
  if (r.status !== 0) { failed++; console.log(r.stdout, r.stderr); }
}
console.log(failed ? failed + ' test file(s) failed' : 'All ' + files.length + ' test files passed');
process.exit(failed ? 1 : 0);
