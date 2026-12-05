// Demo server for the test pages. Run:  npm run demo
//   http://localhost:8000          the test pages (static files from this folder)
//   ws://localhost:8892            a FAKE mining pool: it only talks Stratum-looking JSON.
//                                  Nothing is mined and nothing leaves your computer.
const http = require('http');
const fs = require('fs');
const path = require('path');
const { WebSocketServer } = require('ws');

const HTTP_PORT = 8000, POOL_PORT = 8892;
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.svg': 'image/svg+xml' };

http.createServer((req, res) => {
  const name = decodeURIComponent((req.url || '/').split('?')[0]);
  const file = path.join(__dirname, name === '/' ? 'index.html' : path.normalize(name).replace(/^(\.\.[/\\])+/, ''));
  if (!file.startsWith(__dirname)) { res.writeHead(403); return res.end('no'); }
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream' });
    res.end(buf);
  });
}).listen(HTTP_PORT, () => console.log('Test pages:  http://localhost:' + HTTP_PORT));

const FAKE_BLOB = 'a1'.repeat(76); // 152 hex characters, the size of a CryptoNight job blob
const wss = new WebSocketServer({ port: POOL_PORT });
wss.on('connection', (ws) => {
  console.log('[fake pool] a page connected');
  let n = 0;
  const job = () => JSON.stringify({ jsonrpc: '2.0', method: 'job', params: { blob: FAKE_BLOB, job_id: 'demo' + (++n), target: 'b88d0600' } });
  ws.on('message', (raw) => {
    let msg = {};
    try { msg = JSON.parse(String(raw)); } catch (e) { return; }
    if (msg.method === 'login') {
      console.log('[fake pool] login received (this is a simulation)');
      ws.send(JSON.stringify({ id: msg.id, jsonrpc: '2.0', error: null, result: { id: 'fake-session', status: 'OK', job: { blob: FAKE_BLOB, job_id: 'demo0', target: 'b88d0600' } } }));
      ws.send(job());
    } else if (msg.method === 'submit') {
      ws.send(JSON.stringify({ id: msg.id, jsonrpc: '2.0', error: null, result: { status: 'OK' } }));
    }
  });
  const timer = setInterval(() => { if (ws.readyState === 1) ws.send(job()); }, 5000);
  ws.on('close', () => clearInterval(timer));
});
console.log('Fake pool:   ws://localhost:' + POOL_PORT + '  (simulation only)');
