// Layer 3: network analysis (+ the offline half of threat intelligence).
// Pure functions only (no Chrome APIs), so Node tests can run them.
//
// What it looks for:
//   1. Mining pools and browser-miner services   (known domain lists)
//   2. Stratum protocol                           (stratum+tcp:// addresses, and stratum
//                                                  messages inside WebSocket traffic)
//   3. WebSocket miners                           (CoinHive-style auth / job / submit frames)
//   4. Wallet addresses                           (Monero addresses in URLs, scripts, frames)
//   5. Suspicious domains, ports and file names   (mining words in host names, mining-only
//                                                  ports, files like coinhive.min.js)
//
// A finding is { key, kind, severity, points, host, port, detail, source, count, ts }.
//   severity: 'strong' (almost only miners do this), 'possible', 'weak' (never counts alone)

const LAYER3_LIMITS = {
  maxFindings: 40,
  maxPoints: 60,        // Layer 3 can add at most this much to the 0-100 score
  maxWallets: 6,
  maxHosts: 150
};

// ---------- known domains (local threat intelligence) ----------
// Subdomains match too: "xmr-eu1.nanopool.org" matches "nanopool.org".
// This list is a starting point. Lists like this go stale, which is why Layer 4
// also asks VirusTotal about hosts that look odd.
const POOL_DOMAINS = [
  'nanopool.org', 'minexmr.com', 'supportxmr.com', 'moneroocean.stream', 'hashvault.pro',
  'c3pool.com', 'xmrpool.eu', 'xmrpool.net', 'monerohash.com', 'minergate.com',
  '2miners.com', 'f2pool.com', 'ethermine.org', 'flypool.org', 'miningpoolhub.com',
  'herominers.com', 'unmineable.com', 'dwarfpool.com', 'skypool.org', 'antpool.com',
  'viabtc.com', 'poolin.com', 'moneropool.com'
];
const MINER_SERVICE_DOMAINS = [
  'coinhive.com', 'coin-hive.com', 'authedmine.com', 'crypto-loot.com', 'cryptoloot.pro',
  'coinimp.com', 'jsecoin.com', 'minero.cc', 'webmine.cz', 'mineralt.io', 'ppoi.org',
  'monerominer.rocks', 'coinblind.com', 'minemytraffic.com', 'webminepool.com',
  'nerohut.com', 'papoto.com', 'coinerra.com', 'cnhv.co', 'coin-have.com', 'minr.pw'
];

const KNOWN_DOMAINS = new Map();
POOL_DOMAINS.forEach((d) => KNOWN_DOMAINS.set(d, 'pool_domain'));
MINER_SERVICE_DOMAINS.forEach((d) => KNOWN_DOMAINS.set(d, 'miner_service'));

// Long, specific words: safe to look for anywhere in a host name.
const HOST_WORDS = [
  'stratum', 'cryptonight', 'xmrig', 'coinhive', 'cryptoloot', 'authedmine',
  'webminepool', 'minexmr', 'supportxmr', 'nanopool', 'moneroocean', 'hashvault', 'coinimp'
];
// Short words: only count as a whole label of a sub-domain ("xmr.example.com"),
// so "mining.com" or "getmonero.org" are not flagged by accident.
const HOST_LABELS = new Set(['xmr', 'monero', 'stratum', 'miner', 'xmrpool']);

// Ports that mining pools use and almost nothing else does.
const MINING_PORTS = new Set([3333, 3357, 4028, 5730, 14433, 14444, 45560, 45700]);
// Common on honest services too (proxies, dev servers). Never count alone.
const WEAK_PORTS = new Set([4444, 5555, 7777, 8080, 8118, 8888, 9999]);

// Miner file names in a URL path (not the host).
const MINER_FILE_RE = /(coinhive|coin-hive|cryptonight|cryptoloot|crypto-loot|authedmine|coinimp|jsecoin|webminepool|xmrig|deepminer|webmr|monerominer|cn-?asm|\/miner(?:\.min)?\.js|\/cpuminer)/i;

// Monero address: 95 characters (4... or 8...), or 106 for an integrated address.
const MONERO_RE = /\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?:[1-9A-HJ-NP-Za-km-z]{11})?\b/g;

// Points per kind, before the Layer 3 cap.
const KIND_POINTS = {
  stratum_traffic: 45,
  miner_traffic: 45,
  pool_domain: 40,
  miner_service: 40,
  stratum_url: 35,
  miner_resource: 20,
  wallet: 15,
  keyword_host: 8,
  mining_port: 10,
  ws_raw_ip: 8,
  weak_port: 0
};

const KIND_LABEL = {
  stratum_traffic: 'Stratum traffic',
  miner_traffic: 'Miner WebSocket traffic',
  pool_domain: 'Mining pool',
  miner_service: 'Browser-miner service',
  stratum_url: 'Stratum address',
  miner_resource: 'Miner file',
  wallet: 'Wallet address',
  keyword_host: 'Mining word in host name',
  mining_port: 'Mining port',
  ws_raw_ip: 'WebSocket to a bare IP',
  weak_port: 'Common port (weak)'
};

// ---------- small helpers ----------
function emptyLayer3() {
  return {
    level: 'clear',        // clear | watch | flagged
    points: 0,
    reasons: [],
    findings: [],
    wallets: [],           // [{ address, where }]
    requests: 0,
    updatedAt: null
  };
}

function normalizeHost(host) {
  return String(host || '').toLowerCase().replace(/\.$/, '');
}

function isIpHost(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');
}

function isPrivateHost(host) {
  const h = normalizeHost(host);
  if (!h) return true;
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) || /^169\.254\./.test(h)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(h)) return true;
  if (h === '::1' || h === '[::1]' || /^\[?f[cd]/i.test(h)) return true;
  return false;
}

// "cdn.example.com" is first-party for the page "www.example.com"
// (same last two labels). Good enough without a public-suffix list.
function sameSite(a, b) {
  a = normalizeHost(a); b = normalizeHost(b);
  if (!a || !b) return false;
  if (a === b) return true;
  const base = (h) => h.split('.').slice(-2).join('.');
  return !isIpHost(a) && !isIpHost(b) && base(a) === base(b);
}

function matchKnownDomain(host) {
  const labels = normalizeHost(host).split('.');
  for (let i = 0; i < labels.length - 1; i++) {
    const kind = KNOWN_DOMAINS.get(labels.slice(i).join('.'));
    if (kind) return { kind, domain: labels.slice(i).join('.') };
  }
  return null;
}

function hostLooksLikeMining(host) {
  const h = normalizeHost(host);
  if (isIpHost(h)) return null;
  for (const word of HOST_WORDS) if (h.includes(word)) return word;
  const labels = h.split('.');
  const subLabels = labels.slice(0, -2);
  for (const label of subLabels) {
    if (HOST_LABELS.has(label) || /^xmr[-\d]/.test(label)) return label;
  }
  return null;
}

function shortWallet(address) {
  return address.length > 16 ? address.slice(0, 8) + '…' + address.slice(-6) : address;
}

function makeFinding(kind, severity, host, port, detail, source) {
  return {
    key: kind + '|' + (host || '') + '|' + (port || ''),
    kind,
    severity,
    points: KIND_POINTS[kind] || 0,
    host: host || null,
    port: port || null,
    detail,
    source: source || 'request',
    count: 1,
    ts: Date.now()
  };
}

// Adds a finding, or bumps the counter of the same one. Returns the finding when it is NEW.
// quiet = true: an existing finding is left alone (used for data that is re-sent every few seconds).
function addFinding(l3, finding, quiet) {
  const existing = l3.findings.find((f) => f.key === finding.key);
  if (existing) { if (!quiet) existing.count++; return null; }
  if (l3.findings.length >= LAYER3_LIMITS.maxFindings) return null;
  l3.findings.push(finding);
  l3.updatedAt = Date.now();
  return finding;
}

// ---------- wallets ----------
function findWallets(text, limit) {
  const out = [];
  const s = String(text || '').slice(0, 400000);
  if (s.length < 95) return out;
  MONERO_RE.lastIndex = 0;
  let m;
  while ((m = MONERO_RE.exec(s)) && out.length < (limit || 3)) {
    if (!out.includes(m[0])) out.push(m[0]);
  }
  return out;
}

// Records wallets and returns the NEW findings it created.
function addWallets(l3, addresses, where) {
  const created = [];
  for (const address of addresses || []) {
    if (l3.wallets.some((w) => w.address === address)) continue;
    if (l3.wallets.length >= LAYER3_LIMITS.maxWallets) break;
    l3.wallets.push({ address, where: where || 'page' });
    // one finding per wallet (the address is part of the key)
    const finding = makeFinding('wallet', 'possible', null, shortWallet(address),
      'Monero wallet address ' + shortWallet(address) + ' found in ' + (where || 'the page'), 'page');
    const f = addFinding(l3, finding);
    if (f) created.push(f);
  }
  return created;
}

// ---------- network requests ----------
// details: { url, type }, pageHost: host of the page that made the request.
// Returns an array of findings (not yet added to the state).
function classifyRequest(details, pageHost) {
  const out = [];
  let u;
  try { u = new URL(details.url); } catch (e) { return out; }

  const type = details.type || '';
  const host = normalizeHost(u.hostname);
  const protocol = u.protocol;
  const isWs = protocol === 'ws:' || protocol === 'wss:' || type === 'websocket';
  const port = Number(u.port) || (protocol === 'https:' || protocol === 'wss:' ? 443 : 80);

  // Opening a pool's own website is not mining, and neither is a local dev server.
  if (type === 'main_frame') return out;
  if (isPrivateHost(host)) return out;
  const firstParty = sameSite(host, pageHost);

  if (/^stratum\+/i.test(details.url) || protocol.startsWith('stratum')) {
    out.push(makeFinding('stratum_url', 'strong', host, port, 'Stratum address ' + host + ':' + port, 'request'));
  }

  const known = matchKnownDomain(host);
  let hostFlagged = false;
  if (known && (!firstParty || isWs)) {
    const label = known.kind === 'pool_domain' ? 'mining pool' : 'browser-miner service';
    out.push(makeFinding(known.kind, 'strong', host, port,
      'Connects to ' + host + ', a known ' + label + ' (' + known.domain + ')', 'request'));
    hostFlagged = true;
  } else if (!known && !firstParty) {
    const word = hostLooksLikeMining(host);
    if (word) {
      out.push(makeFinding('keyword_host', 'possible', host, port,
        'Host name ' + host + ' contains the mining word "' + word + '"', 'request'));
      hostFlagged = true;
    }
  }

  if (!firstParty || isWs) {
    if (MINING_PORTS.has(port)) {
      if (!hostFlagged) {
        out.push(makeFinding('mining_port', 'possible', host, port,
          host + ':' + port + ' uses a port that mining pools use', 'request'));
      }
    } else if (WEAK_PORTS.has(port) && u.port) {
      out.push(makeFinding('weak_port', 'weak', host, port,
        host + ':' + port + ' uses a common port that some miners also use', 'request'));
    }
    if (isWs && isIpHost(host) && port !== 80 && port !== 443) {
      out.push(makeFinding('ws_raw_ip', 'possible', host, port,
        'WebSocket straight to the IP address ' + host + ':' + port, 'request'));
    }
  }

  if (!firstParty || /\.(js|wasm)(\?|$)/i.test(u.pathname)) {
    if (MINER_FILE_RE.test(u.pathname + u.search)) {
      out.push(makeFinding('miner_resource', 'strong', host, port,
        'Loads a file named like a miner: ' + (u.pathname.length > 60 ? u.pathname.slice(0, 57) + '…' : u.pathname), 'request'));
    }
  }

  return out;
}

// Wallets can ride in the URL (for example ?user=4...). Returns the addresses found.
function walletsInUrl(url) {
  try { return findWallets(decodeURIComponent(String(url)), 2); } catch (e) { return findWallets(url, 2); }
}

// ---------- traffic seen inside the page (page-hook.js) ----------
// ws = { url, host, port, suspicious, frames: { stratum, minerAuth, job, submit }, wallets: [] }
// Returns NEW findings.
// true when the page saw miner-style messages on this socket (those get their own, stronger findings)
function fr0(ws) {
  const f = ws.frames || {};
  return !!(f.stratum || f.minerAuth || f.job || f.submit);
}

function mergePageWebSockets(l3, websockets, pageHost) {
  const created = [];
  for (const ws of websockets || []) {
    if (!ws || typeof ws.url !== 'string') continue;
    const host = normalizeHost(ws.host);
    const port = Number(ws.port) || null;

    const fromUrl = classifyRequest({ url: ws.url, type: 'websocket' }, pageHost);
    for (const f of fromUrl) {
      const added = addFinding(l3, f, true);
      if (added) created.push(added);
    }
    // The page's own sensor also flags words like "minero" that the host rules do not know.
    const sawMinerMessages = fr0(ws);
    if (ws.suspicious && !sawMinerMessages && !fromUrl.length && !l3.findings.some((x) => x.host === host)) {
      const f = addFinding(l3, makeFinding('keyword_host', 'possible', host, port,
        'The page flagged the WebSocket address ' + host + ':' + port + ' as mining-like', 'page'), true);
      if (f) created.push(f);
    }

    const fr = ws.frames || {};
    if (fr.stratum) {
      const f = addFinding(l3, makeFinding('stratum_traffic', 'strong', host, port,
        'Stratum mining messages (login / job / submit) travel over the WebSocket to ' + host, 'page'), true);
      if (f) created.push(f);
    }
    if (fr.minerAuth || fr.job || fr.submit) {
      const bits = [fr.minerAuth ? 'site-key login' : null, fr.job ? 'mining jobs' : null, fr.submit ? 'share submissions' : null].filter(Boolean);
      const f = addFinding(l3, makeFinding('miner_traffic', 'strong', host, port,
        'Browser-miner messages (' + bits.join(', ') + ') travel over the WebSocket to ' + host, 'page'), true);
      if (f) created.push(f);
    }
    created.push(...addWallets(l3, (ws.wallets || []).filter((w) => typeof w === 'string' && w.length >= 95 && w.length <= 106), 'a WebSocket message'));
  }
  return created;
}

// ---------- scoring ----------
function scoreLayer3(l3) {
  const reasons = [];
  const byKind = {};
  for (const f of l3.findings) (byKind[f.kind] = byKind[f.kind] || []).push(f);

  let points = 0;
  let strong = 0, possible = 0;
  for (const [kind, list] of Object.entries(byKind)) {
    const base = KIND_POINTS[kind] || 0;
    if (!base) continue;
    // The first finding of a kind earns full points; more of the same kind add a little.
    points += base + Math.min(10, 5 * (list.length - 1));
    if (list.some((f) => f.severity === 'strong')) strong++; else possible++;
    reasons.push(KIND_LABEL[kind] + (list.length > 1 ? ' (' + list.length + ')' : '') + ': ' + list[0].detail);
  }

  // A wallet next to a pool, stratum or miner traffic ties the pieces together.
  const hasMiningLink = byKind.pool_domain || byKind.miner_service || byKind.stratum_url || byKind.stratum_traffic || byKind.miner_traffic;
  if (byKind.wallet && hasMiningLink) {
    points += 10;
    reasons.push('A wallet address appears together with mining traffic');
  }

  // Weak signs (common ports) only help when something stronger is already there.
  const weakN = (byKind.weak_port || []).length;
  if (weakN && (strong || possible)) points += Math.min(4, weakN * 2);

  points = Math.min(LAYER3_LIMITS.maxPoints, points);
  const level = strong ? 'flagged' : possible ? 'watch' : 'clear';
  return { points, level, reasons };
}

function refreshLayer3(l3) {
  Object.assign(l3, scoreLayer3(l3));
  return l3;
}

// Hosts worth a VirusTotal look: flagged hosts first, then everything else.
function flaggedHosts(l3) {
  const out = [];
  for (const f of l3.findings) {
    if (f.host && f.severity !== 'weak' && !out.includes(f.host)) out.push(f.host);
  }
  return out;
}

// Big, well-known hosts that are not worth spending a rate-limited VirusTotal lookup on.
const COMMON_SAFE_SUFFIXES = [
  'google.com', 'gstatic.com', 'googleapis.com', 'googleusercontent.com', 'doubleclick.net', 'youtube.com', 'ytimg.com',
  'microsoft.com', 'live.com', 'office.com', 'windows.net', 'bing.com', 'apple.com', 'icloud.com',
  'cloudflare.com', 'cloudfront.net', 'akamaihd.net', 'akamaized.net', 'fastly.net', 'jsdelivr.net', 'cdnjs.com',
  'facebook.com', 'fbcdn.net', 'twitter.com', 'twimg.com', 'linkedin.com', 'github.com', 'githubusercontent.com',
  'amazon.com', 'amazonaws.com', 'wikipedia.org', 'wikimedia.org', 'mozilla.org', 'mozilla.net'
];
function isCommonSafeHost(host) {
  const h = normalizeHost(host);
  return COMMON_SAFE_SUFFIXES.some((d) => h === d || h.endsWith('.' + d));
}

if (typeof module !== 'undefined') {
  module.exports = {
    LAYER3_LIMITS, POOL_DOMAINS, MINER_SERVICE_DOMAINS, MINING_PORTS, WEAK_PORTS, KIND_POINTS, KIND_LABEL,
    emptyLayer3, normalizeHost, isIpHost, isPrivateHost, sameSite, matchKnownDomain, hostLooksLikeMining,
    shortWallet, makeFinding, addFinding, findWallets, addWallets, classifyRequest, walletsInUrl,
    mergePageWebSockets, scoreLayer3, refreshLayer3, flaggedHosts, isCommonSafeHost
  };
}
