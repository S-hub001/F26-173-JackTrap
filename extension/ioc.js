// Local IOC (indicator of compromise) database.
// Loaded by background.js with importScripts(); ioc_monitor.js connects it to the per-tab state.
// Part 1 is pure functions (no Chrome APIs) so Node tests can run them.
// Part 2 is a small loader that reads the bundled seed file plus whatever was
// downloaded or added by the user, and keeps one in-memory index.
//
// What an IOC is here: a domain, an IP address or a script hash that is
// already known to belong to browser mining. A hit is strong evidence, and it
// costs one Map lookup, so it runs before any expensive check or API call.

/* global TextEncoder, crypto */
const IOC_SEED_FILE = 'ioc-seed.json';
const IOC_FEED_KEY = 'jacktrap_ioc_feed';     // downloaded lists (chrome.storage.local)
const IOC_CUSTOM_KEY = 'jacktrap_ioc_custom'; // user-added entries and allowlist

// Optional online lists, e.g. { name: 'CoinBlockerLists', url: 'https://.../hosts', category: 'browser-miner' }.
// Empty on purpose: check each list's licence and that its URL is alive before adding it.
const IOC_FEEDS = [];

const IOC_LIMITS = {
  maxDomains: 60000,
  maxIps: 5000,
  maxHashes: 5000,
  maxFeedBytes: 3 * 1024 * 1024,
  fetchTimeoutMs: 15000
};

// Points added to the 0-100 score. A known browser-miner domain is near-conclusive.
const IOC_POINTS = { 'browser-miner': 60, pool: 35, other: 35 };
const IOC_POINTS_CAP = 70;

// ---------- cleaning ----------
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6_RE = /^[0-9a-f]*:[0-9a-f:]*:[0-9a-f:]*$/i;
const DOMAIN_RE = /^(?=.{3,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$/;
const HASH_RE = /^[0-9a-f]{64}$/;

function normalizeIp(value) {
  if (typeof value !== 'string') return null;
  const ip = value.trim().toLowerCase();
  if (IPV4_RE.test(ip)) return ip.split('.').every((n) => Number(n) <= 255) ? ip : null;
  return IPV6_RE.test(ip) ? ip : null;
}

function normalizeDomain(value) {
  if (typeof value !== 'string') return null;
  const d = value.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
  if (IPV4_RE.test(d)) return null; // "1.2.3.44" would otherwise look like a domain
  return DOMAIN_RE.test(d) ? d : null;
}

function normalizeHash(value) {
  if (typeof value !== 'string') return null;
  const h = value.trim().toLowerCase();
  return HASH_RE.test(h) ? h : null;
}

// ---------- reading list files ----------
// Understands: hosts files ("0.0.0.0 bad.example"), plain lists, and
// uBlock/Adblock domain rules ("||bad.example^"). Comments are skipped.
function parseFeedText(text) {
  const domains = new Set();
  const ips = new Set();
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    let line = rawLine.replace(/\s+#.*$/, '').trim();
    if (!line || line[0] === '#' || line[0] === '!' || line[0] === '[') continue;

    let token;
    if (line.startsWith('||')) {
      token = line.slice(2).split(/[\^/$:*]/)[0];
    } else {
      const parts = line.split(/\s+/);
      token = parts.length >= 2 && normalizeIp(parts[0]) ? parts[1] : parts[0];
    }

    const ip = normalizeIp(token);
    if (ip) { if (ips.size < IOC_LIMITS.maxIps) ips.add(ip); continue; }
    const domain = normalizeDomain(token);
    if (domain && domain !== 'localhost' && domains.size < IOC_LIMITS.maxDomains) domains.add(domain);
  }
  return { domains: [...domains], ips: [...ips] };
}

// ---------- the index ----------
function emptyIndex() {
  return {
    domains: new Map(), // domain -> { category, source }
    ips: new Map(),
    hashes: new Map(),
    allow: new Set(),   // domains that must never match (fixes bad list entries)
    counts: { domains: 0, ips: 0, hashes: 0 }
  };
}

// sources = [{ name, data: { domains, ips, hashes, allow, category } }]
// domains/ips may be plain strings or { d | ip | h, cat }.
// The first source to list an indicator wins, so put the seed file first.
function buildIndex(sources) {
  const index = emptyIndex();
  for (const src of sources || []) {
    const data = (src && src.data) || {};
    const defaultCat = data.category || 'other';
    const add = (map, key, entry, limit) => {
      if (!key || map.has(key) || map.size >= limit) return;
      const cat = entry && typeof entry === 'object' && entry.cat ? entry.cat : defaultCat;
      map.set(key, { category: cat, source: src.name || 'unknown' });
    };
    for (const e of Array.isArray(data.domains) ? data.domains : []) {
      add(index.domains, normalizeDomain(typeof e === 'string' ? e : e && e.d), e, IOC_LIMITS.maxDomains);
    }
    for (const e of Array.isArray(data.ips) ? data.ips : []) {
      add(index.ips, normalizeIp(typeof e === 'string' ? e : e && e.ip), e, IOC_LIMITS.maxIps);
    }
    for (const e of Array.isArray(data.hashes) ? data.hashes : []) {
      add(index.hashes, normalizeHash(typeof e === 'string' ? e : e && e.h), e, IOC_LIMITS.maxHashes);
    }
    for (const a of Array.isArray(data.allow) ? data.allow : []) {
      const d = normalizeDomain(a);
      if (d) index.allow.add(d);
    }
  }
  index.counts = { domains: index.domains.size, ips: index.ips.size, hashes: index.hashes.size };
  return index;
}

// "a.b.pool.example" is checked as a.b.pool.example, b.pool.example, pool.example.
// The bare last label ("example" / "com") is never checked.
function hostSuffixes(host) {
  const labels = String(host || '').toLowerCase().replace(/\.$/, '').split('.');
  const out = [];
  for (let i = 0; i <= labels.length - 2; i++) out.push(labels.slice(i).join('.'));
  return out;
}

function matchIp(index, ip) {
  const clean = normalizeIp(ip);
  const entry = clean && index.ips.get(clean);
  return entry ? { type: 'ip', indicator: clean, category: entry.category, source: entry.source } : null;
}

function matchDomain(index, host) {
  if (!host) return null;
  if (normalizeIp(host)) return matchIp(index, host);
  const suffixes = hostSuffixes(host);
  if (suffixes.some((s) => index.allow.has(s))) return null;
  for (const s of suffixes) {
    const entry = index.domains.get(s);
    if (entry) return { type: 'domain', indicator: s, category: entry.category, source: entry.source };
  }
  return null;
}

function matchHash(index, hash) {
  const clean = normalizeHash(hash);
  const entry = clean && index.hashes.get(clean);
  return entry ? { type: 'hash', indicator: clean, category: entry.category, source: entry.source } : null;
}

// SHA-256 of a script's text, for matching known miner files by content.
async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(String(text));
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

// Score points for the hits found on one page.
function iocPoints(hits) {
  if (!hits || !hits.length) return 0;
  const best = Math.max(...hits.map((h) => (IOC_POINTS[h.category] != null ? IOC_POINTS[h.category] : IOC_POINTS.other)));
  return Math.min(IOC_POINTS_CAP, best + 5 * (hits.length - 1));
}

// ---------- loading (uses Chrome APIs) ----------
let iocIndex = null;
let iocLoading = null;

async function loadIocIndex() {
  const sources = [];
  let meta = { seedUpdated: null, seedVersion: null, seedLoaded: false };
  try {
    const res = await fetch(chrome.runtime.getURL(IOC_SEED_FILE));
    const seed = await res.json();
    sources.push({ name: 'bundled seed', data: seed });
    meta = { seedUpdated: seed.updated || null, seedVersion: seed.version || null, seedLoaded: true };
  } catch (e) { /* no seed file: continue with the rest */ }

  let store = {};
  try { store = await chrome.storage.local.get([IOC_FEED_KEY, IOC_CUSTOM_KEY]); } catch (e) { /* storage unavailable */ }
  const feed = store[IOC_FEED_KEY];
  if (feed && feed.data) sources.push({ name: feed.name || 'downloaded list', data: feed.data });
  if (store[IOC_CUSTOM_KEY]) sources.push({ name: 'added by you', data: store[IOC_CUSTOM_KEY] });
  const index = buildIndex(sources);
  index.meta = meta;
  return index;
}

// One shared load, so the many first requests of a page do not each rebuild it.
function getIocIndex() {
  if (iocIndex) return Promise.resolve(iocIndex);
  if (!iocLoading) {
    iocLoading = loadIocIndex()
      .then((idx) => { iocIndex = idx; return idx; })
      .finally(() => { iocLoading = null; });
  }
  return iocLoading;
}

function resetIocIndex() { iocIndex = null; }

// Downloads at most maxBytes. A list cut off halfway is rejected, not half-used.
async function fetchFeedText(url) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), IOC_LIMITS.fetchTimeoutMs);
  try {
    const res = await fetch(url, { signal: ctrl.signal, credentials: 'omit', cache: 'no-cache' });
    if (!res.ok || !res.body) return null;
    const reader = res.body.getReader();
    const decoder = new TextDecoder('utf-8', { fatal: false });
    let received = 0;
    let text = '';
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.length;
      if (received > IOC_LIMITS.maxFeedBytes) { ctrl.abort(); return null; }
      text += decoder.decode(value, { stream: true });
    }
    return text;
  } catch (e) {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// Refreshes the downloaded lists. If every download fails, the old copy is kept.
async function updateIocFeeds(feeds) {
  const list = feeds || IOC_FEEDS;
  if (!list.length) return { ok: false, reason: 'no_feeds' };
  const domains = new Set();
  const ips = new Set();
  let okFeeds = 0;
  for (const feed of list) {
    const text = await fetchFeedText(feed.url);
    if (text == null) continue;
    const parsed = parseFeedText(text);
    parsed.domains.forEach((d) => domains.add(d));
    parsed.ips.forEach((ip) => ips.add(ip));
    okFeeds++;
  }
  if (!okFeeds) return { ok: false, reason: 'download_failed' };
  await chrome.storage.local.set({
    [IOC_FEED_KEY]: {
      ts: Date.now(),
      name: list.map((f) => f.name).join(' + '),
      data: { category: list[0].category || 'browser-miner', domains: [...domains], ips: [...ips] }
    }
  });
  resetIocIndex();
  return { ok: true, domains: domains.size, ips: ips.size, feeds: okFeeds };
}

// ---------- helpers for the popup / dashboard (lookup, summary, user allow list) ----------
// Counts per category, for the "what is in the list" chart.
function iocCategoryCounts(index) {
  const out = {};
  for (const entry of index.domains.values()) out[entry.category] = (out[entry.category] || 0) + 1;
  return out;
}

// One answer for "is this host on the list?": a match, an allowlisted host, or nothing.
function lookupHost(index, input) {
  let host = String(input || '').trim().toLowerCase();
  if (!host) return { ok: false, error: 'empty' };
  try { if (/^[a-z][a-z0-9+.-]*:\/\//.test(host)) host = new URL(host).hostname; } catch (e) { /* use as typed */ }
  host = host.replace(/\/.*$/, '').replace(/:\d+$/, '').replace(/\.$/, '');
  if (!normalizeIp(host) && !normalizeDomain(host)) return { ok: false, error: 'invalid', host };
  const allowed = hostSuffixes(host).some((s) => index.allow.has(s));
  return { ok: true, host, allowed, match: matchDomain(index, host) };
}

// The user's own additions (the allow list that fixes a wrong hit). Stored in chrome.storage.local.
async function readIocCustom() {
  const store = await chrome.storage.local.get(IOC_CUSTOM_KEY);
  const c = store[IOC_CUSTOM_KEY] || {};
  return { allow: Array.isArray(c.allow) ? c.allow.slice() : [], domains: c.domains || [], ips: c.ips || [], hashes: c.hashes || [] };
}

async function setIocAllowed(domain, allowed) {
  const d = normalizeDomain(domain) || normalizeIp(domain);
  if (!d) return { ok: false, error: 'invalid' };
  const custom = await readIocCustom();
  const set = new Set(custom.allow);
  if (allowed) set.add(d); else set.delete(d);
  custom.allow = [...set].slice(0, 500);
  await chrome.storage.local.set({ [IOC_CUSTOM_KEY]: custom });
  resetIocIndex();
  return { ok: true, allow: custom.allow };
}

if (typeof module !== 'undefined') {
  module.exports = {
    IOC_LIMITS, IOC_POINTS, IOC_POINTS_CAP, normalizeDomain, normalizeIp, normalizeHash,
    parseFeedText, emptyIndex, buildIndex, hostSuffixes, matchDomain, matchIp, matchHash,
    sha256Hex, iocPoints, updateIocFeeds, fetchFeedText, getIocIndex, resetIocIndex,
    iocCategoryCounts, lookupHost, readIocCustom, setIocAllowed, loadIocIndex
  };
}
