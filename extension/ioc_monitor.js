// IOC monitor: the glue between the local IOC database (ioc.js) and the per-tab state kept by
// background.js. Loaded with importScripts() after ioc.js and layer3_network.js. Everything here
// runs inside the service worker; the popup and dashboard only read the result (state.ioc).
//
// What it does:
//   - checkIoc():  looks one host (and optionally its IP) up in the database. One Map lookup,
//                  no network, no VirusTotal quota. Called for new request hosts, WebSocket
//                  hosts, script addresses and server IPs.
//   - iocScore():  the points a tab gets from its hits (see IOC_POINTS in ioc.js).
//   - three small messages for the UI: GET_IOC_INFO, IOC_LOOKUP, IOC_ALLOW / IOC_UNALLOW.
//
// Double counting: Layer 3 already scores the ~45 best-known pools and miner services. A hit that
// Layer 3 knows too is still SHOWN (so the list is complete) but adds no extra points.

/* global tabStates, addLogEntry, recompute, matchKnownDomain, sameSite, getIocIndex, matchDomain, matchIp, iocPoints,
   iocCategoryCounts, lookupHost, readIocCustom, setIocAllowed, resetIocIndex */

const IOC_HIT_LIMIT = 30; // per page

function emptyIocState() {
  return { hits: [] };    // [{ indicator, host, via, category, source, counted, ts }]
}

// Points from the hits that Layer 3 did not already count.
function iocScore(state) {
  const hits = ((state && state.ioc && state.ioc.hits) || []).filter((h) => h.counted);
  return iocPoints(hits);
}

// via: "request" | "websocket" | "script"
async function checkIoc(state, tabId, { host, ip, via }) {
  try {
    if (!state || state.trusted || (!host && !ip)) return;
    const index = await getIocIndex();
    const hit = (host && matchDomain(index, host)) || (ip && matchIp(index, ip)) || null;
    if (!hit) return;

    // A pool is a legitimate service. Being ON the pool's own website is not mining;
    // a different page that contacts the pool is.
    if (hit.category === 'pool' && state.hostname) {
      const own = matchDomain(index, state.hostname);
      if (own && own.indicator === hit.indicator) return;
      if (host && sameSite(host, state.hostname)) return; // e.g. the page 2miners.com talking to xmr.2miners.com
    }
    // The tab may have moved on while the list was loading: do not blame the new page.
    if (tabStates.get(tabId) !== state) return;
    if (state.ioc.hits.some((h) => h.indicator === hit.indicator)) return;
    if (state.ioc.hits.length >= IOC_HIT_LIMIT) return;

    const shownHost = host || ip;
    const counted = !(host && matchKnownDomain(host));
    state.ioc.hits.push({
      indicator: hit.indicator, host: shownHost, via, category: hit.category, source: hit.source, counted, ts: Date.now()
    });
    state.lastUpdated = Date.now();
    recompute(tabId, state);
    addLogEntry({
      tabId,
      hostname: state.hostname,
      type: 'ioc_match',
      severity: hit.category === 'browser-miner' ? 'critical' : 'elevated',
      detail: `${shownHost} is on the local mining list (${hit.indicator}, ${hit.category}, via ${via})`
    });
  } catch (e) { /* the database is an extra: never break monitoring */ }
}

// ---------- messages for the popup and dashboard ----------
async function iocInfo() {
  const index = await getIocIndex();
  const custom = await readIocCustom();
  return {
    counts: index.counts,
    categories: iocCategoryCounts(index),
    updated: (index.meta && index.meta.seedUpdated) || null,
    seedLoaded: !!(index.meta && index.meta.seedLoaded),
    allow: custom.allow
  };
}

// Removes hits on every open tab that the user just allowed, then rescoring.
function dropAllowedHits(domain) {
  for (const [id, st] of tabStates) {
    if (!st.ioc || !st.ioc.hits.length) continue;
    const kept = st.ioc.hits.filter((h) => h.indicator !== domain && !String(h.host || '').endsWith('.' + domain) && h.host !== domain);
    if (kept.length !== st.ioc.hits.length) { st.ioc.hits = kept; recompute(id, st); }
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg.type !== 'string') return;

  if (msg.type === 'GET_IOC_INFO') {
    iocInfo().then((info) => sendResponse({ info })).catch(() => sendResponse({ info: null }));
    return true;
  }
  if (msg.type === 'IOC_LOOKUP') {
    getIocIndex().then((index) => sendResponse(lookupHost(index, msg.host))).catch(() => sendResponse({ ok: false, error: 'unavailable' }));
    return true;
  }
  if (msg.type === 'IOC_ALLOW' || msg.type === 'IOC_UNALLOW') {
    const allow = msg.type === 'IOC_ALLOW';
    setIocAllowed(msg.domain, allow).then((res) => {
      if (res.ok && allow) dropAllowedHits(String(msg.domain).trim().toLowerCase());
      sendResponse(res);
    }).catch(() => sendResponse({ ok: false, error: 'unavailable' }));
    return true;
  }
});
