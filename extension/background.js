// ===== JackTrap — background service worker (v1.4.0) =====
// This file is the conductor: it keeps one state object per tab, receives signals from every
// layer, adds up the score and answers the popup and dashboard. The layer logic lives in:
//   layer0_system.js   whole-machine CPU / memory
//   layer1_static.js   signature scan of page scripts (+ layer1_signatures.js, layer1_page_scan.js)
//   layer2_dynamic.js  per-tab behavior scoring (+ layer2_measure.js debugger, layer2_3_page_hook.js sensors)
//   layer3_network.js  pools, Stratum, WebSocket miners, wallets, odd hosts/ports/files
//   layer4_intel.js    local blocklist + VirusTotal
//   ioc.js, ioc_monitor.js   local IOC database (known mining domains / IPs) checked against every host
// NOTE (important limitation): a browser extension has NO API to enumerate
// OS-level processes, per-process GPU use or thread counts. Per-tab numbers come
// from two places:
//   inside the page  -> page-hook.js (event loop delay, workers, WASM, heap ...)
//   outside the page -> the debugger's Performance.getMetrics for ONE tab
//                       (CPU of that tab's process, main thread, JS heap)
// Layer 3 (network) and Layer 4 (threat intelligence) are described further down.

/* global SIGNATURES, SETTINGS_KEY, loadSettings, saveSettings, normalizeSettings, readSystemCpuPercent, readSystemMemory,
   vtLookup, getApiKey, pickVtCandidates, describeVt, summarizeVtCache, getAllVtResults, classifyAttachError, readDebuggerSeries,
   readNativeProcessInfo, delay, activeSignatures, scanSources, mergeHitMaps,
   summarize, emptyLayer1, isFetchableUrl, isThirdParty, LAYER1_LIMITS, analyzeSources, absorbAnalysis,
   wasmToFindings, findingsToHitMap,
   emptyLayer2, mergeDynamic, metricsToMap, processFromSeries, processFromNative, scoreLayer2,
   emptyLayer3, classifyRequest, walletsInUrl, findWallets, addWallets, addFinding,
   mergePageWebSockets, refreshLayer3, flaggedHosts, isCommonSafeHost, isPrivateHost, isIpHost,
   sameSite, KIND_LABEL,
   emptyIocState, iocScore, checkIoc */
// Layer 1 order matters: parser and WASM reader first, then the analyzer, then the scanner that uses them.
importScripts("settings.js", "layer0_system.js", "layer1_signatures.js", "acorn.js", "wasm_inspect.js", "static_analysis.js", "layer1_static.js", "layer2_dynamic.js", "layer2_measure.js", "layer3_network.js", "layer4_intel.js", "ioc.js", "ioc_monitor.js");

const tabStates = new Map(); // tabId -> state
const diag = { startedAt: Date.now(), requestsSeen: 0, telemetryMessages: 0, lastTelemetryAt: null, lastRequestAt: null };

// ---------- Persistent event log (backs the full-dashboard tab) ----------
// tabStates is in-memory only and resets on navigation/SW restart, so
// anything worth reviewing later (a suspicious connection, a score jumping
// into "elevated"/"high", a VT scan result) also gets written here, to
// chrome.storage.local, capped at EVENT_LOG_MAX entries.
const EVENT_LOG_KEY = "jacktrap_eventLog";
const EVENT_LOG_MAX = 300;

// Serialized so concurrent callers can't race: read-modify-write on the
// same storage key from two calls at once would let the second overwrite
// the first, silently dropping an entry.
let logWriteTail = Promise.resolve();
function addLogEntry(entry) {
  const run = logWriteTail.then(async () => {
    try {
      const store = await chrome.storage.local.get(EVENT_LOG_KEY);
      const log = store[EVENT_LOG_KEY] || [];
      log.push({ ts: Date.now(), ...entry });
      if (log.length > EVENT_LOG_MAX) log.splice(0, log.length - EVENT_LOG_MAX);
      await chrome.storage.local.set({ [EVENT_LOG_KEY]: log });
    } catch (e) {}
  });
  logWriteTail = run.catch(() => {});
  return run;
}

function scoreTier(score) {
  if (score >= 60) return "high";
  if (score >= 30) return "elevated";
  if (score > 0) return "low";
  return "none";
}

// Logs a score-threshold crossing at most once per tier, per navigation.
function maybeLogScoreTier(state) {
  if (state.trusted) return;
  const tier = scoreTier(state.score);
  if (tier !== state.lastLoggedTier && (tier === "elevated" || tier === "high")) {
    addLogEntry({
      tabId: state.tabId,
      hostname: state.hostname,
      type: "score_threshold",
      detail: `Suspicion score reached ${state.score}/100 (${tier}) on ${state.hostname || "unknown host"}`
    });
  }
  state.lastLoggedTier = tier;
}

function freshState(tabId) {
  return {
    tabId,
    hostname: null,
    url: null,
    startedAt: Date.now(),
    requestsByHost: {},        // host -> {count, ips:[], ports:[], types:[]}
    suspiciousConnections: [], // {host, ip, port, reason, kind, severity} (from Layer 3 findings)
    telemetry: {
      wasmInstantiations: 0,
      workersCreated: 0,
      suspiciousWorkerNames: [],
      suspiciousWasm: [],
      websockets: [],
      longTaskTotalMs: 0,
      longTaskEvents: 0,
      memSamples: []
    },
    score: 0,
    vt: { checked: false, malicious: 0, suspicious: 0, lastCheckedAt: null, flaggedIndicators: [] },
    layer1: emptyLayer1(),     // static JavaScript scan (see layer1.js)
    layer2: emptyLayer2(),     // dynamic behavior of THIS tab (see layer2.js)
    layer3: emptyLayer3(),     // network analysis (see layer3.js)
    ioc: emptyIocState(),      // hits in the local IOC database (see ioc.js, ioc_monitor.js)
    breakdown: { behavior: 0, network: 0, intel: 0, static: 0, dynamic: 0, ioc: 0 }, // where the score comes from
    measurements: [],          // one entry per "Measure this tab": { t, cpu, main, other }
    history: [],               // one point every ~4 s: { t, score, lag, busy, workers, heapMb, cpu, l3 }
    trusted: false,            // the user marked this site as trusted (not scored, not alerted)
    lastLoggedTier: "none",
    badgeText: null,
    lastUpdated: Date.now()
  };
}

function getState(tabId) {
  if (!tabStates.has(tabId)) tabStates.set(tabId, freshState(tabId));
  return tabStates.get(tabId);
}

function resetState(tabId, url) {
  const s = freshState(tabId);
  try { s.hostname = new URL(url).hostname; } catch (e) {}
  s.url = url;
  tabStates.set(tabId, s);
  return s;
}

// ---------- Scoring ----------
function computeScore(state) {
  const t = state.telemetry;
  const parts = { behavior: 0, network: 0, intel: 0, static: 0, dynamic: 0, ioc: 0 };

  // page behavior seen from inside the page
  if (t.wasmInstantiations > 0) parts.behavior += Math.min(25, 10 + t.wasmInstantiations * 3);
  if (t.workersCreated > 2) parts.behavior += 10;
  if (t.suspiciousWorkerNames.length > 0) parts.behavior += 30;
  if ((t.suspiciousWasm || []).length > 0) parts.behavior += 30;

  if (t.longTaskTotalMs > 6000) parts.behavior += 25;
  else if (t.longTaskTotalMs > 3000) parts.behavior += 15;
  else if (t.longTaskTotalMs > 1000) parts.behavior += 5;

  // Sustained JS heap growth across samples = possible hashing buffers churn
  const mem = t.memSamples;
  if (mem.length >= 4) {
    const growth = mem[mem.length - 1].used - mem[0].used;
    if (growth > 50 * 1024 * 1024) parts.behavior += 15; // >50MB net growth while idle-ish
  }

  // Layer 3: pools, Stratum, miner WebSockets, wallets, odd hosts/ports/files
  parts.network = (state.layer3 && state.layer3.points) || 0;

  // Layer 4: an externally-verified malicious verdict is a strong,
  // independently-confirmed signal, so it's weighted to push the score into
  // the "high" tier on its own. A suspicious-only verdict is a smaller nudge.
  if (state.vt) {
    if (state.vt.malicious > 0) parts.intel = 70;
    else if (state.vt.suspicious > 0) parts.intel = 25;
  }

  // Layer 1: static scan of the page's scripts (see layer1Points).
  parts.static = (state.layer1 && state.layer1.points) || 0;
  // Layer 2: dynamic behavior of this tab (see scoreLayer2).
  parts.dynamic = (state.layer2 && state.layer2.points) || 0;
  // Local IOC database: a known mining domain/IP (only hits Layer 3 did not already count).
  parts.ioc = iocScore(state);

  state.breakdown = parts;
  const total = parts.behavior + parts.network + parts.intel + parts.static + parts.dynamic + parts.ioc;
  state.score = state.trusted ? 0 : Math.max(0, Math.min(100, Math.round(total)));
  return state.score;
}

// Settings are kept in memory so scoring never has to wait for storage.
let settingsCache = normalizeSettings(null);
loadSettings().then((v) => { settingsCache = v; });
function isTrustedHost(host) {
  const h = String(host || "").toLowerCase();
  return !!h && settingsCache.trustedHosts.some((t) => h === t || h.endsWith("." + t));
}

function updateBadge(tabId, state) {
  const score = state.score;
  let text = "", color = "#4CAF50";
  if (state.trusted) { text = "✓"; color = "#17754A"; }
  else if (score >= 60) { text = "!!"; color = "#D32F2F"; }
  else if (score >= 30) { text = "!"; color = "#F9A825"; }
  else if (score > 0) { text = "·"; color = "#4CAF50"; }
  if (state.badgeText === text) return; // nothing changed: skip two extension API calls
  state.badgeText = text;
  try {
    chrome.action.setBadgeText({ tabId, text });
    chrome.action.setBadgeBackgroundColor({ tabId, color });
  } catch (e) {}
}

function recompute(tabId, state) {
  state.trusted = isTrustedHost(state.hostname);
  refreshLayer3(state.layer3);
  computeScore(state);
  maybeLogScoreTier(state);
  updateBadge(tabId, state);
}

// Pages can fire hundreds of requests while loading. Scoring after every single one
// made pages feel slow, so updates are grouped: at most one per tab every 500 ms.
const refreshTimers = new Map();
function scheduleRefresh(tabId) {
  if (refreshTimers.has(tabId)) return;
  refreshTimers.set(tabId, setTimeout(() => {
    refreshTimers.delete(tabId);
    const state = tabStates.get(tabId);
    if (state) recompute(tabId, state);
  }, 500));
}

// ===================================================================
// Layer 3: network analysis
// ===================================================================
// Every request a tab makes is checked against layer3.js: mining pools, browser-miner
// services, Stratum addresses, mining ports, miner file names, wallet addresses in URLs.
// WebSocket traffic that page-hook.js saw (Stratum messages, miner logins) arrives with
// the telemetry below. Each NEW finding is logged once.

const HARD_SEVERITY = new Set(["stratum_traffic", "miner_traffic", "pool_domain", "miner_service", "stratum_url"]);
const AUTO_INTEL_KINDS = new Set(["pool_domain", "miner_service", "stratum_url", "stratum_traffic", "miner_traffic", "keyword_host", "mining_port", "ws_raw_ip"]);

function onNewFinding(state, f) {
  if (f.severity === "weak" || state.trusted) return;
  if (f.host) {
    if (state.suspiciousConnections.length < 30) {
      const rec = state.requestsByHost[f.host];
      state.suspiciousConnections.push({
        host: f.host, ip: (rec && rec.ips[0]) || null, port: f.port,
        reason: f.detail, kind: f.kind, severity: f.severity
      });
    }
  }
  addLogEntry({
    tabId: state.tabId,
    hostname: state.hostname,
    type: "suspicious_connection",
    severity: HARD_SEVERITY.has(f.kind) ? "critical" : "elevated",
    detail: `${KIND_LABEL[f.kind] || f.kind}: ${f.detail}`
  });
  if (f.host && AUTO_INTEL_KINDS.has(f.kind)) autoIntel(state.tabId, f.host);
}

function addFindings(state, list) {
  for (const f of list) {
    const added = addFinding(state.layer3, f);
    if (added) onNewFinding(state, added);
  }
}

function addWalletFindings(state, addresses, where) {
  if (!addresses || !addresses.length) return;
  for (const f of addWallets(state.layer3, addresses, where)) onNewFinding(state, f);
}

function onRequestStart(details) {
  if (details.tabId < 0) return;
  diag.requestsSeen++; diag.lastRequestAt = Date.now();
  const state = getState(details.tabId);
  let u;
  try { u = new URL(details.url); } catch (e) { return; }
  const host = u.hostname;
  const port = Number(u.port) || (u.protocol === "https:" || u.protocol === "wss:" ? 443 : 80);

  // Layer 1 tier 2: a downloaded .wasm file gets its instructions inspected.
  if (/\.wasm(?:$|[?#])/i.test(details.url)) inspectWasmUrl(details.tabId, details.url).catch(() => {});

  let rec = state.requestsByHost[host];
  if (!rec && Object.keys(state.requestsByHost).length < 150) {
    rec = state.requestsByHost[host] = { count: 0, ips: [], ports: [], types: [] };
  }
  if (rec) {
    rec.count++;
    if (!rec.ports.includes(port)) rec.ports.push(port);
    if (!rec.types.includes(details.type)) rec.types.push(details.type);
  }
  state.layer3.requests++;
  if (details.type !== "main_frame" && (!rec || rec.count === 1)) checkIoc(state, details.tabId, { host, via: "request" });

  addFindings(state, classifyRequest(details, state.hostname));
  if (u.search && u.search.length > 90) addWalletFindings(state, walletsInUrl(details.url), "a request address");

  state.lastUpdated = Date.now();
  scheduleRefresh(details.tabId);
}

// The IP address is only known once the server answers.
function onResponseStarted(details) {
  if (details.tabId < 0 || !details.ip) return;
  const state = tabStates.get(details.tabId);
  if (!state) return;
  let host;
  try { host = new URL(details.url).hostname; } catch (e) { return; }
  const rec = state.requestsByHost[host];
  if (!rec || rec.ips.includes(details.ip) || rec.ips.length >= 6) return;
  rec.ips.push(details.ip);
  checkIoc(state, details.tabId, { ip: details.ip, via: "request" });
  state.suspiciousConnections.forEach((c) => { if (c.host === host && !c.ip) c.ip = details.ip; });
}

// WebSocket addresses use ws:// and wss://. Chrome accepts those patterns in the filter;
// if a version refuses them, fall back to the plain pattern (page-hook.js still sees sockets).
function listenToRequests() {
  const attempts = [["<all_urls>", "ws://*/*", "wss://*/*"], ["<all_urls>"]];
  for (const urls of attempts) {
    try {
      chrome.webRequest.onBeforeRequest.addListener(onRequestStart, { urls });
      chrome.webRequest.onResponseStarted.addListener(onResponseStarted, { urls });
      return;
    } catch (e) {
      try { chrome.webRequest.onBeforeRequest.removeListener(onRequestStart); } catch (e2) {}
      try { chrome.webRequest.onResponseStarted.removeListener(onResponseStarted); } catch (e2) {}
    }
  }
}
listenToRequests();

// Reset per-tab stats on each new top-level navigation so numbers reflect
// the current page rather than accumulating across unrelated sites.
// Only real web pages are tracked. JackTrap's own pages, chrome:// pages and the new-tab page are not.
const isTrackableUrl = (url) => /^(https?|file):/i.test(String(url || ""));

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  if (!isTrackableUrl(details.url)) {
    tabStates.delete(details.tabId);
    try { chrome.action.setBadgeText({ tabId: details.tabId, text: "" }); } catch (e) { /* tab already gone */ }
    return;
  }
  const old = refreshTimers.get(details.tabId);
  if (old) { clearTimeout(old); refreshTimers.delete(details.tabId); }
  resetState(details.tabId, details.url);
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabStates.delete(tabId);
  lastMeasureAt.delete(tabId);
  autoIntelPending.delete(tabId);
  const t = refreshTimers.get(tabId);
  if (t) { clearTimeout(t); refreshTimers.delete(tabId); }
});

// One chart point per telemetry push (about every 4 s), newest 90 kept (about 6 minutes).
function pushHistory(state) {
  const l2 = state.layer2 || {};
  const p = l2.page;
  const proc = freshProcess(l2.process);
  state.history.push({
    t: Date.now(),
    score: state.score,
    lag: p && p.visible && p.loopSamples >= 5 ? Math.round(p.loopLagP95Ms) : null,
    busy: p && p.visible && p.loopSamples >= 5 ? Math.round(p.busyPct) : null,
    workers: p ? p.workersLive : null,
    heapMb: p && p.heapUsed ? Math.round(p.heapUsed / 1048576) : null,
    cpu: proc && proc.cpuPct != null ? Math.round(proc.cpuPct) : null,
    l3: (state.layer3 && state.layer3.points) || 0
  });
  if (state.history.length > 90) state.history.shift();
}

// ---------- Layer 2: refresh helper ----------
function refreshLayer2(tabId, state) {
  const l2 = state.layer2;
  Object.assign(l2, scoreLayer2(l2));
  if (l2.level !== l2.lastLoggedLevel && l2.level === "heavy") {
    addLogEntry({
      tabId,
      hostname: state.hostname,
      type: "dynamic_behavior",
      severity: "elevated",
      detail: `Heavy dynamic behavior: ${l2.reasons.slice(0, 3).join("; ")}`
    });
  }
  l2.lastLoggedLevel = l2.level;
}

// ---------- Telemetry from content script (page-hook signals) ----------
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg.type !== "string") return;

  if (msg.type === "TELEMETRY" && sender.tab) {
    const tabId = sender.tab.id;
    const state = getState(tabId);
    const t = state.telemetry;
    const p = msg.payload || {};
    diag.telemetryMessages++; diag.lastTelemetryAt = Date.now();

    // page-hook sends running TOTALS for these counters, so keep the highest value.
    // (Adding them on every 4-second push would count the same worker again and again.)
    t.wasmInstantiations = Math.max(t.wasmInstantiations, p.wasmInstantiations || 0);
    t.workersCreated = Math.max(t.workersCreated, p.workersCreated || 0);
    (p.suspiciousWorkerNames || []).forEach((w) => {
      if (t.suspiciousWorkerNames.length < 10 && !t.suspiciousWorkerNames.includes(w)) t.suspiciousWorkerNames.push(w);
    });
    (p.suspiciousWasm || []).forEach((w) => {
      if (t.suspiciousWasm.length < 5 && !t.suspiciousWasm.includes(w)) t.suspiciousWasm.push(w);
    });
    // these two are per-window amounts, so they ARE added up
    t.longTaskTotalMs += p.longTaskTotalMs || 0;
    t.longTaskEvents += p.longTasks || 0;

    if (p.memorySamples && p.memorySamples.length) {
      const lastT = t.memSamples.length ? t.memSamples[t.memSamples.length - 1].t : 0;
      const fresh = p.memorySamples.filter((m) => m && m.t > lastT);
      if (fresh.length) t.memSamples = t.memSamples.concat(fresh).slice(-20);
    }

    // WebSockets: keep the latest copy (flags can turn on after the socket opened)
    (p.websockets || []).forEach((ws) => {
      const i = t.websockets.findIndex((x) => x.url === ws.url);
      if (i >= 0) t.websockets[i] = ws;
      else if (t.websockets.length < 50) { t.websockets.push(ws); checkIoc(state, tabId, { host: ws.host, via: "websocket" }); }
    });
    // mergePageWebSockets adds the findings itself and returns the NEW ones, so each is logged once
    for (const f of mergePageWebSockets(state.layer3, p.websockets, state.hostname)) onNewFinding(state, f);

    // Layer 2: numbers measured inside the page
    if (p.dynamic) {
      mergeDynamic(state.layer2, p.dynamic);
      refreshLayer2(tabId, state);
    }

    if (!state.hostname) {
      ensureTabIdentity(state, tabId).then(() => scheduleRefresh(tabId));
    }
    state.lastUpdated = Date.now();
    recompute(tabId, state);
    pushHistory(state);
    sendResponse({ ok: true });
    return true;
  }

  // Layer 1: scripts sent by layer1_scan.js after the page loads
  if (msg.type === "LAYER1_PAGE_DATA" && sender.tab) {
    if (sender.frameId > 0) {
      let fh = "";
      try { fh = new URL(sender.url || "").hostname; } catch (e) {}
      msg.frameLabel = "iframe " + fh;
    }
    handleLayer1Data(sender.tab.id, msg, false).then(() => sendResponse({ ok: true }));
    return true; // async
  }

  // Layer 1: "Scan this page now" button in the popup
  if (msg.type === "LAYER1_SCAN_NOW") {
    scanTabNow(msg.tabId).then(sendResponse);
    return true; // async
  }

  // Layer 2: "Measure this tab" button in the popup (or a row in the dashboard).
  // Measures exactly the tab it is given, nothing else.
  if (msg.type === "LAYER2_MEASURE_NOW") {
    measureNow(msg.tabId, msg.seconds).then(sendResponse);
    return true; // async
  }

  if (msg.type === "GET_STATE") {
    sendResponse({ state: tabStates.get(msg.tabId) || null });
    return true;
  }

  // Broader, cross-tab view for the full dashboard tab: every tab currently
  // being tracked, not just the active one.
  if (msg.type === "GET_ALL_STATES") {
    sendResponse({ states: Array.from(tabStates.values()).filter((s) => s.hostname) });
    return true;
  }

  if (msg.type === "GET_SYSTEM_USAGE") {
    sendResponse({ usage: systemUsage, history: systemHistory });
    return true;
  }

  // The dashboard asks for a fresh whole-machine reading every few seconds while it is open
  // (that is what draws its live CPU / memory chart). Light work only: no deep scans, no debugger.
  if (msg.type === "SAMPLE_SYSTEM_NOW") {
    sampleSystem(true).then(() => sendResponse({ usage: systemUsage, history: systemHistory }));
    return true;
  }

  // "Trust this site": the site is not scored or alerted any more (Settings lists them).
  if (msg.type === "TRUST_HOST") {
    const host = String(msg.host || "").toLowerCase();
    loadSettings().then((cur) => {
      const set = new Set(cur.trustedHosts);
      if (msg.trusted) set.add(host); else set.delete(host);
      return saveSettings({ trustedHosts: [...set] });
    }).then((next) => {
      settingsCache = next;
      for (const [id, st] of tabStates) recompute(id, st);
      sendResponse({ ok: true, trustedHosts: next.trustedHosts });
    });
    return true;
  }

  // Health check for the dashboard: is every part of JackTrap actually working?
  if (msg.type === "GET_DIAGNOSTICS") {
    buildDiagnostics().then(sendResponse);
    return true;
  }

  if (msg.type === "GET_EVENT_LOG") {
    chrome.storage.local.get(EVENT_LOG_KEY).then((store) => {
      sendResponse({ log: (store[EVENT_LOG_KEY] || []).slice().reverse() });
    });
    return true; // async
  }

  if (msg.type === "CLEAR_EVENT_LOG") {
    chrome.storage.local.set({ [EVENT_LOG_KEY]: [] }).then(() => sendResponse({ ok: true }));
    return true; // async
  }

  if (msg.type === "GET_VT_RESULTS") {
    getAllVtResults().then((results) => sendResponse({ results }));
    return true; // async
  }

  if (msg.type === "SCAN_VT") {
    scanTabWithVirusTotal(msg.tabId).then(sendResponse);
    return true; // async
  }
});

// ===================================================================
// Layer 4: threat intelligence
// ===================================================================
// Two sources:
//   1. Local list (layer3.js): known mining pools and browser-miner services. Instant, offline.
//   2. VirusTotal: reputation of hosts and IPs. Needs the user's own API key.
// VirusTotal's free key allows ~4 lookups a minute. To stay inside that:
//   - well-known CDNs and big sites are skipped,
//   - hosts that Layer 3 flagged are looked up FIRST (and automatically, if allowed),
//   - results are cached for an hour, and cached answers cost nothing,
//   - the wait between lookups happens only when a real request is about to go out.

// Recompute this tab's VirusTotal verdict from the shared cache (no API calls).
async function recomputeVtVerdict(tabId) {
  const state = tabStates.get(tabId);
  if (!state) return;
  const hosts = new Set([state.hostname, ...Object.keys(state.requestsByHost)].filter(Boolean));
  const ips = new Set();
  Object.values(state.requestsByHost).forEach((r) => r.ips.forEach((ip) => ips.add(ip)));
  const keys = [...hosts].map((h) => `vtcache_domain_${h}`).concat([...ips].map((ip) => `vtcache_ip_${ip}`));
  if (!keys.length) return;

  const store = await chrome.storage.local.get(keys);
  const sum = summarizeVtCache(Object.values(store), Date.now());
  const mal = sum.malicious, sus = sum.suspicious;
  const any = sum.any;
  if (!any && !state.vt.checked) return;
  state.vt = {
    checked: true,
    lastCheckedAt: Date.now(),
    malicious: mal.length,
    suspicious: sus.length,
    flaggedIndicators: [...mal, ...sus]
  };
  recompute(tabId, state);
}

async function scanTabWithVirusTotal(tabId) {
  const state = tabStates.get(tabId);
  if (!state) return { error: "no_state" };

  const { domains, ips } = pickVtCandidates(state);
  const domainResults = [];
  for (const h of domains) {
    const r = await vtLookup("domain", h);
    domainResults.push(r);
    if (r && (r.error === "rate_limited" || r.error === "bad_key" || r.error === "no_api_key")) break;
  }
  const ipResults = [];
  if (!domainResults.some((r) => r && (r.error === "rate_limited" || r.error === "bad_key" || r.error === "no_api_key"))) {
    for (const ip of ips) {
      const r = await vtLookup("ip", ip);
      ipResults.push(r);
      if (r && (r.error === "rate_limited" || r.error === "bad_key")) break;
    }
  }

  const good = [...domainResults, ...ipResults].filter((r) => r && !r.error);
  if (good.length) {
    await recomputeVtVerdict(tabId);
    const { severity, detail } = describeVt(good);
    addLogEntry({ tabId, hostname: state.hostname, type: "vt_scan", severity, detail });
  }
  return { domainResults, ipResults };
}

// Automatic lookups for hosts that Layer 3 just flagged. Only flagged hosts, at most
// 3 waiting per tab, each host at most once every 5 minutes.
const autoIntelSeen = new Map();   // host -> time of last lookup
const autoIntelPending = new Map(); // tabId -> number waiting
async function autoIntel(tabId, host) {
  try {
    if (!host || isPrivateHost(host)) return;
    const settings = await loadSettings();
    if (!settings.autoIntel) return;
    if (!(await getApiKey())) return;
    const last = autoIntelSeen.get(host);
    if (last && Date.now() - last < 5 * 60 * 1000) return;
    if ((autoIntelPending.get(tabId) || 0) >= 3) return;
    autoIntelSeen.set(host, Date.now());
    autoIntelPending.set(tabId, (autoIntelPending.get(tabId) || 0) + 1);
    let result;
    try {
      result = await vtLookup(isIpHost(host) ? "ip" : "domain", host);
    } finally {
      autoIntelPending.set(tabId, Math.max(0, (autoIntelPending.get(tabId) || 1) - 1));
    }
    if (!result || result.error || !tabStates.has(tabId)) return;
    await recomputeVtVerdict(tabId);
    const { severity, detail } = describeVt([result]);
    if (severity !== "clean") {
      addLogEntry({ tabId, hostname: tabStates.get(tabId).hostname, type: "vt_scan", severity, detail });
    }
  } catch (e) {}
}

// ---------- Layer 1: static JavaScript scanner ----------
// The page sends us the text of its inline <script> tags and the addresses of
// its external script files (layer1_scan.js).
//   Step 1, always (tiny): scan the inline code and the file addresses.
//   Step 2, only when the machine is busy or the user presses "Scan this page
//           now": download the external script files and scan their text too.
// That keeps the layer light: cheap checks first, heavier ones only when
// something looks busy. Both steps also look for wallet addresses (Layer 3).

function hostOfUrl(url) {
  try { return new URL(url).hostname; } catch (e) { return ""; }
}

async function ensureTabIdentity(state, tabId) {
  if (state.hostname) return;
  try {
    const tab = await chrome.tabs.get(tabId);
    state.hostname = hostOfUrl(tab.url);
    state.url = tab.url;
  } catch (e) {}
}

// Downloads at most maxBytes of a script file. Cookies are not sent, and the
// browser cache is preferred (the page already downloaded this file).
// Returns { text, truncated } or null. A file bigger than the cap is REPORTED
// as truncated (a feature the later layers can see) instead of silently cut.
async function fetchTextCapped(url, maxBytes, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctrl.signal, credentials: "omit", cache: "force-cache" });
    if (!res.ok || !res.body) return null;
    const reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: false });
    let received = 0;
    let text = "";
    let truncated = false;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.length;
      text += decoder.decode(value, { stream: true });
      if (received >= maxBytes) { truncated = true; break; }
    }
    ctrl.abort(); // stop downloading the rest
    return { text, truncated };
  } catch (e) {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// Same, for binary files (.wasm). Returns Uint8Array or null (null when over the cap).
async function fetchBytesCapped(url, maxBytes, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctrl.signal, credentials: "omit", cache: "force-cache" });
    if (!res.ok || !res.body) return null;
    const reader = res.body.getReader();
    const chunks = [];
    let received = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.length;
      if (received > maxBytes) { ctrl.abort(); return null; }
      chunks.push(value);
    }
    const out = new Uint8Array(received);
    let off = 0;
    for (const c of chunks) { out.set(c, off); off += c.length; }
    return out;
  } catch (e) {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// Reads the external script files of a tab. Third-party files go first (that is
// where miners usually come from). Runs until the queue is empty or the per-page
// limit is reached. `deep` = analyze every file closely, not only suspicious ones.
async function runDeepScan(state, signatures, deep, manual) {
  const l1 = state.layer1;
  const pageHost = state.hostname || "";
  for (;;) {
    const room = LAYER1_LIMITS.maxExternalPerPage - (l1.externalDone + l1.externalFailed);
    if (room <= 0 || !l1.externalQueue.length) return;

    const batch = l1.externalQueue
      .slice()
      .sort((a, b) => Number(isThirdParty(b, pageHost)) - Number(isThirdParty(a, pageHost)))
      .slice(0, Math.min(LAYER1_LIMITS.maxExternalFiles, room));
    l1.externalQueue = l1.externalQueue.filter((u) => !batch.includes(u));

    for (let i = 0; i < batch.length; i += 4) {
      const chunk = batch.slice(i, i + 4);
      const results = await Promise.all(
        chunk.map((u) => fetchTextCapped(u, LAYER1_LIMITS.maxExternalBytes, LAYER1_LIMITS.fetchTimeoutMs))
      );
      const sources = [];
      results.forEach((res, j) => {
        if (res == null) l1.externalFailed++;
        else {
          l1.externalDone++;
          if (res.truncated) { l1.externalTruncated++; l1.features.tooLarge = (l1.features.tooLarge || 0) + 1; }
          sources.push({ label: chunk[j], kind: "external", text: res.text });
          addWalletFindings(state, findWallets(res.text), "the script " + hostOfUrl(chunk[j]));
        }
      });
      const out = analyzeSources(sources, signatures, {
        pageHost, deep, manual, budgetMs: Math.max(0, LAYER1_LIMITS.tier1BudgetMs - l1.tier1Ms)
      });
      absorbAnalysis(l1, out);
    }
  }
}

// Tier 2: a .wasm file the page downloaded. Read it and look at the instructions.
async function inspectWasmUrl(tabId, url) {
  const settings = await loadSettings();
  if (!settings.layer1Enabled || !settings.fetchExternal) return;
  const state = getState(tabId);
  const l1 = state.layer1;
  if (!l1 || l1.disabled || l1.wasmSeen[url] || Object.keys(l1.wasmSeen).length >= 5) return;
  l1.wasmSeen[url] = 1;
  const bytes = await fetchBytesCapped(url, 4 * 1024 * 1024, 8000);
  if (!bytes) return;
  const res = wasmToFindings(bytes, url);
  if (!res.wasm) return;
  l1.features.wasmModules++;
  l1.features.wasmKernelScoreMax = Math.max(l1.features.wasmKernelScoreMax || 0, res.wasm.kernelScore);
  if (res.wasm.minerNames && res.wasm.minerNames.length) l1.features.wasmMinerName++;
  l1.wasmModules.push({ label: url, size: res.wasm.size, level: res.wasm.level, kernelScore: res.wasm.kernelScore,
    reasons: res.wasm.reasons.slice(0, 4), minerNames: res.wasm.minerNames });
  for (const f of res.findings) l1.findings.push(f);
  mergeHitMaps(l1.hitMap, res.map);
  finishLayer1(tabId, state);
}

function finishLayer1(tabId, state) {
  const l1 = state.layer1;
  Object.assign(l1, summarize(l1.hitMap));
  l1.externalTotal = Object.keys(l1.urlsSeen).length;
  recompute(tabId, state);

  if (l1.level !== l1.lastLoggedLevel && (l1.level === "strong" || l1.level === "possible")) {
    const names = l1.hits.filter((h) => h.weight >= 2).slice(0, 4).map((h) => h.keyword).join(", ");
    addLogEntry({
      tabId,
      hostname: state.hostname,
      type: "static_scan",
      severity: "elevated",
      detail: `Static scan found ${l1.level === "strong" ? "strong" : "possible"} miner signs in page scripts (${names})`
    });
  }
  l1.lastLoggedLevel = l1.level;
}

async function handleLayer1Data(tabId, msg, manual) {
  const state = getState(tabId);
  await ensureTabIdentity(state, tabId);
  const settings = await loadSettings();

  if (!settings.layer1Enabled) {
    state.layer1 = Object.assign(emptyLayer1(), { disabled: true });
    recompute(tabId, state);
    return state.layer1;
  }
  if (!state.layer1 || state.layer1.disabled) state.layer1 = emptyLayer1();
  const l1 = state.layer1;
  const signatures = activeSignatures(SIGNATURES, settings);
  const frame = msg.frameLabel ? msg.frameLabel + " " : "";

  const sources = [];
  (msg.inline || []).forEach((text) => {
    l1.inlineScanned++;
    sources.push({ label: `${frame}inline script ${l1.inlineScanned}`, kind: "inline", text });
    addWalletFindings(state, findWallets(text), `inline script ${l1.inlineScanned}`);
  });
  (msg.urls || []).forEach((url) => {
    sources.push({ label: url, kind: "url", text: url }); // file names count too
    checkIoc(state, tabId, { host: hostOfUrl(url), via: "script" });
    if (isFetchableUrl(url) && !l1.urlsSeen[url] && Object.keys(l1.urlsSeen).length < LAYER1_LIMITS.maxUrlsTracked) {
      l1.urlsSeen[url] = 1;
      l1.externalQueue.push(url);
    }
  });

  // The CPU only decides how DEEP ordinary-looking scripts are examined.
  // Scripts that look obfuscated or touch miner APIs are always examined closely
  // (see shouldEscalate in static_analysis.js), so staying under a CPU threshold
  // cannot hide a miner from the static layer.
  const cpu = systemUsage.cpuPercent;
  const busy = settings.deepScanCpu === 0 || (cpu != null && cpu >= settings.deepScanCpu);
  const deep = manual || busy;
  const out = analyzeSources(sources, signatures, {
    pageHost: state.hostname || "", deep, manual, budgetMs: Math.max(0, LAYER1_LIMITS.tier1BudgetMs - l1.tier1Ms)
  });
  absorbAnalysis(l1, out);
  l1.scannedAt = Date.now();

  if (settings.fetchExternal) await runDeepScan(state, signatures, deep, manual);
  finishLayer1(tabId, state);
  return l1;
}

// Popup button: ask the page for a fresh read, then scan everything,
// including external files, whatever the CPU is doing.
async function scanTabNow(tabId) {
  try {
    let frames = null;
    // Ask every frame (ads and widgets often live in iframes), not only the top page.
    try {
      const res = await chrome.scripting.executeScript({
        target: { tabId, allFrames: true },
        func: () => {
          const inline = [];
          const urls = [];
          let budget = 400000;
          for (const node of document.querySelectorAll("script")) {
            const t = (node.type || "").trim().toLowerCase();
            if (t && t !== "module" && !/javascript|ecmascript/.test(t)) continue;
            if (node.src) { if (urls.length < 200) urls.push(node.src); }
            else if (node.textContent && budget > 0) {
              const text = node.textContent.slice(0, Math.min(200000, budget));
              budget -= text.length;
              inline.push(text);
            }
          }
          return { inline, urls, top: window === window.top, host: location.hostname };
        }
      });
      frames = res.map((r) => r.result).filter(Boolean);
    } catch (e) { frames = null; }
    if (!frames || !frames.length) {
      const data = await chrome.tabs.sendMessage(tabId, { type: "LAYER1_COLLECT" });
      frames = [Object.assign({ top: true }, data)];
    }
    const state = getState(tabId);
    state.layer1 = emptyLayer1();
    for (const fr of frames) {
      await handleLayer1Data(tabId, {
        inline: fr.inline, urls: fr.urls, frameLabel: fr.top ? "" : "iframe " + (fr.host || "")
      }, true);
    }
    return { ok: true, layer1: state.layer1 };
  } catch (e) {
    return { ok: false, error: "no_content_script" };
  }
}

// When the periodic CPU check finds the machine busy, read the external
// scripts of the tab the user is looking at (if they were skipped earlier).
async function maybeDeepScanActiveTab(settings, cpu) {
  if (!settings.layer1Enabled || !settings.fetchExternal) return;
  if (!(settings.deepScanCpu === 0 || cpu >= settings.deepScanCpu)) return;
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const state = tab && tabStates.get(tab.id);
  if (!state || !state.layer1 || !state.layer1.externalQueue.length) return;
  await runDeepScan(state, activeSignatures(SIGNATURES, settings), true, false);
  finishLayer1(tab.id, state);
}

// ===================================================================
// Layer 2: measuring ONE tab from outside (debugger)
// ===================================================================
// Performance.getMetrics, asked of a single tab, returns the CPU time of that tab's
// renderer process, its main thread, its JS heap and Chrome's own count of worker
// scopes. Chrome shows a "JackTrap started debugging this browser" bar while it is
// attached, so this only happens (a) when you press "Measure this tab" / the
// dashboard's Measure button, or (b) when "Precise per-tab measurement" is on and
// the machine is busy. Never for all tabs at once.
//
// If chrome.processes exists (Chrome Dev channel + "processes" permission) it is used first.

const measuring = new Set();
const lastMeasureAt = new Map(); // tabId -> time (cool-down for automatic measuring)

async function measureNow(tabId, seconds) {
  const length = Math.min(15, Math.max(4, Number(seconds) || 8));
  if (typeof tabId !== "number") return { ok: false, error: "no_tab" };
  if (measuring.has(tabId)) return { ok: false, error: "busy" };

  let tab;
  try { tab = await chrome.tabs.get(tabId); } catch (e) { return { ok: false, error: "no_tab" }; }
  if (!/^(https?|file):/i.test(tab.url || "")) return { ok: false, error: "restricted_page", detail: "Browser pages (chrome://, the Web Store, extension pages) can't be measured." };

  measuring.add(tabId);
  try {
    const state = getState(tabId);
    await ensureTabIdentity(state, tabId);
    const cores = self.navigator.hardwareConcurrency || state.layer2.cores || null;

    let proc = processFromNative(await readNativeProcessInfo(tabId), cores);
    if (!proc) {
      const series = await readDebuggerSeries(tabId, length);
      proc = processFromSeries(series, cores);
      if (!proc) return { ok: false, error: "no_metrics" };
    }
    state.layer2.process = proc;
    state.measurements.push({ t: Date.now(), cpu: proc.cpuPct, main: proc.mainThreadPct, other: proc.otherThreadsPct });
    if (state.measurements.length > 12) state.measurements.shift();
    if (cores) state.layer2.cores = cores;
    lastMeasureAt.set(tabId, Date.now());
    refreshLayer2(tabId, state);
    recompute(tabId, state);
    return { ok: true, process: proc };
  } catch (e) {
    const text = String((e && e.message) || e);
    if (text === "no_permission") return { ok: false, error: "no_permission" };
    return { ok: false, error: classifyAttachError(text), detail: text };
  } finally {
    measuring.delete(tabId);
  }
}

// Called by the periodic check: if the machine is busy and precise mode is on,
// measure the tab the user is looking at (one short burst, never all tabs, and
// not more than once every 5 minutes per tab).
async function maybeMeasureActiveTab(settings, cpu) {
  if (!settings.layer2Precise || !chrome.debugger) return;
  if (cpu < Math.max(60, settings.deepScanCpu)) return;
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (!tab || tab.id == null || !/^https?:/.test(tab.url || "")) return;
  const last = lastMeasureAt.get(tab.id);
  if (last && Date.now() - last < 5 * 60 * 1000) return;
  await measureNow(tab.id, 8);
}

// ---------- System-wide CPU & memory (chrome.system.cpu / chrome.system.memory) ----------
// Whole-machine numbers (Layer 0). They work on any normal Chrome install, but they
// say nothing about which tab is responsible: per-tab numbers come from Layer 2 above.
// Use them as a hint: does a spike here line up with one tab's workers, event loop
// delay or measured process CPU?
let systemUsage = { cpuPercent: null, memUsedBytes: null, memTotalBytes: null, ts: null };
const systemHistory = []; // { t, cpu, mem } for the dashboard's live chart
const SYSTEM_CPU_LOG_THRESHOLD = 85; // percent
let systemCpuWasHigh = false;
const SAMPLE_ALARM = "jacktrap_system_sample";

// seed = true: the worker has just woken up. Take a reading, but do not start any
// heavier work (deep scans, debugger bursts). A sleeping worker wakes up often, and
// each wake-up used to trigger them again.
async function sampleSystem(seed) {
  try {
    if (chrome.system?.cpu) systemUsage.cpuPercent = await readSystemCpuPercent();
    if (chrome.system?.memory) {
      const mem = await readSystemMemory();
      systemUsage.memTotalBytes = mem.total;
      systemUsage.memUsedBytes = mem.used;
    }
    systemUsage.ts = Date.now();
    systemHistory.push({ t: systemUsage.ts, cpu: systemUsage.cpuPercent, mem: systemUsage.memUsedBytes });
    if (systemHistory.length > 120) systemHistory.shift();

    if (systemUsage.cpuPercent != null) {
      const high = systemUsage.cpuPercent >= SYSTEM_CPU_LOG_THRESHOLD;
      if (high && !systemCpuWasHigh && !seed) {
        // Best-effort correlation only: name whichever tracked tab currently
        // scores highest, since there's no way to attribute system CPU to a
        // specific tab from the machine-wide number. Not a claim that tab caused it.
        const top = [...tabStates.values()].sort((a, b) => (b.score || 0) - (a.score || 0))[0];
        const hint = top && top.score > 0
          ? ` Highest-scoring tracked tab right now: ${top.hostname || "unknown"} (score ${top.score}) — worth a look, not a confirmed cause.`
          : " No tracked tab currently shows elevated behavior signals.";
        addLogEntry({
          tabId: top?.tabId ?? null,
          hostname: top?.hostname ?? null,
          type: "system_cpu_high",
          detail: `System-wide CPU usage hit ${systemUsage.cpuPercent}%.${hint}`
        });
      }
      systemCpuWasHigh = high;

      if (!seed) {
        const settings = await loadSettings();
        // Layer 1, step 2: the machine is busy, so read external scripts too.
        await maybeDeepScanActiveTab(settings, systemUsage.cpuPercent);
        // Layer 2, outside view: measure the active tab in one short burst.
        await maybeMeasureActiveTab(settings, systemUsage.cpuPercent);
      }
    }
  } catch (e) {
    // system.cpu / system.memory can be missing on some platforms; fail quiet
  }
}

async function buildDiagnostics() {
  const settings = await loadSettings();
  const alarm = await chrome.alarms.get(SAMPLE_ALARM);
  const log = (await chrome.storage.local.get(EVENT_LOG_KEY))[EVENT_LOG_KEY] || [];
  return {
    version: chrome.runtime.getManifest().version,
    workerStartedAt: diag.startedAt,
    requestsSeen: diag.requestsSeen,
    lastRequestAt: diag.lastRequestAt,
    telemetryMessages: diag.telemetryMessages,
    lastTelemetryAt: diag.lastTelemetryAt,
    tabsTracked: [...tabStates.values()].filter((s) => s.hostname).length,
    debuggerAvailable: !!chrome.debugger,
    processesApi: !!chrome.processes,
    systemCpuApi: !!(chrome.system && chrome.system.cpu),
    vtKeySaved: !!(await getApiKey()),
    alarmMinutes: alarm ? alarm.periodInMinutes : null,
    lastSystemSampleAt: systemUsage.ts,
    eventLogEntries: log.length,
    eventLogMax: EVENT_LOG_MAX,
    settings: { ...settings, customSignatures: settings.customSignatures.length }
  };
}

// Create the alarm only when it is missing or its period changed. (Calling
// create() on every worker start would keep resetting the timer.)
async function applySampleAlarm() {
  const { sampleMinutes } = await loadSettings();
  const existing = await chrome.alarms.get(SAMPLE_ALARM);
  if (!existing || existing.periodInMinutes !== sampleMinutes) {
    await chrome.alarms.create(SAMPLE_ALARM, { periodInMinutes: sampleMinutes });
  }
}

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === SAMPLE_ALARM) sampleSystem(false);
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local" || !changes[SETTINGS_KEY]) return;
  settingsCache = normalizeSettings(changes[SETTINGS_KEY].newValue);
  const before = (changes[SETTINGS_KEY].oldValue || {}).sampleMinutes;
  const after = (changes[SETTINGS_KEY].newValue || {}).sampleMinutes;
  if (before !== after) applySampleAlarm();
});

chrome.runtime.onInstalled.addListener(() => {
  // The VirusTotal key is set on the settings page. It is never stored in code.
  applySampleAlarm();
});

applySampleAlarm();
sampleSystem(true); // seed a first reading on worker startup (no heavy work)
