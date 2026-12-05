// Layer 4: threat intelligence.
// Two sources:
//   1. Local blocklist (layer3_network.js): known mining pools and browser-miner services. Offline, instant.
//   2. VirusTotal: reputation of hosts and IPs. Needs the user's own API key.
// VirusTotal's free key allows ~4 lookups a minute. To stay inside that:
//   - well-known CDNs and big sites are skipped,
//   - hosts that Layer 3 flagged are looked up FIRST (and automatically, if allowed),
//   - results are cached for an hour, and cached answers cost nothing,
//   - the wait between lookups happens only when a real request is about to go out.
// Loaded by background.js with importScripts(); needs layer3_network.js loaded first.

const VT_BASE = "https://www.virustotal.com/api/v3";
const VT_MIN_INTERVAL_MS = 15500;
const VT_MAX_DOMAINS = 4;
const VT_MAX_IPS = 2;
let vtQueueTail = Promise.resolve();
let vtLastCallAt = 0;

async function getApiKey() {
  const { vtApiKey } = await chrome.storage.local.get("vtApiKey");
  return vtApiKey || "";
}

async function vtCacheGet(key) {
  const store = await chrome.storage.local.get(key);
  const entry = store[key];
  if (entry && Date.now() - entry.ts < 60 * 60 * 1000) return entry.data;
  return null;
}

async function vtCacheSet(key, data) {
  await chrome.storage.local.set({ [key]: { ts: Date.now(), data } });
}

function vtQueue(fn) {
  const run = vtQueueTail.then(async () => {
    const wait = vtLastCallAt + VT_MIN_INTERVAL_MS - Date.now();
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    vtLastCallAt = Date.now();
    return fn();
  });
  vtQueueTail = run.catch(() => {});
  return run;
}

// kind: "domain" | "ip"
async function vtLookup(kind, indicator) {
  const cacheKey = `vtcache_${kind}_${indicator}`;
  const cached = await vtCacheGet(cacheKey);
  if (cached) return cached;

  const apiKey = await getApiKey();
  if (!apiKey) return { error: "no_api_key" };

  return vtQueue(async () => {
    try {
      const again = await vtCacheGet(cacheKey); // another caller may have filled it while we waited
      if (again) return again;
      const path = kind === "ip" ? "ip_addresses" : "domains";
      const res = await fetch(`${VT_BASE}/${path}/${encodeURIComponent(indicator)}`, {
        headers: { "x-apikey": apiKey }
      });
      if (res.status === 404) {
        const result = { indicator, type: kind, notFound: true };
        await vtCacheSet(cacheKey, result);
        return result;
      }
      if (res.status === 401 || res.status === 403) return { error: "bad_key" };
      if (res.status === 429) return { error: "rate_limited" };
      if (!res.ok) return { error: `http_${res.status}` };
      const json = await res.json();
      const stats = json?.data?.attributes?.last_analysis_stats || {};
      const result = { indicator, type: kind, stats };
      await vtCacheSet(cacheKey, result);
      return result;
    } catch (e) {
      return { error: String(e) };
    }
  });
}

// Which hosts and IPs are worth a lookup for this tab, most important first.
function pickVtCandidates(state) {
  const flagged = flaggedHosts(state.layer3);
  const byCount = Object.entries(state.requestsByHost).sort((a, b) => b[1].count - a[1].count).map(([h]) => h);
  const thirdParty = byCount.filter((h) => !sameSite(h, state.hostname));
  const all = [...flagged, state.hostname, ...thirdParty]
    .filter(Boolean)
    .filter((h) => !isPrivateHost(h))
    .filter((h) => flagged.includes(h) || !isCommonSafeHost(h));
  const unique = [...new Set(all)];
  const domains = unique.filter((h) => !isIpHost(h)).slice(0, VT_MAX_DOMAINS);

  const ips = [];
  for (const h of unique) {
    if (isIpHost(h)) ips.push(h);
    else (state.requestsByHost[h]?.ips || []).forEach((ip) => ips.push(ip));
  }
  return { domains, ips: [...new Set(ips)].filter((ip) => !isPrivateHost(ip)).slice(0, VT_MAX_IPS) };
}

function describeVt(results) {
  const malicious = results.filter((r) => r?.stats && (r.stats.malicious || 0) > 0);
  const suspicious = results.filter((r) => r?.stats && (r.stats.malicious || 0) === 0 && (r.stats.suspicious || 0) > 0);
  if (malicious.length) {
    return { severity: "critical", detail: `VirusTotal flagged ${malicious.length} indicator(s) as MALICIOUS: ${malicious.map((f) => f.indicator).join(", ")}` };
  }
  if (suspicious.length) {
    return { severity: "elevated", detail: `VirusTotal flagged ${suspicious.length} indicator(s) as suspicious: ${suspicious.map((f) => f.indicator).join(", ")}` };
  }
  return { severity: "clean", detail: `VirusTotal scan completed — no malicious/suspicious indicators among ${results.length} checked` };
}

// All checked domains/IPs live in the shared 1hr cache (vtcache_domain_*,
// vtcache_ip_*) regardless of which tab triggered the lookup, so the
// dashboard can show a full, cross-tab VirusTotal results table just by
// reading that cache back — no extra API calls, no extra storage needed.
async function getAllVtResults() {
  try {
    const all = await chrome.storage.local.get(null);
    const results = [];
    for (const [key, val] of Object.entries(all)) {
      if ((key.startsWith("vtcache_domain_") || key.startsWith("vtcache_ip_")) && val && val.data) {
        results.push({ ...val.data, checkedAt: val.ts });
      }
    }
    results.sort((a, b) => {
      const am = a.stats?.malicious || 0, bm = b.stats?.malicious || 0;
      if (bm !== am) return bm - am;
      const as = a.stats?.suspicious || 0, bs = b.stats?.suspicious || 0;
      if (bs !== as) return bs - as;
      return (a.indicator || "").localeCompare(b.indicator || "");
    });
    return results;
  } catch (e) {
    return [];
  }
}

// Turns cached lookups into one verdict for a tab. entries = [{ ts, data }], newest data wins.
// Pure (no Chrome calls) so it can be tested.
function summarizeVtCache(entries, now) {
  const mal = [], sus = [];
  let any = false;
  for (const entry of entries) {
    if (!entry || !entry.data || now - entry.ts >= 60 * 60 * 1000) continue;
    any = true;
    const s = entry.data.stats;
    if (!s) continue;
    if ((s.malicious || 0) > 0) mal.push(entry.data.indicator);
    else if ((s.suspicious || 0) > 0) sus.push(entry.data.indicator);
  }
  return { any, malicious: mal, suspicious: sus };
}

if (typeof module !== 'undefined') {
  module.exports = { describeVt, summarizeVtCache };
}
