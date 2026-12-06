// Export: turns JackTrap's data into CSV and JSON text.
// Pure functions (no Chrome APIs, no DOM), so Node tests can run them.
//
// What goes in:
//   tabs      one row per tracked tab (a snapshot of the numbers right now)
//   findings  one row per Layer 3 network finding
//   events    the saved event log
//   vt        the VirusTotal results kept in the local cache
// What stays OUT: the VirusTotal API key, page text, WebSocket message text,
// and the query/hash part of URLs (they can carry tokens or wallet addresses).

const EXPORT_VERSION = 1;

// ---------- CSV ----------
// A cell that starts with = + - @ (or a tab / carriage return) can run as a formula when the
// file is opened in Excel. Host names and details come from websites, so they are defused
// with a leading apostrophe. Real numbers are left alone.
function csvCell(value) {
  if (value == null) return '';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : '';
  let s = String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

function toCsv(columns, rows) {
  const lines = [columns.map(csvCell).join(',')];
  for (const row of rows) lines.push(columns.map((c) => csvCell(row[c])).join(','));
  return lines.join('\r\n') + '\r\n';
}

// ---------- helpers ----------
function isoTime(ts) {
  return ts ? new Date(ts).toISOString() : '';
}

// Keep scheme + host + path only.
function cleanUrl(url) {
  try {
    const u = new URL(url);
    return u.origin + u.pathname;
  } catch (e) {
    return '';
  }
}

const r1 = (n) => (typeof n === 'number' && Number.isFinite(n) ? Math.round(n * 10) / 10 : null);
const mb = (n) => (typeof n === 'number' && n > 0 ? r1(n / 1048576) : null);

// ---------- tables ----------
const TAB_COLUMNS = [
  'exported_at', 'tab_id', 'host', 'url', 'score',
  'l1_level', 'l1_points', 'l1_strong_hits', 'l1_possible_hits',
  'l2_level', 'l2_points', 'l2_measured', 'tab_cpu_pct', 'tab_cpu_peak_pct', 'tab_cpu_machine_pct',
  'main_thread_pct', 'other_threads_pct', 'script_pct', 'chrome_worker_scopes', 'proc_js_heap_mb',
  'loop_lag_p95_ms', 'loop_lag_max_ms', 'busy_pct', 'fps', 'slow_frames',
  'workers_created', 'workers_live', 'wasm_instantiations', 'wasm_memory_mb', 'js_heap_mb', 'long_task_total_ms',
  'webgl_contexts', 'webgpu_contexts', 'cores',
  'l3_level', 'l3_points', 'l3_findings', 'l3_strong', 'requests', 'hosts', 'websockets', 'wallets',
  'vt_checked', 'vt_malicious', 'vt_suspicious',
  'suspicious_workers', 'suspicious_wasm', 'label'
];

function tabRow(state, exportedAt) {
  const t = state.telemetry || {};
  const l1 = state.layer1 || {};
  const l2 = state.layer2 || {};
  const l3 = state.layer3 || {};
  const vt = state.vt || {};
  const page = l2.page || {};
  const proc = l2.process || null;
  const gpu = page.gpu || {};
  const findings = l3.findings || [];
  return {
    exported_at: isoTime(exportedAt),
    tab_id: state.tabId,
    host: state.hostname || '',
    url: cleanUrl(state.url),
    score: state.score || 0,
    l1_level: l1.level || '',
    l1_points: l1.points || 0,
    l1_strong_hits: l1.strongCount || 0,
    l1_possible_hits: l1.possibleCount || 0,
    l2_level: l2.level || '',
    l2_points: l2.points || 0,
    l2_measured: !!proc,
    tab_cpu_pct: proc ? proc.cpuPct : null,
    tab_cpu_peak_pct: proc ? proc.cpuPeakPct : null,
    tab_cpu_machine_pct: proc ? proc.cpuMachinePct : null,
    main_thread_pct: proc ? proc.mainThreadPct : null,
    other_threads_pct: proc ? proc.otherThreadsPct : null,
    script_pct: proc ? proc.scriptPct : null,
    chrome_worker_scopes: proc ? proc.workers : null,
    proc_js_heap_mb: proc ? mb(proc.jsHeapUsed) : null,
    loop_lag_p95_ms: page.loopSamples >= 5 ? r1(page.loopLagP95Ms) : null,
    loop_lag_max_ms: page.loopSamples >= 5 ? r1(page.loopLagMaxMs) : null,
    busy_pct: page.loopSamples >= 5 ? r1(page.busyPct) : null,
    fps: page.frameSamples ? page.fps : null,
    slow_frames: page.frameSamples ? page.slowFrames : null,
    workers_created: t.workersCreated || 0,
    workers_live: page.workersLive != null ? page.workersLive : null,
    wasm_instantiations: t.wasmInstantiations || 0,
    wasm_memory_mb: mb(page.wasmMemoryBytes),
    js_heap_mb: mb(page.heapUsed),
    long_task_total_ms: Math.round(t.longTaskTotalMs || 0),
    webgl_contexts: (gpu.webgl || 0) + (gpu.webgl2 || 0),
    webgpu_contexts: gpu.webgpu || 0,
    cores: l2.cores || null,
    l3_level: l3.level || '',
    l3_points: l3.points || 0,
    l3_findings: findings.length,
    l3_strong: findings.filter((f) => f.severity === 'strong').length,
    requests: l3.requests || 0,
    hosts: Object.keys(state.requestsByHost || {}).length,
    websockets: (t.websockets || []).length,
    wallets: (l3.wallets || []).length,
    vt_checked: !!vt.checked,
    vt_malicious: vt.malicious || 0,
    vt_suspicious: vt.suspicious || 0,
    suspicious_workers: (t.suspiciousWorkerNames || []).length,
    suspicious_wasm: (t.suspiciousWasm || []).length,
    label: '' // fill in by hand (for example "benign" or "miner") if you use the file as a dataset
  };
}

const FINDING_COLUMNS = ['exported_at', 'tab_id', 'page_host', 'kind', 'severity', 'host', 'port', 'detail', 'source', 'count', 'first_seen'];
function findingRows(states, exportedAt) {
  const rows = [];
  for (const s of states) {
    for (const f of (s.layer3 && s.layer3.findings) || []) {
      rows.push({
        exported_at: isoTime(exportedAt), tab_id: s.tabId, page_host: s.hostname || '',
        kind: f.kind, severity: f.severity, host: f.host || '', port: f.port == null ? '' : f.port,
        detail: f.detail, source: f.source, count: f.count, first_seen: isoTime(f.ts)
      });
    }
  }
  return rows;
}

const EVENT_COLUMNS = ['time', 'type', 'severity', 'host', 'tab_id', 'detail'];
function eventRows(log) {
  return (log || []).map((e) => ({
    time: isoTime(e.ts), type: e.type || '', severity: e.severity || '',
    host: e.hostname || '', tab_id: e.tabId == null ? '' : e.tabId, detail: e.detail || ''
  }));
}

const VT_COLUMNS = ['indicator', 'type', 'malicious', 'suspicious', 'harmless', 'undetected', 'not_in_virustotal', 'checked_at'];
function vtRows(results) {
  return (results || []).map((r) => {
    const st = r.stats || {};
    return {
      indicator: r.indicator || '', type: r.type || '',
      malicious: r.notFound ? null : st.malicious || 0, suspicious: r.notFound ? null : st.suspicious || 0,
      harmless: r.notFound ? null : st.harmless || 0, undetected: r.notFound ? null : st.undetected || 0,
      not_in_virustotal: !!r.notFound, checked_at: isoTime(r.checkedAt)
    };
  });
}

// ---------- JSON ----------
// Everything in one file. The tab rows are flat (same columns as tabs.csv); each tab also
// keeps its Layer 3 findings and Layer 2 reasons so one file tells the whole story.
function buildJson(data, exportedAt, extensionVersion) {
  const states = data.states || [];
  return {
    exportVersion: EXPORT_VERSION,
    extension: 'JackTrap',
    extensionVersion: extensionVersion || null,
    exportedAt: isoTime(exportedAt),
    note: 'Snapshot of the tabs JackTrap is tracking right now, plus the saved event log and cached VirusTotal results. No API key, page text, message text or URL queries are included.',
    system: data.system || null,
    tabs: states.map((s) => {
      const l2 = s.layer2 || {};
      const l3 = s.layer3 || {};
      return Object.assign(tabRow(s, exportedAt), {
        layer2_reasons: l2.reasons || [],
        layer3_reasons: l3.reasons || [],
        layer3_findings: (l3.findings || []).map((f) => ({
          kind: f.kind, severity: f.severity, host: f.host || null, port: f.port == null ? null : f.port,
          detail: f.detail, source: f.source, count: f.count, firstSeen: isoTime(f.ts)
        })),
        vt_flagged: (s.vt && s.vt.flaggedIndicators) || [],
        ioc_hits: ((s.ioc && s.ioc.hits) || []).map((x) => ({ indicator: x.indicator, host: x.host, category: x.category, via: x.via, scored: !!x.counted })),
        measurements: (s.measurements || []).map((m) => ({ time: isoTime(m.t), cpu_pct: m.cpu, main_thread_pct: m.main, other_threads_pct: m.other })),
        history: (s.history || []).map((p) => ({ time: isoTime(p.t), score: p.score, loop_lag_p95_ms: p.lag, busy_pct: p.busy, workers_live: p.workers, js_heap_mb: p.heapMb, l3_points: p.l3 }))
      });
    }),
    events: eventRows(data.log),
    virustotal: vtRows(data.vt)
  };
}

function timestampForFilename(ts) {
  return new Date(ts).toISOString().replace(/\.\d+Z$/, 'Z').replace(/:/g, '-');
}

if (typeof module !== 'undefined') {
  module.exports = {
    csvCell, toCsv, cleanUrl, tabRow, findingRows, eventRows, vtRows, buildJson, timestampForFilename,
    TAB_COLUMNS, FINDING_COLUMNS, EVENT_COLUMNS, VT_COLUMNS
  };
}
