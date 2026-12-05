// Layer 2, outside view: measure ONE tab with Chrome's debugger.
// Performance.getMetrics, asked of a single tab, returns the CPU time of that tab's renderer
// process, its main thread, its JS heap and Chrome's own count of worker scopes. Chrome shows a
// "JackTrap started debugging this browser" bar while the debugger is attached, so this is only
// used on request (popup / dashboard button) or, if the user allows it, automatically for the
// ACTIVE tab when the machine is busy. Never all tabs at once.
// (Turning the numbers into scores is layer2_dynamic.js; the state glue is in background.js.)

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function lastErrorText() {
  const e = chrome.runtime.lastError;
  return e ? String(e.message || e) : null;
}

function dbgAttach(target) {
  return new Promise((resolve, reject) => chrome.debugger.attach(target, "1.3", () => {
    const err = lastErrorText(); err ? reject(new Error(err)) : resolve();
  }));
}

function dbgSend(target, method, params) {
  return new Promise((resolve, reject) => chrome.debugger.sendCommand(target, method, params || {}, (res) => {
    const err = lastErrorText(); err ? reject(new Error(err)) : resolve(res);
  }));
}

function dbgDetach(target) {
  return new Promise((resolve) => chrome.debugger.detach(target, () => { lastErrorText(); resolve(); }));
}

function classifyAttachError(text) {
  const t = String(text).toLowerCase();
  if (t.includes("another debugger")) return "other_debugger";
  if (t.includes("cannot access") || t.includes("cannot attach") || t.includes("chrome://") ||
      t.includes("extensions gallery") || t.includes("not allowed")) return "restricted_page";
  return "attach_failed";
}

async function readNativeProcessInfo(tabId) {
  if (!chrome.processes) return null;
  try {
    const pid = await new Promise((resolve, reject) =>
      chrome.processes.getProcessIdForTab(tabId, (id) => (chrome.runtime.lastError ? reject(chrome.runtime.lastError) : resolve(id))));
    const all = await new Promise((resolve, reject) =>
      chrome.processes.getProcessInfo(pid, true, (p) => (chrome.runtime.lastError ? reject(chrome.runtime.lastError) : resolve(p))));
    return all[pid] || Object.values(all)[0] || null;
  } catch (e) {
    return null;
  }
}

// Attach the debugger to ONE tab for a few seconds and read that tab's process counters.
async function readDebuggerSeries(tabId, seconds) {
  if (!chrome.debugger) throw new Error("no_permission");
  const target = { tabId };
  let attached = false;
  try {
    try {
      await dbgAttach(target);
    } catch (e) {
      // A leftover attachment of our own (worker restarted mid-burst) can be cleared and retried once.
      if (classifyAttachError(e.message) !== "other_debugger") throw e;
      await dbgDetach(target);
      await dbgAttach(target);
    }
    attached = true;
    await dbgSend(target, "Performance.enable");
    const series = [];
    const steps = 4;
    for (let i = 0; i <= steps; i++) {
      const res = await dbgSend(target, "Performance.getMetrics");
      series.push(metricsToMap(res && res.metrics));
      if (i < steps) await delay((seconds * 1000) / steps);
    }
    return series;
  } finally {
    if (attached) {
      try { await dbgSend(target, "Performance.disable"); } catch (e) {}
      await dbgDetach(target);
    }
  }
}

if (typeof module !== 'undefined') module.exports = { classifyAttachError };
