// Layer 0: whole-machine CPU and memory (chrome.system.cpu / chrome.system.memory).
// These numbers describe the COMPUTER, not a tab. They answer "is the machine busy?",
// which decides when the heavier layers are allowed to run. Per-tab numbers are Layer 2.
// Loaded by background.js with importScripts().

async function snapshotCpu() {
  const info = await chrome.system.cpu.getInfo();
  return info.processors.map((p) => ({ idle: p.usage.idle, total: p.usage.total }));
}

// Two snapshots one second apart. Taking both inside one call means the
// reading still works after the service worker went to sleep between checks.
async function readSystemCpuPercent() {
  const a = await snapshotCpu();
  await new Promise((r) => setTimeout(r, 1000));
  const b = await snapshotCpu();
  let used = 0, total = 0;
  b.forEach((p, i) => {
    const dTotal = p.total - a[i].total;
    const dIdle = p.idle - a[i].idle;
    if (dTotal > 0) { used += dTotal - dIdle; total += dTotal; }
  });
  return total > 0 ? Math.round((used / total) * 100) : null;
}

// Memory in use, in bytes (machine-wide).
async function readSystemMemory() {
  const info = await chrome.system.memory.getInfo();
  return { total: info.capacity, used: info.capacity - info.availableCapacity };
}
