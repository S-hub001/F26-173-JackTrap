// Runs in the MAIN world (real page context) so it can observe what the
// page itself does — not just what the extension can see from outside.
// It only *counts/observes*; it never blocks anything from this layer.
//
// v1.3 changes:
//  - WebSocket and Worker are wrapped with a Proxy, so WebSocket.OPEN, instanceof,
//    subclassing and toString() keep working exactly like the real thing.
//  - WebSocket messages are checked (first few only) for Stratum / miner-protocol
//    patterns and Monero wallet addresses. Message text is NEVER stored or sent
//    on, only yes/no flags and the wallet address itself.
//  - Blob workers (a classic miner trick) are checked for miner code.
//  - The event-loop timer stops while the tab is hidden (fewer wake-ups).
(() => {
  if (window.__jacktrapHooked) return;
  try { Object.defineProperty(window, "__jacktrapHooked", { value: true }); } catch (e) {}

  const telemetry = {
    wasmInstantiations: 0,
    workersCreated: 0,
    suspiciousWorkerNames: [],
    suspiciousWasm: [],    // WebAssembly exports named like a CryptoNight/RandomX miner
    websockets: [],        // {url, host, port, suspicious, frames:{...}, wallets:[]}
    longTasks: 0,          // count of >50ms main-thread blocking tasks (per push)
    longTaskTotalMs: 0,    // total ms in long tasks (per push)
    memorySamples: [],     // last few performance.memory.usedJSHeapSize readings
  };

  // ===================================================================
  // Layer 2 sensors: what is THIS page doing to the browser right now?
  // Everything here only observes. Numbers are sent as telemetry.dynamic
  // ===================================================================
  let lastPush = performance.now();

  const L2 = (() => {
    const LOOP_MS = 100;            // ask "are you awake?" every 100 ms (visible tabs only)
    const FRAME_BURST_MS = 500;     // look at frames for half a second per window
    const lags = [];                // how late each check ran (ms) in this window
    let lastTick = performance.now();
    let tickTimer = null;

    // event loop delay: a timer that should fire every LOOP_MS. If the page keeps the
    // main thread busy, the timer fires late. Late by X ms = the event loop was stuck X ms.
    function scheduleTick() {
      if (tickTimer !== null) return;
      tickTimer = setTimeout(tick, LOOP_MS);
    }
    function tick() {
      tickTimer = null;
      if (document.visibilityState !== "visible") return; // stop while hidden
      const now = performance.now();
      if (lags.length < 400) lags.push(Math.max(0, now - lastTick - LOOP_MS));
      lastTick = now;
      scheduleTick();
    }
    document.addEventListener("visibilitychange", () => {
      lastTick = performance.now(); // the first check after a tab switch is not real lag
      lags.length = 0;
      if (document.visibilityState === "visible") scheduleTick();
    });
    if (document.visibilityState === "visible") scheduleTick();

    // frames: a short requestAnimationFrame burst once per window (not all the time,
    // because asking for frames constantly would keep an idle page awake).
    let frameResult = { fps: 0, slowFrames: 0, frameSamples: 0 };
    function frameBurst() {
      if (document.visibilityState !== "visible" || typeof requestAnimationFrame !== "function") return;
      let frames = 0, slow = 0, prev = 0;
      const start = performance.now();
      const step = (ts) => {
        frames++;
        if (prev && ts - prev > 50) slow++;
        prev = ts;
        if (ts - start < FRAME_BURST_MS) requestAnimationFrame(step);
        else frameResult = { fps: Math.round((frames / Math.max(1, ts - start)) * 1000), slowFrames: slow, frameSamples: frames };
      };
      requestAnimationFrame(step);
    }

    // workers alive (Chrome does not tell extensions a thread count; this is the closest)
    let liveWorkers = 0;
    let peakWorkers = 0;
    function workerStarted(worker) {
      liveWorkers++;
      if (liveWorkers > peakWorkers) peakWorkers = liveWorkers;
      try {
        let ended = false;
        const origTerminate = worker.terminate;
        worker.terminate = function () {
          if (!ended) { ended = true; liveWorkers = Math.max(0, liveWorkers - 1); }
          return origTerminate.apply(this, arguments);
        };
      } catch (e) {}
    }

    // WebAssembly memory we can see (passed in imports or exported by the module)
    const wasmMems = new WeakSet();
    const wasmRefs = [];
    function trackMemory(mem) {
      try {
        if (mem && !wasmMems.has(mem) && typeof WebAssembly !== "undefined" && mem instanceof WebAssembly.Memory) {
          wasmMems.add(mem);
          if (wasmRefs.length < 50) wasmRefs.push(new WeakRef(mem));
        }
      } catch (e) {}
    }
    function inspectImports(imports) {
      try {
        if (!imports || typeof imports !== "object") return;
        for (const mod of Object.values(imports)) {
          if (mod && typeof mod === "object") for (const v of Object.values(mod)) trackMemory(v);
        }
      } catch (e) {}
    }
    // Export names that only miner code has (RandomX/CryptoNight). argon2 is NOT listed on
    // purpose: password managers use it.
    const WASM_MINER_RE = /cryptonight|cn_?slow|cn_?hash|randomx|cryptonote|yespower|monero/i;
    function inspectModule(mod) {
      try {
        if (!mod || typeof WebAssembly === "undefined" || !(mod instanceof WebAssembly.Module)) return;
        const names = WebAssembly.Module.exports(mod).map((e) => e.name);
        const hit = names.find((n) => WASM_MINER_RE.test(n));
        if (hit && telemetry.suspiciousWasm.length < 5 && !telemetry.suspiciousWasm.includes(hit)) telemetry.suspiciousWasm.push(hit);
      } catch (e) {}
    }
    function inspectResult(result) {
      try {
        if (result && result.module) inspectModule(result.module);
        else inspectModule(result);
        const instance = result && (result.instance || result);
        const exp = instance && instance.exports;
        if (exp) for (const v of Object.values(exp)) trackMemory(v);
      } catch (e) {}
    }
    function wasmBytes() {
      let total = 0, count = 0;
      for (const ref of wasmRefs) {
        const mem = ref.deref();
        if (mem) { try { total += mem.buffer.byteLength; count++; } catch (e) {} }
      }
      return { total, count };
    }

    // GPU: Chrome gives extensions no GPU %. We count who asked for GPU-backed contexts.
    const gpu = { canvas2d: 0, webgl: 0, webgl2: 0, webgpu: 0, adapterRequests: 0 };
    try {
      const origGetContext = HTMLCanvasElement.prototype.getContext;
      HTMLCanvasElement.prototype.getContext = function (type) {
        if (type === "2d") gpu.canvas2d++;
        else if (type === "webgl" || type === "experimental-webgl") gpu.webgl++;
        else if (type === "webgl2") gpu.webgl2++;
        else if (type === "webgpu") gpu.webgpu++;
        return origGetContext.apply(this, arguments);
      };
    } catch (e) {}
    try {
      if (navigator.gpu && navigator.gpu.requestAdapter) {
        const origRequest = navigator.gpu.requestAdapter.bind(navigator.gpu);
        navigator.gpu.requestAdapter = function () { gpu.adapterRequests++; return origRequest.apply(null, arguments); };
      }
    } catch (e) {}

    // Called once per telemetry window.
    function collect(windowMs, longTaskMs) {
      const sorted = lags.splice(0).sort((a, b) => a - b);
      const n = sorted.length;
      const at = (q) => (n ? sorted[Math.min(n - 1, Math.floor(q * n))] : 0);
      const avg = n ? sorted.reduce((a, b) => a + b, 0) / n : 0;
      const mem = (typeof performance !== "undefined" && performance.memory) || {};
      const wasm = wasmBytes();
      const out = {
        visible: document.visibilityState === "visible",
        windowMs,
        loopSamples: n,
        loopLagAvgMs: avg,
        loopLagP95Ms: at(0.95),
        loopLagMaxMs: n ? sorted[n - 1] : 0,
        busyPct: windowMs > 0 ? Math.min(100, (longTaskMs / windowMs) * 100) : 0,
        fps: frameResult.fps,
        slowFrames: frameResult.slowFrames,
        frameSamples: frameResult.frameSamples,
        heapUsed: mem.usedJSHeapSize || 0,
        heapTotal: mem.totalJSHeapSize || 0,
        heapLimit: mem.jsHeapSizeLimit || 0,
        wasmMemoryBytes: wasm.total,
        wasmMemories: wasm.count,
        workersLive: liveWorkers,
        workersPeak: peakWorkers,
        cores: navigator.hardwareConcurrency || 0,
        gpu: Object.assign({}, gpu)
      };
      frameBurst(); // measure frames for the next window
      return out;
    }

    return { collect, workerStarted, inspectImports, inspectResult };
  })();

  // ===================================================================
  // Layer 3 sensors (page side): WebSockets, Blob workers, wallets
  // ===================================================================
  const MINING_KEYWORDS = [
    "xmr", "monero", "stratum", "cryptonight", "nanopool", "minexmr",
    "supportxmr", "webmine", "coinimp", "crypto-loot", "cryptoloot",
    "authedmine", "coinhive", "minero", "jsecoin", "webminepool", "hashvault"
  ];
  // Ports that mining pools use and almost nothing else does (weak ports such as 8080 are
  // left to the background worker, which only counts them next to a stronger sign).
  const MINING_PORTS = new Set([3333, 3357, 4028, 5730, 14433, 14444, 45560, 45700]);

  // Message patterns. Each one needs a token that only miner protocols have,
  // so ordinary chat / job-queue sockets do not match.
  const RE_STRATUM_LOGIN = /"method"\s*:\s*"login"[\s\S]{0,600}?"(?:pass|agent|rigid)"/;
  const RE_STRATUM_METHOD = /"method"\s*:\s*"mining\.(?:subscribe|authorize|submit|notify|set_difficulty|set_target)"/;
  const RE_MINER_AUTH = /"type"\s*:\s*"auth"[\s\S]{0,400}?"site_?key"/i;
  const RE_JOB = /"blob"\s*:\s*"[0-9a-f]{60,}"/i;
  const RE_SUBMIT = /"nonce"\s*:\s*"[0-9a-f]{8}"[\s\S]{0,300}?"result"\s*:\s*"[0-9a-f]{64}"|"result"\s*:\s*"[0-9a-f]{64}"[\s\S]{0,300}?"nonce"\s*:\s*"[0-9a-f]{8}"/i;
  const RE_MONERO = /\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?:[1-9A-HJ-NP-Za-km-z]{11})?\b/g;
  const MAX_FRAMES_CHECKED = 40;  // per direction, per socket
  const MAX_FRAME_CHARS = 8192;

  function flagIfSuspicious(hostname, port) {
    const h = (hostname || "").toLowerCase();
    const kw = MINING_KEYWORDS.some(k => h.includes(k));
    const portHit = port && MINING_PORTS.has(Number(port));
    return kw || portHit;
  }

  function inspectFrame(entry, data) {
    if (typeof data !== "string" || data.length > MAX_FRAME_CHARS || data.length < 20) return;
    try {
      const f = entry.frames;
      if (!f.stratum && (RE_STRATUM_LOGIN.test(data) || RE_STRATUM_METHOD.test(data))) f.stratum = true;
      if (!f.minerAuth && RE_MINER_AUTH.test(data)) f.minerAuth = true;
      if (!f.job && RE_JOB.test(data)) f.job = true;
      if (!f.submit && RE_SUBMIT.test(data)) f.submit = true;
      if (entry.wallets.length < 3 && data.length >= 95) {
        RE_MONERO.lastIndex = 0;
        let m;
        while ((m = RE_MONERO.exec(data)) && entry.wallets.length < 3) {
          if (!entry.wallets.includes(m[0])) entry.wallets.push(m[0]);
        }
      }
      if (f.stratum || f.minerAuth || f.job || f.submit) entry.suspicious = true;
    } catch (e) {}
  }

  // --- Hook WebAssembly ---
  try {
    const origInstantiate = WebAssembly.instantiate;
    WebAssembly.instantiate = function (...args) {
      telemetry.wasmInstantiations++;
      L2.inspectImports(args[1]);
      const promise = origInstantiate.apply(this, args);
      try { promise.then(L2.inspectResult, () => {}); } catch (e) {} // side look only
      return promise;
    };
    const origInstantiateStreaming = WebAssembly.instantiateStreaming;
    if (origInstantiateStreaming) {
      WebAssembly.instantiateStreaming = function (...args) {
        telemetry.wasmInstantiations++;
        L2.inspectImports(args[1]);
        const promise = origInstantiateStreaming.apply(this, args);
        try { promise.then(L2.inspectResult, () => {}); } catch (e) {}
        return promise;
      };
    }
    const origCompile = WebAssembly.compile;
    WebAssembly.compile = function (...args) {
      telemetry.wasmInstantiations++;
      const promise = origCompile.apply(this, args);
      try { promise.then(L2.inspectResult, () => {}); } catch (e) {}
      return promise;
    };
  } catch (e) {}

  // --- Remember small JavaScript Blobs so a Blob worker can be read later ---
  const blobs = new Map(); // blob: URL -> Blob (newest 20)
  try {
    const origCreate = URL.createObjectURL;
    URL.createObjectURL = function (obj) {
      const url = origCreate.apply(this, arguments);
      try {
        if (typeof Blob !== "undefined" && obj instanceof Blob && obj.size > 0 && obj.size < 3000000 &&
            (!obj.type || /javascript|ecmascript/i.test(obj.type))) {
          blobs.set(url, obj);
          if (blobs.size > 20) blobs.delete(blobs.keys().next().value);
        }
      } catch (e) {}
      return url;
    };
  } catch (e) {}

  const MINER_CODE_RE = /cryptonight|cn_slow_hash|coinhive|xmrig|cryptoloot|authedmine|stratum\+|randomx|"site_?key"/i;
  function checkBlobWorker(url) {
    try {
      const blob = blobs.get(url);
      if (!blob) return;
      blob.slice(0, 250000).text().then((text) => {
        const m = MINER_CODE_RE.exec(text);
        if (m && telemetry.suspiciousWorkerNames.length < 10) {
          telemetry.suspiciousWorkerNames.push("blob worker contains miner code (" + m[0].toLowerCase() + ")");
        }
      }, () => {});
    } catch (e) {}
  }

  // --- Hook Worker (Proxy keeps instanceof, statics and subclassing intact) ---
  try {
    const OrigWorker = window.Worker;
    if (OrigWorker) {
      window.Worker = new Proxy(OrigWorker, {
        construct(target, args, newTarget) {
          telemetry.workersCreated++;
          const url = String(args[0] || "");
          if (MINING_KEYWORDS.some(k => url.toLowerCase().includes(k))) {
            if (telemetry.suspiciousWorkerNames.length < 10) telemetry.suspiciousWorkerNames.push(url.slice(0, 200));
          } else if (url.startsWith("blob:")) {
            checkBlobWorker(url);
          }
          const worker = Reflect.construct(target, args, newTarget);
          L2.workerStarted(worker); // Layer 2: count it as alive until terminate()
          return worker;
        }
      });
    }
  } catch (e) {}

  // --- Hook WebSocket (common relay for the stratum mining protocol) ---
  try {
    const OrigWebSocket = window.WebSocket;
    if (OrigWebSocket) {
      window.WebSocket = new Proxy(OrigWebSocket, {
        construct(target, args, newTarget) {
          const ws = Reflect.construct(target, args, newTarget);
          try {
            const u = new URL(String(args[0]), location.href);
            const port = Number(u.port) || (u.protocol === "wss:" ? 443 : 80);
            const entry = { url: u.href.slice(0, 300), host: u.hostname, port, suspicious: false, frames: {}, wallets: [] };
            entry.suspicious = !!(flagIfSuspicious(entry.host, entry.port) || u.href.toLowerCase().includes("stratum"));
            if (telemetry.websockets.length < 50) telemetry.websockets.push(entry);

            let outCount = 0, inCount = 0;
            const origSend = ws.send;
            ws.send = function (data) {
              if (outCount < MAX_FRAMES_CHECKED) { outCount++; inspectFrame(entry, data); }
              return origSend.apply(this, arguments);
            };
            ws.addEventListener("message", (ev) => {
              if (inCount < MAX_FRAMES_CHECKED) { inCount++; inspectFrame(entry, ev.data); }
            });
          } catch (e) {}
          return ws;
        }
      });
    }
  } catch (e) {}

  // --- Long-task observer (main-thread blocking, classic miner symptom) ---
  try {
    if ("PerformanceObserver" in window) {
      const po = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          telemetry.longTasks++;
          telemetry.longTaskTotalMs += entry.duration;
        }
      });
      po.observe({ entryTypes: ["longtask"] });
    }
  } catch (e) {}

  // --- Periodic memory sampling (Chrome-only, coarse) ---
  function sampleMemory() {
    try {
      if (performance.memory) {
        telemetry.memorySamples.push({
          t: Date.now(),
          used: performance.memory.usedJSHeapSize
        });
        if (telemetry.memorySamples.length > 12) telemetry.memorySamples.shift();
      }
    } catch (e) {}
  }

  // --- Push telemetry snapshot to the isolated content script every 4s ---
  // Counters such as workersCreated are TOTALS since the page loaded. The background
  // worker keeps the highest value it has seen (it does not add them up again).
  // longTasks / longTaskTotalMs are per-window and reset after each push.
  function pushTelemetry() {
    sampleMemory();
    const now = performance.now();
    const dynamic = L2.collect(now - lastPush, telemetry.longTaskTotalMs); // Layer 2 numbers
    lastPush = now;
    try {
      window.postMessage({ __cjs_telemetry: true, payload: JSON.parse(JSON.stringify(Object.assign({}, telemetry, { dynamic }))) }, "*");
    } catch (e) {}
    telemetry.longTasks = 0;
    telemetry.longTaskTotalMs = 0;
  }

  setInterval(pushTelemetry, 4000);
})();
