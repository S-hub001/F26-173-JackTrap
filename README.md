# JackTrap 1.4.0

Layered, in-browser cryptojacking detection for Chrome (Manifest V3). Final Year Project.

## Folder map
```
jacktrap-1.4.0/
  extension/        <- the extension. chrome://extensions > Developer mode > Load unpacked > pick THIS folder
  test-pages/       <- safe demo pages + a fake mining pool (npm run demo)
  tests/            <- automated tests (npm test)
  eslint.config.js  .gitignore  package.json  package-lock.json  README.md
```
Files in `extension/` are named after the layer whose logic they hold:

| File | Layer | What it holds |
|---|---|---|
| `layer0_system.js` | 0 Machine | whole-computer CPU and memory readings |
| `layer1_signatures.js`, `layer1_static.js`, `layer1_page_scan.js` | 1 Static | the word list, the scoring/scanning logic, the page-side script collector |
| `layer2_dynamic.js`, `layer2_measure.js`, `layer2_3_page_hook.js` | 2 Dynamic | per-tab scoring, the debugger measurement of one tab, the in-page sensors (also feeds Layer 3) |
| `layer3_network.js` | 3 Network | pools, Stratum, miner WebSockets, wallets, odd hosts/ports/files |
| `layer4_intel.js` | 4 Threat intel | VirusTotal lookups, rate limiting, caching, verdicts |
| `background.js` | conductor | one state per tab, scoring, history, messages, settings cache |
| `popup.*`, `dashboard.*`, `options.*`, `charts.js/.css`, `theme.css` | UI | popup, dashboard, settings, shared charts and theme |
| `export.js` | export | CSV and JSON builders |

## How it runs
1. **Sensors.** In every page, `layer2_3_page_hook.js` (page context) counts workers, WebAssembly, canvas/GPU contexts, event-loop delay and long tasks, and inspects the first few WebSocket messages for Stratum/miner patterns. `layer1_page_scan.js` sends the page's script text. Neither blocks anything.
2. **Background.** `background.js` receives those readings, plus every network request (webRequest), and keeps one state per tab. Network requests are checked by Layer 3; scripts by Layer 1; behavior by Layer 2.
3. **Heavier checks only when needed.** Layer 0 reads machine CPU every N minutes (Settings). Only when the machine is busy does Layer 1 download script files; only when you press Measure (or turn on auto-measure) does Layer 2 attach Chrome's debugger to ONE tab for ~8 s.
4. **Score.** Each layer adds points (ceilings: threat intel 70, network 60, static 50, dynamic 30, page behavior). The total is capped at 100: 0-29 low, 30-59 elevated, 60+ high. The popup and dashboard show where every point came from.
5. **Everything stays in the browser.** The only outside call is the VirusTotal lookup, with your own key.

## What you see
- **Popup:** verdict, score, a thin "where the score came from" bar, and one expandable row per layer. Buttons: Scan this page, Measure this tab, Check with VirusTotal, Trust this site.
- **Dashboard (live, refreshes every few seconds):** KPI cards, risk donut and per-tab bars (click to open a tab), a detail card per tab (layer status strip, score breakdown, the tab's own CPU split into main thread vs workers, history charts you can hover), sortable tab table, network findings with charts, threat-intel bars, live machine CPU/memory chart, event timeline, a **Health check** (is every part working?), and CSV/JSON export.
- **Settings:** the five-layer pipeline with live status, what can add to a score, signature words with a donut, VirusTotal key and automatic lookups, trusted sites, storage meters, segmented controls.

## Run the demos (best for FYP-1 presentations)
```
npm install        # once
npm run demo       # serves http://localhost:8000 and a FAKE pool on ws://localhost:8892
```
1. Load the extension, open `http://localhost:8000/dynamic-demo.html`, press **Start guided tour**. Every 30 s it changes the load; when it says "measure now", press **Measure this tab** in the popup and compare with the highlighted "what JackTrap should show" row. Real-Chrome results on a one-core test machine: idle 0.7%, one busy main thread 92.5% (main thread 92.4%), two/four/six busy workers about 96% on the workers with Chrome's own worker count 2/4/6.
2. Open `http://localhost:8000/miner-simulation.html`, press **Run everything**, then open the dashboard. Layer 1 (miner words and a fake wallet), Layer 3 (known pool, miner service, miner file name, Stratum login and job over a WebSocket, wallet), Layer 2 (Blob worker with miner code, WebAssembly export `cryptonight_hash`) all light up, and the score reaches 100. Nothing is mined.
3. Dashboard > Export to save the evidence as CSV/JSON.

## Tests and lint
```
npm test           # 10 test files, unit + integration + UI (jsdom) + fake-pool end to end
npm run lint
```

## Honest limits (say these in the report)
- Chrome gives extensions no per-tab GPU % and no thread count; workers and GPU-context counts are the closest signals.
- Per-tab CPU comes from the tab's renderer process. Tabs of one site can share it, and a miner inside a **cross-site iframe** runs in another process and is not covered (the page sensors also run in the top frame only).
- Host/port/domain lists are hints. Static scanning misses code that hides its words. Wallet detection is Monero only.
- Measured on a one-core machine here: multi-core scaling (for example 400% for four workers) follows from the same arithmetic but should be re-checked on your own PC with the demo page.

## What changed
- 1.2.0 -> 1.3.0: Layer 2 per tab (Measure button fixed), Layer 3 network analysis, Layer 4 intel, export, speed fixes.
- 1.3.0 -> 1.4.0: layer-named files, charts everywhere (dashboard + settings), score breakdown and history, health check, trusted sites, demo pages with a fake Stratum pool, shared theme, ESLint, 10 test files.

## Layer 1 static analysis (FYP-1)

Layer 1 reads page scripts without running them, in three tiers so it stays light:

| Tier | Runs on | What it does | Files |
|---|---|---|---|
| 0 | every byte of every script | keyword scan, obfuscation indicators, string-assembly triggers | `layer1.js`, `static_analysis.js` |
| 1 | scripts that look obfuscated or use mining-related APIs (always), every script when CPU is busy or on a manual scan | AST via `acorn.js`: resolves split/encoded strings, decodes `eval`/`Function`/Blob payloads 1-2 layers deep, semantic rules (worker pool sized to CPU cores, WASM + Worker + remote socket, Stratum messages, wallet addresses, pool hosts) | `static_analysis.js` |
| 2 | `.wasm` files (downloaded or embedded as base64) | opcode counts (xor/rotate/shift), memory size, algorithm names | `wasm_inspect.js` |

Limits, stated plainly: code that is encrypted until run time (e.g. RC4 string arrays) is flagged as
obfuscated, not decoded, because decoding it would mean executing it. Hash-heavy WASM from honest libraries
(argon2, blake2) looks like a mining loop, so a WASM hash-pattern alone earns only "possible".

Tests: `npx jest`. Old-vs-new evaluation: `node tests/eval_static.js <dir-of-benign-js> ...`
(inert samples are built in memory by `tests/samples.js`, nothing is written to disk; for real-obfuscator variants run `npm i --no-save javascript-obfuscator` first).
