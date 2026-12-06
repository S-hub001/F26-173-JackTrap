# JackTrap 1.4.0

Layered, in-browser **cryptojacking detection** for Chrome (Manifest V3). Final Year Project (F26-173).

JackTrap watches every open tab for the signs of a hidden crypto miner (heavy CPU, many workers, WebAssembly hashing loops, connections to mining pools, miner code in scripts) and adds them up into one **0–100 suspicion score per tab**. Everything is stored in the browser. The only outside call is an optional VirusTotal lookup with your own key.

---

## 1. Folder structure

```
jacktrap/
├── extension/                  <- THE EXTENSION. Load THIS folder in Chrome
│   ├── manifest.json             MV3 manifest: permissions, content scripts, popup, options
│   ├── background.js             service worker / "conductor": per-tab state, scoring, messages, event log
│   ├── content_script.js         isolated-world relay: page sensors -> background
│   ├── settings.js               default settings, validation, load/save (shared by worker + options)
│   │
│   ├── layer0_system.js          Layer 0  whole-machine CPU and memory
│   ├── layer1_signatures.js      Layer 1  the signature word list (strong / possible / weak)
│   ├── layer1_static.js          Layer 1  scanning + scoring logic (pure functions)
│   ├── layer1_page_scan.js       Layer 1  page side: collects inline scripts + script URLs
│   ├── static_analysis.js        Layer 1  deep analysis: obfuscation, AST rules, eval decoding
│   ├── acorn.js                  Layer 1  third-party JavaScript parser (MIT) used by the analysis
│   ├── ACORN-LICENSE             licence of acorn.js
│   ├── wasm_inspect.js           Layer 1  reads .wasm files (opcode counts, memory, algorithm names)
│   ├── layer2_3_page_hook.js     Layer 2/3 in-page sensors (MAIN world): workers, WASM, GPU, loop lag, WebSockets
│   ├── layer2_dynamic.js         Layer 2  per-tab behaviour scoring
│   ├── layer2_measure.js         Layer 2  debugger measurement of ONE tab (CPU, main thread, heap)
│   ├── layer3_network.js         Layer 3  pools, Stratum, miner WebSockets, wallets, odd hosts/ports/files
│   ├── layer4_intel.js           Layer 4  local blocklist + VirusTotal lookups, rate limit, cache
│   ├── ioc.js                    IOC list  the database: loading, matching, scoring, the user's "ignore" list
│   ├── ioc_monitor.js            IOC list  background glue: checks hosts, keeps state.ioc, answers the popup/dashboard
│   ├── ioc-seed.json             IOC list  the bundled list (381 domains). Generated, do not edit by hand
│   ├── ioc_ui.js / ioc.css       IOC list  popup layer + dashboard section (shared by both pages)
│   │
│   ├── popup.html/.css/.js       toolbar popup
│   ├── dashboard.html/.css/.js   full-page live dashboard
│   ├── charts.js / charts.css    small chart library used by dashboard + settings
│   ├── options.html/.css/.js     settings page
│   ├── theme.css                 shared colours, light/dark theme, buttons, chips, switches
│   ├── cyber.css                 the cyber skin: colours, glow, light + dark themes (loaded last on every page)
│   ├── theme.js                  the Auto / Light / Dark button in each page header (choice saved in localStorage)
│   ├── export.js                 CSV / JSON builders for the Export panel
│   └── icons/                    extension icon(s)
│
├── test-pages/                 safe demo pages + a FAKE mining pool (nothing is mined)
│   ├── server.js                 serves http://localhost:8000 and a fake pool on ws://localhost:8892
│   ├── index.html                demo menu
│   ├── dynamic-demo.html         guided tour that changes CPU/worker load every 30 s
│   ├── miner-simulation.html     lights up all layers with inert miner-like behaviour
│   └── ioc-demo.html             asks for a test address from the IOC list (it can never load)
│
├── tests/                      automated tests (run with `npm test`)
│   ├── ioc.test.js, ioc-monitor.test.js, ioc-ui.smoke.js   IOC list: database, background, popup + dashboard
│   ├── theme.smoke.js                                      theme button and skin links
│   ├── run-all.js                runs every test file and prints a summary
│   ├── layer2/3/4.test.js, export.test.js, pagehook.test.js, charts.test.js
│   ├── background.harness.js, pool-simulation.test.js, ui.smoke.js, options.smoke.js
│   └── static_analysis.test.js, wasm_inspect.test.js, wasm_builder.js, eval_static.js   (Layer 1 deep analysis)
│
├── eslint.config.js  package.json  package-lock.json  .gitignore  README.md
```

---

## 2. How it works

1. **Sensors.** On every page, `layer2_3_page_hook.js` (runs in the page itself) counts workers, WebAssembly use, canvas/GPU contexts, event-loop delay, long tasks and inspects the first WebSocket messages for Stratum/miner patterns. `layer1_page_scan.js` sends the page's script text and script addresses. Neither blocks anything.
2. **Background.** `background.js` receives those readings plus every network request (`webRequest`) and keeps one state object per tab. Requests go to Layer 3, scripts to Layer 1, behaviour to Layer 2.
3. **Heavy checks only when needed.** Layer 0 reads machine CPU every N minutes. Only when the machine is busy does Layer 1 download external script files. Only when you press **Measure** (or enable automatic measuring) does Layer 2 attach Chrome's debugger to ONE tab for about 8 seconds.
4. **Score.** Each layer adds points (ceilings: threat intel 70, network 60, static 50, dynamic 30, plus page behaviour). The total is capped at 100: **0–29 low, 30–59 elevated, 60+ high**. The popup and dashboard show where every point came from.
5. **Privacy.** Data stays in this browser. Exports never contain the API key, page text, WebSocket message text or URL query strings.

---

## 3. Functionality, layer by layer

### Layer 0 – Machine (`layer0_system.js`)
- Reads whole-computer CPU and memory (`chrome.system.cpu` / `chrome.system.memory`).
- Sampled on a timer (1 / 5 / 10 / 15 minutes, set in Settings) and live while the popup or dashboard is open.
- Logs a `system_cpu_high` event when usage is high and names the busiest tracked tab as a hint (not proof).

### Layer 1 – Static scan (`layer1_signatures.js`, `layer1_static.js`, `layer1_page_scan.js`, `static_analysis.js`, `acorn.js`, `wasm_inspect.js`)
Reads page JavaScript **without running it**, in three tiers so it stays light:

| Tier | Runs on | What it does | Files |
|---|---|---|---|
| 0 | every byte of every script | whole-word keyword scan, obfuscation indicators, string-assembly triggers | `layer1_static.js`, `static_analysis.js` |
| 1 | scripts that look obfuscated or use mining-related APIs (always); every script when CPU is busy or on a manual scan | AST via `acorn.js`: resolves split/encoded strings, decodes `eval` / `Function` / Blob payloads 1–2 layers deep, semantic rules (worker pool sized to CPU cores, WASM + Worker + remote socket, Stratum messages, wallet addresses, pool hosts) | `static_analysis.js` |
| 2 | `.wasm` files (downloaded or embedded as base64) | opcode counts (xor / rotate / shift), memory size, algorithm names | `wasm_inspect.js` |

- **Signatures:** *strong* words (e.g. `coinhive`, `cryptonight`, `xmrig`, `miner.start(`, `stratum+tcp`), *possible* words (`webassembly.instantiate`, `stratum`, `hashrate`) and *weak* words (`worker`, `wallet`, `pool`, which only count next to a stronger word). You can switch words off or add your own in Settings.
- **Sources:** inline scripts, external script files (third-party first, up to 300 KB each, cookies never sent), scripts added during the first 5 minutes, and iframes.
- **Result levels:** clean / possible / strong, with the matching snippet and where it was found.
- **Limits:** code encrypted until run time (e.g. RC4 string arrays) is flagged as obfuscated, not decoded, because decoding it would mean executing it. Hash-heavy WASM from honest libraries (argon2, blake2) looks like a mining loop, so a WASM hash-pattern alone earns only "possible".

### Layer 2 – Dynamic behaviour (`layer2_3_page_hook.js`, `layer2_dynamic.js`, `layer2_measure.js`)
- **In-page sensors (always on, very light):** event-loop delay (p95 / max), main-thread busy %, frames per second and slow frames, JS heap, WebAssembly memory, workers created / alive, GPU contexts (WebGL, WebGPU, canvas).
- **Scoring:** CPU alone never convicts (video and games are busy too). Points come from several signals, with the biggest bonus for *many workers and heavy CPU together*.
- **Measure this tab:** attaches the debugger to one tab for about 8 s and reads its process CPU, peak CPU, main thread vs other threads (workers), script time, JS heap and Chrome's own worker count. Chrome shows a "debugging" bar while this runs.
- **Automatic measuring (optional):** only the active tab, only when machine CPU is high, at most once every 5 minutes per tab.
- Page numbers can be faked by a hostile page, so measured numbers from outside the page win when they disagree.

### Layer 3 – Network (`layer3_network.js`)
- Every host contacted, request counts, resolved IPs, ports, request types.
- Flags known mining pools and miner services, Stratum ports, miner-like file names, odd hosts, Stratum login/job messages over WebSockets, and **Monero wallet addresses** (in URLs, scripts and messages).
- Each finding has a strength (strong / possible), host, detail, source and count.

### Layer 4 – Threat intelligence (`layer4_intel.js`)
- Local blocklist plus **VirusTotal** lookups of domains and IPs ("Check with VirusTotal" button, or automatically for hosts Layer 3 flagged).
- Rate limiting for free keys (about 4 lookups a minute), results cached for one hour, at most one automatic lookup per host every 5 minutes.
- A malicious hit pushes that tab's score into the high range.
- The API key stays in this browser only and is never synced or exported.

### IOC list – local mining database (`ioc.js`, `ioc_monitor.js`, `ioc-seed.json`, `ioc_ui.js`, `ioc.css`)
- A bundled list of 381 domains already known for browser mining (browser-miner services, pools, listed hosts). Every new request host, WebSocket host, script address and server IP is looked up in it: one Map lookup, offline, no VirusTotal calls.
- Sub-domains match (`ws1.coinhive.com` matches `coinhive.com`); look-alikes (`notcoinhive.com`) do not.
- **Points** (own part of the score, ceiling 70): browser-miner service 60, pool or listed host 35, a little more for extra hits. Hosts that **Layer 3 already scores** are still shown but add no points, so nothing is counted twice.
- Visiting a pool's own website (or a pool sub-site talking to itself) is never flagged. Trusted sites are not scored.
- **Popup:** its own layer in the rail with the hits (category, how it was seen, points), the list size and date, a **Check a host** box, and **Not mining? Ignore this host**.
- **Dashboard:** an *IOC list* section (tiles, hits-by-category donut, what the list contains, filterable hits table, host check, your ignore list with undo), an IOC pill in each tab's layer strip, an *IOC list* part in the score breakdown, and an *IOC list* event filter.
- Your ignore list is kept in `chrome.storage.local`. Optional online lists can be added later in `IOC_FEEDS` (empty on purpose: check each list's licence first).
- Updating the list: regenerate `ioc-seed.json` (the `build_ioc.py` script of the IOC work folder), copy it into `extension/`, run `npm test`, reload the extension.

### Popup (`popup.*`)
- Verdict word (low / elevated / high), score, and a bar showing where the score came from.
- One expandable row per layer with its details (hits, snippets, workers, CPU, findings, VirusTotal results).
- Buttons: **Scan this page now**, **Measure this tab**, **Check with VirusTotal**, **Trust this site**, **Open dashboard**, Settings.
- Toolbar badge per tab: `·` low, `!` elevated, `!!` high, `✓` trusted.

### Dashboard (`dashboard.*`, `charts.*`)
Live, refreshing every few seconds:
- KPI cards, risk donut and per-tab bars (click to open that tab).
- Detail card per tab: layer status strip, score breakdown, the tab's CPU split into main thread vs workers, hoverable history charts.
- Sortable table of tracked tabs, network findings with charts, threat-intel bars, live machine CPU/memory chart.
- Event timeline (up to the last 300 events, stored locally, filterable by type) and a **Health check** (is every part working?).
- **Export:** JSON (everything) or CSV (tabs, network findings, event log, VirusTotal).

### Settings (`options.*`)
- How often to check machine CPU.
- Layer 1: on/off, read external script files, CPU level at which script files are read.
- Signature words: switch off, add your own (strong / possible / weak).
- Layer 2: precise automatic per-tab measuring.
- VirusTotal key, automatic lookups, trusted sites (not scored, not alerted).
- Clear event log, clear saved VirusTotal results, reset settings (the API key is kept).
- An honest "what JackTrap can't see" section.

### Export (`export.js`)
CSV cells that start with `=`, `+`, `-` or `@` are defused so files are safe to open in Excel. URL queries and hashes are removed.

---

## 4. Install and run

```
npm install          # once (dev tools only)
```
1. Open `chrome://extensions`, turn on **Developer mode**.
2. **Load unpacked** and pick the **`extension/`** folder.
3. After changing code, press the reload button on the extension card, then reload the page you are testing.

Chrome 111 or newer. For local `file://` pages, turn on "Allow access to file URLs" for JackTrap.

## 5. Demo (for presentations)

```
npm run demo         # http://localhost:8000 and a FAKE pool on ws://localhost:8892
```
1. Open `http://localhost:8000/dynamic-demo.html` and press **Start guided tour**. Every 30 s it changes the load; when it says "measure now", press **Measure this tab** and compare with the highlighted row.
2. Open `http://localhost:8000/ioc-demo.html`: the popup's **IOC · Local mining list** layer turns red (+60) without anything being mined or loaded. Try **Ignore this host**.
3. Open `http://localhost:8000/miner-simulation.html`, press **Run everything**, then open the dashboard. Layers 1, 2 and 3 light up and the score reaches 100. Nothing is mined.
4. Dashboard → Export to save the evidence.

## 6. Tests and lint

```
npm test             # runs every test file in tests/run-all.js
npm run lint
```
Layer 1 deep-analysis tests: `tests/static_analysis.test.js` and `tests/wasm_inspect.test.js` (written with Jest style `describe/test`; run with `npx jest tests/wasm_inspect.test.js`). `static_analysis.test.js` also expects a `tests/samples.js` helper that builds inert sample scripts in memory.

## 7. Honest limits

- Chrome gives extensions no per-tab GPU % and no thread count; workers and GPU-context counts are the closest signals.
- Per-tab CPU comes from the tab's renderer process. Tabs of one site can share it, and a miner inside a cross-site iframe runs in another process and is not covered.
- The IOC list is a snapshot: old lists go stale and some entries are dead domains. A miss is not proof a host is safe, and a hit is strong evidence, not proof. Its freshness/DNS status columns are not used by the extension yet.
- Host, port and domain lists are hints. Static scanning misses code that hides its words. Wallet detection is Monero only.
- A normal extension cannot read OS processes; going further needs a native app.

## 8. Version history

- **1.2.0 → 1.3.0:** Layer 2 per tab, Layer 3 network analysis, Layer 4 intel, export, speed fixes.
- **1.3.0 → 1.4.0:** layer-named files, charts everywhere, score breakdown and history, health check, trusted sites, demo pages with a fake Stratum pool, shared theme, ESLint, test suite.
- **IOC list (added on top of 1.4.0):** local mining database, popup layer, dashboard section, ignore list, tests, demo page. No existing layer was changed; `background.js` gained a few one-line hooks.
- **Cyber skin:** new colours, glow and per-layer hues, Light / Dark / Auto theme button on every page (`cyber.css`, `theme.js`). Look only; no feature changed.
- **Layer 1 static analysis v2 (FYP-1):** AST analysis, eval/Blob payload decoding, obfuscation detection, WebAssembly inspection, iframe scanning, 5-minute watch window.

## 9. Team

Built by the F26-173-JackTrap team. 
- Syeda Shanzay Shah 23I-2016
- Rania Muskan Malik 23I-2057
- Sukina Raveen 23I-2115
