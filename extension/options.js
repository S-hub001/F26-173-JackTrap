/* global SIGNATURES, DEFAULT_SETTINGS, loadSettings, saveSettings, Charts */
// Settings page. Changes save as soon as they are made.

const $ = (id) => document.getElementById(id);

function h(tag, props, ...kids) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value == null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "style" && typeof value === "object") Object.assign(node.style, value);
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : value);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    node.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return node;
}

let toastTimer = null;
function toast(text) {
  const el = $("toast");
  el.textContent = text;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 1600);
}

let settings = null;

async function update(patch, message) {
  settings = await saveSettings(patch);
  toast(message || "Saved");
  renderSignatures();
  renderVisuals();
}

// ---------- signature list ----------
const GROUPS = [
  { title: "Strong", hint: "worth the most points", test: (s) => s.weight >= 4 },
  { title: "Possible", hint: "a small nudge", test: (s) => s.weight >= 2 && s.weight < 4 },
  { title: "Weak", hint: "only counted next to a stronger word", test: (s) => s.weight < 2 }
];

function sigRow(sig) {
  const off = settings.disabledKeywords.includes(sig.keyword);
  const input = h("input", {
    type: "checkbox", role: "switch", "aria-label": "Use " + sig.keyword,
    onchange: (e) => {
      const set = new Set(settings.disabledKeywords);
      if (e.target.checked) set.delete(sig.keyword); else set.add(sig.keyword);
      update({ disabledKeywords: [...set] });
    }
  });
  input.checked = !off;
  return h("div", { class: "sig" },
    h("span", { class: "switch" }, input, h("span")),
    h("span", null, h("span", { class: "kw" }, sig.keyword)),
    h("span", { class: "note" }, sig.custom ? h("span", { class: "own" }, "Yours") : null, sig.note || ""),
    sig.custom
      ? h("button", { class: "linkbtn", type: "button", onclick: () => {
          update({ customSignatures: settings.customSignatures.filter((c) => c.keyword !== sig.keyword) }, "Removed");
        } }, "Remove")
      : h("span")
  );
}

function renderSigDonut(all) {
  const on = (s) => !settings.disabledKeywords.includes(s.keyword);
  const slices = GROUPS.map((g, i) => ({
    label: g.title + " words (on)", value: all.filter(g.test).filter(on).length,
    color: [Charts.colors.alert, Charts.colors.watch, Charts.colors.idle][i]
  }));
  const total = slices.reduce((a, s) => a + s.value, 0);
  Charts.donut($("sigDonut"), slices, { center: total, sub: "words in use", title: "Signature words by strength" });
  $("sigLegend").replaceChildren(...slices.map((s) => h("span", { class: "legend-item" }, h("i", { style: { background: s.color } }), s.label + ": " + s.value)));
}

function renderSignatures() {
  const custom = settings.customSignatures
    .filter((c) => c && typeof c.keyword === "string")
    .map((c) => ({ keyword: c.keyword, weight: Number(c.weight) || 2, custom: true, note: "" }));
  const all = SIGNATURES.concat(custom);
  renderSigDonut(all);
  $("sigGroups").replaceChildren(...GROUPS.map((group) => {
    const rows = all.filter(group.test);
    return h("div", { class: "sig-group" },
      h("h3", null, group.title, h("span", null, group.hint)),
      rows.length ? rows.map(sigRow) : h("p", { class: "help" }, "Nothing here.")
    );
  }));
}

$("addForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const keyword = $("newKeyword").value.trim().toLowerCase();
  const weight = Number($("newWeight").value);
  const error = $("addError");
  const taken = SIGNATURES.concat(settings.customSignatures).some((s) => s.keyword === keyword);
  if (keyword.length < 3) { error.textContent = "Use at least 3 characters so the word doesn’t match everything."; return; }
  if (taken) { error.textContent = "That word is already in the list."; return; }
  if (settings.customSignatures.length >= 30) { error.textContent = "You can add up to 30 words. Remove one first."; return; }
  error.textContent = "";
  $("newKeyword").value = "";
  await update({ customSignatures: settings.customSignatures.concat([{ keyword, weight }]) }, "Word added");
});

// ---------- simple controls ----------
function bindControls() {
  $("sampleMinutes").value = String(settings.sampleMinutes);
  $("deepScanCpu").value = String(settings.deepScanCpu);
  $("layer1Enabled").checked = settings.layer1Enabled;
  $("fetchExternal").checked = settings.fetchExternal;
  $("autoIntel").checked = settings.autoIntel;
  $("autoIntel").addEventListener("change", (e) => update({ autoIntel: e.target.checked }));

  $("sampleMinutes").addEventListener("change", (e) => update({ sampleMinutes: Number(e.target.value) }));
  $("deepScanCpu").addEventListener("change", (e) => update({ deepScanCpu: Number(e.target.value) }));
  $("layer1Enabled").addEventListener("change", (e) => update({ layer1Enabled: e.target.checked }));
  $("fetchExternal").addEventListener("change", (e) => update({ fetchExternal: e.target.checked }));

  // Set the checkbox state when the options page loads
  $("layer2Precise").checked = settings.layer2Precise;

  $("layer2Precise").addEventListener("change", (e) => {
    const box = e.target;
    
    // The debugger permission is already granted by manifest.json, so this only saves the preference.
    update({ layer2Precise: box.checked }, box.checked ? "Automatic per-tab measuring on" : "Automatic per-tab measuring off");
  });
}

// ---------- VirusTotal key ----------
$("showKey").addEventListener("click", () => {
  const input = $("apiKey");
  const showing = input.type === "text";
  input.type = showing ? "password" : "text";
  $("showKey").textContent = showing ? "Show" : "Hide";
  $("showKey").setAttribute("aria-pressed", String(!showing));
});

$("saveKey").addEventListener("click", async () => {
  await chrome.storage.local.set({ vtApiKey: $("apiKey").value.trim() });
  toast("Key saved");
});

// ---------- data ----------
$("clearLog").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "CLEAR_EVENT_LOG" }, () => toast("Event log cleared"));
});

$("clearVt").addEventListener("click", async () => {
  const all = await chrome.storage.local.get(null);
  const keys = Object.keys(all).filter((k) => k.startsWith("vtcache_"));
  await chrome.storage.local.remove(keys);
  toast("Saved results cleared");
});

$("resetSettings").addEventListener("click", async () => {
  await chrome.storage.local.set({ jacktrap_settings: DEFAULT_SETTINGS });
  settings = await loadSettings();
  bindValues();
  renderSignatures();
  renderVisuals();
  document.querySelectorAll(".seg").forEach((seg) => { const sel = seg.previousElementSibling; [...seg.children].forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.value === sel.value))); });
  toast("Settings reset");
});

function bindValues() {
  $("sampleMinutes").value = String(settings.sampleMinutes);
  $("deepScanCpu").value = String(settings.deepScanCpu);
  $("layer1Enabled").checked = settings.layer1Enabled;
  $("fetchExternal").checked = settings.fetchExternal;
  $("layer2Precise").checked = settings.layer2Precise;
  $("autoIntel").checked = settings.autoIntel;
}

// ---------- overview band, trusted sites, meters ----------
const SCORE_PARTS = [
  { label: "Threat intel (L4)", value: 70, color: Charts.colors.purple, tip: ["Threat intel", "VirusTotal says malicious: +70", "Suspicious only: +25"] },
  { label: "Network (L3)", value: 60, color: Charts.colors.alert, tip: ["Network analysis", "Mining pool / Stratum / miner traffic: up to +45 each", "Capped at +60 for the layer"] },
  { label: "Static scan (L1)", value: 50, color: Charts.colors.accent, tip: ["Static scan", "Miner words in page scripts", "Strong words earn the most; capped at +50"] },
  { label: "Dynamic (L2)", value: 30, color: Charts.colors.watch, tip: ["Dynamic behavior", "Event-loop delay, workers, measured tab CPU", "Capped at +30"] },
  { label: "Page behavior", value: 135, color: Charts.colors.blue, tip: ["Page behavior", "WebAssembly, workers, long tasks, memory growth", "Adds up to 135, but the total score is capped at 100"], text: "135*" }
];

async function renderVisuals() {
  if (!settings) return;
  const { vtApiKey } = await chrome.storage.local.get("vtApiKey");
  const keySaved = !!vtApiKey;
  const stages = [
    { code: "L0", name: "Machine check", text: "Whole-computer CPU every " + settings.sampleMinutes + " min. Decides when heavier checks may run.", status: "ok", to: "#detection" },
    { code: "L1", name: "Static scan", text: settings.layer1Enabled ? (settings.fetchExternal ? "Reads inline scripts and script files for miner words." : "Reads inline scripts only.") : "Switched off.", status: settings.layer1Enabled ? "ok" : "off", to: "#static" },
    { code: "L2", name: "Dynamic behavior", text: "Per-tab delay, workers and memory (always on). " + (settings.layer2Precise ? "Auto-measures the active tab when busy." : "Tab CPU measured when you press Measure."), status: "ok", to: "#dynamic" },
    { code: "L3", name: "Network analysis", text: "Always on: pools, Stratum, miner WebSockets, wallets, odd hosts and ports.", status: "ok", to: "#trusted" },
    { code: "L4", name: "Threat intel", text: keySaved ? "VirusTotal key saved. " + (settings.autoIntel ? "Flagged hosts are looked up automatically." : "Lookups only when you press the button.") : "Local blocklist only. Add a key for VirusTotal.", status: keySaved ? "ok" : "watch", to: "#virustotal" }
  ];
  $("pipeline").replaceChildren(...stages.map((s) => h("button", { class: "stage", type: "button", "data-status": s.status, role: "listitem", onclick: () => $(s.to.slice(1)).scrollIntoView({ behavior: "smooth" }) },
    h("b", null, s.code), h("strong", null, s.name), h("span", null, s.text))));

  Charts.hbars($("scoreBuild"), SCORE_PARTS.map((p) => ({ label: p.label, value: p.value, color: p.color, tip: p.tip, text: p.text || "+" + p.value })), { max: 135 });
  $("zones").replaceChildren(
    h("span", { style: { flex: 30, background: Charts.colors.ok } }, "Low 0–29"),
    h("span", { style: { flex: 30, background: Charts.colors.watch } }, "Elevated 30–59"),
    h("span", { style: { flex: 40, background: Charts.colors.alert } }, "High 60+"));

  // trusted sites
  $("trustedList").replaceChildren(...(settings.trustedHosts.length
    ? settings.trustedHosts.map((host) => h("span", { class: "chipx" }, host, h("button", { type: "button", "aria-label": "Stop trusting " + host, onclick: () => update({ trustedHosts: settings.trustedHosts.filter((x) => x !== host) }, "Removed") }, "×")))
    : [h("p", { class: "help" }, "No trusted sites. Every site is scored.")]));

  renderMeters();
}

async function renderMeters() {
  let diag = null, vt = null;
  try { diag = await chrome.runtime.sendMessage({ type: "GET_DIAGNOSTICS" }); vt = await chrome.runtime.sendMessage({ type: "GET_VT_RESULTS" }); } catch (e) {}
  const logN = diag ? diag.eventLogEntries : 0, logMax = diag ? diag.eventLogMax : 300;
  const vtN = vt && vt.results ? vt.results.length : 0;
  Charts.hbars($("meters"), [
    { label: "Event log", value: logN, color: logN > logMax * 0.9 ? Charts.colors.watch : Charts.colors.accent, text: logN + " / " + logMax, tip: ["Event log", "Newest " + logMax + " events are kept"] },
    { label: "VirusTotal results", value: vtN, color: Charts.colors.purple, text: vtN + " saved", tip: ["Saved lookups", "Each is kept for one hour"] }
  ], { max: Math.max(logMax, vtN, 1) });
}

$("trustForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const raw = $("trustHost").value.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/[/?#].*$/, "");
  const err = $("trustError");
  if (!/^[a-z0-9.-]{3,100}$/.test(raw) || !raw.includes(".")) { err.textContent = "Type a site name such as portal.example.edu."; return; }
  if (settings.trustedHosts.includes(raw)) { err.textContent = "That site is already trusted."; return; }
  if (settings.trustedHosts.length >= 50) { err.textContent = "You can trust up to 50 sites."; return; }
  err.textContent = "";
  $("trustHost").value = "";
  await update({ trustedHosts: settings.trustedHosts.concat([raw]) }, "Site trusted");
});

// A dropdown shown as buttons: easier to scan. The real <select> stays (hidden) so saving works as before.
function makeSegmented(selectId) {
  const select = $(selectId);
  if (select.dataset.seg) return;
  select.dataset.seg = "1";
  const seg = h("div", { class: "seg", role: "group", "aria-label": select.getAttribute("aria-label") || selectId });
  const sync = () => [...seg.children].forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.value === select.value)));
  for (const opt of select.options) {
    seg.append(h("button", { type: "button", "data-value": opt.value, onclick: () => { select.value = opt.value; select.dispatchEvent(new Event("change")); sync(); } }, opt.textContent));
  }
  select.classList.add("hidden-select");
  select.after(seg);
  sync();
}

async function refreshHeroCpu() {
  try {
    const r = await chrome.runtime.sendMessage({ type: "SAMPLE_SYSTEM_NOW" });
    const cpu = r && r.usage && r.usage.cpuPercent;
    Charts.gauge($("heroGauge"), cpu == null ? 0 : cpu, 100, [{ upTo: 59, color: Charts.colors.ok }, { upTo: 84, color: Charts.colors.watch }, { upTo: 100, color: Charts.colors.alert }],
      { text: cpu == null ? "—" : cpu + "%", title: "Machine CPU" });
  } catch (e) {}
}

(async function start() {
  settings = await loadSettings();
  const { vtApiKey } = await chrome.storage.local.get("vtApiKey");
  $("apiKey").value = vtApiKey || "";
  bindControls();
  renderSignatures();
  makeSegmented("sampleMinutes");
  makeSegmented("deepScanCpu");
  renderVisuals();
  refreshHeroCpu();
  setInterval(refreshHeroCpu, 8000);
})();
