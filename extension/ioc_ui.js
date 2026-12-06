// IOC list on screen: the popup layer and the dashboard section.
// One file for both pages, kept in one namespace (IocUI) so it cannot clash with popup.js or
// dashboard.js. Both pages work without it (they check `typeof IocUI`).
//
// Everything shown goes through textContent (never innerHTML): host names come from websites.
// Data comes from the background worker: state.ioc.hits for a tab, and three messages:
//   GET_IOC_INFO  -> { info: { counts, categories, updated, allow } }
//   IOC_LOOKUP    -> { ok, host, allowed, match }
//   IOC_ALLOW / IOC_UNALLOW { domain }   (the user's "this is not mining" list)

const IocUI = (() => {
  // Names, tones and the points shown per hit. Keep the points in sync with IOC_POINTS in ioc.js
  // (tests/ioc-ui.smoke.js checks that they match).
  const CAT = {
    'browser-miner': { label: 'Browser-miner service', short: 'Browser miner', tone: 'alert', points: 60, rank: 0 },
    pool: { label: 'Mining pool', short: 'Pool', tone: 'watch', points: 35, rank: 1 },
    listed: { label: 'Listed indicator', short: 'Listed', tone: 'watch', points: 35, rank: 2 },
    other: { label: 'Listed indicator', short: 'Listed', tone: 'watch', points: 35, rank: 3 }
  };
  const VIA = { request: 'network request', websocket: 'WebSocket', script: 'script address' };
  const cat = (c) => CAT[c] || CAT.other;
  const hitsOf = (state) => (state && state.ioc && state.ioc.hits) || [];
  const pointsOf = (state) => (state && state.breakdown && state.breakdown.ioc) || 0;
  const plural = (n, one, many) => n + ' ' + (n === 1 ? one : many);

  // ---- shared: status of one tab ----
  function status(state) {
    const hits = hitsOf(state);
    if (!state) return { status: 'idle', chip: 'No data', summary: 'No page data yet' };
    if (!hits.length) return { status: 'ok', chip: 'Clear', summary: 'No contact with a listed host' };
    const worst = hits.slice().sort((a, b) => cat(a.category).rank - cat(b.category).rank)[0];
    const alert = cat(worst.category).tone === 'alert';
    return {
      status: alert ? 'alert' : 'watch',
      chip: alert ? 'Known miner host' : 'Listed host',
      summary: hits.slice(0, 2).map((x) => x.indicator).join(', ') + (hits.length > 2 ? ' +' + (hits.length - 2) + ' more' : '')
    };
  }

  // One sentence for the top of the popup (only when the hit actually scored).
  function explain(state) {
    const hit = hitsOf(state).find((x) => x.counted);
    return hit ? 'This page contacts ' + hit.indicator + ', which is on JackTrap’s local mining list.' : null;
  }

  function lookupText(r) {
    if (!r) return null;
    if (!r.ok) return { tone: 'idle', chip: 'Not checked', text: r.error === 'empty' ? 'Type a host name or an address first.' : r.error === 'invalid' ? 'That does not look like a host name or IP address.' : 'The list could not be read right now.' };
    if (r.allowed) return { tone: 'idle', chip: 'Ignored by you', text: r.host + ' is on your “not mining” list, so it never counts.' };
    if (r.match) return { tone: cat(r.match.category).tone, chip: cat(r.match.category).short, text: r.host + ' matches ' + r.match.indicator + ' (' + cat(r.match.category).label.toLowerCase() + ').' };
    return { tone: 'ok', chip: 'Not on the list', text: r.host + ' is not on the list. A miss is not proof that a host is safe.' };
  }

  // =====================================================================
  // Popup
  // =====================================================================
  let form = null; // the check-a-host box is built once, so typing is not lost when the popup redraws

  function popupLayer(state, store, api) {
    const { h, kv, section } = api;
    const ui = store.ioc || (store.ioc = { info: null, loading: false, lookup: null });
    if (ui.info == null && !ui.loading) loadInfo(ui, api);

    const hits = hitsOf(state);
    const st = status(state);
    const info = ui.info || null;
    const body = h('div', null);

    body.append(section('Contacted hosts on the list'));
    if (!hits.length) {
      body.append(h('p', { class: 'muted' }, 'No host, address or script this page contacted is on the local list.'));
    }
    for (const hit of hits.slice().sort((a, b) => cat(a.category).rank - cat(b.category).rank)) {
      body.append(h('div', { class: 'hit ioc-hit' },
        h('div', { class: 'hit-head' },
          h('span', { class: 'chip ' + cat(hit.category).tone }, cat(hit.category).short),
          h('span', { class: 'kw' }, hit.indicator),
          h('span', { class: 'muted' }, hit.counted ? '+' + cat(hit.category).points : 'no extra points')),
        h('div', { class: 'hit-where' }, hit.host + ' · seen as a ' + (VIA[hit.via] || hit.via) +
          (hit.counted ? '' : ' · Layer 3 already counted this host')),
        h('div', { class: 'ioc-actions' },
          h('button', {
            class: 'btn quiet small', title: 'Never count ' + hit.indicator + ' again (you can undo this in the dashboard)',
            onclick: () => allow(ui, api, hit.indicator)
          }, 'Not mining? Ignore this host'))));
    }

    body.append(section('The list'));
    if (info === false) body.append(h('p', { class: 'muted' }, 'The list could not be loaded. Monitoring still works without it.'));
    else if (!info) body.append(h('p', { class: 'muted' }, 'Loading the list…'));
    else {
      body.append(...[
        kv('Domains', info.counts.domains),
        kv('Addresses · file hashes', info.counts.ips + ' · ' + info.counts.hashes),
        kv('List built', info.updated || 'unknown'),
        info.allow && info.allow.length ? kv('Hosts you ignore', info.allow.length) : null,
        pointsOf(state) ? kv('Points added to this tab', '+' + pointsOf(state)) : null
      ].filter(Boolean));
    }

    body.append(section('Check a host'));
    body.append(checkForm(ui, api));
    const res = lookupText(ui.lookup);
    if (res) body.append(h('div', { class: 'ioc-result' }, h('span', { class: 'chip ' + res.tone }, res.chip), h('span', null, res.text)));

    body.append(h('p', { class: 'muted', style: 'margin-top:8px' },
      'A list of hosts already known for browser mining. A match is strong evidence but not proof: a pool is a real service, and visiting its own website is never flagged.'));

    return { id: 'ioc', title: 'IOC · Local mining list', status: st.status, chip: st.chip,
      summary: info && !hits.length ? 'No match in ' + info.counts.domains + ' listed domains' : st.summary, body };
  }

  function checkForm(ui, api) {
    const { h } = api;
    if (!form) {
      const input = h('input', { class: 'ioc-input', type: 'text', placeholder: 'example.com', 'aria-label': 'Host name to check', spellcheck: 'false', autocomplete: 'off' });
      const go = () => lookup(ui, api, input.value);
      const btn = h('button', { class: 'btn', onclick: go }, 'Check');
      input.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
      form = { input, wrap: h('div', { class: 'ioc-check' }, input, btn) };
    }
    // Redrawing the popup removes the box from the page, which drops the focus: put it back.
    const input = form.input;
    if (document.activeElement === input) {
      const at = input.selectionStart;
      setTimeout(() => { input.focus(); try { input.setSelectionRange(at, at); } catch (e) { /* not supported */ } }, 0);
    }
    return form.wrap;
  }

  async function loadInfo(ui, api) {
    ui.loading = true;
    try { const r = await api.send({ type: 'GET_IOC_INFO' }); ui.info = (r && r.info) || false; } catch (e) { ui.info = false; }
    ui.loading = false;
    api.rerender();
  }

  async function lookup(ui, api, host) {
    try { ui.lookup = await api.send({ type: 'IOC_LOOKUP', host }); } catch (e) { ui.lookup = { ok: false, error: 'unavailable' }; }
    api.rerender();
  }

  async function allow(ui, api, domain) {
    try { await api.send({ type: 'IOC_ALLOW', domain }); } catch (e) { /* the next refresh shows the truth */ }
    ui.info = null; ui.lookup = null;
    api.refresh();
  }

  // =====================================================================
  // Dashboard
  // =====================================================================
  const dash = { ctx: null, info: null, filter: 'all', allTabs: true };
  const $ = (id) => document.getElementById(id);

  function layerPill(state, h) {
    const st = status(state);
    return h('div', { class: 'layer-pill ioc', 'data-status': st.status },
      h('b', null, 'IOC · Local list'), h('span', null, st.status === 'ok' ? 'Clear' : st.status === 'idle' ? 'No data' : st.chip));
  }

  function breakdownPart(b, color) {
    return { label: 'IOC list', value: (b && b.ioc) || 0, color, note: 'Known mining domains and addresses' };
  }

  function initDashboard(ctx) {
    dash.ctx = ctx;
    $('iocFilters').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-ioc-filter]');
      if (!b) return;
      dash.filter = b.dataset.iocFilter;
      document.querySelectorAll('#iocFilters button').forEach((x) => x.classList.toggle('active', x === b));
      renderDashboard();
    });
    $('iocAllTabs').addEventListener('change', (e) => { dash.allTabs = e.target.checked; renderDashboard(); });
    const run = async () => {
      const input = $('iocLookupInput');
      const r = await ctx.ask('IOC_LOOKUP', { host: input.value });
      const res = lookupText(r || { ok: false, error: 'unavailable' });
      $('iocLookupResult').replaceChildren(ctx.h('span', { class: 'pill ' + res.tone }, res.chip), ctx.h('span', null, res.text));
    };
    $('iocLookupBtn').addEventListener('click', run);
    $('iocLookupInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
  }

  async function loadDashboardInfo() {
    if (!dash.ctx) return;
    const r = await dash.ctx.ask('GET_IOC_INFO');
    dash.info = (r && r.info) || null;
    renderDashboard();
  }

  function rowsOf(states) {
    const rows = [];
    for (const s of states) for (const hit of hitsOf(s)) rows.push({ s, hit });
    return rows.sort((a, b) => (b.hit.counted - a.hit.counted) || (cat(a.hit.category).rank - cat(b.hit.category).rank) || (b.hit.ts - a.hit.ts));
  }

  function renderDashboard() {
    const ctx = dash.ctx;
    if (!ctx || !$('ioc')) return;
    const { h, Charts, C } = ctx;
    const states = ctx.getStates();
    const info = dash.info;
    const all = rowsOf(states);
    const selectedId = ctx.getSelectedId();

    // tiles
    const tabsHit = states.filter((s) => hitsOf(s).length).length;
    const counted = all.filter((r) => r.hit.counted).length;
    const sel = states.find((s) => s.tabId === selectedId);
    $('iocKpiDomains').textContent = info ? info.counts.domains : '—';
    $('iocKpiDomainsSub').textContent = info ? 'built ' + (info.updated || 'unknown') : 'loading…';
    $('iocKpiTabs').textContent = tabsHit;
    $('iocKpiTabsSub').textContent = tabsHit ? 'contact a listed host' : 'none right now';
    $('iocKpiHits').textContent = all.length;
    $('iocKpiHitsSub').textContent = all.length ? plural(counted, 'hit scores', 'hits score') + ' points' : 'nothing matched';
    $('iocKpiPoints').textContent = sel ? '+' + pointsOf(sel) : '—';
    $('iocKpiPointsSub').textContent = sel ? 'on the selected tab' : 'select a tab';

    // hits by category (donut) and what the list is made of (bars)
    const byCat = {};
    all.forEach((r) => { const k = r.hit.category in CAT ? r.hit.category : 'other'; byCat[k] = (byCat[k] || 0) + 1; });
    const tone = { alert: C.alert, watch: C.watch };
    const slices = Object.keys(byCat).map((k) => ({ id: k, label: cat(k).label, value: byCat[k], color: k === 'listed' || k === 'other' ? C.accent : tone[cat(k).tone] }));
    Charts.donut($('iocDonut'), slices.length ? slices : [{ id: 'none', label: 'No hits', value: 1, color: C.idle }],
      { center: all.length, sub: all.length === 1 ? 'hit' : 'hits', title: 'IOC hits by category',
        onClick: (s) => { if (s.id !== 'none') { dash.filter = s.id; syncFilterButtons(); renderDashboard(); } } });
    $('iocLegend').replaceChildren(...(slices.length ? slices : [{ label: 'No hits yet', value: 0, color: C.idle }]).map((s) =>
      h('span', { class: 'legend-item' }, h('i', { style: { background: s.color } }), s.label + ': ' + s.value)));

    const cats = info ? info.categories : {};
    Charts.hbars($('iocDb'), Object.keys(cats).sort((a, b) => cat(a).rank - cat(b).rank).map((k) => ({
      id: k, label: cat(k).label, value: cats[k], color: k === 'listed' || k === 'other' ? C.accent : tone[cat(k).tone],
      tip: [cat(k).label, cats[k] + ' domain(s) in the list']
    })), { empty: info === null ? 'Loading the list…' : 'The list could not be read.' });

    // hits table
    const wanted = all.filter((r) => (dash.filter === 'all' || (dash.filter === 'listed' ? (r.hit.category === 'listed' || !(r.hit.category in CAT)) : r.hit.category === dash.filter))
      && (dash.allTabs || r.s.tabId === selectedId));
    $('iocBody').replaceChildren(...(wanted.length ? wanted.slice(0, 60).map(({ s, hit }) => h('tr', { class: 'ioc-row' + (s.tabId === selectedId ? ' selected' : ''), onclick: () => ctx.selectTab(s.tabId, false) },
      h('td', null, h('span', { class: 'pill ' + cat(hit.category).tone }, cat(hit.category).short)),
      h('td', { class: 'host-cell' }, hit.indicator),
      h('td', { class: 'ioc-host' }, hit.host),
      h('td', null, VIA[hit.via] || hit.via),
      h('td', null, hit.counted ? '+' + cat(hit.category).points : h('span', { class: 'muted' }, 'Layer 3 counted it')),
      h('td', { class: 'muted' }, ctx.tabLabel(s)),
      h('td', null, h('button', {
        class: 'btn quiet', style: { padding: '4px 10px' }, title: 'Never count ' + hit.indicator + ' again',
        onclick: async (e) => { e.stopPropagation(); await ctx.ask('IOC_ALLOW', { domain: hit.indicator }); await ctx.reload(); await loadDashboardInfo(); }
      }, 'Ignore'))))
      : [h('tr', null, h('td', { colspan: 7, class: 'empty' }, all.length ? 'No hits match this filter.' : 'No tab has contacted a host on the list. Hits appear here the moment they happen.'))]));

    // the user's own "not mining" list
    const allowList = (info && info.allow) || [];
    $('iocAllow').replaceChildren(...(allowList.length ? allowList.map((d) => h('span', { class: 'ioc-allow' }, d,
      h('button', { title: 'Count ' + d + ' again', 'aria-label': 'Stop ignoring ' + d, onclick: async () => { await ctx.ask('IOC_UNALLOW', { domain: d }); await loadDashboardInfo(); } }, '✕')))
      : [h('span', { class: 'muted small' }, 'Nothing ignored. Use “Ignore” on a hit that is not really mining.')]));
  }

  function syncFilterButtons() {
    document.querySelectorAll('#iocFilters button').forEach((x) => x.classList.toggle('active', x.dataset.iocFilter === dash.filter));
  }

  return { CAT, status, explain, lookupText, popupLayer, layerPill, breakdownPart, initDashboard, renderDashboard, loadDashboardInfo };
})();

if (typeof module !== 'undefined') module.exports = IocUI;
