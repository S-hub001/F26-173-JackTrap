/* global localStorage */
// Light / dark / auto theme switch for the popup, dashboard and settings page.
// Loaded in <head> so the saved theme is applied BEFORE the page is drawn (no flash).
// The choice is kept in this extension's localStorage ("jacktrap_theme": "auto" | "light" | "dark"),
// which every JackTrap page shares, and a change on one open page updates the others at once.
// "auto" (the default) follows the system setting. No Chrome API is needed, so it also runs in tests.
(function () {
  const KEY = 'jacktrap_theme';
  const ORDER = ['auto', 'light', 'dark'];
  const LABEL = { auto: 'Auto', light: 'Light', dark: 'Dark' };
  const root = document.documentElement;

  function read() {
    try { const v = localStorage.getItem(KEY); return ORDER.includes(v) ? v : 'auto'; } catch (e) { return 'auto'; }
  }
  function write(mode) { try { localStorage.setItem(KEY, mode); } catch (e) { /* storage blocked: the choice lasts until the page closes */ } }
  function apply(mode) {
    if (mode === 'auto') root.removeAttribute('data-theme'); else root.setAttribute('data-theme', mode);
  }

  let mode = read();
  apply(mode);

  // ---- the button ----
  const NS = 'http://www.w3.org/2000/svg';
  const ICONS = {
    auto: ['M3 5h18v11H3z', 'M8 20h8', 'M12 16v4'],                                   // a screen = follow the system
    light: ['M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z', 'M12 2v2', 'M12 20v2', 'M4.9 4.9l1.4 1.4', 'M17.7 17.7l1.4 1.4', 'M2 12h2', 'M20 12h2', 'M4.9 19.1l1.4-1.4', 'M17.7 6.3l1.4-1.4'], // sun
    dark: ['M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z']                             // moon
  };
  function icon(name) {
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('aria-hidden', 'true');
    for (const d of ICONS[name]) { const p = document.createElementNS(NS, 'path'); p.setAttribute('d', d); svg.appendChild(p); }
    return svg;
  }

  let button = null;
  function paint() {
    if (!button) return;
    const next = ORDER[(ORDER.indexOf(mode) + 1) % ORDER.length];
    button.replaceChildren(icon(mode));
    if (!button.classList.contains('icon-btn')) {
      const label = document.createElement('span'); label.className = 'mode-label'; label.textContent = LABEL[mode];
      button.append(label);
    }
    button.title = 'Theme: ' + LABEL[mode] + (mode === 'auto' ? ' (follows your system)' : '') + '. Click for ' + LABEL[next] + '.';
    button.setAttribute('aria-label', button.title);
  }

  function mount() {
    const header = document.querySelector('header.top, header.bar');
    if (!header || button) return;
    const inPopup = header.classList.contains('top');
    button = document.createElement('button');
    button.type = 'button';
    button.id = 'themeBtn';
    button.className = 'theme-toggle ' + (inPopup ? 'icon-btn' : 'btn onbrand');
    button.addEventListener('click', () => {
      mode = ORDER[(ORDER.indexOf(mode) + 1) % ORDER.length];
      write(mode); apply(mode); paint();
    });
    header.appendChild(button);
    paint();
  }

  window.addEventListener('storage', (e) => {
    if (e.key !== KEY) return;
    mode = read(); apply(mode); paint();
  });
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mount); else mount();
})();
