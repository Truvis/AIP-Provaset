/* Provaset console: what the pages do in a browser with a script. Every page also works without it. The files of this
   directory are joined in the order of their names. An area that needs more has a file of its own. No library, no inline
   code, no eval, no request to another host. */
"use strict";
const PV = (() => {
  const R = document.documentElement, $ = (s, e = document) => e.querySelector(s), $$ = (s, e = document) => [...e.querySelectorAll(s)];
  R.classList.add('on');
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const sys = matchMedia('(prefers-color-scheme: dark)');
  /* What was asked for by the page itself, and not by a person. Such a request does not keep a session alive. */
  const live = (url, o = {}) => fetch(url, { credentials: 'same-origin', cache: 'no-store', ...o, headers: { 'Provaset-Live': '1', ...o.headers } });
  /* A short word after something was done. */
  const say = (t, bad) => { $('.toast')?.remove(); const e = el('div', 'toast', t); e.setAttribute('role', bad ? 'alert' : 'status'); document.body.append(e); setTimeout(() => e.remove(), bad ? 9000 : 2600); };
  /* What came later gets the icons that the page does not have yet. */
  const icons = doc => $$('symbol', doc).forEach(s => { if (!document.getElementById(s.id)) $('#icons').append(document.importNode(s, true)); });
  const ready = f => document.addEventListener('DOMContentLoaded', f);
  return { R, $, $$, el, sys, live, say, icons, ready };
})();

PV.ready(() => {
  const { R, $, $$, sys, live, say, el } = PV;

  /* Light or dark. The server writes it into the page, and the account keeps it. */
  const dark = () => R.dataset.theme === 'dark' || R.dataset.theme === 'system' && sys.matches;
  $$('[data-theme-switch]').forEach(b => b.addEventListener('click', () => { const mode = dark() ? 'light' : 'dark'; R.dataset.theme = mode; live('/account/appearance', { method: 'POST', body: new URLSearchParams({ mode }) }).catch(() => {}); }));

  document.addEventListener('click', async e => {
    const copy = e.target.closest('[data-copy]');
    if (copy) { const code = $('code', copy.parentElement); try { await navigator.clipboard.writeText(code.textContent); say('Copied'); } catch { getSelection().selectAllChildren(code); say('Selected. Copy it with the keyboard'); } }
    $$('details.pop[open]').forEach(d => { if (!d.contains(e.target) || e.target.closest('[data-shut-pop]')) d.open = false; });
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') $$('details.pop[open]').forEach(d => { d.open = false; $('summary', d).focus(); });
    if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) { const s = $('.find input'); if (s) { e.preventDefault(); s.focus(); s.select(); } }
  });
  /* The same form as a page of its own opens beside the list. */
  $$('dialog.drawer').forEach(d => d.addEventListener('click', e => { if (e.target === d || e.target.closest('[data-shut]')) { e.preventDefault(); d.close(); } }));
  $$('[data-open]').forEach(b => { const d = document.getElementById(b.dataset.open); if (d) b.addEventListener('click', e => { e.preventDefault(); d.tabIndex = -1; d.showModal(); d.focus(); }); });
  /* A choice in a filter form that empties it. The server answers a form without values with the whole list. */
  $$('[data-clear]').forEach(b => b.addEventListener('click', e => { const f = b.closest('form'); if (!f) return; e.preventDefault(); $$('input[type=checkbox]', f).forEach(i => { i.checked = false; }); }));

  /* Status, person and date save when they change. The answer is the same page, which takes the place of this one. */
  $$('form[data-auto]').forEach(f => f.addEventListener('change', () => f.requestSubmit()));

  search();
  chart();
  follow();

  /* The search on top. The suggestions come as a list of links. */
  function search() {
    const f = $('.find'); if (!f) return;
    const inp = $('input', f), box = el('div', 'sug'); let L = [], at = -1, last = 0;
    box.hidden = true; box.id = 'sug'; box.setAttribute('role', 'listbox'); box.setAttribute('aria-label', 'Suggestions'); f.append(box);
    for (const [k, v] of Object.entries({ role: 'combobox', 'aria-expanded': 'false', 'aria-controls': 'sug', 'aria-autocomplete': 'list' })) inp.setAttribute(k, v);
    const shut = () => { box.hidden = true; at = -1; inp.setAttribute('aria-expanded', 'false'); inp.removeAttribute('aria-activedescendant'); };
    const mark = i => { at = i; L.forEach((a, k) => a.setAttribute('aria-selected', k === i)); if (i < 0) inp.removeAttribute('aria-activedescendant'); else { inp.setAttribute('aria-activedescendant', L[i].id); L[i].scrollIntoView({ block: 'nearest' }); } };
    const ask = async () => {
      const q = inp.value.trim(), n = ++last; if (q.length < 2) return shut();
      const text = await live('/search/suggest?q=' + encodeURIComponent(q)).then(r => r.ok ? r.text() : '').catch(() => ''); if (n !== last) return; if (!text) return shut();
      const doc = new DOMParser().parseFromString(text, 'text/html'); PV.icons(doc);
      box.replaceChildren(...$('main', doc).childNodes); L = $$('a', box); L.forEach((a, k) => { a.id = 'sug-' + k; a.setAttribute('role', 'option'); a.setAttribute('aria-selected', 'false'); a.tabIndex = -1; });
      $$('section', box).forEach((g, k) => { const h = $('h3', g); g.setAttribute('role', 'group'); if (h) { h.id = 'sug-g' + k; h.setAttribute('role', 'presentation'); g.setAttribute('aria-labelledby', h.id); } });
      box.hidden = !L.length; inp.setAttribute('aria-expanded', !!L.length); at = -1;
    };
    let wait; inp.addEventListener('input', () => { clearTimeout(wait); wait = setTimeout(ask, 120); });
    inp.addEventListener('focus', () => { if (inp.value.trim().length > 1 && box.hidden) ask(); });
    inp.addEventListener('keydown', e => {
      if (e.key === 'Escape') { if (!box.hidden) { e.preventDefault(); shut(); } return; }
      if (box.hidden) return;
      const d = { ArrowDown: 1, ArrowUp: -1 }[e.key];
      if (d) { e.preventDefault(); mark((at + d + L.length + (at < 0 && d < 0 ? 1 : 0)) % L.length); } else if (e.key === 'Enter' && at >= 0) { e.preventDefault(); L[at].click(); }
    });
    document.addEventListener('click', e => { if (!f.contains(e.target)) shut(); });
    f.addEventListener('focusout', e => { if (!f.contains(e.relatedTarget)) setTimeout(() => { if (!f.contains(document.activeElement)) shut(); }, 120); });
  }

  /* The numbers of one week, beside the pointer. Each column has the same words as a title. */
  function chart() {
    $$('[data-plot]').forEach(p => {
      const tip = el('div', 'tip'), host = p.parentElement; tip.hidden = true; host.append(tip); const C = $$('.co', p);
      C.forEach(c => {
        const words = $('title', c).textContent.split('\n'); $('title', c).remove();
        c.addEventListener('pointerenter', () => {
          const b = $('.hit', c).getBoundingClientRect(), h = host.getBoundingClientRect();
          tip.replaceChildren(el('b', '', words[0]), ...words.slice(1).map(w => el('div', '', w))); tip.hidden = false;
          const x = b.right - h.left + 6; tip.style.left = (x + 136 > h.width ? b.left - h.left - 136 : x) + 'px'; tip.style.top = p.offsetTop + 8 + 'px';
        });
      });
      p.addEventListener('pointerleave', () => { tip.hidden = true; });
    });
  }

  /* While a scan runs, the page asks again for the part that shows it, and for the number beside "Scans". When the scan has
     ended, the whole page comes again once. */
  function follow() {
    const part = $('[data-follow]'), side = $('[data-live-scans]'); if (!part && !side) return;
    const again = async () => {
      if (document.hidden) return setTimeout(again, 3000);
      const text = await live(location.href).then(r => r.ok && !r.redirected ? r.text() : '').catch(() => '');
      if (!text) return setTimeout(again, 10000);
      const doc = new DOMParser().parseFromString(text, 'text/html'), now = $('[data-live-scans]', doc); PV.icons(doc);
      if (side) { if (now) side.replaceChildren(...now.childNodes); else side.hidden = true; }
      const was = $('[data-follow]'), next = $('[data-follow]', doc);
      if (was) {
        if (!next) return location.reload();
        // The focus and what somebody has opened stay where they are.
        const on = was.contains(document.activeElement) && document.activeElement.id, open = $$('[id] > details', was).map(d => [d.parentElement.id, d.open]);
        was.replaceWith(document.importNode(next, true)); if (on) document.getElementById(on)?.focus({ preventScroll: true });
        open.forEach(([id, yes]) => { const d = document.getElementById(id)?.querySelector(':scope > details'); if (d) d.open = yes; });
      }
      if (now || next) setTimeout(again, 3000);
    };
    setTimeout(again, 3000);
  }
});
