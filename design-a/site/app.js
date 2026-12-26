/* Provaset console: what the pages do in a browser with a script. Every page also works without it.
   This file goes into the product as it is. What the server of the product does stands in sample.js, which belongs to the sample alone. */
(() => {
  const R = document.documentElement, $ = (s, e = document) => e.querySelector(s), $$ = (s, e = document) => [...e.querySelectorAll(s)];
  R.classList.add('on');
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const NS = 'http://www.w3.org/2000/svg', ico = n => { const s = document.createElementNS(NS, 'svg'), u = document.createElementNS(NS, 'use'); s.setAttribute('class', 'i'); s.setAttribute('aria-hidden', 'true'); u.setAttribute('href', '#i-' + n); s.append(u); return s; };
  const num = n => n.toLocaleString('en-US'), names = a => a.length < 2 ? a.join('') : a.slice(0, -1).join(', ') + ' and ' + a.at(-1);

  /* Light, dark, colour, rows. The server writes the attributes into the page. The sample keeps them in the browser. */
  const kept = k => { try { return localStorage.getItem('pv-' + k); } catch { return null; } }, keep = (k, v) => { try { localStorage.setItem('pv-' + k, v); } catch {} };
  const sys = matchMedia('(prefers-color-scheme: dark)'), asked = new URLSearchParams(location.search).get('theme');
  const look = one => { const t = one || asked || kept('theme') || 'light'; R.dataset.theme = t === 'system' ? (sys.matches ? 'dark' : 'light') : t; R.dataset.accent = kept('accent') || 'blue'; R.dataset.density = kept('density') || 'roomy'; };
  look(); sys.addEventListener('change', () => look());

  /* A short word after something was done. */
  const say = (t, undo) => { $('.toast')?.remove(); const e = el('div', 'toast', t); e.setAttribute('role', 'status'); if (undo) { const b = el('button', '', 'Undo'); b.type = 'button'; b.onclick = () => { e.remove(); undo(); }; e.append(b); } document.body.append(e); setTimeout(() => e.remove(), undo ? 9000 : 2600); };
  const PV = window.PV = { $, $$, el, ico, num, names, say, keep, kept, look, ready: [] };

  addEventListener('DOMContentLoaded', () => {
    $$('[data-theme-switch]').forEach(b => b.onclick = () => { const t = R.dataset.theme === 'dark' ? 'light' : 'dark'; keep('theme', t); look(t); });
    $$('[data-look]').forEach(i => { const k = i.dataset.look; i.checked = (kept(k) || { theme: 'light', accent: 'blue', density: 'roomy' }[k]) === i.value; i.onchange = () => { keep(k, i.value); look(k === 'theme' ? i.value : ''); }; });
    $$('[data-copy]').forEach(b => b.onclick = async () => { try { await navigator.clipboard.writeText($('code', b.parentElement).textContent); say('Copied'); } catch { say('Copy is not allowed here'); } });
    document.addEventListener('click', e => { const s = e.target.closest('button[data-say]'); if (s) { e.preventDefault(); say(s.dataset.say); } $$('details.pop[open]').forEach(d => { if (e.target === d || !d.contains(e.target) || e.target.closest('[data-shut-pop]')) d.open = false; }); });
    document.addEventListener('change', e => { if (e.target.matches('select[data-say],input[data-say]')) say(e.target.dataset.say); });
    document.addEventListener('keydown', e => {
      if (e.key === 'Escape') $$('details.pop[open]').forEach(d => { d.open = false; $('summary', d).focus(); });
      if (e.key === '/' && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) { const s = $('.find input'); if (s) { e.preventDefault(); s.focus(); s.select(); } } });
    $$('dialog.drawer').forEach(d => { d.addEventListener('click', e => { if (e.target === d || e.target.closest('[data-shut]')) { e.preventDefault(); d.close(); } }); });
    $$('[data-open]').forEach(b => { const d = document.getElementById(b.dataset.open); if (d) b.onclick = e => { e.preventDefault(); d.tabIndex = -1; d.showModal(); d.focus(); }; });
    find(); chart(); PV.ready.forEach(f => f());
  });

  /* The search on top. Suggestions come as a list of links from the server, "PV.suggest" stands in for it in the sample. */
  function find() {
    const f = $('.find'); if (!f) return; const inp = $('input', f), box = el('div', 'sug'); let L = [], at = -1, last = 0;
    box.hidden = true; box.id = 'sug'; box.setAttribute('role', 'listbox'); box.setAttribute('aria-label', 'Suggestions'); f.append(box);
    for (const [k, v] of Object.entries({ role: 'combobox', 'aria-expanded': 'false', 'aria-controls': 'sug', 'aria-autocomplete': 'list' })) inp.setAttribute(k, v);
    const shut = () => { box.hidden = true; at = -1; inp.setAttribute('aria-expanded', 'false'); inp.removeAttribute('aria-activedescendant'); };
    const mark = i => { at = i; L.forEach((a, k) => a.setAttribute('aria-selected', k === i)); if (i < 0) inp.removeAttribute('aria-activedescendant'); else { inp.setAttribute('aria-activedescendant', L[i].id); L[i].scrollIntoView({ block: 'nearest' }); } };
    const ask = async () => { const q = inp.value.trim(), n = ++last; if (q.length < 2) return shut(); const list = PV.suggest ? await PV.suggest(q) : await fetch('/search/suggest?q=' + encodeURIComponent(q)).then(r => r.ok ? r.text() : '').then(t => document.createRange().createContextualFragment(t)).catch(() => null); if (n !== last) return; if (!list) return shut();
      box.replaceChildren(list); L = $$('a', box); L.forEach((a, k) => { a.id = 'sug-' + k; a.setAttribute('role', 'option'); a.tabIndex = -1; }); $$('h3', box).forEach(h => h.setAttribute('role', 'presentation')); box.hidden = !L.length; inp.setAttribute('aria-expanded', !!L.length); at = -1; };
    inp.addEventListener('input', ask); inp.addEventListener('focus', () => { if (inp.value.trim().length > 1 && box.hidden) ask(); });
    inp.addEventListener('keydown', e => { if (e.key === 'Escape') { if (!box.hidden) { e.preventDefault(); shut(); } return; } if (box.hidden) return; const d = { ArrowDown: 1, ArrowUp: -1 }[e.key]; if (d) { e.preventDefault(); mark((at + d + L.length + (at < 0 && d < 0 ? 1 : 0)) % L.length); } else if (e.key === 'Enter' && at >= 0) { e.preventDefault(); L[at].click(); } });
    document.addEventListener('click', e => { if (!f.contains(e.target)) shut(); }); f.addEventListener('focusout', e => { if (!f.contains(e.relatedTarget)) setTimeout(() => { if (!f.contains(document.activeElement)) shut(); }, 120); });
  }

  /* The numbers of one week, beside the pointer. The server has drawn the columns, and each has the same words as a title. */
  function chart() {
    const SEV = ['Critical', 'High', 'Medium', 'Low', 'Info'];
    $$('[data-plot]').forEach(p => { const tip = el('div', 'tip'), host = p.parentElement; tip.hidden = true; host.append(tip); const C = $$('.co', p); C.forEach(c => $('title', c)?.remove());
      C.forEach(c => { c.onpointerenter = () => { const [d, n, ...s] = JSON.parse(c.dataset.tip), b = $('.hit', c).getBoundingClientRect(), h = host.getBoundingClientRect(); tip.replaceChildren(el('b', '', d + ', ' + n + ' open'), ...s.map((v, k) => { const r = el('div'); r.append(el('i', 'sq s' + k), el('b', '', v), ' ' + SEV[k]); return r; }).reverse()); tip.hidden = false; const x = b.right - h.left + 6; tip.style.left = (x + 136 > h.width ? b.left - h.left - 136 : x) + 'px'; tip.style.top = p.offsetTop + 8 + 'px'; }; });
      p.onpointerleave = () => { tip.hidden = true; }; });
  }
})();
