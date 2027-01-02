/* Reports. What somebody chooses stands in the preview at once: the page asks for itself with the same address that the
   button "Show" would open, and takes over the fields and the preview. */
PV.ready(() => {
  const { $, $$, live, icons } = PV;

  /* One after the other: only the last answer counts. An answer that comes after the next click would take this click back. */
  const refresh = (ask, parts, desk, then) => {
    let last = 0, wait;
    return (soon = 0) => {
      clearTimeout(wait); const n = ++last;
      wait = setTimeout(async () => {
        desk()?.setAttribute('aria-busy', 'true');
        const text = await ask().then(r => r.redirected ? '' : r.text()).catch(() => ''); if (n !== last) return;
        const doc = text && new DOMParser().parseFromString(text, 'text/html'), at = document.activeElement?.id;
        if (!doc || !$(parts[0], doc)) return desk()?.removeAttribute('aria-busy');
        icons(doc);
        for (const p of parts) { const a = $(p), b = $(p, doc); if (a && b) a.replaceWith(document.importNode(b, true)); else if (a) a.remove(); else if (b) $(parts[0]).closest('form').prepend(document.importNode(b, true)); }
        then?.(); if (at) document.getElementById(at)?.focus({ preventScroll: true });
      }, soon);
    };
  };

  const f = $('form[data-report]');
  if (f) {
    const address = () => { const q = new URLSearchParams(new FormData(f)); q.delete('tab'); return '/reports?' + q; };
    /* On a phone the kinds stand in a row that is wider than the window: the chosen one is in view. */
    const row = $('.types', f), inView = () => { const c = $('.tcard:has(input:checked)', row); if (c && row.scrollWidth > row.clientWidth) row.scrollLeft += c.getBoundingClientRect().left - row.getBoundingClientRect().left - 16; };
    inView();
    const show = refresh(() => live(address()), ['[data-desk]', '[data-cfg]', '[data-report]>.result', '[data-report]>[name=of]', '[data-report]>[name=was]', '[data-report]>[name=from]'], () => $('[data-desk]'), inView);
    f.addEventListener('change', e => {
      if (e.target.name === 'tab') return;
      if (e.target.name === 'type' && !/^(vulnerability|cve)$/.test(e.target.value)) $('[data-report]>[name=for]')?.remove();
      history.replaceState(null, '', address()); show();
    });
  }

  const plan = $('form[data-plan]');
  if (plan) { /* a new plan begins with the time zone of the browser */
    const zone = $('[name=zone]', plan), hint = $('#at-hint', plan), name = () => { hint.textContent = zone.value.split('/').pop().replaceAll('_', ' '); };
    if (zone && hint) {
      if (plan.action.endsWith('/reports/plans') && zone.value === 'UTC') { try { zone.value = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; name(); } catch { /* UTC stays */ } }
      zone.addEventListener('input', name);
    }
  }

  const b = $('form[data-brand]');
  if (b) {
    const show = refresh(() => { const d = new FormData(b); d.set('do', 'preview'); return fetch(b.action, { method: 'POST', body: d, credentials: 'same-origin' }); }, ['[data-desk]'], () => $('[data-desk]'), () => {
      const file = $('[name=logo]', b).files[0], places = $$('[data-new-logo]'); if (!file || !places.length) return;
      const r = new FileReader(); r.onload = () => places.forEach(i => i.setAttribute('href', r.result)); r.readAsDataURL(file);
    });
    b.addEventListener('input', e => { if (e.target.id === 'colour') $('[data-hex]', b).textContent = e.target.value; show(300); });
  }
});
