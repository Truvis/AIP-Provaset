/* Scans. The time zone of the reader is for every page: the server writes times in it from the next page on. */
"use strict";
(() => {
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || '', has = '__Host-zone=' + zone;
  if (!/^[A-Za-z][\w+\/-]+$/.test(zone) || document.cookie.split('; ').includes(has)) return;
  document.cookie = has + '; Path=/; Secure; SameSite=Lax; Max-Age=31536000';
  /* A page with times that were written before comes again, once. */
  PV.ready(() => { if (PV.$('[data-zone]') && document.cookie.split('; ').includes(has)) location.reload(); });
})();

PV.ready(() => {
  const { $, $$, el, live } = PV;

  /* The form for a new scan: search in the machines, what is chosen as small buttons, and how many. */
  const form = f => {
    const list = $('[data-plist]', f); if (!list) return;
    const find = $('[data-find]', f), chosen = $('[data-tokens]', f), sum = $('[data-sum]', f), none = $('.none-p', f);
    const cross = $('svg', chosen), boxes = $$('input', list), words = n => n + (n === 1 ? ' machine' : ' machines'), is = (n, v) => $(`input[name=${n}][value=${v}]`, f);
    const count = () => {
      const on = boxes.filter(b => b.checked), m = $('input[name=m]:checked', f)?.value;
      chosen.hidden = !on.length;
      chosen.replaceChildren(...on.slice(0, 8).map(b => {
        const t = el('button'); t.type = 'button'; t.append(el('span', '', $('b', b.parentElement).textContent), cross.cloneNode(true));
        t.setAttribute('aria-label', 'Take ' + $('b', b.parentElement).textContent + ' out'); t.addEventListener('click', () => { b.checked = false; count(); find.focus(); }); return t;
      }), ...(on.length > 8 ? [el('p', '', 'and ' + (on.length - 8) + ' more')] : []));
      /* Fast is for one scan. It is not there any more when the scan repeats. */
      if (is('s', 'rep')?.checked && is('care', 'thorough')?.checked) is('care', 'normal').checked = true;
      if (!sum) return;
      /* How long all machines took last time follows how gentle the scan is. */
      const tags = $$('input[name=tag]:checked', f), took = sum.dataset[$('input[name=care]:checked', f)?.value];
      const n = m === 'some' ? words(on.length) : m === 'tag' ? (tags.length === 1 ? words(+$('.n', tags[0].parentElement).textContent.replace(/\D/g, '')) : '') : sum.dataset.all + (took ? ', last time ' + took : '');
      sum.textContent = n; sum.hidden = !n;
    };
    find.addEventListener('input', () => { const q = find.value.trim().toLowerCase(); let n = 0; boxes.forEach(b => { const hit = b.parentElement.dataset.words.includes(q); b.parentElement.hidden = !hit; n += hit; }); none.hidden = !!n; });
    find.addEventListener('keydown', e => { if (e.key !== 'Enter') return; e.preventDefault(); const hits = boxes.filter(b => !b.parentElement.hidden); if (hits.length === 1) { hits[0].checked = !hits[0].checked; find.value = ''; find.dispatchEvent(new Event('input')); count(); } });
    f.addEventListener('change', count); count();
  };
  $$('#scan-form, form.page-form').forEach(form);

  /* "New scan" opens beside the list. It is the form of its own page. */
  $$('a[data-form]').forEach(a => a.addEventListener('click', async e => {
    if (e.ctrlKey || e.metaKey || e.shiftKey || e.button) return;
    e.preventDefault(); let d = $('#new-scan');
    if (!d) {
      const text = await live(a.href).then(r => r.ok && !r.redirected ? r.text() : '').catch(() => ''), doc = text && new DOMParser().parseFromString(text, 'text/html'), f = doc && $('#scan-form', doc);
      if (!f) return location.assign(a.href);
      PV.icons(doc); d = el('dialog', 'drawer'); d.id = 'new-scan'; d.setAttribute('aria-labelledby', 'new-scan-t');
      const own = document.importNode(f, true), head = $('.dh', own), h = el('h2', '', $('h1', head).textContent), shut = el('button', 'icon-b'); own.className = ''; h.id = 'new-scan-t';
      shut.type = 'button'; shut.setAttribute('aria-label', 'Close'); shut.append($('[data-tokens] svg', own).cloneNode(true)); head.replaceChildren(h, shut); d.append(own); document.body.append(d); form(own);
      d.addEventListener('click', e => { if (e.target === d || e.target.closest('button') === shut) d.close(); }); d.addEventListener('close', () => a.focus()); d.tabIndex = -1;
    }
    d.showModal(); d.focus();
  }));
});
