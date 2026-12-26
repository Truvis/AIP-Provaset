/* The sample alone: what the server of the product does. It filters lists, keeps what a person changed until the window closes, and lets a scan run. */
(() => {
  const { $, $$, el, ico, num, names, say } = PV, q = new URLSearchParams(location.search);
  const mem = {}, load = (k, d) => { try { return JSON.parse(sessionStorage.getItem('pv-' + k)) ?? d; } catch { return mem[k] ?? d; } }, save = (k, v) => { mem[k] = v; try { sessionStorage.setItem('pv-' + k, JSON.stringify(v)); } catch {} };
  const phone = () => matchMedia('(max-width:720px)').matches, SEV = ['Critical', 'High', 'Medium', 'Low', 'Info'], ANS = [['yes', 'Yes'], ['prot', 'Protected'], ['off', 'Not in use'], ['unk', 'Not checked']], GONE = /Accepted|Fixed|False/;
  const ans = k => { const s = el('span', 'ans ' + ANS[k][0]); s.append(ico('a-' + ANS[k][0]), ANS[k][1]); return s; };
  Object.assign(PV, { SEV, ANS, ans, load, save });

  PV.ready.push(() => {
    const t = load('toast'); if (t) { say(t); save('toast', null); }
    changed(); plans(); $$('[data-list]').forEach(list); status(); pick(); form(); scans(); then(); PV.results?.(); PV.report?.();
    $$('form[method=post][action="#"]').forEach(f => f.addEventListener('submit', e => { if (!e.defaultPrevented) { e.preventDefault(); say('Saved'); } }));
  });

  /* What the person accepted or closed in this session: the lists and the totals follow. */
  function changed() {
    const O = load('over', {}); let acc = 0;
    const add = (k, n) => $$(`[data-count="${k}"]`).forEach(e => e.textContent = +e.textContent + n);
    for (const [k, o] of Object.entries(O)) {
      const n = +GONE.test(o.was) - +GONE.test(o.st); if (o.st === 'Accepted') acc++; if (o.was === 'Accepted') acc--;
      if (o.todo && n) { add('todo', n); add('s' + o.sev, n); if (+o.att) add('att', n); }
      $$(`tr[data-key="${k}"]`).forEach(r => { r.dataset.st = o.st; $('.t1 .pill', r)?.remove(); if (GONE.test(o.st)) { $('.t1 .att', r)?.remove(); $('.t1', r).append(el('span', 'pill', o.st)); } });
    }
    if (acc) add('acc', acc);
    const L = $$('.lead li[data-key]'); let n = 0; L.forEach(li => { const o = O[li.dataset.key]; li.hidden = (o && GONE.test(o.st)) || n >= 5; if (!li.hidden) n++; });
  }

  /* A list: severity, filter, words, pages. Rows are in the page, or in window.CVES for one vulnerability. */
  function list(box) {
    const big = box.dataset.list === 'cves', body = $('tbody', box), foldE = $('[data-wait]', box), rows = big ? window.CVES : $$('tr:not(.grp)', body), grp = big ? [] : $$('tr.grp', body), wait = foldE ? $$('tbody tr', foldE) : [];
    const size = phone() ? (rows.length <= 15 ? 99 : 10) : +box.dataset.size || 25, S = { sev: new Set(), f: {}, text: '', page: 0 };
    const val = (r, k) => big ? { sev: r[2], ans: r[4], fix: r[5], more: r[6] ? 'att' : '' }[k] : r.dataset[k];
    const words = r => big ? (r._ ??= ('cve-' + r[0] + ' ' + r[1] + ' ' + r[7]).toLowerCase()) : (r._ ??= (r.dataset.find || r.textContent).toLowerCase());
    const text = r => !S.text || S.text.split(/\s+/).every(w => words(r).includes(w)), fits = (k, v, r) => String(val(r, k)).split(' ').some(x => v.has(x));
    const hit = (r, skip) => (big || !GONE.test(r.dataset.st) || S.f.st?.has(r.dataset.st)) && (skip === 'sev' || !S.sev.size || fits('sev', S.sev, r)) && Object.entries(S.f).every(([k, v]) => !v.size || fits(k, v, r)) && text(r);
    const chips = $$('.chip', box), uses = big ? $$('[data-pick-ans]') : [], foot = $('.foot', box), empty = $('.empty', box), onf = $('.onf', box), total = $('.ch .n', box), F = $('.bar-t', box), inp = $('.search input', box), [bp, bn] = foot ? $$('.go>*', foot) : [];
    const row = r => { const tr = el('tr'), a = el('a', '', 'CVE-' + r[0]), c = el('td', 'cve first mono'), t = el('td', 'ct wide'), s = el('td'), u = el('td', 'an');
      a.href = 'https://www.cve.org/CVERecord?id=CVE-' + r[0]; a.target = '_blank'; a.rel = 'noopener'; c.append(a); t.append(el('span', '', r[1]));
      if (r[6]) { const k = el('div', 'under-t'); k.append($('#att-t').content.cloneNode(true)); t.append(k); }
      s.append(el('span', 'sev s' + r[2] + (r[4] === 2 ? ' gone' : ''), SEV[r[2]])); u.append(ans(r[4])); if (r[7]) u.append(el('span', 'why', r[7])); tr.append(c, t, s, u);
      if (box.dataset.fix) { const f = el('td', 'right'); f.append(el('span', r[5] ? 'mono' : 'none', r[5] ? box.dataset.fix : 'No update yet')); tr.append(f); } return tr; };
    function show(keep) {
      const ok = rows.filter(r => hit(r)), okw = wait.filter(r => hit(r)), max = Math.max(0, Math.ceil(ok.length / size) - 1); S.page = keep ? Math.min(S.page, max) : 0;
      const part = ok.slice(S.page * size, (S.page + 1) * size), set = new Set(part);
      if (big) body.replaceChildren(...part.map(row)); else {
        rows.forEach(r => r.hidden = !set.has(r)); wait.forEach(r => r.hidden = !okw.includes(r));
        grp.forEach(g => { let n = g.nextElementSibling, any = false; while (n && !n.classList.contains('grp')) { any ||= !n.hidden; n = n.nextElementSibling; } g.hidden = !any; });
        if (foldE) { foldE.hidden = !okw.length; const s = $('summary span', foldE); s.firstElementChild.textContent = okw.length; const a = okw.filter(r => r.dataset.ans === '0').length; $('summary .q', foldE).textContent = a + (a === 1 ? ' applies here' : ' apply here'); }
      }
      const all = ok.length + okw.length; if (empty) empty.hidden = all > 0; const tb = $('table.st', box); if (tb && !big) tb.hidden = !ok.length;
      if (foot) { foot.hidden = !max; $('.count', foot).textContent = `${num(S.page * size + 1)} to ${num(Math.min(ok.length, (S.page + 1) * size))} of ${num(ok.length)}`; bp.classList.toggle('off', !S.page); bn.classList.toggle('off', S.page >= max); }
      if (total && big) total.textContent = ok.length < rows.length ? `${num(ok.length)} of ${num(rows.length)}` : num(rows.length);
      const base = rows.filter(r => hit(r, 'sev')); chips.forEach(c => { S.sev.has(c.dataset.sev) ? c.setAttribute('aria-current', 'true') : c.removeAttribute('aria-current'); $('b', c).textContent = num(base.filter(r => fits('sev', new Set([c.dataset.sev]), r)).length); });
      uses.forEach(b => S.f.ans?.has(b.dataset.pickAns) ? b.setAttribute('aria-current', 'true') : b.removeAttribute('aria-current')); const bar = big && $('.usebar'); if (bar) { bar.classList.toggle('pick', !!S.f.ans?.size); $$('rect', bar).forEach(i => i.classList.toggle('on', !!S.f.ans?.has(i.classList[0].slice(1)))); }
      const Q = Object.entries(S.f).flatMap(([k, v]) => [...v].map(x => [k, x])), fc = $('.fcount', box); if (fc) { fc.hidden = !Q.length; fc.textContent = Q.length; }
      if (onf) { onf.hidden = !Q.length; onf.replaceChildren(...Q.map(([k, x]) => { const i = $$('.panel input', box).find(i => i.name === k && i.value === x), b = el('button', 'on', (k === 'ans' ? 'Applies: ' : k === 'fix' ? '' : '') + (i?.dataset.word || x)); b.type = 'button'; b.append(ico('close')); b.setAttribute('aria-label', 'Take away the filter ' + b.textContent); b.onclick = () => { S.f[k].delete(x); show(); }; return b; })); }
      $$('.panel input[type=checkbox]', box).forEach(i => i.checked = !!S.f[i.name]?.has(i.value)); $$('[data-hits]', box).forEach(e => e.textContent = ' ' + num(all));
    }
    const flip = (set, v) => set.has(v) ? set.delete(v) : set.add(v);
    chips.forEach(c => c.onclick = e => { e.preventDefault(); flip(S.sev, c.dataset.sev); show(); });
    uses.forEach(b => b.onclick = e => { e.preventDefault(); S.f.ans ??= new Set(); const had = S.f.ans.has(b.dataset.pickAns); S.f.ans.clear(); if (!had) S.f.ans.add(b.dataset.pickAns); show(); });
    if (F) { F.onsubmit = e => { e.preventDefault(); $$('details.pop', F).forEach(d => d.open = false); }; F.onreset = e => e.preventDefault(); }
    if (inp) inp.oninput = () => { S.text = inp.value.trim().toLowerCase(); show(); };
    $$('.panel input[type=checkbox]', box).forEach(i => i.onchange = () => { flip(S.f[i.name] ??= new Set(), i.value); show(); });
    $$('[data-clear]', box).forEach(b => b.onclick = e => { e.preventDefault(); S.sev.clear(); S.f = {}; S.text = ''; if (inp) inp.value = ''; show(); });
    if (foot) { const go = d => e => { e.preventDefault(); if (e.currentTarget.classList.contains('off')) return; S.page += d; show(true); const y = box.getBoundingClientRect().top; if (y < 0) scrollTo({ top: scrollY + y - 16 }); }; bp.onclick = go(-1); bn.onclick = go(1); }
    if (q.get('sev')) S.sev.add(q.get('sev')); for (const k of new Set($$('.panel input[type=checkbox]', box).map(i => i.name))) if (q.get(k)) S.f[k] = new Set([q.get(k)]);
    if (q.get('in') && inp) { inp.value = q.get('in'); S.text = inp.value.toLowerCase(); } else if (big && box.dataset.start && !q.has('ans')) S.f.ans = new Set([box.dataset.start]);
    show();
  }

  /* Accepting a risk asks for a reason and an end first. It can be taken back. */
  function status() {
    const A = $('.aside[data-key]'); if (!A) return; const st = $('#st', A), F = $('.ask[novalidate]', A), log = $('.acts-l', A), pill = $('[data-pill]'), key = A.dataset.key, was = A.dataset.st, W = { Accepted: 'Accept the risk' }; let now = st.value;
    const mine = (text, why) => { const li = el('li', 'mine', text); if (why) li.append(el('q', '', why)); li.append(el('time', '', 'Today, ' + clock())); return li; };
    const paint = o => { const s = o ? o.st : was; st.value = W[s] || s; now = st.value; pill.replaceChildren(...(GONE.test(s) ? [el('span', 'pill', s)] : [])); $('.mine:not(.word)', log)?.remove(); if (o?.text) log.prepend(mine(o.text, o.why)); };
    const set = o => { const O = load('over', {}); if (o) O[key] = { ...o, was, sev: A.dataset.sev, att: A.dataset.att, todo: !!A.dataset.todo }; else delete O[key]; save('over', O); paint(o); };
    const day = v => new Date(v + 'T12:00').toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
    const old = load('over', {})[key]; if (old) paint(old); const err = $('.err', F), ar = $('textarea', F), au = $('input', F);
    st.onchange = () => { const v = st.value; if (/Accept|False/.test(v)) { F.hidden = false; $('[data-ask-t]', F).textContent = v; $('[data-until]', F).hidden = v === 'False alarm'; err.hidden = true; ar.focus(); return; } F.hidden = true; const prev = load('over', {})[key]; set(v === was ? null : { st: v, text: 'J. Hale set it to ' + v }); say('Saved', () => set(prev)); };
    $('[data-no]', F).onclick = e => { e.preventDefault(); F.hidden = true; st.value = now; st.focus(); };
    F.onsubmit = e => { e.preventDefault(); const why = ar.value.trim(), until = au.value, acc = st.value !== 'False alarm'; err.textContent = !why ? 'Write a reason' : acc && !until ? 'Choose an end' : ''; err.hidden = !err.textContent; if (err.textContent) { (why ? au : ar).focus(); return; }
      const prev = load('over', {})[key]; F.hidden = true; set({ st: acc ? 'Accepted' : 'False alarm', why, text: acc ? 'J. Hale accepted the risk until ' + day(until) : 'J. Hale marked it as a false alarm' }); ar.value = ''; say(acc ? 'Risk accepted' : 'Marked as a false alarm', () => set(prev)); };
    const C = $('[data-comment]', A); C.onsubmit = e => { e.preventDefault(); const t = $('textarea', C); if (!t.value.trim()) return t.focus(); const li = mine('J. Hale', t.value.trim()); li.classList.add('word'); log.prepend(li); t.value = ''; };
  }

  /* Boxes in the list of the machines. */
  function pick() {
    const all = $('[data-pick-all]'); if (!all) return; const B = $$('[data-pick]'), bar = $('[data-pickbar]');
    const show = () => { const on = B.filter(b => b.checked).map(b => b.closest('tr').dataset.name), vis = B.filter(b => !b.closest('tr').hidden); B.forEach(b => b.closest('tr').classList.toggle('sel', b.checked)); bar.hidden = !on.length; $('[data-pick-n]').textContent = on.length + ' selected'; const go = $('[data-pick-go]'); $('span', go).textContent = `Scan ${on.length} machine${on.length === 1 ? '' : 's'}`; go.onclick = e => { e.preventDefault(); location.href = 'scan-running.html?new=' + on.join(','); }; all.checked = vis.length > 0 && vis.every(b => b.checked); all.indeterminate = !all.checked && on.length > 0; };
    B.forEach(b => b.onchange = show); all.onchange = () => { const v = all.checked; B.forEach(b => { if (!b.closest('tr').hidden) b.checked = v; }); show(); }; $('[data-pick-no]').onclick = () => { B.forEach(b => b.checked = false); show(); }; show();
  }

  /* Scans. A scan is a start and a list of machines with the seconds that each needs, two at a time. Every page counts from the same start. */
  const NIGHT = [['web-01', 62], ['web-02', 58], ['app-01', 66], ['app-02', 60], ['db-01', 70], ['fw-01', 48], ['backup-01', 2], ['log-01', 150], ['files-01', 90], ['dc-01', 85], ['pc-17', 70], ['vm-host-01', 45]], STAGE = [[.12, 'Logs in'], [.55, 'Reads software'], [.8, 'Reads settings'], [9, 'Compares']];
  const runs = () => { let L = load('runs'); if (!L) { L = [{ id: 'all', t0: Date.now() - 252e3, ms: NIGHT }]; save('runs', L); } return L; };
  const plan = ms => { const lane = [0, 0]; let end = 0; const s = ms.map(([n, d]) => { const l = lane[0] <= lane[1] ? 0 : 1, a = lane[l]; lane[l] = a + d; end = Math.max(end, a + d); return { n, a, d }; }); return { s, end, work: ms.reduce((x, m) => x + m[1], 0) }; };
  const still = q.has('still'), at = r => { const t = still && r.id === 'all' ? 252 : (Date.now() - r.t0) / 1000; return r.stop != null ? r.stop : Math.max(0, t); };
  const state = r => { const p = plan(r.ms), t = at(r), M = p.s.map(m => { const f = Math.min(1, Math.max(0, (t - m.a) / m.d)), no = m.n === 'backup-01'; return { ...m, f, st: f >= 1 ? (no ? 'no' : 'done') : f > 0 || t >= m.a ? (r.stop != null ? 'wait' : 'now') : 'wait', word: STAGE.find(s => f < s[0])[1] }; }); return { M, t, left: Math.max(0, p.end - t), end: t >= p.end, pc: t >= p.end ? 100 : Math.min(99, Math.floor(100 * M.reduce((x, m) => x + m.f * m.d, 0) / p.work)) }; };
  const clock = (ms = Date.now()) => { const b = runs().find(r => r.id === 'all'), m = 842 + Math.floor((ms - b.t0) / 6e4); return String(Math.floor(m / 60) % 24).padStart(2, '0') + ':' + String(m % 60).padStart(2, '0'); };
  const dur = s => s < 60 ? 'less than a minute' : 'about ' + Math.max(1, Math.round(s / 60)) + (Math.round(s / 60) <= 1 ? ' minute' : ' minutes'), title = r => r.ms.length === 12 ? 'All machines' : r.ms.length < 4 ? names(r.ms.map(m => m[0])) : r.ms.length + ' machines';
  const info = n => window.EST?.machines.find(m => m.n === n), five = s => { const e = el('span', 'five5'); s.forEach((v, k) => e.append(el('i', v ? 's' + k : 'z'))); return e; };
  const scale = PV.scale = s => { const e = el('span', 'scale'); e.setAttribute('role', 'img'); e.setAttribute('aria-label', s.map((v, k) => v + ' ' + SEV[k].toLowerCase()).join(', ')); s.forEach((v, k) => e.append(el('span', 's' + k + (v ? '' : ' z'), v))); return e; };
  function scans() {
    const add = q.get('new'), box = $('[data-runs]'); if (document.body.dataset.quiet != null || !$('.nav .live')) return;
    if (add && window.EST) { const ms = add.split(',').map(info).filter(Boolean).map(m => [m.n, Math.round(m.sec * (q.get('for') ? .4 : 1)) || 1]); if (ms.length) { const L = runs(), id = 'r' + L.length + Date.now() % 1e4; L.push({ id, t0: Date.now(), ms }); save('runs', L); history.replaceState(null, '', location.pathname + '?run=' + id); q.delete('new'); q.set('run', id); } }
    const one = box?.dataset.one != null, L = () => { const A = runs(); return one ? [A.find(r => r.id === (q.get('run') || 'all')) || A[0]] : A.filter(r => at(r) < plan(r.ms).end + 600 || r.stop != null).reverse(); }, cards = new Map(), rows = $('[data-run-rows]'); if (box) box.replaceChildren(); if (rows) rows.replaceChildren();
    const make = r => { const c = $('#run-t').content.cloneNode(true).firstElementChild, h = $('h2', c); if (one) { h.replaceWith(el('h1', '', title(r))); document.title = title(r) + ' | Provaset'; } else { const a = el('a', 'row', title(r)); a.href = 'scan-running.html?run=' + r.id; h.append(a); }
      $('[data-by]', c).textContent = 'Started by J. Hale, today ' + clock(r.t0); $('[data-stop]', c).onclick = e => { e.preventDefault(); const A = runs(), x = A.find(y => y.id === r.id); x.stop = at(x); save('runs', A); step(); }; box.append(c); cards.set(r.id, c); if (one) { $('.tiles', c).remove(); r.ms.forEach(m => rows.append(line(m[0]))); } else r.ms.forEach(m => { const t = el('div', 'tl'); t.dataset.n = m[0]; $('.tiles', c).append(t); }); if (r.ms.length < 6 && !one) $('.tiles', c).classList.add('few'); return c; };
    const line = n => { const m = info(n), tr = el('tr'), a = el('td', 'wide'), w = el('div', 'mi'), d = el('div'), l = el('a', 'row', n), y = el('div', 't2'); tr.dataset.n = n; l.href = 'm-' + n + '.html'; y.append(el('span', '', m.sys)); d.append(l, y); w.append(ico(m.ic), d); a.append(w); tr.append(a, el('td'), el('td'), el('td', 'num hp')); return tr; };
    const paint = (r, c) => { const s = state(r), done = s.M.filter(m => m.st === 'done').length, no = s.M.filter(m => m.st === 'no').length, go = s.M.length - done - no, stop = r.stop != null, set = (k, v) => { const e = $(k, c); if (e.textContent !== v) e.textContent = v; };
      set('[data-pc]', String(s.pc)); $('progress', c).value = s.pc; c.classList.toggle('end', s.end || stop);
      const n = $('[data-cnt]', c), k = [done, no, go].join(); if (n.dataset.k !== k) { n.dataset.k = k; n.replaceChildren(el('b', '', done), ' scanned', ...(no ? [', ', el('b', '', no), ' not scanned'] : []), ...(go ? [', ', el('b', '', go), stop ? ' left out' : ' to go'] : [])); }
      const sec = Math.floor(Math.min(s.t, plan(r.ms).end)); set('[data-time]', Math.floor(sec / 60) + ' min ' + sec % 60 + ' s'); const w = dur(s.left); set('[data-left]', stop ? 'Stopped' : s.end ? 'Done' : w[0].toUpperCase() + w.slice(1) + ' left'); $('[data-stop]', c).hidden = s.end || stop;
      s.M.forEach(m => { const I = info(m.n), key = m.st + (m.st === 'now' ? m.word : '');
        if (!one) { const t = $(`[data-n="${m.n}"]`, c); if (t.dataset.k !== key) { t.dataset.k = key; t.className = 'tl ' + m.st; const b = el('b', '', m.n); if (m.st === 'done') b.append(ico('check')); t.replaceChildren(b, m.st === 'done' ? five(I.s) : m.st === 'no' ? el('span', 'pill', 'Not scanned') : el('span', '', m.st === 'now' ? m.word : stop ? 'Left out' : 'Waits')); if (m.st === 'now') t.append(el('i', 'pg')); } if (m.st === 'now') $('.pg', t).style.width = Math.max(4, m.f * 100) + '%'; }
        else { const t = $(`[data-n="${m.n}"]`, rows), [, p, v, z] = t.children; if (t.dataset.k !== key) { t.dataset.k = key; if (m.st === 'no') { p.replaceChildren(el('span', 'pill', 'Not scanned')); v.replaceChildren(el('span', 'q', 'Login refused')); } else { const x = el('span', 'steps4'), y = STAGE.findIndex(g => g[1] === m.word), o = el('span', 'st4'); STAGE.forEach((g, j) => x.append(el('i', m.st === 'done' || (m.st === 'now' && j < y) ? 'd' : m.st === 'now' && j === y ? 'n' : ''))); o.append(x, m.st === 'done' ? 'Done' : m.st === 'now' ? m.word : stop ? 'Left out' : 'Waits'); p.replaceChildren(o); v.replaceChildren(...(m.st === 'done' ? [scale(I.s)] : [])); } } z.textContent = m.f > 0 ? Math.max(1, Math.round(m.f * m.d)) + ' s' : ''; } }); };
    const step = () => { const A = runs(), live = A.filter(r => r.stop == null && at(r) < plan(r.ms).end).at(-1); $$('.nav .live').forEach(e => { e.hidden = !live; if (live) e.textContent = state(live).pc + '%'; }); $$('[data-stop-all]').forEach(e => e.hidden = !live); if (box) L().forEach(r => { paint(r, cards.get(r.id) || make(r)); }); };
    step(); if (!still) setInterval(step, 1000);
  }

  /* The scan after an update: it ends after some seconds and says that the update is still missing. */
  function then() { const r = $('[data-then]'); if (!r || still || document.title.startsWith('Parts')) return; const p = $('progress', r); const t = setInterval(() => { p.value += 6; if (p.value >= 100) { clearInterval(t); location.href = r.dataset.then; } }, 600); }

  /* New scan: beside the list of the scans, or as a page of its own. */
  const phrase = (d, t) => (d === '2026-12-26' ? 'today' : d === '2026-12-27' ? 'tomorrow' : new Date(d + 'T12:00').toLocaleDateString('en-GB', { day: 'numeric', month: 'long' })) + ' ' + t;
  function plans() { const B = $('[data-plans]'); if (!B) return; load('plans', []).forEach(p => { const tr = el('tr'), a = el('td', 'wide'), b = el('b', '', p.t), s = el('div', 't2'); s.append(el('span', '', p.m)); a.append(b, s); tr.dataset.st = 'plan'; const w = el('td'); w.append(el('span', 'pill', 'Planned')); tr.append(a, el('td', '', p.w), w, el('td'), el('td'), el('td'), el('td', 'hp')); B.prepend(tr); }); }
  function form() {
    const d = $('[data-new-scan]'); if (!d || !window.EST) return; const M = window.EST.machines, on = new Set((q.getAll('machine') || []).concat((q.get('m') || '').split(',')).filter(n => M.some(m => m.n === n))), find = $('[data-find]', d), P = $('[data-plist]', d), K = $('[data-tokens]', d), go = $('[data-go]', d), sum = $('[data-sum]', d), v = n => $(`input[name=${n}]:checked`, d).value;
    const hits = () => { const t = find.value.trim().toLowerCase(); return M.filter(m => !t || (m.n + ' ' + m.ip + ' ' + m.team + ' ' + m.sys).toLowerCase().includes(t)); };
    const flip = (n, f) => { on.has(n) ? on.delete(n) : on.add(n); show(); if (f) find.focus(); };
    function show() {
      const H = hits(); P.replaceChildren(...H.map(m => { const l = el('label', 'pl'), c = el('input'); c.type = 'checkbox'; c.checked = on.has(m.n); c.onchange = () => { flip(m.n); $$('input', P)[H.indexOf(m)]?.focus(); }; l.append(c, el('b', '', m.n), el('span', '', m.sys), el('span', 'mono', m.ip)); return l; })); if (!H.length) P.append(el('p', 'q', `No machine called "${find.value.trim()}"`));
      K.replaceChildren(...[...on].map(n => { const b = el('button', 'on', n); b.type = 'button'; b.append(ico('close')); b.setAttribute('aria-label', 'Take away ' + n); b.onclick = () => flip(n, true); return b; })); K.hidden = !on.size; $('[data-picked]', d).textContent = on.size || '';
      const ms = v('m') === 'all' ? M : M.filter(m => on.has(m.n)), one = v('w') === 'one', cv = $('[name=cve]', d).value.trim(), good = ms.length > 0 && (!one || /^CVE-\d{4}-\d{4,}$/i.test(cv)), s = v('s'), f = v('w') === 'all' ? 1 : .4, w = s === 'once' ? phrase($('[name=day]', d).value, $('[name=time]', d).value) : $('[name=often]', d).value;
      sum.textContent = !ms.length ? 'Choose a machine' : !good ? 'Write the number of a CVE' : `${ms.length} machine${ms.length === 1 ? '' : 's'}, ${s === 'now' ? dur(plan(ms.map(m => [m.n, m.sec * f])).end) : w[0].toLowerCase() + w.slice(1)}`; go.disabled = !good; go.textContent = s === 'now' ? 'Start the scan' : 'Plan the scan';
      d._go = () => { const what = one ? cv.toUpperCase() : ''; if (s === 'now') location.href = 'scan-running.html?new=' + ms.map(m => m.n).join(',') + (f < 1 ? '&for=' + (what || 'att') : ''); else { const L = load('plans', []); L.push({ t: what || (v('w') === 'att' ? 'Only what attackers use' : ms.length === 12 ? 'All machines' : 'Some machines'), m: ms.length === 12 ? 'All machines' : ms.map(m => m.n).join(', '), w: w[0].toUpperCase() + w.slice(1) }); save('plans', L); save('toast', 'The scan is planned'); location.href = 'scans.html'; } };
    }
    d.addEventListener('change', show); find.oninput = show; $('[name=cve]', d).oninput = show; find.onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); const h = hits(); if (h.length && find.value) { on.add(h[0].n); find.value = ''; show(); } } };
    (d.matches('form') ? d : $('form', d)).onsubmit = e => { e.preventDefault(); if (!go.disabled) d._go(); }; if (on.size) $('input[value=some]', d).checked = true; show();
  }
})();
