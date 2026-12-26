/* The preview of a report. Each part gives rows once; the file type decides if they stand on pages, on slides or in a sheet. */
PV.report = () => {
  const { $, $$, el, num, names, say, SEV } = PV, E = window.EST, box = $('[data-report]'); if (!box) return;
  const desk = $('[data-sheets]', box), sel = $('#rm', box), ticks = $('[data-ticks]', box), P = E.people, one = (n, a, b) => num(n) + ' ' + (n === 1 ? a : b);
  const C = { // the contents of each type: key, name, chosen at the start
    mgmt: [['sum', 'Severity totals', 1], ['trend', 'Trend, 12 weeks', 1], ['first', 'Fix these first', 1], ['ans', 'Does it apply here', 1], ['miss', 'Machines not scanned', 1], ['risk', 'Machines most at risk', 1], ['who', 'Who does what', 0]],
    work: [['tasks', 'Tasks for each person', 1], ['steps', 'Steps and commands', 1], ['wait', 'Waiting for the maker', 0]],
    one: [['sum', 'Severity totals', 1], ['ans', 'Does it apply here', 1], ['vul', 'Vulnerabilities', 1], ['soft', 'Software in use', 1], ['ports', 'Services and ports', 1], ['wait', 'Waiting for the maker', 0]],
    proof: [['fixed', 'Fixes with date and check', 1], ['trend', 'Trend, 12 weeks', 1], ['vul', 'What is still open', 0]],
    data: [['vul', 'Vulnerabilities', 1], ['cves', 'CVEs', 1], ['mach', 'Machines', 1], ['wait', 'Waiting for the maker', 0]]
  };
  const NAME = { mgmt: 'Management summary', work: 'Work list', one: 'One machine', proof: 'Proof of fixes', data: 'All data' }, on = Object.fromEntries(Object.entries(C).map(([k, l]) => [k, new Set(l.filter(x => x[2]).map(x => x[0]))]));
  const type = () => $('input[name=type]:checked', box).value, file = () => $('input[name=file]:checked', box).value;
  const machines = () => { const v = sel.value; return E.machines.filter(m => v === 'all' || (v[1] === ':' ? m.team === v.slice(2) : m.n === v)); };
  const due = t => t.l ? t.l + ' days late' : t.d || 'None';

  function data() { // everything is counted again for the chosen machines
    const M = machines(), N = new Set(M.map(m => m.n)), mine = E.things.filter(t => t.on.some(n => N.has(n))), todo = mine.filter(t => !/Fixed|Accepted/.test(t.st) && t.kind !== 'none'), wait = mine.filter(t => t.kind === 'none'), fixed = mine.filter(t => t.st === 'Fixed'), s = [0, 0, 0, 0, 0]; todo.forEach(t => s[t.s]++);
    const where = t => t.on.filter(n => N.has(n)); return { M, todo, wait, fixed, s, where, all: sel.value === 'all', att: todo.filter(t => t.a).length, late: todo.filter(t => t.l).length, no: M.filter(m => !m.at) };
  }
  const sevc = k => el('span', 'sev s' + k, SEV[k]), two = (a, b) => { const d = el('div'); d.append(el('b', '', a), el('span', 'q', b)); return d; };
  const PART = {
    sum: d => ({ h: '', draw: () => { const m = el('div', 'mid'); d.s.forEach((v, k) => { const x = el('span', 's' + k + (v ? '' : ' z')); x.append(el('span', 'v', v), el('span', 'bar'), el('span', 'l', SEV[k])); m.append(x); }); return m; }, x: [['Severity', 'Open'], ...d.s.map((v, k) => [SEV[k], v])], n: 'Totals' }),
    trend: d => d.all ? { h: 'Open points, 12 weeks', draw: () => $(file() === 'slides' ? '#trend-slide' : '#trend-page').content.cloneNode(true), x: [['Week', ...SEV], ...E.days.map((w, i) => [w, ...E.trend.map(s => s[i])])] } : null,
    first: d => { const l = d.todo.slice(0, 5); return l.length ? { h: 'Fix these first', w: '64px 1fr auto', rows: l.map(t => [sevc(t.s), two(t.t, t.f + ' on ' + names(d.where(t))), el('b', t.l ? 'late' : '', due(t))]), x: vx(l, d) } : null; },
    risk: d => { const l = d.M.filter(m => m.at && m.s.some(Boolean)).sort((a, b) => b.s[0] - a.s[0] || b.s[1] - a.s[1] || b.s[2] - a.s[2]).slice(0, 5); return l.length > 1 ? { h: 'Machines most at risk', w: '1fr 1fr 1fr auto', rows: l.map(m => [el('b', '', m.n), m.sys, m.team, PV.scale(m.s)]), x: mx(l) } : null; },
    miss: d => d.no.length ? { h: 'Not scanned', w: '1fr 1fr auto', rows: d.no.map(m => [el('b', '', m.n), m.sys, 'Login refused']), x: [['Machine', 'System', 'Answer'], ...d.no.map(m => [m.n, m.sys, 'Login refused'])] } : null,
    who: d => { const g = people(d.todo); return { h: 'Who does what', w: '1fr auto auto', rows: g.map(([k, l]) => [el('b', '', P[k] || 'Nobody'), one(l.length, 'task', 'tasks'), num(l.filter(t => t.s === 0).length) + ' critical']), x: [['Person', 'Tasks', 'Critical'], ...g.map(([k, l]) => [P[k] || 'Nobody', l.length, l.filter(t => t.s === 0).length])] }; },
    vul: d => ({ h: 'To fix', w: '64px 1fr auto', rows: d.todo.length ? d.todo.map(t => [sevc(t.s), two(t.t, t.f + (d.M.length > 1 ? ' on ' + names(d.where(t)) : '')), el('span', t.l ? 'late' : '', due(t))]) : [['', 'Nothing is open', '']], x: vx(d.todo, d), n: 'Vulnerabilities' }),
    wait: d => d.wait.length ? { h: one(d.wait.length, 'package waits', 'packages wait') + ' for an update from Debian', w: '64px 1fr auto', rows: d.wait.map(t => [sevc(t.s), t.t, PV.ans(t.an)]), x: vx(d.wait, d), n: 'Waiting' } : null,
    tasks: d => { const g = people(d.todo), st = on.work.has('steps'); return { h: '', w: '64px 1fr auto', rows: g.flatMap(([k, l]) => [{ g: P[k] || 'Nobody yet', n: one(l.length, 'task', 'tasks') }, ...l.map(t => { const m = two(t.t, t.f + ' on ' + names(d.where(t))); if (st) { if (t.rs) m.append(el('span', 'q rs', 'Needs a restart of ' + t.rs)); if (t.steps.length) { const o = el('ol'); t.steps.forEach(s => o.append(el('li', '', s))); m.append(o); } if (t.cmd) m.append(el('code', '', t.cmd)); } return [sevc(t.s), m, el('b', t.l ? 'late' : '', due(t))]; })]), x: [['Person', 'Severity', 'What', 'Fix', 'Machine', 'Due', 'Steps'], ...g.flatMap(([k, l]) => l.map(t => [P[k] || 'Nobody', SEV[t.s], t.t, t.f, d.where(t).join(', '), due(t), st ? (t.cmd || t.steps.join('. ')).replace(/\n/g, '; ') : '']))], n: 'Tasks' }; },
    steps: () => null,
    ans: d => { const W = ['A setting or a version lets an attacker in', 'A setting stands in the way', 'Nothing uses it', 'Something could not be read'], l = [0, 3, 1, 2].map(k => [k, d.todo.filter(t => t.an === k).length]).filter(x => x[1]); return l.length ? { h: 'Does it apply here', w: '120px 1fr auto', rows: l.map(([k, n]) => [PV.ans(k), el('span', 'q', W[k]), el('b', '', num(n))]), x: [['Answer', 'Points'], ...l.map(([k, n]) => [PV.ANS[k][1], n])] } : null; },
    soft: d => { const m = d.M[0]; if (!m.at) return null; const l = m.sw.filter(x => x[2]); return { h: 'Software in use', w: '1fr auto', rows: l.map(x => [el('b', '', x[0]), el('span', 'mono', x[1])]), x: [['Software', 'Version', 'In use'], ...m.sw.map(x => [x[0], x[1], x[2] ? 'Yes' : 'No'])], n: 'Software' }; },
    ports: d => { const m = d.M[0]; return m.ports.length ? { h: 'Services and ports', w: '74px 1fr 1.2fr 92px', rows: m.ports.map(p => [el('b', '', p[0] + ' ' + p[1]), p[3], p[2], el('span', 'mono', p[5])]), x: [['Port', 'Kind', 'Program', 'Version', 'Who can reach it', 'User'], ...m.ports.map(p => [p[0], p[1], p[3], p[4], p[2], p[5]])], n: 'Ports' } : null; },
    fixed: d => d.fixed.length ? { h: '', w: '64px 1.2fr 1fr 56px', head: ['', 'What was closed', 'Read by the scan', 'Fixed'], rows: d.fixed.map(t => [sevc(t.s), two(t.t, names(d.where(t)) + (t.w ? ', ' + P[t.w] : '')), el('span', '', t.why), el('b', '', t.c)]), x: [['Severity', 'What', 'Machine', 'Person', 'Found', 'Fixed', 'Read by the scan'], ...d.fixed.map(t => [SEV[t.s], t.t, d.where(t).join(', '), P[t.w] || '', t.fd, t.c, t.why])], n: 'Fixes' } : null,
    cves: d => { const l = d.todo.flatMap(t => (E.cves[t.k] || []).map(c => [t, c])), all = d.todo.reduce((a, t) => a + t.n, 0); return { h: num(all) + ' CVEs', w: '118px 1fr 64px 76px', rows: l.map(([, c]) => [el('span', 'mono', c[0]), c[1], sevc(c[2]), ['Yes', 'Protected', 'Not in use', 'Not checked'][c[3]]]), more: all - l.length, x: [['CVE', 'What', 'Severity', 'Applies here', 'Machine'], ...l.map(([t, c]) => [c[0], c[1], SEV[c[2]], ['Yes', 'Protected', 'Not in use', 'Not checked'][c[3]], d.where(t).join(', ')])], n: 'CVEs' }; },
    mach: d => ({ h: 'Machines', w: '1fr 1fr 1fr auto', rows: d.M.map(m => [el('b', '', m.n), m.sys, el('span', 'mono', m.ip), m.at ? PV.scale(m.s) : el('span', 'pill', 'Not scanned')]), x: mx(d.M), n: 'Machines' })
  };
  const people = l => { const g = {}; l.forEach(t => (g[t.w || ''] ??= []).push(t)); return Object.entries(g).sort((a, b) => !a[0] - !b[0] || b[1].length - a[1].length); };
  const vx = (l, d) => [['Severity', 'What', 'Fix', 'Machine', 'CVEs', 'That apply', 'Applies here', 'Used in attacks', 'Assigned to', 'Due'], ...l.map(t => [SEV[t.s], t.t, t.f, d.where(t).join(', '), t.n, t.u < 0 ? '' : t.u, PV.ANS[t.an][1], t.a ? 'Yes' : '', P[t.w] || '', due(t)])];
  const mx = l => [['Machine', 'System', 'Address', 'Owner', 'Last scan', ...SEV], ...l.map(m => [m.n, m.sys, m.ip, m.team, m.at ? 'Today, ' + m.at : 'Not scanned', ...(m.at ? m.s : ['', '', '', '', ''])])];
  function words(k, d) { // the headline and the first sentences
    const n = d.todo.length, sc = d.M.length - d.no.length, c = d.s[0], f = Math.min(5, n), scan = d.M.length === 1 ? (sc ? 'The machine was scanned today.' : 'The machine was not scanned.') : `${sc} of ${d.M.length} machines were scanned.`;
    if (!sc) return [d.M[0].n + ' was not scanned', d.M[0].sys + ', ' + d.M[0].ip + '. The login was refused.'];
    if (k === 'mgmt') return [c ? one(c, 'critical point is open', 'critical points are open') : n ? one(n, 'point is open', 'points are open') + ', none is critical' : 'Nothing is open', (n ? `${d.att} of ${one(n, 'open point', 'open points')} ${d.att === 1 ? 'is' : 'are'} used in attacks. ` + (n > 1 ? `${f} ${f === 1 ? 'fix closes' : 'fixes close'} the most urgent ones. ` : '') : '') + scan];
    if (k === 'work') { const g = people(d.todo).filter(x => x[0]).length, soon = d.todo.filter(t => t.dd && !t.l && t.dd <= '2027-01-02').length; return [one(n, 'task', 'tasks') + ' for ' + one(g, 'person', 'people'), [d.late ? one(d.late, 'is late', 'are late') : 'Nothing is late', soon + ' more due until 2 January'].join(', ') + '.']; }
    if (k === 'one') { const m = d.M[0]; return [m.n, `${m.sys}, ${m.ip}, ${m.team}. Scanned today, ${m.at}. ${n} to fix${d.wait.length ? ', ' + d.wait.length + ' wait for the maker' : ''}.`]; }
    if (k === 'proof') { const x = d.fixed.length; return x ? [one(x, 'vulnerability was', 'vulnerabilities were') + ' closed in December', 'Each one was read again by a scan after the fix.'] : ['Nothing was closed in December', `${one(n, 'point is', 'points are')} open.`]; }
    return [one(n, 'open point', 'open points') + ' on ' + one(d.M.length, 'machine', 'machines'), scan];
  }
  const rowEl = (r, w, cls) => { if (r.g) { const g = el('div', 'gr'); g.append(el('b', '', r.g), el('span', 'q', r.n)); return g; } const e = el('div', 'rw' + (cls ? ' ' + cls : '')); e.style.gridTemplateColumns = w; r.forEach(c => { const x = el('div'); x.append(c); e.append(x); }); return e; };

  function sheet(cls) { const a = el('article', 'sheet ' + cls), h = el('header', 'rh'), b = el('div', 'rb'), f = el('footer', 'rf'); h.append(el('b', '', NAME[type()]), el('span', '', '26 December 2026')); f.append(el('span', '', 'Provaset'), el('span', 'pn')); a.append(h, b, f); desk.append(a); return b; }
  const over = b => b.scrollHeight > b.clientHeight + 1;
  function pages(L, H, cls) {
    let b = sheet(cls), more = 0; const MAX = 9, t = el('div', 'tt'); t.append(el('h2', '', H[0]), el('p', 'lead2', H[1])); b.append(t);
    const slides = cls === 'slide', next = () => { b = sheet(cls); };
    for (const p of L) {
      if (slides && b.children.length > (p.h === '' && p.draw ? 1 : 0)) next();
      if ($$('.sheet', desk).length > MAX) { more += p.rows?.length || 8; continue; }
      const h = p.h ? el('h3', '', p.h) : null; if (h) b.append(h);
      if (p.draw) { const x = p.draw(); b.append(x);  if (over(b) && b.children.length > 2) { x.remove(); h?.remove(); next(); if (h) b.append(h); b.append(x);  } continue; }
      if (p.head) b.append(rowEl(p.head.map(x => el('span', 'q', x)), p.w, 'hd'));
      for (let i = 0; i < p.rows.length; i++) { const e = rowEl(p.rows[i], p.w); b.append(e); if (over(b)) { e.remove(); const last = b.lastElementChild, carry = last.matches('h3,.gr,.hd') ? last : null; carry?.remove(); if ($$('.sheet', desk).length >= MAX) { more += p.rows.length - i; break; } next(); if (carry) b.append(carry); b.append(e); } }
      if (p.more) more += p.more;
    }
    const src = el('p', 'src q', 'Read with content 42 of 26 December 2026. Nobody has approved its version data yet.'); b.append(src); if (over(b)) src.remove();
    const S = $$('.sheet', desk), n = S.length + Math.ceil(more / 26); S.forEach((s, i) => $('.pn', s).textContent = `${i + 1} of ${num(n)}`); if (more) desk.append(el('p', 'rest q', `and ${num(n - S.length)} more ${slides ? 'slides' : 'pages'}`)); return one(n, slides ? 'slide' : 'page', slides ? 'slides' : 'pages');
  }
  let tab = 0;
  function grid(L) { // a sheet of a spreadsheet: letters, numbers, tabs
    const X = L.filter(p => p.x); tab = Math.min(tab, X.length - 1); const p = X[Math.max(0, tab)], w = el('div', 'xl'), t = el('table'), R = p ? p.x.slice(0, 27) : [['']], n = Math.max(7, R[0].length), h = el('tr'); h.append(el('th')); for (let i = 0; i < n; i++) h.append(el('th', '', String.fromCharCode(65 + i))); t.append(h);
    R.forEach((r, i) => { const tr = el('tr', i ? '' : 'xh'); tr.append(el('th', '', i + 1)); for (let c = 0; c < n; c++) tr.append(el('td', typeof r[c] === 'number' ? 'num' : '', r[c] ?? '')); t.append(tr); }); const s = el('div', 'xs'); s.append(t); const f = el('div', 'xtabs'); X.forEach((q, i) => { const b = el('button', i === tab ? 'on' : '', q.n || q.h); b.type = 'button'; b.onclick = () => { tab = i; show(); }; f.append(b); }); w.append(s, f); desk.append(w); return one(X.length, 'sheet', 'sheets');
  }
  function show() {
    const k = type(), f = file(), d = data(), H = words(k, d), L = C[k].filter(x => on[k].has(x[0])).map(x => PART[x[0]](d)).filter(Boolean); if (d.no.length === d.M.length) L.splice(0, L.length, ...[PART.miss(d)]);
    ticks.replaceChildren(...C[k].filter(x => x[0] !== 'trend' || d.all).map(x => { const l = el('label', 'ck'), i = el('input'); i.type = 'checkbox'; i.checked = on[k].has(x[0]); i.onchange = () => { i.checked ? on[k].add(x[0]) : on[k].delete(x[0]); show(); $$('input', ticks).find(y => y.parentElement.textContent === x[1])?.focus(); }; l.append(i, x[1]); return l; }));
    desk.replaceChildren(); desk.scrollTop = desk.scrollLeft = 0; const z = Math.min(1, (desk.clientWidth - 48) / (f === 'slides' ? 720 : 640)); desk.style.setProperty('--z', z.toFixed(3)); desk.dataset.file = f;
    const n = f === 'Excel' ? grid(L) : f === 'HTML' ? (() => { const b = sheet('web'); const t = el('div', 'tt'); t.append(el('h2', '', H[0]), el('p', 'lead2', H[1])); b.append(t); L.forEach(p => { if (p.h) b.append(el('h3', '', p.h)); if (p.draw) b.append(p.draw()); else { if (p.head) b.append(rowEl(p.head.map(x => el('span', 'q', x)), p.w, 'hd')); p.rows.forEach(r => b.append(rowEl(r, p.w))); } }); return 'One page'; })() : pages(L, H, f === 'slides' ? 'slide' : 'a4');
    $('[data-pages]', box).textContent = n; $('[data-make]', box).textContent = 'Make ' + f; 
  }
  const kinds = () => { const k = type() === 'one'; $$('option', sel).forEach(o => { o.hidden = o.disabled = k && (o.value === 'all' || o.value[1] === ':'); }); if (k && (sel.value === 'all' || sel.value[1] === ':')) sel.value = 'log-01'; else if (!k && sel.dataset.was === 'one') sel.value = 'all'; sel.dataset.was = type(); };
  $$('input[name=type]', box).forEach(r => r.onchange = () => { tab = 0; const x = type() === 'data' ? 'Excel' : file() === 'Excel' ? 'PDF' : file(); $(`input[name=file][value=${x}]`, box).checked = true; kinds(); show(); });
  sel.onchange = show; $$('input[name=file]', box).forEach(r => r.onchange = () => { tab = 0; show(); });
  $('[data-make-b]', box).onclick = () => { const T = $('.gap-t tbody'), r = T.rows[0].cloneNode(true), c = r.cells, v = sel.value; c[0].firstChild.textContent = NAME[type()] + (v === 'all' ? '' : ', ' + (v[1] === ':' ? 'team ' + v.slice(2) : v)); c[1].textContent = '26 December 2026'; c[2].textContent = 'J. Hale'; c[3].querySelector('button').lastChild.textContent = file(); c[3].querySelector('button').onclick = () => say('Download starts'); T.prepend(r); say('The report is ready'); };
  let w = 0; new ResizeObserver(() => { if (Math.abs(desk.clientWidth - w) > 8) { w = desk.clientWidth; show(); } }).observe(desk); document.fonts?.ready.then(show); kinds(); show();
};
