{
// 1. The lines of the flows. Boxes stand in a grid, and the lines follow them at every width.
// data-e: "from to|words|how;...". How is made of letters:
//   y yes, x no     the colour
//   w               only on a wide page
//   g               on a narrow page the line runs along the right edge, past the boxes between
//   t, b            on a wide page the line runs over the top, or back under the bottom
//   e               words to the left of a line that goes down
//   u               one line to every part of the last box
const NS = 'http://www.w3.org/2000/svg', wide = matchMedia('(min-width:1040px)');
const draw = flow => {
  let svg = flow.querySelector(':scope>.wires');
  if (!svg) { svg = document.createElementNS(NS, 'svg'); svg.setAttribute('class', 'wires'); svg.setAttribute('aria-hidden', 'true'); flow.prepend(svg); }
  const o = flow.getBoundingClientRect(); if (!o.width) return;
  const box = n => { const r = n.getBoundingClientRect(); return { l: r.left - o.left, r: r.right - o.left, t: r.top - o.top, b: r.bottom - o.top, x: (r.left + r.right) / 2 - o.left, y: (r.top + r.bottom) / 2 - o.top, w: r.width, h: r.height }; };
  const at = id => box(document.getElementById(id)), W = o.width, H = o.height;
  let out = '', low = '';
  const line = (p, cls, say = '', lx = 0, ly = 0, side = 'start') => {
    const [[x1, y1], [x2, y2]] = p.slice(-2), dx = Math.sign(x2 - x1), dy = Math.sign(y2 - y1), s = 6, n = p.slice(0, -1).concat([[x2 - dx * 7, y2 - dy * 7]]);
    const d = n.map(([x, y], i) => { // round corners
      if (!i) return `M${x} ${y}`; if (i === n.length - 1) return `L${x} ${y}`;
      const [px, py] = n[i - 1], [qx, qy] = n[i + 1], r = Math.min(9, (Math.abs(x - px) + Math.abs(y - py)) / 2, (Math.abs(qx - x) + Math.abs(qy - y)) / 2);
      return `L${x - Math.sign(x - px) * r} ${y - Math.sign(y - py) * r}Q${x} ${y} ${x + Math.sign(qx - x) * r} ${y + Math.sign(qy - y) * r}`;
    }).join('');
    out += `<g class="${cls}"><path d="${d}"/><path class="tip" d="M${x2} ${y2}l${-dx * 9 - dy * s} ${-dy * 9 - dx * s}l${dy * s * 2} ${dx * s * 2}z"/>${say ? `<text x="${lx}" y="${ly}" text-anchor="${side}">${say}</text>` : ''}</g>`;
  };
  for (const e of flow.dataset.e.split(';')) {
    const [ends, say = '', how = ''] = e.split('|'), [from, to] = ends.trim().split(' '), a = at(from), b = at(to), has = c => how.includes(c), cls = has('y') ? 'y' : has('x') ? 'x' : '';
    if (!wide.matches) {
      if (has('w')) continue;
      const x = a.l + 22;
      if (has('g')) { const X = W - 7, down = b.t > a.t, y = down ? Math.min(b.y, b.t + 26) : b.b - 20; line([[a.r, a.y], [X, a.y], [X, y], [b.r, y]], cls, say, X - 14, down ? a.b + 20 : a.t - 11, 'end'); }
      else if (b.l > x) { low += `<path d="M${x} ${a.b}V${b.y - 14}"/>`; line([[x, b.y - 14], [x, b.y], [b.l, b.y]], cls, say, x + 10, b.t - 10); }
      else line([[x, a.b], [x, b.t]], cls, say, x + 10, b.t - 11);
      continue;
    }
    if (has('u')) {
      const parts = [...document.getElementById(to).children].map(box), y = (a.b + b.t) / 2 - 2;
      low += `<path d="M${a.x} ${a.b}V${y}M${parts[0].x} ${y}H${Math.max(a.x, parts.at(-1).x)}"/>`;
      parts.forEach(q => line([[q.x, y], [q.x, b.t]], cls));
    } else if (has('t')) line([[a.x, a.t], [a.x, 12], [b.x, 12], [b.x, b.t]], cls, say, (a.x + b.x) / 2, 17, 'middle');
    else if (has('b')) line([[a.x, a.b], [a.x, H - 12], [b.x, H - 12], [b.x, b.b]], cls, say, (a.x + b.x) / 2, H - 7, 'middle');
    else {
      const top = Math.max(a.t, b.t), bot = Math.min(a.b, b.b), lef = Math.max(a.l, b.l), rig = Math.min(a.r, b.r);
      if (bot - top > 12) { // beside each other
        const y = b.h < a.h ? b.y : a.y, f = b.l > a.r, p = [[f ? a.r : a.l, y], [f ? b.l : b.r, y]];
        line(p, cls, say, (p[0][0] + p[1][0]) / 2 - 3, y - 9, 'middle');
      } else if (rig - lef > 12) { // one over the other
        const x = b.w < a.w ? b.x : a.x, d = b.t > a.b;
        line([[x, d ? a.b : a.t], [x, d ? b.t : b.b]], cls, say, has('e') ? x - 9 : x + 9, ((d ? a.b + b.t : a.t + b.b)) / 2 + 3, has('e') ? 'end' : 'start');
      } else { const m = (a.r + b.l) / 2; line([[a.r, a.y], [m, a.y], [m, b.y], [b.l, b.y]], cls, say, m, b.y + (b.y < a.y ? -9 : 20), 'middle'); }
    }
  }
  svg.innerHTML = low + out;
};
const flows = [...document.querySelectorAll('.flow')], all = () => flows.forEach(draw), watch = new ResizeObserver(all);
flows.forEach(f => watch.observe(f)); all(); document.fonts?.ready.then(all);

// 2. A link to something that stands closed opens it.
const unfold = () => { const d = document.getElementById(location.hash.slice(1)); if (d?.tagName === 'DETAILS' && !d.open) { d.open = true; d.scrollIntoView(); } };
addEventListener('hashchange', unfold); unfold();
document.addEventListener('click', e => { const a = e.target.closest('a[href^="#"]'); if (a && a.hash === location.hash) unfold(); });

// 3. The whole page: one pixel of the console is one pixel here. On a small screen it opens at the part that the cut shows.
const big = document.getElementById('big'), img = document.getElementById('bigimg'), see = big.querySelector('.see'), pics = [...document.querySelectorAll('.pic')];
let now = 0, fit = false;
const size = () => { const w = +pics[now].dataset.w; img.style.width = (fit ? Math.min(w, see.clientWidth) : w < 700 ? Math.min(w, see.clientWidth) : w) + 'px'; document.getElementById('fit').textContent = fit ? 'Full size' : 'Fit'; };
const show = i => {
  now = (i + pics.length) % pics.length; const p = pics[now], q = p.querySelector('img'), small = innerWidth < 1040 && !fit, v = k => +p.style.getPropertyValue(k) || 0;
  img.src = q.src; img.alt = q.alt; document.getElementById('bigname').textContent = q.alt; size();
  const go = () => see.scrollTo(small ? Math.max(0, v('--sx') - 12) : 0, small ? Math.max(0, v('--sy') - 12) : 0);
  go(); img.decode?.().then(go, () => {});
};
pics.forEach((p, i) => p.addEventListener('click', () => { big.showModal(); show(i); see.focus(); }));
document.getElementById('shut').addEventListener('click', () => big.close());
document.getElementById('prev').addEventListener('click', () => show(now - 1));
document.getElementById('next').addEventListener('click', () => show(now + 1));
document.getElementById('fit').addEventListener('click', () => { fit = !fit; size(); });
big.addEventListener('keydown', e => { if (e.target === see && innerWidth >= 1040 && (e.key === 'ArrowRight' || e.key === 'ArrowLeft')) { e.preventDefault(); show(now + (e.key === 'ArrowRight' ? 1 : -1)); } });
addEventListener('resize', () => big.open && size());
}
