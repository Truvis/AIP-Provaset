// Checks every page: node check.mjs [--axe] [--nojs] palette:theme:width ... [--only=regex]
// contrast of each text against what lies behind it, width, cut text, target size, console, requests, axe-core
import fs from "node:fs"; import path from "node:path"; import { serve, chromium, root } from "./serve.mjs";
const args = process.argv.slice(2), opt = (n) => (args.find((a) => a.startsWith(`--${n}`)) || "").split("=")[1] ?? args.includes(`--${n}`), only = new RegExp(opt("only") || "."), axe = args.includes("--axe") && fs.readFileSync(process.env.AXE, "utf8");
const all = [...fs.readdirSync(root), ...["41", "500"].flatMap((d) => fs.readdirSync(path.join(root, d)).map((f) => `${d}/${f}`))].filter((f) => f.endsWith(".html") && only.test(f)), combos = args.filter((a) => !a.startsWith("--")).map((x) => x.split(":"));
const s = await serve(), b = await chromium.launch(), bad = new Map(), note = (k) => { const [m, at] = k.split("   ["), x = bad.get(m) || [0, at]; x[0]++; bad.set(m, x); }; let low = [99, ""], texts = 0, pages = 0;
const inside = () => {
  const cv = document.createElement("canvas"); cv.width = cv.height = 1; const cx = cv.getContext("2d", { willReadFrequently: true });
  const rgba = (c) => { cx.clearRect(0, 0, 1, 1); cx.fillStyle = c; cx.fillRect(0, 0, 1, 1); const d = cx.getImageData(0, 0, 1, 1).data; return [d[0], d[1], d[2], d[3] / 255]; }, L = (c) => { const f = c.slice(0, 3).map((v) => { v /= 255; return v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; }); return .2126 * f[0] + .7152 * f[1] + .0722 * f[2]; }, mix = (a, o) => [0, 1, 2].map((i) => a[i] * a[3] + o[i] * (1 - a[3])).concat(1);
  const back = (e) => { const st = []; for (let x = e; x; x = x.parentElement) { const c = rgba(getComputedStyle(x).backgroundColor); if (c[3] > 0) st.push(c); if (c[3] === 1) break; } let o = [255, 255, 255, 1]; for (const c of st.reverse()) o = mix(c, o); return o; };
  const out = { fails: [], low: [99, ""], n: 0 }, W = document.documentElement.clientWidth, name = (e) => `${e.tagName.toLowerCase()}.${(e.className.baseVal ?? e.className).toString().slice(0, 30)} "${e.textContent.trim().slice(0, 34)}"`;
  if (document.documentElement.scrollWidth > W) out.fails.push(`page is ${document.documentElement.scrollWidth} wide`);
  const scrolls = (e) => { for (let x = e; x && x !== document.body; x = x.parentElement) { const o = getComputedStyle(x).overflowX; if (o === "auto" || o === "scroll" || o === "hidden") return true; } return false; };
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (w.nextNode()) {
    const t = w.currentNode, e = t.parentElement; if (!t.textContent.trim() || e.closest(".sr,option,script,template,[hidden],.skip,.stack thead")) continue; const r = document.createRange(); r.selectNodeContents(t); const x = r.getBoundingClientRect(); if (!x.width || !x.height || !e.checkVisibility({ contentVisibilityAuto: true })) continue;
    const st = getComputedStyle(e), svg = e.closest("svg"), bg = back(svg ? svg.parentElement : e), a = L(mix(rgba(svg ? st.fill : st.color), bg)), d = L(bg), c = (Math.max(a, d) + .05) / (Math.min(a, d) + .05), big = parseFloat(st.fontSize) >= 24 || (parseFloat(st.fontSize) >= 18.6 && +st.fontWeight >= 700); out.n++;
    if (!big && c < out.low[0]) out.low = [c, name(e)]; if (c < (big ? 3 : 4.5)) out.fails.push(`contrast ${c.toFixed(2)} ${name(e)}`); if (parseFloat(st.fontSize) < 11) out.fails.push(`font ${st.fontSize} ${name(e)}`);
    if ((x.right > W + 1 || x.left < -1) && !scrolls(e)) out.fails.push(`outside ${Math.round(x.right)} ${name(e)}`);
  }
  for (const e of document.querySelectorAll("a,button,input,select,summary,textarea")) { const x = e.getBoundingClientRect(); if (!x.width || e.closest(".sr,.skip,p,td,th,dd,small,h1,h2,h3,.crumb,.facts,.key,.reps,.l,.p-f,.p-h,.in-f,.why,.hb,.nm,.quad li,label,.toks,.foot") || !e.checkVisibility()) continue; if (x.height < 23.5 || x.width < 23.5) out.fails.push(`target ${Math.round(x.width)}x${Math.round(x.height)} ${name(e)}`); }
  for (const e of document.querySelectorAll(".btn,.chip,.seg a,.tag,.v,.mid,.big,.p-h h2,.gc,.att,.lv,td,.reads dd")) if (e.scrollWidth > e.clientWidth + 2 && getComputedStyle(e).display !== "inline" && e.clientWidth) out.fails.push(`cut ${name(e)}`);
  if (innerWidth > 900) for (const e of document.querySelectorAll(".a4")) if (e.offsetHeight > 1124) out.fails.push(`sheet is ${e.offsetHeight} high, A4 is 1123`);
  const bx = [...document.querySelectorAll(".plot text.val, .xt span, .stat, .p-h h2, .card h3, .mini li, .tl li, .btn")].filter((e) => e.checkVisibility({ contentVisibilityAuto: true })).map((e) => [e, e.getBoundingClientRect()]).filter(([, r]) => r.width);
  for (let i = 0; i < bx.length; i++) for (let j = i + 1; j < bx.length; j++) { const [p, q] = [bx[i][1], bx[j][1]]; if (bx[i][0].className === bx[j][0].className && p.left + 1 < q.right && q.left + 1 < p.right && p.top + 1 < q.bottom && q.top + 1 < p.bottom) out.fails.push(`overlap ${name(bx[i][0])} and ${name(bx[j][0])}`); }
  return out;
};
for (const [pal, theme, width] of combos) for (const f of all) {
  const c = await b.newContext({ viewport: { width: +width, height: 900 }, colorScheme: theme === "dark" ? "dark" : "light", reducedMotion: "reduce", javaScriptEnabled: !args.includes("--nojs"), bypassCSP: !!axe }), p = await c.newPage(); pages++;
  p.on("console", (m) => ["error", "warning"].includes(m.type()) && note(`console ${m.text().slice(0, 140)}  ${f}`)); p.on("request", (r) => !r.url().startsWith(s.base) && !r.url().startsWith("data:") && note(`request ${r.url()}`));
  await p.goto(`${s.base}${f}?palette=${pal}&theme=${theme}`); await p.evaluate(() => document.fonts.ready);
  if (args.includes("--open")) await p.evaluate(() => document.querySelectorAll("details:not(.menu)").forEach((d) => { d.open = true; }));
  const r = await p.evaluate(inside); texts += r.n; if (r.low[0] < low[0]) low = [r.low[0], `${f} ${pal} ${theme} ${width}: ${r.low[1]}`]; for (const x of new Set(r.fails)) note(`${x}   [${f} ${pal} ${theme} ${width}]`);
  if (axe) { await p.evaluate(axe); for (const v of await p.evaluate(() => axe.run({ runOnly: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"] }).then((r) => r.violations.map((v) => `${v.id} ${v.nodes.length}x ${v.nodes[0].html.slice(0, 150)}`)))) note(`axe ${v}   [${f} ${pal} ${theme} ${width}]`); }
  await c.close();
}
await b.close(); s.stop(); console.log(`${pages} pages, ${texts} texts, lowest contrast ${low[0].toFixed(2)} ${low[1]}`); console.log(`${bad.size} problems`); console.log([...bad].sort((a, b) => b[1][0] - a[1][0]).slice(0, +(process.env.SHOW || 60)).map(([m, [n, at]]) => `${String(n).padStart(4)}  ${m}  ${at ? "[" + at : ""}`).join("\n"));
