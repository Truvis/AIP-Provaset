// What is checked on every page, in the browser. checkPage runs inside of the
// page and returns a list of problems.
"use strict";

/* Overflow, cut text, contrast, size of targets, rules of the markup. */
async function inPage() {
  const out = [], D = document.documentElement;
  const over = D.scrollWidth - D.clientWidth;
  if (over > 0) out.push(`OVERFLOW the page is ${over}px too wide`);
  const cut = [...document.querySelectorAll("td,th,.btn,.chip,h1,h2,p,dd,dt,.v,.lv,.att,label,.rail a,.seg a,.tabs a")]
    .filter((e) => e.offsetWidth && !e.closest(".sr,.lo,.seg,.tabs,details:not([open]) > :not(summary)") && !e.querySelector(".sr,.menu,.seg,.info") && getComputedStyle(e).display !== "inline" && e.scrollWidth > e.clientWidth + 2)
    .slice(0, 3).map((e) => `${e.tagName}.${e.className}: ${e.textContent.trim().slice(0, 40)}`);
  if (cut.length) out.push("CUT " + cut.join(" | "));
  document.querySelectorAll("details").forEach((d) => { if (!d.classList.contains("menu")) d.open = true; });
  for (const d of document.querySelectorAll("details.menu")) {
    if (!d.offsetWidth || !d.querySelector(".pop")) continue;
    const was = d.open; d.open = true;
    if (D.classList.contains("js")) await new Promise((r) => setTimeout(r, 20)); // the script may turn it around
    const r = d.querySelector(".pop").getBoundingClientRect();
    if (r.left < 0 || r.right > D.clientWidth + 0.5) out.push(`MENU "${d.querySelector("summary").textContent.trim()}" opens outside of the window: ${Math.round(r.left)} to ${Math.round(r.right)} of ${D.clientWidth}`);
    d.open = was;
  }

  const cv = document.createElement("canvas"); cv.width = cv.height = 1;
  const x = cv.getContext("2d", { willReadFrequently: true });
  const rgb = (q) => { x.clearRect(0, 0, 1, 1); x.fillStyle = q; x.fillRect(0, 0, 1, 1); return [...x.getImageData(0, 0, 1, 1).data]; };
  const lum = (q) => { const f = (v) => { v /= 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }; return 0.2126 * f(q[0]) + 0.7152 * f(q[1]) + 0.0722 * f(q[2]); };
  let lowest = 99; const bad = [];
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    const n = walk.currentNode, el = n.parentElement;
    if (!n.textContent.trim() || el.closest(".sr,.skip,[hidden],script,style,template,svg,:disabled")) continue;
    const st = getComputedStyle(el), r = el.getBoundingClientRect();
    if (!r.width || st.visibility !== "visible") continue;
    let bg = [255, 255, 255, 255];
    for (let q = el; q; q = q.parentElement) { const k = rgb(getComputedStyle(q).backgroundColor); if (k[3] > 250) { bg = k; break; } }
    const a = lum(rgb(st.color)), z = lum(bg), v = (Math.max(a, z) + 0.05) / (Math.min(a, z) + 0.05);
    lowest = Math.min(lowest, v);
    if (v < 4.5) bad.push(`${n.textContent.trim().slice(0, 30)} ${v.toFixed(2)}`);
  }
  if (bad.length) out.push("CONTRAST " + bad.slice(0, 3).join(" | "));

  // Targets of less than 24 pixels need room around them (WCAG 2.2, 2.5.8): a circle of 24
  // pixels at the middle of one touches no other target and no other circle.
  const targets = [...document.querySelectorAll("button,input:not([type=hidden]),select,a.btn,.pick,summary,.seg a,.tabs a,.pn a,.rail a,.subs a,.facets a")].filter((e) => e.getBoundingClientRect().width && !e.closest(".sr")).map((e) => {
    const r = e.getBoundingClientRect(), q = e.closest("label")?.getBoundingClientRect() || r, box = { l: Math.min(r.left, q.left), t: Math.min(r.top, q.top), r: Math.max(r.right, q.right), b: Math.max(r.bottom, q.bottom) };
    return { e, box, x: (box.l + box.r) / 2, y: (box.t + box.b) / 2, small: box.r - box.l < 23.5 || box.b - box.t < 23.5 };
  });
  const near = (a, b) => b.small ? Math.hypot(a.x - b.x, a.y - b.y) < 23.5 : Math.hypot(Math.max(b.box.l - a.x, 0, a.x - b.box.r), Math.max(b.box.t - a.y, 0, a.y - b.box.b)) < 11.5;
  const small = targets.filter((a) => a.small && targets.some((b) => b !== a && !b.e.contains(a.e) && !a.e.contains(b.e) && a.e.closest(".panel") === b.e.closest(".panel") && near(a, b)))
    .slice(0, 3).map(({ e }) => `${e.tagName}.${e.className} ${e.textContent.trim().slice(0, 30)}`);
  if (small.length) out.push("SMALL " + small.join(" | "));

  const ids = [...document.querySelectorAll("[id]")].map((e) => e.id);
  const twice = ids.filter((id, i) => ids.indexOf(id) !== i);
  if (twice.length) out.push("TWICE the id " + [...new Set(twice)].slice(0, 3).join(", "));
  const text = document.body.innerText + " " + document.title;
  if (text.includes("\u2014")) out.push("WORDS an em dash: " + text.slice(Math.max(0, text.indexOf("\u2014") - 30), text.indexOf("\u2014") + 20));
  for (const word of [/\bPCI\b/, /\bcompliant\b/i, /\bcertified\b/i, /finding\(s\)/, /<no value>/, /ZgotmplZ/, /%!/]) {
    const m = word.exec(text + document.body.outerHTML.slice(0, word.source.includes("Zgot") ? 1e7 : 0));
    if (m) out.push("WORDS " + m[0]);
  }
  const post = [...document.querySelectorAll("a[href]")].filter((a) => /\/(delete|logout|check|approve|cancel)$/.test(a.getAttribute("href")));
  if (post.length) out.push("LINK that changes something: " + post[0].getAttribute("href"));
  if (!document.querySelector("[class~=sample]")) out.push("SAMPLE the page does not say that its data is invented");
  return { out, lowest };
}

/* Listens to a tab: errors, warnings, refused content, other hosts. expected
   is the status of the page, before one that a step on the way to it has. */
function listen(tab, base, expected = 200, before = 200) {
  const log = [];
  tab.on("console", (m) => { if (["error", "warning"].includes(m.type()) && ![expected, before].some((n) => n !== 200 && m.text().includes(`status of ${n}`))) log.push("CONSOLE " + m.text().slice(0, 200)); });
  tab.on("pageerror", (e) => log.push("SCRIPT " + e.message));
  tab.on("request", (r) => { if (!r.url().startsWith(base) && !r.url().startsWith("data:")) log.push("FOREIGN " + r.url()); });
  tab.on("response", (r) => { if (r.status() >= 500 && r.status() !== expected) log.push(`STATUS ${r.status()} ${r.url().replace(base, "")}`); });
  return log;
}

/* axe-core, sent through the protocol of the browser, because the policy of the
   page allows no foreign script. */
async function axe(tab, source, colours) {
  const cdp = await tab.context().newCDPSession(tab);
  try {
    await cdp.send("Runtime.evaluate", { expression: source });
    const r = await cdp.send("Runtime.evaluate", {
      expression: `axe.run(document,{runOnly:${colours ? "['color-contrast','link-in-text-block']" : "['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa','best-practice']"}}).then(r=>JSON.stringify(r.violations.map(v=>[v.id,v.impact,v.nodes.length,v.nodes[0].target.join(' '),v.nodes[0].failureSummary.slice(0,200)])))`,
      awaitPromise: true, returnByValue: true });
    if (!r.result.value) return ["AXE did not run: " + JSON.stringify(r).slice(0, 300)];
    return JSON.parse(r.result.value).map((v) => "AXE " + v.join(" ; "));
  } finally { await cdp.detach(); }
}

module.exports = { inPage, listen, axe };
