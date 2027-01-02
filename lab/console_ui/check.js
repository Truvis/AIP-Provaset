#!/usr/bin/env node
// Every page of the console with sample data, at seven widths, light and dark, with and without a
// script: what sticks out or is cut, inline styles, two things with one name, missing icons,
// errors of the script and of the policy, and WCAG 2.2 AA with axe. See README.md.
"use strict";
const fs = require("fs"), path = require("path");
const { playwright, startConsole, axeSource, at, go, areas } = require("./browser.js");

const o = { area: "", part: "", widths: "", shots: "", jobs: 3, script: true, base: "" };
for (let i = 2; i < process.argv.length; i++) {
  const [key, value] = process.argv[i].replace(/^--/, "").split(/=(.*)/s), next = () => value ?? process.argv[++i];
  if (key === "no-script") o.script = false; else if (key === "jobs") o.jobs = Number(next()); else if (key in o) o[key] = next(); else { console.error("check.js [--area NAME] [--part TEXT] [--widths 1440,390] [--shots DIR] [--no-script] [--jobs 3]"); process.exit(2); }
}

const VIEWS = [[1440, "light"], [1440, "dark"], [390, "light"], [390, "dark"], [1920, "light"], [1280, "light"], [1100, "light"], [800, "light"], [360, "light"]];

/* Runs in the page. old is true for content of before the design: its tables scroll in their own box. */
function inPage(old) {
  const W = document.documentElement.clientWidth, r = [], name = (e) => `${e.tagName}.${e.className?.baseVal ?? e.className} "${e.textContent.trim().slice(0, 40)}"`;
  if (document.documentElement.scrollWidth > W) r.push("page is " + document.documentElement.scrollWidth + " wide");
  const loose = "details:not([open]) .panel,.sure:not([open])>div,.chips,.tabs,.sr,.info,.skip,.types,.xs,.seg,.sky,.raw,.sug,.plot,.tip,.defs,.toast";
  const scrolls = (e) => { for (let q = e.parentElement; q; q = q.parentElement) { const c = getComputedStyle(q); if (/auto|scroll/.test(c.overflowX) || c.textOverflow === "ellipsis") return true; } return false; };
  document.querySelectorAll("main *,.topbar *,.band *").forEach((e) => { const b = e.getBoundingClientRect(); if (b.width && b.right > W + 1 && !e.closest(loose) && !scrolls(e) && getComputedStyle(e).position !== "fixed" && getComputedStyle(e).visibility === "visible") r.push("out " + name(e) + " " + Math.round(b.right)); });
  if (!old) {
    document.querySelectorAll("td,th,.t2,.btn,.sev,.pill,.tl,h1,h2,.att,.ans,.result,.chip,.per").forEach((e) => { if (e.offsetParent && e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).display !== "inline" && !e.querySelector(".info,.sr")) r.push("cut " + name(e)); });
    // A cell with a line below it that a style of another page has made something else: the line breaks there.
    if (W > 720) document.querySelectorAll("main td,main th").forEach((e) => { const c = getComputedStyle(e); if (c.display !== "table-cell" && c.display !== "none" && c.borderBottomWidth !== "0px") r.push(`no cell ${name(e)} ${c.display}`); });
    document.querySelectorAll(".card>*,.fix>*,.agrid>*").forEach((e) => { const a = e.getBoundingClientRect(), q = e.parentElement.getBoundingClientRect(); if (e.offsetParent && a.width && a.right > q.right + 1 && !e.closest(".pop")) r.push("over " + name(e)); });
    // A name that stands in one line has the room that it needs, however narrow its column is.
    const broken = (e) => { const x = document.createRange(); x.selectNodeContents(e); return new Set([...x.getClientRects()].filter((c) => c.width > 1).map((c) => Math.round(c.bottom / 8))).size > 1; };
    if (W > 720) document.querySelectorAll("td.wide").forEach((e) => { const b = e.getBoundingClientRect(); if (b.width && b.width < 120 && e.innerText.trim().length > 8 && broken(e.querySelector("b, a") || e)) r.push("narrow " + name(e) + " " + Math.round(b.width)); });
    if (W < 700) document.querySelectorAll("main a.btn,main button:not(.sr),main select,main input:not([type=checkbox]):not([type=radio]):not([type=hidden])").forEach((e) => { const b = e.getBoundingClientRect(); if (b.height && b.height < 24 && !e.matches(".take,.info")) r.push("small " + name(e) + " " + b.height); });
  }
  const html = document.documentElement.outerHTML;
  if (/<[^>]*\sstyle="|<style|<[^>]*\son\w+="|<script>/.test(html)) r.push("inline " + html.match(/<[^>]*(\sstyle="|\son\w+=")[^>]{0,40}|<style|<script>/)?.[0]);
  if (/[\u2014\u2013]/.test(document.body.innerText)) r.push("a dash as a pause: " + document.body.innerText.match(/.{20}[\u2014\u2013].{20}/)?.[0]);
  const ids = [...document.querySelectorAll("[id]")].map((e) => e.id), two = ids.filter((x, i) => ids.indexOf(x) !== i);
  if (two.length) r.push("twice the id " + two[0]);
  document.querySelectorAll("use").forEach((u) => { const id = u.getAttribute("href").slice(1); if (!ids.includes(id)) r.push("no icon " + id); });
  document.querySelectorAll('a[href^="#"]').forEach((a) => { const id = a.getAttribute("href").slice(1); if (id && !ids.includes(id)) r.push("no place #" + id); });
  return [...new Set(r)].slice(0, 5);
}

(async () => {
  const all = areas("pages"), jobs = [], source = o.script ? axeSource() : null;
  if (o.script && !source) throw new Error("axe-core was not found. Name axe.min.js in PROVASET_AXE, or use --no-script");
  for (const [area, list] of Object.entries(all)) for (const page of list) {
    if (o.area && !o.area.split(",").includes(area) || o.part && !page.path.includes(o.part)) continue;
    for (const [width, theme] of VIEWS) if (!o.widths || o.widths.split(",").includes(String(width))) jobs.push({ area, page, width, theme });
  }
  if (!jobs.length) throw new Error("no page fits");
  const server = o.base ? { base: o.base, stop: () => {}, said: () => "" } : await startConsole(), browser = await playwright().chromium.launch();
  const found = new Map(), total = jobs.length; let views = 0;
  const say = (text, where) => { const k = text.slice(0, 110); if (!found.has(k)) found.set(k, { text, at: [] }); found.get(k).at.push(where); };
  const work = async () => {
    while (jobs.length) {
      const { page, width, theme } = jobs.shift(), where = `${page.path} ${page.size || ""}@${width}${theme[0]}`;
      const context = await browser.newContext({ viewport: { width, height: 900 }, locale: "en-GB", colorScheme: theme, reducedMotion: "reduce", isMobile: width < 700, hasTouch: width < 700, javaScriptEnabled: o.script });
      const tab = await context.newPage();
      tab.on("pageerror", (e) => say("script " + e.message, where));
      tab.on("console", (m) => { if (m.type() === "error" && ![page.status, page.refused].some((x) => x && m.text().includes(`status of ${x}`))) say("console " + m.text().slice(0, 200), where); });
      tab.on("request", (q) => { if (!q.url().startsWith(server.base) && !q.url().startsWith("data:")) say("another host " + q.url(), where); });
      try {
        const answer = await go(tab, at(server.base, { ...page, open: { ...page.open, theme } }));
        if (answer.status() !== (page.status || 200)) say("status " + answer.status(), where);
        if (page.steps) await page.steps(tab, server.base);
        await tab.evaluate((t) => { document.documentElement.dataset.theme = t; }, theme).catch(() => {});
        await tab.waitForTimeout(40);
        for (const x of await tab.evaluate(inPage, !!page.old)) say(x, where);
        if (source && (width === 1440 || width === 390)) {
          const cdp = await context.newCDPSession(tab); // the policy of the page allows no foreign script
          await cdp.send("Runtime.evaluate", { expression: source });
          const r = await cdp.send("Runtime.evaluate", { expression: `axe.run(document,{runOnly:["wcag2a","wcag2aa","wcag21a","wcag21aa","wcag22aa"]}).then(r=>JSON.stringify(r.violations.map(v=>v.id+" x"+v.nodes.length+" "+v.nodes[0].target+" "+(v.nodes[0].any[0]?.message||v.nodes[0].all[0]?.message||"").slice(0,150))))`, awaitPromise: true, returnByValue: true });
          for (const v of JSON.parse(r.result.value || '["axe did not run"]')) say("axe " + v, where);
        }
        if (o.shots) { fs.mkdirSync(o.shots, { recursive: true }); await tab.screenshot({ path: path.join(o.shots, `${(page.name || page.path).replace(/[^\w]+/g, "-")}-${page.size || "41"}-${width}-${theme}.png`), fullPage: true }); }
      } catch (e) { say("failed " + e.message.split("\n")[0], where); }
      await context.close();
      if (++views % 100 === 0) console.error(`... ${views} of ${total}`);
    }
  };
  await Promise.all(Array.from({ length: o.jobs }, work));
  const said = server.said().trim();
  if (said) say("the console says " + said.slice(0, 600), "log");
  await browser.close(); await server.stop();
  for (const { text, at: where } of found.values()) console.log(`${text}\n    ${where.length}x ${where.slice(0, 5).join("  ")}`);
  console.log(`${views} views${o.script ? "" : " without a script"}, ${found.size} problems`);
  process.exit(found.size ? 1 : 0);
})().catch((e) => { console.error(e.message); process.exit(2); });
