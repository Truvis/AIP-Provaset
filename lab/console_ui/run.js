#!/usr/bin/env node
// Browser checks of the console with sample data. See README.md.
"use strict";
const fs = require("fs"), path = require("path");
const { playwright, startConsole, serveDesign, axeSource, DEVICE, open } = require("./browser.js");
const { inPage, listen, axe } = require("./checks.js");
const { outline, compare } = require("./compare.js");

function options(argv) {
  const o = { pages: "", widths: "1440,1024,390", themes: "light,dark", shots: "", beside: "", js: "on", axe: true, palettes: "", colours: false, diff: false, form: false, jobs: 3 };
  for (let i = 0; i < argv.length; i++) {
    const [key, value] = argv[i].replace(/^--/, "").split(/=(.*)/s);
    const next = () => value ?? argv[++i];
    switch (key) {
      case "pages": case "widths": case "themes": case "shots": case "beside": case "js": case "palettes": o[key] = next(); break;
      case "jobs": o.jobs = Number(next()); break;
      case "no-axe": o.axe = false; break;
      case "colours": o.colours = true; break;
      case "diff": o.diff = true; break;
      case "form": o.form = true; break;
      default: console.error(fs.readFileSync(path.join(__dirname, "README.md"), "utf8").split("```")[1]); process.exit(2);
    }
  }
  if (o.js === "off") o.axe = false; // axe-core waits for a script of the page and never ends without
  return o;
}

/* The page at the left, its drawing at the right, in one picture. */
async function beside(context, address, picture, file) {
  const tab = await context.newPage();
  await tab.goto(address); await tab.evaluate(() => document.fonts.ready);
  const drawn = await tab.screenshot({ fullPage: true }), src = (b) => "data:image/png;base64," + b.toString("base64");
  await tab.close();
  const both = await context.browser().newPage({ viewport: { width: context.pages()[0].viewportSize().width * 2 + 24, height: 600 } });
  await both.setContent(`<body style="margin:0;display:flex;gap:24px;align-items:flex-start;background:#888"><img src="${src(picture)}"><img src="${src(drawn)}">`);
  await both.screenshot({ path: file, fullPage: true });
  await both.close();
}

(async () => {
  const o = options(process.argv.slice(2));
  const wanted = o.pages.split(",").filter(Boolean);
  const { pages } = require("./pages.js");
  const list = pages.filter((p) => !wanted.length || wanted.some((w) => new RegExp(`^${w.replaceAll("*", ".*")}$`).test(p.name)));
  if (!list.length) throw new Error("no page has this name");
  const source = o.axe ? axeSource() : null;
  if (o.axe && !source) throw new Error("axe-core was not found. Name axe.min.js in PROVASET_AXE, or leave it out with --no-axe");
  for (const dir of [o.shots, o.beside]) if (dir) fs.mkdirSync(dir, { recursive: true });

  const server = await startConsole(), design = await serveDesign();
  const browser = await playwright().chromium.launch();
  const problems = new Map(); let views = 0, lowest = 99;
  const report = (text, where) => { const k = text.slice(0, 90); if (!problems.has(k)) problems.set(k, { text, at: [] }); problems.get(k).at.push(where); };
  const jobs = [];
  for (const width of o.widths.split(",").map(Number)) for (const theme of o.themes.split(",")) for (const palette of o.palettes.split(",")) for (const page of list) jobs.push({ width, theme, palette, page, first: width === Number(o.widths.split(",")[0]) && theme === o.themes.split(",")[0] });

  const total = jobs.length;

  const work = async () => {
    while (jobs.length) {
      const { width, theme, palette, page, first } = jobs.shift(), where = `${page.name}@${width}${theme[0]}${palette && " " + palette}`;
      const context = await browser.newContext({ viewport: DEVICE(width), colorScheme: theme, javaScriptEnabled: o.js !== "off", reducedMotion: "reduce" });
      const tab = await context.newPage(), log = listen(tab, server.base, page.status, page.refused);
      try {
        let status = 200;
        tab.on("response", (r) => { if (r.request().isNavigationRequest() && r.request().frame() === tab.mainFrame() && r.status() !== 303) status = r.status(); });
        await open(tab, server.base, page);
        if (status !== (page.status || 200)) report(`STATUS ${status}, expected ${page.status || 200}`, where);
        if (palette) await tab.evaluate((p) => { document.documentElement.dataset.palette = p; }, palette); // the server writes the same attribute
        await tab.evaluate(() => document.fonts.ready);
        if (o.shots) await tab.screenshot({ path: path.join(o.shots, `${page.name}-${width}-${theme}.png`), fullPage: !page.fold });
        if (o.beside && page.design) await beside(context, `${design.base}/${page.design}?theme=${theme}`, await tab.screenshot({ fullPage: !page.fold }), path.join(o.beside, `${page.name}-${width}-${theme}.png`));
        if (first && page.design && (page.least || o.diff)) {
          const live = await tab.evaluate(outline);
          const other = await context.newPage();
          await other.goto(`${design.base}/${page.design}`);
          const c = compare(await other.evaluate(outline), live, o.form ? "form" : "all"), part = Math.floor((100 * c.same) / c.of);
          await other.close();
          if (o.diff) console.log(`== ${page.name}: ${c.same} of ${c.of} lines of ${page.design} (${part}%)\n${c.lines.join("\n")}`);
          if (page.least && part < page.least) report(`DESIGN ${page.name} has ${part}% of the outline of ${page.design}, expected ${page.least}%`, where);
        }
        const r = await tab.evaluate(inPage);
        lowest = Math.min(lowest, r.lowest);
        r.out.forEach((p) => report(p, where));
        if (source) (await axe(tab, source, o.colours)).forEach((p) => report(p, where));
      } catch (e) { report(`FAILED ${page.name}: ${e.message.split("\n")[0]}`, where); }
      log.forEach((l) => report(l, where));
      if (++views % 50 === 0) console.error(`... ${views} of ${total}`);
      await context.close();
    }
  };
  await Promise.all(Array.from({ length: o.jobs }, work));
  // The pages of broken=slow and broken=fail are errors on purpose.
  const said = server.said().split("\n").filter((l) => !/told to fail|context deadline exceeded/.test(l)).join("\n").trim();
  if (said) report("SERVER " + said.trim().slice(0, 600), "log");
  await browser.close(); design.stop(); await server.stop();
  for (const { text, at } of problems.values()) console.log(`${text}\n    ${at.length}x ${at.slice(0, 6).join(" ")}`);
  console.log(`${views} page views, lowest contrast ${lowest.toFixed(2)}, ${problems.size} problems`);
  process.exit(problems.size ? 1 : 0);
})().catch((e) => { console.error(e.message); process.exit(2); });
