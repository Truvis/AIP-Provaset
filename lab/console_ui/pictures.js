// Takes the pictures of the README from the console with sample data.
//
//   node lab/console_ui/pictures.js              all of them, into docs/images
//   node lab/console_ui/pictures.js scan report  only these
//   --base=http://localhost:8041                 a console that runs already:
//                                                go run ./internal/tools/consoledemo --pictures
//   --out=DIR                                    another directory
//
// Each picture is made twice, light and dark: NAME-light.webp and NAME-dark.webp,
// with two dots for each pixel of the page. What is in them is sample data,
// with what is true today: no person has read a check or approved version data.
// .github/scripts/check_packaging.py knows how large they may be.
"use strict";
const fs = require("fs"), path = require("path");
const { ROOT, playwright, startConsole, at, go } = require("./browser.js");

const click = (tab, selector) => Promise.all([tab.waitForNavigation({ waitUntil: "load" }), tab.locator(selector).first().click()]);
const machine = (tab) => click(tab, 'table a[href^="/machines/"]');
const letIn = async (tab) => {
  await tab.fill("[name=addr]", "10.20.0.31");
  await tab.fill("[name=mname]", "log-01");
  await click(tab, 'main button:text-is("Next")');
};
const SERVER = { page: { size: "1", path: "/machines" }, width: 1180 };

/* page, width: what is opened, and how wide. steps: how a person gets there. from, to: the first
   and the last thing in the picture, across: how wide it is. Without them it is the whole window.
   above, below: the room there, 24 when nothing is said. most: no picture is higher. */
const PICTURES = {
  dashboard: { page: {}, width: 1280, height: 984 },
  "first-start": { page: { size: "setup", path: "/setup" }, width: 700, from: ".logo", to: ".gbox" },
  "let-it-in": { page: { size: "none", as: "m.okafor", path: "/machines/new" }, width: 1180, steps: letIn, from: "main h1", to: ".wiz" },
  "compare-the-key": { page: { size: "none", as: "m.okafor", path: "/machines/new" }, width: 1180, steps: async (tab) => { await letIn(tab); await click(tab, ".wiz .now button.main"); }, from: ".wiz .now", to: ".wiz .now", above: 0, below: 0 },
  "first-result": { ...SERVER, steps: machine, from: ".acts", above: 9, to: "main .card" },
  vulnerability: { page: { size: "1", path: "/vulnerabilities" }, width: 1440, steps: (tab) => click(tab, 'a[href^="/vulnerabilities/"]'), from: "main .back", to: "#applies .keep", across: ".act", below: 14 },
  machine: { ...SERVER, steps: async (tab) => { await machine(tab); await click(tab, 'a[href$="/services"]'); }, from: ".acts", above: 9, to: ".grid", across: ".grid", below: 14 },
  scan: { page: { path: "/scans/new", open: { pace: "3s" } }, width: 1180, steps: async (tab) => { await click(tab, ".when-now"); await tab.waitForTimeout(4200); await tab.reload(); }, from: "main .back", to: "tbody tr:nth-child(8)", across: "main .card", below: 0 },
  report: { page: { as: "l.costa", path: "/reports" }, width: 1280, steps: (tab) => click(tab, 'a:text-is("Management summary")'), from: "main h1", to: ".rep.made", most: 862 },
  content: { page: { size: "500", path: "/settings/content" }, width: 1180, from: "main h1", to: "main table" },
};
const THEMES = ["light", "dark"], ROOM = 24, QUALITY = 88;

async function part(tab, x) {
  if (!x.from) return { x: 0, y: 0, width: x.width, height: x.height };
  const edge = (selector) => tab.locator(selector).first().evaluate((e) => { const r = e.getBoundingClientRect(); return { x: r.x + scrollX, y: r.y + scrollY, right: r.right + scrollX, bottom: r.bottom + scrollY }; });
  const first = await edge(x.from), last = await edge(x.to), wide = await edge(x.across || x.to);
  const top = Math.max(0, first.y - (x.above ?? ROOM)), left = Math.max(0, wide.x - ROOM);
  return { x: left, y: top, width: Math.min(x.width, wide.right + ROOM) - left, height: Math.min(last.bottom + (x.below ?? ROOM) - top, x.most || 1e5) };
}

async function main() {
  const given = process.argv.slice(2), option = (name) => (given.find((a) => a.startsWith(`--${name}=`)) || "").split("=").slice(1).join("=");
  const names = given.filter((a) => !a.startsWith("--"));
  for (const name of names) if (!PICTURES[name]) throw new Error(`There is no picture ${name}. There are: ${Object.keys(PICTURES).join(" ")}`);
  const out = path.resolve(option("out") || path.join(ROOT, "docs", "images")), base = option("base");
  fs.mkdirSync(out, { recursive: true });
  const console_ = base ? { base, stop: () => {} } : await startConsole("--pictures");
  const browser = await playwright().chromium.launch();
  try {
    for (const name of names.length ? names : Object.keys(PICTURES)) {
      const x = PICTURES[name];
      for (const theme of THEMES) {
        const context = await browser.newContext({ viewport: { width: x.width, height: x.height || 900 }, deviceScaleFactor: 2, colorScheme: theme, reducedMotion: "reduce", locale: "en-GB", timezoneId: "Europe/Berlin" });
        const tab = await context.newPage();
        await go(tab, at(console_.base, { ...x.page, open: { ...x.page.open, theme } }));
        if (x.steps) await x.steps(tab);
        await tab.evaluate(() => document.fonts.ready);
        const clip = await part(tab, x), protocol = await context.newCDPSession(tab);
        const shot = await protocol.send("Page.captureScreenshot", { format: "webp", quality: QUALITY, captureBeyondViewport: true, clip: { ...clip, scale: 1 } });
        const file = path.join(out, `${name}-${theme}.webp`), data = Buffer.from(shot.data, "base64");
        fs.writeFileSync(file, data);
        console.log(`${path.basename(file)}  ${Math.round(clip.width)} x ${Math.round(clip.height)}  ${Math.round(data.length / 1024)} KB`);
        await context.close();
      }
    }
  } finally {
    await browser.close();
    await console_.stop();
  }
}

if (require.main === module) main().catch((e) => { console.error(e.message); process.exit(2); });
module.exports = PICTURES;
