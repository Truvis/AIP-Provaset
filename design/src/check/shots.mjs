// Pictures: node shots.mjs OUT [scale] page:palette:theme:WxH[:full|view] ...   for example 500/findings:cobalt:dark:1440x900:full
import fs from "node:fs"; import { serve, chromium } from "./serve.mjs";
const [out, scale, ...list] = process.argv.slice(2), s = await serve(), b = await chromium.launch(); fs.mkdirSync(out, { recursive: true });
for (const x of list) {
  const [page, pal, theme, size, how, as] = ["", "harbour", "light", "1440x900", "full", ""].map((d, i) => x.split(":")[i] || d), [w, h] = size.split("x").map(Number);
  const c = await b.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: +scale, colorScheme: theme === "dark" ? "dark" : "light", reducedMotion: "reduce" }), p = await c.newPage();
  p.on("console", (m) => ["error", "warning"].includes(m.type()) && console.log(page, m.text().slice(0, 200)));
  await p.goto(`${s.base}${page}.html?palette=${pal}&theme=${theme}`); await p.evaluate(() => document.fonts.ready);
  const f = `${out}/${as || page.replaceAll("/", "-") + `-${pal}-${theme}-${w}`}.png`; await p.screenshot({ path: f, fullPage: how === "full" }); console.log(f); await c.close();
}
await b.close(); s.stop();
