#!/usr/bin/env node
// The jobs of a person and everything that keeps state, in a browser with and without a script.
// Every file in behave/ is an area: it gets what it needs and calls ok(). See README.md.
"use strict";
const { playwright, startConsole, at, go, areas } = require("./browser.js");

(async () => {
  const only = process.argv.slice(2).filter((a) => !a.startsWith("--")), base = (process.argv.find((a) => a.startsWith("--base=")) || "").slice(7);
  const server = base ? { base, stop: () => {}, said: () => "" } : await startConsole(), browser = await playwright().chromium.launch();
  let bad = 0, n = 0;
  const ok = (good, what) => { n++; if (!good) bad++; console.log((good ? "ok    " : "FAIL  ") + what); };
  /* A browser of its own, at a page of a new estate. page is { path, size, as, open }. */
  const visit = async (page, { width = 1440, script = true, theme = "light", zone } = {}) => {
    const context = await browser.newContext({ viewport: { width, height: 900 }, locale: "en-GB", timezoneId: zone, colorScheme: theme, reducedMotion: "reduce", javaScriptEnabled: script, isMobile: width < 700, hasTouch: width < 700, permissions: script ? ["clipboard-read", "clipboard-write"] : [] });
    const tab = await context.newPage();
    tab.on("pageerror", (e) => ok(false, "script error: " + e.message));
    await go(tab, at(server.base, page));
    const more = {
      tab, base: server.base,
      to: (path) => go(tab, server.base + path),
      text: (s) => tab.locator(s).first().innerText().then((t) => t.replace(/\s+/g, " ").trim()),
      texts: (s) => tab.locator(s).allInnerTexts().then((l) => l.map((t) => t.replace(/\s+/g, " ").trim())),
      seen: (s) => tab.locator(s).first().isVisible(),
      press: async (s) => { await Promise.all([tab.waitForNavigation({ waitUntil: "load" }), tab.locator(s).first().click()]); },
      close: () => context.close(),
    };
    return more;
  };
  for (const [name, run] of Object.entries(areas("behave"))) {
    if (only.length && !only.includes(name)) continue;
    console.log("== " + name);
    try { await run({ ok, visit }); } catch (e) { ok(false, `${name} ended early: ${e.message.split("\n").slice(0, 3).join(" ")}`); }
  }
  await browser.close(); await server.stop();
  console.log(`${n} checks, ${bad} failed`);
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error(e.message); process.exit(2); });
