// The dashboard, the area Vulnerabilities, the search and the frame.
"use strict";
const { KERNEL, OPENSSH } = require("../pages/vulnerabilities.js").keys;
const number = (s) => Number(String(s).replace(/,/g, "").match(/\d+/)?.[0]);

module.exports = async ({ ok, visit }) => {
  // What to do first, in two clicks, with the command to copy.
  let v = await visit({ path: "/" });
  const first = await v.texts(".lead li a.row"), toFix = number(await v.text(".sum .v"));
  await v.press(".lead li a.row");
  ok(await v.seen(".todo .cmd code"), "one click from the dashboard to the command");
  await v.tab.click(".cmd [data-copy]");
  ok((await v.tab.evaluate(() => navigator.clipboard.readText())).startsWith("sudo "), "the command is copied: " + (await v.text(".cmd code")).slice(0, 40));
  ok(await v.seen(".averd .ans") && await v.seen(".conds td"), "whether it applies here is visible without a click");
  const button = await v.text(".todo .btn.main");
  ok(button === "Scan again to check" && !/install|update|fix/i.test(button), "the button says that it scans");

  // One order, one set of numbers.
  await v.to("/vulnerabilities");
  const list = await v.texts(".t-v a.row");
  ok(first.length >= 5 && first.join() === list.slice(0, first.length).join(), "dashboard and list have one order");
  ok(toFix === list.length && number(await v.text(".head .sub")) === toFix, `${toFix} to fix on both`);
  ok((await v.texts(".chip b")).reduce((a, x) => a + number(x), 0) === toFix, "the chips add up to it");
  for (const name of ["High", "Medium"]) {
    const n = number(await v.text(`.chip:has-text("${name}") b`));
    await v.press(`.chip:has-text("${name}")`);
    ok((await v.texts(".t-v tbody tr")).length === n, `${name} shows ${n}`);
    ok((await v.text(".chip[aria-current]")).startsWith(name), "the chosen one is marked");
    await v.press(".chip[aria-current]");
  }
  await v.tab.click(".pop > summary"); await v.tab.check('.panel input[value="not_checked"]'); await v.press(".panel .btn.main");
  ok((await v.texts(".t-v .ans")).every((x) => x === "Not checked") && /Applies: Not checked/.test(await v.text(".onf")), "a filter for the answer");
  await v.press(".onf a");
  ok((await v.texts(".t-v tbody tr")).length === toFix, "the small button takes it away");
  await v.tab.click(".pop > summary"); await v.tab.keyboard.press("Escape");
  ok(!(await v.seen(".pop .panel")) && await v.tab.evaluate(() => document.activeElement.matches(".pop > summary")), "Escape closes the filter and keeps the place");
  await v.tab.click(".fold > summary");
  ok((await v.texts(".t-wait tbody tr")).length === number(await v.text(".fold > summary b")), "what waits opens");
  await v.close();

  // Status, person and date save by themselves. To accept a risk the page asks first.
  v = await visit({ path: OPENSSH });
  await Promise.all([v.tab.waitForNavigation(), v.tab.selectOption("#person", { label: "S. Iyer" })]);
  ok(/Saved/.test(await v.text(".said")) && /gave it to S\. Iyer/.test(await v.text(".acts-l li")), "a person is saved at once");
  await Promise.all([v.tab.waitForNavigation(), v.tab.selectOption("#status", "accepted")]);
  ok(await v.seen("#ask textarea") && !(await v.seen(".tags .pill")), "to accept a risk it asks for a reason first");
  await v.tab.fill("#ask textarea", "The window is on Sunday."); await v.press("#ask .btn.main");
  ok((await v.text(".tags .pill")) === "Accepted" && /accepted the risk/.test(await v.text(".acts-l li")) && /until \d+ \w+ \d{4}/.test(await v.text(".said")), "accepted, with who and until when");
  await v.to("/"); ok(number(await v.text(".sum .v")) === toFix - 1, "the dashboard follows");
  await v.to(OPENSSH); await Promise.all([v.tab.waitForNavigation(), v.tab.selectOption("#status", "open")]);
  await v.to("/"); ok(number(await v.text(".sum .v")) === toFix, "and back again");
  await v.close();

  // After the update.
  v = await visit({ path: KERNEL, size: "1", open: { pace: "400ms" } });
  ok(/^CVEs 595 of 1,178$/.test(await v.text("#cves h2")) && (await v.texts("#cves tbody tr")).length === 10, "595 of 1,178 CVEs are in parts of the kernel that can run, ten on the page");
  await v.press(".todo .btn.main");
  ok(/Scanning log-01/.test(await v.text(".fix > .result")) && await v.tab.locator(".todo .btn.main").isDisabled(), "it scans, and the button is grey");
  ok(/\d+%/.test(await v.text(".nav .live")) && await v.seen(".nav .stop-b"), "the navigation has the number, and Stop beside it");
  await v.tab.waitForFunction(() => /Still/.test(document.querySelector(".fix > .result")?.innerText || ""), null, { timeout: 30000 });
  ok(/^Still 6\.12\.90-2: the update is not installed yet/.test(await v.text(".fix > .result")) && !(await v.seen(".nav .stop-b")), "the page follows the scan to its end without a click");
  await v.close();

  // The search.
  v = await visit({ path: "/machines" });
  await v.tab.keyboard.press("/"); await v.tab.keyboard.type("openssh"); await v.tab.waitForSelector(".sug a");
  const groups = await v.texts(".sug h3");
  ok(groups.includes("Vulnerabilities") && groups.includes("Programs"), "suggestions in groups: " + groups);
  const cut = await v.tab.evaluate(() => [...document.querySelectorAll(".sug a b")].filter((b) => b.scrollWidth > b.clientWidth + 1).map((b) => b.textContent)); ok(!cut.length, "and each name is whole " + cut);
  await v.tab.keyboard.press("ArrowDown");
  ok(await v.tab.getAttribute(".find input", "aria-activedescendant") === "sug-0", "an arrow key chooses one");
  await v.tab.keyboard.press("Escape"); ok(!(await v.seen(".sug")), "Escape closes them");
  await v.tab.fill(".find input", "CVE-2024-6387"); await Promise.all([v.tab.waitForURL(/\/cve\/CVE-2024-6387/), v.tab.keyboard.press("Enter")]);
  ok(/machines have it/.test(await v.text(".ch h2")), "a number answers for every machine");
  await v.close();

  // The look: the server has it, so it is there on the next page and in the next browser.
  v = await visit({ path: "/" });
  await v.tab.click("[data-theme-switch]"); await v.tab.waitForTimeout(300); await v.to("/vulnerabilities");
  ok(await v.tab.evaluate(() => document.documentElement.dataset.theme) === "dark", "dark stays on the next page");
  await v.close();
  for (const theme of ["light", "dark"]) {
    v = await visit({ path: "/login", as: "" }, { theme });
    const ground = await v.tab.evaluate(() => getComputedStyle(document.documentElement).backgroundColor);
    ok((ground === "rgb(241, 244, 248)") === (theme === "light"), `as the computer: ${theme} is ${ground}`);
    await v.close();
  }

  // The keyboard alone: every stop is in view, has a name and a mark.
  for (const path of ["/", "/vulnerabilities", OPENSSH]) {
    v = await visit({ path });
    const stops = []; let bad = "";
    for (let i = 0; i < 90; i++) {
      await v.tab.keyboard.press("Tab");
      const s = await v.tab.evaluate(() => {
        const e = document.activeElement; if (!e || e === document.body) return null;
        const r = e.getBoundingClientRect(), c = getComputedStyle(e), a = getComputedStyle(e, "::after"), p = e.nextElementSibling && getComputedStyle(e.nextElementSibling);
        return { name: (e.getAttribute("aria-label") || e.labels?.[0]?.innerText || e.innerText || e.title || e.getAttribute("placeholder") || "").trim().slice(0, 40), tag: e.tagName, out: r.bottom < 0 || r.top > innerHeight, mark: c.outlineStyle !== "none" && parseFloat(c.outlineWidth) > 0 || a.outlineStyle !== "none" && a.content !== "none" || c.boxShadow !== "none" || !!e.closest("label,.find") || p?.outlineStyle !== "none" };
      });
      if (!s) break;
      stops.push(s.name); if (!s.name || s.out || !s.mark) bad ||= JSON.stringify(s);
    }
    ok(stops[0] === "Skip to the content" && stops.length > 15 && !bad, `${path.slice(0, 20)}: ${stops.length} stops, each with a name and a mark ${bad}`);
    await v.close();
  }

  // Without a script nothing says less, and each thing has a way.
  v = await visit({ path: "/vulnerabilities" }, { script: false });
  ok((await v.texts(".t-v tbody tr")).length === toFix && !(await v.seen("[data-theme-switch]")), "no script: all rows, and no dead button");
  await v.tab.locator(".pop > summary").click(); await v.tab.check('.panel input[value="late"]'); await v.press(".panel .btn.main");
  ok((await v.texts(".t-v .late")).length === (await v.texts(".t-v tbody tr")).length, "no script: the filter");
  await v.to(OPENSSH);
  ok(await v.seen(".ctl .btn[type=submit]") && await v.seen(".conds") && !(await v.seen("[data-copy]")), "no script: a button to save, and the conditions");
  await v.tab.selectOption("#status", "accepted"); await v.press(".ctl form .btn[type=submit]");
  ok(await v.seen("#ask textarea"), "no script: it asks for the reason too");
  await v.tab.fill("#ask textarea", "  "); await v.press("#ask .btn.main"); ok(/Write a reason/.test(await v.text("#ask")), "no script: a mistake stands at its field");
  await v.to("/"); ok(await v.seen(".plot rect.f1"), "no script: the chart is drawn");
  await v.tab.fill(".find input", "openssh"); await Promise.all([v.tab.waitForNavigation(), v.tab.keyboard.press("Enter")]);
  ok((await v.texts(".hits li")).length > 5, "no script: the search has its page");
  await v.close();

  // The phone.
  v = await visit({ path: "/vulnerabilities" }, { width: 390 });
  await v.tab.locator(".pop > summary").tap(); await v.tab.waitForTimeout(300);
  const sheet = await v.tab.evaluate(() => { const r = document.querySelector(".pop[open] .panel").getBoundingClientRect(), i = document.querySelector(".pop[open] input").getBoundingClientRect(); return [Math.round(r.width), Math.round(r.bottom), document.elementFromPoint(i.x + 5, i.y + 5)?.matches("input")]; });
  ok(sheet[0] === 390 && sheet[1] === 900 && sheet[2], "phone: the filter is a sheet at the bottom, and nothing covers it " + sheet);
  await v.to("/settings"); ok(await v.seen(".set nav") && !(await v.seen(".sbody")), "phone: the settings are a list");
  await v.press(".set nav a:nth-child(2)"); ok(await v.seen(".sbody") && !(await v.seen(".set nav")), "phone: and each of them a page");
  await v.press(".sback"); ok(await v.seen(".set nav"), "phone: with a way back");
  await v.close();
  v = await visit({ path: KERNEL, size: "1", open: { pace: "1h" } }, { width: 390 });
  await v.press(".todo .btn.main");
  ok(await v.seen(".topbar .stop-b") && !(await v.seen(".nav .stop-b")), "phone: Stop stands on top while a scan runs");
  await v.press(".topbar .stop-b"); ok(/\/stop$/.test(v.tab.url()), "phone: and leads to the page that stops");
  await v.close();
};
