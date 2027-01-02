// The area Scans: one form for now and later, a scan while it runs and when it is over, a plan, the log and the stop.
"use strict";
const { NIGHT, DAY, LOGIN, SETTINGS, plan, id } = require("../pages/scans.js").places;
const number = (s) => Number(String(s).replace(/,/g, "").match(/\d+/)?.[0]);
const focused = (v) => v.tab.evaluate(() => document.activeElement?.id || document.activeElement?.textContent.trim());

module.exports = async ({ ok, visit }) => {
  // "New scan" opens beside the list, with the gentle speed and all machines.
  let v = await visit({ path: "/scans", open: { pace: "1h" } });
  await v.tab.click("a[data-form]"); await v.tab.waitForSelector("dialog[open]");
  ok(/\/scans$/.test(v.tab.url()) && await v.seen("dialog .opts"), "the form opens beside the list");
  ok(await v.tab.isChecked('dialog input[value="careful"]') && await v.tab.isChecked('dialog input[value="all"]') && (await v.text("dialog [data-sum]")) === "41 machines", "it begins gentle, now and with all machines");
  await v.tab.keyboard.press("Escape");
  ok(!(await v.seen("dialog")) && (await focused(v)) === "New scan", "Escape closes it and the focus is where it was");
  await v.tab.keyboard.press("Enter"); await v.tab.waitForSelector("dialog[open]");
  await v.tab.check('dialog input[name="m"][value="some"]', { force: true });
  await v.tab.fill("dialog [data-find]", "web-01"); await v.tab.keyboard.press("Enter");
  ok((await v.texts("dialog .tokens button")).join() === "web-01" && (await v.text("dialog [data-sum]")) === "1 machine", "a name and Enter choose a machine");
  await v.tab.fill("dialog [data-find]", "nothing-like-it"); ok(await v.seen("dialog .none-p"), "a name that nobody has says so"); await v.tab.fill("dialog [data-find]", "");
  await v.tab.check('dialog input[name="s"][value="rep"]', { force: true });
  ok((await v.seen("dialog .when-plan")) && !(await v.seen("dialog .when-now")) && await v.seen('dialog select[name="often"]'), "the same form plans, and its button says so");
  ok(!(await v.seen('dialog .opt:has([value="thorough"])')) && await v.seen('dialog .opt:has([value="normal"])'), "a plan that repeats does not offer Fast");
  await v.tab.check('dialog input[name="s"][value="now"]', { force: true });
  await v.press("dialog .when-now");
  ok(/^\/scans\/[a-z2-7]{26}$/.test(new URL(v.tab.url()).pathname) && /web-01/.test(await v.text("h1")) && /Logs in/.test(await v.text("#machines")), "the scan has a page with its step");
  await v.close();

  // The line above the button follows how gentle the scan is, and guesses nothing.
  v = await visit({ path: "/scans/new" });
  const sum = () => v.text("[data-sum]"), care = (x) => v.tab.check(`input[name="care"][value="${x}"]`, { force: true });
  const gentle = await sum(); await care("normal"); const normal = await sum(); await care("thorough"); const fast = await sum();
  ok(gentle === "41 machines" && normal === "41 machines, last time 12 min" && fast === "41 machines", `the time is that of the choice: ${[gentle, normal, fast].join(" | ")}`);
  await v.tab.check('input[name="s"][value="rep"]', { force: true });
  ok(await v.tab.isChecked('input[name="care"][value="normal"]') && !(await v.seen('.opt:has([value="thorough"])')), "Fast becomes Normal when the scan repeats");
  await v.tab.check('input[name="s"][value="once"]', { force: true }); ok(await v.seen('.opt:has([value="thorough"])'), "and is there again for one time");
  await v.close();

  // One machine that refuses: the reason once, and its repair before the button that tries again.
  v = await visit({ path: "/scans/new?machine=" + id("machine", "print-gw-02"), open: { pace: "1ms" } });
  await v.press(".when-now"); await v.tab.waitForTimeout(150); await v.to(new URL(v.tab.url()).pathname);
  ok((await v.texts(".nl b, .pill, .why-t")).join() === "Login refused" && /Scan again/.test(await v.text(".head")) && !(await v.seen(".head .btn.main")) && !(await v.seen("main table")), "one machine that refuses says it once");
  await v.press(".nl .btn"); ok(/\/settings\/logins\/refused\//.test(v.tab.url()), "and Fix leads to its login");
  await v.close();

  // One clock on every page, which is that of the reader.
  v = await visit({ path: "/" }, { zone: "America/Los_Angeles" });
  const web = "/machines/" + id("machine", "web-01"), seen = [];
  for (const path of ["/", "/scans", NIGHT, "/machines", web, web + "/history"]) { await v.to(path); const t = await v.text("main"); if (!/21:(0|12)/.test(t) || /05:(0|12)|UTC/.test(t)) seen.push(path); }
  ok(!seen.length, "one scan has one time on every page " + seen.join(" "));
  await v.close();

  // While it runs: one machine is taken out, the focus stays, and the page follows by itself to the end.
  v = await visit({ path: "/scans/new", size: "3", open: { pace: "9s" } });
  await v.press(".when-now");
  const stops = await v.tab.locator(".do2 button").count();
  ok(stops === 3 && /0 scanned, 3 to go/.test(await v.text(".run .under")), "each machine has a stop of its own");
  await v.press(".do2 button");
  ok(/2 to go/.test(await v.text(".run .under")) && /Stopped by J\. Hale/.test(await v.text("#machines")), "one is taken out, the others go on");
  await v.tab.focus(".run .under button"); const at = await focused(v);
  await v.tab.waitForTimeout(3600);
  ok(at.startsWith("stop-") && (await focused(v)) === at, "the focus stays while the page follows the scan");
  await v.tab.waitForFunction(() => /Scan the other 2/.test(document.querySelector(".head")?.innerText || ""), null, { timeout: 40000 });
  ok(/1 of 3 machines/.test(await v.text(".head .sub")) && /Not scanned/.test(await v.text("main")), "the end comes without a click and says what was not read");
  await v.to("/scans"); ok(/1 of 3/.test(await v.text(".t-s tbody tr")) && !(await v.seen(".t-s tbody tr:first-child .pill.on")), "the list says the same, without the mark of good news");
  await v.close();

  // Why did it fail: from the list to the reason and its repair in two clicks.
  v = await visit({ path: "/scans" });
  await v.press(`.t-s a[href="${NIGHT}"]`);
  ok((await v.texts(".nl li")).some((x) => /^Login refused print-gw-02/.test(x)) && /Nothing new and nothing fixed on 35 machines/.test(await v.text(".calm-l")), "the scan says first what it did not read");
  await v.press('.nl li:has-text("print-gw-02") a.over');
  ok(/Login refused/.test(await v.text(".log-said")) && await v.seen(".log-said .btn.main"), "the log begins with the reason and the way out");
  await v.press(".log-said .btn.main"); ok(new URL(v.tab.url()).pathname === "/settings/logins/refused/" + id("machine", "print-gw-02"), "which leads to the login of this machine");
  await v.to(SETTINGS);
  ok(await v.tab.evaluate(() => [...document.querySelectorAll(".log details[open]")].some((d) => /setfacl/.test(d.innerText))), "what was not read has its command, open");
  const some = (await v.texts(".log li")).length;
  await v.to(SETTINGS + "?lines=all"); const all = (await v.texts(".log li")).length;
  await v.to(SETTINGS + "?lines=problems"); const bad = (await v.texts(".log li")).length;
  ok(all > some && some > bad && bad > 0, `one list and a filter: ${all}, ${some}, ${bad} lines`);
  await v.to(SETTINGS); await v.press('a:has-text("Save for support")');
  ok(/In the file/.test(await v.text("main")) && /Not in the file/.test(await v.text("main")) && !/print-gw-01/.test(await v.text(".sup")), "what is in the file is shown before it is saved");
  const [file] = await Promise.all([v.tab.waitForEvent("download"), v.tab.click('form[action$="/bundle/file"] button')]);
  ok(/^provaset-.*\.zip$/.test(file.suggestedFilename()), "and then it is saved: " + file.suggestedFilename());
  await v.close();

  // What a scan changed has the numbers of the list.
  v = await visit({ path: "/scans?page=1" });
  const line = await v.text(`.t-s tr:has(a[href="${DAY}"])`); await v.to(DAY);
  const heads = await v.texts(".half h2");
  ok(heads.every((h, i) => new RegExp(["new", "fixed"][i]).test(h.toLowerCase())) && line.includes(`${number(heads[0])} `) && (await v.texts(".half section:first-child .sl li")).length === number(heads[0]), `list and scan agree: ${heads}`);
  await v.close();

  // The stop, from the navigation, and the way on.
  v = await visit({ path: "/scans/new", open: { pace: "1h" } });
  await v.press(".when-now"); await v.to("/vulnerabilities"); await v.press(".nav .stop-b");
  ok(/\/stop$/.test(v.tab.url()) && /1 scan: 4 machines are being read, 37 wait/.test(await v.text("main")) && (await focused(v)) === "reason", "Stop in the navigation leads to the page that says what ends");
  await v.press("main form button"); ok(/Nothing was stopped/.test(await v.text("main")), "without a reason nothing is stopped");
  await v.tab.keyboard.type("storage"); await Promise.all([v.tab.waitForNavigation({ waitUntil: "load" }), v.tab.keyboard.press("Enter")]);
  ok(/All scans are stopped/.test(await v.text("main h1")) && /storage/.test(await v.text(".band")), "a word and Enter stop everything");
  await v.to("/vulnerabilities"); ok(/All scans are stopped/.test(await v.text(".band")), "every page says it"); await v.to("/scans"); ok(!(await v.seen("a[data-form]")) && await v.seen(".btn.off"), "and no scan can begin");
  await v.press(".band a"); await v.press("main form button");
  ok(/Scan again/.test(await v.text(".head")) && !(await v.seen(".band")), "it goes on, with a button for the others and nothing that starts by itself");
  await v.close();

  // A plan, in the time of the reader.
  v = await visit({ path: "/scans/new?s=rep" }, { zone: "Europe/Berlin" });
  ok((await v.tab.inputValue('[name="zone"]')) === "Europe/Berlin", "the form knows the time zone of the reader");
  await v.tab.selectOption('[name="often"]', "sun"); await v.tab.fill('[name="at"]', "03:00"); await v.press(".when-plan");
  ok(/Planned: Sunday, 27 December, 03:00/.test(await v.text(".said")) && /Weekly scan/.test(await v.text(".t-s")), "planned, and the list says when");
  await v.press('.t-s a:has-text("Weekly scan")'); await v.press('button[value="pause"]');
  ok(/Paused/.test(await v.text("main")) && await v.seen('button[value="go"]'), "a plan can pause");
  await v.press('button[value="delete"]'); ok(/Delete Weekly scan\?/.test(await v.text("main")), "and asks before it is deleted");
  await v.press('button:has-text("Delete")'); ok(/is deleted/.test(await v.text("main")) && !/Weekly scan/.test(await v.text(".t-s")), "then it is gone");
  ok(/Today, 06:00/.test(await v.text(`.t-s tr:has(a[href="${NIGHT}"])`)) && !/UTC/.test(await v.text(".t-s")), "all times are those of Berlin");
  await v.close();

  // The keyboard alone: every stop is in view, has a name and a mark.
  for (const path of ["/scans", NIGHT, "/scans/new", SETTINGS, plan("Nightly scan")]) {
    v = await visit({ path });
    const names = []; let wrong = "";
    for (let i = 0; i < 90; i++) {
      await v.tab.keyboard.press("Tab");
      const s = await v.tab.evaluate(() => {
        const e = document.activeElement; if (!e || e === document.body) return null;
        const r = e.getBoundingClientRect(), c = getComputedStyle(e), a = getComputedStyle(e, "::after");
        return { name: (e.getAttribute("aria-label") || e.labels?.[0]?.innerText || e.innerText || e.title || e.getAttribute("placeholder") || "").trim().slice(0, 40), tag: e.tagName, out: r.bottom < 0 || r.top > innerHeight, mark: c.outlineStyle !== "none" && parseFloat(c.outlineWidth) > 0 || a.outlineStyle !== "none" && a.content !== "none" || c.boxShadow !== "none" || !!e.closest("label,.find") };
      });
      if (!s) break;
      names.push(s.name); if (!s.name || s.out || !s.mark) wrong ||= JSON.stringify(s);
    }
    ok(names[0] === "Skip to the content" && names.length > 15 && !wrong, `${path.slice(0, 20)}: ${names.length} stops, each with a name and a mark ${wrong}`);
    await v.close();
  }

  // Without a script nothing says less, and each thing has a way.
  v = await visit({ path: "/scans", open: { pace: "1h" } }, { script: false });
  await v.press('.head a:has-text("New scan")');
  ok(/\/scans\/new$/.test(v.tab.url()) && !(await v.seen("[data-find]")), "no script: the form is a page, and no field that does nothing");
  await v.tab.check('input[name="m"][value="some"]', { force: true });
  await v.press(".when-now"); ok(/Choose at least one machine/.test(await v.text("main")), "no script: a mistake stands at its field");
  await v.tab.check(`input[name="machine"][value="${id("machine", "web-01")}"]`); await v.press(".when-now");
  ok(/web-01/.test(await v.text("h1")) && await v.seen(".run a.nojs"), "no script: the scan starts, and a link shows it again");
  await v.press(".run a.nojs"); await v.press(".run .under button"); ok(/Stopped by J\. Hale/.test(await v.text("main")), "no script: and it can be stopped");
  await v.to("/scans"); await v.tab.locator(".pop > summary").click(); await v.tab.check('.panel input[value="stop"]'); await v.press(".panel .btn.main");
  ok((await v.texts(".t-s tbody tr")).every((x) => /Stopped/.test(x)) && /UTC/.test(await v.text(".t-s tbody tr")), "no script: the filter, and times that say that they are UTC");
  await v.to(LOGIN); ok(/Login refused/.test(await v.text(".log-said")), "no script: the log");
  await v.close();

  // A mark and its reason stand on one edge, beside each other or below.
  for (const width of [800, 1100, 1440]) {
    v = await visit({ path: NIGHT + "?show=not", size: "500" }, { width });
    const off = await v.tab.evaluate(() => [...document.querySelectorAll(".has .why-t")].map((w) => { const a = w.previousElementSibling.getBoundingClientRect(), b = w.getBoundingClientRect(); return b.top > a.top + 8 ? Math.abs(b.left - a.left) : 0; }).filter((d) => d > 1)), n = await v.tab.locator(".has .why-t").count();
    ok(n > 10 && !off.length, `${width}: ${n} reasons are in line ${off}`);
    await v.close();
  }

  // The phone.
  v = await visit({ path: "/scans/new", open: { pace: "1h" } }, { width: 390 });
  await v.press(".when-now");
  const wide = await v.tab.evaluate(() => { const b = document.querySelector(".run .under button").getBoundingClientRect(); return [Math.round(b.width) > 280, b.height >= 32, document.documentElement.scrollWidth]; });
  ok(wide[0] && wide[1] && wide[2] === 390, "phone: the stop of a scan is as wide as the page " + wide);
  await v.to(NIGHT); ok(await v.seen(".nl .btn") && /Scan the other 6/.test(await v.text(".head")), "phone: what was not scanned has its repair");
  await v.close();
};
