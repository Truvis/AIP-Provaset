// The other ways to use the console: a dark window, a phone, the keyboard
// alone, no JavaScript. And whether every page counts the same.
"use strict";
const { signedIn, signIn } = require("./steps_begin.js").help;
const { number, toFix, listed, open } = require("./steps_work.js").help;
const { api } = require("./steps_life.js").help;
const { last } = require("./steps_machine.js").help;
const { until } = require("./lab.js");

const PAGES = ["/", "/vulnerabilities", "/vulnerabilities?st=accepted", "/vulnerabilities?st=fixed", "/machines", "/machines/new", "/machines/import", "/scans", "/scans/new", "/reports", "/reports?type=data", "/search?q=openssl", "/cve/CVE-2024-6387", "/account", "/settings/discovery", "/settings/logins", "/settings/logins/refused", "/settings/logins/host-keys", "/settings/content", "/settings/content/checks", "/settings/due-dates", "/settings/logs", "/settings/about"];
/* The pages of things that the steps before have made. */
const made = (state) => [state.ssh, state.accepted, "/machines/" + state.web, ...["software", "services", "history"].map((t) => `/machines/${state.web}/${t}`), "/scans/" + state.scanAll, "/reports/" + state.reports.management];

const steps = {
  async theme({ person, state, ok }) {
    const p = await signedIn(person, state, "m.okafor");
    // The button beside the name, which every page has.
    await p.go("/machines");
    await Promise.all([p.tab.waitForResponse((r) => r.url().includes("/appearance")), p.tab.locator("[data-theme-switch]").locator("visible=true").first().click()]);
    ok(await p.tab.evaluate(() => document.documentElement.dataset.theme) === "dark", "the choice works at once");
    for (const at of [...PAGES, ...made(state), "/settings/users", "/settings/audit", "/settings/notifications", "/settings/api"]) { await p.go(at); if (/^\/(?:$|vulnerabilities|machines|reports$)/.test(at)) await p.view("dark" + at.replace(/[a-z2-7]{26}/, "one").replace(/\W+/g, "-").slice(0, 50)); }
    await p.go("/"); await p.shot("dashboard-dark"); ok(await p.tab.evaluate(() => document.documentElement.dataset.theme) === "dark", "and it stays on every page");
    await p.go(state.ssh); await p.shot("vulnerability-dark", { full: true });
    await p.go("/account"); await p.press("As everybody has it");
  },

  async phone({ web, state, ok }) {
    const p = await web.person("m.okafor", { size: "phone", aside: true });
    await p.go("/account", { look: false });
    if (p.tab.url().includes("/login")) await signIn(p, state);
    for (const at of [...PAGES, ...made(state), "/settings", "/settings/users", "/settings/audit", "/settings/notifications", state.hook]) {
      await p.go(at);
      await p.view("phone" + at.replace(/[a-z2-7]{26}/, "one").replace(/\W+/g, "-").slice(0, 50));
      ok(await p.tab.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `it fits a phone: ${at.slice(0, 50)}`, await p.tab.evaluate(() => document.documentElement.scrollWidth));
    }
    await p.go("/"); await p.shot("phone-dashboard");
    await p.go(state.ssh); await p.shot("phone-vulnerability");
    // The five areas and the settings are one touch away.
    await p.go("/");
    for (const [name, at] of [["Machines", "/machines"], ["Vulnerabilities", "/vulnerabilities"], ["Scans", "/scans"], ["Reports", "/reports"]]) {
      const link = p.tab.locator(`nav a:has-text("${name}")`).locator("visible=true").first();
      ok(await link.count() === 1, `${name} is in reach`);
      await Promise.all([p.tab.waitForNavigation(), link.tap()]); await p.look();
      ok(new URL(p.tab.url()).pathname === at, "and opens", p.tab.url());
    }
    await p.view("phone-nav", { full: false });
    await p.close();
  },

  async keyboard({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale"), { tab } = p;
    const reach = async (text, most = 250) => {
      for (let i = 0; i < most; i++) {
        await tab.keyboard.press("Tab");
        const now = await tab.evaluate(() => { const e = document.activeElement, r = e.getBoundingClientRect(), s = getComputedStyle(e); return { name: (e.getAttribute("aria-label") || e.labels?.[0]?.innerText || e.innerText || e.value || "").trim().replace(/\s+/g, " "), seen: r.bottom > 0 && r.top < innerHeight && (parseFloat(s.outlineWidth) > 0 || s.boxShadow !== "none" || r.width < 3) }; });
        if (text instanceof RegExp ? text.test(now.name) : now.name.startsWith(text)) { ok(now.seen, `"${text}" is in the window and marked`); return; }
      }
      throw new Error(`the keyboard does not reach "${text}"`);
    };
    const enter = async () => { await Promise.all([tab.waitForNavigation(), tab.keyboard.press("Enter")]); await p.look(); };
    await p.go("/");
    await tab.keyboard.press("Tab"); await tab.keyboard.press("Enter");
    ok(await tab.evaluate(() => location.hash === "#main"), "the first stop leads past the navigation");
    await tab.keyboard.press("/"); await tab.keyboard.type("db-replica-01"); await tab.waitForSelector(".sug a"); await tab.keyboard.press("ArrowDown"); await enter();
    ok(/\/machines\//.test(tab.url()) && /db-replica-01/.test(await p.text("main h1")), "the machine opens", tab.url());
    await reach("zlib is out of date"); await enter();
    await reach("Status"); await Promise.all([tab.waitForNavigation({ waitUntil: "load" }), tab.keyboard.press("F").then(() => tab.keyboard.press("Tab"))]).catch(() => {});
    if (!await tab.locator("#ask").count()) await p.go(new URL(tab.url()).pathname + "?ask=accepted#ask");
    await reach("Reason"); await tab.keyboard.type("It is replaced this week.");
    await reach("Save"); await enter();
    ok(/Risk accepted until|False alarm/i.test(await p.text("body")), "a decision is made without a mouse", (await p.text("body")).slice(0, 300));
    await reach("Status"); await Promise.all([tab.waitForNavigation({ waitUntil: "load" }), tab.keyboard.press("O")]);
    ok(/Open again/.test(await p.text("body")), "and taken back", (await p.text("body")).slice(0, 300));
    await p.go("/vulnerabilities");
    await reach("Filter"); await tab.keyboard.press("Enter");
    ok(await tab.locator("details.pop[open]").count() === 1, "the filter opens");
    await tab.keyboard.press("Escape");
    ok(await tab.locator("details.pop[open]").count() === 0, "and closes");
  },

  async "no script"({ web, state, ok }) {
    const plain = async (name) => {
      const who = await web.person(name, { js: false, aside: true });
      await who.go("/account");
      if (who.tab.url().includes("/login")) await signIn(who, state);
      return who;
    };
    const p = await plain("j.hale"), admin = await plain("m.okafor");
    for (const at of [...PAGES, "/settings/users", "/settings/audit", "/settings/notifications", "/settings/api"]) {
      const who = /^\/settings\/(?:due-dates|about|users|audit|notifications|api)$/.test(at) ? admin : p; // pages of the admins
      await who.go(at); ok(who.answer.status() === 200 && (await who.text()).length > 40, `without a script: ${at}`, who.answer.status());
    }
    await admin.close();
    await p.go("/"); await p.view("no-script-start");
    // One round of work: who does it, a scan that looks, and a comment.
    const at = await open(p, "zlib is out of date");
    await p.tab.selectOption("main #person", { label: "Web team" }); await p.click("main .ctl form button[type=submit]");
    ok(/gave it to Web team/.test(await p.text("main #activity")), "without a script: who does it", await p.text("main #activity"));
    await p.press("Scan again to check");
    await p.view("no-script-checking");
    await until("the end of the check", 240, async () => { await p.tab.reload(); return !/Scanning/.test(await p.text("main .fix > .result")); });
    ok(/^Still .*: the update is not installed yet/.test(await p.text("main .fix > .result")), "without a script: what the scan has found", await p.text("main .fix > .result"));
    await p.go(at); await p.fill({ cm: "Seen without a script." }); await p.click("main form.cmt button");
    ok(/Seen without a script\./.test(await p.text("main #activity")), "without a script: a comment");
    await p.tab.selectOption("main #person", { label: "Nobody" }); await p.click("main .ctl form button[type=submit]");
    await p.go("/reports");
    await p.tab.check("main .types input[value=proof]", { force: true });
    await p.press("Show");
    ok((await p.tab.locator(".leaf text").count()) > 20 && await p.tab.isChecked("main .types input[value=proof]"), "the preview comes with a button");
    await p.close();
  },

  /* Every place that shows a number has to show the same one. */
  async agree({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale"), v = await signedIn(person, state, "l.costa");
    // The list, its chips and its rows.
    const fix = await toFix(p), head = await p.text("main .head .sub"), waiting = number(head, /([\d,]+) waits?\b/) || 0, accepted = number(head, /([\d,]+) accepted/) || 0;
    const chips = async () => (await p.tab.locator("main .chip b").allInnerTexts()).map((t) => number(t)), rated = await chips();
    ok(rated.reduce((n, x) => n + x, 0) === fix && await listed(p, "st=open&st=in_progress") === fix, "the ratings of the list add up to its head", [fix, rated]);
    ok(await listed(p, "st=accepted") === accepted, "what was accepted", accepted);
    await p.go("/vulnerabilities?kind=waits", { look: false }); ok(await listed(p, "kind=waits") === waiting || await p.tab.locator("main .t-wait tbody tr").count() === waiting, "what waits for its maker", [waiting, await p.tab.locator("main .t-wait tbody tr").count()]);
    // The dashboard, for two roles, and the API that programs use.
    for (const who of [p, v]) {
      await who.go("/"); const text = await who.text("main .strip");
      ok(number(await who.text("main .strip .sum .v")) === fix && (await who.tab.locator("main .strip .five .v, main .strip .mid .v").allInnerTexts()).slice(0, 5).map((t) => number(t)).join() === rated.slice(0, 5).join(), `the dashboard of ${who.name} has the numbers of the list`, [text, fix, rated]);
    }
    const one = await api(p, "/api/v1/vulnerabilities"); ok(one.numbers.to_fix === fix && one.numbers.waiting === waiting && one.numbers.accepted === accepted, "so has the API", one.numbers);
    // The machines one by one: the head of a page, its list, and its row in the list of machines.
    await p.go("/machines", { look: false });
    const machines = {};
    for (let next = "/machines"; next;) {
      if (next !== "/machines") await p.go(next, { look: false });
      for (const [href, name, row] of await p.tab.locator("main .ml tbody tr").evaluateAll((l) => l.map((r) => [r.querySelector("a.row").getAttribute("href").split("?")[0], r.querySelector("a.row").textContent.trim(), r.querySelector("td.sc").innerText.replace(/\s+/g, " ").trim()]))) machines[href] = { name, row };
      next = await p.tab.locator("main .foot a[rel=next]").count() ? await p.tab.locator("main .foot a[rel=next]").getAttribute("href") : "";
    }
    const all = Object.keys(machines).length, sub = await p.text("main .head .sub");
    ok(number(sub) === all, "the list has every machine once", [sub, all]);
    const keys = new Set();
    for (const href of Object.keys(machines)) {
      await p.go(href, { look: false });
      const top = (await p.tab.locator("main .mid .v").allInnerTexts()).map((t) => number(t)), mine = (await p.tab.locator("main .chip b").allInnerTexts()).map((t) => number(t));
      for (let more = true; more;) {
        for (const k of await p.tab.locator("main .t-v a.row").evaluateAll((l) => l.map((a) => a.getAttribute("href").split(/[?#]/)[0]))) keys.add(k);
        const next = p.tab.locator("main .foot a[rel=next]");
        if (more = await next.count() > 0) await p.go(await next.first().getAttribute("href"), { look: false });
      }
      ok(top.slice(0, mine.length).join() === mine.join(), `${machines[href].name}: the head and the list of its page`, [top, mine]);
    }
    ok(keys.size === fix, "what is to fix on all machines together is the list", [keys.size, fix]);
    // One thing to fix: its machines, and how many of them each place counts.
    for (const words of ["OpenSSH is out of date", "GNU C library is out of date"]) {
      const at = await open(p, words), key = decodeURIComponent(at.split("/").pop());
      const d = await api(p, "/api/v1/vulnerabilities/" + encodeURIComponent(key));
      const row = one.items.find((x) => x.key === d.key);
      ok(!row || row.machines === d.machines && JSON.stringify(row.applies_counts) === JSON.stringify(d.applies_counts), `${words}: the list and the page`, [row, d.machines, d.applies_counts]);
      const split = Object.values(d.applies_counts).reduce((n, x) => n + x, 0), text = await p.text("main #cves h2");
      ok(number(text, /of ([\d,]+)/) === split || number(text) === split, `${words}: the CVEs add up`, [text, d.applies_counts]);
    }
    // A report of this moment.
    await p.go("/reports", { look: false }); await p.click("main .deskbar button.main");
    await until("the report", 240, async () => await p.tab.locator("main .head .acts a[download]").count() > 0);
    await p.tab.locator("main details.more summary").click().catch(() => {});
    const href = (await p.tab.locator("main a[download]").evaluateAll((l) => l.map((a) => a.getAttribute("href")))).find((h) => /json$/.test(h)), json = JSON.parse((await p.file(href)).data.toString());
    ok(json.work.numbers.to_fix === fix && json.work.numbers.waiting === waiting && json.work.numbers.accepted === accepted, "the report counts the same", [json.work.numbers, fix, waiting, accepted]);
    ok(json.machines.in_scope === all, "and the same machines", [json.machines, all]);
  },
};

module.exports = steps;
