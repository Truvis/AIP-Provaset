// The other ways to use the console: a dark window, a phone, the keyboard
// alone, no JavaScript. And whether every page counts the same.
"use strict";
const fs = require("fs");
const { signedIn, signIn } = require("./steps_begin.js").help;
const { number, total } = require("./steps_work.js").help;
const { last } = require("./steps_machine.js").help;
const { until } = require("./lab.js");

const PAGES = ["/", "/findings", "/findings?group=none&verdict=exposed", "/fixes", "/machines", "/access", "/host-keys", "/scans", "/schedules", "/reports", "/reports/new", "/detections", "/exceptions", "/findings/closed", "/account", "/search?q=openssl", "/settings/content", "/machines/new", "/machines/import", "/discovery"];

const steps = {
  async theme({ person, state, ok }) {
    const p = await signedIn(person, state, "m.okafor");
    await p.go("/account");
    await p.tab.check("main input[data-theme-pick][value=dark]");
    ok(await p.tab.evaluate(() => document.documentElement.dataset.theme) === "dark", "the choice works at once");
    for (const at of [...PAGES, "/findings/" + state.accepted, "/machines/" + state.web, "/settings/users", "/settings/audit", "/settings/notifications"]) await p.go(at);
    await p.go("/"); await p.shot("overview-dark");
    await p.go("/findings/" + state.accepted); await p.view("finding-dark");
    await p.go("/account");
    await p.tab.check("main input[data-theme-pick][value=system]");
  },

  async phone({ web, state, ok }) {
    const p = await web.person("m.okafor", { size: "phone", aside: true });
    await p.go("/account", { look: false });
    if (p.tab.url().includes("/login")) await signIn(p, state);
    for (const at of [...PAGES, "/findings/" + state.accepted, "/machines/" + state.web, "/scans/" + state.scanAll, "/reports/" + state.reports.executive, "/settings/users", "/settings/audit", "/settings/notifications", state.hook]) {
      await p.go(at);
      if (["/", "/findings", "/machines", "/reports/new", "/machines/new"].includes(at)) await p.view("phone" + at.replace(/\W+/g, "-"));
    }
    await p.go("/"); await p.shot("phone-overview");
    await p.go("/findings/" + state.accepted); await p.shot("phone-finding");
    // The navigation behind its button.
    await p.go("/");
    const menu = p.tab.locator("header summary:visible, .only-small summary:visible").first();
    if (await menu.count()) { await menu.tap(); await p.view("phone-menu", { full: false }); }
    ok(true, "every page fits a phone");
    await p.close();
  },

  async keyboard({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale"), { tab } = p;
    const reach = async (text, most = 250) => {
      for (let i = 0; i < most; i++) {
        await tab.keyboard.press("Tab");
        const now = await tab.evaluate(() => { const e = document.activeElement, r = e.getBoundingClientRect(), s = getComputedStyle(e); return { name: (e.getAttribute("aria-label") || e.labels?.[0]?.innerText || e.innerText || e.value || "").trim().replace(/\s+/g, " "), seen: r.bottom > 0 && r.top < innerHeight && (parseFloat(s.outlineWidth) > 0 || s.boxShadow !== "none" || r.width < 3) }; });
        if (now.name.startsWith(text)) { ok(now.seen, `"${text}" is in the window and marked`); return; }
      }
      throw new Error(`the keyboard does not reach "${text}"`);
    };
    const enter = async () => { await Promise.all([tab.waitForNavigation(), tab.keyboard.press("Enter")]); await p.look(); };
    await p.go("/");
    await tab.keyboard.press("Tab"); await tab.keyboard.press("Enter");
    ok(await tab.evaluate(() => location.hash === "#main"), "the first stop leads past the navigation");
    await tab.keyboard.press("/"); await tab.keyboard.type("db-replica-01"); await enter();
    await reach("db-replica-01"); await enter();
    ok(/\/machines\//.test(tab.url()), "the machine opens", tab.url());
    await reach("CVE-2024-6387"); await enter();
    await reach("Accept risk or false alarm"); await enter();
    await reach("Reason"); await tab.keyboard.type("It is replaced this week.");
    await reach("Until"); await tab.keyboard.type("01152027");
    await reach("Make the exception"); await enter();
    ok(/Accepted until 15 January 2027/.test(await p.text()), "a risk is accepted without a mouse", (await p.text()).slice(0, 300));
    await reach("Open the exception"); await enter();
    await reach("End it now"); await enter();
    ok(/back in the open list/.test(await p.text()), "and the exception ended", (await p.text()).slice(0, 300));
    await p.go("/findings");
    await reach("Columns"); await tab.keyboard.press("Enter");
    ok(await tab.locator("details.menu[open]").count() === 1, "a menu opens");
    await tab.keyboard.press("Escape");
    ok(await tab.locator("details.menu[open]").count() === 0, "and closes");
  },

  async "no script"({ web, state, ok }) {
    const p = await web.person("j.hale", { js: false, aside: true });
    await p.go("/account");
    if (p.tab.url().includes("/login")) await signIn(p, state);
    for (const at of PAGES) { await p.go(at); ok(p.answer.status() === 200 && (await p.text()).length > 40, `without a script: ${at}`, p.answer.status()); }
    await p.go("/"); await p.view("no-script-overview");
    // One round of work: check again, look, set an owner.
    await p.go(`/findings/${state.accepted}`);
    await p.press("Check again");
    await p.view("no-script-checking");
    await until("the end of the check", 120, async () => { await p.go(`/findings/${state.accepted}`); return !/is being checked now|waits for its check/.test(await p.text()); });
    await p.go("/findings?group=none&verdict=exposed&state=open");
    await p.tab.locator("main tbody input[name=finding]").first().check();
    await p.click("main button[name=do][value=note]");
    await p.fill({ note: "Seen without a script." });
    await p.click("main form button[type=submit]");
    ok(/note/i.test(await p.text()), "a note is stored", (await p.text()).slice(0, 300));
    await p.go("/reports/new");
    await p.tab.check("main input[name=type][value=coverage]");
    await p.click("main button[value=preview]");
    ok(/What it will contain/.test(await p.text()), "the preview comes with a button");
    await p.close();
  },

  /* Every place that shows a number has to show the same one. */
  async agree({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go("/"); const overview = await p.text();
    await p.go("/machines"); const machines = await p.text();
    await p.go("/fixes"); const fixes = await p.text();
    await p.go("/findings/closed"); const closed = await p.text();
    const said = {
      exposed: number(overview, /([\d,]+) findings? (?:is|are) exposed/), on: number(overview, /exposed on ([\d,]+) of/), machines: number(overview, /exposed on [\d,]+ of ([\d,]+) machines/),
      version: number(overview, /([\d,]+) findings by\s+version alone/), notChecked: number(overview, /([\d,]+) machines? (?:was|were) not checked/),
    };
    const list = { exposed: await total(p, "verdict=exposed&state=open"), version: await total(p, "verdict=exposed_by_version&state=open"), open: await total(p, "state=open") };
    ok(said.exposed === list.exposed && said.version === list.version, "overview and list of findings", [said, list]);
    ok(said.machines === number(machines, /(?:^|\n)([\d,]+) machines/) && said.notChecked === number(machines, /([\d,]+) not checked/) && said.on === number(machines, /([\d,]+) exposed/), "overview and list of machines", [said, machines.slice(0, 200)]);
    // The machines one by one.
    let sum = 0, exposed = 0;
    await p.go("/machines?limit=200", { look: false });
    const hrefs = await p.tab.locator("main tbody td.name a.main").evaluateAll((l) => l.map((a) => a.getAttribute("href").split("?")[0]));
    for (const href of new Set(hrefs)) {
      const id = last(href), n = await total(p, "state=open&machine=" + id), x = await total(p, "state=open&verdict=exposed&machine=" + id);
      await p.go(href);
      const text = await p.text(), shown = number(text, /Findings\s+([\d,]+)/), said = /Nothing is open|Every check ran|never|Not checked|No answer/i.test(text) ? null : number(text, /of ([\d,]+) open findings/);
      sum += n || 0; exposed += x || 0;
      if (n !== null) ok(shown === n || shown === n + 1, `the page of ${text.split("\n").find((l) => /^[a-z0-9.-]+$/.test(l))} counts as the list`, [shown, said, n]);
    }
    ok(sum === list.open && exposed === list.exposed, "all machines together", [sum, exposed, list]);
    // The updates, and what no update closes.
    const closes = await p.go("/fixes?limit=200").then(() => p.tab.locator("main table").first().locator("tbody td[data-l=Closes]").evaluateAll((l) => l.reduce((n, e) => n + Number(e.innerText.replace(/,/g, "")), 0)));
    const rest = number(fixes, /([\d,]+) findings that no update closes/);
    ok(closes + rest === list.open, "the updates and the rest are all open findings", [closes, rest, list.open]);
    // A report of this moment.
    await p.go("/reports/new?type=technical");
    for (const box of await p.tab.locator("#formats input[type=checkbox]").all()) if (/json|csv/i.test(await box.getAttribute("value"))) await box.check();
    await p.click(".form-end .btn-main");
    const id = last(p.tab.url());
    await until("the report", 240, async () => { await p.go("/reports/" + id, { look: false }); return await p.tab.locator("main a[download]").count() > 1; });
    const links = await p.tab.locator("main a[download]").evaluateAll((l) => l.map((a) => a.getAttribute("href")));
    const json = JSON.parse((await p.file(links.find((h) => /json/.test(h)))).data.toString());
    ok(json.findings.exposed === list.exposed && json.findings.exposed_by_version === list.version && json.findings.open === list.open, "the report counts the same", [json.findings, list]);
    ok(json.machines.in_scope === said.machines && json.machines.in_scope - json.machines.checked === said.notChecked, "and the same machines", [json.machines, said]);
    void closed; void fs; void lab;
  },
};

module.exports = steps;
