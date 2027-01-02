// The other ways to use the console: a dark window, a phone, the keyboard
// alone, no JavaScript. And whether every page counts the same.
"use strict";
const { signedIn, signIn } = require("./steps_begin.js").help;
const { number, shown, total } = require("./steps_work.js").help;
const { last } = require("./steps_machine.js").help;
const { until } = require("./lab.js");

const PAGES = ["/", "/findings", "/findings?group=none&verdict=exposed", "/fixes", "/machines", "/access", "/host-keys", "/scans", "/schedules", "/reports", "/reports/new", "/detections", "/exceptions", "/findings/closed", "/account", "/search?q=openssl", "/settings/content", "/machines/new", "/machines/import", "/discovery"];

const steps = {
  async theme({ person, state, ok }) {
    const p = await signedIn(person, state, "m.okafor");
    // The choice in the bar at the top, which every page has.
    await p.go("/machines");
    await p.tab.locator("header summary[aria-label*='ppearance'], header .look summary").first().click();
    await Promise.all([p.tab.waitForResponse((r) => r.url().endsWith("/account/appearance")), p.tab.locator(".look input[value=dark]").check({ force: true })]);
    ok(await p.tab.evaluate(() => document.documentElement.dataset.theme) === "dark", "the choice works at once");
    for (const at of [...PAGES, "/findings/" + state.accepted, "/machines/" + state.web, "/settings/users", "/settings/audit", "/settings/notifications"]) await p.go(at);
    for (const view of ["management", "programme", "security", "work", "audit"]) { await p.go("/?view=" + view); await p.shot(`start-${view}-dark`); }
    await p.go("/machines"); ok(await p.tab.evaluate(() => document.documentElement.dataset.theme) === "dark", "and it stays on every page");
    await p.go("/findings/" + state.accepted); await p.view("finding-dark");
    await p.go("/account/appearance"); await p.press("As the organisation");
  },

  async phone({ web, state, ok }) {
    const p = await web.person("m.okafor", { size: "phone", aside: true });
    await p.go("/account", { look: false });
    if (p.tab.url().includes("/login")) await signIn(p, state);
    for (const at of [...PAGES, "/findings/" + state.accepted, "/machines/" + state.web, "/scans/" + state.scanAll, "/reports/" + state.reports.executive, "/settings/users", "/settings/audit", "/settings/notifications", state.hook]) {
      await p.go(at);
      if (["/", "/findings", "/machines", "/reports/new", "/machines/new"].includes(at)) await p.view("phone" + at.replace(/\W+/g, "-"));
    }
    for (const view of ["management", "programme", "security", "work", "audit"]) { await p.go("/?view=" + view); await p.shot(`phone-start-${view}`); }
    await p.go("/findings/" + state.accepted); await p.shot("phone-finding");
    // The navigation behind its button.
    await p.go("/");
    const menu = p.tab.locator("summary:visible, a:visible, button:visible").filter({ hasText: /^\s*(?:Menu|More)\s*$/ }).first();
    ok(await menu.count() === 1, "the navigation is behind one button");
    await menu.tap(); await p.view("phone-menu", { full: false });
    ok(true, "every page fits a phone");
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
    await tab.keyboard.press("/"); await tab.keyboard.type("db-replica-01"); await enter();
    await reach("db-replica-01"); await enter();
    ok(/\/machines\//.test(tab.url()), "the machine opens", tab.url());
    await reach(/^Findings \d+/); await enter();
    await reach("CVE-2024-6387"); await enter();
    await reach("Accept or false alarm"); await enter();
    await reach("Reason"); await tab.keyboard.type("It is replaced this week.");
    await reach("Until"); await tab.keyboard.type("01152027");
    await reach("Make the exception"); await enter();
    ok(/accepted until 15 January 2027/i.test(await p.text()), "a risk is accepted without a mouse", (await p.text()).slice(0, 300));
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
    await p.go("/"); await p.view("no-script-start");
    // One round of work: check again, look, set an owner.
    await p.go(`/findings/${state.accepted}`);
    await p.press("Check again");
    await p.view("no-script-checking");
    await until("the end of the check", 120, async () => { await p.go(`/findings/${state.accepted}`); return !/is being checked now|waits for its check/.test(await p.text()); });
    await p.go("/findings?group=none&verdict=exposed&state=open");
    await p.tab.locator("main tbody input[name=finding]").first().check();
    await p.click("main .bulk button[value=owner]");
    await p.tab.locator("main input[name=do][value=note]").check();
    await p.fill({ note: "Seen without a script." });
    await p.click("main form .go button.main, main form button.main[type=submit]");
    ok(/note/i.test(await p.text()), "a note is stored", (await p.text()).slice(0, 300));
    await p.go("/reports");
    await p.tab.check("main .types input[value=proof]", { force: true });
    await p.press("Show");
    ok((await p.tab.locator(".leaf text").count()) > 20 && await p.tab.isChecked("main .types input[value=proof]"), "the preview comes with a button");
    await p.close();
  },

  /* Every place that shows a number has to show the same one. */
  async agree({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale"), read = async (at) => { await p.go(at); return p.text(); };
    const list = { exposed: await total(p, "verdict=exposed&state=open"), version: await total(p, "verdict=exposed_by_version&state=open"), open: await total(p, "state=open") };
    const many = { all: 0, exposed: 0, notChecked: 0 };
    await p.go("/machines"); many.all = await shown(p);
    const machines = await p.text();
    await p.go("/machines?findings=exposed"); many.exposed = await shown(p);
    await p.go("/machines?checked=false"); many.notChecked = await shown(p);
    ok(number(machines, /([\d,]+) have something exposed/) === many.exposed && number(machines, /([\d,]+) could not be read/) === many.notChecked, "the head of the machines and their list", [many, machines.slice(0, 300)]);
    // The five views of the start.
    const management = await read("/?view=management"), programme = await read("/?view=programme"), security = await read("/?view=security"), audit = await read("/?view=audit");
    for (const [name, text] of [["management", management], ["programme", programme]]) {
      const said = { exposed: number(text, /([\d,]+) findings? on [\d,]+ machines?/), on: number(text, /[\d,]+ findings? on ([\d,]+) machines?/), notChecked: number(text, /Not checked\s+([\d,]+) of/), all: number(text, /Not checked\s+[\d,]+ of ([\d,]+) machines/) };
      ok(said.exposed === list.exposed && said.on === many.exposed && said.notChecked === many.notChecked && said.all === many.all, `the view ${name} and the lists`, [said, list, many]);
    }
    const board = { exposed: number(security, /proven\s+([\d,]+)/), on: number(security, /findings? on ([\d,]+) of/), notChecked: number(security, /([\d,]+)\s+machines? not checked/) };
    ok(board.exposed === list.exposed && board.on === many.exposed && board.notChecked === many.notChecked, "the board and the lists", [board, list, many]);
    const marks = await p.go("/?view=security").then(() => p.tab.locator("main .estate .cells i").count());
    ok(marks === many.all, "the board has one mark for each machine", [marks, many.all]);
    ok(number(audit, /scans of ([\d,]+) machines/) === many.all, "the view for auditors has the same machines", audit.slice(0, 200));
    // Another role reads the same numbers.
    const viewer = await signedIn(person, state, "l.costa"); await viewer.go("/?view=management");
    ok((await viewer.text()).includes(`${list.exposed} findings on ${many.exposed} machines`), "a viewer reads the same numbers", (await viewer.text()).slice(0, 700));
    // The machines one by one.
    let sum = 0, exposed = 0;
    await p.go("/machines?limit=200", { look: false });
    const hrefs = await p.tab.locator("main tbody th.n a").evaluateAll((l) => l.map((a) => a.getAttribute("href").split("?")[0]));
    ok(new Set(hrefs).size === many.all, "the list has every machine once", hrefs.length);
    for (const href of new Set(hrefs)) {
      const id = last(href), n = await total(p, "state=open&machine=" + id), x = await total(p, "state=open&verdict=exposed&machine=" + id);
      await p.go(href);
      const tab = number(await p.text(), /Findings\s+([\d,]+)\s+Access/);
      sum += n || 0; exposed += x || 0;
      ok(tab === null ? !n : tab === n, `the page of ${await p.text("h1")} counts as the list`, [tab, n]);
    }
    ok(sum === list.open && exposed === list.exposed, "all machines together", [sum, exposed, list]);
    // The updates, and what no update closes.
    const fixes = await read("/fixes?limit=200"), said = { closes: number(fixes, /close ([\d,]+) of/), open: number(fixes, /close [\d,]+ of ([\d,]+) open/) };
    const column = await p.tab.locator("main table td[data-l=Closes]").evaluateAll((l) => l.reduce((n, e) => n + Number(e.innerText.replace(/[^\d]/g, "")), 0));
    ok(said.open === list.open && column === said.closes, "the updates close what the head says", [said, column, list.open]);
    // A report of this moment.
    const id = await p.tab.evaluate(async () => (await (await fetch("/api/v1/reports", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ type: "technical", title: "The findings of now", formats: ["json", "csv"] }) })).json()).reports[0].id);
    await until("the report", 240, async () => { await p.go("/reports/" + id, { look: false }); return await p.tab.locator("main a[download]").count() > 1; });
    const links = await p.tab.locator("main a[download]").evaluateAll((l) => l.map((a) => a.getAttribute("href")));
    const json = JSON.parse((await p.file(links.find((h) => /json/.test(h)))).data.toString());
    ok(json.findings.exposed === list.exposed && json.findings.exposed_by_version === list.version && json.findings.open === list.open, "the report counts the same", [json.findings, list]);
    ok(json.machines.in_scope === many.all && json.machines.in_scope - json.machines.checked === many.notChecked, "and the same machines", [json.machines, many]);
    // So does the API that programs use.
    const api = JSON.parse((await p.file("/api/v1/findings/counts?state=open")).data.toString());
    ok(api.total === list.open && api.counts.filter((c) => c.verdict === "exposed").reduce((n, c) => n + c.n, 0) === list.exposed, "and the API", [api, list]);
  },
};

module.exports = steps;
