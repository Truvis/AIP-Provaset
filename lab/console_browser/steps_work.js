// The work on findings: exceptions, owners and dates for many at once, a saved
// filter, the search, due dates, exports, the panel.
"use strict";
const fs = require("fs");
const { signedIn } = require("./steps_begin.js").help;
const { CVE, last } = require("./steps_machine.js").help;
const { NET } = require("./lab.js");

const day = (n) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
const number = (text, pattern) => { const m = pattern.exec(text); return m ? Number(m[1].replace(/,/g, "")) : null; };
/* How many findings a filter has, as the list says it. */
const shown = async (p) => number(await p.text("main .cnt"), /([\d,]+)/);
const total = async (p, query) => { await p.go(`/findings?group=none&${query}`, { look: false }); return shown(p); };
/* The button at the end of a form. */
const send = (p) => p.click("main form .go button.main[type=submit], main form button.main[type=submit]");

const steps = {
  async exception({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    const exposed = await total(p, "verdict=exposed&state=open");
    await p.go(`/findings?group=none&detection=${CVE}&q=bastion-02&state=open`);
    await p.click("main tbody th.n a");
    state.accepted = last(p.tab.url());
    await p.follow("Accept or false alarm");
    await p.view("exception-new");
    await send(p);
    ok(p.answer.status() === 400, "an exception needs a reason and an end", p.answer.status());
    await p.view("exception-refused");
    await p.fill({ why: "The machine is only reached over the jump host until the move in January.", until: day(26), ticket: "https://tickets.example.com/browse/OPS-1204" });
    await send(p);
    await p.shot("exception-made", { full: true });
    ok(/accepted until/i.test(await p.text()), "the risk is accepted", (await p.text()).slice(0, 500));
    ok(await total(p, "verdict=exposed&state=open") === exposed - 1, "one finding less is open");
    await p.go("/exceptions"); await p.view("exceptions");
    await p.click("main tbody th.n a"); await p.view("exception");
    await p.click("form[action='/exceptions/revoke'] button[type=submit]");
    ok(/is back in the open list|came back/.test(await p.text()), "its end brings the finding back", (await p.text()).slice(0, 400));
    ok(await total(p, "verdict=exposed&state=open") === exposed, "the number is the one from before");
    await p.go(`/findings/${state.accepted}`); await p.view("finding-after-exception");
    ok(/ended|Ended|over/.test(await p.text("#talk")), "its history tells it", await p.text("#talk"));
    // One that stays, for the report about accepted risks.
    await p.go(`/exceptions/new?finding=${state.accepted}`);
    await p.fill({ why: "Replaced in the first week of January. Reached over the jump host only.", until: day(20) });
    await send(p);
  },

  async bulk({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go(`/findings?group=none&verdict=exposed&state=open`);
    const boxes = p.tab.locator("main tbody input[data-item]");
    for (const i of [0, 1, 2]) await boxes.nth(i).check();
    ok(/^3 findings on 3 machines selected/.test(await p.tab.locator("[data-count]").innerText()), "the bar counts the selection", await p.tab.locator("[data-count]").innerText());
    await p.shot("selection");
    await p.click("main .bulk button[value=owner]");
    await p.view("bulk-owner");
    await p.fill({ owner: "Night shift" });
    await send(p);
    ok(/3 findings belong to Night shift now/.test(await p.text()), "they have an owner", (await p.text()).slice(0, 300));
    ok(await total(p, "owner=Night+shift&state=open") === 3, "the filter finds them");
    // Everything that matches a filter, more than one page of it.
    await p.go("/findings?q=openssl&state=open&verdict=exposed_by_version");
    const n = await shown(p);
    await p.tab.locator("main input[data-item]").first().check();
    await p.click("main .bulk a[href*='/findings/selection']");
    await p.view("bulk-all");
    ok((await p.text()).includes(n.toLocaleString("en")), `the page names all ${n}`, (await p.text()).slice(0, 500));
  },

  async filter({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    const query = "tag=berlin&verdict=exposed&state=open", n = await total(p, query);
    await p.go(`/findings/save-filter?${query}`);
    await p.view("filter-save");
    await p.fill({ name: "Berlin, exposed" });
    for (const box of await p.tab.locator("main form input[type=radio], main form input[type=checkbox]").all()) if (/^(?:all|shared|everybody)$|pin/i.test((await box.getAttribute("value") || "") + " " + (await box.getAttribute("name"))) || /everybody|navigation/i.test(await box.evaluate((e) => e.closest("label")?.innerText || ""))) await box.check();
    await p.press("Save the view");
    await p.view("filter-saved");
    await p.go("/findings");
    const link = p.tab.locator(".facets a:has-text('Berlin, exposed')").first();
    ok(number(await link.locator(".num").innerText(), /([\d,]+)/) === n, "it stands beside the list with its number", [await link.innerText(), n]);
    await p.click(".facets a:has-text('Berlin, exposed')");
    ok(await shown(p) === n, "and leads to these findings");
    // On a large screen it is in the navigation too.
    await p.tab.setViewportSize({ width: 1760, height: 1000 });
    await p.go("/machines"); await p.view("wide-pinned", { full: false });
    ok(await p.tab.locator("nav a:visible:has-text('Berlin, exposed')").count() > 0, "a pinned view is in the navigation of a large screen");
    await p.tab.setViewportSize({ width: 1440, height: 900 });
    const viewer = await signedIn(person, state, "l.costa");
    await viewer.go("/findings");
    ok((await viewer.text()).includes("Berlin, exposed"), "everybody sees a shared filter", (await viewer.text()).slice(0, 300));
    await viewer.view("viewer-findings");
    ok(await viewer.tab.locator("main tbody input[data-item]").count() === 0, "a viewer has nothing to select");
  },

  async search({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go("/machines");
    await p.tab.keyboard.press("/");
    await p.tab.keyboard.type(CVE.toLowerCase());
    await Promise.all([p.tab.waitForNavigation(), p.tab.keyboard.press("Enter")]);
    await p.look();
    await p.shot("search-cve", { full: true });
    ok(/Yes, CVE-2024-6387 is on your machines/.test(await p.text()), "a CVE has a plain answer", (await p.text()).slice(0, 300));
    for (const [q, want] of [["web-0", /web-01/], [`${NET}.23`, /db-replica-01/], ["openssl", /openssl/], ["CVE-2026-999999", /has no detection for/], ["Web team", /web-01/], ["attack data", /Attack data/], ["Install openssh", /./], ["nothing-has-this-name", /[Nn]othing|No /]]) {
      await p.go(`/search?q=${encodeURIComponent(q)}`);
      await p.view("search-" + q.replace(/\W+/g, "-"));
      ok(want.test(await p.text()), `the search for ${q}`, (await p.text()).slice(0, 300));
    }
  },

  async "due-dates"({ person, state, ok }) {
    const p = await signedIn(person, state, "m.okafor");
    await p.go("/settings/due-dates");
    await p.press("Show what it changes");
    await p.view("due-dates-preview");
    await p.press("Switch the due dates on");
    if (await p.tab.locator("main input[type=password]").count()) { await p.tab.locator("main input[type=password]").first().fill(state.passwords[p.name]); await p.click("main .btn-main"); }
    ok(/Version 1 is in force|in force/.test(await p.text()), "the due dates are on", (await p.text()).slice(0, 400));
    await p.view("due-dates-on");
    await p.go("/findings?verdict=exposed&group=none"); await p.view("findings-with-due-dates");
    ok(/\d+ (?:Dec|Jan)/.test(await p.text("main table")), "an exposed finding has a date", (await p.text("main table")).slice(0, 400));
    for (const view of ["management", "programme", "work"]) { await p.go("/?view=" + view); await p.view("start-with-due-dates-" + view); }
  },

  async exports({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    const rows = {};
    for (const [at, name] of [["/findings?state=open&group=none", "findings"], ["/fixes", "fixes"], ["/machines", "machines"], ["/findings/closed", "closed"]]) {
      await p.go(at);
      const counted = await shown(p);
      for (const format of ["CSV", "XLSX", "JSON"]) {
        await p.go(at, { look: false });
        await p.tab.locator("main summary:has-text('Export')").click();
        const file = await p.download(`main .menu a:text-is("${format}"), main .menu button:text-is("${format}")`);
        const size = fs.statSync(file).size;
        if (format === "CSV") rows[name] = records(fs.readFileSync(file, "utf8")) - 1;
        if (format === "JSON") JSON.parse(fs.readFileSync(file, "utf8"));
        ok(size > 100, `${name} as ${format}`, size);
      }
      ok(rows[name] === counted, `the file of ${name} has what the page counts`, [rows[name], counted]);
    }
    void lab;
  },

  async drawer({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go("/findings?verdict=exposed&group=none");
    await p.tab.check("[data-beside]");
    const rows = p.tab.locator("main a[data-open]");
    ok(await rows.count() > 2, "the list has its findings", await rows.count());
    await rows.nth(2).click();
    await p.tab.locator(".drawer h2").first().waitFor();
    const row = await rows.nth(2).evaluate((e) => e.closest("tr").innerText), first = await p.text(".drawer");
    ok(row.split(/\s+/).some((w) => w.length > 4 && first.includes(w)), "the finding opens beside its list", [row, first.slice(0, 300)]);
    await p.shot("drawer");
    await p.tab.click("[data-down]");
    await p.tab.waitForFunction((was) => document.querySelector(".drawer")?.innerText !== was, first);
    await p.tab.keyboard.press("Escape");
    ok(await p.tab.locator(".drawer").count() === 0, "and closes with the keyboard");
    await p.tab.uncheck("[data-beside]");
  },
};

/* Records of a CSV file: a field in quotes can have line breaks. */
const records = (text) => { let n = 0, quoted = false; for (const c of text) { if (c === '"') quoted = !quoted; else if (c === "\n" && !quoted) n++; } return n; };

module.exports = steps;
Object.defineProperty(module.exports, "help", { enumerable: false, value: { day, number, shown, total, records, send } });
