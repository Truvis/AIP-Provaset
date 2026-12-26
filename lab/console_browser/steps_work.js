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
const total = async (p, query) => { await p.go(`/findings?group=none&${query}`, { look: false }); return number(await p.text(), /(?:^|\n)(?:More than )?([\d,]+) findings?\b/); };

const steps = {
  async exception({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    const exposed = await total(p, "verdict=exposed&state=open");
    await p.go(`/findings?group=none&detection=${CVE}&q=bastion-02&state=open`);
    await p.click("main tbody th.n a");
    state.accepted = last(p.tab.url());
    await p.follow("Accept risk or false alarm");
    await p.press("Make the exception");
    ok(p.answer.status() === 400, "an exception needs a reason and an end", p.answer.status());
    await p.view("exception-refused");
    await p.fill({ why: "The machine is only reached over the jump host until the move in January.", until: day(26), ticket: "https://tickets.example.com/browse/OPS-1204" });
    await p.press("Make the exception");
    await p.shot("exception-made", { full: true });
    ok(/Accepted until/.test(await p.text()), "the risk is accepted", (await p.text()).slice(0, 500));
    ok(await total(p, "verdict=exposed&state=open") === exposed - 1, "one finding less is open");
    await p.go("/exceptions"); await p.view("exceptions");
    await p.click("main tbody th.n a"); await p.view("exception");
    await p.click("form[action='/exceptions/revoke'] button[type=submit]");
    ok(/is back in the open list|came back/.test(await p.text()), "its end brings the finding back", (await p.text()).slice(0, 400));
    ok(await total(p, "verdict=exposed&state=open") === exposed, "the number is the one from before");
    await p.go(`/findings/${state.accepted}`); await p.view("finding-after-exception");
    ok(/ended|Ended/.test(await p.text("#history")), "its history tells it", await p.text("#history"));
    // One that stays, for the report about accepted risks.
    await p.go(`/exceptions/new?finding=${state.accepted}`);
    await p.fill({ why: "Replaced in the first week of January. Reached over the jump host only.", until: day(20) });
    await p.press("Make the exception");
  },

  async bulk({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go(`/findings?group=none&verdict=exposed&state=open`);
    const boxes = p.tab.locator("main tbody input[data-item]");
    for (const i of [0, 1, 2]) await boxes.nth(i).check();
    ok(/^3 findings on 3 machines selected/.test(await p.tab.locator("[data-count]").innerText()), "the bar counts the selection", await p.tab.locator("[data-count]").innerText());
    await p.shot("selection");
    await p.press("Set owner");
    await p.fill({ owner: "Night shift" });
    await p.view("bulk-owner");
    await p.click("main form button[type=submit]");
    ok(/3 findings belong to Night shift now/.test(await p.text()), "they have an owner", (await p.text()).slice(0, 300));
    ok(await total(p, "owner=Night+shift&state=open") === 3, "the filter finds them");
    // Everything that matches a filter, more than one page of it.
    await p.go("/findings?q=openssl&state=open&verdict=exposed_by_version");
    const n = number(await p.text(), /(?:^|\n)([\d,]+) findings?\b/);
    await p.tab.locator("main input[data-item]").first().check();
    await p.click("main .bulk a:has-text('that match the filter')");
    await p.view("bulk-all");
    ok((await p.text()).includes(n.toLocaleString("en")), `the page names all ${n}`, (await p.text()).slice(0, 500));
  },

  async filter({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    const query = "tag=berlin&verdict=exposed&state=open", n = await total(p, query);
    await p.go(`/findings/save-filter?${query}`);
    await p.view("filter-save");
    await p.fill({ name: "Berlin, exposed" });
    for (const box of await p.tab.locator("main form.confirm input[type=radio], main form.confirm input[type=checkbox]").all()) if (/all|shared|overview/i.test((await box.getAttribute("value") || "") + (await box.getAttribute("name")))) await box.check();
    await p.press("Save the filter");
    await p.go("/findings");
    const link = p.tab.locator("main a:has-text('Berlin, exposed')").first();
    ok(number(await link.innerText(), /([\d,]+)/) === n, "it stands above the list with its number", [await link.innerText(), n]);
    await p.click("main a:has-text('Berlin, exposed')");
    ok(number(await p.text(), /(?:^|\n)([\d,]+) findings?\b/) === n, "and leads to these findings");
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
    for (const [q, want] of [["web-0", /web-01/], [`${NET}.23`, /db-replica-01/], ["openssl", /openssl/], ["CVE-2026-999999", /has no detection for/], ["Night shift", /./], ["nothing-has-this-name", /[Nn]othing|No /]]) {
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
    ok(/24 Jan|Jan/.test(await p.text("main table")), "an exposed finding has a date", (await p.text("main table")).slice(0, 400));
    await p.go("/"); await p.view("overview-with-due-dates");
  },

  async exports({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    const rows = {};
    for (const [at, name] of [["/findings?state=open&group=none", "findings"], ["/fixes", "fixes"], ["/machines", "machines"], ["/findings/closed", "closed"]]) {
      await p.go(at);
      const shown = number(await p.text(), /(?:^|\n)([\d,]+) (?:findings?|updates?|machines?)\b/);
      for (const format of ["CSV", "XLSX", "JSON"]) {
        await p.go(at, { look: false });
        await p.tab.locator("main summary:has-text('Export')").click();
        const file = await p.download(`main .menu a:text-is("${format}"), main .menu button:text-is("${format}")`);
        const size = fs.statSync(file).size;
        if (format === "CSV") rows[name] = records(fs.readFileSync(file, "utf8")) - 1;
        if (format === "JSON") JSON.parse(fs.readFileSync(file, "utf8"));
        ok(size > 100, `${name} as ${format}`, size);
      }
      ok(rows[name] === shown, `the file of ${name} has what the page counts`, [rows[name], shown]);
    }
    void lab;
  },

  async panel({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go("/findings?verdict=exposed&group=detection&panel=1");
    const rows = p.tab.locator("main a[data-open]");
    ok(await rows.count() > 2, "the list stands beside the finding", await rows.count());
    await rows.nth(2).click();
    const name = (await rows.nth(2).innerText()).trim();
    await p.tab.locator("[data-panel-body]", { hasText: name }).waitFor();
    await p.shot("findings-panel");
  },
};

/* Records of a CSV file: a field in quotes can have line breaks. */
const records = (text) => { let n = 0, quoted = false; for (const c of text) { if (c === '"') quoted = !quoted; else if (c === "\n" && !quoted) n++; } return n; };

module.exports = steps;
Object.defineProperty(module.exports, "help", { enumerable: false, value: { day, number, total, records } });
