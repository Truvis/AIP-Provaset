#!/usr/bin/env node
// What the pages do, with and without JavaScript. Every test gets an estate of
// its own. "node behave.js selection panel" runs only these two.
"use strict";
const { playwright, startConsole, open } = require("./browser.js");
const { listen } = require("./checks.js");
const { finding, submit, fill, reportFixed, LONG } = require("./pages.js");
const work = require("./behave_work.js");
const office = require("./behave_office.js");
const access = require("./behave_access.js");
const keys = require("./behave_keys.js");
const settings = require("./behave_settings.js");
const logs = require("./behave_logs.js");

const wait = (tab, ms) => tab.waitForTimeout(ms);
const main = (tab) => tab.locator("main").innerText();

const tests = {
  async selection({ tab, go, ok }) {
    await go({ path: "/findings" });
    ok(!(await tab.locator(".bulk").isVisible()), "the bar is hidden while nothing is selected");
    const rows = await tab.locator("table:has(input[data-all])").first().locator("tbody input[data-item]").count();
    await tab.locator("input[data-all]").first().check();
    ok(rows > 1 && (await tab.locator("[data-count]").innerText()).startsWith(`${rows} findings on `), "the box of a table takes its rows", await tab.locator("[data-count]").innerText());
    await tab.locator("tbody input[data-item]").first().uncheck();
    ok(await tab.locator("input[data-all]").first().evaluate((e) => e.indeterminate), "the box at the top is in between");
    await tab.locator("input[data-all]").first().check();
    await tab.locator("input[data-all]").first().uncheck();
    ok(!(await tab.locator(".bulk").isVisible()), "the box empties the selection again");
    await tab.locator("tbody input[data-item]").nth(0).check();
    await submit(tab, "button[name=do][value=owner]");
    await fill(tab, { owner: "Night shift" });
    await submit(tab, "main form button[type=submit]");
    ok((await main(tab)).includes("1 finding belongs to Night shift now."), "the owner is set and the page says so");
    await tab.reload();
    ok(!(await main(tab)).includes("Night shift now."), "the message is shown once");
  },
  async "closed groups"({ tab, go, ok, base }) {
    await go({ open: "size=500&as=j.hale", path: "/findings" });
    await tab.locator("details.grp details.upd:not([open]) > summary").first().click();
    const group = tab.locator("details.upd[open]").nth(1);
    const closed = group.locator("input[name=group]"), n = Number(await closed.getAttribute("data-n"));
    await closed.check();
    const said = await tab.locator("[data-count]").innerText();
    ok(said === `${n.toLocaleString("en")} findings selected`, "a closed group counts all of its findings and no machines", said);
    await Promise.all([tab.waitForEvent("load"), group.locator(".in-f a").first().click()]);
    ok(tab.url().includes("fix=") && tab.url().startsWith(base) && (await main(tab)).includes(`${n.toLocaleString("en")} findings`), "all of a group have an address of their own", tab.url());
  },
  async drawer({ tab, go, ok, base }) {
    await go({ path: "/findings?group=none&detection=CVE-2024-6387" });
    const row = tab.locator("a[data-open]", { hasText: "bastion-02" }).first(), address = tab.url();
    await tab.check("[data-beside]");
    let loads = 0; tab.on("load", () => loads++);
    await row.click();
    await tab.locator(".drawer h2").first().waitFor();
    ok(loads === 0 && tab.url() === address, "a finding opens beside its list");
    ok((await tab.locator(".drawer").innerText()).includes("bastion-02") && (await tab.locator(".drawer [data-full]").getAttribute("href")).includes("/findings/"), "it is that finding, with a way to its page");
    ok(await row.evaluate((e) => e.closest("tr").classList.contains("here")), "its row is marked");
    ok(await tab.evaluate(() => document.activeElement.hasAttribute("data-close")), "the focus is in the drawer");
    ok((await tab.locator(".drawer h1").count()) === 0, "it has no second heading of the first level");
    const ids = await tab.evaluate(() => { const l = [...document.querySelectorAll("[id]")].map((e) => e.id); return l.filter((x, i) => l.indexOf(x) !== i); });
    ok(!ids.length, "no id is there twice", ids);
    const icons = await tab.evaluate(() => [...document.querySelectorAll(".drawer use")].filter((u) => !document.querySelector(u.getAttribute("href"))).length);
    ok(icons === 0, "every icon of it has its drawing", icons);
    const first = await tab.locator(".drawer").innerText();
    await tab.click("[data-down]");
    await tab.waitForFunction((was) => document.querySelector(".drawer")?.innerText !== was, first);
    ok(true, "the next finding comes into it");
    await tab.keyboard.press("Escape");
    ok((await tab.locator(".drawer").count()) === 0 && await tab.evaluate(() => document.activeElement.hasAttribute("data-open")), "Escape closes it and gives the focus back");
    await tab.reload();
    ok(await tab.isChecked("[data-beside]"), "the browser keeps the choice");
    await tab.uncheck("[data-beside]");
    await submit(tab, "a[data-open] >> nth=0");
    ok(tab.url().startsWith(base + "/findings/"), "without it the page of the finding opens");
  },
  async neighbours({ tab, go, ok }) {
    await go({ path: "/findings?group=none&verdict=exposed&state=open" });
    await submit(tab, "tbody tr:nth-child(2) th.n a");
    ok((await tab.locator(".crumb").first().innerText()).includes("2 of 16"), "a finding knows its place in the list", await tab.locator(".crumb").first().innerText());
    const [before] = [tab.url()];
    await Promise.all([tab.waitForEvent("load"), tab.keyboard.press("]")]);
    ok((await tab.locator(".crumb").first().innerText()).includes("3 of 16") && tab.url() !== before, "] goes to the next one");
    await Promise.all([tab.waitForEvent("load"), tab.keyboard.press("[")]);
    ok(tab.url() === before, "[ goes back");
    await tab.goto(tab.url().replace("group=none", "group=machine"));
    ok(/\d+ of \d+/.test(await tab.locator(".crumb").first().innerText()), "in a list with groups it stands in its group");
    await submit(tab, ".crumb a");
    ok(tab.url().includes("verdict=exposed"), "the list still has its filter", tab.url());
  },
  async "check again"({ tab, go, ok, base }) {
    await go({ open: "size=41&as=j.hale&pace=1500ms" });
    await finding("CVE-2024-6387", LONG)(tab, base);
    await reportFixed(tab);
    ok((await main(tab)).includes("Reported fixed"), "the work state is there");
    ok((await main(tab)).includes("Every link holds."), "a report changes no verdict");
    await submit(tab, "form[action$='/check'] button");
    ok((await main(tab)).includes("is being checked now"), "the page says that the machine is being checked", (await main(tab)).slice(0, 200));
    let loads = 0; tab.on("load", () => loads++);
    await tab.locator("text=A scan read the fixed version").first().waitFor({ timeout: 20000 });
    ok(loads === 0, "the result comes into the page without a new page");
    ok((await main(tab)).includes("Before, 25 December, 05:12 UTC"), "it shows before and after");
    const asking = await tab.locator("[data-poll]").evaluateAll((l) => l.map((e) => e.outerHTML.slice(0, 200)));
    ok(!asking.length, "the page stops asking", asking);
  },
  async "forms are kept"({ tab, go, ok, base }) {
    await go({});
    await finding("CVE-2024-6387", LONG)(tab, base);
    const address = tab.url();
    await tab.click("#change summary");
    await fill(tab, { note: "half a sentence", owner: "Night shift" });
    await tab.goto(base + "/demo/end?next=" + encodeURIComponent(new URL(address).pathname));
    ok(!(await tab.locator("body").getAttribute("data-user")), "the session has ended");
    await tab.goto(base + "/demo/as?user=j.hale&next=" + encodeURIComponent(new URL(address).pathname));
    ok((await tab.locator("[name=note]").inputValue()) === "half a sentence" && (await tab.locator("[name=owner]").inputValue()) === "Night shift", "what was typed is back");
    ok(await tab.locator("text=What you had typed before the session ended is back.").isVisible(), "the page says so, and that nothing was sent");
    await tab.click("text=Take it out again");
    ok((await tab.locator("[name=note]").inputValue()) !== "half a sentence", "it can be taken out");
    // What somebody else has changed meanwhile is not taken back.
    await fill(tab, { note: "after the break" });
    await tab.goto(base + "/demo/end?next=/");
    const context = await tab.context().browser().newContext(), other = await context.newPage();
    await context.addCookies(await tab.context().cookies()); // the same estate
    await other.goto(base + "/demo/as?user=m.okafor&next=" + encodeURIComponent(new URL(address).pathname));
    await other.click("#change summary");
    await fill(other, { note: "of somebody else", owner: "Data" });
    await submit(other, "#change button.main[type=submit], #change button[type=submit] >> nth=0");
    await context.close();
    await tab.goto(base + "/demo/as?user=j.hale&next=" + encodeURIComponent(new URL(address).pathname));
    await submit(tab, "#change button[type=submit] >> nth=0");
    ok((await main(tab)).includes("Somebody else has changed the note since this page was opened"), "both have changed the note, so it is asked", (await main(tab)).slice(0, 400));
    ok((await tab.locator("[name=owner]").inputValue()) === "Data", "the owner that somebody else has set stays", await tab.locator("[name=owner]").inputValue());
    // Somebody else at the same browser gets nothing of it.
    await fill(tab, { note: "private" });
    await tab.goto(base + "/demo/end?next=/");
    await tab.goto(base + "/demo/as?user=m.okafor&next=" + encodeURIComponent(new URL(address).pathname));
    ok((await tab.locator("[name=note]").inputValue()) !== "private" && !(await tab.evaluate(() => JSON.stringify(sessionStorage))).includes("private"), "another person does not get it");
  },
  async "refused forms"({ tab, go, ok, base }) {
    await go({ path: "/findings/save-filter?owner=Data" });
    await submit(tab, "main form button[type=submit]");
    ok(await tab.evaluate(() => document.activeElement.hasAttribute("data-focus")), "the reader stands on the summary");
    await tab.click(".flash.stop a");
    ok(await tab.evaluate(() => document.activeElement.name === "name"), "a link in the summary leads into the field");
    ok((await tab.title()).startsWith("Error: "), "the title says that something is wrong", await tab.title());
    await fill(tab, { name: "Data" });
    await submit(tab, "main form button[type=submit]");
    ok(tab.url() === base + "/findings?owner=Data" && (await main(tab)).includes("The view Data is saved."), "the saved filter opens", tab.url());
  },
  async filters({ tab, go, ok, base }) {
    await go({ path: "/findings" });
    await submit(tab, ".facets a:has-text('Used in attacks')");
    ok(tab.url() === base + "/findings?attacks=exploited", "the address has only what was set", tab.url());
    await submit(tab, "a.tok");
    await tab.click(".facets summary:has-text('Priority, owner, tag')");
    await tab.selectOption("select[name=priority]", "high");
    await submit(tab, ".facets button[type=submit]");
    ok(tab.url() === base + "/findings?priority=high", "the form adds nothing that is empty", tab.url());
    await submit(tab, "a.tok");
    ok(tab.url() === base + "/findings", "a filter can be taken off", tab.url());
    await tab.keyboard.press("/");
    ok(await tab.evaluate(() => document.activeElement.id === "find"), "/ goes to the search");
  },
  async theme({ tab, go, ok }) {
    await go({ path: "/" });
    const back = () => tab.evaluate(() => getComputedStyle(document.body).backgroundColor);
    const light = await back();
    await tab.locator(".look summary").click();
    await Promise.all([tab.waitForResponse((r) => r.url().endsWith("/account/appearance") && r.status() === 204), tab.check(".look input[value=dark]")]);
    const dark = await back();
    ok(light !== dark, "the choice shows at once", [light, dark]);
    await tab.reload();
    ok((await tab.evaluate(() => document.documentElement.dataset.theme)) === "dark" && (await back()) === dark, "the account keeps it", await back());
    // The server has written it: the page is dark before a script runs, and in another browser too.
    ok(/<html[^>]*data-theme="dark"/.test(await (await tab.request.get(tab.url())).text()), "the server writes it into the page");
  },
  async "look before the sign-in"({ tab, go, ok, base }) {
    await go({ open: "size=41", path: "/login" });
    await tab.locator(".look summary").click();
    await tab.check(".look input[value=spruce]");
    await tab.reload();
    ok((await tab.evaluate(() => document.documentElement.dataset.palette)) === "spruce", "this browser keeps it");
    ok(/<html[^>]*data-palette="spruce"/.test(await (await tab.request.get(base + "/login")).text()), "and the server writes it");
  },
  async copy({ tab, go, ok, base }) {
    await go({});
    await finding("CVE-2024-6387", LONG)(tab, base);
    await tab.locator("[data-copy]").first().click();
    const got = await tab.evaluate(() => navigator.clipboard.readText());
    ok(/^sudo apt-get update && sudo apt-get install --only-upgrade [a-z -]+$/.test(got), "the command is copied as it stands", got);
  },
  async trend({ tab, go, ok }) {
    await go({ path: "/?view=management" });
    const plot = tab.locator(".chart .plot").first(), box = await plot.boundingBox();
    await plot.scrollIntoViewIfNeeded();
    const now = await plot.boundingBox();
    await tab.mouse.move(now.x + box.width - 3, now.y + 60);
    ok((await tab.locator("#tip").innerText()).includes("25 Dec"), "a day says its number", await tab.locator("#tip").innerText());
    await tab.locator("summary", { hasText: "The numbers" }).click();
    ok((await tab.locator(".scroll table tbody tr").count()) >= 5, "a day of each week stands in the table, for the keyboard and a reader");
  },
  async policy({ tab, go, ok, log }) {
    // The rules of the page refuse what an attacker would add, and the harness sees it.
    await go({ path: "/" });
    await tab.evaluate(() => { const s = document.createElement("script"); s.textContent = "window.ran = 1"; document.body.append(s); const i = new Image(); i.src = "https://example.com/x.png"; });
    await wait(tab, 200);
    ok(!(await tab.evaluate(() => window.ran)), "an inline script does not run");
    ok(log.splice(0).filter((l) => /Content Security Policy/i.test(l)).length >= 2, "the harness notices it");
  },
  async "hostile text"({ tab, go, ok, base }) {
    let asked = 0; tab.on("dialog", (d) => { asked++; d.dismiss(); });
    for (const path of ["/", "/findings", "/findings?group=machine", "/findings?group=none", "/findings/save-filter?owner=Data", "/exceptions/new"]) await go({ open: "size=41&as=j.hale&hostile=1", path });
    await finding("CVE-2024-6387", "bastion-02", "state=open")(tab, base);
    await tab.click("#change summary");
    ok(!asked && !(await tab.locator("main img").count()) && !(await tab.locator("a[href^=javascript]").count()), "markup and links from machines are text");
    const over = await tab.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    ok(over <= 0, "it does not make the page wider", over);
  },
  async "small window"({ tab, go, ok }) {
    await tab.setViewportSize({ width: 390, height: 844 });
    await go({ path: "/" });
    ok(!(await tab.locator(".rail").isVisible()) && await tab.locator(".tabbar a", { hasText: "Machines" }).isVisible(), "the navigation is a bar at the bottom");
    await tab.locator(".tabbar summary").click();
    ok(await tab.locator(".tabbar .pop a", { hasText: "Reports" }).isVisible(), "the rest stands behind More");
    ok(await tab.locator(".to-stop").isVisible(), "the stop is there at every width");
  },
};

// The same pages without JavaScript.
const plain = {
  async "no script: every control works"({ tab, go, ok }) {
    for (const path of ["/", "/findings", "/findings?group=none", "/exceptions/new", "/findings/selection"]) {
      await go({ path });
      const dead = await tab.locator("button:visible").evaluateAll((l) => l.filter((b) => !b.form).map((b) => b.outerHTML.slice(0, 90)));
      ok(!dead.length, `${path}: no button without a form is shown`, dead);
      ok(!(await tab.locator(".js-only:visible").count()), `${path}: nothing that needs a script is shown`);
    }
  },
  async "no script: selection"({ tab, go, ok }) {
    await go({ path: "/findings?group=none" });
    ok(await tab.locator(".bulk").isVisible(), "the bar is there");
    await tab.locator("input[name=finding]").nth(0).check();
    await tab.locator("input[name=finding]").nth(1).check();
    await submit(tab, "button[name=do][value=owner]");
    await tab.check("main form input[name=do][value=note]");
    await fill(tab, { note: "seen" });
    await submit(tab, "main form button[type=submit]");
    ok((await main(tab)).includes("2 findings"), "a note is added to two findings", (await main(tab)).slice(0, 120));
  },
  async "no script: groups"({ tab, go, ok }) {
    await go({ path: "/findings?group=machine" });
    await submit(tab, "th.n a >> nth=0");
    ok(tab.url().includes("/findings/"), "a finding opens", tab.url());
    await go({ open: "size=500&as=j.hale", path: "/findings" });
    await tab.locator("details.grp details.upd:not([open]) > summary").first().click();
    await Promise.all([tab.waitForEvent("load"), tab.locator("details.upd[open]").nth(1).locator(".in-f a").first().click()]);
    ok(tab.url().includes("fix="), "a closed group opens", tab.url());
  },
  async "no script: check again"({ tab, go, ok, base }) {
    await go({ open: "size=41&as=j.hale&pace=100ms" });
    await finding("CVE-2024-6387", LONG)(tab, base);
    await tab.click("#change summary");
    await tab.selectOption("[name=work]", "reported_fixed");
    await submit(tab, "#change button[type=submit]");
    await submit(tab, "form[action$='/check'] button");
    await wait(tab, 800);
    await tab.reload();
    ok((await main(tab)).includes("Resolved"), "the result is there after the page is loaded again");
  },
};

(async () => {
  const wanted = process.argv.slice(2);
  const server = await startConsole();
  const browser = await playwright().chromium.launch();
  let bad = 0, n = 0;
  for (const [set, js] of [[{ ...tests, ...work.tests, ...office.tests, ...access.tests, ...keys.tests, ...settings.tests, ...logs.tests }, true], [{ ...plain, ...work.plain, ...office.plain, ...access.plain, ...keys.plain, ...settings.plain, ...logs.plain }, false]]) for (const [name, run] of Object.entries(set)) {
    if (wanted.length && !wanted.some((w) => name.includes(w))) continue;
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, javaScriptEnabled: js, permissions: ["clipboard-read", "clipboard-write"] });
    const tab = await context.newPage(), log = listen(tab, server.base);
    tab.setDefaultTimeout(15000);
    const ok = (good, text, detail = "") => { n++; if (!good) bad++; console.log(`${good ? "ok  " : "FAIL"} ${name}: ${text}${good || detail === "" ? "" : " " + JSON.stringify(detail)}`); };
    try { await run({ tab, base: server.base, log, ok, go: (page) => open(tab, server.base, page) }); } catch (e) { ok(false, e.message.split("\n")[0], e.stack.split("\n").find((l) => l.includes("behave.js"))); }
    const rest = log.filter((l) => !/status of (400|403|404|409|501)|STATUS 501/.test(l));
    if (rest.length) ok(false, "errors in the browser", rest.slice(0, 4));
    await context.close();
  }
  const said = server.said();
  if (said) { bad++; console.log("FAIL the console logged: " + said.slice(0, 600)); }
  await browser.close(); await server.stop();
  console.log(`${n} checks, ${bad} failed`);
  process.exit(bad ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(2); });
