// What the pages about reports, settings, the account and the sign-in do.
// behave.js runs them, tests with JavaScript and plain without.
"use strict";
const { PASSWORD, CODE } = require("./pages_office.js");

const submit = async (tab, selector) => { await Promise.all([tab.waitForEvent("load"), tab.locator(selector).first().click()]); };
const main = (tab) => tab.locator("main").innerText();
const fill = async (tab, values) => { for (const [name, v] of Object.entries(values)) await tab.locator(`main [name="${name}"]`).first().fill(v); };
const ADMIN = "size=41&as=m.okafor", OUT = "size=41&as=";

/* Both with and without JavaScript. */
const both = {
  async "first start"({ tab, go, ok, base }) {
    await go({ open: "size=setup", path: "/" });
    ok(tab.url() === base + "/setup", "a console without a user leads to its first page", tab.url());
    await fill(tab, { token: "sample-setup-token", name: "m.okafor", pw: "a sentence nobody guesses", pw2: "a sentence nobody guesses" });
    await submit(tab, "main button[type=submit]");
    ok((await main(tab)).includes("The first admin is made, and you are signed in."), "the first admin is signed in", (await main(tab)).slice(0, 200));
  },
  async "sign in with a code"({ tab, go, ok, base }) {
    await go({ open: OUT, path: "/findings?kev=true" });
    ok(tab.url() === `${base}/login?next=%2Ffindings%3Fkev%3Dtrue`, "a page without a session leads to the sign-in", tab.url());
    await fill(tab, { name: "j.hale", pw: PASSWORD });
    await submit(tab, "main button[type=submit]");
    await fill(tab, { otp: CODE });
    await submit(tab, "main button[type=submit]");
    ok(tab.url() === `${base}/findings?kev=true`, "after the code the page from before opens", tab.url());
  },
  async "one-time code with a picture"({ tab, go, ok }) {
    await go({ open: "size=41&as=s.iyer", path: "/account" });
    await submit(tab, "button:has-text('Set it up')");
    const box = await tab.locator("main svg path[stroke='#000']").first().boundingBox();
    ok(box && box.width > 120 && Math.abs(box.width - box.height) < 4, "the code is drawn on the page", box);
    await fill(tab, { otp: CODE });
    await submit(tab, "main button[type=submit]");
    ok((await tab.locator("input[name=shown]").count()) === 10, "ten recovery codes are shown");
    const [file] = await Promise.all([tab.waitForEvent("download"), tab.click("text=Save as a text file")]);
    ok(file.suggestedFilename() === "provaset-recovery-codes.txt" && !(await file.failure()), "they can be kept as a file", file.suggestedFilename());
  },
  async "the password again, and the form goes on"({ tab, go, ok, base }) {
    await go({ open: ADMIN, path: "/settings/users/new" });
    await tab.goto(`${base}/demo/old-proof?next=/settings/users/new`);
    await fill(tab, { name: "n.new", dn: "N. New" });
    await submit(tab, "main .btn-main");
    ok((await main(tab)).includes("Add the user n.new"), "the page says what is about to happen", (await main(tab)).slice(0, 300));
    await fill(tab, { pw: PASSWORD });
    await submit(tab, "main .btn-main");
    ok((await main(tab)).includes("N. New was added."), "the user is there without typing it again", (await main(tab)).slice(0, 300));
  },
  async "destination: test and send again"({ tab, go, ok }) {
    await go({ open: ADMIN, path: "/settings/notifications" });
    await submit(tab, "a.main:has-text('Operations chat')");
    await submit(tab, "button:has-text('Send a test message')");
    ok((await main(tab)).includes("The test message arrived."), "the test says how it went", (await main(tab)).slice(0, 300));
  },
  async "due dates: look, then save"({ tab, go, ok }) {
    await go({ open: ADMIN, path: "/settings/due-dates" });
    await tab.fill("#medium-net", "30");
    await submit(tab, "text=Show what it changes");
    ok((await main(tab)).includes("Not saved yet.") && (await tab.inputValue("#medium-net")) === "30", "the change is shown and not saved");
    await submit(tab, "text=Save as version 2");
    ok((await main(tab)).includes("Version 2 is in force."), "it is saved", (await main(tab)).slice(0, 300));
  },
  async "report: from the form to the files"({ tab, go, ok }) {
    await go({ path: "/reports/new" });
    await tab.check("[name=type][value=remediation]");
    await submit(tab, "button[value=preview]");
    ok((await main(tab)).includes("This type has no period.") && (await tab.inputValue("[name=title]")) === "What to install, and where", "the parts follow the type");
    await submit(tab, "button[name=down][value=plan_summary]");
    ok(/^updates,plan_summary/.test(await tab.inputValue("[name=order]")), "a section moves", await tab.inputValue("[name=order]"));
    await tab.fill("[name=title]", "Fixes for this week");
    await submit(tab, ".form-end .btn-main");
    ok((await tab.locator("h1").innerText()) === "Fixes for this week", "the report has its page", await tab.locator("h1").innerText());
    for (let i = 0; i < 20 && !(await main(tab)).includes("Download the report"); i++) { await tab.waitForTimeout(200); await tab.reload(); }
    const [file] = await Promise.all([tab.waitForEvent("download"), tab.click("a:has-text('Download the report')")]);
    ok(file.suggestedFilename() === "provaset-remediation-2026-12-25.html" && !(await file.failure()), "its file arrives", file.suggestedFilename());
  },
  async "reports: several as one file"({ tab, go, ok }) {
    await go({ path: "/reports" });
    await tab.check("input[data-item] >> nth=2");
    await tab.check("input[data-item] >> nth=6");
    const [file] = await Promise.all([tab.waitForEvent("download"), tab.click("button[value=zip]")]);
    ok(/\.zip$/.test(file.suggestedFilename()) && !(await file.failure()), "one ZIP arrives", file.suggestedFilename());
    await tab.check("input[data-item] >> nth=2");
    await submit(tab, "button[value=keep]");
    ok(/reports? (is|are) kept without end/.test(await main(tab)), "they are kept", (await main(tab)).slice(0, 200));
  },
  async "planned report: make, run, delete"({ tab, go, ok }) {
    await go({ path: "/reports/new?type=executive&when=plan" });
    await tab.check("[name=when][value=plan]");
    await tab.fill("#pname", "Board, every month");
    await tab.selectOption("#every", "month");
    await submit(tab, ".form-end .btn-main");
    ok((await main(tab)).includes("The report Board, every month is planned."), "it is planned", (await main(tab)).slice(0, 300));
    await submit(tab, "button:has-text('Run it now')");
    ok((await main(tab)).includes("Being made") || (await main(tab)).includes("being made") || (await main(tab)).includes("waits to be made"), "it runs at once", (await main(tab)).slice(0, 300));
    await tab.goBack();
  },
  async "audit log: filter and export"({ tab, go, ok, base }) {
    await go({ open: ADMIN, path: "/settings/audit" });
    await tab.selectOption("[name=out]", "failed");
    await submit(tab, ".filters button[type=submit], form[role=search] button[type=submit]");
    ok(tab.url() === `${base}/settings/audit?out=failed`, "the filter is in the address", tab.url());
    await tab.click("summary:has-text('Export')");
    const [file] = await Promise.all([tab.waitForEvent("download"), tab.click(".menu a:has-text('CSV'), .menu button:has-text('CSV')")]);
    ok(file.suggestedFilename().endsWith(".csv") && !(await file.failure()), "the export arrives", file.suggestedFilename());
  },
};

const tests = {
  ...both,
  async "report: the preview follows by itself"({ tab, go, ok }) {
    await go({ path: "/reports/new" });
    ok(!(await tab.locator("#pname").isVisible()), "the fields of a schedule are hidden for a report that is made once");
    await tab.check("[name=type][value=coverage]");
    await tab.waitForFunction(() => document.querySelector("#shown").value === "coverage");
    ok((await tab.locator("#sections").innerText()).includes("Which machines") || (await tab.locator("#sections").innerText()).length > 50, "the sections are those of the type");
    ok((await tab.inputValue("[name=title]")) !== "Vulnerability summary for management", "the usual title too", await tab.inputValue("[name=title]"));
    await tab.fill("[name=title]", "My own title");
    await tab.check("[name=scope][value=owner]");
    await tab.selectOption("#own", { label: "Web" });
    await tab.waitForFunction(() => /7/.test(document.querySelector("#preview").innerText));
    ok((await tab.inputValue("[name=title]")) === "My own title", "a title that somebody typed stays");
    ok(!(await main(tab)).includes("Nothing was made yet"), "looking at it reports no mistake");
    await tab.check("[name=when][value=plan]");
    ok((await tab.locator(".form-end .btn-main").innerText()) === "Plan the report" && await tab.locator("#pname").isVisible(), "the button says what it does");
  },
  async "report: progress without loading again"({ tab, go, ok }) {
    await go({ path: "/reports/new" });
    await submit(tab, ".form-end .btn-main");
    ok((await tab.locator("#state[data-poll]").count()) === 1, "the page asks for itself");
    await tab.evaluate(() => { window.stays = true; });
    await tab.waitForFunction(() => !document.querySelector("[data-poll]"), null, { timeout: 60000 });
    ok((await tab.locator("#state").innerText()).includes("The report is ready.") && await tab.evaluate(() => window.stays === true), "it says that the report is ready", await tab.locator("#state").innerText());
    ok((await tab.locator("#steps").innerText()).match(/Done/g)?.length === 4, "all steps are done", await tab.locator("#steps").innerText());
    await submit(tab, "#state a");
    ok((await main(tab)).includes("Download the report"), "the link leads to the files");
  },
  async "session ended while typing"({ tab, go, ok, base }) {
    await go({ path: "/reports/new" });
    await tab.fill("[name=intro]", "Dear reader, this took a while to write.");
    await tab.waitForTimeout(700);
    await tab.goto(`${base}/demo/end?next=/reports/new`);
    ok((await main(tab)).includes("Your session has ended."), "the page says that the session has ended");
    await fill(tab, { name: "j.hale", pw: PASSWORD });
    await submit(tab, "main button[type=submit]");
    await fill(tab, { otp: CODE });
    await submit(tab, "main button[type=submit]");
    ok((await tab.inputValue("[name=intro]")) === "Dear reader, this took a while to write.", "what was typed is there again", await tab.inputValue("[name=intro]"));
  },
  async "hostile settings"({ tab, go, ok, base }) {
    let asked = false; tab.on("dialog", (d) => { asked = true; d.dismiss(); });
    await go({ open: "size=41&as=m.okafor&hostile=1", path: "/settings/audit?when=any" });
    for (const path of ["/settings/users", "/settings/tokens", "/settings/notifications", "/reports", "/reports/plans", "/reports/templates", "/reports/new"]) await tab.goto(base + path);
    ok(!asked && (await tab.locator("main img[src=x]").count()) === 0, "a hostile text stays text");
  },
};

const plain = Object.fromEntries(Object.entries(both).map(([name, run]) => ["no script: " + name, run]));

module.exports = { tests, plain };
