// What the pages about machines, access, keys, discovery, scans and schedules
// do. behave.js runs them, tests with JavaScript and plain without.
"use strict";
const { machine, row, adding, importing, comparing, startAll, printed, HEAD, GOOD, BAD, main } = require("./pages_access.js");

const submit = async (tab, selector) => { await Promise.all([tab.waitForEvent("load"), tab.click(selector)]); };
const text = (tab) => tab.locator("main").innerText();
const count = (tab) => tab.locator("[data-count]").innerText();
const ADMIN = "size=41&as=m.okafor", FAST = "size=41&as=j.hale&pace=5ms";

/* Both with and without JavaScript. */
const both = {
  async "machine: add one, all five steps"({ tab, go, ok, base }) {
    await go({ open: FAST, path: "/machines" });
    await adding("done")(tab, base);
    ok((await text(tab)).includes("db-replica-03 is in the list and checked"), "the machine is there", (await text(tab)).slice(0, 300));
    await submit(tab, "main a:has-text('Add one like it')");
    ok(await tab.inputValue("#mtags") === "database" && await tab.inputValue("#addr") === "", "the next one keeps the tags and not the address");
  },
  async "machine: leave and come back"({ tab, go, ok, base }) {
    await go({ path: "/machines" });
    await adding("identity")(tab, base);
    await submit(tab, "a:has-text('Finish later')");
    await submit(tab, "main a:has-text('db-replica-03')");
    await submit(tab, ".ph .btn.main");
    ok((await text(tab)).includes("Compare it with the machine"), "it goes on at the third step", (await text(tab)).slice(0, 300));
  },
  async "machines: import and compare a list"({ tab, go, ok, base }) {
    await go({ path: "/machines" });
    await importing(HEAD + GOOD + BAD, (t) => submit(t, main("Add 10 machines, leave 5 lines out")))(tab, base);
    ok((await text(tab)).includes("10 machines were added."), "the good lines are stored", (await text(tab)).slice(0, 200));
    const lines = await tab.$$eval("#new tbody tr", (rows) => rows.map((r) => `256 ${r.textContent.match(/SHA256:[A-Za-z0-9+/]{43}/)[0]} ${r.querySelector("th .host").textContent.trim()} (ED25519)`));
    await tab.fill("#list", lines.join("\n"));
    await submit(tab, main("Compare"));
    ok((await text(tab)).includes(`${lines.length} of ${lines.length} host keys are the same`), "every key is the same", (await text(tab)).slice(0, 200));
    await submit(tab, '.bulk button[value="approve"]');
    ok((await text(tab)).includes("None of them was scanned yet."), "they are approved", (await text(tab)).slice(0, 200));
  },
  async "host key: an operator compares and cannot decide"({ tab, go, ok, base }) {
    await go({ path: "/machines" });
    await machine("legacy-billing-02", "/host-key")(tab, base);
    const shown = printed(await tab.locator(".prints dd").nth(1).textContent());
    await tab.fill("#line", shown);
    await submit(tab, main("Compare and tell the admins"));
    ok((await text(tab)).includes("Your comparison is stored."), "the operator has compared");
    ok(!(await text(tab)).includes("Trust the new key"), "and cannot decide");
  },
  async "scan: start, look, cancel"({ tab, go, ok, base }) {
    await go({ open: "size=41&as=j.hale&pace=10m", path: "/scans" });
    await startAll(tab, base);
    ok((await text(tab)).includes("of 41 machines are done"), "it runs", (await text(tab)).slice(0, 200));
    await submit(tab, main("Cancel the scan"));
    ok((await text(tab)).includes("cancelled by J. Hale"), "it is cancelled", (await text(tab)).slice(0, 200));
  },
  async "stop: everything ends, everybody sees it, and the rest is scanned"({ tab, go, ok, base }) {
    await go({ open: "size=41&as=j.hale&pace=10m", path: "/scans" });
    await startAll(tab, base);
    await submit(tab, 'a:has-text("Stop") >> nth=0');
    ok(await tab.evaluate(() => document.activeElement.id === "reason"), "the field for the reason has the focus");
    ok((await text(tab)).includes("1 scan: 4 machines are being read now, and 37 wait."), "the page says what ends", (await text(tab)).slice(0, 400));
    await tab.keyboard.type("storage alarm");
    await Promise.all([tab.waitForEvent("load"), tab.keyboard.press("Enter")]);
    ok((await text(tab)).includes("Every connection to a machine is closed."), "one word and one key are enough", (await text(tab)).slice(0, 300));
    for (const [who, may] of [["l.costa", false], ["j.hale", true]]) {
      await tab.goto(`${base}/demo/as?user=${who}&next=/findings`);
      const bar = tab.locator(".stopped");
      ok((await bar.innerText()).includes("by j.hale: storage alarm."), `${who} sees the bar`, await bar.innerText());
      ok(await bar.locator("a").count() === (may ? 1 : 0), `the way on is offered to ${who}: ${may}`);
    }
    await submit(tab, ".stopped a");
    await submit(tab, main("Go on"));
    ok((await text(tab)).includes("37 machines of the last scan were not checked.") || (await text(tab)).includes("41 machines of the last scan were not checked."), "the page of the scan says what is left", (await text(tab)).slice(0, 400));
    ok(await tab.locator(".stopped").count() === 0, "the bar is gone");
    await submit(tab, main("Scan the "));
    ok((await text(tab)).includes("machines are done"), "one button scans the rest", (await text(tab)).slice(0, 200));
  },
  async "schedule: every problem at once, then saved"({ tab, go, ok }) {
    await go({ path: "/schedules/new" });
    await tab.fill("#name", "Weekend");
    await tab.check("input[name=cadence][value=weekly]");
    await tab.fill("#until", "01:00"); await tab.fill("#zone", "Europe/Berln");
    await submit(tab, main("Save the schedule"));
    ok((await text(tab)).includes("3 fields need a look"), "three problems", (await text(tab)).slice(0, 300));
    ok(await tab.inputValue("#name") === "Weekend", "what was typed is still there");
    await tab.check("input[name=day][value=sat]"); await tab.fill("#until", ""); await tab.fill("#zone", "Europe/Berlin");
    await submit(tab, main("Work out the next runs"));
    ok((await text(tab)).includes("Saturday, 26 December, 02:00"), "the next runs are shown");
    await submit(tab, main("Save the schedule"));
    ok((await text(tab)).includes("The schedule Weekend is saved."), "it is saved", (await text(tab)).slice(0, 200));
  },
  async "discovery: search and add"({ tab, go, ok }) {
    await go({ path: "/discovery" });
    await tab.check("input[value='192.168.8.0/24']");
    await submit(tab, main("Search the network"));
    for (let i = 0; i < 6; i++) await tab.reload();
    ok((await text(tab)).includes("new machines on 192.168.8.0/24"), "it has found some", (await text(tab)).slice(0, 200));
    await submit(tab, '.bulk button[value="add"]');
    await submit(tab, "main .go .btn.main");
    ok((await text(tab)).includes("machines were added."), "they are in the list", (await text(tab)).slice(0, 200));
  },
};

const tests = {
  ...both,
  async "machine: a tag twice, a machine once"({ tab, go, ok, base }) {
    await go({ path: "/machines" });
    await machine("web-01", "/edit")(tab, base);
    await tab.fill("#mtags", "web, blue");
    await submit(tab, main("Save the changes"));
    await tab.goto(`${base}/machines?group=tag&q=web-0`);
    const both = tab.locator('tbody tr:has(a:has-text("web-01")) input[name=machine]');
    ok(await both.count() === 2, "it stands in two groups", await both.count());
    await both.first().check();
    ok(await both.nth(1).isChecked(), "its other row is ticked too");
    ok((await count(tab)).startsWith("1 machine selected"), "it counts once", await count(tab));
    for (const all of await tab.locator("input[data-all]").all()) await all.check();
    ok(/^\d+ machines selected/.test(await count(tab)), "the groups are selected", await count(tab));
  },
  async "scan: the page moves on its own"({ tab, go, ok, base }) {
    await go({ open: "size=41&as=j.hale&pace=700ms", path: "/scans" });
    await startAll(tab, base);
    const done = () => tab.locator('.work-on [data-num="done"]').innerText().then(Number);
    const before = await done();
    await tab.waitForFunction((n) => Number(document.querySelector('.work-on [data-num="done"]').textContent) > n, before, { timeout: 12000 });
    ok(await done() > before, "the number of machines grows without a new page");
    await tab.waitForSelector('.flash[data-notice="ended"]', { timeout: 20000 });
    ok((await text(tab)).includes("The scan has ended."), "it says when it is over");
    ok(!(await text(tab)).includes("Cancel the scan"), "nothing can be cancelled any more");
    await submit(tab, '.flash[data-notice="ended"] a');
    ok(/\d+ of 41 machines were checked in /.test(await text(tab)), "the result is there", (await text(tab)).slice(0, 200));
  },
  async "access: the check ends on its own"({ tab, go, ok }) {
    await go({ open: "size=41&as=j.hale&pace=900ms", path: "/access" });
    await submit(tab, 'form[action="/access/check"] button');
    await tab.waitForFunction(() => document.querySelector("#state").innerText.includes("The check is done."), null, { timeout: 15000 });
    ok(!await tab.locator("#machines[data-poll]").count(), "the page stops to ask");
    await tab.reload();
    ok(/machines can be read/.test(await text(tab)), "the result is there", (await text(tab)).slice(0, 200));
  },
  async "machine: its page works after a check too"({ tab, go, ok, base }) {
    await go({ open: "size=41&as=j.hale&pace=900ms", path: "/machines" });
    await machine("payments-ledger-reconciliation-worker-03")(tab, base);
    await submit(tab, main("Check again"));
    await tab.goto(tab.url().split("?")[0] + "/findings");
    ok(await tab.locator("#part[data-poll]").count() === 1, "the list waits for the check");
    await tab.evaluate(() => { window.stays = true; });
    await tab.waitForFunction(() => !document.querySelector("[data-poll]"), null, { timeout: 25000 });
    ok(await tab.evaluate(() => window.stays === true) && !(await tab.locator(".bulk").isVisible()), "the bar stays hidden while nothing is selected");
    await tab.locator("#part input[data-item]").first().check();
    ok(/^1 finding/.test(await count(tab)), "and counts what is selected", await count(tab));
  },
  async "discovery: the page moves on its own"({ tab, go, ok }) {
    await go({ path: "/discovery" });
    await submit(tab, main("Search the network"));
    await tab.waitForSelector("a:has-text('Show the result')", { timeout: 25000 });
    await submit(tab, "a:has-text('Show the result')");
    ok((await text(tab)).includes("Add to the list"), "the result is there", (await text(tab)).slice(0, 200));
  },
  async "machine: commands are copied whole"({ tab, go, ok, base }) {
    await go({ path: "/machines" });
    await adding("key")(tab, base);
    const block = tab.locator("main li .cmd").first();
    await block.locator("[data-copy]").click();
    const copied = await tab.evaluate(() => navigator.clipboard.readText()), shown = await block.locator("code").textContent();
    ok(copied.trim() === shown.trim() && /^sudo (useradd|groupadd)/.test(copied), "the clipboard has the command", copied.slice(0, 120));
  },
  async "SSH key: an import keeps nothing in the tab"({ tab, go, ok, base }) {
    await go({ open: ADMIN, path: "/credentials/import" });
    await tab.fill("#kname", "backup"); await tab.fill("#priv", "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n-----END OPENSSH PRIVATE KEY-----"); await tab.fill("#pp", "wrong");
    await submit(tab, main("Store the key"));
    ok(await tab.inputValue("#priv") === "" && await tab.inputValue("#pp") === "", "key and passphrase are gone");
    ok(!(await tab.content()).includes("SECRET"), "the page does not have the key");
    ok(!JSON.stringify(await tab.evaluate(() => ({ ...sessionStorage, ...localStorage }))).includes("SECRET"), "the browser does not keep it");
    await row("/credentials", "fleet")(tab, base);
    ok((await text(tab)).includes("Not possible while"), "a key in use cannot be deleted");
  },
};

module.exports = { tests, plain: both, comparing };
