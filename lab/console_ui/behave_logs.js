// What the pages of the logs and of the attack data do: a log that grows, the
// question "why not", the support bundle and the switch for threat reports. The
// last three are tested without JavaScript too.
"use strict";

const submit = async (tab, selector) => { await Promise.all([tab.waitForEvent("load"), tab.locator(selector).first().click()]); };
const main = (tab) => tab.locator("main").innerText();
const lines = (tab) => tab.locator("#log-lines li").count();

/* The page of a machine, by its name. */
async function toMachine(tab, name) {
  await tab.fill("main input[type=search], main input[name=q]", name);
  await Promise.all([tab.waitForEvent("load"), tab.locator("main input[name=q]").first().press("Enter")]);
  await submit(tab, `main tbody a:has-text("${name}")`);
}

const FLAW = "/cve/CVE-2026-109618", LINK = /href="https:\/\/[^"]*truv\.is\/[^"]+"/;

const both = {
  async "log: why a machine does not have a flaw"({ tab, go, ok }) {
    await go({ open: "size=41&as=j.hale", path: "/machines" });
    await toMachine(tab, "print-gw-01");
    await submit(tab, '.tabs a:has-text("Log")');
    ok((await main(tab)).includes("Everything") || (await main(tab)).includes("could not be read"), "the log says how the scan went", (await main(tab)).slice(0, 200));
    await tab.fill("aside input[name=cve]", "CVE-2024-3094");
    await submit(tab, "aside form button");
    ok(/Not known: Provaset has no data about it/.test(await main(tab)), "what nobody knows is not known", (await main(tab)).slice(0, 300));
    ok((await tab.locator(".verdict.good, .verdict.g").count()) === 0, "and it is not green");
  },
  async "log: the support bundle is shown before it is made"({ tab, go, ok }) {
    await go({ open: "size=41&as=j.hale", path: "/machines" });
    await toMachine(tab, "print-gw-01");
    await submit(tab, '.tabs a:has-text("Log")');
    await submit(tab, 'main a:has-text("Support bundle")');
    const inside = (await tab.locator("main pre").allTextContents()).join("\n"); // the table of the names stands beside it
    ok(inside.includes("192.0.2.1") && !inside.includes("192.168.8.20") && !inside.includes("print-gw-01"), "the name and the address of the machine are replaced", inside.slice(0, 200));
    const [file] = await Promise.all([tab.waitForEvent("download"), tab.locator('main :is(a, button):has-text("Make and download")').first().click()]);
    ok(/\.(zip|tar\.gz|tgz)$/.test(file.suggestedFilename()), "the file comes when somebody asks for it", file.suggestedFilename());
  },
  async "attacks: the links to threat reports can be switched off"({ tab, go, ok, base }) {
    await go({ open: "size=41&as=m.okafor", path: FLAW });
    ok(LINK.test(await tab.content()), "the page of a flaw has the link to its report");
    await tab.goto(base + "/settings/attacks");
    const choice = tab.locator("main #reports input[type=checkbox]"), was = await choice.isChecked();
    ok(was, "they are shown at first");
    await choice.uncheck();
    await submit(tab, "main #reports button[type=submit]");
    ok(!(await tab.locator("main #reports input[type=checkbox]").isChecked()), "an admin switches them off", (await main(tab)).slice(0, 200));
    await tab.goto(base + FLAW);
    ok(!LINK.test(await tab.content()), "the link is gone");
    await tab.goto(base + "/settings/attacks");
    await tab.locator("main #reports input[type=checkbox]").check();
    await submit(tab, "main #reports button[type=submit]");
    ok(await tab.locator("main #reports input[type=checkbox]").isChecked(), "and on again");
  },
};

const tests = {
  ...both,
  async "log: it grows while a scan runs, and stops when somebody reads"({ tab, go, ok, base }) {
    await go({ open: "size=41&as=j.hale&pace=25s", path: "/machines" });
    await toMachine(tab, "print-gw-01");
    const page = tab.url().split("?")[0];
    await submit(tab, 'main button:has-text("Check again")');
    let log = "";
    for (let i = 0; i < 40 && !log; i++) { // the engine takes the machine after a moment
      await tab.waitForTimeout(500);
      await tab.goto(page);
      await submit(tab, '.tabs a:has-text("Log")');
      if (await tab.locator("[data-stop-following]").count()) log = tab.url();
    }
    ok(log !== "", "the log of the scan that runs opens");
    const first = await lines(tab);
    await tab.waitForFunction((n) => document.querySelectorAll("#log-lines li").length > n, first, { timeout: 20000 });
    ok(true, "new lines come by themselves");
    await tab.click("[data-stop-following]");
    const held = await lines(tab);
    await tab.waitForTimeout(6000);
    ok((await lines(tab)) === held, "after Stop following nothing moves", `${held} and ${await lines(tab)}`);
    ok((await tab.getAttribute("#log-lines", "aria-live")) === "off", "nothing is read out at every line");
    void base;
  },
};

module.exports = { tests, plain: Object.fromEntries(Object.entries(both).map(([name, f]) => ["no script: " + name, f])) };
