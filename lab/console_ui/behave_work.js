// What the pages about the work on findings do: fixes, exceptions, saved
// filters, exports, search, detections and the review workspace. behave.js
// runs them, tests with JavaScript and plain without.
"use strict";

const submit = async (tab, selector) => { await Promise.all([tab.waitForEvent("load"), tab.click(selector)]); };
const main = (tab) => tab.locator("main").innerText();
const count = (tab) => tab.locator("[data-count]").innerText();
const REVIEW = { open: "size=41&as=r.lindqvist", path: "/review/CVE-2024-6387" };

/* Both with and without JavaScript. */
const both = {
  async "exception: extend and end"({ tab, go, ok, base }) {
    await go({ path: "/exceptions" });
    await submit(tab, 'tbody tr:has-text("CVE-2021-3156") a.main');
    await tab.fill("[name=until]", "2027-03-01");
    await tab.fill("[name=why2]", "The new machine comes in March.");
    await submit(tab, "form[action='/exceptions/extend'] button[type=submit]");
    ok((await main(tab)).includes("The exception goes on until 1 March 2027."), "it is extended", (await main(tab)).slice(0, 300));
    ok((await main(tab)).includes("The new machine comes in March."), "the new reason is there");
    await submit(tab, "form[action='/exceptions/revoke'] button[type=submit]");
    ok((await main(tab)).includes("is back in the open list"), "it is ended and says what came back", (await main(tab)).slice(0, 300));
    await tab.goto(`${base}/findings?detection=CVE-2021-3156&q=legacy-erp-01&state=open`);
    ok((await main(tab)).includes("legacy-erp-01"), "the finding is open again");
  },
  async "filter: save, use, delete"({ tab, go, ok, base }) {
    await go({ path: "/fixes" });
    await tab.selectOption("[name='is.owner']", { label: "Platform" });
    await submit(tab, ".filters button[type=submit], form[role=search] button[type=submit]");
    ok(tab.url() === `${base}/fixes?owner=Platform`, "the filter is in the address", tab.url());
    await tab.goto(`${base}/fixes/save-filter?owner=Platform`);
    await tab.fill("[name=name]", "Platform updates");
    await submit(tab, "main form.confirm button[type=submit]");
    ok(tab.url() === `${base}/fixes?owner=Platform`, "saving leads back to the list", tab.url());
    await submit(tab, "a:has-text('Change or delete')");
    await submit(tab, "button:has-text('Delete')");
    ok((await main(tab)).includes("The filter is deleted."), "it is deleted");
  },
  async "updates become a scan"({ tab, go, ok }) {
    await go({ path: "/fixes" });
    await tab.locator("tbody input[name=group]").nth(0).check();
    await tab.locator("tbody input[name=group]").nth(1).check();
    await submit(tab, "button[name=do][value=again]");
    ok(/3 (findings|machines)/.test(await main(tab)), "the findings of two updates are asked for", (await main(tab)).slice(0, 300));
    await submit(tab, "main form button[type=submit]");
    ok(!(await main(tab)).includes("Nothing is selected"), "the check starts", (await main(tab)).slice(0, 200));
  },
  async "review: every question first"({ tab, go, ok }) {
    await go(REVIEW);
    await submit(tab, "button[value=approve]");
    ok((await main(tab)).includes("12 questions have no answer yet"), "nothing is recorded without answers");
    for (const id of await tab.$$eval(".ask", (l) => l.map((x) => x.id))) await tab.check(`#${id} input[value=yes]`);
    await submit(tab, "button[value=approve]");
    ok((await main(tab)).includes("CVE-2024-6387 is approved."), "all answers are enough", (await main(tab)).slice(0, 300));
  },
  async "review: try it"({ tab, go, ok }) {
    await go(REVIEW);
    await tab.check("#q-rows input[value=yes]");
    await tab.selectOption("[name=machine]", { label: "bastion-02" });
    await submit(tab, "button[value=evaluate]");
    ok((await tab.locator("#tried").innerText()).includes("Affected, not exposed"), "the detection says what it makes of the machine", await tab.locator("#tried").innerText());
    ok(await tab.isChecked("#q-rows input[value=yes]"), "the answers stay");
    ok((await tab.locator("[name=machine] option:checked").innerText()) === "bastion-02", "the machine stays chosen");
  },
};

const tests = {
  ...both,
  async "fix: command and machines"({ tab, go, ok }) {
    await go({ path: "/fixes?platform=debian+12&q=openssh" });
    await submit(tab, "tbody a.main");
    await tab.click("[data-copy]");
    const text = await tab.evaluate(() => navigator.clipboard.readText());
    ok(text.startsWith("sudo apt-get update && sudo apt-get install --only-upgrade openssh-client"), "the command is copied", text);
    await tab.locator("tbody input[data-item]").nth(0).check();
    ok(await tab.locator(".bulk").isVisible(), "a machine can be chosen", await count(tab));
  },
  async "exports arrive as files"({ tab, go, ok, base }) {
    await go({ path: "/fixes" });
    for (const list of ["/fixes/export", "/exceptions/export", "/detections/export", "/findings/export?state=resolved&closed_within=30"]) for (const format of ["csv", "xlsx", "json"]) {
      const [file] = await Promise.all([tab.waitForEvent("download"), tab.goto(`${base}${list}${list.includes("?") ? "&" : "?"}format=${format}`).catch(() => {})]);
      ok(file.suggestedFilename().endsWith("." + format) && !(await file.failure()), `${list} as ${format}`, file.suggestedFilename());
    }
  },
  async "review: the bar counts"({ tab, go, ok }) {
    await go(REVIEW);
    ok((await count(tab)) === "0 of 12 questions answered", "nothing is answered", await count(tab));
    await tab.check("#q-rows input[value=yes]");
    await tab.check("#q-memory input[value=no]");
    ok((await count(tab)) === "2 of 12 questions answered, 1 with no", "the bar counts along", await count(tab));
    await tab.click("[data-next]");
    ok(await tab.evaluate(() => document.activeElement.closest(".ask")?.id === "q-quotes" || document.querySelector("#q-quotes").getBoundingClientRect().top < innerHeight), "the link leads to the next open question");
    await tab.reload();
    ok(await tab.isChecked("#q-rows input[value=yes]") || (await count(tab)).startsWith("0"), "after loading again the page and its bar agree", await count(tab));
  },
  async "search with the key"({ tab, go, ok, base }) {
    await go({ path: "/findings" });
    await tab.keyboard.press("/");
    await tab.keyboard.type("cve-2024-6387");
    await Promise.all([tab.waitForEvent("load"), tab.keyboard.press("Enter")]);
    ok(tab.url() === `${base}/search?q=cve-2024-6387` && (await main(tab)).includes("Yes, CVE-2024-6387 is on your machines."), "the key / searches from every page", tab.url());
  },
  async "hostile search"({ tab, go, ok, base }) {
    await go({ open: "size=41&as=j.hale&hostile=1", path: "/" });
    for (const path of ["/search?q=" + encodeURIComponent('"><img src=x onerror=alert(1)>'), "/detections?q=" + encodeURIComponent("<script>alert(1)</script>"), "/fixes?q=" + encodeURIComponent("';alert(1)//")]) {
      let asked = false; tab.once("dialog", (d) => { asked = true; d.dismiss(); });
      await tab.goto(base + path);
      ok(!asked && (await tab.locator("main img").count()) === 0, "a hostile text stays text: " + path.slice(0, 20));
    }
  },
};

const plain = Object.fromEntries(Object.entries(both).map(([name, run]) => ["no script: " + name, run]));

module.exports = { tests, plain };
