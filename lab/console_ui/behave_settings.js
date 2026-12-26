// What the pages of the settings, the walls, the own reports and the
// detections do. behave.js runs them, tests with JavaScript and plain without.
"use strict";
const submit = async (tab, selector) => { await Promise.all([tab.waitForEvent("load"), tab.locator(selector).first().click()]); };
const main = (tab) => tab.locator("main").innerText();
const fill = async (tab, values) => { for (const [name, v] of Object.entries(values)) await tab.locator(`main [name="${name}"]`).first().fill(v); };
const ADMIN = "size=41&as=m.okafor";
const palette = (tab) => tab.evaluate(() => document.documentElement.dataset.palette || "");

/* Makes the key of a screen and says its address. */
const screen = async (tab, go) => {
  await go({ open: ADMIN, path: "/settings/walls" });
  await fill(tab, { name: "Second screen" });
  await submit(tab, "main .btn.main");
  return (await tab.locator("main .cmd code").first().innerText()).trim();
};

const both = {
  async "team: make, change, delete"({ tab, go, ok }) {
    await go({ open: ADMIN, path: "/settings/teams/new" });
    await fill(tab, { tname: "Night shift", ttags: "edge" });
    await tab.locator("#members label", { hasText: "S. Iyer" }).locator("input").check();
    await submit(tab, "main .go .btn.main");
    ok((await main(tab)).includes("Night shift"), "the team is on the list", (await main(tab)).slice(0, 300));
    await submit(tab, "main th a:has-text('Night shift')");
    ok((await tab.inputValue("[name=ttags]")) === "edge" && await tab.locator("#members label", { hasText: "S. Iyer" }).locator("input").isChecked(), "it has what was typed");
    await submit(tab, "main button:has-text('Delete the team')");
    ok((await tab.locator("main th a:has-text('Night shift')").count()) === 0, "it is gone", (await main(tab)).slice(0, 300));
  },
  async "look: a choice of my own"({ tab, go, ok, base }) {
    await go({ path: "/account/appearance" });
    await tab.check("main input[name=palette][value=spruce]");
    await submit(tab, "main .go .btn.main");
    await tab.goto(base + "/findings");
    ok((await palette(tab)) === "spruce", "every page has it", await palette(tab));
    await tab.goto(base + "/account/appearance");
    await submit(tab, "main button:has-text('As the organisation')");
    ok((await palette(tab)) !== "spruce", "and it goes back to the usual one", await palette(tab));
  },
  async "wall: a key opens one page"({ tab, go, ok, base }) {
    const address = await screen(tab, go);
    ok(address.startsWith(`${base}/wall/open?key=`) || address.includes("/wall"), "the address is shown once", address.slice(0, 60));
    await tab.context().clearCookies({ name: "__Host-session" });
    await tab.goto(address);
    ok(tab.url() === base + "/wall", "the key leaves the address bar", tab.url());
    ok(!(await tab.locator("main a, .rail").count()), "the screen has no link");
    await tab.goto(base + "/findings");
    ok(tab.url().includes("/login"), "the key opens nothing else", tab.url());
  },
  async "own report: add one, find it at the flaw"({ tab, go, ok, base }) {
    await go({ open: ADMIN, path: "/own-reports/new" });
    await fill(tab, { title: "What we saw of the loader", url: "https://wiki.example.com/loader", cves: "CVE-2023-4911" });
    await submit(tab, "main .go .btn.main");
    ok((await main(tab)).includes("What we saw of the loader"), "it is on the list", (await main(tab)).slice(0, 300));
    await tab.goto(base + "/cve/CVE-2023-4911");
    ok((await tab.locator("main a[href='https://wiki.example.com/loader']").count()) > 0, "the page of the flaw has the link");
  },
  async "detection: from the flaw to its runs"({ tab, go, ok, base }) {
    await go({ path: "/detections" });
    await tab.fill("main [name=q]", "CVE-2024-6387");
    await submit(tab, "main form[role=search] button[type=submit]");
    await submit(tab, "main th a.cve");
    ok(tab.url() === base + "/detections/CVE-2024-6387", "the detection opens", tab.url());
    await submit(tab, "main nav a:has-text('Runs')");
    ok(/It ran on \d+ machines/.test(await main(tab)) && (await main(tab)).includes("Did not run"), "the runs say on how many machines, and where it did not run", (await main(tab)).slice(0, 400));
  },
  async "detections: watch a flaw that has none"({ tab, go, ok }) {
    await go({ path: "/detections?q=CVE-2026-990012" });
    ok((await main(tab)).includes("That says nothing about your machines."), "unknown is not clean", (await main(tab)).slice(0, 300));
    await submit(tab, "main button[name=watch]");
    ok((await tab.locator("main button[name=watch]").innerText()).includes("Stop watching"), "it is watched", (await main(tab)).slice(0, 300));
  },
};

const tests = {
  ...both,
  async "look: a choice shows at once"({ tab, go, ok }) {
    await go({ path: "/account/appearance" });
    await tab.check("main input[name=palette][value=kiln]");
    ok((await palette(tab)) === "kiln", "the page has the colours before they are stored", await palette(tab));
    await tab.reload();
    ok((await palette(tab)) !== "kiln", "nothing was stored", await palette(tab));
  },
  async "wall: it says when it hears nothing"({ tab, go, ok, log }) {
    const address = await screen(tab, go);
    await tab.clock.install();
    await tab.goto(address);
    const lost = tab.locator("[data-wall-lost]");
    ok(!(await lost.isVisible()), "nothing is wrong at first");
    await tab.route("**/wall", (r) => r.abort());
    await tab.clock.runFor(61000);
    await lost.waitFor({ state: "visible" });
    ok(/since \d\d:\d\d UTC/.test(await lost.innerText()), "old numbers do not look like new ones", await lost.innerText());
    await tab.unroute("**/wall");
    await tab.clock.runFor(61000);
    await lost.waitFor({ state: "hidden" });
    ok(true, "and it goes on by itself");
    log.splice(0); // the request that was cut off on purpose
  },
};

const plain = Object.fromEntries(Object.entries(both).map(([name, run]) => ["no script: " + name, run]));

module.exports = { tests, plain };
