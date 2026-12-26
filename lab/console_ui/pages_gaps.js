// Everything that keeps a console from saying that all is well: containers that nobody
// looked into, a release without support, a program with the old code, files of the content
// that cannot be used, and a clock that ran ahead (demo.Options.Gaps). And two people on one
// page. No drawing has these states: they came with version 1 after the design.
"use strict";

const submit = async (tab, selector) => { await Promise.all([tab.waitForEvent("load"), tab.click(selector)]); };
const GAPS = "size=41&as=j.hale&gaps=1", ADMIN = "size=41&as=m.okafor&gaps=1";
/* The first machine of a list, and a part of its pages. */
const first = (query, part = "") => async (tab, base) => {
  await tab.goto(`${base}/machines?${query}`);
  const href = await tab.locator('main a[href^="/machines/"]').evaluateAll((l) => l.map((a) => a.getAttribute("href")).map((x) => x.split("?")[0]).find((x) => /^\/machines\/[a-z2-7]{26}$/.test(x)));
  await tab.goto(base + href + part);
};
const states = {containers: "containers=running", "containers-unknown": "containers=unknown", unsupported: "unsupported=true", restart: "restart=true", "scan-to-come": "trouble=outdated"};

/* Opens a page twice, stores the first one with one value and sends the second one with another. */
const twice = (path, form, field, one, two) => async (tab, base) => {
  const address = typeof path === "function" ? await path(tab, base) : base + path;
  await tab.goto(address);
  const other = await tab.context().newPage();
  for (const [page, value] of [[other, one], [tab, two]]) {
    if (page === other) await other.goto(address);
    await page.locator(`${form} [name=${field}]`).evaluate((e) => { for (let d = e.closest("details"); d; d = d.parentElement.closest("details")) d.open = true; });
    await page.fill(`${form} [name=${field}]`, value);
    await submit(page, `${form} button.main[type=submit]`);
  }
  await other.close();
};
const row = (list, pattern) => async (tab, base) => {
  await tab.goto(base + list);
  return base + await tab.locator("main a").evaluateAll((l, p) => l.map((a) => a.getAttribute("href").split("?")[0]).find((x) => new RegExp(p).test(x)), pattern);
};
const ownReport = async (tab, base) => { await tab.goto(base + "/own-reports"); return `${base}/own-reports/${await tab.locator("input[name=link]").first().inputValue()}`; };

const GAP_PAGES = [
  ...["management", "security", "work", "audit"].map((v) => ({ name: "gaps-start-" + v, open: GAPS, path: "/?view=" + v })),
  { name: "gaps-start-500", open: "size=500&as=j.hale&gaps=1", path: "/?view=security" },
  { name: "gaps-start-3", open: "size=3&as=j.hale&gaps=1", path: "/" },
  { name: "gaps-machines", open: GAPS, path: "/machines" },
  { name: "gaps-machines-containers", open: GAPS, path: "/machines?containers=running" },
  { name: "gaps-machines-unknown", open: GAPS, path: "/machines?containers=unknown" },
  { name: "gaps-access", open: GAPS, path: "/access" },
  { name: "gaps-activity", open: GAPS, path: "/activity" },
  { name: "gaps-content", open: ADMIN, path: "/settings/content" },
  { name: "gaps-about", open: ADMIN, path: "/settings/about" },
  { name: "gaps-cve", open: GAPS, path: "/cve/CVE-2024-6387" },
  { name: "gaps-scan", open: GAPS, path: "/scans", steps: async (tab, base) => { await tab.goto(await row("/scans", "^/scans/[a-z2-7]{26}$")(tab, base)); } },
  ...Object.entries(states).map(([name, query]) => ({ name: "gaps-machine-" + name, open: GAPS, steps: first(query) })),
  { name: "gaps-machine-containers-findings", open: GAPS, steps: first(states.containers, "/findings") },
  { name: "gaps-wall", open: ADMIN, steps: async (tab, base) => {
    await tab.goto(base + "/settings/walls");
    await tab.fill("main form [name=name]", "Operations room");
    await submit(tab, "main form button[type=submit] >> nth=-1");
    await tab.goto(await tab.locator("text=/wall\\/open\\?key=wall_/").first().innerText());
  } },
  { name: "two-people-team", status: 409, open: ADMIN.replace("&gaps=1", ""), steps: twice(row("/settings/teams", "^/settings/teams/[a-z2-7]{26}$"), "main form[data-keep]", "ttags", "first", "second") },
  { name: "two-people-brand", status: 409, steps: twice(row("/reports/brands", "^/reports/brands/[a-z2-7]{26}$"), "main form[data-keep]", "foot", "The foot of the first one", "The foot of the second one") },
  { name: "two-people-template", status: 409, steps: twice(row("/reports/templates", "^/reports/templates/[a-z2-7]{26}$"), "main form[data-keep]", "name", "The first name", "The second name") },
  { name: "two-people-own-report", status: 409, steps: twice(ownReport, "main form[data-keep]", "title", "The first title", "The second title") },
];

module.exports = { GAP_PAGES };
