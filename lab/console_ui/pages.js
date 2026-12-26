// The pages that the harness opens. Add a line for every page and every state
// that you build.
//
//   name    what the pictures and the messages are called
//   design  its drawing in design/. "--beside DIR" makes a picture of both beside each other
//   open    the query of /demo/open: size, as, stale, allread, pace
//   path    where to go first
//   steps   what to do there before the page is looked at
//   status  the expected status when it is not 200
//   least   how much of the outline of the drawing must be there, in percent. Without it nothing is compared:
//           a page gets it when it is built as it is drawn
//   why     why it is not all of it
"use strict";

const LONG = "payments-ledger-reconciliation-worker-03";
/* Opens the finding of a flaw on a machine by its row in the list. */
const finding = (cve, machine, query = "") => async (tab, base) => {
  await tab.goto(`${base}/findings?group=none&detection=${cve}&${query || "q=" + encodeURIComponent(machine)}`);
  await submit(tab, `tbody tr:has-text("${machine}") th.n a`);
};
const submit = async (tab, selector) => { await Promise.all([tab.waitForEvent("load"), tab.click(selector)]); };
const tick = async (tab, ...labels) => { for (const l of labels) await tab.check(`input[data-item] >> nth=${l}`); };

const VIEWS = ["management", "programme", "security", "my-work", "audit"];
const view = (v) => "/?view=" + (v === "my-work" ? "work" : v);
/* How much of each drawing is there. The view of the own work and that of the audit have other tasks and other numbers in the sample. */
const HOLDS = {management: [60, 75], programme: [70, 65], security: [70, 80]};
const START = [
  ...VIEWS.flatMap((v) => [
    { name: "start-" + v, design: `41/start-${v}.html`, least: HOLDS[v]?.[0], path: view(v) },
    { name: `start-${v}-500`, design: `500/start-${v}.html`, least: HOLDS[v]?.[1], open: "size=500&as=j.hale", path: view(v) },
    { name: `start-${v}-3`, open: "size=3&as=j.hale", path: view(v) },
    { name: `start-${v}-none`, open: "size=none&as=j.hale", path: view(v) },
  ]),
  { name: "start", path: "/" },
  { name: "start-by-tag", design: "500/start-security-tag.html", least: 80, open: "size=500&as=j.hale", path: "/?view=security&by=tag" },
  { name: "start-by-system", design: "500/start-security-system.html", least: 80, open: "size=500&as=j.hale", path: "/?view=security&by=system" },
  { name: "start-audit-quarter", open: "size=41&as=j.hale", path: "/?view=audit&period=2026-Q4" },
  { name: "start-none", design: "500/start-none.html", open: "size=none&as=j.hale", path: "/" },
  { name: "start-stale", design: "500/start-stale.html", open: "size=41&as=j.hale&stale=1", path: "/?view=security" },
  { name: "start-all-read", open: "size=41&as=j.hale&allread=1", path: "/?view=security" },
  { name: "start-viewer", open: "size=41&as=l.costa", path: "/" },
  { name: "start-hostile", open: "size=41&as=j.hale&hostile=1", path: "/?view=programme" },
];
const FINDINGS = [
  { name: "findings", design: "41/findings.html", least: 85, path: "/findings" },
  { name: "findings-3", open: "size=3&as=j.hale", path: "/findings" },
  { name: "findings-500", design: "500/findings.html", least: 80, open: "size=500&as=j.hale", path: "/findings" },
  { name: "findings-by-unit", design: "500/findings-unit.html", least: 70, open: "size=500&as=j.hale", path: "/findings?group=unit" },
  { name: "findings-by-machine", design: "41/findings-machine.html", least: 50, path: "/findings?group=machine" },
  { name: "findings-by-product", design: "41/findings-product.html", least: 80, path: "/findings?group=product" },
  { name: "findings-by-attacks", design: "41/findings-attacks.html", least: 80, path: "/findings?group=attacks" },
  { name: "findings-by-due", design: "41/findings-due.html", least: 80, path: "/findings?group=due" },
  { name: "findings-by-update", path: "/findings?group=update" },
  { name: "findings-used", design: "41/findings-used.html", least: 80, path: "/findings?kev=true" },
  { name: "findings-late", design: "41/findings-late.html", least: 80, path: "/findings?overdue=true" },
  { name: "findings-flat", path: "/findings?group=none" },
  { name: "findings-selected", path: "/findings?group=none", steps: (tab) => tick(tab, 0, 1, 2, 5) },
  { name: "findings-beside", path: "/findings", steps: async (tab) => { await tab.check("[data-beside]").catch(() => {}); await tab.click("a[data-open] >> nth=0"); await tab.waitForTimeout(600); } },
  { name: "findings-empty", path: "/findings?tag=payments&owner=Web" },
  { name: "findings-none", design: "41/findings-none.html", open: "size=none&as=j.hale", path: "/findings" },
  { name: "findings-hostile", open: "size=41&as=j.hale&hostile=1", path: "/findings?group=machine" },
  { name: "finding-hostile", open: "size=41&as=j.hale&hostile=1", steps: finding("CVE-2024-6387", "bastion-02", "state=open") },
  { name: "findings-viewer", open: "size=41&as=l.costa", path: "/findings" },
  { name: "findings-wide", path: "/findings?columns=verdict&columns=severity&columns=work&columns=ticket&columns=first_seen&columns=checked&columns=owner" },
  { name: "findings-filtered", path: "/findings?verdict=exposed&verdict=potential&owner=&kev=false&due_within=30&state=open&internet=no&group=none" },
  { name: "cve", design: "41/cve-2024-6387.html", least: 50, path: "/cve/CVE-2024-6387" },
  { name: "cve-3", open: "size=3&as=j.hale", path: "/cve/CVE-2024-47176" },
  { name: "cve-500", design: "500/cve-2024-6387.html", least: 55, open: "size=500&as=j.hale", path: "/cve/CVE-2024-6387" },
  { name: "cve-used", design: "41/cve-2021-3156.html", least: 50, path: "/cve/CVE-2021-3156" },
  { name: "cve-unknown", path: "/cve/CVE-2026-990012" },
  { name: "cve-hostile", open: "size=41&as=j.hale&hostile=1", path: "/cve/CVE-2024-6387" },
];

const fill = async (tab, values) => { for (const [name, v] of Object.entries(values)) await tab.fill(`[name=${name}]`, v); };
/* A finding that somebody has reported as fixed, and a scan that looks at it. */
const reportFixed = async (tab) => {
  await tab.evaluate(() => document.querySelectorAll("#change").forEach((d) => { d.open = true; })).catch(() => tab.click("#change summary"));
  await tab.selectOption("[name=work]", "reported_fixed");
  await submit(tab, "#change button[type=submit]");
};

const FINDING = [
  { name: "finding-exposed", design: "41/finding-cve-2024-6387-payments-ledger-reconciliation-worker-03.html", least: 60, path: "/findings", steps: finding("CVE-2024-6387", LONG, "verdict=exposed") },
  { name: "finding-version-only", open: "size=500&as=j.hale", steps: finding("CVE-2026-115506", "k8s-node-a-04", "verdict=exposed_by_version") },
  { name: "finding-not-exposed", design: "41/finding-cve-2024-6387-bastion-02.html", least: 55, steps: finding("CVE-2024-6387", "bastion-02") },
  { name: "finding-unread", design: "41/finding-cve-2024-47176-print-gw-01.html", least: 70, steps: finding("CVE-2024-47176", "print-gw-01", "state=open") },
  { name: "finding-no-vendor-data", steps: finding("CVE-2024-6387", "legacy-erp-01") },
  { name: "finding-potential", steps: finding("CVE-2021-23017", "shop", "verdict=potential") },
  { name: "finding-not-checked", steps: finding("CVE-2021-3156", "legacy-billing-02") },
  { name: "finding-accepted", steps: finding("CVE-2021-3156", "legacy-erp-01", "state=accepted") },
  { name: "finding-viewer", open: "size=41&as=l.costa", steps: finding("CVE-2024-6387", LONG, "verdict=exposed") },
  { name: "finding-changed", steps: async (tab, base) => { await finding("CVE-2024-6387", LONG)(tab, base); await reportFixed(tab); } },
  { name: "finding-form-refused", status: 400, steps: async (tab, base) => {
    await finding("CVE-2024-6387", LONG)(tab, base);
    await tab.click("#change summary");
    await fill(tab, { due: "2020-01-01", ticket: "javascript:alert(1)" });
    await submit(tab, "#change button[type=submit]");
  } },
  { name: "finding-checking", design: "500/finding-checking.html", open: "size=41&as=j.hale&pace=10m", steps: async (tab, base) => {
    await finding("CVE-2024-6387", LONG)(tab, base);
    await submit(tab, "form[action$='/check'] button");
  } },
  { name: "finding-resolved", open: "size=41&as=j.hale&pace=20ms", steps: async (tab, base) => {
    await finding("CVE-2024-6387", LONG)(tab, base);
    await reportFixed(tab);
    await submit(tab, "form[action$='/check'] button");
    await tab.waitForTimeout(400);
    await tab.reload();
  } },
];

/* From a list with selected findings to the page that asks again. */
const chosen = (query, what, n) => async (tab, base) => {
  await tab.goto(`${base}/findings?${query}`);
  await tick(tab, ...Array(n).keys());
  await submit(tab, `button[name=do][value=${what}]`);
};
const except = (path, values, choices = []) => async (tab, base) => {
  await finding("CVE-2024-6387", LONG)(tab, base);
  await submit(tab, "a[href^='/exceptions/new']:visible");
  for (const c of choices) await tab.check(c);
  if (values) { await fill(tab, values); await submit(tab, "main form button[type=submit]"); }
};
const CHANGES = [
  { name: "exception-many", steps: chosen("detection=CVE-2024-6387&verdict=exposed&group=none", "accept", 4) },
  { name: "exception-many-error", status: 400, steps: async (tab, base) => {
    await chosen("detection=CVE-2024-6387&verdict=exposed&group=none", "accept", 4)(tab, base);
    await submit(tab, "main form button[type=submit]");
  } },
  { name: "exception-mixed", steps: chosen("kev=true&verdict=exposed&group=none", "accept", 4) },
  { name: "findings-change", design: "41/change.html", least: 70, steps: chosen("kev=true&verdict=exposed&group=none", "owner", 3) },
  { name: "findings-change-error", design: "500/change-error.html", least: 70, status: 400, steps: async (tab, base) => {
    await chosen("kev=true&verdict=exposed&group=none", "owner", 3)(tab, base);
    await tab.check("main form input[name=do][value=due]");
    await fill(tab, { due: "2020-01-01" });
    await submit(tab, "main form button[type=submit]");
  } },
  { name: "findings-change-again", steps: chosen("kev=true&verdict=exposed&group=none", "again", 3) },
  { name: "findings-change-all", design: "500/change.html", least: 70, open: "size=500&as=j.hale", path: "/findings/selection?state=open" },
  { name: "exception-new", design: "500/exception-new.html", least: 75, steps: except() },
  { name: "exception-error", design: "500/exception-new-error.html", least: 70, status: 400, steps: except("", { until: "" }) },
  { name: "exception-new-wide", design: "500/exception-new.html", least: 75, steps: except("", null, ["[name=scope][value=tag]"]) },
  { name: "exception-new-blank", design: "500/exception-new-blank.html", least: 70, path: "/exceptions/new" },
  { name: "filter-save", design: "500/view-save.html", path: "/findings/save-filter?owner=Data&kev=true&state=open" },
  { name: "error-not-found", design: "500/error-not-found.html", path: "/nothing/here", status: 404 },
  { name: "error-finding-gone", path: "/findings/aaaaaaaaaaaaaaaaaaaaaaaaaa", status: 404 },
  { name: "error-forbidden", design: "500/error-forbidden.html", open: "size=41&as=l.costa", path: "/exceptions/new", status: 403 },
];

module.exports = { pages: [...require("./pages_gaps.js").GAP_PAGES, ...START, ...FINDINGS, ...FINDING, ...CHANGES, ...require("./pages_work.js").WORK, ...require("./pages_access.js").ACCESS, ...require("./pages_office.js").OFFICE, ...require("./pages_desk.js").DESK, ...require("./pages_settings.js").MORE, ...require("./pages_logs.js").LOGS], finding, tick, submit, fill, reportFixed, LONG };
