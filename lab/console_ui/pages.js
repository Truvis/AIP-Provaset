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

const FINDINGS = [
  { name: "overview", design: "41/start-security.html", path: "/" },
  { name: "overview-3", design: "41/start-security.html", open: "size=3&as=m.okafor", path: "/" },
  { name: "overview-500", design: "500/start-security.html", open: "size=500&as=j.hale", path: "/" },
  { name: "overview-500-by-tag", design: "500/start-security-tag.html", open: "size=500&as=j.hale", path: "/?by=tag" },
  { name: "overview-none", design: "500/start-none.html", open: "size=none&as=j.hale", path: "/" },
  { name: "overview-stale", design: "500/start-stale.html", open: "size=41&as=j.hale&stale=1", path: "/" },
  { name: "overview-all-read", open: "size=41&as=j.hale&allread=1", path: "/" },
  { name: "overview-viewer", open: "size=41&as=l.costa", path: "/" },
  { name: "findings", design: "41/findings.html", path: "/findings" },
  { name: "findings-3", design: "41/findings.html", open: "size=3&as=j.hale", path: "/findings" },
  { name: "findings-500", design: "500/findings.html", open: "size=500&as=j.hale", path: "/findings" },
  { name: "findings-by-machine", design: "41/findings-machine.html", path: "/findings?group=machine" },
  { name: "findings-by-update", path: "/findings?group=update" },
  { name: "findings-flat", design: "41/findings.html", path: "/findings?group=none" },
  { name: "findings-selected", design: "41/findings.html", path: "/findings", steps: (tab) => tick(tab, 0, 1, 2, 5) },
  { name: "findings-panel", design: "41/findings.html", path: "/findings?panel=1" },
  { name: "findings-empty", design: "41/findings-none.html", path: "/findings?tag=payments&owner=Web" },
  { name: "findings-none", design: "41/findings-none.html", open: "size=none&as=j.hale", path: "/findings" },
  { name: "findings-hostile", open: "size=41&as=j.hale&hostile=1", path: "/findings?group=machine" },
  { name: "overview-hostile", open: "size=41&as=j.hale&hostile=1", path: "/" },
  { name: "finding-hostile", open: "size=41&as=j.hale&hostile=1", steps: finding("CVE-2024-6387", "bastion-02", "state=open") },
  { name: "findings-viewer", open: "size=41&as=l.costa", path: "/findings" },
  { name: "findings-wide", path: "/findings?columns=verdict&columns=severity&columns=work&columns=ticket&columns=first_seen&columns=checked&columns=owner" },
  { name: "findings-filtered", path: "/findings?verdict=exposed&verdict=potential&owner=&kev=false&due_within=30&state=open&internet=no&group=none" },
];

const fill = async (tab, values) => { for (const [name, v] of Object.entries(values)) await tab.fill(`[name=${name}]`, v); };
/* A finding that somebody has reported as fixed, and a scan that looks at it. */
const reportFixed = async (tab) => {
  await tab.evaluate(() => document.querySelectorAll("#change").forEach((d) => { d.open = true; })).catch(() => tab.click("#change summary"));
  await tab.selectOption("[name=work]", "reported_fixed");
  await submit(tab, "#change button[type=submit]");
};

const FINDING = [
  { name: "finding-exposed", design: "41/finding-cve-2024-6387-payments-ledger-reconciliation-worker-03.html", path: "/findings", steps: finding("CVE-2024-6387", LONG, "verdict=exposed") },
  { name: "finding-version-only", open: "size=500&as=j.hale", steps: finding("CVE-2026-115506", "k8s-node-a-04", "verdict=exposed_by_version") },
  { name: "finding-not-exposed", design: "41/finding-cve-2024-6387-bastion-02.html", steps: finding("CVE-2024-6387", "bastion-02") },
  { name: "finding-unread", design: "41/finding-cve-2024-47176-print-gw-01.html", steps: finding("CVE-2024-47176", "print-gw-01", "state=open") },
  { name: "finding-no-vendor-data", steps: finding("CVE-2024-6387", "legacy-erp-01") },
  { name: "finding-potential", steps: finding("CVE-2021-23017", "shop.example.com") },
  { name: "finding-not-checked", steps: finding("CVE-2021-3156", "legacy-billing-02") },
  { name: "finding-accepted", steps: finding("CVE-2021-3156", "legacy-erp-01") },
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
  await submit(tab, "a[href^='/exceptions/new']");
  for (const c of choices) await tab.check(c);
  if (values) { await fill(tab, values); await submit(tab, "main form button[type=submit]"); }
};
const CHANGES = [
  { name: "findings-confirm", design: "41/change.html", steps: chosen("detection=CVE-2024-6387&verdict=exposed", "accept", 4) },
  { name: "findings-confirm-error", design: "500/change-error.html", status: 400, steps: async (tab, base) => {
    await chosen("detection=CVE-2024-6387&verdict=exposed", "accept", 4)(tab, base);
    await submit(tab, "main form button[type=submit]");
  } },
  { name: "findings-confirm-mixed", steps: chosen("kev=true&verdict=exposed", "accept", 4) },
  { name: "findings-confirm-owner", steps: chosen("kev=true&verdict=exposed", "owner", 3) },
  { name: "findings-confirm-due", steps: chosen("kev=true&verdict=exposed", "due", 3) },
  { name: "findings-confirm-note", steps: chosen("kev=true&verdict=exposed", "note", 3) },
  { name: "findings-confirm-again", steps: chosen("kev=true&verdict=exposed", "again", 3) },
  { name: "findings-confirm-all", design: "500/change.html", open: "size=500&as=j.hale", path: "/findings/selection?state=open&state=accepted" },
  { name: "exception-new", design: "500/exception-new.html", steps: except() },
  { name: "exception-error", design: "500/exception-new-error.html", status: 400, steps: except("", { until: "" }) },
  { name: "exception-new-wide", design: "500/exception-new.html", steps: except("", null, ["[name=scope][value=tag]"]) },
  { name: "exception-new-blank", design: "500/exception-new-blank.html", path: "/exceptions/new" },
  { name: "filter-save", design: "500/view-save.html", path: "/findings/save-filter?owner=Data&kev=true&state=open" },
  { name: "error-not-found", design: "500/error-not-found.html", path: "/nothing/here", status: 404 },
  { name: "error-finding-gone", path: "/findings/aaaaaaaaaaaaaaaaaaaaaaaaaa", status: 404 },
  { name: "error-forbidden", design: "500/error-forbidden.html", open: "size=41&as=l.costa", path: "/exceptions/new", status: 403 },
];

module.exports = { pages: [...FINDINGS, ...FINDING, ...CHANGES, ...require("./pages_work.js").WORK, ...require("./pages_access.js").ACCESS, ...require("./pages_office.js").OFFICE], finding, tick, submit, fill, reportFixed, LONG };
