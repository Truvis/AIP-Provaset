// The pages that the harness opens. Add a line for every page and every state
// that you build. The names are those of the design where it has the page.
//
//   name    what the pictures and the messages are called
//   design  the page of design/ it is compared with. Left out: no comparison
//   open    the query of /demo/open: size, as, stale, allread, pace
//   path    where to go first
//   steps   what to do there before the page is looked at
//   status  the expected status when it is not 200
//   least   how much of the outline of the design must be there, in percent
//   why     why it is not all of it
"use strict";

const LONG = "payments-ledger-reconciliation-worker-03";
/* Opens the finding of a flaw on a machine by its row in the list. */
const finding = (cve, machine, query = "") => async (tab, base) => {
  await tab.goto(`${base}/findings?group=none&detection=${cve}&${query || "q=" + encodeURIComponent(machine)}`);
  await submit(tab, `tbody tr:has-text("${machine}") a.main`);
};
const submit = async (tab, selector) => { await Promise.all([tab.waitForEvent("load"), tab.click(selector)]); };
const tick = async (tab, ...labels) => { for (const l of labels) await tab.check(`input[data-item] >> nth=${l}`); };

const FINDINGS = [
  { name: "overview", design: "overview.html", path: "/" },
  { name: "overview-3", design: "overview-3.html", open: "size=3&as=m.okafor", path: "/", least: 85, why: "the next steps have the fixed names of the overview" },
  { name: "overview-500", design: "overview-500.html", open: "size=500&as=j.hale", path: "/" },
  { name: "overview-500-by-tag", design: "overview-500-by-tag.html", open: "size=500&as=j.hale", path: "/?by=tag" },
  { name: "overview-none", design: "overview-none.html", open: "size=none&as=j.hale", path: "/" },
  { name: "overview-stale", design: "overview-stale.html", open: "size=41&as=j.hale&stale=1", path: "/" },
  { name: "overview-all-read", open: "size=41&as=j.hale&allread=1", path: "/" },
  { name: "overview-viewer", open: "size=41&as=l.costa", path: "/" },
  { name: "findings", design: "findings.html", path: "/findings" },
  { name: "findings-3", design: "findings-3.html", open: "size=3&as=j.hale", path: "/findings" },
  { name: "findings-500", design: "findings-500.html", open: "size=500&as=j.hale", path: "/findings", least: 80 },
  { name: "findings-by-machine", design: "findings-by-machine.html", path: "/findings?group=machine" },
  { name: "findings-by-update", path: "/findings?group=update" },
  { name: "findings-flat", design: "findings-flat.html", path: "/findings?group=none" },
  { name: "findings-selected", design: "findings-selected.html", path: "/findings", steps: (tab) => tick(tab, 0, 1, 2, 5) },
  { name: "findings-panel", design: "findings-panel.html", path: "/findings?panel=1", least: 80 },
  { name: "findings-empty", design: "findings-empty.html", path: "/findings?tag=payments&owner=Web" },
  { name: "findings-none", design: "findings-none.html", open: "size=none&as=j.hale", path: "/findings", least: 70, why: "the design shows the estate of 3 machines before its first scan" },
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
  await tab.evaluate(() => document.querySelectorAll("details.edit").forEach((d) => { d.open = true; })).catch(() => tab.click("details.edit summary"));
  await tab.selectOption("[name=work]", "reported_fixed");
  await submit(tab, "details.edit button[type=submit]");
};

const FINDING = [
  { name: "finding-exposed", design: "finding-exposed.html", path: "/findings", steps: finding("CVE-2024-6387", LONG, "verdict=exposed") },
  { name: "finding-version-only", design: "finding-version-only.html", open: "size=500&as=j.hale", steps: finding("CVE-2026-115506", "k8s-node-a-04", "verdict=exposed_by_version") },
  { name: "finding-not-exposed", design: "finding-not-exposed.html", steps: finding("CVE-2024-6387", "bastion-02") },
  { name: "finding-unread", design: "finding-unread.html", steps: finding("CVE-2024-47176", "print-gw-01", "state=open") },
  { name: "finding-no-vendor-data", steps: finding("CVE-2024-6387", "legacy-erp-01") },
  { name: "finding-potential", steps: finding("CVE-2021-23017", "shop.example.com") },
  { name: "finding-not-checked", steps: finding("CVE-2021-3156", "legacy-billing-02") },
  { name: "finding-accepted", steps: finding("CVE-2021-3156", "legacy-erp-01") },
  { name: "finding-viewer", open: "size=41&as=l.costa", steps: finding("CVE-2024-6387", LONG, "verdict=exposed") },
  { name: "finding-changed", steps: async (tab, base) => { await finding("CVE-2024-6387", LONG)(tab, base); await reportFixed(tab); } },
  { name: "finding-form-refused", status: 400, steps: async (tab, base) => {
    await finding("CVE-2024-6387", LONG)(tab, base);
    await tab.click("details.edit summary");
    await fill(tab, { due: "2020-01-01", ticket: "javascript:alert(1)" });
    await submit(tab, "details.edit button[type=submit]");
  } },
  { name: "finding-checking", design: "finding-checking.html", open: "size=41&as=j.hale&pace=10m", steps: async (tab, base) => {
    await finding("CVE-2024-6387", LONG)(tab, base);
    await submit(tab, "form[action$='/check'] button");
  } },
  { name: "finding-resolved", design: "finding-resolved.html", open: "size=41&as=j.hale&pace=20ms", steps: async (tab, base) => {
    await finding("CVE-2024-6387", LONG)(tab, base);
    await reportFixed(tab);
    await submit(tab, "form[action$='/check'] button");
    await tab.waitForTimeout(400);
    await tab.reload();
  }, least: 75, why: "facts of a machine are not kept after a finding was closed, so the comparison has version, verdict and content" },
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
  { name: "findings-confirm", design: "findings-confirm.html", steps: chosen("detection=CVE-2024-6387&verdict=exposed", "accept", 4), least: 75, why: "the design chose findings of two flaws. Decision U2 allows one per exception" },
  { name: "findings-confirm-error", design: "findings-confirm-error.html", status: 400, steps: async (tab, base) => {
    await chosen("detection=CVE-2024-6387&verdict=exposed", "accept", 4)(tab, base);
    await submit(tab, "main form button[type=submit]");
  }, least: 70, why: "the design chose findings of two flaws" },
  { name: "findings-confirm-mixed", steps: chosen("kev=true&verdict=exposed", "accept", 4) },
  { name: "findings-confirm-owner", steps: chosen("kev=true&verdict=exposed", "owner", 3) },
  { name: "findings-confirm-due", steps: chosen("kev=true&verdict=exposed", "due", 3) },
  { name: "findings-confirm-note", steps: chosen("kev=true&verdict=exposed", "note", 3) },
  { name: "findings-confirm-again", steps: chosen("kev=true&verdict=exposed", "again", 3) },
  { name: "findings-confirm-all", design: "findings-confirm-all.html", open: "size=500&as=j.hale", path: "/findings/selection?state=open&state=accepted" },
  { name: "exception-new", design: "exception-new.html", steps: except() },
  { name: "exception-error", design: "exception-error.html", status: 400, steps: except("", { why: "", until: "" }) },
  { name: "exception-new-wide", design: "exception-new-wide.html", steps: except("", null, ["[name=scope][value=tag]"]) },
  { name: "exception-new-blank", design: "exception-new-blank.html", path: "/exceptions/new" },
  { name: "filter-save", design: "filter-save.html", path: "/findings/save-filter?owner=Data&kev=true&state=open" },
  { name: "error-not-found", design: "error-not-found.html", path: "/nothing/here", status: 404 },
  { name: "error-finding-gone", path: "/findings/aaaaaaaaaaaaaaaaaaaaaaaaaa", status: 404 },
  { name: "error-forbidden", design: "error-forbidden.html", open: "size=41&as=l.costa", path: "/exceptions/new", status: 403, least: 60, why: "the design names the audit log" },
];

module.exports = { pages: [...FINDINGS, ...FINDING, ...CHANGES, ...require("./pages_work.js").WORK, ...require("./pages_access.js").ACCESS, ...require("./pages_office.js").OFFICE], finding, tick, submit, fill, reportFixed, LONG };
