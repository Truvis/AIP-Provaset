// The pages about the work on findings: fixes, exceptions, closed findings,
// saved filters, search, detections and the review workspace. The fields of a
// line are described in pages.js.
"use strict";

const H = "size=41&as=j.hale&hostile=1", R = "size=41&as=r.lindqvist";
const submit = async (tab, selector) => { await Promise.all([tab.waitForEvent("load"), tab.click(selector)]); };
/* From a list to the page of the row that has a text. */
const row = (list, text) => async (tab, base) => { await tab.goto(base + list); await submit(tab, `tbody tr:has-text("${text}") a.main`); };
/* Answers all questions of a review file, except the last ones. */
const answer = async (tab, leave = 0, value = "yes") => {
  const ids = await tab.$$eval(".ask", (l) => l.map((x) => x.id));
  for (const id of ids.slice(0, ids.length - leave)) await tab.check(`#${id} input[value=${value}]`);
};
const open = (cve) => (tab, base) => tab.goto(`${base}/review/${cve}`);

const FIXES = [
  { name: "fixes", design: "fixes.html", path: "/fixes" },
  { name: "fixes-owner", design: "fixes-owner.html", path: "/fixes?owner=Platform" },
  { name: "fixes-3", design: "fixes-3.html", open: "size=3&as=j.hale", path: "/fixes" },
  { name: "fixes-500", design: "fixes-500.html", open: "size=500&as=j.hale", path: "/fixes" },
  { name: "fixes-none", open: "size=none&as=j.hale", path: "/fixes" },
  { name: "fixes-empty", path: "/fixes?q=nothing-has-this-name" },
  { name: "fixes-viewer", open: "size=41&as=l.costa", path: "/fixes" },
  { name: "fixes-hostile", open: H, path: "/fixes" },
  { name: "fix", design: "fix.html", steps: row("/fixes?platform=debian+12&q=openssh", "openssh") },
  { name: "fix-500", design: "fix-500.html", open: "size=500&as=j.hale", steps: row("/fixes?platform=debian+12&q=expat", "expat") },
  { name: "fix-owner", steps: row("/fixes?owner=Platform", "openssh") },
  { name: "fix-hostile", open: H, steps: row("/fixes", "openssh") },
  { name: "closed", design: "closed.html", path: "/findings/closed" },
  { name: "closed-late", path: "/findings/closed?closed_within=90&due_met=false" },
  { name: "closed-gone", path: "/findings/closed?why=machine_removed&closed_within=90" },
  { name: "closed-empty", path: "/findings/closed?q=nothing-has-this-name" },
  { name: "closed-none", open: "size=none&as=j.hale", path: "/findings/closed" },
  { name: "closed-hostile", open: H, path: "/findings/closed?closed_within=90" },
  { name: "filter-save-fixes", path: "/fixes/save-filter?owner=Platform" },
  { name: "filters-none", path: "/findings/save-filter" },
  { name: "filters", steps: async (tab, base) => {
    for (const [name, at] of [["Late at the data team", "/findings/save-filter?owner=Data&overdue=true"], ["Closed too late", "/findings/save-filter?state=resolved&due_met=false&closed_within=30"], ["Updates of Platform", "/fixes/save-filter?owner=Platform"]]) {
      await tab.goto(base + at);
      await tab.fill("[name=name]", name);
      await submit(tab, "main form.confirm button[type=submit]");
    }
    await tab.goto(`${base}/findings/save-filter`);
  } },
  { name: "filter-save-refused", status: 400, steps: async (tab, base) => { await tab.goto(`${base}/findings/save-filter?owner=Data`); await submit(tab, "main form.confirm button[type=submit]"); } },
];

const EXCEPTIONS = [
  { name: "exceptions", design: "exceptions.html", path: "/exceptions" },
  { name: "exceptions-ended", design: "exceptions-ended.html", steps: async (tab, base) => {
    await row("/exceptions", "CVE-2022-41741")(tab, base);
    await submit(tab, "form[action='/exceptions/revoke'] button[type=submit]");
  } },
  { name: "exceptions-only-ended", path: "/exceptions?state=ended" },
  { name: "exceptions-empty", design: "exceptions-empty.html", open: "size=3&as=j.hale", path: "/exceptions" },
  { name: "exceptions-nothing", path: "/exceptions?q=nothing-has-this-name" },
  { name: "exceptions-viewer", open: "size=41&as=l.costa", path: "/exceptions" },
  { name: "exceptions-hostile", open: H, path: "/exceptions" },
  { name: "exception", design: "exception.html", steps: row("/exceptions?kind=accepted_risk", "CVE-2021-3156") },
  { name: "exception-false-alarm", design: "exception-false-alarm.html", steps: row("/exceptions?kind=false_alarm", "CVE-2023-4911"), least: 80, why: "the history of a scan that changed nothing is not kept, and the installed versions differ" },
  { name: "exception-viewer", open: "size=41&as=l.costa", steps: row("/exceptions?kind=accepted_risk", "CVE-2021-3156") },
  { name: "exception-hostile", open: H, steps: row("/exceptions?kind=accepted_risk", "CVE-2021-3156") },
  { name: "exception-extend-refused", status: 400, steps: async (tab, base) => {
    await row("/exceptions?kind=accepted_risk", "CVE-2021-3156")(tab, base);
    await tab.evaluate(() => document.querySelectorAll("details").forEach((d) => { d.open = true; }));
    await tab.fill("[name=until]", "2020-01-01");
    await tab.fill("[name=why2]", "");
    await submit(tab, "form[action='/exceptions/extend'] button[type=submit]");
  } },
];

const SEARCH = [
  { name: "search", design: "search.html", path: "/search?q=nginx" },
  { name: "search-cve", design: "search-cve.html", path: "/search?q=CVE-2024-6387" },
  { name: "search-cve-unknown", path: "/search?q=CVE-2026-990012" },
  { name: "search-machine", design: "search-machine.html", path: "/search?q=print-gw" },
  { name: "search-empty", design: "search-empty.html", path: "/search?q=billing-04", least: 80, why: "only an admin can read the audit log, so only an admin is sent there, and the owner of a finding is not searched" },
  { name: "search-blank", path: "/search" },
  { name: "search-none", open: "size=none&as=l.costa", path: "/search?q=nginx" },
  { name: "search-500", open: "size=500&as=j.hale", path: "/search?q=linux" },
  { name: "search-hostile", open: H, path: "/search?q=script" },
];

const DETECTIONS = [
  { name: "detections", design: "detections.html", open: "size=500&as=j.hale", path: "/detections" },
  { name: "detections-41", path: "/detections" },
  { name: "detections-none", open: "size=none&as=j.hale", path: "/detections" },
  { name: "detections-list", design: "detections-list.html", open: "size=500&as=j.hale", path: "/detections?origin=feed", least: 85, why: "the sample invents most of the version data, and in how many platforms each flaw is" },
  { name: "detections-search", design: "detections-search.html", open: "size=500&as=j.hale", path: "/detections?q=expat", least: 60, why: "the sample has the 18 flaws of expat that hit its machines, the design has 79" },
  { name: "detections-empty", design: "detections-empty.html", open: "size=500&as=j.hale", path: "/detections?q=CVE-2026-990012" },
  { name: "detections-nothing", path: "/detections?q=nothing-has-this-name" },
  { name: "detections-hostile", open: H, path: "/detections" },
  { name: "detection", design: "detection.html", path: "/detections/CVE-2024-6387" },
  { name: "detection-version-only", design: "detection-version-only.html", open: "size=500&as=j.hale", path: "/detections/CVE-2026-115506" },
  { name: "detection-web", path: "/detections/CVE-2021-23017" },
  { name: "detection-hostile", open: H, path: "/detections/CVE-2024-6387" },
];

const REVIEW = [
  { name: "review", design: "review.html", open: R, path: "/review" },
  { name: "review-empty", design: "review-empty.html", open: "size=3&as=r.lindqvist", path: "/review" },
  { name: "review-hostile", open: R + "&hostile=1", path: "/review" },
  { name: "review-forbidden", open: "size=41&as=j.hale", path: "/review", status: 403 },
  { name: "review-item", design: "review-item.html", open: R, steps: open("CVE-2024-6387") },
  { name: "review-item-not-ready", open: R, steps: open("CVE-2025-4598") },
  { name: "review-item-rejected", open: R, steps: open("CVE-2024-48990") },
  { name: "review-item-hostile", open: R + "&hostile=1", steps: open("CVE-2024-6387") },
  { name: "review-item-tried", open: R, steps: async (tab, base) => { await open("CVE-2024-6387")(tab, base); await submit(tab, "button[value=evaluate]"); } },
  { name: "review-item-open", design: "review-item-open.html", open: R, status: 400, steps: async (tab, base) => {
    await open("CVE-2024-6387")(tab, base);
    await answer(tab, 3);
    await submit(tab, "button[value=approve]");
  } },
  { name: "review-item-changed", design: "review-item-changed.html", open: R, status: 409, steps: async (tab, base) => {
    await open("CVE-2024-6387")(tab, base);
    await answer(tab);
    const other = await tab.context().newPage();
    await other.goto(`${base}/demo/edit-file?id=CVE-2024-6387&next=/review`);
    await other.close();
    await submit(tab, "button[value=approve]");
  } },
  { name: "review-approved", design: "review-approved.html", open: R, steps: async (tab, base) => {
    await open("CVE-2024-6387")(tab, base);
    await answer(tab);
    await submit(tab, "button[value=approve]");
  } },
  { name: "review-rejected", design: "review-rejected.html", open: R, steps: async (tab, base) => {
    await open("CVE-2024-6387")(tab, base);
    await tab.fill("[name=comment]", "The second mitigation is missing. The vendor names a drop-in file for the service.");
    await submit(tab, "button[value=reject]");
  } },
];

module.exports = { WORK: [...FIXES, ...EXCEPTIONS, ...SEARCH, ...DETECTIONS, ...REVIEW] };
