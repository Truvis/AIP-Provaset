// The logs of scans, "why not", the support bundle, what is known about attacks,
// and the log of the console. The fields of a line are described in pages.js.
"use strict";

const LONG = "payments-ledger-reconciliation-worker-03";
const FEW = "size=3&as=j.hale", MANY = "size=500&as=j.hale", ADMIN = "size=41&as=m.okafor", VIEWER = "size=41&as=l.costa", HOSTILE = "size=41&as=j.hale&hostile=1";
const submit = async (tab, selector) => { await Promise.all([tab.waitForEvent("load"), tab.click(selector)]); };

/* A machine by its name, then its part "Log", or another page of that run. */
const machine = async (tab, base, name) => {
  await tab.goto(`${base}/machines?q=${encodeURIComponent(name)}`);
  return (await tab.locator("tbody th.n a").first().getAttribute("href")).split("?")[0];
};
const log = (name, query = "", page = "log") => async (tab, base) => {
  await tab.goto(base + await machine(tab, base, name));
  const href = await tab.locator('nav.tabs a[href*="/scans/"][href$="/log"]').getAttribute("href");
  await tab.goto(base + href.replace(/log$/, page) + query);
};
const why = (name, cve = "") => async (tab, base) => { await tab.goto(`${base}${await machine(tab, base, name)}/why${cve && "?cve=" + cve}`); };
/* A check that takes long, and its log while it runs. */
const live = async (tab, base) => {
  await tab.goto(base + await machine(tab, base, "print-gw-01"));
  await submit(tab, 'main button:has-text("Check again")');
  await tab.waitForTimeout(5000);
  await log("print-gw-01")(tab, base);
  await tab.waitForTimeout(400);
};

const pages = [
  { name: "logs", design: "41/logs.html", least: 50, path: "/logs" },
  { name: "logs-500", design: "500/logs.html", least: 50, open: MANY, path: "/logs" },
  { name: "logs-3", open: FEW, path: "/logs" },
  { name: "logs-none", open: "size=none&as=j.hale", path: "/logs" },
  { name: "logs-viewer", open: VIEWER, path: "/logs" },
  { name: "logs-hostile", open: HOSTILE, path: "/logs?group=none&days=30" },
  { name: "logs-detection", design: "41/logs-detection.html", least: 55, path: "/logs?group=detection" },
  { name: "logs-cause", design: "41/logs-cause.html", least: 55, path: "/logs?group=cause" },
  { name: "logs-machine", path: "/logs?group=machine&days=7" },
  { name: "logs-scan", path: "/logs?group=scan&days=7" },
  { name: "logs-flat", open: MANY, path: "/logs?group=none&problems=true&days=7&kind=ssh" },
  { name: "logs-text", path: "/logs?q=sshd_config&days=30" },
  { name: "logs-empty", path: "/logs?q=nothing-has-this-name" },
  { name: "log-search", steps: async (tab, base) => { await tab.goto(`${base}/logs?kind=discovery&days=30&group=none`); await submit(tab, "tbody th.n a >> nth=0"); } },
  { name: "log-content", steps: async (tab, base) => { await tab.goto(`${base}/logs?kind=content&days=30&group=none`); await submit(tab, "tbody th.n a >> nth=0"); } },

  { name: "machine-log", design: "41/machine-print-gw-01-log.html", least: 55, steps: log("print-gw-01") },
  { name: "machine-log-all", design: "500/log-all.html", least: 45, open: MANY, steps: log("print-gw-01", "?lines=all") },
  { name: "machine-log-open", steps: async (tab, base) => { await log("print-gw-01", "?lines=all")(tab, base); await tab.click("#l8-d > summary"); } },
  { name: "machine-log-part", steps: log("print-gw-01", "?lines=all&detection=CVE-2024-47176") },
  { name: "machine-log-nothing", steps: log("print-gw-01", "?q=no-line-has-this") },
  { name: "machine-log-login", steps: log("print-gw-02") },
  { name: "machine-log-key", design: "41/machine-legacy-billing-02-log.html", least: 55, steps: log("legacy-billing-02") },
  { name: "machine-log-long", steps: log(LONG) },
  { name: "machine-log-viewer", open: VIEWER, steps: log("print-gw-01") },
  { name: "machine-log-hostile", open: HOSTILE, steps: log("bastion-02", "?lines=all") },
  { name: "machine-log-live", design: "500/log-live.html", least: 40, open: "size=41&as=j.hale&pace=40s", steps: live },
  { name: "facts", steps: log("print-gw-01", "", "facts") },
  { name: "facts-packages", open: ADMIN, steps: async (tab, base) => { await log(LONG, "", "facts")(tab, base); await submit(tab, ".facets a >> nth=1").catch(() => {}); } },
  { name: "bundle", design: "500/bundle.html", least: 45, steps: log("print-gw-01", "?cve=CVE-2024-47176", "bundle") },
  { name: "bundle-admin", open: ADMIN, steps: log("print-gw-01", "?cve=CVE-2024-47176&facts=true&real_names=true", "bundle") },
  { name: "bundle-refused", status: 400, steps: log("print-gw-01", "?cve=nonsense", "bundle") },
  { name: "bundle-hostile", open: HOSTILE, steps: log("bastion-02", "?cve=CVE-2024-6387&facts=true", "bundle") },

  { name: "why", design: "500/why.html", least: 45, steps: why("print-gw-01", "CVE-2023-4911") },
  { name: "why-has", design: "500/why-has.html", least: 45, steps: why("print-gw-01", "CVE-2024-47176") },
  { name: "why-unknown", design: "500/why-unknown.html", least: 45, steps: why("print-gw-01", "CVE-2026-990012") },
  { name: "why-not-read", steps: why("print-gw-02", "CVE-2024-6387") },
  { name: "why-long", steps: why(LONG, "CVE-2024-6387") },
  { name: "why-all", design: "500/why-all.html", least: 50, steps: why("print-gw-01") },
  { name: "why-refused", status: 400, steps: why("print-gw-01", "anything") },
  { name: "why-viewer", open: VIEWER, steps: why("print-gw-01", "CVE-2024-47176") },
  { name: "why-hostile", open: HOSTILE, steps: why("bastion-02", "CVE-2024-6387") },

  { name: "attack-data", design: "500/attack-data.html", least: 60, open: ADMIN, path: "/settings/attacks" },
  { name: "attack-data-viewer", open: VIEWER, path: "/settings/attacks" },
  { name: "attack-changes", open: ADMIN, path: "/attacks/changes" },
  { name: "attack-changes-one", open: ADMIN, path: "/attacks/changes?cve=CVE-2024-6387" },
  { name: "cve-attacked", design: "500/cve-2023-4911.html", least: 60, open: MANY, path: "/cve/CVE-2023-4911" },
  { name: "cve-machines", open: MANY, path: "/cve/CVE-2024-6387?mark=not_known" },
  { name: "cve-machines-clear", path: "/cve/CVE-2024-6387?mark=has_not" },
  { name: "console-log", design: "500/console-log.html", least: 50, open: ADMIN, path: "/settings/log" },
  { name: "console-log-problems", open: ADMIN, path: "/settings/log?show=problems" },
];

module.exports = { LOGS: pages };
