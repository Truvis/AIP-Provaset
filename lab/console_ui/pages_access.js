// The pages about machines and what the console needs to read them: the list,
// one machine, "Add a machine", import, access, host keys, SSH keys, discovery,
// scans and schedules. The fields of a line are described in pages.js.
"use strict";

const LONG = "payments-ledger-reconciliation-worker-03";
const NONE = "size=none&as=j.hale", FEW = "size=3&as=j.hale", MANY = "size=500&as=j.hale", ADMIN = "size=41&as=m.okafor", VIEWER = "size=41&as=l.costa", HOSTILE = "size=41&as=j.hale&hostile=1";
const SLOW = "size=41&as=j.hale&pace=10m", FAST = "size=41&as=j.hale&pace=5ms";
const submit = async (tab, selector) => { await Promise.all([tab.waitForEvent("load"), tab.click(selector)]); };
const fill = async (tab, values) => { for (const [id, v] of Object.entries(values)) await tab.fill("#" + id, v); };
const main = (text) => `main button:has-text("${text}")`;

/* One machine by its name, or one part of it. */
const machine = (name, part = "") => async (tab, base) => {
  await tab.goto(`${base}/machines?q=${encodeURIComponent(name)}`);
  const href = await tab.locator("tbody th.n a").first().getAttribute("href");
  await tab.goto(base + href.split("?")[0] + part);
};
/* The fingerprint in a text that has more, such as the kind of the key. */
const printed = (text) => text.match(/SHA256:[A-Za-z0-9+/]{43}/)[0];
/* A row of a list by a text in it. */
const row = (list, text) => async (tab, base) => { await tab.goto(base + list); await submit(tab, `tbody tr:has-text("${text}") th.n a`); };
const link = (at, text) => async (tab, base) => { await tab.goto(base + at); await submit(tab, `main a:has-text("${text}")`); };

/* "Add a machine" up to a step. */
const adding = (step, values = {}) => async (tab, base) => {
  await tab.goto(`${base}/machines/new`);
  await fill(tab, { addr: "10.30.0.13", mname: "db-replica-03", mtags: "database", ...values });
  await submit(tab, main("Continue"));
  if (step === "key") return;
  await submit(tab, main("I ran the commands"));
  if (step === "identity") return;
  const shown = printed(await tab.locator(".prints dd").first().textContent());
  if (step === "differs") { await tab.fill("#line", "256 SHA256:" + "A".repeat(43) + " root@web-05 (ED25519)"); await submit(tab, main("Compare")); return; }
  await tab.fill("#line", `256 ${shown} root@web-05 (ED25519)`);
  await submit(tab, main("Compare"));
  if (step === "same") return;
  await submit(tab, main("Approve this host key"));
  if (step === "access") return;
  await tab.waitForTimeout(400); await tab.reload();
  if (step === "read") return;
  await submit(tab, 'main a:has-text("Continue to the first scan")');
  if (step === "scan") return;
  await submit(tab, main("Start the first scan"));
  await tab.waitForTimeout(400); await tab.goto(tab.url().split("&")[0]);
};

const importing = (lines, more = async () => {}) => async (tab, base) => {
  await tab.goto(`${base}/machines/import`);
  await tab.click("details summary:has-text('Paste')");
  await tab.fill("#lines", lines);
  await submit(tab, main("Show what is in it"));
  await more(tab, base);
};
const HEAD = "name,address,port,user,credential,tags,owner\n";
const GOOD = ["web-05,10.20.1.15", "web-06,10.20.1.16", "web-07,10.20.1.17", "web-08,10.20.1.18", "web-09,10.20.1.19", "batch-01,10.20.6.11", "batch-02,10.20.6.12", "search-01,10.20.7.11", "search-02,10.20.7.12", "search-03,10.20.7.13"].map((l) => l + ",22,provaset,fleet,web,Web").join("\n") + "\n";
const BAD = "web-01-old,10.20.1.11,22,provaset,fleet,web,Web\nedge-lb-09,10.10.0.19,22,provaset,flet,edge,Platform\nbatch-03,203.0.113.40,22,provaset,fleet,,\nsearch-04,,22,provaset,fleet,,\ncron-01,10.20.8.11,seven,provaset,fleet,,\n";

const MACHINES = [
  { name: "machines", design: "41/machines.html", least: 85, path: "/machines" },
  { name: "machines-by-owner", design: "41/machines-owner.html", least: 80, path: "/machines?group=owner" },
  { name: "machines-by-unit", path: "/machines?group=unit" },
  // At the end of the list the bar for the selection covers no row.
  { name: "machines-selected", design: "41/machines.html", path: "/machines", steps: async (tab) => { for (const i of [0, 1, 2]) await tab.check(`input[data-item] >> nth=${i}`); await tab.evaluate(() => scrollTo(0, document.body.scrollHeight)); } },
  { name: "machines-3", design: "41/machines.html", open: FEW, path: "/machines" },
  { name: "machines-500", design: "500/machines.html", open: MANY, path: "/machines" },
  { name: "machines-500-by-owner", design: "500/machines-owner.html", open: MANY, path: "/machines?group=owner" },
  { name: "machines-none", design: "500/machines-none.html", least: 95, open: NONE, path: "/machines" },
  { name: "machines-empty", design: "500/machines-nomatch.html", path: "/machines?tag=payments&owner=Web" },
  { name: "machines-wide", path: "/machines?columns=address&columns=key&columns=importance&columns=internet&columns=added&columns=next&columns=tag" },
  { name: "machines-viewer", open: VIEWER, path: "/machines" },
  { name: "machines-hostile", open: HOSTILE, path: "/machines" },
  { name: "machines-key", design: "41/change-machines.html", path: "/machines?q=web-0", steps: async (tab) => { for (const i of [0, 1, 2]) await tab.check(`input[data-item] >> nth=${i}`); await tab.click(".bulk details summary"); await submit(tab, '.bulk button[value="key"]'); } },
  { name: "machines-all", design: "41/change-machines.html", least: 75, path: "/machines/selection" },
  { name: "machines-filter-save", path: "/machines/save-filter?tag=web" },
  { name: "machine", design: "41/machine-payments-ledger-reconciliation-worker-03.html", steps: machine(LONG) },
  { name: "machine-findings", design: "41/machine-payments-ledger-reconciliation-worker-03-findings.html", steps: machine(LONG, "/findings") },
  { name: "machine-findings-selected", design: "41/machine-payments-ledger-reconciliation-worker-03-findings.html", steps: async (tab, base) => { await machine(LONG, "/findings")(tab, base); if (await tab.locator("input[data-item] >> nth=0").isVisible()) await tab.check("input[data-item] >> nth=0"); await tab.evaluate(() => scrollTo(0, document.body.scrollHeight)); } },
  { name: "machine-activity", design: "41/machine-payments-ledger-reconciliation-worker-03-activity.html", steps: machine(LONG, "/activity") },
  { name: "machine-activity-people", steps: machine(LONG, "/activity?kind=person") },
  { name: "machine-access", design: "41/machine-payments-ledger-reconciliation-worker-03-access.html", steps: machine(LONG, "/access") },
  { name: "machine-scans", design: "41/machine-payments-ledger-reconciliation-worker-03-scans.html", steps: machine(LONG, "/scans") },
  { name: "machine-settings", design: "41/machine-payments-ledger-reconciliation-worker-03-settings.html", steps: machine(LONG, "/edit") },
  { name: "machine-settings-saved", design: "41/machine-payments-ledger-reconciliation-worker-03-settings.html", steps: async (tab, base) => { await machine(LONG, "/edit")(tab, base); await tab.fill("#mnote", "Reads the ledger at night."); await submit(tab, main("Save the changes")); } },
  { name: "machine-settings-refused", status: 400, steps: async (tab, base) => { await machine(LONG, "/edit")(tab, base); await tab.fill("#mname", ""); await tab.fill("#mtags", "x".repeat(70)); await submit(tab, main("Save the changes")); } },
  { name: "machine-not-checked-settings", design: "41/machine-print-gw-02-settings.html", steps: machine("print-gw-02", "/edit") },
  { name: "machine-reduced-settings", design: "41/machine-print-gw-01-settings.html", steps: machine("print-gw-01", "/edit") },
  { name: "machine-remove", design: "500/machine-remove.html", steps: machine(LONG, "/remove") },
  { name: "machine-not-checked", design: "41/machine-print-gw-02.html", steps: machine("print-gw-02") },
  { name: "machine-not-checked-findings", design: "41/machine-print-gw-02-findings.html", steps: machine("print-gw-02", "/findings") },
  { name: "machine-key-changed", design: "41/machine-legacy-billing-02.html", steps: machine("legacy-billing-02") },
  { name: "machine-not-checked-access", design: "41/machine-print-gw-02-access.html", steps: machine("print-gw-02", "/access") },
  { name: "machine-not-checked-scans", design: "41/machine-print-gw-02-scans.html", steps: machine("print-gw-02", "/scans") },
  { name: "machine-reduced", design: "41/machine-print-gw-01.html", steps: machine("print-gw-01") },
  { name: "machine-reduced-access", design: "41/machine-print-gw-01-access.html", steps: machine("print-gw-01", "/access") },
  { name: "machine-reduced-scans", design: "41/machine-print-gw-01-scans.html", steps: machine("print-gw-01", "/scans") },
  { name: "machine-web", design: "41/machine-shop.html", steps: machine("shop.example.com") },
  { name: "machine-web-findings", steps: machine("shop.example.com", "/findings") },
  { name: "machine-web-access", steps: machine("shop.example.com", "/access") },
  { name: "machine-web-scans", steps: machine("shop.example.com", "/scans") },
  { name: "machine-web-settings", steps: machine("shop.example.com", "/edit") },
  { name: "machine-never", design: "500/machine-dr-standby-01.html", steps: machine("kiosk-lobby-01") },
  { name: "machine-never-access", steps: machine("kiosk-lobby-01", "/access") },
  { name: "machine-never-findings", steps: machine("kiosk-lobby-01", "/findings") },
  { name: "machine-nothing-open", design: "41/machine-web-03.html", steps: machine("web-03") },
  { name: "machine-500", design: "500/machine-k8s-node-c-03.html", open: MANY, steps: machine("k8s-node-c-03") },
  { name: "machine-500-findings", open: MANY, steps: machine("k8s-node-c-03", "/findings") },
  { name: "machine-viewer", open: VIEWER, steps: machine(LONG) },
  { name: "machine-hostile", open: HOSTILE, steps: machine("bastion-02") },
  { name: "machine-hostile-findings", open: HOSTILE, steps: machine("bastion-02", "/findings") },
  { name: "machine-hostile-activity", open: HOSTILE, steps: machine("bastion-02", "/activity") },
  { name: "machine-hostile-access", open: HOSTILE, steps: machine("bastion-02", "/access") },
  { name: "machine-checking", open: SLOW, steps: async (tab, base) => { await machine("web-03")(tab, base); await submit(tab, main("Check again")); } },
];

const ADDING = [
  { name: "machine-new", design: "500/machine-new.html", path: "/machines/new" },
  { name: "machine-new-error", design: "500/machine-new-error.html", status: 400, steps: async (tab, base) => { await tab.goto(`${base}/machines/new`); await fill(tab, { addr: "203.0.113.40", port: "70000" }); await submit(tab, main("Continue")); } },
  { name: "machine-new-key", design: "500/machine-new-key.html", steps: adding("key") },
  { name: "machine-new-key-admin", design: "500/machine-new-key.html", open: ADMIN, steps: async (tab, base) => { await adding("key")(tab, base); await tab.click("main details.more summary >> nth=0"); } },
  { name: "machine-new-identity", design: "500/machine-new-identity.html", steps: adding("identity") },
  { name: "machine-new-identity-same", design: "500/machine-new-identity-same.html", steps: adding("same") },
  { name: "machine-new-identity-differs", design: "500/machine-new-identity-differs.html", steps: adding("differs") },
  { name: "machine-new-unreachable", design: "500/machine-new-unreachable.html", steps: adding("identity", { addr: "10.10.0.72", mname: "edge-lb-09" }) },
  { name: "machine-new-access-running", design: "500/machine-new-access-running.html", open: SLOW, steps: adding("access") },
  { name: "machine-new-access", design: "500/machine-new-access.html", open: FAST, steps: adding("read") },
  { name: "machine-new-access-refused", design: "500/machine-new-access-refused.html", open: FAST, steps: adding("read", { addr: "10.30.0.99", mname: "print-gw-04" }) },
  { name: "machine-new-scan", design: "500/machine-new-scan.html", open: FAST, steps: adding("scan") },
  { name: "machine-new-done", design: "500/machine-new-done.html", open: FAST, steps: adding("done") },
  { name: "machines-import", design: "500/import.html", path: "/machines/import" },
  { name: "machines-import-refused", design: "500/import-refused.html", status: 400, steps: importing("hostname;ip\nweb-05;10.20.1.15\n") },
  { name: "machines-import-preview", design: "500/import-preview.html", steps: importing(HEAD + GOOD + BAD) },
  { name: "machines-import-preview-ready", design: "500/import-preview.html", steps: importing(HEAD + GOOD) },
  { name: "machines-imported", design: "500/host-keys-imported.html", steps: importing(HEAD + GOOD, (tab) => submit(tab, main("Add 10 machines"))) },
];

/* Compares every new host key with what the page itself shows. */
const comparing = (change = (l) => l) => async (tab, base) => {
  await importing(HEAD + GOOD, (t) => submit(t, main("Add 10 machines")))(tab, base);
  const lines = await tab.$$eval("#new tbody tr", (rows) => rows.map((r) => `256 ${r.textContent.match(/SHA256:[A-Za-z0-9+/]{43}/)[0]} ${r.querySelector("th .host").textContent.trim()} (ED25519)`));
  await tab.fill("#list", change(lines).join("\n"));
  await submit(tab, main("Compare"));
};
const changed = machine("legacy-billing-02", "/host-key");

const ACCESS = [
  { name: "access", design: "41/access.html", path: "/access" },
  { name: "access-500", design: "500/access.html", open: MANY, path: "/access" },
  { name: "access-all-read", design: "500/access-all-read.html", open: "size=41&as=j.hale&allread=1", path: "/access" },
  { name: "access-none", open: NONE, path: "/access" },
  { name: "access-viewer", open: VIEWER, path: "/access" },
  { name: "access-hostile", open: HOSTILE, path: "/access" },
  { name: "access-checking", design: "500/access-run.html", open: SLOW, path: "/access", steps: (tab) => submit(tab, 'form[action="/access/check"] button') },
  { name: "access-checked", design: "500/access-checked.html", open: FAST, path: "/access", steps: async (tab) => { await submit(tab, 'form[action="/access/check"] button'); await tab.waitForTimeout(500); await tab.reload(); } },
  { name: "host-keys", design: "41/host-keys.html", path: "/host-keys" },
  { name: "host-keys-empty", design: "500/host-keys-none.html", open: "size=41&as=j.hale&allread=1", path: "/host-keys" },
  { name: "host-keys-viewer", open: VIEWER, path: "/host-keys" },
  { name: "host-keys-hostile", open: HOSTILE, path: "/host-keys" },
  { name: "host-keys-compared", design: "500/host-keys-compared.html", steps: comparing((l) => [l[0].replace(/SHA256:.{6}/, "SHA256:AAAAAA"), ...l.slice(2)]) },
  { name: "host-keys-refused", status: 400, path: "/host-keys", steps: (tab) => submit(tab, main("Compare")) },
  { name: "host-keys-confirm", design: "500/host-keys-confirm.html", steps: async (tab, base) => { await importing(HEAD + GOOD, (t) => submit(t, main("Add 10 machines")))(tab, base); await tab.evaluate(() => document.querySelectorAll("#new input[data-item]").forEach((x) => x.click())); await submit(tab, '.bulk button[value="approve"]'); } },
  { name: "host-keys-approved", design: "500/host-keys-approved.html", steps: async (tab, base) => { await comparing()(tab, base); await submit(tab, '.bulk button[value="approve"]'); } },
  { name: "host-key-changed", design: "500/host-key-changed.html", steps: changed },
  { name: "host-key-changed-asked", design: "500/host-key-changed-asked.html", steps: async (tab, base) => { await changed(tab, base); const l = await tab.locator(".prints dd").nth(1).textContent(); await tab.fill("#line", printed(l)); await submit(tab, main("Compare")); } },
  { name: "host-key-changed-decide", design: "500/host-key-changed-decide.html", open: ADMIN, steps: changed },
  { name: "host-key-changed-viewer", open: VIEWER, steps: changed },
  { name: "host-key-changed-refused", open: ADMIN, status: 400, steps: async (tab, base) => { await changed(tab, base); await submit(tab, main("Trust the new key")); } },
  { name: "machine-key-approved", open: ADMIN, steps: async (tab, base) => { await changed(tab, base); await tab.fill("#why", "It was installed again."); await submit(tab, main("Trust the new key")); } },
  { name: "machine-started-new", open: ADMIN, steps: async (tab, base) => { await changed(tab, base); await tab.check("input[value=new]"); await tab.fill("#why", "It is another machine."); await submit(tab, main("Trust the new key")); } },
];

const KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
const KEYS = [
  { name: "credentials", design: "41/keys.html", open: ADMIN, path: "/credentials" },
  { name: "credentials-operator", design: "41/keys.html", path: "/credentials" },
  { name: "credentials-empty", design: "500/keys-none.html", open: "size=none&as=m.okafor", steps: async (tab, base) => { await row("/credentials", "fleet")(tab, base); await submit(tab, main("Delete the key")); } },
  { name: "credential", design: "500/key-fleet.html", open: ADMIN, steps: row("/credentials", "fleet") },
  { name: "credential-unused", design: "500/key-unused.html", open: ADMIN, steps: row("/credentials", "fleet-2025") },
  // A machine got the key after the page with the button was opened.
  { name: "credential-delete-refused", design: "500/key-delete-refused.html", open: ADMIN, status: 409, steps: async (tab, base) => {
    await row("/credentials", "fleet")(tab, base);
    const at = new URL(tab.url()).pathname + "/delete";
    await Promise.all([tab.waitForEvent("load"), tab.evaluate((to) => { const f = document.createElement("form"); f.method = "post"; f.action = to; document.body.append(f); f.submit(); }, at)]);
  } },
  { name: "credential-new", design: "500/key-new.html", open: ADMIN, path: "/credentials/new" },
  { name: "credential-new-refused", open: ADMIN, status: 400, path: "/credentials/new", steps: (tab) => submit(tab, main("Make the key")) },
  { name: "credential-made", design: "500/key-made.html", open: ADMIN, path: "/credentials/new", steps: async (tab) => { await tab.fill("#kname", "fleet-2027"); await submit(tab, main("Make the key")); } },
  { name: "credential-import", design: "500/key-import.html", open: ADMIN, path: "/credentials/import" },
  { name: "credential-import-error", design: "500/key-import-error.html", open: ADMIN, status: 400, path: "/credentials/import", steps: async (tab) => { await fill(tab, { kname: "backup-2026", priv: KEY, pp: "wrong" }); await submit(tab, main("Store the key")); } },
];

const DISCOVERY = [
  { name: "discovery", design: "41/discovery.html", path: "/discovery" },
  { name: "discovery-off", design: "500/discovery-off.html", open: FEW, path: "/discovery" },
  { name: "discovery-refused", status: 400, path: "/discovery", steps: async (tab) => { await tab.fill("#part0", "10.20.0.0/16"); await tab.fill("#other", "99999"); await submit(tab, main("Search the network")); } },
  { name: "discovery-running", design: "500/discovery-running.html", path: "/discovery", steps: (tab) => submit(tab, main("Search the network")) },
  { name: "discovery-result", design: "500/discovery-result.html", steps: row("/discovery", "10.20.1.0/24") },
  { name: "discovery-empty", design: "500/discovery-nothing.html", steps: row("/discovery", "10.20.2.0/24") },
  { name: "discovery-stopped", steps: row("/discovery", "Stopped") },
  { name: "discovery-left-out", steps: async (tab, base) => { await row("/discovery", "10.20.1.0/24")(tab, base); await submit(tab, '.bulk button[formaction$="/leave-out"]'); } },
  { name: "discovery-add", design: "500/discovery-add.html", steps: async (tab, base) => { await row("/discovery", "10.20.1.0/24")(tab, base); await submit(tab, '.bulk button[value="add"]'); } },
];

const startAll = async (tab, base) => { await tab.goto(`${base}/scans/new`); await submit(tab, main("Start the scan")); };
const SCANS = [
  { name: "scans", design: "41/scans.html", path: "/scans" },
  { name: "scans-running", design: "41/scans.html", open: SLOW, steps: async (tab, base) => { await startAll(tab, base); await tab.goto(`${base}/scans`); } },
  { name: "scans-empty", design: "500/scans-none.html", open: "size=none&as=j.hale", path: "/scans" },
  { name: "scans-nothing", path: "/scans?q=nothing-has-this-name" },
  { name: "scans-viewer", open: VIEWER, path: "/scans?state=failed&state=interrupted" },
  { name: "scan-new", design: "41/scan-new.html", least: 70, path: "/scans/new" },
  { name: "scan-new-refused", status: 400, path: "/scans/new", steps: async (tab) => { await tab.check("input[value=names]"); await tab.fill("#names", "web-01\nnobody-knows-it"); await submit(tab, main("Start the scan")); } },
  { name: "scan-running", design: "41/scan-running.html", open: "size=41&as=j.hale&pace=400ms", steps: async (tab, base) => { await startAll(tab, base); await tab.waitForTimeout(2300); await tab.reload(); } },
  { name: "scan-running-500", design: "500/scan-running.html", open: "size=500&as=j.hale&pace=400ms", steps: async (tab, base) => { await startAll(tab, base); await tab.waitForTimeout(2300); await tab.reload(); } },
  { name: "scan-errors", design: "41/scan-done.html", steps: row("/scans?state=completed_with_errors", "25 Dec, 05:00") },
  { name: "scan-errors-500", design: "500/scan-done.html", open: MANY, steps: row("/scans?state=completed_with_errors", "25 Dec, 05:00") },
  { name: "scan-completed", design: "500/scan-one.html", steps: row("/scans", "24 Dec, 16:20") },
  { name: "scan-failed", design: "500/scan-failed.html", steps: row("/scans?state=failed", "16 Dec") },
  { name: "scan-interrupted", design: "500/scan-interrupted.html", steps: row("/scans?state=interrupted", "20 Dec") },
  { name: "scan-cancelled", design: "500/scan-cancelled.html", steps: row("/scans?state=cancelled", "24 Dec") },
  { name: "scan-late", steps: row("/scans", "23 Dec, 18:00") },
  { name: "scan-checked", steps: async (tab, base) => { await row("/scans", "24 Dec, 05:00")(tab, base); await tab.goto(tab.url().split("?")[0] + "?show=checked"); } },
  { name: "scan-not-checked", steps: async (tab, base) => { await row("/scans", "24 Dec, 05:00")(tab, base); await tab.goto(tab.url().split("?")[0] + "?show=failed"); } },
  { name: "scan-in-part", steps: async (tab, base) => { await row("/scans", "24 Dec, 05:00")(tab, base); await tab.goto(tab.url().split("?")[0] + "?show=part"); } },
  { name: "scan-machines-before", open: MANY, steps: async (tab, base) => { await row("/scans?state=completed_with_errors", "25 Dec, 05:00")(tab, base); await tab.goto(tab.url().split("?")[0] + "?show=failed&was_exposed=true"); } },
  { name: "scan-machines-filtered", open: MANY, steps: async (tab, base) => { await row("/scans?state=completed_with_errors", "25 Dec, 05:00")(tab, base); await tab.goto(tab.url().split("?")[0] + "?show=checked&owner=Web&q=web"); } },
  { name: "scan-hostile", open: HOSTILE, steps: row("/scans", "25 Dec, 05:00") },
];

/* A stop of everything, while a scan of all machines runs. */
const stopAll = async (tab, base, reason = "storage alarm") => { await startAll(tab, base); await submit(tab, 'a:has-text("Stop") >> nth=0'); await tab.fill("#reason", reason); await submit(tab, main("Stop everything")); };
const HALTED = "size=41&as=j.hale&stopped=1";
const STOP = [
  { name: "stop", path: "/stop" },
  { name: "stop-while-a-scan-runs", open: SLOW, steps: async (tab, base) => { await startAll(tab, base); await tab.goto(`${base}/stop`); } },
  { name: "stop-refused", status: 400, path: "/stop", steps: (tab) => submit(tab, main("Stop everything")) },
  { name: "stop-on", open: SLOW, steps: stopAll },
  { name: "stop-lifted", open: SLOW, steps: async (tab, base) => { await stopAll(tab, base); await submit(tab, main("Go on")); } },
  { name: "stop-bar", open: HALTED, path: "/" },
  { name: "stop-bar-viewer", open: "size=41&as=l.costa&stopped=1", path: "/findings" },
  { name: "stop-bar-long", open: SLOW, steps: async (tab, base) => { await stopAll(tab, base, "The storage of the second data centre answers slowly since the update of last night, and three databases have lost their connection to it. Please ask the storage team first, telephone 4711, before you go on here"); await tab.goto(`${base}/machines`); } },
  { name: "stop-check-refused", open: HALTED, status: 409, steps: async (tab, base) => { await machine("web-01")(tab, base); await submit(tab, "form[action$='/check'] button"); } },
  { name: "stop-scan-refused", open: HALTED, status: 400, path: "/scans/new", steps: (tab) => submit(tab, main("Start the scan")) },
];

const SCHEDULES = [
  { name: "schedules", design: "41/schedules.html", path: "/schedules" },
  { name: "schedules-empty", design: "500/schedules-none.html", open: NONE, path: "/schedules" },
  { name: "schedule-new", design: "500/schedule-new.html", path: "/schedules/new", steps: async (tab) => {
    await tab.fill("#name", "Web and edge, in the week"); await tab.check("input[name=what][value=tag]");
    await tab.check("input[name=tag][value=web]"); await tab.check("input[name=tag][value=edge]");
    await tab.check("input[name=cadence][value=weekly]"); for (const d of ["mon", "tue", "wed", "thu", "fri"]) await tab.check(`input[name=day][value=${d}]`);
    await fill(tab, { time: "12:00", zone: "Europe/Berlin" }); await submit(tab, main("Work out the next runs"));
  } },
  { name: "schedules-saved", design: "41/schedules.html", steps: async (tab, base) => { await row("/schedules", "Web and edge, weekdays")(tab, base); await submit(tab, main("Save the schedule")); } },
  { name: "schedule-error", design: "500/schedule-error.html", status: 400, path: "/schedules/new", steps: async (tab) => {
    await tab.fill("#name", "Web and edge, weekdays"); await tab.check("input[name=what][value=tag]"); await tab.check("input[name=tag][value=web]"); await tab.check("input[name=cadence][value=weekly]");
    await fill(tab, { time: "12:00", until: "11:30", zone: "Europe/Berln" }); await submit(tab, main("Save the schedule"));
  } },
  { name: "schedule", design: "500/schedule.html", steps: row("/schedules", "Nightly scan") },
  { name: "schedule-monthly", design: "500/schedule.html", steps: row("/schedules", "Legacy, once a month") },
  { name: "schedule-off", steps: row("/schedules", "Build machines") },
];

module.exports = { ACCESS: [...MACHINES, ...ADDING, ...ACCESS, ...KEYS, ...DISCOVERY, ...SCANS, ...STOP, ...SCHEDULES], machine, row, link, adding, importing, comparing, startAll, printed, HEAD, GOOD, BAD, main };
