// Scans, with plans, the log of one machine, the file for support and the stop. The ids are made as the sample makes them.
"use strict";
const crypto = require("crypto");
const LETTERS = "abcdefghijklmnopqrstuvwxyz234567";
const id = (kind, name) => { const sum = crypto.createHash("sha256").update(kind + "/" + name).digest(); let bits = ""; for (const b of sum) bits += b.toString(2).padStart(8, "0"); return bits.match(/.{5}/g).slice(0, 26).map((x) => LETTERS[parseInt(x, 2)]).join(""); };
const scan = (name) => "/scans/" + id("scan", name), plan = (name) => "/scans/plans/" + id("schedule", name);
const NIGHT = scan("nightly 25"), DAY = scan("of 2026-12-22"), log = (n) => `${NIGHT}/machines/${n}/log`, LOGIN = log(30), SETTINGS = log(29), LONG = log(28);

async function press(tab, selector) { await Promise.all([tab.waitForNavigation({ waitUntil: "load" }), tab.click(selector)]); }
/* A scan of all machines that stays where it is. */
const start = (then) => async (tab, base) => { await press(tab, ".when-now"); if (then) await then(tab, base); };
const slow = { pace: "1h" }, form = { path: "/scans/new", open: slow };
/* Every machine of the estate is paused, and the form is opened again. */
async function pauseAll(tab) {
  for (const m of await tab.locator('input[name="machine"]').evaluateAll((l) => l.map((x) => x.value))) await tab.request.patch(new URL("/api/v1/machines/" + m, tab.url()).href, { data: { enabled: false }, headers: { "Sec-Fetch-Site": "same-origin", Origin: new URL(tab.url()).origin } });
  await tab.reload();
}

module.exports = [
  { path: "/scans" }, { path: "/scans?page=2" }, { path: "/scans", as: "l.costa" }, { path: "/scans", size: "500" }, { path: "/scans", size: "1" }, { path: "/scans", size: "1w" }, { path: "/scans", size: "3" }, { path: "/scans", size: "none" }, { path: "/scans", size: "none", as: "l.costa" }, { path: "/scans", open: { hostile: 1 } },
  { path: "/scans?st=plan" }, { path: "/scans?st=not&st=stop" }, { path: "/scans?st=plan&machine=" + id("machine", "web-01") }, { path: "/scans?colour=red", status: 400 },
  { name: "runs-list", ...form, steps: start((tab, base) => tab.goto(base + "/scans")) }, { name: "runs-list-500", ...form, size: "500", steps: start((tab, base) => tab.goto(base + "/scans")) }, { name: "runs-list-3", ...form, size: "3", steps: start((tab, base) => tab.goto(base + "/scans")) }, { name: "runs-list-hostile", path: "/scans/new", open: { ...slow, hostile: 1 }, steps: start((tab, base) => tab.goto(base + "/scans")) },
  { name: "runs", ...form, steps: start() }, { name: "runs-half", path: "/scans/new", open: { pace: "3s" }, steps: start(async (tab) => { await tab.waitForTimeout(3400); await tab.reload(); }) }, { name: "runs-500", ...form, size: "500", steps: start() }, { name: "runs-one", ...form, size: "1", steps: start() }, { name: "runs-hostile", path: "/scans/new", open: { ...slow, hostile: 1 }, steps: start() },
  { name: "left-out", ...form, steps: start((tab) => press(tab, ".do2 button")) },
  { name: "refuses", path: "/scans/new?machine=" + id("machine", "print-gw-02"), open: { pace: "1ms" }, steps: start(async (tab) => { await tab.waitForTimeout(100); await tab.reload(); }) },
  { name: "paused", path: "/scans/new", size: "1", steps: pauseAll }, { path: "/scans?plan=" + id("schedule", "Nightly scan") }, { path: "/scans?page=99" },
  { path: "/scans/new" }, { path: "/scans/new?machine=" + id("machine", "web-01") }, { path: "/scans/new?s=rep" }, { path: "/scans/new?s=once", size: "500" }, { path: "/scans/new", size: "none" }, { path: "/scans/new", open: { hostile: 1 } }, { path: "/scans/new", open: { stopped: 1 } }, { path: "/scans/new", as: "l.costa", status: 403 },
  { name: "new-wrong", path: "/scans/new?s=rep", refused: 422, steps: async (tab) => { await tab.evaluate(() => { const f = document.querySelector("#scan-form, form.page-form"); f.querySelector('[name=m][value=some]').checked = true; f.noValidate = true; f.querySelector("[name=zone]").value = "Europe/Berln"; }); await press(tab, ".when-plan"); } },
  { name: "beside", path: "/scans", steps: async (tab) => { if (!await tab.evaluate(() => document.documentElement.classList.contains("on"))) return; await tab.click("a[data-form]"); await tab.waitForSelector("dialog[open]"); } },
  { path: NIGHT }, { path: NIGHT + "?page=2" }, { path: NIGHT, as: "l.costa" }, { path: NIGHT, size: "500" }, { path: scan("first"), size: "3" }, { path: scan("first"), size: "1" }, { path: NIGHT, size: "1" }, { path: NIGHT, open: { hostile: 1 } }, { path: NIGHT + "?in=nothing-has-this-name" }, { path: DAY }, { path: DAY, size: "500" }, { path: DAY + "?news=all", size: "500" }, { path: scan("of 2026-12-15") },
  { path: scan("stopped 24") }, { path: scan("nightly 20") }, { path: scan("deploy 16") }, { path: scan("office 23") }, { path: "/scans/" + "a".repeat(26), status: 404 },
  { path: plan("Nightly scan") }, { path: plan("Build machines, every 8 hours") }, { path: plan("Nightly scan"), open: { hostile: 1 } }, { name: "delete", path: plan("Nightly scan"), steps: (tab) => press(tab, 'button[value="delete"]') },
  { path: SETTINGS }, { path: SETTINGS + "?lines=all" }, { path: SETTINGS + "?lines=problems" }, { path: SETTINGS + "?q=nothing-has-this-name" }, { path: SETTINGS, as: "l.costa" }, { path: LOGIN }, { path: LOGIN, as: "l.costa" }, { path: log(16) }, { path: log(20) }, { path: LONG }, { path: SETTINGS, open: { hostile: 1 } }, { path: SETTINGS + "?lines=all", open: { hostile: 1 } },
  { name: "log-runs", ...form, size: "1", steps: start((tab, base) => tab.goto(tab.url() + "/machines/0/log")) },
  { path: SETTINGS.replace("/log", "/bundle") }, { path: SETTINGS.replace("/log", "/bundle?facts=true&real_names=true"), as: "m.okafor" }, { path: SETTINGS.replace("/log", "/bundle?cve=nonsense"), status: 422 },
  { path: "/stop" }, { path: "/stop", open: { stopped: 1 } }, { name: "stop-runs", ...form, steps: start((tab, base) => tab.goto(base + "/stop")) }, { name: "stopped", ...form, steps: start(async (tab, base) => { await tab.goto(base + "/stop"); await tab.fill("[name=reason]", "The storage gives an alarm"); await press(tab, "main form button"); }) },
  { path: "/scans", open: { stopped: 1 } }, { path: "/stop", as: "l.costa", status: 403 },
];
Object.defineProperty(module.exports, "press", { value: press, enumerable: false });
Object.defineProperty(module.exports, "places", { value: { NIGHT, DAY, LOGIN, SETTINGS, scan, plan, id }, enumerable: false });
