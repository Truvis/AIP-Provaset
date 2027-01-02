// Machines, and adding one. The ids of the sample are the same in every estate.
"use strict";
const ID = { web: "cgtpzw26ua6y4en7effmwk6do5", long: "v5gqlqbiqlj4nvklek2sbcvtxi", waits: "6caik45juciakpajtb4i74rs4c", changed: "jwtqxv5omb2ve67jji4erg5ci4", refused: "rxql3osqybbeotq7ydeulhgx4n", silent: "fmia4hcjvnxoq4h7rbrudr4sgy", prints: "fvj2pz6456zfdfjez7n6tkq3w3", waiting: "lvgepietbho4dhyro6sbjab477", account: "khowjeju7t7bql2zji5tdfskb3" };
const on = (id, tab = "") => `/machines/${id}${tab}`, step = (id, name) => `/machines/new?machine=${id}&step=${name}`;
async function press(tab, selector) { await Promise.all([tab.waitForNavigation({ waitUntil: "load" }), tab.click(selector)]); }

/* A new machine, as far as the step that a page shows. */
async function add(tab, address) {
  await tab.fill("#addr", address); await tab.fill("#mname", "shop-03"); await press(tab, ".next .btn.main");
}
async function compare(tab, address, line) {
  await add(tab, address); await press(tab, ".next .btn.main");
  if (line) { await tab.fill("#line", line); await press(tab, ".next .btn.main"); }
}
const byHand = async (tab, address) => { await compare(tab, address); await press(tab, 'button[value="hand"]'); await tab.waitForTimeout(500); await tab.reload(); };

module.exports = [
  { path: "/machines" }, { path: "/machines", size: "500" }, { path: "/machines", size: "none" }, { path: "/machines", size: "none", as: "l.costa" }, { path: "/machines", size: "1" }, { path: "/machines", size: "1w" }, { path: "/machines", as: "l.costa" }, { path: "/machines", open: { hostile: 1 } }, { path: "/machines", open: { gaps: 1 } }, { path: "/machines", open: { stale: 1 } },
  { path: "/machines?st=not_scanned&who==Platform&sys==Debian+11" }, { path: "/machines?q=nothing-has-this-name" },
  { name: "picked", path: "/machines", steps: async (tab) => { await tab.check(".ml tbody tr:nth-child(2) [data-pick]"); } },
  { path: on(ID.web) }, { path: on(ID.web), as: "l.costa" }, { path: on(ID.long) }, { path: on(ID.waits) }, { path: on(ID.changed) }, { path: on(ID.refused) }, { path: on(ID.web), open: { hostile: 1 } }, { path: on(ID.web), open: { gaps: 1 } }, { path: on(ID.web) + "?sev=low" },
  { path: on(ID.web, "/software") }, { path: on(ID.long, "/software") }, { path: on(ID.web, "/software"), open: { hostile: 1 } }, { path: on(ID.waits, "/software") }, { path: on(ID.web, "/software") + "?q=zzz" },
  { path: on(ID.web, "/services") }, { path: on(ID.prints, "/services") }, { path: on(ID.account, "/services") }, { path: on(ID.account, "/services"), as: "l.costa" }, { path: on(ID.account, "/software") }, { path: on(ID.web, "/services"), open: { hostile: 1 } },
  { path: on(ID.web, "/history") }, { path: on(ID.changed, "/history") }, { path: on(ID.web, "/history"), open: { hostile: 1 } },
  { path: on(ID.web, "/edit") }, { path: on(ID.long, "/edit") }, { path: on(ID.web, "/edit"), open: { hostile: 1 } }, { path: on(ID.web, "/remove") }, { path: `/machines/change?machine=${ID.web}&machine=${ID.long}` }, { path: "/machines/change?list=sev%3Dhigh&all=yes", size: "500" }, { path: "/machines?restart=true", open: { gaps: 1 } },
  { path: "/machines/new" }, { path: "/machines/new", size: "none" }, { name: "web-address", path: "/machines/new", steps: (tab) => tab.check('input[value="web"]', { force: true }) }, { path: step(ID.waits, "key") }, { path: step(ID.refused, "access") }, { path: step(ID.silent, "access") }, { path: step(ID.waiting, "identity") },
  { name: "add-wrong", path: "/machines/new", refused: 400, steps: async (tab) => { await tab.fill("#addr", "not an address"); await press(tab, ".next .btn.main"); } },
  { name: "add-key", path: "/machines/new", steps: (tab) => compare(tab, "10.20.1.15") }, { name: "add-differs", path: "/machines/new", steps: (tab) => compare(tab, "10.20.1.15", "256 SHA256:" + "A".repeat(43) + " x") }, { name: "add-silent", path: "/machines/new", steps: (tab) => compare(tab, "10.10.0.72") },
  { name: "add-again", path: "/machines/new", refused: 400, steps: (tab) => add(tab, "10.20.1.11") }, { name: "add-refused", path: "/machines/new", open: { pace: "1ms" }, steps: (tab) => byHand(tab, "10.30.0.99") }, { name: "add-checking", path: "/machines/new", open: { pace: "1h" }, steps: (tab) => byHand(tab, "10.20.1.15") }, { name: "add-read", path: "/machines/new", open: { pace: "1ms" }, steps: (tab) => byHand(tab, "10.30.0.13") },
  { name: "import-login", path: "/machines/import", steps: async (tab) => { await tab.fill("#lines", "shop-03\t10.20.0.73\tWeb\nshop-04\t10.20.0.74\tWeb"); await press(tab, ".df .btn.main"); await press(tab, ".head .btn.main"); } },
  { path: "/machines/import" }, { name: "import-check", path: "/machines/import", steps: async (tab) => { await tab.fill("#lines", "shop-03,10.20.0.73,Web,shop\nold,10.20.1.11,Web,\n,nowhere at all,,"); await press(tab, ".df .btn.main"); } },
];
Object.defineProperty(module.exports, "ids", { value: ID, enumerable: false });
