// Settings, the own account, the pages before the sign-in and the first start.
"use strict";
const press = async (tab, selector) => { await Promise.all([tab.waitForNavigation({ waitUntil: "load" }), tab.locator(selector).first().click()]); };
const admin = (path, more = {}) => ({ path, as: "m.okafor", ...more });
// A page that a list leads to. The address has an id, so the way there is a click.
const from = (path, selector, name, more = {}) => admin(path, { name, steps: (tab) => press(tab, selector), ...more });
const LOGINS = "/settings/logins", CONTENT = "/settings/content", TO = "/settings/notifications";
// The sample password, which internal/console/demo names.
const signIn = (next) => async (tab) => {
  await tab.fill("[name=name]", "m.okafor"); await tab.fill("[name=pw]", next === "wrong" ? "x" : "sample password 41"); await press(tab, ".gbox form .btn.main");
  if (next === "recovery") await press(tab, ".gfoot a");
  if (next === "bad") { await tab.fill(".gbox form input.six", "111111"); await press(tab, ".gbox form .btn.main"); }
};
const first = (more) => async (tab) => {
  await tab.fill("[name=token]", "sample-setup-token"); await tab.fill("[name=dn]", "Anna Smith"); await tab.fill("[name=name]", "anna");
  await tab.fill("[name=pw]", "sample password 41"); await tab.fill("[name=pw2]", "sample password 41"); await press(tab, ".gbox form .btn.main");
  if (more > 0) await press(tab, ".gbox form .btn.main");
  if (more > 1) { await tab.fill(".gbox form input.six", "123456"); await press(tab, ".gbox form .btn.main"); }
};

// A page with a question in place, opened: what ends for good asks once more.
const asked = (path, selector, name, before = "") => admin(path, { name, steps: async (tab) => { if (before) await press(tab, before); await tab.click(selector); } });
// Another key than the one that waits: the page leads to "Refuse it".
const otherKey = async (tab) => { await press(tab, "tr:has-text('dr-standby-01') a.btn"); await tab.fill("[name=line]", "256 SHA256:" + "A".repeat(43) + " root@dr-standby-01 (ED25519)"); await press(tab, "button[value=compare]"); };
const refuseKey = async (tab) => { await press(tab, "tr:has-text('dr-standby-01') a.btn"); await press(tab, "button[value=refuse]"); await tab.goto(new URL("/settings/logins/host-keys", tab.url()).href); await press(tab, "a.row:has-text('dr-standby-01')"); };

module.exports = [
  admin("/settings"), admin("/settings", { size: "none" }), admin("/settings", { size: "500" }), admin("/settings", { open: { hostile: 1 } }), { path: "/settings", as: "l.costa" }, { path: "/settings", as: "audit-2026" },
  from("/settings/discovery", ".nn a", "search"), from("/settings/discovery", ".t-found button", "found"), admin("/settings/discovery", { size: "3", name: "no-network" }),
  admin(LOGINS), admin(LOGINS, { size: "500" }), admin(LOGINS, { open: { hostile: 1 } }), from(LOGINS, ".t-log a.row", "login"), from(LOGINS, ".t-key a.btn", "changed-key"), from(LOGINS, ".t-key tr:nth-child(2) a.btn", "first-key"), from(LOGINS, ".t-ref a.btn", "repair"),
  admin(LOGINS + "/new"), admin(LOGINS + "/new?how=own"), admin(LOGINS + "/refused"), { path: LOGINS + "/refused", as: "l.costa" }, from(LOGINS + "/refused", ".t-less a.btn", "read-less"), admin(LOGINS + "/host-keys"), { path: LOGINS + "/host-keys", as: "l.costa" },
  admin(LOGINS + "/host-keys", { name: "other-key", steps: otherKey }), admin(LOGINS + "/host-keys", { name: "refused-key", steps: refuseKey }), admin(LOGINS + "/host-keys", { name: "refused-key-again", steps: async (tab) => { await refuseKey(tab); await press(tab, ".empty a.btn"); } }),
  asked("/settings/users", ".srow .sure > summary", "code-reset", "a.row:has-text('J. Hale')"), from("/settings/users", "a.row:has-text('M. Okafor')", "own-person"), asked("/settings/api", ".sure > summary", "token-ends"), asked("/settings/due-dates", ".panel-h .sure > summary", "dates-end"), asked("/settings/discovery", "tbody tr .pick input", "search-chosen", ".nrow:has-text('Office floor') .nn a"),
  admin("/settings/users"), admin("/settings/users", { open: { hostile: 1 } }), admin("/settings/users/new"), admin("/settings/teams/new"), from("/settings/users", "tr:nth-child(3) a.row", "person"), from("/settings/users", ".t-team a.row", "team"),
  admin(CONTENT), admin(CONTENT, { size: "500" }), admin(CONTENT, { size: "none" }), admin(CONTENT, { open: { stale: 1 } }), admin(CONTENT, { open: { gaps: 1 } }), { path: CONTENT, as: "l.costa" }, admin(CONTENT + "/gaps", { open: { gaps: 1 } }),
  admin(CONTENT + "/checks"), admin(CONTENT + "/checks", { size: "500" }), admin(CONTENT + "/checks?q=expat", { size: "500" }), admin(CONTENT + "/checks?q=nothing-has-this-name"), { path: CONTENT + "/checks?st=wait", as: "r.lindqvist" }, admin(CONTENT + "/checks/CVE-2024-6387"), admin(CONTENT + "/checks/CVE-2021-23017", { size: "500" }),
  { path: CONTENT + "/review/CVE-2024-6387", as: "r.lindqvist" }, { path: CONTENT + "/review/CVE-2025-4598", as: "r.lindqvist" },
  admin(CONTENT + "/links"), admin(CONTENT + "/links", { size: "none" }), admin(CONTENT + "/tests/new"), admin(CONTENT + "/links/new"), admin(CONTENT + "/links/import"), from(CONTENT + "/links", ".t-link a.btn", "link"),
  admin("/settings/due-dates"), from("/settings/due-dates", "button[value=preview]", "due-preview"), admin(TO), admin(TO, { size: "3" }), admin(TO, { open: { hostile: 1 } }), admin(TO + "/new?kind=smtp"), admin(TO + "/new?kind=webhook"), from(TO, ".t-to a.row", "destination"),
  admin("/settings/api"), admin("/settings/api/tokens/new"), admin("/settings/api/screens/new"), admin("/settings/appearance"),
  admin("/settings/logs"), admin("/settings/logs?of=console"), { path: "/settings/logs", as: "l.costa" }, admin("/settings/audit"), admin("/settings/audit?who=token"), admin("/settings/audit?q=nothing-like-it"), admin("/settings/about"), admin("/settings/about", { open: { gaps: 1 } }),
  admin("/account"), { path: "/account", as: "s.iyer" }, admin("/account/password"), admin("/account/totp"), { path: "/account/totp", as: "s.iyer" }, from("/account/totp", "form[action$=recovery-codes] button", "recovery-codes"), admin("/reauth"),
  { path: "/login", as: "" }, { path: "/login?ended=1&next=/machines", as: "" }, { name: "wrong", path: "/login", as: "", refused: 401, steps: signIn("wrong") }, { name: "code", path: "/login", as: "", steps: signIn() }, { name: "code-bad", path: "/login", as: "", refused: 400, steps: signIn("bad") }, { name: "recovery", path: "/login", as: "", steps: signIn("recovery") },
  { path: "/setup", size: "setup", as: "" }, { name: "first-code", path: "/setup", size: "setup", as: "", steps: first(0) }, { name: "first-picture", path: "/setup", size: "setup", as: "", steps: first(1) }, { name: "first-codes", path: "/setup", size: "setup", as: "", steps: first(2) },
  { path: "/wall", as: "", status: 401 }, { name: "wall", path: "/settings/api/screens/new", as: "m.okafor", size: "500", steps: wall(true) }, { name: "wall-no-names", path: "/settings/api/screens/new", as: "m.okafor", steps: wall(false) },
  { path: "/settings/reports", as: "m.okafor", old: true }, { path: "/settings/reports/brands", as: "m.okafor", old: true },
];

function wall(names) {
  return async (tab) => {
    await tab.fill("[name=name]", "Operations room"); if (names) await tab.check("[name=names]");
    await press(tab, ".df .btn.main");
    const key = (await tab.locator(".cmd code").first().innerText()).match(/\/wall\/open\?key=\S+/)[0];
    await tab.goto(new URL(key, tab.url()).href);
  };
}
Object.defineProperty(module.exports, "press", { value: press, enumerable: false });
Object.defineProperty(module.exports, "signIn", { value: signIn, enumerable: false });
Object.defineProperty(module.exports, "first", { value: first, enumerable: false });
