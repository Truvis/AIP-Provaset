// The pages about reports, settings, the account and the sign-in. The fields of
// a line are explained in pages.js.
"use strict";

const LONG = "payments-ledger-reconciliation-worker-03";
const ADMIN = "size=41&as=m.okafor", OUT = "size=41&as=", PASSWORD = "sample password 41", CODE = "123456";

const submit = async (tab, selector) => { await Promise.all([tab.waitForEvent("load"), tab.locator(selector).first().click()]); };
const fill = async (tab, values) => { for (const [name, v] of Object.entries(values)) await tab.locator(`main [name="${name}"]`).first().fill(v); };
/* Opens a page and then follows links by their text. */
const follow = (path, ...links) => async (tab, base) => {
  await tab.goto(base + path);
  for (const l of links) await submit(tab, `main a:has-text("${l}")`);
};
const then = (...steps) => async (tab, base) => { for (const s of steps) await s(tab, base); };
const send = (values, button = "main form button.btn.main[type=submit]") => async (tab) => { await fill(tab, values); await submit(tab, button); };
const press = (text) => (tab) => submit(tab, `main button:has-text("${text}"):visible`);
const old = async (tab, base) => { await tab.goto(`${base}/demo/old-proof?next=${encodeURIComponent(new URL(tab.url()).pathname)}`); };
const check = (...selectors) => async (tab) => { for (const s of selectors) await tab.check(s); };

const GATE = [
  // Two sentences and the command for the token are those that version 1 was installed with.
  { name: "setup", design: "setup.html", least: 85, open: "size=setup", path: "/setup" },
  { name: "setup-error", design: "setup-error.html", least: 80, open: "size=setup", path: "/setup", status: 400, steps: then(follow("/setup"), send({ token: "wrong", name: "m.okafor", pw: PASSWORD, pw2: PASSWORD })) },
  { name: "setup-wait", design: "setup-wait.html", least: 80, open: "size=setup", status: 429, refused: 400, steps: then(follow("/setup"), ...Array(4).fill(send({ token: "wrong", name: "m.okafor", pw: PASSWORD, pw2: PASSWORD }))) },
  { name: "setup-errors", open: "size=setup", status: 400, steps: then(follow("/setup"), send({ token: "", name: "", pw: "a", pw2: "a" })) },
  { name: "login", design: "login.html", least: 85, open: OUT, path: "/login" },
  { name: "login-error", design: "login-error.html", least: 80, open: OUT, status: 401, steps: then(follow("/login"), send({ name: "j.hale", pw: "wrong" })) },
  { name: "login-signed-out", design: "login-out.html", least: 80, steps: async (tab, base) => { await tab.goto(base + "/account"); await tab.click(".top details:has(button[data-forget]) summary"); await submit(tab, "button[data-forget]:visible"); } },
  { name: "login-ended", design: "login-ended.html", least: 85, steps: async (tab, base) => { await tab.goto(`${base}/demo/end?next=${encodeURIComponent("/findings?kev=true")}`); } },
  { name: "login-code", design: "login-code.html", least: 95, open: OUT, steps: then(follow("/login"), send({ name: "j.hale", pw: PASSWORD })) },
  { name: "login-code-error", design: "login-code-error.html", least: 85, open: OUT, status: 400, steps: then(follow("/login"), send({ name: "j.hale", pw: PASSWORD }), send({ otp: "111111" })) },
  { name: "login-code-used", design: "login-code-error.html", least: 85, open: OUT, status: 400, steps: then(follow("/login"), send({ name: "j.hale", pw: PASSWORD }), send({ otp: "000000" })) },
  { name: "login-recovery", design: "login-recovery.html", least: 95, open: OUT, steps: then(follow("/login"), send({ name: "j.hale", pw: PASSWORD }), follow("/login/code", "Use a recovery code")) },
  { name: "login-recovery-error", open: OUT, status: 400, steps: then(follow("/login"), send({ name: "j.hale", pw: PASSWORD }), follow("/login/code", "Use a recovery code"), send({ rec: "wrong" })) },
  { name: "login-one-time", open: OUT, steps: then(follow("/login"), send({ name: "d.park", pw: PASSWORD })) },
  { name: "login-one-time-error", open: OUT, status: 400, steps: then(follow("/login"), send({ name: "d.park", pw: PASSWORD }), send({ new: "short", rep: "other" })) },
  { name: "reauth", design: "500/reauth.html", least: 80, open: ADMIN, status: 403, steps: then(follow("/settings/users/new"), old, send({ name: "n.new", dn: "N. New" })) },
  { name: "reauth-error", design: "500/reauth-error.html", least: 70, open: ADMIN, status: 400, steps: then(follow("/settings/users/new"), old, send({ name: "n.new", dn: "N. New" }), send({ pw: "wrong" })), refused: 403 },
];

const ACCOUNT = [
  { name: "account", design: "41/account.html", least: 70, path: "/account" },
  { name: "account-code-off", design: "500/account-code-off.html", least: 65, open: "size=41&as=s.iyer", path: "/account" },
  { name: "account-password-error", design: "500/account-error.html", least: 70, status: 400, steps: then(follow("/account"), send({ old: "wrong", new: "a better sentence", rep: "a better sentence" })) },
  { name: "account-password-changed", design: "500/account-changed.html", least: 60, steps: then(follow("/account"), send({ old: PASSWORD, new: "a better sentence", rep: "a better sentence" })) },
  { name: "account-code", design: "500/account-code.html", least: 60, open: "size=41&as=s.iyer", steps: then(follow("/account"), press("Set it up")) },
  { name: "account-code-error", design: "500/account-code-error.html", least: 60, open: "size=41&as=s.iyer", status: 400, steps: then(follow("/account"), press("Set it up"), send({ otp: "111111" })) },
  { name: "account-recovery", design: "500/account-recovery.html", open: "size=41&as=s.iyer", steps: then(follow("/account"), press("Set it up"), send({ otp: CODE })) },
];

const PEOPLE = [
  { name: "settings-users", design: "41/users.html", least: 80, open: ADMIN, path: "/settings/users" },
  { name: "settings-user", design: "500/user.html", least: 80, open: ADMIN, steps: follow("/settings/users", "J. Hale") },
  { name: "settings-user-disabled", open: ADMIN, steps: follow("/settings/users", "K. Novak") },
  { name: "settings-user-last-admin", design: "500/user-last-admin.html", least: 80, open: ADMIN, status: 409, steps: then(follow("/settings/users", "T. Brandt"), press("Disable"), follow("/settings/users", "M. Okafor"), check("[name=role][value=viewer]"), async (tab) => { await tab.uncheck("[name=role][value=admin]"); await submit(tab, "text=Save the changes"); }) },
  { name: "settings-user-new", design: "500/user-new.html", least: 85, open: ADMIN, path: "/settings/users/new" },
  { name: "settings-user-new-error", open: ADMIN, status: 400, steps: then(follow("/settings/users/new"), async (tab) => tab.uncheck("[name=role][value=viewer]"), send({ name: "a b", dn: "" })) },
  { name: "settings-user-created", design: "500/user-created.html", least: 85, open: ADMIN, steps: then(follow("/settings/users/new"), send({ name: "d.park2", dn: "D. Park" })) },
  { name: "settings-user-password", open: ADMIN, steps: then(follow("/settings/users", "J. Hale"), press("Make a one-time password")) },
  { name: "settings-tokens", design: "41/tokens.html", least: 85, open: ADMIN, path: "/settings/tokens" },
  { name: "settings-tokens-empty", design: "500/tokens-none.html", least: 85, open: "size=3&as=m.okafor", path: "/settings/tokens" },
  { name: "settings-tokens-error", open: ADMIN, status: 400, steps: then(follow("/settings/tokens"), send({ name: "" })) },
  { name: "settings-token-made", design: "500/token-made.html", least: 80, open: ADMIN, steps: then(follow("/settings/tokens"), send({ name: "Data warehouse 2" })) },
];

const SETTINGS = [
  { name: "settings-content", design: "41/content.html", least: 60, open: ADMIN, path: "/settings/content" },
  { name: "settings-content-stale", design: "500/content-stale.html", least: 60, open: ADMIN + "&stale=1", path: "/settings/content" },
  { name: "settings-content-viewer", open: "size=500&as=l.costa", path: "/settings/content" },
  { name: "settings-due-dates", design: "41/due-dates.html", least: 85, open: ADMIN, path: "/settings/due-dates" },
  { name: "settings-due-dates-preview", design: "500/due-dates-preview.html", least: 70, open: ADMIN, steps: then(follow("/settings/due-dates"), async (tab) => { await tab.fill("#high-net", "14"); await tab.fill("#medium-net", "30"); await submit(tab, "text=Show what it changes"); }) },
  { name: "settings-due-dates-error", open: ADMIN, status: 400, steps: then(follow("/settings/due-dates"), async (tab) => { await tab.fill("#high-net", "0"); await tab.fill("#low-all", "99999"); await submit(tab, "text=Show what it changes"); }) },
  { name: "settings-due-dates-off", design: "500/due-dates-off.html", least: 90, open: ADMIN, steps: then(follow("/settings/due-dates"), press("Switch the due dates off")) },
  { name: "settings-notifications", design: "41/notifications.html", least: 85, open: ADMIN, path: "/settings/notifications" },
  { name: "settings-notifications-empty", design: "500/notifications-none.html", least: 85, open: "size=3&as=m.okafor", path: "/settings/notifications" },
  { name: "settings-destination", design: "500/destination.html", least: 85, open: ADMIN, steps: follow("/settings/notifications", "Operations chat") },
  { name: "settings-destination-tested", design: "500/destination-tested.html", least: 85, open: ADMIN, steps: then(follow("/settings/notifications", "Operations chat"), press("Send a test message")) },
  { name: "settings-destination-mail", design: "500/destination-mail.html", least: 85, open: ADMIN, steps: follow("/settings/notifications", "Mail to operations") },
  { name: "settings-destination-new", open: ADMIN, path: "/settings/notifications/new?kind=webhook" },
  { name: "settings-destination-new-mail", open: ADMIN, path: "/settings/notifications/new?kind=smtp" },
  { name: "settings-destination-error", open: ADMIN, status: 400, steps: then(follow("/settings/notifications/new?kind=smtp"), send({ name: "", srv: "", port: "0", from: "x", to: "y" })) },
  { name: "settings-reports-error", open: ADMIN, status: 400, steps: then(follow("/settings/reports"), send({ dom: "not a domain" })) },
  { name: "settings-audit", design: "41/audit.html", least: 65, open: ADMIN, path: "/settings/audit" },
  { name: "settings-audit-empty", design: "500/audit-none.html", least: 85, open: ADMIN, path: "/settings/audit?who=t.brandt&q=vault-01&when=two&since=2026-12-24&until=2026-12-25" },
  { name: "settings-hostile", open: "size=41&as=m.okafor&hostile=1", path: "/settings/audit?when=any" },
  { name: "settings-users-hostile", open: "size=41&as=m.okafor&hostile=1", path: "/settings/users" },
  { name: "settings-notifications-hostile", open: "size=41&as=m.okafor&hostile=1", path: "/settings/notifications" },
];

const plan = async (tab) => { await tab.check("[name=when][value=plan]"); };
const REPORTS = [
  { name: "reports", design: "41/reports.html", path: "/reports" },
  { name: "reports-empty", design: "500/reports-none.html", open: "size=none&as=j.hale", path: "/reports" },
  { name: "reports-viewer", open: "size=41&as=l.costa", path: "/reports" },
  { name: "reports-none", path: "/reports?q=nothing-has-this-name&type=changes" },
  { name: "reports-wide", path: "/reports?columns=type&columns=covers&columns=period&columns=made&columns=by&columns=kept&columns=brand&columns=pages" },
  { name: "reports-deleted", design: "41/reports.html", steps: async (tab, base) => { await tab.goto(base + "/reports"); await tab.check("input[data-item] >> nth=2"); await tab.check("input[data-item] >> nth=3"); await submit(tab, "button[value=delete]"); } },
  { name: "reports-hostile", open: "size=41&as=j.hale&hostile=1", path: "/reports" },
  { name: "report-new", design: "500/report-new.html", path: "/reports/new" },
  { name: "report-new-by-owner", design: "500/report-new.html", path: "/reports/new?type=remediation&scope=each&when=plan" },
  { name: "report-new-error", design: "500/report-new-error.html", status: 400, steps: async (tab, base) => {
    await tab.goto(base + "/reports/new");
    await tab.check("[name=period][value=dates]"); await fill(tab, { from: "2026-12-25", to: "2026-12-01" });
    await plan(tab); await tab.fill("#pname", "Summary"); await tab.selectOption("#dest", { label: "Mail to operations" }); await tab.selectOption("#every", "after");
    await submit(tab, ".go .btn.main");
  } },
  { name: "report-new-errors", status: 400, steps: async (tab, base) => { await tab.goto(base + "/reports/new?type=evidence"); await tab.uncheck("[name=format]"); await tab.check("[name=scope][value=one]"); await fill(tab, { title: "", zone: "Mars", machine: "none" }); await submit(tab, ".go .btn.main"); } },
  { name: "report-making", design: "500/report-making.html", steps: follow("/reports", "Findings of the web machines") },
  { name: "report-failed", design: "500/report-failed.html", steps: follow("/reports", "Everything about the edge machines") },
  { name: "report", design: "500/report.html", steps: follow("/reports", "What to install, and where") },
  { name: "report-evidence", design: "500/report-evidence.html", steps: follow("/reports", "Evidence for the last 13 weeks") },
  { name: "report-undelivered", open: ADMIN, steps: async (tab, base) => { await tab.goto(base + "/reports"); await submit(tab, "text=Open the 6 reports"); await submit(tab, "main th.n a:has-text('Workplace')"); } },
  { name: "report-viewer", open: "size=41&as=l.costa", steps: follow("/reports", "What to install, and where") },
  { name: "report-plans", design: "41/plans.html", path: "/reports/plans" },
  { name: "report-plans-empty", design: "500/plans-none.html", open: "size=3&as=j.hale", path: "/reports/plans" },
  { name: "report-plan", design: "500/plan.html", steps: follow("/reports/plans", "Fixes by owner") },
  { name: "report-plan-runs", steps: follow("/reports/plans", "Changes of the week") },
  { name: "report-plan-off", steps: follow("/reports/plans", "Legacy machines") },
  { name: "report-plan-change", steps: then(follow("/reports/plans", "Fixes by owner"), (tab) => submit(tab, "text=Change it")) },
  { name: "report-templates", design: "41/templates.html", path: "/reports/templates" },
  { name: "report-template", design: "500/template.html", steps: follow("/reports/templates", "Fixes for an owner") },
  { name: "report-template-new", path: "/reports/templates/new?from=changes" },
  { name: "report-template-error", status: 400, steps: then(follow("/reports/templates", "Fixes for an owner"), async (tab) => { await tab.fill("#name", ""); for (const f of ["html", "pdf", "xlsx"]) await tab.uncheck(`[name=format][value=${f}]`); await submit(tab, ".go .btn.main"); }) },
  { name: "report-brand", design: "500/brand.html", steps: follow("/reports/templates", "Fennmark") },
  { name: "report-brand-error", design: "500/brand-error.html", status: 400, steps: then(follow("/reports/templates", "Fennmark"), async (tab) => { await tab.fill("#colour", "#5fb8c9"); await submit(tab, ".go .btn.main"); }) },
  { name: "report-brand-new", path: "/reports/brands/new" },
];

const ERRORS = [
  { name: "error-forbidden-audit", design: "500/error-forbidden.html", least: 85, open: "size=41&as=l.costa", path: "/settings/audit", status: 403 },
  { name: "error-form-forbidden", open: "size=41&as=l.costa", path: "/reports/new", status: 403 },
  { name: "error-busy", design: "500/error-busy.html", least: 95, open: "size=41&as=j.hale&broken=slow", path: "/findings?group=none", status: 503 },
  { name: "error-server", design: "500/error-server.html", least: 85, open: "size=41&as=j.hale&broken=fail", path: "/findings?group=none", status: 500 },
  { name: "error-setting-gone", open: ADMIN, path: "/settings/users/aaaaaaaaaaaaaaaaaaaaaaaaaa", status: 404 },
];

module.exports = { OFFICE: [...GATE, ...ACCOUNT, ...PEOPLE, ...SETTINGS, ...REPORTS, ...ERRORS], follow, send, press, then, PASSWORD, CODE, LONG };
