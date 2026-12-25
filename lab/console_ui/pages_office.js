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
const send = (values, button = "main form button.btn-main[type=submit]") => async (tab) => { await fill(tab, values); await submit(tab, button); };
const press = (text) => (tab) => submit(tab, `main button:has-text("${text}"):visible`);
const old = async (tab, base) => { await tab.goto(`${base}/demo/old-proof?next=${encodeURIComponent(new URL(tab.url()).pathname)}`); };
const check = (...selectors) => async (tab) => { for (const s of selectors) await tab.check(s); };

const GATE = [
  { name: "setup", design: "setup.html", open: "size=setup", path: "/setup" },
  { name: "setup-error", design: "setup-error.html", open: "size=setup", path: "/setup", status: 400, steps: then(follow("/setup"), send({ token: "wrong", name: "m.okafor", pw: PASSWORD, pw2: PASSWORD })), least: 85, why: "the words for a wrong token come from the service" },
  { name: "setup-wait", design: "setup-wait.html", open: "size=setup", status: 429, refused: 400, steps: then(follow("/setup"), ...Array(4).fill(send({ token: "wrong", name: "m.okafor", pw: PASSWORD, pw2: PASSWORD }))) },
  { name: "setup-errors", open: "size=setup", status: 400, steps: then(follow("/setup"), send({ token: "", name: "", pw: "a", pw2: "a" })) },
  { name: "login", design: "login.html", open: OUT, path: "/login" },
  { name: "login-error", design: "login-error.html", open: OUT, status: 401, steps: then(follow("/login"), send({ name: "j.hale", pw: "wrong" })) },
  { name: "login-signed-out", design: "login-signed-out.html", steps: async (tab, base) => { await tab.goto(base + "/account"); await tab.click("details.acct summary, details.only-small summary >> visible=true"); await submit(tab, "button[data-forget]:visible"); } },
  { name: "login-ended", design: "login-ended.html", steps: async (tab, base) => { await tab.goto(`${base}/demo/end?next=${encodeURIComponent("/findings?kev=true")}`); }, least: 80, why: "the page before is named by its place in the navigation" },
  { name: "login-code", design: "login-code.html", open: OUT, steps: then(follow("/login"), send({ name: "j.hale", pw: PASSWORD })) },
  { name: "login-code-error", design: "login-code-error.html", open: OUT, status: 400, steps: then(follow("/login"), send({ name: "j.hale", pw: PASSWORD }), send({ otp: "111111" })) },
  { name: "login-code-used", design: "login-code-used.html", open: OUT, status: 400, steps: then(follow("/login"), send({ name: "j.hale", pw: PASSWORD }), send({ otp: "000000" })) },
  { name: "login-recovery-error", open: OUT, status: 400, steps: then(follow("/login"), send({ name: "j.hale", pw: PASSWORD }), async (tab) => { await tab.click("main summary"); await fill(tab, { rec: "wrong" }); await submit(tab, "text=Use the recovery code"); }) },
  { name: "login-one-time", open: OUT, steps: then(follow("/login"), send({ name: "d.park", pw: PASSWORD })) },
  { name: "login-one-time-error", open: OUT, status: 400, steps: then(follow("/login"), send({ name: "d.park", pw: PASSWORD }), send({ new: "short", rep: "other" })) },
  { name: "reauth", design: "reauth.html", open: ADMIN, status: 403, steps: then(follow("/settings/users/new"), old, send({ name: "n.new", dn: "N. New" })), least: 75, why: "the design asks before a changed host key" },
  { name: "reauth-error", design: "reauth-error.html", open: ADMIN, status: 400, steps: then(follow("/settings/users/new"), old, send({ name: "n.new", dn: "N. New" }), send({ pw: "wrong" })), refused: 403, least: 75, why: "the design asks before a changed host key" },
];

const ACCOUNT = [
  { name: "account", design: "account.html", path: "/account" },
  { name: "account-code-off", design: "account-code-off.html", open: "size=41&as=s.iyer", path: "/account", least: 85, why: "the person and the sessions are other ones" },
  { name: "account-password-error", design: "account-password-error.html", status: 400, steps: then(follow("/account"), send({ old: "wrong", new: "a better sentence", rep: "a better sentence" })) },
  { name: "account-password-changed", design: "account-password-changed.html", steps: then(follow("/account"), send({ old: PASSWORD, new: "a better sentence", rep: "a better sentence" })), least: 80, why: "the sessions on other devices have ended, and since when the codes are on is not kept" },
  { name: "account-code", design: "account-code.html", open: "size=41&as=s.iyer", steps: then(follow("/account"), press("Set it up")) },
  { name: "account-code-error", design: "account-code-error.html", open: "size=41&as=s.iyer", status: 400, steps: then(follow("/account"), press("Set it up"), send({ otp: "111111" })) },
  { name: "account-recovery", design: "account-recovery.html", open: "size=41&as=s.iyer", steps: then(follow("/account"), press("Set it up"), send({ otp: CODE })), least: 60, why: "the ten codes are other ones" },
];

const PEOPLE = [
  { name: "settings-users", design: "settings-users.html", open: ADMIN, path: "/settings/users" },
  { name: "settings-user", design: "settings-user.html", open: ADMIN, steps: follow("/settings/users", "J. Hale"), least: 85, why: "the log of the sample has other entries for the person" },
  { name: "settings-user-disabled", open: ADMIN, steps: follow("/settings/users", "K. Novak") },
  { name: "settings-user-last-admin", design: "settings-user-last-admin.html", open: ADMIN, status: 409, steps: then(follow("/settings/users", "T. Brandt"), press("Disable"), follow("/settings/users", "M. Okafor"), check("[name=role][value=viewer]"), async (tab) => { await tab.uncheck("[name=role][value=admin]"); await submit(tab, "text=Save the changes"); }), least: 80, why: "the log of the sample has other entries for the person" },
  { name: "settings-user-new", design: "settings-user-new.html", open: ADMIN, path: "/settings/users/new" },
  { name: "settings-user-new-error", open: ADMIN, status: 400, steps: then(follow("/settings/users/new"), async (tab) => tab.uncheck("[name=role][value=viewer]"), send({ name: "a b", dn: "" })) },
  { name: "settings-user-created", design: "settings-user-created.html", open: ADMIN, steps: then(follow("/settings/users/new"), send({ name: "d.park2", dn: "D. Park" })), least: 85, why: "the password is another one" },
  { name: "settings-user-password", open: ADMIN, steps: then(follow("/settings/users", "J. Hale"), press("Make a one-time password")) },
  { name: "settings-tokens", design: "settings-tokens.html", open: ADMIN, path: "/settings/tokens" },
  { name: "settings-tokens-empty", design: "settings-tokens-empty.html", open: "size=3&as=m.okafor", path: "/settings/tokens" },
  { name: "settings-tokens-error", open: ADMIN, status: 400, steps: then(follow("/settings/tokens"), send({ name: "" })) },
  { name: "settings-token-made", design: "settings-token-made.html", open: ADMIN, steps: then(follow("/settings/tokens"), send({ name: "Data warehouse 2" })), least: 80, why: "the token and its name are other ones" },
];

const SETTINGS = [
  { name: "settings-content", design: "settings-content.html", open: ADMIN, path: "/settings/content", least: 85, why: "the console does not know since when a key is trusted" },
  { name: "settings-content-stale", design: "settings-content-stale.html", open: ADMIN + "&stale=1", path: "/settings/content", least: 80, why: "the number of failed attempts is not kept" },
  { name: "settings-content-viewer", open: "size=500&as=l.costa", path: "/settings/content" },
  { name: "settings-due-dates", design: "settings-due-dates.html", open: ADMIN, path: "/settings/due-dates" },
  { name: "settings-due-dates-preview", design: "settings-due-dates-preview.html", open: ADMIN, steps: then(follow("/settings/due-dates"), async (tab) => { await tab.fill("#high-net", "14"); await tab.fill("#medium-net", "30"); await submit(tab, "text=Show what it changes"); }), least: 70, why: "the clock of a shorter date starts today (target.go), so other findings move" },
  { name: "settings-due-dates-error", open: ADMIN, status: 400, steps: then(follow("/settings/due-dates"), async (tab) => { await tab.fill("#high-net", "0"); await tab.fill("#low-all", "99999"); await submit(tab, "text=Show what it changes"); }) },
  { name: "settings-due-dates-off", design: "settings-due-dates-off.html", open: ADMIN, steps: then(follow("/settings/due-dates"), press("Switch the due dates off")), least: 85, why: "there are versions already" },
  { name: "settings-notifications", design: "settings-notifications.html", open: ADMIN, path: "/settings/notifications" },
  { name: "settings-notifications-empty", design: "settings-notifications-empty.html", open: "size=3&as=m.okafor", path: "/settings/notifications" },
  { name: "settings-destination", design: "settings-destination.html", open: ADMIN, steps: follow("/settings/notifications", "Operations chat") },
  { name: "settings-destination-tested", design: "settings-destination-tested.html", open: ADMIN, steps: then(follow("/settings/notifications", "Operations chat"), press("Send a test message")), least: 80, why: "the answer to a test is not kept in the list" },
  { name: "settings-destination-mail", design: "settings-destination-mail.html", open: ADMIN, steps: follow("/settings/notifications", "Mail to operations"), least: 85, why: "the sample has other messages" },
  { name: "settings-destination-new", open: ADMIN, path: "/settings/notifications/new?kind=webhook" },
  { name: "settings-destination-new-mail", open: ADMIN, path: "/settings/notifications/new?kind=smtp" },
  { name: "settings-destination-error", open: ADMIN, status: 400, steps: then(follow("/settings/notifications/new?kind=smtp"), send({ name: "", srv: "", port: "0", from: "x", to: "y" })) },
  { name: "settings-reports-error", open: ADMIN, status: 400, steps: then(follow("/settings/notifications"), async (tab) => { await tab.fill("#dom", "not a domain"); await submit(tab, "#files button"); }) },
  { name: "settings-audit", design: "settings-audit.html", open: ADMIN, path: "/settings/audit", least: 75, why: "the entries of the sample are those that the services write" },
  { name: "settings-audit-empty", design: "settings-audit-empty.html", open: ADMIN, path: "/settings/audit?who=t.brandt&q=vault-01&when=two&since=2026-12-24&until=2026-12-25", least: 80, why: "the design names the last entry of the person" },
  { name: "settings-hostile", open: "size=41&as=m.okafor&hostile=1", path: "/settings/audit?when=any" },
  { name: "settings-users-hostile", open: "size=41&as=m.okafor&hostile=1", path: "/settings/users" },
  { name: "settings-notifications-hostile", open: "size=41&as=m.okafor&hostile=1", path: "/settings/notifications" },
];

const plan = async (tab) => { await tab.check("[name=when][value=plan]"); };
const REPORTS = [
  { name: "reports", design: "reports.html", path: "/reports", least: 70, why: "the sample has fewer reports" },
  { name: "reports-empty", design: "reports-empty.html", open: "size=none&as=j.hale", path: "/reports" },
  { name: "reports-viewer", open: "size=41&as=l.costa", path: "/reports" },
  { name: "reports-none", path: "/reports?q=nothing-has-this-name&type=changes" },
  { name: "reports-wide", path: "/reports?columns=type&columns=covers&columns=period&columns=made&columns=by&columns=kept&columns=brand&columns=pages" },
  { name: "reports-deleted", design: "reports-deleted.html", steps: async (tab, base) => { await tab.goto(base + "/reports"); await tab.check("input[data-item] >> nth=2"); await tab.check("input[data-item] >> nth=3"); await submit(tab, "button[value=delete]"); }, least: 65, why: "the sample has fewer reports" },
  { name: "reports-hostile", open: "size=41&as=j.hale&hostile=1", path: "/reports" },
  { name: "report-new", design: "report-new.html", path: "/reports/new", least: 85, why: "day of the month, scan schedule and destinations are fields of their own" },
  { name: "report-new-by-owner", design: "report-new-by-owner.html", path: "/reports/new?type=remediation&scope=each&when=plan", least: 80, why: "the lists have more columns to choose from than the design" },
  { name: "report-new-error", design: "report-new-error.html", status: 400, steps: async (tab, base) => {
    await tab.goto(base + "/reports/new");
    await tab.check("[name=period][value=dates]"); await fill(tab, { from: "2026-12-25", to: "2026-12-01" });
    await plan(tab); await tab.fill("#pname", "Summary"); await tab.selectOption("#dest", { label: "Mail to operations" }); await tab.selectOption("#every", "after");
    await submit(tab, ".form-end .btn-main");
  }, least: 80, why: "files go to the addresses of a destination, so there is no field for recipients" },
  { name: "report-new-errors", status: 400, steps: async (tab, base) => { await tab.goto(base + "/reports/new?type=evidence"); await tab.uncheck("[name=format]"); await tab.check("[name=scope][value=one]"); await fill(tab, { title: "", zone: "Mars", machine: "none" }); await submit(tab, ".form-end .btn-main"); } },
  { name: "report-making", design: "report-making.html", steps: follow("/reports", "Findings of the web machines"), least: 80, why: "the time of each step is not kept" },
  { name: "report-failed", design: "report-failed.html", steps: follow("/reports", "Everything about the edge machines"), least: 60, why: "the design has another report and another cause" },
  { name: "report", design: "report.html", steps: follow("/reports", "What to install, and where"), least: 70, why: "names of files, numbers and sections are those of the sample" },
  { name: "report-evidence", design: "report-evidence.html", steps: follow("/reports", "Evidence for the last 13 weeks"), least: 65, why: "the numbers are those of the sample" },
  { name: "report-undelivered", open: ADMIN, steps: async (tab, base) => { await tab.goto(base + "/reports"); await submit(tab, "text=Open the 6 reports"); await submit(tab, "main a.main:has-text('Workplace')"); } },
  { name: "report-viewer", open: "size=41&as=l.costa", steps: follow("/reports", "What to install, and where") },
  { name: "report-plans", design: "report-plans.html", path: "/reports/plans" },
  { name: "report-plans-empty", design: "report-plans-empty.html", open: "size=3&as=j.hale", path: "/reports/plans" },
  { name: "report-plan", design: "report-plan.html", steps: follow("/reports/plans", "Fixes by owner"), least: 55, why: "messages go to a destination and not to the address of each owner, and the sample has one run" },
  { name: "report-plan-runs", steps: follow("/reports/plans", "Changes of the week") },
  { name: "report-plan-off", steps: follow("/reports/plans", "Legacy machines") },
  { name: "report-plan-change", steps: then(follow("/reports/plans", "Fixes by owner"), (tab) => submit(tab, "text=Change it")) },
  { name: "report-templates", design: "report-templates.html", path: "/reports/templates" },
  { name: "report-template", design: "report-template.html", steps: follow("/reports/templates", "Fixes for an owner"), least: 75, why: "the lists have more columns to choose from than the design" },
  { name: "report-template-new", path: "/reports/templates/new?from=changes" },
  { name: "report-template-error", status: 400, steps: then(follow("/reports/templates", "Fixes for an owner"), async (tab) => { await tab.fill("#name", ""); for (const f of ["html", "pdf", "xlsx"]) await tab.uncheck(`[name=format][value=${f}]`); await submit(tab, ".form-end .btn-main"); }) },
  { name: "report-brand", design: "report-brand.html", steps: follow("/reports/templates", "Fennmark") },
  { name: "report-brand-error", design: "report-brand-error.html", status: 400, steps: then(follow("/reports/templates", "Fennmark"), async (tab) => { await tab.fill("#colour", "#5fb8c9"); await submit(tab, ".form-end .btn-main"); }), least: 85, why: "the summary has the form of all summaries" },
  { name: "report-brand-new", path: "/reports/brands/new" },
];

const ERRORS = [
  { name: "error-forbidden-audit", design: "error-forbidden.html", open: "size=41&as=l.costa", path: "/settings/audit", status: 403 },
  { name: "error-form-forbidden", open: "size=41&as=l.costa", path: "/reports/new", status: 403 },
  { name: "error-busy", design: "error-busy.html", open: "size=41&as=j.hale&broken=slow", path: "/findings", status: 503 },
  { name: "error-server", design: "error-server.html", open: "size=41&as=j.hale&broken=fail", path: "/findings", status: 500, least: 85, why: "the number and the time are other ones" },
  { name: "error-setting-gone", open: ADMIN, path: "/settings/users/aaaaaaaaaaaaaaaaaaaaaaaaaa", status: 404 },
];

module.exports = { OFFICE: [...GATE, ...ACCOUNT, ...PEOPLE, ...SETTINGS, ...REPORTS, ...ERRORS], follow, send, press, then, PASSWORD, CODE, LONG };
