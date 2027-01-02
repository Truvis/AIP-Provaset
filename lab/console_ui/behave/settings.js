// Settings, the own account and the pages before the sign-in.
"use strict";
const { signIn, first } = require("../pages/settings.js");
const password = "sample password 41";

module.exports = async ({ ok, visit }) => {
  // The first start, from the token to the first page, with the code from the phone.
  let v = await visit({ path: "/setup", size: "setup", as: "" });
  ok(await v.tab.evaluate(() => document.activeElement.name || "") !== "pw" && await v.seen(".cmd code"), "first start: where the token is shown again");
  await first(2)(v.tab);
  ok((await v.texts(".codes li")).length === 10 && !(await v.seen(".nav")), "first start: ten recovery codes, and nothing around them");
  await v.tab.click(".gbox form[method=get] .btn.main"); ok(await v.seen(".codes li"), "first start: nobody goes on before the codes are kept");
  await v.tab.check(".gbox .ck input"); await v.press(".gbox form[method=get] .btn.main");
  ok(/Add your first machine/.test(await v.text("main")), "first start: then the dashboard");
  await v.close();

  // The login, with the keyboard alone.
  v = await visit({ path: "/login?next=/settings/users", as: "" });
  await v.tab.focus("[name=name]"); await v.tab.keyboard.type("m.okafor"); await v.tab.keyboard.press("Tab"); await v.tab.keyboard.type("not this one");
  await Promise.all([v.tab.waitForNavigation(), v.tab.keyboard.press("Enter")]);
  ok(/^Name or password is wrong/.test(await v.text(".gbox .err")) && await v.tab.evaluate(() => document.activeElement.name) === "pw", "login: one sentence for both, and the cursor in the password");
  ok(await v.tab.inputValue("[name=name]") === "m.okafor" && await v.tab.inputValue("[name=pw]") === "", "login: the name stays, the password does not");
  await v.tab.keyboard.type(password); await Promise.all([v.tab.waitForNavigation(), v.tab.keyboard.press("Enter")]);
  await v.tab.fill(".gbox input.six", "123456"); await v.press(".gbox form .btn.main");
  ok(v.tab.url().endsWith("/settings/users"), "login: back to the page that was asked for");
  await v.press(".me a"); await v.press("main .acts .btn"); ok(/You are signed out/.test(await v.text("body")), "signed out, and it says so");
  await v.tab.goBack(); await v.tab.waitForTimeout(300); await v.tab.reload(); ok(/\/login/.test(v.tab.url()), "the page of before does not come back");
  await v.close();

  // The list: twelve entries, one place, and what needs somebody.
  v = await visit({ path: "/settings", as: "m.okafor" });
  ok((await v.texts(".set nav a")).length === 12 && !(await v.seen(".set nav h2")), "twelve entries, no groups");
  ok(/^Notifications Refused since \d\d:\d\d UTC$/.test(await v.text('.set nav a[href="/settings/notifications"]')), "an entry says what it needs, and since when");
  let bad = "";
  for (let i = 1; i <= 12; i++) { await v.press(`.set nav a:nth-child(${i})`); const name = (await v.text(".set nav a[aria-current] , .tabs a[aria-current]")); if (!name) bad += ` ${v.tab.url()}`; if (!(await v.seen(".set nav"))) await v.to("/settings"); }
  ok(!bad, "each entry opens, and is marked" + bad);

  // A host key that has changed: compared, then decided.
  await v.to("/settings/logins"); await v.press(".t-key a.btn");
  const keys = await v.texts(".fp"); ok(keys.length === 2 && keys[0] !== keys[1] && keys.every((k) => /^SHA256:/.test(k)), "a changed host key: both, one under the other");
  await v.tab.fill("[name=line]", keys[1]); await v.press("button[value=compare]"); ok(/It is the same key/.test(await v.text(".result")), "compared with what the machine prints");
  await v.press(".df .btn.main"); ok(/The new host key counts now/.test(await v.text(".said")), "and decided");
  ok(!(await v.texts(".set nav a")).some((x) => /host key has changed/.test(x)), "the mark at the entry is gone");

  // A login of the own kind shows its fields only when it is chosen.
  await v.press(".panel-h .btn"); ok(!(await v.seen("[name=private_key]")), "a new login: no field for a key"); await v.tab.check("input[value=own]"); ok(await v.seen("[name=private_key]"), "until somebody has one");
  await v.tab.check("input[value=new]"); await v.tab.fill("[name=name]", "linux-shop"); await v.press(".df .btn.main"); ok(/The login is ready/.test(await v.text(".result")) && /^restrict ssh-/.test(await v.text(".cmd code")), "a login is made, with its public half");
  await v.tab.click(".sure > summary"); ok(await v.seen(".sure .btn.bad"), "to delete it asks once more, in place"); await v.press(".sure .btn.bad"); ok(/linux-shop is deleted/.test(await v.text(".said")), "deleted");

  // A key that somebody has refused: the page says so, and an administrator can take it back.
  await v.to("/settings/logins/host-keys"); ok(await v.seen("button[value=approve]"), "the button that approves the chosen host keys is there");
  await v.press("tr:has-text('dr-standby-01') a.btn"); await v.press("button[value=refuse]");
  await v.to("/settings/logins/host-keys"); ok(/dr-standby-01.*Refused/.test((await v.texts("tr")).join(" | ")), "a refused host key is in the list with its state");
  await v.press("a.row:has-text('dr-standby-01')"); ok(/This host key was refused/.test(await v.text("main")) && !/waits for you/.test(await v.text("main")), "and its page says what was decided");
  await v.press(".empty a.btn"); await v.tab.fill("[name=why]", "Read from its screen"); await v.press(".df .btn.main"); ok(/dr-standby-01 is approved/.test(await v.text(".said")), "and the refusal is taken back");

  // A token is shown once.
  await v.to("/settings/api/tokens/new"); await v.tab.fill("[name=name]", "Export"); await v.press(".df .btn.main");
  const secret = await v.text(".cmd code"); await v.tab.click(".cmd [data-copy]");
  ok(secret.length > 20 && (await v.tab.evaluate(() => navigator.clipboard.readText())).trim() === secret, "a token is copied with its button");
  ok(!v.tab.url().includes(secret), "and is in no address"); await v.press(".df .btn.main"); ok(!(await v.tab.content()).includes(secret), "it is shown once");

  // What ends for good asks once more, in place.
  await v.to("/settings/api"); await v.tab.click("tr:has-text('Export') .sure > summary"); ok(/Programs that use Export stop at once/.test(await v.text("tr:has-text('Export') .sure div")), "a token: what stops"); await v.press("tr:has-text('Export') .sure .btn.bad"); ok(/The token is taken away/.test(await v.text(".said")), "and it is gone");
  await v.to("/settings/due-dates"); await v.tab.click(".panel-h .sure > summary"); ok(/CVEs? on (a )?machines? go/.test(await v.text(".panel-h .sure div")), "due dates: what goes");

  // Enter in a name saves the name. It takes nothing away, wherever the other buttons stand.
  await v.to("/settings/users"); await v.press("a.row:has-text('J. Hale')"); const code = await v.text(".srow .q"); await v.tab.fill("[name=dn]", "Jo Hale");
  await Promise.all([v.tab.waitForNavigation(), v.tab.press("[name=dn]", "Enter")]); ok(/Saved/.test(await v.text(".said")) && await v.text("h1") === "Jo Hale" && await v.text(".srow .q") === code, "Enter in the name of a person saves it, and the one-time code stays: " + code);
  await v.tab.click(".srow .sure > summary"); ok(/The password alone is enough then/.test(await v.text(".srow .sure div")), "the code is not switched off with one click");
  await v.press(".srow .sure .btn.bad"); ok(/one-time code of Jo Hale is off/.test(await v.text(".said")), "and then it is");
  await v.to("/settings/users"); await v.press("a.row:has-text('M. Okafor')"); ok(!/Disable|Delete/.test(await v.text(".df")), "nobody is offered to shut themselves out");

  // The same in every field of every form here: what Enter sends saves, tests or looks for something.
  {
    const sent = [], forms = [["/settings/users", "a.row:has-text('S. Iyer')"], ["/settings/users", "a.row:has-text('M. Okafor')"], ["/settings/users", "#teams a.row"], ["/settings/notifications", "a.row"], ["/settings/notifications/new?kind=smtp"], ["/settings/logins/new"], ["/settings/logins/host-keys", "tr:has-text('dr-standby-01') a.btn"], ["/settings/api/tokens/new"], ["/settings/api/screens/new"], ["/settings/content/links/new"], ["/settings/due-dates"], ["/settings/logs"], ["/settings/reports/brands/new"], ["/account/password"]];
    let fields = 0;
    await v.tab.route("**/*", (x) => x.request().method() === "POST" ? (sent.push(x.request()), x.fulfill({ status: 204 })) : x.continue());
    for (const [at, row] of forms) {
      await v.to(at); if (row && await v.seen(row)) await v.press(row);
      const field = v.tab.locator("main form[method=post] :is(input:not([type]),input[type=text],input[type=url],input[type=email],input[type=number],input[type=password])");
      for (let i = 0, n = await field.count(); i < n; i++) {
        if (!await field.nth(i).isVisible()) continue;
        const name = await field.nth(i).getAttribute("name"), before = sent.length; fields++;
        await field.nth(i).press("Enter"); for (let w = 0; w < 20 && sent.length === before; w++) await v.tab.waitForTimeout(40);
        for (const x of sent.slice(before)) if (/delete|revoke|reset|sessions|refuse/.test(new URL(x.url()).pathname) || /(^|&)do=(off|disable|delete|refuse|approve)(&|$)|name="do"\s+(off|disable|delete|refuse|approve)/.test(x.postData() || "")) ok(false, `Enter in ${name} of ${at} does something else: ${x.method()} ${new URL(x.url()).pathname} ${(x.postData() || "").slice(0, 200)}`);
      }
    }
    await v.tab.waitForTimeout(300); await v.tab.unroute("**/*");
    ok(fields > 25 && sent.length > 15, `Enter in ${fields} fields of ${forms.length} forms, ${sent.length} sent: nothing ends, and nothing is decided`);
  }

  // What was found in the network: only what speaks SSH is added here.
  await v.to("/settings/discovery"); await v.press(".nrow:has-text('Office floor') .nn a");
  ok(!(await v.seen("tr:has-text('10.50.3.31') td.right .btn")) && await v.seen("tr:has-text('10.50.3.20') a.btn"), "the control of a machine has no button, the printer leads to the steps");
  await v.press("tr:has-text('10.50.3.11') td.right button"); ok(/Linux over SSH, port 22/.test(await v.text(".db")), "the server says how Provaset gets in");
  await v.to("/settings/discovery"); await v.press(".panel-h form .btn"); ok((await v.texts(".nrow .result b")).length === 2 && !/was not started/.test(await v.text("main")), "Search now: two networks, and no error because of the one that nobody searches");

  // Threat reports: a switch that saves by itself.
  await v.to("/settings/content"); await Promise.all([v.tab.waitForNavigation(), v.tab.click("#threat")]); ok(!(await v.tab.isChecked("#threat")) && /Threat reports are off/.test(await v.text(".said")), "a switch saves by itself");

  // The look is shown at once, for everybody only after "Save".
  await v.to("/settings/appearance"); await v.tab.click("label:has-text('Forest')"); ok(await v.tab.evaluate(() => document.documentElement.dataset.accent) === "forest", "a colour is shown at once");
  await v.to("/account"); ok(await v.tab.evaluate(() => document.documentElement.dataset.accent) === "blue", "and is nobody's before it is saved");
  await v.tab.click("label:has-text('Petrol')"); await v.tab.waitForTimeout(400); await v.tab.click("label:has-text('Compact')"); await v.tab.waitForTimeout(400); await v.to("/machines");
  ok(await v.tab.evaluate(() => document.documentElement.dataset.accent + document.documentElement.dataset.density) === "petrolcompact", "the own look is saved by itself");
  await v.close();

  // The review counts its answers at once.
  v = await visit({ path: "/settings/content/review/CVE-2024-6387", as: "r.lindqvist" });
  const asks = await v.tab.locator(".ask-q").count(); for (let i = 0; i < asks; i++) await v.tab.locator(".ask-q").nth(i).locator("label:has-text('Yes')").click();
  ok(asks === 14 && (await v.text(".ctl h2")) === "14 of 14 answered", "a review counts: " + (await v.text(".ctl h2")));
  await v.press(".ctl .btn.main"); ok(/CVE-2024-6387 is approved/.test(await v.text(".said")), "and is approved by who has read it");
  await v.close();

  // The screen on a wall goes on by itself, and says when nobody answers.
  v = await visit({ path: "/settings/api/screens/new", as: "m.okafor" });
  await v.tab.clock.install(); await v.tab.fill("[name=name]", "Hall"); await v.press(".df .btn.main");
  const key = (await v.text(".cmd code")).match(/\/wall\/open\?key=\S+/)[0]; await v.to(key);
  ok(v.tab.url().endsWith("/wall") && !(await v.seen("main a")), "a key opens the screen, and is not in its address");
  let asked = 0; await v.tab.route("**/wall", (r) => { asked++; return asked > 1 ? r.abort() : r.continue(); });
  await v.tab.clock.runFor(61000); await v.tab.waitForTimeout(600); ok(asked === 1 && !(await v.seen("[data-wall-lost]")), "the screen asks each minute");
  await v.tab.clock.runFor(61000); await v.tab.waitForTimeout(600); ok(await v.seen("[data-wall-lost]") && /does not answer/.test(await v.text("[data-wall-lost]")), "old numbers are called old");
  await v.close();

  // The keyboard alone: every stop is in view and has a name and a mark.
  for (const page of [{ path: "/login", as: "" }, { path: "/settings", as: "m.okafor" }, { path: "/settings/logins", as: "m.okafor" }, { path: "/settings/logins/new", as: "m.okafor" }, { path: "/account", as: "m.okafor" }]) {
    v = await visit(page);
    let n = 0, wrong = "";
    for (; n < 90; n++) {
      await v.tab.keyboard.press("Tab");
      const s = await v.tab.evaluate(() => {
        const e = document.activeElement; if (!e || e === document.body) return null;
        const r = e.getBoundingClientRect(), c = getComputedStyle(e), a = getComputedStyle(e, "::after"), p = e.nextElementSibling && getComputedStyle(e.nextElementSibling);
        return { name: (e.getAttribute("aria-label") || e.labels?.[0]?.innerText || e.innerText || e.title || e.getAttribute("placeholder") || "").trim().slice(0, 40), tag: e.tagName + "." + e.className, out: r.bottom < 0 || r.top > innerHeight, mark: c.outlineStyle !== "none" && parseFloat(c.outlineWidth) > 0 || a.outlineStyle !== "none" && a.content !== "none" || c.boxShadow !== "none" || !!e.closest("label,.find") || p?.outlineStyle !== "none" };
      });
      if (!s) break; if (!s.name || s.out || !s.mark) wrong ||= JSON.stringify(s);
    }
    ok(n > 2 && !wrong, `${page.path}: ${n} stops, each with a name and a mark ${wrong}`);
    await v.close();
  }

  // Without a script.
  v = await visit({ path: "/settings/users", as: "m.okafor" }, { script: false });
  await v.press("a.row:has-text('J. Hale')"); await v.tab.fill("[name=dn]", "Jo Hale"); await Promise.all([v.tab.waitForNavigation(), v.tab.press("[name=dn]", "Enter")]);
  ok(/Saved/.test(await v.text(".said")) && /^On,/.test(await v.text(".srow .q")), "no script: Enter in the name saves, and the code stays"); await v.close();
  v = await visit({ path: "/login", as: "" }, { script: false });
  await signIn()(v.tab); await v.tab.fill(".gbox input.six", "123456"); await v.press(".gbox form .btn.main"); ok(/Dashboard/.test(await v.text("main h1")), "no script: signed in");
  await v.to("/settings/notifications"); await v.press(".t-to a.row"); await v.press("button:has-text('Send a test')"); ok(/The test has arrived/.test(await v.text(".said")), "no script: a test message");
  await v.to("/settings/content"); await v.tab.uncheck("#threat"); await v.press("form[action$=threat-reports] .btn"); ok(/Threat reports are off/.test(await v.text(".said")), "no script: the switch has a button");
  await v.to("/settings/due-dates"); await v.tab.selectOption("[name=critical-all]", "7"); await v.press("button[value=preview]"); ok(/Nothing is saved yet/.test(await v.text(".result")), "no script: what other days would change"); await v.press(".btn.main"); ok(/Saved/.test(await v.text(".said")), "no script: and saved");
  await v.to("/settings/users"); await v.press("tr:nth-child(3) a.row"); await v.tab.click(".sure > summary"); ok(await v.seen(".sure .btn.bad"), "no script: to delete somebody it asks once more");
  await v.to("/settings/audit"); await v.tab.click(".pop > summary"); ok(await v.seen(".pop .panel"), "no script: the filter of the audit log");
  await v.to("/account"); await v.tab.click("label:has-text('Dark')"); await v.press("#look .btn.main"); ok(await v.tab.evaluate(() => document.documentElement.dataset.theme) === "dark", "no script: the look has a button");
  await v.close();

  // The phone: the settings are a list, and each of them is a page with a way back.
  v = await visit({ path: "/settings", as: "m.okafor" }, { width: 390 });
  ok(await v.seen(".set nav") && !(await v.seen(".sbody")) && (await v.texts(".set nav a")).length === 12, "phone: the list alone");
  await v.press('.set nav a[href="/settings/logins"]'); ok(!(await v.seen(".set nav")) && await v.seen(".sback"), "phone: an entry is a page");
  await v.press(".t-key a.btn"); const wide = await v.tab.evaluate(() => document.documentElement.scrollWidth); ok(wide === 390, "phone: a host key fits: " + wide);
  await v.close();
};
