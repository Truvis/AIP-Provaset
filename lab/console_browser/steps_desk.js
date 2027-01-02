// The work on a vulnerability: who does it until when, a comment that calls somebody, and a
// status that only a scan can set to "Fixed".
"use strict";
const { signedIn } = require("./steps_begin.js").help;
const { choose } = require("./steps_machine.js").help;
const { until } = require("./lab.js");

const day = (n) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);

const steps = {
  async task({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go(state.ssh);
    const offered = await p.tab.locator("main #status option").allInnerTexts(), who = await p.tab.locator("main #person option").allInnerTexts();
    ok(offered.length > 2 && !offered.some((t) => /fixed|done/i.test(t)), "nobody can say that it is fixed", offered);
    ok(who.includes("T. Nakamura") && who.includes("Web team") && !who.includes("L. Costa"), "who can work on it can get it, and nobody else", who);
    const forced = await p.tab.evaluate(async (at) => { const r = await fetch(at, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: "status=fixed" }); return r.status; }, state.ssh);
    await p.go(state.ssh);
    ok(forced >= 400 && forced < 500 && await p.tab.inputValue("main #status") === "open", "the server refuses it as well", [forced, await p.tab.inputValue("main #status")]);

    // A person and a date. Each saves by itself.
    const before = lab.hooks.length;
    await choose(p, "main #person", { label: "T. Nakamura" });
    ok(/Saved/.test(await p.text("body")) && /gave it to T\. Nakamura/.test(await p.text("main #activity")), "it is hers now, and the activity says who gave it to her", await p.text("main #activity"));
    await Promise.all([p.tab.waitForNavigation({ waitUntil: "load" }), (async () => { await p.tab.locator("main #due").fill(day(5)); await p.tab.keyboard.press("Tab"); })()]);
    ok(await p.tab.inputValue("main #due") === day(5), "it has a date", await p.tab.inputValue("main #due"));
    await p.fill({ cm: "Can you do this in the window on Sunday? @t.nakamura @web-team <b>and</b> tell the shop" });
    await p.click("main form.cmt button");
    ok((await p.text("main #activity")).includes("<b>and</b> tell the shop"), "the comment stands there as it was written", await p.text("main #activity"));
    await p.shot("vulnerability-assigned", { full: true });
    await until("the message to the address of the team", 60, () => lab.hooks.slice(before).some((h) => /comment|mention/.test(h.body)));
    const told = lab.hooks.slice(before).filter((h) => /comment|mention/.test(h.body));
    ok(!told.some((h) => h.body.includes("tell the shop")), "a message to another system does not have the text of the comment", told.map((h) => h.body.slice(0, 400)));
    ok(told.some((h) => h.body.includes(state.ssh)), "and leads to the page", told.map((h) => h.body.slice(0, 600)));

    // T. Nakamura looks for what is hers.
    const t = await signedIn(person, state, "t.nakamura");
    await t.go("/"); await t.view("dashboard-contributor");
    ok(/OpenSSH is out of date[\s\S]{0,120}T\. Nakamura/.test(await t.text("main .lead")), "the dashboard says that it is hers", await t.text("main .lead"));
    await t.go("/vulnerabilities");
    await t.tab.locator("main .pop > summary").click();
    await t.tab.locator("main .panel label", { hasText: /^Me$/ }).locator("input").check();
    await t.click("main .panel .btn.main");
    await t.shot("for-me");
    ok((await t.tab.locator("main .t-v a.row").allInnerTexts()).join() === "OpenSSH is out of date", "one filter shows what is hers", await t.text());
    await t.click("main .t-v a.row");
    ok(/Can you do this in the window on Sunday\?/.test(await t.text("main #activity")), "she reads the question");
    await t.fill({ cm: "Yes, on Sunday after the backup." });
    await t.click("main form.cmt button");
    ok((await t.text("main #activity")).includes("Yes, on Sunday after the backup."), "she answers");
    ok(!(await t.tab.locator("main #status option").allInnerTexts()).some((x) => /Accept|False/.test(x)), "she cannot accept the risk by herself");
    await choose(t, "main #status", "in_progress");
    ok(await t.tab.inputValue("main #status") === "in_progress" && /T\. Nakamura/.test(await t.text("main #activity li >> nth=0")), "she works on it, and everybody sees it", await t.text("main #activity"));
    await t.view("vulnerability-contributor");

    // What another team has is not hers to change. A viewer changes nothing at all.
    const v = await signedIn(person, state, "l.costa");
    await v.go(state.ssh); await v.view("vulnerability-viewer");
    ok(await v.tab.locator("main #status, main #person, main #due, main form.cmt, main form[action$='/check']").count() === 0 && /In progress/.test(await v.text("main .ctl")) && /T\. Nakamura/.test(await v.text("main .ctl")), "a viewer reads who does it and changes nothing", await v.text("main .ctl"));
    for (const body of ["status=open", "person="]) {
      const no = await v.tab.evaluate(async ([at, b]) => { const r = await fetch(at, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: b }); return r.status; }, [state.ssh, body]);
      ok(no === 403, "and the server says so too: " + body, no);
    }
  },
};

module.exports = steps;
