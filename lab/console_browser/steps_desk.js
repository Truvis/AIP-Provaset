// The work on a finding: a task from it, a comment that calls somebody, the
// person who installs the update, and "Done", which only a scan sets.
"use strict";
const { signedIn } = require("./steps_begin.js").help;
const { last } = require("./steps_machine.js").help;
const { until } = require("./lab.js");

const day = (n) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);

const steps = {
  async task({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go("/findings/" + state.finding);
    await p.follow("Make a task");
    await p.view("task-plan");
    ok(/What will be made/.test(await p.text()) && /openssh/.test(await p.text()), "the plan comes before the task", (await p.text()).slice(0, 700));
    const planned = Number(await p.tab.locator("main tbody td[data-l=Closes]").first().innerText());
    await p.press("Make ");
    await p.view("task-made");
    ok(/(?:task is|is) made/i.test(await p.text()), "the task is made", (await p.text()).slice(0, 400));
    await p.go("/findings/" + state.finding);
    await p.view("finding-with-task");
    await p.click("main a[href^='/tasks/']:not([href*='new'])");
    state.task = last(p.tab.url());
    ok(/openssh/.test(await p.text("main h1")), "the finding leads to its task", await p.text("main h1"));
    ok(planned > 1 && (await p.text()).includes(`It closes ${planned} findings`), "the plan has counted what the task closes", [planned, (await p.text()).slice(0, 600)]);
    // Nobody can be told that it is done before a scan has seen it.
    await p.tab.locator("main details.menu:has-text('Move to') summary").click();
    const moves = await p.tab.locator("main details.menu[open] button.item").allInnerTexts();
    ok(moves.length > 0 && !moves.some((t) => /^Done/.test(t.trim())), "no way leads to Done by hand", moves);
    await p.view("task-moves", { full: false });
    await p.tab.keyboard.press("Escape");
    const forced = await p.tab.evaluate(async (at) => { const r = await fetch(at, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: "state=done" }); return r.status; }, "/tasks/" + state.task);
    ok(forced === 400, "the server refuses it as well", forced);

    // A date, and a question to the person who does it.
    await p.go("/tasks/" + state.task);
    await p.tab.locator("main #change > summary").click();
    const who = await p.tab.locator("main #change select option").allInnerTexts();
    await p.view("task-change");
    ok(who.some((t) => t.includes("T. Nakamura")), "the member of the team can get it", who);
    await p.tab.locator("main #change select").first().selectOption({ label: who.find((t) => t.includes("T. Nakamura")) });
    await p.tab.locator("main #change input[type=date]").fill(day(5));
    await p.click("main #change button[value=change]");
    ok(/T\. Nakamura/.test(await p.text("#work-side")), "it is hers now", await p.text("#work-side"));
    const hooks = lab.hooks.length;
    const box = p.tab.locator("main #say");
    await box.fill("Can you do this in the window on Sunday? @t.nakamura @web-team <b>and</b> tell the shop");
    await p.click("main form.write button[type=submit]");
    ok((await p.text("#talk")).includes("<b>and</b> tell the shop"), "the comment stands there as it was written", await p.text("#talk"));
    await p.shot("task", { full: true });
    await until("the message to the address of the team", 60, () => lab.hooks.slice(hooks).some((h) => /comment|mention/.test(h.body)));
    const told = lab.hooks.slice(hooks).filter((h) => /comment|mention/.test(h.body));
    ok(!told.some((h) => h.body.includes("tell the shop")), "a message to another system does not have the text of the comment", told.map((h) => h.body.slice(0, 400)));

    // T. Nakamura sees it. She works for the team and may start no scan.
    const t = await signedIn(person, state, "t.nakamura");
    await t.go("/for-me");
    await t.shot("for-me", { full: true });
    const mine = await t.text();
    ok(/Can you do this in the window on Sunday\?/.test(mine) && /J\. Hale/.test(mine), "who is called finds it under For me", mine.slice(0, 900));
    await t.click(`main a[href*='/tasks/${state.task}']`);
    await t.tab.locator("main #say").fill("Yes, on Sunday after the backup.");
    await t.click("main form.write button[type=submit]");
    ok((await t.text("#talk")).includes("Yes, on Sunday after the backup."), "she answers");
    ok(await t.tab.locator("main form[action$='/check'], main button[formaction$='/check']").count() === 0, "and is not offered a scan");
    await t.tab.locator("main details.menu:has-text('Move to') summary").click();
    await t.click("main details.menu button[value=in_progress], main details.menu button:has-text('In progress')");
    ok(/In progress/.test(await t.text()), "she works on it", (await t.text()).slice(0, 400));
    await t.view("task-contributor");
    await p.go("/tasks"); await p.shot("board");
    ok(/In progress[\s\S]*openssh/.test(await p.text()), "the board shows it in progress", (await p.text()).slice(0, 600));
    await p.go("/tasks?as=list"); await p.view("tasks-list");
    await p.go("/?view=programme"); await p.view("start-programme-task");
    await t.go("/?view=work"); await t.view("start-work-contributor");
    // Somebody from outside of the team changes nothing.
    const v = await signedIn(person, state, "l.costa");
    await v.go("/tasks/" + state.task); await v.view("task-viewer");
    ok(await v.tab.locator("main form[action^='/tasks/']").count() === 0, "a viewer changes nothing");
  },
};

module.exports = steps;
