// What the pages of the desk do: tasks, comments, the activity, and the free
// builder of reports. behave_office.js hands them on to behave.js, once with
// JavaScript and once without.
"use strict";

const submit = async (tab, selector) => { await Promise.all([tab.waitForEvent("load"), tab.locator(selector).first().click()]); };
const main = (tab) => tab.locator("main").innerText();

const both = {
  async "tasks: made from updates, taken and discussed"({ tab, go, ok }) {
    await go({ path: "/tasks/new" });
    // Those that nobody works on yet.
    const boxes = tab.locator("main tbody tr:has-text('None') input[name=fix]");
    await boxes.nth(0).check();
    await boxes.nth(1).check();
    await submit(tab, "main form[action='/tasks/new'] button.main");
    ok(/Make (\d+ tasks?|the ticked tasks)/.test(await tab.locator("main button[value=make]").innerText()), "the plan comes before the tasks", await tab.locator("main button[value=make]").innerText());
    await submit(tab, "main button[value=make]");
    ok(/tasks? (is|are) made/.test(await main(tab)), "they are made", (await main(tab)).slice(0, 200));
    await tab.goto(new URL("/tasks", tab.url()).href);
    await submit(tab, "section[aria-labelledby=c-todo] .card h3 a");
    await tab.locator("#say").fill("Who can do this on Sunday? @t.nakamura <b>please</b>");
    await submit(tab, "form.write[action='/comments'] button[type=submit]");
    const talk = await main(tab);
    ok(talk.includes("Who can do this on Sunday?") && talk.includes("<b>please</b>"), "a comment stands below the task, as it was written", talk.slice(-600));
  },
  async "activity: a filter becomes a view"({ tab, go, ok }) {
    await go({ path: "/activity?group=person" });
    await submit(tab, "main .acts a[href^='/activity/save-view']");
    await tab.fill("main [name=name]", "Who does what");
    await submit(tab, "main form button.main");
    ok((await main(tab)).includes("Who does what"), "the view is kept", (await main(tab)).slice(0, 300));
  },
  async "report builder: from a starting point to a report"({ tab, go, ok }) {
    await go({ path: "/reports/builder?starter=it_team" });
    const parts = () => tab.locator("main [name=part]").evaluateAll((l) => l.map((x) => x.value));
    const before = await parts();
    await submit(tab, "main button[value='down 0']");
    const after = await parts();
    ok(after[0] === before[1] && after[1] === before[0], "a section moves", after.join(" "));
    await tab.selectOption("#add", "executive.decide");
    await submit(tab, "main button[value=add]");
    ok((await parts()).at(-1) === "executive.decide", "a section is added at the end", (await parts()).join(" "));
    await tab.fill("main [name=title]", "For the teams");
    await submit(tab, "main button[value=preview]");
    ok(/rows/.test(await main(tab)) && (await tab.inputValue("main [name=title]")) === "For the teams", "the preview counts, and what was typed stays");
    await submit(tab, "main button[value=create]");
    ok((await tab.locator("h1").innerText()) === "For the teams", "the report has its page", await tab.locator("h1").innerText());
  },
};

module.exports = { both };
