// The pages of the desk: the board and the list of tasks, one task, making
// tasks, "For me", the activity, and the free builder of reports with its
// basket. The fields of a line are described in pages.js.
"use strict";

const J = "size=41&as=j.hale", H = J + "&hostile=1", BIG = "size=500&as=j.hale";
const submit = async (tab, selector) => { await Promise.all([tab.waitForEvent("load"), tab.locator(selector).first().click()]); };
const then = (...steps) => async (tab, base) => { for (const s of steps) await s(tab, base); };
const go = (path) => (tab, base) => tab.goto(base + path);
const click = (selector) => (tab) => submit(tab, selector);
/* Opens the first card of a column of the board. */
const card = (column) => then(go("/tasks"), click(`section[aria-labelledby="c-${column}"] .card h3 a`));

const TASKS = [
  { name: "board", design: "41/board.html", path: "/tasks" },
  { name: "board-500", design: "500/board.html", open: BIG, path: "/tasks" },
  { name: "board-3", open: "size=3&as=j.hale", path: "/tasks" },
  { name: "board-none", design: "500/tasks-none.html", open: "size=none&as=j.hale", path: "/tasks" },
  { name: "board-viewer", open: "size=41&as=l.costa", path: "/tasks" },
  { name: "board-contributor", open: "size=41&as=t.nakamura", path: "/tasks" },
  { name: "board-hostile", open: H, path: "/tasks" },
  { name: "tasks", design: "41/tasks.html", path: "/tasks?as=list" },
  { name: "tasks-500", design: "500/tasks.html", open: BIG, path: "/tasks?as=list" },
  { name: "tasks-empty", path: "/tasks?as=list&q=nothing-has-this-name" },
  { name: "tasks-hostile", open: H, path: "/tasks?as=list" },
  { name: "task-todo", design: "41/task-1.html", steps: card("todo") },
  { name: "task-doing", design: "41/task-2.html", steps: card("doing") },
  { name: "task-wait", design: "41/task-3.html", steps: card("wait") },
  { name: "task-done", steps: card("done") },
  { name: "task-cancel", steps: then(card("todo"), async (tab) => { const u = new URL(tab.url()); u.searchParams.set("change", "cancel"); await tab.goto(u.href); }) },
  { name: "task-viewer", open: "size=41&as=l.costa", steps: card("doing") },
  { name: "task-contributor", open: "size=41&as=t.nakamura", steps: card("doing") },
  { name: "task-hostile", open: H, steps: card("doing") },
  { name: "task-500", design: "500/task-1.html", open: BIG, steps: card("todo") },
  { name: "task-comment-empty", status: 400, steps: then(card("doing"), click("form.write[action=\"/comments\"] button[type=submit]")) },
  { name: "task-new", design: "41/task-new.html", path: "/tasks/new" },
  { name: "task-new-500", design: "500/task-new.html", open: BIG, path: "/tasks/new" },
  { name: "task-new-hostile", open: H, path: "/tasks/new" },
  { name: "for-me", design: "41/for-me.html", path: "/for-me" },
  { name: "for-me-500", design: "500/for-me.html", open: BIG, path: "/for-me" },
  { name: "for-me-contributor", open: "size=41&as=t.nakamura", path: "/for-me" },
  { name: "for-me-viewer", design: "500/for-me-none.html", open: "size=41&as=l.costa", path: "/for-me" },
  { name: "for-me-hostile", open: H, path: "/for-me" },
];

const ACTIVITY = [
  { name: "activity", design: "41/activity.html", path: "/activity" },
  { name: "activity-500", design: "500/activity.html", open: BIG, path: "/activity" },
  { name: "activity-3", open: "size=3&as=j.hale", path: "/activity" },
  { name: "activity-machine", design: "500/activity-machine.html", open: BIG, path: "/activity?group=machine" },
  { name: "activity-person", design: "500/activity-person.html", open: BIG, path: "/activity?group=person" },
  { name: "activity-scan", path: "/activity?group=scan" },
  { name: "activity-kind", path: "/activity?group=kind" },
  { name: "activity-problems", design: "500/activity-problems.html", open: BIG, path: "/activity?problems=true" },
  { name: "activity-empty", design: "500/activity-none.html", path: "/activity?q=nothing-has-this-name" },
  { name: "activity-none", open: "size=none&as=j.hale", path: "/activity" },
  { name: "activity-hostile", open: H, path: "/activity" },
  { name: "activity-save", path: "/activity/save-view?group=machine" },
];

const BUILDER = [
  { name: "builder", design: "500/builder.html", path: "/reports/builder?starter=executive" },
  { name: "builder-engineer", path: "/reports/builder?starter=engineer" },
  { name: "builder-teams", path: "/reports/builder?starter=it_team" },
  { name: "builder-empty", design: "500/builder-none.html", path: "/reports/builder?starter=empty" },
  { name: "builder-500", open: BIG, path: "/reports/builder?starter=executive" },
  { name: "builder-3", open: "size=3&as=j.hale", path: "/reports/builder?starter=it_team" },
  { name: "builder-hostile", open: H, path: "/reports/builder?basket=1" },
  { name: "builder-preview", design: "500/builder-preview.html", steps: then(go("/reports/builder?starter=executive"), click("main button[value=preview]")) },
  { name: "builder-open", steps: then(go("/reports/builder?starter=executive"), async (tab) => { for (const d of await tab.locator("details.set > summary").all()) await d.click(); }) },
  { name: "builder-error", design: "500/builder-error.html", status: 400, steps: then(go("/reports/builder?starter=empty"), click("main .go button.main, main button.btn.main[type=submit]")) },
  { name: "basket", design: "500/basket.html", path: "/reports/basket" },
  { name: "basket-empty", design: "500/basket-none.html", open: "size=41&as=m.okafor", path: "/reports/basket" },
  { name: "basket-hostile", open: H, path: "/reports/basket" },
];

module.exports = { DESK: [...TASKS, ...ACTIVITY, ...BUILDER] };
