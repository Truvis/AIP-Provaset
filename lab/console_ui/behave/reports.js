// Reports: what somebody chooses stands beside it at once, and comes out as a file.
"use strict";
const { named } = require("../pages/reports.js");

const pages = (v) => v.tab.evaluate(() => [...document.querySelectorAll(".leaf text")].map((t) => t.textContent).join(" "));
const settled = async (v, words) => { await v.tab.waitForFunction((w) => !document.querySelector("[data-desk][aria-busy]") && document.querySelector("[data-desk]")?.textContent.includes(w), words, { timeout: 30000 }); };

module.exports = async ({ ok, visit }) => {
  let v = await visit({ path: "/reports" });
  ok((await v.texts(".types .tcard b")).join() === "Management summary,Work list,One machine,Proof of fixes,All data", "five kinds");
  const toFix = (await pages(v)).match(/^.*?(\d+) vulnerabilities to fix/)?.[1];
  await v.to("/vulnerabilities"); ok((await v.text(".head .sub")).includes(toFix), `${toFix} on the page and in the report`);
  await v.to("/reports");

  // A machine that the page chose goes again with the next kind, and one that a person chose stays.
  const kind = async (name, words) => { await v.tab.check(`.types input[value="${name}"]`); await settled(v, words); };
  await kind("machine", "backup-01"); ok(/^machine:/.test(await v.tab.inputValue("#on")), "a report about one machine opens with the first");
  await kind("management", "Needs a decision"); ok(await v.tab.inputValue("#on") === "" && (await pages(v)).includes(`${toFix} vulnerabilities to fix`), "and the next kind is about all machines again");
  await v.tab.selectOption("#on", "each"); await settled(v, "Report 1 of 6");
  await kind("machine", "backup-01"); ok(await v.seen(".leaf") && !(await v.seen(".maker > .result")), "from one report for each owner to one machine");
  await v.tab.selectOption("#on", { label: "web-01" }); await settled(v, "web-01");
  await kind("management", "web-01"); ok((await v.tab.locator("#on option:checked").innerText()) === "web-01", "the machine that somebody chose stays");
  await v.tab.selectOption("#on", ""); await settled(v, `${toFix} vulnerabilities to fix`);

  // A mistake stands above, and the preview stays where it was.
  const boxes = await v.tab.$$eval("[name=part]:checked", (l) => l.map((e) => "#" + e.id)), side = async () => (await v.tab.locator("[data-desk]").boundingBox()).x, before = await side();
  for (const box of boxes) await v.tab.uncheck(box); // one right after the other: none of these clicks is lost
  await v.tab.waitForSelector(".maker > .result", { timeout: 30000 });
  ok(await side() === before && await v.tab.evaluate(() => document.querySelector(".maker > .result").getBoundingClientRect().bottom <= document.querySelector(".types").getBoundingClientRect().top), "a message stands above the kinds, and moves nothing aside");
  await v.tab.check("#p-totals"); await settled(v, `${toFix} vulnerabilities to fix`); ok(!(await v.seen(".maker > .result")), "and goes when it is repaired");
  await v.to("/reports");

  // A filter that came with a link can be taken away.
  await v.to("/vulnerabilities?more=attacked&more=late"); await v.press('a[href^="/reports?"]');
  ok((await v.texts(".cfg .onf .on")).length === 2, "the filter of the list comes along"); await v.press(".cfg .onf .on");
  ok((await v.texts(".cfg .onf .on")).length === 1 && await v.seen(".xl"), "and goes with a click");
  await v.to("/reports");

  // A box, the machines, another kind, another file: each stands in the preview without a click on a button.
  await v.tab.check("#p-who"); await settled(v, "Who does what");
  ok((await pages(v)).includes("Who does what") && await v.tab.evaluate(() => document.activeElement.id) === "p-who", "a box adds its part, and keeps the keyboard where it was");
  await v.tab.selectOption("#on", { label: "Web" }); await settled(v, "media-01");
  ok(!(await pages(v)).includes("db-replica-01"), "only the machines of one owner");
  await v.tab.check('.types input[value="work"]'); await settled(v, "Install the update");
  ok(/task/.test(await pages(v)) && (await v.text(".deskbar .main")) === "Make PDF" && await v.tab.locator("#who").count() === 1, "another kind has its own fields");
  ok(await v.tab.inputValue("#on") === "owner:Web", "and the machines stay");
  await v.tab.check("#f-xlsx"); await settled(v, "Assigned to");
  ok((await v.text(".deskbar .main")) === "Make Excel" && await v.seen(".xl .xh") && /\d+ sheets/.test(await v.text(".deskbar .pg")), "Excel shows sheets");
  await v.tab.click('.xtabs label:nth-of-type(2)'); ok((await v.tab.locator(".xs:visible").getAttribute("aria-label")) !== "Tasks", "the next sheet opens");
  await v.tab.check("#f-txt"); await settled(v, "----"); ok(await v.seen("pre.sheet"), "a text shows its lines");
  ok(/type=work/.test(v.tab.url()) && /file=txt/.test(v.tab.url()), "the address has the choice");
  await v.tab.reload(); ok((await v.text(".deskbar .main")) === "Make Text" && await v.tab.inputValue("#on") === "owner:Web", "and brings it back");

  // Made, with its files.
  await v.tab.check("#f-pdf"); await settled(v, "Update to"); const title = (await v.texts(".types .tcard b")).length && "Work list, Web";
  await v.press(".deskbar .main");
  await v.tab.waitForSelector(".head .acts .btn.main", { timeout: 30000 });
  ok((await v.text("h1")) === title, "the report has its name: " + (await v.text("h1")));
  const [file] = await Promise.all([v.tab.waitForEvent("download"), v.tab.click(".head .acts .btn.main")]);
  ok(/^work-list-2026-12-25-R-[A-Z0-9]+\.pdf$/.test(file.suggestedFilename()), "a file with a name: " + file.suggestedFilename());
  await v.tab.click(".del > summary"); ok(await v.seen(".del form"), "to delete it asks once more");
  await v.press(".del form button"); ok(/Deleted/.test(await v.text(".said")) && /\/reports$/.test(v.tab.url()), "and then it is gone");

  // Kept as a template, and sent regularly.
  await v.tab.check('.types input[value="proof"]'); await settled(v, "fixed"); await v.tab.selectOption("#time", "7"); await settled(v, "fixed");
  await v.press('[formaction="/reports/templates/new"]'); await v.tab.fill("#name", "Every week"); await v.press(".df .main");
  ok((await v.texts(".own label")).includes("Every week") && await v.tab.inputValue("#time") === "7", "a template opens with what was chosen");
  await v.press('[formaction="/reports/plans/new"]');
  ok(/Every week/.test(await v.tab.locator("#type option:checked").innerText()), "the plan begins with it");
  await v.tab.check('.to label:has-text("Mail to management") input'); await v.press(".df .main");
  ok(/Saved/.test(await v.text(".said")) && /The next one is sent on/.test(await v.text(".said")), "saved, and it says when the next one is sent");
  await v.to("/reports"); ok((await v.texts(".t-plans tbody tr")).some((x) => /Mail to management/.test(x) && /Every Monday/.test(x)) && (await v.texts(".t-plans .last.wrong")).some((x) => /not delivered/.test(x)), "the list says who gets it, and what did not arrive");
  // What was typed in the form of a plan is there again after a look at the contents.
  await v.to(named.PLAN); await v.tab.selectOption("#when", "daily"); await v.tab.fill("#at", "11:20");
  await v.press(".as-link"); await settled(v, ""); ok(/^\/reports\?/.test(new URL(v.tab.url()).pathname + "?"), "the contents of a plan stand on the page Reports");
  await v.tab.check("#f-pdf").catch(() => {}); await settled(v, "");
  await v.press('.cfg-b button:has-text("Use it for the plan")');
  ok(await v.tab.inputValue("#when") === "daily" && await v.tab.inputValue("#at") === "11:20", "back in the plan, with what was typed");
  await v.to(named.PLAN); await v.tab.selectOption("#when", "weekly:4"); await v.tab.focus("#at"); await Promise.all([v.tab.waitForURL(/plans/), v.tab.waitForSelector(".said"), v.tab.keyboard.press("Enter")]);
  ok(/Saved/.test(await v.text(".said")) && await v.tab.inputValue("#when") === "weekly:4", "the Enter key saves a plan");
  await v.close();

  // A colour and a logo stand in the preview before they are saved.
  v = await visit({ path: "/settings/reports/brands/new" });
  await v.tab.fill("#name", "Northwind"); await v.tab.waitForFunction(() => document.querySelector("[data-desk]").textContent.includes("Northwind"), null, { timeout: 30000 });
  await v.tab.setInputFiles("#logo", { name: "logo.png", mimeType: "image/png", buffer: Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAEElEQVR4nGP4z8AARAwQCgAf7gP9i18U1AAAAABJRU5ErkJggg==", "base64") });
  await v.tab.waitForFunction(() => document.querySelector(".leaf image")?.getAttribute("href")?.startsWith("data:image/png"), null, { timeout: 30000 }).catch(() => {});
  ok((await v.tab.getAttribute(".leaf image", "href").catch(() => "") || "").startsWith("data:image/png"), "the logo is on the page before anybody saves it");
  await v.close();

  // Without a script.
  v = await visit({ path: "/reports" }, { script: false });
  await v.tab.locator('.types input[value="work"]').check({ force: true }); await v.press(".cfg-b .nojs");
  ok(/task/.test(await pages(v)), "no script: a button shows the choice");
  await v.tab.locator("#f-xlsx").check({ force: true }); await v.press(".cfg-b .nojs"); await v.tab.locator(".xtabs label:nth-of-type(2)").click();
  ok((await v.tab.locator(".xs:visible").count()) === 1 && (await v.tab.locator(".xs:visible").getAttribute("aria-label")) !== "Tasks", "no script: the sheets open");
  await v.press(".deskbar .main"); for (let i = 0; i < 20 && !(await v.seen(".head .acts")); i++) { await v.tab.waitForTimeout(300); await v.tab.reload(); }
  ok(await v.seen(".head .acts .btn.main"), "no script: it is made");
  await v.to(named.PLAN); await v.tab.selectOption("#when", "daily"); await v.press(".df .main"); ok(/Saved/.test(await v.text(".said")), "no script: a plan is changed");
  await v.close();

  // The keyboard alone, and the phone.
  v = await visit({ path: "/reports" });
  await v.tab.focus('.types input[value="management"]'); await v.tab.keyboard.press("ArrowRight"); await settled(v, "Update to");
  ok(await v.tab.isChecked('.types input[value="work"]'), "an arrow key chooses the next kind");
  await v.close();
  v = await visit({ path: "/reports?type=data" }, { width: 390 });
  const inView = () => v.tab.evaluate(() => { const r = document.querySelector(".tcard:has(input:checked)").getBoundingClientRect(); return r.left >= 0 && r.right <= innerWidth; });
  ok(await inView(), "phone: the chosen kind is in view"); await v.close();
  v = await visit({ path: "/reports?type=data" }, { width: 390, script: false }); ok(await inView(), "phone, no script: it is in view too"); await v.close();
  v = await visit({ path: "/reports" }, { width: 390 });
  ok(await v.tab.evaluate(() => document.documentElement.scrollWidth <= innerWidth) && (await v.tab.locator(".leaf").first().boundingBox()).width > 300, "phone: a page fits");
  await v.close();
};
