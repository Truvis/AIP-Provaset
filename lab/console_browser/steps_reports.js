// Reports: the five kinds from the page with its preview to every file, the HTML in the
// browser, the PDF as pictures, a template, a report about one CVE, and one that is sent
// regularly.
"use strict";
const fs = require("fs"), path = require("path");
const { signedIn } = require("./steps_begin.js").help;
const { last } = require("./steps_machine.js").help;
const { number, records } = require("./steps_work.js").help;
const { kept } = require("./web.js");
const { until, run, must } = require("./lab.js");

/* The five kinds of the page, with the files that it offers. */
const TYPES = ["management", "work", "machine", "proof", "data"], FILES = ["pdf", "docx", "xlsx", "csv", "txt"];

/* The words of a PDF, and its pages as pictures when a program for it is there. */
const pdf = {
  text: (file) => must("pdftotext", ["-layout", file, "-"]),
  pages(file, to) { fs.mkdirSync(path.dirname(to), { recursive: true }); return run("pdftoppm", ["-r", "60", "-png", "-l", "6", file, to]).code === 0; },
};

/* A Word document or slides: the words that a reader sees in their order, and what
   is wrong with the file. Every part has to be XML that can be read, and none may
   lead out of the document but a link. */
const OFFICE = `
import json, re, sys, zipfile
import xml.etree.ElementTree as tree
words, wrong = [], []
with zipfile.ZipFile(sys.argv[1]) as z:
    if z.testzip(): wrong.append("damaged: " + z.testzip())
    names = z.namelist()
    for name in names:
        if not re.search(r"\\.(xml|rels)$", name): continue
        try: root = tree.fromstring(z.read(name))
        except tree.ParseError as e: wrong.append(f"{name}: {e}"); continue
        for r in root.iter("{http://schemas.openxmlformats.org/package/2006/relationships}Relationship"):
            if r.get("TargetMode") == "External" and not re.match(r"https:|mailto:", r.get("Target")): wrong.append(f"{name} leads to {r.get('Target')}")
        if re.match(r"word/(document|header\\d*|footer\\d*)\\.xml$|ppt/slides/slide\\d+\\.xml$", name):
            for p in root.iter():
                if p.tag.endswith("}p"): words.append("".join(t.text or "" for t in p.iter() if t.tag.endswith("}t")))
print(json.dumps({"words": "\\n".join(words), "wrong": wrong}))
`;
const office = (file) => JSON.parse(must(process.env.PYTHON || "python3", ["-I", "-c", OFFICE, file]));
/* Words that stand in no report: signs of a template, and an em dash. */
const WRONG = [/<no value>/, /ZgotmplZ/, /\bNaN\b/, /\bundefined\b/, /%!/, /\u2014/, /\uFFFD/];
const wrong = (text, where, seen) => { for (const word of WRONG) { const m = word.exec(text); if (m) seen.problem(`WORDS ${word} ${text.slice(Math.max(0, m.index - 40), m.index + 40)}`, where); } };

/* Waits on the page of a report, which moves on its own. */
async function made(p) { await until("the files of the report", 300, async () => (await p.tab.locator("main .head .acts a[download]").count()) > 0); }
/* The words on the pages of the preview. */
const pages = (p) => p.tab.evaluate(() => [...document.querySelectorAll(".leaf text, .xl td, pre.sheet")].map((t) => t.textContent).join(" ").replace(/\s+/g, " "));
const settled = (p) => p.tab.waitForFunction(() => !document.querySelector("[data-desk][aria-busy]"), null, { timeout: 60000 });
/* Loads every file of the report on the page into a directory and gives their paths by their end. */
async function load(p, dir, ok, what) {
  await p.tab.locator("main details.more summary").click().catch(() => {});
  const out = {};
  for (const href of await p.tab.locator("main a[download]").evaluateAll((l) => [...new Set(l.map((a) => a.getAttribute("href")))])) {
    const answer = await p.file(href);
    ok(answer.status === 200 && answer.name && answer.data.length > 100, `${what}: ${href}`, [answer.status, answer.name, answer.data.length]);
    const file = path.join(dir, answer.name || "nameless"); fs.writeFileSync(file, answer.data);
    out[href.split("/").pop()] = file;
  }
  return out;
}

const steps = {
  async reports({ lab, person, state, ok, seen }) {
    const p = await signedIn(person, state, "j.hale");
    state.reports = {};
    // What the console says now, to compare with the reports.
    await p.go("/vulnerabilities", { look: false });
    const toFix = number(await p.text("main .head .sub"));
    ok(toFix > 0, "the list has its number", toFix);
    for (const type of TYPES) {
      await p.go("/reports", { look: false });
      await p.tab.check(`main .types input[value=${type}]`); await p.tab.waitForTimeout(200); await settled(p);
      await p.look(); await p.view("report-new-" + type);
      if (type === "management") await p.shot("report-form", { full: true });
      const preview = await pages(p);
      ok(preview.length > 60, `the preview of ${type}`, preview.slice(0, 300));
      if (type === "management" || type === "work") ok(preview.includes(String(toFix)), `${type} says ${toFix}, as the list does`, preview.slice(0, 300));
      for (const file of FILES) { await p.tab.check("#f-" + file); await p.tab.waitForTimeout(200); await settled(p); ok((await pages(p)).length > 30, `${type} shows ${file}`); }
      await p.tab.check("#f-pdf"); await p.tab.waitForTimeout(200); await settled(p);
      await p.click("main .deskbar button.main");
      await made(p);
      state.reports[type] = last(p.tab.url());
      await p.view("report-" + type);
      const dir = lab.fresh("reports", type), has = await load(p, dir, ok, type);
      ok(FILES.every((f) => has[f]) && has.html && has.json, `${type} has its files`, Object.keys(has));
      for (const f of ["docx", "pptx"]) { const x = office(has[f]); ok(x.wrong.length === 0 && x.words.length > 100, `${type} as ${f} is whole`, x.wrong); wrong(x.words, `${type} as ${f}`, seen); }
      if (has.csv.endsWith(".zip")) ok(run("unzip", ["-tq", has.csv]).code === 0, `the lists of ${type} are an archive`);
      else ok(records(fs.readFileSync(has.csv, "utf8")) >= 1, `the list of ${type} has a head`);
      const text = pdf.text(has.pdf); wrong(text, `the PDF of ${type}`, seen); wrong(fs.readFileSync(has.txt, "utf8"), `the text of ${type}`, seen);
      pdf.pages(has.pdf, lab.file("views", "pdf", type));
      await this.page(p, has.html, type, seen);
      if (type === "management") { const w = JSON.parse(fs.readFileSync(has.json)).work.numbers; ok(w.to_fix === toFix, "the report and the list count the same", [w, toFix]); }
    }
    state.reports.executive = state.reports.management; // the name that other steps know
    await p.go("/reports"); await p.shot("reports", { full: true });
  },

  /* What somebody chose, kept under a name, and a report about one CVE for somebody who has read about it in the news. */
  async template({ lab, person, state, ok, seen }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go("/reports?type=proof");
    await p.tab.selectOption("#time", "quarter"); await p.tab.waitForTimeout(200); await settled(p);
    await p.press("Keep as template"); await p.fill({ name: "For the auditor" }); await p.press("Save");
    ok((await p.tab.locator("main .own label").allInnerTexts()).some((x) => x.trim() === "For the auditor") && await p.tab.inputValue("#time") === "quarter", "a template opens with what was chosen");
    await p.go("/cve/CVE-2023-4911");
    await p.follow("Make a report"); await settled(p); await p.click("main .deskbar button.main"); await made(p);
    state.brief = last(p.tab.url()); await p.view("brief");
    const has = await load(p, lab.fresh("reports", "cve"), ok, "one CVE"), text = pdf.text(has.pdf).replace(/\s+/g, " ");
    ok(/CVE-2023-4911/.test(text) && /not known/i.test(text), "the report names the flaw and what is not known", text.slice(0, 900));
    ok(!/Kinsing/.test(text), "and no attacker that no person has confirmed");
    wrong(text, "one CVE", seen);
    pdf.pages(has.pdf, lab.file("views", "pdf", "cve"));
  },

  async "planned report"({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "m.okafor");
    // Files go only to addresses in named domains.
    await p.go("/settings/reports/brands");
    await Promise.all([p.tab.waitForNavigation(), (async () => { await p.fill({ dom: "example.com" }); await p.tab.keyboard.press("Tab"); })()]);
    ok((await p.text()).includes("Saved"), "the domain is stored"); await p.view("report-settings");
    await p.go("/reports/plans/new?type=management");
    await p.tab.selectOption("#when", "weekly:1");
    await p.tab.locator("main .to label", { hasText: "Mail to operations" }).locator("input").check();
    await p.tab.locator("main details.more summary").click(); await p.fill({ name: "Management, every Monday" });
    await p.view("report-plan-form"); await p.press("Save");
    ok((await p.text()).includes("The next one is sent on"), "it is planned", (await p.text()).slice(0, 300));
    state.plan = new URL(p.tab.url()).pathname;
    const mails = lab.mails.length, hooks = lab.hooks.length;
    await p.press("Send now");
    await until("the mail with the report", 180, () => lab.mails.length > mails);
    await until("the message to the chat", 60, () => lab.hooks.slice(hooks).some((h) => h.body.includes("report.ready")));
    const mail = lab.mails.at(-1).text.replace(/=\?utf-8\?q\?(.*?)\?=\s*/gi, (_, q) => decodeURIComponent(q.replace(/_/g, " ").replace(/%/g, "%25").replace(/=(..)/g, "%$1")));
    fs.writeFileSync(lab.file("report-mail.txt"), mail);
    ok(/^Subject: .*Management/m.test(mail), "the mail names the report", mail.slice(0, 400));
    await p.go(state.plan); await p.shot("planned-report", { full: true });
    ok(/Delivered/.test(await p.text("main .t-sent")), "the page of the plan says that it was delivered", await p.text("main .t-sent"));
    await p.go("/reports"); await p.view("report-plans");
  },
};

/* An HTML report opened from the disk, as somebody who gets it by mail does. */
steps.reports = Object.assign(steps.reports.bind({
  async page(p, file, type, seen) {
    const context = await p.web.browser.newContext({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2, offline: true });
    const tab = await context.newPage();
    tab.on("console", (m) => { if (m.type() === "error") seen.problem("CONSOLE " + m.text().slice(0, 200), `the HTML of ${type}`); });
    tab.on("request", (r) => { if (!/^(file|data):/.test(r.url())) seen.problem("FOREIGN " + r.url(), `the HTML of ${type}`); });
    await tab.goto("file://" + file);
    const wide = await tab.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    if (wide > 0) seen.problem(`OVERFLOW ${wide}px`, `the HTML of ${type}`);
    const text = await tab.evaluate(() => document.body.innerText);
    for (const word of [/<no value>/, /ZgotmplZ/, /\bNaN\b/, /\bundefined\b/, /%!/, /\u2014/, /(?:^|\s)\(\)/, /\b1 (?:machines|findings|updates|days)\b/]) { const m = word.exec(text); if (m) seen.problem(`HOLE ${JSON.stringify(text.slice(Math.max(0, m.index - 50), m.index + 50))}`, `the HTML of ${type}`); }
    const out = p.web.lab.file("views", "html-" + type + ".png");
    await tab.screenshot({ path: out, scale: "css", fullPage: true, clip: { x: 0, y: 0, width: 1280, height: Math.min(6000, await tab.evaluate(() => document.documentElement.scrollHeight)) } });
    if (type === "management" && p.web.lab.options.shots) await tab.screenshot({ path: kept(p.web.lab.options.shots, "report-html"), scale: "device" });
    await context.close();
  },
}), {});

module.exports = steps;
