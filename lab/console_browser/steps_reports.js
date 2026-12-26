// Reports: all nine types from the form with its preview to every file, the
// HTML in the browser, the PDF as pictures, an own one from the builder as PDF
// and Word, a threat brief, and a planned one that is sent.
"use strict";
const fs = require("fs"), path = require("path");
const { signedIn } = require("./steps_begin.js").help;
const { last } = require("./steps_machine.js").help;
const { number, records, shown, total } = require("./steps_work.js").help;
const { kept } = require("./web.js");
const { until, run, must } = require("./lab.js");

const TYPES = ["executive", "technical", "remediation", "changes", "closed", "targets", "accepted", "coverage", "evidence"];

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

/* Waits on the page of a report, which moves on its own, and opens it again. */
async function made(p, id) {
  await until("the files of the report", 300, async () => !await p.tab.locator("main [data-poll]").count());
  await p.go("/reports/" + id);
}

const steps = {
  async reports({ lab, person, state, ok, seen }) {
    const p = await signedIn(person, state, "j.hale");
    state.reports = {};
    // What the console says now, to compare with the reports.
    const machines = async (query) => { await p.go("/machines" + query, { look: false }); return shown(p); };
    state.numbers = { exposed: await total(p, "verdict=exposed&state=open"), byVersion: await total(p, "verdict=exposed_by_version&state=open"), machines: await machines(""), notChecked: await machines("?checked=false") };
    ok(Object.values(state.numbers).every((n) => n !== null), "the lists have their numbers", state.numbers);
    for (const type of TYPES) {
      await p.go("/reports/new", { look: false });
      await p.tab.check(`main input[name=type][value=${type}]`);
      await p.tab.waitForFunction((t) => document.querySelector("#shown").value === t, type, { timeout: 60000 });
      await p.look();
      await p.view("report-new-" + type);
      if (type === "executive") await p.shot("report-form", { full: true });
      const preview = await p.text("#preview");
      ok(preview.length > 60 && !/come back when/.test(preview), `the preview of ${type}`, preview.slice(0, 300));
      for (const box of await p.tab.locator("#formats input[type=checkbox]").all()) if (!await box.isDisabled()) await box.check();
      await p.click("main .go button.main");
      const id = last(p.tab.url());
      state.reports[type] = id;
      await made(p, id);
      await p.view("report-" + type);
      ok(/ready|exposed|finding|machine/i.test(await p.text()) && !/was not made/.test(await p.text()), `${type} is made`, (await p.text()).slice(0, 400));
      const links = await p.tab.locator("main a[download]").evaluateAll((l) => [...new Set(l.map((a) => a.getAttribute("href")))]);
      const dir = lab.fresh("reports", type);
      for (const href of links) {
        const answer = await p.file(href), file = path.join(dir, answer.name || "");
        ok(answer.status === 200 && answer.name && answer.data.length > 200, `${type}: ${href}`, [answer.status, answer.name, answer.data.length]);
        fs.writeFileSync(file, answer.data);
      }
      const files = fs.readdirSync(dir), has = (end) => files.find((f) => f.endsWith(end));
      ok(type === "evidence" ? has(".zip") : has(".html") && has(".pdf") && has(".json"), `${type} has its files`, files);
      for (const f of files.filter((x) => /\.(?:docx|pptx)$/.test(x))) { const x = office(path.join(dir, f)); ok(x.wrong.length === 0 && x.words.length > 200, `${f} is whole`, x.wrong); wrong(x.words, f, seen); }
      for (const f of files.filter((x) => x.endsWith(".csv"))) ok(records(fs.readFileSync(path.join(dir, f), "utf8")) >= 1, `${f} has a head`);
      if (has(".zip")) ok(run("unzip", ["-tq", path.join(dir, has(".zip"))]).code === 0, "the ZIP is whole");
      if (has(".pdf")) {
        const text = pdf.text(path.join(dir, has(".pdf")));
        wrong(text, `the PDF of ${type}`, seen);
        pdf.pages(path.join(dir, has(".pdf")), lab.file("views", "pdf", type));
      }
      if (has(".html")) await this.page(p, path.join(dir, has(".html")), type, seen);
    }
    // The numbers of the report for the management are those of the overview.
    const json = JSON.parse(fs.readFileSync(lab.file("reports", "executive", fs.readdirSync(lab.file("reports", "executive")).find((f) => f.endsWith(".json")))));
    ok(json.findings.exposed === state.numbers.exposed && json.findings.exposed_by_version === state.numbers.byVersion, "the report and the lists count the same", [json.findings, state.numbers]);
    await p.go("/reports"); await p.shot("reports", { full: true });
  },

  /* A report of one's own: sections in another order, a text of one's own, what
     is in it chosen from the basket, as PDF and Word. */
  async builder({ lab, person, state, ok, seen }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go("/findings?group=none&verdict=exposed&state=open");
    for (const i of [0, 1]) await p.tab.locator("main tbody input[data-item]").nth(i).check();
    await p.tab.locator("main .bulk details.menu summary").click();
    await p.click("main .bulk button[value='add finding']");
    await p.go("/reports/basket"); await p.view("basket");
    ok(/Two entries/.test(await p.text()), "the basket holds what was chosen", (await p.text()).slice(0, 400));
    await p.go("/reports/builder?starter=executive");
    const parts = () => p.tab.locator("main [name=part]").evaluateAll((l) => l.map((x) => x.value));
    const before = await parts();
    await p.click("main button[value^='down ']:not([disabled])", { look: false });
    ok(JSON.stringify(await parts()) !== JSON.stringify(before), "a section moves", [before, await parts()]);
    const offered = await p.tab.locator("#add option").evaluateAll((l) => l.map((o) => o.value));
    const more = offered.find((v) => /technical|findings/.test(v));
    await p.tab.selectOption("#add", more);
    await p.click("main button[value=add]", { look: false });
    ok((await parts()).includes(more), "a section is added", await parts());
    await p.click("main button[value='add text']", { look: false });
    const own = "The shop stays closed on Sunday. <b>Not bold</b> & \"quoted\", 5 < 6.";
    await p.tab.locator("main .rpart textarea").last().fill(own);
    await p.fill({ title: "For the meeting on Monday" });
    for (const box of await p.tab.locator("#formats input[type=checkbox]").all()) if (/^(?:pdf|docx|pptx|md|json)$/.test(await box.getAttribute("value")) && !await box.isDisabled()) await box.check();
    await p.click("main button[value=preview]");
    await p.shot("builder", { full: true });
    const size = await p.text("#preview");
    ok(/page/.test(size) && /\d/.test(size), "the preview counts pages and rows", size);
    ok(await p.tab.inputValue("main [name=title]") === "For the meeting on Monday" && (await p.tab.locator("main .rpart textarea").last().inputValue()) === own, "what was typed stays");
    await p.click("main button[value=create]");
    state.own = last(p.tab.url());
    await made(p, state.own);
    await p.shot("own-report", { full: true });
    const dir = lab.fresh("reports", "own");
    for (const href of await p.tab.locator("main a[download]").evaluateAll((l) => [...new Set(l.map((a) => a.getAttribute("href")))])) { const f = await p.file(href); if (f.status === 200 && f.name) fs.writeFileSync(path.join(dir, f.name), f.data); }
    const files = fs.readdirSync(dir), of = (end) => { const f = files.find((x) => x.endsWith(end)); return f && path.join(dir, f); };
    ok(of(".pdf") && of(".docx"), "it is there as PDF and as Word", files);
    const flat = (t) => t.replace(/\s+/g, " ");
    const paper = flat(pdf.text(of(".pdf"))), doc = office(of(".docx")), word = flat(doc.words);
    for (const [name, text] of [["PDF", paper], ["Word", word]]) {
      ok(text.includes("For the meeting on Monday") && text.includes(own), `the ${name} has the title and the own text as it was typed`, text.slice(0, 600));
      ok(/not checked/i.test(text), `the ${name} says what was not checked`, text.slice(0, 600));
      wrong(text, "own report, " + name, seen);
    }
    ok(doc.wrong.length === 0, "the Word file is whole", doc.wrong);
    pdf.pages(of(".pdf"), lab.file("views", "pdf", "own"));
    if (of(".pptx")) { const slides = office(of(".pptx")); ok(slides.wrong.length === 0, "the slides are whole", slides.wrong); wrong(slides.words, "own slides", seen); }
    // The numbers of the first page are those of the console.
    const said = JSON.parse(fs.readFileSync(of(".json"))).findings;
    ok(said.exposed === state.numbers.exposed, "the own report counts like the lists", [said, state.numbers]);
    // One flaw on one page, for somebody who has read about it in the news.
    await p.go("/cve/CVE-2023-4911");
    await p.press("Make a threat brief");
    state.brief = last(p.tab.url());
    await made(p, state.brief); await p.view("brief");
    const brief = await p.tab.locator("main a[download]").evaluateAll((l) => l.map((a) => a.getAttribute("href")).find((h) => /pdf/.test(h)));
    const got = await p.file(brief); fs.writeFileSync(path.join(dir, "brief.pdf"), got.data);
    const text = flat(pdf.text(path.join(dir, "brief.pdf")));
    ok(/CVE-2023-4911/.test(text) && /CISA/.test(text) && /not known|nobody can say/i.test(text), "the brief names the flaw, its source and what is not known", text.slice(0, 900));
    ok(!/Kinsing/.test(text), "and no attacker that no person has confirmed");
    wrong(text, "threat brief", seen);
    pdf.pages(path.join(dir, "brief.pdf"), lab.file("views", "pdf", "brief"));
  },

  async "planned report"({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "m.okafor");
    // PDFs go only to addresses in named domains.
    await p.go("/settings/reports");
    await p.fill({ dom: "example.com" });
    await p.press("Save"); await p.view("report-settings");
    await p.go("/reports/new?type=executive&when=plan");
    await p.tab.check("main input[name=when][value=plan]");
    await p.fill({ pname: "Management, every Monday" });
    await p.tab.selectOption("#every", "week");
    await p.tab.selectOption("#dest", { label: "Mail to operations" }).catch(async () => p.tab.selectOption("#dest", (await p.tab.locator("#dest option").evaluateAll((l) => l.map((o) => [o.value, o.textContent]))).find(([, text]) => text.includes("Mail to operations"))[0]));
    await p.view("report-plan-form");
    await p.click("main .go button.main");
    ok((await p.text()).includes("The report Management, every Monday is planned."), "it is planned", (await p.text()).slice(0, 300));
    state.plan = new URL(p.tab.url()).pathname;
    const mails = lab.mails.length, hooks = lab.hooks.length;
    await p.press("Run it now");
    await until("the mail with the report", 180, () => lab.mails.length > mails);
    await until("the message to the chat", 60, () => lab.hooks.slice(hooks).some((h) => h.body.includes("report.ready")));
    const mail = lab.mails.at(-1).text.replace(/=\?utf-8\?q\?(.*?)\?=\s*/gi, (_, q) => decodeURIComponent(q.replace(/_/g, " ").replace(/%/g, "%25").replace(/=(..)/g, "%$1")));
    fs.writeFileSync(lab.file("report-mail.txt"), mail);
    ok(/^Subject: .*(?:Management|Vulnerability summary)/m.test(mail), "the mail names the report", mail.slice(0, 400));
    await p.go(state.plan); await p.shot("planned-report", { full: true });
    await p.click("main tbody th.n a");
    ok(/Mail to operations[\s\S]*Delivered/.test(await p.text("#sent")), "the page of the report says that it was delivered", await p.text("#sent"));
    await p.go("/reports/plans"); await p.view("report-plans");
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
    if (type === "executive" && p.web.lab.options.shots) await tab.screenshot({ path: kept(p.web.lab.options.shots, "report-html"), scale: "device" });
    await context.close();
  },
}), {});

module.exports = steps;
