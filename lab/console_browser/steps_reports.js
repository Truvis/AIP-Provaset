// Reports: all nine types from the form with its preview to every file, the
// HTML in the browser, the PDF as pictures, a planned one that is sent.
"use strict";
const fs = require("fs"), path = require("path");
const { signedIn } = require("./steps_begin.js").help;
const { last, moves } = require("./steps_machine.js").help;
const { number, records } = require("./steps_work.js").help;
const { NAME, MAIL, until, run, must } = require("./lab.js");

const TYPES = ["executive", "technical", "remediation", "changes", "closed", "targets", "accepted", "coverage", "evidence"];

/* The words of a PDF, and its pages as pictures when a program for it is there. */
const pdf = {
  text: (file) => must("pdftotext", ["-layout", file, "-"]),
  pages(file, to) { fs.mkdirSync(path.dirname(to), { recursive: true }); return run("pdftoppm", ["-r", "60", "-png", "-l", "6", file, to]).code === 0; },
};

const steps = {
  async reports({ lab, person, state, ok, seen }) {
    const p = await signedIn(person, state, "j.hale");
    state.reports = {};
    // What the console says now, to compare with the reports.
    await p.go("/", { look: false });
    const overview = await p.text();
    state.numbers = {
      exposed: number(overview, /([\d,]+) findings? (?:is|are) exposed/), machines: number(overview, /of ([\d,]+) machines/),
      byVersion: number(overview, /([\d,]+) findings by\s+version alone/), notChecked: number(overview, /([\d,]+) machines? (?:was|were) not checked/),
    };
    ok(Object.values(state.numbers).every((n) => n !== null), "the overview has its numbers", state.numbers);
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
      await p.click(".form-end .btn-main");
      const id = last(p.tab.url());
      state.reports[type] = id;
      if (await p.tab.locator("#steps").count()) await moves(p, "#state a", 300);
      await p.go("/reports/" + id);
      await p.view("report-" + type);
      ok(/ready|exposed|finding|machine/i.test(await p.text()) && !/was not made/.test(await p.text()), `${type} is made`, (await p.text()).slice(0, 400));
      const links = await p.tab.locator("main a[download]").evaluateAll((l) => [...new Set(l.map((a) => a.getAttribute("href")))]);
      const dir = lab.file("reports", type);
      fs.mkdirSync(dir, { recursive: true });
      for (const href of links) {
        const answer = await p.file(href), file = path.join(dir, answer.name || "");
        ok(answer.status === 200 && answer.name && answer.data.length > 200, `${type}: ${href}`, [answer.status, answer.name, answer.data.length]);
        fs.writeFileSync(file, answer.data);
      }
      const files = fs.readdirSync(dir), has = (end) => files.find((f) => f.endsWith(end));
      ok(type === "evidence" ? has(".zip") : has(".html") && has(".pdf") && has(".json"), `${type} has its files`, files);
      for (const f of files.filter((x) => x.endsWith(".csv"))) ok(records(fs.readFileSync(path.join(dir, f), "utf8")) >= 1, `${f} has a head`);
      if (has(".zip")) ok(run("unzip", ["-tq", path.join(dir, has(".zip"))]).code === 0, "the ZIP is whole");
      if (has(".pdf")) {
        const text = pdf.text(path.join(dir, has(".pdf")));
        for (const word of [/<no value>/, /\bNaN\b/, /\bnull\b(?! )/, /\bundefined\b/, /%!/, /\u2014/, /\uFFFD/]) if (word.test(text)) seen.problem(`PDF ${word} ${text.slice(Math.max(0, text.search(word) - 40), text.search(word) + 40)}`, type);
        pdf.pages(path.join(dir, has(".pdf")), lab.file("views", "pdf", type));
      }
      if (has(".html")) await this.page(p, path.join(dir, has(".html")), type, seen);
    }
    // The numbers of the report for the management are those of the overview.
    const json = JSON.parse(fs.readFileSync(lab.file("reports", "executive", fs.readdirSync(lab.file("reports", "executive")).find((f) => f.endsWith(".json")))));
    ok(json.findings.exposed === state.numbers.exposed && json.findings.exposed_by_version === state.numbers.byVersion, "the report and the overview count the same", [json.findings, state.numbers]);
    await p.go("/reports"); await p.shot("reports", { full: true });
  },

  async "planned report"({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "m.okafor");
    // PDFs go only to addresses in named domains.
    await p.go("/settings/notifications");
    await p.fill({ dom: "example.com" });
    await p.click("main form:has(#dom) button[type=submit]");
    await p.go("/reports/new?type=executive&when=plan");
    await p.tab.check("main input[name=when][value=plan]");
    await p.fill({ pname: "Management, every Monday" });
    await p.tab.selectOption("#every", "week");
    await p.tab.selectOption("#dest", { label: "Mail to operations" }).catch(async () => p.tab.selectOption("#dest", (await p.tab.locator("#dest option").evaluateAll((l) => l.map((o) => [o.value, o.textContent]))).find(([, text]) => text.includes("Mail to operations"))[0]));
    await p.view("report-plan-form");
    await p.click(".form-end .btn-main");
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
    await p.click("main tbody a.main");
    ok(/Mail to operations[\s\S]*Delivered/.test(await p.text("#sent")), "the page of the report says that it was delivered", await p.text("#sent"));
    await p.go("/reports/plans"); await p.view("report-plans");
    void MAIL; void NAME;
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
    if (type === "executive" && p.web.lab.options.shots) await tab.screenshot({ path: path.join(p.web.lab.options.shots, "report-html.png"), scale: "device" });
    await context.close();
  },
}), {});

module.exports = steps;
