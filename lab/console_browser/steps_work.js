// The decisions about a vulnerability: a risk that is accepted until a day, a question from
// somebody who may not decide, the search, due dates, and the lists as files.
"use strict";
const fs = require("fs"), path = require("path");
const { signedIn } = require("./steps_begin.js").help;
const { CVE, choose } = require("./steps_machine.js").help;
const { api } = require("./steps_life.js").help;
const { NET, run, until } = require("./lab.js");

const day = (n) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
const number = (text, pattern = /([\d,]+)/) => { const m = pattern.exec(text); return m ? Number(m[1].replace(/,/g, "")) : null; };
/* How many there are to fix, as the list says it, and how many rows a filter has. */
const toFix = async (p) => { await p.go("/vulnerabilities", { look: false }); return number(await p.text("main .head .sub")); };
const listed = async (p, query) => {
  await p.go("/vulnerabilities?" + query, { look: false });
  const foot = p.tab.locator("main .card > .foot .count");
  return await foot.count() ? number(await foot.first().innerText(), /of ([\d,]+)/) : p.tab.locator("main .card > table.t-v tbody tr").count();
};
/* Opens the page of something to fix, by its words in the list. */
async function open(p, words, query = "") {
  await p.go("/vulnerabilities" + (query || "?q=" + encodeURIComponent(words.split(" ")[0])), { look: false });
  await p.click(`main a.row:has-text("${words}")`);
  return new URL(p.tab.url()).pathname;
}

const steps = {
  async exception({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    if (state.accepted) { await p.go(state.accepted); await choose(p, "main #status", "open"); delete state.accepted; } // from an earlier run
    const before = await toFix(p);
    const at = await open(p, "Perl is out of date");
    const sev = await p.text("main .vh .tags");
    await choose(p, "main #status", "accepted");
    await p.view("accept");
    ok(await p.tab.locator("main #ask").count() === 1 && await p.tab.locator("main .vh .pill").count() === 0, "nothing is accepted before somebody has said why", await p.text("main .ctl"));
    await p.fill({ reason: " " }); await p.click("main #ask .btn.main");
    ok(p.answer.status() === 422 && /Write a reason/.test(await p.text("main #ask")), "it needs a reason", [p.answer.status(), await p.text("main #ask")]);
    await p.view("accept-refused");
    await p.fill({ reason: "No program of ours runs Perl. The machines are replaced in January.", until: day(26) });
    await p.click("main #ask .btn.main");
    await p.shot("accepted", { full: true });
    ok(/^Risk accepted until \d+ \w+ \d{4}/m.test(await p.text("body")) && (await p.text("main .vh .pill")) === "Accepted", "the risk is accepted, and the page says until when", (await p.text("body")).slice(0, 700));
    ok((await p.text("main .vh .tags")).includes(sev.split("\n")[0]), "its severity is the one from before", [sev, await p.text("main .vh .tags")]);
    ok(await toFix(p) === before - 1, "one less is to fix", before);
    await p.go("/"); ok(number(await p.text("main .strip .sum .v")) === before - 1 && /1 accepted/.test(await p.text("main .strip")), "and the dashboard says so, with the way to what was accepted", await p.text("main .strip"));
    await p.click("main .strip a.qa"); await p.view("vulnerabilities-accepted");
    ok(/Perl is out of date[\s\S]*Accepted[\s\S]*Until \d+ \w+/.test(await p.text("main .t-v")), "the list has it with its end", await p.text("main .card"));
    // Taken back, it is open again.
    await p.go(at);
    ok(/No program of ours runs Perl/.test(await p.text("main .ctl")), "the reason stands beside it", await p.text("main .ctl"));
    await choose(p, "main #status", "open");
    ok(await toFix(p) === before, "taken back, the number is the one from before");
    await p.go(at); ok(/accepted the risk[\s\S]*No program of ours/.test(await p.text("main #activity")) && /J\. Hale/.test(await p.text("main #activity")), "its activity tells all of it", await p.text("main #activity"));
    await p.view("vulnerability-after-accept");
    // One that stays, for the report.
    await choose(p, "main #status", "accepted");
    await p.fill({ reason: "Replaced in the first week of January.", until: day(20) });
    await p.click("main #ask .btn.main");
    state.accepted = at;

    // Somebody who may not decide asks, and whoever may answers.
    const v = await signedIn(person, state, "l.costa");
    const other = await open(v, "sudo is out of date");
    await v.follow("Ask to accept the risk"); await v.view("ask");
    await v.fill({ reason: "The cash desks close at the end of the month. Can it wait?", until: day(30) });
    await v.click("main #ask .btn.main");
    ok(/The question was sent/.test(await v.text("body")) && /Waits for an answer/.test(await v.text("main .ctl")), "a viewer asks", await v.text("main .ctl"));
    ok(await v.tab.locator("main .vh .pill").count() === 0 && await toFix(v) === before - 1, "and nothing is accepted by a question");
    await p.go(other); await p.shot("asked");
    ok(/L\. Costa asks to accept the risk/.test(await p.text("main .ctl")) && /Can it wait\?/.test(await p.text("main .ctl")), "who decides sees the question on the page", await p.text("main .ctl"));
    await p.press("Refuse");
    ok(/Refused, it stays open/.test(await p.text("body")) && await toFix(p) === before - 1, "refused, it stays open");
    await v.go(other); await v.view("asked-answer"); ok(/J\. Hale refused/.test(await v.text("main #activity")), "and who asked reads the answer", await v.text("main #activity"));
  },

  async search({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go("/machines");
    await p.tab.keyboard.press("/");
    await p.tab.keyboard.type("openss"); await p.tab.waitForSelector(".sug a"); await p.view("search-suggest", { full: false });
    ok(/OpenSSH is out of date/.test(await p.text(".sug")), "the list below the field has what somebody begins to type", await p.text(".sug"));
    const cut = await p.tab.evaluate(() => [...document.querySelectorAll(".sug a b")].filter((b) => b.scrollWidth > b.clientWidth + 1).map((b) => b.textContent));
    ok(!cut.length, "and each name is whole", cut);
    await p.tab.locator(".find input").fill(CVE.toLowerCase());
    await Promise.all([p.tab.waitForURL(new RegExp("/cve/" + CVE)), p.tab.keyboard.press("Enter")]);
    await p.look();
    ok(/machines have it/.test(await p.text()), "a CVE leads to its answer for every machine", (await p.text()).slice(0, 300));
    for (const [q, want] of [["web-0", /web-01/], [`${NET}.23`, /db-replica-01/], ["openssl", /OpenSSL is out of date/], ["sshd", /sshd|OpenSSH/i], ["22", /22/], ["Web team", /Owners and tags[\s\S]*Web team\s+\d+ machines/], ["discovery", /Discovery/], ["host keys", /[Hh]ost keys|Logins and keys/], ["nothing-has-this-name", /Nothing has this name/]]) {
      await p.go(`/search?q=${encodeURIComponent(q)}`);
      await p.view("search-" + q.replace(/\W+/g, "-"));
      ok(want.test(await p.text()), `the search for ${q}`, (await p.text()).slice(0, 300));
    }
    // A number that nobody knows leads to a page that says so.
    await p.tab.locator(".find input").fill("CVE-2026-999999"); await Promise.all([p.tab.waitForNavigation(), p.tab.keyboard.press("Enter")]);
    ok(/Nobody knows yet/.test(await p.text()), "a number without data says so", (await p.text()).slice(0, 300));
  },

  async "due-dates"({ person, state, ok }) {
    const p = await signedIn(person, state, "m.okafor");
    await p.go("/settings/due-dates");
    if (!/No due dates are set/.test(await p.text())) { await p.tab.locator("main .panel-h .sure > summary").click(); await p.press("Switch them off"); await p.go("/settings/due-dates"); } // from an earlier run
    await p.view("due-dates");
    ok(/No due dates are set/.test(await p.text()), "no date is there before somebody wants them");
    await p.tab.selectOption("main [name=critical-all]", "7");
    await p.press("Show what changes");
    await p.shot("due-dates-preview", { full: true });
    ok(/Nothing is saved yet/.test(await p.text("main .result")), "what would change comes first", await p.text("main .result"));
    await p.go("/vulnerabilities"); ok(await p.tab.locator("main .t-v .right:not(:has(.none))").count() === 0, "and nothing has changed yet", await p.text("main .t-v"));
    await p.go("/settings/due-dates"); await p.tab.selectOption("main [name=critical-all]", "7");
    await p.press("Switch on");
    if (await p.tab.locator("main input[type=password]").count()) { await p.tab.locator("main input[type=password]").first().fill(state.passwords[p.name]); await p.click("main .btn.main"); }
    ok(/Saved|are on/i.test(await p.text("body")) && !/No due dates are set/.test(await p.text()), "they are on", (await p.text("body")).slice(0, 400));
    await p.view("due-dates-on");
    await p.go("/vulnerabilities"); await p.shot("vulnerabilities-with-dates", { full: true });
    const due = await p.tab.locator("main .t-v tbody tr").evaluateAll((l) => l.map((r) => r.lastElementChild.innerText.trim()));
    ok(due.filter((d) => /^\d+ \w{3}$|^Today$|late$/.test(d)).length > due.length / 2, "what is to fix has a date", due);
    await p.go("/"); await p.shot("dashboard-with-dates");
    ok(/\d+ \w{3}|late|Today/.test(await p.text("main .lead ol")), "the dashboard has them", await p.text("main .lead"));
  },

  /* "All data" in the reports is the one place that makes files of the lists. */
  async exports({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    const fix = await toFix(p), waits = number(await p.text("main .head .sub"), /([\d,]+) waits?\b/) || 0;
    await p.go("/machines", { look: false }); const machines = await p.tab.locator("main .ml tbody tr").count();
    await p.go("/reports?type=data"); await p.shot("report-data", { full: true });
    const dir = lab.fresh("exports");
    for (const format of ["csv", "xlsx"]) {
      await p.go(`/reports?type=data&file=${format}`, { look: false });
      await p.click("main .deskbar button.main");
      await until("the files", 300, async () => (await p.tab.locator("main .head .acts a[download]").count()) > 0);
      const file = await p.file(await p.tab.locator("main .head .acts a[download]").first().getAttribute("href"));
      fs.writeFileSync(path.join(dir, file.name), file.data);
      if (/\.zip$/.test(file.name)) run("unzip", ["-oq", path.join(dir, file.name), "-d", path.join(dir, format)]);
    }
    const files = fs.readdirSync(dir, { recursive: true }).map(String).filter((f) => f.endsWith(".csv")), rows = Object.fromEntries(files.map((f) => [path.basename(f, ".csv"), records(fs.readFileSync(path.join(dir, f), "utf8")) - 1]));
    console.log("  files: " + JSON.stringify(rows));
    const of = (word) => rows[Object.keys(rows).find((n) => word.test(n))];
    ok(of(/to-fix|vulnerab/i) >= fix, "a list of what to fix, with as many lines as the page has", [rows, fix, waits]);
    ok(of(/machine/i) === machines, "a list of the machines, with as many lines as the page has", [rows, machines]);
    // An old link to a file gives the file: it stands in scripts and in bookmarks.
    const old = await p.file("/findings/export?format=csv&state=open");
    ok(old.status === 200 && records(old.data.toString("utf8")) - 1 === (await api(p, "/api/v1/findings/counts?state=open")).total, "an old link to a file still gives all open findings", [old.status, old.name, records(old.data.toString("utf8"))]);
  },
};

/* Records of a CSV file: a field in quotes can have line breaks. */
const records = (text) => { let n = 0, quoted = false; for (const c of text) { if (c === '"') quoted = !quoted; else if (c === "\n" && !quoted) n++; } return n; };

module.exports = steps;
Object.defineProperty(module.exports, "help", { enumerable: false, value: { day, number, toFix, listed, open, records } });
