// What a scan did on a machine, why a machine does not have a flaw, the page of
// one flaw, the support bundle, and the time line.
"use strict";
const fs = require("fs");
const { signedIn } = require("./steps_begin.js").help;
const { CVE, last } = require("./steps_machine.js").help;
const { records } = require("./steps_work.js").help;
const { NET, run, sleep } = require("./lab.js");

/* The page of a machine, by its name. */
async function machine(p, name) {
  await p.go(`/machines?q=${name}`, { look: false });
  await p.click(`main tbody th.n a:has-text('${name}')`, { look: false });
  return last(p.tab.url());
}

/* The address of the last log of a machine. */
async function logOf(p, state, name) {
  const id = await machine(p, name), list = JSON.parse((await p.file(`/api/v1/logs?last=true&machine=${id}`)).data.toString());
  return `/scans/${list.items[0].scan_id}/machines/${list.items[0].position}/log`;
}

const steps = {
  async logs({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    for (const group of ["kind", "detection", "cause", "machine", "none"]) { await p.go("/logs?group=" + group); await p.view("logs-by-" + group); }
    await p.go("/logs?group=cause");
    ok(/No connection/.test(await p.text()), "the machines that nobody answers for are a cause", (await p.text()).slice(0, 900));
    state.log = await logOf(p, state, "bastion-02");
    await p.go(state.log); await p.shot("log", { full: true });
    const stages = await p.tab.locator(".log h2").allInnerTexts();
    ok(stages.join() === "Logs in,Reads,Compares,Saves", "the log has its steps", stages);
    await p.go(state.log + "?lines=all"); await p.view("log-all");
    const whole = await p.tab.locator(".log").first().evaluate((e) => e.textContent);
    ok(/sshd -T/.test(whole) && /os-release/.test(whole), "an operator sees which commands were run", whole.slice(0, 800));
    ok(whole.includes(CVE), "and what each detection has decided", whole.slice(-900));
    ok(!/BEGIN OPENSSH|authorized_keys: ssh-/.test(await p.tab.content()), "no key is in it");
    await p.go(state.log + "?lines=all&q=openssh"); await p.view("log-search");
    const file = await p.download("main a:has-text('Save as a file')");
    ok(fs.statSync(file).size > 500 && fs.readFileSync(file, "utf8").includes("bastion-02"), "the log is there as a file", file);
    // A machine that never answered has a log too. It begins with the reason and the way out.
    await p.go(await logOf(p, state, "kiosk-lobby-01")); await p.view("log-no-answer");
    ok(/No answer/.test(await p.text(".log-said")) && await p.tab.locator(".log-said .btn.main").count() === 1, "the log of a machine without an answer says so", (await p.text()).slice(0, 700));

    // A viewer gets the steps and the problems, and no command and no path.
    const v = await signedIn(person, state, "l.costa");
    await v.go(state.log + "?lines=all"); await v.view("log-viewer");
    const seen = await v.tab.locator(".log").first().evaluate((e) => e.textContent);
    ok(seen.length > 100 && !/sshd -T|dpkg-query|\/etc\/|\/usr\//.test(seen), "a viewer sees no command and no path", seen.slice(0, 900));
    ok(await v.tab.locator("main a[href*='/bundle']").count() === 0, "and is offered no file for support");
    await v.go(state.log.replace(/\/log$/, "/bundle"), { look: false }); ok(v.answer.status() === 403, "the server says so too", v.answer.status());
  },

  /* One flaw and every machine: the page of the flaw, the question on the page
     of each machine, and the list of findings have to say the same. */
  async "why not"({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go(`/cve/${CVE}`);
    for (const d of await p.tab.locator("#answers details.ans").all()) if (!await d.evaluate((e) => e.open)) await d.locator("summary").first().click();
    await p.shot("cve", { full: true });
    const big = await p.tab.locator("main header").first().innerText();
    const parts = await p.tab.locator("#answers details.ans").evaluateAll((l) => l.map((d) => d.querySelector("summary").innerText.replace(/\s+/g, " ")));
    const list = JSON.parse((await p.file(`/cve/${CVE}/export?format=json`)).data.toString()).items, said = {}, reasons = {};
    const mark = (text) => /^not known|statement|no data|compared|not checked|not read|did not run/i.test(text) ? "?" : /^has it|^it has it/i.test(text) ? "yes" : "no";
    for (const x of list) { said[x.machine] = mark(x.answer); reasons[x.machine] = x.answer; }
    ok(list.length === 18 && parts.reduce((n, t) => n + Number(/^\d+/.exec(t)), 0) === 18, "each of the 18 machines has an answer", [big, parts, reasons]);
    await p.go("/machines?limit=200", { look: false });
    const ids = await p.tab.locator("main tbody th.n a").evaluateAll((l) => l.map((a) => [a.textContent.trim(), a.getAttribute("href").split("?")[0]]));
    const asked = {};
    for (const [name, at] of new Map(ids)) {
      await p.go(`${at}/why?cve=${CVE}`);
      const head = await p.tab.locator("main .verdict h2").first().innerText(), good = await p.tab.locator("main .verdict.d").count() > 0;
      asked[name] = /^Not known/i.test(head) ? "?" : /^Has it/i.test(head) ? "yes" : "no";
      ok(good === (asked[name] === "no"), `${name}: green only for a machine that does not have it`, head);
      if (["web-01", "web-03", "app-legacy-01", "kiosk-lobby-01", "bastion-02", "shop.example.com"].includes(name)) await p.view("why-" + name.replace(/\W+/g, "-"));
      if (name === "web-03") await p.shot("why");
    }
    ok(JSON.stringify(Object.entries(said).sort()) === JSON.stringify(Object.entries(asked).sort()), "the page of the flaw and the pages of the machines say the same", [said, asked]);
    ok(asked["web-01"] === "no" && asked["bastion-02"] === "yes" && asked["kiosk-lobby-01"] === "?" && asked["app-legacy-01"] === "?", "repaired, open, never read and not covered", asked);
    await p.go(`/findings?detection=${CVE}&state=open&group=none`, { look: false });
    const open = await p.tab.locator("main tbody th.n a.host, main tbody th.n .host").allInnerTexts();
    ok(open.filter((n) => asked[n.trim()] === "no").length === 0, "no machine with a finding is said not to have it", open);
    // A flaw that the content does not know is not known everywhere.
    await p.go("/cve/CVE-2026-999999"); await p.view("cve-unknown");
    ok(/not known/i.test(await p.text()) && !/0\s*not known/i.test(await p.text()), "a flaw that nobody knows is not known", (await p.text()).slice(0, 700));
    await machine(p, "web-01");
    await p.go(new URL(p.tab.url()).pathname + "/why?cve=CVE-2026-999999"); await p.view("why-unknown");
    ok(/^Not known/m.test(await p.text()) && await p.tab.locator("main .verdict.d").count() === 0, "and never green", (await p.text()).slice(0, 500));
    await p.go(new URL(p.tab.url()).pathname); await p.view("why-answers");
    // One that attackers use.
    await p.go("/cve/CVE-2023-4911"); await p.shot("cve-attacked", { full: true });
    ok(/used in/i.test(await p.text()) && /CISA/.test(await p.text()), "what attackers do has its source", (await p.text()).slice(0, 900));
    ok(!/Kinsing/.test(await p.text()), "an attacker has no name before a person has read the source");
    await p.go("/detections/" + CVE + "/runs"); await p.view("detection-runs");
    await p.go("/detections/quality"); await p.view("quality");
  },

  async bundle({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go(state.log);
    await p.follow("Save for support");
    ok(/In the file/.test(await p.text()) && /Not in the file/.test(await p.text()), "the page says what is in the file and what is not");
    await p.shot("bundle", { full: true });
    const file = await p.download("main button:has-text('Save the file')");
    const dir = lab.file("bundle"); fs.mkdirSync(dir, { recursive: true });
    const out = file.endsWith(".zip") ? run("unzip", ["-oq", file, "-d", dir]) : run("tar", ["-xf", file, "-C", dir]);
    ok(out.code === 0, "the bundle opens", [file, out.all]);
    const all = fs.readdirSync(dir, { recursive: true }).map((f) => lab.file("bundle", String(f))).filter((f) => fs.statSync(f).isFile()).map((f) => fs.readFileSync(f, "utf8")).join("\n");
    ok(all.length > 1000, "something is in it", all.length);
    for (const word of ["bastion-02", `${NET}.`, "j.hale", "J. Hale", "Web team", "m.okafor", ...Object.values(state.passwords)]) ok(!all.includes(word), `the bundle does not have ${word.length > 12 ? "a password" : word}`, all.slice(Math.max(0, all.indexOf(word) - 80), all.indexOf(word) + 60));
  },

  async activity({ person, state, ok, lab }) {
    const p = await signedIn(person, state, "j.hale"), auditor = await signedIn(person, state, "e.sorensen"), viewer = await signedIn(person, state, "l.costa");
    for (const group of ["", "machine", "person", "scan", "kind"]) { await p.go("/activity" + (group && "?group=" + group)); await p.shot("activity" + (group && "-by-" + group)); }
    await p.go("/activity");
    const text = await p.text();
    ok(/15 checked, 3 not/.test(text), "the scan of all machines is one event", text.slice(0, 1500));
    ok(/T\. Nakamura/.test(text) && /J\. Hale/.test(text), "people have their names", text.slice(0, 1500));
    ok(!/without a display name/.test(text), "and nobody is without one");
    await p.go("/activity?problems=true"); await p.view("activity-problems");
    ok(!/signed in/.test(text), "an operator sees no sign-ins", /.*signed in.*/.exec(text)?.[0]);
    await viewer.go("/activity"); await viewer.view("activity-viewer");
    ok(!/signed in/.test(await viewer.text()), "a viewer neither");
    await auditor.go("/activity"); await auditor.view("activity-auditor");
    ok(/signed in/.test(await auditor.text()), "an auditor does", (await auditor.text()).slice(0, 900));
    await auditor.go("/?view=audit"); await auditor.view("start-audit-auditor");
    await p.go("/activity");
    await p.tab.locator("main summary:has-text('Export')").click();
    const file = await p.download("main .menu a:text-is('CSV')"), rows = records(fs.readFileSync(file, "utf8")) - 1;
    ok(rows > 20, "the time line as a file", rows);
    await machine(p, "web-01");
    await p.click(".tabs a:has-text('Activity')"); await p.view("machine-activity");
    ok(/\d+ findings closed/.test(await p.text()), "the machine tells of its repair", (await p.text()).slice(0, 900));
    void lab; void sleep;
  },
};

module.exports = steps;
Object.defineProperty(module.exports, "help", { enumerable: false, value: { machine } });
