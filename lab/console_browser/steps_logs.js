// What a scan did on a machine, one CVE on every machine, the file for support, and who did
// what and when.
"use strict";
const fs = require("fs");
const { signedIn } = require("./steps_begin.js").help;
const { CVE, last } = require("./steps_machine.js").help;
const { number } = require("./steps_work.js").help;
const { api } = require("./steps_life.js").help;
const { NET, run } = require("./lab.js");

/* The page of a machine, by its name. */
async function machine(p, name) {
  await p.go(`/machines?q=${name}`, { look: false });
  await p.click(`main .ml a.row:has-text("${name}")`, { look: false });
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
    await p.go("/settings/logs"); await p.view("logs-all");
    ok(/kiosk-lobby-01[\s\S]{0,80}(?:No answer|No connection)/i.test(await p.text()), "the machines that nobody answers for have their reason in the list", (await p.text()).slice(0, 900));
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

  /* One CVE and every machine: its page, the page of what to fix, and the findings behind
     both have to say the same. */
  async "one cve"({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go(`/cve/${CVE}`); await p.shot("cve", { full: true });
    const head = await p.text("main .ch h2"), said = {}, why = {};
    for (const show of ["has", "unknown", "clear"]) {
      await p.go(`/cve/${CVE}?show=${show}`, { look: false });
      for (const [name, answer, reason] of await p.tab.locator("main .t-cve tbody tr:not(.grp):not(.all-m)").evaluateAll((l) => l.map((r) => [r.querySelector("a.row").textContent.trim(), r.children[1].innerText.trim(), r.children[2].innerText.trim()]))) { said[name] = [show, answer]; why[name] = reason; }
    }
    ok(Object.keys(said).length === 18, "each of the 18 machines has an answer", [head, said]);
    ok(Object.values(why).every((t) => t.length > 3), "and each answer its reason", why);
    const have = Object.keys(said).filter((n) => said[n][0] === "has"), unknown = Object.keys(said).filter((n) => said[n][0] === "unknown");
    ok(head.includes(`${have.length} machines have it`) && head.includes(`${unknown.length} not known`), "the head counts the rows", [head, have, unknown]);
    ok(said["web-01"][0] === "clear" && why["web-01"].includes(state.installed), "the one with the update does not have it, and its version says why", [said["web-01"], why["web-01"]]);
    ok(said["bastion-02"].join() === "has,Yes" && said["web-03"].join() === "has,Only if" && /^LoginGraceTime is not 0 for every ssh server \(read: LoginGraceTime 0/.test(why["web-03"]), "one has it, and one has a setting that stands in the way", [said, why["web-03"]]);
    ok(["kiosk-lobby-01", "app-legacy-01"].every((n) => said[n][0] === "unknown" && said[n][1] === "Not checked"), "one that was never read and one without version data are not known, and never clean", [said, why]);
    // The findings behind it.
    const open = (await api(p, `/api/v1/findings?state=open&detection=${CVE}&limit=200`)).items, sure = open.filter((f) => f.verdict !== "version_unknown").map((f) => f.machine.name), unsure = open.filter((f) => f.verdict === "version_unknown").map((f) => f.machine.name);
    ok(JSON.stringify(sure.sort()) === JSON.stringify(have.sort()) && unsure.every((n) => unknown.includes(n)), "the open findings are those of the same machines", [sure, unsure, have, unknown]);
    // What to fix names the same machines, each with the same answer.
    await p.go(state.ssh);
    for (const at of [null, ...await p.tab.locator("main #applies .foot a").evaluateAll((l) => l.map((a) => a.getAttribute("href")))]) {
      if (at) await p.go(at);
      for (const [name, text] of await p.tab.locator("main #applies .hosts > li").evaluateAll((l) => l.map((x) => { const d = x.querySelector("details"); d.open = true; const out = [x.querySelector("summary b").textContent.trim(), [...x.querySelectorAll(".of-flaw, .others li")].map((y) => y.innerText).join(" | ") + " // " + x.querySelector("summary .ans").innerText.trim()]; return out; }))) {
        const [, answer] = said[name] || [];
        ok(!new RegExp(`For ${CVE}`).test(text) || text.endsWith("// " + answer), `${name} has the same answer on both pages`, [text, answer]);
      }
    }
    // A number that nobody knows is not known everywhere, and never "no".
    await p.go("/cve/CVE-2026-999999"); await p.view("cve-unknown");
    ok(/Nobody knows yet/.test(await p.text()) && !/does not have it|No machine/i.test(await p.text()), "a flaw that nobody knows is not known", (await p.text()).slice(0, 700));
    ok(!/no lists about attacks/.test(await p.text()), "and the page does not say that the lists about attacks are missing, which are there", (await p.text()).slice(0, 400));
    if (await p.tab.locator("main button:has-text('Do not tell me')").count()) await p.press("Do not tell me"); // from an earlier run
    await p.press("Tell me when there is"); ok(/Do not tell me/.test(await p.text()), "and somebody can wait for it");
    // One that attackers use.
    await p.go("/cve/CVE-2023-4911"); await p.shot("cve-attacked", { full: true });
    ok(/Used in attacks/i.test(await p.text("main .vh")) && /CISA/.test(await p.text("main .vh")), "what attackers do has its source", (await p.text()).slice(0, 900));
    ok(!/Kinsing/.test(await p.text()), "an attacker has no name before a person has read the source");
    await p.go("/vulnerabilities?more=attacked"); await p.view("vulnerabilities-attacked");
    const n = await p.tab.locator("main .t-v tbody tr").count();
    await p.go("/"); ok(n > 0 && number(await p.text("main .atk"), /([\d,]+)/) === n, "the dashboard has the number of this list", [n, await p.text("main .atk")]);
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

  /* Who did what and when stands at each thing, and for an auditor in one list. */
  async history({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale"), auditor = await signedIn(person, state, "e.sorensen"), viewer = await signedIn(person, state, "l.costa");
    await p.go("/scans"); await p.view("scans-history");
    const all = await p.text(`main .t-s tr:has(a[href='/scans/${state.scanAll}'])`);
    ok(/15 of 18/.test(all) && /J\. Hale/.test(all), "the scan of all machines is one line, with who started it", all);
    await p.go(`/machines/${state.web}/history`);
    const text = await p.text("main .hist");
    ok(/M\. Okafor/.test(text) && /T\. Nakamura/.test(text) && /Fixed: OpenSSH/.test(text), "the history of a machine has people with their names, and its repair", text.slice(0, 1500));
    await viewer.go(`/machines/${state.web}/history`); await viewer.view("history-viewer");
    for (const [who, name] of [[p, "an operator"], [viewer, "a viewer"]]) {
      ok(!/signed in|login failed/i.test(await who.text("main .hist")) && !(await api(who, "/api/v1/activity?limit=200")).items.some((x) => x.kind === "sign_in"), `${name} sees no sign-ins`);
      await who.go("/settings/audit"); ok(who.answer.status() === 403, `and ${name} does not get the audit log`, who.answer.status());
    }
    await auditor.go("/settings/audit?when=any&q=login"); await auditor.view("audit-auditor");
    ok(/signed in|login/i.test(await auditor.text()) && (await api(auditor, "/api/v1/activity?kind=sign_in&limit=50")).items.length > 0, "an auditor does", (await auditor.text()).slice(0, 900));
    await auditor.go("/"); await auditor.view("dashboard-auditor");
  },
};

module.exports = steps;
Object.defineProperty(module.exports, "help", { enumerable: false, value: { machine } });
