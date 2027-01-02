// More than one machine: a list of 20 lines, their host keys at once, a scan of
// all of them, a web server, a network that is searched, and a schedule.
"use strict";
const fs = require("fs");
const { signedIn } = require("./steps_begin.js").help;
const { last } = require("./steps_machine.js").help;
const { NET, NAME, docker, until, sleep } = require("./lab.js");

/* name, image, last part of the address, tags, owner. Without an image nobody
   answers there. */
const ESTATE = [
  ["db-01", "ssh-vuln", 21, "database;berlin", "Data"], ["db-02", "ssh-fixed", 22, "database;berlin", "Data"], ["db-replica-01", "ssh-vuln", 23, "database;frankfurt", "Data"],
  ["web-02", "ssh-fixed", 24, "web;berlin", "Web team"], ["web-03", "ssh-vuln-lgt0", 25, "web;frankfurt", "Web team"], ["web-04", "ssh-fixed", 26, "web;frankfurt", "Web team"],
  ["batch-01", "ssh-vuln", 27, "batch", "Platform"], ["batch-02", "ssh-vuln-lgt0", 28, "batch", "Platform"], ["build-01", "ssh-fixed", 29, "build", "Platform"],
  ["bastion-02", "ssh-vuln", 30, "edge;berlin", ""], ["mail-gw-01", "ssh-vuln", 31, "edge;mail", ""], ["app-legacy-01", "rpm", 32, "legacy", "Platform"],
  ["kiosk-lobby-01", "", 33, "kiosk", ""], ["print-gw-02", "", 34, "office", "Office"], ["backup-old", "", 35, "legacy", ""],
];
const BAD = [`web-01-again,${NET}.11,22,provaset,fleet,web,Web team`, `edge-lb-09,${NET}.50,22,provaset,flet,edge,Platform`, "partner-ftp,203.0.113.40,22,provaset,fleet,,", "search-04,,22,provaset,fleet,search,", `cron-01,${NET}.52,seven,provaset,fleet,,`];

const steps = {
  async import({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    const machines = [];
    for (const [name, image, at] of ESTATE) if (image) machines.push(await lab.machine(name, at, image, image === "rpm" ? ["sh", "-c", "ssh-keygen -A && exec /usr/sbin/sshd -D -e"] : []));
    for (const m of machines) if (m.name === "app-legacy-01") m.redHat = true;

    // The commands for the fleet stand on the page of its key.
    await p.go("/credentials"); await p.view("keys-operator");
    await p.click("main tbody th.n a:has-text('fleet')");
    await p.view("key-operator");
    await p.tab.locator("main summary:has-text('Show the commands')").click();
    const blocks = [];
    for (const task of await p.tab.locator("main ol.nums").first().locator("li").all()) blocks.push({ text: await task.innerText(), command: await p.copied(task.locator(".cmd")) });
    ok(blocks.length === 3 && blocks.slice(0, 2).map((b) => b.command).join("\n") === state.commands.join("\n"), "the page of the key shows the same commands as the steps of adding", blocks);
    for (const m of machines) for (const b of blocks) if (m.redHat ? !b.text.includes("restorecon") : !b.text.includes("Only on Red Hat")) await lab.type(m, b.command);

    const lines = ESTATE.map(([name, , at, tags, owner]) => `${name},${NET}.${at},22,provaset,fleet,${tags},${owner}`);
    const file = lab.file("machines.csv");
    fs.writeFileSync(file, ["name,address,port,user,credential,tags,owner", ...lines.slice(0, 6), ...BAD.slice(0, 2), ...lines.slice(6, 12), ...BAD.slice(2), ...lines.slice(12)].join("\n") + "\n");
    await p.go("/machines");
    await p.go("/machines/import"); await p.view("import");
    await p.tab.locator("main input[type=file]").setInputFiles(file);
    await p.press("Next");
    await p.shot("import-preview", { full: true });
    const text = await p.text();
    ok(/Add 15 machines/.test(text) && /20 lines, 5 are left out/.test(text), "15 lines are good and 5 are not", text.slice(0, 600));
    for (const why of [new RegExp(`${NET}\\.11`), /flet\b/, /203\.0\.113\.40/, /The port is a number/]) ok(why.test(text), `a bad line says why: ${why}`);
    await p.press("Add 15 machines");
    ok((await p.text()).includes("15 machines were added"), "they are added", (await p.text()).slice(0, 300));
    await p.view("imported");
    state.imported = true;
  },

  async "host-keys"({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    const machines = [];
    for (const [name, image, at] of ESTATE) if (image) machines.push(await lab.machine(name, at, image));
    await p.go("/settings/logins/host-keys");
    await until("the host keys of the new machines", 60, async () => { await p.tab.reload(); return await p.tab.locator(".t-key tbody tr").count() >= 12; });
    await p.shot("host-keys", { full: true });
    ok(/12 machines wait/.test(await p.text()), "12 keys wait, and not the machines that have shown none", (await p.text()).slice(0, 200));
    // The page has one command for all machines that somebody can log in to. Each machine runs its part here.
    const command = /ssh-keygen -l -f \S+\.pub/.exec(await p.copied(p.tab.locator("main .cmd").first()))[0];
    const printed = [];
    for (const m of machines) printed.push(await lab.type(m, command));
    // One line was cut when it was copied.
    printed[0] = printed[0].replace(/SHA256:\S{6}/g, "SHA256:AAAAAA");
    await p.fill({ list: printed.join("\n") });
    await p.press("Compare");
    await p.shot("host-keys-compared", { full: true });
    ok(/11 of 1[25] keys are the same/.test(await p.text()), "11 are the same", (await p.text()).slice(0, 400));
    await p.click("main button[name=do][value=approve]");
    await p.view("host-keys-approved");
    ok(/11 host keys are approved/.test(await p.text()), "they are approved", (await p.text()).slice(0, 300));
    // The one that was cut, alone.
    await p.go("/settings/logins/host-keys");
    await p.fill({ list: await lab.type(machines[0], command) });
    await p.press("Compare");
    await p.click("main button[name=do][value=approve]");
    await p.go("/settings/logins/host-keys");
    ok(await p.tab.locator(".t-key tbody tr").count() <= 3, "no key waits any more, except those of nobody", await p.text());
  },

  async "scan-all"({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    const web = `${NAME}-shop`;
    if (!docker("ps", "-aq", "--filter", `name=^/${web}$`)) docker("run", "-d", "--name", web, "--hostname", "shop", "--network", NAME, "--ip", `${NET}.40`, "--memory", "128m", "provaset-lab/nginx-vuln-on:lab");
    await p.go("/machines/new");
    await p.tab.check("main input[name=kind][value=web]", { force: true });
    await p.fill({ url: `http://${NET}.40/`, mname: "shop.example.com", mowner: "Web team" });
    await p.press("Next");
    await p.view("web-added");
    await p.go("/machines"); await p.view("machines-before-scan");

    await p.go("/scans/new"); await p.view("scan-new");
    await p.press("Start the scan");
    state.scanAll = last(p.tab.url());
    await p.tab.evaluate(() => { window.stays = true; });
    const steps = new Set();
    await sleep(900);
    await p.shot("scan-running");
    await until("the end of the scan", 300, async () => {
      steps.add(await p.tab.locator('.work-on [data-num="done"]').first().innerText({ timeout: 2000 }).catch(() => "end"));
      return await p.tab.locator('.flash[data-notice="ended"]').count() > 0;
    });
    ok(await p.tab.evaluate(() => window.stays === true) && steps.size > 2, "the numbers move without a new page", [...steps]);
    await p.view("scan-ended-live");
    await p.click('.flash[data-notice="ended"] a');
    await p.shot("scan-result", { full: true });
    ok(/15 of 18 machines were checked/.test(await p.text()) && /3 machines were not checked/.test(await p.text()), "the three that nobody answers for are named", (await p.text()).slice(0, 600));
    for (const [at, name] of [["/?view=management", "start-management"], ["/?view=programme", "start-programme"], ["/?view=security", "start-security"], ["/?view=work", "start-work"], ["/?view=audit", "start-audit"], ["/findings", "findings"], ["/fixes", "fixes"], ["/machines", "machines"], ["/access", "access"], ["/tasks/new", "tasks-new"], ["/logs", "logs"]]) { await p.go(at); await p.shot(name); }
    await p.go("/machines?group=owner"); await p.view("machines-by-owner");
    await p.go("/findings?group=detection&verdict=exposed"); await p.shot("findings-exposed");
    await p.go("/findings?group=machine"); await p.view("findings-by-machine");
    await p.go("/machines?q=app-legacy"); await p.click("main tbody th.n a"); await p.view("machine-without-version-data");
    ok(/no version data/i.test(await p.text()) && !/Every check ran|found no flaw/.test(await p.text()), "a system without version data is never called clean", (await p.text()).slice(0, 600));
    await p.go("/machines?q=shop"); await p.click("main tbody th.n a"); await p.view("machine-web");
    ok(/potential/i.test(await p.text()) || /1 finding, nothing proven/.test(await p.text()), "the web server has a potential finding", (await p.text()).slice(0, 500));
    await p.go("/machines?q=web-03"); await p.click("main tbody th.n a"); await p.view("machine-not-exposed");
  },

  async discovery({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go("/discovery");
    await p.press("Search the network");
    await p.view("discovery-running");
    await until("the end of the search", 240, async () => { await p.tab.reload(); return !(await p.tab.locator("main [data-poll]").count()); });
    await p.look();
    await p.view("discovery-result");
    ok(/14 are in your list/.test(await p.text()), "it has found the machines", (await p.text()).slice(0, 700));
  },

  async schedule({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go("/schedules/new");
    await p.fill({ name: "Every night", until: "01:00", zone: "Europe/Berln" });
    await p.press("Save the schedule");
    ok(p.answer.status() === 400, "mistakes are named", p.answer.status());
    await p.view("schedule-refused");
    await p.fill({ zone: "Europe/Berlin", until: "" });
    await p.press("Work out the next runs");
    await p.view("schedule-new");
    const days = [0, 1, 2].map((d) => new Date(Date.now() + d * 86400000).toLocaleDateString("en-GB", { day: "numeric", month: "long", timeZone: "UTC" })), text = await p.text();
    ok(days.filter((d) => text.includes(d)).length > 1, "the next runs are shown", (await p.text()).slice(0, 900));
    await p.press("Save the schedule");
    ok((await p.text()).includes("The schedule Every night is saved."), "it is saved", (await p.text()).slice(0, 300));
    // One that starts in the next minutes, on its own.
    const at = new Date(Date.now() + 100000), hhmm = at.toISOString().slice(11, 16);
    await p.go("/schedules/new");
    await p.fill({ name: "Web, soon", time: hhmm, zone: "UTC" });
    await p.tab.check("main input[name=what][value=tag]");
    await p.tab.check("main input[name=tag][value=web]");
    await p.press("Save the schedule");
    state.soon = at.getTime();
    await p.go("/schedules"); await p.shot("schedules");
    await until("the scan of the schedule", 240, async () => { await p.go("/scans", { look: false }); return await p.tab.locator("main tbody tr:has-text('Web, soon')").count() > 0; });
    await p.view("scans");
    ok(true, "a schedule starts a scan on its own");
    await p.go("/machines"); await p.view("machines-with-schedule");
  },
};

module.exports = steps;
Object.defineProperty(module.exports, "help", { enumerable: false, value: { ESTATE } });
