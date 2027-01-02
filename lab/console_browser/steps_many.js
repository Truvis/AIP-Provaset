// More than one machine: a list of 20 lines, their host keys at once, a scan of
// all of them, a web server, a network that is searched, and a schedule.
"use strict";
const fs = require("fs");
const { signedIn } = require("./steps_begin.js").help;
const { last } = require("./steps_machine.js").help;
const { NET, NAME, docker, until, sleep } = require("./lab.js");

/* name, image, last part of the address, tags, owner. Without an image nobody
   answers there. One of the two Rocky machines says that it is a system that no list
   of the version data has. */
const ESTATE = [
  ["db-01", "ssh-vuln", 21, "database;berlin", "Data"], ["db-02", "ssh-fixed", 22, "database;berlin", "Data"], ["db-replica-01", "ssh-vuln", 23, "database;frankfurt", "Data"],
  ["web-02", "ssh-fixed", 24, "web;berlin", "Web team"], ["web-03", "ssh-vuln-lgt0", 25, "web;frankfurt", "Web team"], ["web-04", "ssh-fixed", 26, "web;frankfurt", "Web team"],
  ["batch-01", "ssh-vuln", 27, "batch", "Platform"], ["batch-02", "ssh-vuln-lgt0", 28, "batch", "Platform"], ["build-01", "rpm", 29, "build", "Platform"],
  ["bastion-02", "ssh-vuln", 30, "edge;berlin", ""], ["mail-gw-01", "ssh-vuln", 31, "edge;mail", ""], ["app-legacy-01", "rpm", 32, "legacy", "Platform"],
  ["kiosk-lobby-01", "", 33, "kiosk", ""], ["print-gw-02", "", 34, "office", "Office"], ["backup-old", "", 35, "legacy", ""],
];
const BAD = [`web-01-again,${NET}.11,22,provaset,fleet,web,Web team`, `edge-lb-09,${NET}.50,22,provaset,flet,edge,Platform`, "partner-ftp,203.0.113.40,22,provaset,fleet,,", "search-04,,22,provaset,fleet,search,", `cron-01,${NET}.52,seven,provaset,fleet,,`];

/* The small machines. */
async function estate(lab) {
  const machines = [];
  for (const [name, image, at] of ESTATE) if (image) machines.push({ ...await lab.machine(name, at, image, image === "rpm" ? ["sh", "-c", "ssh-keygen -A && exec /usr/sbin/sshd -D -e"] : []), redHat: image === "rpm" });
  const other = machines.find((m) => m.name === "app-legacy-01");
  await lab.type(other, `sed -i 's/^ID=.*/ID="ol"/; s/^NAME=.*/NAME="Oracle Linux Server"/; s/^PRETTY_NAME=.*/PRETTY_NAME="Oracle Linux Server 9.3"/; s/^ID_LIKE=.*/ID_LIKE="fedora"/; /^CPE_NAME\\|^ROCKY/d' "$(readlink -f /etc/os-release)"`);
  return machines;
}

const steps = {
  async import({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    const machines = await estate(lab);
    // The commands for the fleet stand on the page of its login.
    await p.go("/settings/logins"); await p.view("logins-operator");
    await p.click("main .t-log a.row:has-text('fleet')");
    await p.tab.locator("main details.more", { hasText: "Put it on a machine" }).locator("summary").click();
    await p.view("login-operator");
    const blocks = [];
    for (const c of await p.tab.locator("main details.more .cmd").all()) blocks.push({ of: await c.evaluate((e) => { let out = e.previousElementSibling.textContent; for (let x = e.previousElementSibling; x; x = x.previousElementSibling) if (x.tagName === "H3") out += " " + x.textContent; return out; }), command: await p.copied(c) });
    const red = blocks.filter((b) => /Red Hat/.test(b.of)).map((b) => b.command), main = blocks.filter((b) => !/Red Hat|Alpine/.test(b.of)).map((b) => b.command), flat = (l) => l.join("\n").replace(/\s*(?:&&)?\s*\n/g, "\n");
    ok(flat(main) === flat(state.commands), "the page of the login shows the same commands as the steps of adding", [main, state.commands]);
    ok(red.length > 0, "and those for Red Hat and its relatives", blocks.map((b) => b.of));
    for (const m of machines) {
      for (const c of m.redHat ? [...main, ...red] : main) await lab.type(m, c, true); // a second time the account is there already
      await lab.type(m, "test -s /home/provaset/.ssh/authorized_keys");
    }

    const lines = ESTATE.map(([name, , at, tags, owner]) => `${name},${NET}.${at},22,provaset,fleet,${tags},${owner}`);
    const file = lab.file("machines.csv");
    fs.writeFileSync(file, ["name,address,port,user,credential,tags,owner", ...lines.slice(0, 6), ...BAD.slice(0, 2), ...lines.slice(6, 12), ...BAD.slice(2), ...lines.slice(12)].join("\n") + "\n");
    await p.go("/machines");
    await p.click("main .head a.add"); await p.follow("Add from a list"); await p.view("import");
    await p.tab.locator("main input[type=file]").setInputFiles(file);
    await p.press("Next");
    await p.shot("import-preview", { full: true });
    const text = await p.text();
    ok(/Add 15 machines/.test(text) && /\b5\b[^\n]*left out/.test(text), "15 lines are good and 5 are not", text.slice(0, 600));
    for (const why of [new RegExp(`${NET}\\.11`), /flet\b/, /203\.0\.113\.40/, /The port is a number/]) ok(why.test(text), `a bad line says why: ${why}`);
    await p.press("Add 15 machines");
    ok((await p.text()).includes("15 machines were added"), "they are added", (await p.text()).slice(0, 300));
    await p.view("imported");
    state.imported = true;
  },

  async "host-keys"({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    const machines = await estate(lab);
    await p.go("/settings/logins/host-keys");
    await until("the host keys of the new machines", 60, async () => { await p.tab.reload(); return await p.tab.locator(".t-key tbody tr").count() >= 12; });
    await p.shot("host-keys", { full: true });
    ok(/12 keys wait/.test(await p.text()), "12 keys wait, and not the machines that have shown none", (await p.text()).slice(0, 200));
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
    ok((state.scanAll || await p.tab.locator("main .ml .pill", { hasText: "Not scanned" }).count() >= 15) && !/Nothing to fix/.test(await p.text()), "what nobody has scanned is never shown as clean", await p.text("main .ml"));

    await p.follow("New scan"); await p.view("scan-new");
    ok(/18 machines/.test(await p.text("main [data-sum]")) && await p.tab.isChecked("main input[value=careful]"), "all machines and the gentle speed are chosen", await p.text("main form"));
    await p.press("Start the scan");
    state.scanAll = last(p.tab.url());
    await p.tab.evaluate(() => { window.stays = true; });
    const said = new Set();
    await sleep(900);
    await p.shot("scan-running");
    await until("the end of the scan", 400, async () => {
      if (!await p.tab.locator("main .run").count()) return true;
      const now = await p.tab.locator("main .run .under").first().innerText({ timeout: 2000 }).catch(() => "");
      if (now && await p.tab.evaluate(() => window.stays === true)) said.add(now.split("\n")[0]);
      return false;
    });
    ok(said.size > 2, "the numbers move without a new page", [...said]);
    await p.look(); await p.shot("scan-result", { full: true });
    const result = await p.text();
    ok(/15 of 18 machines/.test(result) && ["kiosk-lobby-01", "print-gw-02", "backup-old"].every((n) => (result.split("New")[0]).includes(n)), "the three that nobody answers for are named first", result.slice(0, 700));
    // Whoever installs what the news say has to be done with it: the page of the thing names the same version.
    const news = await p.tab.locator("main .half .plain").first().locator("a[href*='/vulnerabilities/']").evaluateAll((links) => links.map((a) => [a.getAttribute("href"), a.closest("li, tr").innerText]));
    const steps = news.map(([at, text]) => [at, /Update to (\S+)/.exec(text)?.[1]]).filter(([, version]) => version);
    const other = [];
    for (const [at, version] of steps) { await p.go(at); if (!(await p.text("main")).includes(version)) other.push([at, version]); }
    ok(steps.length > 2 && !other.length, `the news and the pages of ${steps.length} things name the same version`, other.length ? other : news);
    for (const [at, name] of [["/", "dashboard"], ["/vulnerabilities", "vulnerabilities"], ["/machines", "machines"], ["/scans", "scans"], ["/reports", "reports-first"], ["/settings/logins/refused", "logins-refused"], ["/settings/logs", "logs"]]) { await p.go(at); await p.shot(name, { full: true }); }
    await p.go("/"); ok(/15 of 18 machines/.test(await p.text()), "the dashboard says of how many machines its numbers are", (await p.text()).slice(0, 900));
    const page = async (name) => { await p.go("/machines?q=" + name); await p.click(`main .ml a.row:has-text("${name}")`); return p.text(); };
    let text = await page("app-legacy"); await p.view("machine-without-version-data");
    ok(/no version data|could not be compared|Not compared/i.test(text) && !/Nothing to fix|All good/i.test(text), "a system without version data is never called clean", text.slice(0, 600));
    text = await page("build-01"); await p.view("machine-rocky");
    ok(/Rocky Linux/.test(text) && await p.tab.locator("main .t-v tbody tr").count() > 3, "another distribution has its own list", text.slice(0, 500));
    text = await page("shop"); await p.view("machine-web");
    ok(/nginx/i.test(text) && /Not checked|Only if/.test(text) && !/^Yes$/m.test(text), "about the web server the version is known and nothing more", text.slice(0, 700));
    await page("web-03"); await p.view("machine-protected");
    await p.click("main .t-v a.row:has-text('OpenSSH is out of date')"); await p.shot("vulnerability-many", { full: true });
    text = await p.text("main #applies");
    ok(/on web-03/.test(text) && /^bastion-02[\s\S]{0,80}^Yes$/m.test(text), "one page says on which machines it applies, and begins with the one that somebody came from", text.slice(0, 900));
    const host = p.tab.locator("main #applies .hosts > li", { hasText: "web-03" });
    if (!await host.locator("details").evaluate((d) => d.open)) await host.locator("summary").click();
    ok(/Only if\s+CVE-2024-6387\s+LoginGraceTime is not 0 for every ssh server \(read: LoginGraceTime 0/.test(await host.innerText()) && /Keep LoginGraceTime 0/.test(await host.innerText()), "where a setting stands in the way it is named, and that it has to stay", await host.innerText());
  },

  async discovery({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go("/settings"); await p.click("main a:has-text('Discovery')"); await p.view("discovery");
    await p.press("Search");
    await p.view("discovery-running");
    await until("the end of the search", 240, async () => { await p.tab.reload(); return !await p.tab.locator("main [data-follow]").count(); });
    await p.look();
    await p.shot("discovery-result");
    const text = await p.text();
    ok(/In your list 15/.test(text) && /db-replica-01\s+10\.\d+\.\d+\.23/.test(text), "it has found the machines, and knows them", text);
  },

  async schedule({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go("/scans/new");
    await p.tab.check("main input[name=s][value=rep]", { force: true });
    await p.tab.locator("main details.if-plan summary").click();
    await p.view("plan-new");
    await p.tab.evaluate(() => { document.querySelector("main [name=zone]").value = "Europe/Berln"; if (!document.querySelector("main [name=zone]").value) { const o = new Option("Europe/Berln", "Europe/Berln", true, true); document.querySelector("main [name=zone]").append(o); } });
    await p.press("Plan the scan");
    ok(p.answer.status() >= 400 && p.answer.status() < 500, "a mistake is named", p.answer.status());
    await p.view("plan-refused");
    await p.go("/scans/new?s=rep");
    await p.tab.locator("main [name=at]").fill("01:00");
    await p.press("Plan the scan");
    await p.view("plan-made");
    ok(/Planned: (?:today|tomorrow|\w+day,)[^\n]*01:00/.test(await p.text("body")), "it is planned, with the day and the hour of the next one", (await p.text("body")).slice(0, 700));
    await p.click("main .t-s a.row >> nth=0"); await p.view("plan");
    ok(/Next[\s\S]{0,60}01:00/.test(await p.text("main .plan-kv")), "its page says when it runs", await p.text());
    // One that starts in the next minutes, on its own, for the machines with a tag.
    const at = new Date(Math.ceil((Date.now() + 65000) / 60000) * 60000), local = new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Berlin", dateStyle: "short", timeStyle: "short", hour12: false }).format(at).split(", ");
    await p.go("/scans/new");
    await p.tab.check("main input[name=m][value=tag]", { force: true });
    await p.tab.locator("main .if-tag label", { hasText: /^web / }).locator("input").check();
    await p.tab.check("main input[name=s][value=once]", { force: true });
    await p.tab.locator("main [name=day]").fill(local[0]); await p.tab.locator("main [name=time]").fill(local[1].slice(0, 5));
    await p.view("plan-once");
    await p.press("Plan the scan");
    state.soon = at.getTime();
    ok(/Planned: today/.test(await p.text("body")), "a scan for later", (await p.text("body")).slice(0, 500));
    await p.shot("plans");
    await until("the scan of the plan", 240, async () => { await p.go("/scans?st=done", { look: false }); return /^Scan on [\s\S]*Tag web[\s\S]*\b5 of 5\b/.test(await p.text("main .t-s tbody tr >> nth=0")); });
    await p.look(); await p.view("scans-of-plan");
    ok(Date.now() - state.soon < 120000, "it starts on its own, in time", (Date.now() - state.soon) / 1000);
    await p.click("main .t-s tbody a.row"); await p.view("scan-of-plan");
  },
};

module.exports = steps;
Object.defineProperty(module.exports, "help", { enumerable: false, value: { ESTATE, estate } });
