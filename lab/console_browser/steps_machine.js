// The first machine in four steps, its first scan, the exposed finding, the
// update that the page shows, and the finding that is then closed.
"use strict";
const { signedIn } = require("./steps_begin.js").help;
const { until, sleep } = require("./lab.js");

const CVE = "CVE-2024-6387";
const last = (url) => /[a-z2-7]{26}/.exec(url)[0];

/* Runs what the step "Let Provaset in" shows on a machine, copied with its button. Red Hat and
   its relatives have one line more, behind a line that opens. */
async function typeAll(p, lab, m, again = false) {
  const command = await p.copied(p.tab.locator("main .wb > .cmd").first()), out = [{ command, said: await lab.type(m, command, again) }];
  if (m.redHat) {
    const more = p.tab.locator("main .wb details", { hasText: "Red Hat, Rocky or Alma" });
    if (!await more.evaluate((d) => d.open)) await more.locator("summary").click();
    const one = await p.copied(more.locator(".cmd"));
    out.push({ command: one, said: await lab.type(m, one, again) });
  }
  return out;
}

/* The third step: print the key on the machine and paste what it printed, all of it, with the
   keyboard. A field of one line makes spaces of the line breaks. When the key is the same, the
   check of the login begins at once. */
async function compareKey(p, lab, m, ok) {
  const at = () => p.text("main .wiz li.now h2").then((t) => /^Check and scan$/m.test(t));
  const print = await p.copied(p.tab.locator("main .wb > .cmd").first());
  const all = await lab.type(m, print), shown = (await p.text("main .wb .fp")).replace(/\s/g, "");
  await p.tab.evaluate((t) => navigator.clipboard.writeText(t), all);
  await p.tab.focus("main #line"); await p.tab.keyboard.press("Control+V");
  await p.press("Compare");
  if (!ok(await at(), `all that ${m.name} prints can be pasted`, [print, all, (await p.text()).slice(0, 700)])) { // somebody who knows what it means goes on
    if (await p.tab.locator("main a:has-text('Compare again')").count()) await p.follow("Compare again");
    await p.fill({ line: all.split("\n").find((l) => l.includes(shown)) || all });
    await p.press("Compare");
  }
  ok(await at(), `the host key of ${m.name} is the same`, [shown, (await p.text()).slice(0, 400)]);
  return { print, line: all.split("\n").find((l) => l.includes(shown)) };
}

/* Waits on a page that moves on its own until it shows a link. */
async function moves(p, link, seconds = 240) {
  const seen = new Set(), at = p.tab.locator(link);
  await until(`"${link}" at ${p.tab.url()}`, seconds, async () => {
    seen.add((await p.tab.locator("main").innerText()).replace(/\s+/g, " ").slice(0, 2000));
    return await at.count() > 0;
  });
  return [...seen];
}

const steps = {
  async machine({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "m.okafor");
    const m = await lab.machine("web-01", 11);
    await p.go("/");
    await p.follow("Add a machine");
    // Mistakes first: an address outside of the allowed networks, and no port.
    await p.fill({ addr: "198.51.100.7", port: "70000" });
    await p.press("Next");
    ok(p.answer.status() === 400, "an address that may not be scanned is refused", p.answer.status());
    await p.view("machine-refused");
    await p.tab.locator("main details.more:not([open]) summary").first().click().catch(() => {}); // it can be open already
    await p.fill({ addr: m.address, port: "22", mname: "web-01", mowner: "Web team", mtags: "web, berlin" });
    await p.press("Next");
    state.web = last(p.tab.url());
    await p.view("machine-no-key");
    // No login is stored yet, so an admin makes one here. It is for all machines, and its name says so.
    await p.fill({ kname: "fleet" });
    await p.press("Make a login");
    await p.shot("add-a-machine-commands", { full: true });
    const typed = await typeAll(p, lab, m);
    ok(typed.length === 1 && typed[0].command.startsWith("sudo "), "the command of the page runs as it is", typed);
    state.commands = typed.map((t) => t.command);
    const again = await typeAll(p, lab, m, true);
    ok(/already exists/.test(again[0].said) && !/was not installed/.test(again[0].said), "a second time does no harm, and the first line says why", again);

    await p.press("I did it, go on");
    ok((await p.text()).includes("Show the key on web-01 itself"), "the console has asked for the host key", (await p.text()).slice(0, 400));
    // The key of another machine is refused.
    await p.fill({ line: "256 SHA256:" + "A".repeat(43) + " root@web-01 (ED25519)" });
    await p.press("Compare");
    ok((await p.text()).includes("These are two different keys"), "another key is not the same");
    await p.view("host-key-differs");
    await p.follow("Compare again");
    ok(!(await lab.type(m, "sudo journalctl -u ssh --no-pager")).includes("Accepted publickey"), "nobody has logged in before the keys were compared");
    const { print } = await compareKey(p, lab, m, ok);
    state.print = print;

    // The check of the login has begun by itself.
    await p.view("access-running");
    await moves(p, "main button:has-text('Start the first scan')");
    await p.look();
    await p.shot("access-check", { full: true });
    ok((await p.tab.locator("main .reads li").count()) === 4, "the check says what it could read", (await p.text()).slice(0, 500));
    await p.go("/vulnerabilities", { look: false });
    ok(!/OpenSSH is out of date/.test(await p.text()), "a check of the login makes no finding", (await p.text()).slice(0, 300));
    await p.go(`/machines/new?machine=${state.web}`);

    // The first scan, on the page of the machine, which nobody loads again.
    const begin = Date.now();
    await p.press("Start the first scan");
    await p.view("scan-running");
    const at = p.tab.url(); let loads = 0;
    const count = () => { loads++; };
    p.tab.on("load", count);
    const said = await moves(p, "main .mh:has-text('Scanned today')");
    p.tab.off("load", count);
    state.firstScan = { seconds: Math.round((Date.now() - begin) / 1000), said };
    ok(p.tab.url() === at && loads <= 1, "the page moved on its own, and came again once at the end", [at, p.tab.url(), loads]);
    ok(said.length > 1, "and showed what happens meanwhile", said);
    await p.shot("machine-added");
    for (const tab of ["Software", "Services", "History"]) { await p.click(`main .tabs a:has-text('${tab}')`); await p.view("machine-" + tab.toLowerCase()); }
    ok(/First scan/.test(await p.text()), "its history begins with the first scan", (await p.text()).slice(0, 600));
  },

  /* "I have one server with hundreds of CVEs. What do I do first, and does it even apply here?" */
  async exposed({ person, state, ok }) {
    const p = await signedIn(person, state, "m.okafor");
    await p.go("/"); await p.shot("dashboard-first");
    const rows = await p.tab.locator("main .lead li a.row").allInnerTexts();
    ok(rows[0] === "OpenSSH is out of date", "what is proven open stands first", rows);
    ok(/applies here|apply here/.test(await p.text("main .lead .lh")), "and the head says how much of it applies", await p.text("main .lead .lh"));
    // One click, and the command is there.
    await p.click("main .lead li a.row");
    state.ssh = new URL(p.tab.url()).pathname;
    const text = await p.text();
    ok(/^sudo apt-get update\n?\s*(?:&& )?sudo apt-get install --only-upgrade .*openssh-server/m.test(text), "one click from the start to the command", text.slice(0, 900));
    ok(text.includes("1:9.2p1-2+deb12u2") && /to\n+1:9\.2p1-2\+deb12u\d+/.test(text), "it names the installed version and the one of the update", text.slice(0, 500));
    ok(/^Yes$/m.test(await p.text("main #applies .averd")) && /1 of \d+ CVEs/.test(await p.text("main #applies .averd")), "it applies, and the page says how many of the CVEs", await p.text("main #applies .averd"));
    const read = await p.tab.locator("main #applies .conds tbody tr").allInnerTexts();
    ok(read.some((r) => /LoginGraceTime/.test(r)) && read.some((r) => r.includes("1:9.2p1-2+deb12u2")) && read.some((r) => /Runs now|In use|sshd/.test(r)), "every condition has what was read on the machine", read);
    await p.shot("vulnerability", { full: true });
    // The CVEs: those that apply at first, and the others one click away.
    const flaws = () => p.tab.locator("main #cves tbody td.cve").allInnerTexts();
    ok((await flaws()).join() === CVE, "the list begins with the CVE that applies", await flaws());
    await p.click("main #cves .onf a");
    ok((await flaws()).length === 10 && /1 to 10 of \d+/.test(await p.text("main #cves .foot")), "and has the others", [await flaws(), await p.text("main #cves")]);
    await p.view("vulnerability-all-cves");

    // One of which only the version is known.
    await p.go("/vulnerabilities"); await p.view("vulnerabilities-first");
    const all = await p.tab.locator("main .t-v tbody tr").count(), yes = await p.tab.locator("main .t-v .ans", { hasText: /^Yes$/ }).count();
    ok(all > 15 && yes === 1, "the version data finds more, and one thing is proven", [all, yes]);
    await p.click("main .t-v a.row:has-text('OpenSSL is out of date')");
    ok(/^Not checked$/m.test(await p.text("main #applies .averd")) && !/^(?:Protected|Not in use)$/m.test(await p.text("main #applies .averd")), "what nobody has looked at is said as that", await p.text("main #applies"));
    await p.shot("vulnerability-by-version", { full: true });
    // The CVE, the page of the machine and the check behind it say the same.
    await p.go("/cve/" + CVE); await p.view("cve-first");
    ok(/The machine has it|1 machine has it/.test(await p.text()) && /^Yes\b/m.test(await p.text("main .t-cve")), "the page of the CVE names the machine", (await p.text()).slice(0, 600));
    await p.go(`/machines/${state.web}`); await p.view("machine");
    ok(await p.tab.locator("main .t-v tbody tr").count() === all && await p.tab.locator(`main .t-v a.row[href^='${state.ssh}']`).count() === 1, "the page of the machine has the same list", await p.tab.locator("main .t-v tbody tr").count());
    await p.go("/settings/content/checks/" + CVE); await p.view("check");
    await p.go("/scans"); await p.view("scans-first");
    await p.click("main .t-s tbody a.row"); await p.view("scan-first");
  },

  /* The one who has it installs the update. The console believes no one: a scan looks, and only
     what it reads ends the vulnerability. */
  async fix({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale"), t = await signedIn(person, state, "t.nakamura");
    const m = await lab.machine("web-01", 11), said = () => t.text("main .fix > .result, main .how > .result");
    // Somebody presses the button and believes that it installs something.
    await t.go(state.ssh);
    await t.press("Scan again to check");
    await t.view("check-running");
    ok(/Scanning web-01/.test(await said()) && await t.tab.locator("main .todo button:has-text('Scan again')").isDisabled(), "it says that it scans", await said());
    await until("the end of the check", 240, async () => !/Scanning/.test(await said()));
    ok(/^Still 1:9\.2p1-2\+deb12u2: the update is not installed yet/.test(await said()), "and then that the update is not there", await said());
    await t.look(); await t.view("check-still");

    // The command, copied with its button and typed on the machine.
    const typed = await t.copied(t.tab.locator("main .todo .cmd").first());
    ok(/^sudo apt-get update\n?(?: && )?sudo apt-get install --only-upgrade .*openssh-server/.test(typed), "the page shows the update", typed);
    const out = await lab.type(m, typed.replace("apt-get install", "apt-get install -y"));
    state.installed = await lab.type(m, "dpkg-query -W -f '${Version}' openssh-server");
    ok(state.installed !== "1:9.2p1-2+deb12u2", "the machine has the update", [state.installed, out.slice(-600)]);
    await lab.up(m);
    await p.go(state.ssh);
    ok(/^Yes$/m.test(await p.text("main #applies .averd")), "what somebody has done closes nothing before a scan has looked", await p.text("main #applies .averd"));

    await t.go(state.ssh);
    await t.press("Scan again to check");
    await t.tab.evaluate(() => { window.stays = true; });
    await until("the end of the check", 240, async () => !/Scanning/.test(await said()));
    const text = await t.text();
    await t.shot("vulnerability-fixed", { full: true });
    ok(/^web-01 (?:is fixed|has the update)/.test(await said()) && /\d+ CVEs are closed/.test(await said()), "the page says by itself that the update is in and what it has closed", [await said(), text.slice(0, 700)]);
    await t.go(state.ssh); await t.view("vulnerability-after");
    ok(!/^Yes$/m.test(await t.text()) && /has the update|^Fixed /m.test(await said()), "who opens it later reads that it is done, and nothing of it applies any more", (await t.text()).slice(0, 900));
    ok(/gave it to T\. Nakamura/.test(await t.text("main #activity")) && /a scan has read it/.test(await t.text("main #activity")), "its activity keeps who did it", await t.text("main #activity"));

    // Who looks later finds what was repaired, with the version, and who did it.
    await p.go("/vulnerabilities?st=fixed"); await p.view("vulnerabilities-fixed");
    ok(/OpenSSH is out of date[\s\S]{0,120}T\. Nakamura/.test(await p.text("main .t-v")), "it stands in the list of what is fixed, with who did it", await p.text("main .t-v"));
    await p.go(`/machines/${state.web}/history`); await p.view("machine-history-fixed");
    const history = await p.text();
    ok(/Fixed: OpenSSH/.test(history) && history.includes(state.installed), "the history of the machine has the repair and the new version", history.slice(0, 900));
    await p.go("/cve/" + CVE); await p.view("cve-after");
    ok(/does not have it|has it/.test(await p.text()) && (await p.text()).includes(state.installed) && !/^Yes$/m.test(await p.text()), "the CVE is gone, and the page says with which version", (await p.text()).slice(0, 700));
    await p.go("/"); await p.shot("dashboard-after");
    ok(!/OpenSSH is out of date/.test(await p.text("main .lead")), "the dashboard has the next thing to do", await p.text("main .lead"));
    await p.go("/scans"); await p.view("scans-after");
    await p.click("main .t-s tbody a.row"); await p.view("scan-after");
    ok(/Fixed\s*[1-9]/.test(await p.text()), "the scan names what is fixed", (await p.text()).slice(0, 700));
  },
};

/* A choice in a list beside a vulnerability saves by itself. */
async function choose(p, selector, value) {
  await Promise.all([p.tab.waitForNavigation({ waitUntil: "load" }), p.tab.locator(selector).selectOption(value)]);
  await p.look();
}

module.exports = steps;
Object.defineProperty(module.exports, "help", { enumerable: false, value: { CVE, last, typeAll, compareKey, moves, choose } });
void sleep;
