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

  async exposed({ person, state, ok }) {
    const p = await signedIn(person, state, "m.okafor");
    for (const view of ["management", "programme", "security", "work", "audit"]) { await p.go("/?view=" + view); await p.view("start-first-" + view); }
    await p.go("/?view=security");
    ok(/1 finding[\s\S]{0,60} on 1 of 1 machine/.test(await p.text()) || /1\s+finding on 1 of 1 machine/.test(await p.text()), "the start names the exposed finding", (await p.text()).slice(0, 700));
    ok(/openssh/.test(await p.text()), "and its update", (await p.text()).slice(0, 1500));
    await p.go(`/machines/${state.web}`); await p.view("machine");
    await p.go("/findings"); await p.view("findings-first");
    await p.go("/fixes"); await p.view("fixes-first");
    await p.go(`/findings?detection=${CVE}&group=none`);
    await p.click("main tbody tr:has-text('web-01') th.n a");
    state.finding = last(p.tab.url());
    const text = await p.text();
    ok(/^Exposed/m.test(text) && text.includes("How this verdict was reached"), "the finding is exposed and says why", text.slice(0, 900));
    ok(text.includes("1:9.2p1-2+deb12u2") && text.includes("1:9.2p1-2+deb12u3"), "it names the installed version and the one with the fix");
    ok(/LoginGraceTime/i.test(text), "it names the setting that was read");
    await p.shot("finding-exposed", { full: true });
    // One that only the version says.
    await p.go(`/findings?machine=${state.web}&verdict=exposed_by_version&group=none`);
    const n = await p.tab.locator("tbody th.n a").count();
    ok(n > 20, "the version data finds more", n);
    await p.view("findings-by-version");
    await p.click("main tbody th.n a");
    ok(/on the list|by version/i.test(await p.text()), "it says that only the version decides", (await p.text()).slice(0, 700));
    await p.view("finding-by-version");
    await p.go("/detections/" + CVE); await p.view("detection");
    await p.go("/scans"); await p.view("scans-first");
    await p.click("main tbody th.n a >> nth=0"); await p.view("scan-first");
  },

  /* The one who got the task installs the update and says so. The console
     believes no one: a scan looks, and ends the finding and the task. */
  async fix({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale"), t = await signedIn(person, state, "t.nakamura");
    const m = await lab.machine("web-01", 11), command = (tab) => tab.locator("main .cmd").first();
    await p.go("/findings/" + state.finding);
    const shown = await p.copied(command(p.tab));
    await p.go("/fixes");
    await p.click("main tbody th.n a:has-text('openssh')");
    await p.shot("fix", { full: true });
    const update = await p.copied(command(p.tab));
    await t.go("/tasks/" + state.task);
    const typed = await t.copied(command(t.tab));
    ok(/^sudo apt-get update && sudo apt-get install --only-upgrade .*openssh-server/.test(typed), "the page shows the update", typed);
    ok(shown === typed && update === typed, "finding, update and task show the same", [shown, update, typed]);
    const said = await lab.type(m, typed.replace("apt-get install", "apt-get install -y"));
    state.installed = await lab.type(m, "dpkg-query -W -f '${Version}' openssh-server");
    ok(state.installed !== "1:9.2p1-2+deb12u2", "the machine has the update", [state.installed, said.slice(-600)]);
    await lab.up(m);

    await t.press("I installed it");
    await t.view("task-waiting");
    ok(/Waiting for a check/.test(await t.text()) && /0 of 1 machine proven/.test(await t.text()), "what somebody says proves nothing", (await t.text()).slice(0, 700));
    await p.go("/findings/" + state.finding);
    ok(/^Exposed$/m.test(await p.text("#verdict")), "the finding is open as before", await p.text("#verdict"));
    await p.view("finding-reported");
    await p.go("/tasks"); await p.view("board-waiting");
    ok(/Waiting for a check\s+1/.test(await p.text()), "the board has it in the third column", (await p.text()).slice(0, 700));
    await p.go("/?view=work"); await p.view("start-work-waiting");

    // The operator starts the scan from the task, and looks at the finding meanwhile.
    await p.go("/tasks/" + state.task);
    await p.click("main button[formaction$='/check'], main form[action$='/check'] button");
    await p.view("task-checking");
    await p.go("/findings/" + state.finding);
    await p.view("finding-checking");
    await p.tab.evaluate(() => { window.stays = true; });
    await until("the end of the check", 240, async () => !(await p.tab.locator("main [data-poll]").count()));
    ok(await p.tab.evaluate(() => window.stays === true), "the page follows the check on its own");
    ok(await p.tab.locator("main .stay").innerText().then((x) => !/^Exposed/.test(x)), "the bar of the page does so too", await p.tab.locator("main .stay").innerText());
    await p.view("finding-after-check");
    await p.go("/findings/" + state.finding);
    const text = await p.text();
    ok(/Repaired|Resolved|Closed/.test(text) && text.includes("1:9.2p1-2+deb12u2") && text.includes(state.installed), "the finding is closed, with before and after", text.slice(0, 1500));
    await p.shot("finding-resolved", { full: true });

    await p.go("/tasks/" + state.task);
    await p.shot("task-done", { full: true });
    const done = await p.text();
    ok(/1 of 1 machine proven/.test(done) && /Done/.test(done), "the scan has set the task to Done", done.slice(0, 900));
    ok(/scan/i.test(await p.text("#talk")), "its history says that a scan did", await p.text("#talk"));
    await p.go("/tasks"); await p.view("board-done");
    ok(/Done in 14 days\s+1/.test(await p.text()), "the board has it in the last column", (await p.text()).slice(0, 900));
    await t.go("/for-me"); await t.view("for-me-done");
    ok(/openssh/.test(await t.text()), "the one who did it hears of it", (await t.text()).slice(0, 600));
    await p.go("/findings/closed"); await p.view("closed");
    ok((await p.text()).includes(CVE), "the finding stands in the list of the closed ones", (await p.text()).slice(0, 500));
    for (const view of ["management", "programme", "security"]) { await p.go("/?view=" + view); await p.view("start-after-fix-" + view); }
  },
};

module.exports = steps;
Object.defineProperty(module.exports, "help", { enumerable: false, value: { CVE, last, typeAll, compareKey, moves } });
void sleep;
