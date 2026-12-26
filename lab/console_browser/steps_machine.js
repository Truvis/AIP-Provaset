// The first machine in five steps, its first scan, the exposed finding, the
// update that the page shows, and the finding that is then closed.
"use strict";
const { signedIn } = require("./steps_begin.js").help;
const { until, sleep } = require("./lab.js");

const CVE = "CVE-2024-6387";
const last = (url) => /[a-z2-7]{26}/.exec(url)[0];

/* Runs what the page "Let Provaset in" shows on a machine, block by block,
   copied with its button. The first list is for every system but Alpine, and its
   last command is for Red Hat and its relatives. */
async function typeAll(p, lab, m, again = false) {
  const out = [];
  for (const task of await p.tab.locator("main ol.nums").first().locator("li").all()) {
    if (!m.redHat && (await task.innerText()).includes("Only on Red Hat")) continue;
    const command = await p.copied(task.locator(".cmd"));
    out.push({ command, said: await lab.type(m, command, again) });
  }
  return out;
}

/* From the third step to the fourth: print the key on the machine, compare,
   approve. */
async function compareKey(p, lab, m, ok) {
  const print = await p.copied(p.tab.locator("main .cmd").first());
  const line = await lab.type(m, print);
  await p.fill({ line });
  await p.press("Compare");
  ok((await p.text()).includes("Both are the same"), `the host key of ${m.name} is the same`, [print, line, (await p.text()).slice(0, 400)]);
  return { print, line };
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
    await p.press("Continue");
    ok(p.answer.status() === 400, "an address that may not be scanned is refused", p.answer.status());
    await p.view("machine-refused");
    await p.fill({ addr: m.address, port: "22", mname: "web-01", mowner: "Web team", mtags: "web, berlin" });
    await p.press("Continue");
    state.web = last(p.tab.url());
    await p.view("machine-no-key");
    // No key is stored yet, so an admin makes one here.
    ok(await p.tab.inputValue("#kname") === "fleet", "the first key has a name for all machines", await p.tab.inputValue("#kname"));
    await p.click("main form[action$='/key'] button[type=submit]");
    await p.shot("add-a-machine-commands", { full: true });
    const typed = await typeAll(p, lab, m);
    ok(typed.length === 2 && typed.every((t) => t.command.startsWith("sudo ")), "the commands of the page run as they are", typed);
    state.commands = typed.map((t) => t.command);
    const again = await typeAll(p, lab, m, true);
    ok(/already exists/.test(again[0].said) && !/was not installed/.test(again[1].said), "a second time does no harm, and the first line says why", again);

    await p.press("I ran the commands, continue");
    ok((await p.text()).includes("Compare it with the machine"), "the console has asked for the host key", (await p.text()).slice(0, 400));
    // The key of another machine is refused.
    await p.fill({ line: "256 SHA256:" + "A".repeat(43) + " root@web-01 (ED25519)" });
    await p.press("Compare");
    ok((await p.text()).includes("These are two different keys"), "another key is not the same");
    await p.view("host-key-differs");
    await p.follow("Compare again");
    const { print } = await compareKey(p, lab, m, ok);
    state.print = print;
    await p.shot("host-key-compared");
    ok(!(await lab.type(m, "sudo journalctl -u ssh --no-pager")).includes("Accepted publickey"), "nobody has logged in before the approval");
    await p.press("Approve this host key");

    // The access check. It starts by itself or with a button.
    if (await p.tab.locator("main button:has-text('Try it')").count()) await p.click("main button:has-text('Try it')");
    await p.view("access-running");
    await moves(p, "main a:has-text('Continue to the first scan')");
    await p.look();
    await p.shot("access-check", { full: true });
    ok((await p.text()).includes("What could be read"), "the check says what it could read", (await p.text()).slice(0, 500));
    await p.go("/findings", { look: false });
    ok((await p.text()).includes("No machine has been checked yet"), "an access check makes no finding", (await p.text()).slice(0, 300));
    await p.go(`/machines/new?machine=${state.web}`);
    if (await p.tab.locator("main a:has-text('Continue to the first scan')").count()) await p.follow("Continue to the first scan");

    // The first scan, on a page that nobody loads again.
    const begin = Date.now();
    await p.press("Start the first scan");
    await p.view("scan-running");
    await p.tab.evaluate(() => { window.stays = true; });
    const said = await moves(p, "main a:has-text('Show the result')");
    state.firstScan = { seconds: Math.round((Date.now() - begin) / 1000), said };
    ok(await p.tab.evaluate(() => window.stays === true), "the page moved on its own");
    ok(said.length > 1, "and showed what happens meanwhile", said);
    await p.follow("Show the result");
    await p.shot("machine-added");
    ok(/web-01 is in the list and checked/.test(await p.text()), "the machine is checked", (await p.text()).slice(0, 600));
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

  async fix({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "m.okafor");
    const m = await lab.machine("web-01", 11);
    await p.go("/findings/" + state.finding);
    const shown = await p.copied(p.tab.locator("main .cmd").first());
    await p.go("/fixes");
    await p.click("main tbody th.n a:has-text('openssh')");
    await p.shot("fix", { full: true });
    const command = await p.copied(p.tab.locator("main .cmd").first());
    ok(/^sudo apt-get update && sudo apt-get install --only-upgrade .*openssh-server/.test(command), "the page shows the update", command);
    ok(shown === command, "the finding shows the same", [shown, command]);
    const said = await lab.type(m, command.replace("apt-get install", "apt-get install -y"));
    state.installed = await lab.type(m, "dpkg-query -W -f '${Version}' openssh-server");
    ok(state.installed !== "1:9.2p1-2+deb12u2", "the machine has the update", [state.installed, said.slice(-600)]);
    await lab.up(m);
    // Check again.
    await p.go("/findings/" + state.finding);
    await p.press("Check again");
    await p.view("finding-checking");
    await p.tab.evaluate(() => { window.stays = true; });
    await until("the end of the check", 240, async () => !(await p.tab.locator("main [data-poll]").count()));
    ok(await p.tab.evaluate(() => window.stays === true), "the page follows the check on its own");
    await p.view("finding-after-check");
    await p.go("/findings/" + state.finding);
    const text = await p.text();
    ok(/Resolved|Closed/.test(text) && text.includes("1:9.2p1-2+deb12u2") && text.includes(state.installed), "the finding is closed, with before and after", text.slice(0, 1500));
    await p.shot("finding-resolved", { full: true });
    await p.go("/findings/closed"); await p.view("closed");
    ok((await p.text()).includes(CVE), "it stands in the list of closed findings", (await p.text()).slice(0, 500));
    await p.go("/"); await p.view("overview-after-fix");
  },
};

module.exports = steps;
Object.defineProperty(module.exports, "help", { enumerable: false, value: { CVE, last, typeAll, compareKey, moves } });
void sleep;
