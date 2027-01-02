// What happens to a machine later on: it is off, it is installed again, another
// one takes its place.
"use strict";
const { signedIn } = require("./steps_begin.js").help;
const { CVE, last, typeAll, compareKey, moves } = require("./steps_machine.js").help;
const { NAME, docker, until } = require("./lab.js");

const LONG = "payments-ledger-reconciliation-worker-03";

/* The four steps in one go, for one more machine. */
async function add(p, lab, ok, m, like, fields) {
  await p.go(like ? `/machines/new?like=${like}` : "/machines/new");
  await p.fill({ addr: m.address, mname: m.name, ...fields });
  await p.press("Next");
  const id = last(p.tab.url());
  await typeAll(p, lab, m);
  await p.press("I did it, go on");
  await compareKey(p, lab, m, ok);
  await moves(p, "main button:has-text('Start the first scan')");
  await p.press("Start the first scan");
  await moves(p, "main .mh:has-text('Scanned today')");
  return id;
}

/* "Check again" on a page, and the page when the scan is over. */
async function checkAgain(p, at) {
  await p.go(at);
  // After the approval of a key the scan has begun already.
  for (const name of ["Check again", "Scan now"]) if (await p.tab.locator(`main button:has-text('${name}')`).count()) { await p.press(name); break; }
  await until("the end of the check", 240, async () => { await p.tab.reload(); return !(await p.tab.locator("main [data-poll], main [data-follow], main [data-while]:visible").count()); });
  await p.go(at);
  return p.text();
}

/* The host keys of a machine as after a new installation. */
async function newKeys(lab, m) {
  await lab.type(m, "sudo sh -c 'rm -f /etc/ssh/ssh_host_*_key* && ssh-keygen -A >/dev/null && systemctl restart ssh'");
  await lab.up(m);
}

const steps = {
  async off({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    const m = await lab.machine(LONG, 12);
    state.long = await add(p, lab, ok, m, state.web, {});
    await p.view("machine-added-operator");
    await p.go(`/findings?machine=${state.long}&detection=${CVE}&group=none`);
    await p.click("main tbody th.n a");
    state.longFinding = last(p.tab.url());
    const before = lab.hooks.length;

    docker("stop", "-t", "5", m.container);
    const text = await checkAgain(p, `/findings/${state.longFinding}`);
    ok(/^Exposed$/m.test(text) && /not checked since/i.test(text), "the finding is open, and the page says that it is old", text.slice(0, 900));
    await p.shot("finding-machine-off");
    await p.go("/access"); await p.shot("access-machine-off", { full: true });
    ok((await p.text()).includes(LONG) && /No connection: 1 machine/.test(await p.text()), "the page Access names the machine and why", (await p.text()).slice(0, 700));
    await p.go(`/machines/${state.long}`); await p.view("machine-off");
    await p.go(`/machines/${state.long}/access`); await p.view("machine-off-access");
    await p.go("/scans"); await p.view("scans-with-failure");
    await p.click("main tbody th.n a >> nth=0"); await p.view("scan-failed");
    ok(/every finding stayed as it was/i.test(await p.text()), "the scan closed nothing", (await p.text()).slice(0, 500));
    await p.go("/?view=security"); await p.view("start-machine-off");
    ok(/1 of 2 machines was not checked/.test(await p.text()), "the start names it", (await p.text()).slice(0, 1500));
    await p.go("/?view=management"); await p.view("start-machine-off-management");
    ok(/One of 2 machines was not checked, so the numbers may be higher/.test(await p.text()), "and does not call it checked", (await p.text()).slice(0, 700));
    await until("the message about it", 60, () => lab.hooks.slice(before).some((h) => /"kind":"(?:machine\.unreachable|scan\.failed)"/.test(h.body)));

    docker("start", m.container);
    await lab.up(m);
    ok(!/not checked since/i.test(await checkAgain(p, `/findings/${state.longFinding}`)), "after a good scan the note is gone");
  },

  async hostkey({ lab, person, state, ok }) {
    const operator = await signedIn(person, state, "j.hale"), admin = await signedIn(person, state, "m.okafor");
    const m = await lab.machine(LONG, 12);
    await newKeys(lab, m);
    const before = Number(await lab.type(m, "sudo journalctl -u ssh --no-pager | grep -c 'Accepted publickey'", true));
    await checkAgain(operator, `/machines/${state.long}`);
    ok(Number(await lab.type(m, "sudo journalctl -u ssh --no-pager | grep -c 'Accepted publickey'", true)) === before, "nobody logged in to the machine with another key");
    await operator.view("machine-other-key");
    await operator.go("/settings/logins/host-keys"); await operator.view("host-keys-changed");
    await operator.go(`/settings/logins/host-keys/${state.long}`);
    ok((await operator.text()).includes("Only an administrator can accept a changed host key."), "an operator does not decide");
    await operator.fill({ line: await lab.type(m, await operator.copied(operator.tab.locator("main .cmd").first())) });
    await operator.press("Compare");
    ok((await operator.text()).includes("It is the same key"), "the operator has compared", (await operator.text()).slice(0, 400));
    await operator.view("host-key-asked");

    await admin.go(`/settings/logins/host-keys/${state.long}`);
    await admin.shot("host-key-changed", { full: true });
    ok((await admin.text()).includes("J. Hale compared it"), "the admin sees who compared them");
    await admin.press("It is the right one");
    await password(admin, state);
    ok(/The new host key counts now/.test(await admin.text()), "the new key counts", (await admin.text()).slice(0, 400));
    await admin.view("host-key-kept");
    let text = await checkAgain(admin, `/findings/${state.longFinding}`);
    ok(/^Exposed$/m.test(text) && !/not checked since/i.test(text), "its finding is the same one, checked again", text.slice(0, 500));

    // Another machine takes the address: the history of the old one ends.
    await newKeys(lab, m);
    await checkAgain(admin, `/machines/${state.long}`);
    await admin.go(`/settings/logins/host-keys/${state.long}`);
    await admin.press("It is the right one");
    await password(admin, state); // on a slow machine the last one is older than ten minutes
    ok(admin.answer.status() === 400, "nobody compared this one, so the decision needs a reason", admin.answer.status());
    await admin.view("host-key-refused");
    await admin.tab.check("main input[name=what][value=new]");
    await admin.fill({ why: "It is another machine now." });
    await admin.press("It is the right one");
    await password(admin, state);
    await admin.view("host-key-started-new");
    await admin.go("/findings/closed?why=machine_removed");
    text = await admin.text();
    ok(new RegExp(`${LONG}\\s+${CVE} and \\d+ more\\s+The machine was taken off the list`).test(text), "the findings of the old machine ended, and not as fixed", text.slice(-700));
    await admin.view("closed-machine-replaced");
    await admin.go(`/machines?q=${LONG}`);
    ok(await admin.tab.locator("tbody th.n a").count() === 1, "one machine has the name now", await admin.tab.locator("tbody th.n a").count());
    state.long = last(await admin.tab.locator("tbody th.n a").first().getAttribute("href"));
    await checkAgain(admin, `/machines/${state.long}`);
    await admin.view("machine-started-new");
    ok(/openssh is open to attack/.test(await admin.text()), "the new machine was scanned", (await admin.text()).slice(0, 400));
  },
};

/* A page that asks for the password once more goes on after it. */
async function password(p, state) {
  if (!p.tab.url().endsWith("/reauth") && !(p.answer.status() === 403 && await p.tab.locator("main input[type=password]").count())) return false;
  await p.view("password-again");
  await p.tab.locator("main input[type=password]").first().fill(state.passwords[p.name]);
  await p.click("main .go .btn.main");
  return true;
}

module.exports = steps;
Object.defineProperty(module.exports, "help", { enumerable: false, value: { add, checkAgain, password, LONG } });
void NAME;
