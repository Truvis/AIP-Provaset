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

/* "Scan now" on the page of a machine, and the page when the scan is over. */
async function checkAgain(p, id) {
  const at = "/machines/" + id;
  await p.go(at);
  // After the approval of a key the scan has begun already.
  if (await p.tab.locator("main .mh button:has-text('Scan now')").count() && !await p.tab.locator("main [data-follow]").count()) await p.press("Scan now");
  await until("the end of the scan", 240, async () => { await p.tab.reload(); return !await p.tab.locator("main [data-follow]").count(); });
  await p.go(at);
  return p.text();
}

/* What the API answers, for a number that a page rounds or leaves out. */
const api = async (p, at) => JSON.parse((await p.file(at)).data.toString());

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
    await p.go(`/vulnerabilities?machine=${state.long}&ans=yes`);
    await p.click("main .t-v a.row");
    const at = new URL(p.tab.url()).pathname, hooks = lab.hooks.length;
    ok(at === state.ssh, "the same thing on another machine has the same page", [at, state.ssh]);
    const open = (await p.text(), (await api(p, `/api/v1/findings/counts?state=open&machine=${state.long}`)).total);

    docker("stop", "-t", "5", m.container);
    await p.press("Scan again to check");
    await until("the end of the check", 240, async () => !/Scanning/.test(await p.text("main .fix > .result")));
    ok(/was not scanned/.test(await p.text("main .fix > .result")), "the page says that nobody has looked", await p.text("main .fix > .result"));
    await p.shot("vulnerability-machine-off", { full: true });
    await p.go(at);
    ok(/^Yes$/m.test(await p.text("main #applies")) && /Read (?:today|\d+ \w+), \d\d:\d\d/.test(await p.text("main #applies")), "it stays open, with the time at which it was read", await p.text("main #applies"));
    await p.go(`/machines/${state.long}`); await p.shot("machine-off");
    ok(/did not answer/i.test(await p.text()) && /What stands here is from/.test(await p.text()) && await p.tab.locator("main .t-v tbody tr").count() > 10 && !/Nothing to fix/.test(await p.text()), "the page of the machine says it, and keeps what was found", (await p.text()).slice(0, 700));
    await p.go("/machines"); await p.view("machines-one-off");
    ok(/Not scanned|No answer|No connection/.test(await p.text(`main .ml tbody tr:has(a[href='/machines/${state.long}'])`)), "the list marks it", await p.text("main .ml"));
    await p.go("/settings/logins"); await p.shot("logins-machine-off", { full: true });
    ok((await p.text("main #refused")).includes(LONG), "and so do the logins, where the way out is", (await p.text()).slice(0, 700));
    await p.click("main #refused a >> nth=0"); await p.view("login-machine-off");
    ok(/nobody answers|no answer|no connection/i.test(await p.text()), "with what to look at", (await p.text()).slice(0, 700));
    await p.go("/scans"); await p.view("scans-with-failure");
    ok(/1 of 2[\s\S]*1 not scanned/.test(await p.text("main .t-s tbody tr")), "the scan says what it has not read", await p.text("main .t-s tbody tr"));
    await p.click("main .t-s tbody a.row"); await p.view("scan-failed");
    ok(new RegExp(LONG).test(await p.text()) && !/Fixed\s*[1-9]/.test(await p.text()), "its page names the machine and no repair", (await p.text()).slice(0, 500));
    ok((await api(p, `/api/v1/findings/counts?state=open&machine=${state.long}`)).total === open, "the scan closed nothing", open);
    await p.go("/"); await p.view("dashboard-machine-off");
    ok((await p.text()).includes(LONG) && /1 of 2 machines/.test(await p.text()), "the dashboard names it and does not call it checked", (await p.text()).slice(0, 1500));
    await p.go("/vulnerabilities");
    ok(/1 machine was not scanned/.test(await p.text("main .head")), "and the list beside its numbers", await p.text("main .head"));
    await until("the message about it", 60, () => lab.hooks.slice(hooks).some((h) => /"kind":"(?:machine\.unreachable|scan\.failed)"/.test(h.body)));

    docker("start", m.container);
    await lab.up(m);
    const text = await checkAgain(p, state.long);
    ok(/Scanned today/.test(text) && !/no connection|no answer/i.test(text), "after a good scan the note is gone", text.slice(0, 400));
  },

  async hostkey({ lab, person, state, ok }) {
    const operator = await signedIn(person, state, "j.hale"), admin = await signedIn(person, state, "m.okafor");
    const m = await lab.machine(LONG, 12);
    await newKeys(lab, m);
    const before = Number(await lab.type(m, "sudo journalctl -u ssh --no-pager | grep -c 'Accepted publickey'", true));
    await checkAgain(operator, state.long);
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
    const was = (await api(admin, `/api/v1/findings?state=open&detection=${CVE}&machine=${state.long}`)).items;
    let text = await checkAgain(admin, state.long);
    const now = (await api(admin, `/api/v1/findings?state=open&detection=${CVE}&machine=${state.long}`)).items;
    ok(/Scanned today/.test(text) && /OpenSSH is out of date/.test(text) && was.length === 1 && now.length === 1 && now[0].id === was[0].id && now[0].first_seen_at === was[0].first_seen_at, "what was found before goes on with its history", [text.slice(0, 500), was, now]);

    // Another machine takes the address: the history of the old one ends.
    const old = state.long;
    await newKeys(lab, m);
    await checkAgain(admin, state.long);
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
    const ended = (await api(admin, `/api/v1/findings?state=resolved&detection=${CVE}&machine=${old}`)).items;
    ok(ended.length === 1 && ended[0].resolution === "machine_removed", "the findings of the old machine ended, and not as fixed", ended);
    await admin.go("/vulnerabilities?st=fixed"); await admin.view("fixed-machine-replaced");
    ok(!new RegExp(LONG).test(await admin.text()), "and no page calls them fixed", (await admin.text()).slice(0, 700));
    await admin.go(`/machines?q=${LONG}`);
    const named = admin.tab.locator("main .ml a.row");
    ok(await named.count() === 1, "one machine has the name now", await named.count());
    state.long = last(await named.first().getAttribute("href"));
    await checkAgain(admin, state.long);
    await admin.view("machine-started-new");
    ok(/Scanned today/.test(await admin.text()) && /OpenSSH is out of date/.test(await admin.text()), "the new machine was scanned", (await admin.text()).slice(0, 400));
    await admin.go(`/machines/${state.long}/history`); await admin.view("machine-started-new-history");
    ok(/First scan/.test(await admin.text()), "and its history begins here", (await admin.text()).slice(0, 500));
  },
};

/* A page that asks for the password once more goes on after it. */
async function password(p, state) {
  if (!p.tab.url().endsWith("/reauth") && !(p.answer.status() === 403 && await p.tab.locator("main input[type=password]").count())) return false;
  await p.view("password-again");
  await p.tab.locator("main input[type=password]").first().fill(state.passwords[p.name]);
  await p.click("main .df .btn.main");
  return true;
}

module.exports = steps;
Object.defineProperty(module.exports, "help", { enumerable: false, value: { add, api, checkAgain, password, LONG } });
void NAME;
