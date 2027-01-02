// Settings: newer content, the review of a detection, tokens, the audit log,
// and a password that ends the other sessions.
"use strict";
const fs = require("fs");
const { signedIn, signIn } = require("./steps_begin.js").help;
const { password } = require("./steps_life.js").help;
const { number, records } = require("./steps_work.js").help;
const { until, run } = require("./lab.js");

const steps = {
  async content({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go("/settings/content"); await p.view("content-1");
    // The first release follows the one that the version data was compared with (--after), so its number is not always 1.
    const now = async () => { const t = await p.text(); return { version: number(t, /Version ([\d,]+)/) || 0, checks: number(t, /Checks:\s+([\d,]+)/) || 0 }; };
    const before = await now();
    ok(before.version > 0 && before.checks > 0, "the page says which release is in use, and how many checks it has", (await p.text()).slice(0, 600));
    lab.content(2);
    await p.press("Update now");
    await until("the new content", 120, async () => { await p.go("/settings/content", { look: false }); return (await now()).version > before.version; });
    const after = await now();
    ok(after.version === before.version + 1 && after.checks === before.checks + 1, "the next release has one check more", [before, after]);
    await p.look();
    await p.shot("content", { full: true });
    const checks = "/settings/content/checks";
    await p.go(checks); await p.shot("checks", { full: true });
    ok((await p.text()).includes(lab.options.later), "the list has what is new", (await p.text()).slice(0, 900));
    await p.go(checks + "?quality=unread"); await p.view("checks-unread");
    await p.go(checks + "/" + lab.options.later); await p.view("check-new");
  },

  async review({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "r.lindqvist"), CVE = "CVE-2024-6387";
    await p.go("/settings/content/checks?st=wait"); await p.view("reviews");
    await p.click(`main a.row[href$='${CVE}']`);
    await p.shot("review", { full: true });
    await p.press("Approve");
    ok(/questions? ha(?:s|ve) no answer yet/.test(await p.text()), "nothing is approved without answers", (await p.text()).slice(0, 300));
    const asks = await p.tab.$$eval("main .ask-q", (l) => l.map((x) => x.id));
    ok(asks.length > 3, "the reviewer is asked", asks);
    for (const id of asks) await p.tab.check(`#${id} input[value=yes]`, { force: true });
    ok((await p.text(".ctl h2")).startsWith(`${asks.length} of ${asks.length} `), "the page counts the answers at once", await p.text(".ctl h2"));
    // Tried on a machine that is really there.
    await p.tab.selectOption("main [name=machine]", { label: "db-01" });
    await p.press("Read it now");
    ok(/Applies/.test(await p.text("#tried")), "the detection says what it makes of the machine", await p.text("#tried"));
    await p.view("review-tried");
    await p.click("main button[value=approve]");
    ok((await p.text()).includes(`${CVE} is approved`), "it is approved", (await p.text()).slice(0, 300));
    await p.view("review-approved");
    const file = JSON.parse(fs.readFileSync(lab.file("review", `${CVE}.json`)));
    ok(String(file.provenance.reviewed_by) === "R. Lindqvist", "the file has the name of the reviewer", file.provenance);
  },

  async tokens({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "m.okafor");
    await p.go("/settings/api/tokens/new");
    await p.fill({ name: "Data warehouse" });
    await p.press("Make");
    await password(p, state);
    const token = await p.copied(p.tab.locator("main .cmd").first()), example = (await p.tab.locator("main summary:has-text('Try it')").click(), await p.copied(p.tab.locator("main .cmd").nth(1)));
    ok(/^provaset_[a-z0-9]{20,}$/.test(token.trim()), "the token is shown once", token.slice(0, 12));
    await p.view("token-made");
    // The command of the page, as a program would use it.
    fs.copyFileSync(lab.file("console", "data", "tls", "self-signed.crt"), lab.file("console.crt"));
    const call = (more = "") => run("sh", ["-c", example.replace(/^curl /, `curl --silent --noproxy '*' --cacert ${lab.file("console.crt")} ${more} `)], { env: { ...process.env, TOKEN: token.trim() } });
    const said = call();
    let answer = null;
    try { answer = JSON.parse(said.out); } catch { /* the check says it */ }
    ok(answer && Array.isArray(answer.items), "the command under it works", [example, said.all.slice(0, 300)]);
    await p.go("/settings/api");
    ok(!(await p.tab.content()).includes(token.trim()), "the token is not shown again");
    await p.view("tokens");
    await p.tab.locator("main .sure > summary").first().click(); // it says what stops, and asks once more
    await p.press("Take it away");
    ok(call("-o /dev/null -w '%{http_code}'").out === "401", "a revoked token is refused");
  },

  async audit({ person, state, ok, lab }) {
    const p = await signedIn(person, state, "m.okafor");
    await p.go("/settings/audit"); await p.shot("audit-log");
    await p.go("/settings/audit?when=any");
    const n = Number((await p.text("main .foot .count")).match(/of ([\d,]+)/)[1].replace(/,/g, ""));
    const file = await p.download("main .panel-h a:has-text('Export')"), text = fs.readFileSync(file, "utf8");
    ok(Math.abs(records(text) - 1 - n) <= 2, "the file has the entries of the page", [records(text) - 1, n]);
    for (const secret of Object.values(state.passwords)) ok(!text.includes(secret) && !lab.log().includes(secret), "no password is in the audit log or in the log of the console");
    ok(!text.includes("mail-password-1") && !text.includes("BEGIN OPENSSH"), "no secret is in it");
    await p.tab.locator("main .pop > summary").click(); await p.tab.check("main .panel input[name=out][value=denied]");
    await p.press("Show");
    await p.view("audit-refused");
  },

  async "password change"({ person, state, ok, web }) {
    const here = await signedIn(person, state, "l.costa");
    const there = await web.person("l.costa", { fresh: true, aside: true });
    await signIn(there, state);
    await there.go("/account");
    ok(/This one/.test(await there.text()) && await there.tab.locator("main input[name=session]").count() === 1, "both sessions are shown");
    await there.view("account-two-sessions");
    const next = "a lighthouse keeps its own hours";
    await here.go("/account/password");
    await here.fill({ old: state.passwords["l.costa"], new: next, rep: next });
    await here.press("Change");
    state.passwords["l.costa"] = next;
    await here.view("password-changed");
    ok(/password is changed|was changed|has changed/i.test(await here.text()), "the password is changed", (await here.text()).slice(0, 300));
    await there.go("/vulnerabilities?more=attacked", { look: false });
    ok(there.tab.url().includes("/login"), "the other session has ended", there.tab.url());
    await there.view("session-ended");
    await there.close();
    await here.go("/vulnerabilities");
    ok(here.answer.status() === 200 && here.tab.url().endsWith("/vulnerabilities"), "this one goes on");
  },
};

module.exports = steps;
