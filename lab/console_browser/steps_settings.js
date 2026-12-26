// Settings: newer content, the review of a detection, tokens, the audit log,
// and a password that ends the other sessions.
"use strict";
const fs = require("fs");
const { signedIn, signIn } = require("./steps_begin.js").help;
const { password } = require("./steps_life.js").help;
const { records, shown } = require("./steps_work.js").help;
const { until, run } = require("./lab.js");

const steps = {
  async content({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale");
    await p.go("/settings/content"); await p.view("content-1");
    ok(/\b6 loaded, none skipped/.test(await p.text()), "release 1 has six detections", (await p.text()).slice(0, 600));
    lab.content(2);
    await p.press("Get new content now");
    await until("the new content", 120, async () => { await p.go("/settings/content", { look: false }); return /\b7 loaded, none skipped/.test(await p.text()); });
    await p.look();
    await p.shot("content", { full: true });
    ok((await p.text()).includes(lab.options.later), "the page names what is new", (await p.text()).slice(0, 900));
    await p.go("/detections"); await p.shot("coverage");
    await p.go("/detections?q="); await p.view("detections-list");
    await p.go("/detections/quality"); await p.view("detections-quality");
    await p.go("/detections/" + lab.options.later); await p.view("detection-new");
  },

  async review({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "r.lindqvist"), CVE = "CVE-2024-6387";
    await p.go("/review"); await p.view("reviews");
    await p.click(`main tbody th.n a:has-text('${CVE}')`);
    await p.shot("review", { full: true });
    await p.press("Approve");
    ok(/questions? ha(?:s|ve) no answer yet/.test(await p.text()), "nothing is approved without answers", (await p.text()).slice(0, 300));
    const asks = await p.tab.$$eval("main .qa", (l) => l.map((x) => x.id));
    ok(asks.length > 3, "the reviewer is asked", asks);
    for (const id of asks) await p.tab.check(`#${id} input[value=yes]`);
    ok((await p.text("[data-answers] h2")).startsWith(`${asks.length} of ${asks.length} `), "the page counts the answers at once", await p.text("[data-answers] h2"));
    // Tried on a machine that is really there.
    await p.tab.selectOption("main [name=machine]", { label: "db-01" });
    await p.press("Read it now and evaluate");
    ok(/Exposed/.test(await p.text("#tried")), "the detection says what it makes of the machine", await p.text("#tried"));
    await p.view("review-tried");
    await p.click("main button[value=approve]");
    ok((await p.text()).includes(`${CVE} is approved.`), "it is approved", (await p.text()).slice(0, 300));
    await p.view("review-approved");
    const file = JSON.parse(fs.readFileSync(lab.file("review", `${CVE}.json`)));
    ok(String(file.provenance.reviewed_by) === "R. Lindqvist", "the file has the name of the reviewer", file.provenance);
  },

  async tokens({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "m.okafor");
    await p.go("/settings/tokens");
    await p.fill({ name: "Data warehouse" });
    await p.press("Make the token");
    await password(p, state);
    const token = await p.copied(p.tab.locator("main .cmd").first()), example = await p.copied(p.tab.locator("main .cmd").nth(1));
    ok(/^provaset_[a-z0-9]{20,}$/.test(token.trim()), "the token is shown once", token.slice(0, 12));
    await p.view("token-made");
    // The command of the page, as a program would use it.
    fs.copyFileSync(lab.file("console", "data", "tls", "self-signed.crt"), lab.file("console.crt"));
    const call = (more = "") => run("sh", ["-c", example.replace(/^curl /, `curl --silent --noproxy '*' --cacert ${lab.file("console.crt")} ${more} `)], { env: { ...process.env, TOKEN: token.trim() } });
    const said = call();
    let answer = null;
    try { answer = JSON.parse(said.out); } catch { /* the check says it */ }
    ok(answer && Array.isArray(answer.items), "the command under it works", [example, said.all.slice(0, 300)]);
    await p.go("/settings/tokens");
    ok(!(await p.tab.content()).includes(token.trim()), "the token is not shown again");
    await p.view("tokens");
    await p.press("Revoke");
    ok(call("-o /dev/null -w '%{http_code}'").out === "401", "a revoked token is refused");
  },

  async audit({ person, state, ok, lab }) {
    const p = await signedIn(person, state, "m.okafor");
    await p.go("/settings/audit"); await p.shot("audit-log");
    await p.go("/settings/audit?when=any");
    const n = await shown(p);
    await p.tab.locator("main summary:has-text('Export')").click();
    const file = await p.download("main .menu a:text-is('CSV')"), text = fs.readFileSync(file, "utf8");
    ok(Math.abs(records(text) - 1 - n) <= 2, "the file has the entries of the page", [records(text) - 1, n]);
    for (const secret of Object.values(state.passwords)) ok(!text.includes(secret) && !lab.log().includes(secret), "no password is in the audit log or in the log of the console");
    ok(!text.includes("mail-password-1") && !text.includes("BEGIN OPENSSH"), "no secret is in it");
    await p.tab.selectOption("main [name=out]", { label: "Refused" });
    await p.press("Apply");
    await p.view("audit-refused");
  },

  async "password change"({ person, state, ok, web }) {
    const here = await signedIn(person, state, "l.costa");
    const there = await web.person("l.costa", { fresh: true, aside: true });
    await signIn(there, state);
    await there.go("/account");
    ok(/2|this one/.test(await there.text()), "both sessions are shown");
    await there.view("account-two-sessions");
    const next = "a lighthouse keeps its own hours";
    await here.go("/account");
    await here.fill({ old: state.passwords["l.costa"], new: next, rep: next });
    await here.press("Change the password");
    state.passwords["l.costa"] = next;
    await here.view("password-changed");
    ok(/password is changed|was changed|has changed/i.test(await here.text()), "the password is changed", (await here.text()).slice(0, 300));
    await there.go("/findings?kev=true", { look: false });
    ok(there.tab.url().includes("/login"), "the other session has ended", there.tab.url());
    await there.view("session-ended");
    await there.close();
    await here.go("/findings");
    ok(here.answer.status() === 200 && here.tab.url().endsWith("/findings"), "this one goes on");
  },
};

module.exports = steps;
