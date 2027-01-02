// The first day: the first start, one-time codes, a user of each role, teams,
// and where messages go.
"use strict";
const { execFileSync } = require("child_process");
const crypto = require("crypto"), fs = require("fs"), tls = require("tls");
const { readCode, totp } = require("./web.js");
const { NAME, MAIL, CHAT, MAIL_PORT, HOOK_PORT, until, sleep } = require("./lab.js");

const PASSWORD = { "m.okafor": "copper lantern quietly 41", "j.hale": "a kettle on the north shore", "r.lindqvist": "seven grey herons at noon", "l.costa": "paper boats in the harbour", "t.nakamura": "the tram stops at the mill", "e.sorensen": "a ledger with green corners" };
const HOOK_KEY = "shared-secret-of-the-chat-1";

/* The certificate that the console shows to somebody who connects. */
const certificate = (port) => new Promise((ok, no) => {
  const s = tls.connect({ host: "127.0.0.1", port, servername: "localhost", rejectUnauthorized: false }, () => { const c = s.getPeerX509Certificate(); s.end(); ok(c); }).on("error", no);
});

/* The next code that was not used yet: one code works once. */
async function code(state, name) {
  const last = state.used?.[name];
  for (;;) {
    const c = totp(state.codes[name]);
    if (c !== last) { state.used = { ...state.used, [name]: c }; return c; }
    await sleep(1000);
  }
}

/* Signs somebody in, the way the person does it. */
async function signIn(p, state) {
  await p.go("/login");
  await p.fill({ name: p.name, pw: state.passwords[p.name] });
  await p.click("main button[type=submit]");
  if (state.codes?.[p.name]) { await p.fill({ otp: await code(state, p.name) }); await p.press("Go on"); }
}

/* The page of somebody who is signed in, again when the session is over. */
async function signedIn(person, state, name, options) {
  const p = await person(name, options);
  if (p.tab.url() === "about:blank") { await p.go("/account", { look: false }); if (p.tab.url().includes("/login")) await signIn(p, state); }
  return p;
}

const steps = {
  async start({ lab, web, state, ok, trust }) {
    // A browser that does not know the certificate warns.
    const blank = await web.browser.newContext(), first = await blank.newPage();
    const refused = await first.goto(lab.base).then(() => "", (e) => e.message);
    ok(/ERR_CERT_AUTHORITY_INVALID/.test(refused), "the browser warns before it knows the certificate", refused);
    const cert = await certificate(new URL(lab.base).port);
    ok(cert.fingerprint256 === lab.fingerprint(), "the fingerprint in the log is that of the certificate", [cert.fingerprint256, lab.fingerprint()]);
    ok(cert.checkHost("localhost") === "localhost", "the certificate is for this name", cert.subjectAltName);
    await trust(crypto.createHash("sha256").update(cert.publicKey.export({ type: "spki", format: "der" })).digest("base64"));

    const p = await web.person("m.okafor");
    await p.go("/");
    ok(p.tab.url() === lab.base + "/setup", "a console without a user leads to the first page", p.tab.url());
    ok(p.answer.headers()["content-security-policy"]?.includes("default-src 'none'"), "the policy of the page is there", p.answer.headers()["content-security-policy"]);
    await p.view("setup");
    // The lab has no start script of its own, and the one of this computer is not touched. The
    // other command that the page shows, typed on the server.
    const fold = p.tab.locator("details", { hasText: "Started without the script?" });
    await fold.locator("summary").click();
    const command = await p.copied(fold.locator(".cmd"));
    const shown = execFileSync("sh", ["-c", command.replace("provaset-console", `${NAME}-console`)], { encoding: "utf8" });
    ok(shown.includes(lab.token()), "the command of the page shows the token", [command, shown]);
    const who = { dn: "M. Okafor", name: "m.okafor", pw: PASSWORD["m.okafor"], pw2: PASSWORD["m.okafor"] };
    await p.fill({ token: "guessed", ...who, pw2: "another one entirely" });
    await p.press("Go on");
    ok(p.answer.status() === 400, "a wrong form is refused", p.answer.status());
    await p.view("setup-refused");
    await sleep(1500);
    await p.fill({ token: lab.token(), ...who });
    await p.press("Go on");
    ok(/^One-time code/m.test(await p.text()) && p.tab.url().includes("/account/totp"), "the first admin is signed in, and is offered the code at once", (await p.text()).slice(0, 200));
    await p.view("first-code");
    await p.follow("Later");
    await p.view("overview-none");
    state.passwords = { "m.okafor": PASSWORD["m.okafor"] };
    await p.go("/setup", { look: false, gone: true });
    ok(p.answer.status() === 404, "the first page is gone for good", p.answer.status());
    for (const at of ["/findings", "/fixes", "/machines", "/access", "/scans", "/schedules", "/reports", "/detections", "/exceptions", "/credentials", "/settings/users", "/settings/tokens", "/settings/notifications", "/settings/content", "/settings/due-dates", "/settings/audit", "/discovery", "/review", "/host-keys", "/search?q=nginx", "/account", "/account/appearance", "/tasks", "/tasks/new", "/for-me", "/activity", "/logs", "/own-reports", "/cve?q=CVE-2024-6387", "/reports/builder", "/reports/basket", "/detections/quality", "/settings", "/settings/teams", "/settings/walls", "/settings/appearance", "/settings/attacks", "/settings/about", "/settings/log", "/?view=management", "/?view=security", "/?view=work", "/?view=audit", "/stop"]) {
      await p.go(at);
      await p.view("none" + at.replace(/\W+/g, "-"));
    }
  },

  async code({ person, state, ok, lab }) {
    const p = await signedIn(person, state, "m.okafor");
    await p.go("/account/totp");
    await p.press("Set it up");
    // A phone sees the picture and nothing else.
    const uri = readCode(await p.tab.locator("main svg.qr").screenshot({ scale: "device" }));
    ok(/^otpauth:\/\/totp\//.test(uri) && uri.includes("m.okafor"), "the QR code has the key for the app", uri.replace(/secret=\w+/, "secret=..."));
    await p.shot("one-time-code");
    await p.fill({ otp: "000000" });
    await p.press("Go on");
    ok(p.answer.status() === 400, "a wrong code does not switch it on", p.answer.status());
    state.codes = { "m.okafor": readCode(await p.tab.locator("main svg.qr").screenshot({ scale: "device" })) };
    ok(state.codes["m.okafor"] === uri, "a wrong code keeps the same key");
    await p.fill({ otp: await code(state, "m.okafor") });
    await p.press("Go on");
    const recovery = await p.tab.locator("main input[name=shown]").evaluateAll((l) => l.map((i) => i.value));
    ok(recovery.length === 10, "ten recovery codes", recovery.length);
    const file = await p.download("main button:has-text('Save as a file')");
    ok(recovery.every((c) => fs.readFileSync(file, "utf8").includes(c)), "the file has all of them");
    await p.view("recovery-codes");
    await p.tab.check("main .ck input");
    await p.press("Go on");
    ok((await p.text()).includes("On, 10 recovery codes left"), "the code is on", (await p.text()).slice(0, 900));

    // Signs out and in again, with the phone, and then without it.
    const out = async () => { await p.go("/account"); await p.click("main .acts button:has-text('Sign out')"); };
    await out();
    await p.view("signed-out");
    await signIn(p, state);
    ok(p.tab.url() === lab.base + "/", "signed in with password and code", p.tab.url());
    await out();
    await p.go("/login");
    await p.fill({ name: p.name, pw: state.passwords[p.name] });
    await p.click("main button[type=submit]");
    await p.view("login-code");
    await p.follow("Use a recovery code");
    await p.view("login-recovery");
    await p.fill({ rec: recovery[0] });
    await p.press("Go on");
    ok(p.tab.url() === lab.base + "/", "signed in with a recovery code", p.tab.url());
    await p.go("/account");
    ok((await p.text()).includes("On, 9 recovery codes left"), "the used one is gone");
    await p.view("account");
  },

  async people({ person, state, ok }) {
    const admin = await signedIn(person, state, "m.okafor");
    const first = {};
    for (const [name, shown, role] of [["j.hale", "J. Hale", "operator"], ["r.lindqvist", "R. Lindqvist", "reviewer"], ["l.costa", "L. Costa", "viewer"], ["t.nakamura", "T. Nakamura", "contributor"], ["e.sorensen", "E. Sorensen", "auditor"]]) {
      await admin.go("/settings/users");
      await admin.follow("Add a person");
      await admin.fill({ name, dn: shown });
      await admin.tab.check(`main input[name=role][value=${role}]`);
      await admin.press("Add");
      first[name] = await admin.copied(admin.tab.locator("main .cmd").first());
      if (role === "operator") await admin.view("user-made");
    }
    await admin.go("/settings/users");
    await admin.view("users");
    // A team has the machines of the owner with its name, and somebody who works on them.
    await admin.follow("Add a team");
    await admin.view("team-new");
    await admin.fill({ tname: "Web team", towner: "Web team" });
    await admin.tab.locator("main label:has-text('T. Nakamura') input[type=checkbox]").check();
    await admin.press("Add");
    await admin.view("team");
    await admin.go("/settings/users"); await admin.view("teams");
    ok(/Web team[\s\S]*T\. Nakamura|Web team[\s\S]*1/.test(await admin.text()), "the team has its member", (await admin.text()).slice(0, 400));
    for (const name of Object.keys(first)) {
      const p = await person(name);
      state.passwords[name] = first[name];
      await signIn(p, state);
      ok((await p.text()).includes("Choose your own password"), `${name} has to choose a password`, (await p.text()).slice(0, 200));
      if (name === "j.hale") {
        await p.go("/machines", { look: false });
        ok(p.tab.url().endsWith("/account") || (await p.text()).includes("Choose your own password"), "and gets nowhere before that", p.tab.url());
        await p.view("password-first");
      }
      await p.fill({ new: PASSWORD[name], rep: PASSWORD[name] });
      await p.press("Go on");
      state.passwords[name] = PASSWORD[name];
      await p.go("/");
      ok(p.answer.status() === 200, `${name} is in`, p.tab.url());
    }
    // What the pages offer to each, and what the server says to the others.
    const viewer = await person("l.costa"), operator = await person("j.hale"), reviewer = await person("r.lindqvist"), contributor = await person("t.nakamura"), auditor = await person("e.sorensen");
    for (const [p, at, want] of [[contributor, "/tasks", 200], [contributor, "/tasks/new", 403], [contributor, "/machines/new", 403], [contributor, "/scans/new", 403], [contributor, "/stop", 403], [contributor, "/settings/audit", 403], [contributor, "/settings/users", 403],
      [auditor, "/settings/audit", 200], [auditor, "/activity", 200], [auditor, "/tasks/new", 403], [auditor, "/settings/users", 403], [auditor, "/stop", 403], [viewer, "/stop", 403], [viewer, "/settings/audit", 403], [viewer, "/reports/builder", 403], [viewer, "/tasks/new", 403], [operator, "/stop", 200], [operator, "/tasks/new", 200], [operator, "/settings/walls", 403], [reviewer, "/stop", 403],
      [viewer, "/settings/users", 403], [viewer, "/machines/new", 403], [viewer, "/reports/new", 403], [viewer, "/review", 403], [operator, "/settings/users", 403], [operator, "/settings/audit", 403], [operator, "/machines/new", 200], [reviewer, "/review", 200], [reviewer, "/machines/new", 403], [admin, "/settings/audit", 200]]) {
      await p.go(at);
      ok(p.answer.status() === want, `${p.name} at ${at}: ${want}`, p.answer.status());
    }
    await viewer.go("/settings/users"); await viewer.view("forbidden");
    await viewer.go("/machines"); await viewer.view("viewer-machines-none");
  },

  async messages({ person, state, ok, lab }) {
    const p = await signedIn(person, state, "m.okafor");
    await p.go("/settings/notifications");
    await p.go("/settings/notifications/new?kind=webhook");
    await p.view("webhook-new");
    await p.fill({ name: "Operations chat", url: `https://${CHAT}:${HOOK_PORT}/hooks/provaset`, sec: HOOK_KEY });
    for (const box of await p.tab.locator("main input[type=radio][value=now], main select[name^=event-]").all()) {
      const kind = await box.evaluate((e) => e.tagName);
      if (kind === "SELECT") await box.selectOption("now"); else await box.check();
    }
    await p.press("Add");
    state.hook = new URL(p.tab.url()).pathname;
    await p.press("Send a test");
    await until("the test message", 30, () => lab.hooks.length > 0);
    const h = lab.hooks.at(-1);
    state.hookHeaders = h.headers;
    await p.go(state.hook);
    ok((await p.text()).includes("Delivered"), "the page says that it arrived", (await p.text()).slice(0, 600));
    await p.view("webhook");
    // The check that the page describes.
    const name = Object.keys(h.headers).find((k) => /signature/.test(k)), time = Object.keys(h.headers).find((k) => /timestamp|time/.test(k));
    const want = crypto.createHmac("sha256", HOOK_KEY).update(`${h.headers[time]}.${h.body}`).digest("hex");
    ok(name && time && h.headers[name].includes(want), "the signature is the one that the page describes", h.headers);

    await p.go("/settings/notifications/new?kind=smtp");
    await p.fill({ name: "Mail to operations", srv: MAIL, port: String(MAIL_PORT), from: "provaset@example.com", to: "operations@example.com", usr: "provaset", pw: "mail-password-1" });
    await p.press("Add");
    state.mail = new URL(p.tab.url()).pathname;
    await p.press("Send a test");
    await until("the test mail", 30, () => lab.mails.length > 0);
    await p.go(state.mail);
    ok((await p.text()).includes("Delivered"), "the page says that the mail arrived", (await p.text()).slice(0, 600));
    ok(/^Subject: /m.test(lab.mails.at(-1).text), "the mail has a subject", lab.mails.at(-1).text.slice(0, 500));
    fs.writeFileSync(lab.file("test-mail.txt"), lab.mails.at(-1).text);
    await p.view("mail");
    await p.go("/settings/notifications"); await p.view("notifications");
    // What concerns the team goes to the chat.
    await p.go("/settings/users");
    await p.follow("Web team");
    await p.tab.locator("main #tdest").selectOption({ label: "Operations chat" });
    await p.press("Save");
    ok(/Operations chat/.test(await p.text()), "the team has an address", (await p.text()).slice(0, 400));
  },
};

module.exports = steps;
Object.defineProperty(module.exports, "help", { enumerable: false, value: { signIn, signedIn, code, HOOK_KEY } });
