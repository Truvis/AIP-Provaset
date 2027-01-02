// The console of an older version becomes this one, on a data directory that
// people have worked with. README.md says how the lab of the older version is
// made. Nothing here belongs to a run of all steps.
"use strict";
const fs = require("fs"), path = require("path");
const { signedIn, signIn } = require("./steps_begin.js").help;
const { offered } = require("./steps_office.js").help;
const { last } = require("./steps_machine.js").help;
const { api } = require("./steps_life.js").help;
const { number, toFix } = require("./steps_work.js").help;
const { NAME, crypto, docker, run, until } = require("./lab.js");

const PEOPLE = [["m.okafor", "admin"], ["j.hale", "operator"], ["r.lindqvist", "reviewer"], ["l.costa", "viewer"]];
const sha = (data) => crypto.createHash("sha256").update(data).digest("hex");

/* Everything that the older version answers through its API, all pages of it. */
async function everything(p) {
  const all = async (at) => {
    const items = [];
    for (let next = ""; ;) {
      const a = await p.file(at + (at.includes("?") ? "&" : "?") + "limit=200" + (next ? "&cursor=" + encodeURIComponent(next) : ""));
      if (a.status !== 200) throw new Error(`${at}: ${a.status} ${a.data.toString().slice(0, 300)}`);
      const page = JSON.parse(a.data.toString());
      items.push(...(page.items || page));
      if (!(next = page.next)) return items;
    }
  };
  const one = async (at) => { const a = await p.file(at); return a.status === 200 ? JSON.parse(a.data.toString()) : { status: a.status }; };
  const out = { counts: {}, files: {} };
  for (const state of ["open", "resolved", "accepted_risk", "false_positive"]) out.counts[state] = (await one(`/api/v1/findings/counts?state=${state}`)).total;
  for (const name of ["machines", "exceptions", "scans", "reports", "schedules", "credentials", "report-templates", "report-plans", "content/versions"]) out[name] = await all("/api/v1/" + name);
  out.findings = await all("/api/v1/findings?state=open&verdict=exposed");
  out.closed = await all("/api/v1/findings?state=resolved");
  out.targets = await one("/api/v1/targets");
  for (const r of out.reports) for (const f of r.files || []) { const a = await p.file(`/api/v1/reports/${r.id}/files/${f.format}`); out.files[`${r.id}/${f.format}`] = [a.status, sha(a.data)]; }
  return out;
}

/* What the older answer has and the new one says in another way. A new field is
   no difference. */
function differences(old, now, at = "", out = []) {
  if (Array.isArray(old) && Array.isArray(now)) {
    if (old.length !== now.length) out.push(`${at}: ${old.length} before, ${now.length} now`);
    const by = (x) => x && (x.id ?? x.version);
    for (const x of old) if (by(x) !== undefined) { const y = now.find((z) => by(z) === by(x)); if (y) differences(x, y, `${at}/${by(x)}`, out); else out.push(`${at}/${by(x)} is gone`); }
    if (old.length && by(old[0]) === undefined && old.length === now.length) old.forEach((x, i) => differences(x, now[i], `${at}/${i}`, out));
  } else if (old && now && typeof old === "object" && typeof now === "object") for (const k of Object.keys(old)) differences(old[k], now[k], `${at}.${k}`, out);
  else if (JSON.stringify(old) !== JSON.stringify(now)) out.push(`${at}: ${JSON.stringify(old)?.slice(0, 80)} is ${JSON.stringify(now)?.slice(0, 80)}`);
  return out;
}

/* The steps, in their order. "upgrade" is the only name that a person needs. */
const parts = {
  async before({ lab, person, state, ok }) {
    const p = await person("j.hale");
    await p.go("/", { look: false });
    if (p.tab.url().includes("/login")) await signIn(p, state);
    state.before = await everything(p);
    // The addresses that people have in their bookmarks and their mails.
    const kinds = new Map(), all = [];
    for (const at of (await offered(p)).known) { if (/[?&]cursor=/.test(at)) continue; const kind = at.replace(/[a-z2-7]{26}/g, "ID").replace(/CVE-\d+-\d+/g, "CVE"), n = kinds.get(kind) || 0; if (n < 2) { kinds.set(kind, n + 1); all.push(at); } }
    state.before.addresses = all;
    ok(all.length > 100, "it has its addresses", all.length);
    ok(state.before.machines.length > 0 && state.before.counts.open > 0, "the older console has machines and findings", state.before.counts);
    fs.writeFileSync(lab.file("before.json"), JSON.stringify(state.before, null, 1));
    delete state.before;
  },

  async change({ lab, ok }) {
    docker("stop", "-t", "40", `${NAME}-console`);
    const data = lab.file("console", "data"), kept = lab.file("data-before");
    if (!fs.existsSync(kept)) run("cp", ["-a", data, kept]);
    // What a person does: another image in the same files. The configuration stays.
    fs.writeFileSync(lab.file("compose.env"), fs.readFileSync(lab.file("compose.env"), "utf8").replace(/^PROVASET_IMAGE=.*$/m, `PROVASET_IMAGE=${lab.options.image}`));
    const compose = fs.readFileSync(lab.file("compose.lab.yml"), "utf8").replace(/\n.*target: \/usr\/local\/bin\/provaset, .*$/m, "");
    fs.writeFileSync(lab.file("compose.lab.yml"), lab.options.binary ? compose.replace(/(target: \/review\})/, `$1\n      - {type: bind, source: "${path.resolve(lab.options.binary)}", target: /usr/local/bin/provaset, read_only: true}`) : compose);
    fs.rmSync(lab.file("provaset"), { force: true }); // the program that signs the content is the new one too
    const begin = Date.now();
    await lab.start();
    const log = lab.log();
    ok(/the database was brought to this version/.test(log), "the log says that the database was changed", log.split("\n").filter((l) => !/msg=request/.test(l)).slice(-12));
    ok(!/level=ERROR/.test(log), "and has no error", log.split("\n").filter((l) => /level=ERROR/.test(l)).slice(0, 5));
    console.log(`  ready after ${((Date.now() - begin) / 1000).toFixed(1)} s`);
  },

  async after({ lab, person, state, ok }) {
    const p = await person("j.hale"), before = JSON.parse(fs.readFileSync(lab.file("before.json")));
    await p.go("/");
    ok(!p.tab.url().includes("/login"), "whoever was signed in still is", p.tab.url());
    if (p.tab.url().includes("/login")) await signIn(p, state);
    await p.view("upgraded-start");
    const now = await everything(p);
    fs.writeFileSync(lab.file("after.json"), JSON.stringify(now, null, 1));
    const lost = [];
    for (const at of before.addresses) { const a = await p.file(at); if (a.status !== 200) lost.push(`${a.status} ${at}`); }
    ok(!lost.length, `the ${before.addresses.length} addresses of before still open`, [lost.length, ...lost.slice(0, 10)]);
    for (const name of Object.keys(now)) { const d = differences(before[name], now[name], name); ok(!d.length, `the same as before: ${name}`, [d.length, ...d.slice(0, 8)]); }
    // What the older version could not know is not made up. Its addresses lead to the new pages.
    const exposed = now.findings[0], machine = exposed.machine, cve = exposed.detection_id, here = () => new URL(p.tab.url()).pathname;
    await p.go("/findings/" + exposed.id); await p.view("upgraded-vulnerability");
    ok(here().startsWith("/vulnerabilities/") && (await p.text()).includes(machine.name), "an old finding leads to its vulnerability", [here(), (await p.text()).slice(0, 900)]);
    await p.go(`/machines/${machine.id}/why?cve=${cve}`); await p.view("upgraded-cve");
    ok(here() === "/cve/" + cve && (await p.text()).includes(machine.name), "the page that said why leads to the page of the CVE", here());
    ok(await p.tab.locator("main .say-not").count() > 0, "about attacks it says that nobody has looked", (await p.text()).slice(0, 900));
    await p.go("/machines/" + machine.id); await p.view("upgraded-machine");
    await p.go(`/machines/${machine.id}/history`); await p.view("upgraded-history");
    ok(/First scan/.test(await p.text()), "its history begins with the first scan of then", (await p.text()).slice(0, 900));
    for (const at of ["/vulnerabilities", "/machines", "/scans", "/scans/" + now.scans[0].id, "/exceptions", "/reports", "/schedules", "/logs", "/detections", "/findings/closed", "/fixes", "/settings/content"]) { await p.go(at); await p.view("upgraded" + at.replace(/[a-z2-7]{26}/, "one").replace(/\W+/g, "-")); }
    for (const e of now.exceptions) await p.go("/exceptions/" + e.id);
    for (const r of now.reports) await p.go("/reports/" + r.id);
  },

  /* The four roles of the older version, with every link that they are offered. */
  async everybody({ person, state, ok }) {
    for (const [name, role] of PEOPLE) {
      const p = await signedIn(person, state, name), { n, wrong } = await offered(p);
      ok(!wrong.length && n > 40, `the ${role} is offered ${n} addresses, and all of them open`, wrong.slice(0, 12));
    }
  },

  /* The keys, the accounts and the host keys of before are enough for a scan. */
  async scan({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale"), before = JSON.parse(fs.readFileSync(lab.file("before.json")));
    for (const m of docker("ps", "-aq", "--filter", `name=^/${NAME}-`, "--filter", "status=exited").split("\n").filter(Boolean)) if (docker("inspect", "-f", "{{.Name}}", m) !== `/${NAME}-console`) docker("start", m);
    await scanAll(p); await p.view("upgraded-scan");
    const checked = before.machines.filter((m) => m.last_good_scan_at && m.enabled !== false).length;
    ok((await p.text("main .head")).includes(`${checked} of `), "the machines of before were scanned", [checked, await p.text("main .head")]);
    const open = async (more = "") => (await api(p, "/api/v1/findings/counts?state=open" + more)).total, now = { open: await open(), exposed: await open("&verdict=exposed") };
    ok(now.open === before.counts.open && now.exposed === before.findings.length, "the same content finds the same", [now, before.counts, before.findings.length]);
    const f = before.findings[0];
    await p.go("/cve/" + f.detection_id); await p.view("upgraded-cve-scanned");
    ok(/\bYes\b/.test(await p.tab.locator(`main tr:has-text("${f.machine.name}")`).first().innerText()), "the page says that it applies there, as before", await p.tab.locator(`main tr:has-text("${f.machine.name}")`).first().innerText());
    const log = (await api(p, "/api/v1/logs?last=true&machine=" + f.machine.id)).items[0];
    await p.go(`/scans/${log.scan_id}/machines/${log.position}/log`); await p.view("upgraded-log");
    ok(await p.tab.locator("main .log h2").count() > 2, "and the scan has left a log", (await p.text()).slice(0, 700));
  },

  /* Newer content, with the lists about attacks that the older version did not have. */
  async lists({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale"), version = async () => { await p.go("/settings/content", { look: false }); return number(await p.text("main"), /Version ([\d,]+)/); }, before = await version();
    for (let n = 1, made = 0; made <= before; n++) { lab.content(n, "release-new"); made = JSON.parse(fs.readFileSync(lab.file("release-new", "index.json"))).content_version; } // a release of its own, and the number has to grow
    await p.press("Update now");
    await until("the new content", 180, async () => await version() > before);
    await p.look(); await p.view("upgraded-content");
    const all = (await api(p, "/api/v1/findings/counts?state=open")).total;
    await scanAll(p); await p.view("upgraded-scan-new-content");
    await p.go("/"); await p.view("upgraded-dashboard");
    await p.go("/vulnerabilities"); await p.view("upgraded-vulnerabilities");
    const row = p.tab.locator("main .t-v tbody tr");
    ok(await row.count() > 0 && await toFix(p) > 0, "the list says what there is to fix", await toFix(p));
    await p.go("/vulnerabilities"); await p.tab.locator("main .t-v a.row").first().click(); await p.tab.waitForLoadState(); await p.view("upgraded-vulnerability-new-content");
    ok((await api(p, "/api/v1/findings/counts?state=open")).total >= all, "no finding of before is gone", all);
    await p.go("/cve/" + JSON.parse(fs.readFileSync(lab.file("before.json"))).findings[0].detection_id); await p.view("upgraded-cve-new-content");
    ok(!await p.tab.locator("main .say-not").count(), "now the page knows whether attackers use it", await p.text("main .vh"));
  },
};

/* One scan of everything, to its end. */
async function scanAll(p) {
  await p.go("/scans/new"); await p.press("Start the scan");
  const at = "/scans/" + last(p.tab.url());
  await until("the end of the scan", 400, async () => { await p.go(at, { look: false }); return !await p.tab.locator("main [data-follow]").count(); });
  await p.go(at);
  return at;
}

const steps = {
  async upgrade(all) {
    const only = (process.env.PROVASET_LAB_PARTS || Object.keys(parts).join(" ")).split(" ");
    for (const name of only) { console.log(`  ${name}`); await parts[name](all); }
  },
};

module.exports = steps;
