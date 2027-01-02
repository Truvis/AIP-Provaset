// The look, the screen on a wall, the stop of everything, and what each role is
// offered: with the machines, findings and people of the steps before.
"use strict";
const { signedIn } = require("./steps_begin.js").help;
const { last } = require("./steps_machine.js").help;
const { password } = require("./steps_life.js").help;
const { shown, total } = require("./steps_work.js").help;
const { NAME, docker, run, sleep, until } = require("./lab.js");

const LOOKS = ["harbour", "cobalt", "spruce", "mulberry", "kiln", "graphite", "contrast"];
const LEAVE = /^\/(?:logout|scripts?|static|asset|a)\b|\/files\/|\/export|\/bundle\/file|^\/reports\/selection/;

/* The connections that machines have to their SSH server now. */
const contacts = (machines) => machines.reduce((n, m) => n + Number(run("docker", ["exec", m, "sh", "-c", "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk '$2 ~ /:0016$/ && $4 == \"01\"' | wc -l"]).out.trim() || 0), 0);

/* Follows the links from the start, two addresses of each kind and not every
   machine and every sorting. What does not open is wrong. */
async function offered(p) {
  const kinds = new Map(), queue = [["/", "the address bar"]], known = new Set(["/"]), wrong = [];
  let n = 0;
  while (queue.length) {
    const [at, from] = queue.shift(), a = await p.file(at); n++;
    if (a.status !== 200) { wrong.push(`${a.status} ${at} from ${from}`); continue; }
    if (a.name) continue;
    const links = await p.tab.evaluate((html) => [...new DOMParser().parseFromString(html, "text/html").querySelectorAll("a[href]")].map((x) => x.getAttribute("href")), a.data.toString("utf8"));
    for (const link of links) {
      const to = link.split("#")[0];
      if (!to.startsWith("/") || LEAVE.test(to) || known.has(to)) continue;
      known.add(to);
      const kind = to.replace(/[a-z2-7]{26}/g, "ID").replace(/CVE-\d+-\d+/g, "CVE").replace(/=[^&]*/g, "="), have = kinds.get(kind) || 0;
      if (have < 2 && kinds.size < 700) { kinds.set(kind, have + 1); queue.push([to, at]); }
    }
  }
  return { n, wrong, known: [...known] };
}

const steps = {
  /* Every look in light and dark, with the rules of the pages: contrast, cut text,
     size of targets. The choice is one form, and it holds on every page. */
  async looks({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale"), seen = new Set();
    const pages = ["/?view=security", "/?view=management", "/findings?group=none", "/findings/" + state.accepted, "/machines/" + state.web, "/cve/CVE-2024-6387", "/tasks", "/activity", "/reports/new", "/scans/" + state.scanAll];
    await p.go("/account/appearance");
    const offered = await p.tab.locator("main input[name=palette]").evaluateAll((l) => l.map((x) => x.value));
    ok(LOOKS.every((x) => offered.includes(x)), "every look is offered", offered);
    for (const look of LOOKS) for (const mode of ["light", "dark"]) {
      await p.go("/account/appearance", { look: false });
      await p.tab.check(`main input[name=palette][value=${look}]`);
      await p.tab.locator(`main input[name=mode][value=${mode}]`).check({ force: true });
      const now = await p.tab.evaluate(() => [document.documentElement.dataset.palette, document.documentElement.dataset.theme]);
      ok(now[0] === look && now[1] === mode, `${look}, ${mode}: the page shows it before it is saved`, now);
      await p.press("Save");
      for (const at of pages) await p.go(at);
      const got = await p.tab.evaluate(() => { const s = (e) => getComputedStyle(e); return [document.documentElement.dataset.palette, document.documentElement.dataset.theme, s(document.body).backgroundColor + s(document.querySelector("main")).backgroundColor + s(document.querySelector("main a")).color]; });
      ok(got[0] === look && got[1] === mode, `${look}, ${mode}: every page has it`, got);
      seen.add(got[2]);
      await p.go("/?view=security"); await p.view(`look-${look}-${mode}`, { full: false });
      if (mode === "dark") { await p.go("/findings/" + state.accepted); await p.view(`look-finding-${look}`, { full: false }); }
    }
    ok(seen.size === 2 * LOOKS.length, "each of them looks different", seen.size);
    // Another browser of the same person has it too, and nobody else.
    await p.go("/account"); await p.press("As everybody has it");
    ok(await p.tab.evaluate(() => document.documentElement.dataset.accent === "blue" && document.documentElement.dataset.theme === "system"), "and it goes back to the one of the organisation");

    // The colour of the organisation, for everybody who has not chosen.
    const admin = await signedIn(person, state, "m.okafor"), viewer = await signedIn(person, state, "l.costa");
    await admin.go("/settings/appearance");
    await admin.fill({ ocol: "#7a1f5c" });
    await admin.press("Show it"); await admin.view("look-organisation");
    await admin.tab.check("main input[name=palette][value=org]", { force: true });
    await admin.press("Save for everybody");
    await viewer.go("/findings?group=none"); await viewer.view("look-organisation-findings", { full: false });
    ok(await viewer.tab.evaluate(() => document.documentElement.dataset.accent) === "org", "everybody has the colour of the organisation");
    await admin.go("/settings/appearance");
    await admin.tab.check("main input[name=palette][value=harbour]", { force: true });
    await admin.press("Save for everybody");
    await viewer.go("/findings?group=none");
    ok(await viewer.tab.evaluate(() => (document.documentElement.dataset.accent) === "blue"), "and loses it again");
  },

  /* A screen in a room: a key of its own that opens one page. */
  async wall({ web, person, state, ok }) {
    const admin = await signedIn(person, state, "m.okafor");
    await admin.go("/settings/api/screens/new");
    await admin.fill({ name: "Operations room" });
    await admin.press("Add");
    await password(admin, state);
    const address = (await admin.copied(admin.tab.locator("main .cmd").first())).trim();
    ok(/^https:\/\/localhost:\d+\/wall\/open\?key=\S{20,}$/.test(address), "the address with the key is shown once", address.slice(0, 50));
    await admin.view("wall-made");
    await admin.go("/settings/api");
    ok(!(await admin.tab.content()).includes(new URL(address).searchParams.get("key")), "and never again");

    const screen = await web.person("a screen", { fresh: true, aside: true });
    await screen.go(address.replace(screen.base, ""));
    ok(new URL(screen.tab.url()).pathname === "/wall" && !screen.tab.url().includes("key="), "the key leaves the address bar", screen.tab.url());
    ok(!await screen.tab.locator("a, form, .side").count(), "the screen has no link and no form");
    await screen.tab.setViewportSize({ width: 1920, height: 1080 });
    await screen.go("/wall"); await screen.view("wall", { full: false });
    const words = await screen.text("main"), operator = await signedIn(person, state, "j.hale");
    await operator.go("/vulnerabilities");
    const there = (await operator.text(".head .sub")).match(/[\d,]+/)[0];
    ok((await screen.text(".strip .sum .v")).trim() === there, "it shows the number of the list", [await screen.text(".strip .sum .v"), there]);
    ok(!/db-01|db-replica-01|mail-gw-01/.test(words), "without the box it names no machine", words.slice(0, 900));
    ok(/\d+ of \d+\s+scanned/.test(words) && /Used in attacks/.test(words), "it says how many machines were scanned", words.slice(0, 900));
    for (const at of ["/", "/findings", "/machines", "/api/v1/findings", "/api/v1/machines", "/account", "/settings/walls", "/reports", "/stop"]) {
      const res = await screen.tab.request.get(screen.base + at, { maxRedirects: 0, ignoreHTTPSErrors: true });
      ok([302, 303, 401].includes(res.status()) && !/web-01|db-01/.test(await res.text()), `the key opens nothing else: ${at}`, res.status());
    }
    await admin.go("/settings/api"); await admin.view("walls");
    ok(/Operations room[\s\S]*(Now|Today)/.test(await admin.text()), "the list says that the screen is on", (await admin.text()).slice(0, 600));
    // A television of 720 lines, and one that stands upright.
    for (const [w, h] of [[1280, 720], [1080, 1920], [3840, 2160]]) { await screen.tab.setViewportSize({ width: w, height: h }); await screen.go("/wall"); await screen.view(`wall-${w}`, { full: false }); ok(await screen.tab.evaluate(() => document.documentElement.scrollWidth <= innerWidth && document.documentElement.scrollHeight <= innerHeight + 1), `it fits ${w} x ${h}`, await screen.tab.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.scrollHeight])); }
    await admin.tab.locator("#screens .sure > summary").first().click(); await admin.click("#screens .sure .btn.bad");
    if (await admin.tab.locator("main input[type=password]").count()) await password(admin, state);
    await screen.go("/wall"); await screen.view("wall-over", { full: false });
    ok(/The key of this screen is over/.test(await screen.text("main")) && !await screen.tab.locator(".strip").count(), "a revoked key shows no number", (await screen.text("main")).slice(0, 200));
    await screen.close();
  },

  /* Somebody presses Stop while the machines are read. */
  async stop({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale"), viewer = await signedIn(person, state, "l.costa");
    const machines = docker("ps", "--format", "{{.Names}}", "--filter", `name=^${NAME}-`).split("\n").filter((n) => !/-(?:console|shop)$/.test(n));
    const before = await total(p, "state=open");
    await p.go("/scans/new"); await p.press("Start the scan");
    const scan = last(p.tab.url());
    await until("the first contacts", 60, () => contacts(machines) > 0);
    await p.click('a:has-text("Stop")');
    ok(await p.tab.evaluate(() => document.activeElement.id === "reason"), "the field for the reason has the focus");
    ok(/1 scan/.test(await p.text()), "the page says what ends", (await p.text()).slice(0, 700));
    await p.view("stop-ask");
    await p.tab.keyboard.type("storage alarm");
    await Promise.all([p.tab.waitForNavigation(), p.tab.keyboard.press("Enter")]);
    await sleep(1000);
    ok(contacts(machines) === 0, "one second later no machine has a connection", contacts(machines));
    await p.look(); await p.view("stop-on");
    await viewer.go("/findings"); await viewer.view("stop-viewer", { full: false });
    ok(/storage alarm/.test(await viewer.text(".stopped")) && !await viewer.tab.locator(".stopped a").count(), "everybody sees who stopped it and why, and only an operator the way on", await viewer.text(".stopped"));
    ok(await total(p, "state=open") === before, "no finding was closed by it", before);
    // Nothing begins, whichever way somebody tries.
    await p.go("/scans/new"); await p.view("scan-new-stopped");
    if (await p.tab.locator("main button:has-text('Start the scan')").count()) await p.press("Start the scan", { look: false });
    await p.go("/machines/" + state.web, { look: false });
    if (await p.tab.locator("main button:has-text('Check again')").count()) await p.press("Check again", { look: false });
    await sleep(1500);
    ok(contacts(machines) === 0, "no scan and no check begins", contacts(machines));
    // The stop holds when the console starts again.
    await lab.again();
    await until("the console", 60, () => fetchable(p));
    await p.go("/findings");
    ok(/storage alarm/.test(await p.text(".stopped")), "it holds after a restart", await p.text(".stopped"));
    await p.go("/scans/" + scan); await p.view("stop-scan");
    ok(/stopped|cancelled|not checked/i.test(await p.text()), "the page of the scan says that it was stopped", (await p.text()).slice(0, 500));
    await p.click(".stopped a");
    await p.press("Go on");
    ok(!await p.tab.locator(".stopped").count(), "it goes on", p.tab.url());
    await p.view("stop-lifted");
    ok(contacts(machines) === 0, "nothing begins by itself", contacts(machines));
    await p.go("/scans/" + scan);
    await p.click('main button:has-text("Scan the "), main button:has-text("Scan these"), main button:has-text("again")');
    const rest = last(p.tab.url());
    await until("the end of the rest", 300, async () => { await p.go("/scans/" + rest, { look: false }); return !await p.tab.locator("main button:has-text('Cancel the scan')").count(); });
    await p.go("/scans/" + rest); await p.view("stop-rest");
    await p.go("/machines?checked=false");
    ok(await shown(p) === 3, "one button has read the others", await shown(p));
    ok(await total(p, "state=open") === before, "and the findings are those of before", [await shown(p), before]);
  },

  /* Follows every link that a role is offered. No page may offer what the server
     then refuses, and none may lead to an address that is not there. */
  async roles({ person, state, ok }) {
    for (const [name, role] of [["m.okafor", "admin"], ["j.hale", "operator"], ["r.lindqvist", "reviewer"], ["t.nakamura", "contributor"], ["e.sorensen", "auditor"], ["l.costa", "viewer"]]) {
      const p = await signedIn(person, state, name);
      await p.go("/"); await p.view("role-" + role);
      const { n, wrong } = await offered(p);
      ok(!wrong.length && n > 40, `the ${role} is offered ${n} addresses, and all of them open`, wrong.slice(0, 12));
    }
  },
};

/* The console answers the browser again after a restart. */
async function fetchable(p) { try { return (await p.file("/healthz")).status === 200; } catch { return false; } }

module.exports = steps;
Object.defineProperty(module.exports, "help", { enumerable: false, value: { offered } });
