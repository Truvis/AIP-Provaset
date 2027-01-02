// The look, the screen on a wall, the stop of everything, and what each role is
// offered: with the machines, findings and people of the steps before.
"use strict";
const { signedIn } = require("./steps_begin.js").help;
const { last } = require("./steps_machine.js").help;
const { password } = require("./steps_life.js").help;
const { toFix } = require("./steps_work.js").help;
const { api } = require("./steps_life.js").help;
const { NAME, docker, run, sleep, until } = require("./lab.js");

const LEAVE = /^\/(?:logout|scripts?|static|asset|a)\b|\/files\/|\/export|\/bundle\/file/;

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
  /* Every look in light and dark, with the rules of the pages: contrast, cut text, size of
     targets. A choice saves by itself, and it holds on every page. */
  async looks({ person, state, ok }) {
    const p = await signedIn(person, state, "j.hale"), seen = new Set();
    const pages = ["/", "/vulnerabilities", state.ssh, state.accepted, "/machines", "/machines/" + state.web, "/cve/CVE-2024-6387", "/scans/" + state.scanAll, "/reports", "/settings/content"];
    await p.go("/account");
    const colours = await p.tab.locator("main #look input[name=palette]").evaluateAll((l) => l.map((x) => x.value)), now = () => p.tab.evaluate(() => [document.documentElement.dataset.accent, document.documentElement.dataset.theme].join());
    ok(colours.length > 3, "there are colours to choose from", colours);
    const choice = async (name, value) => Promise.all([p.tab.waitForResponse((r) => r.url().endsWith("/account/appearance")), p.tab.locator(`main #look input[name=${name}][value=${value}]`).check({ force: true })]);
    for (const colour of colours) for (const mode of ["light", "dark"]) {
      await p.go("/account", { look: false });
      for (const [name, value] of [["palette", colour], ["mode", mode]]) if (!await p.tab.locator(`main #look input[name=${name}][value=${value}]`).isChecked()) await choice(name, value);
      const here = await now();
      ok(here.endsWith("," + mode), `${colour}, ${mode}: the page shows it at once`, here);
      for (const at of pages) { await p.go(at); if (await now() !== here) ok(false, `${colour}, ${mode}: ${at} has another look`, [here, await now()]); }
      seen.add(await p.tab.evaluate(() => { const s = (e) => getComputedStyle(e); return s(document.documentElement).backgroundColor + s(document.querySelector("main")).backgroundColor + [...document.querySelectorAll(".side [aria-current]")].map((e) => s(e).backgroundColor).join(); }));
      await p.go("/"); await p.view(`look-${colour}-${mode}`, { full: false });
      if (mode === "dark") { await p.go(state.ssh); await p.view(`look-vulnerability-${colour}`, { full: false }); }
    }
    ok(seen.size === 2 * colours.length, "each of them looks different", [seen.size, [...seen]]);
    // Back to the one of everybody.
    await p.go("/account"); await p.press("As everybody has it");
    ok(await p.tab.evaluate(() => document.documentElement.dataset.accent === "blue" && document.documentElement.dataset.theme === "system"), "and it goes back to the one of the organisation", await now());

    // The colour of the organisation, for everybody who has not chosen.
    const admin = await signedIn(person, state, "m.okafor"), viewer = await signedIn(person, state, "l.costa");
    await admin.go("/settings/appearance");
    await admin.fill({ ocol: "#7a1f5c" });
    await admin.press("Show it"); await admin.view("look-organisation");
    await admin.tab.check("main input[name=palette][value=org]", { force: true });
    await admin.press("Save for everybody");
    await viewer.go("/vulnerabilities"); await viewer.view("look-organisation-viewer", { full: false });
    ok(await viewer.tab.evaluate(() => document.documentElement.dataset.accent) === "org", "everybody has the colour of the organisation");
    await admin.go("/settings/appearance");
    await admin.tab.check("main input[name=palette][value=harbour]", { force: true });
    await admin.press("Save for everybody");
    await viewer.go("/vulnerabilities");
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

  /* Somebody presses Stop while the machines are read. The button stands in the navigation of
     every page while a scan runs. */
  async stop({ lab, person, state, ok }) {
    const p = await signedIn(person, state, "j.hale"), viewer = await signedIn(person, state, "l.costa");
    const machines = docker("ps", "--format", "{{.Names}}", "--filter", `name=^${NAME}-`).split("\n").filter((n) => !/-(?:console|shop)$/.test(n));
    const open = async () => (await api(p, "/api/v1/findings/counts?state=open")).total, before = await open(), fix = await toFix(p);
    await p.go("/scans/new"); await p.press("Start the scan");
    const scan = last(p.tab.url());
    await until("the first contacts", 60, () => contacts(machines) > 0);
    await p.click(".nav .stop-b");
    ok(await p.tab.evaluate(() => document.activeElement.id === "reason"), "the field for the reason has the focus");
    ok(/1 scan/.test(await p.text()), "the page says what ends", (await p.text()).slice(0, 700));
    await p.view("stop-ask");
    await p.tab.keyboard.type("storage alarm");
    await Promise.all([p.tab.waitForNavigation(), p.tab.keyboard.press("Enter")]);
    await sleep(1000);
    ok(contacts(machines) === 0, "one second later no machine has a connection", contacts(machines));
    await p.look(); await p.view("stop-on");
    await viewer.go("/vulnerabilities"); await viewer.view("stop-viewer", { full: false });
    ok(/storage alarm/.test(await viewer.text(".band")) && !await viewer.tab.locator(".band a").count(), "everybody sees who stopped it and why, and only an operator the way on", await viewer.text(".band"));
    ok(await open() === before && await toFix(p) === fix, "nothing was closed by it", [before, fix]);
    // Nothing begins, whichever way somebody tries.
    await p.go("/scans/new"); await p.view("scan-new-stopped");
    ok(await p.tab.locator("main button.when-now").isDisabled(), "the button for a scan is grey");
    await p.go("/machines/" + state.web, { look: false });
    if (await p.tab.locator("main .mh button:has-text('Scan now')").count()) await p.press("Scan now", { look: false });
    await sleep(1500);
    ok(contacts(machines) === 0, "no scan and no check begins", contacts(machines));
    // The stop holds when the console starts again.
    await lab.again();
    await until("the console", 60, () => fetchable(p));
    await p.go("/vulnerabilities");
    ok(/storage alarm/.test(await p.text(".band")), "it holds after a restart", await p.text(".band"));
    await p.go("/scans/" + scan); await p.view("stop-scan");
    ok(/stopped|cancelled|not checked/i.test(await p.text()), "the page of the scan says that it was stopped", (await p.text()).slice(0, 500));
    await p.click(".band a");
    await p.press("Go on");
    ok(!await p.tab.locator(".band").count(), "it goes on", p.tab.url());
    await p.view("stop-lifted");
    ok(contacts(machines) === 0, "nothing begins by itself", contacts(machines));
    await p.go("/scans/" + scan);
    await p.click('main form:has(input[value="rest"]) button');
    const rest = last(p.tab.url());
    await until("the end of the rest", 300, async () => { await p.go("/scans/" + rest, { look: false }); return !await p.tab.locator("main .run").count(); });
    await p.go("/scans/" + rest); await p.view("stop-rest");
    ok(!/waits|never/i.test(await p.text("main .head")), "one button has read the others", (await p.text()).slice(0, 500));
    await p.go("/machines"); await p.view("machines-after-stop");
    ok(await p.tab.locator("main .ml tbody tr:has-text('Not scanned')").count() === 3, "only the three that never answer are left", await p.text("main .ml"));
    ok(await open() === before && await toFix(p) === fix, "and what is open is what was open before", [await open(), before]);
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
