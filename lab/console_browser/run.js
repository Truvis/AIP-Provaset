#!/usr/bin/env node
// The console in a real browser, with the real image and real machines, the
// way a person works with it. README.md says what is needed.
//
//   node lab/console_browser/run.js [options] [step ...]
//     --image NAME     the image of the console, provaset:dev without it
//     --bundles DIR    version data of real lists, from "make content-bundle"
//     --after DIR      the release that these bundles were compared with, when there was one
//     --content DIR    a release that is signed already, in the place of one that is made here
//     --shots DIR      keep the pictures of the main pages, two pixels for one
//     --binary FILE    a program built here in the place of the one in the image,
//                      to try a change without a new image
//     --work DIR       where the files of the lab lie
//     --keep           leave the lab there. The next run goes on with it
//     --remove         remove a lab that was kept, and do nothing else
//   Without a step all of them run, in their order. A step that needs an
//   earlier one works in a lab that was kept.
//
// Exit code 0: everything as expected. 1: something is wrong. 2: it could not run.
"use strict";
const fs = require("fs"), os = require("os"), path = require("path");
const { Lab } = require("./lab.js");
const { Web } = require("./web.js");
const { playwright } = require("../console_ui/browser.js");
// The steps in their order. The task is made before its update is installed.
const order = ["start", "code", "people", "messages", "machine", "exposed", "task", "fix"];
const all = Object.assign({}, ...["begin", "machine", "desk", "life", "many", "logs", "work", "reports", "settings", "office", "ways"].map((f) => require(`./steps_${f}.js`)));
const apart = require("./steps_upgrade.js"); // only when somebody names it
if (process.env.PROVASET_LAB_TRY) Object.assign(all, require(process.env.PROVASET_LAB_TRY));
const steps = Object.fromEntries([...order, ...Object.keys(all).filter((name) => !order.includes(name))].map((name) => [name, all[name]]));

function options(args) {
  const o = { image: "provaset:dev", work: path.join(os.tmpdir(), "provaset-cbr"), python: process.env.PYTHON || "python3", bundles: "", after: "", content: "", shots: "", later: "CVE-2022-41741", steps: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--keep" || a === "--remove") o[a.slice(2)] = true;
    else if (/^--(image|bundles|after|content|shots|work|binary)$/.test(a) && args[i + 1]) o[a.slice(2)] = args[++i];
    else if (a === "--help") { console.log(fs.readFileSync(__filename, "utf8").split("\n").filter((l) => l.startsWith("//")).map((l) => l.slice(3)).join("\n")); process.exit(0); }
    else if (steps[a] || apart[a]) o.steps.push(a);
    else { console.error(`unknown: ${a}\nsteps: ${Object.keys({ ...steps, ...apart }).join(" ")}`); process.exit(2); }
  }
  o.work = path.resolve(o.work);
  return o;
}

/* What was seen: pages, checks and problems. A problem that is on many pages
   is one line. */
class Seen {
  constructor() { this.pages = new Set(); this.checks = 0; this.failed = 0; this.found = new Map(); }
  page(url) { this.pages.add(url); }
  problem(text, where) {
    // One kind on one page is one problem, however many rows have it.
    const kind = `${text.split(" ").slice(0, 2).join(" ")} at ${where.replace(/[a-z2-7]{26}/g, "ID").split("?")[0]}`, known = this.found.get(kind);
    if (known) known.push(text); else { this.found.set(kind, [text]); console.log(`  PROBLEM ${text}\n          at ${where}`); }
  }
  ok(good, what, more) {
    this.checks++;
    if (!good) { this.failed++; console.log(`  FAILED ${what}${more === undefined ? "" : ": " + (typeof more === "string" ? more : JSON.stringify(more)).slice(0, 700)}`); }
    return good;
  }
}

async function main() {
  const o = options(process.argv.slice(2)), lab = new Lab(o), seen = new Seen();
  if (o.remove) { lab.remove(); return 0; }
  const file = lab.file("state.json"), begun = fs.existsSync(file);
  if (!begun) try { lab.prepare(); } catch (e) { lab.remove(); throw e; }
  const state = begun ? JSON.parse(fs.readFileSync(file)) : {};
  const { chromium } = playwright();
  let browser, stopped = false;
  try {
    await lab.listen();
    // A lab that was kept gets the image as it is now: Compose starts the console again when it is another one.
    await lab.start().catch((e) => { throw new Error(`${e.message}\n${lab.log().slice(-1500)}`); });
    if (!begun) fs.writeFileSync(file, "{}");
    // The browser trusts this one certificate and no other, as after a person
    // has compared its fingerprint. The step "start" shows the warning first.
    const flags = (spki) => ["--no-proxy-server", "--disable-auto-reload", ...(spki ? [`--ignore-certificate-errors-spki-list=${spki}`] : [])];
    const open = (spki) => chromium.launch({ args: flags(spki) });
    browser = await open(state.spki);
    const web = new Web(browser, lab, seen);
    const save = async () => { await web.save(); fs.writeFileSync(file, JSON.stringify(state, null, 1)); };
    const trust = async (spki) => { state.spki = spki; await browser.close(); browser = web.browser = await open(spki); web.people = {}; };
    for (const name of o.steps.length ? o.steps : Object.keys(steps)) {
      const begin = Date.now();
      console.log(`- ${name}`);
      try {
        await (steps[name] || apart[name])({ lab, web, state, seen, trust, ok: (...a) => seen.ok(...a), person: (n, more) => web.person(n, more) });
      } catch (e) {
        seen.failed++; stopped = true;
        console.log(`  STOPPED ${e.stack.split("\n").slice(0, 12).join("\n    ")}`);
        for (const p of Object.values(web.people)) await p.view(`stopped-${p.name}`).then((f) => console.log(`    ${p.where()}: ${f}`)).catch(() => {});
      }
      await save();
      console.log(`  ${Math.round((Date.now() - begin) / 1000)} s`);
      if (stopped) break;
    }
    console.log(`${seen.checks} checks, ${seen.failed} failed. ${seen.pages.size} different pages, ${seen.found.size} problems on them.`);
    return seen.failed || seen.found.size ? 1 : 0;
  } finally {
    await browser?.close();
    if (o.keep && fs.existsSync(file)) { lab.stop(); console.log(`The lab stays: ${o.work}. Take it away with --remove.`); } else lab.remove();
  }
}

main().then((code) => { process.exitCode = code; }, (e) => { console.error(e.stack); process.exitCode = 2; });
