// The parts of the browser tests that every script needs: the running console
// with sample data, the browser, axe-core.
"use strict";
const { spawn, execFileSync } = require("child_process");
const fs = require("fs"), os = require("os"), path = require("path");

const ROOT = path.resolve(__dirname, "..", "..");

function playwright() {
  for (const name of ["playwright", "/opt/node22/lib/node_modules/playwright", "/opt/node-tools/node_modules/playwright"]) {
    try { return require(name); } catch { /* the next place */ }
  }
  throw new Error("Playwright is not installed. NODE_PATH has to lead to it.");
}

/* Builds and starts internal/tools/consoledemo on a free port. */
async function startConsole(...options) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "provaset-ui-"));
  const bin = path.join(dir, "consoledemo");
  execFileSync("go", ["build", "-o", bin, "./internal/tools/consoledemo"], { cwd: ROOT, stdio: "inherit" });
  const child = spawn(bin, ["--port", "0", ...options], { cwd: dir, stdio: ["ignore", "ignore", "pipe"] });
  // The console ends with this script, however it ends.
  const kill = () => { try { child.kill("SIGKILL"); fs.rmSync(dir, { recursive: true, force: true }); } catch { /* gone already */ } };
  process.on("exit", kill);
  for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => process.exit(2));
  const log = [];
  const base = await new Promise((resolve, reject) => {
    const late = setTimeout(() => reject(new Error("the console did not start:\n" + log.join(""))), 20000);
    child.stderr.on("data", (d) => {
      log.push(String(d));
      const m = /ready at (http:\/\/localhost:\d+)/.exec(log.join(""));
      if (m) { clearTimeout(late); resolve(m[1]); }
    });
    child.on("exit", (code) => { clearTimeout(late); reject(new Error(`the console ended with ${code}:\n${log.join("")}`)); });
  });
  const stop = () => new Promise((resolve) => {
    child.removeAllListeners("exit");
    child.on("exit", () => { fs.rmSync(dir, { recursive: true, force: true }); resolve(); });
    child.kill("SIGTERM");
  });
  // What the console logged since the last call. It writes warnings and errors only.
  let read = log.length;
  const said = () => { const out = log.slice(read).join(""); read = log.length; return out; };
  return { base, stop, said };
}

/* axe-core is not part of the repository. PROVASET_AXE names axe.min.js, or it
   is found as a module. */
function axeSource() {
  const file = process.env.PROVASET_AXE;
  if (file) return fs.readFileSync(file, "utf8");
  try { return fs.readFileSync(require.resolve("axe-core/axe.min.js"), "utf8"); } catch { return null; }
}

/* The address that makes a new estate of the sample, signs somebody in and goes to a page. */
function at(base, page) {
  const to = new URL("/demo/open", base), { path = "/", size = "41", as = "j.hale", ...more } = page;
  for (const [k, v] of Object.entries({ size, as, ...more.open })) to.searchParams.set(k, v);
  to.searchParams.set("next", path);
  return to.href;
}

/* Goes to an address. On a machine where containers start and stop, Chromium drops requests when
   the network changes. That is no fault of the page: ask again. */
async function go(tab, address) {
  for (let i = 0; ; i++) {
    try { return await tab.goto(address, { waitUntil: "load" }); } catch (e) { if (i === 3 || !/ERR_NETWORK|ERR_ABORTED|interrupted/.test(e.message)) throw e; }
  }
}

/* Every file of a directory beside this one, by its name without ".js". */
const areas = (dir) => Object.fromEntries(fs.readdirSync(path.join(__dirname, dir)).filter((f) => f.endsWith(".js")).sort().map((f) => [f.slice(0, -3), require(path.join(__dirname, dir, f))]));

module.exports = { ROOT, playwright, startConsole, axeSource, at, go, areas };
