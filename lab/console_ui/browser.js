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
async function startConsole() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "provaset-ui-"));
  const bin = path.join(dir, "consoledemo");
  execFileSync("go", ["build", "-o", bin, "./internal/tools/consoledemo"], { cwd: ROOT, stdio: "inherit" });
  const child = spawn(bin, ["--port", "0"], { cwd: dir, stdio: ["ignore", "ignore", "pipe"] });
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

/* Serves design/ for the comparison and for pictures beside each other. */
function serveDesign(dir = process.env.PROVASET_DESIGN || path.join(ROOT, "design")) {
  const types = { ".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".png": "image/png", ".json": "application/json" };
  const server = require("http").createServer((req, res) => {
    const file = path.join(dir, path.normalize(decodeURIComponent(new URL(req.url, "http://x").pathname)));
    if (!file.startsWith(dir) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404).end(); return; }
    res.writeHead(200, { "Content-Type": types[path.extname(file)] || "application/octet-stream" });
    fs.createReadStream(file).pipe(res);
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ base: `http://127.0.0.1:${server.address().port}`, stop: () => server.close() })));
}

/* axe-core is not part of the repository. PROVASET_AXE names axe.min.js, or it
   is found as a module. */
function axeSource() {
  const file = process.env.PROVASET_AXE;
  if (file) return fs.readFileSync(file, "utf8");
  try { return fs.readFileSync(require.resolve("axe-core/axe.min.js"), "utf8"); } catch { return null; }
}

const DEVICE = (width) => ({ width, height: width < 500 ? 844 : width < 1100 ? 768 : 900 });

/* Opens a page of the sample: a new estate, signed in as somebody, then the
   steps. page.html is an address or a function that makes one. */
async function open(tab, base, page) {
  // On a machine where containers start and stop, Chromium drops requests when
  // the network changes. That is no fault of the page: ask again.
  for (let i = 0; ; i++) {
    try { return await openOnce(tab, base, page); } catch (e) { if (i === 3 || !/ERR_NETWORK|ERR_ABORTED|interrupted/.test(e.message)) throw e; }
  }
}

async function openOnce(tab, base, page) {
  const to = new URL("/demo/open", base);
  new URLSearchParams(page.open || "size=41&as=j.hale").forEach((v, k) => to.searchParams.set(k, v));
  to.searchParams.set("next", page.path || "/");
  await tab.goto(to.href, { waitUntil: "load" });
  if (page.steps) await page.steps(tab, base);
}

module.exports = { ROOT, playwright, startConsole, serveDesign, axeSource, DEVICE, open };
