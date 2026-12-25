// A small server for design/ with the Content Security Policy of the console, and the browser. Used by shots.mjs and check.mjs.
import http from "node:http"; import fs from "node:fs"; import path from "node:path"; import { fileURLToPath } from "node:url"; import { createRequire } from "node:module";
const require = createRequire(import.meta.url), at = process.env.PLAYWRIGHT || "/opt/node22/lib/node_modules/playwright";
export const { chromium } = require(at);
export const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const T = { ".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript", ".woff2": "font/woff2", ".svg": "image/svg+xml", ".json": "application/json" };
export const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
export async function serve() {
  const s = http.createServer((q, r) => {
    const p = path.join(root, decodeURIComponent(new URL(q.url, "http://x").pathname));
    if (!p.startsWith(root) || !fs.existsSync(p) || fs.statSync(p).isDirectory()) { r.writeHead(404); return r.end(); }
    r.writeHead(200, { "content-type": T[path.extname(p)] || "application/octet-stream", "content-security-policy": CSP }); fs.createReadStream(p).pipe(r);
  }).listen(0, "127.0.0.1");
  await new Promise((r) => s.on("listening", r)); return { base: `http://127.0.0.1:${s.address().port}/`, stop: () => s.close() };
}
