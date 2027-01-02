// The browser: a person with a window of their own, what is looked at on every
// page, pictures, and the codes and commands that a page shows.
"use strict";
const crypto = require("crypto"), fs = require("fs"), path = require("path");
const { inPage } = require("../console_ui/checks.js");
const { DROPPED, sleep } = require("./lab.js");

const SIZES = { wide: { width: 1440, height: 900 }, phone: { width: 390, height: 844 } };

/* The pictures that --shots keeps, in the order of the work. Every other one
   stays in views/ of the lab. */
const PICTURES = ["one-time-code", "add-a-machine-commands", "host-key-compared", "access-check", "finding-exposed", "task", "for-me", "board", "fix", "task-done", "finding-resolved", "finding-machine-off", "access-machine-off", "host-key-changed",
  "import-preview", "host-keys-compared", "scan-running", "scan-result", "start-management", "start-programme", "start-security", "start-work", "start-audit", "findings-exposed", "drawer", "fixes", "machines", "cve", "why", "log", "activity", "search-cve",
  "report-form", "report-html", "coverage", "content", "start-management-dark", "start-security-dark", "phone-start-management", "phone-start-security", "phone-finding"];
const kept = (dir, name) => path.join(dir, `${String(PICTURES.indexOf(name) + 1).padStart(2, "0")}-${name}.png`);

/* What a page must never have, beside the rules of lab/console_ui/checks.js:
   a place where a value is missing, and words that come from an empty value. */
function holes() {
  const out = [], skip = "svg,template,datalist,script,style,.sr,.pk,.pick,.xl,[hidden]";
  for (const e of document.querySelectorAll("main dd,main dt,main td,main h1,main h2,main h3,main li,main b,main summary,main a,main button")) {
    if (e.closest(skip) || e.querySelector("input,select,textarea,svg,img,progress,[role=img],.sr")) continue;
    const own = e.textContent.trim();
    if (/^(?:undefined|null|NaN|<nil>|<no value>)$/.test(own)) out.push(`HOLE ${own}`);
    if (!own) out.push(`EMPTY ${e.tagName}.${e.className} in ${e.parentElement.textContent.trim().replace(/\s+/g, " ").slice(0, 80)}`);
  }
  const text = document.body.innerText.replace(/\t+/g, " | ").replace(/[ \xa0]+/g, " ");
  for (const word of [/(?:^|\s)\(\)/, /“”/, /\bNaN\b/, /\b1 January 1\b/, /\b0001\b/, /, ,/, /: \./, /\b(?:by|of|in|on|since|from) \./, /\b[Cc]ontent 0\b(?! 0)/, /\bVersion 0\b(?!\.)/, /\b1 (?:machines|findings|updates|reports|days|messages|users|lines)\b/, /map\[/, /&(?:amp|lt|gt|#\d+);/]) {
    const m = word.exec(text);
    if (m) out.push(`HOLE ${JSON.stringify(text.slice(Math.max(0, m.index - 50), m.index + 50))}`);
  }
  return out;
}

/* Runs the checks of the sample pages here too. They open every <details>, so
   the page is put back. */
async function problems(tab) {
  await tab.evaluate(() => { for (const d of document.querySelectorAll("details")) d.dataset.wasOpen = d.open ? 1 : 0; });
  const r = await tab.evaluate(inPage);
  const more = await tab.evaluate(holes);
  await tab.evaluate(() => { for (const d of document.querySelectorAll("details[data-was-open]")) { d.open = d.dataset.wasOpen === "1"; delete d.dataset.wasOpen; } scrollTo(0, 0); });
  const sample = r.out.findIndex((l) => l.startsWith("SAMPLE"));
  if (sample < 0) r.out.push("SAMPLE the page says that its data is invented");
  return [...r.out.filter((l) => !l.startsWith("SAMPLE the page does not")), ...more];
}

class Web {
  constructor(browser, lab, seen) { this.browser = browser; this.lab = lab; this.seen = seen; this.people = {}; }

  /* A person. The session lives in a file, so that the next run goes on with it. */
  async person(name, options = {}) {
    if (this.people[name] && !options.aside) return this.people[name];
    const file = this.lab.file("sessions", name + ".json");
    const context = await this.browser.newContext({
      viewport: SIZES[options.size || "wide"], deviceScaleFactor: 2, locale: "en-GB", timezoneId: "Europe/Berlin", acceptDownloads: true,
      javaScriptEnabled: options.js !== false, colorScheme: options.dark ? "dark" : "light", isMobile: options.size === "phone", hasTouch: options.size === "phone",
      storageState: !options.fresh && fs.existsSync(file) ? file : undefined,
    });
    if (options.js !== false) await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: this.lab.base });
    const p = new Person(this, name, context, await context.newPage(), options);
    if (!options.aside) this.people[name] = p;
    return p;
  }

  async save() {
    fs.mkdirSync(this.lab.file("sessions"), { recursive: true });
    for (const p of Object.values(this.people)) await p.context.storageState({ path: this.lab.file("sessions", p.name + ".json") }).catch(() => {});
  }
}

class Person {
  constructor(web, name, context, tab, options) {
    Object.assign(this, { web, name, context, tab, options, base: web.lab.base, expected: [] });
    tab.setDefaultTimeout(60000);
    const say = (kind, text) => web.seen.problem(`${kind} ${text}`, this.where());
    tab.on("console", (m) => { if (["error", "warning"].includes(m.type()) && !/status of (4\d\d)|ERR_NETWORK_CHANGED/.test(m.text())) say("CONSOLE", m.text().slice(0, 300)); });
    tab.on("pageerror", (e) => say("SCRIPT", e.message));
    tab.on("request", (r) => { if (!r.url().startsWith(this.base) && !/^(data|blob|about):/.test(r.url())) say("FOREIGN", r.url()); });
    tab.on("response", (r) => { if (r.status() >= 500) say(`STATUS ${r.status()}`, r.url().replace(this.base, "")); });
  }

  where() { return `${this.name} ${this.tab.url().replace(this.base, "") || "/"}`; }
  text(selector = "main") { return this.tab.locator(selector).first().innerText(); }

  /* Opens an address, or clicks what leads to one, and looks at the page. */
  async go(to, options) {
    for (let i = 0; ; i++) { // Chromium drops a request when a container changes the network
      try { this.answer = await this.tab.goto(this.base + to, { waitUntil: "load" }); break; } catch (e) { if (i === 8 || !DROPPED.test(e.message)) throw e; await sleep(400); }
    }
    return this.look(options);
  }
  async click(selector, options) {
    const what = this.tab.locator(selector).locator("visible=true").first();
    await what.waitFor();
    try {
      [this.answer] = await Promise.all([this.tab.waitForNavigation({ waitUntil: "load" }), what.click()]);
    } catch (e) {
      // Another container has changed the network of this machine, and Chromium
      // dropped the request. A person would press "Reload".
      if (!DROPPED.test(e.message)) throw e;
      await sleep(400);
      this.answer = await this.tab.reload({ waitUntil: "load" });
    }
    return this.look(options);
  }
  press(text, options) { return this.click(`main button:has-text("${text}"), main input[type=submit][value="${text}"]`, options); }
  follow(text, options) { return this.click(`main a:has-text("${text}")`, options); }
  async fill(values) { for (const [name, v] of Object.entries(values)) await this.tab.locator(`main [name="${name}"], main #${name}`).locator("visible=true").first().fill(v); }

  async look(options = {}) {
    if (this.options.js === false) return; // the rules run as a script
    const url = this.tab.url().replace(this.base, "").replace(/[a-z2-7]{26}/g, "ID");
    this.web.seen.page(url);
    // An address that the console cannot read, or an error inside of it, is never what
    // a step wants. A form that is refused comes back as a form.
    if (!options.gone && await this.tab.evaluate(() => /^(?:The address or the form cannot be read|There is no page at this address|This takes too long|Error)$/.test(document.querySelector("main h1")?.textContent.trim() || ""))) this.web.seen.problem("REFUSED " + (await this.text()).replace(/\s+/g, " ").slice(0, 160), this.where());
    if (options.look === false) return;
    for (const p of await problems(this.tab)) this.web.seen.problem(p, this.where());
  }

  /* A picture to look at while working. */
  async view(name, options = {}) {
    const file = this.web.lab.file("views", name + ".png");
    fs.mkdirSync(path.dirname(file), { recursive: true });
    await this.tab.screenshot({ path: file, fullPage: options.full !== false, scale: "css" });
    return file;
  }
  /* A picture to keep, with two pixels for one. */
  async shot(name, options = {}) {
    await this.view(name);
    const dir = this.web.lab.options.shots;
    if (!dir || !PICTURES.includes(name)) return;
    fs.mkdirSync(dir, { recursive: true });
    await this.tab.screenshot({ path: kept(dir, name), fullPage: !!options.full, scale: "device" });
  }

  /* The text of a block with a Copy button, by way of the clipboard. */
  async copied(block) {
    await block.locator("[data-copy]").click();
    return this.tab.evaluate(() => navigator.clipboard.readText());
  }
  async download(selector) {
    const [file] = await Promise.all([this.tab.waitForEvent("download"), this.tab.locator(selector).locator("visible=true").first().click()]);
    const to = this.web.lab.file("downloads", file.suggestedFilename());
    await file.saveAs(to);
    return to;
  }
  /* A file behind a link, by way of the page, so that the browser checks the
     certificate and sends the session. */
  async file(href) {
    const r = await this.tab.evaluate(async (at) => {
      const get = async (left) => { // a request that Chromium drops with the network is asked again
        try { const res = await fetch(at, { credentials: "same-origin" }); return [res, new Uint8Array(await res.arrayBuffer())]; } catch (e) { if (!left) throw e; await new Promise((ok) => setTimeout(ok, 400)); return get(left - 1); }
      };
      const [res, bytes] = await get(8);
      let text = "";
      for (let i = 0; i < bytes.length; i += 32768) text += String.fromCharCode(...bytes.subarray(i, i + 32768));
      return { status: res.status, name: /filename="?([^";]+)/.exec(res.headers.get("content-disposition") || "")?.[1], data: btoa(text) };
    }, href);
    return { ...r, data: Buffer.from(r.data, "base64") };
  }
  close() { return this.context.close(); }
}

/* Reads the QR code out of a picture of the page, as a phone does. */
function readCode(png) {
  const module = (name, env) => { try { return require(process.env[env] || name); } catch { throw new Error(`${name} is not installed. ${env} can name it`); } };
  const { PNG } = module("pngjs", "PROVASET_PNGJS"), jsqr = module("jsqr", "PROVASET_JSQR");
  const image = PNG.sync.read(png);
  const code = (jsqr.default || jsqr)(new Uint8ClampedArray(image.data), image.width, image.height);
  if (!code) throw new Error("there is no QR code in the picture");
  return code.data;
}

/* The app on the phone: RFC 6238. */
function totp(uri, at = Date.now()) {
  const q = new URL(uri).searchParams, bits = [...q.get("secret").toUpperCase()].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const step = Buffer.alloc(8); step.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / Number(q.get("period") || 30))));
  const h = crypto.createHmac((q.get("algorithm") || "SHA1").toLowerCase(), key).update(step).digest(), o = h.at(-1) & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 10 ** Number(q.get("digits") || 6)).padStart(Number(q.get("digits") || 6), "0");
}

module.exports = { Web, SIZES, readCode, totp, kept };
