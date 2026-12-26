// The console with the keyboard alone, and what people type into its fields.
"use strict";
const { DEVICE } = require("./browser.js");
const { PASSWORD, CODE } = require("./pages_office.js");

const main = (tab) => tab.locator("main").innerText();
const press = (tab, ...keys) => keys.reduce((p, k) => p.then(() => tab.keyboard.press(k)), Promise.resolve());
const opens = (tab, key) => Promise.all([tab.waitForEvent("load"), tab.keyboard.press(key)]);
/* Presses Tab until a stop has the text, as somebody without a mouse does. */
const until = async (tab, text, most = 200) => {
  for (let i = 0; i < most; i++) {
    await tab.keyboard.press("Tab");
    const now = await tab.evaluate(() => { const e = document.activeElement; return (e.getAttribute("aria-label") || e.labels?.[0]?.innerText || e.innerText || e.value || "").trim().replace(/\s+/g, " "); });
    if (now.startsWith(text)) return now;
  }
  throw new Error(`the keyboard does not reach "${text}"`);
};

/* What is wrong with the stop that has the focus: it has to be in the window,
   marked, named and not behind something else. */
function stop() {
  const e = document.activeElement;
  if (!e || e === document.body) return null;
  if (e.dataset.seen) return null;
  e.dataset.seen = 1;
  const label = e.closest("label"), own = e.getBoundingClientRect(), box = own.width < 2 && label ? label.getBoundingClientRect() : own, style = getComputedStyle(e), out = [];
  const x = Math.min(Math.max(box.left + box.width / 2, 1), innerWidth - 2), y = Math.min(Math.max(box.top + Math.min(box.height / 2, 20), 1), innerHeight - 2), hit = document.elementFromPoint(x, y);
  if (box.bottom <= 0 || box.top >= innerHeight || box.right <= 0 || box.left >= innerWidth) out.push("out of the window");
  else if (!hit || !(e.contains(hit) || hit.contains(e) || label?.contains(hit))) out.push("behind " + hit?.tagName + "." + hit?.className);
  if (!(style.outlineStyle !== "none" && parseFloat(style.outlineWidth) > 0) && style.boxShadow === "none") out.push("without a mark");
  const name = (e.getAttribute("aria-label") || e.labels?.[0]?.innerText || e.innerText || e.value || e.title || "").trim().replace(/\s+/g, " ").slice(0, 50);
  if (!name) out.push("without a name");
  return { name, wrong: out.length ? `${e.tagName} "${name}" is ${out.join(" and ")}` : "" };
}

const STOPS = ["/", "/findings", "/fixes", "/machines", "/machines/new", "/access", "/host-keys", "/scans/new", "/schedules/new", "/reports", "/reports/new", "/detections/CVE-2024-6387", "/account"];

const EVIL = `"><script>window.broken=1</script><img src=x onerror="window.broken=1">'{{.}}\u202Egnp.exe`;
const WORD = "W".repeat(90);

const tests = {
  async "keyboard: stop everything and go on"({ tab, go, ok, base }) {
    await go({ open: "size=41&as=j.hale", path: "/findings" });
    await until(tab, "Stop everything"); await opens(tab, "Enter");
    // The one page that begins in its field: who opens it has no time.
    const field = await tab.evaluate(stop);
    ok(field?.name === "Why" && !field.wrong, "the field has the focus, is marked and in view", field);
    await press(tab, "Tab");
    const button = await tab.evaluate(stop);
    ok(button?.name === "Stop everything" && !button.wrong, "the button is the next stop", button);
    await press(tab, "Shift+Tab"); await tab.keyboard.type("storage alarm"); await opens(tab, "Enter");
    ok((await main(tab)).includes("Every connection to a machine is closed."), "it is stopped", (await main(tab)).slice(0, 300));
    await tab.goto(base + "/machines");
    await press(tab, "Tab", "Enter"); await until(tab, "Go on", 1);
    ok(true, "behind the link to the content the bar is the first stop of every page");
    ok(!(await tab.evaluate(stop)).wrong, "its link is marked and in view");
    await opens(tab, "Enter");
    await until(tab, "Go on"); await opens(tab, "Enter");
    ok(await tab.locator(".stopped").count() === 0, "it goes on", tab.url());
  },
  async "keyboard: from the sign-in to an accepted risk"({ tab, go, ok, base }) {
    await go({ open: "size=41&as=", path: "/login" });
    await until(tab, "User name"); await tab.keyboard.type("j.hale");
    await press(tab, "Tab"); await tab.keyboard.type(PASSWORD);
    await opens(tab, "Enter");
    await until(tab, "Code from your"); await tab.keyboard.type(CODE);
    await opens(tab, "Enter");
    ok(tab.url() === base + "/", "the sign-in works", tab.url());
    await press(tab, "Tab", "Enter");
    ok(await tab.evaluate(() => location.hash === "#main"), "the first stop leads past the navigation", tab.url());
    await press(tab, "/"); await tab.keyboard.type("CVE-2021-3156");
    await opens(tab, "Enter");
    await until(tab, "legacy-billing-01"); await opens(tab, "Enter");
    ok((await main(tab)).includes("sudo heap-based buffer overflow"), "a finding opens from the search", tab.url());
    await until(tab, "Accept risk or false alarm"); await opens(tab, "Enter");
    await until(tab, "Reason"); await tab.keyboard.type("The machine leaves in January.");
    await until(tab, "Until"); await tab.keyboard.type("01202027");
    await until(tab, "Make the exception"); await opens(tab, "Enter");
    ok((await main(tab)).includes("Accepted until 20 January 2027"), "the risk is accepted", (await main(tab)).slice(0, 300));
  },
  async "keyboard: menus and selections"({ tab, go, ok }) {
    await go({ path: "/findings" });
    await until(tab, "Columns"); await press(tab, "Enter");
    ok(await tab.locator("details.menu[open]").count() === 1, "a menu opens with Enter");
    await press(tab, "Tab");
    ok(await tab.evaluate(() => !!document.activeElement.closest("details.menu[open]")), "the next stop is inside of it");
    await press(tab, "Escape");
    ok(await tab.locator("details.menu[open]").count() === 0 && await tab.evaluate(() => document.activeElement.matches("details.menu summary")), "Escape closes it and the focus is where it was");
    await until(tab, "Select CVE-2021-3156 on legacy-billing-01"); await press(tab, "Space");
    ok((await tab.locator("[data-count]").innerText()) === "1 finding on 1 machine selected", "Space selects a row", await tab.locator("[data-count]").innerText());
    await until(tab, "Set owner"); await opens(tab, "Enter");
    await until(tab, "Owner"); await tab.keyboard.type("Night shift");
    await opens(tab, "Enter");
    ok((await main(tab)).includes("1 finding belongs to Night shift now."), "the change is made", (await main(tab)).slice(0, 200));
  },
  async "keyboard: every stop is seen"({ tab, go, ok, base }) {
    for (const width of [1440, 390]) {
      await tab.setViewportSize(DEVICE(width));
      await go({ open: "size=41&as=j.hale", path: "/healthz" });
      const wrong = []; let n = 0;
      for (const path of STOPS) {
        await tab.goto(base + path);
        await tab.evaluate(() => { document.activeElement?.blur(); scrollTo(0, 0); });
        for (let i = 0; i < 130; i++) {
          await tab.keyboard.press("Tab");
          const s = await tab.evaluate(stop);
          if (!s) break;
          n++;
          if (i === 0 && !s.name.startsWith("Skip")) wrong.push(`${path}: the first stop is ${s.name}`);
          if (s.wrong) wrong.push(`${path}: ${s.wrong}`);
        }
      }
      ok(!wrong.length && n > 400, `${width} px: every stop of ${STOPS.length} pages has a name and a mark and can be seen`, wrong.slice(0, 6));
    }
  },
  /* Whatever a person types is shown as text, in the field, in the list, in
     the log and in the page title. */
  async "typed text"({ tab, go, ok, base }) {
    await go({ open: "size=41&as=m.okafor", path: "/machines/new" });
    const send = async (button) => { await Promise.all([tab.waitForEvent("load"), tab.locator(`main button:has-text("${button}"):visible`).first().click()]); };
    const looks = async (what) => {
      const r = await tab.evaluate(() => {
        const text = document.title + document.body.innerText;
        return { broken: !!window.broken, img: document.querySelectorAll("main img[src=x]").length, bidi: text.includes("\u202E"), wide: document.documentElement.scrollWidth - document.documentElement.clientWidth };
      });
      ok(!r.broken && !r.img && !r.bidi && r.wide <= 0, what, r);
    };
    await tab.fill("#addr", "10.30.0.13"); await tab.fill("#mname", EVIL); await tab.fill("#mowner", EVIL.slice(0, 90)); await tab.fill("#mtags", "a, " + WORD.slice(0, 40));
    await send("Continue");
    await looks("the name of a machine");
    await tab.goto(base + "/machines?q=10.30.0.13"); await looks("the list of machines");
    await tab.goto(base + "/machines?tag=" + encodeURIComponent(EVIL) + "&owner=" + encodeURIComponent(EVIL)); await looks("a filter that nobody has made");
    await tab.goto(base + "/findings/save-filter?owner=" + encodeURIComponent(EVIL) + "&kev=true"); await tab.fill("[name=name]", WORD); await send("Save the filter");
    await looks("the name of a saved filter"); await tab.goto(base + "/"); await looks("the overview with that filter");
    await tab.goto(base + "/settings/tokens"); await tab.fill("#name", "a" + EVIL.slice(0, 80)); await send("Make the token"); await looks("the name of a token");
    await tab.goto(base + "/reports/new"); await tab.fill("#title", EVIL); await Promise.all([tab.waitForEvent("load"), tab.click(".go .btn.main")]); await looks("the title of a report");
    await tab.goto(base + "/reports"); await looks("the list of reports");
    await tab.goto(base + "/schedules/new"); await tab.fill("#name", EVIL); await tab.fill("#zone", EVIL); await send("Create the schedule"); await looks("a schedule that is refused");
    await tab.goto(base + "/settings/audit"); await looks("the audit log with all of it");
  },
};

module.exports = { tests, plain: {} };
