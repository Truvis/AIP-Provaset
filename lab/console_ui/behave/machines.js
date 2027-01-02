// The area Machines: finding, looking, adding, changing and removing, with and without a script.
"use strict";
const { ids } = require("../pages/machines.js");
const number = (s) => Number(String(s).replace(/,/g, "").match(/\d+/)?.[0]);

module.exports = async ({ ok, visit }) => {
  // "Why is my computer not in the list?" One click from the list to the way of adding it.
  let v = await visit({ path: "/machines", open: { pace: "1ms" } });
  const all = number(await v.text(".head .sub"));
  ok((await v.text(".foot .count")) === `1 to 25 of ${all}`, "the list names its total");
  const first = await v.texts(".ml tbody tr"), away = number(await v.text('.chip:has-text("Not scanned") b'));
  ok(away > 5 && !/Not scanned/.test(first[0]) && (await v.text(".behind")).startsWith(`${away} machines were not scanned`), "the worst one stands first, and above it how many were not scanned: " + first[0].slice(0, 60));
  for (const name of ["High", "Not scanned"]) {
    const n = number(await v.text(`.chip:has-text("${name}") b`));
    await v.press(`.chip:has-text("${name}")`);
    ok((await v.texts(".ml tbody tr")).length === Math.min(n, 25), `${name} shows ${n}`);
    await v.press(".chip[aria-current]");
  }
  await v.tab.click(".pop > summary"); await v.tab.check('.panel input[name="who"][value="=Web"]'); await v.press(".panel .btn.main");
  ok((await v.texts(".ml td.hp")).every((x) => x === "Web") && /Owner: Web|Web/.test(await v.text(".onf")), "a filter for the owner");
  await v.press(".onf a");

  // The boxes: the bar says how many are chosen, and the way back keeps them.
  ok(!(await v.seen("[data-pickbar]")), "nothing is chosen, and no bar is there");
  await v.tab.check(".ml tbody tr:nth-child(2) [data-pick]"); await v.tab.check(".ml tbody tr:nth-child(3) [data-pick]");
  ok((await v.text("[data-pick-n]")) === "2 machines", "two are chosen");
  await v.tab.check("[data-pick-all]"); ok((await v.text("[data-pick-n]")) === "25 machines", "all of this page");
  await v.tab.click("[data-pick-no]"); ok(!(await v.seen("[data-pickbar]")), "and none again");
  await v.tab.check(".ml tbody tr:nth-child(8) [data-pick]"); await v.tab.check(".ml tbody tr:nth-child(9) [data-pick]");
  await v.press("[data-pickbar] button[formmethod=get]");
  ok((await v.text("h1")) === "Edit 2 machines" && (await v.texts(".tok")).length === 2, "several at once, by name");
  await v.tab.selectOption("#scans", "off"); await v.press(".df .btn.main");
  ok(/2 machines changed/.test(await v.text(".said, .toast, .flash")) && /2 paused/.test(await v.text(".head .sub")), "both are paused, and the list says so");

  // Adding a Linux machine, by the keyboard alone in the first step.
  await v.press(".head .acts a.add");
  ok((await v.texts(".kind b")).join() === "Linux,Windows,Web address,Mounted disk", "the kinds that work, and no other one");
  await v.tab.focus("#addr"); await v.tab.keyboard.type("10.30.0.13"); await v.tab.keyboard.press("Tab"); await v.tab.keyboard.press("Tab"); await v.tab.keyboard.type("shop-03");
  await Promise.all([v.tab.waitForNavigation({ waitUntil: "load" }), v.tab.keyboard.press("Enter")]);
  ok((await v.texts(".wiz .now h2")).join() === "Let Provaset in" && /^sudo useradd/.test(await v.text(".wb .cmd code")), "the second step has one command to copy");
  await v.tab.click(".wb [data-copy]");
  ok((await v.tab.evaluate(() => navigator.clipboard.readText())).startsWith("sudo useradd"), "it is copied");
  await v.press(".wb > .next .btn.main");
  ok((await v.texts(".wiz .now h2")).join() === "Compare the key" && (await v.texts(".wiz .done h2")).join() === "The machine", "the third step compares the key, and the second one has no tick before a login has worked");
  await v.tab.fill("#line", "256 SHA256:" + "A".repeat(43) + " x"); await v.press(".wb .next .btn.main");
  ok(/two different keys/.test(await v.text(".result.bad")), "two keys that differ stop it");
  await v.press(".wb .next a.btn.main");
  const shown = (await v.text(".fp")).replace(/\s/g, "");
  // All three keys that the machine prints, pasted with the keyboard: the field makes spaces of the line breaks.
  const other = "SHA256:" + "A".repeat(43);
  await v.tab.evaluate((t) => navigator.clipboard.writeText(t), `256 ${other} root@shop-03 (ECDSA)\n256 ${shown} root@shop-03 (ED25519)\n3072 ${other} root@shop-03 (RSA)\n`);
  await v.tab.focus("#line"); await v.tab.keyboard.press("Control+V"); await v.press(".wb .next .btn.main");
  await v.tab.waitForFunction(() => /Start the first scan|Check again/.test(document.querySelector(".wb")?.innerText || ""), null, { timeout: 20000 });
  ok((await v.texts(".reads li")).length === 4, "the last step says what can be read, and the page follows by itself");
  ok((await v.texts(".reads .q, .reads li.q")).join().includes("could not be opened"), "and what cannot");
  await v.press(".wb .next .btn.main");
  await v.tab.waitForFunction(() => /Scanned today/.test(document.querySelector(".mh")?.innerText || ""), null, { timeout: 20000 });
  ok((await v.text("h1")) === "shop-03", "the page of the machine, with its first scan");

  // The first machine of all: the login is made on the way, and its field has the label where every other one has it.
  const first1 = await visit({ size: "none", as: "m.okafor", path: "/machines/new" });
  await first1.tab.fill("#addr", "10.30.0.13"); await first1.press(".wiz .next .btn.main");
  ok(/^Add 10\.30\.0\.13$/.test(await first1.text("h1")), "a machine without a name is called by its whole address");
  const left = (selector) => first1.tab.locator(selector).first().evaluate((e) => { const r = document.createRange(); r.selectNodeContents(e); return (e.matches("input") ? e : r).getBoundingClientRect().x; });
  ok(Math.abs((await left(".form.pick label")) - (await left(".form.pick input:not([type=hidden])"))) < 2, "the label stands at the left of its field");

  // Its tabs, and one set of numbers.
  await v.to("/machines/" + ids.web);
  const head = (await v.texts(".mid .v")).map(number);
  ok(head.join() === (await v.texts(".chip b")).map(number).join(), "the head and the list have the same numbers");
  for (const [tab, text] of [["Software", "openssh-server"], ["Services", "sshd"], ["History", "Scanned"]]) {
    await v.press(`.tabs a:has-text("${tab}")`);
    ok((await v.text("main")).includes(text) && (await v.texts(".mid .v")).map(number).join() === head.join(), `${tab} has ${text} and the same head`);
  }
  // From a machine to what it has: it stands first there.
  await v.to("/machines/" + ids.web); await v.press(".t-v a.row");
  ok(/web-01/.test(await v.text(".averd")) && (await v.texts(".hosts summary b"))[0] !== "" && [undefined, "web-01"].includes((await v.texts(".hosts summary b"))[0]), "the page of a vulnerability begins with the machine that somebody comes from");
  await v.to("/machines/" + ids.web); await v.press(".mh .acts a"); await v.tab.fill("#mowner", "Data"); await v.press(".df .btn.main");
  ok(/Owner: Data/.test(await v.text(".mh")), "another owner");
  await v.press(".mh .acts form .btn.main");
  ok(/Scanning web-01|waits for its turn|Scanned today/.test(await v.text("main")), "Scan now");
  await v.to("/machines/" + ids.web + "/remove"); await v.tab.fill("#why", "Gone"); await v.press(".df .btn.main");
  ok(number(await v.text(".head .sub")) === all, "one came and one is gone");
  await v.close();

  // All machines of a filter in one go, also those of the next pages, and back to the same list.
  v = await visit({ path: "/machines?sys=%3DDebian+12", size: "500" });
  const n = Number(/of (\d+)/.exec(await v.text(".foot .count"))[1]);
  await v.tab.check("[data-pick-all]"); await v.press(`[data-pickbar] a:has-text("Edit all ${n}")`);
  ok(n > 50 && (await v.text("h1")) === `Edit ${n} machines`, `all ${n} that match, and not only those of the page`);
  await v.tab.fill("#mowner", "Night shift"); await v.press(".df .btn.main");
  ok(/sys=/.test(v.tab.url()) && (await v.texts(".ml td.hp")).every((x) => x === "Night shift"), "a new owner for all of them, on the list with its filter");
  await v.close();

  // Without a script everything is there and works.
  v = await visit({ path: "/machines" }, { script: false });
  ok(await v.seen("[data-pickbar] .btn.main") && await v.seen("[data-pickbar] button[formmethod=get]"), "without a script the buttons stand below the list");
  await v.tab.check(".ml tbody tr:nth-child(8) [data-pick]"); await v.press("[data-pickbar] button[formmethod=get]");
  ok((await v.text("h1")) === "Edit 1 machine", "and one that is ticked can be changed");
  await v.to("/machines/new"); await v.tab.fill("#addr", "10.10.0.72"); await v.tab.fill("#mname", "far"); await v.press(".wb .next .btn.main"); await v.press(".wb > .next .btn.main");
  ok(/Nobody answers at 10\.10\.0\.72/.test(await v.text(".result.bad")) && /ss -lntp/.test(await v.text(".wb .cmd code")), "a machine that is silent: what to look at");
  await v.tab.click("details.more summary"); ok(await v.seen("details.more[open] p"), "the line about a firewall opens");
  await v.to("/machines/new"); await v.tab.check('input[value="web"]', { force: true });
  ok(await v.seen("#url") && !(await v.seen("#addr")) && !(await v.seen("#port")), "a web address asks for no port");
  await v.close();

  // On a phone the way to add one is there, and a changed key leads to the two keys.
  v = await visit({ path: "/machines" }, { width: 390 });
  ok(await v.seen(".head .acts a.add"), "adding is there on a phone");
  await v.to("/machines/" + ids.changed);
  ok(/another host key/.test(await v.text(".result")) && /Compare the keys/.test(await v.text(".mh .acts .btn.main")) && !/Nothing to fix/.test(await v.text("main")), "a changed key is said, with the way to it");
  await v.press(".mh .acts .btn.main"); ok(/\/host-keys\//.test(v.tab.url()), "which leads to the two keys");
  await v.close();
};
