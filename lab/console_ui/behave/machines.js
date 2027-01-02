// The area Machines: finding, looking, adding, changing and removing, with and without a script.
"use strict";
const { ids } = require("../pages/machines.js");
const number = (s) => Number(String(s).replace(/,/g, "").match(/\d+/)?.[0]);

module.exports = async ({ ok, visit }) => {
  // "Why is my computer not in the list?" One click from the list to the way of adding it.
  let v = await visit({ path: "/machines", open: { pace: "1ms" } });
  const all = number(await v.text(".head .sub"));
  ok((await v.text(".foot .count")) === `1 to 25 of ${all}`, "the list names its total");
  const first = await v.texts(".ml tbody tr");
  ok(/Not scanned/.test(first[0]), "what was not scanned stands first: " + first[0].slice(0, 60));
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
  ok((await v.texts(".wiz .now h2")).join() === "Compare the key", "the third step compares the key");
  await v.tab.fill("#line", "256 SHA256:" + "A".repeat(43) + " x"); await v.press(".wb .next .btn.main");
  ok(/two different keys/.test(await v.text(".result.bad")), "two keys that differ stop it");
  await v.press(".wb .next a.btn.main");
  const shown = (await v.text(".fp")).replace(/\s/g, "");
  await v.tab.fill("#line", "256 " + shown + " root@shop-03 (ED25519)"); await v.press(".wb .next .btn.main");
  await v.tab.waitForFunction(() => /Start the first scan|Check again/.test(document.querySelector(".wb")?.innerText || ""), null, { timeout: 20000 });
  ok((await v.texts(".reads li")).length === 4, "the last step says what can be read, and the page follows by itself");
  ok((await v.texts(".reads .q, .reads li.q")).join().includes("could not be opened"), "and what cannot");
  await v.press(".wb .next .btn.main");
  await v.tab.waitForFunction(() => /Scanned today/.test(document.querySelector(".mh")?.innerText || ""), null, { timeout: 20000 });
  ok((await v.text("h1")) === "shop-03", "the page of the machine, with its first scan");

  // Its tabs, and one set of numbers.
  await v.to("/machines/" + ids.web);
  const head = (await v.texts(".mid .v")).map(number);
  ok(head.join() === (await v.texts(".chip b")).map(number).join(), "the head and the list have the same numbers");
  for (const [tab, text] of [["Software", "openssh-server"], ["Services", "sshd"], ["History", "Scanned"]]) {
    await v.press(`.tabs a:has-text("${tab}")`);
    ok((await v.text("main")).includes(text) && (await v.texts(".mid .v")).map(number).join() === head.join(), `${tab} has ${text} and the same head`);
  }
  await v.press(".mh .acts a"); await v.tab.fill("#mowner", "Data"); await v.press(".df .btn.main");
  ok(/Owner: Data/.test(await v.text(".mh")), "another owner");
  await v.press(".mh .acts form .btn.main");
  ok(/Scanning web-01|waits for its turn|Scanned today/.test(await v.text("main")), "Scan now");
  await v.to("/machines/" + ids.web + "/remove"); await v.tab.fill("#why", "Gone"); await v.press(".df .btn.main");
  ok(number(await v.text(".head .sub")) === all, "one came and one is gone");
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
