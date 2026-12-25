/* Provaset console. Every page works without this file. It adds the read-out of
   marks and charts, copy buttons, the theme preview, the count of a selection,
   the filter of log lines and the keys "/" and Escape. No library, no eval. */
(() => {
  "use strict";
  const root = document.documentElement, $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const store = { get: (k) => { try { return localStorage.getItem(k); } catch { return null; } }, set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* private window */ } } };
  // In the console the server writes both attributes from the account. Here the address or this browser says it.
  const q = new URLSearchParams(location.search);
  for (const k of ["palette", "theme", "density"]) { const v = q.get(k) || store.get(k); if (v && /^[a-z]+$/.test(v)) { if (k === "theme" && v === "system") delete root.dataset.theme; else root.dataset[k] = v; } }
  root.classList.add("js");
  const set = (k, v) => { store.set(k, v); if (k === "theme" && v === "system") delete root.dataset.theme; else root.dataset[k] = v; };
  const dark = () => root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;

  function tips() {
    const tip = document.createElement("div"); tip.id = "tip"; tip.hidden = true; tip.setAttribute("aria-hidden", "true"); document.body.append(tip);
    const names = { xa: "Exposed, used in attacks", x: "Exposed", va: "Old version of something attackers use", v: "Exposed by version", u: "Not decided", s: "Affected, not exposed", o: "Checked, nothing open", n: "Not checked" };
    const text = (t) => { if (t.dataset.tip) { const [a, b] = t.dataset.tip.split("|"); return [b || a, b ? a : ""]; } const c = [...t.classList].find((x) => x.startsWith("k-")); return [t.dataset.m, names[c && c.slice(2)] || ""]; };
    document.addEventListener("pointermove", (ev) => {
      const t = ev.target.closest && ev.target.closest("[data-tip],[data-m]");
      if (!t) { tip.hidden = true; return; }
      const [a, b] = text(t), s = document.createElement("b"); s.textContent = a; tip.replaceChildren(s, b); tip.hidden = false;
      tip.style.left = Math.min(ev.clientX + 14, innerWidth - tip.offsetWidth - 8) + "px"; tip.style.top = (ev.clientY + 18 + tip.offsetHeight > innerHeight ? ev.clientY - tip.offsetHeight - 10 : ev.clientY + 18) + "px";
    });
    document.addEventListener("pointerleave", () => { tip.hidden = true; });
  }
  function copy() {
    $$("[data-copy]").forEach((b) => b.addEventListener("click", async () => {
      const code = b.parentElement.querySelector("code"), l = b.querySelector("span"), was = l.textContent;
      try { await navigator.clipboard.writeText(code.textContent); l.textContent = "Copied"; } catch { const r = document.createRange(); r.selectNodeContents(code); getSelection().removeAllRanges(); getSelection().addRange(r); l.textContent = "Selected"; }
      setTimeout(() => { l.textContent = was; }, 1600);
    }));
  }
  function looks() {
    $$("[data-theme-next]").forEach((b) => b.addEventListener("click", () => set("theme", dark() ? "light" : "dark")));
    $$("input[data-set]").forEach((i) => { i.checked = (root.dataset[i.dataset.set] || (i.dataset.set === "theme" ? "system" : "comfortable")) === i.value; i.addEventListener("change", () => set(i.dataset.set, i.value)); });
  }
  function select() {
    $$("[data-select]").forEach((f) => {
      const bar = f.querySelector(".bulk"), out = bar && bar.querySelector("[data-count]"), rows = $$("input[data-item]", f); if (!bar) return;
      const show = () => { const on = rows.filter((r) => r.checked), m = new Set(on.map((r) => r.dataset.item)); bar.hidden = !on.length; out.textContent = `${on.length} finding${on.length === 1 ? "" : "s"} on ${m.size} machine${m.size === 1 ? "" : "s"} selected`; };
      rows.forEach((r) => r.addEventListener("change", show)); show();
    });
  }
  // The log is complete in the page. The filters are a form for the server, and this shortens the way.
  function log() {
    const box = document.querySelector("[data-log]"); if (!box) return; const f = document.querySelector("[data-lens]");
    const go = () => { const d = Object.fromEntries(new FormData(f)); let n = 0; $$("[data-row]", box).forEach((r) => { const ok = (!d.step || r.dataset.step === d.step) && (!d.det || (r.dataset.det || "").includes(d.det)) && (d.res !== "problems" || r.dataset.bad !== undefined || r.dataset.key !== undefined) && (!d.text || r.textContent.toLowerCase().includes(d.text.toLowerCase())); r.hidden = !ok; n += ok; }); $$(".st", box).forEach((s) => { let e = s.nextElementSibling, any = false; while (e && !e.classList.contains("st")) { any = any || !e.hidden; e = e.nextElementSibling; } s.hidden = !any; }); const c = document.querySelector("[data-lines]"); if (c) c.textContent = `${n} lines`; };
    f.addEventListener("input", go); f.addEventListener("submit", (ev) => { ev.preventDefault(); go(); });
  }
  addEventListener("keydown", (ev) => {
    if (ev.target.matches("input,textarea,select") || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    if (ev.key === "/") { const i = document.querySelector("[data-find]"); if (i) { ev.preventDefault(); i.focus(); } }
    if (ev.key === "Escape") { const c = document.querySelector("[data-close]"); if (c) c.click(); }
  });
  addEventListener("click", (ev) => { $$("details.me[open], details.menu[open]").forEach((d) => { if (!d.contains(ev.target)) d.open = false; }); });
  addEventListener("DOMContentLoaded", () => { if (matchMedia("(max-width: 1179px)").matches) $$("details.facets-box").forEach((d) => { d.open = false; }); $$(".seg [aria-current], .tabs [aria-current]").forEach((a) => { const b = a.parentElement; if (b.scrollWidth > b.clientWidth) b.scrollLeft = a.offsetLeft - b.offsetLeft - 40; }); tips(); copy(); looks(); select(); log(); });
})();
