/* Provaset console. Every page works without this file. It adds the read-out of marks
   and charts, copy buttons, the look at once, the count of a selection, the drawer
   beside a list, and the keys "/", "[", "]" and Escape. No library, no eval. */
(() => {
  "use strict";
  const root = document.documentElement, $$ = (s, el = document) => [...el.querySelectorAll(s)], $ = (s, el = document) => el.querySelector(s);
  root.classList.add("js");

  /* The look. The console writes the three attributes from the account. These pages take them from the address or from this browser. */
  const store = (k, v) => { try { return v === undefined ? localStorage.getItem("look-" + k) : localStorage.setItem("look-" + k, v); } catch { return null; } };
  const ask = new URLSearchParams(location.search), KEYS = ["palette", "theme", "density"];
  const put = (k, v) => { if (v === "system" || v === "roomy") delete root.dataset[k]; else root.dataset[k] = v; };
  for (const k of KEYS) { const v = ask.get(k) || store(k); if (v && /^[a-z]+$/.test(v)) put(k, v); }
  const now = (k) => root.dataset[k] || { palette: "harbour", theme: "system", density: "roomy" }[k];
  const looks = () => $$("input[data-set]").forEach((i) => { i.checked = now(i.dataset.set) === i.value; i.addEventListener("change", () => { put(i.dataset.set, i.value); store(i.dataset.set, i.value); }); });

  /* What a mark or a day says. The same numbers stand in the table or the list beside it. */
  const STATE = { xa: "Exposed, used in attacks", x: "Exposed", va: "Old version, attackers use the flaw", v: "Exposed by version", u: "Not decided", s: "Not exposed", o: "Nothing open", n: "Not checked", nx: "Not checked, exposed before" };
  const tips = () => {
    const tip = document.createElement("div"); tip.id = "tip"; tip.hidden = true; tip.setAttribute("aria-hidden", "true"); document.body.append(tip);
    const say = (t) => { if (t.dataset.tip) { const [a, b] = t.dataset.tip.split("|"); return [b || a, b ? a : ""]; } const c = [...t.classList].find((x) => x.startsWith("k-")); return [t.dataset.m, STATE[c.slice(2)]]; };
    document.addEventListener("pointermove", (ev) => {
      const t = ev.target.closest && ev.target.closest("[data-tip],[data-m]"); if (!t) { tip.hidden = true; return; }
      const [a, b] = say(t), s = document.createElement("b"); s.textContent = a; tip.replaceChildren(s, b); tip.hidden = false;
      tip.style.left = Math.min(ev.clientX + 14, innerWidth - tip.offsetWidth - 8) + "px"; tip.style.top = (ev.clientY + 20 + tip.offsetHeight > innerHeight ? ev.clientY - tip.offsetHeight - 10 : ev.clientY + 20) + "px";
    });
    root.addEventListener("pointerleave", () => { tip.hidden = true; });
  };
  const copy = () => document.addEventListener("click", async (ev) => {
    const b = ev.target.closest("[data-copy]"); if (!b) return; const code = $("code", b.parentElement), l = $("span", b), was = l.textContent;
    try { await navigator.clipboard.writeText(code.textContent); l.textContent = "Copied"; } catch { getSelection().selectAllChildren(code); l.textContent = "Selected"; }
    setTimeout(() => { l.textContent = was; }, 1600);
  });
  /* Without a script the bar for a selection is always there. */
  const select = () => $$("[data-select]").forEach((f) => {
    const bar = $(".bulk", f), out = bar && $("[data-count]", bar); if (!bar) return;
    const show = () => { const on = $$("input[data-item]:checked", f), m = new Set(on.map((r) => r.dataset.item)); bar.hidden = !on.length; const [one, many] = (bar.dataset.noun || "").split("|"); out.textContent = one ? `${on.length} ${on.length === 1 ? one : many} selected` : `${on.length} finding${on.length === 1 ? "" : "s"} on ${m.size} machine${m.size === 1 ? "" : "s"} selected`; $$("input[data-all]", f).forEach((a) => { const own = $$("input[data-item]", a.closest("table")), n = own.filter((x) => x.checked).length; a.checked = n > 0 && n === own.length; a.indeterminate = n > 0 && n < own.length; }); };
    f.addEventListener("change", (ev) => { if (ev.target.matches("[data-all]")) $$("input[data-item]", ev.target.closest("table")).forEach((x) => { x.checked = ev.target.checked; }); show(); }); show();
  });
  /* The drawer: with "Beside the list" on, a finding opens next to its list. The page of the finding marks the parts that the drawer shows. When it cannot be fetched, the link goes its usual way. */
  const drawer = () => {
    const sw = $("[data-beside]"); if (!sw) return; const on = () => sw.checked && innerWidth >= 1024; let last = null;
    sw.checked = store("beside") === "1"; sw.addEventListener("change", () => store("beside", sw.checked ? "1" : "0"));
    const close = () => { const d = $(".drawer"); if (d) d.remove(); $$("tr.here").forEach((r) => r.classList.remove("here")); if (last) last.focus(); last = null; };
    const open = async (a) => {
      let doc; try { const r = await fetch(a.href, { headers: { "X-Part": "drawer" } }); if (!r.ok) throw 0; doc = new DOMParser().parseFromString(await r.text(), "text/html"); } catch { location.href = a.href; return; }
      const parts = $$("[data-part]", doc); if (!parts.length) { location.href = a.href; return; }
      close(); last = a; a.closest("tr").classList.add("here"); const rows = $$("a[data-open]"), i = rows.indexOf(a), t = $("#drawer-frame").content.cloneNode(true), d = t.firstElementChild, body = $(".db", d);
      $$("symbol", doc).forEach((s) => { if (!document.getElementById(s.id)) $(".defs defs").append(document.importNode(s, true)); });
      parts.forEach((p) => { const c = document.importNode(p, true); $$("[id]", c).concat(c).forEach((x) => x.removeAttribute("id")); if (c.matches("header")) { const h = $("h1", c), h2 = document.createElement("h2"); h2.append(...h.childNodes); h.replaceWith(h2); } body.append(c); });
      $("[data-full]", d).href = a.href; $("[data-pos]", d).textContent = `${i + 1} of ${rows.length} shown`;
      const step = (sel, to) => { const b = $(sel, d); if (rows[to]) b.addEventListener("click", () => open(rows[to])); else b.disabled = true; }; step("[data-up]", i - 1); step("[data-down]", i + 1);
      $("[data-close]", d).addEventListener("click", close); document.body.append(d); $("[data-close]", d).focus(); a.closest("tr").scrollIntoView({ block: "nearest" });
    };
    document.addEventListener("click", (ev) => { const a = ev.target.closest("a[data-open]"); if (a && on() && !ev.metaKey && !ev.ctrlKey && !ev.shiftKey && ev.button === 0) { ev.preventDefault(); open(a); } });
  };
  /* The parts of a long page: the one that is in view is marked in the bar that stays. */
  const parts = () => {
    const links = $$(".stay nav a"); if (!links.length || !window.IntersectionObserver) return; const by = new Map(links.map((a) => [$(a.getAttribute("href")), a])), seen = new Set();
    const o = new IntersectionObserver((es) => { es.forEach((x) => (x.isIntersecting ? seen.add(x.target) : seen.delete(x.target))); const first = [...by.keys()].find((x) => seen.has(x)); links.forEach((a) => a.removeAttribute("aria-current")); if (first) by.get(first).setAttribute("aria-current", "true"); }, { rootMargin: "-70px 0px -55% 0px" });
    by.forEach((_, el) => el && o.observe(el));
  };
  addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") { const m = $("details.menu[open]"); if (m) { m.open = false; $("summary", m).focus(); return; } const c = $("[data-close]"); if (c) c.click(); return; }
    if (ev.target.matches("input,textarea,select") || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    if (ev.key === "/") { const i = $("[data-find]"); if (i && i.offsetParent) { ev.preventDefault(); i.focus(); } }
    if (ev.key === "[" || ev.key === "]") { const a = $(`a[rel="${ev.key === "[" ? "prev" : "next"}"]`); if (a) a.click(); }
  });
  addEventListener("click", (ev) => $$("details.menu[open]").forEach((d) => { if (!d.contains(ev.target)) d.open = false; }));
  /* On a wide window the filters always show. Where the style sheet cannot do that, the script opens them. */
  const filters = () => { if (!CSS.supports("selector(::details-content)") && innerWidth > 1240) $$("details.filterbox").forEach((d) => { d.open = true; }); };
  addEventListener("DOMContentLoaded", () => { $$(".seg [aria-current]").forEach((a) => { const b = a.parentElement; if (b.scrollWidth > b.clientWidth) b.scrollLeft = a.offsetLeft - b.offsetLeft - 40; }); filters(); looks(); tips(); copy(); select(); drawer(); parts(); });
})();
